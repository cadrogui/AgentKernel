//! Harness de evals de punta a punta (E13-S1): el set real de `evals/issues/`, el perfil
//! `fake-host` y el worker real sobre Postgres, siempre con el `claude` FALSO.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ak_domain::TenantId;
use ak_evals::runner::FROZEN_PRICES;
use ak_evals::{CaseSet, FrozenPrices, HarnessEnv, LoadedBaseline, Profile, report};
use ak_store::PgPool;
use rustix::process::{
    Pid, Signal, getpgid, kill_process, kill_process_group, test_kill_process,
    test_kill_process_group,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 5).await.unwrap()
}

fn harness_env(scratch: &Path) -> HarnessEnv {
    HarnessEnv {
        repo_root: repo_root(),
        scratch: scratch.to_path_buf(),
        agent_path: std::env::var("PATH").unwrap_or_default(),
        // Aunque el proceso tuviera una CLI real, el perfil falso no la usa.
        real_claude_bin: Some(PathBuf::from("/nonexistent/claude")),
        allow_real_model: false,
        sandbox_test_image: None,
        real_agent_env: Vec::new(),
    }
}

/// Ejecución en sandbox: cada corrida y su verificador en un contenedor de la imagen de TEST
/// (`just test-sandbox` la construye y exporta `AK_SANDBOX_TEST_IMAGE`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y la imagen de test (just test-sandbox)"]
async fn the_fake_docker_profile_runs_every_case_in_a_container(pool: PgPool) {
    let root = repo_root();
    let profile = Profile::load(&root, "fake-docker").unwrap();
    let set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut env = harness_env(scratch.path());
    env.sandbox_test_image = Some(
        std::env::var("AK_SANDBOX_TEST_IMAGE").expect("AK_SANDBOX_TEST_IMAGE (just test-sandbox)"),
    );
    let app = app_pool(&pool).await;
    let execution = ak_evals::execute(&app, &profile, &set, &env, &prices)
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let in_docker: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE sandbox_container LIKE 'ak-run-%'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    drop(conn);
    let total: u32 = execution.cases.iter().map(|c| c.runs).sum();
    assert_eq!(u32::try_from(in_docker).unwrap(), total);
    for c in &execution.cases {
        assert!(!c.timed_out, "{c:?}");
        assert_eq!(c.delivered, c.case_id != "version-semver", "{c:?}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_fake_profile_is_reproducible_and_compared_with_the_baseline(pool: PgPool) {
    let root = repo_root();
    let profile = Profile::load(&root, "fake-host").unwrap();
    assert_eq!(
        profile.repeat, 2,
        "el criterio de reproducibilidad necesita dos repeticiones"
    );
    let set = CaseSet::load(&root.join("evals/issues")).unwrap();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let app = app_pool(&pool).await;

    let execution = ak_evals::execute(&app, &profile, &set, &harness_env(scratch.path()), &prices)
        .await
        .unwrap();

    assert_eq!(execution.cases.len(), set.cases.len() * 2);
    for c in &execution.cases {
        assert!(!c.timed_out, "{c:?}");
        // Cada asiento quedó con la tabla congelada (y el reporte la usa igual).
        assert_eq!(c.price_versions, vec![prices.version.clone()], "{c:?}");
        assert_eq!(c.unpriced_entries, 0);
        assert!(c.tokens.weighted > 0, "{c:?}");
        if c.case_id == "version-semver" {
            // El falso se equivoca a propósito: el verificador lo rechaza en los dos intentos.
            assert!(!c.delivered, "{c:?}");
            assert_eq!(c.runs, 2, "{c:?}");
            assert_ne!(c.state, "done");
        } else {
            assert!(c.delivered, "{c:?}");
            assert_eq!(c.state, "done");
            assert_eq!(c.runs, 1, "{c:?}");
        }
    }

    // Sin baseline (E0-S5 no existe): el reporte lo dice y no inventa diferencias.
    let missing = LoadedBaseline::load(&scratch.path().join("no-existe.toml")).unwrap();
    let now = chrono::Utc::now();
    let bare = report::build(&profile, &set, &prices, &missing, &execution, &root, now);
    let dev = &bare.roles[0];
    assert_eq!(bare.roles.len(), 1);
    assert_eq!(dev.role, "dev");
    let n = set.cases.len() as u64;
    assert_eq!(dev.cases, 2 * n);
    assert_eq!(dev.delivered, 2 * (n - 1));
    assert_eq!(dev.wakes_idle, 0, "invariante 2");
    assert!(!bare.baseline.found);
    assert_eq!(dev.delta_weighted_per_delivered_pct, None);
    assert!(report::markdown(&bare).contains("sin baseline"));

    // Criterio 1: mismo perfil y misma semilla → tokens con diferencia < 10% (0 con el falso).
    assert_eq!(dev.weighted_by_repetition.len(), 2);
    assert_eq!(dev.weighted_by_repetition[0], dev.weighted_by_repetition[1]);
    assert_eq!(bare.reproducibility.ok, Some(true));
    assert_eq!(bare.reproducibility.max_spread_pct, Some(0.0));

    // El total recalculado con la tabla congelada coincide con lo que dice el ledger (el worker
    // corrió con la misma tabla).
    let mut conn = app.acquire().await.unwrap();
    let ledger = ak_store::reports::role_efficiency(
        &mut conn,
        TenantId::INTERNAL,
        None,
        now + chrono::Duration::minutes(1),
    )
    .await
    .unwrap();
    drop(conn);
    assert_eq!(ledger.len(), 1);
    assert_eq!(
        u64::try_from(ledger[0].weighted_tokens).unwrap(),
        dev.tokens.weighted
    );
    // Por issue entregado = total del rol (también lo gastado en el que falló) / entregados.
    let per_delivered = dev.tokens.weighted / dev.delivered;
    assert_eq!(dev.weighted_per_delivered, Some(per_delivered));

    // Criterio 2: con baseline, la diferencia porcentual por rol.
    let base_dir = tempfile::tempdir().unwrap();
    let base_path = base_dir.path().join("baseline.toml");
    std::fs::write(
        &base_path,
        format!(
            "source = \"docs/evals/baseline.md\"\nmeasured = \"fixture\"\n\
             set_sha256 = \"{}\"\nprices_sha256 = \"{}\"\n\
             [roles.dev]\nweighted_per_delivered = {}\nsuccess_rate = 0.5\n",
            set.sha256,
            prices.sha256,
            per_delivered * 2
        ),
    )
    .unwrap();
    let loaded = LoadedBaseline::load(&base_path).unwrap();
    let compared = report::build(&profile, &set, &prices, &loaded, &execution, &root, now);
    let dev = &compared.roles[0];
    assert!(compared.baseline.found);
    assert!(
        compared.baseline.warnings.is_empty(),
        "{:?}",
        compared.baseline.warnings
    );
    let delta = dev.delta_weighted_per_delivered_pct.unwrap();
    assert!((delta - -50.0).abs() < 0.01, "{delta}");
    let success = dev.success_rate;
    let pts = dev.delta_success_rate_pts.unwrap();
    assert!((pts - (success - 0.5) * 100.0).abs() < 1e-9);
    let md = report::markdown(&compared);
    assert!(md.contains("-50.0%"), "{md}");
    assert!(md.contains(&format!("{pts:+.1} pts")), "{md}");

    // El JSON es estable para E13-S2 y el gate: vuelve a leerse igual.
    let json = serde_json::to_string(&compared).unwrap();
    let back: ak_evals::Report = serde_json::from_str(&json).unwrap();
    assert_eq!(back.roles[0].delivered, compared.roles[0].delivered);

    // Otro set u otra tabla: la comparación se marca como dudosa.
    std::fs::write(
        &base_path,
        "source = \"docs/evals/baseline.md\"\nset_sha256 = \"otro\"\nprices_sha256 = \"otra\"\n\
         [roles.sre]\nweighted_per_delivered = 10\nsuccess_rate = 1.0\n",
    )
    .unwrap();
    let other = LoadedBaseline::load(&base_path).unwrap();
    let warned = report::build(&profile, &set, &prices, &other, &execution, &root, now);
    assert_eq!(
        warned.baseline.warnings.len(),
        3,
        "{:?}",
        warned.baseline.warnings
    );
    assert_eq!(warned.roles[0].delta_weighted_per_delivered_pct, None);
}

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_suffix() -> String {
    let n = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    format!("{n}-{nanos}")
}

/// Set sintético de dos casos: uno con escenario `hang` y `timeout_secs` corto, y otro normal
/// (`eval_write`). El orden determinista de `seeded_order(2, seed)` fija cuál corre primero:
/// devolvemos un set donde el colgado SIEMPRE corre primero y el normal segundo.
fn build_hang_then_ok_set(dir: &Path, hang_timeout_secs: u64, seed: u64) -> CaseSet {
    std::fs::write(
        dir.join("_set.toml"),
        "name = \"t27-hang\"\nversion = 1\ndescription = \"set de prueba de timeout\"\n\
         [provenance]\nsource = \"test\"\nauthor = \"test\"\nlicense = \"CC0-1.0\"\n",
    )
    .unwrap();
    let order = ak_evals::runner::seeded_order(2, seed);
    let (hang_id, ok_id) = if order[0] == 0 {
        ("a-case", "b-case")
    } else {
        ("b-case", "a-case")
    };
    std::fs::write(
        dir.join(format!("{hang_id}.toml")),
        format!(
            "id = \"{hang_id}\"\nrole = \"dev\"\ntitle = \"Colgado\"\nbody = \"Se cuelga\"\n\
             verify_cmd = \"true\"\nmax_attempts = 2\ntimeout_secs = {hang_timeout_secs}\n\
             [provenance]\nsource = \"test\"\nauthor = \"test\"\nlicense = \"CC0-1.0\"\n\
             [fake]\nscenario = \"hang\"\n"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join(format!("{ok_id}.toml")),
        format!(
            "id = \"{ok_id}\"\nrole = \"dev\"\ntitle = \"Normal\"\nbody = \"Escribe ok\"\n\
             verify_cmd = \"test \\\"$(cat ok.txt)\\\" = ok\"\nmax_attempts = 2\ntimeout_secs = 30\n\
             [provenance]\nsource = \"test\"\nauthor = \"test\"\nlicense = \"CC0-1.0\"\n\
             [fake]\nscenario = \"eval_write\"\npath = \"ok.txt\"\ntext = \"ok\\n\"\n"
        ),
    )
    .unwrap();
    CaseSet::load(dir).unwrap()
}

struct HostProcessGuard {
    record_file: PathBuf,
    pgid: Option<i32>,
}

impl Drop for HostProcessGuard {
    fn drop(&mut self) {
        let own_pgid = getpgid(None).ok();
        if let Some(pgid) = self.pgid
            && let Some(pid) = Pid::from_raw(pgid)
            && own_pgid != Some(pid)
        {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        if let Ok(text) = std::fs::read_to_string(&self.record_file)
            && let Ok(raw) = text.trim().parse::<i32>()
            && let Some(pid) = Pid::from_raw(raw)
        {
            if self.pgid.is_none()
                && let Ok(pgid) = getpgid(Some(pid))
                && own_pgid != Some(pgid)
            {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            let _ = kill_process(pid, Signal::KILL);
        }
    }
}

/// Vencimiento en modo host (T-27, RH-14): el caso `hang` corta al vencer `timeout_secs`,
/// no deja vivo ni el proceso registrado ni su grupo, cierra la corrida en la base, asienta el
/// uso llegado hasta el corte y permite que el caso siguiente corra normalmente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn host_case_timeout_kills_process_group_closes_run_and_continues_set(pool: PgPool) {
    let root = repo_root();
    let mut profile = Profile::load(&root, "fake-host").unwrap();
    profile.repeat = 1;
    let set_dir = tempfile::tempdir().unwrap();
    let set = build_hang_then_ok_set(set_dir.path(), 2, profile.seed);
    let hang_id = set
        .cases
        .iter()
        .find(|c| c.fake.as_ref().is_some_and(|f| f.scenario == "hang"))
        .unwrap()
        .id
        .clone();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let mut guard = HostProcessGuard {
        record_file: scratch
            .path()
            .join("fake-record")
            .join(format!("{hang_id}-0"))
            .join("grandchild_pid"),
        pgid: None,
    };

    let app = app_pool(&pool).await;
    let execution = ak_evals::execute(&app, &profile, &set, &harness_env(scratch.path()), &prices)
        .await
        .unwrap();

    assert_eq!(execution.cases.len(), 2);
    let first = &execution.cases[0];
    let second = &execution.cases[1];
    assert_eq!(first.case_id, hang_id);
    assert!(
        first.timed_out,
        "el caso colgado debió marcarse vencido: {first:?}"
    );
    assert!(!first.delivered, "{first:?}");
    assert_eq!(
        first.runs, 1,
        "no debió reintentar tras vencer timeout_secs: {first:?}"
    );
    assert!(
        first.ledger_entries >= 1 && first.tokens.weighted > 0,
        "el uso hasta el corte debió asentarse en el ledger: {first:?}"
    );

    assert_eq!(
        first.state, "paused",
        "el caso vencido debió quedar pausado: {first:?}"
    );
    assert!(
        first.run_ms < 15_000 && first.wall_ms < 20_000,
        "el corte debió venir de timeout_secs (2 s) y no del hang (60 s): {first:?}"
    );

    // Hito del flujo: el falso llegó a escribir grandchild_pid antes de ser cortado.
    let grandchild_raw: i32 = std::fs::read_to_string(&guard.record_file)
        .expect("el escenario hang debió dejar grandchild_pid antes del corte")
        .trim()
        .parse()
        .expect("grandchild_pid numérico");
    let grandchild_pid = Pid::from_raw(grandchild_raw).expect("pid válido");

    // Corrida cerrada en la base con `driver_outcome = 'cancelled'`, sandbox liberado, sin
    // corridas adicionales durante el caso siguiente, e issue pausado (M1/M2).
    let mut conn = app.acquire().await.unwrap();
    let hang_issue: uuid::Uuid = first.issue_id.parse().unwrap();
    type HostHangRunRow = (
        String,
        Option<String>,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<i32>,
        bool,
    );
    let hang_runs: Vec<HostHangRunRow> = sqlx::query_as(
        "SELECT state::text, outcome::text, driver_outcome::text, ended_at, sandbox_pgid, \
                sandbox_released_at IS NOT NULL \
         FROM runs WHERE issue_id = $1",
    )
    .bind(hang_issue)
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        hang_runs.len(),
        1,
        "el issue vencido no debió recibir corridas adicionales al correr el caso siguiente"
    );
    let (run_state, run_outcome, driver_outcome, ended_at, pgid, sandbox_released) = &hang_runs[0];
    let (issue_state, pause_reason): (String, Option<String>) =
        sqlx::query_as("SELECT state::text, pause_reason::text FROM issues WHERE id = $1")
            .bind(hang_issue)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    drop(conn);

    assert_eq!(issue_state, "paused");
    assert_eq!(pause_reason.as_deref(), Some("no_progress"));
    assert_eq!(run_state, "failed");
    assert_eq!(run_outcome.as_deref(), Some("infra_failure"));
    assert_eq!(
        driver_outcome.as_deref(),
        Some("cancelled"),
        "la corrida debió cortarse por cancelación del plazo"
    );
    assert!(
        ended_at.is_some(),
        "la corrida colgada debió quedar cerrada en runs"
    );
    let pgid = pgid.expect("la corrida en host debió registrar sandbox_pgid");
    guard.pgid = Some(pgid);
    assert!(*sandbox_released, "sandbox_released debió quedar en true");

    // Ni el proceso nieto ni su grupo de procesos siguen vivos.
    assert_eq!(
        test_kill_process(grandchild_pid),
        Err(rustix::io::Errno::SRCH),
        "el nieto (pid {grandchild_raw}) sigue vivo tras vencer timeout_secs"
    );
    let pgid_pid = Pid::from_raw(pgid).expect("pgid válido");
    assert_eq!(
        test_kill_process_group(pgid_pid),
        Err(rustix::io::Errno::SRCH),
        "el grupo (pgid {pgid}) sigue vivo tras vencer timeout_secs"
    );

    // El reporte refleja el caso como vencido.
    let missing = LoadedBaseline::load(&scratch.path().join("no-existe.toml")).unwrap();
    let built = report::build(
        &profile,
        &set,
        &prices,
        &missing,
        &execution,
        &root,
        chrono::Utc::now(),
    );
    assert!(built.cases[0].timed_out);
    assert!(!built.cases[1].timed_out);

    // El caso siguiente del set corrió normalmente y entregó.
    assert!(!second.timed_out, "{second:?}");
    assert!(
        second.delivered,
        "el caso siguiente debió entregarse: {second:?}"
    );
    assert_eq!(second.state, "done");
    assert_eq!(second.runs, 1);
}

struct DockerOwnerGuard {
    owner: String,
}

impl Drop for DockerOwnerGuard {
    fn drop(&mut self) {
        let out = Command::new("docker")
            .args([
                "ps",
                "-aq",
                "--filter",
                &format!("label=ak.owner={}", self.owner),
            ])
            .output();
        if let Ok(out) = out {
            for id in String::from_utf8_lossy(&out.stdout).lines() {
                let id = id.trim();
                if !id.is_empty() {
                    let _ = Command::new("docker").args(["rm", "-f", id]).output();
                }
            }
        }
    }
}

/// Vencimiento en modo Docker (T-27, RH-14): el caso `hang` corta al vencer `timeout_secs`,
/// no deja ningún contenedor `ak-run-*` (ni propios de esa corrida) vivo, cierra la corrida en la
/// base y permite que el caso siguiente corra normalmente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y la imagen de test (just test-sandbox)"]
async fn docker_case_timeout_removes_container_closes_run_and_continues_set(pool: PgPool) {
    let root = repo_root();
    let mut profile = Profile::load(&root, "fake-docker").unwrap();
    profile.repeat = 1;
    let set_dir = tempfile::tempdir().unwrap();
    let set = build_hang_then_ok_set(set_dir.path(), 4, profile.seed);
    let hang_id = set
        .cases
        .iter()
        .find(|c| c.fake.as_ref().is_some_and(|f| f.scenario == "hang"))
        .unwrap()
        .id
        .clone();
    let prices = FrozenPrices::load(&root.join(FROZEN_PRICES)).unwrap();
    let scratch = tempfile::Builder::new()
        .prefix(&format!("ak-evals-t27-{}-", unique_suffix()))
        .tempdir()
        .unwrap();
    let host = ak_evals::orphans::current_host();
    let workspaces = scratch.path().join("workspaces");
    std::fs::create_dir_all(&workspaces).unwrap();
    let workspaces_canon = std::fs::canonicalize(&workspaces).unwrap_or(workspaces);
    let owner = format!("{host}:{}", workspaces_canon.display());
    let _guard = DockerOwnerGuard {
        owner: owner.clone(),
    };

    let mut env = harness_env(scratch.path());
    env.sandbox_test_image = Some(
        std::env::var("AK_SANDBOX_TEST_IMAGE").expect("AK_SANDBOX_TEST_IMAGE (just test-sandbox)"),
    );
    let app = app_pool(&pool).await;
    let execution = ak_evals::execute(&app, &profile, &set, &env, &prices)
        .await
        .unwrap();

    assert_eq!(execution.cases.len(), 2);
    let first = &execution.cases[0];
    let second = &execution.cases[1];
    assert_eq!(first.case_id, hang_id);
    assert!(first.timed_out, "{first:?}");
    assert!(!first.delivered, "{first:?}");
    assert_eq!(first.runs, 1, "{first:?}");
    assert!(
        first.ledger_entries >= 1 && first.tokens.weighted > 0,
        "el uso hasta el corte debió asentarse en el ledger: {first:?}"
    );

    assert_eq!(first.state, "paused", "{first:?}");
    assert!(
        first.run_ms < 20_000 && first.wall_ms < 30_000,
        "el corte en Docker debió venir de timeout_secs (4 s) y no del hang (60 s): {first:?}"
    );

    // Corrida cerrada en la base con `driver_outcome = 'cancelled'`, contenedor eliminado, sin
    // corridas adicionales durante el caso siguiente, e issue pausado (M1/M2).
    let mut conn = app.acquire().await.unwrap();
    let hang_issue: uuid::Uuid = first.issue_id.parse().unwrap();
    type DockerHangRunRow = (
        uuid::Uuid,
        String,
        Option<String>,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
        bool,
    );
    let hang_runs: Vec<DockerHangRunRow> = sqlx::query_as(
        "SELECT id, state::text, outcome::text, driver_outcome::text, ended_at, sandbox_container, \
                sandbox_released_at IS NOT NULL \
         FROM runs WHERE issue_id = $1",
    )
    .bind(hang_issue)
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        hang_runs.len(),
        1,
        "el issue vencido en Docker no debió recibir corridas adicionales"
    );
    let (run_id, run_state, run_outcome, driver_outcome, ended_at, container, sandbox_released) =
        &hang_runs[0];
    let (issue_state, pause_reason): (String, Option<String>) =
        sqlx::query_as("SELECT state::text, pause_reason::text FROM issues WHERE id = $1")
            .bind(hang_issue)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    let ok_issue: uuid::Uuid = second.issue_id.parse().unwrap();
    let ok_run_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM runs WHERE issue_id = $1")
        .bind(ok_issue)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    assert_eq!(issue_state, "paused");
    assert_eq!(pause_reason.as_deref(), Some("no_progress"));
    assert_eq!(run_state, "failed");
    assert_eq!(run_outcome.as_deref(), Some("infra_failure"));
    assert_eq!(driver_outcome.as_deref(), Some("cancelled"));
    assert!(
        ended_at.is_some(),
        "la corrida colgada debió quedar cerrada en runs"
    );
    let container = container
        .as_deref()
        .expect("la corrida en docker debió registrar sandbox_container");
    assert!(
        container.starts_with("ak-run-"),
        "contenedor inesperado: {container}"
    );
    assert!(*sandbox_released, "sandbox_released debió quedar en true");

    // C6: el caso normal (`eval_write`) en Docker no debe dejar `.record` dentro del workdir.
    assert!(
        !scratch
            .path()
            .join("workspaces")
            .join(ok_run_id.to_string())
            .join(".record")
            .exists(),
        "eval_write en Docker no debe crear /workspace/.record (C6)"
    );

    // Hito del flujo: el falso dentro del contenedor llegó a dejar `/workspace/.record/grandchild_pid`.
    let run_workdir = scratch.path().join("workspaces").join(run_id.to_string());
    let milestone = run_workdir.join(".record/grandchild_pid");
    let entries: Vec<_> = std::fs::read_dir(&run_workdir)
        .map(|it| it.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    let rec_entries: Vec<_> = std::fs::read_dir(run_workdir.join(".record"))
        .map(|it| it.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(
        milestone.is_file(),
        "el falso en docker no llegó a escribir su hito {} (workdir={entries:?}, record={rec_entries:?})",
        milestone.display()
    );

    // El contenedor `ak-run-*` y cualquier contenedor etiquetado con esa corrida ya no existen.
    let inspect = Command::new("docker")
        .args(["inspect", container])
        .output()
        .expect("docker inspect");
    assert!(
        !inspect.status.success(),
        "el contenedor {container} sigue existiendo tras el corte"
    );
    let by_run = Command::new("docker")
        .args([
            "ps",
            "-aq",
            "--filter",
            &format!("label=ak.run_id={run_id}"),
        ])
        .output()
        .expect("docker ps");
    assert!(
        String::from_utf8_lossy(&by_run.stdout).trim().is_empty(),
        "quedaron contenedores con label ak.run_id={run_id}: {}",
        String::from_utf8_lossy(&by_run.stdout)
    );

    // El caso siguiente del set corrió normalmente y entregó.
    assert!(!second.timed_out, "{second:?}");
    assert!(second.delivered, "{second:?}");
    assert_eq!(second.state, "done");
    assert_eq!(second.runs, 1);
}
