//! Directorio de la corrida como clon del espejo (T-08, ADR-0074 §3) en modo host:
//! `claude` FALSO, repos de origen locales armados desde Rust y Postgres real.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::{Clock, JobOutcome, ManualClock, RoleCachePolicy, TtlPolicy};
use ak_store::issues::BlockReason;
use ak_store::{PgPool, issues};
use ak_worker::RunPaths;
use ak_worker::repo::issue_branch_name;
use chrono::{DateTime, Utc};
use common::{ROLE, app_pool, issue, setup, worker, write_role};
use uuid::Uuid;

fn git_ok_bytes(dir: &Path, args: &[&str], stdin_bytes: Option<&[u8]>) -> Vec<u8> {
    use std::io::Write;

    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "user.name=ak-test",
            "-c",
            "user.email=ak-test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = if let Some(input) = stdin_bytes {
        let mut child = cmd.stdin(Stdio::piped()).spawn().expect("ejecutar git");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input)
            .expect("escribir stdin de git");
        child.wait_with_output().expect("esperar git")
    } else {
        cmd.stdin(Stdio::null()).output().expect("ejecutar git")
    };
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    String::from_utf8_lossy(&git_ok_bytes(dir, args, None))
        .trim()
        .to_owned()
}

fn init_origin_repo(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "repo inicial\n").unwrap();
    git_ok(dir, &["add", "README.md"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn registry_for(name: &str, origin: &Path, default_branch: &str) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"{default_branch}\"\n",
        origin.display()
    );
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(
    pool: &PgPool,
    title: &str,
    verify_cmd: Option<&str>,
    max_attempts: u32,
    repo: Option<&str>,
) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea sobre repositorio".into(),
        verify_cmd: verify_cmd.map(str::to_owned),
        max_attempts,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: repo.map(str::to_owned),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue = issues::request(&mut tx, &request).await.unwrap();
    tx.commit().await.unwrap();
    issue.id
}

/// Test 5: issue con `subject.repo` registrado → el agente corre dentro del clon en
/// `ak/issue-<id>`, sin remotos, junto al contenido del repo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn registered_repo_clones_into_run_workdir_and_agent_runs_inside_it(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "agent_output.txt")
        .with("FAKE_EVAL_TEXT", "escrito por el agente\n");
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    let id = new_issue_with_repo(&pool, "Editar repo", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let paths = RunPaths::new(s.workspaces.path(), report.run_id);
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("README.md")).unwrap(),
        "repo inicial\n"
    );
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("agent_output.txt")).unwrap(),
        "escrito por el agente\n"
    );
    assert_eq!(
        git_ok(&paths.workdir, &["symbolic-ref", "HEAD"]),
        format!("refs/heads/{}", issue_branch_name(id))
    );
    assert_eq!(git_ok(&paths.workdir, &["rev-parse", "HEAD"]), main_sha);
    assert_eq!(git_ok(&paths.workdir, &["remote"]), "");
}

/// Test 6: rol con `[[verifiers]] kind = "diff"` y base simbólica `main`: `runs.base_pins` trae
/// el commit de `main` del origen y el veredicto no es `diff_unavailable` ni `base_unpinned`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_verifier_pins_symbolic_default_branch_from_cloned_repo(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             max_files = 10\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "patch.txt")
        .with("FAKE_EVAL_TEXT", "cambio válido\n");
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    let id = new_issue_with_repo(&pool, "Con diff", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let base_pins: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT base_pins FROM runs WHERE id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let pins = base_pins.expect("runs.base_pins debe quedar grabado");
    assert_eq!(pins["diff"]["pinned"], main_sha, "base_pins: {pins}");

    let verdict: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verdict["passed"], true, "veredicto: {verdict}");
    let diff_check = verdict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], true, "{diff_check}");
    assert_ne!(diff_check["reason"], "diff_unavailable");
    assert_ne!(diff_check["reason"], "base_unpinned");
}

/// Test 7a: origen caído tras arrancar el worker → el agente no se lanza, el job vuelve con
/// `not_before` en el futuro, el breaker no cuenta y, al agotar los intentos, el issue queda
/// `blocked` con `repo_unavailable`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unavailable_origin_requeues_with_backoff_and_exhausts_into_repo_unavailable(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let down = tmp.path().join("origin-down");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(&pool, "Origen caído", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    // El origen desaparece después de que el worker arrancó.
    std::fs::rename(&origin, &down).unwrap();

    // `default_max_attempts` del scheduler en el worker es 3 → 4 corridas (intentos 0, 1, 2, 3).
    for attempt in 0..3 {
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs.len(), 1, "intento {attempt}: {tick:?}");
        let run = &tick.runs[0];
        let retry_after = match run.job_outcome {
            Some(JobOutcome::RepoUnavailable { retry_after }) => retry_after,
            other => panic!("esperaba RepoUnavailable en intento {attempt}, llegó {other:?}"),
        };
        assert!(retry_after >= Duration::from_secs(30), "{retry_after:?}");
        assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
        // El falso nunca se lanzó.
        assert!(
            std::fs::read_dir(s.record.path()).unwrap().next().is_none(),
            "el agente no debió lanzarse"
        );
        // Antes de vencer `not_before`, una vuelta nueva no corre nada.
        let idle = w.tick().await.unwrap();
        assert!(idle.runs.is_empty(), "respetó not_before: {idle:?}");

        clock.advance(retry_after + Duration::from_secs(1));
    }

    // Cuarta corrida: agota intentos y bloquea con `repo_unavailable`.
    let last = w.tick().await.unwrap();
    assert_eq!(last.runs.len(), 1, "{last:?}");
    assert!(matches!(
        last.runs[0].job_outcome,
        Some(JobOutcome::RepoUnavailable { .. })
    ));
    let blocked = issue(&pool, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (IssueState::Blocked, Some(BlockReason::RepoUnavailable))
    );
    assert!(std::fs::read_dir(s.record.path()).unwrap().next().is_none());
    let breaker_trips: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'breaker.tripped'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(breaker_trips, 0);
    let reason: String =
        sqlx::query_scalar("SELECT payload->>'reason' FROM events WHERE kind = 'job.failed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason, "repo_unavailable");
}

/// Test 7b: recuperación cuando el origen vuelve antes de agotar los intentos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unavailable_origin_recovers_when_origin_returns_before_exhaustion(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let down = tmp.path().join("origin-down");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(&pool, "Origen vuelve", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    std::fs::rename(&origin, &down).unwrap();
    let first = w.tick().await.unwrap();
    assert_eq!(first.runs.len(), 1);
    let retry_after = match first.runs[0].job_outcome {
        Some(JobOutcome::RepoUnavailable { retry_after }) => retry_after,
        other => panic!("esperaba RepoUnavailable, llegó {other:?}"),
    };
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    // El origen vuelve y vence el backoff.
    std::fs::rename(&down, &origin).unwrap();
    clock.advance(retry_after + Duration::from_secs(1));

    let second = w.tick().await.unwrap();
    assert_eq!(second.runs.len(), 1, "{second:?}");
    assert_eq!(second.runs[0].outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let paths = RunPaths::new(s.workspaces.path(), second.runs[0].run_id);
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("README.md")).unwrap(),
        "repo inicial\n"
    );
}

/// Test 8: `subject.repo` fuera del registro → directorio vacío como hoy y la corrida corre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unregistered_repo_runs_in_empty_workdir(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);

    let id = new_issue_with_repo(&pool, "Repo externo", None, 3, Some("acme/externo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let paths = RunPaths::new(s.workspaces.path(), reports[0].run_id);
    assert!(paths.workdir.is_dir());
    assert!(!paths.workdir.join(".git").exists());
}

/// Test 9: segundo wake que reanuda (`Resume`, modo host) no vuelve a clonar y conserva un
/// archivo sin commitear que dejó la primera corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn resuming_wake_reuses_workdir_without_recloning(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("max_turns", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.cache_by_role = BTreeMap::from([(
        ROLE.to_owned(),
        RoleCachePolicy {
            ttl_policy: TtlPolicy::FiveMinutes,
            batch_window: Duration::from_secs(60),
            batch_min: 1,
        },
    )]);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(
        &pool,
        "Reanudar con repo",
        Some("test -f uncommitted.txt"),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    let first_tick = w.tick().await.unwrap();
    assert_eq!(first_tick.runs.len(), 1);
    let first = &first_tick.runs[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
    let first_paths = RunPaths::new(s.workspaces.path(), first.run_id);
    assert!(first_paths.workdir.join(".git").is_dir());
    // Simulamos un archivo sin commitear dejado por la primera corrida.
    let dirty = first_paths.workdir.join("uncommitted.txt");
    std::fs::write(&dirty, "borrador vivo\n").unwrap();

    // Quitamos el origen para probar además que `Resume` ni sincroniza ni clona.
    let down = tmp.path().join("origin-gone");
    std::fs::rename(&origin, &down).unwrap();

    // Segundo wake 2 minutos después (dentro del TTL de 5 min): reanuda en el mismo workdir.
    clock.advance(Duration::from_secs(120));
    let second_tick = w.tick().await.unwrap();
    assert_eq!(second_tick.runs.len(), 1, "{second_tick:?}");
    let second = &second_tick.runs[0];
    let (wake_mode, workspace_run_id): (Option<String>, Option<Uuid>) =
        sqlx::query_as("SELECT wake_mode, workspace_run_id FROM runs WHERE id = $1")
            .bind(second.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("resume"));
    assert_eq!(workspace_run_id, Some(first.run_id.as_uuid()));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert_eq!(std::fs::read_to_string(&dirty).unwrap(), "borrador vivo\n");
}

/// T-18d-2 (punta a punta): rol con `[[verifiers]] kind = "diff"` con topes y `forbidden_paths`;
/// primera corrida con un cambio chico (`repo_save` guarda `ak/issue-<id>`); la principal avanza
/// en el origen con cambios grandes y una ruta prohibida; segunda corrida `Fresh` del mismo issue
/// (clon desde la rama guardada, `P = M2` nuevo): la verificación del diff pasa.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_verifier_passes_fresh_second_round_after_main_advances(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let m1 = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             forbidden_paths = [\"infra/prod/\"]\n\
             max_files = 2\n\
             max_changed_lines = 5\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    // Apagamos `Resume` para forzar un wake `Fresh` en la segunda corrida (clon desde la rama
    // guardada + punta nueva de `main`, igual que en Docker).
    s.config.resume_max_context_tokens = 0;
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    // Vuelta 1: el agente escribe `patch1.txt` (1 línea); `verify_cmd` exige `patch2.txt`
    // para que el issue vuelva a `queued` con la rama `ak/issue-<id>` ya guardada en el espejo.
    let mut cfg1 = s.config.clone();
    cfg1.agent_env = cfg1
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "patch1.txt")
        .with("FAKE_EVAL_TEXT", "vuelta uno\n");

    let id = new_issue_with_repo(
        &pool,
        "Vuelta 2 con avance de main",
        Some("test -f patch2.txt"),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w1 = worker(&pool, cfg1).await;
    let tick1 = w1.tick().await.unwrap();
    assert_eq!(tick1.runs.len(), 1, "{tick1:?}");
    let run1 = &tick1.runs[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    let saved1: Option<String> = sqlx::query_scalar("SELECT saved_commit FROM runs WHERE id = $1")
        .bind(run1.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        saved1.is_some(),
        "la vuelta 1 debe haber guardado la rama del issue en el espejo"
    );

    // La principal avanza en el origen con cambios grandes y una ruta prohibida.
    for i in 0..5 {
        std::fs::write(origin.join(format!("ajeno_{i}.txt")), "ajeno\n".repeat(40)).unwrap();
    }
    std::fs::create_dir_all(origin.join("infra/prod")).unwrap();
    std::fs::write(origin.join("infra/prod/main.tf"), "prod_nuevo\n").unwrap();
    git_ok(&origin, &["add", "."]);
    git_ok(&origin, &["commit", "-q", "-m", "M2 grande en main"]);
    let m2 = git_ok(&origin, &["rev-parse", "main"]);
    assert_ne!(m1, m2);

    // Vuelta 2 (`Fresh`): clona desde `ak/issue-<id>` y fija `P = M2`; el agente agrega
    // `patch2.txt` (1 línea). El diff cuenta solo `patch1.txt` + `patch2.txt` y pasa.
    let mut cfg2 = s.config.clone();
    cfg2.agent_env = cfg2
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "patch2.txt")
        .with("FAKE_EVAL_TEXT", "vuelta dos\n");

    let mut w2 = worker(&pool, cfg2).await;
    let tick2 = w2.tick().await.unwrap();
    assert_eq!(tick2.runs.len(), 1, "{tick2:?}");
    let run2 = &tick2.runs[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let (wake_mode, base_pins): (Option<String>, Option<serde_json::Value>) =
        sqlx::query_as("SELECT wake_mode, base_pins FROM runs WHERE id = $1")
            .bind(run2.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("fresh"));
    let pins2 = base_pins.expect("runs.base_pins en vuelta 2");
    assert_eq!(pins2["diff"]["pinned"], m2, "base_pins: {pins2}");

    let verdict2: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(run2.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verdict2["passed"], true, "veredicto vuelta 2: {verdict2}");
    let diff_check = verdict2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], true, "{diff_check}");
    assert_eq!(diff_check["evidence"]["base_sha"], m2, "{diff_check}");
    assert_eq!(
        diff_check["evidence"]["head_merge_base"], m1,
        "{diff_check}"
    );
    assert_eq!(diff_check["evidence"]["files"], 2, "{diff_check}");
    assert_eq!(diff_check["evidence"]["changed_lines"], 2, "{diff_check}");
}

/// T-18d-2 (ronda 2, punta a punta negativo): segunda corrida `Fresh` con la principal avanzada
/// donde el agente sí toca una ruta prohibida (`infra/prod/tocado.tf`): la verificación falla con
/// `forbidden_path` y la evidencia trae `head_merge_base` (= M1) distinto de `base_sha` (= M2).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_verifier_fails_fresh_second_round_when_agent_touches_forbidden_path(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let m1 = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             forbidden_paths = [\"infra/prod/\"]\n\
             max_files = 5\n\
             max_changed_lines = 20\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.resume_max_context_tokens = 0;
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    // Vuelta 1: el agente escribe `patch1.txt`; `verify_cmd` exige `infra/prod/tocado.tf` para
    // reencolar con la rama `ak/issue-<id>` guardada.
    let mut cfg1 = s.config.clone();
    cfg1.agent_env = cfg1
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "patch1.txt")
        .with("FAKE_EVAL_TEXT", "vuelta uno\n");

    let id = new_issue_with_repo(
        &pool,
        "Vuelta 2 negativa con ruta prohibida",
        Some("test -f infra/prod/tocado.tf"),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w1 = worker(&pool, cfg1).await;
    let tick1 = w1.tick().await.unwrap();
    assert_eq!(tick1.runs.len(), 1, "{tick1:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    // La principal avanza en el origen a M2.
    std::fs::write(origin.join("ajeno.txt"), "avance principal\n".repeat(30)).unwrap();
    git_ok(&origin, &["add", "."]);
    git_ok(&origin, &["commit", "-q", "-m", "M2 en main"]);
    let m2 = git_ok(&origin, &["rev-parse", "main"]);
    assert_ne!(m1, m2);

    // Vuelta 2 (`Fresh`): el agente toca una ruta prohibida (`infra/prod/tocado.tf`).
    let mut cfg2 = s.config.clone();
    cfg2.agent_env = cfg2
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "infra/prod/tocado.tf")
        .with("FAKE_EVAL_TEXT", "recurso = 1\n");

    let mut w2 = worker(&pool, cfg2).await;
    let tick2 = w2.tick().await.unwrap();
    assert_eq!(tick2.runs.len(), 1, "{tick2:?}");
    let run2 = &tick2.runs[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    let verdict2: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(run2.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verdict2["passed"], false, "veredicto vuelta 2: {verdict2}");
    let diff_check = verdict2["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], false, "{diff_check}");
    assert_eq!(diff_check["reason"], "forbidden_path", "{diff_check}");
    assert_eq!(diff_check["evidence"]["count"], 1, "{diff_check}");
    assert_eq!(diff_check["evidence"]["base_sha"], m2, "{diff_check}");
    assert_eq!(
        diff_check["evidence"]["head_merge_base"], m1,
        "{diff_check}"
    );
    assert_ne!(
        diff_check["evidence"]["head_merge_base"], diff_check["evidence"]["base_sha"],
        "{diff_check}"
    );
}

/// T-18e (test 1 sin `publish_credential`): corrida de un repo gestionado con `diff` de raíz,
/// tanto con foto nueva (archivo escrito por el agente) como sin cambios locales (`success`),
/// sin `publish_credential`: ambas pasan y `evidence.worktree_tree` coincide con
/// `<saved_commit>^{tree}` en el espejo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_worktree_tree_matches_saved_commit_with_and_without_local_changes(pool: PgPool) {
    let role_toml = format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[verifiers]]\n\
         name = \"diff\"\n\
         kind = \"diff\"\n\
         base = \"main\"\n\
         max_files = 10\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    );

    // (a) Con cambios locales (foto nueva en el espejo).
    {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        let repos_dir = tmp.path().join("mirrors");
        init_origin_repo(&origin);

        let mut s = setup("eval_write", None);
        write_role(&s.roles, &role_toml);
        s.config.repos = registry_for("acme/demo", &origin, "main");
        s.config.repos_dir = Some(repos_dir.clone());
        s.config.agent_env = s
            .config
            .agent_env
            .clone()
            .with("FAKE_EVAL_PATH", "cambio.txt")
            .with("FAKE_EVAL_TEXT", "foto nueva\n");
        s.config
            .allowed_env
            .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

        let id = new_issue_with_repo(&pool, "T-18e con foto", None, 3, Some("acme/demo")).await;
        let mut w = worker(&pool, s.config.clone()).await;
        let reports = w.run_until_idle().await.unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        let report = &reports[0];
        assert_eq!(issue(&pool, id).await.state, IssueState::Done);
        let saved = report.saved_commit.as_deref().expect("saved_commit");
        let mirror = repos_dir.join("acme/demo.git");
        let expected_tree = git_ok(&mirror, &["rev-parse", &format!("{saved}^{{tree}}")]);

        let verdict: serde_json::Value =
            sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(verdict["passed"], true, "{verdict}");
        let diff_check = verdict["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "diff")
            .expect("check diff");
        assert_eq!(
            diff_check["evidence"]["worktree_tree"], expected_tree,
            "{diff_check}"
        );
    }

    // (b) Sin cambios locales (sin commit de foto nuevo; `saved_commit` es `HEAD`).
    {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        let repos_dir = tmp.path().join("mirrors");
        init_origin_repo(&origin);

        let mut s = setup("success", None);
        write_role(&s.roles, &role_toml);
        s.config.repos = registry_for("acme/demo", &origin, "main");
        s.config.repos_dir = Some(repos_dir.clone());

        let id = new_issue_with_repo(&pool, "T-18e sin cambios", None, 3, Some("acme/demo")).await;
        let mut w = worker(&pool, s.config.clone()).await;
        let reports = w.run_until_idle().await.unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        let report = &reports[0];
        assert_eq!(issue(&pool, id).await.state, IssueState::Done);
        let saved = report.saved_commit.as_deref().expect("saved_commit");
        let mirror = repos_dir.join("acme/demo.git");
        let expected_tree = git_ok(&mirror, &["rev-parse", &format!("{saved}^{{tree}}")]);

        let verdict: serde_json::Value =
            sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(verdict["passed"], true, "{verdict}");
        let diff_check = verdict["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "diff")
            .expect("check diff");
        assert_eq!(
            diff_check["evidence"]["worktree_tree"], expected_tree,
            "{diff_check}"
        );
        assert_eq!(diff_check["evidence"]["files"], 0, "{diff_check}");
    }
}

/// T-18e (test 3 en el host): `resolve_saved_commit_tree` devuelve `Some(tree)` cuando
/// `refs/heads/ak/issue-<id>` apunta a `saved_commit` y `None` (que el worker convierte en
/// `ExpectedWorktreeTree::Missing` → `snapshot_mismatch`) cuando la rama del espejo se movió.
#[test]
fn resolve_saved_commit_tree_fails_closed_when_mirror_branch_moved() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workdir = tmp.path().join("workdir");
    init_origin_repo(&origin);

    let registry = registry_for("acme/demo", &origin, "main");
    let entry = registry.get("acme/demo").unwrap();
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let run_id = ak_domain::RunId::from_uuid(Uuid::now_v7());

    ak_worker::repo::prepare_run_workspace(
        &repos_dir,
        entry,
        issue_id,
        &workdir,
        false,
        Duration::from_secs(30),
    )
    .unwrap();
    std::fs::write(workdir.join("nota.txt"), "cambio\n").unwrap();

    let saved = ak_worker::repo_save::save_run_branch(&ak_worker::repo_save::SaveRequest {
        repos_dir: &repos_dir,
        entry,
        issue_id,
        run_id,
        workdir: &workdir,
        now: Utc::now(),
        timeout: Duration::from_secs(30),
        max_snapshot_bytes: ak_worker::repo_save::MAX_SNAPSHOT_BYTES,
    })
    .unwrap();

    let mirror = repos_dir.join("acme/demo.git");
    let expected_tree = git_ok(
        &mirror,
        &["rev-parse", &format!("{}^{{tree}}", saved.commit)],
    );

    let resolved = ak_worker::repo::resolve_saved_commit_tree(
        &repos_dir,
        entry,
        issue_id,
        &saved.commit,
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    assert_eq!(resolved.as_deref(), Some(expected_tree.as_str()));

    // Movemos `refs/heads/ak/issue-<id>` en el espejo a otro commit (p. ej. `main`): ahora la
    // resolución debe fallar cerrado devolviendo `None`.
    let main_sha = git_ok(&mirror, &["rev-parse", "refs/heads/main"]);
    assert_ne!(main_sha, saved.commit);
    let branch_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    git_ok(&mirror, &["update-ref", &branch_ref, &main_sha]);

    let moved = ak_worker::repo::resolve_saved_commit_tree(
        &repos_dir,
        entry,
        issue_id,
        &saved.commit,
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    assert_eq!(moved, None, "rama movida debe devolver None");
}

/// T-18e (test 5a directo `DiffCheck` vs `repo_save`, L-1024): con `.home/` commiteado en `HEAD`
/// en la raíz, `DiffCheck` y `save_run_branch` producen exactamente el mismo identificador de árbol.
#[tokio::test]
async fn committed_root_home_tree_matches_repo_save_and_diff_worktree_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workdir = tmp.path().join("workdir");
    init_origin_repo(&origin);

    let registry = registry_for("acme/demo", &origin, "main");
    let entry = registry.get("acme/demo").unwrap();
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let run_id = ak_domain::RunId::from_uuid(Uuid::now_v7());

    ak_worker::repo::prepare_run_workspace(
        &repos_dir,
        entry,
        issue_id,
        &workdir,
        false,
        Duration::from_secs(30),
    )
    .unwrap();

    let spec = ak_verifiers::VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: Some(10),
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: None,
        timeout_secs: None,
    };
    let deps = ak_verifiers::SuiteDeps {
        default_timeout: Duration::from_secs(30),
        checks: std::sync::Arc::new(
            ak_verifiers::GithubApi::new("http://127.0.0.1:9", None).unwrap(),
        ),
        gitlab_checks: std::sync::Arc::new(
            ak_verifiers::GitlabApi::new("http://127.0.0.1:9", None).unwrap(),
        ),
        ci_poll_interval: Duration::from_millis(50),
        slo: None,
        credentials: None,
        deploys: None,
        canary_locks: None,
    };
    let exec = ak_verifiers::SandboxExec::new(
        std::sync::Arc::new(ak_drivers::HostLauncher),
        run_id,
        workdir.clone(),
        Vec::new(),
        ak_drivers::SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        ak_drivers::SandboxEnv::new(),
    );
    let pins = ak_verifiers::Suite::from_specs(std::slice::from_ref(&spec), &deps)
        .pin_bases(&exec, &workdir)
        .await;

    // El agente commitea `.home/session.json` junto con un archivo normal.
    std::fs::create_dir_all(workdir.join(".home")).unwrap();
    std::fs::write(workdir.join(".home/session.json"), "{\"session\":1}\n").unwrap();
    std::fs::write(workdir.join("src.txt"), "codigo\n").unwrap();
    git_ok(&workdir, &["add", "-A"]);
    git_ok(&workdir, &["commit", "-q", "-m", "commit con .home"]);

    let saved = ak_worker::repo_save::save_run_branch(&ak_worker::repo_save::SaveRequest {
        repos_dir: &repos_dir,
        entry,
        issue_id,
        run_id,
        workdir: &workdir,
        now: Utc::now(),
        timeout: Duration::from_secs(30),
        max_snapshot_bytes: ak_worker::repo_save::MAX_SNAPSHOT_BYTES,
    })
    .unwrap();
    let expected_tree = ak_worker::repo::resolve_saved_commit_tree(
        &repos_dir,
        entry,
        issue_id,
        &saved.commit,
        Duration::from_secs(30),
        None,
    )
    .unwrap()
    .expect("árbol guardado");

    let no_ref: Option<String> = None;
    let ctx = ak_verifiers::VerifyContext {
        sandbox: &exec,
        head_ref: &no_ref,
        base_pins: &pins,
    };
    let verdict = ak_verifiers::Suite::from_specs(std::slice::from_ref(&spec), &deps)
        .with_expected_worktree_tree(ak_verifiers::ExpectedWorktreeTree::Tree(
            expected_tree.clone(),
        ))
        .run_local(&ak_drivers::RunOutcome::Completed, &ctx)
        .await;
    assert!(
        verdict.passed,
        "DiffCheck y repo_save deben producir el mismo árbol sin `.home/`: {verdict:?}"
    );
    assert_eq!(verdict.checks[0].evidence["worktree_tree"], expected_tree);
}

/// T-18e (test 6): nombres que difieren en mayúsculas/minúsculas y un nombre con Unicode
/// descompuesto (`cafe\u{0301}.txt`) producen exactamente el mismo `write-tree` en `DiffCheck`
/// y en `build_working_tree` de `repo_save`.
#[tokio::test]
async fn case_and_decomposed_unicode_names_produce_same_tree_in_diff_and_repo_save() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workdir = tmp.path().join("workdir");
    init_origin_repo(&origin);

    let registry = registry_for("acme/demo", &origin, "main");
    let entry = registry.get("acme/demo").unwrap();
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let run_id = ak_domain::RunId::from_uuid(Uuid::now_v7());

    ak_worker::repo::prepare_run_workspace(
        &repos_dir,
        entry,
        issue_id,
        &workdir,
        false,
        Duration::from_secs(30),
    )
    .unwrap();

    let spec = ak_verifiers::VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: Some(10),
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: None,
        timeout_secs: None,
    };
    let deps = ak_verifiers::SuiteDeps {
        default_timeout: Duration::from_secs(30),
        checks: std::sync::Arc::new(
            ak_verifiers::GithubApi::new("http://127.0.0.1:9", None).unwrap(),
        ),
        gitlab_checks: std::sync::Arc::new(
            ak_verifiers::GitlabApi::new("http://127.0.0.1:9", None).unwrap(),
        ),
        ci_poll_interval: Duration::from_millis(50),
        slo: None,
        credentials: None,
        deploys: None,
        canary_locks: None,
    };
    let exec = ak_verifiers::SandboxExec::new(
        std::sync::Arc::new(ak_drivers::HostLauncher),
        run_id,
        workdir.clone(),
        Vec::new(),
        ak_drivers::SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        ak_drivers::SandboxEnv::new(),
    );
    let pins = ak_verifiers::Suite::from_specs(std::slice::from_ref(&spec), &deps)
        .pin_bases(&exec, &workdir)
        .await;

    // 1. Nombre con Unicode descompuesto (NFD: `e` + U+0301).
    let nfd_name = "cafe\u{0301}.txt";
    std::fs::write(workdir.join(nfd_name), "unicode descompuesto\n").unwrap();

    // 2. Dos nombres que difieren solo en mayúsculas: si el sistema de archivos distingue
    //    mayúsculas/minúsculas (Linux), los creamos ambos en disco; si es insensible (macOS
    //    APFS), los insertamos ambos en `HEAD` mediante `mktree`/`commit-tree` para probar que
    //    `core.ignorecase=false` los preserva por igual en `DiffCheck` y `build_working_tree`.
    let probe_dir = tmp.path().join("case-probe");
    std::fs::create_dir_all(&probe_dir).unwrap();
    std::fs::write(probe_dir.join("CaseProbe.txt"), "upper\n").unwrap();
    let fs_case_sensitive = !probe_dir.join("caseprobe.txt").exists();
    if fs_case_sensitive {
        std::fs::write(workdir.join("Case.txt"), "UPPER\n").unwrap();
        std::fs::write(workdir.join("case.txt"), "lower\n").unwrap();
    } else {
        let base_head = git_ok(&workdir, &["rev-parse", "HEAD"]);
        let readme_blob = git_ok(&workdir, &["rev-parse", "HEAD:README.md"]);
        // Creamos dos blobs distintos con `hash-object` desde archivos temporales.
        let tmp_u = tmp.path().join("u.txt");
        let tmp_l = tmp.path().join("l.txt");
        std::fs::write(&tmp_u, "UPPER\n").unwrap();
        std::fs::write(&tmp_l, "lower\n").unwrap();
        let blob_u = git_ok(&workdir, &["hash-object", "-w", tmp_u.to_str().unwrap()]);
        let blob_l = git_ok(&workdir, &["hash-object", "-w", tmp_l.to_str().unwrap()]);
        let tree_input = format!(
            "100644 blob {blob_u}\tCase.txt\n\
             100644 blob {readme_blob}\tREADME.md\n\
             100644 blob {blob_l}\tcase.txt\n"
        );
        let tree_sha = String::from_utf8_lossy(&git_ok_bytes(
            &workdir,
            &["mktree"],
            Some(tree_input.as_bytes()),
        ))
        .trim()
        .to_owned();
        let commit_sha = git_ok(
            &workdir,
            &["commit-tree", &tree_sha, "-p", &base_head, "-m", "case"],
        );
        git_ok(&workdir, &["update-ref", "HEAD", &commit_sha]);
        std::fs::write(workdir.join("Case.txt"), "UPPER\n").unwrap();
    }

    let saved = ak_worker::repo_save::save_run_branch(&ak_worker::repo_save::SaveRequest {
        repos_dir: &repos_dir,
        entry,
        issue_id,
        run_id,
        workdir: &workdir,
        now: Utc::now(),
        timeout: Duration::from_secs(30),
        max_snapshot_bytes: ak_worker::repo_save::MAX_SNAPSHOT_BYTES,
    })
    .unwrap();
    let expected_tree = ak_worker::repo::resolve_saved_commit_tree(
        &repos_dir,
        entry,
        issue_id,
        &saved.commit,
        Duration::from_secs(30),
        None,
    )
    .unwrap()
    .expect("árbol guardado");

    // Comprobamos en el espejo los bytes exactos del árbol guardado con `ls-tree -z`:
    // conserva la forma descompuesta (`cafe\u{0301}.txt`, no NFC) y ambas entradas por mayúsculas.
    let mirror = repos_dir.join("acme/demo.git");
    let raw_ls_tree = git_ok_bytes(&mirror, &["ls-tree", "-z", &expected_tree], None);
    let tree_names: Vec<&[u8]> = raw_ls_tree
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let tab = entry
                .iter()
                .position(|&b| b == b'\t')
                .expect("entrada ls-tree con tabulador");
            &entry[tab + 1..]
        })
        .collect();
    assert!(
        tree_names.contains(&nfd_name.as_bytes()),
        "el árbol guardado debe conservar el nombre NFD en bytes: {tree_names:?}"
    );
    assert!(
        !tree_names.contains(&"caf\u{00e9}.txt".as_bytes()),
        "el árbol guardado no debe precomponer el nombre a NFC: {tree_names:?}"
    );
    assert!(
        tree_names.contains(&b"Case.txt".as_slice())
            && tree_names.contains(&b"case.txt".as_slice()),
        "el árbol guardado debe conservar ambas entradas Case.txt y case.txt: {tree_names:?}"
    );

    let no_ref: Option<String> = None;
    let ctx = ak_verifiers::VerifyContext {
        sandbox: &exec,
        head_ref: &no_ref,
        base_pins: &pins,
    };
    let verdict = ak_verifiers::Suite::from_specs(std::slice::from_ref(&spec), &deps)
        .with_expected_worktree_tree(ak_verifiers::ExpectedWorktreeTree::Tree(
            expected_tree.clone(),
        ))
        .run_local(&ak_drivers::RunOutcome::Completed, &ctx)
        .await;
    assert!(
        verdict.passed,
        "DiffCheck y build_working_tree deben producir el mismo write-tree (fs_case_sensitive={fs_case_sensitive}): {verdict:?}"
    );
    assert_eq!(verdict.checks[0].evidence["worktree_tree"], expected_tree);
}
