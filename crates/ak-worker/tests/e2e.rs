//! Esqueleto vertical de punta a punta (ADR-0018): `akctl` crea el issue, el worker lo toma,
//! corre el driver con el `claude` FALSO, asienta, cierra y verifica. Postgres real
//! (`#[sqlx::test]`); el worker y `akctl` entran como el usuario de la aplicación.
//! Ningún test invoca un modelo real.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ak_cli::{IssueRequest, create_issue, status};
use ak_domain::{IssueId, IssueState, TenantId};
use ak_drivers::SandboxEnv;
use ak_ledger::LedgerRepository;
use ak_scheduler::{JobOutcome, Metrics};
use ak_store::{PgPool, issues};
use ak_worker::{Verdict, Worker, WorkerConfig};
use tempfile::TempDir;

const ROLE: &str = "dev";

fn drivers_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../drivers/tests/fixtures")
}

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 5).await.unwrap()
}

/// Directorio de roles de prueba (los reales viven en `roles/`, bajo CODEOWNERS).
fn roles_dir(run_timeout_secs: Option<u64>) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let timeout = run_timeout_secs
        .map(|s| format!("run_timeout_secs = {s}\n"))
        .unwrap_or_default();
    let role = format!(
        "# Rol FIXTURE de los tests del worker.\n\
         name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         {timeout}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    );
    std::fs::write(dir.path().join("dev.toml"), role).unwrap();
    // Un `.example` no se carga nunca.
    std::fs::write(dir.path().join("otro.toml.example"), "no = \"es un rol\"\n").unwrap();
    dir
}

struct Setup {
    config: WorkerConfig,
    _roles: TempDir,
    workspaces: TempDir,
    record: TempDir,
}

fn setup(scenario: &str, run_timeout_secs: Option<u64>) -> Setup {
    let roles = roles_dir(run_timeout_secs);
    let workspaces = tempfile::tempdir().unwrap();
    let record = tempfile::tempdir().unwrap();
    let agent_env = SandboxEnv::new()
        .with("PATH", std::env::var("PATH").unwrap_or_default())
        .with("FAKE_CLAUDE_SCENARIO", scenario)
        .with("FAKE_CLAUDE_RECORD", record.path().to_str().unwrap());
    let config = WorkerConfig {
        worker_id: "worker-e2e".into(),
        tenant: TenantId::INTERNAL,
        claude_bin: drivers_fixtures().join("fake-claude"),
        roles_dir: roles.path().to_path_buf(),
        workspaces_dir: workspaces.path().to_path_buf(),
        prices_file: drivers_fixtures().join("prices.toml"),
        price_version: "fixture-prices".into(),
        max_runs_per_day: 50,
        default_run_timeout: Duration::from_secs(30),
        verify_timeout: Duration::from_secs(10),
        lease_ttl: Duration::from_secs(30),
        lease_grace: Duration::from_secs(1),
        poll_interval: Duration::from_millis(100),
        agent_env,
        allowed_env: vec!["FAKE_CLAUDE_SCENARIO".into(), "FAKE_CLAUDE_RECORD".into()],
    };
    Setup {
        config,
        _roles: roles,
        workspaces,
        record,
    }
}

async fn worker(pool: &PgPool, config: WorkerConfig) -> Worker {
    Worker::new(config, app_pool(pool).await, Metrics::new().unwrap())
        .await
        .unwrap()
}

async fn new_issue(
    pool: &PgPool,
    title: &str,
    verify_cmd: Option<&str>,
    max_attempts: u32,
) -> IssueId {
    let request = IssueRequest {
        role: ROLE.into(),
        title: title.into(),
        body: "Actualizar el título del README".into(),
        verify_cmd: verify_cmd.map(str::to_owned),
        max_attempts,
        priority: 0,
    };
    create_issue(&app_pool(pool).await, TenantId::INTERNAL, &request)
        .await
        .unwrap()
        .id
}

async fn issue(pool: &PgPool, id: IssueId) -> issues::IssueRecord {
    let mut conn = pool.acquire().await.unwrap();
    issues::get(&mut conn, id).await.unwrap().unwrap()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn happy_path_create_run_verify_close(pool: PgPool) {
    let s = setup("success", None);
    let first = new_issue(&pool, "Título del README", None, 3).await;
    let second = new_issue(&pool, "Otro título", Some("test -d ."), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    for id in [first, second] {
        let issue = issue(&pool, id).await;
        assert_eq!(issue.state, IssueState::Done);
        assert_eq!(issue.attempts, 0);
    }
    let ledger = LedgerRepository::new(pool.clone());
    for report in &reports {
        assert_eq!(report.outcome, "completed");
        assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
        assert_eq!(report.verdict, Some(Verdict::Passed));
        let run: (String, Option<String>) =
            sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(run, ("finished".into(), Some("completed".into())));
        // La suma de los asientos del modelo principal cuadra con `result.usage` del stream.
        let entries = ledger.entries_for_run(report.run_id).await.unwrap();
        assert!(!entries.is_empty());
        assert_eq!(entries.len(), report.ledger_entries);
        let main: Vec<_> = entries
            .iter()
            .filter(|e| e.model == "claude-sonnet-5-5")
            .collect();
        let sum = |f: fn(&ak_ledger::LedgerEntry) -> u64| main.iter().map(|e| f(e)).sum::<u64>();
        assert_eq!(sum(|e| e.usage.input_tokens), 58);
        assert_eq!(sum(|e| e.usage.cache_write_tokens), 9_300);
        assert_eq!(sum(|e| e.usage.cache_read_tokens), 18_300);
        assert_eq!(sum(|e| e.usage.output_tokens), 285);
        assert!(entries.iter().all(|e| e.price_version == "fixture-prices"));
        // Directorio propio de la corrida, creado vacío (el falso no escribe nada).
        let workdir = s.workspaces.path().join(report.run_id.to_string());
        assert_eq!(std::fs::read_dir(&workdir).unwrap().count(), 0);
    }
    // Invariante 4: el L0 del rol es idéntico byte a byte entre corridas.
    let l0 = |run: &ak_worker::RunReport| {
        std::fs::read(
            s.workspaces
                .path()
                .join(".ak")
                .join(run.run_id.to_string())
                .join("l0_l1.txt"),
        )
        .unwrap()
    };
    assert_eq!(l0(&reports[0]), l0(&reports[1]));
    // La tarea viaja por stdin y el agente corre en el directorio de la corrida.
    let stdin = std::fs::read_to_string(s.record.path().join("stdin")).unwrap();
    assert!(stdin.contains("Actualizar el título del README"), "{stdin}");
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);

    let report = status(&app_pool(&pool).await).await.unwrap();
    assert_eq!(report.issues_by_state.len(), 1);
    assert_eq!(report.issues_by_state[0].state, "done");
    assert_eq!(report.issues_by_state[0].count, 2);
    assert_eq!(report.runs.len(), 2);
    assert!(report.ledger.weighted_tokens > 0);
    assert_eq!(report.ledger.unpriced_entries, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verifier_failing_exhausts_attempts_and_fails_the_issue(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "Nunca verifica", Some("exit 1"), 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(
        reports
            .iter()
            .all(|r| r.verdict == Some(Verdict::CommandFailed { exit_code: Some(1) }))
    );
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Failed);
    assert_eq!(issue.attempts, 2);
    assert_eq!(issue.attempts, issue.max_attempts);
    assert_eq!(
        count(&pool, "SELECT count(DISTINCT run_id) FROM ledger_entries").await,
        2
    );
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn usage_limit_pauses_the_role_and_stops_taking_its_jobs(pool: PgPool) {
    let s = setup("usage_limit_future", None);
    new_issue(&pool, "Primero", None, 3).await;
    new_issue(&pool, "Segundo", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap();

    assert_eq!(report.runs.len(), 1, "{report:?}");
    assert_eq!(report.runs[0].outcome, "usage_limit");
    assert_eq!(report.runs[0].job_outcome, Some(JobOutcome::InfraFailure));
    assert!(report.runs[0].ledger_entries >= 1);
    assert_eq!(w.paused_roles(), [ROLE]);
    let paused: (String, String) = sqlx::query_as(
        "SELECT payload->>'role', payload->>'reason' FROM events WHERE kind = 'role.paused'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(paused, (ROLE.into(), "subscription_quota".into()));

    // Más vueltas: el rol sigue en pausa y nadie toma sus jobs.
    for _ in 0..3 {
        let again = w.tick().await.unwrap();
        assert!(again.runs.is_empty(), "{again:?}");
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM jobs WHERE state = 'queued'").await,
        2
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn timeout_keeps_partial_usage_and_requeues_by_infra_path(pool: PgPool) {
    let s = setup("hang", Some(2));
    let id = new_issue(&pool, "Se cuelga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let started = Instant::now();
    let report = w.tick().await.unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(report.runs.len(), 1, "{report:?}");
    let run = &report.runs[0];
    assert_eq!(run.outcome, "timeout");
    assert_eq!(run.job_outcome, Some(JobOutcome::InfraFailure));
    assert_eq!(run.verdict, None);
    // Uso parcial asentado: el turno que alcanzó a emitir antes de colgarse.
    let entries = LedgerRepository::new(pool.clone())
        .entries_for_run(run.run_id)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].usage.cache_write_tokens, 8_600);
    assert_eq!(entries[0].usage.output_tokens, 44);
    // Camino de infraestructura: job de vuelta en la cola con un lease gastado, issue en
    // `queued` sin contar intento verificado, corrida `failed` con `infra_failure`.
    let job: (String, i32) =
        sqlx::query_as("SELECT state::text, attempts FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("queued".into(), 1));
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Queued);
    assert_eq!(issue.attempts, 0);
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
            .bind(run.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, ("failed".into(), Some("infra_failure".into())));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_aborts_the_run_without_closing_the_job(pool: PgPool) {
    let mut s = setup("hang", Some(30));
    s.config.lease_ttl = Duration::from_secs(3);
    let id = new_issue(&pool, "Lease robado", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Otro worker "se queda" con el lease mientras la corrida está colgada.
    let owner = pool.clone();
    let thief = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        sqlx::query("UPDATE jobs SET worker_id = 'intruso' WHERE issue_id = $1")
            .bind(id.as_uuid())
            .execute(&owner)
            .await
            .unwrap();
    });
    let started = Instant::now();
    let report = w.tick().await.unwrap();
    thief.await.unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    let run = &report.runs[0];
    assert!(run.lease_lost, "{run:?}");
    assert_eq!(run.outcome, "cancelled");
    assert_eq!(run.job_outcome, None);
    assert_eq!(run.ledger_entries, 1);
    let job: (String, String) =
        sqlx::query_as("SELECT state::text, worker_id FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("leased".into(), "intruso".into()));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn daily_cap_stops_taking_jobs_and_records_it(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.max_runs_per_day = 1;
    new_issue(&pool, "Uno", None, 3).await;
    new_issue(&pool, "Dos", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    let again = w.tick().await.unwrap();

    assert_eq!(reports.len(), 1);
    assert!(again.daily_cap_reached);
    assert!(again.runs.is_empty());
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM issues WHERE state = 'queued'").await,
        1
    );
    // Se registra una sola vez por día y worker (dedupe del event log).
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'worker.daily_cap_reached'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_events_the_worker_creates_no_runs(pool: PgPool) {
    let s = setup("success", None);
    let mut w = worker(&pool, s.config.clone()).await;
    for _ in 0..5 {
        let report = w.tick().await.unwrap();
        assert_eq!(report.scheduled, 0);
        assert!(report.runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 0);

    // Un issue cerrado tampoco despierta a nadie.
    new_issue(&pool, "Una vez", None, 3).await;
    assert_eq!(w.run_until_idle().await.unwrap().len(), 1);
    for _ in 0..5 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

#[test]
fn worker_binary_refuses_to_start_without_claude_bin() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_ROLES_DIR", "/nonexistent")
        .env("AK_PRICE_VERSION", "x")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_CLAUDE_BIN"), "{stderr}");
}
