//! Utilidades de los tests del worker: `claude` FALSO, roles en un tempdir y Postgres real.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueId, TenantId};
use ak_drivers::SandboxEnv;
use ak_rules::{Router, RouterConsumer};
use ak_scheduler::Metrics;
use ak_store::{PgPool, issues};
use ak_worker::{SandboxMode, Worker, WorkerConfig};
use tempfile::TempDir;

pub const ROLE: &str = "dev";
pub const USER_HOME: &str = "/Users/usuario-real";

pub fn drivers_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../drivers/tests/fixtures")
}

/// Tabla de ruteo de referencia (la misma de `just demo`).
pub fn routing_file() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules/fixtures/routing.toml")
}

pub fn router() -> RouterConsumer {
    RouterConsumer::new(Arc::new(Router::load(&routing_file()).unwrap()))
}

pub async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 5).await.unwrap()
}

/// Directorio de roles de prueba (los reales viven en `roles/`, bajo CODEOWNERS).
pub fn roles_dir(run_timeout_secs: Option<u64>) -> TempDir {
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

pub struct Setup {
    pub config: WorkerConfig,
    pub roles: TempDir,
    pub workspaces: TempDir,
    pub record: TempDir,
}

pub fn setup(scenario: &str, run_timeout_secs: Option<u64>) -> Setup {
    let roles = roles_dir(run_timeout_secs);
    let workspaces = tempfile::tempdir().unwrap();
    let record = tempfile::tempdir().unwrap();
    let agent_env = SandboxEnv::new()
        .with("PATH", std::env::var("PATH").unwrap_or_default())
        .with("FAKE_CLAUDE_SCENARIO", scenario)
        .with("FAKE_CLAUDE_RECORD", record.path().to_str().unwrap())
        // Aunque alguien lo pase, el `HOME` del usuario no llega al agente (D3).
        .with("HOME", USER_HOME);
    let config = WorkerConfig {
        worker_id: "worker-e2e".into(),
        tenant: TenantId::INTERNAL,
        claude_bin: drivers_fixtures().join("fake-claude"),
        roles_dir: roles.path().to_path_buf(),
        workspaces_dir: workspaces.path().to_path_buf(),
        prices_file: drivers_fixtures().join("prices.toml"),
        routing_file: Some(routing_file()),
        price_version: "fixture-prices".into(),
        max_runs_per_day: 50,
        default_run_timeout: Duration::from_secs(30),
        verify_timeout: Duration::from_secs(10),
        lease_ttl: Duration::from_secs(30),
        lease_grace: Duration::from_secs(1),
        poll_interval: Duration::from_millis(100),
        ledger_retries: 2,
        ledger_retry_base: Duration::from_millis(50),
        agent_env,
        allowed_env: vec!["FAKE_CLAUDE_SCENARIO".into(), "FAKE_CLAUDE_RECORD".into()],
        prometheus_url: None,
        objectives_interval: Duration::from_secs(3600),
        sandbox: SandboxMode::Host,
        docker_bin: "docker".into(),
        docker_env: SandboxEnv::new(),
        traces_dir: workspaces.path().join(".traces"),
        trace_retention: Duration::from_secs(30 * 24 * 3600),
        trace_limits: ak_drivers::TraceLimits::default(),
    };
    Setup {
        config,
        roles,
        workspaces,
        record,
    }
}

pub async fn worker(pool: &PgPool, config: WorkerConfig) -> Worker {
    Worker::new(config, app_pool(pool).await, Metrics::new().unwrap())
        .await
        .unwrap()
}

pub async fn new_issue(
    pool: &PgPool,
    title: &str,
    verify_cmd: Option<&str>,
    max_attempts: u32,
) -> IssueId {
    new_issue_for(pool, title, verify_cmd, max_attempts, None).await
}

/// Como [`new_issue`], vinculado a un objetivo (E8-S3).
pub async fn new_issue_for(
    pool: &PgPool,
    title: &str,
    verify_cmd: Option<&str>,
    max_attempts: u32,
    objective_id: Option<uuid::Uuid>,
) -> IssueId {
    // El mismo camino que la API (y por ella, `akctl issue create`): `issues::request`.
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Actualizar el título del README".into(),
        verify_cmd: verify_cmd.map(str::to_owned),
        max_attempts,
        max_pending_reentries: 3,
        priority: 0,
        objective_id,
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    };
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue = issues::request(&mut tx, &request).await.unwrap();
    tx.commit().await.unwrap();
    issue.id
}

pub async fn issue(pool: &PgPool, id: IssueId) -> issues::IssueRecord {
    let mut conn = pool.acquire().await.unwrap();
    issues::get(&mut conn, id).await.unwrap().unwrap()
}

pub async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}
