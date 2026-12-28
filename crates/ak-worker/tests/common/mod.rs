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
        own_loop: ak_drivers::OwnLoopConfig::default(),
        experiments: ak_worker::experiments::Experiments::default(),
        repos: ak_policy::repos::RepoRegistry::default(),
        repos_dir: None,
        repo_git_timeout: Duration::from_secs(300),
        repo_git_bin: PathBuf::from("git"),
        worker_id: "worker-e2e".into(),
        tenant: TenantId::INTERNAL,
        claude_bin: drivers_fixtures().join("fake-claude"),
        roles_dir: roles.path().to_path_buf(),
        workspaces_dir: workspaces.path().to_path_buf(),
        prices_file: drivers_fixtures().join("prices.toml"),
        quota_gate: ak_domain::QuotaGate::default(),
        quota_failover: ak_domain::FailoverPolicy::default(),
        resume_max_context_tokens: 60_000,
        tools: ak_worker::ToolSettings::default(),
        routing_file: Some(routing_file()),
        model_routing_file: None,
        price_version: "fixture-prices".into(),
        max_runs_per_day: 50,
        default_run_timeout: Duration::from_secs(30),
        verify_timeout: Duration::from_secs(10),
        // Nunca GitHub real: puerto cerrado salvo que el test levante su falso.
        github_api_url: "http://127.0.0.1:9".into(),
        github_token: None,
        gitlab_api_url: "http://127.0.0.1:9".into(),
        gitlab_token: None,
        github_self_logins: Vec::new(),
        github_self_app_ids: Vec::new(),
        push_webhook_grace: Duration::from_secs(300),
        merge_confirm_timeout: std::time::Duration::from_secs(1800),
        merge_review_timeout: Duration::from_secs(
            ak_worker::config::DEFAULT_MERGE_REVIEW_TIMEOUT_SECS,
        ),
        merge_poll_interval: Duration::ZERO,
        pr_review_min_interval: ak_scheduler::pr_watches::DEFAULT_PR_REVIEW_MIN_INTERVAL,
        pr_stale_notify: Some(ak_scheduler::pr_watches::DEFAULT_PR_STALE_NOTIFY),
        ci_poll_interval: Duration::from_millis(100),
        lease_ttl: Duration::from_secs(30),
        lease_grace: Duration::from_secs(1),
        poll_interval: Duration::from_millis(100),
        halt_poll_interval: Duration::from_millis(ak_worker::config::DEFAULT_HALT_POLL_INTERVAL_MS),
        ledger_retries: 2,
        ledger_retry_base: Duration::from_millis(50),
        agent_env,
        allowed_env: vec!["FAKE_CLAUDE_SCENARIO".into(), "FAKE_CLAUDE_RECORD".into()],
        prometheus_url: None,
        objectives_interval: Duration::from_secs(3600),
        loki_url: None,
        enrich_loki_query: None,
        enrich_call_timeout: Duration::from_millis(4000),
        enrich_deadline: Duration::from_millis(8000),
        sandbox: SandboxMode::Host,
        docker_bin: "docker".into(),
        docker_env: SandboxEnv::new(),
        traces_dir: workspaces.path().join(".traces"),
        trace_retention: Duration::from_secs(30 * 24 * 3600),
        trace_limits: ak_drivers::TraceLimits::default(),
        aging_per_minute: ak_scheduler::DEFAULT_AGING_PER_MINUTE,
        bulkheads: ak_scheduler::Bulkheads::default(),
        policies_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies"),
        policy_env: "dev".into(),
        approval_timeout: Duration::from_secs(3600),
        credentials_dir: None,
        static_credentials: SandboxEnv::new(),
        cache_by_role: std::collections::BTreeMap::new(),
        planning: None,
        checkpoint_interval: ak_drivers::CHECKPOINT_MIN_INTERVAL,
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
        repo: None,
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

/// "Otro worker se queda con el lease" desde un hito de la corrida, nunca con un temporizador
/// desde el inicio del test (L-630, L-724): espera a que el `claude` falso esté corriendo (deja
/// `grandchild_pid` en el registro) y recién entonces le cambia el dueño al job.
pub fn steal_lease_once_running(
    pool: &PgPool,
    record: &std::path::Path,
    issue: IssueId,
) -> tokio::task::JoinHandle<()> {
    let owner = pool.clone();
    let started = record.join("grandchild_pid");
    tokio::spawn(async move {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !started.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "el falso nunca arrancó"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let stolen = sqlx::query("UPDATE jobs SET worker_id = 'intruso' WHERE issue_id = $1")
            .bind(issue.as_uuid())
            .execute(&owner)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(stolen, 1, "el job del issue existe y está arrendado");
    })
}

/// Carga el catálogo de credenciales del repo en la base con el rol administrativo, como
/// `akctl credentials sync` (la app solo lo lee).
pub async fn load_credential_catalog(pool: &PgPool) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let catalog = ak_broker::Catalog::load_dir(&dir).unwrap();
    let mut conn = admin.acquire().await.unwrap();
    for spec in catalog.specs() {
        ak_store::credentials::catalog_set(&mut conn, &spec.to_entry(), "test")
            .await
            .unwrap();
    }
}

/// Rol de prueba que declara credenciales del catálogo (E3-S2).
pub fn write_role_with_credentials(roles: &TempDir, credentials: &[&str]) {
    let list = credentials
        .iter()
        .map(|c| format!("{c:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    write_role(
        roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             credentials = [{list}]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
}

/// Reemplaza el rol de prueba (p. ej. para declarar varios perfiles o `fallback_profile`).
pub fn write_role(roles: &TempDir, toml: &str) {
    std::fs::write(roles.path().join("dev.toml"), toml).unwrap();
}

/// Invariante 3 tal como la comprueba el e2e: la corrida dejó sus asientos en el ledger al
/// terminar (no después, por la recuperación) y la copia en el spool. La prueba de mutación
/// (`tests/mutation.rs`) verifica que esto falla sin la medición en la pila.
pub async fn check_metered(
    pool: &PgPool,
    workspaces: &Path,
    report: &ak_worker::RunReport,
) -> Result<(), String> {
    let entries = ak_ledger::LedgerRepository::new(pool.clone())
        .entries_for_run(report.run_id)
        .await
        .map_err(|e| e.to_string())?;
    if entries.is_empty() {
        return Err(format!("la corrida {} no tiene asientos", report.run_id));
    }
    if entries.len() != report.ledger_entries {
        return Err(format!(
            "la corrida informa {} asientos y el ledger tiene {}",
            report.ledger_entries,
            entries.len()
        ));
    }
    let usage = ak_worker::RunPaths::new(workspaces, report.run_id)
        .spool
        .join("usage.json");
    if !usage.is_file() {
        return Err(format!("falta la copia del asiento en {}", usage.display()));
    }
    Ok(())
}

/// Decisión humana sobre una aprobación R3 (E6-S3): key `approve` creada por el rol
/// administrativo y la decisión registrada como la aplicación con su secreto, como hace la API.
pub async fn decide_as_human(
    pool: &PgPool,
    approval: ak_domain::ApprovalId,
    decision: ak_store::approvals::Decision,
    hash: &str,
) -> ak_store::approvals::DecisionOutcome {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let prefix: String = sqlx::query_scalar("SELECT substr(md5(random()::text), 1, 16)")
        .fetch_one(pool)
        .await
        .unwrap();
    let secret = prefix.repeat(4);
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(&secret)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    ak_store::api_keys::create(
        &mut conn,
        &ak_store::api_keys::NewApiKey {
            tenant_id: TenantId::INTERNAL,
            prefix: prefix.clone(),
            secret_sha256: sha,
            owner: "mikel".into(),
            label: "test".into(),
            scopes: vec!["approve".into()],
        },
    )
    .await
    .unwrap();
    let app = app_pool(pool).await;
    let mut conn = app.acquire().await.unwrap();
    ak_store::approvals::decide_with_key(
        &mut conn,
        &ak_store::approvals::DecisionInput {
            approval_id: approval,
            prefix: &prefix,
            secret: &secret,
            decision,
            artifact_hash: hash,
            confirmation: None,
            comment: None,
            via: &serde_json::json!({ "channel": "test" }),
        },
    )
    .await
    .unwrap()
}

/// Toma el candado exclusivo de un repo en tests reintentando ante `WouldBlock` hasta `timeout`.
///
/// En macOS, un `Command::spawn` concurrente de otro hilo del mismo binario de test puede
/// duplicar momentáneamente el descriptor del candado antes de que el hijo ejecute `exec`
/// (donde se cierran los `O_CLOEXEC`), dejando el `flock` retenido unos microsegundos después
/// de que la operación previa soltó su `File`.
pub fn acquire_repo_lock_for_test(lock_path: &Path, timeout: Duration) -> std::fs::File {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
        .unwrap_or_else(|e| panic!("abrir candado {}: {e}", lock_path.display()));
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match file.try_lock() {
            Ok(()) => return file,
            Err(std::fs::TryLockError::WouldBlock) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "venció {timeout:?} esperando el candado {}",
                    lock_path.display()
                );
                std::thread::yield_now();
            }
            Err(std::fs::TryLockError::Error(e)) => {
                panic!("tomar candado {}: {e}", lock_path.display());
            }
        }
    }
}
