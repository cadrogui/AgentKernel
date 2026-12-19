//! Utilidades compartidas por los tests de drivers. Todos usan el `claude` falso de
//! `fixtures/fake-claude`: ningún test llama a un modelo.
#![allow(dead_code)]

pub mod fake_anthropic;

use std::path::{Path, PathBuf};
use std::time::Duration;

use ak_domain::{RunId, TenantId};
use ak_drivers::{CancelFlag, FactoryConfig, Profile, ProfileFactory, RunRequest, SandboxEnv};
use tempfile::TempDir;
use uuid::Uuid;

pub const SECRET: &str = "sk-test-SECRETVALUE-0123456789";
pub const API_KEY: &str = "sk-ant-api-must-not-reach-the-agent";

/// Variables que cambian de proveedor o credencial (QA, D1). Ninguna debe llegar a la CLI.
pub const PROVIDER_SWITCHES: [&str; 17] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_HOST",
    "ANTHROPIC_UNIX_SOCKET",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "ANTHROPIC_FOUNDRY_API_KEY",
    "ANTHROPIC_CUSTOM_HEADERS",
    "AWS_BEARER_TOKEN_BEDROCK",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
    "CLAUDE_CODE_USE_GOOGLE_CLOUD",
    "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_USE_MANTLE",
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
];

/// Lo que los tests necesitan que llegue al `claude` falso.
pub fn test_allowed_env() -> Vec<String> {
    [
        "FAKE_CLAUDE_SCENARIO",
        "FAKE_CLAUDE_RECORD",
        "FAKE_CLAUDE_AUTH",
        "FAKE_BASH_COMMAND",
        "FAKE_HUGE_BYTES",
        "AK_TEST_SECRET",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

pub fn internal_tenant() -> TenantId {
    TenantId::from_uuid(Uuid::from_u128(0xA1))
}

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn fake_claude() -> PathBuf {
    fixtures().join("fake-claude")
}

pub fn base_env() -> SandboxEnv {
    SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default())
}

pub fn factory_for(tenant: TenantId, auth: &str) -> ProfileFactory {
    ProfileFactory::new(FactoryConfig {
        tenant,
        internal_tenant: internal_tenant(),
        claude_bin: fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env().with("FAKE_CLAUDE_AUTH", auth),
        allowed_env: test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    })
}

/// Fábrica con el loop propio encendido contra `api_url` (un servidor FALSO local).
pub fn own_loop_factory(api_url: &str) -> ProfileFactory {
    ProfileFactory::new(FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env(),
        allowed_env: test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig {
            enabled: true,
            api_url: api_url.to_owned(),
            tool_timeout_secs: 20,
            ..ak_drivers::OwnLoopConfig::default()
        },
    })
}

pub fn dev_profile() -> Profile {
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    role.profiles.into_iter().next().unwrap()
}

/// Corrida con un escenario del `claude` falso. Devuelve el pedido y el directorio donde
/// el falso deja argv, claves del entorno, stdin y cwd.
pub struct Scenario {
    pub request: RunRequest,
    pub record: TempDir,
    pub workdir: TempDir,
}

pub fn scenario(name: &str) -> Scenario {
    let record = tempfile::tempdir().unwrap();
    let workdir = tempfile::tempdir().unwrap();
    let mut env = base_env()
        .with("FAKE_CLAUDE_SCENARIO", name)
        .with("FAKE_CLAUDE_RECORD", record.path().to_str().unwrap())
        .with("AK_TEST_SECRET", SECRET)
        .with("DATABASE_URL", "postgres://worker:secreto@db/ak");
    for var in PROVIDER_SWITCHES {
        env.set(var, API_KEY);
    }
    let request = RunRequest {
        run_id: RunId::from_uuid(Uuid::from_u128(0x77)),
        cwd: workdir.path().to_path_buf(),
        system_prompt_file: PathBuf::from("/ak/prompt/l0_l1.txt"),
        append_system_prompt_file: Some(PathBuf::from("/ak/prompt/l2.txt")),
        settings_file: PathBuf::from("/ak/settings.json"),
        mcp_config: Some(PathBuf::from("/ak/mcp.json")),
        tools: ["Bash", "Read", "Edit", "Write", "Grep", "Glob"]
            .map(String::from)
            .to_vec(),
        deferred_tools: Vec::new(),
        pep: None,
        rtk_hook: None,
        task: "Actualizar el título del README".to_owned(),
        resume_session: None,
        env,
        timeout: Duration::from_secs(30),
        cancel: CancelFlag::new(),
        spool_dir: None,
        trace_limits: ak_drivers::TraceLimits::default(),
        mounts: Vec::new(),
        on_spawn: None,
        on_turn: None,
        on_checkpoint: None,
        checkpoint_interval: ak_drivers::CHECKPOINT_MIN_INTERVAL,
        credentials: ak_drivers::SandboxEnv::new(),
        git_identity: None,
    };
    Scenario {
        request,
        record,
        workdir,
    }
}

pub fn read(dir: &TempDir, file: &str) -> String {
    std::fs::read_to_string(dir.path().join(file)).unwrap()
}

/// Crea issue → job → run con `run_id` para que los asientos cumplan la FK
/// `ledger_entries.run_id → runs.id` (migración 20261006220000).
/// El rol es el del perfil `dev`: el asiento hereda rol y tenant de su corrida (E5-S2).
pub async fn seed_run(pool: &sqlx::PgPool, tenant: TenantId, run_id: RunId) {
    sqlx::query(
        "WITH i AS (
            INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
            VALUES ($2, 'fixture de drivers', 'R1', 'dev', gen_random_uuid())
            RETURNING id, tenant_id
         ), j AS (
            INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
            SELECT tenant_id, id, 'dev', 3 FROM i
            RETURNING id, issue_id, tenant_id
         )
         INSERT INTO runs (id, tenant_id, job_id, issue_id, role, worker_id,
            issue_state_at_start, started_at)
         SELECT $1, tenant_id, id, issue_id, 'dev', 'fixture', 'queued', now() FROM j",
    )
    .bind(run_id.as_uuid())
    .bind(tenant.as_uuid())
    .execute(pool)
    .await
    .unwrap();
}
