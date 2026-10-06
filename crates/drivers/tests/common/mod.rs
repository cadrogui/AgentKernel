//! Utilidades compartidas por los tests de drivers. Todos usan el `claude` falso de
//! `fixtures/fake-claude`: ningún test llama a un modelo.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

use ak_domain::{RunId, TenantId};
use ak_drivers::{FactoryConfig, Profile, ProfileFactory, RunRequest, SandboxEnv};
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
        probe_env: base_env().with("FAKE_CLAUDE_AUTH", auth),
        allowed_env: test_allowed_env(),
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
        task: "Actualizar el título del README".to_owned(),
        resume_session: None,
        env,
        timeout: Duration::from_secs(30),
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
