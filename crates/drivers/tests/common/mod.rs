//! Utilidades compartidas por los tests de drivers. Todos usan el `claude` falso de
//! `fixtures/fake-claude`: ningún test llama a un modelo.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use ak_domain::{RunId, TenantId};
use ak_drivers::{FactoryConfig, Profile, ProfileFactory, RunRequest, SandboxEnv};
use tempfile::TempDir;
use uuid::Uuid;

pub const SECRET: &str = "sk-test-SECRETVALUE-0123456789";
pub const API_KEY: &str = "sk-ant-api-must-not-reach-the-agent";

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
    let env = base_env()
        .with("FAKE_CLAUDE_SCENARIO", name)
        .with("FAKE_CLAUDE_RECORD", record.path().to_str().unwrap())
        .with("AK_TEST_SECRET", SECRET)
        .with("ANTHROPIC_API_KEY", API_KEY);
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
