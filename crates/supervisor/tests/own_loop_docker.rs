//! E11-S1 (ADR-0069) con Docker real: el servidor de herramientas del loop propio corre en el
//! contenedor de la corrida bajo el relay (como `agent`), `Bash` pasa por el hook de RTK de la
//! imagen y el ahorro llega al uso. La Messages API es FALSA y local (la llama el host).
//! Ignorado por defecto: lo corre `just test-sandbox`.

#[path = "../../drivers/tests/common/fake_anthropic.rs"]
mod fake_anthropic;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ak_domain::{RunId, TenantId};
use ak_drivers::{
    CancelFlag, ExecutionPort, FactoryConfig, Mount, OwnLoopConfig, ProfileFactory, RunOutcome,
    RunRequest, SandboxEnv, SandboxHandle,
};
use ak_supervisor::{
    CLIENT_ENV, CONTAINER_INPUT, CONTAINER_WORKDIR, DockerClient, DockerLauncher, DockerSettings,
};
use fake_anthropic::{FakeAnthropic, Reply};
use serde_json::{Value, json};
use uuid::Uuid;

const KEY: &str = "sk-ant-api03-e11s1-docker-key-0123456789";

fn client() -> DockerClient {
    let mut env = SandboxEnv::new();
    for name in CLIENT_ENV {
        if let Ok(v) = std::env::var(name) {
            env.set(name, v);
        }
    }
    DockerClient::new("docker", &env)
}

fn unique() -> u128 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    (nanos << 16) | u128::from(NEXT.fetch_add(1, Ordering::SeqCst) & 0xffff)
}

struct Owner(String);

impl Drop for Owner {
    fn drop(&mut self) {
        let c = client();
        for owned in c.owned(&self.0).unwrap_or_default() {
            let _ = c.remove(&owned.name);
        }
    }
}

fn policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

fn result_texts(body: &Value) -> Vec<String> {
    body["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["content"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[test]
#[ignore = "requiere Docker y la imagen de test (just test-sandbox)"]
fn own_loop_tools_run_in_the_container_through_rtk() {
    let owner = Owner(format!("ak-test-{}", unique()));
    let settings = DockerSettings {
        image: std::env::var("AK_SANDBOX_TEST_IMAGE")
            .unwrap_or_else(|_| "ak-sandbox-test:dev".into()),
        cpus: "1".into(),
        memory: "256m".into(),
        pids_limit: 128,
        network: "none".into(),
        proxy: None,
    };
    let launcher = DockerLauncher::new(client(), settings, owner.0.clone());
    launcher.check().unwrap();
    let launcher = Arc::new(launcher);
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool("t1", "Bash", json!({"command": "ls -la /usr/bin"})),
        1 => Reply::tool(
            "t2",
            "Bash",
            json!({"command": "id -un; printenv ANTHROPIC_API_KEY || echo sin-clave"}),
        ),
        2 => Reply::tool("t3", "Bash", json!({"command": "HOME=/tmp ls"})),
        3 => Reply::tool(
            "t4",
            "Write",
            json!({"file_path": "/workspace/hola.txt", "content": "hola\n"}),
        ),
        _ => Reply::text("listo\nAK-STATUS: done"),
    });
    let factory = ProfileFactory::new(FactoryConfig {
        tenant: TenantId::INTERNAL,
        internal_tenant: TenantId::INTERNAL,
        claude_bin: "/opt/fake-claude/fake-claude".into(),
        launcher: Arc::clone(&launcher) as Arc<dyn ak_drivers::Launcher>,
        probe_env: SandboxEnv::new(),
        allowed_env: Vec::new(),
        own_loop: OwnLoopConfig {
            enabled: true,
            api_url: api.url.clone(),
            tool_timeout_secs: 30,
            ..OwnLoopConfig::default()
        },
    });
    let role = factory
        .load_role_str(
            "name = \"dev\"\ntools = [\"Bash\", \"Read\", \"Write\"]\n[[profiles]]\nname = \"dev-loop\"\nharness = \"own_loop\"\nprovider = \"anthropic_api\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 10\napi_key_credential = \"anthropic-api\"\n",
            "dev.toml",
        )
        .unwrap();

    let workdir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        workdir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o777),
    )
    .unwrap();
    let spool = tempfile::tempdir().unwrap();
    let input = spool.path().join("input");
    std::fs::create_dir(&input).unwrap();
    std::fs::create_dir(spool.path().join("pep")).unwrap();
    std::fs::write(input.join("l0_l1.txt"), "L0 de prueba\n".repeat(100)).unwrap();
    std::fs::write(
        input.join(ak_supervisor::rtk::HOOK_FILE),
        ak_supervisor::rtk::HOOK_SCRIPT,
    )
    .unwrap();
    let (tx, spawned) = mpsc::channel();
    let request = RunRequest {
        run_id: RunId::from_uuid(Uuid::from_u128(unique())),
        cwd: CONTAINER_WORKDIR.into(),
        system_prompt_file: Path::new(CONTAINER_INPUT).join("l0_l1.txt"),
        append_system_prompt_file: None,
        settings_file: Path::new(CONTAINER_INPUT).join("settings.json"),
        mcp_config: None,
        tools: vec!["Bash".into(), "Read".into(), "Write".into()],
        deferred_tools: Vec::new(),
        pep: Some(ak_policy::pep::PepConfig {
            role: "dev".into(),
            env: "dev".into(),
            tenant: TenantId::INTERNAL.to_string(),
            policies_dir: policies_dir().display().to_string(),
            cwd: CONTAINER_WORKDIR.into(),
            log_file: spool
                .path()
                .join("pep/decisions.jsonl")
                .display()
                .to_string(),
            approvals: Vec::new(),
            long_tools: Vec::new(),
            r3_credential: false,
        }),
        rtk_hook: Some(PathBuf::from(format!(
            "{CONTAINER_INPUT}/{}",
            ak_supervisor::rtk::HOOK_FILE
        ))),
        task: "Probar las herramientas".into(),
        resume_session: None,
        env: SandboxEnv::new(),
        timeout: Duration::from_secs(120),
        cancel: CancelFlag::new(),
        spool_dir: Some(spool.path().to_path_buf()),
        trace_limits: ak_drivers::TraceLimits::default(),
        mounts: vec![
            Mount {
                host: workdir.path().to_path_buf(),
                target: CONTAINER_WORKDIR.into(),
                read_only: false,
            },
            Mount {
                host: input,
                target: CONTAINER_INPUT.into(),
                read_only: true,
            },
        ],
        on_spawn: Some(tx),
        on_turn: None,
        on_checkpoint: None,
        checkpoint_interval: Duration::ZERO,
        credentials: SandboxEnv::new().with(ak_drivers::API_KEY_ENV, KEY),
        git_identity: None,
    };

    let result = role.profiles[0].run(&request);

    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    let seen = api.seen();
    assert_eq!(seen.bodies.len(), 5);
    let listing = result_texts(&seen.bodies[1]).join("\n");
    assert!(listing.contains("apt-get"), "{listing}");
    let who = result_texts(&seen.bodies[2]).join("\n");
    assert!(who.contains("agent") && who.contains("sin-clave"), "{who}");
    assert!(!who.contains(KEY));
    // Las guardas del hook de RTK aplican igual que con la CLI.
    let guarded = result_texts(&seen.bodies[3]).join("\n");
    assert!(guarded.contains("HOME"), "{guarded}");
    assert_eq!(
        std::fs::read_to_string(workdir.path().join("hola.txt")).unwrap(),
        "hola\n"
    );
    // El relay emitió el ahorro de RTK al cerrar el servidor.
    let rtk = result.usage.rtk.expect("ak_rtk_gain del relay");
    assert!(rtk.commands >= 1, "{rtk:?}");
    // Un solo contenedor por corrida, eliminado al terminar.
    let SandboxHandle::Container { name, .. } = spawned.try_recv().unwrap() else {
        panic!("se esperaba un contenedor");
    };
    assert!(spawned.try_recv().is_err());
    assert!(!client().exists(&name).unwrap());
    let stream = std::fs::read_to_string(spool.path().join("stream.jsonl")).unwrap();
    assert!(!stream.contains(KEY));
}
