#![forbid(unsafe_code)]
//! Binario dedicado para capturar logs `tracing` al arrancar `Worker::new` en modo Docker con
//! `AK_ENV=dev` (ADR-0078 §1b, T-21e, L-121): confirma que con `fake-claude` legible emite un
//! único `WARN` avisando que la memoria de la CLI es legible y permite continuar, y que con
//! `/usr/local/bin/claude` (`0711 root:root`) arranca sin emitir ese aviso.

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use ak_drivers::SandboxEnv;
use ak_store::PgPool;
use ak_supervisor::{CLIENT_ENV, DockerSettings};
use ak_worker::{SandboxMode, Worker};
use common::setup;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

const FAKE: &str = "/opt/fake-claude/fake-claude";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn image() -> String {
    std::env::var("AK_SANDBOX_TEST_IMAGE").unwrap_or_else(|_| "ak-sandbox-test:dev".into())
}

fn client_env() -> SandboxEnv {
    let mut env = SandboxEnv::new();
    for name in CLIENT_ENV {
        if let Ok(v) = std::env::var(name) {
            env.set(name, v);
        }
    }
    env
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
async fn worker_docker_warns_once_in_dev_for_readable_cli_and_stays_silent_for_0711(pool: PgPool) {
    let captured = Captured::default();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("warn"))
        .with_ansi(false)
        .with_writer(captured.clone())
        .init();

    // 1. En AK_ENV=dev con fake-claude legible: arranca y emite exactamente un WARN.
    let s = setup("success", None);
    let mut dev_cfg = s.config.clone();
    dev_cfg.policy_env = "dev".into();
    dev_cfg.claude_bin = FAKE.into();
    dev_cfg.sandbox = SandboxMode::Docker(DockerSettings {
        image: image(),
        cpus: "1".into(),
        memory: "256m".into(),
        pids_limit: 128,
        network: "none".into(),
        proxy: None,
    });
    dev_cfg.docker_env = client_env();
    dev_cfg.agent_env = SandboxEnv::new()
        .with("FAKE_CLAUDE_AUTH", "oauth_token")
        .with(
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ak-verify-dev-warn-probe-0123456789",
        );
    dev_cfg.allowed_env = vec!["FAKE_CLAUDE_AUTH".into(), "CLAUDE_CODE_OAUTH_TOKEN".into()];
    Worker::new(
        dev_cfg,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .expect("en dev el worker debe arrancar con fake-claude legible");

    let logs_after_fake = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    let warn_lines: Vec<&str> = logs_after_fake
        .lines()
        .filter(|l| l.contains("la memoria de la CLI"))
        .collect();
    assert_eq!(
        warn_lines.len(),
        1,
        "se esperaba exactamente un aviso en dev, llegó:\n{logs_after_fake}"
    );
    assert!(
        warn_lines[0].contains("WARN"),
        "debía ser WARN: {}",
        warn_lines[0]
    );
    assert!(
        !logs_after_fake.contains("ak-verify-dev-warn-probe-0123456789"),
        "el aviso nunca debe incluir el token"
    );

    // 2. En AK_ENV=dev con /usr/local/bin/claude (0711 root:root): arranca sin emitir ese aviso.
    captured.0.lock().unwrap().clear();
    let s2 = setup("success", None);
    let mut real_cfg = s2.config.clone();
    real_cfg.policy_env = "dev".into();
    real_cfg.claude_bin = "/usr/local/bin/claude".into();
    real_cfg.sandbox = SandboxMode::Docker(DockerSettings {
        image: image(),
        cpus: "1".into(),
        memory: "256m".into(),
        pids_limit: 128,
        network: "none".into(),
        proxy: None,
    });
    real_cfg.docker_env = client_env();
    real_cfg.agent_env = SandboxEnv::new().with(
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ak-verify-dev-silent-probe-0123456789",
    );
    real_cfg.allowed_env = vec!["CLAUDE_CODE_OAUTH_TOKEN".into()];
    Worker::new(
        real_cfg,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .expect("con /usr/local/bin/claude 0711 en dev debe arrancar");

    let logs_after_real = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert!(
        !logs_after_real.contains("la memoria de la CLI"),
        "con el binario real 0711 en dev no debe aparecer el aviso:\n{logs_after_real}"
    );
}
