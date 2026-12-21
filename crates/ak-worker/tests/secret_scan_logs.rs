#![forbid(unsafe_code)]
//! Binario dedicado para capturar logs `tracing` durante el escaneo previo a publicar (T-14,
//! ADR-0074 §5.2, L-100): verifica que el texto del secreto nunca aparece en los logs (nivel
//! `debug`), eventos, veredicto, traza ni `RunReport`.

mod common;

use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use ak_domain::{CorrelationId, EventId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
use ak_store::{PgPool, events, issues, verifications};
use ak_worker::SecretScanSummary;
use common::{ROLE, app_pool, setup, worker};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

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

fn fake_token(prefix: &str, n: usize) -> String {
    format!("{prefix}{}", &"Q7X9".repeat(n / 4 + 1)[..n])
}

fn init_origin_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    for args in [
        &["init", "-q", "-b", "main"][..],
        &["config", "commit.gpgsign", "false"],
        &["config", "user.name", "ak-test"],
        &["config", "user.email", "ak-test@example.invalid"],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
    }
    std::fs::write(dir.join("README.md"), "base\n").unwrap();
    for args in [
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "inicial"],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success());
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn secret_text_never_appears_in_logs_events_verdict_trace_or_report(pool: PgPool) {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(captured.clone())
        .with_ansi(false)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);

    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    init_origin_repo(&origin);

    let pattern_secret = fake_token("ghp_", 34);
    let env_secret = "secreto-privado-de-corrida-44332211";
    let toml = format!(
        "[repos.\"acme/api\"]\norigin = \"{}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-publish\"\n",
        origin.display()
    );
    s.config.repos = RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("DEPLOY_API_KEY", env_secret);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "leak.txt");
    s.config.agent_env.set(
        "FAKE_TOUCH_TEXT",
        format!("a={pattern_secret}\nb={env_secret}\n"),
    );
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .agent_env
        .set("FAKE_GIT_COMMIT_MSG", format!("commit {env_secret}"));
    s.config.allowed_env.extend(
        [
            "DEPLOY_API_KEY",
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let traces_dir = s.config.traces_dir.clone();
    let issue_id = {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "no filtrar secretos".into(),
                body: "verificar logs".into(),
                verify_cmd: None,
                max_attempts: 3,
                max_pending_reentries: 3,
                priority: 0,
                objective_id: None,
                repo: Some("acme/api".to_owned()),
                channel: "akctl",
                requested_by: "test".to_owned(),
                event_id: EventId::from_uuid(Uuid::now_v7()),
                correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            },
        )
        .await
        .unwrap()
        .id
    };

    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert!(matches!(
        report.secret_scan,
        Some(SecretScanSummary::Detected { .. })
    ));

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("escaneo previo a publicar detectó secretos"),
        "esperaba el log del bloqueo en la captura: {logs}"
    );
    for secret in [pattern_secret.as_str(), env_secret] {
        assert!(!logs.contains(secret), "secreto filtrado en logs");
        assert!(
            !format!("{report:?}").contains(secret),
            "secreto filtrado en RunReport"
        );
    }

    let mut conn = app.acquire().await.unwrap();
    let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
    for ev in &evs {
        let s = serde_json::to_string(&ev.event).unwrap();
        for secret in [pattern_secret.as_str(), env_secret] {
            assert!(
                !s.contains(secret),
                "secreto filtrado en evento {}",
                ev.event.kind.as_str()
            );
        }
    }
    let ver = verifications::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .expect("veredicto");
    let vs = serde_json::to_string(&ver.verdict).unwrap();
    for secret in [pattern_secret.as_str(), env_secret] {
        assert!(!vs.contains(secret), "secreto filtrado en veredicto");
    }
    if let Some(key) = &report.trace_ref {
        let store = FsObjectStore::open(traces_dir).unwrap();
        let obj_key = ObjectKey::parse(key).unwrap();
        let bytes = store.get(&obj_key).unwrap().expect("traza");
        let trace = String::from_utf8_lossy(&bytes);
        for secret in [pattern_secret.as_str(), env_secret] {
            assert!(!trace.contains(secret), "secreto filtrado en traza");
        }
    }
}
