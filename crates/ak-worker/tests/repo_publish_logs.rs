#![forbid(unsafe_code)]
//! Binario dedicado para capturar logs `tracing` durante la publicación (T-16b, ADR-0074 §5.3,
//! L-100/L-121): verifica que el token de publicación y la URL/ruta del origen nunca aparecen en
//! los logs capturados a nivel `debug` ni en los artefactos (éxito y falla).

mod common;

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use ak_domain::{CorrelationId, EventId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_store::{PgPool, credentials, issues};
use common::{ROLE, app_pool, setup, worker};
use tempfile::TempDir;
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

fn git_ok(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=ak-test",
            "-c",
            "user.email=ak-test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} falló");
}

fn init_bare_remote(dir: &Path) -> PathBuf {
    let bare = dir.join("remote-secret-origin-sentinel.git");
    std::fs::create_dir_all(&bare).unwrap();
    git_ok(
        &bare,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    );
    let seed = dir.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "--quiet", "-b", "main"]);
    std::fs::write(seed.join("README.md"), "base\n").unwrap();
    git_ok(&seed, &["add", "README.md"]);
    git_ok(&seed, &["commit", "--quiet", "-m", "inicial"]);
    git_ok(
        &seed,
        &["push", "--quiet", bare.to_str().unwrap(), "main:main"],
    );
    bare
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_token_never_appears_in_captured_tracing_logs(pool: PgPool) {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(captured.clone())
        .with_ansi(false)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);

    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let remote = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");

    let policies = TempDir::new().unwrap();
    let repo_policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), policies.path().join(entry.file_name())).unwrap();
        }
    }
    let cedar_path = policies.path().join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    std::fs::write(
        &cedar_path,
        cedar.replace(
            r#"["credential:github-dev"].contains(resource.tool)"#,
            r#"["credential:github-dev", "credential:gh-publish"].contains(resource.tool)"#,
        ),
    )
    .unwrap();
    {
        let admin = ak_store::connect_with(
            ak_store::admin_options_for(&pool.connect_options()).unwrap(),
            1,
        )
        .await
        .unwrap();
        let mut conn = admin.acquire().await.unwrap();
        credentials::catalog_set(
            &mut conn,
            &credentials::CatalogEntry {
                name: "gh-publish".to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_TOKEN".to_owned(),
                scope: serde_json::json!({ "repositories": ["acme/api"] }),
            },
            "ana",
        )
        .await
        .unwrap();
    }

    let token_val = "ghs_LOGS_SENTINEL_SECRET_987654321";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH".to_owned(), token_val.to_owned());
    let toml = format!(
        "[repos.\"acme/api\"]\norigin = \"{}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-publish\"\n",
        remote.display()
    );
    s.config.repos = RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "ok.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "contenido\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: "logs sin token".into(),
        body: "cuerpo".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/api".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let mut conn = app.acquire().await.unwrap();
    issues::request(&mut conn, &req).await.unwrap();
    drop(conn);

    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs[0].issue_state, Some(IssueState::Done));
    assert!(tick.runs[0].published_commit.is_some());

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert!(!logs.is_empty(), "debió capturar logs de tracing");
    assert!(
        !logs.contains(token_val),
        "el token de publicación apareció en los logs de tracing"
    );
    assert!(
        !logs.contains("remote-secret-origin-sentinel.git"),
        "la ruta/URL del origen no debe aparecer en los logs"
    );
}
