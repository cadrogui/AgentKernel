#![forbid(unsafe_code)]
//! Binario dedicado para capturar logs `tracing` durante la publicación y apertura de PR
//! (T-17b, ADR-0074 §5.4, L-100/L-121): verifica que el token de publicación nunca aparece en
//! los logs capturados a nivel `debug`, ni en éxito ni ante error de la forja.

mod common;

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_store::{PgPool, credentials, issues};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use common::{ROLE, app_pool, setup, worker};
use serde_json::{Value, json};
use tempfile::TempDir;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

const HTTPS_ORIGIN: &str = "https://github.com/acme/api.git";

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
    let bare = dir.join("remote.git");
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

fn write_https_git_wrapper(dir: &Path, bare_remote: &Path) -> PathBuf {
    let wrapper = dir.join("fake-https-git.sh");
    let script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         replaced=0\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"{HTTPS_ORIGIN}\" ]; then\n\
             set -- \"$@\" \"{remote}\"\n\
             replaced=1\n\
           else\n\
             set -- \"$@\" \"$arg\"\n\
           fi\n\
           shift\n\
         done\n\
         if [ \"$replaced\" = \"1\" ]; then\n\
           export GIT_ALLOW_PROTOCOL=file\n\
         fi\n\
         exec git \"$@\"\n",
        remote = bare_remote.display(),
    );
    std::fs::write(&wrapper, script).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    wrapper
}

async fn start_forge(fail: Arc<Mutex<bool>>, token: String) -> String {
    async fn list(
        State((fail, tok)): State<(Arc<Mutex<bool>>, String)>,
    ) -> (StatusCode, axum::Json<Value>) {
        if *fail.lock().unwrap() {
            (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({ "message": format!("bad token {tok}") })),
            )
        } else {
            (StatusCode::OK, axum::Json(json!([])))
        }
    }
    async fn create() -> (StatusCode, axum::Json<Value>) {
        (
            StatusCode::CREATED,
            axum::Json(json!({
                "number": 5,
                "state": "open",
                "head": {
                    "ref": "ak/issue-x",
                    "sha": "1111111111111111111111111111111111111111",
                    "repo": { "full_name": "acme/api" }
                },
                "base": {
                    "ref": "main",
                    "sha": "0000000000000000000000000000000000000000"
                }
            })),
        )
    }
    let app = axum::Router::new()
        .route("/repos/{o}/{r}/pulls", get(list).post(create))
        .with_state((fail, token));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_pr_token_never_appears_in_captured_tracing_logs(pool: PgPool) {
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
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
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

    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut aconn = admin.acquire().await.unwrap();
    credentials::catalog_set(
        &mut aconn,
        &credentials::CatalogEntry {
            name: "gh-publish".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": ["acme/api"],
                "permissions": { "contents": "write", "pull_requests": "write" }
            }),
        },
        "ana",
    )
    .await
    .unwrap();
    drop(aconn);

    let token = "ghs_PrLogSentinelToken0123456789abcdef";
    let fail_flag = Arc::new(Mutex::new(false));
    let forge_url = start_forge(Arc::clone(&fail_flag), token.to_owned()).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = RepoRegistry::parse(&format!(
        "[repos.\"acme/api\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-publish\"\n"
    ))
    .unwrap();
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    // 1. Camino feliz (PR creado).
    {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "PR con logs capturados (éxito)".into(),
                body: "b".into(),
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
            },
        )
        .await
        .unwrap();
    }
    let tick1 = w.tick().await.unwrap();
    assert_eq!(tick1.runs[0].issue_state, Some(IssueState::AwaitingPr));

    // 2. Camino de falla (401 de la forja con el token en el cuerpo de respuesta).
    *fail_flag.lock().unwrap() = true;
    {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "PR con logs capturados (error 401)".into(),
                body: "b".into(),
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
            },
        )
        .await
        .unwrap();
    }
    let tick2 = w.tick().await.unwrap();
    assert_eq!(tick2.runs[0].issue_state, Some(IssueState::Blocked));

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    assert!(
        !logs.is_empty(),
        "esperábamos logs capturados a nivel debug"
    );
    assert!(
        !logs.contains(token),
        "el token de publicación apareció en los logs capturados"
    );
}
