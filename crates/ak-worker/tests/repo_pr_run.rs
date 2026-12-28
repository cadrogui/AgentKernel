#![forbid(unsafe_code)]
//! Punta a punta de apertura y vinculación de PR desde `Worker::run_job` (T-17b, ADR-0074 §5.4,
//! ADR-0075 §5): modo host con el `claude` FALSO, forja GitHub FALSA local (axum), `git`
//! sustituto que redirige el origen `https://` a un remoto bare local sin salir a la red y
//! Postgres real.
//!
//! Todas las carreras (parada de emergencia y pérdida de lease durante el paso de PR) se
//! disparan desde hitos deterministas en la forja falsa, nunca con temporizadores.

mod common;

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueId,
    IssueState, RawRef, RiskClass, Subject, TenantId,
};
use ak_policy::repos::RepoRegistry;
use ak_store::issues::{self, BlockReason, RequeueReason};
use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
use ak_store::{PgPool, credentials, events, platform_halts};
use ak_verifiers::FailReason;
use ak_worker::PublishedPr;
use ak_worker::repo::issue_branch_name;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use common::{ROLE, app_pool, setup, worker, write_role};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;
use uuid::Uuid;

const HTTPS_ORIGIN: &str = "https://github.com/acme/api.git";
const CI_APP: u64 = 15368;

fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "user.name=ak-test",
            "-c",
            "user.email=ak-test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null());
    cmd
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, args).output().expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_bare_remote(dir: &Path) -> (PathBuf, String) {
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
    let base_sha = git_ok(&seed, &["rev-parse", "HEAD"]);
    git_ok(
        &seed,
        &["push", "--quiet", bare.to_str().unwrap(), "main:main"],
    );
    (bare, base_sha)
}

/// Escribe un `git` sustituto que traduce `HTTPS_ORIGIN` al remoto bare local y habilita el
/// protocolo `file`, permitiendo probar el flujo completo `RepoOrigin::Https` sin tocar la red.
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

fn temp_policies_granting(cred: &str) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let repo_policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), tmp.path().join(entry.file_name())).unwrap();
        }
    }
    let cedar_path = tmp.path().join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    let updated = cedar.replace(
        r#"["credential:github-dev"].contains(resource.tool)"#,
        &format!(r#"["credential:github-dev", "credential:{cred}"].contains(resource.tool)"#),
    );
    assert_ne!(cedar, updated);
    std::fs::write(&cedar_path, updated).unwrap();
    tmp
}

async fn register_publish_catalog(owner: &PgPool, name: &str, repo: &str) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&owner.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    credentials::catalog_set(
        &mut conn,
        &credentials::CatalogEntry {
            name: name.to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": [repo],
                "permissions": { "contents": "write", "pull_requests": "write" }
            }),
        },
        "ana",
    )
    .await
    .unwrap();
}

fn registry_https(repo: &str, cred: &str) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{repo}\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\npublish_credential = \"{cred}\"\n"
    );
    RepoRegistry::parse(&toml).unwrap()
}

fn registry_local(repo: &str, remote: &Path, cred: &str) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{repo}\"]\norigin = \"{}\"\ndefault_branch = \"main\"\npublish_credential = \"{cred}\"\n",
        remote.display()
    );
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, body: &str, repo: &str) -> IssueId {
    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: body.into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some(repo.to_owned()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let mut conn = pool.acquire().await.unwrap();
    issues::request(&mut conn, &req).await.unwrap().id
}

#[derive(Clone)]
struct StoredPr {
    number: u64,
    state: String,
    head: String,
    base: String,
    title: String,
    body: String,
    sha: String,
}

#[derive(Default)]
struct ForgeState {
    prs: Vec<StoredPr>,
    next_pr: u64,
    get_count: usize,
    post_count: usize,
    get_script: VecDeque<u16>,
    /// `(status, custom_body, create_pr_anyway)` para `POST /pulls`.
    post_script: VecDeque<(u16, Option<Value>, bool)>,
    /// Cabeceras extra opcionales para cada respuesta scripted de `POST /pulls`.
    post_headers: VecDeque<Vec<(String, String)>>,
    /// PRs crudos extra que se devuelven en `GET /pulls` (p. ej. `head.repo = null`).
    raw_foreign_prs: Vec<Value>,
    last_auth: Option<String>,
    /// Hito opcional: se notifica cuando llega un `GET /pulls` y espera `gate` antes de responder.
    on_get_hit: Option<Arc<Notify>>,
    on_get_gate: Option<Arc<Notify>>,
    /// Hito opcional para tests de carrera: borra el lease en el primer `POST /pulls`.
    drop_lease_pool: Option<PgPool>,
}

type Forge = Arc<Mutex<ForgeState>>;

#[derive(Deserialize)]
struct ListQuery {
    head: Option<String>,
    base: Option<String>,
}

async fn start_fake_forge(forge: Forge) -> String {
    async fn check_runs() -> axum::Json<Value> {
        axum::Json(json!({
            "total_count": 1,
            "check_runs": [{
                "name": "build", "status": "completed", "conclusion": "success",
                "app": { "id": CI_APP },
            }],
        }))
    }

    async fn list_pulls(
        State(f): State<Forge>,
        headers: HeaderMap,
        Query(q): Query<ListQuery>,
    ) -> axum::response::Response {
        let (hit, gate) = {
            let mut st = f.lock().unwrap();
            st.get_count += 1;
            st.last_auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (st.on_get_hit.take(), st.on_get_gate.take())
        };
        if let Some(n) = hit {
            n.notify_one();
        }
        if let Some(g) = gate {
            g.notified().await;
        }

        let mut st = f.lock().unwrap();
        if let Some(code) = st.get_script.pop_front()
            && code != 200
        {
            return (
                StatusCode::from_u16(code).unwrap(),
                axum::Json(json!({ "message": format!("error {code}") })),
            )
                .into_response();
        }
        let wanted_head = q
            .head
            .as_deref()
            .and_then(|h| h.split_once(':').map(|(_, b)| b));
        let wanted_base = q.base.as_deref();
        let mut items: Vec<Value> = st
            .prs
            .iter()
            .filter(|p| {
                p.state == "open"
                    && wanted_head.is_none_or(|h| p.head == h)
                    && wanted_base.is_none_or(|b| p.base == b)
            })
            .map(|p| {
                json!({
                    "number": p.number,
                    "state": p.state,
                    "head": {
                        "ref": p.head,
                        "sha": p.sha,
                        "repo": { "full_name": "acme/api" }
                    },
                    "base": {
                        "ref": p.base,
                        "sha": "0000000000000000000000000000000000000000"
                    }
                })
            })
            .collect();
        items.extend(st.raw_foreign_prs.clone());
        (StatusCode::OK, axum::Json(Value::Array(items))).into_response()
    }

    async fn create_pull(
        State(f): State<Forge>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> axum::response::Response {
        let drop_pool = {
            let mut st = f.lock().unwrap();
            st.post_count += 1;
            st.last_auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            st.drop_lease_pool.take()
        };

        if let Some(owner_pool) = drop_pool {
            sqlx::query("DELETE FROM verification_leases")
                .execute(&owner_pool)
                .await
                .unwrap();
        }

        let mut st = f.lock().unwrap();
        let head = body["head"].as_str().unwrap_or("").to_owned();
        let base = body["base"].as_str().unwrap_or("").to_owned();
        let title = body["title"].as_str().unwrap_or("").to_owned();
        let pr_body = body["body"].as_str().unwrap_or("").to_owned();

        if let Some((code, custom, create_anyway)) = st.post_script.pop_front() {
            if create_anyway {
                let n = if st.next_pr == 0 { 1 } else { st.next_pr };
                st.next_pr = n + 1;
                st.prs.push(StoredPr {
                    number: n,
                    state: "open".into(),
                    head,
                    base,
                    title,
                    body: pr_body,
                    sha: "1111111111111111111111111111111111111111".into(),
                });
            }
            let payload = custom.unwrap_or_else(|| json!({ "message": format!("error {code}") }));
            let mut resp =
                (StatusCode::from_u16(code).unwrap(), axum::Json(payload)).into_response();
            if let Some(extra) = st.post_headers.pop_front() {
                for (k, v) in extra {
                    resp.headers_mut().insert(
                        axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                        axum::http::HeaderValue::from_str(&v).unwrap(),
                    );
                }
            }
            return resp;
        }

        let n = if st.next_pr == 0 { 1 } else { st.next_pr };
        st.next_pr = n + 1;
        let pr = StoredPr {
            number: n,
            state: "open".into(),
            head: head.clone(),
            base: base.clone(),
            title,
            body: pr_body,
            sha: "1111111111111111111111111111111111111111".into(),
        };
        st.prs.push(pr);
        (
            StatusCode::CREATED,
            axum::Json(json!({
                "number": n,
                "state": "open",
                "head": {
                    "ref": head,
                    "sha": "1111111111111111111111111111111111111111",
                    "repo": { "full_name": "acme/api" }
                },
                "base": {
                    "ref": base,
                    "sha": "0000000000000000000000000000000000000000"
                }
            })),
        )
            .into_response()
    }

    async fn pulls_of_commit(
        State(f): State<Forge>,
        AxPath((o, r, sha)): AxPath<(String, String, String)>,
    ) -> axum::Json<Value> {
        let st = f.lock().unwrap();
        let repo = format!("{o}/{r}");
        let items: Vec<Value> = st
            .prs
            .iter()
            .filter(|p| p.state == "open")
            .map(|p| {
                json!({
                    "number": p.number,
                    "state": p.state,
                    "head": { "ref": p.head, "sha": sha, "repo": { "full_name": repo } },
                    "base": { "ref": p.base, "sha": "0000000000000000000000000000000000000000" }
                })
            })
            .collect();
        axum::Json(Value::Array(items))
    }

    async fn get_pull(
        State(f): State<Forge>,
        AxPath((_, _, n)): AxPath<(String, String, u64)>,
    ) -> axum::Json<Value> {
        let st = f.lock().unwrap();
        let pr = st.prs.iter().find(|p| p.number == n).unwrap();
        axum::Json(json!({
            "number": pr.number,
            "state": pr.state,
            "merged": false,
            "head": { "ref": pr.head, "sha": pr.sha },
            "base": { "ref": pr.base, "sha": "0000000000000000000000000000000000000000" }
        }))
    }

    async fn pull_files() -> axum::Json<Value> {
        // Ruta marcada en `policies/merge.toml` → el merge pasa a `awaiting_review` sin mergear.
        axum::Json(json!([{ "filename": "policies/x.cedar", "status": "modified" }]))
    }

    async fn pull_reviews() -> axum::Json<Value> {
        axum::Json(json!([]))
    }

    let app = axum::Router::new()
        .route("/repos/{o}/{r}/commits/{sha}/check-runs", get(check_runs))
        .route("/repos/{o}/{r}/commits/{sha}/pulls", get(pulls_of_commit))
        .route("/repos/{o}/{r}/pulls", get(list_pulls).post(create_pull))
        .route("/repos/{o}/{r}/pulls/{n}", get(get_pull))
        .route("/repos/{o}/{r}/pulls/{n}/files", get(pull_files))
        .route("/repos/{o}/{r}/pulls/{n}/reviews", get(pull_reviews))
        .with_state(forge);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn assert_token_absent_everywhere(
    owner: &PgPool,
    workspaces_dir: &Path,
    traces_dir: &Path,
    repos_dir: &Path,
    report: &ak_worker::RunReport,
    token: &str,
) {
    let dump: String = sqlx::query_scalar(
        "SELECT coalesce((SELECT string_agg(row_to_json(e)::text, '') FROM events e), '')
             || coalesce((SELECT string_agg(row_to_json(v)::text, '') FROM verifications v), '')
             || coalesce((SELECT string_agg(row_to_json(r)::text, '') FROM runs r), '')
             || coalesce((SELECT string_agg(row_to_json(c)::text, '') FROM credentials_issued c), '')
             || coalesce((SELECT string_agg(row_to_json(f)::text, '') FROM issue_fingerprints f), '')",
    )
    .fetch_one(owner)
    .await
    .unwrap();
    assert!(!dump.contains(token), "el token apareció en la base");

    if let Some(key) = &report.trace_ref {
        let store = FsObjectStore::open(traces_dir.to_path_buf()).unwrap();
        let bytes = store.get(&ObjectKey::parse(key).unwrap()).unwrap().unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(token),
            "el token apareció en la traza"
        );
    }

    for root in [workspaces_dir, repos_dir] {
        if !root.exists() {
            continue;
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                if meta.file_type().is_dir() {
                    stack.push(path);
                } else if meta.file_type().is_file() {
                    let bytes = std::fs::read(&path).unwrap();
                    assert!(
                        !String::from_utf8_lossy(&bytes).contains(token),
                        "el token apareció en {}",
                        path.display()
                    );
                }
            }
        }
    }
}

/// 1. Camino feliz: origen HTTPS, PR creado, huella vinculada con `publish_pr`, check del
///    veredicto y `RunReport::published_pr`, credencial emitida una sola vez y revocada con
///    `publish_done`, issue `done`, token nunca filtrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn happy_path_creates_pr_links_fingerprint_and_revokes_single_credential(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let token = "ghs_PrHappyTokenFalso0123456789abcdef";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let issue_id = new_issue_with_repo(
        &app,
        "Corregir manejo de errores",
        "CUERPO_PRIVADO_DEL_ISSUE_NO_COPIAR",
        "acme/api",
    )
    .await;

    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::AwaitingPr));
    let published = report
        .published_commit
        .as_deref()
        .expect("published_commit");
    assert_eq!(
        report.published_pr,
        Some(PublishedPr::Created {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );

    // Check `publish` en el veredicto.
    let verdict = report.verdict.as_ref().unwrap();
    let check = verdict.checks.iter().find(|c| c.name == "publish").unwrap();
    assert!(check.passed);
    assert_eq!(check.evidence["pr"], 1);
    assert_eq!(check.evidence["pr_action"], "created");
    assert_eq!(check.evidence["pr_fingerprint"], "github:pr:acme/api#1");

    // La forja recibió el token en Authorization y el cuerpo fijo (nunca el cuerpo del issue).
    {
        let st = forge.lock().unwrap();
        assert_eq!(st.get_count, 1);
        assert_eq!(st.post_count, 1);
        assert_eq!(st.last_auth.as_deref(), Some(&*format!("Bearer {token}")));
        assert_eq!(st.prs.len(), 1);
        assert_eq!(st.prs[0].title, "Corregir manejo de errores");
        assert!(
            !st.prs[0]
                .body
                .contains("CUERPO_PRIVADO_DEL_ISSUE_NO_COPIAR")
        );
        assert!(st.prs[0].body.contains(&issue_id.to_string()));
        assert!(st.prs[0].body.contains(&report.run_id.to_string()));
        assert!(st.prs[0].body.contains(published));
    }

    // Huella vinculada con `publish_pr`.
    let mut conn = app.acquire().await.unwrap();
    let fps = issues::list_fingerprints(&mut conn, issue_id)
        .await
        .unwrap();
    assert_eq!(fps.len(), 1);
    assert_eq!(fps[0].fingerprint, "github:pr:acme/api#1");
    assert_eq!(fps[0].linked_by, "publish_pr");

    // Una sola credencial emitida y revocada con `publish_done`.
    let creds: Vec<(bool, Option<String>)> =
        sqlx::query_as("SELECT publish, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(creds, vec![(true, Some("publish_done".to_owned()))]);

    assert_token_absent_everywhere(
        &pool,
        &s.config.workspaces_dir,
        &s.config.traces_dir,
        &repos_dir,
        report,
        token,
    )
    .await;
}

/// 2. Origen local: publica la rama sin abrir PR; el veredicto dice `skipped_local_origin` y la
///    forja no recibe peticiones.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn local_origin_publishes_without_pr(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_local("acme/api", &remote, "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_LocalNoPrToken0123456789abcdef");

    let _issue_id = new_issue_with_repo(&app, "Solo local", "cuerpo", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Done));
    assert_eq!(report.published_pr, Some(PublishedPr::SkippedLocalOrigin));
    let check = report
        .verdict
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .find(|c| c.name == "publish")
        .unwrap();
    assert!(check.passed);
    assert_eq!(check.evidence["pr_action"], "skipped_local_origin");
    assert_eq!(forge.lock().unwrap().get_count, 0);
    assert_eq!(forge.lock().unwrap().post_count, 0);
}

/// 3. Falla pasajera en `POST /pulls` donde la creación sí llegó a la forja (500): el reintento
///    busca primero, encuentra el PR creado y lo reutiliza sin duplicarlo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn transient_post_error_after_creation_reuses_pr_on_retry(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState {
        post_script: VecDeque::from([(500, None, true)]),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_RetryPostLanded0123456789abcdef");

    let _issue_id = new_issue_with_repo(&app, "Reintento seguro", "cuerpo", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::AwaitingPr));
    assert_eq!(
        report.published_pr,
        Some(PublishedPr::Reused {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );
    let st = forge.lock().unwrap();
    assert_eq!(st.get_count, 2);
    assert_eq!(st.post_count, 1);
    assert_eq!(st.prs.len(), 1);
}

/// 4. 422 "pull request already exists" en `POST /pulls` → re-busca y reutiliza el PR existente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn already_exists_422_recovers_by_searching_open_pr(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let already_body = json!({
        "message": "Validation Failed",
        "errors": [{"message": "A pull request already exists for acme:ak/issue"}]
    });
    let forge = Arc::new(Mutex::new(ForgeState {
        post_script: VecDeque::from([(422, Some(already_body), true)]),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_AlreadyExists422Token0123456789");

    let _issue_id = new_issue_with_repo(&app, "Carrera 422", "cuerpo", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::AwaitingPr));
    assert_eq!(
        report.published_pr,
        Some(PublishedPr::Reused {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );
}

/// 5. Fallas permanentes (401, 403, 404, 422 distinto de "ya existe") y reintentos agotados (503)
///    → `blocked`/`push_failed` con código `pr_*`, `runs.published_commit` registrado y credencial
///    revocada con `publish_done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn permanent_and_exhausted_forge_errors_block_push_failed_with_published_commit(
    pool: PgPool,
) {
    let cases: &[(u16, &str, usize, bool)] = &[
        (401, "pr_auth_failed", 1, false),
        (403, "pr_permission_denied", 1, false),
        (404, "pr_not_found", 1, false),
        (422, "pr_rejected", 1, true),
        (503, "pr_server_error", 3, false),
    ];

    let app = app_pool(&pool).await;
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    for (status, expected_code, expected_gets, fail_on_post) in cases {
        let mut s = setup("success", None);
        let tmp = TempDir::new().unwrap();
        let (remote, _) = init_bare_remote(tmp.path());
        let wrapper = write_https_git_wrapper(tmp.path(), &remote);
        let repos_dir = tmp.path().join("repos");

        let mut st = ForgeState::default();
        if *fail_on_post {
            st.post_script.push_back((
                *status,
                Some(
                    json!({"message": "Validation Failed", "errors": [{"message": "No commits"}]}),
                ),
                false,
            ));
        } else {
            for _ in 0..*expected_gets {
                st.get_script.push_back(*status);
            }
        }
        let forge = Arc::new(Mutex::new(st));
        let forge_url = start_fake_forge(Arc::clone(&forge)).await;

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.repos = registry_https("acme/api", "gh-publish");
        s.config.repos_dir = Some(repos_dir);
        s.config.github_api_url = forge_url;
        s.config
            .static_credentials
            .set("AK_CRED_GH_PUBLISH", "ghs_ErrTokenFalso0123456789abcdef");

        let issue_id = new_issue_with_repo(&app, &format!("Caso {status}"), "b", "acme/api").await;
        let mut w = worker(&app, s.config).await;
        w.set_repo_git_bin(wrapper.clone());
        w.set_publish_git_bin(wrapper);
        w.set_publish_retry_backoff(Duration::from_millis(5));

        let tick = w.tick().await.unwrap();
        let report = &tick.runs[0];
        assert_eq!(
            report.issue_state,
            Some(IssueState::Blocked),
            "caso {status}"
        );
        assert!(report.published_commit.is_some(), "caso {status}");
        assert_eq!(report.published_pr, None, "caso {status}");

        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));

        let run_published: Option<String> =
            sqlx::query_scalar("SELECT published_commit FROM runs WHERE id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(run_published, report.published_commit);

        let payload: Value = sqlx::query_scalar(
            "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
        )
        .bind(format!("repo.push_failed:{}", report.run_id))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(payload["reason"], *expected_code);
        assert!(payload.get("pr").is_none());

        let revoke: Option<String> =
            sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(revoke.as_deref(), Some("publish_done"));
        assert_eq!(forge.lock().unwrap().get_count, *expected_gets);
    }
}

/// 6. Más de un PR abierto para la rama → `blocked`/`push_failed` con `pr_ambiguous`, sin crear.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ambiguous_open_prs_block_without_creating(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let issue_id = new_issue_with_repo(&app, "Ambiguo", "b", "acme/api").await;
    let branch = issue_branch_name(issue_id);
    let forge = Arc::new(Mutex::new(ForgeState {
        prs: vec![
            StoredPr {
                number: 10,
                state: "open".into(),
                head: branch.clone(),
                base: "main".into(),
                title: "A".into(),
                body: String::new(),
                sha: "1111111111111111111111111111111111111111".into(),
            },
            StoredPr {
                number: 11,
                state: "open".into(),
                head: branch,
                base: "main".into(),
                title: "B".into(),
                body: String::new(),
                sha: "1111111111111111111111111111111111111111".into(),
            },
        ],
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_AmbiguousToken0123456789abcdef");

    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert_eq!(forge.lock().unwrap().post_count, 0);
    let check = report
        .verdict
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .find(|c| c.name == "publish")
        .unwrap();
    assert_eq!(check.reason, Some(FailReason::PushFailed));
    assert_eq!(check.evidence["error"], "pr_ambiguous");
}

/// 7. Huella ya tomada por otro issue activo (`AlreadyActive`) → `blocked`/`push_failed` con
///    `pr_fingerprint_in_use` y `"pr"` en `repo.push_failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn fingerprint_in_use_by_other_issue_blocks_with_pr_number(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    // Otro issue activo ya tiene la huella `github:pr:acme/api#77`.
    {
        let mut conn = app.acquire().await.unwrap();
        issues::create(
            &mut conn,
            &issues::NewIssue {
                tenant_id: TenantId::INTERNAL,
                objective_id: None,
                title: "Issue ajeno".into(),
                body: "ya dueño del PR 77".into(),
                priority: 0,
                risk_class: RiskClass::R1,
                fingerprint: Some("github:pr:acme/api#77".into()),
                role: ROLE.into(),
                correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
                created_from_event: None,
                max_attempts: 3,
                max_pending_reentries: 3,
            },
        )
        .await
        .unwrap();
    }

    let forge = Arc::new(Mutex::new(ForgeState {
        next_pr: 77,
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_CollisionToken0123456789abcdef");

    let issue_id = new_issue_with_repo(&app, "Colisión de huella", "b", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let tick = w.tick().await.unwrap();
    let report = tick.runs.iter().find(|r| r.issue_id == issue_id).unwrap();
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert!(report.published_commit.is_some());

    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
    )
    .bind(format!("repo.push_failed:{}", report.run_id))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "pr_fingerprint_in_use");
    assert_eq!(payload["pr"], 77);
}

/// 8. Tope de 8 huellas adicionales alcanzado → `blocked`/`push_failed` con `pr_fingerprint_limit`
///    y `"pr"` en `repo.push_failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn fingerprint_limit_exceeded_blocks_with_pr_fingerprint_limit(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let issue_id = new_issue_with_repo(&app, "Tope de huellas", "b", "acme/api").await;
    // Sembramos 8 huellas adicionales ya vinculadas al issue (con el dueño de la base).
    for n in 101..=108 {
        let fp = format!("github:pr:acme/api#{n}");
        sqlx::query(
            "INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             VALUES ($1, $2, $3)",
        )
        .bind(TenantId::INTERNAL.as_uuid())
        .bind(&fp)
        .bind(issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
             VALUES ($1, $2, $3, 'seed_test')",
        )
        .bind(TenantId::INTERNAL.as_uuid())
        .bind(issue_id.as_uuid())
        .bind(&fp)
        .execute(&pool)
        .await
        .unwrap();
    }

    let forge = Arc::new(Mutex::new(ForgeState {
        next_pr: 109,
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_LimitTokenFalso0123456789abcdef");

    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));

    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
    )
    .bind(format!("repo.push_failed:{}", report.run_id))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "pr_fingerprint_limit");
    assert!(
        payload.get("pr").is_none(),
        "no debe haber número de PR al fallar antes de crear: {payload}"
    );
    let st = forge.lock().unwrap();
    assert_eq!(
        st.post_count, 0,
        "no debe llamar a POST /pulls al alcanzar el tope de huellas"
    );
    assert!(st.prs.is_empty());
}

/// 9. Título del issue con saltos de línea, controles o patrón de secreto → título saneado o
///    título fijo con el id del issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn title_with_secret_or_controls_is_sanitized_in_pr(pool: PgPool) {
    let app = app_pool(&pool).await;
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    // Caso A: secreto en el título → título fijo `ak: cambios del issue <id>`.
    {
        let mut s = setup("success", None);
        let tmp = TempDir::new().unwrap();
        let (remote, _) = init_bare_remote(tmp.path());
        let wrapper = write_https_git_wrapper(tmp.path(), &remote);
        let repos_dir = tmp.path().join("repos");
        let forge = Arc::new(Mutex::new(ForgeState::default()));
        let forge_url = start_fake_forge(Arc::clone(&forge)).await;

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.repos = registry_https("acme/api", "gh-publish");
        s.config.repos_dir = Some(repos_dir);
        s.config.github_api_url = forge_url;
        s.config
            .static_credentials
            .set("AK_CRED_GH_PUBLISH", "ghs_TitleSecretToken0123456789abcdef");

        let issue_id = new_issue_with_repo(
            &app,
            "Filtrar ghp_1234567890abcdef1234567890abcdef1234 acá",
            "cuerpo",
            "acme/api",
        )
        .await;
        let mut w = worker(&app, s.config).await;
        w.set_repo_git_bin(wrapper.clone());
        w.set_publish_git_bin(wrapper);
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::AwaitingPr));
        assert_eq!(
            forge.lock().unwrap().prs[0].title,
            format!("ak: cambios del issue {issue_id}")
        );
    }

    // Caso B: saltos de línea y caracteres de control → una línea saneada.
    {
        let mut s = setup("success", None);
        let tmp = TempDir::new().unwrap();
        let (remote, _) = init_bare_remote(tmp.path());
        let wrapper = write_https_git_wrapper(tmp.path(), &remote);
        let repos_dir = tmp.path().join("repos");
        // Caso A quedó en `AwaitingPr` con la huella `github:pr:acme/api#1` todavía activa,
        // así que la forja falsa del Caso B numera desde el PR 2.
        let forge = Arc::new(Mutex::new(ForgeState {
            next_pr: 2,
            ..ForgeState::default()
        }));
        let forge_url = start_fake_forge(Arc::clone(&forge)).await;

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.repos = registry_https("acme/api", "gh-publish");
        s.config.repos_dir = Some(repos_dir);
        s.config.github_api_url = forge_url;
        s.config
            .static_credentials
            .set("AK_CRED_GH_PUBLISH", "ghs_TitleCtrlToken0123456789abcdef");

        let _issue_id = new_issue_with_repo(
            &app,
            "Arreglar\r\nparser\t\x07con   espacios",
            "cuerpo",
            "acme/api",
        )
        .await;
        let mut w = worker(&app, s.config).await;
        w.set_repo_git_bin(wrapper.clone());
        w.set_publish_git_bin(wrapper);
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::AwaitingPr));
        assert_eq!(
            forge.lock().unwrap().prs[0].title,
            "Arreglar parser con espacios"
        );
    }
}

/// 10. Parada de emergencia durante el paso de PR (disparada desde el hito `GET /pulls` en la
///     forja falsa): corta por verificación cortada (`verifying → queued`, `platform_halted`,
///     nunca `push_failed`), conserva `published_commit`, revoca credencial; al reanudar, el
///     paso entero es idempotente (mismo push, mismo PR, misma huella, `done`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn emergency_halt_during_pr_cuts_verification_and_resumes_idempotently(pool: PgPool) {
    let app = app_pool(&pool).await;
    let op = ak_store::connect_with(
        ak_store::operator_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let hit = Arc::new(Notify::new());
    let gate = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        on_get_hit: Some(Arc::clone(&hit)),
        on_get_gate: Some(Arc::clone(&gate)),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.halt_poll_interval = Duration::from_millis(20);
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_HaltPrTokenFalso0123456789abcdef");

    let issue_id = new_issue_with_repo(&app, "Parada durante PR", "b", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let op_clone = op.clone();
    let halter = tokio::spawn(async move {
        // Espera el hito determinista: la forja recibió `GET /pulls`.
        hit.notified().await;
        let mut conn = op_clone.acquire().await.unwrap();
        let human = HumanId::new("ana");
        let via = json!({});
        platform_halts::halt(
            &mut conn,
            TenantId::INTERNAL,
            &human,
            "emergencia durante PR",
            &via,
        )
        .await
        .unwrap();
        // Deja a `halt_watch_loop` observar la parada mientras la forja sigue colgada; al
        // liberarse después (si aún siguiera), la cancelación ya cortó `ensure_open_pr`.
    });

    let tick1 = w.tick().await.unwrap();
    halter.await.unwrap();
    gate.notify_one();

    assert_eq!(tick1.runs.len(), 1);
    let run1 = &tick1.runs[0];
    assert_eq!(run1.issue_state, Some(IssueState::Queued));
    assert!(run1.published_commit.is_some());
    assert_eq!(run1.published_pr, None);

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
    assert_eq!(stored.requeue_reason, Some(RequeueReason::PlatformHalted));
    assert_eq!(stored.block_reason, None);
    drop(conn);

    // Credencial revocada con `publish_done`.
    let revoke: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(run1.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(revoke.as_deref(), Some("publish_done"));

    // Reanudar y correr de nuevo: idempotente, abre el PR y pasa a `awaiting_pr`.
    {
        let mut conn = op.acquire().await.unwrap();
        let human = HumanId::new("ana");
        let via = json!({});
        platform_halts::resume(&mut conn, TenantId::INTERNAL, &human, None, &via)
            .await
            .unwrap();
    }
    let tick2 = w.tick().await.unwrap();
    assert_eq!(tick2.runs.len(), 1);
    let run2 = &tick2.runs[0];
    assert_eq!(run2.issue_state, Some(IssueState::AwaitingPr));
    assert_eq!(
        run2.published_pr,
        Some(PublishedPr::Created {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );
    let mut conn = app.acquire().await.unwrap();
    let fps = issues::list_fingerprints(&mut conn, issue_id)
        .await
        .unwrap();
    assert_eq!(fps.len(), 1);
}

/// 11. Lease de verificación perdido durante el paso de PR (disparado al llegar `POST /pulls`
///     en la forja falsa): `link_fingerprint` devuelve `LeaseLost` y el worker corta sin
///     vincular ni escribir veredicto, revocando la credencial.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_verification_lease_during_pr_aborts_without_linking(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState {
        drop_lease_pool: Some(pool.clone()),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_LeaseLostToken0123456789abcdef");

    let issue_id = new_issue_with_repo(&app, "Lease perdido", "b", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert!(report.lease_lost);
    assert_eq!(report.issue_state, Some(IssueState::Verifying));
    assert!(report.published_commit.is_some());

    // Huella NO vinculada, sin veredicto escrito, credencial revocada.
    let mut conn = app.acquire().await.unwrap();
    assert!(
        issues::list_fingerprints(&mut conn, issue_id)
            .await
            .unwrap()
            .is_empty()
    );
    let ver_count: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications WHERE run_id = $1")
        .bind(report.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ver_count, 0);
    let revoked: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked.is_some());
}

/// 12. Criterio de aceptación del plan + segundo wake: un issue creado como `akctl issue create
///     --repo …` publica, abre su PR y pasa a `merging` (activo); un evento `pr_review.submitted`
///     de ese PR se asocia a **ese** issue sin crear otro, y el segundo wake reutiliza el mismo
///     PR sin duplicarlo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn akctl_issue_links_pr_routes_pr_review_to_same_issue_and_second_wake_reuses_pr(
    pool: PgPool,
) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;
    register_publish_catalog(&pool, "github-merge", "acme/api").await;

    // Rol con `[merge]` (como `merge.rs`) para que el issue siga activo (`merging`) tras abrir
    // el PR y reciba eventos del PR.
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             required_checks = [{{ name = \"build\", app_id = {CI_APP} }}]\n\
             [merge]\n\
             credential = \"github-merge\"\n\
             method = \"squash\"\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let routing_fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules/fixtures/routing.toml");
    s.config.routing_file = Some(routing_fixture);
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.github_self_logins = vec!["ak-bot".into()];
    s.config.merge_poll_interval = Duration::ZERO;
    s.config.push_webhook_grace = Duration::from_secs(600);
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH", "ghs_E2ePlanToken0123456789abcdef");
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_MERGE", "ghs_MergeToken0123456789abcdef");

    // Emitimos webhooks de push propio mientras corre el verificador `github_checks` (E8-S7).
    let push_pool = app.clone();
    let push_task = tokio::spawn(async move {
        loop {
            let mut conn = push_pool.acquire().await.unwrap();
            let ev = CanonicalEvent {
                id: EventId::from_uuid(Uuid::now_v7()),
                tenant_id: TenantId::INTERNAL,
                source: EventSource::Github,
                kind: EventKind::new("push"),
                dedupe_key: DedupeKey::new(format!("github:push:{}", Uuid::now_v7())),
                correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
                occurred_at: chrono::Utc::now(),
                subject: Subject {
                    repo: Some("acme/api".into()),
                    self_actor: true,
                    ..Subject::default()
                },
                payload: json!({
                    "ref": "refs/heads/main",
                    "after": "1111111111111111111111111111111111111111",
                }),
                raw_ref: RawRef::new("github:delivery/push"),
            };
            let _ = events::append(&mut conn, &ev).await;
            drop(conn);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });

    let issue_id = new_issue_with_repo(&app, "Feature desde akctl", "b", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    // Wake 1: crea PR #1, vincula `github:pr:acme/api#1` y pasa a `merging`.
    let tick1 = w.tick().await.unwrap();
    assert_eq!(tick1.runs.len(), 1);
    assert_eq!(tick1.runs[0].issue_state, Some(IssueState::Merging));
    assert_eq!(
        tick1.runs[0].published_pr,
        Some(PublishedPr::Created {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );

    // Llega `pr_review.submitted` (changes_requested) para el PR #1 desde GitHub.
    {
        let mut conn = app.acquire().await.unwrap();
        let review_ev = CanonicalEvent {
            id: EventId::from_uuid(Uuid::now_v7()),
            tenant_id: TenantId::INTERNAL,
            source: EventSource::Github,
            kind: EventKind::new("pr_review.submitted"),
            dedupe_key: DedupeKey::new("github:delivery:review-1"),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            occurred_at: chrono::Utc::now(),
            subject: Subject {
                repo: Some("acme/api".into()),
                pr: Some(1),
                self_actor: false,
                ..Subject::default()
            },
            payload: json!({
                "state": "changes_requested",
                "author": "mikel",
                "author_trusted": true,
                "body_empty": false,
                "body": "Agregar un test más",
                "html_url": "https://github.com/acme/api/pull/1#pullrequestreview-1"
            }),
            raw_ref: RawRef::new("github:delivery/review-1"),
        };
        events::append(&mut conn, &review_ev).await.unwrap();
    }

    // Wake 2: el router asocia `pr_review.submitted` al MISMO issue (sin crear otro),
    // `merge_step` reencola por evento pendiente y, una vez vencida la ventana de agrupación de
    // revisiones, la segunda corrida reutiliza el PR #1.
    let tick2 = w.tick().await.unwrap();
    let run2 = if let Some(r) = tick2.runs.first() {
        r.clone()
    } else {
        sqlx::query("UPDATE jobs SET not_before = NULL WHERE issue_id = $1 AND state = 'queued'")
            .bind(issue_id.as_uuid())
            .execute(&pool)
            .await
            .unwrap();
        let tick3 = w.tick().await.unwrap();
        assert_eq!(tick3.runs.len(), 1);
        tick3.runs[0].clone()
    };
    push_task.abort();

    let total_issues: i64 = sqlx::query_scalar("SELECT count(*) FROM issues")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        total_issues, 1,
        "el evento del PR debe asociarse al issue original y no crear otro"
    );

    assert_eq!(run2.issue_id, issue_id);
    assert_eq!(
        run2.published_pr,
        Some(PublishedPr::Reused {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        }),
        "run2={run2:?}"
    );
    // `POST /pulls` se llamó una sola vez en toda la vida del issue.
    assert_eq!(forge.lock().unwrap().post_count, 1);

    let mut conn = app.acquire().await.unwrap();
    let fps = issues::list_fingerprints(&mut conn, issue_id)
        .await
        .unwrap();
    assert_eq!(fps.len(), 1);

    let review_linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issue_events ie
         JOIN events e ON e.id = ie.event_id
         WHERE ie.issue_id = $1 AND e.kind = 'pr_review.submitted'",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(review_linked, 1);

    // El veredicto del segundo wake informa `pr_action = "reused"`.
    let check = run2
        .verdict
        .as_ref()
        .unwrap()
        .checks
        .iter()
        .find(|c| c.name == "publish")
        .unwrap();
    assert_eq!(check.evidence["pr"], 1);
    assert_eq!(check.evidence["pr_action"], "reused");
}

/// H2: `Worker::new` rechaza al arrancar si algún repo con `publish_credential` y origen `https://`
/// no corresponde al host de `AK_GITHUB_API_URL`, y acepta los tres casos válidos (loopback, mismo
/// host GHE y `api.` + host del origen).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_new_rejects_mismatched_forge_host_and_accepts_valid_three_cases(pool: PgPool) {
    let app = app_pool(&pool).await;
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let make_registry = |origin: &str| {
        let toml = format!(
            "[repos.\"acme/api\"]\n\
             origin = \"{origin}\"\n\
             default_branch = \"main\"\n\
             publish_credential = \"gh-publish\"\n"
        );
        RepoRegistry::parse(&toml).unwrap()
    };

    // 1. Mismatch: origen de otra forja vs `https://api.github.com` → rechazado al arrancar.
    let tmp = TempDir::new().unwrap();
    let mut s = setup("success", None);
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = make_registry("https://gitlab.example.com/acme/api.git");
    s.config.repos_dir = Some(tmp.path().join("repos"));
    s.config.github_api_url = "https://api.github.com".to_owned();
    let err = ak_worker::Worker::new(s.config, app.clone(), ak_scheduler::Metrics::new().unwrap())
        .await
        .err()
        .expect("debe rechazar host incompatible al arrancar");
    assert!(
        err.to_string().contains("no corresponde al origen"),
        "error inesperado: {err}"
    );

    // 2. Los tres casos válidos arrancan sin error:
    //    (a) loopback; (b) mismo host (GHE); (c) `api.` + host del origen.
    for (origin, api_url) in [
        (
            "https://gitlab.example.com/acme/api.git",
            "http://127.0.0.1:9",
        ),
        (
            "https://ghe.example.com/acme/api.git",
            "https://ghe.example.com/api/v3",
        ),
        ("https://github.com/acme/api.git", "https://api.github.com"),
    ] {
        let sub = TempDir::new().unwrap();
        let mut s_ok = setup("success", None);
        s_ok.config.policies_dir = policies.path().to_path_buf();
        s_ok.config.repos = make_registry(origin);
        s_ok.config.repos_dir = Some(sub.path().join("repos"));
        s_ok.config.github_api_url = api_url.to_owned();
        assert!(
            ak_worker::Worker::new(
                s_ok.config,
                app.clone(),
                ak_scheduler::Metrics::new().unwrap()
            )
            .await
            .is_ok(),
            "debe aceptar origin={origin} con api_url={api_url}"
        );
    }
}

/// H2 en la corrida: si el host de la forja configurada en el worker no corresponde al origen del
/// repo, tras el `push` no se envía el token a la forja y el issue se bloquea con
/// `push_failed` / `pr_forge_host_mismatch` (con `published_commit` ya registrado).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runtime_forge_host_mismatch_blocks_without_calling_forge(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let token = "ghs_PrHostMismatchToken0123456789abcdef";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let issue_id =
        new_issue_with_repo(&app, "Fix con host incompatible", "cuerpo", "acme/api").await;

    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));
    // Forja que apunta a otro host (no coincide con `github.com`): debe fallar antes de salir a red.
    w.set_publish_forge(
        ak_verifiers::forge::GithubForge::new("https://api.otra-forja.invalid").unwrap(),
    );

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let rep = &tick.runs[0];
    assert_eq!(rep.issue_state, Some(IssueState::Blocked));
    assert!(rep.published_commit.is_some());
    assert_eq!(rep.published_pr, None);

    // La forja falsa no recibió ninguna petición.
    assert_eq!(forge.lock().unwrap().get_count, 0);
    assert_eq!(forge.lock().unwrap().post_count, 0);

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
    )
    .bind(format!("repo.push_failed:{}", rep.run_id))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "pr_forge_host_mismatch");
    assert_eq!(payload["attempts"], 0);
    assert_eq!(payload["commit"].as_str(), rep.published_commit.as_deref());

    // Credencial revocada igualmente.
    let revoked_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials_issued WHERE run_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(rep.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revoked_count, 1);
}

/// H3: un PR abierto con `head.repo = null` (fork borrado) NO se adopta: el worker crea el propio;
/// y si la forja responde 422 "already exists" sin ningún PR válido del repo, falla cerrado con
/// `pr_open_failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn foreign_pr_with_null_head_repo_is_not_adopted(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let token = "ghs_PrNullHeadRepoToken0123456789abcdef";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    // Caso A: hay un PR #999 con `head.repo = null` → NO se adopta, se crea el PR #1 propio.
    let issue_a = new_issue_with_repo(&app, "No adoptar fork borrado", "cuerpo", "acme/api").await;
    forge.lock().unwrap().raw_foreign_prs.push(json!({
        "number": 999,
        "state": "open",
        "head": {
            "ref": format!("ak/issue-{issue_a}"),
            "sha": "1111111111111111111111111111111111111111",
            "repo": null
        },
        "base": { "ref": "main", "sha": "0000000000000000000000000000000000000000" }
    }));

    let tick_a = w.tick().await.unwrap();
    assert_eq!(tick_a.runs.len(), 1);
    assert_eq!(
        tick_a.runs[0].published_pr,
        Some(PublishedPr::Created {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );
    assert_eq!(forge.lock().unwrap().post_count, 1);

    // Caso B: `head.repo = null` y `POST /pulls` responde 422 "already exists" → falla cerrado.
    let issue_b = new_issue_with_repo(
        &app,
        "Fork borrado + 422 already exists",
        "cuerpo",
        "acme/api",
    )
    .await;
    {
        let mut st = forge.lock().unwrap();
        st.raw_foreign_prs = vec![json!({
            "number": 888,
            "state": "open",
            "head": {
                "ref": format!("ak/issue-{issue_b}"),
                "sha": "1111111111111111111111111111111111111111",
                "repo": null
            },
            "base": { "ref": "main", "sha": "0000000000000000000000000000000000000000" }
        })];
        st.post_script.push_back((
            422,
            Some(json!({
                "message": "Validation Failed",
                "errors": [{ "message": "A pull request already exists" }]
            })),
            false,
        ));
    }
    let tick_b = w.tick().await.unwrap();
    assert_eq!(tick_b.runs.len(), 1);
    assert_eq!(tick_b.runs[0].issue_state, Some(IssueState::Blocked));
    assert_eq!(tick_b.runs[0].published_pr, None);
    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
    )
    .bind(format!("repo.push_failed:{}", tick_b.runs[0].run_id))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "pr_open_failed");
}

/// H5: un 403 con `x-ratelimit-remaining: 0` se reintenta como falla pasajera y termina creando
/// el PR en el intento siguiente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forbidden_403_rate_limit_retries_and_succeeds(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    {
        let mut st = forge.lock().unwrap();
        st.post_script.push_back((
            403,
            Some(json!({ "message": "API rate limit exceeded" })),
            false,
        ));
        st.post_headers
            .push_back(vec![("x-ratelimit-remaining".into(), "0".into())]);
    }
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let token = "ghs_PrRateLimit403Token0123456789abcdef";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir);
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let _issue_id =
        new_issue_with_repo(&app, "Reintentar 403 rate limit", "cuerpo", "acme/api").await;

    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    assert_eq!(tick.runs[0].issue_state, Some(IssueState::AwaitingPr));
    assert_eq!(
        tick.runs[0].published_pr,
        Some(PublishedPr::Created {
            number: 1,
            fingerprint: "github:pr:acme/api#1".to_owned(),
        })
    );
    assert_eq!(forge.lock().unwrap().post_count, 2);
}

/// T-18e (test 1 con `publish_credential`): corrida con `diff` de raíz y `publish_credential`
/// (con foto nueva y sin cambios locales): pasa, publica el PR y `evidence.worktree_tree` es el
/// árbol de `saved_commit`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_worktree_tree_matches_saved_commit_with_publish_credential(pool: PgPool) {
    let app = app_pool(&pool).await;
    let role_toml = format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[verifiers]]\n\
         name = \"diff\"\n\
         kind = \"diff\"\n\
         base = \"main\"\n\
         max_files = 10\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    );
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;
    let token = "ghs_T18ePublishMatchToken0123456789abc";
    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    for (label, scenario, with_write) in [
        ("con foto nueva", "eval_write", true),
        ("sin cambios locales", "success", false),
    ] {
        let mut s = setup(scenario, None);
        write_role(&s.roles, &role_toml);
        let tmp = TempDir::new().unwrap();
        let (remote, _base_sha) = init_bare_remote(tmp.path());
        let wrapper = write_https_git_wrapper(tmp.path(), &remote);
        let repos_dir = tmp.path().join("repos");
        let policies = temp_policies_granting("gh-publish");

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.repos = registry_https("acme/api", "gh-publish");
        s.config.repos_dir = Some(repos_dir.clone());
        s.config.github_api_url = forge_url.clone();
        s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);
        if with_write {
            s.config.agent_env = s
                .config
                .agent_env
                .clone()
                .with("FAKE_EVAL_PATH", "patch.txt")
                .with("FAKE_EVAL_TEXT", "cambio publicado\n");
            s.config
                .allowed_env
                .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));
        }

        let _issue_id = new_issue_with_repo(
            &app,
            &format!("T-18e publish {label}"),
            "cuerpo",
            "acme/api",
        )
        .await;
        let mut w = worker(&app, s.config.clone()).await;
        w.set_repo_git_bin(wrapper.clone());
        w.set_publish_git_bin(wrapper);

        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs.len(), 1, "{label}: {tick:?}");
        let run = &tick.runs[0];
        assert_eq!(
            run.issue_state,
            Some(IssueState::AwaitingPr),
            "{label}: {run:?}"
        );
        assert!(run.published_pr.is_some(), "{label}: debe publicar el PR");
        let saved = run.saved_commit.as_deref().expect("saved_commit");
        let mirror = repos_dir.join("acme/api.git");
        let expected_tree = git_ok(&mirror, &["rev-parse", &format!("{saved}^{{tree}}")]);

        let verdict: Value =
            sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
                .bind(run.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(verdict["passed"], true, "{label}: {verdict}");
        let diff_check = verdict["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "diff")
            .expect("check diff");
        assert_eq!(
            diff_check["evidence"]["worktree_tree"], expected_tree,
            "{label}: {diff_check}"
        );
    }
}

/// T-18e (tests 2 y 5b punta a punta): si `.home` se reemplaza por un archivo regular en la raíz,
/// `repo_save` lo excluye de `saved_commit` pero `DiffCheck` sí lo cuenta e incluye en `wt_tree` →
/// falla con `snapshot_mismatch` con ambos árboles en la evidencia y no se publica ni se abre PR.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn snapshot_mismatch_from_file_home_blocks_publish_and_records_both_trees(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             max_files = 10\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;
    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    // Envoltorio sobre `fake-claude` que, al salir el agente, reemplaza `.home` por un archivo
    // regular (simulando un agente que deja `.home` como archivo en la raíz).
    let claude_wrapper = tmp.path().join("fake-claude-file-home.sh");
    let real_claude = s.config.claude_bin.clone();
    std::fs::write(
        &claude_wrapper,
        format!(
            "#!/bin/sh\n\
             '{real}' \"$@\"\n\
             rc=$?\n\
             if [ \"$1\" != '--version' ] && [ \"$1\" != '--help' ] && [ -d .home ]; then\n\
               rm -rf .home\n\
               printf 'soy-un-archivo\\n' > .home\n\
             fi\n\
             exit $rc\n",
            real = real_claude.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&claude_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    let token = "ghs_T18eMismatchToken0123456789abcdef";
    s.config.claude_bin = claude_wrapper;
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let issue_id = new_issue_with_repo(&app, "T-18e .home archivo", "cuerpo", "acme/api").await;
    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let run = &tick.runs[0];
    assert_eq!(
        run.published_pr, None,
        "no debe abrir PR tras snapshot_mismatch"
    );
    assert_eq!(
        forge.lock().unwrap().post_count,
        0,
        "no debe tocar la forja"
    );
    let saved = run.saved_commit.as_deref().expect("saved_commit");
    let mirror = repos_dir.join("acme/api.git");
    let expected_tree = git_ok(&mirror, &["rev-parse", &format!("{saved}^{{tree}}")]);

    // Nada empujado al remoto bare.
    let remote_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    let remote_check = git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &remote_ref])
        .output()
        .unwrap();
    assert!(
        !remote_check.status.success(),
        "la rama no debió empujarse al remoto"
    );

    let verdict: Value = sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
        .bind(run.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(verdict["passed"], false, "{verdict}");
    let diff_check = verdict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], false, "{diff_check}");
    assert_eq!(diff_check["reason"], "snapshot_mismatch", "{diff_check}");
    assert_eq!(
        diff_check["evidence"]["expected"], expected_tree,
        "{diff_check}"
    );
    assert_ne!(
        diff_check["evidence"]["worktree_tree"], expected_tree,
        "{diff_check}"
    );
    assert_eq!(diff_check["evidence"]["files"], 1, "{diff_check}");
}

/// T-18e (ronda 2, punto 1 — caso "falta" punta a punta por `Worker::run_job`): repo gestionado,
/// rol con `diff` de raíz y la rama `ak/issue-<id>` del espejo borrada entre el guardado y la
/// verificación (interceptando `resolve_expected_worktree_tree` mediante `repo_git_bin`) → falla
/// cerrado con `snapshot_mismatch` (`expected` nulo) y no se publica ni se abre PR.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn snapshot_mismatch_when_mirror_branch_deleted_between_save_and_verify(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             max_files = 10\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let publish_wrapper = write_https_git_wrapper(tmp.path(), &remote);
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting("gh-publish");
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;
    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let token = "ghs_T18eMissingBranchToken0123456789abc";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config.repos = registry_https("acme/api", "gh-publish");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.github_api_url = forge_url;
    s.config.static_credentials.set("AK_CRED_GH_PUBLISH", token);

    let issue_id = new_issue_with_repo(&app, "T-18e rama borrada", "cuerpo", "acme/api").await;
    let branch_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    let branch_spec = format!("{branch_ref}^{{commit}}");
    let mirror = repos_dir.join("acme/api.git");
    let deleted_marker = tmp.path().join("branch-deleted.marker");

    // Envoltorio de `repo_git_bin`: traduce el remoto HTTPS local y, cuando
    // `resolve_expected_worktree_tree` consulta `refs/heads/ak/issue-<id>^{commit}` en el espejo,
    // borra esa rama justo antes de resolver (simulando borrado/movimiento entre guardado y
    // verificación).
    let repo_wrapper = tmp.path().join("fake-repo-git-delete-branch.sh");
    let repo_script = format!(
        "#!/bin/sh\n\
         set -eu\n\
         saw_rev_parse=0\n\
         saw_branch_spec=0\n\
         replaced=0\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"rev-parse\" ]; then saw_rev_parse=1; fi\n\
           if [ \"$arg\" = \"{branch_spec}\" ]; then saw_branch_spec=1; fi\n\
           if [ \"$arg\" = \"{HTTPS_ORIGIN}\" ]; then\n\
             set -- \"$@\" \"{remote}\"\n\
             replaced=1\n\
           else\n\
             set -- \"$@\" \"$arg\"\n\
           fi\n\
           shift\n\
         done\n\
         if [ \"$saw_rev_parse\" = \"1\" ] && [ \"$saw_branch_spec\" = \"1\" ]; then\n\
           if git --git-dir=\"{mirror}\" show-ref --verify --quiet \"{branch_ref}\"; then\n\
             git --git-dir=\"{mirror}\" update-ref -d \"{branch_ref}\"\n\
             : > \"{marker}\"\n\
           fi\n\
         fi\n\
         if [ \"$replaced\" = \"1\" ]; then\n\
           export GIT_ALLOW_PROTOCOL=file\n\
         fi\n\
         exec git \"$@\"\n",
        remote = remote.display(),
        mirror = mirror.display(),
        marker = deleted_marker.display(),
    );
    std::fs::write(&repo_wrapper, repo_script).unwrap();
    std::fs::set_permissions(&repo_wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut w = worker(&app, s.config.clone()).await;
    w.set_repo_git_bin(repo_wrapper);
    w.set_publish_git_bin(publish_wrapper);

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let run = &tick.runs[0];
    assert!(
        deleted_marker.exists(),
        "el envoltorio debió borrar {branch_ref} en el espejo entre guardado y verificación"
    );
    assert!(
        run.saved_commit.is_some(),
        "save_run_branch debió guardar el commit antes del borrado: {run:?}"
    );
    assert_eq!(
        run.published_pr, None,
        "no debe abrir PR cuando falta la rama en el espejo"
    );
    assert_eq!(
        forge.lock().unwrap().post_count,
        0,
        "no debe tocar la forja"
    );

    // Nada empujado al remoto bare.
    let remote_check = git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &branch_ref])
        .output()
        .unwrap();
    assert!(
        !remote_check.status.success(),
        "la rama no debió empujarse al remoto"
    );

    let verdict: Value = sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
        .bind(run.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(verdict["passed"], false, "{verdict}");
    let diff_check = verdict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], false, "{diff_check}");
    assert_eq!(diff_check["reason"], "snapshot_mismatch", "{diff_check}");
    assert!(
        diff_check["evidence"]["expected"].is_null(),
        "expected debe ser null cuando falta la rama del espejo: {diff_check}"
    );
    assert!(
        diff_check["evidence"]["worktree_tree"].is_string(),
        "worktree_tree medido debe quedar en la evidencia: {diff_check}"
    );
}
