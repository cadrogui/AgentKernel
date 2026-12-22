#![forbid(unsafe_code)]
//! Punta a punta de la verificación en dos fases por `Worker::run_job` (T-18a, ADR-0074 §5.1,
//! ADR-0075 §5): verificadores locales → escaneo de secretos → `push`/PR → verificadores remotos
//! (`github_checks`) → cierre, bajo el mismo lease de verificación y la misma vigilancia de parada.
//!
//! Todas las carreras (parada de emergencia y pérdida de lease durante la espera del CI) y la
//! comprobación de orden se disparan desde hitos deterministas en la forja falsa, nunca con
//! temporizadores. Nunca se usa la API real ni la red.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueId,
    IssueState, RawRef, RiskClass, Subject, TenantId,
};
use ak_policy::repos::RepoRegistry;
use ak_store::issues::{self, BlockReason, RequeueReason};
use ak_store::{PgPool, credentials, events, platform_halts};
use ak_verifiers::FailReason;
use ak_worker::PublishedPr;
use ak_worker::repo::issue_branch_name;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::StatusCode;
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
const PUBLISH_CRED: &str = "github-publish";
/// Tope e intervalo largos para los tests de corte durante la espera del CI (H3): si la espera
/// cancelable no funcionara, el test tardaría al menos un intervalo completo (60 s) en vez de
/// volver enseguida. El tope es mayor al intervalo para que `ForgeChecks::verify` entre en la
/// espera entre sondeos.
const LONG_CI_POLL_SECS: u64 = 60;
const LONG_CI_TIMEOUT_SECS: u64 = 120;
const LONG_CI_POLL: Duration = Duration::from_secs(LONG_CI_POLL_SECS);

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

fn remote_branch_sha(bare_remote: &Path, branch: &str) -> Option<String> {
    let out = git_cmd(
        bare_remote,
        &[
            "--git-dir",
            bare_remote.to_str().unwrap(),
            "rev-parse",
            "--verify",
            &format!("refs/heads/{branch}^{{commit}}"),
        ],
    )
    .output()
    .expect("ejecutar git rev-parse");
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        None
    }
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
            scope: json!({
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

async fn new_issue_with_repo(
    owner: &PgPool,
    app: &PgPool,
    title: &str,
    repo: &str,
    risk: RiskClass,
) -> IssueId {
    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea de prueba T-18a".into(),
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
    let mut conn = app.acquire().await.unwrap();
    let id = issues::request(&mut conn, &req).await.unwrap().id;
    if risk != RiskClass::R1 {
        let risk_str = match risk {
            RiskClass::R0 => "R0",
            RiskClass::R1 => "R1",
            RiskClass::R2 => "R2",
            RiskClass::R3 => "R3",
        };
        sqlx::query("UPDATE issues SET risk_class = $1::risk_class WHERE id = $2")
            .bind(risk_str)
            .bind(id.as_uuid())
            .execute(owner)
            .await
            .unwrap();
    }
    id
}

/// Registra un webhook de `push` firmado (`self_actor = true`) para simular la llegada del evento
/// de la forja dentro de la ventana de la corrida.
async fn append_self_push(app: &PgPool, repo: &str, git_ref: &str, after: &str) {
    let push = CanonicalEvent {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source: EventSource::Github,
        kind: EventKind::new("push"),
        dedupe_key: DedupeKey::new(Uuid::now_v7().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject {
            repo: Some(repo.to_owned()),
            self_actor: true,
            ..Subject::default()
        },
        payload: json!({ "ref": git_ref, "after": after, "deleted": false }),
        raw_ref: RawRef::new("github:delivery/push"),
    };
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &push).await.unwrap();
}

fn role_toml(verifiers: &str) -> String {
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n\
         {verifiers}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 10\n"
    )
}

#[derive(Clone)]
struct StoredPr {
    number: u64,
    head: String,
    base: String,
    sha: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CiMode {
    Green,
    Red,
    Pending,
}

struct ForgeState {
    prs: Vec<StoredPr>,
    next_pr: u64,
    pr_get_count: usize,
    pr_post_count: usize,
    ci_calls: usize,
    /// SHAs exactos que pidió `ForgeChecks` a `GET /commits/{sha}/check-runs`.
    ci_shas: Vec<String>,
    ci_mode: CiMode,
    /// Si se configura, en la primera consulta de CI comprueba si la rama ya existe en el remoto.
    check_remote_on_first_ci: Option<(PathBuf, String)>,
    remote_sha_at_first_ci: Option<Option<String>>,
    pr_count_at_first_ci: Option<usize>,
    /// Hito: se notifica al recibir la primera consulta de CI.
    on_first_ci_hit: Option<Arc<Notify>>,
    /// Hito (hit, resume): en la primera consulta de CI, notifica `hit` y espera `resume` antes
    /// de responder (permite inyectar webhooks antes de la segunda mirada sin temporizadores).
    on_first_ci_wait: Option<(Arc<Notify>, Arc<Notify>)>,
    /// Hito (hit, resume): en la primera llamada a `GET /pulls`, notifica `hit` y espera `resume`.
    on_first_pr_list: Option<(Arc<Notify>, Arc<Notify>)>,
}

impl Default for ForgeState {
    fn default() -> Self {
        Self {
            prs: Vec::new(),
            next_pr: 0,
            pr_get_count: 0,
            pr_post_count: 0,
            ci_calls: 0,
            ci_shas: Vec::new(),
            ci_mode: CiMode::Green,
            check_remote_on_first_ci: None,
            remote_sha_at_first_ci: None,
            pr_count_at_first_ci: None,
            on_first_ci_hit: None,
            on_first_ci_wait: None,
            on_first_pr_list: None,
        }
    }
}

type Forge = Arc<Mutex<ForgeState>>;

#[derive(Deserialize)]
struct ListQuery {
    head: Option<String>,
    base: Option<String>,
}

async fn start_fake_forge(forge: Forge) -> String {
    async fn check_runs(
        State(f): State<Forge>,
        AxPath((_owner, _repo, sha)): AxPath<(String, String, String)>,
    ) -> axum::Json<Value> {
        let (mode, hit, wait) = {
            let mut st = f.lock().unwrap();
            let is_first = st.ci_calls == 0;
            st.ci_calls += 1;
            st.ci_shas.push(sha);
            if is_first {
                st.pr_count_at_first_ci = Some(st.prs.len());
                if let Some((remote, branch)) = st.check_remote_on_first_ci.clone() {
                    st.remote_sha_at_first_ci = Some(remote_branch_sha(&remote, &branch));
                }
            }
            let hit = if is_first {
                st.on_first_ci_hit.take()
            } else {
                None
            };
            let wait = if is_first {
                st.on_first_ci_wait.take()
            } else {
                None
            };
            (st.ci_mode, hit, wait)
        };
        if let Some(n) = hit {
            n.notify_one();
        }
        if let Some((hit, resume)) = wait {
            hit.notify_one();
            resume.notified().await;
        }
        let runs = match mode {
            CiMode::Green => json!([{
                "name": "build",
                "status": "completed",
                "conclusion": "success",
                "app": { "id": CI_APP },
            }]),
            CiMode::Red => json!([{
                "name": "build",
                "status": "completed",
                "conclusion": "failure",
                "app": { "id": CI_APP },
            }]),
            CiMode::Pending => json!([{
                "name": "build",
                "status": "in_progress",
                "conclusion": null,
                "app": { "id": CI_APP },
            }]),
        };
        axum::Json(json!({ "total_count": 1, "check_runs": runs }))
    }

    async fn list_pulls(
        State(f): State<Forge>,
        Query(q): Query<ListQuery>,
    ) -> axum::response::Response {
        let pr_hook = {
            let mut st = f.lock().unwrap();
            let is_first = st.pr_get_count == 0;
            st.pr_get_count += 1;
            if is_first {
                st.on_first_pr_list.take()
            } else {
                None
            }
        };
        if let Some((hit, resume)) = pr_hook {
            hit.notify_one();
            resume.notified().await;
        }
        let st = f.lock().unwrap();
        let wanted_head = q
            .head
            .as_deref()
            .and_then(|h| h.split_once(':').map(|(_, b)| b));
        let wanted_base = q.base.as_deref();
        let items: Vec<Value> = st
            .prs
            .iter()
            .filter(|p| {
                wanted_head.is_none_or(|h| p.head == h) && wanted_base.is_none_or(|b| p.base == b)
            })
            .map(|p| {
                json!({
                    "number": p.number,
                    "state": "open",
                    "head": {
                        "ref": p.head,
                        "sha": p.sha,
                        "repo": { "full_name": "acme/api" },
                    },
                    "base": {
                        "ref": p.base,
                        "sha": "0000000000000000000000000000000000000000",
                    },
                })
            })
            .collect();
        (StatusCode::OK, axum::Json(Value::Array(items))).into_response()
    }

    #[derive(Deserialize)]
    struct CreatePrBody {
        head: String,
        base: String,
    }

    async fn create_pull(
        State(f): State<Forge>,
        axum::Json(body): axum::Json<CreatePrBody>,
    ) -> axum::response::Response {
        let mut st = f.lock().unwrap();
        st.pr_post_count += 1;
        st.next_pr += 1;
        let number = st.next_pr;
        let head_sha = "0000000000000000000000000000000000000000";
        st.prs.push(StoredPr {
            number,
            head: body.head.clone(),
            base: body.base.clone(),
            sha: head_sha.to_owned(),
        });
        (
            StatusCode::CREATED,
            axum::Json(json!({
                "number": number,
                "state": "open",
                "head": {
                    "ref": body.head,
                    "sha": head_sha,
                    "repo": { "full_name": "acme/api" },
                },
                "base": {
                    "ref": body.base,
                    "sha": "0000000000000000000000000000000000000000",
                },
            })),
        )
            .into_response()
    }

    let app = axum::Router::new()
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(check_runs),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(list_pulls).post(create_pull),
        )
        .with_state(forge);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn configure_managed_worker(
    s: &common::Setup,
    policies: &TempDir,
    repos_dir: &Path,
    forge_url: &str,
) -> ak_worker::WorkerConfig {
    let mut cfg = s.config.clone();
    cfg.policies_dir = policies.path().to_path_buf();
    cfg.repos = registry_https("acme/api", PUBLISH_CRED);
    cfg.repos_dir = Some(repos_dir.to_path_buf());
    cfg.github_api_url = forge_url.to_owned();
    cfg.ci_poll_interval = Duration::from_millis(50);
    cfg.static_credentials
        .set("AK_CRED_GITHUB_PUBLISH", "ghs_tok_publish_t18a_test");
    cfg.allowed_env.push("FAKE_EVAL_PATH".to_owned());
    cfg.allowed_env.push("FAKE_EVAL_TEXT".to_owned());
    cfg
}

async fn build_managed_worker(
    pool: &PgPool,
    cfg: ak_worker::WorkerConfig,
    git_wrapper: &Path,
) -> ak_worker::Worker {
    let mut w = worker(pool, cfg).await;
    w.set_repo_git_bin(git_wrapper.to_path_buf());
    w.set_publish_git_bin(git_wrapper.to_path_buf());
    w.set_publish_retry_backoff(Duration::from_millis(5));
    w
}

/// 1. Orden completo en repo gestionado con CI: al llegar la primera consulta al CI falso, la
/// rama ya está en el remoto y el PR ya está abierto; queda en `awaiting_pr` con los checks en
/// orden.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn full_order_pushes_and_opens_pr_before_first_ci_query_and_awaits_pr(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Agregar cambio con CI",
        "acme/api",
        RiskClass::R1,
    )
    .await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState {
        check_remote_on_first_ci: Some((bare_remote.clone(), branch.clone())),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"test -f cambio.txt\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "hola mundo\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(
        report.issue_state,
        Some(IssueState::AwaitingPr),
        "{report:?}"
    );
    let published_sha = report.published_commit.clone().expect("commit publicado");
    assert_ne!(published_sha, base_sha);
    assert!(matches!(
        report.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));

    // Hito: en la PRIMERA consulta al CI falso, la rama ya estaba en el remoto con el SHA exacto,
    // el PR ya estaba abierto y el CI consultó exactamente el `published_commit` de la corrida
    // sin ningún webhook de `push` simulado (T-18b).
    {
        let st = forge.lock().unwrap();
        assert!(st.ci_calls >= 1);
        assert_eq!(st.ci_shas, vec![published_sha.clone()]);
        assert_eq!(st.pr_count_at_first_ci, Some(1));
        assert_eq!(
            st.remote_sha_at_first_ci
                .as_ref()
                .and_then(|o| o.as_deref()),
            Some(published_sha.as_str()),
            "al recibir la primera consulta al CI, el remoto aún no tenía la rama publicada"
        );
    }

    // Orden de los checks en el veredicto: local → secret_scan → publish → ci.
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
    let names: Vec<&str> = verdict.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["local-ok", "secret_scan", "publish", "ci"]);
}

/// 2. Fase local fallida: remoto sin rama, ninguna credencial emitida, cero consultas al CI y
/// cero PR.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn local_failure_skips_scan_credentials_push_pr_and_ci(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(&pool, &app, "Falla local", "acme/api", RiskClass::R1).await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-fail\"\n\
             kind = \"command\"\n\
             run = \"exit 1\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "hola\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(report.issue_state, Some(IssueState::Queued));
    assert!(report.published_commit.is_none());
    assert!(report.published_pr.is_none());
    assert!(remote_branch_sha(&bare_remote, &branch).is_none());
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials_issued")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(issued, 0);
    {
        let st = forge.lock().unwrap();
        assert_eq!(st.ci_calls, 0);
        assert_eq!(st.pr_get_count, 0);
        assert_eq!(st.pr_post_count, 0);
    }
    let verdict = report.verdict.expect("veredicto");
    assert!(!verdict.passed);
    assert_eq!(verdict.reasons(), vec![FailReason::ExitCode]);
}

/// 3. `check_risk` de un verificador remoto (`github_checks` sin `required_checks` en R2) falla
/// en la fase local: sin publicar, sin credencial y sin consultar el CI.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn remote_check_risk_failure_blocks_publish_and_skips_ci(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Cambio R2 sin checks",
        "acme/api",
        RiskClass::R2,
    )
    .await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "r2\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(report.issue_state, Some(IssueState::Queued));
    assert!(report.published_commit.is_none());
    assert!(remote_branch_sha(&bare_remote, &branch).is_none());
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials_issued")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(issued, 0);
    {
        let st = forge.lock().unwrap();
        assert_eq!(st.ci_calls, 0);
        assert_eq!(st.pr_get_count, 0);
        assert_eq!(st.pr_post_count, 0);
    }
    let verdict = report.verdict.expect("veredicto");
    assert!(!verdict.passed);
    assert_eq!(verdict.reasons(), vec![FailReason::Unverifiable]);
    assert_eq!(
        verdict.checks[1].evidence["error"],
        "required_checks_missing"
    );
}

/// 4. Secreto detectado en el escaneo previo a publicar: issue bloqueado en `secret_detected`,
/// sin publicar y sin consultar el CI.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn secret_detected_skips_ci(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id =
        new_issue_with_repo(&pool, &app, "Secreto filtrado", "acme/api", RiskClass::R1).await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "fuga.txt");
    cfg.agent_env.set(
        "FAKE_EVAL_TEXT",
        "token = ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
    );

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    let mut conn = app.acquire().await.unwrap();
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.block_reason, Some(BlockReason::SecretDetected));
    assert!(remote_branch_sha(&bare_remote, &branch).is_none());
    let st = forge.lock().unwrap();
    assert_eq!(st.ci_calls, 0);
    assert_eq!(st.pr_get_count, 0);
    assert_eq!(st.pr_post_count, 0);
}

/// 5. `push` fallido (non-fast-forward en el remoto): issue bloqueado en `push_failed` y cero
/// consultas al CI.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn push_failure_skips_ci(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id =
        new_issue_with_repo(&pool, &app, "Push divergente", "acme/api", RiskClass::R1).await;
    let branch = issue_branch_name(issue_id);

    // Sembramos una rama divergente en el remoto con el mismo nombre para provocar `non_fast_forward`.
    let diverge = tmp.path().join("diverge");
    std::fs::create_dir_all(&diverge).unwrap();
    git_ok(&diverge, &["init", "--quiet", "-b", "main"]);
    std::fs::write(diverge.join("otro.txt"), "divergente\n").unwrap();
    git_ok(&diverge, &["add", "otro.txt"]);
    git_ok(&diverge, &["commit", "--quiet", "-m", "divergente"]);
    git_ok(
        &diverge,
        &[
            "push",
            "--quiet",
            bare_remote.to_str().unwrap(),
            &format!("HEAD:refs/heads/{branch}"),
        ],
    );

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "hola\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    let mut conn = app.acquire().await.unwrap();
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.block_reason, Some(BlockReason::PushFailed));
    let st = forge.lock().unwrap();
    assert_eq!(st.ci_calls, 0);
    assert_eq!(st.pr_get_count, 0);
    assert_eq!(st.pr_post_count, 0);
}

/// 6. Rol sin verificador remoto: publica, abre PR y queda en `awaiting_pr`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn role_without_ci_publishes_and_awaits_pr(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id =
        new_issue_with_repo(&pool, &app, "Sin CI remoto", "acme/api", RiskClass::R1).await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"test -f cambio.txt\"\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "sin ci\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(
        report.issue_state,
        Some(IssueState::AwaitingPr),
        "{report:?}"
    );
    let published = report.published_commit.expect("commit publicado");
    assert_ne!(published, base_sha);
    assert_eq!(remote_branch_sha(&bare_remote, &branch), Some(published));
    assert!(matches!(
        report.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed);
    let names: Vec<&str> = verdict.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["local-ok", "secret_scan", "publish"]);
    assert_eq!(forge.lock().unwrap().ci_calls, 0);
}

/// 7. Parada de emergencia durante la espera del CI (disparada desde el hito de la primera
/// consulta): corta la verificación (`verifying → queued`, `platform_halted`, sin veredicto ni
/// intento, preservando `published_commit` y `published_pr` en el `RunReport`) y al reanudar
/// repite de forma idempotente reutilizando el mismo PR.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn emergency_halt_during_ci_wait_cuts_verification_and_resumes_idempotently(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id =
        new_issue_with_repo(&pool, &app, "Parada en CI", "acme/api", RiskClass::R1).await;

    let ci_hit = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        ci_mode: CiMode::Pending,
        on_first_ci_hit: Some(Arc::clone(&ci_hit)),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(&format!(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = {LONG_CI_TIMEOUT_SECS}\n"
        )),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.ci_poll_interval = LONG_CI_POLL;
    cfg.halt_poll_interval = Duration::from_millis(50);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "parada\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;

    let op_pool = ak_store::connect_with(
        ak_store::operator_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let halt_trigger = tokio::spawn(async move {
        let hit = tokio::select! {
            () = ci_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return false;
        }
        let mut conn = op_pool.acquire().await.unwrap();
        let outcome = platform_halts::halt(
            &mut conn,
            TenantId::INTERNAL,
            &HumanId::new("mikel"),
            "incidente durante CI",
            &json!({"channel": "direct_db"}),
        )
        .await
        .unwrap();
        assert!(outcome.changed, "la parada tenía que hacer efecto");
        true
    });

    let started = Instant::now();
    let report1 = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("primer reporte");
    let elapsed = started.elapsed();
    tick_done.notify_one();
    assert!(
        halt_trigger.await.unwrap(),
        "el hito de la primera consulta al CI nunca ocurrió antes de que tick() volviera"
    );
    assert!(
        elapsed < LONG_CI_POLL / 4,
        "la parada tardó {elapsed:?} (intervalo {LONG_CI_POLL:?}): no cortó la espera cancelable del CI"
    );

    assert_eq!(report1.issue_state, Some(IssueState::Queued));
    assert!(report1.verdict.is_none());
    assert!(report1.published_commit.is_some());
    assert!(matches!(
        report1.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    let verifications_after_halt: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(verifications_after_halt, 0);
    {
        let mut conn = app.acquire().await.unwrap();
        let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(rec.state, IssueState::Queued);
        assert_eq!(rec.requeue_reason, Some(RequeueReason::PlatformHalted));
        assert_eq!(rec.attempts, 0);
    }

    // Reanudamos la plataforma y pasamos el CI falso a verde: el segundo wake reutiliza el PR #1
    // sin duplicarlo y cierra el issue en `done`.
    {
        let op_pool = ak_store::connect_with(
            ak_store::operator_options_for(&pool.connect_options()).unwrap(),
            1,
        )
        .await
        .unwrap();
        let mut conn = op_pool.acquire().await.unwrap();
        let resumed = platform_halts::resume(
            &mut conn,
            TenantId::INTERNAL,
            &HumanId::new("mikel"),
            Some("resuelto"),
            &json!({"channel": "direct_db"}),
        )
        .await
        .unwrap();
        assert!(resumed.changed);
    }
    forge.lock().unwrap().ci_mode = CiMode::Green;

    let report2 = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("segundo reporte");

    assert_eq!(report2.issue_state, Some(IssueState::AwaitingPr));
    assert!(matches!(
        report2.published_pr,
        Some(PublishedPr::Reused { number: 1, .. })
    ));
    let verdict2 = report2.verdict.expect("veredicto tras reanudar");
    assert!(verdict2.passed, "{verdict2:?}");
    let st = forge.lock().unwrap();
    assert_eq!(st.prs.len(), 1, "no debe duplicar el PR al reanudar");
    assert_eq!(st.pr_post_count, 1);
}

/// 8. Pérdida de lease durante la espera del CI (disparada desde el hito de la primera consulta):
/// corta el CI y no registra veredicto ni escribe nada más en nombre de un lease ajeno.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_during_ci_wait_aborts_without_recording_verdict(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Lease perdido en CI",
        "acme/api",
        RiskClass::R1,
    )
    .await;

    let ci_hit = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        ci_mode: CiMode::Pending,
        on_first_ci_hit: Some(Arc::clone(&ci_hit)),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(&format!(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = {LONG_CI_TIMEOUT_SECS}\n"
        )),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.ci_poll_interval = LONG_CI_POLL;
    // Lease holgado para que no venza solo durante escaneo/push/PR; el latido corre cada ttl/3 (3 s)
    // y detecta la eliminación del lease en una fracción clara de `LONG_CI_WAIT`.
    cfg.lease_ttl = Duration::from_secs(9);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "lease\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;

    let owner_pool = pool.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let steal_lease = tokio::spawn(async move {
        let hit = tokio::select! {
            () = ci_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return false;
        }
        let deleted = sqlx::query("DELETE FROM verification_leases")
            .execute(&owner_pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(
            deleted, 1,
            "debía existir exactamente un lease de verificación vivo al entrar al CI"
        );
        true
    });

    let started = Instant::now();
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte");
    let elapsed = started.elapsed();
    tick_done.notify_one();
    let stole = steal_lease.await.unwrap();

    assert!(
        stole,
        "el hito de la primera consulta al CI nunca ocurrió antes de que tick() volviera"
    );
    assert!(
        elapsed < LONG_CI_POLL / 4,
        "la pérdida de lease tardó {elapsed:?} (intervalo {LONG_CI_POLL:?}): no cortó la espera cancelable del CI"
    );
    assert!(report.lease_lost, "debía marcar lease_lost: {report:?}");
    let verdict = report.verdict.as_ref().expect("veredicto en el reporte");
    assert!(
        !verdict.passed,
        "veredicto con lease perdido no puede estar en verde: {verdict:?}"
    );
    assert!(
        verdict.reasons().contains(&FailReason::VerificationLost),
        "el veredicto debía llevar VerificationLost: {verdict:?}"
    );
    assert!(report.published_commit.is_some());
    assert!(matches!(
        report.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    let verifications_count: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        verifications_count, 0,
        "no debe escribir veredicto con lease perdido"
    );
    let mut conn = app.acquire().await.unwrap();
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.state, IssueState::Verifying);
}

/// 9. Lease perdido entre fases (durante `push`/PR, antes de entrar a la fase remota; H1):
/// el CI no recibe consultas, no se escribe veredicto en la base y `report.verdict` no queda en
/// verde (`passed == false`, con `FailReason::VerificationLost`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_between_phases_marks_report_verdict_failed(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Lease perdido entre fases",
        "acme/api",
        RiskClass::R1,
    )
    .await;

    let pr_hit = Arc::new(Notify::new());
    let pr_resume = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        on_first_pr_list: Some((Arc::clone(&pr_hit), Arc::clone(&pr_resume))),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"true\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.lease_ttl = Duration::from_secs(30);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "entre fases\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;

    let owner_pool = pool.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let steal_between_phases = tokio::spawn(async move {
        let hit = tokio::select! {
            () = pr_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return false;
        }
        let deleted = sqlx::query("DELETE FROM verification_leases")
            .execute(&owner_pool)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(
            deleted, 1,
            "debía existir exactamente un lease de verificación vivo durante la apertura del PR"
        );
        pr_resume.notify_one();
        true
    });

    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte");
    tick_done.notify_one();
    assert!(
        steal_between_phases.await.unwrap(),
        "el hito de GET /pulls nunca ocurrió antes de que tick() volviera"
    );

    assert!(report.lease_lost, "debía marcar lease_lost: {report:?}");
    let verdict = report.verdict.as_ref().expect("veredicto en el reporte");
    assert!(
        !verdict.passed,
        "report.verdict no puede quedar en verde con la fase remota pendiente: {verdict:?}"
    );
    assert!(
        verdict.reasons().contains(&FailReason::VerificationLost),
        "report.verdict debía incluir VerificationLost: {verdict:?}"
    );
    assert_eq!(
        forge.lock().unwrap().ci_calls,
        0,
        "el CI no debe consultarse si el lease se perdió entre fases"
    );
    let verifications_count: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(verifications_count, 0);
    let mut conn = app.acquire().await.unwrap();
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.state, IssueState::Verifying);
}

/// 10. Caso central (H3): CI en rojo después de publicar → veredicto fallido registrado, issue
/// de vuelta en la cola con un intento contado y `published_commit` registrado → segundo wake con
/// un cambio nuevo → `push` avanza la rama, PR #1 reutilizado (cero PR nuevos) → CI en verde →
/// `awaiting_pr`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn red_ci_after_publish_requeues_and_second_wake_reuses_pr_and_awaits_pr(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "CI en rojo y segundo wake",
        "acme/api",
        RiskClass::R1,
    )
    .await;
    let branch = issue_branch_name(issue_id);

    let forge = Arc::new(Mutex::new(ForgeState {
        ci_mode: CiMode::Red,
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"test -f cambio.txt\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg1 = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg1.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg1.agent_env.set("FAKE_EVAL_TEXT", "primer intento\n");

    // Wake 1: locales en verde → push + PR #1 → CI en rojo → veredicto fallido, issue a `queued`
    // con 1 intento contado y `published_commit` registrado en la base.
    let mut w1 = build_managed_worker(&pool, cfg1.clone(), &wrapper).await;
    let report1 = w1
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte wake 1");

    assert_eq!(report1.issue_state, Some(IssueState::Queued), "{report1:?}");
    let sha1 = report1.published_commit.clone().expect("commit wake 1");
    assert_ne!(sha1, base_sha);
    assert_eq!(remote_branch_sha(&bare_remote, &branch), Some(sha1.clone()));
    assert!(matches!(
        report1.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    let verdict1 = report1.verdict.expect("veredicto wake 1");
    assert!(!verdict1.passed, "{verdict1:?}");
    assert_eq!(verdict1.reasons(), vec![FailReason::CiFailed]);
    {
        let mut conn = app.acquire().await.unwrap();
        let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(rec.state, IssueState::Queued);
        assert_eq!(rec.attempts, 1, "el fallo de CI debe contar un intento");
    }
    let db_published_1: Option<String> =
        sqlx::query_scalar("SELECT published_commit FROM runs WHERE id = $1")
            .bind(report1.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(db_published_1.as_deref(), Some(sha1.as_str()));
    let verifications_after_1: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(verifications_after_1, 1);

    // Wake 2: nuevo cambio en la rama + CI en verde → push avanza la rama, PR #1 reutilizado
    // (cero PR nuevos) → `done`.
    forge.lock().unwrap().ci_mode = CiMode::Green;
    let mut cfg2 = cfg1;
    cfg2.agent_env
        .set("FAKE_EVAL_TEXT", "segundo intento arreglado\n");
    let mut w2 = build_managed_worker(&pool, cfg2, &wrapper).await;
    let report2 = w2
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte wake 2");

    assert_eq!(
        report2.issue_state,
        Some(IssueState::AwaitingPr),
        "{report2:?}"
    );
    let sha2 = report2.published_commit.clone().expect("commit wake 2");
    assert_ne!(
        sha2, sha1,
        "el segundo wake debía avanzar la rama con un commit nuevo"
    );
    assert_eq!(remote_branch_sha(&bare_remote, &branch), Some(sha2.clone()));
    assert!(
        matches!(
            report2.published_pr,
            Some(PublishedPr::Reused { number: 1, .. })
        ),
        "el segundo wake debía reutilizar el PR #1: {:?}",
        report2.published_pr
    );
    let verdict2 = report2.verdict.expect("veredicto wake 2");
    assert!(verdict2.passed, "{verdict2:?}");
    let st = forge.lock().unwrap();
    assert_eq!(st.ci_shas, vec![sha1, sha2]);
    assert_eq!(st.prs.len(), 1, "no debe crear un segundo PR");
    assert_eq!(
        st.pr_post_count, 1,
        "cero POST /pulls nuevos en el segundo wake"
    );
}

/// 11. T-18b: con `AK_PUSH_WEBHOOK_GRACE_SECS` mínima (1 s) y una fase local que tarda más que la
/// gracia, el CI igualmente consulta el `published_commit` de la corrida y cierra en `done`
/// aunque ningún webhook de `push` caiga dentro de la ventana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn managed_ci_passes_when_local_phase_exceeds_push_webhook_grace(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let _issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Fase local más larga que la gracia",
        "acme/api",
        RiskClass::R1,
    )
    .await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-slow\"\n\
             kind = \"command\"\n\
             run = \"sleep 1.2 && test -f cambio.txt\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.push_webhook_grace = Duration::from_secs(1);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env
        .set("FAKE_EVAL_TEXT", "tardo mas que la gracia\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte de corrida");

    assert_eq!(
        report.issue_state,
        Some(IssueState::AwaitingPr),
        "{report:?}"
    );
    let published = report.published_commit.clone().expect("commit publicado");
    assert_ne!(published, base_sha);
    {
        let st = forge.lock().unwrap();
        assert_eq!(st.ci_shas, vec![published.clone()]);
    }
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
    let ci = verdict
        .checks
        .iter()
        .find(|c| c.name == "ci")
        .expect("check ci");
    assert_eq!(ci.evidence["sha"], published);
}

/// 12. T-18b: rol con `diff` + CI sobre un repo gestionado, recibiendo el webhook del `push` de
/// la plataforma **dentro** de la ventana (inyectado desde el hito de la primera consulta al CI,
/// antes de `DiffCheck::recheck`): cierra en `done` y no falla con `pushed_commit_missing`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn managed_diff_and_ci_ignores_platform_push_webhook_inside_window(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, base_sha) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Diff más CI con webhook de la plataforma",
        "acme/api",
        RiskClass::R1,
    )
    .await;
    let branch = issue_branch_name(issue_id);

    let ci_hit = Arc::new(Notify::new());
    let ci_resume = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        on_first_ci_wait: Some((Arc::clone(&ci_hit), Arc::clone(&ci_resume))),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             repo = \"acme/api\"\n\
             max_files = 5\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "cambio limpio\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;

    let app_inject = app.clone();
    let forge_inject = Arc::clone(&forge);
    let branch_inject = branch.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let inject = tokio::spawn(async move {
        let hit = tokio::select! {
            () = ci_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return None;
        }
        let sha = forge_inject.lock().unwrap().ci_shas[0].clone();
        append_self_push(
            &app_inject,
            "acme/api",
            &format!("refs/heads/{branch_inject}"),
            &sha,
        )
        .await;
        ci_resume.notify_one();
        Some(sha)
    });

    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte");
    tick_done.notify_one();
    let injected_sha = inject
        .await
        .unwrap()
        .expect("el hito de CI debió inyectar el webhook del push de la plataforma");

    assert_eq!(
        report.issue_state,
        Some(IssueState::AwaitingPr),
        "{report:?}"
    );
    let published = report.published_commit.expect("commit publicado");
    assert_ne!(published, base_sha);
    assert_eq!(injected_sha, published);
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
    let diff = verdict
        .checks
        .iter()
        .find(|c| c.name == "diff")
        .expect("check diff");
    assert_eq!(diff.evidence["pushed"], json!([]));
}

/// 13. T-18b: repo gestionado con verificador de CI y SIN `publish_credential`: falla enseguida y
/// cerrado (`FailReason::MissingRef`, `error = "not_published"`), sin consultar al CI y sin
/// esperar `timeout_secs`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn managed_repo_without_publish_credential_fails_ci_immediately(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);

    let app = app_pool(&pool).await;
    let _issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Repo sin publish_credential",
        "acme/api",
        RiskClass::R1,
    )
    .await;

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"local-ok\"\n\
             kind = \"command\"\n\
             run = \"test -f cambio.txt\"\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 60\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.repos = RepoRegistry::parse(&format!(
        "[repos.\"acme/api\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\n"
    ))
    .unwrap();
    cfg.ci_poll_interval = LONG_CI_POLL;
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "sin publicar\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;
    let started = Instant::now();
    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(10),
        "sin publish_credential el CI debía fallar enseguida sin esperar timeout_secs: tardó {elapsed:?}"
    );
    assert_eq!(report.issue_state, Some(IssueState::Queued), "{report:?}");
    assert!(report.published_commit.is_none());
    assert_eq!(
        forge.lock().unwrap().ci_calls,
        0,
        "no debe consultar al CI si no se publicó nada"
    );
    let verdict = report.verdict.expect("veredicto");
    assert!(!verdict.passed, "{verdict:?}");
    assert_eq!(verdict.reasons(), vec![FailReason::MissingRef]);
    let ci = verdict
        .checks
        .iter()
        .find(|c| c.name == "ci")
        .expect("check ci");
    assert_eq!(ci.evidence["error"], "not_published");
    assert_eq!(ci.evidence["repo"], "acme/api");
}

/// 14. T-18b: en una corrida gestionada, un `push` de la plataforma para OTRO issue del mismo repo
/// durante la corrida no rompe el `diff` (que lee `agent_push_commits`) y el CI verifica el
/// `published_commit` propio de esta corrida. El caso donde el CI sí consulta `agent_pushes`
/// (corrida no gestionada) se prueba en `unmanaged_ci_ignores_platform_push_from_neighbor_managed_issue`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_push_for_another_issue_does_not_affect_ci_or_diff(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    // Corrida previa de otro issue que ya publicó `other_published_sha` en `acme/api`.
    let other_issue =
        new_issue_with_repo(&pool, &app, "Otro issue vecino", "acme/api", RiskClass::R1).await;
    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             repo = \"acme/api\"\n\
             max_files = 5\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg1 = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg1.agent_env.set("FAKE_EVAL_PATH", "vecino.txt");
    cfg1.agent_env.set("FAKE_EVAL_TEXT", "otro issue\n");
    let mut w1 = build_managed_worker(&pool, cfg1.clone(), &wrapper).await;
    let r_other = w1
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("corrida del issue vecino");
    assert_eq!(r_other.issue_state, Some(IssueState::AwaitingPr));
    let other_published_sha = r_other
        .published_commit
        .clone()
        .expect("commit publicado del issue vecino");
    let other_branch = issue_branch_name(other_issue);

    // Ahora corre nuestro issue. Al llegar su primera consulta al CI, inyectamos el webhook del
    // `push` de la plataforma del issue vecino dentro de la ventana de esta corrida.
    let _this_issue = new_issue_with_repo(
        &pool,
        &app,
        "Issue actual con push vecino",
        "acme/api",
        RiskClass::R1,
    )
    .await;
    let ci_hit = Arc::new(Notify::new());
    let ci_resume = Arc::new(Notify::new());
    {
        let mut st = forge.lock().unwrap();
        st.ci_calls = 0;
        st.ci_shas.clear();
        st.on_first_ci_wait = Some((Arc::clone(&ci_hit), Arc::clone(&ci_resume)));
    }
    let mut cfg2 = cfg1;
    cfg2.agent_env.set("FAKE_EVAL_PATH", "actual.txt");
    cfg2.agent_env.set("FAKE_EVAL_TEXT", "este issue\n");
    let mut w2 = build_managed_worker(&pool, cfg2, &wrapper).await;

    let app_inject = app.clone();
    let other_sha_inject = other_published_sha.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let inject = tokio::spawn(async move {
        let hit = tokio::select! {
            () = ci_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return false;
        }
        append_self_push(
            &app_inject,
            "acme/api",
            &format!("refs/heads/{other_branch}"),
            &other_sha_inject,
        )
        .await;
        ci_resume.notify_one();
        true
    });

    let report = w2
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("corrida actual");
    tick_done.notify_one();
    assert!(inject.await.unwrap(), "debía inyectarse el push vecino");

    assert_eq!(
        report.issue_state,
        Some(IssueState::AwaitingPr),
        "{report:?}"
    );
    let this_sha = report.published_commit.expect("commit publicado actual");
    assert_ne!(this_sha, other_published_sha);
    assert_eq!(forge.lock().unwrap().ci_shas, vec![this_sha]);
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
}

/// 15. T-18b: un push PROPIO del agente (no publicado por la plataforma) a otra rama del repo
/// gestionado durante la corrida sigue siendo comparado por `DiffCheck` (falla cerrado con
/// `pushed_commit_missing` si el commit no está en el clon local).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_own_push_to_managed_repo_is_still_checked_by_diff(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    let _issue_id = new_issue_with_repo(
        &pool,
        &app,
        "Push propio del agente en repo gestionado",
        "acme/api",
        RiskClass::R1,
    )
    .await;

    let ci_hit = Arc::new(Notify::new());
    let ci_resume = Arc::new(Notify::new());
    let forge = Arc::new(Mutex::new(ForgeState {
        on_first_ci_wait: Some((Arc::clone(&ci_hit), Arc::clone(&ci_resume))),
        ..ForgeState::default()
    }));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             repo = \"acme/api\"\n\
             max_files = 5\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg.agent_env.set("FAKE_EVAL_PATH", "cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "cambio local\n");

    let mut w = build_managed_worker(&pool, cfg, &wrapper).await;

    let rogue_sha = "deadbeef".repeat(5);
    let app_inject = app.clone();
    let rogue_inject = rogue_sha.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let inject = tokio::spawn(async move {
        let hit = tokio::select! {
            () = ci_hit.notified() => true,
            () = tick_done_watch.notified() => false,
        };
        if !hit {
            return false;
        }
        append_self_push(
            &app_inject,
            "acme/api",
            "refs/heads/rama-propia-agente",
            &rogue_inject,
        )
        .await;
        ci_resume.notify_one();
        true
    });

    let report = w
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("reporte");
    tick_done.notify_one();
    assert!(inject.await.unwrap(), "debía inyectarse el push del agente");

    assert_eq!(report.issue_state, Some(IssueState::Queued), "{report:?}");
    let verdict = report.verdict.expect("veredicto");
    assert!(!verdict.passed, "{verdict:?}");
    let diff = verdict
        .checks
        .iter()
        .find(|c| c.name == "diff")
        .expect("check diff");
    assert!(!diff.passed, "{diff:?}");
    assert_eq!(diff.reason, Some(FailReason::DiffUnavailable));
    assert_eq!(diff.evidence["error"], "pushed_commit_missing");
    assert_eq!(diff.evidence["pushed"], json!([rogue_sha]));
}

/// 16. T-18b H5: corrida **no gestionada** (sin `workspace_repo`) con CI sobre `acme/api` donde
/// el agente empuja con su propia credencial (`agent_sha`), mientras llega dentro de la ventana el
/// webhook del `push` de la plataforma de un issue vecino gestionado del mismo repo
/// (`other_published_sha`). El CI pasa por `agent_pushes`, no se vuelve ambiguo y verifica
/// `agent_sha` cerrando en `done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unmanaged_ci_ignores_platform_push_from_neighbor_managed_issue(pool: PgPool) {
    let tmp = TempDir::new().unwrap();
    let (bare_remote, _) = init_bare_remote(tmp.path());
    let wrapper = write_https_git_wrapper(tmp.path(), &bare_remote);
    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let policies = temp_policies_granting(PUBLISH_CRED);
    register_publish_catalog(&pool, PUBLISH_CRED, "acme/api").await;

    let app = app_pool(&pool).await;
    // 1. Issue vecino gestionado que publica `other_published_sha` en `acme/api`.
    let neighbor_issue = new_issue_with_repo(
        &pool,
        &app,
        "Issue vecino gestionado",
        "acme/api",
        RiskClass::R1,
    )
    .await;
    let neighbor_branch = issue_branch_name(neighbor_issue);

    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(Arc::clone(&forge)).await;

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg1 = configure_managed_worker(&s, &policies, &repos_dir, &forge_url);
    cfg1.agent_env.set("FAKE_EVAL_PATH", "vecino.txt");
    cfg1.agent_env
        .set("FAKE_EVAL_TEXT", "publicado por plataforma\n");
    let mut w1 = build_managed_worker(&pool, cfg1, &wrapper).await;
    let r_neighbor = w1
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("corrida del issue vecino");
    assert_eq!(r_neighbor.issue_state, Some(IssueState::AwaitingPr));
    let other_published_sha = r_neighbor
        .published_commit
        .clone()
        .expect("commit publicado del issue vecino");

    // 2. Issue NO gestionado (`repo: None`) con el mismo rol de CI sobre `acme/api`.
    let unmanaged_issue = {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "Corrida no gestionada con push vecino".into(),
                body: "El agente empuja con su credencial".into(),
                verify_cmd: None,
                max_attempts: 3,
                max_pending_reentries: 3,
                priority: 0,
                objective_id: None,
                repo: None,
                channel: "akctl",
                requested_by: "test".into(),
                event_id: EventId::from_uuid(Uuid::now_v7()),
                correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            },
        )
        .await
        .unwrap()
        .id
    };

    {
        let mut st = forge.lock().unwrap();
        st.ci_calls = 0;
        st.ci_shas.clear();
    }

    let s2 = setup("success", None);
    write_role(
        &s2.roles,
        &role_toml(
            "[[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             [[verifiers.required_checks]]\n\
             name = \"build\"\n\
             app_id = 15368\n",
        ),
    );
    let mut cfg2 = s2.config.clone();
    cfg2.github_api_url = forge_url;
    cfg2.ci_poll_interval = Duration::from_millis(20);
    let mut w2 = ak_worker::Worker::new(cfg2, app.clone(), ak_telemetry::Metrics::new().unwrap())
        .await
        .unwrap();

    // Hito: apenas aparece la corrida del issue no gestionado en `runs`, inyectamos PRIMERO el
    // webhook del `push` de la plataforma del issue vecino y luego el push del agente. Así la
    // primera consulta de `agent_pushes` que ve `agent_sha` también ve `other_published_sha` en
    // `events` dentro de la ventana y sin la exclusión fallaría con `ambiguous_ref`.
    let agent_sha = "cafebabe".repeat(5);
    let app_inject = app.clone();
    let other_sha_inject = other_published_sha.clone();
    let agent_sha_inject = agent_sha.clone();
    let tick_done = Arc::new(Notify::new());
    let tick_done_watch = Arc::clone(&tick_done);
    let inject = tokio::spawn(async move {
        loop {
            let started: i64 = sqlx::query_scalar("SELECT count(*) FROM runs WHERE issue_id = $1")
                .bind(unmanaged_issue.as_uuid())
                .fetch_one(&app_inject)
                .await
                .unwrap();
            if started > 0 {
                break;
            }
            tokio::select! {
                () = tick_done_watch.notified() => return false,
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        append_self_push(
            &app_inject,
            "acme/api",
            &format!("refs/heads/{neighbor_branch}"),
            &other_sha_inject,
        )
        .await;
        append_self_push(
            &app_inject,
            "acme/api",
            "refs/heads/fix-agente",
            &agent_sha_inject,
        )
        .await;
        true
    });

    let report = w2
        .tick()
        .await
        .unwrap()
        .runs
        .into_iter()
        .next()
        .expect("corrida no gestionada");
    tick_done.notify_one();
    assert!(
        inject.await.unwrap(),
        "debían inyectarse los dos webhooks tras crearse la corrida"
    );

    assert_eq!(report.issue_state, Some(IssueState::Done), "{report:?}");
    assert!(report.published_commit.is_none());
    assert_eq!(forge.lock().unwrap().ci_shas, vec![agent_sha.clone()]);
    let verdict = report.verdict.expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
    let ci = verdict
        .checks
        .iter()
        .find(|c| c.name == "ci")
        .expect("check ci");
    assert_eq!(ci.evidence["sha"], agent_sha);
}

/// 17. T-18b H2: al arrancar el worker, un verificador de CI o `diff` cuyo `repo` coincide con
/// una clave del registro de repos salvo por mayúsculas se rechaza con un mensaje que nombra el
/// rol y los dos nombres.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_rejects_verifier_repo_differing_only_in_case_from_registry(pool: PgPool) {
    let app = app_pool(&pool).await;
    let forge = Arc::new(Mutex::new(ForgeState::default()));
    let forge_url = start_fake_forge(forge).await;

    for (kind_label, verifier_toml, bad_repo) in [
        (
            "github_checks",
            "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"Acme/Api\"\n",
            "Acme/Api",
        ),
        (
            "diff",
            "[[verifiers]]\nname = \"diff\"\nkind = \"diff\"\nbase = \"main\"\nrepo = \"ACME/API\"\nmax_files = 5\n",
            "ACME/API",
        ),
    ] {
        let s = setup("success", None);
        write_role(&s.roles, &role_toml(verifier_toml));
        let mut cfg = s.config.clone();
        cfg.repos = RepoRegistry::parse(&format!(
            "[repos.\"acme/api\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\n"
        ))
        .unwrap();
        cfg.github_api_url = forge_url.clone();

        let err = ak_worker::Worker::new(cfg, app.clone(), ak_telemetry::Metrics::new().unwrap())
            .await
            .err()
            .expect("el worker debía rechazar la diferencia de mayúsculas")
            .to_string();
        assert!(
            err.contains(ROLE) && err.contains(bad_repo) && err.contains("acme/api"),
            "{kind_label}: el error debía nombrar rol, {bad_repo:?} y \"acme/api\": {err}"
        );
    }
}
