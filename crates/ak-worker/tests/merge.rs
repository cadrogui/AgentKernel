//! E8-S5 de punta a punta en modo host: un rol con `[merge]` no cierra con el veredicto; el
//! worker decide el merge (PDP), mergea en la forja con una credencial del broker y el issue
//! pasa a `done` solo con el webhook `pr.closed` (merged) de la forja. La forja es un GitHub
//! FALSO local (axum) y el agente el `claude` FALSO: nunca GitHub ni un modelo reales.

mod common;

use std::sync::{Arc, Mutex};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, IssueState,
    RawRef, RiskClass, Subject, TenantId,
};
use ak_store::issues::BlockReason;
use ak_store::merges::{self, MergeState};
use ak_store::{PgPool, events, issues};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use common::{ROLE, app_pool, count, issue, load_credential_catalog, setup, worker, write_role};
use serde_json::{Value, json};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const OTHER_SHA: &str = "fedcba9876543210fedcba9876543210fedcba98";
const SECRET: &str = "ghs_mergeTokenDePrueba0123456789";
const PR: u64 = 12;
const FINGERPRINT: &str = "github:pr:acme/api#12";

#[derive(Default)]
struct ForgeState {
    /// `open`, `closed`.
    state: String,
    merged: bool,
    head: String,
    /// Rama base del PR (por defecto `"main"`).
    base_branch: String,
    files: Vec<String>,
    /// Diff unificado del PR (si es `None`, usa un diff limpio por defecto).
    diff: Option<String>,
    /// Status HTTP para `Accept: application/vnd.github.diff` (200 por defecto; 406 = truncado).
    diff_status: u16,
    /// Renombrados (ruta nueva, ruta anterior).
    renames: Vec<(String, String)>,
    reviews: Vec<Value>,
    /// PRs adicionales que devuelve `/commits/{sha}/pulls` (p. ej. un PR de un fork, T-18b H3).
    extra_commit_prs: Vec<Value>,
    /// Status del PUT de merge (200 por defecto).
    merge_status: u16,
    /// (Authorization, cuerpo) de cada PUT de merge.
    merges: Vec<(String, Value)>,
}

type Forge = Arc<Mutex<ForgeState>>;

fn pr_json(f: &ForgeState) -> Value {
    let base = if f.base_branch.is_empty() {
        "main"
    } else {
        f.base_branch.as_str()
    };
    json!({
        "number": PR,
        "state": f.state,
        "merged": f.merged,
        "head": {"ref": "agente/fix", "sha": f.head, "repo": {"full_name": "acme/api"}},
        "base": {"ref": base, "sha": OTHER_SHA},
    })
}

fn default_clean_diff(files: &[String]) -> String {
    let target = files.first().map(String::as_str).unwrap_or("src/lib.rs");
    if target.ends_with(".tf") {
        format!(
            "--- a/{target}\n+++ b/{target}\n@@ -1,3 +1,3 @@\n resource \"aws_instance\" \"web\" {{\n-  instance_type = \"t3.micro\"\n+  instance_type = \"t3.small\"\n }}\n"
        )
    } else {
        format!("--- a/{target}\n+++ b/{target}\n@@ -1 +1 @@\n-old\n+new\n")
    }
}

fn wants_diff(headers: &HeaderMap) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/vnd.github.diff"))
}

async fn fake_forge(forge: Forge) -> String {
    async fn check_runs() -> axum::Json<Value> {
        axum::Json(json!({
            "total_count": 1,
            "check_runs": [{
                "name": "build", "status": "completed", "conclusion": "success",
                "app": { "id": CI_APP },
            }],
        }))
    }
    async fn pulls_of_commit(
        State(f): State<Forge>,
        Path((_, _, sha)): Path<(String, String, String)>,
    ) -> axum::Json<Value> {
        let f = f.lock().unwrap();
        let mut items = Vec::new();
        if f.head == sha {
            items.push(pr_json(&f));
        }
        items.extend(f.extra_commit_prs.iter().cloned());
        axum::Json(Value::Array(items))
    }
    async fn pull(State(f): State<Forge>, headers: HeaderMap) -> Response {
        let f = f.lock().unwrap();
        if wants_diff(&headers) {
            let status = if f.diff_status == 0 {
                200
            } else {
                f.diff_status
            };
            if status != 200 {
                return (StatusCode::from_u16(status).unwrap(), "diff unavailable").into_response();
            }
            let diff = f
                .diff
                .clone()
                .unwrap_or_else(|| default_clean_diff(&f.files));
            return (StatusCode::OK, diff).into_response();
        }
        axum::Json(pr_json(&f)).into_response()
    }
    async fn files(State(f): State<Forge>) -> axum::Json<Value> {
        let f = f.lock().unwrap();
        axum::Json(Value::Array(
            f.files
                .iter()
                .map(|n| json!({"filename": n, "status": "modified"}))
                .chain(f.renames.iter().map(|(new, old)| {
                    json!({"filename": new, "previous_filename": old, "status": "renamed"})
                }))
                .collect(),
        ))
    }
    async fn reviews(State(f): State<Forge>) -> axum::Json<Value> {
        axum::Json(Value::Array(f.lock().unwrap().reviews.clone()))
    }
    async fn merge(
        State(f): State<Forge>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> (StatusCode, axum::Json<Value>) {
        let mut f = f.lock().unwrap();
        let auth = headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        f.merges.push((auth, body));
        let status = if f.merge_status == 0 {
            200
        } else {
            f.merge_status
        };
        if status == 200 {
            f.merged = true;
            f.state = "closed".into();
            (
                StatusCode::OK,
                axum::Json(json!({"merged": true, "sha": OTHER_SHA})),
            )
        } else {
            (
                StatusCode::from_u16(status).unwrap(),
                axum::Json(json!({"message": "no"})),
            )
        }
    }
    let app = axum::Router::new()
        .route("/repos/{o}/{r}/commits/{sha}/check-runs", get(check_runs))
        .route("/repos/{o}/{r}/commits/{sha}/pulls", get(pulls_of_commit))
        .route("/repos/{o}/{r}/pulls/{n}", get(pull))
        .route("/repos/{o}/{r}/pulls/{n}/files", get(files))
        .route("/repos/{o}/{r}/pulls/{n}/reviews", get(reviews))
        .route("/repos/{o}/{r}/pulls/{n}/merge", put(merge))
        .with_state(forge);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn merge_role(merge: &str) -> String {
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\ntimeout_secs = 5\n\
         required_checks = [{{ name = \"build\", app_id = {CI_APP} }}]\n\
         {merge}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    )
}

/// App de CI que publica el check requerido (E8-S8: un issue R2 o R3 exige `required_checks`
/// atados a su app).
const CI_APP: u64 = 15368;

const MERGE: &str = "[merge]\ncredential = \"github-merge\"\nmethod = \"squash\"\n";

const TEST_MERGE_CEDAR: &str = r#"
@id("auto-merge")
permit (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when {
    context.risk <= 2 &&
    [
        AgentKernel::Role::"dev",
        AgentKernel::Role::"sre",
        AgentKernel::Role::"demo"
    ].contains(principal) &&
    ["acme/api"].contains(resource.name)
};

@id("human-review-paths")
@reason("human_review_required")
forbid (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when { context.human_review && !context.human_approved };

@id("merge-r3-requires-approval")
@reason("approval_required")
forbid (
    principal,
    action == AgentKernel::Action::"merge",
    resource
)
when { context.risk >= 3 };
"#;

const TEST_MERGE_TOML: &str = r#"
[default]
human_review = [
    ".github/**",
    "policies/**",
    "roles/**",
    "migrations/**",
    "infra/prod/**",
    "**/*.pem",
    "**/.env*",
    "**/CODEOWNERS",
]

[[repo]]
name = "acme/api"
allowed_base_branches = ["main"]
approvers = ["ana"]
human_review = ["infra/**", "deploy/**"]
"#;

/// Directorio temporal de políticas de prueba: habilita `acme/api` en `merge.cedar`,
/// configura `allowed_base_branches = ["main"]` y `approvers = ["ana"]` en `merge.toml`,
/// y otorga `github-merge` (más `extra_creds`) al rol `dev` en `credentials.cedar`.
fn test_merge_policies(extra_creds: &[&str], merge_toml: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let repo_policies = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), dir.path().join(entry.file_name())).unwrap();
        }
    }
    std::fs::write(dir.path().join("merge.cedar"), TEST_MERGE_CEDAR).unwrap();
    std::fs::write(
        dir.path().join("merge.toml"),
        merge_toml.unwrap_or(TEST_MERGE_TOML),
    )
    .unwrap();
    let cedar_path = dir.path().join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    let mut granted = vec![
        "\"credential:github-dev\"".to_owned(),
        "\"credential:github-merge\"".to_owned(),
    ];
    for c in extra_creds {
        granted.push(format!("\"credential:{c}\""));
    }
    let updated = cedar.replace(
        r#"["credential:github-dev"].contains(resource.tool)"#,
        &format!("[{}].contains(resource.tool)", granted.join(", ")),
    );
    assert_ne!(cedar, updated);
    std::fs::write(&cedar_path, updated).unwrap();
    dir
}

/// Registra la credencial dedicada `github-merge` en el catálogo de pruebas.
async fn register_merge_credential(pool: &PgPool) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    ak_store::credentials::catalog_set(
        &mut conn,
        &ak_store::credentials::CatalogEntry {
            name: "github-merge".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 600,
            env_var: "GH_MERGE_TOKEN".to_owned(),
            scope: json!({
                "repositories": ["acme/api"],
                "permissions": { "contents": "write", "pull_requests": "write" }
            }),
        },
        "ana",
    )
    .await
    .unwrap();
}

fn github_event(kind: &str, subject: Subject, payload: Value, self_actor: bool) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(uuid::Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source: EventSource::Github,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("github:delivery:{}", uuid::Uuid::now_v7())),
        correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject {
            self_actor,
            ..subject
        },
        payload,
        raw_ref: RawRef::new("github:delivery/x"),
    }
}

fn pr_subject() -> Subject {
    Subject {
        repo: Some("acme/api".into()),
        pr: Some(PR),
        ..Subject::default()
    }
}

/// Lo que haría ingress con un webhook firmado: la app agrega el evento canónico.
async fn webhook(pool: &PgPool, event: CanonicalEvent) -> EventId {
    let app = app_pool(pool).await;
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &event).await.unwrap().id()
}

/// Issue abierto desde un `pr.opened` con el commit del agente (lo que normaliza ingress).
async fn issue_from_pr(pool: &PgPool, risk: RiskClass) -> IssueId {
    let event = github_event(
        "pr.opened",
        pr_subject(),
        json!({ "number": PR, "head_sha": SHA }),
        true,
    );
    let correlation = event.correlation_id;
    let origin = webhook(pool, event).await;
    let app = app_pool(pool).await;
    let mut conn = app.acquire().await.unwrap();
    issues::create(
        &mut conn,
        &issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: "Arreglar el PR 12".into(),
            body: "Que el CI quede en verde".into(),
            priority: 0,
            risk_class: risk,
            fingerprint: Some(FINGERPRINT.into()),
            role: ROLE.into(),
            correlation_id: correlation,
            created_from_event: Some(origin),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

fn open_forge(files: &[&str]) -> Forge {
    Arc::new(Mutex::new(ForgeState {
        state: "open".into(),
        head: SHA.into(),
        files: files.iter().map(|s| (*s).to_owned()).collect(),
        ..ForgeState::default()
    }))
}

/// El webhook del push del agente (E8-S7: `github_checks` verifica el `after` del push propio
/// posterior al arranque de la corrida). Llega una y otra vez mientras vive el test.
struct AgentPushes(tokio::task::JoinHandle<()>);

impl Drop for AgentPushes {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn agent_pushes(app: PgPool) -> AgentPushes {
    AgentPushes(tokio::spawn(async move {
        loop {
            let push = github_event(
                "push",
                Subject {
                    repo: Some("acme/api".into()),
                    ..Subject::default()
                },
                json!({ "ref": "refs/heads/agente/fix", "after": SHA, "deleted": false }),
                true,
            );
            if let Ok(mut conn) = app.acquire().await {
                let _ = events::append(&mut conn, &push).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }))
}

struct Ctx {
    /// Mantiene vivos los directorios temporales.
    _s: common::Setup,
    _policies: tempfile::TempDir,
    _pushes: AgentPushes,
    forge: Forge,
    config: ak_worker::WorkerConfig,
}

async fn ctx_with_merge_toml(pool: &PgPool, files: &[&str], merge_toml: Option<&str>) -> Ctx {
    let s = setup("success", None);
    let policies = test_merge_policies(&[], merge_toml);
    write_role(&s.roles, &merge_role(MERGE));
    load_credential_catalog(pool).await;
    register_merge_credential(pool).await;
    let forge = open_forge(files);
    let mut config = s.config.clone();
    config.policies_dir = policies.path().to_path_buf();
    config.github_api_url = fake_forge(Arc::clone(&forge)).await;
    config
        .static_credentials
        .set("AK_CRED_GITHUB_MERGE", SECRET);
    config.github_self_logins = vec!["ak-bot".into()];
    Ctx {
        _pushes: agent_pushes(app_pool(pool).await),
        _policies: policies,
        _s: s,
        forge,
        config,
    }
}

async fn ctx(pool: &PgPool, files: &[&str]) -> Ctx {
    ctx_with_merge_toml(pool, files, None).await
}

async fn merge_request(pool: &PgPool, id: IssueId) -> merges::MergeRequest {
    let mut conn = pool.acquire().await.unwrap();
    merges::last_for_issue(&mut conn, id)
        .await
        .unwrap()
        .unwrap()
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

fn store_sqlstate(err: &ak_store::StoreError) -> Option<String> {
    match err {
        ak_store::StoreError::Db(db) => sqlstate(db),
        _ => None,
    }
}

/// Criterio 1: verificadores en verde y política de auto-merge → el worker mergea; el issue
/// pasa a `done` solo cuando llega `pr.closed` con `merged` de la forja.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn green_pr_is_merged_by_code_and_done_only_after_the_forge_webhook(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;

    let first = w.tick().await.unwrap();
    assert_eq!(first.runs.len(), 1);
    assert!(first.runs[0].verdict.as_ref().unwrap().passed);
    assert_eq!(first.runs[0].issue_state, Some(IssueState::Merging));
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'issue.done'"
        )
        .await,
        0
    );

    // Vuelta siguiente: decide el PDP y se mergea con la credencial del broker.
    let second = w.tick().await.unwrap();
    assert!(second.runs.is_empty(), "el agente no vuelve a correr");
    {
        let f = c.forge.lock().unwrap();
        assert_eq!(f.merges.len(), 1);
        assert_eq!(f.merges[0].0, format!("Bearer {SECRET}"));
        assert_eq!(f.merges[0].1, json!({"sha": SHA, "merge_method": "squash"}));
    }
    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.pr_number),
        (MergeState::Requested, Some(PR as i64))
    );
    assert_eq!(
        issue(&pool, id).await.state,
        IssueState::Merging,
        "sin webhook no hay done"
    );
    // La credencial del merge quedó registrada, atada al pedido y revocada tras usarse.
    let (bound, revoked): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE revoke_reason = 'merge_done')
         FROM credentials_issued WHERE merge_request_id = $1",
    )
    .bind(mr.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((bound, revoked), (1, 1));
    let decided: i64 = count(
        &pool,
        "SELECT count(*) FROM events WHERE kind = 'policy.decided'
           AND payload ->> 'action' = 'merge' AND payload ->> 'decision' = 'allow'",
    )
    .await;
    assert_eq!(decided, 1);

    // La app no puede cerrar el issue por su cuenta (L-067: guarda en la base).
    let app = app_pool(&pool).await;
    let err = sqlx::query("UPDATE issues SET state = 'done' WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    // Un webhook que no es el del merge (otro commit) no confirma.
    let wrong = webhook(
        &pool,
        github_event(
            "pr.synchronize",
            pr_subject(),
            json!({"merged": true, "head_sha": SHA}),
            false,
        ),
    )
    .await;
    let mut conn = app.acquire().await.unwrap();
    let err = merges::confirm(&mut conn, mr.id, wrong).await.unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("42501"));
    drop(conn);

    // Llega el webhook firmado del merge (la identidad del agente mergeó: self_actor).
    webhook(
        &pool,
        github_event(
            "pr.closed",
            pr_subject(),
            json!({"action": "closed", "number": PR, "merged": true, "head_sha": SHA}),
            true,
        ),
    )
    .await;
    let third = w.tick().await.unwrap();
    assert_eq!(third.merges_settled, 1);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Merged);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'issue.done'"
        )
        .await,
        1
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    // El token nunca llegó al log de eventos (invariante 5).
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(SECRET)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

/// Criterio 2: el PR toca rutas `human_review` → el merge espera a una persona (política, no
/// R3) sin despertar al agente. La aprobación de la identidad del agente no cuenta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn human_review_paths_block_the_merge_until_a_human_approves(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs", "infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::AwaitingReview);
    assert_eq!(mr.reason.as_deref(), Some("human_review_required"));
    let decision = mr.decision.as_ref().unwrap();
    assert_eq!(
        decision["review_patterns"],
        json!(["infra/prod/**", "infra/**"])
    );
    assert_eq!(decision["review_files"], 1);
    assert!(c.forge.lock().unwrap().merges.is_empty());
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    // Sin eventos nuevos del PR, no se vuelve a consultar la forja.
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    // La identidad del agente "aprueba": no es revisión humana.
    c.forge
        .lock()
        .unwrap()
        .reviews
        .push(json!({"user": {"login": "ak-bot"}, "state": "APPROVED", "commit_id": SHA}));
    webhook(
        &pool,
        github_event(
            "pr_review.submitted",
            pr_subject(),
            json!({"state": "approved", "author": "ak-bot"}),
            true,
        ),
    )
    .await;
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());

    // Una persona aprueba el PR en el commit verificado: se mergea sin otra corrida.
    c.forge
        .lock()
        .unwrap()
        .reviews
        .push(json!({"user": {"login": "ana"}, "state": "APPROVED", "commit_id": SHA}));
    webhook(
        &pool,
        github_event(
            "pr_review.submitted",
            pr_subject(),
            json!({"state": "approved", "author": "ana"}),
            false,
        ),
    )
    .await;
    let report = w.tick().await.unwrap();
    assert!(
        report.runs.is_empty(),
        "una aprobación no despierta al agente"
    );
    assert_eq!(c.forge.lock().unwrap().merges.len(), 1);
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Requested);
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
}

/// R3 nunca se autoaprueba: un issue R3 queda bloqueado sin pedir credencial ni mergear.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_r3_issue_is_never_merged_autonomously(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    let id = issue_from_pr(&pool, RiskClass::R3).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let closed = issue(&pool, id).await;
    assert_eq!(closed.state, IssueState::Blocked);
    assert_eq!(closed.block_reason, Some(BlockReason::MergeBlocked));
    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("approval_required"))
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credentials_issued").await,
        0
    );
}

/// El PR se cerró sin merge: el issue queda bloqueado (un humano decide).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_pr_closed_without_merge_blocks_the_issue(pool: PgPool) {
    let c = ctx(&pool, &["infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    webhook(
        &pool,
        github_event(
            "pr.closed",
            pr_subject(),
            json!({"merged": false, "head_sha": SHA}),
            false,
        ),
    )
    .await;
    w.tick().await.unwrap();

    assert_eq!(
        issue(&pool, id).await.block_reason,
        Some(BlockReason::MergeBlocked)
    );
    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("pr_closed"))
    );
}

/// La forja rechaza el merge (la cabeza cambió): bloqueado, sin reintentar a ciegas.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merge_rejected_by_the_forge_blocks_without_retrying(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    c.forge.lock().unwrap().merge_status = 409;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("forge_rejected"))
    );
    assert_eq!(mr.decision.as_ref().unwrap()["forge_status"], 409);
    assert_eq!(c.forge.lock().unwrap().merges.len(), 1);
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
}

/// Sin webhook dentro del tope, el issue no queda en `merging` para siempre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merge_without_confirmation_blocks_after_the_timeout(pool: PgPool) {
    let mut c = ctx(&pool, &["src/lib.rs"]).await;
    c.config.merge_confirm_timeout = std::time::Duration::from_millis(300);
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Requested);

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("merge_unconfirmed"))
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
}

/// Trabajo nuevo mientras espera el merge (un comentario en el PR): vuelve al agente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn new_feedback_while_waiting_for_review_returns_the_issue_to_the_agent(pool: PgPool) {
    let c = ctx(&pool, &["infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    webhook(
        &pool,
        github_event(
            "issue_comment.created",
            pr_subject(),
            json!({"author": "ana", "body": "falta un test", "html_url": "u"}),
            false,
        ),
    )
    .await;
    let report = w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Superseded, Some("pending_events"))
    );
    assert!(report.merges_settled >= 1);
    // Vuelve a la cola con un job para el agente (detrás de la ventana de coalescing de
    // `review`), no a `done`.
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM jobs WHERE state = 'queued'").await,
        1
    );
}

/// Un rol con `[merge]` necesita exactamente un `github_checks` (el commit verificado).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merge_role_without_github_checks_does_not_start(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &merge_role(MERGE)
            .replace(
                "kind = \"github_checks\"\nrepo = \"acme/api\"\n",
                "kind = \"command\"\nrun = \"true\"\n",
            )
            .replace(
                &format!("required_checks = [{{ name = \"build\", app_id = {CI_APP} }}]\n"),
                "",
            ),
    );
    let err = ak_worker::Worker::new(
        s.config.clone(),
        app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("sin github_checks no arranca");
    assert!(err.to_string().contains("github_checks"), "{err}");
}

/// L-340: el tope de emisiones por pedido de la base coincide con el de Rust.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn merge_credential_cap_matches_the_database(pool: PgPool) {
    let def: String =
        sqlx::query_scalar("SELECT pg_get_functiondef('issue_merge_credential(uuid, text, text, text[])'::regprocedure)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        def.contains(&format!(
            "c_max_issues CONSTANT bigint := {};",
            ak_broker::MAX_ISSUES_PER_MERGE
        )),
        "{def}"
    );
}

/// Guardas de la base (L-067, L-350): la credencial de un merge solo para un pedido vivo,
/// nunca R3 y con tope; el pedido no cambia de repo ni se borra.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn merge_credentials_and_requests_are_guarded_by_the_database(pool: PgPool) {
    let c = ctx(&pool, &["infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::AwaitingReview);
    let digest: String = sqlx::query_scalar("SELECT digest FROM policy_versions LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let policies = vec!["credentials/credentials-by-role".to_owned()];
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();

    // R3 nunca, aunque el pedido esté vivo.
    let err =
        ak_store::credentials::issue_merge(&mut conn, mr.id, "vault-admin", &digest, &policies)
            .await
            .unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("42501"));
    // Tope por pedido.
    for _ in 0..ak_broker::MAX_ISSUES_PER_MERGE {
        ak_store::credentials::issue_merge(&mut conn, mr.id, "github-dev", &digest, &policies)
            .await
            .unwrap();
    }
    let err =
        ak_store::credentials::issue_merge(&mut conn, mr.id, "github-dev", &digest, &policies)
            .await
            .unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("54000"));
    // El pedido no cambia de repo ni de commit, y no se borra.
    let err =
        sqlx::query("UPDATE merge_requests SET state = 'pending', pr_number = 99 WHERE id = $1")
            .bind(mr.id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{err}");
    let err = sqlx::query("DELETE FROM merge_requests WHERE id = $1")
        .bind(mr.id)
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    // Un pedido nuevo solo nace para un issue en `merging` con una corrida verificada.
    let err = merges::create(&mut conn, id, mr.run_id, "acme/api", SHA)
        .await
        .unwrap_err();
    assert_eq!(
        store_sqlstate(&err).as_deref(),
        Some("23505"),
        "uno vivo por issue"
    );

    // Bloqueado el pedido, no se emite nada más para él.
    webhook(
        &pool,
        github_event(
            "pr.closed",
            pr_subject(),
            json!({"merged": false, "head_sha": SHA}),
            false,
        ),
    )
    .await;
    w.tick().await.unwrap();
    let err =
        ak_store::credentials::issue_merge(&mut conn, mr.id, "github-dev", &digest, &policies)
            .await
            .unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

// --- QA de E8-S5 ---------------------------------------------------------------------------

/// Renombrar un archivo fuera de una ruta marcada (`policies/x.cedar` → `src/x.cedar`) la
/// toca igual: la forja da la ruta anterior en `previous_filename`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_rename_out_of_a_marked_path_needs_human_review(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    c.forge.lock().unwrap().renames = vec![("src/x.cedar".into(), "policies/x.cedar".into())];
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::AwaitingReview);
    assert_eq!(
        mr.decision.as_ref().unwrap()["review_patterns"],
        json!(["policies/**"])
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// GitHub también lee `docs/CODEOWNERS`: cambiar los dueños del repo pide revisión humana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn codeowners_outside_the_root_needs_human_review(pool: PgPool) {
    let c = ctx(&pool, &["docs/CODEOWNERS"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

fn merged_webhook(self_actor: bool) -> CanonicalEvent {
    github_event(
        "pr.closed",
        pr_subject(),
        json!({"action": "closed", "number": PR, "merged": true, "head_sha": SHA}),
        self_actor,
    )
}

/// El agente mergea por su cuenta (desde otra corrida, con su credencial) un PR que espera
/// revisión humana: la plataforma nunca pidió ese merge, así que no confirma ni cierra el
/// issue (Rust y la guarda de la base).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merge_by_the_agent_that_the_platform_never_attempted_does_not_close_the_issue(
    pool: PgPool,
) {
    let c = ctx(&pool, &["src/lib.rs", "infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::AwaitingReview);

    let event = webhook(&pool, merged_webhook(true)).await;
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let err = merges::confirm(&mut conn, mr.id, event).await.unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("42501"), "{err}");
    assert!(err.to_string().contains("webhook de la forja"), "{err}");
    drop(conn);

    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("merged_outside_platform"))
    );
    let closed = issue(&pool, id).await;
    assert_eq!(closed.state, IssueState::Blocked);
    assert_eq!(closed.block_reason, Some(BlockReason::MergeBlocked));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'issue.done'"
        )
        .await,
        0
    );
}

/// Una persona mergea a mano el PR que esperaba revisión: eso es la revisión humana y cierra.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_human_merge_while_waiting_for_review_closes_the_issue(pool: PgPool) {
    let c = ctx(&pool, &["infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    webhook(&pool, merged_webhook(false)).await;
    w.tick().await.unwrap();
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Merged);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// Sin `AK_GITHUB_SELF_LOGINS`, la aprobación del propio agente contaría como humana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merge_role_without_self_logins_does_not_start(pool: PgPool) {
    let mut c = ctx(&pool, &["src/lib.rs"]).await;
    c.config.github_self_logins.clear();
    let err = ak_worker::Worker::new(
        c.config.clone(),
        app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("sin AK_GITHUB_SELF_LOGINS no arranca");
    assert!(err.to_string().contains("AK_GITHUB_SELF_LOGINS"), "{err}");
}

/// Se quita `[merge]` del rol con un issue en `merging`: no queda trabado para siempre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_merging_issue_is_blocked_when_no_role_merges_any_more(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    drop(w);

    write_role(&c._s.roles, &merge_role(""));
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("role_without_merge"))
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// T-13b (ADR-0075 §4 y §5): si la parada entra entre `merge_step` (`Evaluate`) y
/// `Broker::issue_for_merge`, la denegación `platform_halted` del broker es un reintento
/// transitorio (`MergeResolution::Retry`), nunca `MergeResolution::Block`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn broker_platform_halted_during_merge_retries_instead_of_blocking(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;

    // Primera vuelta: corre el agente y pasa a `merging` con un `merge_request` en `Pending`.
    w.tick().await.unwrap();
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::Pending);

    // Instalamos un trigger de un solo disparo: cuando `merge_step` reclama el pedido para
    // `Evaluate` (actualiza `next_attempt_at` de `merge_requests`), dispara `halt_platform` en la
    // base justo antes de que `Merger::evaluate` pida la credencial al broker.
    sqlx::query(
        "CREATE OR REPLACE FUNCTION test_halt_before_merge_broker() RETURNS trigger
         LANGUAGE plpgsql
         SECURITY DEFINER
         SET search_path = pg_catalog, public, pg_temp AS $$
         BEGIN
             IF NEW.state = 'pending' AND NEW.next_attempt_at > OLD.next_attempt_at THEN
                 PERFORM public.halt_platform(
                     NEW.tenant_id, 'ana', 'parada justo antes del broker de merge', '{}'::jsonb
                 );
             END IF;
             RETURN NEW;
         END
         $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TRIGGER test_halt_before_merge_broker
         AFTER UPDATE OF next_attempt_at ON merge_requests
         FOR EACH ROW EXECUTE FUNCTION test_halt_before_merge_broker()",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Segunda vuelta: `merge_step` reclama `Evaluate`, el trigger para el tenant, el PDP permite
    // y el broker niega con `platform_halted`. `merge.rs` debe reintentar, nunca bloquear.
    w.tick().await.unwrap();

    sqlx::query("DROP TRIGGER test_halt_before_merge_broker ON merge_requests")
        .execute(&pool)
        .await
        .unwrap();

    assert_eq!(
        issue(&pool, id).await.state,
        IssueState::Merging,
        "platform_halted del broker nunca debe bloquear el issue"
    );
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::Pending);
    assert!(c.forge.lock().unwrap().merges.is_empty());

    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events
         WHERE kind = 'broker.denied' AND payload ->> 'reason' = 'platform_halted'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied, 1);

    // Al reanudar y vencer `next_attempt_at`, el merge avanza normalmente.
    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::resume(
            &mut op,
            TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            None,
            &json!({}),
        )
        .await
        .unwrap();
    }
    sqlx::query("UPDATE merge_requests SET next_attempt_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();

    w.tick().await.unwrap();
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Requested);
    assert_eq!(c.forge.lock().unwrap().merges.len(), 1);
}

/// T-18b (ADR-0074 §5.5, ADR-0052): merge autónomo de punta a punta sobre un repo gestionado:
/// publica → abre el PR y vincula la huella `github:pr:acme/api#1` → CI en verde sobre el
/// `published_commit` exacto (sin simular webhook de `push`) → `merging` → merge con ese `sha` →
/// webhook `pr.closed` (enrutado también por la tabla de ruteo) → `done` sin despertar un job de
/// más y liberando la huella activa.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn managed_repo_publishes_opens_pr_verifies_ci_merges_and_closes_done_without_extra_wake(
    pool: PgPool,
) {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path as FsPath;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use ak_policy::repos::RepoRegistry;
    use ak_store::credentials;
    use ak_worker::PublishedPr;
    use ak_worker::repo::issue_branch_name;
    use axum::extract::Query;
    use serde::Deserialize;
    use tempfile::TempDir;

    const HTTPS_ORIGIN: &str = "https://github.com/acme/api.git";
    const PUBLISH_CRED: &str = "github-publish";

    fn git_ok(dir: &FsPath, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            .stdin(Stdio::null())
            .output()
            .expect("ejecutar git");
        assert!(
            out.status.success(),
            "git {args:?} falló: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    let tmp = TempDir::new().unwrap();
    let bare_remote = tmp.path().join("remote.git");
    std::fs::create_dir_all(&bare_remote).unwrap();
    git_ok(
        &bare_remote,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    );
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "--quiet", "-b", "main"]);
    std::fs::write(seed.join("README.md"), "base\n").unwrap();
    git_ok(&seed, &["add", "README.md"]);
    git_ok(&seed, &["commit", "--quiet", "-m", "inicial"]);
    let base_sha = git_ok(&seed, &["rev-parse", "HEAD"]);
    git_ok(
        &seed,
        &[
            "push",
            "--quiet",
            bare_remote.to_str().unwrap(),
            "main:main",
        ],
    );

    let wrapper = tmp.path().join("fake-https-git.sh");
    std::fs::write(
        &wrapper,
        format!(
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
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Políticas temporales que habilitan `github-publish` junto a `github-merge`.
    let policies = test_merge_policies(&[PUBLISH_CRED], None);

    // Catálogo de credenciales: `github-merge` (merge) y `github-publish` (publicación).
    load_credential_catalog(&pool).await;
    register_merge_credential(&pool).await;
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
                name: PUBLISH_CRED.to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_TOKEN".to_owned(),
                scope: json!({
                    "repositories": ["acme/api"],
                    "permissions": { "contents": "write", "pull_requests": "write" }
                }),
            },
            "ana",
        )
        .await
        .unwrap();
    }

    #[derive(Default)]
    struct ManagedForgeState {
        bare_remote: std::path::PathBuf,
        pr_number: Option<u64>,
        pr_head_branch: String,
        pr_head_sha: String,
        pr_state: String,
        pr_merged: bool,
        ci_shas: Vec<String>,
        merges: Vec<(String, Value)>,
    }
    type ManagedForge = Arc<Mutex<ManagedForgeState>>;

    let mf: ManagedForge = Arc::new(Mutex::new(ManagedForgeState {
        bare_remote: bare_remote.clone(),
        ..ManagedForgeState::default()
    }));

    #[derive(Deserialize)]
    struct ListQuery {
        head: Option<String>,
    }
    #[derive(Deserialize)]
    struct CreatePrBody {
        head: String,
        base: String,
    }

    async fn m_check_runs(
        State(f): State<ManagedForge>,
        Path((_, _, sha)): Path<(String, String, String)>,
    ) -> axum::Json<Value> {
        f.lock().unwrap().ci_shas.push(sha);
        axum::Json(json!({
            "total_count": 1,
            "check_runs": [{
                "name": "build", "status": "completed", "conclusion": "success",
                "app": { "id": CI_APP },
            }],
        }))
    }
    async fn m_list_pulls(
        State(f): State<ManagedForge>,
        Query(q): Query<ListQuery>,
    ) -> axum::Json<Value> {
        let st = f.lock().unwrap();
        let wanted = q
            .head
            .as_deref()
            .and_then(|h| h.split_once(':').map(|(_, b)| b));
        if let Some(n) = st.pr_number
            && st.pr_state == "open"
            && wanted.is_none_or(|b| b == st.pr_head_branch)
        {
            return axum::Json(json!([{
                "number": n,
                "state": st.pr_state,
                "merged": st.pr_merged,
                "head": {
                    "ref": st.pr_head_branch,
                    "sha": st.pr_head_sha,
                    "repo": { "full_name": "acme/api" },
                },
                "base": { "ref": "main", "sha": OTHER_SHA },
            }]));
        }
        axum::Json(json!([]))
    }
    async fn m_create_pull(
        State(f): State<ManagedForge>,
        axum::Json(body): axum::Json<CreatePrBody>,
    ) -> (StatusCode, axum::Json<Value>) {
        let mut st = f.lock().unwrap();
        let sha = git_ok(
            &st.bare_remote,
            &[
                "--git-dir",
                st.bare_remote.to_str().unwrap(),
                "rev-parse",
                &format!("refs/heads/{}^{{commit}}", body.head),
            ],
        );
        st.pr_number = Some(1);
        st.pr_head_branch = body.head.clone();
        st.pr_head_sha = sha.clone();
        st.pr_state = "open".into();
        st.pr_merged = false;
        (
            StatusCode::CREATED,
            axum::Json(json!({
                "number": 1,
                "state": "open",
                "merged": false,
                "head": {
                    "ref": body.head,
                    "sha": sha,
                    "repo": { "full_name": "acme/api" },
                },
                "base": { "ref": body.base, "sha": OTHER_SHA },
            })),
        )
    }
    async fn m_pulls_of_commit(
        State(f): State<ManagedForge>,
        Path((_, _, sha)): Path<(String, String, String)>,
    ) -> axum::Json<Value> {
        let st = f.lock().unwrap();
        if let Some(n) = st.pr_number
            && st.pr_head_sha == sha
        {
            return axum::Json(json!([{
                "number": n,
                "state": st.pr_state,
                "merged": st.pr_merged,
                "head": {
                    "ref": st.pr_head_branch,
                    "sha": st.pr_head_sha,
                    "repo": { "full_name": "acme/api" },
                },
                "base": { "ref": "main", "sha": OTHER_SHA },
            }]));
        }
        axum::Json(json!([]))
    }
    async fn m_pull(State(f): State<ManagedForge>, headers: HeaderMap) -> Response {
        if wants_diff(&headers) {
            return (
                StatusCode::OK,
                "--- /dev/null\n+++ b/src/cambio.txt\n@@ -0,0 +1 @@\n+hola\n",
            )
                .into_response();
        }
        let st = f.lock().unwrap();
        axum::Json(json!({
            "number": st.pr_number.unwrap_or(1),
            "state": st.pr_state,
            "merged": st.pr_merged,
            "head": {
                "ref": st.pr_head_branch,
                "sha": st.pr_head_sha,
                "repo": { "full_name": "acme/api" },
            },
            "base": { "ref": "main", "sha": OTHER_SHA },
        }))
        .into_response()
    }
    async fn m_files() -> axum::Json<Value> {
        axum::Json(json!([{ "filename": "src/cambio.txt", "status": "added" }]))
    }
    async fn m_reviews() -> axum::Json<Value> {
        axum::Json(json!([]))
    }
    async fn m_merge(
        State(f): State<ManagedForge>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<Value>,
    ) -> (StatusCode, axum::Json<Value>) {
        let mut st = f.lock().unwrap();
        let auth = headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        st.merges.push((auth, body));
        st.pr_merged = true;
        st.pr_state = "closed".into();
        (
            StatusCode::OK,
            axum::Json(json!({ "merged": true, "sha": OTHER_SHA })),
        )
    }

    let forge_app = axum::Router::new()
        .route("/repos/{o}/{r}/commits/{sha}/check-runs", get(m_check_runs))
        .route("/repos/{o}/{r}/commits/{sha}/pulls", get(m_pulls_of_commit))
        .route(
            "/repos/{o}/{r}/pulls",
            get(m_list_pulls).post(m_create_pull),
        )
        .route("/repos/{o}/{r}/pulls/{n}", get(m_pull))
        .route("/repos/{o}/{r}/pulls/{n}/files", get(m_files))
        .route("/repos/{o}/{r}/pulls/{n}/reviews", get(m_reviews))
        .route("/repos/{o}/{r}/pulls/{n}/merge", put(m_merge))
        .with_state(Arc::clone(&mf));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, forge_app).await.unwrap() });
    let forge_url = format!("http://{addr}");

    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n\
             [[verifiers]]\n\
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
             required_checks = [{{ name = \"build\", app_id = {CI_APP} }}]\n\
             {MERGE}\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 10\n"
        ),
    );
    let mut cfg = s.config.clone();
    cfg.policies_dir = policies.path().to_path_buf();
    cfg.repos = RepoRegistry::parse(&format!(
        "[repos.\"acme/api\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\npublish_credential = \"{PUBLISH_CRED}\"\n"
    ))
    .unwrap();
    cfg.repos_dir = Some(repos_dir);
    cfg.github_api_url = forge_url;
    cfg.github_self_logins = vec!["ak-bot".into()];
    cfg.static_credentials.set("AK_CRED_GITHUB_MERGE", SECRET);
    cfg.static_credentials
        .set("AK_CRED_GITHUB_PUBLISH", "ghs_publish_merge_t18b_token");
    cfg.allowed_env.push("FAKE_EVAL_PATH".to_owned());
    cfg.allowed_env.push("FAKE_EVAL_TEXT".to_owned());
    cfg.agent_env.set("FAKE_EVAL_PATH", "src/cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "cambio para merge\n");

    let app = app_pool(&pool).await;
    let id = {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "Merge autónomo en repo gestionado".into(),
                body: "Publicar, verificar CI y mergear".into(),
                verify_cmd: None,
                max_attempts: 3,
                max_pending_reentries: 3,
                priority: 0,
                objective_id: None,
                repo: Some("acme/api".into()),
                channel: "akctl",
                requested_by: "test".into(),
                event_id: EventId::from_uuid(uuid::Uuid::now_v7()),
                correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
            },
        )
        .await
        .unwrap()
        .id
    };

    let mut w = worker(&pool, cfg).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    // Vuelta 1: publica → abre PR #1 y vincula `github:pr:acme/api#1` → CI en verde sobre el
    // commit publicado → `merging` con `merge_requests.head_sha = published_commit`.
    let tick1 = w.tick().await.unwrap();
    let report = tick1.runs.into_iter().next().expect("corrida 1");
    let published_sha = report.published_commit.clone().expect("commit publicado");
    assert_ne!(published_sha, base_sha);
    assert!(matches!(
        report.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    assert_eq!(report.issue_state, Some(IssueState::Merging));
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    assert_eq!(mf.lock().unwrap().ci_shas, vec![published_sha.clone()]);
    assert_eq!(mf.lock().unwrap().pr_head_branch, issue_branch_name(id));

    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.repo, "acme/api");
    assert_eq!(mr.head_sha, published_sha);
    assert_eq!(
        mr.pr_number,
        Some(1),
        "en repo gestionado el pedido de merge nace atado al PR de la plataforma"
    );

    let linked_active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issue_active_fingerprints
         WHERE issue_id = $1 AND fingerprint = 'github:pr:acme/api#1'",
    )
    .bind(id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked_active, 1, "la huella del PR debía quedar activa");

    // Vuelta 2: `merge_step` + `Merger::evaluate` encuentra PR #1 por `published_sha` y hace PUT
    // `/pulls/1/merge` fijando ese `sha`.
    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::Requested);
    assert_eq!(mr.pr_number, Some(1));
    {
        let st = mf.lock().unwrap();
        assert_eq!(st.merges.len(), 1);
        assert_eq!(st.merges[0].0, format!("Bearer {SECRET}"));
        assert_eq!(st.merges[0].1["sha"], published_sha);
        assert_eq!(st.merges[0].1["merge_method"], "squash");
    }

    // Llega el webhook `pr.closed` (merged, mismo commit) — ahora el issue también tiene vinculada
    // la huella `github:pr:acme/api#1`. El router corre en la misma vuelta y debe ignorar `pr.*`
    // sin encolar ningún wake adicional mientras `merge_step` confirma el cierre en `done`.
    webhook(
        &pool,
        github_event(
            "pr.closed",
            Subject {
                repo: Some("acme/api".into()),
                pr: Some(1),
                ..Subject::default()
            },
            json!({ "number": 1, "merged": true, "head_sha": published_sha }),
            true,
        ),
    )
    .await;
    sqlx::query("UPDATE merge_requests SET next_attempt_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();

    let tick3 = w.tick().await.unwrap();
    assert!(
        tick3.runs.is_empty(),
        "la confirmación del merge no debe lanzar otra corrida"
    );
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Merged);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    // La huella activa se liberó al pasar a `done` y no quedó ningún job adicional en cola.
    let active_after_done: i64 =
        sqlx::query_scalar("SELECT count(*) FROM issue_active_fingerprints WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active_after_done, 0);
    let total_jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE issue_id = $1")
        .bind(id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        total_jobs, 1,
        "no debe quedar ningún wake de más tras pr.closed"
    );

    // Una vuelta más confirma que no hay trabajo pendiente ni reentradas.
    let tick4 = w.tick().await.unwrap();
    assert!(tick4.runs.is_empty());
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
}

/// T-18b H3: en un repo no gestionado (donde el pedido de merge nace sin `pr_number` y busca por
/// commit en `open_prs_for_commit`), un PR extra abierto desde un fork con el mismo `head.sha` se
/// ignora y no vuelve ambiguo el pedido (`ambiguous_pr`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn extra_pr_from_fork_does_not_make_merge_ambiguous(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    c.forge.lock().unwrap().extra_commit_prs.push(json!({
        "number": 99,
        "state": "open",
        "merged": false,
        "head": {
            "ref": "rama-fork",
            "sha": SHA,
            "repo": { "full_name": "atacante/api" },
        },
        "base": { "ref": "main", "sha": OTHER_SHA },
    }));
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;

    // Vuelta 1: pasa CI y entra en `merging` sin `pr_number` (repo no gestionado).
    w.tick().await.unwrap();
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.pr_number, None);

    // Vuelta 2: `open_prs_for_commit` descarta el PR #99 del fork y mergea el PR #12 del repo.
    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::Requested);
    assert_eq!(mr.pr_number, Some(i64::try_from(PR).unwrap()));
    assert_eq!(c.forge.lock().unwrap().merges.len(), 1);
}

/// T-18b H3: en un repo gestionado, el pedido de merge nace atado al número de PR que abrió la
/// plataforma (`pr_number = Some(1)`). Si alguien cierra ese PR y queda abierto otro PR (#2) con
/// la misma cabeza hacia otra rama base, el merger **no** adopta ni mergea el PR #2: el pedido
/// queda `blocked` con motivo `pr_closed` (atado al PR #1) y el issue queda `blocked`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn managed_merge_blocks_when_platform_pr_is_closed_even_if_another_pr_has_same_head(
    pool: PgPool,
) {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path as FsPath;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use ak_policy::repos::RepoRegistry;
    use ak_store::credentials;
    use ak_worker::PublishedPr;
    use axum::extract::Query;
    use serde::Deserialize;
    use tempfile::TempDir;

    const HTTPS_ORIGIN: &str = "https://github.com/acme/api.git";
    const PUBLISH_CRED: &str = "github-publish";

    fn git_ok(dir: &FsPath, args: &[&str]) -> String {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        let out = cmd
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
            .stdin(Stdio::null())
            .output()
            .expect("ejecutar git");
        assert!(
            out.status.success(),
            "git {args:?} falló: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    let tmp = TempDir::new().unwrap();
    let bare_remote = tmp.path().join("remote.git");
    std::fs::create_dir_all(&bare_remote).unwrap();
    git_ok(
        &bare_remote,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    );
    let seed = tmp.path().join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "--quiet", "-b", "main"]);
    std::fs::write(seed.join("README.md"), "base\n").unwrap();
    git_ok(&seed, &["add", "README.md"]);
    git_ok(&seed, &["commit", "--quiet", "-m", "inicial"]);
    git_ok(
        &seed,
        &[
            "push",
            "--quiet",
            bare_remote.to_str().unwrap(),
            "main:main",
        ],
    );

    let wrapper = tmp.path().join("fake-https-git.sh");
    std::fs::write(
        &wrapper,
        format!(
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
        ),
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

    let policies = test_merge_policies(&[PUBLISH_CRED], None);

    load_credential_catalog(&pool).await;
    register_merge_credential(&pool).await;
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
                name: PUBLISH_CRED.to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_TOKEN".to_owned(),
                scope: json!({
                    "repositories": ["acme/api"],
                    "permissions": { "contents": "write", "pull_requests": "write" }
                }),
            },
            "ana",
        )
        .await
        .unwrap();
    }

    #[derive(Clone)]
    struct PrRecord {
        number: u64,
        state: String,
        merged: bool,
        head_branch: String,
        head_sha: String,
        base_branch: String,
    }
    #[derive(Default)]
    struct ClosedPlatformPrForgeState {
        bare_remote: std::path::PathBuf,
        prs: Vec<PrRecord>,
        commit_pulls_calls: usize,
        merges: Vec<(u64, Value)>,
    }
    type ClosedForge = Arc<Mutex<ClosedPlatformPrForgeState>>;

    let cf: ClosedForge = Arc::new(Mutex::new(ClosedPlatformPrForgeState {
        bare_remote: bare_remote.clone(),
        ..ClosedPlatformPrForgeState::default()
    }));

    #[derive(Deserialize)]
    struct ListQuery {
        head: Option<String>,
    }
    #[derive(Deserialize)]
    struct CreatePrBody {
        head: String,
        base: String,
    }

    fn pr_value(p: &PrRecord) -> Value {
        json!({
            "number": p.number,
            "state": p.state,
            "merged": p.merged,
            "head": {
                "ref": p.head_branch,
                "sha": p.head_sha,
                "repo": { "full_name": "acme/api" },
            },
            "base": { "ref": p.base_branch, "sha": OTHER_SHA },
        })
    }

    async fn cf_check_runs() -> axum::Json<Value> {
        axum::Json(json!({
            "total_count": 1,
            "check_runs": [{
                "name": "build", "status": "completed", "conclusion": "success",
                "app": { "id": CI_APP },
            }],
        }))
    }
    async fn cf_list_pulls(
        State(f): State<ClosedForge>,
        Query(q): Query<ListQuery>,
    ) -> axum::Json<Value> {
        let st = f.lock().unwrap();
        let wanted = q
            .head
            .as_deref()
            .and_then(|h| h.split_once(':').map(|(_, b)| b));
        let items: Vec<Value> = st
            .prs
            .iter()
            .filter(|p| p.state == "open" && wanted.is_none_or(|b| b == p.head_branch))
            .map(pr_value)
            .collect();
        axum::Json(Value::Array(items))
    }
    async fn cf_create_pull(
        State(f): State<ClosedForge>,
        axum::Json(body): axum::Json<CreatePrBody>,
    ) -> (StatusCode, axum::Json<Value>) {
        let mut st = f.lock().unwrap();
        let sha = git_ok(
            &st.bare_remote,
            &[
                "--git-dir",
                st.bare_remote.to_str().unwrap(),
                "rev-parse",
                &format!("refs/heads/{}^{{commit}}", body.head),
            ],
        );
        let pr = PrRecord {
            number: 1,
            state: "open".into(),
            merged: false,
            head_branch: body.head,
            head_sha: sha,
            base_branch: body.base,
        };
        let resp = pr_value(&pr);
        st.prs.push(pr);
        (StatusCode::CREATED, axum::Json(resp))
    }
    async fn cf_pulls_of_commit(
        State(f): State<ClosedForge>,
        Path((_, _, sha)): Path<(String, String, String)>,
    ) -> axum::Json<Value> {
        let mut st = f.lock().unwrap();
        st.commit_pulls_calls += 1;
        let items: Vec<Value> = st
            .prs
            .iter()
            .filter(|p| p.state == "open" && p.head_sha == sha)
            .map(pr_value)
            .collect();
        axum::Json(Value::Array(items))
    }
    async fn cf_pull(
        State(f): State<ClosedForge>,
        Path((_, _, n)): Path<(String, String, u64)>,
        headers: HeaderMap,
    ) -> Response {
        if wants_diff(&headers) {
            return (
                StatusCode::OK,
                "--- /dev/null\n+++ b/src/cambio.txt\n@@ -0,0 +1 @@\n+hola\n",
            )
                .into_response();
        }
        let st = f.lock().unwrap();
        let pr = st.prs.iter().find(|p| p.number == n).expect("PR existente");
        axum::Json(pr_value(pr)).into_response()
    }
    async fn cf_files() -> axum::Json<Value> {
        axum::Json(json!([{ "filename": "src/cambio.txt", "status": "added" }]))
    }
    async fn cf_reviews() -> axum::Json<Value> {
        axum::Json(json!([]))
    }
    async fn cf_merge(
        State(f): State<ClosedForge>,
        Path((_, _, n)): Path<(String, String, u64)>,
        axum::Json(body): axum::Json<Value>,
    ) -> (StatusCode, axum::Json<Value>) {
        f.lock().unwrap().merges.push((n, body));
        (
            StatusCode::OK,
            axum::Json(json!({ "merged": true, "sha": OTHER_SHA })),
        )
    }

    let forge_app = axum::Router::new()
        .route(
            "/repos/{o}/{r}/commits/{sha}/check-runs",
            get(cf_check_runs),
        )
        .route(
            "/repos/{o}/{r}/commits/{sha}/pulls",
            get(cf_pulls_of_commit),
        )
        .route(
            "/repos/{o}/{r}/pulls",
            get(cf_list_pulls).post(cf_create_pull),
        )
        .route("/repos/{o}/{r}/pulls/{n}", get(cf_pull))
        .route("/repos/{o}/{r}/pulls/{n}/files", get(cf_files))
        .route("/repos/{o}/{r}/pulls/{n}/reviews", get(cf_reviews))
        .route("/repos/{o}/{r}/pulls/{n}/merge", put(cf_merge))
        .with_state(Arc::clone(&cf));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, forge_app).await.unwrap() });
    let forge_url = format!("http://{addr}");

    let repos_dir = tmp.path().join("mirrors");
    std::fs::create_dir_all(&repos_dir).unwrap();

    let s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             timeout_secs = 5\n\
             required_checks = [{{ name = \"build\", app_id = {CI_APP} }}]\n\
             {MERGE}\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 10\n"
        ),
    );
    let mut cfg = s.config.clone();
    cfg.policies_dir = policies.path().to_path_buf();
    cfg.repos = RepoRegistry::parse(&format!(
        "[repos.\"acme/api\"]\norigin = \"{HTTPS_ORIGIN}\"\ndefault_branch = \"main\"\npublish_credential = \"{PUBLISH_CRED}\"\n"
    ))
    .unwrap();
    cfg.repos_dir = Some(repos_dir);
    cfg.github_api_url = forge_url;
    cfg.github_self_logins = vec!["ak-bot".into()];
    cfg.static_credentials.set("AK_CRED_GITHUB_MERGE", SECRET);
    cfg.static_credentials
        .set("AK_CRED_GITHUB_PUBLISH", "ghs_publish_closed_pr_h3_token");
    cfg.allowed_env.push("FAKE_EVAL_PATH".to_owned());
    cfg.allowed_env.push("FAKE_EVAL_TEXT".to_owned());
    cfg.agent_env.set("FAKE_EVAL_PATH", "src/cambio.txt");
    cfg.agent_env.set("FAKE_EVAL_TEXT", "cambio h3\n");

    let app = app_pool(&pool).await;
    let id = {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: TenantId::INTERNAL,
                role: ROLE.into(),
                title: "PR de plataforma cerrado con otro PR abierto".into(),
                body: "El merger no debe adoptar otro PR".into(),
                verify_cmd: None,
                max_attempts: 3,
                max_pending_reentries: 3,
                priority: 0,
                objective_id: None,
                repo: Some("acme/api".into()),
                channel: "akctl",
                requested_by: "test".into(),
                event_id: EventId::from_uuid(uuid::Uuid::now_v7()),
                correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
            },
        )
        .await
        .unwrap()
        .id
    };

    let mut w = worker(&pool, cfg).await;
    w.set_repo_git_bin(wrapper.clone());
    w.set_publish_git_bin(wrapper);
    w.set_publish_retry_backoff(Duration::from_millis(5));

    // Vuelta 1: publica → abre PR #1 → CI en verde → `merging` con el pedido atado al PR #1.
    let tick1 = w.tick().await.unwrap();
    let report = tick1.runs.into_iter().next().expect("corrida 1");
    let published_sha = report.published_commit.clone().expect("commit publicado");
    assert!(matches!(
        report.published_pr,
        Some(PublishedPr::Created { number: 1, .. })
    ));
    assert_eq!(issue(&pool, id).await.state, IssueState::Merging);
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.pr_number, Some(1));
    assert_eq!(mr.state, MergeState::Pending);

    // Alguien cierra el PR #1 de la plataforma y abre otro PR (#2) con exactamente el mismo commit
    // de cabeza hacia otra rama base (`release`).
    {
        let mut st = cf.lock().unwrap();
        st.prs[0].state = "closed".into();
        st.prs.push(PrRecord {
            number: 2,
            state: "open".into(),
            merged: false,
            head_branch: "otra-rama".into(),
            head_sha: published_sha,
            base_branch: "release".into(),
        });
    }

    // Vuelta 2: el merger consulta directo el PR #1 (ni siquiera busca por commit), ve que está
    // cerrado, NO mergea el PR #2 y bloquea el pedido (`pr_closed`) y el issue (`blocked`).
    w.tick().await.unwrap();
    let mr = merge_request(&pool, id).await;
    assert_eq!(mr.state, MergeState::Blocked);
    assert_eq!(mr.pr_number, Some(1));
    assert_eq!(mr.reason.as_deref(), Some("pr_closed"));
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
    let st = cf.lock().unwrap();
    assert!(st.merges.is_empty(), "el PR #2 no debe haberse mergeado");
    assert_eq!(
        st.commit_pulls_calls, 0,
        "con pr_number fijado al nacer, el merger no busca PRs por commit"
    );
}

// ============================================================================
// RH-17 · Condiciones para encender el merge autónomo (criterios 1..5)
// ============================================================================

/// RH-17 criterio 1: un PR hacia una rama base no permitida por `merge.toml` falla cerrado
/// (`disallowed_base_branch`) sin pedir credencial ni mergear.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_disallowed_base_branch_blocks_the_merge(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    c.forge.lock().unwrap().base_branch = "release/prod".into();
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("disallowed_base_branch"))
    );
    assert_eq!(mr.decision.as_ref().unwrap()["base_branch"], "release/prod");
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
    assert!(c.forge.lock().unwrap().merges.is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credentials_issued").await,
        0
    );
}

/// RH-17 criterio 2a: con `approvers = []` vacía en `merge.toml`, falla cerrado incluso si
/// aprueba una persona humana (`ana`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_empty_approvers_list_fails_closed(pool: PgPool) {
    let empty_approvers = r#"
[default]
human_review = ["infra/**"]

[[repo]]
name = "acme/api"
allowed_base_branches = ["main"]
approvers = []
human_review = ["infra/**"]
"#;
    let c = ctx_with_merge_toml(&pool, &["infra/prod/main.tf"], Some(empty_approvers)).await;
    c.forge.lock().unwrap().reviews.push(json!({
        "user": {"login": "ana"},
        "state": "APPROVED",
        "commit_id": SHA,
    }));
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// RH-17 criterio 2b: `human_approved` exige una identidad explícitamente listada en `approvers`
/// de `merge.toml`. Una cuenta humana no listada (`stranger`) no aprueba; solo una identidad
/// listada (`ana`, sin distinguir mayúsculas) destraba el merge.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_human_approver_must_be_in_explicit_allowlist(pool: PgPool) {
    let c = ctx(&pool, &["infra/prod/main.tf"]).await;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    // Un humano que no es el agente pero no está en `approvers`: rechazado.
    c.forge.lock().unwrap().reviews.push(json!({
        "user": {"login": "stranger"},
        "state": "APPROVED",
        "commit_id": SHA,
    }));
    webhook(
        &pool,
        github_event(
            "pr_review.submitted",
            pr_subject(),
            json!({"state": "approved", "author": "stranger"}),
            false,
        ),
    )
    .await;
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());

    // Aprobador explícitamente listado (`ana`): ahora sí mergea.
    c.forge.lock().unwrap().reviews.push(json!({
        "user": {"login": "Ana"},
        "state": "APPROVED",
        "commit_id": SHA,
    }));
    webhook(
        &pool,
        github_event(
            "pr_review.submitted",
            pr_subject(),
            json!({"state": "approved", "author": "Ana"}),
            false,
        ),
    )
    .await;
    w.tick().await.unwrap();
    assert_eq!(merge_request(&pool, id).await.state, MergeState::Requested);
    assert_eq!(c.forge.lock().unwrap().merges.len(), 1);
}

/// RH-17 criterio 3: `awaiting_review` vence al superar `merge_review_timeout`, emite el evento
/// explícito `merge.review_timeout` y bloquea el issue (`review_timeout`) sin mergear.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_awaiting_review_expires_and_emits_review_timeout_event(pool: PgPool) {
    let mut c = ctx(&pool, &["infra/prod/main.tf"]).await;
    c.config.merge_review_timeout = std::time::Duration::from_millis(300);
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();
    assert_eq!(
        merge_request(&pool, id).await.state,
        MergeState::AwaitingReview
    );

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    let report = w.tick().await.unwrap();
    assert_eq!(report.merges_settled, 1);

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("review_timeout"))
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Blocked);
    assert_eq!(
        issue(&pool, id).await.block_reason,
        Some(BlockReason::MergeBlocked)
    );
    assert!(c.forge.lock().unwrap().merges.is_empty());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE source = 'internal' AND kind = 'merge.review_timeout'"
        )
        .await,
        1
    );
}

/// RH-17 criterio 4a: R3 se decide con el contenido real del PR (archivos y diff), elevando un
/// issue R1 a R3 cuando el diff agrega un recurso IAM de Terraform.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_r3_is_decided_from_pr_diff_content(pool: PgPool) {
    let c = ctx(&pool, &["src/main.tf"]).await;
    c.forge.lock().unwrap().diff = Some(
        "--- a/src/main.tf\n+++ b/src/main.tf\n@@ -0,0 +1,3 @@\n+resource \"aws_iam_role\" \"admin\" {\n+  name = \"admin\"\n+}\n"
            .into(),
    );
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("approval_required"))
    );
    let d = mr.decision.as_ref().unwrap();
    assert_eq!(d["issue_risk"], "R1");
    assert_eq!(d["pr_content_risk"], "R3");
    assert_eq!(d["effective_risk"], "R3");
    assert_eq!(d["pr_content_detail"], "pr_diff_terraform_iam");
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// RH-17 criterio 4b: si la forja responde 406 (diff demasiado grande / no disponible), la
/// evaluación falla cerrado a R3 (`approval_required`) sin mergear.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_r3_fails_closed_when_pr_diff_is_unavailable(pool: PgPool) {
    let c = ctx(&pool, &["src/lib.rs"]).await;
    c.forge.lock().unwrap().diff_status = 406;
    let id = issue_from_pr(&pool, RiskClass::R1).await;
    let mut w = worker(&pool, c.config.clone()).await;
    w.tick().await.unwrap();
    w.tick().await.unwrap();

    let mr = merge_request(&pool, id).await;
    assert_eq!(
        (mr.state, mr.reason.as_deref()),
        (MergeState::Blocked, Some("approval_required"))
    );
    let d = mr.decision.as_ref().unwrap();
    assert_eq!(d["effective_risk"], "R3");
    assert_eq!(d["pr_content_detail"], "pr_diff_unavailable");
    assert!(c.forge.lock().unwrap().merges.is_empty());
}

/// RH-17 criterio 5: el merge exige la credencial dedicada `github-merge`, distinta de
/// `publish_credential` y nunca entregada al agente; si no está en el catálogo, falla cerrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_merge_requires_dedicated_github_merge_credential(pool: PgPool) {
    // 1. El worker rechaza arrancar si `[merge]` intenta usar `github-dev` en lugar de `github-merge`.
    {
        let s = setup("success", None);
        let policies = test_merge_policies(&[], None);
        write_role(
            &s.roles,
            &merge_role("[merge]\ncredential = \"github-dev\"\nmethod = \"squash\"\n"),
        );
        let mut cfg = s.config.clone();
        cfg.policies_dir = policies.path().to_path_buf();
        cfg.github_self_logins = vec!["ak-bot".into()];
        let err = match ak_worker::Worker::new(
            cfg,
            app_pool(&pool).await,
            ak_scheduler::Metrics::new().unwrap(),
        )
        .await
        {
            Ok(_) => panic!("el worker no debe arrancar con [merge] credential != github-merge"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("github-merge"),
            "error inesperado: {err}"
        );
    }

    // 2. El worker rechaza arrancar si un rol intenta pedir `github-merge` como credencial del agente.
    {
        let s = setup("success", None);
        let policies = test_merge_policies(&[], None);
        write_role(
            &s.roles,
            &format!(
                "name = \"{ROLE}\"\n\
                 tools = [\"Bash\", \"Read\"]\n\
                 credentials = [\"github-merge\"]\n\
                 [[profiles]]\n\
                 name = \"dev-subscription\"\n\
                 harness = \"claude_code_cli\"\n\
                 provider = \"subscription\"\n\
                 model = \"claude-sonnet-5-5\"\n\
                 max_turns = 30\n"
            ),
        );
        let mut cfg = s.config.clone();
        cfg.policies_dir = policies.path().to_path_buf();
        let err = match ak_worker::Worker::new(
            cfg,
            app_pool(&pool).await,
            ak_scheduler::Metrics::new().unwrap(),
        )
        .await
        {
            Ok(_) => panic!("ningún rol puede declarar github-merge en credentials del agente"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("github-merge"),
            "error inesperado: {err}"
        );
    }

    // 3. Si `github-merge` no está en el catálogo de la base, el merge falla cerrado (`credential_denied`).
    {
        let s = setup("success", None);
        let policies = test_merge_policies(&[], None);
        write_role(&s.roles, &merge_role(MERGE));
        load_credential_catalog(&pool).await; // Sin `github-merge`.
        let forge = open_forge(&["src/lib.rs"]);
        let mut cfg = s.config.clone();
        cfg.policies_dir = policies.path().to_path_buf();
        cfg.github_api_url = fake_forge(Arc::clone(&forge)).await;
        cfg.github_self_logins = vec!["ak-bot".into()];
        let _pushes = agent_pushes(app_pool(&pool).await);

        let id = issue_from_pr(&pool, RiskClass::R1).await;
        let mut w = worker(&pool, cfg).await;
        w.tick().await.unwrap();
        w.tick().await.unwrap();

        let mr = merge_request(&pool, id).await;
        assert_eq!(
            (mr.state, mr.reason.as_deref()),
            (MergeState::Blocked, Some("credential_denied"))
        );
        assert!(forge.lock().unwrap().merges.is_empty());
    }
}

/// RH-17 r2 (Carbon bloqueante 3): el worker rechaza arrancar si un verificador `canary`
/// intenta usar la credencial reservada `github-merge`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rh17_canary_verifier_cannot_use_github_merge_credential(pool: PgPool) {
    let s = setup("success", None);
    let policies = test_merge_policies(&[], None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\"]\n\
             [[verifiers]]\n\
             name = \"rollout\"\n\
             kind = \"canary\"\n\
             namespace = \"prod\"\n\
             deployment = \"api\"\n\
             server = \"https://k8s.example.invalid\"\n\
             credential = \"github-merge\"\n\
             window_secs = 30\n\
             interval_secs = 5\n\
             rollout_timeout_secs = 60\n\
             [[verifiers.slo]]\n\
             name = \"errors\"\n\
             query = \"up\"\n\
             max = 0.05\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    let mut cfg = s.config.clone();
    cfg.policies_dir = policies.path().to_path_buf();
    cfg.prometheus_url = Some("http://127.0.0.1:9090".into());
    let err = match ak_worker::Worker::new(
        cfg,
        app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    {
        Ok(_) => panic!("un verificador canary no puede declarar github-merge"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("github-merge") && err.to_string().contains("canary"),
        "error inesperado: {err}"
    );
}
