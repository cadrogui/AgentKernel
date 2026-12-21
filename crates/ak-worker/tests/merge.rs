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
    files: Vec<String>,
    /// Renombrados (ruta nueva, ruta anterior).
    renames: Vec<(String, String)>,
    reviews: Vec<Value>,
    /// Status del PUT de merge (200 por defecto).
    merge_status: u16,
    /// (Authorization, cuerpo) de cada PUT de merge.
    merges: Vec<(String, Value)>,
}

type Forge = Arc<Mutex<ForgeState>>;

fn pr_json(f: &ForgeState) -> Value {
    json!({
        "number": PR,
        "state": f.state,
        "merged": f.merged,
        "head": {"ref": "agente/fix", "sha": f.head},
        "base": {"ref": "main", "sha": OTHER_SHA},
    })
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
        axum::Json(if f.head == sha {
            json!([pr_json(&f)])
        } else {
            json!([])
        })
    }
    async fn pull(State(f): State<Forge>) -> axum::Json<Value> {
        axum::Json(pr_json(&f.lock().unwrap()))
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

const MERGE: &str = "[merge]\ncredential = \"github-dev\"\nmethod = \"squash\"\n";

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
    _pushes: AgentPushes,
    forge: Forge,
    config: ak_worker::WorkerConfig,
}

async fn ctx(pool: &PgPool, files: &[&str]) -> Ctx {
    let s = setup("success", None);
    write_role(&s.roles, &merge_role(MERGE));
    load_credential_catalog(pool).await;
    let forge = open_forge(files);
    let mut config = s.config.clone();
    config.github_api_url = fake_forge(Arc::clone(&forge)).await;
    config.static_credentials.set("AK_CRED_GITHUB_DEV", SECRET);
    config.github_self_logins = vec!["ak-bot".into()];
    Ctx {
        _pushes: agent_pushes(app_pool(pool).await),
        _s: s,
        forge,
        config,
    }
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
