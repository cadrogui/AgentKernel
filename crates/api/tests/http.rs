#![forbid(unsafe_code)]
//! Criterios de E9-S1 contra el router real, conectado como la aplicación (L-045): 401/403/404
//! distinguidos, scopes, reapertura humana, paginación por cursor, aislamiento por tenant,
//! frontera de `api_keys` y el test de contrato contra el OpenAPI generado.

use std::collections::BTreeSet;
use std::sync::Arc;

use ak_api::{ApiState, Scope};
use ak_domain::{
    ApprovalId, CacheTtl, CorrelationId, EventId, IssueEvent, IssueState, JobEvent, RunEvent,
    RunId, TenantId, Usage,
};
use ak_ledger::{EntryDraft, LedgerRepository, PriceTable, PriceVersion};
use ak_store::issues::{self, IssueRecord, IssueRequest};
use ak_store::jobs::{self, NewJob};
use ak_store::runs::{self, NewRun, RunEnd, RunOutcome};
use ak_store::{PgPool, api_keys};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const PRICES: &str = r#"
[models."test-medium"]
input = 3.00
cache_write_5m = 3.75
cache_write_1h = 6.00
cache_read = 0.30
output = 15.00
"#;

const ROLE: &str = r#"
name = "dev"
tools = ["Read", "Edit"]
run_timeout_secs = 60

[[profiles]]
name = "dev-subscription"
harness = "claude_code_cli"
provider = "subscription"
model = "claude-sonnet-5-5"
max_turns = 30
"#;

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 4).await.unwrap()
}

/// Rol administrativo (ADR-0024): el único que crea y revoca keys.
async fn admin_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

struct Api {
    router: Router,
    app: PgPool,
    admin: PgPool,
    tenant: TenantId,
    _roles: tempfile::TempDir,
}

impl Api {
    async fn new(pool: &PgPool) -> Self {
        Self::with_traces(pool, None).await
    }

    async fn with_traces(
        pool: &PgPool,
        traces: Option<Arc<dyn ak_store::objects::ObjectStore>>,
    ) -> Self {
        Self::with_repos_and_traces(pool, ak_policy::repos::RepoRegistry::default(), traces).await
    }

    async fn with_repos(pool: &PgPool, repos: ak_policy::repos::RepoRegistry) -> Self {
        Self::with_repos_and_traces(pool, repos, None).await
    }

    async fn with_repos_and_traces(
        pool: &PgPool,
        repos: ak_policy::repos::RepoRegistry,
        traces: Option<Arc<dyn ak_store::objects::ObjectStore>>,
    ) -> Self {
        let app = app_pool(pool).await;
        let roles_dir = tempfile::tempdir().unwrap();
        std::fs::write(roles_dir.path().join("dev.toml"), ROLE).unwrap();
        std::fs::write(roles_dir.path().join("ignored.toml.example"), "no es toml").unwrap();
        let roles = ak_api::load_roles_dir(roles_dir.path()).unwrap();
        // El dueño hace de operador humano hasta que exista `agentkernel_operator` (ADR-0026).
        let router = ak_api::router(ApiState {
            pool: app.clone(),
            roles: Arc::from(roles),
            repos: Arc::new(repos),
            traces,
            operator: Some(pool.clone()),
            metrics: None,
            objective_max_issues: None,
        });
        Self {
            router,
            app,
            admin: admin_pool(pool).await,
            tenant: TenantId::from_uuid(Uuid::now_v7()),
            _roles: roles_dir,
        }
    }

    /// Crea una key como lo hace `akctl key create` (rol administrativo) y devuelve el token.
    async fn key(&self, tenant: TenantId, owner: &str, scopes: &[Scope]) -> String {
        let generated = ak_api::generate_key().unwrap();
        let mut conn = self.admin.acquire().await.unwrap();
        api_keys::create(
            &mut conn,
            &api_keys::NewApiKey {
                tenant_id: tenant,
                prefix: generated.prefix,
                secret_sha256: generated.secret_sha256,
                owner: owner.to_owned(),
                label: "test".to_owned(),
                scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
            },
        )
        .await
        .unwrap();
        generated.token.expose().clone()
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(key) = key {
            request = request.header("authorization", format!("Bearer {key}"));
        }
        let request = match body {
            Some(body) => request
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                panic!("{uri}: cuerpo no JSON: {}", String::from_utf8_lossy(&bytes))
            })
        };
        (status, value)
    }
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn new_issue(pool: &PgPool, tenant: TenantId, title: &str) -> IssueRecord {
    new_issue_with_repo(pool, tenant, title, None).await
}

async fn new_issue_with_repo(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
    repo: Option<&str>,
) -> IssueRecord {
    let mut tx = pool.begin().await.unwrap();
    let issue = issues::request(
        &mut tx,
        &IssueRequest {
            tenant_id: tenant,
            role: "dev".into(),
            title: title.into(),
            body: String::new(),
            verify_cmd: None,
            max_attempts: 3,
            max_pending_reentries: 3,
            priority: 0,
            objective_id: None,
            repo: repo.map(str::to_owned),
            channel: "test",
            requested_by: "test".into(),
            event_id: EventId::from_uuid(Uuid::now_v7()),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    issue
}

/// Issue pedido y en cola (`open → queued`), sin job.
async fn queued_issue(pool: &PgPool, tenant: TenantId, title: &str) -> IssueRecord {
    let issue = new_issue(pool, tenant, title).await;
    let mut conn = pool.acquire().await.unwrap();
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    issue
}

/// Issue arrendado con su job y una corrida abierta con un asiento en el ledger.
async fn leased_with_run(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
) -> (IssueRecord, Uuid, Uuid) {
    leased_with_run_in_repo(pool, tenant, title, None).await
}

async fn leased_with_run_in_repo(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
    repo: Option<&str>,
) -> (IssueRecord, Uuid, Uuid) {
    let issue = new_issue_with_repo(pool, tenant, title, repo).await;
    let mut conn = pool.acquire().await.unwrap();
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(
        &mut conn,
        &NewJob {
            tenant_id: tenant,
            issue_id: issue.id,
            role: "dev".into(),
            priority: 0,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .unwrap();
    let now = db_now(pool).await;
    jobs::lease(&mut conn, job.id, "w1", now + chrono::Duration::minutes(5))
        .await
        .unwrap();
    let run = runs::insert(
        &mut conn,
        &NewRun {
            tenant_id: tenant,
            job_id: job.id,
            issue_id: issue.id,
            role: "dev".into(),
            worker_id: "w1".into(),
            issue_state_at_start: IssueState::Leased,
            started_at: now,
        },
    )
    .await
    .unwrap();
    let table = PriceTable::parse(PRICES, PriceVersion::new("abc1234").unwrap()).unwrap();
    let entry = ak_ledger::price(
        &table,
        EntryDraft {
            tenant_id: tenant,
            run_id: run.id,
            role: "dev".into(),
            profile: "dev-subscription".into(),
            provider: "subscription".into(),
            model: "test-medium".into(),
            usage: Usage {
                input_tokens: 100,
                cache_write_tokens: 10,
                cache_write_ttl: CacheTtl::OneHour,
                cache_read_tokens: 1000,
                output_tokens: 50,
                provider_cost_micros: None,
            },
            rtk_bytes_saved: Some(4096),
        },
    );
    let stored = LedgerRepository::new(pool.clone())
        .append(&entry)
        .await
        .unwrap();
    (issue, run.id.as_uuid(), stored.id)
}

/// Entrada de memoria de la corrida, insertada como la app (como el worker, E10-S5).
async fn memory_entry(api: &Api, run: RunId, project: &str, title: &str, slot: &str) -> Uuid {
    let draft = ak_domain::memory::MemoryDraft {
        kind: ak_domain::memory::MemoryKind::Decision,
        provenance: ak_domain::memory::MemoryProvenance::Agent,
        title: title.to_owned(),
        body: format!("cuerpo de {title}"),
    };
    let id = Uuid::now_v7();
    let mut conn = api.app.acquire().await.unwrap();
    assert!(
        ak_store::memory::insert(
            &mut conn,
            &ak_store::memory::NewEntry {
                id,
                run_id: run,
                project,
                draft: &draft,
                source_event_id: None,
                slot,
            },
        )
        .await
        .unwrap()
    );
    id
}

/// E10-S5 (ADR-0037 §4): purgar es humano. La base prueba la key, marca `purged_*` sin borrar
/// la fila y emite `memory.purged` con el dueño; lo purgado deja de listarse salvo en la
/// auditoría. La app no actualiza ni borra entradas, y lo que inserta lo ata la base a la
/// corrida (tenant, rol, issue, fechas).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn memory_purge_is_human_audited_and_keeps_the_row(pool: PgPool) {
    let api = Api::new(&pool).await;
    let (issue, run_id, _) =
        leased_with_run_in_repo(&pool, api.tenant, "memoria", Some("org/r")).await;
    let run = RunId::from_uuid(run_id);
    let (_, other_run_id, _) =
        leased_with_run_in_repo(&pool, api.tenant, "memoria otro", Some("org/otro")).await;
    let other_run = RunId::from_uuid(other_run_id);
    let a = memory_entry(&api, run, "org/r", "primera", "note:1").await;
    let b = memory_entry(&api, run, "org/r", "segunda", "note:2").await;
    let other = memory_entry(&api, other_run, "org/otro", "otro proyecto", "note:3").await;
    let row: (Uuid, String, Uuid, i64) = sqlx::query_as(
        "SELECT tenant_id, role, source_issue_id,
                extract(day FROM expires_at - created_at)::bigint
         FROM memory_entries WHERE id = $1",
    )
    .bind(a)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (api.tenant.as_uuid(), "dev".into(), issue.id.as_uuid(), 90)
    );

    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let (status, page) = api
        .call(
            Method::GET,
            "/v1/memory?role=dev&project=org/r",
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    // Búsqueda de texto completo (`tsvector`) sobre título y cuerpo.
    let (_, found) = api
        .call(Method::GET, "/v1/memory?q=segunda", Some(&read), None)
        .await;
    let ids: Vec<_> = found["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert_eq!(ids, [json!(b)]);

    let (status, body) = api
        .call(
            Method::POST,
            "/v1/memory/purge",
            Some(&operate),
            Some(json!({ "role": "dev", "project": "org/r", "id": a })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["purged"], json!([a]));
    // Purgar dos veces la misma: ya no está vigente.
    let (status, _) = api
        .call(
            Method::POST,
            "/v1/memory/purge",
            Some(&operate),
            Some(json!({ "role": "dev", "project": "org/r", "id": a })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (_, page) = api
        .call(
            Method::GET,
            "/v1/memory?role=dev&project=org/r",
            Some(&read),
            None,
        )
        .await;
    let ids: Vec<_> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert_eq!(ids, [json!(b)]);
    let (_, audit) = api
        .call(
            Method::GET,
            "/v1/memory?role=dev&project=org/r&include_inactive=true",
            Some(&read),
            None,
        )
        .await;
    let purged = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == json!(a))
        .unwrap();
    assert_eq!(purged["purged_by"], "ana");
    assert!(purged["purged_at"].is_string());
    // RH-23: la purga borra el cuerpo; ni con `include_inactive=true` ni en la fila queda texto.
    assert_eq!(purged["body"], "");
    assert!(!purged.to_string().contains("cuerpo de primera"));
    let db_body: String = sqlx::query_scalar("SELECT body FROM memory_entries WHERE id = $1")
        .bind(a)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(db_body, "");
    let (_, by_body) = api
        .call(
            Method::GET,
            "/v1/memory?role=dev&project=org/r&q=cuerpo&include_inactive=true",
            Some(&read),
            None,
        )
        .await;
    let matched_ids: Vec<_> = by_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert!(!matched_ids.contains(&json!(a)), "{matched_ids:?}");

    let (human, ids): (String, Value) = sqlx::query_as(
        "SELECT payload->>'human', payload->'ids' FROM events WHERE kind = 'memory.purged'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(human, "ana");
    assert_eq!(ids, json!([a]));

    // Sin id: todas las vigentes de (rol, proyecto), nada de otro proyecto.
    let (_, body) = api
        .call(
            Method::POST,
            "/v1/memory/purge",
            Some(&operate),
            Some(json!({ "role": "dev", "project": "org/r" })),
        )
        .await;
    assert_eq!(body["purged"], json!([b]));
    let (_, page) = api
        .call(Method::GET, "/v1/memory?role=dev", Some(&read), None)
        .await;
    let ids: Vec<_> = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert_eq!(ids, [json!(other)]);

    // Otro tenant no ve ni purga.
    let foreign = api
        .key(
            TenantId::from_uuid(Uuid::now_v7()),
            "eva",
            &[Scope::Operate],
        )
        .await;
    let (_, body) = api
        .call(
            Method::POST,
            "/v1/memory/purge",
            Some(&foreign),
            Some(json!({ "role": "dev", "project": "org/otro" })),
        )
        .await;
    assert_eq!(body["count"], 0);

    // La app no actualiza, no borra ni falsifica la purga ni el evento.
    let mut conn = api.app.acquire().await.unwrap();
    for sql in [
        "UPDATE memory_entries SET purged_at = now(), purged_by = 'x', purged_key_id = id",
        "UPDATE memory_entries SET body = 'otro'",
        "DELETE FROM memory_entries",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{sql}");
    }
    let err = sqlx::query(
        "INSERT INTO memory_entries (id, project, kind, provenance, title, body, source_run_id, slot, created_at)
         VALUES (gen_random_uuid(), 'org/r', 'note', 'agent', 't', 'b', $1, 'note:9', now() - interval '1 year')",
    )
    .bind(run_id)
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    // La procedencia y el slot salen del `kind` (QA E10-S5): texto del agente nunca es `platform`.
    for (kind, provenance, slot) in [
        ("note", "platform", "note:8"),
        ("decision", "agent+human", "note:8"),
        ("verdict", "agent", "verdict"),
        ("qa", "agent", "qa"),
        ("note", "agent", "verdict"),
        ("progress", "agent", "note:8"),
        ("concern", "agent", "handoff"),
    ] {
        let err = sqlx::query(
            "INSERT INTO memory_entries (id, project, kind, provenance, title, body, source_run_id, slot)
             VALUES (gen_random_uuid(), 'org/r', $2::memory_kind, $3::memory_provenance, 't', 'b', $1, $4)",
        )
        .bind(run_id)
        .bind(kind)
        .bind(provenance)
        .bind(slot)
        .execute(&mut *conn)
        .await
        .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "{kind}/{provenance}/{slot}"
        );
    }
    let err = sqlx::query("SELECT purge_memory_with_key('x', 'y', 'dev', 'org/otro', NULL)")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    // Una key `read` no purga aunque llame a la función directo.
    let read_prefix = read.split('_').nth(1).unwrap().to_owned();
    let read_secret = read.split('_').nth(2).unwrap().to_owned();
    let err = sqlx::query("SELECT purge_memory_with_key($1, $2, 'dev', 'org/otro', NULL)")
        .bind(read_prefix)
        .bind(read_secret)
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
}

/// Hash del artefacto de los pedidos de aprobación de estos tests.
const APPROVAL_HASH: &str = "5f1c0000000000000000000000000000000000000000000000000000000000aa";

/// Issue en `waiting_approval` con su pedido R3 (E6-S3), como lo deja la saga: corrida terminada
/// `awaiting_approval` con handoff y después el pedido. Devuelve (issue, aprobación).
async fn waiting_approval(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
    confirm: Option<&str>,
) -> (IssueRecord, Uuid) {
    let (issue, run_id, _) = leased_with_run(pool, tenant, title).await;
    let mut conn = pool.acquire().await.unwrap();
    let run = RunId::from_uuid(run_id);
    runs::set_handoff(&mut conn, run, &json!({ "blockers": ["R3"] }))
        .await
        .unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT job_id FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let transition = jobs::release(
        &mut conn,
        ak_domain::JobId::from_uuid(job),
        JobEvent::CompleteAwaitingApproval,
    )
    .await
    .unwrap();
    assert_eq!(transition.issue, IssueState::WaitingApproval);
    runs::apply(&mut conn, run, RunEvent::Start).await.unwrap();
    runs::end(
        &mut conn,
        run,
        RunEvent::Finish,
        RunEnd {
            outcome: RunOutcome::AwaitingApproval,
            ended_at: db_now(pool).await,
            issue_state: IssueState::WaitingApproval,
        },
    )
    .await
    .unwrap();
    // Solo texto: nunca se ejecuta (L-078).
    let id = ak_store::approvals::request(
        &mut conn,
        &ak_store::approvals::NewRequest {
            id: ApprovalId::from_uuid(Uuid::now_v7()),
            run_id: run,
            env: "prod",
            tool: "Bash",
            input: &json!({ "command": "terraform destroy -target=aws_db_instance.orders" }),
            subject: "terraform destroy -target=aws_db_instance.orders",
            risk_reason: "data_destruction",
            artifact_hash: APPROVAL_HASH,
            confirm_text: confirm,
            summary: &json!({ "risk": "R3" }),
            timeout_secs: 3600,
        },
    )
    .await
    .unwrap();
    (issue, id.as_uuid())
}

/// Issue `blocked` por cancelación humana (leased → blocked).
async fn blocked_issue(pool: &PgPool, tenant: TenantId) -> IssueRecord {
    let (issue, _, _) = leased_with_run(pool, tenant, "bloqueado").await;
    let mut conn = pool.acquire().await.unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT id FROM jobs WHERE issue_id = $1")
        .bind(issue.id.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    jobs::release(
        &mut conn,
        ak_domain::JobId::from_uuid(job),
        JobEvent::Cancel,
    )
    .await
    .unwrap();
    let stored = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    stored
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn writes_without_authorization_are_401_never_404(pool: PgPool) {
    let api = Api::new(&pool).await;
    let missing = Uuid::now_v7();
    let cases = [
        (Method::POST, "/v1/issues".to_owned()),
        (Method::POST, format!("/v1/issues/{missing}/reopen")),
        (Method::POST, format!("/v1/approvals/{missing}/approve")),
        (Method::POST, format!("/v1/approvals/{missing}/reject")),
        (Method::POST, "/v1/no-existe".to_owned()),
        (Method::DELETE, "/v1/issues".to_owned()),
        (Method::GET, format!("/v1/issues/{missing}")),
    ];
    for (method, uri) in &cases {
        let (status, body) = api.call(method.clone(), uri, None, Some(json!({}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert_eq!(body["error"], "missing_credentials", "{method} {uri}");
    }

    let forged = format!("ak_{}_{}", "0".repeat(16), "0".repeat(64));
    for key in ["basura", forged.as_str()] {
        let (status, body) = api.call(Method::POST, &cases[1].1, Some(key), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_credentials");
    }

    // Prefijo real con secreto equivocado.
    let real = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let wrong = format!(
        "{}{}",
        &real[..real.len() - 1],
        if real.ends_with('0') { "1" } else { "0" }
    );
    let (status, _) = api
        .call(Method::POST, &cases[1].1, Some(&wrong), None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Con key válida, la ruta inexistente sí es 404.
    let (status, _) = api
        .call(Method::GET, "/v1/no-existe", Some(&real), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = api.call(Method::POST, &cases[1].1, Some(&real), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// H21-D6: `whoami` devuelve prefijo, dueño y scopes de la key que llama, nunca el secreto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn whoami_shows_the_scopes_of_the_calling_key_only(pool: PgPool) {
    let api = Api::new(&pool).await;
    let both = api
        .key(api.tenant, "bot-slack", &[Scope::Read, Scope::Operate])
        .await;
    let (status, body) = api.call(Method::GET, "/v1/whoami", Some(&both), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["owner"], "bot-slack");
    assert_eq!(body["scopes"], json!(["read", "operate"]));
    let prefix = both.split('_').nth(1).unwrap();
    assert_eq!(body["key_prefix"], prefix);
    let secret = both.rsplit('_').next().unwrap();
    assert!(!body.to_string().contains(secret), "{body}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn read_key_trying_to_approve_gets_403(pool: PgPool) {
    let api = Api::new(&pool).await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let operate = api
        .key(api.tenant, "ana", &[Scope::Read, Scope::Operate])
        .await;
    let approve = api.key(api.tenant, "ana", &[Scope::Approve]).await;
    let (_, existing) = waiting_approval(&pool, api.tenant, "R3", None).await;
    let decision = json!({ "artifact_hash": APPROVAL_HASH });
    for id in [Uuid::now_v7(), existing] {
        for action in ["approve", "reject"] {
            let uri = format!("/v1/approvals/{id}/{action}");
            for key in [&read, &operate] {
                let (status, body) = api
                    .call(Method::POST, &uri, Some(key), Some(decision.clone()))
                    .await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{action}");
                assert_eq!(body["error"], "insufficient_scope");
            }
        }
    }
    let (status, _) = api
        .call(
            Method::POST,
            &format!("/v1/approvals/{}/approve", Uuid::now_v7()),
            Some(&approve),
            Some(decision.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Cada intento sin `approve` sobre una aprobación existente quedó auditado.
    let denied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'approval.decision_denied'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(denied, 4);
    let state: String = sqlx::query_scalar("SELECT state::text FROM approvals WHERE id = $1")
        .bind(existing)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "requested");

    // `read` tampoco opera; `approve` lee pero no opera.
    let body = json!({ "role": "dev", "title": "x" });
    for key in [&read, &approve] {
        let (status, _) = api
            .call(Method::POST, "/v1/issues", Some(key), Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) = api
        .call(Method::GET, "/v1/issues", Some(&approve), None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn revoked_key_is_rejected_and_revocation_is_audited(pool: PgPool) {
    let api = Api::new(&pool).await;
    let key = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (status, _) = api.call(Method::GET, "/v1/issues", Some(&key), None).await;
    assert_eq!(status, StatusCode::OK);

    let prefix = &key[3..19];
    let mut conn = api.admin.acquire().await.unwrap();
    assert!(api_keys::revoke(&mut conn, prefix, "beto").await.unwrap());
    assert!(!api_keys::revoke(&mut conn, prefix, "beto").await.unwrap());
    let (status, _) = api.call(Method::GET, "/v1/issues", Some(&key), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let payloads: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind LIKE 'api_key.%' ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0]["owner"], "ana");
    assert_eq!(payloads[1]["by"], "beto");
    let secret = &key[20..];
    for p in &payloads {
        let text = p.to_string();
        assert!(!text.contains(secret) && !text.contains("sha256"), "{text}");
    }
}

/// E5-S4: `GET /v1/stats` trae las métricas de eficiencia por rol, solo del tenant de la key.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn stats_carry_efficiency_by_role_of_the_tenant_only(pool: PgPool) {
    let api = Api::new(&pool).await;
    leased_with_run(&pool, api.tenant, "con gasto").await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (status, body) = api.call(Method::GET, "/v1/stats", Some(&read), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["wakes_idle_total"], 0);
    assert_eq!(body["runs_without_progress"], 0);
    assert_eq!(
        body["rtk_bytes_saved_total"], 4096,
        "el del asiento del fixture"
    );
    assert!(body["cache_hit_ratio"].as_f64().is_some(), "{body}");
    let dev = &body["by_role"][0];
    assert_eq!(dev["role"], "dev");
    assert_eq!(dev["runs"], 1);
    assert_eq!(dev["delivered_issues"], 0);
    assert!(dev["weighted_tokens_per_delivered_issue"].is_null());
    assert_eq!(dev["weighted_tokens"], body["weighted_tokens"]);

    let other = TenantId::from_uuid(Uuid::now_v7());
    let outsider = api.key(other, "otro", &[Scope::Read]).await;
    let (_, body) = api
        .call(Method::GET, "/v1/stats", Some(&outsider), None)
        .await;
    assert_eq!(body["by_role"], json!([]));
    assert!(body["cache_hit_ratio"].is_null());
}

/// E7-S5: el estado visible del agente sale en `GET /v1/issues`, la señal de vida en
/// `GET /v1/runs`, los workers en `GET /v1/stats`, y la reapertura acepta la respuesta humana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_state_liveness_and_reopen_with_an_answer(pool: PgPool) {
    let api = Api::new(&pool).await;
    let (issue, run, _) = leased_with_run(&pool, api.tenant, "en curso").await;
    {
        let mut conn = api.app.acquire().await.unwrap();
        ak_store::runs::record_activity(&mut conn, RunId::from_uuid(run), Some("Bash"))
            .await
            .unwrap();
        ak_store::workers::beat(&mut conn, "w-api", "host", "0.0.0", Utc::now())
            .await
            .unwrap();
    }
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (status, body) = api
        .call(
            Method::GET,
            &format!("/v1/issues/{}", issue.id),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["agent_state"],
        json!({ "state": "working", "reason": null })
    );
    let (_, body) = api.call(Method::GET, "/v1/runs", Some(&read), None).await;
    assert_eq!(body["items"][0]["current_tool"], "Bash");
    assert!(body["items"][0]["last_activity_at"].is_string(), "{body}");
    let (_, body) = api.call(Method::GET, "/v1/stats", Some(&read), None).await;
    assert_eq!(body["workers"][0]["worker_id"], "w-api");

    let blocked = blocked_issue(&pool, api.tenant).await;
    let operate = api.key(api.tenant, "carla", &[Scope::Operate]).await;
    let uri = format!("/v1/issues/{}/reopen", blocked.id);
    let (status, body) = api
        .call(
            Method::POST,
            &uri,
            Some(&operate),
            Some(json!({ "comment": "x".repeat(4001) })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = api
        .call(
            Method::POST,
            &uri,
            Some(&operate),
            Some(json!({ "comment": "Archivala", "otro": 1 })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = api
        .call(
            Method::POST,
            &uri,
            Some(&operate),
            Some(json!({ "comment": "Archivala" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["agent_state"]["state"], "queued");
    let answer: Option<String> =
        sqlx::query_scalar("SELECT human_answer FROM issues WHERE id = $1")
            .bind(blocked.id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(answer.as_deref(), Some("Archivala"));
    let answered: bool = sqlx::query_scalar(
        "SELECT (payload->>'answered')::boolean FROM events WHERE kind = 'issue.reopened'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(answered);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reopen_is_human_records_the_key_owner_and_needs_operate(pool: PgPool) {
    let api = Api::new(&pool).await;
    let blocked = blocked_issue(&pool, api.tenant).await;
    let read = api
        .key(api.tenant, "ana", &[Scope::Read, Scope::Approve])
        .await;
    let operate = api
        .key(api.tenant, "carla@example.com", &[Scope::Operate])
        .await;
    let uri = format!("/v1/issues/{}/reopen", blocked.id);

    let (status, _) = api.call(Method::POST, &uri, Some(&read), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = api.call(Method::POST, &uri, Some(&operate), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "queued");
    assert_eq!(body["requeue_reason"], "reopen");
    assert_eq!(body["block_reason"], Value::Null);
    let human: String =
        sqlx::query_scalar("SELECT payload->>'human' FROM events WHERE kind = 'issue.reopened'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(human, "carla@example.com");

    let (status, body) = api.call(Method::POST, &uri, Some(&operate), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // De otro tenant: no existe para esta key.
    let other = api
        .key(
            TenantId::from_uuid(Uuid::now_v7()),
            "dora",
            &[Scope::Operate],
        )
        .await;
    let (status, _) = api.call(Method::POST, &uri, Some(&other), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn create_issue_follows_the_akctl_path(pool: PgPool) {
    let api = Api::new(&pool).await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let (status, body) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(
                json!({ "role": "dev", "title": "Arreglar CI", "body": "detalle",
                "verify_cmd": "test -d .", "max_attempts": 2 }),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["state"], "open");
    assert_eq!(body["max_attempts"], 2);

    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        issues::is_actionable(&mut conn, ak_domain::IssueId::from_uuid(id))
            .await
            .unwrap()
    );
    let (source, payload): (String, Value) = sqlx::query_as(
        "SELECT e.source::text, e.payload FROM events e JOIN issues i
            ON i.created_from_event = e.id WHERE i.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(source, "internal");
    assert_eq!(payload["requested_by"], "api:ana");
    assert_eq!(payload["verify_cmd"], "test -d .");

    for bad in [
        json!({ "role": "", "title": "x" }),
        json!({ "role": "dev", "title": "x", "max_attempts": 21 }),
        json!({ "role": "dev", "title": "x", "inesperado": 1 }),
        json!({ "title": "x" }),
    ] {
        let (status, _) = api
            .call(
                Method::POST,
                "/v1/issues",
                Some(&operate),
                Some(bad.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn create_issue_validates_repo_against_registry_and_sets_subject(pool: PgPool) {
    let repos = ak_policy::repos::RepoRegistry::parse(
        r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
"#,
    )
    .unwrap();
    let api = Api::with_repos(&pool, repos).await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;

    // Repo registrado (con espacios en los bordes) -> 201 y subject.repo exacto.
    let (status, body) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(json!({
                "role": "dev",
                "title": "Arreglar parser",
                "repo": " limceron-lang/limceron "
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let subject: Value = sqlx::query_scalar(
        "SELECT e.subject FROM events e JOIN issues i ON i.created_from_event = e.id WHERE i.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(subject["repo"], "limceron-lang/limceron");

    // Repo fuera del registro -> 422 nombrando el repo.
    let (status, body) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(json!({
                "role": "dev",
                "title": "Otro repo",
                "repo": "otra-org/otro-repo"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    let err_msg = body["message"].as_str().unwrap_or_default();
    assert!(
        err_msg.contains("otra-org/otro-repo") && err_msg.contains("registro"),
        "{body}"
    );

    // Sin repo (y con repo vacío tras trim) -> 201 y subject sin campo repo.
    for payload in [
        json!({ "role": "dev", "title": "Sin repo" }),
        json!({ "role": "dev", "title": "Repo en blanco", "repo": "   " }),
    ] {
        let (status, body) = api
            .call(Method::POST, "/v1/issues", Some(&operate), Some(payload))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
        let subject: Value = sqlx::query_scalar(
            "SELECT e.subject FROM events e JOIN issues i ON i.created_from_event = e.id WHERE i.id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(subject.get("repo").is_none(), "{subject}");
    }

    // Registro vacío y repo presente -> 422.
    let empty_api = Api::new(&pool).await;
    let empty_operate = empty_api
        .key(empty_api.tenant, "ana", &[Scope::Operate])
        .await;
    let (status, body) = empty_api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&empty_operate),
            Some(json!({
                "role": "dev",
                "title": "Sin registro",
                "repo": "limceron-lang/limceron"
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("limceron-lang/limceron"),
        "{body}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pagination_by_cursor_walks_every_item_once_and_isolates_tenants(pool: PgPool) {
    let api = Api::new(&pool).await;
    for n in 0..5 {
        new_issue(&pool, api.tenant, &format!("issue {n}")).await;
    }
    new_issue(&pool, TenantId::from_uuid(Uuid::now_v7()), "ajeno").await;
    let key = api.key(api.tenant, "ana", &[Scope::Read]).await;

    let mut seen = Vec::new();
    let mut uri = "/v1/issues?limit=2".to_owned();
    loop {
        let (status, body) = api.call(Method::GET, &uri, Some(&key), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for item in body["items"].as_array().unwrap() {
            seen.push(item["title"].as_str().unwrap().to_owned());
        }
        match body["next_cursor"].as_str() {
            Some(cursor) => uri = format!("/v1/issues?limit=2&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert_eq!(seen.iter().collect::<BTreeSet<_>>().len(), 5);
    assert!(!seen.contains(&"ajeno".to_owned()));

    let mut seqs = Vec::new();
    let mut uri = "/v1/events?kind=issue.requested&limit=2".to_owned();
    loop {
        let (_, body) = api.call(Method::GET, &uri, Some(&key), None).await;
        for item in body["items"].as_array().unwrap() {
            seqs.push(item["seq"].as_i64().unwrap());
        }
        match body["next_cursor"].as_str() {
            Some(cursor) => {
                uri = format!("/v1/events?kind=issue.requested&limit=2&cursor={cursor}")
            }
            None => break,
        }
    }
    assert_eq!(seqs.len(), 5);
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");

    for bad in [
        "/v1/issues?cursor=xyz",
        "/v1/issues?limit=0",
        "/v1/events?cursor=-3",
    ] {
        let (status, _) = api.call(Method::GET, bad, Some(&key), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_only_reads_api_keys(pool: PgPool) {
    let api = Api::new(&pool).await;
    api.key(api.tenant, "ana", &[Scope::Read]).await;
    let mut conn = api.app.acquire().await.unwrap();
    let attacks = [
        "INSERT INTO api_keys (tenant_id, prefix, secret_sha256, owner, scopes)
         VALUES (gen_random_uuid(), '0123456789abcdef', repeat('a', 64), 'x', '{read}')",
        "INSERT INTO api_keys (tenant_id, prefix, secret_sha256, owner, scopes)
         SELECT tenant_id, prefix, secret_sha256, owner, scopes FROM api_keys
         ON CONFLICT (prefix) DO UPDATE SET scopes = '{read,operate,approve}'",
        "UPDATE api_keys SET scopes = '{read,operate,approve}'",
        "UPDATE api_keys SET revoked_at = NULL",
        "DELETE FROM api_keys",
        "TRUNCATE api_keys",
        "ALTER TABLE api_keys DISABLE TRIGGER USER",
    ];
    for statement in attacks {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }

    // Scope desconocido o key sin scopes: el CHECK lo rechaza también por la función.
    let mut admin = api.admin.acquire().await.unwrap();
    for scopes in [vec!["root".to_owned()], vec![]] {
        let generated = ak_api::generate_key().unwrap();
        let err = api_keys::create(
            &mut admin,
            &api_keys::NewApiKey {
                tenant_id: api.tenant,
                prefix: generated.prefix,
                secret_sha256: generated.secret_sha256,
                owner: "ana".into(),
                label: String::new(),
                scopes,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("api_keys"), "{err}");
    }
}

fn new_key(tenant: TenantId, owner: &str, scopes: &[&str]) -> api_keys::NewApiKey {
    let generated = ak_api::generate_key().unwrap();
    api_keys::NewApiKey {
        tenant_id: tenant,
        prefix: generated.prefix,
        secret_sha256: generated.secret_sha256,
        owner: owner.into(),
        label: String::new(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
    }
}

/// QA de E9-S1 (L-077): con las credenciales de la aplicación no se crean ni revocan keys.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_create_or_revoke_keys(pool: PgPool) {
    let api = Api::new(&pool).await;
    let token = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let prefix = &token[3..19];
    let mut conn = api.app.acquire().await.unwrap();

    let err = api_keys::create(
        &mut conn,
        &new_key(api.tenant, "intruso", &["read", "operate", "approve"]),
    )
    .await
    .unwrap_err();
    let ak_store::StoreError::Db(err) = err else {
        panic!("{err}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    let err = api_keys::revoke(&mut conn, prefix, "intruso")
        .await
        .unwrap_err();
    let ak_store::StoreError::Db(err) = err else {
        panic!("{err}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    for statement in [
        "SELECT create_api_key(gen_random_uuid(), '0123456789abcdef', repeat('a', 64), 'x', '',
            '{approve}')",
        "SELECT revoke_api_key('0123456789abcdef', 'x')",
    ] {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
    let (status, _) = api
        .call(Method::GET, "/v1/issues", Some(&token), None)
        .await;
    assert_eq!(status, StatusCode::OK, "la key sigue vigente");
}

/// El rol administrativo crea y revoca keys y nada más: ni toca tablas ni otras funciones.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn admin_user_manages_keys_and_nothing_else(pool: PgPool) {
    let api = Api::new(&pool).await;
    let blocked = blocked_issue(&pool, api.tenant).await;
    let mut admin = api.admin.acquire().await.unwrap();
    let key = new_key(api.tenant, "ana", &["read"]);
    api_keys::create(&mut admin, &key).await.unwrap();
    assert!(
        api_keys::revoke(&mut admin, &key.prefix, "beto")
            .await
            .unwrap()
    );

    let reopen = format!("SELECT reopen_issue('{}', 'ana')", blocked.id);
    let attacks = [
        "SELECT count(*) FROM api_keys",
        "INSERT INTO api_keys (tenant_id, prefix, secret_sha256, owner, scopes)
         VALUES (gen_random_uuid(), '0123456789abcdef', repeat('a', 64), 'x', '{read}')",
        "UPDATE api_keys SET revoked_at = NULL",
        "DELETE FROM api_keys",
        "SELECT count(*) FROM issues",
        "SELECT count(*) FROM events",
        "UPDATE issues SET state = 'queued'",
        "SELECT append_event(gen_random_uuid(), gen_random_uuid(), 'internal', 'x', 'x',
            gen_random_uuid(), now(), '{}', '{}', 'x')",
        &reopen,
    ];
    for statement in attacks {
        let err = sqlx::query(statement)
            .execute(&mut *admin)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
}

/// Guardas de arranque: server y worker rechazan la URL administrativa; `akctl key` acepta solo
/// el rol administrativo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn startup_guards_separate_app_and_admin(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let err = ak_store::verify_app_privileges(&admin).await.unwrap_err();
    assert!(
        matches!(err, ak_store::StoreError::AdminAppUser(_)),
        "{err}"
    );
    ak_store::verify_app_privileges(&app).await.unwrap();

    ak_store::verify_admin_privileges(&admin).await.unwrap();
    for wrong in [&app, &pool] {
        let err = ak_store::verify_admin_privileges(wrong).await.unwrap_err();
        assert!(
            matches!(err, ak_store::StoreError::NotAdminUser(_)),
            "{err}"
        );
    }
}

/// Defectos bajos de E9-S1: header duplicado, `/v1/` con barra final y esquema sin distinguir
/// mayúsculas.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn authorization_header_edge_cases(pool: PgPool) {
    let api = Api::new(&pool).await;
    let key = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let send = |headers: Vec<String>, uri: &'static str| {
        let router = api.router.clone();
        async move {
            let mut request = Request::builder().method(Method::GET).uri(uri);
            for h in headers {
                request = request.header("authorization", h);
            }
            router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
                .status()
        }
    };

    let ok = format!("Bearer {key}");
    assert_eq!(send(vec![ok.clone()], "/v1/issues").await, StatusCode::OK);
    for scheme in ["bearer", "BEARER", "BeArEr"] {
        assert_eq!(
            send(vec![format!("{scheme} {key}")], "/v1/issues").await,
            StatusCode::OK,
            "{scheme}"
        );
    }
    // Dos headers, aunque los dos sean válidos (o uno inválido): 401.
    for pair in [
        vec![ok.clone(), ok.clone()],
        vec![ok.clone(), "Bearer ak_x".to_owned()],
        vec!["Bearer ak_x".to_owned(), ok.clone()],
    ] {
        assert_eq!(send(pair, "/v1/issues").await, StatusCode::UNAUTHORIZED);
    }
    // `/v1/` y `/v1`: sin auth 401 (nunca 404); con key válida, 404 de ruta.
    for uri in ["/v1/", "/v1", "/v1/nada", "/v1/issues/"] {
        assert_eq!(send(vec![], uri).await, StatusCode::UNAUTHORIZED, "{uri}");
    }
    for uri in ["/v1/", "/v1/nada"] {
        assert_eq!(
            send(vec![ok.clone()], uri).await,
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
}

/// `issue.reopened` registra la key (id y prefijo) y el humano sale de su `owner`. QA de E9-S2:
/// la autoría no se puede falsificar con lo que la app puede leer de `api_keys` (id, prefijo,
/// owner, hash): la base exige el secreto de la key.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reopen_records_the_key_and_the_database_checks_it(pool: PgPool) {
    let api = Api::new(&pool).await;
    let blocked = blocked_issue(&pool, api.tenant).await;
    let operate = api.key(api.tenant, "carla", &[Scope::Operate]).await;
    let (status, body) = api
        .call(
            Method::POST,
            &format!("/v1/issues/{}/reopen", blocked.id),
            Some(&operate),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let payload: Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'issue.reopened'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let key = api_keys::find_by_prefix(&mut pool.acquire().await.unwrap(), &operate[3..19])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(payload["human"], "carla");
    assert_eq!(payload["key_id"], key.id.to_string());
    assert_eq!(payload["key_prefix"], key.prefix);
    let text = payload.to_string();
    assert!(!text.contains(&operate[20..]) && !text.contains(&key.secret_sha256));

    // Directo a la base como la aplicación, sobre otro issue bloqueado.
    let other = blocked_issue(&pool, api.tenant).await;
    let read_only = api.key(api.tenant, "carla", &[Scope::Read]).await;
    let revoked = api.key(api.tenant, "carla", &[Scope::Operate]).await;
    let foreign = api
        .key(
            TenantId::from_uuid(Uuid::now_v7()),
            "carla",
            &[Scope::Operate],
        )
        .await;
    let mut admin = api.admin.acquire().await.unwrap();
    api_keys::revoke(&mut admin, &revoked[3..19], "beto")
        .await
        .unwrap();
    let mut conn = api.app.acquire().await.unwrap();
    // Lo que la app sí puede leer: el hash. No sirve como prueba.
    let stored_hash: String =
        sqlx::query_scalar("SELECT secret_sha256 FROM api_keys WHERE id = $1")
            .bind(key.id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    let cases: [(&str, &str, &str, &str); 7] = [
        ("key de carla sin secreto", &operate[3..19], "", "42501"),
        (
            "secreto de otra key",
            &operate[3..19],
            &read_only[20..],
            "42501",
        ),
        (
            "hash leído de api_keys",
            &operate[3..19],
            &stored_hash,
            "42501",
        ),
        (
            "key sin operate",
            &read_only[3..19],
            &read_only[20..],
            "42501",
        ),
        ("key revocada", &revoked[3..19], &revoked[20..], "42501"),
        (
            "prefijo inexistente",
            "0123456789abcdef",
            &operate[20..],
            "42501",
        ),
        (
            "key de otro tenant",
            &foreign[3..19],
            &foreign[20..],
            "P0002",
        ),
    ];
    for (case, prefix, secret, code) in cases {
        let err = issues::reopen_with_key(&mut conn, other.id, prefix, secret, None)
            .await
            .unwrap_err();
        let ak_store::StoreError::Db(err) = err else {
            panic!("{case}: {err}")
        };
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{case}: {err}");
    }
    // La firma vieja, con un humano a elección, ya no es de la app.
    let err = issues::reopen(&mut conn, other.id, &ak_domain::HumanId::new("carla"))
        .await
        .unwrap_err();
    let ak_store::StoreError::Db(err) = err else {
        panic!("{err}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    assert_eq!(
        issues::get(&mut conn, other.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Blocked
    );

    // Con el secreto correcto, la app sí reabre (es el camino de la API).
    issues::reopen_with_key(&mut conn, other.id, &operate[3..19], &operate[20..], None)
        .await
        .unwrap();
    assert_eq!(
        issues::get(&mut conn, other.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Queued
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn even_the_owner_can_only_revoke_once(pool: PgPool) {
    let api = Api::new(&pool).await;
    api.key(api.tenant, "ana", &[Scope::Read]).await;
    let insert_revoked = "INSERT INTO api_keys (tenant_id, prefix, secret_sha256, owner, scopes,
            revoked_at, revoked_by)
         VALUES (gen_random_uuid(), 'fedcba9876543210', repeat('a', 64), 'x', '{read}', now(), 'x')";
    for statement in [
        insert_revoked,
        "UPDATE api_keys SET scopes = '{read,approve}'",
        "UPDATE api_keys SET revoked_at = now()",
    ] {
        let err = sqlx::query(statement).execute(&pool).await.unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "{statement}: {err}"
        );
    }
    sqlx::query("UPDATE api_keys SET revoked_at = now(), revoked_by = 'ana'")
        .execute(&pool)
        .await
        .unwrap();
    let err = sqlx::query("UPDATE api_keys SET revoked_at = NULL, revoked_by = NULL")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
}

/// (método, plantilla del OpenAPI, uri real, key, cuerpo, estado esperado)
/// Una entrega de hook saliente en la DLQ del tenant (E12-S4): suscripción registrada por el rol
/// administrativo, evento posterior y entrega cerrada como `dead` por la app.
async fn dead_letter(pool: &PgPool, api: &Api) {
    let mut admin = api.admin.acquire().await.unwrap();
    let sub = ak_store::hooks::create_subscription(
        &mut admin,
        &ak_store::hooks::NewSubscription {
            tenant_id: api.tenant,
            name: "contrato".to_owned(),
            url: "https://hooks.example.com/contrato".to_owned(),
            kinds: vec!["issue.*".to_owned()],
            created_by: "ana".to_owned(),
        },
    )
    .await
    .unwrap();
    drop(admin);
    new_issue(pool, api.tenant, "para la DLQ").await;
    let event_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM events WHERE tenant_id = $1 AND kind = 'issue.requested'
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_one(&api.app)
    .await
    .unwrap();
    let mut app = api.app.acquire().await.unwrap();
    let event = ak_store::events::get(&mut app, EventId::from_uuid(event_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ak_store::hooks::enqueue(&mut app, &event).await.unwrap(), 1);
    let id: Uuid = sqlx::query_scalar("SELECT id FROM hook_deliveries WHERE subscription_id = $1")
        .bind(sub)
        .fetch_one(&mut *app)
        .await
        .unwrap();
    let outcome = ak_store::hooks::mark_failed(
        &mut app,
        id,
        Some(503),
        "HTTP 503",
        1,
        false,
        std::time::Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(outcome, ak_store::hooks::FailureOutcome::Dead);
}

type Case<'a> = (Method, &'a str, String, Option<&'a str>, Option<Value>, u16);

/// Test de contrato: recorre cada operación del OpenAPI generado y valida estado y cuerpo de
/// cada respuesta contra el schema declarado para ese estado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn every_endpoint_answers_according_to_the_openapi_schema(pool: PgPool) {
    let api = Api::new(&pool).await;
    let spec: Value = serde_json::from_str(&ak_api::openapi_json()).unwrap();
    let (issue, run_id, _) =
        leased_with_run_in_repo(&pool, api.tenant, "con corrida", Some("org/r")).await;
    let blocked = blocked_issue(&pool, api.tenant).await;
    let event_id: Uuid = sqlx::query_scalar("SELECT id FROM events ORDER BY seq LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let approve = api.key(api.tenant, "ana", &[Scope::Approve]).await;
    let control = api.key(api.tenant, "ana", &[Scope::Control]).await;
    let missing = Uuid::now_v7();
    dead_letter(&pool, &api).await;
    let decision = json!({ "artifact_hash": APPROVAL_HASH });
    let (_, to_approve) =
        waiting_approval(&pool, api.tenant, "aprobar", Some("aws_db_instance.orders")).await;
    let (_, to_reject) = waiting_approval(&pool, api.tenant, "rechazar", None).await;
    let approve_body = json!({
        "artifact_hash": APPROVAL_HASH,
        "confirmation": "aws_db_instance.orders",
        "via": { "channel": "cli" }
    });
    let new_issue = json!({ "role": "dev", "title": "por contrato" });
    let thread = json!({ "conversation": "C0CANAL", "thread": "1712345678.000100" });
    allow_channels(&api, api.tenant, &["C0CANAL", "C0OTRO"]).await;
    let new_objective = json!({
        "title": "por contrato",
        "owner_role": "dev",
        "key_results": [{
            "metric": "issues", "comparator": ">=", "target": 1,
            "source": "verifier", "query": "issues_done"
        }]
    });
    let new_kr = json!({
        "metric": "p95_latency_ms", "comparator": "<", "target": 300,
        "source": "prometheus", "query": "histogram_quantile(0.95, x)"
    });
    let (_, created) = api
        .call(
            Method::POST,
            "/v1/objectives",
            Some(&operate),
            Some(new_objective.clone()),
        )
        .await;
    let objective_id = created["id"].as_str().unwrap().to_owned();
    let kr_id = created["key_results"][0]["id"].as_str().unwrap().to_owned();
    let (_, to_close) = api
        .call(
            Method::POST,
            "/v1/objectives",
            Some(&operate),
            Some(new_objective.clone()),
        )
        .await;
    let to_close = to_close["id"].as_str().unwrap().to_owned();

    // E7-S4: un issue en cola (pausa manual), uno pausado por el breaker, uno en `awaiting_tool`
    // (cancelación manual RH-21) y el rol con una pausa del breaker.
    let queued = queued_issue(&pool, api.tenant, "para pausar").await;
    let tripped = queued_issue(&pool, api.tenant, "con breaker").await;
    let (awaiting_tool_issue, _, _) =
        leased_with_run(&pool, api.tenant, "esperando herramienta").await;
    sqlx::query("UPDATE issues SET state = 'awaiting_tool' WHERE id = $1")
        .bind(awaiting_tool_issue.id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    {
        let mut conn = api.app.acquire().await.unwrap();
        issues::pause(
            &mut conn,
            tripped.id,
            issues::PauseReason::ConsecutiveFailures,
        )
        .await
        .unwrap();
        ak_store::pauses::insert(
            &mut conn,
            &ak_store::pauses::NewRolePause {
                tenant_id: api.tenant,
                role: "dev".into(),
                reason: ak_store::pauses::RolePauseReason::TokenSpike,
                resets_at: None,
                run_id: None,
                details: json!({}),
            },
        )
        .await
        .unwrap();
    }
    // Un presupuesto del tenant: `GET /v1/budgets` lee su consumo como la app.
    {
        let mut owner = pool.acquire().await.unwrap();
        ak_ledger::budgets::set(
            &mut owner,
            &ak_ledger::budgets::BudgetSpec {
                tenant_id: api.tenant,
                scope: ak_ledger::budgets::BudgetScope::Role,
                scope_id: "dev".into(),
                period: ak_ledger::budgets::BudgetPeriod::Day,
                limit_weighted: 1_000_000,
                limit_cost_micros: None,
                soft_pct: 80,
                hard_pct: 100,
            },
            &ak_domain::HumanId::new("ana"),
        )
        .await
        .unwrap();
    }
    // E10-S5: dos entradas de memoria de la corrida (una se purga por id).
    let run = RunId::from_uuid(run_id);
    // E13-S2: la corrida corre en el brazo control de un experimento.
    {
        let mut conn = api.app.acquire().await.unwrap();
        ak_store::experiments::set_arm(&mut conn, run, "rtk-dev", "control")
            .await
            .unwrap();
    }
    let memory_keep = memory_entry(&api, run, "org/r", "keep", "note:1").await;
    let memory_purge = memory_entry(&api, run, "org/r", "purgar", "note:2").await;
    let via = json!({ "via": { "channel": "slack", "team_id": "T1", "user_id": "U1" } });
    let comment = json!({
        "text": "ojo con el timeout",
        "via": { "channel": "slack", "team_id": "T1", "user_id": "U1",
                 "conversation": "C0CANAL", "message": "1712345678.000200" }
    });

    // E12-S5: un deploy sano y un incidente del servicio `api` en el modelo del mundo, con la
    // procedencia de un evento real del log (la proyección la escribe el consumidor; acá, a mano).
    {
        use ak_domain::world::{EdgeWrite, NodeKind, NodeRef, NodeWrite, Rel};
        let mut conn = api.app.acquire().await.unwrap();
        let from = ak_store::worldmodel::Provenance {
            event_id: EventId::from_uuid(event_id),
            seq: 1,
            occurred_at: Utc::now(),
            via: "deploy.healthy".into(),
        };
        let attrs = |v: Value| v.as_object().unwrap().clone();
        let deploy = NodeWrite {
            node: NodeRef::new(NodeKind::Deploy, "run-1:canary"),
            attrs: attrs(
                json!({"service": "api", "env": "prod", "outcome": "healthy", "deployed_revision": 4}),
            ),
        };
        let incident = NodeWrite {
            node: NodeRef::new(NodeKind::Incident, "alertmanager:f1"),
            attrs: attrs(json!({"service": "api", "state": "firing", "severity": "critical"})),
        };
        let service = NodeWrite {
            node: NodeRef::new(NodeKind::Service, "api"),
            attrs: serde_json::Map::new(),
        };
        for node in [&deploy, &incident, &service] {
            ak_store::worldmodel::upsert_node(&mut conn, api.tenant, node, &from)
                .await
                .unwrap();
        }
        let edge = EdgeWrite {
            from: deploy.node.clone(),
            rel: Rel::Of,
            to: service.node.clone(),
        };
        ak_store::worldmodel::upsert_edge(&mut conn, api.tenant, &edge, &from)
            .await
            .unwrap();
    }

    // (método, plantilla del OpenAPI, uri real, key, cuerpo, estado esperado)
    let cases: Vec<Case> = vec![
        (
            Method::GET,
            "/v1/issues",
            "/v1/issues".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/issues",
            "/v1/issues?state=blocked&role=dev&limit=1".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/issues",
            "/v1/issues?limit=500".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/issues",
            "/v1/issues".into(),
            None,
            None,
            401,
        ),
        (
            Method::POST,
            "/v1/issues",
            "/v1/issues".into(),
            Some(&operate),
            Some(new_issue.clone()),
            201,
        ),
        (
            Method::POST,
            "/v1/issues",
            "/v1/issues".into(),
            Some(&read),
            Some(new_issue.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/issues",
            "/v1/issues".into(),
            Some(&operate),
            Some(json!({})),
            422,
        ),
        (
            Method::GET,
            "/v1/issues/{id}",
            format!("/v1/issues/{}", issue.id),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/issues/{id}",
            format!("/v1/issues/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/issues/{id}",
            "/v1/issues/no-uuid".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/reopen",
            format!("/v1/issues/{}/reopen", blocked.id),
            Some(&operate),
            None,
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/reopen",
            format!("/v1/issues/{}/reopen", blocked.id),
            Some(&operate),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/reopen",
            format!("/v1/issues/{missing}/reopen"),
            Some(&operate),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/reopen",
            format!("/v1/issues/{missing}/reopen"),
            Some(&read),
            None,
            403,
        ),
        (
            Method::GET,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&read),
            None,
            404,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&read),
            Some(thread.clone()),
            403,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&operate),
            Some(thread.clone()),
            201,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&operate),
            Some(thread.clone()),
            200,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&operate),
            Some(json!({ "conversation": "C0OTRO", "thread": "1.2" })),
            409,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{missing}/threads/slack"),
            Some(&operate),
            Some(json!({ "conversation": "C0OTRO", "thread": "3.4" })),
            404,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&operate),
            Some(json!({ "conversation": "<!channel>", "thread": "1.2" })),
            422,
        ),
        (
            Method::PUT,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&operate),
            Some(json!({ "conversation": "C0FUERA", "thread": "5.6" })),
            422,
        ),
        (
            Method::GET,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/slack", issue.id),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/issues/{id}/threads/{channel}",
            format!("/v1/issues/{}/threads/irc", issue.id),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/runs",
            "/v1/runs".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/runs",
            format!("/v1/runs?issue_id={}", issue.id),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/runs/{id}",
            format!("/v1/runs/{run_id}"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/runs/{id}",
            format!("/v1/runs/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/cache",
            format!("/v1/runs/{run_id}/cache"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/cache",
            format!("/v1/runs/{missing}/cache"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/cache",
            "/v1/runs/no-uuid/cache".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/cache",
            format!("/v1/runs/{run_id}/cache"),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/trace",
            format!("/v1/runs/{missing}/trace"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/trace",
            format!("/v1/runs/{run_id}/trace"),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/runs/{id}/trace",
            "/v1/runs/no-uuid/trace".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/tool-jobs/{id}/log",
            format!("/v1/tool-jobs/{missing}/log"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/tool-jobs/{id}/log",
            format!("/v1/tool-jobs/{missing}/log"),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/tool-jobs/{id}/log",
            "/v1/tool-jobs/no-uuid/log".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/ledger",
            "/v1/ledger".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/ledger",
            format!("/v1/ledger?run_id={run_id}&limit=1"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/events",
            "/v1/events?limit=3".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/events",
            "/v1/events?kind=issue.requested".into(),
            Some(&approve),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/events/{id}",
            format!("/v1/events/{event_id}"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/events/{id}",
            format!("/v1/events/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/stats",
            "/v1/stats".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/stats",
            "/v1/stats?period=all".into(),
            Some(&approve),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/stats",
            "/v1/stats?period=year".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/skills/usage",
            "/v1/skills/usage?role=dev&days=30".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/skills/usage",
            "/v1/skills/usage?days=0".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/skills/usage",
            "/v1/skills/usage".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/stats",
            "/v1/stats".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/hooks/dead-letters",
            "/v1/hooks/dead-letters".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/hooks/dead-letters",
            "/v1/hooks/dead-letters?limit=1".into(),
            Some(&approve),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/hooks/dead-letters",
            "/v1/hooks/dead-letters?cursor=x".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/hooks/dead-letters",
            "/v1/hooks/dead-letters".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/roles",
            "/v1/roles".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/roles/{name}",
            "/v1/roles/dev".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/roles/{name}",
            "/v1/roles/nadie".into(),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/whoami",
            "/v1/whoami".into(),
            Some(&approve),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/whoami",
            "/v1/whoami".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/approvals",
            "/v1/approvals?state=requested&limit=1".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/approvals",
            "/v1/approvals?state=aprobada".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/approvals",
            "/v1/approvals".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/approvals/{id}",
            format!("/v1/approvals/{to_approve}"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/approvals/{id}",
            format!("/v1/approvals/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/approvals/{id}",
            "/v1/approvals/nada".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{missing}/approve"),
            Some(&read),
            Some(decision.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{missing}/approve"),
            Some(&approve),
            Some(decision.clone()),
            404,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{missing}/approve"),
            Some(&approve),
            Some(json!({})),
            422,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{to_approve}/approve"),
            Some(&approve),
            Some(decision.clone()),
            422,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{to_approve}/approve"),
            Some(&approve),
            Some(json!({ "artifact_hash": "0".repeat(64) })),
            409,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/approve",
            format!("/v1/approvals/{to_approve}/approve"),
            Some(&approve),
            Some(approve_body.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/reject",
            format!("/v1/approvals/{missing}/reject"),
            Some(&operate),
            Some(decision.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/reject",
            format!("/v1/approvals/{to_reject}/reject"),
            Some(&approve),
            Some(json!({ "artifact_hash": APPROVAL_HASH, "changes_requested": true })),
            200,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/reject",
            format!("/v1/approvals/{to_reject}/reject"),
            Some(&approve),
            Some(decision.clone()),
            409,
        ),
        (
            Method::POST,
            "/v1/approvals/{id}/reject",
            format!("/v1/approvals/{missing}/reject"),
            None,
            Some(decision.clone()),
            401,
        ),
        (
            Method::GET,
            "/v1/objectives",
            "/v1/objectives?status=active&limit=1".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/objectives",
            "/v1/objectives?status=nada".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/objectives",
            "/v1/objectives".into(),
            None,
            None,
            401,
        ),
        (
            Method::POST,
            "/v1/objectives",
            "/v1/objectives".into(),
            Some(&operate),
            Some(new_objective.clone()),
            201,
        ),
        (
            Method::POST,
            "/v1/objectives",
            "/v1/objectives".into(),
            Some(&read),
            Some(new_objective.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/objectives",
            "/v1/objectives".into(),
            Some(&operate),
            Some(json!({ "title": "sin KR", "owner_role": "dev", "key_results": [] })),
            422,
        ),
        (
            Method::POST,
            "/v1/objectives",
            "/v1/objectives".into(),
            Some(&operate),
            Some(json!({
                "title": "descripción enorme",
                "owner_role": "dev",
                "description": "x".repeat(20_001),
                "key_results": [{
                    "metric": "m", "comparator": "<", "target": 1,
                    "source": "verifier", "query": "issues_done"
                }]
            })),
            422,
        ),
        (
            Method::GET,
            "/v1/objectives/{id}",
            format!("/v1/objectives/{objective_id}"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/objectives/{id}",
            format!("/v1/objectives/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/objectives/{id}",
            "/v1/objectives/no-uuid".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            format!("/v1/objectives/{objective_id}/key_results"),
            Some(&operate),
            Some(new_kr.clone()),
            201,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            format!("/v1/objectives/{objective_id}/key_results"),
            Some(&operate),
            Some(
                json!({ "metric": "m", "comparator": "<", "target": 1, "source": "verifier", "query": "otra" }),
            ),
            422,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            format!("/v1/objectives/{missing}/key_results"),
            Some(&operate),
            Some(new_kr.clone()),
            404,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            format!("/v1/objectives/{objective_id}/key_results"),
            Some(&read),
            Some(new_kr.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            "/v1/objectives/no-uuid/key_results".into(),
            Some(&operate),
            Some(new_kr.clone()),
            400,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/close",
            format!("/v1/objectives/{to_close}/close"),
            Some(&operate),
            None,
            200,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/close",
            format!("/v1/objectives/{to_close}/close"),
            Some(&operate),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/key_results",
            format!("/v1/objectives/{to_close}/key_results"),
            Some(&operate),
            Some(new_kr.clone()),
            409,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/close",
            format!("/v1/objectives/{missing}/close"),
            Some(&operate),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/close",
            format!("/v1/objectives/{objective_id}/close"),
            Some(&read),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/objectives/{id}/close",
            "/v1/objectives/no-uuid/close".into(),
            Some(&operate),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/key_results/{id}",
            format!("/v1/key_results/{kr_id}"),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/key_results/{id}",
            format!("/v1/key_results/{missing}"),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/key_results/{id}",
            "/v1/key_results/no-uuid".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/key_results/{id}",
            format!("/v1/key_results/{kr_id}"),
            None,
            None,
            401,
        ),
        // E7-S4 / RH-20: control humano desde los canales (exige scope `control`, nunca `operate`).
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/dev/pause".into(),
            Some(&operate),
            None,
            403,
        ),
        // T-12 (ADR-0075): parada de emergencia de la plataforma.
        (
            Method::POST,
            "/v1/platform/halt",
            "/v1/platform/halt".into(),
            None,
            Some(json!({ "reason": "emergencia" })),
            401,
        ),
        (
            Method::POST,
            "/v1/platform/halt",
            "/v1/platform/halt".into(),
            Some(&read),
            Some(json!({ "reason": "emergencia" })),
            403,
        ),
        (
            Method::POST,
            "/v1/platform/halt",
            "/v1/platform/halt".into(),
            Some(&operate),
            Some(json!({ "reason": "   " })),
            422,
        ),
        (
            Method::POST,
            "/v1/platform/halt",
            "/v1/platform/halt".into(),
            Some(&operate),
            Some(json!({ "reason": "emergencia en contrato" })),
            200,
        ),
        (
            Method::POST,
            "/v1/platform/resume",
            "/v1/platform/resume".into(),
            None,
            None,
            401,
        ),
        (
            Method::POST,
            "/v1/platform/resume",
            "/v1/platform/resume".into(),
            Some(&read),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/platform/resume",
            "/v1/platform/resume".into(),
            Some(&operate),
            Some(json!({ "reason": "   " })),
            422,
        ),
        (
            Method::POST,
            "/v1/platform/resume",
            "/v1/platform/resume".into(),
            Some(&operate),
            Some(json!({ "reason": "vuelta a operar" })),
            200,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/otro/pause".into(),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/no%20valido/pause".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/dev/pause".into(),
            Some(&control),
            Some(json!({ "via": { "channel": "fax" } })),
            422,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/dev/pause".into(),
            Some(&control),
            Some(via.clone()),
            201,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/pause",
            "/v1/roles/dev/pause".into(),
            Some(&control),
            None,
            200,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/dev/resume".into(),
            Some(&control),
            Some(via.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/dev/resume".into(),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/dev/resume".into(),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/otro/resume".into(),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/dev%2A/resume".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/resume",
            "/v1/roles/dev/resume".into(),
            Some(&control),
            Some(json!({ "via": { "channel": "slack", "user_id": "<!here>" } })),
            422,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/dev/breaker/reset".into(),
            Some(&control),
            None,
            200,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/dev/breaker/reset".into(),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/dev/breaker/reset".into(),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/otro/breaker/reset".into(),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/a%20b/breaker/reset".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/roles/{name}/breaker/reset",
            "/v1/roles/dev/breaker/reset".into(),
            Some(&control),
            Some(json!({ "otro": 1 })),
            422,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            format!("/v1/issues/{}/pause", queued.id),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            format!("/v1/issues/{}/pause", issue.id),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            format!("/v1/issues/{missing}/pause"),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            "/v1/issues/no-uuid/pause".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            format!("/v1/issues/{}/pause", queued.id),
            Some(&control),
            Some(json!({ "via": 3 })),
            422,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/pause",
            format!("/v1/issues/{}/pause", queued.id),
            Some(&control),
            Some(via.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{}/cancel", awaiting_tool_issue.id),
            Some(&read),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{}/cancel", awaiting_tool_issue.id),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{}/cancel", issue.id),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{missing}/cancel"),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            "/v1/issues/no-uuid/cancel".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{}/cancel", awaiting_tool_issue.id),
            Some(&control),
            Some(json!({ "via": 3 })),
            422,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/cancel",
            format!("/v1/issues/{}/cancel", awaiting_tool_issue.id),
            Some(&control),
            Some(via.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            format!("/v1/issues/{}/breaker/reset", queued.id),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            format!("/v1/issues/{}/resume", queued.id),
            Some(&control),
            Some(via.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            format!("/v1/issues/{}/resume", queued.id),
            Some(&control),
            None,
            409,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            format!("/v1/issues/{}/resume", queued.id),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            format!("/v1/issues/{missing}/resume"),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            "/v1/issues/x/resume".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/resume",
            format!("/v1/issues/{}/resume", queued.id),
            Some(&control),
            Some(json!({ "via": { "channel": "slack", "extra": 1 } })),
            422,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            format!("/v1/issues/{}/breaker/reset", tripped.id),
            Some(&control),
            Some(via.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            format!("/v1/issues/{}/breaker/reset", tripped.id),
            Some(&operate),
            None,
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            format!("/v1/issues/{missing}/breaker/reset"),
            Some(&control),
            None,
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            "/v1/issues/x/breaker/reset".into(),
            Some(&control),
            None,
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/breaker/reset",
            format!("/v1/issues/{}/breaker/reset", tripped.id),
            Some(&control),
            Some(json!([])),
            422,
        ),
        (
            Method::GET,
            "/v1/budgets",
            "/v1/budgets".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/budgets",
            "/v1/budgets".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/budgets",
            "/v1/budgets".into(),
            Some(&approve),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/threads/{channel}",
            "/v1/threads/slack?conversation=C0CANAL&thread=1712345678.000100".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/threads/{channel}",
            "/v1/threads/slack?conversation=C0CANAL&thread=1.2".into(),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/threads/{channel}",
            "/v1/threads/slack?conversation=C0CANAL".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/threads/{channel}",
            "/v1/threads/slack?conversation=C0CANAL&thread=1.2".into(),
            None,
            None,
            401,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            format!("/v1/issues/{}/comments", queued.id),
            Some(&operate),
            Some(comment.clone()),
            201,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            format!("/v1/issues/{}/comments", queued.id),
            Some(&operate),
            Some(comment.clone()),
            200,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            format!("/v1/issues/{}/comments", queued.id),
            Some(&read),
            Some(comment.clone()),
            403,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            format!("/v1/issues/{missing}/comments"),
            Some(&operate),
            Some(comment.clone()),
            404,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            "/v1/issues/x/comments".into(),
            Some(&operate),
            Some(comment.clone()),
            400,
        ),
        (
            Method::POST,
            "/v1/issues/{id}/comments",
            format!("/v1/issues/{}/comments", queued.id),
            Some(&operate),
            Some(json!({ "text": "   " })),
            422,
        ),
        (
            Method::GET,
            "/v1/memory",
            "/v1/memory?role=dev&project=org/r&q=keep".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/memory",
            "/v1/memory?kind=otro".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/memory",
            "/v1/memory".into(),
            None,
            None,
            401,
        ),
        (
            Method::POST,
            "/v1/memory/purge",
            "/v1/memory/purge".into(),
            Some(&read),
            Some(json!({ "role": "dev", "project": "org/r", "id": memory_purge })),
            403,
        ),
        (
            Method::POST,
            "/v1/memory/purge",
            "/v1/memory/purge".into(),
            Some(&operate),
            Some(json!({ "role": "dev", "project": "org/r", "id": missing })),
            404,
        ),
        (
            Method::POST,
            "/v1/memory/purge",
            "/v1/memory/purge".into(),
            Some(&operate),
            Some(json!({ "role": "dev" })),
            422,
        ),
        (
            Method::POST,
            "/v1/memory/purge",
            "/v1/memory/purge".into(),
            Some(&operate),
            Some(json!({ "role": "dev", "project": "org/r", "id": memory_purge })),
            200,
        ),
        (
            Method::POST,
            "/v1/memory/purge",
            "/v1/memory/purge".into(),
            None,
            Some(json!({ "role": "dev", "project": "org/r" })),
            401,
        ),
        // E12-S5: modelo del mundo (solo lectura).
        (
            Method::GET,
            "/v1/world/neighborhood",
            "/v1/world/neighborhood?kind=service&key=api".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/world/neighborhood",
            "/v1/world/neighborhood?kind=service&key=nadie".into(),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/world/neighborhood",
            "/v1/world/neighborhood?kind=cluster&key=api".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/world/neighborhood",
            "/v1/world/neighborhood?kind=service&key=api".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/last-healthy-deploy",
            "/v1/world/services/api/last-healthy-deploy".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/last-healthy-deploy",
            "/v1/world/services/web/last-healthy-deploy".into(),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/last-healthy-deploy",
            format!("/v1/world/services/{}/last-healthy-deploy", "a".repeat(201)),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/last-healthy-deploy",
            "/v1/world/services/api/last-healthy-deploy".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/incidents",
            "/v1/world/services/api/incidents?state=firing".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/incidents",
            "/v1/world/services/api/incidents?limit=0".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/world/services/{name}/incidents",
            "/v1/world/services/api/incidents".into(),
            None,
            None,
            401,
        ),
        // E13-S2: experimentos A/B (solo lectura).
        (
            Method::GET,
            "/v1/experiments",
            "/v1/experiments".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/experiments",
            "/v1/experiments".into(),
            None,
            None,
            401,
        ),
        (
            Method::GET,
            "/v1/experiments/{id}",
            "/v1/experiments/rtk-dev?min_issues=10".into(),
            Some(&read),
            None,
            200,
        ),
        (
            Method::GET,
            "/v1/experiments/{id}",
            "/v1/experiments/otro".into(),
            Some(&read),
            None,
            404,
        ),
        (
            Method::GET,
            "/v1/experiments/{id}",
            "/v1/experiments/rtk-dev?min_issues=1".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/experiments/{id}",
            "/v1/experiments/Mal".into(),
            Some(&read),
            None,
            400,
        ),
        (
            Method::GET,
            "/v1/experiments/{id}",
            "/v1/experiments/rtk-dev".into(),
            None,
            None,
            401,
        ),
    ];
    let _ = memory_keep;

    let mut exercised = BTreeSet::new();
    for (method, template, uri, key, body, expected) in cases {
        let (status, value) = api.call(method.clone(), &uri, key, body).await;
        assert_eq!(status.as_u16(), expected, "{method} {uri}: {value}");
        let op = &spec["paths"][template][method.as_str().to_lowercase()];
        assert!(op.is_object(), "{method} {template} no está en el OpenAPI");
        let response = &op["responses"][status.as_str()];
        assert!(
            response.is_object(),
            "{method} {template}: {status} no está documentado"
        );
        let schema = &response["content"]["application/json"]["schema"];
        assert!(
            schema.is_object(),
            "{method} {template} {status} sin schema"
        );
        let root = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "components": spec["components"],
            "allOf": [schema],
        });
        let validator = jsonschema::validator_for(&root).unwrap();
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "{method} {uri} ({status}): {errors:?}\n{value}"
        );
        // El validador no es vacuo: un cuerpo con otra forma no pasa.
        assert!(!validator.is_valid(&json!({ "items": 1, "error": 2 })));
        exercised.insert((method.as_str().to_lowercase(), template.to_owned()));
    }

    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            assert!(
                exercised.contains(&(method.clone(), path.clone())),
                "el test de contrato no cubre {method} {path}"
            );
        }
    }
}

/// E3-S5: la traza de una corrida se pide por la API, completa y redactada, en menos de 2 s;
/// sin traza es 404, vencida por retención 410 y sin object store 501 (todo según OpenAPI).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_trace_is_served_whole_and_fast_and_expired_is_410(pool: PgPool) {
    use ak_store::objects::{FsObjectStore, ObjectStore};
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsObjectStore::open(dir.path()).unwrap());
    let api = Api::with_traces(&pool, Some(store.clone())).await;
    let no_store = Api::new(&pool).await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (_, run_id, _) = leased_with_run(&pool, api.tenant, "con traza").await;
    let run = ak_domain::RunId::from_uuid(run_id);
    let uri = format!("/v1/runs/{run_id}/trace");

    // Corrida sin traza capturada.
    let (status, body) = api.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Traza de ~20 MB (como la deja el worker): 20 000 líneas de 1 KiB.
    let line = format!(r#"{{"type":"user","x":"{}"}}"#, "y".repeat(1000));
    let mut trace = String::new();
    for _ in 0..20_000 {
        trace.push_str(&line);
        trace.push('\n');
    }
    let key = ak_store::traces::key(api.tenant, run, db_now(&pool).await);
    store.put(&key, trace.as_bytes()).unwrap();
    let mut conn = pool.acquire().await.unwrap();
    ak_store::traces::set_ref(&mut conn, run, &key)
        .await
        .unwrap();
    drop(conn);

    let request = Request::builder()
        .uri(&uri)
        .header("authorization", format!("Bearer {read}"))
        .body(Body::empty())
        .unwrap();
    let started = std::time::Instant::now();
    let response = api.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/x-ndjson");
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(bytes.len(), trace.len());
    assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");

    // Otro tenant no la ve.
    let other = api
        .key(TenantId::from_uuid(Uuid::now_v7()), "eva", &[Scope::Read])
        .await;
    let (status, _) = api.call(Method::GET, &uri, Some(&other), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Server sin AK_TRACES_DIR.
    let (status, body) = no_store.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status.as_u16(), 501, "{body}");

    // La retención la borró: la referencia queda y la respuesta es 410.
    store.delete(&key).unwrap();
    let (status, body) = api.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
    assert_eq!(body["error"], "gone");

    let spec: Value = serde_json::from_str(&ak_api::openapi_json()).unwrap();
    let op = &spec["paths"]["/v1/runs/{id}/trace"]["get"]["responses"];
    for code in ["200", "404", "410", "501"] {
        assert!(op[code].is_object(), "{code} sin documentar");
    }
    assert!(op["200"]["content"]["application/x-ndjson"].is_object());
}

/// E3-S4 (criterio 3): el log completo de una herramienta larga se pide por la API; otro tenant
/// no lo ve, sin log es 404, vencido 410 y sin object store 501.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn tool_job_log_is_served_to_its_tenant_only(pool: PgPool) {
    use ak_store::objects::{FsObjectStore, ObjectStore};
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FsObjectStore::open(dir.path()).unwrap());
    let api = Api::with_traces(&pool, Some(store.clone())).await;
    let no_store = Api::new(&pool).await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (issue, run_id, _) = leased_with_run(&pool, api.tenant, "con herramienta").await;
    // La fila la arma el dueño (la app solo lee `tool_jobs`): queda corriendo y se cierra con
    // las funciones de la base, como lo hace el worker.
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tool_jobs (id, tenant_id, issue_id, run_id, role, job_ref, name, command,
                                artifact_hash, worker_id, spool_ref, timeout_secs, grace_secs,
                                expires_at)
         VALUES ($1, $2, $3, $4, 'dev', 'lt-0123456789abcdef', 'cargo-test', 'cargo test',
                 repeat('a', 64), 'w', 'host:/ws', 60, 0, now() + interval '1 hour')",
    )
    .bind(id)
    .bind(api.tenant.as_uuid())
    .bind(issue.id.as_uuid())
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    let uri = format!("/v1/tool-jobs/{id}/log");
    let (status, body) = api.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "sin log todavía: {body}");

    let key = ak_store::tool_jobs::log_key(api.tenant, id);
    store
        .put(&key, b"test t1 ... ok\ntest bad ... FAILED\n")
        .unwrap();
    sqlx::query("SELECT start_tool_job($1, 'w')")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "SELECT complete_tool_job($1, 'w', 'completed', 101, 'test bad ... FAILED', 1, $2, 35,
                                  false, NULL, NULL)",
    )
    .bind(id)
    .bind(key.as_str())
    .execute(&pool)
    .await
    .unwrap();
    let request = Request::builder()
        .uri(&uri)
        .header("authorization", format!("Bearer {read}"))
        .body(Body::empty())
        .unwrap();
    let response = api.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&bytes[..], b"test t1 ... ok\ntest bad ... FAILED\n");

    let other = api
        .key(TenantId::from_uuid(Uuid::now_v7()), "eva", &[Scope::Read])
        .await;
    let (status, _) = api.call(Method::GET, &uri, Some(&other), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = no_store.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status.as_u16(), 501, "{body}");
    store.delete(&key).unwrap();
    let (status, body) = api.call(Method::GET, &uri, Some(&read), None).await;
    assert_eq!(status, StatusCode::GONE, "{body}");
}

/// La allowlist de canales la administra el rol administrativo (ADR-0024, ADR-0027).
async fn allow_channels(api: &Api, tenant: TenantId, conversations: &[&str]) {
    let mut conn = api.admin.acquire().await.unwrap();
    for conversation in conversations {
        ak_store::channel_threads::allow(&mut conn, tenant, "slack", conversation)
            .await
            .unwrap();
    }
}

/// E7-S1, D2 de QA: un hilo solo puede apuntar a una conversación de la allowlist del tenant,
/// la app no puede ampliar la allowlist ni escribir el mapeo directo, y cada alta queda auditada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn thread_binding_needs_the_tenant_allowlist_and_is_audited(pool: PgPool) {
    let api = Api::new(&pool).await;
    let issue = new_issue(&pool, api.tenant, "con hilo").await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let uri = format!("/v1/issues/{}/threads/slack", issue.id);
    let body = json!({ "conversation": "C0ATACANTE", "thread": "1.1" });

    let (status, value) = api
        .call(Method::PUT, &uri, Some(&operate), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{value}");
    assert!(
        value["message"].as_str().unwrap().contains("allowlist"),
        "{value}"
    );

    // Otro tenant con ese canal permitido no lo habilita para este.
    allow_channels(&api, TenantId::from_uuid(Uuid::now_v7()), &["C0ATACANTE"]).await;
    let (status, _) = api
        .call(Method::PUT, &uri, Some(&operate), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // La app no puede ampliar la allowlist ni saltarse la función.
    let mut conn = api.app.acquire().await.unwrap();
    let err = ak_store::channel_threads::allow(&mut conn, api.tenant, "slack", "C0ATACANTE")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("permission denied"), "{err}");
    let err = sqlx::query(
        "INSERT INTO channel_threads (tenant_id, issue_id, channel, conversation, thread)
         VALUES ($1, $2, 'slack', 'C0ATACANTE', '1.1')",
    )
    .bind(api.tenant.as_uuid())
    .bind(issue.id.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    drop(conn);

    allow_channels(&api, api.tenant, &["C0CANAL"]).await;
    let ok = json!({ "conversation": "C0CANAL", "thread": "1.1" });
    let (status, value) = api
        .call(Method::PUT, &uri, Some(&operate), Some(ok.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (status, _) = api.call(Method::PUT, &uri, Some(&operate), Some(ok)).await;
    assert_eq!(status, StatusCode::OK);

    let audits: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'channel.thread_bound' AND tenant_id = $1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audits.len(),
        1,
        "un alta, un evento (el reintento no audita): {audits:?}"
    );
    let audit = &audits[0];
    assert_eq!(audit["issue_id"], issue.id.to_string());
    assert_eq!(audit["conversation"], "C0CANAL");
    assert_eq!(audit["thread"], "1.1");
    assert!(
        audit["by"].as_str().unwrap().starts_with("api:ana (key "),
        "{audit}"
    );
}

/// E8-S3 (ADR-0026): definir y cerrar objetivos exige `operate` y queda auditado con el dueño
/// de la key; leer exige `read`; otro tenant no los ve; un issue se vincula a un objetivo activo
/// del tenant; sin conexión de operador, definir responde 503 (nunca usa la de la aplicación).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objectives_are_human_defined_and_linked_from_issues(pool: PgPool) {
    let api = Api::new(&pool).await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let operate = api.key(api.tenant, "ana", &[Scope::Operate]).await;
    let body = json!({
        "title": "Latencia p95 bajo 300 ms",
        "owner_role": "dev",
        "stall_after_runs": 3,
        "key_results": [
            { "metric": "p95_latency_ms", "comparator": "<", "target": 300,
              "source": "prometheus", "query": "histogram_quantile(0.95, x) * 1000" },
            { "metric": "issues_done", "comparator": ">=", "target": 2,
              "source": "verifier", "query": "issues_done" }
        ]
    });

    let (status, _) = api
        .call(
            Method::POST,
            "/v1/objectives",
            Some(&read),
            Some(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, created) = api
        .call(
            Method::POST,
            "/v1/objectives",
            Some(&operate),
            Some(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["status"], "active");
    assert_eq!(created["created_by"], "ana");
    assert_eq!(created["stall_after_runs"], 3);
    assert_eq!(created["key_results"].as_array().unwrap().len(), 2);
    assert_eq!(created["key_results"][0]["comparator"], "<");
    assert_eq!(created["key_results"][0]["current"], Value::Null);
    let id = created["id"].as_str().unwrap().to_owned();

    let (status, listed) = api
        .call(Method::GET, "/v1/objectives", Some(&read), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["items"][0]["id"], id.as_str());
    assert_eq!(
        listed["items"][0]["key_results"].as_array().unwrap().len(),
        2
    );

    // Otro tenant: 404, no 403.
    let other = api
        .key(
            TenantId::from_uuid(Uuid::now_v7()),
            "eve",
            &[Scope::Operate],
        )
        .await;
    let (status, _) = api
        .call(
            Method::GET,
            &format!("/v1/objectives/{id}"),
            Some(&other),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = api
        .call(
            Method::POST,
            &format!("/v1/objectives/{id}/close"),
            Some(&other),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&other),
            Some(json!({ "role": "dev", "title": "x", "objective_id": id })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Vínculo issue → objetivo.
    let (status, issue) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(json!({ "role": "dev", "title": "bajar la latencia", "objective_id": id })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{issue}");
    assert_eq!(issue["objective_id"], id.as_str());
    let (_, linked) = api
        .call(
            Method::GET,
            &format!("/v1/issues?objective_id={id}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(linked["items"].as_array().unwrap().len(), 1);

    // Cierre humano, auditado con el dueño de la key; después no se vincula nada más.
    let (status, closed) = api
        .call(
            Method::POST,
            &format!("/v1/objectives/{id}/close"),
            Some(&operate),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(closed["status"], "closed");
    assert_eq!(closed["closed_by"], "ana");
    let (status, _) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(json!({ "role": "dev", "title": "tarde", "objective_id": id })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let kinds: Vec<(String, Value)> = sqlx::query_as(
        "SELECT kind, payload FROM events WHERE correlation_id = $1::uuid ORDER BY seq",
    )
    .bind(&id)
    .fetch_all(&pool)
    .await
    .unwrap();
    let names: Vec<&str> = kinds.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        [
            "objective.created",
            "key_result.added",
            "key_result.added",
            "objective.closed"
        ]
    );
    assert!(kinds.iter().all(|(_, p)| p["human"] == "ana"));

    // Sin conexión de operador: 503 claro, y nada se crea con la de la aplicación.
    let without_operator = ak_api::router(ApiState {
        pool: api.app.clone(),
        roles: Arc::from(Vec::new()),
        repos: Arc::default(),
        operator: None,
        traces: None,
        metrics: None,
        objective_max_issues: None,
    });
    let request = Request::post("/v1/objectives")
        .header("authorization", format!("Bearer {operate}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = without_operator.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM objectives")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

/// E7-S4 (ADR-0060): pausar, reanudar y resetear son acciones humanas con el dueño de la key como
/// humano y `via` solo como auditoría; sin conexión de operador, 503. Un comentario queda como
/// `comment.human` con su autor y no se duplica al reintentar el mismo mensaje del canal.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn channel_controls_record_the_key_owner_and_comments_are_deduplicated(pool: PgPool) {
    let api = Api::new(&pool).await;
    let operate = api.key(api.tenant, "mikel", &[Scope::Operate]).await;
    let control = api.key(api.tenant, "mikel", &[Scope::Control]).await;
    let via = json!({ "via": { "channel": "slack", "team_id": "T1", "user_id": "U1" } });

    // RH-20 (H23): una key con solo `operate` (como la del adaptador Slack) no puede pausar,
    // reanudar ni resetear breakers.
    let issue_check = queued_issue(&pool, api.tenant, "control-scope-check").await;
    for path in [
        "/v1/roles/dev/pause".to_owned(),
        "/v1/roles/dev/resume".to_owned(),
        "/v1/roles/dev/breaker/reset".to_owned(),
        format!("/v1/issues/{}/pause", issue_check.id),
        format!("/v1/issues/{}/resume", issue_check.id),
        format!("/v1/issues/{}/breaker/reset", issue_check.id),
    ] {
        let (status, body) = api.call(Method::POST, &path, Some(&operate), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "insufficient_scope", "{path}: {body}");
    }

    let (status, body) = api
        .call(
            Method::POST,
            "/v1/roles/dev/pause",
            Some(&control),
            Some(via.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let paused: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'role.paused' AND tenant_id = $1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(paused["human"], "mikel");
    assert_eq!(paused["reason"], "manual");
    assert_eq!(paused["via"]["user_id"], "U1");
    let mut conn = api.app.acquire().await.unwrap();
    let now = db_now(&pool).await;
    assert!(
        ak_store::pauses::is_paused(&mut conn, api.tenant, "dev", now)
            .await
            .unwrap()
    );
    drop(conn);

    // Otro tenant no ve la pausa.
    let other = TenantId::from_uuid(Uuid::now_v7());
    let mut conn = api.app.acquire().await.unwrap();
    assert!(
        !ak_store::pauses::is_paused(&mut conn, other, "dev", now)
            .await
            .unwrap()
    );
    drop(conn);

    // Sin la conexión de operador, la API no puede pausar.
    let no_operator = ak_api::router(ApiState {
        pool: api.app.clone(),
        roles: Arc::from(Vec::new()),
        repos: Arc::default(),
        traces: None,
        operator: None,
        metrics: None,
        objective_max_issues: None,
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/roles/dev/resume")
        .header("authorization", format!("Bearer {control}"))
        .body(Body::empty())
        .unwrap();
    let response = no_operator.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

    let issue = queued_issue(&pool, api.tenant, "comentado").await;
    let comment = json!({
        "text": "  ojo con el timeout  ",
        "mention": true,
        "via": { "channel": "slack", "team_id": "T1", "user_id": "U1",
                 "conversation": "C1", "message": "1.1" }
    });
    let uri = format!("/v1/issues/{}/comments", issue.id);
    let (status, first) = api
        .call(Method::POST, &uri, Some(&operate), Some(comment.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let (status, again) = api
        .call(Method::POST, &uri, Some(&operate), Some(comment))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["event_id"], again["event_id"]);
    let (source, payload): (String, Value) = sqlx::query_as(
        "SELECT source::text, payload FROM events WHERE kind = 'comment.human' AND tenant_id = $1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(source, "slack");
    assert_eq!(payload["text"], "ojo con el timeout");
    assert_eq!(payload["mention"], true);
    assert_eq!(payload["by"], "mikel");
    assert_eq!(payload["role"], "dev");
    assert_eq!(payload["issue_id"], issue.id.as_uuid().to_string());
}

/// T-09e (H42 punto 4): `GET /v1/runs` y `GET /v1/runs/{id}` exponen `workspace_repo` y
/// `saved_commit` (40 hex o `null`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runs_expose_saved_commit_and_workspace_repo(pool: PgPool) {
    let api = Api::new(&pool).await;
    let (_issue_saved, run_saved, _) = leased_with_run(&pool, api.tenant, "con guardado").await;
    let (_issue_plain, run_plain, _) = leased_with_run(&pool, api.tenant, "sin guardado").await;
    let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
    let pub_sha = "11223344556677889900aabbccddeeff00112233";
    {
        let mut conn = api.app.acquire().await.unwrap();
        runs::set_workspace_repo(&mut conn, RunId::from_uuid(run_saved), "acme/limceron")
            .await
            .unwrap();
        runs::set_saved_commit(&mut conn, RunId::from_uuid(run_saved), sha)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE runs SET published_commit = $2 WHERE id = $1")
        .bind(run_saved)
        .bind(pub_sha)
        .execute(&pool)
        .await
        .unwrap();

    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;
    let (status, one_saved) = api
        .call(
            Method::GET,
            &format!("/v1/runs/{run_saved}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{one_saved}");
    assert_eq!(one_saved["workspace_repo"], "acme/limceron");
    assert_eq!(one_saved["saved_commit"], sha);
    assert_eq!(one_saved["published_commit"], pub_sha);

    let (status, one_plain) = api
        .call(
            Method::GET,
            &format!("/v1/runs/{run_plain}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{one_plain}");
    assert!(one_plain["workspace_repo"].is_null(), "{one_plain}");
    assert!(one_plain["saved_commit"].is_null(), "{one_plain}");
    assert!(one_plain["published_commit"].is_null(), "{one_plain}");

    let (status, list) = api.call(Method::GET, "/v1/runs", Some(&read), None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    let saved_item = items
        .iter()
        .find(|r| r["id"] == run_saved.to_string())
        .expect("corrida guardada en la lista");
    assert_eq!(saved_item["workspace_repo"], "acme/limceron");
    assert_eq!(saved_item["saved_commit"], sha);
    assert_eq!(saved_item["published_commit"], pub_sha);
    let plain_item = items
        .iter()
        .find(|r| r["id"] == run_plain.to_string())
        .expect("corrida sin guardado en la lista");
    assert!(plain_item["workspace_repo"].is_null(), "{plain_item}");
    assert!(plain_item["saved_commit"].is_null(), "{plain_item}");
    assert!(plain_item["published_commit"].is_null(), "{plain_item}");
}

/// T-12 (ADR-0075 §7, §8, §9): parada de emergencia y reanudación por la API v1 usando el usuario
/// LOGIN de operador (`agentkernel_op`), idempotencia, `platform_halt` en `GET /v1/stats`,
/// errores 401/403/422/503 y actualización del gauge `platform_halted{tenant}` en `GET /metrics`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_and_resume_via_api_and_metrics(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let op_options = ak_store::operator_options_for(&pool.connect_options()).unwrap();
    let operator = ak_store::connect_with(op_options, 2).await.unwrap();
    let metrics = ak_telemetry::Metrics::new().unwrap();
    let router = ak_telemetry::with_observability(
        ak_api::router(ApiState {
            pool: app.clone(),
            roles: Arc::from(Vec::new()),
            repos: Arc::default(),
            traces: None,
            operator: Some(operator),
            metrics: Some(metrics.clone()),
            objective_max_issues: None,
        }),
        metrics,
    );
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let make_key = |owner: &'static str, scopes: &'static [Scope]| {
        let admin = admin.clone();
        async move {
            let generated = ak_api::generate_key().unwrap();
            let mut conn = admin.acquire().await.unwrap();
            api_keys::create(
                &mut conn,
                &api_keys::NewApiKey {
                    tenant_id: tenant,
                    prefix: generated.prefix.clone(),
                    secret_sha256: generated.secret_sha256,
                    owner: owner.to_owned(),
                    label: "t12".to_owned(),
                    scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
                },
            )
            .await
            .unwrap();
            (generated.prefix, generated.token.expose().clone())
        }
    };
    let (_, read) = make_key("lector", &[Scope::Read]).await;
    let (op_prefix, operate) = make_key("mikel", &[Scope::Read, Scope::Operate]).await;

    async fn call(
        router: Router,
        method: Method,
        uri: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, String) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(key) = key {
            builder = builder.header("authorization", format!("Bearer {key}"));
        }
        let req = match body {
            Some(v) => builder
                .header("content-type", "application/json")
                .body(Body::from(v.to_string()))
                .unwrap(),
            None => builder.body(Body::empty()).unwrap(),
        };
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        (status, text)
    }

    // Sin auth → 401; solo `read` → 403; sin motivo o > 500 chars → 422.
    let (status, _) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/halt",
        None,
        Some(json!({ "reason": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/halt",
        Some(&read),
        Some(json!({ "reason": "x" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/resume",
        Some(&read),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for bad_body in [
        json!({}),
        json!({ "reason": "   " }),
        json!({ "reason": "a".repeat(501) }),
        json!({ "reason": "ok", "extra": 1 }),
    ] {
        let (status, text) = call(
            router.clone(),
            Method::POST,
            "/v1/platform/halt",
            Some(&operate),
            Some(bad_body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    }

    // Estado inicial en GET /v1/stats: operativa.
    let (status, text) = call(router.clone(), Method::GET, "/v1/stats", Some(&read), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stats["platform_halt"]["halted"], false);
    assert!(stats["platform_halt"]["reason"].is_null());

    // Reanudar cuando nunca estuvo parada → 200 idempotente con changed = false.
    let (status, text) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/resume",
        Some(&operate),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let resumed0: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(resumed0["halted"], false);
    assert_eq!(resumed0["changed"], false);
    assert!(resumed0["halt_id"].is_null());

    // Parar → 200 con changed = true.
    let (status, text) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/halt",
        Some(&operate),
        Some(json!({ "reason": "bucle en dev" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let halted1: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(halted1["halted"], true);
    assert_eq!(halted1["changed"], true);
    assert_eq!(halted1["reason"], "bucle en dev");
    assert_eq!(halted1["by"], "mikel");
    assert_eq!(halted1["key_prefix"], op_prefix);

    // Repetir parar → 200 idempotente con changed = false y mismo halt_id/motivo original.
    let (status, text) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/halt",
        Some(&operate),
        Some(json!({ "reason": "segundo motivo" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let halted2: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(halted2["halted"], true);
    assert_eq!(halted2["changed"], false);
    assert_eq!(halted2["halt_id"], halted1["halt_id"]);
    assert_eq!(halted2["reason"], "bucle en dev");

    // GET /v1/stats refleja la parada.
    let (status, text) = call(router.clone(), Method::GET, "/v1/stats", Some(&read), None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stats["platform_halt"]["halted"], true);
    assert_eq!(stats["platform_halt"]["reason"], "bucle en dev");
    assert_eq!(stats["platform_halt"]["by"], "mikel");
    assert_eq!(stats["platform_halt"]["key_prefix"], op_prefix);
    assert!(stats["platform_halt"]["since"].is_string());

    // GET /metrics expone platform_halted{tenant="..."} 1.
    let (status, metrics_text) = call(router.clone(), Method::GET, "/metrics", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let expected_halted = format!("platform_halted{{tenant=\"{}\"}} 1", tenant.as_uuid());
    assert!(
        metrics_text.contains(&expected_halted),
        "faltó {expected_halted} en:\n{metrics_text}"
    );

    // Reanudar → 200 con changed = true y métrica vuelve a 0.
    let (status, text) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/resume",
        Some(&operate),
        Some(json!({ "reason": "incidente cerrado" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let resumed1: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(resumed1["halted"], false);
    assert_eq!(resumed1["changed"], true);
    assert_eq!(resumed1["reason"], "incidente cerrado");
    assert_eq!(resumed1["by"], "mikel");
    assert_eq!(resumed1["key_prefix"], op_prefix);

    let (status, metrics_text) = call(router.clone(), Method::GET, "/metrics", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let expected_resumed = format!("platform_halted{{tenant=\"{}\"}} 0", tenant.as_uuid());
    assert!(
        metrics_text.contains(&expected_resumed),
        "faltó {expected_resumed} en:\n{metrics_text}"
    );

    // Repetir reanudar → 200 con changed = false.
    let (status, text) = call(
        router.clone(),
        Method::POST,
        "/v1/platform/resume",
        Some(&operate),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let resumed2: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(resumed2["halted"], false);
    assert_eq!(resumed2["changed"], false);
    assert_eq!(resumed2["halt_id"], resumed1["halt_id"]);

    // Sin AK_OPERATOR_DATABASE_URL → 503 en ambos endpoints.
    let no_operator = ak_api::router(ApiState {
        pool: app,
        roles: Arc::from(Vec::new()),
        repos: Arc::default(),
        traces: None,
        operator: None,
        metrics: None,
        objective_max_issues: None,
    });
    for (uri, body) in [
        ("/v1/platform/halt", Some(json!({ "reason": "x" }))),
        ("/v1/platform/resume", None),
    ] {
        let (status, text) =
            call(no_operator.clone(), Method::POST, uri, Some(&operate), body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {text}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_db_error_mapping_matches_real_sql(pool: PgPool) {
    use ak_api::control::map_platform_halt_db;
    use ak_store::{StoreError, platform_halts};
    use axum::response::IntoResponse;

    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let op_options = ak_store::operator_options_for(&pool.connect_options()).unwrap();
    let operator = ak_store::connect_with(op_options, 2).await.unwrap();
    let tenant = TenantId::from_uuid(Uuid::now_v7());

    let create_key = |owner: &'static str, scopes: &'static [Scope]| {
        let admin = admin.clone();
        async move {
            let generated = ak_api::generate_key().unwrap();
            let mut conn = admin.acquire().await.unwrap();
            api_keys::create(
                &mut conn,
                &api_keys::NewApiKey {
                    tenant_id: tenant,
                    prefix: generated.prefix.clone(),
                    secret_sha256: generated.secret_sha256,
                    owner: owner.to_owned(),
                    label: "t12-r2".to_owned(),
                    scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
                },
            )
            .await
            .unwrap();
            let secret = generated
                .token
                .expose()
                .rsplit_once('_')
                .unwrap()
                .1
                .to_owned();
            (generated.prefix, secret)
        }
    };

    let (op_prefix, op_secret) = create_key("mikel", &[Scope::Read, Scope::Operate]).await;
    let (rev_prefix, rev_secret) = create_key("mikel", &[Scope::Read, Scope::Operate]).await;
    let (read_prefix, read_secret) = create_key("lector", &[Scope::Read]).await;

    {
        let mut admin_conn = admin.acquire().await.unwrap();
        assert!(
            api_keys::revoke(&mut admin_conn, &rev_prefix, "mikel")
                .await
                .unwrap()
        );
    }

    let via = json!({});
    let mut op_conn = operator.acquire().await.unwrap();
    let mut app_conn = app.acquire().await.unwrap();

    // Secreto equivocado → 401; key revocada → 401; sin scope operate → 403.
    let cases = [
        (
            "secreto equivocado",
            op_prefix.as_str(),
            "secreto_equivocado",
            StatusCode::UNAUTHORIZED,
        ),
        (
            "key revocada",
            rev_prefix.as_str(),
            rev_secret.as_str(),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "sin scope operate",
            read_prefix.as_str(),
            read_secret.as_str(),
            StatusCode::FORBIDDEN,
        ),
    ];

    for (label, prefix, secret, expected) in cases {
        let halt_err = platform_halts::halt_with_key(&mut op_conn, prefix, secret, "motivo", &via)
            .await
            .expect_err(label);
        assert_eq!(
            map_platform_halt_db(halt_err).into_response().status(),
            expected,
            "halt_with_key ({label})"
        );

        let resume_err =
            platform_halts::resume_with_key(&mut op_conn, prefix, secret, Some("motivo"), &via)
                .await
                .expect_err(label);
        assert_eq!(
            map_platform_halt_db(resume_err).into_response().status(),
            expected,
            "resume_with_key ({label})"
        );
    }

    // Un 42501 que NO viene de la función (p. ej. conexión sin EXECUTE sobre la función) sigue
    // siendo 500 interno, nunca 401 ni 403.
    let assert_42501_internal = |err: StoreError, label: &str| {
        let code = match &err {
            StoreError::Db(db) => db
                .as_database_error()
                .and_then(|d| d.code())
                .map(|c| c.into_owned()),
            _ => None,
        };
        assert_eq!(code.as_deref(), Some("42501"), "{label}: esperaba 42501");
        assert_eq!(
            map_platform_halt_db(err).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{label}: un 42501 ajeno a la función debe ser 500"
        );
    };

    let halt_perm_err =
        platform_halts::halt_with_key(&mut app_conn, &op_prefix, &op_secret, "motivo", &via)
            .await
            .expect_err("agentkernel_app no puede ejecutar halt_platform_with_key");
    assert_42501_internal(halt_perm_err, "halt_with_key sin EXECUTE");

    let resume_perm_err = platform_halts::resume_with_key(
        &mut app_conn,
        &op_prefix,
        &op_secret,
        Some("motivo"),
        &via,
    )
    .await
    .expect_err("agentkernel_app no puede ejecutar resume_platform_with_key");
    assert_42501_internal(resume_perm_err, "resume_with_key sin EXECUTE");
}

/// T-18c-1 (ADR-0077 §7): `GET /v1/issues?state=awaiting_pr` y `GET /v1/issues/{id}` exponen
/// `state = awaiting_pr`, `agent_state = waiting/review`, `pr_review_rounds`,
/// `max_pr_review_rounds` y los nuevos motivos de bloqueo `pr_closed` y `pr_review_limit`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issues_api_exposes_awaiting_pr_review_rounds_and_block_reasons(pool: PgPool) {
    let api = Api::new(&pool).await;
    let read = api.key(api.tenant, "ana", &[Scope::Read]).await;

    let (issue, run_id, _) = leased_with_run(&pool, api.tenant, "esperando PR").await;
    let issue_id = issue.id.as_uuid();
    sqlx::query("UPDATE issues SET state = 'verifying' WHERE id = $1")
        .bind(issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now() WHERE id = $1",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict)
         VALUES ($1, $2, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(run_id)
    .bind(issue_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(issue_id)
        .execute(&pool)
        .await
        .unwrap();

    let (status, one) = api
        .call(
            Method::GET,
            &format!("/v1/issues/{issue_id}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["state"], "awaiting_pr");
    assert_eq!(one["agent_state"]["state"], "waiting");
    assert_eq!(one["agent_state"]["reason"], "review");
    assert_eq!(one["pr_review_rounds"], 0);
    assert_eq!(one["max_pr_review_rounds"], 5);

    let (status, list) = api
        .call(
            Method::GET,
            "/v1/issues?state=awaiting_pr",
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], issue_id.to_string());

    // Bloqueo con `pr_review_limit` y con `pr_closed` serializados por la API.
    sqlx::query(
        "UPDATE issues SET state = 'blocked', block_reason = 'pr_review_limit' WHERE id = $1",
    )
    .bind(issue_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, blocked) = api
        .call(
            Method::GET,
            &format!("/v1/issues/{issue_id}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{blocked}");
    assert_eq!(blocked["state"], "blocked");
    assert_eq!(blocked["block_reason"], "pr_review_limit");

    let (issue2, _, _) = leased_with_run(&pool, api.tenant, "PR cerrado sin merge").await;
    let issue2_id = issue2.id.as_uuid();
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(issue2_id)
        .execute(&pool)
        .await
        .unwrap();
    let (status, blocked_closed) = api
        .call(
            Method::GET,
            &format!("/v1/issues/{issue2_id}"),
            Some(&read),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{blocked_closed}");
    assert_eq!(blocked_closed["state"], "blocked");
    assert_eq!(blocked_closed["block_reason"], "pr_closed");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_issue_create_with_objective_respects_cap_via_objective_lock(pool: PgPool) {
    let mut api = Api::new(&pool).await;
    let app_options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app = ak_store::connect_with(app_options, 6).await.unwrap();
    api.app = app.clone();
    api.router = ak_api::router(ApiState {
        pool: app.clone(),
        roles: Arc::from(Vec::new()),
        repos: Arc::default(),
        traces: None,
        operator: Some(pool.clone()),
        metrics: None,
        // Cupo de 2 issues activos para el objetivo (RH-22).
        objective_max_issues: Some(2),
    });
    let operate = api
        .key(api.tenant, "ana", &[Scope::Read, Scope::Operate])
        .await;

    // Creamos el objetivo y 1 issue inicial (queda exactamente 1 cupo libre).
    let (status, created_obj) = api
        .call(
            Method::POST,
            "/v1/objectives",
            Some(&operate),
            Some(json!({
                "title": "Objetivo con cupo",
                "owner_role": "dev",
                "key_results": [
                    { "metric": "m", "comparator": ">=", "target": 1.0, "source": "verifier", "query": "issues_done_pct" }
                ]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created_obj}");
    let obj_id: Uuid = created_obj["id"].as_str().unwrap().parse().unwrap();

    let (status, first) = api
        .call(
            Method::POST,
            "/v1/issues",
            Some(&operate),
            Some(json!({ "role": "dev", "title": "primero", "objective_id": obj_id })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");

    // Tomamos el lock del objetivo en una transacción aparte para garantizar que ambas
    // peticiones concurrentes queden encoladas en `FOR UPDATE` sobre `objectives` y corran a la
    // vez apenas lo soltemos.
    let mut hold_tx = pool.begin().await.unwrap();
    ak_store::objectives::get_for_update(&mut hold_tx, obj_id)
        .await
        .unwrap();

    let send = |router: axum::Router, token: String, title: &'static str| async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/issues")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                json!({ "role": "dev", "title": title, "objective_id": obj_id }).to_string(),
            ))
            .unwrap();
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    };

    let h1 = tokio::spawn(send(api.router.clone(), operate.clone(), "concurrente-1"));
    let h2 = tokio::spawn(send(api.router.clone(), operate.clone(), "concurrente-2"));

    // Esperamos brevemente para que ambas alcancen el `FOR UPDATE` sobre `objectives`.
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert!(
        !h1.is_finished(),
        "la petición 1 debe esperar el lock del objetivo"
    );
    assert!(
        !h2.is_finished(),
        "la petición 2 debe esperar el lock del objetivo"
    );

    hold_tx.commit().await.unwrap();
    let (res1, res2) = tokio::join!(h1, h2);
    let (s1, b1) = res1.unwrap();
    let (s2, b2) = res2.unwrap();
    let mut statuses = [s1, s2];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "exactamente uno debe crearse y el otro fallar por cupo (409): ({s1}, {b1}) vs ({s2}, {b2})"
    );

    let mut conn = app.acquire().await.unwrap();
    let active = ak_store::planning::active_linked_issues(&mut conn, obj_id)
        .await
        .unwrap();
    assert_eq!(active, 2, "el cupo de 2 no debe sobrepasarse nunca");
}
