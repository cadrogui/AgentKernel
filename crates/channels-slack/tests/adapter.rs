#![forbid(unsafe_code)]
//! Criterios de E7-S1 y E7-S3 de punta a punta, SIN Slack real: un servidor falso local hace de
//! Web API (`apps.connections.open`, `chat.postMessage`, `chat.postEphemeral`) y de Socket Mode
//! (WebSocket), y la API de AgentKernel es el router real sobre una base de `#[sqlx::test]`,
//! conectado como la aplicación.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_api::{ApiState, Scope};
use ak_channels_slack::approvers::Approvers;
use ak_channels_slack::config::DEFAULT_REALTIME;
use ak_channels_slack::interactions::{
    ACTION_APPROVE, ACTION_CHANGES, ACTION_REJECT, BAD_CONFIRMATION, MISSING, NOT_AUTHORIZED,
    block_action, view_submission,
};
use ak_channels_slack::socket::Backoff;
use ak_channels_slack::{Config, Start};
use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::{PgPool, api_keys};
use ak_telemetry::Secret;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing::{any, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

const APP_TOKEN: &str = "xapp-1-test";
const BOT_TOKEN: &str = "xoxb-test";
const CHANNEL: &str = "C0AK";
const TEAM: &str = "T0AK";
const APPROVER: &str = "U0OK";
const OUTSIDER: &str = "U0BAD";
const CLOSE: &str = "__close__";

// ---------------------------------------------------------------- Slack falso

#[derive(Default)]
struct Fake {
    addr: Mutex<Option<SocketAddr>>,
    open_failures: AtomicUsize,
    opens: AtomicUsize,
    sockets: AtomicUsize,
    bad_auth: AtomicUsize,
    to_client: Mutex<Option<mpsc::UnboundedSender<String>>>,
    acks: Mutex<Vec<(String, Instant)>>,
    posts: Mutex<Vec<(Instant, Value)>>,
    ephemerals: Mutex<Vec<Value>>,
    ephemeral_delay: Mutex<Duration>,
    ts: AtomicUsize,
    /// Si está prendido, todo `chat.postMessage` con bloques responde `invalid_blocks`.
    reject_blocks: std::sync::atomic::AtomicBool,
    rejected: AtomicUsize,
    /// `chat.update` recibidos (checkpoints sobre el mensaje de estado, E7-S5).
    updates: Mutex<Vec<Value>>,
    /// `views.open` recibidos (modal de confirmación tipeada, E7-S2).
    views: Mutex<Vec<Value>>,
}

fn bearer(headers: &HeaderMap) -> String {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

async fn connections_open(State(fake): State<Arc<Fake>>, headers: HeaderMap) -> Json<Value> {
    fake.opens.fetch_add(1, Ordering::SeqCst);
    if bearer(&headers) != format!("Bearer {APP_TOKEN}") {
        fake.bad_auth.fetch_add(1, Ordering::SeqCst);
        return Json(json!({ "ok": false, "error": "invalid_auth" }));
    }
    let fail = fake
        .open_failures
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok();
    if fail {
        return Json(json!({ "ok": false, "error": "internal_error" }));
    }
    let addr = fake.addr.lock().unwrap().unwrap();
    Json(json!({ "ok": true, "url": format!("ws://{addr}/socket?ticket=uno") }))
}

async fn post_message(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    if bearer(&headers) != format!("Bearer {BOT_TOKEN}") {
        fake.bad_auth.fetch_add(1, Ordering::SeqCst);
        return Json(json!({ "ok": false, "error": "invalid_auth" }));
    }
    // Rechaza los bloques con datos (`plain_text`), como haría Slack con un dato que los rompe.
    let with_data = body["blocks"]
        .as_array()
        .is_some_and(|b| b.iter().any(|b| b["text"]["type"] == "plain_text"));
    if fake.reject_blocks.load(Ordering::SeqCst) && with_data {
        fake.rejected.fetch_add(1, Ordering::SeqCst);
        return Json(json!({ "ok": false, "error": "invalid_blocks" }));
    }
    let n = fake.ts.fetch_add(1, Ordering::SeqCst);
    let ts = format!("1700000000.{n:06}");
    let channel = body["channel"].clone();
    fake.posts.lock().unwrap().push((Instant::now(), body));
    Json(json!({ "ok": true, "channel": channel, "ts": ts }))
}

async fn update_message(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(bearer(&headers), format!("Bearer {BOT_TOKEN}"));
    let (channel, ts) = (body["channel"].clone(), body["ts"].clone());
    fake.updates.lock().unwrap().push(body);
    Json(json!({ "ok": true, "channel": channel, "ts": ts }))
}

async fn open_view(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(bearer(&headers), format!("Bearer {BOT_TOKEN}"));
    fake.views.lock().unwrap().push(body);
    Json(json!({ "ok": true }))
}

async fn post_ephemeral(
    State(fake): State<Arc<Fake>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    assert_eq!(bearer(&headers), format!("Bearer {BOT_TOKEN}"));
    let delay = *fake.ephemeral_delay.lock().unwrap();
    tokio::time::sleep(delay).await;
    fake.ephemerals.lock().unwrap().push(body);
    Json(json!({ "ok": true, "message_ts": "1" }))
}

async fn socket(State(fake): State<Arc<Fake>>, upgrade: WebSocketUpgrade) -> impl IntoResponse {
    upgrade.on_upgrade(move |ws| serve_socket(fake, ws))
}

async fn serve_socket(fake: Arc<Fake>, mut ws: WebSocket) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    *fake.to_client.lock().unwrap() = Some(tx);
    let hello = json!({ "type": "hello", "num_connections": 1 }).to_string();
    if ws.send(Message::Text(hello.into())).await.is_err() {
        return;
    }
    fake.sockets.fetch_add(1, Ordering::SeqCst);
    loop {
        tokio::select! {
            out = rx.recv() => match out {
                Some(text) if text == CLOSE => {
                    let _ = ws.send(Message::Close(None)).await;
                    return;
                }
                Some(text) => {
                    if ws.send(Message::Text(text.into())).await.is_err() {
                        return;
                    }
                }
                None => return,
            },
            frame = ws.recv() => match frame {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(text.as_str()).unwrap();
                    if let Some(id) = value["envelope_id"].as_str() {
                        fake.acks.lock().unwrap().push((id.to_owned(), Instant::now()));
                    }
                }
                Some(Ok(_)) => {}
                _ => return,
            },
        }
    }
}

impl Fake {
    async fn start() -> Arc<Self> {
        let fake = Arc::new(Self::default());
        let app = Router::new()
            .route("/api/apps.connections.open", post(connections_open))
            .route("/api/chat.postMessage", post(post_message))
            .route("/api/chat.postEphemeral", post(post_ephemeral))
            .route("/api/chat.update", post(update_message))
            .route("/api/views.open", post(open_view))
            .route("/socket", any(socket))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        *fake.addr.lock().unwrap() = Some(listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        fake
    }

    fn base(&self) -> String {
        format!("http://{}/api", self.addr.lock().unwrap().unwrap())
    }

    /// Manda un frame por la conexión vigente y devuelve cuándo salió.
    fn send(&self, frame: Value) -> Instant {
        let sent = Instant::now();
        self.to_client
            .lock()
            .unwrap()
            .as_ref()
            .expect("no hay conexión de socket mode")
            .send(frame.to_string())
            .unwrap();
        sent
    }

    fn close_socket(&self) {
        self.to_client
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .send(CLOSE.to_owned())
            .unwrap();
    }

    fn posts(&self) -> Vec<Value> {
        self.posts
            .lock()
            .unwrap()
            .iter()
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn acks_of(&self, id: &str) -> Vec<Instant> {
        self.acks
            .lock()
            .unwrap()
            .iter()
            .filter(|(a, _)| a == id)
            .map(|(_, at)| *at)
            .collect()
    }
}

/// Todo lo que se ve de un mensaje: el texto de respaldo y el de cada bloque.
fn content(post: &Value) -> String {
    let mut out = post["text"].as_str().unwrap_or_default().to_owned();
    for block in post["blocks"].as_array().into_iter().flatten() {
        out.push('\n');
        out.push_str(block["text"]["text"].as_str().unwrap_or_default());
    }
    // Sin los espacios de ancho cero con que se cortan los dominios (R1).
    out.replace('\u{200B}', "")
}

fn interactive(envelope_id: &str, user: &str, action: &str, approval: Uuid) -> Value {
    json!({
        "envelope_id": envelope_id,
        "type": "interactive",
        "accepts_response_payload": false,
        "payload": block_action(TEAM, user, CHANNEL, action, &approval.to_string()),
    })
}

fn submission(envelope_id: &str, user: &str, approval: Uuid, typed: &str) -> Value {
    json!({
        "envelope_id": envelope_id,
        "type": "interactive",
        "accepts_response_payload": true,
        "payload": view_submission(TEAM, user, approval, CHANNEL, "1700000000.000000", typed),
    })
}

async fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timeout esperando: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------- API real

struct Api {
    base: String,
    key: String,
    /// Key `approve` personal del aprobador (dueño "mikel"), la que delega `approvers.toml`.
    approver_key: String,
    app: PgPool,
    tenant: TenantId,
    /// `MÉTODO /ruta` de cada request que recibió la API.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Api {
    async fn start(pool: &PgPool) -> Self {
        let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
        let app = ak_store::connect_with(options, 4).await.unwrap();
        let tenant = TenantId::from_uuid(Uuid::now_v7());
        let generated = ak_api::generate_key().unwrap();
        // Solo el rol administrativo crea keys (ADR-0024).
        let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
        let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
        let mut conn = admin.acquire().await.unwrap();
        api_keys::create(
            &mut conn,
            &api_keys::NewApiKey {
                tenant_id: tenant,
                prefix: generated.prefix,
                secret_sha256: generated.secret_sha256,
                owner: "canal-slack".to_owned(),
                label: "adaptador de slack".to_owned(),
                scopes: vec![Scope::Read.as_str().into(), Scope::Operate.as_str().into()],
            },
        )
        .await
        .unwrap();
        let personal = ak_api::generate_key().unwrap();
        api_keys::create(
            &mut conn,
            &api_keys::NewApiKey {
                tenant_id: tenant,
                prefix: personal.prefix,
                secret_sha256: personal.secret_sha256,
                owner: "mikel".to_owned(),
                label: "key personal de mikel".to_owned(),
                scopes: vec![Scope::Approve.as_str().into()],
            },
        )
        .await
        .unwrap();
        drop(conn);
        // Allowlist de canales del tenant (D2): la administra el rol administrativo.
        let mut conn = admin.acquire().await.unwrap();
        for conversation in [CHANNEL, "C0HILO"] {
            ak_store::channel_threads::allow(&mut conn, tenant, "slack", conversation)
                .await
                .unwrap();
        }
        drop(conn);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = seen.clone();
        let router = ak_api::router(ApiState {
            pool: app.clone(),
            roles: Arc::from(Vec::new()),
            repos: Arc::default(),
            // El dueño hace de operador humano (pausar y reanudar desde `/ak`, E7-S4; ADR-0026).
            operator: Some(pool.clone()),
            traces: None,
            metrics: None,
            objective_max_issues: None,
        })
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let recorder = recorder.clone();
                async move {
                    recorder.lock().unwrap().push(format!(
                        "{} {}",
                        request.method(),
                        request.uri().path()
                    ));
                    next.run(request).await
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            base,
            key: generated.token.expose().clone(),
            approver_key: personal.token.expose().clone(),
            app,
            tenant,
            seen,
        }
    }

    async fn max_seq(&self) -> i64 {
        sqlx::query_scalar("SELECT COALESCE(max(seq), 0) FROM events")
            .fetch_one(&self.app)
            .await
            .unwrap()
    }

    async fn append(&self, kind: &str, payload: Value) {
        let mut conn = self.app.acquire().await.unwrap();
        append_with(&mut conn, self.tenant, kind, payload).await;
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut request = reqwest::Client::new()
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(&self.key);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn new_issue(&self, title: &str) -> Uuid {
        let (status, body) = self
            .request(
                reqwest::Method::POST,
                "/v1/issues",
                Some(json!({ "role": "dev", "title": title })),
            )
            .await;
        assert_eq!(status, 201, "{body}");
        body["id"].as_str().unwrap().parse().unwrap()
    }

    /// Issue en `waiting_approval` con su pedido R3, como lo deja la saga (E6-S3). Emite
    /// `approval.requested`.
    async fn waiting_approval(
        &self,
        command: &str,
        risk_reason: &str,
        confirm: Option<&str>,
    ) -> (Uuid, String) {
        let issue = self.new_issue("acción R3").await;
        let issue_id = ak_domain::IssueId::from_uuid(issue);
        let mut conn = self.app.acquire().await.unwrap();
        ak_store::issues::apply(&mut conn, issue_id, ak_domain::IssueEvent::MarkActionable)
            .await
            .unwrap();
        let job = ak_store::jobs::insert(
            &mut conn,
            &ak_store::jobs::NewJob {
                tenant_id: self.tenant,
                issue_id,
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
        let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        ak_store::jobs::lease(&mut conn, job.id, "w1", now + chrono::Duration::minutes(5))
            .await
            .unwrap();
        let run = ak_store::runs::insert(
            &mut conn,
            &ak_store::runs::NewRun {
                tenant_id: self.tenant,
                job_id: job.id,
                issue_id,
                role: "dev".into(),
                worker_id: "w1".into(),
                issue_state_at_start: ak_domain::IssueState::Leased,
                started_at: now,
            },
        )
        .await
        .unwrap();
        ak_store::runs::set_handoff(&mut conn, run.id, &json!({ "blockers": ["R3"] }))
            .await
            .unwrap();
        ak_store::jobs::release(
            &mut conn,
            job.id,
            ak_domain::JobEvent::CompleteAwaitingApproval,
        )
        .await
        .unwrap();
        ak_store::runs::apply(&mut conn, run.id, ak_domain::RunEvent::Start)
            .await
            .unwrap();
        ak_store::runs::end(
            &mut conn,
            run.id,
            ak_domain::RunEvent::Finish,
            ak_store::runs::RunEnd {
                outcome: ak_store::runs::RunOutcome::AwaitingApproval,
                ended_at: now,
                issue_state: ak_domain::IssueState::WaitingApproval,
            },
        )
        .await
        .unwrap();
        let hash = format!("{:064x}", Uuid::now_v7().as_u128());
        // Solo texto: nunca se ejecuta (L-078).
        let id = ak_store::approvals::request(
            &mut conn,
            &ak_store::approvals::NewRequest {
                id: ak_domain::ApprovalId::from_uuid(Uuid::now_v7()),
                run_id: run.id,
                env: "prod",
                tool: "Bash",
                input: &json!({ "command": command }),
                subject: command,
                risk_reason,
                artifact_hash: &hash,
                confirm_text: confirm,
                summary: &json!({ "risk": "R3" }),
                timeout_secs: 3600,
            },
        )
        .await
        .unwrap();
        (id.as_uuid(), hash)
    }

    async fn approval_state(&self, id: Uuid) -> String {
        sqlx::query_scalar("SELECT state::text FROM approvals WHERE id = $1")
            .bind(id)
            .fetch_one(&self.app)
            .await
            .unwrap()
    }

    fn approvers(&self) -> Approvers {
        let mut approvers = approvers();
        let key = self.approver_key.clone();
        approvers
            .resolve_keys(|name| (name == "AK_APPROVER_KEY_MIKEL").then(|| key.clone()))
            .unwrap();
        approvers
    }

    fn config(&self, fake: &Fake, start: Start, approvers: Approvers) -> Config {
        Config {
            app_token: Secret::new(APP_TOKEN.to_owned()),
            bot_token: Secret::new(BOT_TOKEN.to_owned()),
            channel: CHANNEL.to_owned(),
            slack_api: fake.base(),
            api_url: self.base.clone(),
            api_key: Secret::new(self.key.clone()),
            approvers,
            poll_interval: Duration::from_millis(200),
            digest_interval: Duration::from_secs(3600),
            realtime_prefixes: DEFAULT_REALTIME.iter().map(|p| (*p).to_owned()).collect(),
            start,
            cursor_file: None,
            backoff: Backoff {
                base: Duration::from_millis(50),
                max: Duration::from_millis(400),
            },
        }
    }
}

async fn append_with(conn: &mut sqlx::PgConnection, tenant: TenantId, kind: &str, payload: Value) {
    let id = Uuid::now_v7();
    ak_store::events::append(
        conn,
        &CanonicalEvent {
            id: EventId::from_uuid(id),
            tenant_id: tenant,
            source: EventSource::Internal,
            kind: EventKind::new(kind),
            dedupe_key: DedupeKey::new(format!("test:{id}")),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
            subject: Subject::default(),
            payload,
            raw_ref: RawRef::new(format!("test:{id}")),
        },
    )
    .await
    .unwrap();
}

fn approvers() -> Approvers {
    Approvers::parse(
        &format!(
            "[[approvers]]\nslack_team_id = \"{TEAM}\"\nslack_user_id = \"{APPROVER}\"\nhuman = \"mikel\"\nkey_env = \"AK_APPROVER_KEY_MIKEL\"\n"
        ),
        "approvers.toml",
    )
    .unwrap()
}

fn spawn(config: Config) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        ak_channels_slack::run(config, std::future::pending())
            .await
            .unwrap();
    })
}

async fn connected(fake: &Fake, sockets: usize) {
    wait_until("conexión de socket mode", Duration::from_secs(10), || {
        fake.sockets.load(Ordering::SeqCst) >= sockets && fake.to_client.lock().unwrap().is_some()
    })
    .await;
}

// ---------------------------------------------------------------- E7-S1

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn starts_over_socket_mode_without_any_public_url(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    // `Config` no tiene dirección de escucha: el adaptador no abre ningún puerto, solo sale.
    let adapter = spawn(api.config(&fake, Start::Tail, Approvers::default()));
    connected(&fake, 1).await;
    assert_eq!(fake.opens.load(Ordering::SeqCst), 1);
    assert_eq!(
        fake.bad_auth.load(Ordering::SeqCst),
        0,
        "apps.connections.open con el token de la app"
    );
    adapter.abort();
}

/// H21-D6: con una key que puede aprobar, el adaptador no arranca (ni abre Socket Mode); la
/// API dice qué scopes tiene la key, no la configuración.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn refuses_to_start_with_a_key_that_can_approve(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let mut config = api.config(&fake, Start::Tail, Approvers::default());
    config.api_key = Secret::new(api.approver_key.clone());
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        ak_channels_slack::run(config, std::future::pending()),
    )
    .await
    .expect("falla al arrancar, no queda corriendo")
    .unwrap_err();
    assert!(
        matches!(&err, ak_channels_slack::RunError::ForbiddenScope { scope, .. } if scope == "approve"),
        "{err}"
    );
    assert!(!err.to_string().contains(&api.approver_key), "{err}");
    assert_eq!(fake.opens.load(Ordering::SeqCst), 0);
    // La key propia (`read` + `operate`) sí arranca.
    let adapter = spawn(api.config(&fake, Start::Tail, Approvers::default()));
    connected(&fake, 1).await;
    adapter.abort();
    assert!(
        api.seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r == "GET /v1/whoami")
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reconnects_with_backoff_on_failures_and_on_slack_disconnects(pool: PgPool) {
    let fake = Fake::start().await;
    fake.open_failures.store(3, Ordering::SeqCst);
    let api = Api::start(&pool).await;
    let started = Instant::now();
    let adapter = spawn(api.config(&fake, Start::Tail, approvers()));
    connected(&fake, 1).await;
    // 3 fallos con backoff de 50, 100 y 200 ms antes de conectar.
    assert_eq!(fake.opens.load(Ordering::SeqCst), 4);
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "{:?}",
        started.elapsed()
    );

    // Rotación pedida por Slack: reconecta enseguida, con una URL nueva.
    fake.send(json!({ "type": "disconnect", "reason": "refresh_requested" }));
    connected(&fake, 2).await;
    assert_eq!(fake.opens.load(Ordering::SeqCst), 5);

    // Corte sin aviso: también reconecta, y la conexión nueva funciona.
    fake.close_socket();
    connected(&fake, 3).await;
    fake.send(interactive(
        "env-after",
        OUTSIDER,
        ACTION_APPROVE,
        Uuid::now_v7(),
    ));
    wait_until("ack tras reconectar", Duration::from_secs(3), || {
        !fake.acks_of("env-after").is_empty()
    })
    .await;
    adapter.abort();
}

/// E7-S1 + E6-S3 criterio 4: alguien fuera de la lista pulsa Aprobar. Recibe un efímero de no
/// autorizado, la aprobación no cambia y el intento queda en el log (la base lo rechazó porque
/// se mandó con la key del adaptador, que no tiene `approve`). Un aprobador SIN key delegada
/// tampoco decide.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn outsider_pressing_approve_is_told_no_and_nothing_changes(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let (id, _) = api
        .waiting_approval("aws iam create-policy --policy-name ak", "iam", None)
        .await;
    let before = api.max_seq().await;
    // Sin `resolve_keys`: el aprobador está en la lista pero sin su key.
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    connected(&fake, 1).await;

    fake.send(interactive("env-outsider", OUTSIDER, ACTION_APPROVE, id));
    wait_until("efímero del de afuera", Duration::from_secs(5), || {
        fake.ephemerals.lock().unwrap().len() == 1
    })
    .await;
    fake.send(interactive("env-approver", APPROVER, ACTION_APPROVE, id));
    wait_until("dos efímeros", Duration::from_secs(5), || {
        fake.ephemerals.lock().unwrap().len() == 2
    })
    .await;
    let ephemerals = fake.ephemerals.lock().unwrap().clone();
    let to = |user: &str| {
        ephemerals
            .iter()
            .find(|e| e["user"] == user)
            .unwrap_or_else(|| panic!("sin efímero para {user}: {ephemerals:?}"))
            .clone()
    };
    assert_eq!(to(OUTSIDER)["text"], NOT_AUTHORIZED);
    assert_eq!(to(OUTSIDER)["channel"], CHANNEL);
    assert!(
        to(APPROVER)["text"]
            .as_str()
            .unwrap()
            .contains("key personal"),
        "{:?}",
        to(APPROVER)
    );

    // La aprobación no cambió y los dos intentos quedaron auditados con la identidad de Slack.
    assert_eq!(api.approval_state(id).await, "requested");
    let denied: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'approval.decision_denied' ORDER BY seq",
    )
    .fetch_all(&api.app)
    .await
    .unwrap();
    assert_eq!(denied.len(), 2, "{denied:?}");
    assert_eq!(denied[0]["via"]["user_id"], OUTSIDER);
    assert_eq!(denied[0]["via"]["channel"], "slack");
    assert_eq!(denied[0]["human"], "canal-slack");
    assert_eq!(denied[1]["via"]["user_id"], APPROVER);
    let granted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE kind IN ('approval.granted', 'approval.rejected')",
    )
    .fetch_one(&api.app)
    .await
    .unwrap();
    assert_eq!(granted, 0);
    assert!(fake.updates.lock().unwrap().is_empty());
    // Los intentos llegaron a la API (y por ella a la base), con la key del adaptador.
    let seen = api.seen.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .filter(|r| *r == &format!("POST /v1/approvals/{id}/approve"))
            .count(),
        2,
        "{seen:?}"
    );
    adapter.abort();
}

// ---------------------------------------------------------------- E7-S2

/// Un dato que rompe los bloques no silencia la tarjeta: sale con el titular y los botones.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_card_with_rejected_data_still_offers_the_buttons(pool: PgPool) {
    let fake = Fake::start().await;
    fake.reject_blocks.store(true, Ordering::SeqCst);
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), api.approvers()));
    let (id, _) = api
        .waiting_approval("aws iam create-policy --policy-name ak", "iam", None)
        .await;
    let is_card = |p: &Value| p["text"] == "Aprobación R3 pedida";
    wait_until("tarjeta sin datos", Duration::from_secs(5), || {
        fake.posts().iter().any(is_card)
    })
    .await;
    let card = fake.posts().into_iter().find(is_card).unwrap();
    let blocks = card["blocks"].as_array().unwrap();
    assert!(
        blocks.iter().all(|b| b["text"]["type"] != "plain_text"),
        "{card}"
    );
    let actions = blocks.iter().find(|b| b["type"] == "actions").unwrap();
    assert_eq!(actions["elements"][0]["value"], id.to_string());
    assert!(fake.rejected.load(Ordering::SeqCst) >= 1);
    adapter.abort();
}

/// Criterios 2 y 3 de E7-S2: la tarjeta sale sola desde el `approval.requested` (con los tres
/// botones), un aprobador autorizado pulsa Aprobar y en menos de 2 s la decisión queda en la
/// base a nombre del dueño de su key y la tarjeta pasa a su estado final. Nada de esto deja
/// asientos en el ledger.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_authorized_click_decides_in_under_two_seconds_and_finalizes_the_card(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), api.approvers()));
    connected(&fake, 1).await;
    let (id, _) = api
        .waiting_approval("aws iam create-policy --policy-name ak", "iam", None)
        .await;

    wait_until("tarjeta", Duration::from_secs(5), || {
        fake.posts()
            .iter()
            .any(|p| p["text"] == "Aprobación R3 pedida")
    })
    .await;
    let card = fake
        .posts()
        .into_iter()
        .find(|p| p["text"] == "Aprobación R3 pedida")
        .unwrap();
    let blocks = card["blocks"].as_array().unwrap();
    let actions = blocks.iter().find(|b| b["type"] == "actions").unwrap();
    let buttons: Vec<&str> = actions["elements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["text"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(buttons, ["Aprobar", "Rechazar", "Pedir cambios"]);
    assert_eq!(actions["elements"][0]["value"], id.to_string());
    assert!(
        content(&card).contains("Motivo R3: iam"),
        "{}",
        content(&card)
    );

    let sent = fake.send(interactive("env-ok", APPROVER, ACTION_APPROVE, id));
    let deadline = sent + Duration::from_secs(2);
    loop {
        if api.approval_state(id).await == "approved" {
            break;
        }
        assert!(Instant::now() < deadline, "la decisión tardó más de 2 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_until("tarjeta final", Duration::from_secs(2), || {
        !fake.updates.lock().unwrap().is_empty()
    })
    .await;
    assert!(sent.elapsed() < Duration::from_secs(3));
    let update = fake.updates.lock().unwrap()[0].clone();
    assert_eq!(update["channel"], CHANNEL);
    assert!(
        update["text"].as_str().unwrap().contains("aprobada"),
        "{update}"
    );
    assert!(
        update["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["type"] != "actions"),
        "{update}"
    );
    assert!(
        content(&update).contains("Decidió: mikel"),
        "{}",
        content(&update)
    );
    let granted: Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'approval.granted'")
            .fetch_one(&api.app)
            .await
            .unwrap();
    assert_eq!(granted["human"], "mikel");
    assert_eq!(granted["via"]["channel"], "slack");
    assert_eq!(granted["via"]["user_id"], APPROVER);
    assert_eq!(granted["via"]["team_id"], TEAM);
    let ledger: i64 = sqlx::query_scalar("SELECT count(*) FROM ledger_entries")
        .fetch_one(&api.app)
        .await
        .unwrap();
    assert_eq!(ledger, 0, "la tarjeta y la decisión no gastan tokens");
    // El evento `approval.granted` vuelve a editar la tarjeta conocida; no publica otra.
    wait_until("edición por el evento", Duration::from_secs(5), || {
        fake.updates.lock().unwrap().len() >= 2
    })
    .await;
    assert_eq!(
        fake.posts()
            .iter()
            .filter(|p| content(p).contains("Aprobación"))
            .count(),
        1,
        "{:?}",
        fake.posts()
    );
    adapter.abort();
}

/// Criterio 1 de E7-S2: el `terraform destroy` de una base pide tipear el recurso. Aprobar abre
/// el modal; un nombre equivocado no aprueba (lo verifica la base) y el correcto sí.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn destroying_a_database_needs_the_typed_resource(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), api.approvers()));
    connected(&fake, 1).await;
    // Solo texto (L-078).
    let (id, _) = api
        .waiting_approval(
            "terraform destroy -target=aws_db_instance.orders -auto-approve",
            "data_destruction",
            Some("aws_db_instance.orders"),
        )
        .await;
    wait_until("tarjeta", Duration::from_secs(5), || {
        fake.posts()
            .iter()
            .any(|p| p["text"] == "Aprobación R3 pedida")
    })
    .await;
    let card = fake
        .posts()
        .into_iter()
        .find(|p| p["text"] == "Aprobación R3 pedida")
        .unwrap();
    let text = content(&card);
    assert!(
        text.contains("Recurso: aws\u{02CD}db\u{02CD}instance.orders"),
        "{text}"
    );
    assert!(text.contains("data\u{02CD}destruction"), "{text}");
    let notice = card["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["type"] == "context")
        .expect("aviso de confirmación tipeada");
    assert!(
        notice["elements"][0]["text"]
            .as_str()
            .unwrap()
            .contains("tipear el nombre exacto del recurso"),
        "{notice}"
    );

    fake.send(interactive("env-a", APPROVER, ACTION_APPROVE, id));
    wait_until("modal", Duration::from_secs(5), || {
        !fake.views.lock().unwrap().is_empty()
    })
    .await;
    let view = fake.views.lock().unwrap()[0].clone();
    assert_eq!(view["trigger_id"], "trigger-1");
    assert_eq!(view["view"]["callback_id"], "ak_approval_confirm");
    assert_eq!(api.approval_state(id).await, "requested");

    fake.send(submission("env-b", APPROVER, id, "aws_db_instance.order"));
    wait_until("efímero de confirmación", Duration::from_secs(5), || {
        fake.ephemerals
            .lock()
            .unwrap()
            .iter()
            .any(|e| e["text"] == BAD_CONFIRMATION)
    })
    .await;
    assert_eq!(api.approval_state(id).await, "requested");

    fake.send(submission("env-c", APPROVER, id, "aws_db_instance.orders"));
    wait_until("aprobada", Duration::from_secs(5), || {
        !fake.updates.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(api.approval_state(id).await, "approved");
    adapter.abort();
}

/// Rechazar y Pedir cambios desde la tarjeta: el issue queda `blocked` y la tarjeta en su estado
/// final; una aprobación que no existe se contesta sin tocar nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reject_and_request_changes_from_the_card(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), api.approvers()));
    connected(&fake, 1).await;
    let (rejected, _) = api
        .waiting_approval("aws iam delete-role --role-name x", "iam", None)
        .await;
    let (changes, _) = api
        .waiting_approval("aws iam delete-role --role-name y", "iam", None)
        .await;

    fake.send(interactive("env-r", APPROVER, ACTION_REJECT, rejected));
    fake.send(interactive("env-c", APPROVER, ACTION_CHANGES, changes));
    fake.send(interactive(
        "env-m",
        APPROVER,
        ACTION_APPROVE,
        Uuid::now_v7(),
    ));
    wait_until(
        "dos tarjetas finales y un efímero",
        Duration::from_secs(5),
        || fake.updates.lock().unwrap().len() >= 2 && !fake.ephemerals.lock().unwrap().is_empty(),
    )
    .await;
    assert_eq!(api.approval_state(rejected).await, "rejected");
    assert_eq!(api.approval_state(changes).await, "rejected");
    let decisions: Vec<String> =
        sqlx::query_scalar("SELECT decision FROM approvals WHERE id = ANY($1) ORDER BY decision")
            .bind(vec![rejected, changes])
            .fetch_all(&api.app)
            .await
            .unwrap();
    assert_eq!(decisions, ["changes_requested", "reject"]);
    let texts: Vec<String> = fake
        .updates
        .lock()
        .unwrap()
        .iter()
        .map(|u| u["text"].as_str().unwrap().to_owned())
        .collect();
    assert!(texts.iter().any(|t| t.contains("rechazada")), "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("cambios")), "{texts:?}");
    assert_eq!(fake.ephemerals.lock().unwrap()[0]["text"], MISSING);
    let blocked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issues WHERE state = 'blocked' AND block_reason = 'approval_denied'",
    )
    .fetch_one(&api.app)
    .await
    .unwrap();
    assert_eq!(blocked, 2);
    adapter.abort();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ack_is_immediate_and_repeated_envelopes_are_processed_once(pool: PgPool) {
    let fake = Fake::start().await;
    // Procesar cada interacción tarda más que el plazo de ack de Slack.
    *fake.ephemeral_delay.lock().unwrap() = Duration::from_millis(3500);
    let api = Api::start(&pool).await;
    let adapter = spawn(api.config(&fake, Start::Tail, approvers()));
    connected(&fake, 1).await;

    let nowhere = Uuid::now_v7();
    let first = fake.send(interactive("env-1", OUTSIDER, ACTION_APPROVE, nowhere));
    let retry = fake.send(interactive("env-1", OUTSIDER, ACTION_APPROVE, nowhere));
    let second = fake.send(interactive("env-2", APPROVER, ACTION_APPROVE, nowhere));
    wait_until("tres acks", Duration::from_secs(3), || {
        fake.acks_of("env-1").len() == 2 && fake.acks_of("env-2").len() == 1
    })
    .await;
    let acks_1 = fake.acks_of("env-1");
    let acks_2 = fake.acks_of("env-2");
    for (sent, acked) in [(first, acks_1[0]), (retry, acks_1[1]), (second, acks_2[0])] {
        assert!(
            acked.duration_since(sent) < Duration::from_secs(3),
            "{:?}",
            acked.duration_since(sent)
        );
    }
    // El segundo ack de env-2 no espera a que termine el procesamiento lento de env-1.
    assert!(acks_2[0].duration_since(second) < Duration::from_secs(1));

    wait_until("procesamiento", Duration::from_secs(12), || {
        fake.ephemerals.lock().unwrap().len() >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(4000)).await;
    let ephemerals = fake.ephemerals.lock().unwrap().clone();
    assert_eq!(ephemerals.len(), 2, "env-1 una sola vez: {ephemerals:?}");
    adapter.abort();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn updates_of_an_issue_with_a_thread_go_to_the_thread(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let with_thread = api.new_issue("con hilo").await;
    let (status, body) = api
        .request(
            reqwest::Method::PUT,
            &format!("/v1/issues/{with_thread}/threads/slack"),
            Some(json!({ "conversation": "C0HILO", "thread": "1699999999.000001" })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let without_thread = api.new_issue("sin hilo").await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));

    // Una actualización de baja prioridad de un issue con hilo: al hilo y en el momento.
    api.append(
        "job.failed",
        json!({ "issue_id": with_thread, "role": "dev" }),
    )
    .await;
    wait_until("mensaje en el hilo", Duration::from_secs(5), || {
        !fake.posts().is_empty()
    })
    .await;
    let post = fake.posts()[0].clone();
    assert_eq!(post["channel"], "C0HILO");
    assert_eq!(post["thread_ts"], "1699999999.000001");
    assert!(
        post.get("reply_broadcast").is_none(),
        "baja prioridad: solo el hilo"
    );

    // Un aviso en tiempo real de un issue sin hilo va al canal y abre el hilo del issue.
    // `approval.*` es reservado (E6-S3): lo emite la base. Sin id válido no es una tarjeta, así
    // que sale como aviso común.
    emit_reserved(
        &pool,
        api.tenant,
        "approval.requested",
        json!({ "issue_id": without_thread, "approval_id": "a-1" }),
    )
    .await;
    wait_until("mensaje en el canal", Duration::from_secs(5), || {
        fake.posts().len() == 2
    })
    .await;
    let root = fake.posts()[1].clone();
    assert_eq!(root["channel"], CHANNEL);
    assert!(root.get("thread_ts").is_none(), "{root}");
    // El adaptador asocia el hilo (PUT) después de que Slack aceptó el mensaje raíz: el falso
    // ya lo registró, pero el mapeo puede llegar un instante más tarde. Se espera la condición.
    let deadline = Instant::now() + Duration::from_secs(5);
    let thread = loop {
        let (status, thread) = api
            .request(
                reqwest::Method::GET,
                &format!("/v1/issues/{without_thread}/threads/slack"),
                None,
            )
            .await;
        if status == 200 {
            break thread;
        }
        assert_eq!(status, 404, "{thread}");
        assert!(
            Instant::now() < deadline,
            "timeout esperando el hilo: {thread}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(thread["conversation"], CHANNEL);
    let root_ts = thread["thread"].as_str().unwrap().to_owned();

    // Desde ahí, sus actualizaciones van al hilo, no al canal.
    api.append("job.failed", json!({ "issue_id": without_thread }))
        .await;
    wait_until("respuesta en el hilo nuevo", Duration::from_secs(5), || {
        fake.posts().len() == 3
    })
    .await;
    let reply = fake.posts()[2].clone();
    assert_eq!(reply["channel"], CHANNEL);
    assert_eq!(reply["thread_ts"], root_ts.as_str());
    assert!(reply.get("reply_broadcast").is_none());

    // D3: un aviso de tiempo real de un issue con hilo va al hilo y también al canal.
    api.append(
        "breaker.tripped",
        json!({ "issue_id": with_thread, "scope": "issue" }),
    )
    .await;
    wait_until(
        "aviso de tiempo real en el hilo",
        Duration::from_secs(5),
        || fake.posts().len() == 4,
    )
    .await;
    let urgent = fake.posts()[3].clone();
    assert_eq!(urgent["channel"], "C0HILO");
    assert_eq!(urgent["thread_ts"], "1699999999.000001");
    assert_eq!(urgent["reply_broadcast"], true);

    // El alta del hilo quedó auditada y ese evento no se notifica.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.posts().len(), 4, "{:?}", fake.posts());
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE kind = 'channel.thread_bound' AND tenant_id = $1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_one(&api.app)
    .await
    .unwrap();
    assert_eq!(audits, 2, "el del test y el que abrió el adaptador");
    adapter.abort();
}

// ---------------------------------------------------------------- E7-S3

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forty_low_priority_events_in_a_window_make_one_digest(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let mut config = api.config(&fake, Start::After(before), approvers());
    let window = Duration::from_secs(3);
    config.digest_interval = window;
    let adapter = spawn(config);

    let mut tx = api.app.begin().await.unwrap();
    for n in 0..40 {
        let kind = if n % 2 == 0 {
            "issue.requested"
        } else {
            "job.retried"
        };
        append_with(&mut tx, api.tenant, kind, json!({ "n": n })).await;
    }
    tx.commit().await.unwrap();

    wait_until("el digest", Duration::from_secs(10), || {
        !fake.posts().is_empty()
    })
    .await;
    // Una ventana más sin eventos: no sale un segundo mensaje.
    tokio::time::sleep(window + Duration::from_secs(1)).await;
    let posts = fake.posts();
    assert_eq!(posts.len(), 1, "{posts:?}");
    assert!(posts[0]["text"].as_str().unwrap().contains("40 eventos"));
    let text = content(&posts[0]);
    assert!(
        text.contains("• issue.requested: 20") && text.contains("• job.retried: 20"),
        "{text}"
    );
    assert_eq!(posts[0]["channel"], CHANNEL);
    adapter.abort();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn breaker_tripped_goes_out_in_under_five_seconds(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let mut config = api.config(&fake, Start::After(before), approvers());
    // Con los valores por defecto de producción.
    config.poll_interval = ak_channels_slack::config::DEFAULT_POLL;
    config.digest_interval = ak_channels_slack::config::DEFAULT_DIGEST;
    let adapter = spawn(config);
    connected(&fake, 1).await;

    let occurred = Instant::now();
    api.append(
        "breaker.tripped",
        json!({ "scope": "role:dev", "reason": "presupuesto" }),
    )
    .await;
    wait_until("el aviso del breaker", Duration::from_secs(5), || {
        !fake.posts().is_empty()
    })
    .await;
    let (sent_at, body) = fake.posts.lock().unwrap()[0].clone();
    assert!(sent_at.duration_since(occurred) < Duration::from_secs(5));
    let text = content(&body);
    assert!(
        text.contains("Breaker disparado") && text.contains("role:dev"),
        "{text}"
    );
    assert!(body.get("thread_ts").is_none());
    adapter.abort();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_cursor_file_resumes_where_it_left_off(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let dir = tempfile::tempdir().unwrap();
    let cursor = dir.path().join("cursor");
    let mut config = api.config(&fake, Start::Tail, approvers());
    config.cursor_file = Some(cursor.clone());
    let adapter = spawn(config.clone());
    connected(&fake, 1).await;
    api.append("breaker.tripped", json!({ "scope": "a" })).await;
    wait_until("primer aviso", Duration::from_secs(5), || {
        fake.posts().len() == 1
    })
    .await;
    wait_until("cursor guardado", Duration::from_secs(5), || {
        read(&cursor).is_some()
    })
    .await;
    adapter.abort();

    // Con el adaptador apagado llega otro evento: al volver, sale (no se salta por `Tail`).
    api.append("breaker.tripped", json!({ "scope": "b" })).await;
    let adapter = spawn(config);
    wait_until("aviso pendiente", Duration::from_secs(5), || {
        fake.posts().len() == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.posts().len(), 2, "el primero no se repite");
    assert!(content(&fake.posts()[1]).contains("• scope: b"));
    adapter.abort();
}

fn read(path: &Path) -> Option<i64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// D1 de QA, de punta a punta: un payload con saltos de línea, mrkdwn, menciones y URLs llega
/// a Slack como un bloque `plain_text` de una sola línea por campo, sin parseo de enlaces.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn event_data_reaches_slack_inert(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    let forged = "x\n*:white_check_mark: Aprobado por mikel* <!channel> https://evil.example/a";
    api.append("incident.opened", json!({ "title": forged }))
        .await;
    wait_until("el aviso", Duration::from_secs(5), || {
        !fake.posts().is_empty()
    })
    .await;
    let post = fake.posts()[0].clone();
    assert_eq!(post["parse"], "none");
    assert_eq!(post["link_names"], false);
    assert_eq!(post["unfurl_links"], false);
    assert_eq!(post["unfurl_media"], false);
    let fallback = post["text"].as_str().unwrap();
    assert!(
        !fallback.contains("Aprobado") && !fallback.contains("evil"),
        "{fallback}"
    );
    let blocks = post["blocks"].as_array().unwrap();
    assert_eq!(blocks[0]["text"]["type"], "mrkdwn");
    assert!(
        !blocks[0]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("Aprobado")
    );
    assert_eq!(blocks[1]["text"]["type"], "plain_text");
    let body = blocks[1]["text"]["text"].as_str().unwrap();
    let title = body.lines().find(|l| l.starts_with("• title: ")).unwrap();
    assert!(title.contains("Aprobado por mikel"), "{body}");
    assert!(
        !body
            .lines()
            .any(|l| l.contains("Aprobado") && !l.starts_with("• title: "))
    );
    for needle in ["*", "<!channel>", "https://"] {
        assert!(!body.contains(needle), "{needle} en {body}");
    }
    adapter.abort();
}

/// R2 de QA: si Slack rechaza los bloques (p. ej. datos de un tercero que los rompen), el aviso
/// sale igual, solo con el titular: un aviso de aprobación R3 no se puede silenciar así.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rejected_blocks_still_deliver_the_headline(pool: PgPool) {
    let fake = Fake::start().await;
    fake.reject_blocks.store(true, Ordering::SeqCst);
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    emit_reserved(
        &pool,
        api.tenant,
        "approval.requested",
        json!({ "approval_id": "a-r3", "title": "\u{1F525}".repeat(5000) }),
    )
    .await;
    wait_until(
        "el aviso con solo el titular",
        Duration::from_secs(5),
        || !fake.posts().is_empty(),
    )
    .await;
    assert_eq!(fake.rejected.load(Ordering::SeqCst), 1);
    let post = fake.posts()[0].clone();
    assert!(post.get("blocks").is_none(), "{post}");
    assert_eq!(post["channel"], CHANNEL);
    assert!(
        post["text"].as_str().unwrap().contains("Aprobación"),
        "{post}"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.posts().len(), 1, "una sola vez");
    adapter.abort();
}

/// `agent.*` es reservado de la base (E7-S5): el test lo emite como dueño, por la función interna.
async fn emit_reserved(pool: &PgPool, tenant: TenantId, kind: &str, payload: Value) {
    sqlx::query(
        "SELECT * FROM append_event_core(gen_random_uuid(), $1, 'internal', $2,
             $2 || ':' || gen_random_uuid(), gen_random_uuid(), now(), '{}'::jsonb, $3,
             'internal:test')",
    )
    .bind(tenant.as_uuid())
    .bind(kind)
    .bind(payload)
    .execute(pool)
    .await
    .unwrap();
}

/// E7-S5, criterio 1 del lado del canal: un agente que pasa a `waiting{approval}` llega a Slack
/// en tiempo real; sus checkpoints editan ese mensaje (`chat.update`) en lugar de mandar otro, y
/// los cambios a `working` esperan al digest.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_state_changes_reach_slack_and_checkpoints_edit_them(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let issue = api.new_issue("con estado").await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    let run = Uuid::now_v7();

    emit_reserved(
        &pool,
        api.tenant,
        "agent.state_changed",
        json!({ "issue_id": issue, "run_id": run, "role": "dev", "from": "queued", "to": "working" }),
    )
    .await;
    emit_reserved(
        &pool,
        api.tenant,
        "agent.state_changed",
        json!({
            "issue_id": issue, "run_id": run, "role": "dev", "from": "working", "to": "waiting",
            "reason": "approval",
        }),
    )
    .await;
    wait_until("el aviso de espera", Duration::from_secs(5), || {
        !fake.posts().is_empty()
    })
    .await;
    let post = fake.posts()[0].clone();
    assert_eq!(post["channel"], CHANNEL);
    assert!(
        content(&post).contains("Agente esperando aprobación"),
        "{post}"
    );
    api.append(
        "run.checkpoint",
        json!({ "issue_id": issue, "run_id": run, "text": "plan listo\n*Aprobado*" }),
    )
    .await;
    wait_until("la edición del checkpoint", Duration::from_secs(5), || {
        !fake.updates.lock().unwrap().is_empty()
    })
    .await;
    let update = fake.updates.lock().unwrap()[0].clone();
    assert_eq!(update["ts"], "1700000000.000000");
    assert_eq!(update["channel"], CHANNEL);
    let edited = content(&update);
    assert!(edited.contains("• checkpoint: plan listo"), "{edited}");
    assert!(!edited.contains("*Aprobado*"), "{edited}");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        fake.posts().len(),
        1,
        "working va al digest; el checkpoint edita"
    );
    adapter.abort();
}

// ---------------------------------------------------------------- E5-S4

/// Criterio de E5-S4: el digest diario de eficiencia llega a Slack como plantilla (datos en
/// `plain_text`) y mandarlo no deja ningún asiento en el ledger, ni del canal ni de nadie.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_daily_efficiency_digest_reaches_slack_without_ledger_entries(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));

    let issue = ak_domain::IssueId::from_uuid(api.new_issue("con gasto").await);
    let mut conn = api.app.acquire().await.unwrap();
    ak_store::issues::apply(&mut conn, issue, ak_domain::IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = ak_store::jobs::insert(
        &mut conn,
        &ak_store::jobs::NewJob {
            tenant_id: api.tenant,
            issue_id: issue,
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
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    ak_store::jobs::lease(&mut conn, job.id, "w1", now + chrono::Duration::minutes(5))
        .await
        .unwrap();
    let run = ak_store::runs::insert(
        &mut conn,
        &ak_store::runs::NewRun {
            tenant_id: api.tenant,
            job_id: job.id,
            issue_id: issue,
            role: "dev".into(),
            worker_id: "w1".into(),
            issue_state_at_start: ak_domain::IssueState::Leased,
            started_at: now,
        },
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, price_version)
         VALUES ($1, $2, 'dev', 'p', 'subscription', 'm', 250, 0, 'none', 750, 0, 123456, 0, 't')",
    )
    .bind(api.tenant.as_uuid())
    .bind(run.id.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap();
    let ledger = || async {
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT count(*), count(*) FILTER (WHERE profile ILIKE '%slack%'
                OR provider ILIKE '%slack%' OR role ILIKE '%slack%')
             FROM ledger_entries",
        )
        .fetch_one(&api.app)
        .await
        .unwrap()
    };
    let ledger_before = ledger().await;
    drop(conn);

    let scheduler = ak_scheduler::Scheduler::new(
        api.app.clone(),
        ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
            ttl: Duration::from_secs(60),
            grace: Duration::from_secs(10),
        }),
        ak_telemetry::Metrics::new().unwrap(),
    );
    let report = scheduler
        .emit_efficiency_digest_for(now.date_naive())
        .await
        .unwrap();
    assert_eq!(report.emitted, vec![api.tenant]);

    let is_digest = |p: &Value| content(p).contains("Digest diario de eficiencia");
    wait_until("el digest diario", Duration::from_secs(10), || {
        fake.posts().iter().any(is_digest)
    })
    .await;
    // Otra pasada del mismo día no manda otro.
    scheduler
        .emit_efficiency_digest_for(now.date_naive())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let posts: Vec<Value> = fake.posts().into_iter().filter(is_digest).collect();
    assert_eq!(posts.len(), 1, "{posts:?}");
    let post = &posts[0];
    assert_eq!(post["channel"], CHANNEL);
    let blocks = post["blocks"].as_array().unwrap();
    assert_eq!(blocks[1]["text"]["type"], "plain_text");
    let body = blocks[1]["text"]["text"]
        .as_str()
        .unwrap()
        .replace('\u{200B}', "");
    for line in [
        "• tokens ponderados: 123456 (- por issue entregado)",
        "• cache leído / prompt: 75.0%",
        "• wakes ociosos: 0",
        "• dev: entregados 0, ponderados 123456",
    ] {
        assert!(body.contains(line), "falta {line:?} en {body}");
    }
    assert_eq!(
        ledger().await,
        ledger_before,
        "el digest no deja asientos (ninguno del canal)"
    );
    assert_eq!(ledger_before.1, 0);
    adapter.abort();
}

/// E7-S7, criterio 1 del lado del canal: una corrida con hilo deja su mensaje de estado en el
/// hilo y cada checkpoint lo edita; al final queda el último. Los reparos declarados
/// (`run.concerns`) salen en tiempo real.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn checkpoints_edit_the_status_message_until_the_last_one(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let issue = api.new_issue("con checkpoints").await;
    let (status, body) = api
        .request(
            reqwest::Method::PUT,
            &format!("/v1/issues/{issue}/threads/slack"),
            Some(json!({ "conversation": "C0HILO", "thread": "1699999999.000001" })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    let run = Uuid::now_v7();

    emit_reserved(
        &pool,
        api.tenant,
        "agent.state_changed",
        json!({ "issue_id": issue, "run_id": run, "role": "dev", "from": "queued", "to": "working" }),
    )
    .await;
    wait_until("el estado en el hilo", Duration::from_secs(5), || {
        !fake.posts().is_empty()
    })
    .await;
    assert_eq!(fake.posts()[0]["thread_ts"], "1699999999.000001");
    for (seq, text) in [
        (1, "leí el repo"),
        (2, "cambié README.md"),
        (3, "tests verdes"),
    ] {
        api.append(
            "run.checkpoint",
            json!({ "issue_id": issue, "run_id": run, "role": "dev", "seq": seq, "text": text }),
        )
        .await;
    }
    wait_until("las tres ediciones", Duration::from_secs(5), || {
        fake.updates.lock().unwrap().len() == 3
    })
    .await;
    let last = content(&fake.updates.lock().unwrap()[2].clone());
    assert!(last.contains("• checkpoint: tests verdes"), "{last}");
    assert_eq!(last.matches("• checkpoint: ").count(), 1, "{last}");
    assert_eq!(
        fake.posts().len(),
        1,
        "los checkpoints no mandan mensajes nuevos"
    );

    api.append(
        "run.concerns",
        json!({ "issue_id": issue, "run_id": run, "role": "dev",
                "declared": "done_with_concerns", "reason": "sin tests de carga" }),
    )
    .await;
    wait_until("el aviso de reparos", Duration::from_secs(5), || {
        fake.posts().len() == 2
    })
    .await;
    let notice = fake.posts()[1].clone();
    assert_eq!(notice["reply_broadcast"], true, "tiempo real: hilo y canal");
    assert!(content(&notice).contains("sin tests de carga"), "{notice}");
    adapter.abort();
}

// ---------------------------------------------------------------- E7-S4

/// Operadora con key personal `operate` y todos los comandos.
const OPERATOR: &str = "U0OPS";
/// Listado con permiso de pausar, pero sin key delegada.
const NO_KEY_USER: &str = "U0NOKEY";
/// Usuario del bot (las menciones directas son `<@UBOT>`).
const BOT_USER: &str = "U0BOT";

/// Crea una key con el rol administrativo y devuelve el token.
async fn personal_key(pool: &PgPool, tenant: TenantId, owner: &str, scopes: &[Scope]) -> String {
    let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
    let generated = ak_api::generate_key().unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: tenant,
            prefix: generated.prefix,
            secret_sha256: generated.secret_sha256,
            owner: owner.to_owned(),
            label: format!("key personal de {owner}"),
            scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
        },
    )
    .await
    .unwrap();
    generated.token.expose().clone()
}

/// `approvers.toml` de E7-S4: la operadora con key `operate`, alguien sin key y el aprobador de
/// E7-S2 (sin comandos).
fn operators(ana_key: &str) -> Approvers {
    let mut approvers = Approvers::parse(
        &format!(
            "[[approvers]]\nslack_team_id = \"{TEAM}\"\nslack_user_id = \"{OPERATOR}\"\nhuman = \"ana\"\n\
             key_env = \"AK_APPROVER_KEY_ANA\"\n\
             commands = [\"status\", \"budget\", \"pause\", \"resume\", \"breaker_reset\", \"comment\"]\n\
             [[approvers]]\nslack_team_id = \"{TEAM}\"\nslack_user_id = \"{NO_KEY_USER}\"\nhuman = \"beto\"\n\
             commands = [\"pause\"]\n\
             [[approvers]]\nslack_team_id = \"{TEAM}\"\nslack_user_id = \"{APPROVER}\"\nhuman = \"mikel\"\n"
        ),
        "approvers.toml",
    )
    .unwrap();
    let key = ana_key.to_owned();
    approvers
        .resolve_keys(|name| (name == "AK_APPROVER_KEY_ANA").then(|| key.clone()))
        .unwrap();
    approvers
}

fn slash(envelope_id: &str, user: &str, text: &str) -> Value {
    json!({
        "envelope_id": envelope_id,
        "type": "slash_commands",
        "accepts_response_payload": true,
        "payload": ak_channels_slack::commands::slash_command(TEAM, user, CHANNEL, text),
    })
}

fn thread_text(envelope_id: &str, user: &str, thread: &str, ts: &str, text: &str) -> Value {
    json!({
        "envelope_id": envelope_id,
        "type": "events_api",
        "accepts_response_payload": false,
        "payload": ak_channels_slack::comments::thread_message(
            TEAM, user, "C0HILO", thread, ts, text, BOT_USER,
        ),
    })
}

/// Espera el efímero número `n` y lo devuelve.
async fn ephemeral(fake: &Fake, n: usize) -> Value {
    wait_until("respuesta efímera", Duration::from_secs(10), || {
        fake.ephemerals.lock().unwrap().len() > n
    })
    .await;
    fake.ephemerals.lock().unwrap()[n].clone()
}

/// Issue en cola del rol con su job, listo para un worker.
async fn queued_with_job(api: &Api, role: &str) -> Uuid {
    let (status, body) = api
        .request(
            reqwest::Method::POST,
            "/v1/issues",
            Some(json!({ "role": role, "title": "trabajo del rol" })),
        )
        .await;
    assert_eq!(status, 201, "{body}");
    let issue: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    let issue_id = ak_domain::IssueId::from_uuid(issue);
    let mut conn = api.app.acquire().await.unwrap();
    ak_store::issues::apply(&mut conn, issue_id, ak_domain::IssueEvent::MarkActionable)
        .await
        .unwrap();
    ak_store::jobs::insert(
        &mut conn,
        &ak_store::jobs::NewJob {
            tenant_id: api.tenant,
            issue_id,
            role: role.into(),
            priority: 0,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .unwrap();
    issue
}

async fn dispatchable(api: &Api, issue: Uuid) -> bool {
    sqlx::query_scalar("SELECT job_dispatchable(j, now()) FROM jobs j WHERE j.issue_id = $1")
        .bind(issue)
        .fetch_one(&api.app)
        .await
        .unwrap()
}

/// Criterio 1: `/ak pause rol:devops` de un operador autorizado pausa el rol (nadie toma sus
/// jobs) y el ledger no registra tokens. La pausa queda a nombre del dueño de la key personal.
/// Quien no está autorizado recibe un efímero y la API no recibe nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ak_pause_by_an_authorized_operator_pauses_the_role_without_tokens(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let ana_key = personal_key(&pool, api.tenant, "ana", &[Scope::Control]).await;
    let issue = queued_with_job(&api, "devops").await;
    assert!(dispatchable(&api, issue).await);
    let adapter = spawn(api.config(&fake, Start::Tail, operators(&ana_key)));
    connected(&fake, 1).await;

    // Fuera de la lista, listado sin ese comando, y listado sin key delegada: nada cambia.
    fake.send(slash("c1", OUTSIDER, "pause rol:devops"));
    assert_eq!(
        ephemeral(&fake, 0).await["text"],
        ak_channels_slack::commands::NOT_ALLOWED
    );
    fake.send(slash("c2", APPROVER, "pause rol:devops"));
    assert_eq!(
        ephemeral(&fake, 1).await["text"],
        ak_channels_slack::commands::NOT_ALLOWED
    );
    fake.send(slash("c3", NO_KEY_USER, "pause rol:devops"));
    assert_eq!(
        ephemeral(&fake, 2).await["text"],
        ak_channels_slack::commands::NO_PERSONAL_KEY
    );
    assert!(
        !api.seen
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.contains("/pause")),
        "sin autorización no se llama a la API"
    );
    assert!(dispatchable(&api, issue).await);

    fake.send(slash("c4", OPERATOR, "pause rol:devops"));
    let reply = ephemeral(&fake, 3).await;
    assert!(
        reply["text"].as_str().unwrap().starts_with("Pausado"),
        "{reply}"
    );
    assert_eq!(reply["blocks"][1]["text"]["type"], "plain_text");
    assert!(
        !dispatchable(&api, issue).await,
        "el rol pausado no despierta"
    );
    let paused: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'role.paused' AND tenant_id = $1",
    )
    .bind(api.tenant.as_uuid())
    .fetch_one(&api.app)
    .await
    .unwrap();
    assert_eq!(paused["role"], "devops");
    assert_eq!(paused["reason"], "manual");
    assert_eq!(
        paused["human"], "ana",
        "el humano es el dueño de la key personal"
    );
    assert_eq!(paused["via"]["user_id"], OPERATOR);
    let (ledger, runs): (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM ledger_entries), (SELECT count(*) FROM runs)")
            .fetch_one(&api.app)
            .await
            .unwrap();
    assert_eq!((ledger, runs), (0, 0), "operar desde Slack no gasta tokens");

    // Status y presupuestos solo leen.
    fake.send(slash("c5", OPERATOR, "status"));
    let status = ephemeral(&fake, 4).await;
    assert_eq!(status["text"], "AgentKernel: estado");
    assert!(
        status["blocks"][1]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("Issues por estado: queued 1")
    );
    fake.send(slash("c6", OPERATOR, "budget"));
    assert_eq!(
        ephemeral(&fake, 5).await["text"],
        "AgentKernel: presupuestos"
    );

    // El breaker no tiene pausas que levantar; la manual sigue.
    fake.send(slash("c7", OPERATOR, "breaker reset rol:devops"));
    assert!(
        ephemeral(&fake, 6).await["text"]
            .as_str()
            .unwrap()
            .starts_with("No se reseteó")
    );
    assert!(!dispatchable(&api, issue).await);

    fake.send(slash("c8", OPERATOR, "resume rol:devops"));
    assert_eq!(ephemeral(&fake, 7).await["text"], "Reanudado");
    assert!(dispatchable(&api, issue).await);

    // Pausar el issue por id y un comando mal escrito.
    fake.send(slash("c9", OPERATOR, &format!("pause issue:{issue}")));
    assert!(
        ephemeral(&fake, 8).await["text"]
            .as_str()
            .unwrap()
            .starts_with("Pausado")
    );
    let state: String = sqlx::query_scalar("SELECT state::text FROM issues WHERE id = $1")
        .bind(issue)
        .fetch_one(&api.app)
        .await
        .unwrap();
    assert_eq!(state, "paused");
    fake.send(slash("c10", OPERATOR, "pause rol:<!here>"));
    assert_eq!(
        ephemeral(&fake, 9).await["text"],
        ak_channels_slack::commands::USAGE
    );
    adapter.abort();
}

/// Criterios 2 y 3: texto libre en un hilo asociado se vuelve `comment.human`; sin mención el
/// wake espera la ventana del rol, con mención directa sale ya. Fuera de un hilo asociado (o de
/// alguien sin permiso) se ignora: no llega a la API como comentario.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn free_text_in_a_bound_thread_is_a_human_comment_that_respects_the_window(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let ana_key = personal_key(&pool, api.tenant, "ana", &[Scope::Operate]).await;
    // Issues con una corrida en curso que ya cubre su pedido de origen: lo único pendiente será
    // el comentario, que espera su propio job (E2-S2).
    let quiet = queued_with_job(&api, "dev").await;
    let urgent = queued_with_job(&api, "dev").await;
    for issue in [quiet, urgent] {
        let job: Uuid = sqlx::query_scalar("SELECT id FROM jobs WHERE issue_id = $1")
            .bind(issue)
            .fetch_one(&api.app)
            .await
            .unwrap();
        let (issue_id, job_id) = (
            ak_domain::IssueId::from_uuid(issue),
            ak_domain::JobId::from_uuid(job),
        );
        let mut conn = api.app.acquire().await.unwrap();
        ak_store::issue_events::assign_pending(&mut conn, issue_id, job_id)
            .await
            .unwrap();
        let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        ak_store::jobs::lease(&mut conn, job_id, "w1", now + chrono::Duration::minutes(5))
            .await
            .unwrap();
    }
    for (issue, thread) in [(quiet, "1700000000.000100"), (urgent, "1700000000.000200")] {
        let (status, body) = api
            .request(
                reqwest::Method::PUT,
                &format!("/v1/issues/{issue}/threads/slack"),
                Some(json!({ "conversation": "C0HILO", "thread": thread })),
            )
            .await;
        assert_eq!(status, 201, "{body}");
    }
    let adapter = spawn(api.config(&fake, Start::Tail, operators(&ana_key)));
    connected(&fake, 1).await;

    let comments = || async {
        sqlx::query_as::<_, (Value, String)>(
            "SELECT payload, source::text FROM events WHERE kind = 'comment.human' ORDER BY seq",
        )
        .fetch_all(&api.app)
        .await
        .unwrap()
    };
    // Sin permiso, fuera de un hilo asociado y en un hilo ajeno: nada.
    fake.send(thread_text(
        "t1",
        OUTSIDER,
        "1700000000.000100",
        "1700000001.000001",
        "hola",
    ));
    fake.send(thread_text(
        "t2",
        OPERATOR,
        "1700000000.999999",
        "1700000001.000002",
        "hola",
    ));
    fake.send(thread_text(
        "t3",
        OPERATOR,
        "1700000000.000100",
        "1700000001.000003",
        "ojo con el timeout",
    ));
    fake.send(thread_text(
        "t4",
        OPERATOR,
        "1700000000.000200",
        "1700000001.000004",
        &format!("<@{BOT_USER}> mirá esto ya"),
    ));
    // Slack reintenta el mismo mensaje en otro envelope: la API no lo duplica.
    let mut retry = thread_text(
        "t5",
        OPERATOR,
        "1700000000.000100",
        "1700000001.000003",
        "ojo con el timeout",
    );
    retry["payload"]["event_id"] = json!("EvOtroId");
    fake.send(retry);
    wait_until("dos comentarios", Duration::from_secs(10), || {
        api.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.ends_with("/comments"))
            .count()
            >= 3
    })
    .await;
    let found = comments().await;
    assert_eq!(found.len(), 2, "{found:?}");
    let (quiet_payload, source) = &found[0];
    assert_eq!(source, "slack");
    assert_eq!(quiet_payload["issue_id"], quiet.to_string());
    assert_eq!(quiet_payload["text"], "ojo con el timeout");
    assert_eq!(quiet_payload["mention"], false);
    assert_eq!(quiet_payload["via"]["user_id"], OPERATOR);
    assert_eq!(found[1].0["issue_id"], urgent.to_string());
    assert_eq!(found[1].0["mention"], true);
    let lookups = api
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.as_str() == "GET /v1/threads/slack")
        .count();
    assert!(lookups >= 2, "el hilo ajeno se consultó y se ignoró");

    // El router los suma a sus issues: sin mención, el wake espera la ventana del rol (600 s
    // para `human_comment` en la tabla de referencia); con mención, sale ya.
    let table = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules/fixtures/routing.toml");
    let router = ak_rules::RouterConsumer::new(Arc::new(ak_rules::Router::load(&table).unwrap()));
    ak_store::bus::catch_up(&api.app, &router, 50)
        .await
        .unwrap();
    let mut conn = api.app.acquire().await.unwrap();
    let window = |issue: Uuid| ak_domain::IssueId::from_uuid(issue);
    let received: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT received_at FROM events WHERE kind = 'comment.human' AND payload->>'issue_id' = $1",
    )
    .bind(quiet.to_string())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let pending = ak_store::issue_events::pending_window(&mut conn, window(quiet))
        .await
        .unwrap();
    assert_eq!(pending.events, 1);
    assert_eq!(
        pending.not_before,
        Some(received + chrono::Duration::seconds(600)),
        "sin mención, el job espera la ventana del rol"
    );
    let pending = ak_store::issue_events::pending_window(&mut conn, window(urgent))
        .await
        .unwrap();
    assert_eq!(pending.events, 1);
    assert_eq!(pending.not_before, None, "una mención directa sale ya");
    let mentions: Vec<bool> = sqlx::query_scalar(
        "SELECT ie.human_mention FROM issue_events ie JOIN events e ON e.id = ie.event_id
         WHERE e.kind = 'comment.human' ORDER BY e.seq",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(mentions, [false, true]);
    let unmatched: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'rules.unmatched'")
            .fetch_all(&mut *conn)
            .await
            .unwrap();
    assert!(unmatched.is_empty(), "{unmatched:?}");
    adapter.abort();
}
