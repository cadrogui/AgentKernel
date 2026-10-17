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
    ACTION_APPROVE, ACTION_REJECT, NOT_AUTHORIZED, NOT_YET, block_action,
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
    if fake.reject_blocks.load(Ordering::SeqCst) && body.get("blocks").is_some() {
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

fn interactive(envelope_id: &str, user: &str, action: &str) -> Value {
    json!({
        "envelope_id": envelope_id,
        "type": "interactive",
        "accepts_response_payload": false,
        "payload": block_action(TEAM, user, CHANNEL, action, "approval-1"),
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
            // El adaptador no define objetivos (E8-S3): sin conexión de operador.
            operator: None,
            traces: None,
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
            "[[approvers]]\nslack_team_id = \"{TEAM}\"\nslack_user_id = \"{APPROVER}\"\nhuman = \"mikel\"\n"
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
    fake.send(interactive("env-after", OUTSIDER, ACTION_APPROVE));
    wait_until("ack tras reconectar", Duration::from_secs(3), || {
        !fake.acks_of("env-after").is_empty()
    })
    .await;
    adapter.abort();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn outsider_pressing_approve_is_told_no_and_nothing_changes(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let before = api.max_seq().await;
    let adapter = spawn(api.config(&fake, Start::After(before), approvers()));
    connected(&fake, 1).await;

    fake.send(interactive("env-outsider", OUTSIDER, ACTION_APPROVE));
    fake.send(interactive("env-approver", APPROVER, ACTION_REJECT));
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
    assert_eq!(to(APPROVER)["text"], NOT_YET);

    // La aprobación no cambió: nadie llamó a /v1/approvals y el log no tiene eventos nuevos.
    let seen = api.seen.lock().unwrap().clone();
    assert!(
        seen.iter().all(|r| !r.contains("/v1/approvals")),
        "{seen:?}"
    );
    assert_eq!(api.max_seq().await, before);
    assert!(
        fake.posts().is_empty(),
        "nada en el canal: {:?}",
        fake.posts()
    );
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

    let first = fake.send(interactive("env-1", OUTSIDER, ACTION_APPROVE));
    let retry = fake.send(interactive("env-1", OUTSIDER, ACTION_APPROVE));
    let second = fake.send(interactive("env-2", APPROVER, ACTION_APPROVE));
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
    api.append(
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
    api.append(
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
