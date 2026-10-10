//! Arnés de los tests de hooks salientes: receptor HTTP falso local, pools como la app y como
//! el rol administrativo, y eventos de prueba. Nunca un servicio externo real.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_hooks::HooksConfig;
use ak_store::events::{self, StoredEvent};
use ak_store::hooks::{self, NewSubscription};
use ak_store::{PgPool, bus};
use ak_telemetry::Secret;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use chrono::DateTime;
use uuid::Uuid;

pub const SECRET: &[u8] = b"firma-de-prueba-no-real";

#[derive(Debug, Clone)]
pub enum Mode {
    Status(u16),
    Redirect,
    Slow(Duration),
    Big(usize),
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub path: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

struct ReceiverState {
    mode: Mode,
    hits: Vec<Hit>,
}

/// Receptor de webhooks falso en `127.0.0.1:<efímero>`.
#[derive(Clone)]
pub struct Receiver {
    pub addr: SocketAddr,
    state: Arc<Mutex<ReceiverState>>,
}

impl Receiver {
    pub async fn start(mode: Mode) -> Self {
        let state = Arc::new(Mutex::new(ReceiverState {
            mode,
            hits: Vec::new(),
        }));
        let app = Router::new()
            .route("/{*path}", any(handle))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { addr, state }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    pub fn set_mode(&self, mode: Mode) {
        self.state.lock().unwrap().mode = mode;
    }

    pub fn hits(&self) -> Vec<Hit> {
        self.state.lock().unwrap().hits.clone()
    }

    pub fn hits_on(&self, path: &str) -> usize {
        self.hits().iter().filter(|h| h.path == path).count()
    }
}

async fn handle(
    State(state): State<Arc<Mutex<ReceiverState>>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mode = {
        let mut s = state.lock().unwrap();
        s.hits.push(Hit {
            path: uri.path().to_owned(),
            headers,
            body,
        });
        s.mode.clone()
    };
    match mode {
        Mode::Status(code) => StatusCode::from_u16(code).unwrap().into_response(),
        Mode::Redirect => (StatusCode::FOUND, [(header::LOCATION, "/elsewhere")]).into_response(),
        Mode::Slow(wait) => {
            tokio::time::sleep(wait).await;
            StatusCode::OK.into_response()
        }
        Mode::Big(bytes) => (StatusCode::OK, vec![b'x'; bytes]).into_response(),
    }
}

pub async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 6).await.unwrap()
}

pub async fn admin_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

pub fn sqlstate(err: &ak_store::StoreError) -> Option<String> {
    match err {
        ak_store::StoreError::Db(db) => db
            .as_database_error()
            .and_then(|e| e.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

pub fn sqlx_state(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

/// Configuración de test: el receptor local está en la allowlist, `http` permitido, sin espera
/// entre reintentos y timeout corto.
pub fn config(names: &[&str]) -> HooksConfig {
    HooksConfig {
        secrets: names
            .iter()
            .map(|n| ((*n).to_owned(), Secret::new(SECRET.to_vec())))
            .collect::<HashMap<_, _>>(),
        allow_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        allow_http: true,
        max_attempts: 10,
        backoff_base: Duration::ZERO,
        backoff_max: Duration::ZERO,
        timeout: Duration::from_secs(5),
        ..HooksConfig::default()
    }
}

pub async fn subscribe(
    admin: &PgPool,
    tenant: TenantId,
    name: &str,
    url: &str,
    kinds: &[&str],
) -> Uuid {
    let mut conn = admin.acquire().await.unwrap();
    hooks::create_subscription(
        &mut conn,
        &NewSubscription {
            tenant_id: tenant,
            name: name.to_owned(),
            url: url.to_owned(),
            kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
            created_by: "ana".to_owned(),
        },
    )
    .await
    .unwrap()
}

pub fn event(tenant: TenantId, kind: &str, payload: serde_json::Value) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(Uuid::now_v7().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        occurred_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new("internal:test"),
    }
}

/// Agrega el evento como la app y devuelve su id.
pub async fn emit(
    app: &PgPool,
    tenant: TenantId,
    kind: &str,
    payload: serde_json::Value,
) -> EventId {
    let event = event(tenant, kind, payload);
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &event).await.unwrap().id()
}

pub async fn stored(app: &PgPool, id: EventId) -> StoredEvent {
    let mut conn = app.acquire().await.unwrap();
    events::get(&mut conn, id).await.unwrap().unwrap()
}

/// Lo que haría `run_consumer`: el consumidor recupera todo lo que no consumió.
pub async fn consume_all(app: &PgPool) {
    let report = bus::catch_up(app, &ak_hooks::HooksConsumer, 100)
        .await
        .unwrap();
    assert!(report.failed.is_empty(), "{:?}", report.failed);
}

pub fn header<'a>(hit: &'a Hit, name: &str) -> &'a str {
    hit.headers
        .get(name)
        .unwrap_or_else(|| panic!("falta el header {name}"))
        .to_str()
        .unwrap()
}
