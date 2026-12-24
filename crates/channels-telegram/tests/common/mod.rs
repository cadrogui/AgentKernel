//! Telegram falso local (axum): `sendMessage` y `editMessageText` en `/bot<token>/<método>`.
//! Nunca se habla con la Bot API real. Anota todo lo que recibe, también lo que el adaptador no
//! debería pedir nunca (`getUpdates` y cualquier otro método).

#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};

pub const TOKEN: &str = "424242:AAtokenFalsoDeTelegramSoloParaTests";
/// La parte secreta del token: nunca puede aparecer en un log.
pub const TOKEN_SECRET: &str = "AAtokenFalsoDeTelegramSoloParaTests";

/// Lo que responde el falso a un `sendMessage` de un chat.
#[derive(Debug, Clone)]
pub enum Fail {
    /// 429 con `retry_after`.
    RateLimit(u64),
    /// Error con ese status y esa descripción.
    Status(u16, &'static str),
}

#[derive(Default)]
pub struct Fake {
    pub addr: Mutex<Option<SocketAddr>>,
    /// `sendMessage` aceptados, con la hora.
    pub sends: Mutex<Vec<(Instant, Value)>>,
    pub edits: Mutex<Vec<Value>>,
    /// Respuestas fallidas de `sendMessage`, con la hora (429 incluidos).
    pub failures: Mutex<Vec<(Instant, Value)>>,
    /// Respuestas fallidas de `editMessageText`, con la hora (429 incluidos).
    pub edit_failures: Mutex<Vec<(Instant, Value)>>,
    /// Cualquier método que no sea `sendMessage` o `editMessageText`.
    pub others: Mutex<Vec<String>>,
    pub bad_token: AtomicUsize,
    /// Fallas programadas: se consume una por `sendMessage` del chat (o de cualquiera, con 0).
    pub plan: Mutex<VecDeque<(i64, Fail)>>,
    /// Fallas persistentes: todo `sendMessage` a un chat de esta lista responde con esa falla.
    pub persistent: Mutex<Vec<(i64, Fail)>>,
    /// Fallas programadas para `editMessageText` (chat o 0 para cualquiera).
    pub edit_plan: Mutex<VecDeque<(i64, Fail)>>,
    /// Fallas persistentes para `editMessageText` (chat o 0 para cualquiera).
    pub edit_persistent: Mutex<Vec<(i64, Fail)>>,
    /// Gancho opcional ejecutado en cada `sendMessage` (p. ej. para avanzar un reloj manual).
    pub on_send: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Gancho opcional ejecutado en cada `editMessageText` (p. ej. para avanzar un reloj manual).
    pub on_edit: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Cantidad total de pedidos `sendMessage` recibidos (aceptados + fallidos).
    pub send_requests: AtomicUsize,
    /// Cantidad total de pedidos `editMessageText` recibidos (aceptados + fallidos).
    pub edit_requests: AtomicUsize,
    next_id: AtomicI64,
}

async fn method(
    State(fake): State<Arc<Fake>>,
    Path((bot, method)): Path<(String, String)>,
    body: Option<Json<Value>>,
) -> (StatusCode, Json<Value>) {
    if bot != format!("bot{TOKEN}") {
        fake.bad_token.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error_code": 401, "description": "Unauthorized" })),
        );
    }
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    match method.as_str() {
        "sendMessage" => {
            fake.send_requests.fetch_add(1, Ordering::SeqCst);
            let hook = fake.on_send.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
            let chat = body["chat_id"].as_i64().unwrap_or_default();
            let fail = {
                let mut plan = fake.plan.lock().unwrap();
                let at = plan.iter().position(|(c, _)| *c == chat || *c == 0);
                at.and_then(|i| plan.remove(i)).map(|(_, f)| f)
            }
            .or_else(|| {
                fake.persistent
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(c, _)| *c == chat || *c == 0)
                    .map(|(_, f)| f.clone())
            });
            match fail {
                Some(Fail::RateLimit(retry_after)) => {
                    fake.failures.lock().unwrap().push((Instant::now(), body));
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "ok": false, "error_code": 429,
                            "description": format!("Too Many Requests: retry after {retry_after}"),
                            "parameters": { "retry_after": retry_after },
                        })),
                    )
                }
                Some(Fail::Status(status, description)) => {
                    fake.failures.lock().unwrap().push((Instant::now(), body));
                    (
                        StatusCode::from_u16(status).unwrap(),
                        Json(
                            json!({ "ok": false, "error_code": status, "description": description }),
                        ),
                    )
                }
                None => {
                    let id = fake.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                    fake.sends.lock().unwrap().push((Instant::now(), body));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "result": { "message_id": id, "chat": { "id": chat }, "date": 0 },
                        })),
                    )
                }
            }
        }
        "editMessageText" => {
            fake.edit_requests.fetch_add(1, Ordering::SeqCst);
            let hook = fake.on_edit.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
            let chat = body["chat_id"].as_i64().unwrap_or_default();
            let fail = {
                let mut plan = fake.edit_plan.lock().unwrap();
                let at = plan.iter().position(|(c, _)| *c == chat || *c == 0);
                at.and_then(|i| plan.remove(i)).map(|(_, f)| f)
            }
            .or_else(|| {
                fake.edit_persistent
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(c, _)| *c == chat || *c == 0)
                    .map(|(_, f)| f.clone())
            });
            match fail {
                Some(Fail::RateLimit(retry_after)) => {
                    fake.edit_failures
                        .lock()
                        .unwrap()
                        .push((Instant::now(), body));
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "ok": false, "error_code": 429,
                            "description": format!("Too Many Requests: retry after {retry_after}"),
                            "parameters": { "retry_after": retry_after },
                        })),
                    )
                }
                Some(Fail::Status(status, description)) => {
                    fake.edit_failures
                        .lock()
                        .unwrap()
                        .push((Instant::now(), body));
                    (
                        StatusCode::from_u16(status).unwrap(),
                        Json(
                            json!({ "ok": false, "error_code": status, "description": description }),
                        ),
                    )
                }
                None => {
                    fake.edits.lock().unwrap().push(body);
                    (StatusCode::OK, Json(json!({ "ok": true, "result": {} })))
                }
            }
        }
        other => {
            fake.others.lock().unwrap().push(other.to_owned());
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error_code": 404, "description": "Not Found" })),
            )
        }
    }
}

async fn unknown(State(fake): State<Arc<Fake>>, uri: axum::http::Uri) -> StatusCode {
    fake.others.lock().unwrap().push(uri.path().to_owned());
    StatusCode::NOT_FOUND
}

impl Fake {
    pub async fn start() -> Arc<Self> {
        let fake = Arc::new(Self::default());
        let app = Router::new()
            .route("/{bot}/{method}", any(method))
            .fallback(unknown)
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        *fake.addr.lock().unwrap() = Some(listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        fake
    }

    pub fn base(&self) -> String {
        format!("http://{}", self.addr.lock().unwrap().unwrap())
    }

    pub fn fail(&self, chat: i64, fail: Fail) {
        self.plan.lock().unwrap().push_back((chat, fail));
    }

    pub fn always_fail(&self, chat: i64, fail: Fail) {
        self.persistent.lock().unwrap().push((chat, fail));
    }

    pub fn fail_edit(&self, chat: i64, fail: Fail) {
        self.edit_plan.lock().unwrap().push_back((chat, fail));
    }

    pub fn always_fail_edit(&self, chat: i64, fail: Fail) {
        self.edit_persistent.lock().unwrap().push((chat, fail));
    }

    pub fn set_on_send(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_send.lock().unwrap() = Some(Arc::new(hook));
    }

    pub fn set_on_edit(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_edit.lock().unwrap() = Some(Arc::new(hook));
    }

    pub fn send_requests(&self) -> usize {
        self.send_requests.load(Ordering::SeqCst)
    }

    pub fn edit_requests(&self) -> usize {
        self.edit_requests.load(Ordering::SeqCst)
    }

    pub fn edits_to(&self, chat: i64) -> Vec<Value> {
        self.edits
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e["chat_id"] == chat)
            .cloned()
            .collect()
    }

    pub fn sends(&self) -> Vec<Value> {
        self.sends
            .lock()
            .unwrap()
            .iter()
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub fn sends_to(&self, chat: i64) -> Vec<Value> {
        self.sends()
            .into_iter()
            .filter(|s| s["chat_id"] == chat)
            .collect()
    }
}

/// El texto visible, sin los espacios de ancho cero con que `ak-notify` corta los dominios.
pub fn visible(body: &Value) -> String {
    body["text"]
        .as_str()
        .unwrap_or_default()
        .replace('\u{200B}', "")
}

pub async fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timeout esperando: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
