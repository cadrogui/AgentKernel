//! Messages API FALSA de Anthropic para los tests del loop propio (E11-S1): servidor axum en
//! 127.0.0.1 con su propio runtime en otro hilo (el cliente del arnés es bloqueante). Responde
//! con SSE como la API real (`message_start`, bloques con deltas, `message_delta`,
//! `message_stop`) y emula el cache de prefijo: `cache_read` > 0 solo si un pedido anterior
//! escribió un breakpoint cuyo prefijo (herramientas + system + mensajes, sin las marcas) es
//! prefijo byte a byte del pedido actual. Nunca habla con la API real.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Value, json};

/// Qué responde una llamada.
#[derive(Clone, Debug)]
pub enum Reply {
    /// Mensaje con estos bloques (`text` o `tool_use` con `input`) y `stop_reason`.
    Message {
        content: Vec<Value>,
        stop_reason: String,
    },
    /// Error HTTP con `error.type`.
    Status { status: u16, kind: String },
    /// Error dentro del stream, después de `message_start`.
    StreamError { kind: String },
    /// No responde en este tiempo.
    Hang(Duration),
    /// Manda `message_start` (con uso de entrada) y después se cuelga este tiempo (QA E11-S1).
    StartThenHang(Duration),
}

impl Reply {
    pub fn text(text: &str) -> Self {
        Self::Message {
            content: vec![json!({"type": "text", "text": text})],
            stop_reason: "end_turn".into(),
        }
    }

    pub fn tool(id: &str, name: &str, input: Value) -> Self {
        Self::Message {
            content: vec![json!({"type": "tool_use", "id": id, "name": name, "input": input})],
            stop_reason: "tool_use".into(),
        }
    }
}

type Script = Box<dyn Fn(usize, &Value) -> Reply + Send + Sync>;

#[derive(Default)]
pub struct Seen {
    /// Cuerpos de los pedidos, en orden.
    pub bodies: Vec<Value>,
    /// `x-api-key` de cada pedido.
    pub keys: Vec<String>,
    /// Usos que devolvió cada mensaje.
    pub usages: Vec<Value>,
    cache: Vec<String>,
}

struct Shared {
    key: String,
    script: Script,
    seen: Mutex<Seen>,
}

pub struct FakeAnthropic {
    pub url: String,
    shared: Arc<Shared>,
}

impl FakeAnthropic {
    /// `key`: la única clave que acepta (otra → 401).
    pub fn start(
        key: &str,
        script: impl Fn(usize, &Value) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let shared = Arc::new(Shared {
            key: key.to_owned(),
            script: Box::new(script),
            seen: Mutex::new(Seen::default()),
        });
        let state = Arc::clone(&shared);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                let app = Router::new()
                    .route("/v1/messages", post(messages))
                    .with_state(state);
                axum::serve(listener, app).await.unwrap();
            });
        });
        let addr = rx.recv().unwrap();
        Self {
            url: format!("http://{addr}"),
            shared,
        }
    }

    pub fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.shared.seen.lock().unwrap()
    }
}

fn strip_markers(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| k.as_str() != "cache_control")
                .map(|(k, v)| (k.clone(), strip_markers(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(strip_markers).collect()),
        other => other.clone(),
    }
}

fn has_marker(v: &Value) -> bool {
    v.get("cache_control").is_some()
        || v["content"]
            .as_array()
            .is_some_and(|c| c.iter().any(|b| b.get("cache_control").is_some()))
}

fn ttl_1h(v: &Value) -> bool {
    v["cache_control"]["ttl"] == "1h"
        || v["content"]
            .as_array()
            .is_some_and(|c| c.iter().any(|b| b["cache_control"]["ttl"] == "1h"))
}

/// Uso con cache de prefijo emulado (1 token = 4 bytes del texto canónico).
fn usage_for(body: &Value, seen: &mut Seen) -> Value {
    let mut text = strip_markers(&body["tools"]).to_string();
    text.push('\n');
    let mut breakpoints: Vec<(usize, bool)> = Vec::new();
    for block in body["system"].as_array().cloned().unwrap_or_default() {
        text.push_str(&strip_markers(&block).to_string());
        if has_marker(&block) {
            breakpoints.push((text.len(), ttl_1h(&block)));
        }
    }
    text.push('\n');
    for msg in body["messages"].as_array().cloned().unwrap_or_default() {
        text.push_str(&strip_markers(&msg).to_string());
        text.push('\n');
        if has_marker(&msg) {
            breakpoints.push((text.len(), ttl_1h(&msg)));
        }
    }
    let read = seen
        .cache
        .iter()
        .filter(|p| text.starts_with(p.as_str()))
        .map(String::len)
        .max()
        .unwrap_or(0);
    let last_bp = breakpoints.last().map_or(0, |b| b.0);
    let written = last_bp.saturating_sub(read);
    let one_hour = breakpoints.last().is_some_and(|b| b.1);
    for (end, _) in &breakpoints {
        let prefix = text[..*end].to_owned();
        if !seen.cache.contains(&prefix) {
            seen.cache.push(prefix);
        }
    }
    let tok = |bytes: usize| bytes.div_ceil(4) as u64;
    let covered = read.max(last_bp);
    let creation = tok(written);
    json!({
        "input_tokens": tok(text.len() - covered),
        "cache_creation_input_tokens": creation,
        "cache_read_input_tokens": tok(read),
        "cache_creation": {
            "ephemeral_5m_input_tokens": if one_hour { 0 } else { creation },
            "ephemeral_1h_input_tokens": if one_hour { creation } else { 0 },
        },
        "output_tokens": 1,
    })
}

fn sse(event: &str, data: &Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

async fn messages(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: String) -> Response {
    let key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let Ok(body) = serde_json::from_str::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, "json").into_response();
    };
    let (n, reply) = {
        let mut seen = shared.seen.lock().unwrap();
        seen.bodies.push(body.clone());
        seen.keys.push(key.clone());
        let n = seen.bodies.len() - 1;
        (n, (shared.script)(n, &body))
    };
    if key != shared.key || headers.get("anthropic-version").is_none() {
        let err = json!({"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}});
        return (StatusCode::UNAUTHORIZED, err.to_string()).into_response();
    }
    let (content, stop_reason) = match reply {
        Reply::Hang(d) => {
            tokio::time::sleep(d).await;
            return (StatusCode::GATEWAY_TIMEOUT, "").into_response();
        }
        Reply::Status { status, kind } => {
            let err = json!({"type": "error", "error": {"type": kind, "message": "falso"}});
            return (StatusCode::from_u16(status).unwrap(), err.to_string()).into_response();
        }
        Reply::StartThenHang(d) => {
            let start = sse(
                "message_start",
                &json!({"type": "message_start", "message": {"id": format!("msg_{n}"), "model": body["model"], "content": [], "usage": {"input_tokens": 7, "cache_creation_input_tokens": 3, "output_tokens": 0}}}),
            );
            let stream = futures_util::stream::unfold(0u8, move |step| {
                let start = start.clone();
                async move {
                    if step == 0 {
                        return Some((Ok::<_, std::io::Error>(start), 1));
                    }
                    tokio::time::sleep(d).await;
                    None
                }
            });
            return (
                [("content-type", "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
                .into_response();
        }
        Reply::StreamError { kind } => {
            let mut out = sse(
                "message_start",
                &json!({"type": "message_start", "message": {"id": format!("msg_{n}"), "model": body["model"], "content": [], "usage": {"input_tokens": 1, "output_tokens": 0}}}),
            );
            out.push_str(&sse(
                "error",
                &json!({"type": "error", "error": {"type": kind, "message": "Overloaded"}}),
            ));
            return ([("content-type", "text/event-stream")], out).into_response();
        }
        Reply::Message {
            content,
            stop_reason,
        } => (content, stop_reason),
    };
    let mut usage = {
        let mut seen = shared.seen.lock().unwrap();
        usage_for(&body, &mut seen)
    };
    let output: u64 = 5 + content.len() as u64;
    let mut out = sse(
        "message_start",
        &json!({"type": "message_start", "message": {"id": format!("msg_{n}"), "type": "message", "role": "assistant", "model": body["model"], "content": [], "stop_reason": null, "usage": usage}}),
    );
    out.push_str(&sse("ping", &json!({"type": "ping"})));
    for (i, block) in content.iter().enumerate() {
        match block["type"].as_str().unwrap_or_default() {
            "tool_use" => {
                out.push_str(&sse("content_block_start", &json!({"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}})));
                let raw = block["input"].to_string();
                let (a, b) = raw.split_at(raw.len() / 2);
                for part in [a, b] {
                    out.push_str(&sse("content_block_delta", &json!({"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": part}})));
                }
            }
            _ => {
                out.push_str(&sse("content_block_start", &json!({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}})));
                let text = block["text"].as_str().unwrap_or_default();
                let mid = (0..=text.len() / 2)
                    .rev()
                    .find(|m| text.is_char_boundary(*m))
                    .unwrap_or(0);
                for part in [&text[..mid], &text[mid..]] {
                    out.push_str(&sse("content_block_delta", &json!({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": part}})));
                }
            }
        }
        out.push_str(&sse(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": i}),
        ));
    }
    usage["output_tokens"] = json!(output);
    out.push_str(&sse("message_delta", &json!({"type": "message_delta", "delta": {"stop_reason": stop_reason, "stop_sequence": null}, "usage": {"output_tokens": output}})));
    out.push_str(&sse("message_stop", &json!({"type": "message_stop"})));
    shared.seen.lock().unwrap().usages.push(usage);
    ([("content-type", "text/event-stream")], out).into_response()
}
