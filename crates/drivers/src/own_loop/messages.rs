//! Cliente de la Messages API de Anthropic con streaming (SSE), síncrono: corre en el hilo del
//! driver. Arma el mensaje completo a partir de los eventos y normaliza las fallas a las del
//! puerto. La clave va solo en el header `x-api-key`; nunca en un log ni en un error.

use std::io::{BufRead, BufReader, Read};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

/// Versión de la API que habla el cliente.
pub const ANTHROPIC_VERSION: &str = "2023-06-01";
/// Tope del cuerpo de una respuesta de error que se lee.
const MAX_ERROR_BODY: u64 = 64 * 1024;
/// Tope de lo que se acumula de un mensaje (texto + entradas de herramientas).
const MAX_MESSAGE_BYTES: usize = 8 << 20;
/// Margen para reconocer que un corte de lectura fue el tope de la llamada.
const TIMEOUT_SLACK: Duration = Duration::from_millis(250);
/// Tope de una línea del stream (un evento SSE).
const MAX_LINE_BYTES: u64 = MAX_MESSAGE_BYTES as u64;

/// Falla de una llamada, ya clasificada para el puerto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiFailure {
    /// 401/403: clave inválida o sin permiso.
    Auth { message: String },
    /// 429.
    RateLimited { message: String },
    /// Error de la API con el código del puerto (`overloaded`, `server_error`, `invalid_request`...).
    Api { code: String, message: String },
    /// Venció el tiempo de la corrida durante la llamada.
    Timeout,
}

pub struct MessagesClient {
    http: reqwest::blocking::Client,
    url: String,
}

impl MessagesClient {
    pub fn new(base_url: &str) -> Result<Self, String> {
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("cliente HTTP: {}", e.without_url()))?;
        Ok(Self {
            http,
            url: format!("{}/v1/messages", base_url.trim_end_matches('/')),
        })
    }

    /// Una llamada con `stream: true`. Devuelve el mensaje armado (`id`, `model`, `content`,
    /// `stop_reason`, `usage`) o la falla. `progress` guarda el mensaje (sin contenido) apenas
    /// llega `message_start` y su uso con cada `message_delta`: si la llamada se corta después,
    /// quien llama asienta ese uso igual (invariante 3).
    pub fn create(
        &self,
        body: &Value,
        api_key: &str,
        timeout: Duration,
        progress: &Mutex<Option<Value>>,
    ) -> Result<Value, ApiFailure> {
        let started = Instant::now();
        let response = self
            .http
            .post(&self.url)
            .timeout(timeout)
            .header("x-api-key", api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .body(body.to_string())
            .send()
            .map_err(transport)?;
        let status = response.status().as_u16();
        if status != 200 {
            let mut text = String::new();
            let _ = response.take(MAX_ERROR_BODY).read_to_string(&mut text);
            return Err(classify(status, &text));
        }
        let mut builder = MessageBuilder::default();
        let mut reader = BufReader::new(response);
        let mut raw = Vec::new();
        loop {
            raw.clear();
            // Una línea sin fin no reserva memoria sin tope: se lee con un límite.
            let n = (&mut reader)
                .take(MAX_LINE_BYTES + 1)
                .read_until(b'\n', &mut raw)
                .map_err(|e| {
                    // El tope de la llamada corta la lectura del cuerpo: es el tope de la
                    // corrida, no un 5xx (que se reintentaría). El texto del error no es fiable.
                    if started.elapsed() + TIMEOUT_SLACK >= timeout
                        || e.to_string().to_ascii_lowercase().contains("timed out")
                    {
                        ApiFailure::Timeout
                    } else {
                        ApiFailure::Api {
                            code: "server_error".into(),
                            message: "el stream se cortó".into(),
                        }
                    }
                })?;
            if n == 0 {
                break;
            }
            if raw.len() as u64 > MAX_LINE_BYTES {
                return Err(malformed("línea del stream demasiado grande"));
            }
            let line = String::from_utf8_lossy(&raw);
            let Some(data) = line.trim_end_matches(['\n', '\r']).strip_prefix("data:") else {
                continue;
            };
            let Ok(event) = serde_json::from_str::<Value>(data.trim()) else {
                continue;
            };
            let done = builder.apply(&event);
            if matches!(
                event["type"].as_str(),
                Some("message_start" | "message_delta")
            ) && let Some(message) = &builder.message
            {
                *progress.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(Value::Object(message.clone()));
            }
            if done? {
                return builder.finish();
            }
        }
        Err(ApiFailure::Api {
            code: "server_error".into(),
            message: "el stream terminó sin message_stop".into(),
        })
    }
}

fn transport(e: reqwest::Error) -> ApiFailure {
    if e.is_timeout() {
        return ApiFailure::Timeout;
    }
    ApiFailure::Api {
        code: "server_error".into(),
        message: format!("no se pudo llamar a la API: {}", e.without_url()),
    }
}

/// Código del puerto para un `error.type` de la API.
fn port_code(kind: &str) -> String {
    match kind {
        "overloaded_error" => "overloaded".into(),
        "api_error" => "server_error".into(),
        "invalid_request_error" => "invalid_request".into(),
        "not_found_error" => "not_found".into(),
        "request_too_large" => "request_too_large".into(),
        other => other.trim_end_matches("_error").to_owned(),
    }
}

fn classify(status: u16, body: &str) -> ApiFailure {
    let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let kind = parsed["error"]["type"].as_str().unwrap_or_default();
    let message: String = parsed["error"]["message"]
        .as_str()
        .unwrap_or("sin detalle")
        .chars()
        .take(500)
        .collect();
    match status {
        401 | 403 => ApiFailure::Auth { message },
        429 => ApiFailure::RateLimited { message },
        529 => ApiFailure::Api {
            code: "overloaded".into(),
            message,
        },
        500..=599 => ApiFailure::Api {
            code: if kind == "overloaded_error" {
                "overloaded".into()
            } else {
                "server_error".into()
            },
            message,
        },
        _ => ApiFailure::Api {
            code: if kind.is_empty() {
                format!("http_{status}")
            } else {
                port_code(kind)
            },
            message,
        },
    }
}

/// Arma el mensaje desde los eventos del stream (`message_start`, `content_block_*`,
/// `message_delta`, `message_stop`).
#[derive(Default)]
struct MessageBuilder {
    message: Option<Map<String, Value>>,
    content: Vec<Value>,
    /// JSON parcial de la entrada de cada bloque (`input_json_delta`).
    partial: Vec<String>,
    bytes: usize,
}

impl MessageBuilder {
    /// `Ok(true)` cuando llegó `message_stop`.
    fn apply(&mut self, event: &Value) -> Result<bool, ApiFailure> {
        match event["type"].as_str().unwrap_or_default() {
            "message_start" => {
                let Some(message) = event["message"].as_object() else {
                    return Err(malformed("message_start sin message"));
                };
                self.message = Some(message.clone());
            }
            "content_block_start" => {
                let index = self.index(event)?;
                while self.content.len() <= index {
                    self.content.push(Value::Null);
                    self.partial.push(String::new());
                }
                self.content[index] = event["content_block"].clone();
            }
            "content_block_delta" => {
                let index = self.index(event)?;
                let delta = &event["delta"];
                let piece = |field: &str| delta[field].as_str().unwrap_or_default().to_owned();
                let Some(block) = self.content.get_mut(index).and_then(Value::as_object_mut) else {
                    return Err(malformed("delta de un bloque que no empezó"));
                };
                let grown = match delta["type"].as_str().unwrap_or_default() {
                    "text_delta" => append(block, "text", &piece("text")),
                    "thinking_delta" => append(block, "thinking", &piece("thinking")),
                    "signature_delta" => {
                        block.insert("signature".into(), Value::String(piece("signature")));
                        0
                    }
                    "input_json_delta" => {
                        let p = piece("partial_json");
                        self.partial[index].push_str(&p);
                        p.len()
                    }
                    "citations_delta" => {
                        let list = block
                            .entry("citations")
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Some(list) = list.as_array_mut() {
                            list.push(delta["citation"].clone());
                        }
                        0
                    }
                    _ => 0,
                };
                self.bytes += grown;
                if self.bytes > MAX_MESSAGE_BYTES {
                    return Err(malformed("mensaje demasiado grande"));
                }
            }
            "content_block_stop" => {
                let index = self.index(event)?;
                let partial = std::mem::take(&mut self.partial[index]);
                if !partial.is_empty()
                    && let Some(block) = self.content.get_mut(index).and_then(Value::as_object_mut)
                {
                    let input = serde_json::from_str::<Value>(&partial)
                        .unwrap_or_else(|_| json!({ INVALID_INPUT: true }));
                    block.insert("input".into(), input);
                }
            }
            "message_delta" => {
                let Some(message) = self.message.as_mut() else {
                    return Err(malformed("message_delta antes de message_start"));
                };
                if let Some(delta) = event["delta"].as_object() {
                    for (k, v) in delta {
                        message.insert(k.clone(), v.clone());
                    }
                }
                if let Some(usage) = event["usage"].as_object() {
                    let entry = message
                        .entry("usage")
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(target) = entry.as_object_mut() {
                        for (k, v) in usage {
                            if !v.is_null() {
                                target.insert(k.clone(), v.clone());
                            }
                        }
                    }
                }
            }
            "message_stop" => return Ok(true),
            "error" => {
                let kind = event["error"]["type"].as_str().unwrap_or("api_error");
                let message = event["error"]["message"]
                    .as_str()
                    .unwrap_or("error en el stream")
                    .chars()
                    .take(500)
                    .collect();
                return Err(if kind == "rate_limit_error" {
                    ApiFailure::RateLimited { message }
                } else {
                    ApiFailure::Api {
                        code: port_code(kind),
                        message,
                    }
                });
            }
            _ => {}
        }
        Ok(false)
    }

    fn index(&self, event: &Value) -> Result<usize, ApiFailure> {
        let index = event["index"]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok())
            .ok_or_else(|| malformed("evento sin index"))?;
        // Un índice disparatado no reserva memoria sin tope.
        if index > 4096 {
            return Err(malformed("index fuera de rango"));
        }
        Ok(index)
    }

    fn finish(self) -> Result<Value, ApiFailure> {
        let mut message = self
            .message
            .ok_or_else(|| malformed("message_stop sin message_start"))?;
        let content: Vec<Value> = self.content.into_iter().filter(|b| !b.is_null()).collect();
        message.insert("content".into(), Value::Array(content));
        Ok(Value::Object(message))
    }
}

/// Marca en la entrada de un `tool_use` cuyo JSON llegó roto (p. ej. cortado por `max_tokens`).
pub const INVALID_INPUT: &str = "__ak_invalid_json";

fn append(block: &mut Map<String, Value>, field: &str, piece: &str) -> usize {
    let entry = block
        .entry(field)
        .or_insert_with(|| Value::String(String::new()));
    if let Value::String(s) = entry {
        s.push_str(piece);
    }
    piece.len()
}

fn malformed(what: &str) -> ApiFailure {
    ApiFailure::Api {
        code: "server_error".into(),
        message: format!("stream inválido: {what}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(events: &[Value]) -> Result<Value, ApiFailure> {
        let mut b = MessageBuilder::default();
        for e in events {
            if b.apply(e)? {
                return b.finish();
            }
        }
        Err(malformed("sin fin"))
    }

    #[test]
    fn assembles_text_and_tool_use_with_usage() {
        let msg = build(&[
            json!({"type":"message_start","message":{"id":"msg_1","model":"m","content":[],"usage":{"input_tokens":10,"cache_read_input_tokens":7,"output_tokens":1}}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ho"}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"la"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"Bash","input":{}}}),
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"comm"}}),
            json!({"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"and\":\"ls\"}"}}),
            json!({"type":"content_block_stop","index":1}),
            json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}),
            json!({"type":"message_stop"}),
        ])
        .unwrap();
        assert_eq!(msg["content"][0]["text"], "hola");
        assert_eq!(msg["content"][1]["input"]["command"], "ls");
        assert_eq!(msg["stop_reason"], "tool_use");
        assert_eq!(msg["usage"]["output_tokens"], 42);
        assert_eq!(msg["usage"]["cache_read_input_tokens"], 7);
    }

    #[test]
    fn broken_tool_input_is_marked_not_dropped() {
        let msg = build(&[
            json!({"type":"message_start","message":{"id":"m","model":"m","content":[]}}),
            json!({"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"Bash","input":{}}}),
            json!({"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"command\":\"l"}}),
            json!({"type":"content_block_stop","index":0}),
            json!({"type":"message_stop"}),
        ])
        .unwrap();
        assert_eq!(msg["content"][0]["input"][INVALID_INPUT], true);
    }

    #[test]
    fn errors_map_to_port_codes() {
        assert_eq!(
            classify(
                529,
                r#"{"error":{"type":"overloaded_error","message":"x"}}"#
            ),
            ApiFailure::Api {
                code: "overloaded".into(),
                message: "x".into()
            }
        );
        assert!(
            matches!(classify(503, "no json"), ApiFailure::Api { code, .. } if code == "server_error")
        );
        assert!(matches!(
            classify(429, "{}"),
            ApiFailure::RateLimited { .. }
        ));
        assert!(matches!(classify(401, "{}"), ApiFailure::Auth { .. }));
        assert!(matches!(
            classify(400, r#"{"error":{"type":"invalid_request_error","message":"m"}}"#),
            ApiFailure::Api { code, .. } if code == "invalid_request"
        ));
        let mid = build(&[
            json!({"type":"message_start","message":{"id":"m","model":"m","content":[]}}),
            json!({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}),
        ]);
        assert!(matches!(mid, Err(ApiFailure::Api { code, .. }) if code == "overloaded"));
    }
}
