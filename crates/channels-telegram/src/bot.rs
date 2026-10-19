//! Cliente mínimo de la Bot API: `sendMessage` y `editMessageText`, nada más (ADR-0033 §3). Sin
//! `parse_mode` (texto plano: un dato no puede volverse formato ni enlace) y con la vista previa
//! de enlaces apagada. No hay `getUpdates`: lo que se le escribe al bot no se lee.
//!
//! El token va en la ruta de cada URL (`/bot<token>/<método>`), así que ninguna URL de Telegram
//! se registra: todo error de `reqwest` pasa por `without_url()` y los errores de la API llevan
//! solo `description`, que Telegram escribe sin el token.

use std::time::Duration;

use ak_telemetry::Secret;
use serde::Deserialize;
use serde_json::{Value, json};

/// Reintentos ante 429 dentro de una misma llamada, cada uno tras el `retry_after` que pide
/// Telegram.
pub const MAX_RATE_LIMIT_RETRIES: u32 = 5;
/// Un `retry_after` más largo no se espera dentro de la llamada: el error es transitorio y el
/// evento se reintenta en la vuelta siguiente del adaptador.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
/// Tope de `text` de la Bot API, en unidades UTF-16.
pub const MAX_TEXT: usize = 4096;

const MAX_DESCRIPTION: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum TelegramError {
    #[error("telegram inaccesible: {0}")]
    Transport(String),
    #[error("telegram pidió esperar {retry_after} s (429)")]
    RateLimited { retry_after: u64 },
    #[error("telegram: {status} {description}")]
    Api { status: u16, description: String },
    #[error("telegram: respuesta inesperada: {0}")]
    Decode(String),
}

impl TelegramError {
    /// Transitorio: el aviso se reintenta. Un 4xx (chat inexistente, bot bloqueado) es
    /// permanente para ese chat. Una respuesta 200 que no se entiende también: el mensaje pudo
    /// haber salido y reintentarlo lo duplicaría.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(_) | Self::RateLimited { .. } => true,
            Self::Api { status, .. } => *status >= 500,
            Self::Decode(_) => false,
        }
    }

    /// `editMessageText` con el mismo texto responde 400 "message is not modified": no es falla.
    pub fn is_not_modified(&self) -> bool {
        matches!(self, Self::Api { status: 400, description } if description.contains("message is not modified"))
    }
}

#[derive(Debug, Deserialize)]
struct Reply {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error_code: Option<u16>,
    #[serde(default)]
    description: String,
    #[serde(default)]
    parameters: Parameters,
}

#[derive(Debug, Default, Deserialize)]
struct Parameters {
    #[serde(default)]
    retry_after: Option<u64>,
}

#[derive(Clone)]
pub struct Bot {
    http: reqwest::Client,
    base: String,
    token: Secret<String>,
}

impl Bot {
    pub fn new(base: &str, token: Secret<String>) -> Result<Self, TelegramError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            // Una redirección mandaría la ruta con el token a otro destino.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| TelegramError::Transport(e.without_url().to_string()))?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            token,
        })
    }

    /// Manda texto plano a un chat y devuelve el `message_id`.
    pub async fn send_message(&self, chat: i64, text: &str) -> Result<i64, TelegramError> {
        let result = self
            .call(
                "sendMessage",
                &json!({
                    "chat_id": chat,
                    "text": text,
                    "link_preview_options": { "is_disabled": true },
                }),
            )
            .await?;
        result["message_id"]
            .as_i64()
            .ok_or_else(|| TelegramError::Decode("sin message_id".to_owned()))
    }

    pub async fn edit_message(
        &self,
        chat: i64,
        message: i64,
        text: &str,
    ) -> Result<(), TelegramError> {
        let edited = self
            .call(
                "editMessageText",
                &json!({
                    "chat_id": chat,
                    "message_id": message,
                    "text": text,
                    "link_preview_options": { "is_disabled": true },
                }),
            )
            .await;
        match edited {
            Ok(_) => Ok(()),
            Err(err) if err.is_not_modified() => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Una llamada, reintentada ante 429 tras el `retry_after` pedido (criterio de E7-S6).
    async fn call(&self, method: &str, body: &Value) -> Result<Value, TelegramError> {
        let mut retries = 0;
        loop {
            match self.call_once(method, body).await {
                Err(TelegramError::RateLimited { retry_after })
                    if retries < MAX_RATE_LIMIT_RETRIES
                        && Duration::from_secs(retry_after) <= MAX_RETRY_AFTER =>
                {
                    retries += 1;
                    tracing::warn!(method, retry_after, retries, "telegram pidió esperar (429)");
                    tokio::time::sleep(Duration::from_secs(retry_after)).await;
                }
                other => return other,
            }
        }
    }

    async fn call_once(&self, method: &str, body: &Value) -> Result<Value, TelegramError> {
        let url = format!("{}/bot{}/{method}", self.base, self.token.expose());
        let response = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|e| TelegramError::Transport(e.without_url().to_string()))?;
        let status = response.status().as_u16();
        let raw = response
            .bytes()
            .await
            .map_err(|e| TelegramError::Transport(e.without_url().to_string()))?;
        let reply: Option<Reply> = serde_json::from_slice(&raw).ok();
        match reply {
            Some(reply) if (200..300).contains(&status) && reply.ok => Ok(reply.result),
            Some(reply) if status == 429 || reply.error_code == Some(429) => {
                Err(TelegramError::RateLimited {
                    retry_after: reply.parameters.retry_after.unwrap_or(1),
                })
            }
            Some(reply) if !(200..300).contains(&status) || reply.error_code.is_some() => {
                Err(TelegramError::Api {
                    status: reply.error_code.unwrap_or(status),
                    description: reply.description.chars().take(MAX_DESCRIPTION).collect(),
                })
            }
            Some(_) => Err(TelegramError::Decode(
                "ok = false sin error_code".to_owned(),
            )),
            None if status == 429 => Err(TelegramError::RateLimited { retry_after: 1 }),
            None if !(200..300).contains(&status) => Err(TelegramError::Api {
                status,
                description: String::new(),
            }),
            None => Err(TelegramError::Decode("cuerpo que no es JSON".to_owned())),
        }
    }
}
