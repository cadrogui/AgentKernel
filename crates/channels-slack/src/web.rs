//! Cliente mínimo de la Web API de Slack: abrir Socket Mode y publicar mensajes. Anti-corruption
//! layer: el resto del crate no ve JSON de Slack más allá de este módulo y de `socket`.

use std::time::Duration;

use ak_telemetry::Secret;
use serde_json::{Value, json};

use ak_notify::Message;

use crate::notify::{blocks, headline};

#[derive(Debug, thiserror::Error)]
pub enum SlackError {
    /// Red, timeout o 5xx: vale la pena reintentar.
    #[error("slack inaccesible: {0}")]
    Transient(String),
    #[error("slack limitó la tasa; reintentar en {0:?}")]
    RateLimited(Duration),
    /// `ok: false` con un código de Slack (p. ej. `channel_not_found`): reintentar no sirve.
    #[error("slack respondió {0}")]
    Api(String),
}

impl SlackError {
    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient(_) | Self::RateLimited(_))
    }
}

/// Mensaje publicado: canal y `ts` (el `ts` de un mensaje raíz es el id de su hilo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    pub channel: String,
    pub ts: String,
}

#[derive(Clone)]
pub struct SlackWeb {
    http: reqwest::Client,
    base: String,
    app_token: Secret<String>,
    bot_token: Secret<String>,
}

impl SlackWeb {
    pub fn new(
        base: &str,
        app_token: Secret<String>,
        bot_token: Secret<String>,
    ) -> Result<Self, SlackError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| SlackError::Transient(e.to_string()))?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            app_token,
            bot_token,
        })
    }

    async fn call(
        &self,
        method: &str,
        token: &Secret<String>,
        body: &Value,
    ) -> Result<Value, SlackError> {
        let response = self
            .http
            .post(format!("{}/{method}", self.base))
            .bearer_auth(token.expose())
            .json(body)
            .send()
            .await
            // `without_url`: el error no necesita la URL y así no hay nada que filtrar.
            .map_err(|e| SlackError::Transient(e.without_url().to_string()))?;
        let status = response.status();
        if status.as_u16() == 429 {
            let secs = response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1);
            return Err(SlackError::RateLimited(Duration::from_secs(secs.min(60))));
        }
        if status.is_server_error() {
            return Err(SlackError::Transient(format!("{method}: http {status}")));
        }
        let value: Value = response
            .json()
            .await
            .map_err(|e| SlackError::Transient(e.without_url().to_string()))?;
        if value["ok"].as_bool() == Some(true) {
            Ok(value)
        } else {
            Err(SlackError::Api(format!(
                "{method}: {}",
                value["error"].as_str().unwrap_or("respuesta sin ok")
            )))
        }
    }

    /// `apps.connections.open`: devuelve la URL `wss://` de una conexión de Socket Mode.
    pub async fn open_connection(&self) -> Result<String, SlackError> {
        let value = self
            .call("apps.connections.open", &self.app_token, &json!({}))
            .await?;
        value["url"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| SlackError::Api("apps.connections.open: sin url".to_owned()))
    }

    /// `chat.postMessage`. Con `thread_ts` responde en el hilo; con `broadcast` además lo
    /// muestra en el canal (`reply_broadcast`). Sin parseo de menciones ni enlaces: `parse` en
    /// `none`, `link_names` y los unfurls apagados; los datos van en un bloque `plain_text`. Si
    /// Slack responde `invalid_blocks*`, reintenta una vez solo con el titular.
    pub async fn post_message(
        &self,
        channel: &str,
        thread_ts: Option<&str>,
        message: &Message,
        broadcast: bool,
    ) -> Result<Posted, SlackError> {
        let mut body = json!({
            "channel": channel,
            "text": headline(message),
            "blocks": blocks(message),
            "parse": "none",
            "link_names": false,
            "unfurl_links": false,
            "unfurl_media": false,
        });
        if let Some(ts) = thread_ts {
            body["thread_ts"] = json!(ts);
            if broadcast {
                body["reply_broadcast"] = json!(true);
            }
        }
        let value = match self.call("chat.postMessage", &self.bot_token, &body).await {
            // Un cuerpo que Slack rechaza (datos de un tercero que rompen los bloques) no puede
            // silenciar el aviso: se reintenta solo con el titular, que es texto nuestro.
            Err(SlackError::Api(code)) if code.starts_with("chat.postMessage: invalid_blocks") => {
                tracing::warn!(%code, "slack rechazó los bloques; se manda solo el titular");
                if let Some(fields) = body.as_object_mut() {
                    fields.remove("blocks");
                }
                self.call("chat.postMessage", &self.bot_token, &body)
                    .await?
            }
            other => other?,
        };
        match (value["channel"].as_str(), value["ts"].as_str()) {
            (Some(channel), Some(ts)) => Ok(Posted {
                channel: channel.to_owned(),
                ts: ts.to_owned(),
            }),
            _ => Err(SlackError::Api(
                "chat.postMessage: respuesta sin channel o ts".to_owned(),
            )),
        }
    }

    /// `chat.postMessage` con bloques propios (la tarjeta de aprobación, E7-S2). Mismas
    /// protecciones que [`Self::post_message`]: sin parseo, menciones ni unfurls.
    pub async fn post_blocks(
        &self,
        channel: &str,
        thread_ts: Option<&str>,
        text: &str,
        blocks: &Value,
        broadcast: bool,
    ) -> Result<Posted, SlackError> {
        let mut body = json!({
            "channel": channel,
            "text": text,
            "blocks": blocks,
            "parse": "none",
            "link_names": false,
            "unfurl_links": false,
            "unfurl_media": false,
        });
        if let Some(ts) = thread_ts {
            body["thread_ts"] = json!(ts);
            if broadcast {
                body["reply_broadcast"] = json!(true);
            }
        }
        let value = match self.call("chat.postMessage", &self.bot_token, &body).await {
            // Como en `post_message`: datos de un tercero que rompen los bloques no silencian la
            // tarjeta. Se reintenta sin los bloques de datos (quedan titular y botones, nuestros).
            Err(SlackError::Api(code)) if code.starts_with("chat.postMessage: invalid_blocks") => {
                tracing::warn!(%code, "slack rechazó los bloques de la tarjeta; sin los datos");
                body["blocks"] = Value::Array(
                    blocks
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|b| b["type"] == "actions" || b["text"]["type"] == "mrkdwn")
                        .cloned()
                        .collect(),
                );
                self.call("chat.postMessage", &self.bot_token, &body)
                    .await?
            }
            other => other?,
        };
        match (value["channel"].as_str(), value["ts"].as_str()) {
            (Some(channel), Some(ts)) => Ok(Posted {
                channel: channel.to_owned(),
                ts: ts.to_owned(),
            }),
            _ => Err(SlackError::Api(
                "chat.postMessage: respuesta sin channel o ts".to_owned(),
            )),
        }
    }

    /// `chat.update` con bloques propios (la tarjeta pasa a su estado final).
    pub async fn update_blocks(
        &self,
        channel: &str,
        ts: &str,
        text: &str,
        blocks: &Value,
    ) -> Result<(), SlackError> {
        let body = json!({
            "channel": channel,
            "ts": ts,
            "text": text,
            "blocks": blocks,
            "parse": "none",
            "link_names": false,
        });
        self.call("chat.update", &self.bot_token, &body)
            .await
            .map(|_| ())
    }

    /// `views.open`: el modal de confirmación tipeada (destrucción de datos, E7-S2).
    pub async fn open_view(&self, trigger_id: &str, view: &Value) -> Result<(), SlackError> {
        self.call(
            "views.open",
            &self.bot_token,
            &json!({ "trigger_id": trigger_id, "view": view }),
        )
        .await
        .map(|_| ())
    }

    /// `chat.postEphemeral`: un mensaje que solo ve ese usuario.
    /// Reemplaza un mensaje ya publicado (checkpoints sobre el mensaje de estado, ADR-0033).
    pub async fn update_message(
        &self,
        channel: &str,
        ts: &str,
        message: &Message,
    ) -> Result<(), SlackError> {
        let body = json!({
            "channel": channel,
            "ts": ts,
            "text": headline(message),
            "blocks": blocks(message),
            "parse": "none",
            "link_names": false,
        });
        self.call("chat.update", &self.bot_token, &body)
            .await
            .map(|_| ())
    }

    pub async fn post_ephemeral(
        &self,
        channel: &str,
        user: &str,
        text: &str,
    ) -> Result<(), SlackError> {
        self.call(
            "chat.postEphemeral",
            &self.bot_token,
            &json!({ "channel": channel, "user": user, "text": text }),
        )
        .await
        .map(|_| ())
    }

    /// `chat.postEphemeral` con bloques propios (respuestas de `/ak`, E7-S4): titular nuestro
    /// en mrkdwn y datos en `plain_text`, sin parseo ni menciones.
    pub async fn post_ephemeral_blocks(
        &self,
        channel: &str,
        user: &str,
        text: &str,
        blocks: &Value,
    ) -> Result<(), SlackError> {
        self.call(
            "chat.postEphemeral",
            &self.bot_token,
            &json!({
                "channel": channel,
                "user": user,
                "text": text,
                "blocks": blocks,
                "parse": "none",
                "link_names": false,
            }),
        )
        .await
        .map(|_| ())
    }
}
