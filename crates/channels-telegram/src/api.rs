//! Cliente de la API de AgentKernel (E9-S1), solo lectura. El adaptador no toca la base y no
//! escribe nada: su key tiene solo `read` y este cliente no tiene ningún método que no sea GET
//! (ADR-0033 §3).

use std::time::Duration;

use ak_telemetry::Secret;
use serde::Deserialize;

pub use ak_notify::Event;

/// Tamaño de página al leer eventos (el máximo de la API).
pub const PAGE: u32 = 200;
/// Tope de tiempo por pedido HTTP a la API de AgentKernel (entra en la cota de 60 s por vuelta).
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("api de agentkernel inaccesible: {0}")]
    Transport(String),
    #[error("api de agentkernel: {status} {body}")]
    Status { status: u16, body: String },
    #[error("api de agentkernel: respuesta inesperada: {0}")]
    Decode(String),
}

#[derive(Debug, Deserialize)]
struct EventPage {
    items: Vec<Event>,
    next_cursor: Option<String>,
}

/// La key del adaptador según la API (`GET /v1/whoami`).
#[derive(Debug, Clone, Deserialize)]
pub struct WhoAmI {
    pub key_prefix: String,
    pub scopes: Vec<String>,
}

#[derive(Clone)]
pub struct AkApi {
    http: reqwest::Client,
    base: String,
    key: Secret<String>,
}

impl AkApi {
    pub fn new(base: &str, key: Secret<String>) -> Result<Self, ApiError> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            key,
        })
    }

    /// GET con la key del adaptador; un estado que no es 2xx es error.
    async fn get<T: serde::de::DeserializeOwned>(&self, url: String) -> Result<T, ApiError> {
        let response = self
            .http
            .get(url)
            .bearer_auth(self.key.expose())
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        if !response.status().is_success() {
            let status = response.status().as_u16();
            let body = response.text().await.unwrap_or_default();
            return Err(ApiError::Status {
                status,
                body: body.chars().take(300).collect(),
            });
        }
        response
            .json()
            .await
            .map_err(|e| ApiError::Decode(e.without_url().to_string()))
    }

    /// Una página de eventos con `seq` mayor que `after`, en orden de `seq` (el cursor de
    /// `/v1/events` es el `seq` del último evento, ADR-0021).
    pub async fn events_after(&self, after: Option<i64>) -> Result<(Vec<Event>, bool), ApiError> {
        let mut url = format!("{}/v1/events?limit={PAGE}", self.base);
        if let Some(after) = after {
            url.push_str(&format!("&cursor={after}"));
        }
        let page: EventPage = self.get(url).await?;
        Ok((page.items, page.next_cursor.is_some()))
    }

    /// Prefijo y scopes de la key con la que corre el adaptador.
    pub async fn whoami(&self) -> Result<WhoAmI, ApiError> {
        self.get(format!("{}/v1/whoami", self.base)).await
    }

    /// El `seq` del último evento existente (0 si el log está vacío).
    pub async fn tail_seq(&self) -> Result<i64, ApiError> {
        let mut after = None;
        loop {
            let (items, more) = self.events_after(after).await?;
            if let Some(last) = items.last() {
                after = Some(last.seq);
            }
            if !more {
                return Ok(after.unwrap_or(0));
            }
        }
    }
}
