//! Cliente de la API de AgentKernel (E9-S1). El adaptador no toca la base: lee eventos y el
//! mapeo hilo↔issue por HTTP con su API key (`read` + `operate`).

use std::time::Duration;

use ak_telemetry::Secret;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

/// Tamaño de página al leer eventos (el máximo de la API).
pub const PAGE: u32 = 200;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("api de agentkernel inaccesible: {0}")]
    Transport(String),
    #[error("api de agentkernel: {status} {body}")]
    Status { status: u16, body: String },
    #[error("api de agentkernel: respuesta inesperada: {0}")]
    Decode(String),
}

/// Subconjunto del `Event` de la API que necesita el adaptador.
#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub seq: i64,
    pub kind: String,
    /// `internal`, `github`, `hook`... Vacío si la API no lo manda.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub payload: Value,
}

impl Event {
    /// El issue al que se refiere el evento (`payload.issue_id`), si lo hay.
    pub fn issue_id(&self) -> Option<Uuid> {
        self.payload["issue_id"].as_str()?.parse().ok()
    }
}

#[derive(Debug, Deserialize)]
struct EventPage {
    items: Vec<Event>,
    next_cursor: Option<String>,
}

/// Hilo de un issue en Slack: canal y `ts` del mensaje raíz.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Thread {
    pub conversation: String,
    pub thread: String,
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
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_owned(),
            key,
        })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response, ApiError> {
        request
            .bearer_auth(self.key.expose())
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))
    }

    async fn fail(response: reqwest::Response) -> ApiError {
        let status = response.status().as_u16();
        let body = response.text().await.unwrap_or_default();
        ApiError::Status {
            status,
            body: body.chars().take(300).collect(),
        }
    }

    async fn decode<T: serde::de::DeserializeOwned>(
        response: reqwest::Response,
    ) -> Result<T, ApiError> {
        response
            .json()
            .await
            .map_err(|e| ApiError::Decode(e.without_url().to_string()))
    }

    /// Una página de eventos con `seq` mayor que `after`, en orden de `seq`. El cursor de
    /// `/v1/events` es el `seq` del último evento (ADR-0021), así que el adaptador puede
    /// guardar el `seq` del último evento que procesó y retomar desde ahí.
    pub async fn events_after(&self, after: Option<i64>) -> Result<(Vec<Event>, bool), ApiError> {
        let mut url = format!("{}/v1/events?limit={PAGE}", self.base);
        if let Some(after) = after {
            url.push_str(&format!("&cursor={after}"));
        }
        let response = self.send(self.http.get(url)).await?;
        if !response.status().is_success() {
            return Err(Self::fail(response).await);
        }
        let page: EventPage = Self::decode(response).await?;
        Ok((page.items, page.next_cursor.is_some()))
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

    pub async fn thread(&self, issue: Uuid) -> Result<Option<Thread>, ApiError> {
        let response = self
            .send(
                self.http
                    .get(format!("{}/v1/issues/{issue}/threads/slack", self.base)),
            )
            .await?;
        match response.status().as_u16() {
            200 => Self::decode(response).await.map(Some),
            404 => Ok(None),
            _ => Err(Self::fail(response).await),
        }
    }

    /// Asocia el hilo al issue. Si otro proceso ya le había asociado uno, devuelve ese: el
    /// mapeo es inmutable y gana el primero.
    pub async fn bind_thread(
        &self,
        issue: Uuid,
        conversation: &str,
        thread: &str,
    ) -> Result<Thread, ApiError> {
        let response = self
            .send(
                self.http
                    .put(format!("{}/v1/issues/{issue}/threads/slack", self.base))
                    .json(&json!({ "conversation": conversation, "thread": thread })),
            )
            .await?;
        match response.status().as_u16() {
            200 | 201 => Self::decode(response).await,
            409 => self.thread(issue).await?.ok_or(ApiError::Status {
                status: 409,
                body: "conflicto sin hilo existente".to_owned(),
            }),
            _ => Err(Self::fail(response).await),
        }
    }
}
