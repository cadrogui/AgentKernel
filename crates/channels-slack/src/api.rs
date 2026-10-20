//! Cliente de la API de AgentKernel (E9-S1). El adaptador no toca la base: lee eventos y el
//! mapeo hilo↔issue por HTTP con su API key (`read` + `operate`).

use std::time::Duration;

use ak_telemetry::Secret;
use serde::Deserialize;
use serde_json::json;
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

pub use ak_notify::Event;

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

    /// Prefijo y scopes de la key con la que corre el adaptador.
    pub async fn whoami(&self) -> Result<WhoAmI, ApiError> {
        let response = self
            .send(self.http.get(format!("{}/v1/whoami", self.base)))
            .await?;
        if !response.status().is_success() {
            return Err(Self::fail(response).await);
        }
        Self::decode(response).await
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

/// Lo que el adaptador lee de una aprobación (`GET /v1/approvals/{id}`). El hash sale SIEMPRE de
/// acá, nunca del botón ni del texto del mensaje (ADR-0027).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApprovalView {
    pub id: Uuid,
    pub state: String,
    pub artifact_hash: String,
    #[serde(default)]
    pub confirm_text: Option<String>,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub tool: String,
}

/// Qué pidió el humano en Slack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlackDecision {
    Approve,
    Reject,
    ChangesRequested,
}

impl AkApi {
    /// La aprobación, si existe en el tenant de la key.
    pub async fn approval(&self, id: Uuid) -> Result<Option<ApprovalView>, ApiError> {
        let response = self
            .send(self.http.get(format!("{}/v1/approvals/{id}", self.base)))
            .await?;
        match response.status().as_u16() {
            200 => Self::decode(response).await.map(Some),
            404 => Ok(None),
            _ => Err(Self::fail(response).await),
        }
    }

    /// Decide con `key` (la del aprobador; con la del adaptador, la base lo rechaza y audita).
    /// `via` lleva la identidad de Slack solo como auditoría.
    pub async fn decide(
        &self,
        key: &Secret<String>,
        id: Uuid,
        decision: SlackDecision,
        artifact_hash: &str,
        confirmation: Option<&str>,
        via: (&str, &str),
    ) -> Result<ApprovalView, ApiError> {
        let action = match decision {
            SlackDecision::Approve => "approve",
            SlackDecision::Reject | SlackDecision::ChangesRequested => "reject",
        };
        let body = json!({
            "artifact_hash": artifact_hash,
            "confirmation": confirmation,
            "changes_requested": decision == SlackDecision::ChangesRequested,
            "via": { "channel": "slack", "team_id": via.0, "user_id": via.1 },
        });
        let response = self
            .http
            .post(format!("{}/v1/approvals/{id}/{action}", self.base))
            .bearer_auth(key.expose())
            .json(&body)
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        if response.status().is_success() {
            Self::decode(response).await
        } else {
            Err(Self::fail(response).await)
        }
    }

    /// La key del adaptador (sin `approve`), para el intento de quien no puede decidir: la base
    /// lo rechaza y lo deja en el log (`approval.decision_denied`).
    pub fn own_key(&self) -> &Secret<String> {
        &self.key
    }
}

/// Persona y mensaje de Slack que originó una acción: solo auditoría (`via` de la API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via<'a> {
    pub team: &'a str,
    pub user: &'a str,
    pub conversation: Option<&'a str>,
    pub message: Option<&'a str>,
}

impl Via<'_> {
    fn json(&self) -> serde_json::Value {
        let mut via = json!({ "channel": "slack", "team_id": self.team, "user_id": self.user });
        if let (Some(c), Some(m)) = (self.conversation, self.message) {
            via["conversation"] = json!(c);
            via["message"] = json!(m);
        }
        via
    }
}

/// Lo que se controla con `/ak pause|resume|breaker reset`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Role(String),
    Issue(Uuid),
}

impl AkApi {
    /// `GET /v1/stats` (día en curso), tal cual: el adaptador solo muestra campos fijos.
    pub async fn stats(&self) -> Result<serde_json::Value, ApiError> {
        let response = self
            .send(self.http.get(format!("{}/v1/stats?period=day", self.base)))
            .await?;
        if !response.status().is_success() {
            return Err(Self::fail(response).await);
        }
        Self::decode(response).await
    }

    /// `GET /v1/budgets`: presupuestos con consumo y remanente.
    pub async fn budgets(&self) -> Result<serde_json::Value, ApiError> {
        let response = self
            .send(self.http.get(format!("{}/v1/budgets", self.base)))
            .await?;
        if !response.status().is_success() {
            return Err(Self::fail(response).await);
        }
        Self::decode(response).await
    }

    /// El issue asociado a un hilo de Slack, si hay (`GET /v1/threads/slack`).
    pub async fn issue_for_thread(
        &self,
        conversation: &str,
        thread: &str,
    ) -> Result<Option<Uuid>, ApiError> {
        let request = self
            .http
            .get(format!("{}/v1/threads/slack", self.base))
            .query(&[("conversation", conversation), ("thread", thread)]);
        let response = self.send(request).await?;
        match response.status().as_u16() {
            200 => {
                let value: serde_json::Value = Self::decode(response).await?;
                value["issue_id"]
                    .as_str()
                    .and_then(|id| id.parse().ok())
                    .map(Some)
                    .ok_or_else(|| ApiError::Decode("hilo sin issue_id".to_owned()))
            }
            // 400: un id que la API no acepta como hilo; para el adaptador, no es un hilo nuestro.
            400 | 404 => Ok(None),
            _ => Err(Self::fail(response).await),
        }
    }

    /// Comentario humano en un issue (`POST /v1/issues/{id}/comments`), con la key del adaptador.
    /// Devuelve si lo creó (false: el mismo mensaje ya estaba).
    pub async fn comment(
        &self,
        issue: Uuid,
        text: &str,
        mention: bool,
        via: &Via<'_>,
    ) -> Result<bool, ApiError> {
        let response = self
            .send(
                self.http
                    .post(format!("{}/v1/issues/{issue}/comments", self.base))
                    .json(&json!({ "text": text, "mention": mention, "via": via.json() })),
            )
            .await?;
        match response.status().as_u16() {
            201 => Ok(true),
            200 => Ok(false),
            _ => Err(Self::fail(response).await),
        }
    }

    /// Pausa, reanuda o resetea el breaker con `key` (la personal de quien escribió el comando).
    /// `action` es `pause`, `resume` o `breaker/reset`. Devuelve el cuerpo de la respuesta.
    pub async fn control(
        &self,
        key: &Secret<String>,
        target: &Target,
        action: &str,
        via: &Via<'_>,
    ) -> Result<serde_json::Value, ApiError> {
        let path = match target {
            Target::Role(role) => format!("roles/{role}"),
            Target::Issue(id) => format!("issues/{id}"),
        };
        let response = self
            .http
            .post(format!("{}/v1/{path}/{action}", self.base))
            .bearer_auth(key.expose())
            .json(&json!({ "via": via.json() }))
            .send()
            .await
            .map_err(|e| ApiError::Transport(e.without_url().to_string()))?;
        if response.status().is_success() {
            Self::decode(response).await
        } else {
            Err(Self::fail(response).await)
        }
    }
}
