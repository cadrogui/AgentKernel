//! Memoria de los agentes (E10-S5, ADR-0037, ADR-0068): `GET /v1/memory` (`read`) y
//! `POST /v1/memory/purge` (`operate`). Purgar es una acción humana que la base prueba con el
//! SECRETO de la key del request y registra a nombre de su `owner` (ADR-0024), con el evento
//! `memory.purged`; la fila conserva `purged_at` y desaparece de las instantáneas.

use ak_domain::memory::{MemoryKind, MemoryProvenance};
use ak_store::memory::{self, ListFilter, MemoryEntry as Entry};
use ak_store::reports::Keyset;
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanOperate, CanRead};
use crate::dto::PageParams;
use crate::error::{ApiError, ErrorBody};
use crate::pagination;

const MAX_FIELD: usize = 200;
const MAX_QUERY: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MemoryKind)]
pub enum MemoryKindDto {
    Progress,
    Concern,
    Blocker,
    Verdict,
    Handoff,
    Qa,
    Decision,
    Bugfix,
    Note,
}

impl From<MemoryKind> for MemoryKindDto {
    fn from(kind: MemoryKind) -> Self {
        match kind {
            MemoryKind::Progress => Self::Progress,
            MemoryKind::Concern => Self::Concern,
            MemoryKind::Blocker => Self::Blocker,
            MemoryKind::Verdict => Self::Verdict,
            MemoryKind::Handoff => Self::Handoff,
            MemoryKind::Qa => Self::Qa,
            MemoryKind::Decision => Self::Decision,
            MemoryKind::Bugfix => Self::Bugfix,
            MemoryKind::Note => Self::Note,
        }
    }
}

impl From<MemoryKindDto> for MemoryKind {
    fn from(kind: MemoryKindDto) -> Self {
        match kind {
            MemoryKindDto::Progress => Self::Progress,
            MemoryKindDto::Concern => Self::Concern,
            MemoryKindDto::Blocker => Self::Blocker,
            MemoryKindDto::Verdict => Self::Verdict,
            MemoryKindDto::Handoff => Self::Handoff,
            MemoryKindDto::Qa => Self::Qa,
            MemoryKindDto::Decision => Self::Decision,
            MemoryKindDto::Bugfix => Self::Bugfix,
            MemoryKindDto::Note => Self::Note,
        }
    }
}

/// Quién escribió el contenido: `agent` es la menos confiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = MemoryProvenance)]
pub enum MemoryProvenanceDto {
    #[serde(rename = "agent")]
    Agent,
    #[serde(rename = "platform")]
    Platform,
    #[serde(rename = "agent+human")]
    AgentHuman,
}

impl From<MemoryProvenance> for MemoryProvenanceDto {
    fn from(p: MemoryProvenance) -> Self {
        match p {
            MemoryProvenance::Agent => Self::Agent,
            MemoryProvenance::Platform => Self::Platform,
            MemoryProvenance::AgentHuman => Self::AgentHuman,
        }
    }
}

/// Una entrada de memoria. `title` y `body` son datos (pueden resumir algo de un tercero).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MemoryEntry {
    pub id: Uuid,
    pub role: String,
    pub project: String,
    pub kind: MemoryKindDto,
    pub provenance: MemoryProvenanceDto,
    pub title: String,
    pub body: String,
    pub source_run_id: Uuid,
    pub source_issue_id: Uuid,
    pub source_event_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub purged_at: Option<DateTime<Utc>>,
    pub purged_by: Option<String>,
}

impl From<Entry> for MemoryEntry {
    fn from(e: Entry) -> Self {
        let body = if e.purged_at.is_some() {
            String::new()
        } else {
            e.body
        };
        Self {
            id: e.id,
            role: e.role,
            project: e.project,
            kind: e.kind.into(),
            provenance: e.provenance.into(),
            title: e.title,
            body,
            source_run_id: e.source_run_id.as_uuid(),
            source_issue_id: e.source_issue_id.as_uuid(),
            source_event_id: e.source_event_id.map(|id| id.as_uuid()),
            created_at: e.created_at,
            expires_at: e.expires_at,
            purged_at: e.purged_at,
            purged_by: e.purged_by,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MemoryPage {
    pub items: Vec<MemoryEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MemoryFilterParams {
    pub role: Option<String>,
    pub project: Option<String>,
    pub kind: Option<MemoryKindDto>,
    /// Búsqueda de texto completo sobre título y cuerpo (sintaxis web de Postgres).
    pub q: Option<String>,
    /// También las purgadas y las vencidas (auditoría). Por defecto, solo lo vigente.
    pub include_inactive: Option<bool>,
}

/// Purga de memoria: todas las vigentes de `(role, project)` o solo `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryPurgeRequest {
    pub role: String,
    pub project: String,
    #[serde(default)]
    pub id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MemoryPurgeResult {
    pub purged: Vec<Uuid>,
    pub count: usize,
}

fn bounded<'a>(
    value: &'a Option<String>,
    name: &str,
    max: usize,
) -> Result<Option<&'a str>, ApiError> {
    match value.as_deref() {
        Some(v) if v.is_empty() || v.chars().count() > max => Err(ApiError::BadRequest(format!(
            "{name}: de 1 a {max} caracteres"
        ))),
        other => Ok(other),
    }
}

#[utoipa::path(
    get, path = "/v1/memory", tag = "memory",
    params(MemoryFilterParams, PageParams),
    responses(
        (status = 200, body = MemoryPage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_memory(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<MemoryFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<MemoryPage>, ApiError> {
    let filter = filter
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let page = page
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = pagination::limit(&page)?;
    let before = pagination::decode_keyset(&page)?.map(|k| (k.at, k.id));
    let list_filter = ListFilter {
        role: bounded(&filter.role, "role", MAX_FIELD)?,
        project: bounded(&filter.project, "project", MAX_FIELD)?,
        kind: filter.kind.map(Into::into),
        query: bounded(&filter.q, "q", MAX_QUERY)?,
        include_inactive: filter.include_inactive.unwrap_or(false),
    };
    let mut conn = state.pool.acquire().await?;
    let mut items = memory::list(&mut conn, who.tenant, &list_filter, before, limit + 1).await?;
    let more = items.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next_cursor = more.then(|| items.last()).flatten().map(|e| {
        pagination::encode_keyset(Keyset {
            at: e.created_at,
            id: e.id,
        })
    });
    Ok(Json(MemoryPage {
        items: items.into_iter().map(MemoryEntry::from).collect(),
        next_cursor,
    }))
}

/// Purga humana (ADR-0037 §4). Exige `operate`; la base verifica la key y emite
/// `memory.purged` con el dueño como `human`. Con `id`, 404 si no hay esa entrada vigente en
/// `(role, project)`.
#[utoipa::path(
    post, path = "/v1/memory/purge", tag = "memory",
    request_body = MemoryPurgeRequest,
    responses(
        (status = 200, body = MemoryPurgeResult),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 422, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn purge_memory(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    body: Result<Json<MemoryPurgeRequest>, JsonRejection>,
) -> Result<Json<MemoryPurgeResult>, ApiError> {
    let body = body
        .map(|Json(v)| v)
        .map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    for (name, value) in [("role", &body.role), ("project", &body.project)] {
        if value.is_empty() || value.chars().count() > MAX_FIELD {
            return Err(ApiError::Unprocessable(format!(
                "{name}: de 1 a {MAX_FIELD} caracteres"
            )));
        }
    }
    let mut tx = state.pool.begin().await?;
    let purged = memory::purge_with_key(
        &mut tx,
        &who.prefix,
        who.proof.expose(),
        &body.role,
        &body.project,
        body.id,
    )
    .await?;
    if let Some(id) = body.id
        && purged.is_empty()
    {
        return Err(ApiError::NotFound(format!(
            "la entrada vigente {id} de {}/{}",
            body.role, body.project
        )));
    }
    tx.commit().await?;
    tracing::info!(key_id = %who.key_id, count = purged.len(), "memoria purgada por la API");
    Ok(Json(MemoryPurgeResult {
        count: purged.len(),
        purged,
    }))
}
