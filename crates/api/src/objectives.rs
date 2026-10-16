//! Objetivos y key results (E8-S3, ADR-0026): DTOs y handlers de `/v1/objectives` y
//! `/v1/key_results`. Leer exige `read`; definir y cerrar, `operate`. Definir y cerrar son
//! acciones humanas en la base (funciones sin GRANT a la aplicación): van por la conexión de
//! operador (`ApiState::operator`); sin ella responden 503.

use ak_domain::{Comparator, MetricSource, ObjectiveStatus, VerifierMetric};
use ak_store::PgPool;
use ak_store::objectives::{self, KeyResultRecord, NewKeyResult, NewObjective, ObjectiveRecord};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanOperate, CanRead, Principal};
use crate::dto::PageParams;
use crate::error::{ApiError, ErrorBody};
use crate::pagination;

const MAX_TITLE_LEN: usize = 500;
/// El mismo tope que el CHECK de `objectives.description` (si no, sería un 500).
const MAX_DESCRIPTION_LEN: usize = 20_000;
const MAX_KEY_RESULTS: usize = 20;
const DEFAULT_STALL_AFTER_RUNS: u32 = 5;
const DEFAULT_STALL_AFTER_DAYS: u32 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ObjectiveStatus)]
pub enum ObjectiveStatusDto {
    Active,
    Done,
    Closed,
}

impl From<ObjectiveStatus> for ObjectiveStatusDto {
    fn from(status: ObjectiveStatus) -> Self {
        match status {
            ObjectiveStatus::Active => Self::Active,
            ObjectiveStatus::Done => Self::Done,
            ObjectiveStatus::Closed => Self::Closed,
        }
    }
}

impl From<ObjectiveStatusDto> for ObjectiveStatus {
    fn from(status: ObjectiveStatusDto) -> Self {
        match status {
            ObjectiveStatusDto::Active => Self::Active,
            ObjectiveStatusDto::Done => Self::Done,
            ObjectiveStatusDto::Closed => Self::Closed,
        }
    }
}

/// Comparación de `current` contra `target`; `met` la calcula el plano de control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = Comparator)]
pub enum ComparatorDto {
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "==")]
    Eq,
}

impl From<Comparator> for ComparatorDto {
    fn from(c: Comparator) -> Self {
        match c {
            Comparator::Lt => Self::Lt,
            Comparator::Le => Self::Le,
            Comparator::Gt => Self::Gt,
            Comparator::Ge => Self::Ge,
            Comparator::Eq => Self::Eq,
        }
    }
}

impl From<ComparatorDto> for Comparator {
    fn from(c: ComparatorDto) -> Self {
        match c {
            ComparatorDto::Lt => Self::Lt,
            ComparatorDto::Le => Self::Le,
            ComparatorDto::Gt => Self::Gt,
            ComparatorDto::Ge => Self::Ge,
            ComparatorDto::Eq => Self::Eq,
        }
    }
}

/// `verifier`: métrica local (`issues_done`, `issues_done_pct`, `verifications_passed_pct`);
/// `prometheus`: PromQL;
/// `forge`: consulta a la forja (todavía sin conector: el KR queda con `last_error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MetricSource)]
pub enum MetricSourceDto {
    Verifier,
    Prometheus,
    Forge,
}

impl From<MetricSource> for MetricSourceDto {
    fn from(s: MetricSource) -> Self {
        match s {
            MetricSource::Verifier => Self::Verifier,
            MetricSource::Prometheus => Self::Prometheus,
            MetricSource::Forge => Self::Forge,
        }
    }
}

impl From<MetricSourceDto> for MetricSource {
    fn from(s: MetricSourceDto) -> Self {
        match s {
            MetricSourceDto::Verifier => Self::Verifier,
            MetricSourceDto::Prometheus => Self::Prometheus,
            MetricSourceDto::Forge => Self::Forge,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct KeyResult {
    pub id: Uuid,
    pub objective_id: Uuid,
    pub metric: String,
    pub comparator: ComparatorDto,
    pub target: f64,
    pub source: MetricSourceDto,
    pub query: String,
    /// `null` hasta la primera medición.
    pub current: Option<f64>,
    pub met: bool,
    pub measured_at: Option<DateTime<Utc>>,
    /// Último error de la fuente; `null` tras una medición buena.
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<KeyResultRecord> for KeyResult {
    fn from(k: KeyResultRecord) -> Self {
        Self {
            id: k.id,
            objective_id: k.objective_id,
            metric: k.metric,
            comparator: k.comparator.into(),
            target: k.target,
            source: k.source.into(),
            query: k.query,
            current: k.current,
            met: k.met,
            measured_at: k.measured_at,
            last_error: k.last_error,
            created_at: k.created_at,
            updated_at: k.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Objective {
    pub id: Uuid,
    pub title: String,
    pub description: String,
    pub owner_role: String,
    pub status: ObjectiveStatusDto,
    pub deadline: Option<DateTime<Utc>>,
    pub stall_after_runs: i32,
    pub stall_after_days: i32,
    pub runs_without_progress: i32,
    pub last_progress_at: DateTime<Utc>,
    /// Momento en que se emitió `objective.stalled`; se limpia con progreso.
    pub stalled_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub closed_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub key_results: Vec<KeyResult>,
}

impl Objective {
    pub fn from_records(o: ObjectiveRecord, key_results: Vec<KeyResult>) -> Self {
        Self {
            id: o.id,
            title: o.title,
            description: o.description,
            owner_role: o.owner_role,
            status: o.status.into(),
            deadline: o.deadline,
            stall_after_runs: o.stall_after_runs,
            stall_after_days: o.stall_after_days,
            runs_without_progress: o.runs_without_progress,
            last_progress_at: o.last_progress_at,
            stalled_at: o.stalled_at,
            created_by: o.created_by,
            closed_by: o.closed_by,
            created_at: o.created_at,
            updated_at: o.updated_at,
            ended_at: o.ended_at,
            key_results,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ObjectivePage {
    pub items: Vec<Objective>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateKeyResult {
    pub metric: String,
    pub comparator: ComparatorDto,
    pub target: f64,
    pub source: MetricSourceDto,
    pub query: String,
}

/// Definición humana de un objetivo con sus KR (al menos uno, hasta 20).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateObjective {
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub owner_role: String,
    #[serde(default)]
    pub deadline: Option<DateTime<Utc>>,
    /// Corridas sin progreso hasta `objective.stalled`, 1..=100 (por defecto 5).
    #[serde(default)]
    #[schema(minimum = 1, maximum = 100)]
    pub stall_after_runs: Option<u32>,
    /// Días sin progreso hasta `objective.stalled`, 1..=365 (por defecto 7).
    #[serde(default)]
    #[schema(minimum = 1, maximum = 365)]
    pub stall_after_days: Option<u32>,
    pub key_results: Vec<CreateKeyResult>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ObjectiveFilterParams {
    pub status: Option<ObjectiveStatusDto>,
}

fn operator(state: &ApiState) -> Result<&PgPool, ApiError> {
    state.operator.as_ref().ok_or(ApiError::Unavailable(
        "definir y cerrar objetivos necesita la conexión de operador humano \
         (AK_OPERATOR_DATABASE_URL)",
    ))
}

fn uuid(raw: &str) -> Result<Uuid, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::BadRequest("id inválido: no es un uuid".to_owned()))
}

fn unprocessable(msg: impl Into<String>) -> ApiError {
    ApiError::Unprocessable(msg.into())
}

fn validate_key_result(kr: &CreateKeyResult) -> Result<(), ApiError> {
    if kr.metric.trim().is_empty() || kr.metric.chars().count() > 200 {
        return Err(unprocessable(
            "metric es obligatorio (hasta 200 caracteres)",
        ));
    }
    if kr.query.trim().is_empty() || kr.query.chars().count() > 4000 {
        return Err(unprocessable(
            "query es obligatoria (hasta 4000 caracteres)",
        ));
    }
    if !kr.target.is_finite() {
        return Err(unprocessable("target debe ser un número finito"));
    }
    if kr.source == MetricSourceDto::Verifier && VerifierMetric::parse(kr.query.trim()).is_none() {
        return Err(unprocessable(
            "con source verifier, query es issues_done, issues_done_pct o verifications_passed_pct",
        ));
    }
    Ok(())
}

fn new_key_result(objective_id: Uuid, kr: &CreateKeyResult, who: &Principal) -> NewKeyResult {
    NewKeyResult {
        objective_id,
        metric: kr.metric.trim().to_owned(),
        comparator: kr.comparator.into(),
        target: kr.target,
        source: kr.source.into(),
        query: kr.query.trim().to_owned(),
        added_by: who.owner.as_str().to_owned(),
    }
}

async fn load(pool: &PgPool, who: &Principal, id: Uuid) -> Result<Objective, ApiError> {
    let mut conn = pool.acquire().await?;
    let o = objectives::get(&mut conn, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("el objetivo {id}")))?;
    let krs = objectives::key_results(&mut conn, id).await?;
    Ok(Objective::from_records(
        o,
        krs.into_iter().map(Into::into).collect(),
    ))
}

#[utoipa::path(
    get, path = "/v1/objectives", tag = "objectives",
    params(ObjectiveFilterParams, PageParams),
    responses(
        (status = 200, body = ObjectivePage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_objectives(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<ObjectiveFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<ObjectivePage>, ApiError> {
    let filter = filter
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let page = page
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_keyset(&page)?;
    let mut conn = state.pool.acquire().await?;
    let result = objectives::page(
        &mut conn,
        who.tenant,
        filter.status.map(Into::into),
        after,
        limit,
    )
    .await?;
    let ids: Vec<Uuid> = result.items.iter().map(|o| o.id).collect();
    let mut krs = objectives::key_results_of(&mut conn, &ids).await?;
    let items = result
        .items
        .into_iter()
        .map(|o| {
            let (mine, rest) = krs.drain(..).partition(|k| k.objective_id == o.id);
            krs = rest;
            Objective::from_records(o, mine.into_iter().map(KeyResult::from).collect::<Vec<_>>())
        })
        .collect();
    Ok(Json(ObjectivePage {
        items,
        next_cursor: result.next.map(pagination::encode_keyset),
    }))
}

#[utoipa::path(
    get, path = "/v1/objectives/{id}", tag = "objectives",
    params(("id" = Uuid, Path, description = "Id del objetivo")),
    responses(
        (status = 200, body = Objective),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_objective(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Objective>, ApiError> {
    load(&state.pool, &who, uuid(&id)?).await.map(Json)
}

/// Define un objetivo con sus KR en una transacción. Acción humana: el dueño de la key queda
/// como `created_by` y en `objective.created` / `key_result.added`.
#[utoipa::path(
    post, path = "/v1/objectives", tag = "objectives",
    request_body = CreateObjective,
    responses(
        (status = 201, body = Objective),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody, description = "Sin conexión de operador"),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn create_objective(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    request: Result<Json<CreateObjective>, JsonRejection>,
) -> Result<(StatusCode, Json<Objective>), ApiError> {
    let request = request
        .map(|Json(v)| v)
        .map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    let title = request.title.trim();
    let owner_role = request.owner_role.trim();
    if title.is_empty() || title.chars().count() > MAX_TITLE_LEN {
        return Err(unprocessable(format!(
            "title es obligatorio (hasta {MAX_TITLE_LEN} caracteres)"
        )));
    }
    if request.description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(unprocessable(format!(
            "description admite hasta {MAX_DESCRIPTION_LEN} caracteres"
        )));
    }
    if owner_role.is_empty() || owner_role.chars().count() > 200 {
        return Err(unprocessable("owner_role es obligatorio"));
    }
    let stall_after_runs = request.stall_after_runs.unwrap_or(DEFAULT_STALL_AFTER_RUNS);
    let stall_after_days = request.stall_after_days.unwrap_or(DEFAULT_STALL_AFTER_DAYS);
    if !(1..=100).contains(&stall_after_runs) || !(1..=365).contains(&stall_after_days) {
        return Err(unprocessable(
            "stall_after_runs va de 1 a 100 y stall_after_days de 1 a 365",
        ));
    }
    if request.key_results.is_empty() || request.key_results.len() > MAX_KEY_RESULTS {
        return Err(unprocessable(format!(
            "un objetivo lleva de 1 a {MAX_KEY_RESULTS} key results"
        )));
    }
    for kr in &request.key_results {
        validate_key_result(kr)?;
    }
    let pool = operator(&state)?;
    let mut tx = pool.begin().await?;
    let id = objectives::create(
        &mut tx,
        &NewObjective {
            tenant_id: who.tenant,
            title: title.to_owned(),
            description: request.description.clone(),
            owner_role: owner_role.to_owned(),
            deadline: request.deadline,
            stall_after_runs,
            stall_after_days,
            created_by: who.owner.as_str().to_owned(),
        },
    )
    .await?;
    for kr in &request.key_results {
        objectives::add_key_result(&mut tx, &new_key_result(id, kr, &who)).await?;
    }
    tx.commit().await?;
    tracing::info!(objective_id = %id, key_id = %who.key_id, "objetivo creado por la API");
    Ok((
        StatusCode::CREATED,
        Json(load(&state.pool, &who, id).await?),
    ))
}

/// Agrega un KR a un objetivo activo. Acción humana, como definir el objetivo.
#[utoipa::path(
    post, path = "/v1/objectives/{id}/key_results", tag = "objectives",
    params(("id" = Uuid, Path, description = "Id del objetivo")),
    request_body = CreateKeyResult,
    responses(
        (status = 201, body = KeyResult),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El objetivo no está activo"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody, description = "Sin conexión de operador"),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn add_key_result(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    request: Result<Json<CreateKeyResult>, JsonRejection>,
) -> Result<(StatusCode, Json<KeyResult>), ApiError> {
    let id = uuid(&id)?;
    let request = request
        .map(|Json(v)| v)
        .map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    validate_key_result(&request)?;
    let current = load(&state.pool, &who, id).await?;
    if current.status != ObjectiveStatusDto::Active {
        return Err(ApiError::Conflict(format!(
            "el objetivo está {:?}; solo un objetivo activo suma KR",
            current.status
        )));
    }
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let kr_id = objectives::add_key_result(&mut conn, &new_key_result(id, &request, &who)).await?;
    drop(conn);
    let mut conn = state.pool.acquire().await?;
    let kr = objectives::key_result(&mut conn, who.tenant, kr_id)
        .await?
        .ok_or_else(|| ApiError::internal("el KR recién creado no aparece"))?;
    Ok((StatusCode::CREATED, Json(kr.into())))
}

/// Cierre humano de un objetivo activo (no cumplido, abandonado o reemplazado). El cierre por
/// cumplimiento (`done`) lo hace el plano de control, no este endpoint.
#[utoipa::path(
    post, path = "/v1/objectives/{id}/close", tag = "objectives",
    params(("id" = Uuid, Path, description = "Id del objetivo")),
    responses(
        (status = 200, body = Objective),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El objetivo ya no está activo"),
        (status = 503, body = ErrorBody, description = "Sin conexión de operador"),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn close_objective(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Objective>, ApiError> {
    let id = uuid(&id)?;
    let current = load(&state.pool, &who, id).await?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    if !objectives::close(&mut conn, id, who.owner.as_str()).await? {
        return Err(ApiError::Conflict(format!(
            "el objetivo está {:?}; solo se cierra uno activo",
            current.status
        )));
    }
    tracing::info!(objective_id = %id, key_id = %who.key_id, "objetivo cerrado por la API");
    load(&state.pool, &who, id).await.map(Json)
}

#[utoipa::path(
    get, path = "/v1/key_results/{id}", tag = "objectives",
    params(("id" = Uuid, Path, description = "Id del key result")),
    responses(
        (status = 200, body = KeyResult),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_key_result(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<KeyResult>, ApiError> {
    let id = uuid(&id)?;
    let mut conn = state.pool.acquire().await?;
    objectives::key_result(&mut conn, who.tenant, id)
        .await?
        .map(|k| Json(k.into()))
        .ok_or_else(|| ApiError::NotFound(format!("el key result {id}")))
}
