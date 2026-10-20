//! Aprobaciones R3 (E6-S3, ADR-0047): DTOs y handlers de `/v1/approvals`. Leer exige `read`.
//! Decidir es una acción humana que la base prueba con el SECRETO de la key del request y
//! registra a nombre de su `owner` (ADR-0024); el scope `approve` también lo verifica la base,
//! que deja `approval.decision_denied` cuando falta (un intento no autorizado queda auditado).

use ak_domain::{ApprovalId, ApprovalState};
use ak_store::approvals::{self, ApprovalRecord, Decision, DecisionInput, DecisionOutcome};
use ak_store::reports::Keyset;
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanRead, Principal, Scope};
use crate::dto::PageParams;
use crate::error::{ApiError, ErrorBody};
use crate::pagination;

const MAX_COMMENT_CHARS: usize = 2000;
const MAX_CONFIRMATION_CHARS: usize = 300;
const MAX_VIA_FIELD: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = ApprovalState)]
pub enum ApprovalStateDto {
    Requested,
    Approved,
    Rejected,
    Expired,
    Superseded,
    /// Entregada a una corrida (un solo uso, ADR-0062): no vale para otra.
    Consumed,
}

impl From<ApprovalState> for ApprovalStateDto {
    fn from(state: ApprovalState) -> Self {
        match state {
            ApprovalState::Requested => Self::Requested,
            ApprovalState::Approved => Self::Approved,
            ApprovalState::Rejected => Self::Rejected,
            ApprovalState::Expired => Self::Expired,
            ApprovalState::Superseded => Self::Superseded,
            ApprovalState::Consumed => Self::Consumed,
        }
    }
}

impl From<ApprovalStateDto> for ApprovalState {
    fn from(state: ApprovalStateDto) -> Self {
        match state {
            ApprovalStateDto::Requested => Self::Requested,
            ApprovalStateDto::Approved => Self::Approved,
            ApprovalStateDto::Rejected => Self::Rejected,
            ApprovalStateDto::Expired => Self::Expired,
            ApprovalStateDto::Superseded => Self::Superseded,
            ApprovalStateDto::Consumed => Self::Consumed,
        }
    }
}

/// Un pedido de aprobación R3 y su estado. `input` es la entrada exacta de la herramienta que el
/// PEP bloqueó: lo que se aprueba. `artifact_hash` es su SHA-256 (herramienta + entrada canónica);
/// aprobar exige mandar ese mismo hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Approval {
    pub id: Uuid,
    pub issue_id: Uuid,
    pub run_id: Uuid,
    pub role: String,
    pub env: String,
    pub tool: String,
    #[schema(value_type = Object)]
    pub input: serde_json::Value,
    /// Comando o recurso normalizado (lo que decidió la clase R3).
    pub command: String,
    pub risk_reason: String,
    pub artifact_hash: String,
    /// Si no es nulo, aprobar exige `confirmation` igual a este texto (destrucción de datos).
    pub confirm_text: Option<String>,
    #[schema(value_type = Object)]
    pub summary: serde_json::Value,
    pub state: ApprovalStateDto,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub decision: Option<String>,
    pub comment: Option<String>,
    /// Hasta cuándo vale una aprobación concedida (PEP y credenciales R3).
    pub use_by: Option<DateTime<Utc>>,
    pub superseded_by: Option<Uuid>,
    /// Cuándo y a qué corrida se entregó (un solo uso): ninguna otra la puede usar.
    pub consumed_at: Option<DateTime<Utc>>,
    pub consumed_run_id: Option<Uuid>,
}

impl From<ApprovalRecord> for Approval {
    fn from(a: ApprovalRecord) -> Self {
        Self {
            id: a.id.as_uuid(),
            issue_id: a.issue_id.as_uuid(),
            run_id: a.run_id.as_uuid(),
            role: a.role,
            env: a.env,
            tool: a.tool,
            input: a.input,
            command: a.subject,
            risk_reason: a.risk_reason,
            artifact_hash: a.artifact_hash,
            confirm_text: a.confirm_text,
            summary: a.summary,
            state: a.state.into(),
            requested_at: a.requested_at,
            expires_at: a.expires_at,
            decided_at: a.decided_at,
            decided_by: a.decided_by,
            decision: a.decision,
            comment: a.comment,
            use_by: a.use_by,
            superseded_by: a.superseded_by.map(|id| id.as_uuid()),
            consumed_at: a.consumed_at,
            consumed_run_id: a.consumed_run_id.map(|id| id.as_uuid()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ApprovalPage {
    pub items: Vec<Approval>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ApprovalFilterParams {
    pub state: Option<ApprovalStateDto>,
}

/// Canal por el que llegó la decisión (auditoría). No decide quién es el humano: eso sale de la
/// key del request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalVia {
    /// `slack`, `cli`, `ui`...
    pub channel: String,
    pub team_id: Option<String>,
    pub user_id: Option<String>,
}

/// Decisión sobre una aprobación R3. Exige el mismo hash que se pidió aprobar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecision {
    pub artifact_hash: String,
    #[serde(default)]
    pub comment: Option<String>,
    /// Texto tipeado para aprobar una destrucción de datos (`confirm_text` del pedido).
    #[serde(default)]
    pub confirmation: Option<String>,
    /// Solo al rechazar: el humano pide replantear el plan (`changes_requested`).
    #[serde(default)]
    pub changes_requested: bool,
    #[serde(default)]
    pub via: Option<ApprovalVia>,
}

#[utoipa::path(
    get, path = "/v1/approvals", tag = "approvals",
    params(ApprovalFilterParams, PageParams),
    responses(
        (status = 200, body = ApprovalPage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_approvals(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<ApprovalFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<ApprovalPage>, ApiError> {
    let filter = filter
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let page = page
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = pagination::limit(&page)?;
    let before = pagination::decode_keyset(&page)?.map(|k| (k.at, ApprovalId::from_uuid(k.id)));
    let mut conn = state.pool.acquire().await?;
    let mut items = approvals::list(
        &mut conn,
        who.tenant,
        filter.state.map(Into::into),
        before,
        limit + 1,
    )
    .await?;
    let more = items.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    let next_cursor = more.then(|| items.last()).flatten().map(|a| {
        pagination::encode_keyset(Keyset {
            at: a.requested_at,
            id: a.id.as_uuid(),
        })
    });
    Ok(Json(ApprovalPage {
        items: items.into_iter().map(Approval::from).collect(),
        next_cursor,
    }))
}

fn approval_id(raw: &str) -> Result<ApprovalId, ApiError> {
    raw.parse::<Uuid>()
        .map(ApprovalId::from_uuid)
        .map_err(|_| ApiError::BadRequest("id inválido: no es un uuid".to_owned()))
}

#[utoipa::path(
    get, path = "/v1/approvals/{id}", tag = "approvals",
    params(("id" = Uuid, Path, description = "Id de la aprobación")),
    responses(
        (status = 200, body = Approval),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_approval(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Approval>, ApiError> {
    let id = approval_id(&id)?;
    let mut conn = state.pool.acquire().await?;
    approvals::get(&mut conn, who.tenant, id)
        .await?
        .map(|a| Json(a.into()))
        .ok_or_else(|| ApiError::NotFound(format!("la aprobación {id}")))
}

fn validated(
    body: Result<Json<ApprovalDecision>, JsonRejection>,
) -> Result<ApprovalDecision, ApiError> {
    let decision = body
        .map(|Json(v)| v)
        .map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    let hex64 = decision.artifact_hash.len() == 64
        && decision
            .artifact_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !hex64 {
        return Err(ApiError::Unprocessable(
            "artifact_hash es un SHA-256 en hex (64 caracteres en minúscula)".to_owned(),
        ));
    }
    if decision
        .comment
        .as_ref()
        .is_some_and(|c| c.chars().count() > MAX_COMMENT_CHARS)
    {
        return Err(ApiError::Unprocessable(format!(
            "comment supera {MAX_COMMENT_CHARS} caracteres"
        )));
    }
    if decision
        .confirmation
        .as_ref()
        .is_some_and(|c| c.chars().count() > MAX_CONFIRMATION_CHARS)
    {
        return Err(ApiError::Unprocessable(format!(
            "confirmation supera {MAX_CONFIRMATION_CHARS} caracteres"
        )));
    }
    if let Some(via) = &decision.via {
        let fields = [
            Some(&via.channel),
            via.team_id.as_ref(),
            via.user_id.as_ref(),
        ];
        if fields.into_iter().flatten().any(|f| {
            f.is_empty()
                || f.len() > MAX_VIA_FIELD
                || !f
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }) {
            return Err(ApiError::Unprocessable(
                "via: campos de 1 a 64 caracteres [A-Za-z0-9_-]".to_owned(),
            ));
        }
    }
    Ok(decision)
}

async fn decide(
    who: Principal,
    state: ApiState,
    id: ApprovalId,
    decision: Decision,
    body: ApprovalDecision,
) -> Result<Json<Approval>, ApiError> {
    let via = match &body.via {
        Some(via) => serde_json::to_value(via).map_err(ApiError::internal)?,
        None => serde_json::json!({}),
    };
    let mut tx = state.pool.begin().await?;
    // Primero el scope y después si existe (L-005): sin `approve`, 403 aunque no exista. Si
    // existe, la base registra el intento (`approval.decision_denied`).
    if approvals::get(&mut tx, who.tenant, id).await?.is_none() {
        return Err(if who.has(Scope::Approve) {
            ApiError::NotFound(format!("la aprobación {id}"))
        } else {
            ApiError::Forbidden("approve")
        });
    }
    let outcome = approvals::decide_with_key(
        &mut tx,
        &DecisionInput {
            approval_id: id,
            prefix: &who.prefix,
            secret: who.proof.expose(),
            decision,
            artifact_hash: &body.artifact_hash,
            confirmation: body.confirmation.as_deref(),
            comment: body.comment.as_deref(),
            via: &via,
        },
    )
    .await?;
    let current = approvals::get(&mut tx, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::internal("la aprobación decidida no aparece"))?;
    // Se confirma también lo que no se decidió: la auditoría del intento y el vencimiento.
    tx.commit().await?;
    tracing::info!(approval_id = %id, key_id = %who.key_id, outcome = ?outcome, "decisión de aprobación");
    match outcome {
        DecisionOutcome::Approved | DecisionOutcome::Rejected => Ok(Json(current.into())),
        DecisionOutcome::Forbidden => Err(ApiError::Forbidden("approve")),
        DecisionOutcome::HashMismatch => Err(ApiError::Conflict(
            "el hash no es el del artefacto pedido: no se decidió nada".to_owned(),
        )),
        DecisionOutcome::ConfirmationMismatch => Err(ApiError::Unprocessable(
            "la confirmación tipeada no coincide con el recurso: no se aprobó".to_owned(),
        )),
        DecisionOutcome::Expired => Err(ApiError::Conflict(
            "la solicitud venció (el timeout rechaza): no se decidió nada".to_owned(),
        )),
        DecisionOutcome::NotRequested => Err(ApiError::Conflict(format!(
            "la aprobación ya no está pendiente (está {:?})",
            current.state
        ))),
    }
}

/// Aprobar una acción R3. La base verifica el secreto de la key, el scope `approve`, el tenant,
/// el hash del artefacto, la confirmación tipeada y el plazo; el humano es el dueño de la key.
#[utoipa::path(
    post, path = "/v1/approvals/{id}/approve", tag = "approvals",
    params(("id" = Uuid, Path, description = "Id de la aprobación")),
    request_body = ApprovalDecision,
    responses(
        (status = 200, body = Approval),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody, description = "Sin scope approve (queda auditado)"),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Hash distinto, vencida o ya decidida"),
        (status = 422, body = ErrorBody, description = "Cuerpo inválido o confirmación que no coincide"),
    ),
    security(("api_key" = ["approve"]))
)]
pub async fn approve(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Json<ApprovalDecision>, JsonRejection>,
) -> Result<Json<Approval>, ApiError> {
    let id = approval_id(&id)?;
    let body = validated(body)?;
    if body.changes_requested {
        return Err(ApiError::Unprocessable(
            "changes_requested va con reject".to_owned(),
        ));
    }
    decide(who, state, id, Decision::Approve, body).await
}

/// Rechazar una acción R3 (o pedir cambios con `changes_requested`). El issue queda `blocked`.
#[utoipa::path(
    post, path = "/v1/approvals/{id}/reject", tag = "approvals",
    params(("id" = Uuid, Path, description = "Id de la aprobación")),
    request_body = ApprovalDecision,
    responses(
        (status = 200, body = Approval),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody, description = "Sin scope approve (queda auditado)"),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Hash distinto, vencida o ya decidida"),
        (status = 422, body = ErrorBody),
    ),
    security(("api_key" = ["approve"]))
)]
pub async fn reject(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Json<ApprovalDecision>, JsonRejection>,
) -> Result<Json<Approval>, ApiError> {
    let id = approval_id(&id)?;
    let body = validated(body)?;
    let decision = if body.changes_requested {
        Decision::ChangesRequested
    } else {
        Decision::Reject
    };
    decide(who, state, id, decision, body).await
}
