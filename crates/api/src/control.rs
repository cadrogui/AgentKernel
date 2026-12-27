//! Operación humana desde los canales (E7-S4, ADR-0060): pausar y reanudar un rol o un issue,
//! resetear el breaker, leer presupuestos y dejar un comentario humano en un issue.
//!
//! Pausar, reanudar y resetear son acciones humanas: las funciones de la base están concedidas
//! solo a `agentkernel_operator`, así que van por `ApiState::operator` (sin
//! `AK_OPERATOR_DATABASE_URL`, 503) con el dueño de la key como humano (ADR-0026). Desde Slack, la
//! key es la personal de quien escribe el comando (ADR-0047 §7): el adaptador nunca actúa como
//! otro. `via` es solo auditoría.
//!
//! El comentario no decide nada: es un dato con procedencia (`comment.human`) que el router suma
//! al issue respetando la ventana del rol, salvo que sea una mención directa.

use ak_domain::{
    CanonicalEvent, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueId, IssueState,
    RawRef, Subject,
};
use ak_ledger::budgets;
use ak_store::events::{self, AppendOutcome};
use ak_store::{PgPool, StoreError, issues, pauses, platform_halts, reports};
use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanControl, CanOperate, CanRead, Principal};
use crate::dto::Issue;
use crate::error::{ApiError, ErrorBody};

/// Tope del texto de un comentario (el mismo que la respuesta de `reopen`).
pub const MAX_COMMENT_CHARS: usize = 4000;

/// Tope del motivo de parada o reanudación de la plataforma (ADR-0075 §3 y §7).
pub const MAX_HALT_REASON_CHARS: usize = 500;

/// Canal y persona del canal que originó la acción. Solo auditoría: la autoría la da la key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Via {
    /// `slack` o `teams`.
    pub channel: String,
    pub team_id: Option<String>,
    pub user_id: Option<String>,
    /// Conversación y mensaje de origen (para no duplicar un comentario reintentado).
    pub conversation: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    pub via: Option<Via>,
}

/// Resultado de pausar, reanudar o resetear un rol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleControl {
    pub role: String,
    /// `paused`, `resumed` o `breaker_reset`.
    pub action: String,
    /// Pausar: si creó la pausa (false si ya estaba en pausa manual). Reanudar y resetear:
    /// siempre true.
    pub changed: bool,
    /// Pausas levantadas (reanudar y resetear).
    pub cleared: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Budget {
    pub id: Uuid,
    /// `tenant`, `objective`, `role` o `procedure`.
    pub scope: String,
    pub scope_id: String,
    /// `day` o `month`.
    pub period: String,
    pub period_start: DateTime<Utc>,
    pub limit_weighted: u64,
    pub spent_weighted: u64,
    pub remaining_weighted: u64,
    pub limit_cost_micros: Option<u64>,
    pub spent_cost_micros: u64,
    pub soft_pct: u8,
    pub hard_pct: u8,
    /// `ok`, `soft` o `hard`.
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct BudgetList {
    pub items: Vec<Budget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateComment {
    pub text: String,
    /// Mención directa al agente: no espera la ventana del rol.
    #[serde(default)]
    pub mention: bool,
    pub via: Option<Via>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Comment {
    pub event_id: Uuid,
    pub seq: i64,
    pub issue_id: Uuid,
    /// false si el mismo mensaje ya se había registrado (reintento).
    pub created: bool,
}

fn operator(state: &ApiState) -> Result<&PgPool, ApiError> {
    state.operator.as_ref().ok_or(ApiError::Unavailable(
        "pausar, reanudar y resetear el breaker necesitan la conexión de operador humano \
         (AK_OPERATOR_DATABASE_URL)",
    ))
}

fn issue_id(raw: &str) -> Result<IssueId, ApiError> {
    raw.parse::<Uuid>()
        .map(IssueId::from_uuid)
        .map_err(|_| ApiError::BadRequest("id inválido: no es un uuid".to_owned()))
}

fn valid_ref(value: &str) -> bool {
    (1..=200).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
}

fn valid_role(role: &str) -> bool {
    (1..=64).contains(&role.len())
        && role
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn check_via(via: Option<&Via>) -> Result<Value, ApiError> {
    let Some(via) = via else {
        return Ok(json!({}));
    };
    if !matches!(via.channel.as_str(), "slack" | "teams") {
        return Err(ApiError::Unprocessable(
            "via.channel es slack o teams".to_owned(),
        ));
    }
    for value in [&via.team_id, &via.user_id, &via.conversation, &via.message]
        .into_iter()
        .flatten()
    {
        if !valid_ref(value) {
            return Err(ApiError::Unprocessable(
                "los campos de via son ids de 1 a 200 caracteres de [A-Za-z0-9._:@-]".to_owned(),
            ));
        }
    }
    serde_json::to_value(via).map_err(ApiError::internal)
}

fn control_body(
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Value, ApiError> {
    match body {
        Ok(body) => check_via(body.and_then(|Json(b)| b.via).as_ref()),
        Err(rejection) => Err(ApiError::Unprocessable(rejection.body_text())),
    }
}

/// El rol tiene que estar declarado cuando el server conoce los roles (`AK_ROLES_DIR`): una
/// pausa de un rol mal escrito no pausaría nada y parecería que sí.
fn check_role(state: &ApiState, role: &str) -> Result<(), ApiError> {
    if !valid_role(role) {
        return Err(ApiError::BadRequest(
            "rol inválido: 1 a 64 caracteres de [A-Za-z0-9_.-]".to_owned(),
        ));
    }
    if !state.roles.is_empty() && !state.roles.iter().any(|r| r.name == role) {
        return Err(ApiError::NotFound(format!("el rol {role}")));
    }
    Ok(())
}

fn sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

/// Errores de las funciones de la base: estado que no corresponde (23514) → 409, issue que no
/// existe (P0002) → 404, parámetro inválido (22023) → 422.
fn map_db(err: StoreError, conflict: impl FnOnce() -> String) -> ApiError {
    match sqlstate(&err).as_deref() {
        Some("23514") => ApiError::Conflict(conflict()),
        Some("P0002") => ApiError::NotFound("el issue".to_owned()),
        Some("22023") => ApiError::Unprocessable("parámetro inválido".to_owned()),
        _ => err.into(),
    }
}

fn human(who: &Principal) -> HumanId {
    who.owner.clone()
}

async fn issue_dto(pool: &PgPool, who: &Principal, id: IssueId) -> Result<Issue, ApiError> {
    let mut conn = pool.acquire().await?;
    reports::issue_row(&mut conn, who.tenant, id)
        .await?
        .map(Into::into)
        .ok_or_else(|| ApiError::NotFound(format!("el issue {id}")))
}

/// Pausa manual de un rol: nadie toma sus jobs hasta que un humano lo reanude. Idempotente: si
/// ya estaba en pausa manual responde 200 sin crear otra.
#[utoipa::path(
    post, path = "/v1/roles/{name}/pause", tag = "roles",
    params(("name" = String, Path, description = "Rol")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 201, body = RoleControl),
        (status = 200, body = RoleControl, description = "Ya estaba en pausa manual"),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn pause_role(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(role): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<(StatusCode, Json<RoleControl>), ApiError> {
    check_role(&state, &role)?;
    let via = control_body(body)?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let created = pauses::pause_manual(&mut conn, who.tenant, &role, &human(&who), &via)
        .await
        .map_err(|e| map_db(e, String::new))?;
    tracing::info!(%role, key_id = %who.key_id, created, "rol pausado a mano por la API");
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(RoleControl {
            role,
            action: "paused".to_owned(),
            changed: created,
            cleared: 0,
        }),
    ))
}

/// Levanta la pausa manual de un rol. No toca las del breaker (`breaker/reset`) ni las de cuota.
#[utoipa::path(
    post, path = "/v1/roles/{name}/resume", tag = "roles",
    params(("name" = String, Path, description = "Rol")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = RoleControl),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El rol no tiene pausa manual"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn resume_role(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(role): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<RoleControl>, ApiError> {
    check_role(&state, &role)?;
    let via = control_body(body)?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let cleared = pauses::resume_manual(&mut conn, who.tenant, &role, &human(&who), &via)
        .await
        .map_err(|e| map_db(e, || format!("el rol {role} no tiene una pausa manual")))?;
    tracing::info!(%role, key_id = %who.key_id, "rol reanudado a mano por la API");
    Ok(Json(RoleControl {
        role,
        action: "resumed".to_owned(),
        changed: true,
        cleared,
    }))
}

/// Reset del breaker de un rol: levanta sus pausas del breaker (no la manual ni la de cuota).
#[utoipa::path(
    post, path = "/v1/roles/{name}/breaker/reset", tag = "roles",
    params(("name" = String, Path, description = "Rol")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = RoleControl),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El rol no tiene pausas del breaker"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn reset_role_breaker(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(role): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<RoleControl>, ApiError> {
    check_role(&state, &role)?;
    control_body(body)?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let cleared = pauses::reset_breaker(&mut conn, who.tenant, &role, &human(&who))
        .await
        .map_err(|e| map_db(e, || format!("el rol {role} no tiene pausas del breaker")))?;
    tracing::info!(%role, key_id = %who.key_id, cleared, "breaker de rol reseteado por la API");
    Ok(Json(RoleControl {
        role,
        action: "breaker_reset".to_owned(),
        changed: true,
        cleared,
    }))
}

/// Pausa manual de un issue en cola o esperando herramienta (`queued | awaiting_tool → paused`).
#[utoipa::path(
    post, path = "/v1/issues/{id}/pause", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue no está en cola ni esperando herramienta"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn pause_issue(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<Issue>, ApiError> {
    let id = issue_id(&id)?;
    let via = control_body(body)?;
    let current = issue_dto(&state.pool, &who, id).await?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    issues::pause_manual(&mut conn, who.tenant, id, &human(&who), &via)
        .await
        .map_err(|e| {
            map_db(e, || {
                format!(
                    "solo se pausa un issue en cola o esperando herramienta; está {:?}",
                    current.state
                )
            })
        })?;
    tracing::info!(issue_id = %id, key_id = %who.key_id, "issue pausado a mano por la API");
    issue_dto(&state.pool, &who, id).await.map(Json)
}

/// Cancelación manual de un issue esperando herramienta larga (`awaiting_tool → blocked`,
/// motivo `human_cancel`; RH-21). Cierra la herramienta viva como `lost` sin reencolar.
#[utoipa::path(
    post, path = "/v1/issues/{id}/cancel", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue no está esperando una herramienta"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn cancel_issue(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<Issue>, ApiError> {
    let id = issue_id(&id)?;
    let via = control_body(body)?;
    let current = issue_dto(&state.pool, &who, id).await?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    issues::cancel_awaiting_tool(&mut conn, who.tenant, id, &human(&who), &via)
        .await
        .map_err(|e| {
            map_db(e, || {
                format!(
                    "solo se cancela por esta vía un issue esperando herramienta; está {:?}",
                    current.state
                )
            })
        })?;
    tracing::info!(issue_id = %id, key_id = %who.key_id, "issue en awaiting_tool cancelado a mano por la API");
    issue_dto(&state.pool, &who, id).await.map(Json)
}

/// Reanuda un issue con pausa manual (`paused → queued`). Otras pausas: 409.
#[utoipa::path(
    post, path = "/v1/issues/{id}/resume", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue no tiene una pausa manual"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn resume_issue(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<Issue>, ApiError> {
    let id = issue_id(&id)?;
    let via = control_body(body)?;
    issue_dto(&state.pool, &who, id).await?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    issues::resume_manual(&mut conn, who.tenant, id, &human(&who), &via)
        .await
        .map_err(|e| map_db(e, || format!("el issue {id} no tiene una pausa manual")))?;
    tracing::info!(issue_id = %id, key_id = %who.key_id, "issue reanudado a mano por la API");
    issue_dto(&state.pool, &who, id).await.map(Json)
}

/// Reset del breaker de un issue (`paused → queued`, motivo `reset`). La pausa manual no se
/// resetea (se reanuda con `resume`).
#[utoipa::path(
    post, path = "/v1/issues/{id}/breaker/reset", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body(content = Option<ControlRequest>, description = "Canal de origen (auditoría)"),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue no está pausado por el breaker"),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["control"]))
)]
pub async fn reset_issue_breaker(
    CanControl(who): CanControl,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Option<Json<ControlRequest>>, JsonRejection>,
) -> Result<Json<Issue>, ApiError> {
    let id = issue_id(&id)?;
    control_body(body)?;
    // `reset_issue_breaker` no recibe el tenant: el issue se busca antes en el de la key.
    issue_dto(&state.pool, &who, id).await?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    issues::reset_breaker(&mut conn, id, &human(&who))
        .await
        .map_err(|e| {
            map_db(e, || {
                format!("el issue {id} no está pausado por el breaker o el presupuesto")
            })
        })?;
    tracing::info!(issue_id = %id, key_id = %who.key_id, "breaker de issue reseteado por la API");
    issue_dto(&state.pool, &who, id).await.map(Json)
}

/// Presupuestos del tenant con consumo y remanente del período en curso.
#[utoipa::path(
    get, path = "/v1/budgets", tag = "stats",
    responses(
        (status = 200, body = BudgetList),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_budgets(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
) -> Result<Json<BudgetList>, ApiError> {
    let mut conn = state.pool.acquire().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let items = budgets::statuses(&mut conn, Some(who.tenant), now)
        .await?
        .iter()
        .map(|b| Budget {
            id: b.id,
            scope: b.scope.as_str().to_owned(),
            scope_id: b.scope_id.clone(),
            period: b.period.as_str().to_owned(),
            period_start: b.period_start,
            limit_weighted: b.limit_weighted,
            spent_weighted: b.spent_weighted,
            remaining_weighted: b.remaining_weighted(),
            limit_cost_micros: b.limit_cost_micros,
            spent_cost_micros: b.spent_cost_micros,
            soft_pct: b.soft_pct,
            hard_pct: b.hard_pct,
            level: b.level.as_str().to_owned(),
        })
        .collect();
    Ok(Json(BudgetList { items }))
}

/// Comentario humano en un issue (`comment.human`). El router lo suma al issue: sin mención
/// respeta la ventana del rol; con `mention`, despierta como una mención directa. Un reintento
/// del mismo mensaje del canal (`via.conversation` + `via.message`) no duplica el evento.
#[utoipa::path(
    post, path = "/v1/issues/{id}/comments", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body = CreateComment,
    responses(
        (status = 201, body = Comment),
        (status = 200, body = Comment, description = "El mismo mensaje ya estaba registrado"),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue está cerrado"),
        (status = 422, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn create_comment(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Json<CreateComment>, JsonRejection>,
) -> Result<(StatusCode, Json<Comment>), ApiError> {
    let id = issue_id(&id)?;
    let Json(request) = body.map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    let text = request.text.trim();
    if text.is_empty() || text.chars().count() > MAX_COMMENT_CHARS {
        return Err(ApiError::Unprocessable(format!(
            "text es obligatorio (hasta {MAX_COMMENT_CHARS} caracteres)"
        )));
    }
    let via = check_via(request.via.as_ref())?;
    let mut tx = state.pool.begin().await?;
    let issue = reports::issue_row(&mut tx, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("el issue {id}")))?
        .issue;
    if matches!(issue.state, IssueState::Done | IssueState::Failed) {
        return Err(ApiError::Conflict(format!(
            "el issue {id} está cerrado ({:?}): no recibe comentarios",
            issue.state
        )));
    }
    let event_id = EventId::from_uuid(Uuid::now_v7());
    let (source, dedupe) = match &request.via {
        Some(Via {
            channel,
            conversation: Some(conversation),
            message: Some(message),
            ..
        }) => (
            channel_source(channel),
            format!("{channel}:comment:{conversation}:{message}"),
        ),
        Some(Via { channel, .. }) => (channel_source(channel), format!("api:comment:{event_id}")),
        None => (EventSource::Internal, format!("api:comment:{event_id}")),
    };
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    let event = CanonicalEvent {
        id: event_id,
        tenant_id: who.tenant,
        source,
        kind: EventKind::new("comment.human"),
        dedupe_key: DedupeKey::new(dedupe),
        correlation_id: issue.correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: json!({
            "issue_id": id,
            "role": issue.role,
            "text": text,
            "mention": request.mention,
            "by": who.owner.as_str(),
            "key_prefix": who.prefix,
            "via": via,
        }),
        raw_ref: RawRef::new(format!("api:issues/{id}/comments/{event_id}")),
    };
    let appended = events::append(&mut tx, &event).await?;
    tx.commit().await?;
    let (status, created) = match appended {
        AppendOutcome::Inserted { .. } => (StatusCode::CREATED, true),
        AppendOutcome::Duplicate { .. } => (StatusCode::OK, false),
    };
    tracing::info!(issue_id = %id, key_id = %who.key_id, created, mention = request.mention, "comentario humano registrado");
    Ok((
        status,
        Json(Comment {
            event_id: appended.id().as_uuid(),
            seq: appended.seq(),
            issue_id: id.as_uuid(),
            created,
        }),
    ))
}

fn channel_source(channel: &str) -> EventSource {
    match channel {
        "teams" => EventSource::Teams,
        _ => EventSource::Slack,
    }
}

/// Cuerpo de `POST /v1/platform/halt` (ADR-0075 §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformHaltRequest {
    /// Motivo obligatorio de la parada (1 a 500 caracteres tras recortar espacios).
    pub reason: String,
    pub via: Option<Via>,
}

/// Cuerpo opcional de `POST /v1/platform/resume` (ADR-0075 §7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlatformResumeRequest {
    /// Motivo opcional de la reanudación (1 a 500 caracteres si se envía).
    pub reason: Option<String>,
    pub via: Option<Via>,
}

/// Respuesta de `POST /v1/platform/halt` (ADR-0075 §7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlatformHaltResponse {
    pub halted: bool,
    pub changed: bool,
    pub halt_id: Uuid,
    pub seq: i64,
    pub reason: String,
    pub by: String,
    /// Prefijo de la API key; `null` si la parada activa vino por `--direct`.
    pub key_prefix: Option<String>,
    pub at: DateTime<Utc>,
}

/// Respuesta de `POST /v1/platform/resume` (ADR-0075 §7). Idempotente: con `changed == false`
/// cuando nunca hubo parada, los campos opcionales quedan en `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlatformResumeResponse {
    pub halted: bool,
    pub changed: bool,
    pub halt_id: Option<Uuid>,
    pub seq: Option<i64>,
    pub reason: Option<String>,
    pub by: Option<String>,
    pub key_prefix: Option<String>,
    pub at: Option<DateTime<Utc>>,
}

/// Mapea errores de `halt_platform_with_key` / `resume_platform_with_key`:
/// - `42501` por falta de scope `operate` → 403 (`insufficient_scope`);
/// - `42501` por key inválida o revocada entre la autenticación y la llamada → 401 (`invalid_credentials`);
/// - `22023` (`invalid_parameter_value`) → 422 (`invalid_body`);
/// - cualquier otro error de Postgres → 500 (`internal`).
fn map_platform_halt_sqlstate(code: Option<&str>, message: &str) -> Option<ApiError> {
    match code {
        Some("42501") if message.contains("scope operate") => Some(ApiError::Forbidden("operate")),
        Some("42501") if message.contains("prueba la identidad") => {
            Some(ApiError::InvalidCredentials)
        }
        Some("22023") => Some(ApiError::Unprocessable("parámetro inválido".to_owned())),
        _ => None,
    }
}

/// Convierte el error SQL real de `halt_platform_with_key` / `resume_platform_with_key` en
/// `ApiError`. Pública para que los tests de integración la aten a los errores reales de Postgres.
pub fn map_platform_halt_db(err: StoreError) -> ApiError {
    if let StoreError::Db(ref db) = err
        && let Some(db_err) = db.as_database_error()
        && let Some(mapped) = map_platform_halt_sqlstate(db_err.code().as_deref(), db_err.message())
    {
        return mapped;
    }
    err.into()
}

/// Parada de emergencia de la plataforma para el tenant de la key (ADR-0075 §7). Idempotente:
/// repetirla responde 200 con `changed: false` sin duplicar fila ni evento.
#[utoipa::path(
    post, path = "/v1/platform/halt", tag = "platform",
    request_body = PlatformHaltRequest,
    responses(
        (status = 200, body = PlatformHaltResponse),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn halt_platform(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    body: Result<Json<PlatformHaltRequest>, JsonRejection>,
) -> Result<Json<PlatformHaltResponse>, ApiError> {
    let Json(request) = body.map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    let reason = request.reason.trim();
    if reason.is_empty() || reason.chars().count() > MAX_HALT_REASON_CHARS {
        return Err(ApiError::Unprocessable(format!(
            "reason es obligatorio (1 a {MAX_HALT_REASON_CHARS} caracteres)"
        )));
    }
    let via = check_via(request.via.as_ref())?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let outcome =
        platform_halts::halt_with_key(&mut conn, &who.prefix, who.proof.expose(), reason, &via)
            .await
            .map_err(map_platform_halt_db)?;
    let (active_reason, by, key_prefix) = if outcome.changed {
        (
            reason.to_owned(),
            who.owner.as_str().to_owned(),
            Some(who.prefix.clone()),
        )
    } else {
        match platform_halts::latest(&mut conn, who.tenant).await? {
            Some(last) => (
                last.reason.unwrap_or_else(|| reason.to_owned()),
                last.human.as_str().to_owned(),
                last.key_prefix,
            ),
            None => (
                reason.to_owned(),
                who.owner.as_str().to_owned(),
                Some(who.prefix.clone()),
            ),
        }
    };
    if let Some(metrics) = &state.metrics {
        metrics.set_platform_halted(&who.tenant.as_uuid().to_string(), true);
    }
    tracing::info!(
        key_id = %who.key_id,
        halt_id = %outcome.halt_id,
        changed = outcome.changed,
        "parada de emergencia activada por la API"
    );
    Ok(Json(PlatformHaltResponse {
        halted: true,
        changed: outcome.changed,
        halt_id: outcome.halt_id,
        seq: outcome.seq,
        reason: active_reason,
        by,
        key_prefix,
        at: outcome.halted_at,
    }))
}

/// Reanuda la plataforma para el tenant de la key tras una parada de emergencia (ADR-0075 §7).
/// Idempotente: si ya estaba operativa responde 200 con `changed: false`.
#[utoipa::path(
    post, path = "/v1/platform/resume", tag = "platform",
    request_body(content = Option<PlatformResumeRequest>, description = "Motivo y canal opcionales"),
    responses(
        (status = 200, body = PlatformResumeResponse),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 422, body = ErrorBody),
        (status = 503, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn resume_platform(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    body: Result<Option<Json<PlatformResumeRequest>>, JsonRejection>,
) -> Result<Json<PlatformResumeResponse>, ApiError> {
    let request = match body {
        Ok(Some(Json(req))) => req,
        Ok(None) => PlatformResumeRequest::default(),
        Err(rejection) => return Err(ApiError::Unprocessable(rejection.body_text())),
    };
    let reason = match request.reason.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().count() > MAX_HALT_REASON_CHARS {
                return Err(ApiError::Unprocessable(format!(
                    "reason debe tener entre 1 y {MAX_HALT_REASON_CHARS} caracteres"
                )));
            }
            Some(trimmed)
        }
        None => None,
    };
    let via = check_via(request.via.as_ref())?;
    let pool = operator(&state)?;
    let mut conn = pool.acquire().await?;
    let outcome =
        platform_halts::resume_with_key(&mut conn, &who.prefix, who.proof.expose(), reason, &via)
            .await
            .map_err(map_platform_halt_db)?;
    let (resumed_reason, by, key_prefix) = if outcome.changed {
        (
            reason.map(str::to_owned),
            Some(who.owner.as_str().to_owned()),
            Some(who.prefix.clone()),
        )
    } else if outcome.halt_id.is_some() {
        match platform_halts::latest(&mut conn, who.tenant).await? {
            Some(last) => (
                last.reason,
                Some(last.human.as_str().to_owned()),
                last.key_prefix,
            ),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    if let Some(metrics) = &state.metrics {
        metrics.set_platform_halted(&who.tenant.as_uuid().to_string(), false);
    }
    tracing::info!(
        key_id = %who.key_id,
        halt_id = ?outcome.halt_id,
        changed = outcome.changed,
        "parada de emergencia levantada por la API"
    );
    Ok(Json(PlatformResumeResponse {
        halted: false,
        changed: outcome.changed,
        halt_id: outcome.halt_id,
        seq: outcome.seq,
        reason: resumed_reason,
        by,
        key_prefix,
        at: outcome.resumed_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_halt_sqlstate_maps_42501_and_22023() {
        assert!(matches!(
            map_platform_halt_sqlstate(
                Some("42501"),
                "halt_platform_with_key: la key no prueba la identidad"
            ),
            Some(ApiError::InvalidCredentials)
        ));
        assert!(matches!(
            map_platform_halt_sqlstate(
                Some("42501"),
                "resume_platform_with_key: la key no tiene el scope operate"
            ),
            Some(ApiError::Forbidden("operate"))
        ));
        assert!(matches!(
            map_platform_halt_sqlstate(Some("22023"), "motivo inválido"),
            Some(ApiError::Unprocessable(_))
        ));
        assert!(
            map_platform_halt_sqlstate(Some("42501"), "permission denied for function").is_none()
        );
    }
}
