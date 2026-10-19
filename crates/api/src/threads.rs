//! Mapeo hilo↔issue de los canales (E7-S1, ADR-0027). Lo usan los adaptadores de Slack y Teams
//! para mandar las actualizaciones de un issue a su hilo y no al canal.

use ak_domain::IssueId;
use ak_store::channel_threads::{self, Bind, ThreadRecord};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanOperate, CanRead};
use crate::error::{ApiError, ErrorBody};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Channel)]
pub enum ChannelDto {
    Slack,
    Teams,
}

impl ChannelDto {
    fn as_db(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Teams => "teams",
        }
    }

    fn parse(raw: &str) -> Result<Self, ApiError> {
        match raw {
            "slack" => Ok(Self::Slack),
            "teams" => Ok(Self::Teams),
            _ => Err(ApiError::BadRequest(format!(
                "canal desconocido {raw:?}: slack o teams"
            ))),
        }
    }
}

/// Hilo de un issue en un canal. En Slack, `conversation` es el id del canal y `thread` el `ts`
/// del mensaje raíz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ChannelThread {
    pub issue_id: Uuid,
    pub channel: ChannelDto,
    pub conversation: String,
    pub thread: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindThread {
    pub conversation: String,
    pub thread: String,
}

fn to_dto(record: ThreadRecord, channel: ChannelDto) -> ChannelThread {
    ChannelThread {
        issue_id: record.issue_id.as_uuid(),
        channel,
        conversation: record.conversation,
        thread: record.thread,
        created_at: record.created_at,
    }
}

fn valid_ref(value: &str) -> bool {
    (1..=200).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@-".contains(&b))
}

fn issue_id(raw: &str) -> Result<IssueId, ApiError> {
    raw.parse::<Uuid>()
        .map(IssueId::from_uuid)
        .map_err(|_| ApiError::BadRequest("id inválido: no es un uuid".to_owned()))
}

#[utoipa::path(
    get, path = "/v1/issues/{id}/threads/{channel}", tag = "issues",
    params(
        ("id" = Uuid, Path, description = "Id del issue"),
        ("channel" = ChannelDto, Path, description = "Canal"),
    ),
    responses(
        (status = 200, body = ChannelThread),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_thread(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path((id, channel)): Path<(String, String)>,
) -> Result<Json<ChannelThread>, ApiError> {
    let id = issue_id(&id)?;
    let channel = ChannelDto::parse(&channel)?;
    let mut conn = state.pool.acquire().await?;
    channel_threads::get(&mut conn, who.tenant, id, channel.as_db())
        .await?
        .map(|record| Json(to_dto(record, channel)))
        .ok_or_else(|| {
            ApiError::NotFound(format!("un hilo de {} para el issue {id}", channel.as_db()))
        })
}

/// Asocia un hilo a un issue. La conversación tiene que estar en la allowlist del tenant (si no,
/// 422) y el alta deja `channel.thread_bound` en el log. Idempotente: el mismo mapeo responde
/// 200; otro hilo para el mismo issue y canal (o el mismo hilo para otro issue) responde 409 sin
/// pisar nada.
#[utoipa::path(
    put, path = "/v1/issues/{id}/threads/{channel}", tag = "issues",
    params(
        ("id" = Uuid, Path, description = "Id del issue"),
        ("channel" = ChannelDto, Path, description = "Canal"),
    ),
    request_body = BindThread,
    responses(
        (status = 200, body = ChannelThread),
        (status = 201, body = ChannelThread),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody),
        (status = 422, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn bind_thread(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    Path((id, channel)): Path<(String, String)>,
    request: Result<Json<BindThread>, JsonRejection>,
) -> Result<(StatusCode, Json<ChannelThread>), ApiError> {
    let id = issue_id(&id)?;
    let channel = ChannelDto::parse(&channel)?;
    let Json(request) = request.map_err(|e| ApiError::Unprocessable(e.body_text()))?;
    if !valid_ref(&request.conversation) || !valid_ref(&request.thread) {
        return Err(ApiError::Unprocessable(
            "conversation y thread: 1 a 200 caracteres de [A-Za-z0-9._:@-]".to_owned(),
        ));
    }
    let mut conn = state.pool.acquire().await?;
    match channel_threads::bind(
        &mut conn,
        who.tenant,
        id,
        channel.as_db(),
        &request.conversation,
        &request.thread,
        &format!("api:{} (key {})", who.owner.as_str(), who.prefix),
    )
    .await?
    {
        Bind::Created(record) => Ok((StatusCode::CREATED, Json(to_dto(record, channel)))),
        Bind::Existing(record) => Ok((StatusCode::OK, Json(to_dto(record, channel)))),
        Bind::Conflict => Err(ApiError::Conflict(format!(
            "el issue {id} ya tiene otro hilo de {}, o ese hilo es de otro issue",
            channel.as_db()
        ))),
        Bind::IssueNotFound => Err(ApiError::NotFound(format!("el issue {id}"))),
        Bind::NotAllowed => Err(ApiError::Unprocessable(format!(
            "la conversación {} no está en la allowlist de {} del tenant",
            request.conversation,
            channel.as_db()
        ))),
    }
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ThreadLookup {
    /// Conversación (en Slack, el id del canal).
    pub conversation: String,
    /// Hilo (en Slack, el `ts` del mensaje raíz).
    pub thread: String,
}

/// Búsqueda inversa: el issue asociado a un hilo (E7-S4). La usa el adaptador para convertir el
/// texto libre de un hilo en un comentario del issue, también después de un reinicio.
#[utoipa::path(
    get, path = "/v1/threads/{channel}", tag = "issues",
    params(("channel" = ChannelDto, Path, description = "Canal"), ThreadLookup),
    responses(
        (status = 200, body = ChannelThread),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn find_thread(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(channel): Path<String>,
    lookup: Result<Query<ThreadLookup>, QueryRejection>,
) -> Result<Json<ChannelThread>, ApiError> {
    let channel = ChannelDto::parse(&channel)?;
    let Query(lookup) = lookup.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    if !valid_ref(&lookup.conversation) || !valid_ref(&lookup.thread) {
        return Err(ApiError::BadRequest(
            "conversation y thread: 1 a 200 caracteres de [A-Za-z0-9._:@-]".to_owned(),
        ));
    }
    let mut conn = state.pool.acquire().await?;
    channel_threads::find_by_thread(
        &mut conn,
        who.tenant,
        channel.as_db(),
        &lookup.conversation,
        &lookup.thread,
    )
    .await?
    .map(|record| Json(to_dto(record, channel)))
    .ok_or_else(|| ApiError::NotFound(format!("un issue con ese hilo de {}", channel.as_db())))
}
