//! Mapeo hilo↔issue de los canales (E7-S1, ADR-0027). Inmutable: se crea una vez, solo por
//! `bind_channel_thread` (allowlist del tenant + evento de auditoría), y se lee.

use ak_domain::{IssueId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRecord {
    pub issue_id: IssueId,
    pub channel: String,
    pub conversation: String,
    pub thread: String,
    pub created_at: DateTime<Utc>,
}

/// Resultado de asociar un hilo a un issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bind {
    /// No había mapeo y se creó.
    Created(ThreadRecord),
    /// Ya existía exactamente el mismo mapeo (reintento idempotente).
    Existing(ThreadRecord),
    /// El issue ya tiene otro hilo en ese canal, o el hilo ya es de otro issue.
    Conflict,
    /// El issue no existe en el tenant.
    IssueNotFound,
    /// La conversación no está en la allowlist del tenant.
    NotAllowed,
}

fn decode(row: &sqlx::postgres::PgRow) -> Result<ThreadRecord, StoreError> {
    Ok(ThreadRecord {
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        channel: row.try_get("channel")?,
        conversation: row.try_get("conversation")?,
        thread: row.try_get("thread")?,
        created_at: row.try_get("created_at")?,
    })
}

const SELECT: &str =
    "SELECT issue_id, channel, conversation, thread, created_at FROM channel_threads";

pub async fn get(
    conn: &mut PgConnection,
    tenant: TenantId,
    issue: IssueId,
    channel: &str,
) -> Result<Option<ThreadRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "{SELECT} WHERE tenant_id = $1 AND issue_id = $2 AND channel = $3"
    ))
    .bind(tenant.as_uuid())
    .bind(issue.as_uuid())
    .bind(channel)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// El issue de un hilo (búsqueda inversa, E7-S4): el texto libre de un hilo llega con la
/// conversación y el `ts` raíz, no con el issue.
pub async fn find_by_thread(
    conn: &mut PgConnection,
    tenant: TenantId,
    channel: &str,
    conversation: &str,
    thread: &str,
) -> Result<Option<ThreadRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "{SELECT} WHERE tenant_id = $1 AND channel = $2 AND conversation = $3 AND thread = $4"
    ))
    .bind(tenant.as_uuid())
    .bind(channel)
    .bind(conversation)
    .bind(thread)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Asocia el hilo al issue por `bind_channel_thread`: el issue tiene que ser del tenant y la
/// conversación estar en su allowlist; el alta deja `channel.thread_bound` con `by`. Un mapeo
/// igual devuelve `Existing`, y uno que choca, `Conflict` (sin pisar nada).
pub async fn bind(
    conn: &mut PgConnection,
    tenant: TenantId,
    issue: IssueId,
    channel: &str,
    conversation: &str,
    thread: &str,
    by: &str,
) -> Result<Bind, StoreError> {
    let outcome: String = sqlx::query_scalar("SELECT bind_channel_thread($1, $2, $3, $4, $5, $6)")
        .bind(tenant.as_uuid())
        .bind(issue.as_uuid())
        .bind(channel)
        .bind(conversation)
        .bind(thread)
        .bind(by)
        .fetch_one(&mut *conn)
        .await?;
    let wrap: fn(ThreadRecord) -> Bind = match outcome.as_str() {
        "created" => Bind::Created,
        "existing" => Bind::Existing,
        "conflict" => return Ok(Bind::Conflict),
        "issue_not_found" => return Ok(Bind::IssueNotFound),
        "not_allowed" => return Ok(Bind::NotAllowed),
        other => {
            return Err(StoreError::Corrupt {
                column: "bind_channel_thread",
                value: other.to_owned(),
            });
        }
    };
    get(conn, tenant, issue, channel)
        .await?
        .map(wrap)
        .ok_or(StoreError::Invalid("bind_channel_thread sin fila"))
}

/// Agrega una conversación a la allowlist del tenant. Solo con el rol administrativo
/// (ADR-0024); la app recibe 42501.
pub async fn allow(
    conn: &mut PgConnection,
    tenant: TenantId,
    channel: &str,
    conversation: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO channel_allowlist (tenant_id, channel, conversation) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(tenant.as_uuid())
    .bind(channel)
    .bind(conversation)
    .execute(conn)
    .await?;
    Ok(())
}
