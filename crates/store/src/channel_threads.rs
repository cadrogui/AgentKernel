//! Mapeo hilo↔issue de los canales (E7-S1, ADR-0027). Inmutable: se crea una vez y se lee;
//! la aplicación no tiene UPDATE ni DELETE sobre `channel_threads`.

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

/// Asocia el hilo al issue. El issue tiene que ser del tenant; si ya hay un mapeo igual devuelve
/// `Existing`, y si choca con otro, `Conflict` (sin pisar nada).
pub async fn bind(
    conn: &mut PgConnection,
    tenant: TenantId,
    issue: IssueId,
    channel: &str,
    conversation: &str,
    thread: &str,
) -> Result<Bind, StoreError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM issues WHERE id = $1 AND tenant_id = $2)")
            .bind(issue.as_uuid())
            .bind(tenant.as_uuid())
            .fetch_one(&mut *conn)
            .await?;
    if !exists {
        return Ok(Bind::IssueNotFound);
    }
    let inserted = sqlx::query(
        "INSERT INTO channel_threads (tenant_id, issue_id, channel, conversation, thread)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT DO NOTHING
         RETURNING issue_id, channel, conversation, thread, created_at",
    )
    .bind(tenant.as_uuid())
    .bind(issue.as_uuid())
    .bind(channel)
    .bind(conversation)
    .bind(thread)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(row) = inserted {
        return Ok(Bind::Created(decode(&row)?));
    }
    match get(conn, tenant, issue, channel).await? {
        Some(record) if record.conversation == conversation && record.thread == thread => {
            Ok(Bind::Existing(record))
        }
        _ => Ok(Bind::Conflict),
    }
}
