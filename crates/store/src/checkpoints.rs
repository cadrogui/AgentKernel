//! Checkpoints de corrida (E7-S7, ADR-0033 §4, ADR-0053): una fila append-only por
//! `AK-CHECKPOINT` aceptado. El texto es dato de terceros, ya redactado y acotado por el
//! driver; la base vuelve a acotar largo, controles, orden y tope por corrida.

use ak_domain::{IssueId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub tenant_id: TenantId,
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub seq: i16,
    pub text: String,
    pub created_at: DateTime<Utc>,
}

/// Guarda el checkpoint `seq` de la corrida (abierta). La base exige `seq` = último + 1 y copia
/// tenant e issue de la corrida.
pub async fn insert(
    conn: &mut PgConnection,
    run_id: RunId,
    seq: i16,
    text: &str,
) -> Result<CheckpointRecord, StoreError> {
    let (tenant, issue, created_at): (uuid::Uuid, uuid::Uuid, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO run_checkpoints (tenant_id, run_id, issue_id, seq, text)
         SELECT r.tenant_id, r.id, r.issue_id, $2, $3 FROM runs r WHERE r.id = $1
         RETURNING tenant_id, issue_id, created_at",
    )
    .bind(run_id.as_uuid())
    .bind(seq)
    .bind(text)
    .fetch_one(conn)
    .await?;
    Ok(CheckpointRecord {
        tenant_id: TenantId::from_uuid(tenant),
        run_id,
        issue_id: IssueId::from_uuid(issue),
        seq,
        text: text.to_owned(),
        created_at,
    })
}

/// Checkpoints de la corrida, en orden.
pub async fn for_run(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Vec<CheckpointRecord>, StoreError> {
    let rows: Vec<(uuid::Uuid, uuid::Uuid, i16, String, DateTime<Utc>)> = sqlx::query_as(
        "SELECT tenant_id, issue_id, seq, text, created_at FROM run_checkpoints
         WHERE run_id = $1 ORDER BY seq",
    )
    .bind(run_id.as_uuid())
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(tenant, issue, seq, text, created_at)| CheckpointRecord {
            tenant_id: TenantId::from_uuid(tenant),
            run_id,
            issue_id: IssueId::from_uuid(issue),
            seq,
            text,
            created_at,
        })
        .collect())
}

/// Último checkpoint de la corrida terminada más reciente del issue, sin contar `exclude` (la
/// corrida en curso): el rastro para el wake siguiente. Si esa corrida no dejó ninguno, `None`
/// (un checkpoint de una corrida más vieja ya no describe dónde quedó el trabajo).
pub async fn last_for_issue(
    conn: &mut PgConnection,
    issue: IssueId,
    exclude: RunId,
) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT c.text FROM run_checkpoints c
         WHERE c.run_id = (
             SELECT r.id FROM runs r
             WHERE r.issue_id = $1 AND r.id <> $2 AND r.ended_at IS NOT NULL
             ORDER BY r.started_at DESC, r.id DESC
             LIMIT 1)
         ORDER BY c.seq DESC
         LIMIT 1",
    )
    .bind(issue.as_uuid())
    .bind(exclude.as_uuid())
    .fetch_optional(conn)
    .await?)
}
