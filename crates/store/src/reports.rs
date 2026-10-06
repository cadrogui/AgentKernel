//! Lecturas de solo consulta para operadores (`akctl status`). No cambian estado: los
//! estados salen como texto de Postgres, sin pasar por las máquinas del dominio.

use ak_domain::{IssueId, RunId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateCount {
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueSummary {
    pub id: IssueId,
    pub title: String,
    pub role: String,
    pub state: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub block_reason: Option<String>,
    pub pause_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub id: RunId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub state: String,
    pub outcome: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// Issues por estado, en el orden del enum de Postgres.
pub async fn issue_counts(conn: &mut PgConnection) -> Result<Vec<StateCount>, StoreError> {
    let rows = sqlx::query(
        "SELECT state::text AS state, count(*) AS n FROM issues GROUP BY state ORDER BY state",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(StateCount {
                state: row.try_get("state")?,
                count: row.try_get("n")?,
            })
        })
        .collect()
}

/// Los últimos issues creados.
pub async fn recent_issues(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, title, role, state::text AS state, attempts, max_attempts,
            block_reason::text AS block_reason, pause_reason::text AS pause_reason
         FROM issues ORDER BY created_at DESC, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(IssueSummary {
                id: IssueId::from_uuid(row.try_get("id")?),
                title: row.try_get("title")?,
                role: row.try_get("role")?,
                state: row.try_get("state")?,
                attempts: row.try_get("attempts")?,
                max_attempts: row.try_get("max_attempts")?,
                block_reason: row.try_get("block_reason")?,
                pause_reason: row.try_get("pause_reason")?,
            })
        })
        .collect()
}

/// Las últimas corridas, de la más nueva a la más vieja.
pub async fn recent_runs(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<RunSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, issue_id, role, worker_id, state::text AS state, outcome::text AS outcome,
            started_at, ended_at
         FROM runs ORDER BY started_at DESC, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RunSummary {
                id: RunId::from_uuid(row.try_get("id")?),
                issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
                role: row.try_get("role")?,
                worker_id: row.try_get("worker_id")?,
                state: row.try_get("state")?,
                outcome: row.try_get("outcome")?,
                started_at: row.try_get("started_at")?,
                ended_at: row.try_get("ended_at")?,
            })
        })
        .collect()
}
