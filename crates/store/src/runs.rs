//! Repositorio de corridas. Una corrida termina una sola vez (`end`) y ahí se registra si el
//! issue avanzó (E2-S5, insumo del breaker E5-S3).

use ak_domain::{IssueId, IssueState, JobId, RunEvent, RunId, RunState, StateMachine, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::{StoreError, codec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Completed,
    AwaitingApproval,
    Failed,
    AbortedBudget,
    InfraFailure,
    LeaseExpired,
    Cancelled,
}

impl RunOutcome {
    const fn as_db(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Failed => "failed",
            Self::AbortedBudget => "aborted_budget",
            Self::InfraFailure => "infra_failure",
            Self::LeaseExpired => "lease_expired",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "completed" => Self::Completed,
            "awaiting_approval" => Self::AwaitingApproval,
            "failed" => Self::Failed,
            "aborted_budget" => Self::AbortedBudget,
            "infra_failure" => Self::InfraFailure,
            "lease_expired" => Self::LeaseExpired,
            "cancelled" => Self::Cancelled,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "run_outcome",
                    value: value.to_string(),
                });
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRun {
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub issue_state_at_start: IssueState,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    pub id: RunId,
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub state: RunState,
    pub issue_state_at_start: IssueState,
    /// `None` mientras la corrida no terminó.
    pub progressed: Option<bool>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub outcome: Option<RunOutcome>,
}

/// Cómo terminó una corrida: resultado, momento y estado del issue al cerrarla.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunEnd {
    pub outcome: RunOutcome,
    pub ended_at: DateTime<Utc>,
    pub issue_state: IssueState,
}

pub async fn insert(conn: &mut PgConnection, run: &NewRun) -> Result<RunRecord, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at)
         VALUES ($1, $2, $3, $4, $5, $6::issue_state, $7)
         RETURNING {COLUMNS}"
    ))
    .bind(run.tenant_id.as_uuid())
    .bind(run.job_id.as_uuid())
    .bind(run.issue_id.as_uuid())
    .bind(&run.role)
    .bind(&run.worker_id)
    .bind(codec::issue_state(run.issue_state_at_start))
    .bind(run.started_at)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

pub async fn get(conn: &mut PgConnection, id: RunId) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM runs WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// La corrida sin terminar del job, si la hay (a lo sumo una por índice único).
pub async fn active_for_job(
    conn: &mut PgConnection,
    job_id: JobId,
) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM runs WHERE job_id = $1 AND ended_at IS NULL"
    ))
    .bind(job_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Corridas abiertas desde `since` (todas, de cualquier worker). Base del tope diario del
/// worker: cuenta lo que ya se gastó aunque el proceso se haya reiniciado.
pub async fn count_started_since(
    conn: &mut PgConnection,
    since: DateTime<Utc>,
) -> Result<i64, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE started_at >= $1")
            .bind(since)
            .fetch_one(conn)
            .await?,
    )
}

/// Corrida que puede necesitar recuperación (ADR-0018): abierta, o reciente y sin asiento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCandidate {
    pub run_id: RunId,
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    pub ended: bool,
    pub has_ledger: bool,
    /// El job sigue `leased` (para una corrida abierta, el lease es el de esta corrida).
    pub job_leased: bool,
    pub job_worker_id: Option<String>,
    pub lease_until: Option<DateTime<Utc>>,
    /// `lease_until` ya pasó según el reloj de la base.
    pub lease_expired: bool,
}

/// Registra dónde quedó el spool local de la corrida (`<host>:<directorio>`, ADR-0018).
pub async fn set_spool_ref(
    conn: &mut PgConnection,
    id: RunId,
    spool_ref: &str,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET spool_ref = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(spool_ref)
        .execute(conn)
        .await?;
    Ok(())
}

/// Registra el hash de L0 de la corrida (E10-S1, ADR-0025). Es de escritura única: un trigger
/// rechaza cambiarlo una vez registrado (repetir el mismo valor es inocuo).
pub async fn set_l0_hash(
    conn: &mut PgConnection,
    id: RunId,
    l0_hash: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET l0_hash = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(l0_hash)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Hash de L0 registrado para la corrida, si lo hay.
pub async fn l0_hash(conn: &mut PgConnection, id: RunId) -> Result<Option<String>, StoreError> {
    Ok(
        sqlx::query_scalar::<_, Option<String>>("SELECT l0_hash FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// Corridas con spool en `spool_ref` que pueden necesitar recuperación, de la más vieja a la
/// más nueva: abiertas, de la última semana sin ningún asiento, o cerradas por lease vencido
/// en la última hora (su CLI puede seguir viva). Solo las de este host y directorio: las de
/// otros no ocupan el lote.
pub async fn recovery_candidates(
    conn: &mut PgConnection,
    spool_ref: &str,
    limit: i64,
) -> Result<Vec<RecoveryCandidate>, StoreError> {
    let rows = sqlx::query(
        "SELECT r.id, r.tenant_id, r.job_id, r.issue_id, r.role,
            r.ended_at IS NOT NULL AS ended,
            EXISTS (SELECT 1 FROM ledger_entries l WHERE l.run_id = r.id) AS has_ledger,
            j.state = 'leased' AS job_leased, j.worker_id, j.lease_until,
            COALESCE(j.lease_until < now(), false) AS lease_expired
         FROM runs r JOIN jobs j ON j.id = r.job_id
         WHERE r.spool_ref = $1
           AND (r.ended_at IS NULL
                OR (r.started_at > now() - interval '7 days'
                    AND NOT EXISTS (SELECT 1 FROM ledger_entries l WHERE l.run_id = r.id))
                OR (r.outcome = 'lease_expired' AND r.ended_at > now() - interval '1 hour'))
         ORDER BY r.started_at, r.id
         LIMIT $2",
    )
    .bind(spool_ref)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RecoveryCandidate {
                run_id: RunId::from_uuid(row.try_get("id")?),
                tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
                job_id: JobId::from_uuid(row.try_get("job_id")?),
                issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
                role: row.try_get("role")?,
                ended: row.try_get("ended")?,
                has_ledger: row.try_get("has_ledger")?,
                job_leased: row.try_get("job_leased")?,
                job_worker_id: row.try_get("worker_id")?,
                lease_until: row.try_get("lease_until")?,
                lease_expired: row.try_get("lease_expired")?,
            })
        })
        .collect()
}

/// Transición no terminal (`start`, `await_tool`, `tool_returned`). Las terminales van por `end`.
pub async fn apply(
    conn: &mut PgConnection,
    id: RunId,
    event: RunEvent,
) -> Result<RunState, StoreError> {
    let next = lock_state(conn, id).await?.apply(event)?;
    if next.is_terminal() {
        return Err(StoreError::Invalid(
            "una transición terminal de la corrida va por runs::end",
        ));
    }
    sqlx::query("UPDATE runs SET state = $2::run_state WHERE id = $1")
        .bind(id.as_uuid())
        .bind(codec::run_state(next))
        .execute(conn)
        .await?;
    Ok(next)
}

/// Transición terminal: fija resultado, fin y `progressed` (el issue terminó en otro estado
/// que el del arranque).
pub async fn end(
    conn: &mut PgConnection,
    id: RunId,
    event: RunEvent,
    end: RunEnd,
) -> Result<RunRecord, StoreError> {
    let next = lock_state(conn, id).await?.apply(event)?;
    if !next.is_terminal() {
        return Err(StoreError::Invalid(
            "runs::end exige una transición terminal",
        ));
    }
    let row = sqlx::query(&format!(
        "UPDATE runs SET state = $2::run_state, outcome = $3::run_outcome, ended_at = $4,
            progressed = issue_state_at_start <> $5::issue_state
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id.as_uuid())
    .bind(codec::run_state(next))
    .bind(end.outcome.as_db())
    .bind(end.ended_at)
    .bind(codec::issue_state(end.issue_state))
    .fetch_one(conn)
    .await?;
    decode(&row)
}

async fn lock_state(conn: &mut PgConnection, id: RunId) -> Result<RunState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT state::text FROM runs WHERE id = $1 FOR UPDATE")
        .bind(id.as_uuid())
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        })?;
    codec::parse_run_state(&state)
}

pub(crate) const COLUMNS: &str =
    "id, tenant_id, job_id, issue_id, role, worker_id, state::text AS state,
    issue_state_at_start::text AS issue_state_at_start, progressed, started_at, ended_at,
    outcome::text AS outcome";

pub(crate) fn decode(row: &sqlx::postgres::PgRow) -> Result<RunRecord, StoreError> {
    let state: String = row.try_get("state")?;
    let at_start: String = row.try_get("issue_state_at_start")?;
    let outcome: Option<String> = row.try_get("outcome")?;
    Ok(RunRecord {
        id: RunId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        job_id: JobId::from_uuid(row.try_get("job_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        role: row.try_get("role")?,
        worker_id: row.try_get("worker_id")?,
        state: codec::parse_run_state(&state)?,
        issue_state_at_start: codec::parse_issue_state(&at_start)?,
        progressed: row.try_get("progressed")?,
        started_at: row.try_get("started_at")?,
        ended_at: row.try_get("ended_at")?,
        outcome: outcome.as_deref().map(RunOutcome::parse).transpose()?,
    })
}
