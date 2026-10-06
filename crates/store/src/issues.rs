//! Repositorio de issues. El estado solo cambia con `apply`, que valida con `ak-domain`.

use ak_domain::{
    CorrelationId, EventId, IssueEvent, IssueId, IssueState, RiskClass, StateMachine, TenantId,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{StoreError, codec};

/// Por qué un issue volvió a `queued` sin evento nuevo (E2-S5). Se registra en la transición y
/// se consume al crear el job; sin motivo ni evento nuevo, un issue `queued` no despierta a nadie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequeueReason {
    ApprovalGranted,
    RecoverableFailure,
    Reset,
    Reopen,
}

impl RequeueReason {
    pub(crate) const fn as_db(self) -> &'static str {
        match self {
            Self::ApprovalGranted => "approval_granted",
            Self::RecoverableFailure => "recoverable_failure",
            Self::Reset => "reset",
            Self::Reopen => "reopen",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "approval_granted" => Self::ApprovalGranted,
            "recoverable_failure" => Self::RecoverableFailure,
            "reset" => Self::Reset,
            "reopen" => Self::Reopen,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "requeue_reason",
                    value: value.to_string(),
                });
            }
        })
    }

    /// Motivo que deja el evento al entrar a `queued`, si deja alguno.
    const fn from_event(event: IssueEvent) -> Option<Self> {
        match event {
            IssueEvent::ApprovalGranted => Some(Self::ApprovalGranted),
            IssueEvent::RecoverableFailure => Some(Self::RecoverableFailure),
            IssueEvent::Reset => Some(Self::Reset),
            IssueEvent::Reopen => Some(Self::Reopen),
            IssueEvent::MarkActionable
            | IssueEvent::Lease
            | IssueEvent::RunFinished
            | IssueEvent::ReleaseLease
            | IssueEvent::RequestApproval
            | IssueEvent::ApprovalDenied
            | IssueEvent::VerificationPassed
            | IssueEvent::AttemptsExhausted
            | IssueEvent::PendingEvents
            | IssueEvent::Pause
            | IssueEvent::Block => None,
        }
    }

    /// Cuenta como corrida verificada (`issues.attempts + 1`, ADR-0014).
    const fn counts_attempt(event: IssueEvent) -> bool {
        match event {
            IssueEvent::RecoverableFailure | IssueEvent::AttemptsExhausted => true,
            IssueEvent::MarkActionable
            | IssueEvent::Lease
            | IssueEvent::RunFinished
            | IssueEvent::ReleaseLease
            | IssueEvent::RequestApproval
            | IssueEvent::ApprovalGranted
            | IssueEvent::ApprovalDenied
            | IssueEvent::VerificationPassed
            | IssueEvent::PendingEvents
            | IssueEvent::Pause
            | IssueEvent::Reset
            | IssueEvent::Reopen
            | IssueEvent::Block => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIssue {
    pub tenant_id: TenantId,
    pub objective_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub priority: i32,
    pub risk_class: RiskClass,
    pub fingerprint: Option<String>,
    pub role: String,
    pub correlation_id: CorrelationId,
    /// Evento que originó el issue; cuenta como evento nuevo para `issue_is_actionable`.
    pub created_from_event: Option<EventId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRecord {
    pub id: IssueId,
    pub tenant_id: TenantId,
    pub objective_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub state: IssueState,
    pub priority: i32,
    pub risk_class: RiskClass,
    pub fingerprint: Option<String>,
    pub role: String,
    pub attempts: i32,
    pub created_from_event: Option<EventId>,
    pub correlation_id: CorrelationId,
    /// `seq` del último evento asociado al issue.
    pub last_event_seq: i64,
    /// `seq` del último evento que ya generó un job.
    pub handled_seq: i64,
    pub requeue_reason: Option<RequeueReason>,
}

pub async fn create(conn: &mut PgConnection, issue: &NewIssue) -> Result<IssueRecord, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO issues (tenant_id, objective_id, title, body, priority, risk_class,
            fingerprint, role, correlation_id, created_from_event, last_event_seq)
         VALUES ($1, $2, $3, $4, $5, $6::risk_class, $7, $8, $9, $10,
            COALESCE((SELECT seq FROM events WHERE id = $10), 0))
         RETURNING {COLUMNS}"
    ))
    .bind(issue.tenant_id.as_uuid())
    .bind(issue.objective_id)
    .bind(&issue.title)
    .bind(&issue.body)
    .bind(issue.priority)
    .bind(codec::risk_class(issue.risk_class))
    .bind(&issue.fingerprint)
    .bind(&issue.role)
    .bind(issue.correlation_id.as_uuid())
    .bind(issue.created_from_event.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await?;
    decode(&row)
}

pub async fn get(conn: &mut PgConnection, id: IssueId) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM issues WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// El issue con su fila bloqueada hasta el fin de la transacción.
pub async fn get_for_update(
    conn: &mut PgConnection,
    id: IssueId,
) -> Result<IssueRecord, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues WHERE id = $1 FOR UPDATE"
    ))
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "issue",
        id: id.as_uuid(),
    })?;
    decode(&row)
}

/// Aplica un evento del issue: bloquea la fila, valida con el dominio y persiste. Si la
/// transición es inválida devuelve el error del dominio y la fila no cambia. Registra el motivo
/// de reencolado y cuenta las corridas verificadas fallidas en `attempts`.
pub async fn apply(
    conn: &mut PgConnection,
    id: IssueId,
    event: IssueEvent,
) -> Result<IssueState, StoreError> {
    let current: String =
        sqlx::query_scalar("SELECT state::text FROM issues WHERE id = $1 FOR UPDATE")
            .bind(id.as_uuid())
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(StoreError::NotFound {
                entity: "issue",
                id: id.as_uuid(),
            })?;
    let next = codec::parse_issue_state(&current)?.apply(event)?;
    sqlx::query(
        "UPDATE issues SET state = $2::issue_state,
            requeue_reason = COALESCE($3::requeue_reason, requeue_reason),
            attempts = attempts + $4, updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(codec::issue_state(next))
    .bind(RequeueReason::from_event(event).map(RequeueReason::as_db))
    .bind(i32::from(RequeueReason::counts_attempt(event)))
    .execute(conn)
    .await?;
    Ok(next)
}

/// `issue_is_actionable` (E2-S5, ADR-0003) para un issue.
pub async fn is_actionable(conn: &mut PgConnection, id: IssueId) -> Result<bool, StoreError> {
    sqlx::query_scalar("SELECT issue_is_actionable(i) FROM issues i WHERE i.id = $1")
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "issue",
            id: id.as_uuid(),
        })
}

/// Bloquea hasta `limit` issues accionables, por prioridad y antigüedad.
pub async fn lock_actionable(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues i
         WHERE issue_is_actionable(i)
         ORDER BY i.priority DESC, i.created_at, i.id
         LIMIT $1
         FOR UPDATE SKIP LOCKED"
    ))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Asocia un evento al issue: si su `seq` es nuevo, el issue vuelve a ser accionable (E2-S5).
pub async fn attach_event(
    conn: &mut PgConnection,
    id: IssueId,
    seq: i64,
) -> Result<(), StoreError> {
    let updated = sqlx::query(
        "UPDATE issues SET last_event_seq = GREATEST(last_event_seq, $2), updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(seq)
    .execute(conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "issue",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// El scheduler creó el job que cubre los eventos hasta `seq` y el motivo de reencolado:
/// ambos quedan consumidos.
pub async fn consume_triggers(
    conn: &mut PgConnection,
    id: IssueId,
    seq: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE issues SET handled_seq = GREATEST(handled_seq, $2), requeue_reason = NULL
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(seq)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn set_state(
    conn: &mut PgConnection,
    id: IssueId,
    state: IssueState,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE issues SET state = $2::issue_state, updated_at = now() WHERE id = $1")
        .bind(id.as_uuid())
        .bind(codec::issue_state(state))
        .execute(conn)
        .await?;
    Ok(())
}

const COLUMNS: &str = "id, tenant_id, objective_id, title, body, state::text AS state, priority,
    risk_class::text AS risk_class, fingerprint, role, attempts, created_from_event,
    correlation_id, last_event_seq, handled_seq, requeue_reason::text AS requeue_reason";

fn decode(row: &sqlx::postgres::PgRow) -> Result<IssueRecord, StoreError> {
    let state: String = row.try_get("state")?;
    let risk: String = row.try_get("risk_class")?;
    Ok(IssueRecord {
        id: IssueId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        objective_id: row.try_get("objective_id")?,
        title: row.try_get("title")?,
        body: row.try_get("body")?,
        state: codec::parse_issue_state(&state)?,
        priority: row.try_get("priority")?,
        risk_class: codec::parse_risk_class(&risk)?,
        fingerprint: row.try_get("fingerprint")?,
        role: row.try_get("role")?,
        attempts: row.try_get("attempts")?,
        created_from_event: row
            .try_get::<Option<Uuid>, _>("created_from_event")?
            .map(EventId::from_uuid),
        correlation_id: CorrelationId::from_uuid(row.try_get("correlation_id")?),
        last_event_seq: row.try_get("last_event_seq")?,
        handled_seq: row.try_get("handled_seq")?,
        requeue_reason: row
            .try_get::<Option<String>, _>("requeue_reason")?
            .as_deref()
            .map(RequeueReason::parse)
            .transpose()?,
    })
}
