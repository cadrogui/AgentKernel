//! Saga de aprobación R3 (E6-S3, ADR-0047). La app solo lee `approvals`; pedir, decidir y vencer
//! van por funciones SECURITY DEFINER (`request_approval`, `decide_approval_with_key`,
//! `expire_approvals`), que llevan el issue fuera de `waiting_approval` y emiten `approval.*`.

use ak_domain::{ApprovalId, ApprovalState, IssueId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

pub(crate) const fn state_as_db(state: ApprovalState) -> &'static str {
    match state {
        ApprovalState::Requested => "requested",
        ApprovalState::Approved => "approved",
        ApprovalState::Rejected => "rejected",
        ApprovalState::Expired => "expired",
        ApprovalState::Superseded => "superseded",
        ApprovalState::Consumed => "consumed",
    }
}

pub fn parse_state(value: &str) -> Result<ApprovalState, StoreError> {
    Ok(match value {
        "requested" => ApprovalState::Requested,
        "approved" => ApprovalState::Approved,
        "rejected" => ApprovalState::Rejected,
        "expired" => ApprovalState::Expired,
        "superseded" => ApprovalState::Superseded,
        "consumed" => ApprovalState::Consumed,
        _ => {
            return Err(StoreError::Corrupt {
                column: "approval_state",
                value: value.to_owned(),
            });
        }
    })
}

/// Pedido de aprobación que el worker arma con lo que revalidó del PEP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRequest<'a> {
    pub id: ApprovalId,
    pub run_id: RunId,
    pub env: &'a str,
    pub tool: &'a str,
    pub input: &'a serde_json::Value,
    pub subject: &'a str,
    pub risk_reason: &'a str,
    pub artifact_hash: &'a str,
    /// Con valor, aprobar exige tipearlo (destrucción de datos).
    pub confirm_text: Option<&'a str>,
    pub summary: &'a serde_json::Value,
    pub timeout_secs: u32,
}

/// Registra el pedido. La corrida ya terminó `awaiting_approval` con handoff y el issue espera
/// en `waiting_approval`; toda aprobación viva del mismo issue pasa a `superseded`.
pub async fn request(
    conn: &mut PgConnection,
    r: &NewRequest<'_>,
) -> Result<ApprovalId, StoreError> {
    let id: Uuid =
        sqlx::query_scalar("SELECT request_approval($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)")
            .bind(r.id.as_uuid())
            .bind(r.run_id.as_uuid())
            .bind(r.env)
            .bind(r.tool)
            .bind(r.input)
            .bind(r.subject)
            .bind(r.risk_reason)
            .bind(r.artifact_hash)
            .bind(r.confirm_text)
            .bind(r.summary)
            .bind(i32::try_from(r.timeout_secs).unwrap_or(i32::MAX))
            .fetch_one(conn)
            .await?;
    Ok(ApprovalId::from_uuid(id))
}

/// Qué decide el humano. `ChangesRequested` es un rechazo que pide replantear el plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Reject,
    ChangesRequested,
}

impl Decision {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::ChangesRequested => "changes_requested",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "approve" => Some(Self::Approve),
            "reject" => Some(Self::Reject),
            "changes_requested" => Some(Self::ChangesRequested),
            _ => None,
        }
    }
}

/// Resultado de `decide_approval_with_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionOutcome {
    Approved,
    Rejected,
    /// La key es válida pero no tiene `approve`: quedó `approval.decision_denied`.
    Forbidden,
    HashMismatch,
    ConfirmationMismatch,
    /// Llegó tarde: la base la venció en ese momento (el timeout rechaza).
    Expired,
    /// Ya no está `requested` (decidida, vencida o reemplazada).
    NotRequested,
}

impl DecisionOutcome {
    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            "forbidden" => Self::Forbidden,
            "hash_mismatch" => Self::HashMismatch,
            "confirmation_mismatch" => Self::ConfirmationMismatch,
            "expired" => Self::Expired,
            "not_requested" => Self::NotRequested,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "decide_approval_with_key",
                    value: value.to_owned(),
                });
            }
        })
    }
}

/// Lo que llega con la decisión. El secreto es el de la key del request: la base lo verifica y
/// toma al humano del `owner` de la key (ADR-0024). `via` es solo metadato de auditoría (canal,
/// identidad de Slack): no decide quién es el humano.
pub struct DecisionInput<'a> {
    pub approval_id: ApprovalId,
    pub prefix: &'a str,
    // Solo como parámetro ligado; quien llama lo guarda en un `Secret`.
    pub secret: &'a str,
    pub decision: Decision,
    pub artifact_hash: &'a str,
    pub confirmation: Option<&'a str>,
    pub comment: Option<&'a str>,
    pub via: &'a serde_json::Value,
}

pub async fn decide_with_key(
    conn: &mut PgConnection,
    input: &DecisionInput<'_>,
) -> Result<DecisionOutcome, StoreError> {
    let outcome: String =
        sqlx::query_scalar("SELECT decide_approval_with_key($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(input.approval_id.as_uuid())
            .bind(input.prefix)
            .bind(input.secret)
            .bind(input.decision.as_db())
            .bind(input.artifact_hash)
            .bind(input.confirmation)
            .bind(input.comment)
            .bind(input.via)
            .fetch_one(conn)
            .await?;
    DecisionOutcome::parse(&outcome)
}

/// Vence lo pedido cuyo `expires_at` ya pasó (hora de la base). Devuelve los ids vencidos.
pub async fn expire(conn: &mut PgConnection, limit: i32) -> Result<Vec<ApprovalId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT expire_approvals($1)")
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(ids.into_iter().map(ApprovalId::from_uuid).collect())
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRecord {
    pub id: ApprovalId,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub role: String,
    pub env: String,
    pub tool: String,
    pub input: serde_json::Value,
    pub subject: String,
    pub risk_reason: String,
    pub artifact_hash: String,
    pub confirm_text: Option<String>,
    pub summary: serde_json::Value,
    pub state: ApprovalState,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<String>,
    pub decision: Option<String>,
    pub comment: Option<String>,
    pub use_by: Option<DateTime<Utc>>,
    pub superseded_by: Option<ApprovalId>,
    /// Corrida a la que se entregó (un solo uso, ADR-0062).
    pub consumed_at: Option<DateTime<Utc>>,
    pub consumed_run_id: Option<RunId>,
}

const COLUMNS: &str = "id, tenant_id, issue_id, run_id, role, env, tool, input, subject, \
    risk_reason, artifact_hash, confirm_text, summary, state::text AS state, requested_at, \
    expires_at, decided_at, decided_by, decision, comment, use_by, superseded_by, consumed_at, consumed_run_id";

fn decode(row: &sqlx::postgres::PgRow) -> Result<ApprovalRecord, StoreError> {
    let state: String = row.try_get("state")?;
    Ok(ApprovalRecord {
        id: ApprovalId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        run_id: RunId::from_uuid(row.try_get("run_id")?),
        role: row.try_get("role")?,
        env: row.try_get("env")?,
        tool: row.try_get("tool")?,
        input: row.try_get("input")?,
        subject: row.try_get("subject")?,
        risk_reason: row.try_get("risk_reason")?,
        artifact_hash: row.try_get("artifact_hash")?,
        confirm_text: row.try_get("confirm_text")?,
        summary: row.try_get("summary")?,
        state: parse_state(&state)?,
        requested_at: row.try_get("requested_at")?,
        expires_at: row.try_get("expires_at")?,
        decided_at: row.try_get("decided_at")?,
        decided_by: row.try_get("decided_by")?,
        decision: row.try_get("decision")?,
        comment: row.try_get("comment")?,
        use_by: row.try_get("use_by")?,
        superseded_by: row
            .try_get::<Option<Uuid>, _>("superseded_by")?
            .map(ApprovalId::from_uuid),
        consumed_at: row.try_get("consumed_at")?,
        consumed_run_id: row
            .try_get::<Option<Uuid>, _>("consumed_run_id")?
            .map(RunId::from_uuid),
    })
}

/// La aprobación si existe y es del tenant (otro tenant = no existe).
pub async fn get(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: ApprovalId,
) -> Result<Option<ApprovalRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM approvals WHERE id = $1 AND tenant_id = $2"
    ))
    .bind(id.as_uuid())
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Página de aprobaciones del tenant, de la más nueva a la más vieja. `before` es el cursor
/// `(requested_at, id)` de la última fila de la página anterior.
pub async fn list(
    conn: &mut PgConnection,
    tenant: TenantId,
    state: Option<ApprovalState>,
    before: Option<(DateTime<Utc>, ApprovalId)>,
    limit: i64,
) -> Result<Vec<ApprovalRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM approvals
         WHERE tenant_id = $1
           AND ($2::approval_state IS NULL OR state = $2::approval_state)
           AND ($3::timestamptz IS NULL OR (requested_at, id) < ($3, $4))
         ORDER BY requested_at DESC, id DESC
         LIMIT $5"
    ))
    .bind(tenant.as_uuid())
    .bind(state.map(state_as_db))
    .bind(before.map(|(at, _)| at))
    .bind(before.map(|(_, id)| id.as_uuid()))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Aprobaciones concedidas, todavía sin entregar y en su ventana de uso para el issue: lo que el
/// próximo wake reclamará con [`claim_for_run`] (ADR-0047, ADR-0062). La base decide la
/// vigencia con su reloj.
pub async fn usable_for_issue(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<Vec<ApprovalRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM approvals
         WHERE issue_id = $1 AND state = 'approved' AND now() < use_by
         ORDER BY decided_at, id"
    ))
    .bind(issue.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Entrega a la corrida la aprobación concedida y vigente de su issue (un solo uso, ADR-0062):
/// pasa a `consumed` atada a esa corrida y ninguna otra la puede usar. El worker la llama al
/// empezar el wake, antes de escribir `pep.json` y de pedir credenciales. Devuelve lo
/// reclamado (0 o 1: hay una sola viva por issue).
pub async fn claim_for_run(
    conn: &mut PgConnection,
    run: RunId,
) -> Result<Vec<ApprovalRecord>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT claim_approval_for_run($1)")
        .bind(run.as_uuid())
        .fetch_all(&mut *conn)
        .await?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM approvals WHERE id = ANY($1) ORDER BY decided_at, id"
    ))
    .bind(&ids)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Estado de la solicitud de aprobación registrada por una corrida (1 a 1 por `run_id`).
pub async fn state_for_run(
    conn: &mut PgConnection,
    run: RunId,
) -> Result<Option<ApprovalState>, StoreError> {
    let state: Option<String> =
        sqlx::query_scalar("SELECT state::text FROM approvals WHERE run_id = $1")
            .bind(run.as_uuid())
            .fetch_optional(conn)
            .await?;
    state.as_deref().map(parse_state).transpose()
}

/// Edad en segundos de la solicitud pendiente más vieja (0 si no hay).
pub async fn oldest_pending_age_secs(conn: &mut PgConnection) -> Result<f64, StoreError> {
    let age: Option<f64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM now() - min(requested_at))::float8
         FROM approvals WHERE state = 'requested'",
    )
    .fetch_one(conn)
    .await?;
    Ok(age.unwrap_or(0.0).max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_and_decisions_roundtrip() {
        for state in [
            ApprovalState::Requested,
            ApprovalState::Approved,
            ApprovalState::Rejected,
            ApprovalState::Expired,
            ApprovalState::Superseded,
            ApprovalState::Consumed,
        ] {
            assert_eq!(parse_state(state_as_db(state)).unwrap(), state);
        }
        for d in [
            Decision::Approve,
            Decision::Reject,
            Decision::ChangesRequested,
        ] {
            assert_eq!(Decision::parse(d.as_db()), Some(d));
        }
        assert!(parse_state("approved_by_agent").is_err());
        assert!(DecisionOutcome::parse("ok").is_err());
    }
}
