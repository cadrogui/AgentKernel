//! Pausas persistidas de un rol (E5-S3 y cuota de suscripción, ADR-0018/ADR-0022). La
//! aplicación solo las crea; levantar una del breaker es humano (`reset_role_breaker`) y la de
//! cuota vence sola en `resets_at`. El checkout excluye los roles pausados en SQL.

use ak_domain::{HumanId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolePauseReason {
    /// Breaker: una corrida gastó más que `factor × p95` móvil del rol.
    TokenSpike,
    /// Breaker: N corridas seguidas del rol que fallaron.
    ConsecutiveFailures,
    /// La suscripción llegó a su cuota; vence en `resets_at`.
    SubscriptionQuota,
    /// Pausa manual de un humano (E7-S4, `pause_role`). Solo la levanta `resume_role`.
    Manual,
}

impl RolePauseReason {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::TokenSpike => "token_spike",
            Self::ConsecutiveFailures => "consecutive_failures",
            Self::SubscriptionQuota => "subscription_quota",
            Self::Manual => "manual",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "token_spike" => Self::TokenSpike,
            "consecutive_failures" => Self::ConsecutiveFailures,
            "subscription_quota" => Self::SubscriptionQuota,
            "manual" => Self::Manual,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "role_pause_reason",
                    value: value.to_string(),
                });
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewRolePause {
    pub tenant_id: TenantId,
    pub role: String,
    pub reason: RolePauseReason,
    /// Solo para `SubscriptionQuota`; las del breaker esperan a un humano (CHECK).
    pub resets_at: Option<DateTime<Utc>>,
    pub run_id: Option<RunId>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RolePause {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub role: String,
    pub reason: RolePauseReason,
    pub paused_at: DateTime<Utc>,
    pub resets_at: Option<DateTime<Utc>>,
    pub run_id: Option<RunId>,
    pub details: serde_json::Value,
}

/// Crea la pausa. Las del breaker son una por rol y motivo mientras estén activas
/// (`role_pauses_one_active_breaker`): si ya hay una, devuelve `None`.
pub async fn insert(
    conn: &mut PgConnection,
    pause: &NewRolePause,
) -> Result<Option<RolePause>, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO role_pauses (tenant_id, role, reason, resets_at, run_id, details)
         VALUES ($1, $2, $3::role_pause_reason, $4, $5, $6)
         ON CONFLICT (tenant_id, role, reason)
             WHERE cleared_at IS NULL AND reason <> 'subscription_quota' DO NOTHING
         RETURNING {COLUMNS}"
    ))
    .bind(pause.tenant_id.as_uuid())
    .bind(&pause.role)
    .bind(pause.reason.as_db())
    .bind(pause.resets_at)
    .bind(pause.run_id.map(|id| id.as_uuid()))
    .bind(&pause.details)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Pausas activas a `now` (sin levantar y sin vencer), de todos los roles del tenant.
pub async fn active(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    now: DateTime<Utc>,
) -> Result<Vec<RolePause>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM role_pauses
         WHERE tenant_id = $1 AND cleared_at IS NULL AND (resets_at IS NULL OR resets_at > $2)
         ORDER BY role, paused_at, id"
    ))
    .bind(tenant_id.as_uuid())
    .bind(now)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

pub async fn is_paused(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT role_is_paused($1, $2, $3)")
        .bind(tenant_id.as_uuid())
        .bind(role)
        .bind(now)
        .fetch_one(conn)
        .await?)
}

/// Último reset humano del breaker del rol: las corridas anteriores no cuentan.
pub async fn breaker_reset_at(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(sqlx::query_scalar("SELECT role_breaker_reset_at($1, $2)")
        .bind(tenant_id.as_uuid())
        .bind(role)
        .fetch_one(conn)
        .await?)
}

/// Reset manual del breaker del rol (`reset_role_breaker`, SECURITY DEFINER): levanta sus
/// pausas del breaker y deja `breaker.reset` con el humano. Devuelve cuántas levantó.
pub async fn reset_breaker(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    human: &HumanId,
) -> Result<i32, StoreError> {
    Ok(sqlx::query_scalar("SELECT reset_role_breaker($1, $2, $3)")
        .bind(tenant_id.as_uuid())
        .bind(role)
        .bind(human.as_str())
        .fetch_one(conn)
        .await?)
}

/// Pausa manual del rol (`pause_role`, SECURITY DEFINER, solo `agentkernel_operator`; E7-S4).
/// Devuelve `false` si ya tenía una pausa manual activa (no se apilan). `via` es solo auditoría.
pub async fn pause_manual(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    human: &HumanId,
    via: &serde_json::Value,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT pause_role($1, $2, $3, $4)")
        .bind(tenant_id.as_uuid())
        .bind(role)
        .bind(human.as_str())
        .bind(via)
        .fetch_one(conn)
        .await?)
}

/// Levanta la pausa manual del rol (`resume_role`; solo `agentkernel_operator`). Sin pausa
/// manual activa, la base responde `check_violation`. No toca las del breaker ni las de cuota.
pub async fn resume_manual(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    human: &HumanId,
    via: &serde_json::Value,
) -> Result<i32, StoreError> {
    Ok(sqlx::query_scalar("SELECT resume_role($1, $2, $3, $4)")
        .bind(tenant_id.as_uuid())
        .bind(role)
        .bind(human.as_str())
        .bind(via)
        .fetch_one(conn)
        .await?)
}

const COLUMNS: &str = "id, tenant_id, role, reason::text AS reason, paused_at, resets_at, run_id,
    details";

fn decode(row: &sqlx::postgres::PgRow) -> Result<RolePause, StoreError> {
    let reason: String = row.try_get("reason")?;
    Ok(RolePause {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        role: row.try_get("role")?,
        reason: RolePauseReason::parse(&reason)?,
        paused_at: row.try_get("paused_at")?,
        resets_at: row.try_get("resets_at")?,
        run_id: row
            .try_get::<Option<Uuid>, _>("run_id")?
            .map(RunId::from_uuid),
        details: row.try_get("details")?,
    })
}
