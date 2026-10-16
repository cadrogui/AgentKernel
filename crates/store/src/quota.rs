//! Cuota de la suscripción (E4-S6, ADR-0033 §1): última observación por ventana
//! (`provider_quota`) y holds append-only por rol (`role_holds`). La decisión es de
//! `ak_domain::QuotaGate`; el checkout la aplica en SQL (`job_dispatchable`).

use std::collections::BTreeMap;

use ak_domain::{QuotaObservation, QuotaSample, QuotaStatus, RunId, TenantId, Utilization};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

/// Peso de la corrida nueva en la EWMA del costo.
pub const COST_EWMA_ALPHA: f64 = 0.3;

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderQuota {
    pub observation: QuotaObservation,
    pub run_id: Option<RunId>,
    /// Rol → EWMA estimada del delta de utilización por corrida (ADR-0035: `estimated`).
    pub cost_ewma: BTreeMap<String, f64>,
}

/// Guarda la última observación de `sample.limit_type` (solo si es más nueva que la guardada)
/// y, con `delta`, actualiza la EWMA del rol. `observed_at` es el reloj de la base.
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    profile: &str,
    role: &str,
    run_id: RunId,
    sample: &QuotaSample,
    delta: Option<f64>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO provider_quota AS q (tenant_id, profile, limit_type, status, utilization,
             resets_at, observed_at, run_id, cost_ewma)
         VALUES ($1, $2, $3, $4, $5, $6, now(), $7,
             CASE WHEN $8::float8 IS NULL THEN '{}'::jsonb
                  ELSE jsonb_build_object($9::text, $8::float8) END)
         ON CONFLICT (tenant_id, profile, limit_type) DO UPDATE SET
             status = EXCLUDED.status,
             utilization = EXCLUDED.utilization,
             resets_at = EXCLUDED.resets_at,
             observed_at = GREATEST(q.observed_at, EXCLUDED.observed_at),
             run_id = EXCLUDED.run_id,
             cost_ewma = CASE WHEN $8::float8 IS NULL THEN q.cost_ewma
                 ELSE q.cost_ewma || jsonb_build_object($9::text, LEAST(1, GREATEST(0,
                     CASE WHEN q.cost_ewma ? $9::text
                          THEN $10::float8 * $8::float8
                               + (1 - $10::float8) * (q.cost_ewma ->> $9::text)::float8
                          ELSE $8::float8 END))) END",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile)
    .bind(&sample.limit_type)
    .bind(sample.status.as_str())
    .bind(sample.utilization.map(Utilization::get))
    .bind(sample.resets_at)
    .bind(run_id.as_uuid())
    .bind(delta.map(|d| d.clamp(0.0, 1.0)))
    .bind(role)
    .bind(COST_EWMA_ALPHA)
    .execute(conn)
    .await?;
    Ok(())
}

/// Observaciones del perfil (todas sus ventanas).
pub async fn observations(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    profile: &str,
) -> Result<Vec<ProviderQuota>, StoreError> {
    let rows = sqlx::query(
        "SELECT limit_type, status, utilization, resets_at, observed_at, run_id, cost_ewma
         FROM provider_quota WHERE tenant_id = $1 AND profile = $2 ORDER BY limit_type",
    )
    .bind(tenant_id.as_uuid())
    .bind(profile)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            let status: String = row.try_get("status")?;
            let cost: serde_json::Value = row.try_get("cost_ewma")?;
            let cost_ewma = cost
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_f64().map(|v| (k.clone(), v)))
                        .collect()
                })
                .unwrap_or_default();
            Ok(ProviderQuota {
                observation: QuotaObservation {
                    limit_type: row.try_get("limit_type")?,
                    status: QuotaStatus::parse(&status).ok_or(StoreError::Corrupt {
                        column: "provider_quota.status",
                        value: status.clone(),
                    })?,
                    utilization: row
                        .try_get::<Option<f64>, _>("utilization")?
                        .and_then(Utilization::new),
                    resets_at: row.try_get("resets_at")?,
                    observed_at: row.try_get("observed_at")?,
                },
                run_id: row
                    .try_get::<Option<Uuid>, _>("run_id")?
                    .map(RunId::from_uuid),
                cost_ewma,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldReason {
    /// Hold proactivo del `QuotaGate`.
    Quota,
    /// Rechazo real (`UsageLimit`).
    UsageLimit,
    /// Levanta el hold anterior (vence en el acto).
    Release,
}

impl HoldReason {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Quota => "quota",
            Self::UsageLimit => "usage_limit",
            Self::Release => "release",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "quota" => Self::Quota,
            "usage_limit" => Self::UsageLimit,
            "release" => Self::Release,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "role_holds.reason",
                    value: value.to_string(),
                });
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewRoleHold {
    pub tenant_id: TenantId,
    pub role: String,
    pub profile: String,
    pub reason: HoldReason,
    pub min_priority: i16,
    /// Ignorado en `Release` (la base pone `now()`).
    pub until: DateTime<Utc>,
    pub backoff_step: Option<i16>,
    pub run_id: Option<RunId>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RoleHold {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub role: String,
    pub profile: String,
    pub reason: HoldReason,
    pub min_priority: i16,
    pub until: DateTime<Utc>,
    pub backoff_step: Option<i16>,
    pub run_id: Option<RunId>,
    pub created_at: DateTime<Utc>,
}

const HOLD_COLUMNS: &str =
    "id, tenant_id, role, profile, reason, min_priority, until, backoff_step, run_id, created_at";

pub async fn insert_hold(
    conn: &mut PgConnection,
    hold: &NewRoleHold,
) -> Result<RoleHold, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO role_holds (tenant_id, role, profile, reason, min_priority, until,
             backoff_step, run_id, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING {HOLD_COLUMNS}"
    ))
    .bind(hold.tenant_id.as_uuid())
    .bind(&hold.role)
    .bind(&hold.profile)
    .bind(hold.reason.as_db())
    .bind(hold.min_priority)
    .bind(hold.until)
    .bind(hold.backoff_step)
    .bind(hold.run_id.map(|id| id.as_uuid()))
    .bind(&hold.details)
    .fetch_one(conn)
    .await?;
    decode_hold(&row)
}

/// La fila más nueva del rol: la que vale.
pub async fn latest_hold(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
) -> Result<Option<RoleHold>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {HOLD_COLUMNS} FROM role_holds WHERE tenant_id = $1 AND role = $2
         ORDER BY seq DESC LIMIT 1"
    ))
    .bind(tenant_id.as_uuid())
    .bind(role)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_hold).transpose()
}

/// Roles del tenant con un hold vigente a `now` (la fila más nueva de cada rol).
pub async fn held_roles(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    now: DateTime<Utc>,
) -> Result<Vec<RoleHold>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {HOLD_COLUMNS} FROM (
             SELECT DISTINCT ON (role) * FROM role_holds WHERE tenant_id = $1
             ORDER BY role, seq DESC) h
         WHERE h.min_priority > 0 AND h.until > $2 ORDER BY role"
    ))
    .bind(tenant_id.as_uuid())
    .bind(now)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_hold).collect()
}

fn decode_hold(row: &sqlx::postgres::PgRow) -> Result<RoleHold, StoreError> {
    let reason: String = row.try_get("reason")?;
    Ok(RoleHold {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        role: row.try_get("role")?,
        profile: row.try_get("profile")?,
        reason: HoldReason::parse(&reason)?,
        min_priority: row.try_get("min_priority")?,
        until: row.try_get("until")?,
        backoff_step: row.try_get("backoff_step")?,
        run_id: row
            .try_get::<Option<Uuid>, _>("run_id")?
            .map(RunId::from_uuid),
        created_at: row.try_get("created_at")?,
    })
}
