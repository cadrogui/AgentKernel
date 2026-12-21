//! Parada de emergencia de la plataforma por tenant (T-11, ADR-0075 §3).
//!
//! La tabla `platform_halts` es append-only: vale la fila más nueva de cada tenant por `seq DESC`.
//! La aplicación (`agentkernel_app`) solo puede leer (`is_halted`, `latest`); las operaciones de
//! escritura (`halt*`, `resume*`) son funciones `SECURITY DEFINER` concedidas únicamente a
//! `agentkernel_operator`.

use ak_domain::{HumanId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformHaltAction {
    Halt,
    Resume,
}

impl PlatformHaltAction {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Halt => "halt",
            Self::Resume => "resume",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "halt" => Ok(Self::Halt),
            "resume" => Ok(Self::Resume),
            _ => Err(StoreError::Corrupt {
                column: "platform_halts.action",
                value: value.to_owned(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlatformHaltRecord {
    pub seq: i64,
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub action: PlatformHaltAction,
    pub reason: Option<String>,
    pub human: HumanId,
    pub key_id: Option<Uuid>,
    pub key_prefix: Option<String>,
    pub via: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Resultado de `halt_platform` / `halt_platform_with_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltOutcome {
    pub changed: bool,
    pub halt_id: Uuid,
    pub seq: i64,
    pub halted_at: DateTime<Utc>,
}

/// Resultado de `resume_platform` / `resume_platform_with_key`. Cuando el tenant nunca estuvo
/// parado, `changed` es `false` y los campos de identificación quedan en `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeOutcome {
    pub changed: bool,
    pub halt_id: Option<Uuid>,
    pub seq: Option<i64>,
    pub resumed_at: Option<DateTime<Utc>>,
}

/// Indica si el tenant tiene la parada de emergencia activa (`platform_is_halted`).
pub async fn is_halted(conn: &mut PgConnection, tenant_id: TenantId) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT platform_is_halted($1)")
        .bind(tenant_id.as_uuid())
        .fetch_one(conn)
        .await?)
}

/// Último registro de parada/reanudación del tenant, si existió alguno.
pub async fn latest(
    conn: &mut PgConnection,
    tenant_id: TenantId,
) -> Result<Option<PlatformHaltRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT seq, id, tenant_id, action, reason, human, key_id, key_prefix, via, created_at
         FROM platform_halts
         WHERE tenant_id = $1
         ORDER BY seq DESC
         LIMIT 1",
    )
    .bind(tenant_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_record).transpose()
}

/// Estado actual de parada por cada tenant presente en `platform_halts`.
pub async fn current_states(conn: &mut PgConnection) -> Result<Vec<(TenantId, bool)>, StoreError> {
    let rows = sqlx::query(
        "SELECT DISTINCT ON (tenant_id) tenant_id, action = 'halt' AS halted
         FROM platform_halts
         ORDER BY tenant_id, seq DESC",
    )
    .fetch_all(conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let tenant: Uuid = row.try_get("tenant_id")?;
        let halted: bool = row.try_get("halted")?;
        out.push((TenantId::from_uuid(tenant), halted));
    }
    Ok(out)
}

/// Parada de emergencia autenticada con una API key personal (`operate`), vía
/// `agentkernel_operator`. Idempotente: si el tenant ya está parado devuelve `changed = false`.
pub async fn halt_with_key(
    conn: &mut PgConnection,
    prefix: &str,
    secret: &str,
    reason: &str,
    via: &serde_json::Value,
) -> Result<HaltOutcome, StoreError> {
    let row = sqlx::query(
        "SELECT changed, halt_id, seq, halted_at
         FROM halt_platform_with_key($1, $2, $3, $4)",
    )
    .bind(prefix)
    .bind(secret)
    .bind(reason)
    .bind(via)
    .fetch_one(conn)
    .await?;
    Ok(HaltOutcome {
        changed: row.try_get("changed")?,
        halt_id: row.try_get("halt_id")?,
        seq: row.try_get("seq")?,
        halted_at: row.try_get("halted_at")?,
    })
}

/// Reanudación autenticada con una API key personal (`operate`), vía `agentkernel_operator`.
/// Idempotente: si el tenant no está parado devuelve `changed = false`.
pub async fn resume_with_key(
    conn: &mut PgConnection,
    prefix: &str,
    secret: &str,
    reason: Option<&str>,
    via: &serde_json::Value,
) -> Result<ResumeOutcome, StoreError> {
    let row = sqlx::query(
        "SELECT changed, halt_id, seq, resumed_at
         FROM resume_platform_with_key($1, $2, $3, $4)",
    )
    .bind(prefix)
    .bind(secret)
    .bind(reason)
    .bind(via)
    .fetch_one(conn)
    .await?;
    Ok(ResumeOutcome {
        changed: row.try_get("changed")?,
        halt_id: row.try_get("halt_id")?,
        seq: row.try_get("seq")?,
        resumed_at: row.try_get("resumed_at")?,
    })
}

/// Parada de emergencia directa por el rol de operador (sin API key; camino `--direct`).
pub async fn halt(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    human: &HumanId,
    reason: &str,
    via: &serde_json::Value,
) -> Result<HaltOutcome, StoreError> {
    let row = sqlx::query(
        "SELECT changed, halt_id, seq, halted_at
         FROM halt_platform($1, $2, $3, $4)",
    )
    .bind(tenant_id.as_uuid())
    .bind(human.as_str())
    .bind(reason)
    .bind(via)
    .fetch_one(conn)
    .await?;
    Ok(HaltOutcome {
        changed: row.try_get("changed")?,
        halt_id: row.try_get("halt_id")?,
        seq: row.try_get("seq")?,
        halted_at: row.try_get("halted_at")?,
    })
}

/// Reanudación directa por el rol de operador (sin API key; camino `--direct`).
pub async fn resume(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    human: &HumanId,
    reason: Option<&str>,
    via: &serde_json::Value,
) -> Result<ResumeOutcome, StoreError> {
    let row = sqlx::query(
        "SELECT changed, halt_id, seq, resumed_at
         FROM resume_platform($1, $2, $3, $4)",
    )
    .bind(tenant_id.as_uuid())
    .bind(human.as_str())
    .bind(reason)
    .bind(via)
    .fetch_one(conn)
    .await?;
    Ok(ResumeOutcome {
        changed: row.try_get("changed")?,
        halt_id: row.try_get("halt_id")?,
        seq: row.try_get("seq")?,
        resumed_at: row.try_get("resumed_at")?,
    })
}

fn decode_record(row: &sqlx::postgres::PgRow) -> Result<PlatformHaltRecord, StoreError> {
    let action: String = row.try_get("action")?;
    let human: String = row.try_get("human")?;
    Ok(PlatformHaltRecord {
        seq: row.try_get("seq")?,
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        action: PlatformHaltAction::parse(&action)?,
        reason: row.try_get("reason")?,
        human: HumanId::new(human),
        key_id: row.try_get("key_id")?,
        key_prefix: row.try_get("key_prefix")?,
        via: row.try_get("via")?,
        created_at: row.try_get("created_at")?,
    })
}
