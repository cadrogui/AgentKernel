//! Credenciales emitidas (E6-S4, ADR-0043). La tabla `credentials_issued` nunca guarda el
//! secreto; la app solo lee y escribe por las funciones `issue_credential`, `deny_credential`,
//! `revoke_credential` y `revoke_run_credentials`, que validan y emiten los eventos
//! `credential.issued`, `credential.revoked` y `broker.denied`.

use ak_domain::{RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

/// Lo que el broker necesita de la corrida: el rol y el tenant salen de la base, no del pedido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunContext {
    pub tenant_id: TenantId,
    pub role: String,
    pub started_at: DateTime<Utc>,
    pub active: bool,
}

pub async fn run_context(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Option<RunContext>, StoreError> {
    let row = sqlx::query(
        "SELECT tenant_id, role, started_at, ended_at IS NULL AS active FROM runs WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(RunContext {
            tenant_id: TenantId::from_uuid(r.try_get("tenant_id")?),
            role: r.try_get("role")?,
            started_at: r.try_get("started_at")?,
            active: r.try_get("active")?,
        })
    })
    .transpose()
}

/// Pedido de emisión ya autorizado por el PDP.
#[derive(Debug, Clone)]
pub struct NewCredential<'a> {
    pub run_id: RunId,
    pub name: &'a str,
    pub kind: &'a str,
    pub provider: &'a str,
    pub scope: &'a serde_json::Value,
    pub risk: i16,
    pub policy_digest: &'a str,
    pub policies: &'a [String],
    pub ttl_secs: i32,
    pub run_max_secs: i32,
    pub approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedRecord {
    pub id: Uuid,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub async fn issue(
    conn: &mut PgConnection,
    c: &NewCredential<'_>,
) -> Result<IssuedRecord, StoreError> {
    let row = sqlx::query(
        "SELECT out_id, out_issued_at, out_expires_at
         FROM issue_credential($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(c.run_id.as_uuid())
    .bind(c.name)
    .bind(c.kind)
    .bind(c.provider)
    .bind(c.scope)
    .bind(c.risk)
    .bind(c.policy_digest)
    .bind(c.policies)
    .bind(c.ttl_secs)
    .bind(c.run_max_secs)
    .bind(c.approval_id)
    .fetch_one(conn)
    .await?;
    Ok(IssuedRecord {
        id: row.try_get("out_id")?,
        issued_at: row.try_get("out_issued_at")?,
        expires_at: row.try_get("out_expires_at")?,
    })
}

/// Registra `broker.denied`. `reason` es un código (`[a-z0-9_]`); `details`, un objeto sin
/// secretos.
pub async fn deny(
    conn: &mut PgConnection,
    run_id: RunId,
    name: &str,
    reason: &str,
    details: &serde_json::Value,
) -> Result<(), StoreError> {
    sqlx::query("SELECT deny_credential($1, $2, $3, $4)")
        .bind(run_id.as_uuid())
        .bind(name)
        .bind(reason)
        .bind(details)
        .execute(conn)
        .await?;
    Ok(())
}

/// Motivos de revocación aceptados por la tabla.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    RunEnded,
    ProviderError,
    Manual,
}

impl RevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunEnded => "run_ended",
            Self::ProviderError => "provider_error",
            Self::Manual => "manual",
        }
    }
}

/// `true` si la revocó ahora; `false` si ya estaba revocada o no existe.
pub async fn revoke(
    conn: &mut PgConnection,
    id: Uuid,
    reason: RevokeReason,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT revoke_credential($1, $2)")
        .bind(id)
        .bind(reason.as_str())
        .fetch_one(conn)
        .await?)
}

/// Revoca las vigentes de la corrida; devuelve cuántas.
pub async fn revoke_run(
    conn: &mut PgConnection,
    run_id: RunId,
    reason: RevokeReason,
) -> Result<i32, StoreError> {
    Ok(sqlx::query_scalar("SELECT revoke_run_credentials($1, $2)")
        .bind(run_id.as_uuid())
        .bind(reason.as_str())
        .fetch_one(conn)
        .await?)
}

/// Fila de `credentials_issued` (sin secreto: no existe en la tabla).
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialRecord {
    pub id: Uuid,
    pub run_id: RunId,
    pub name: String,
    pub kind: String,
    pub provider: String,
    pub scope: serde_json::Value,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub async fn for_run(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Vec<CredentialRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, run_id, name, kind, provider, scope, expires_at, revoked_at
         FROM credentials_issued WHERE run_id = $1 ORDER BY issued_at, id",
    )
    .bind(run_id.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(CredentialRecord {
                id: r.try_get("id")?,
                run_id: RunId::from_uuid(r.try_get("run_id")?),
                name: r.try_get("name")?,
                kind: r.try_get("kind")?,
                provider: r.try_get("provider")?,
                scope: r.try_get("scope")?,
                expires_at: r.try_get("expires_at")?,
                revoked_at: r.try_get("revoked_at")?,
            })
        })
        .collect()
}
