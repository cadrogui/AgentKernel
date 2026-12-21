//! Credenciales emitidas (E6-S4, ADR-0043). El catálogo (`credential_catalog`) lo escribe solo
//! el rol administrativo y la app lo lee. La tabla `credentials_issued` nunca guarda el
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
    pub workspace_repo: Option<String>,
}

pub async fn run_context(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Option<RunContext>, StoreError> {
    let row = sqlx::query(
        "SELECT tenant_id, role, started_at, ended_at IS NULL AS active, workspace_repo
         FROM runs WHERE id = $1",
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
            workspace_repo: r.try_get("workspace_repo")?,
        })
    })
    .transpose()
}

/// Entrada de `credential_catalog`. La escribe solo el rol administrativo
/// ([`catalog_set`]/[`catalog_remove`]); la app la lee ([`catalog_get`]).
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogEntry {
    pub name: String,
    pub kind: String,
    pub provider: String,
    pub risk: i16,
    pub reason: String,
    pub ttl_secs: i32,
    pub env_var: String,
    pub scope: serde_json::Value,
}

const CATALOG_COLUMNS: &str = "name, kind, provider, risk, reason, ttl_secs, env_var, scope";

fn catalog_entry(r: &sqlx::postgres::PgRow) -> Result<CatalogEntry, StoreError> {
    Ok(CatalogEntry {
        name: r.try_get("name")?,
        kind: r.try_get("kind")?,
        provider: r.try_get("provider")?,
        risk: r.try_get("risk")?,
        reason: r.try_get("reason")?,
        ttl_secs: r.try_get("ttl_secs")?,
        env_var: r.try_get("env_var")?,
        scope: r.try_get("scope")?,
    })
}

pub async fn catalog_get(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Option<CatalogEntry>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {CATALOG_COLUMNS} FROM credential_catalog WHERE name = $1"
    ))
    .bind(name)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(catalog_entry).transpose()
}

pub async fn catalog_list(conn: &mut PgConnection) -> Result<Vec<CatalogEntry>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {CATALOG_COLUMNS} FROM credential_catalog ORDER BY name"
    ))
    .fetch_all(conn)
    .await?;
    rows.iter().map(catalog_entry).collect()
}

/// Rol administrativo: alta o cambio; `true` si cambió algo (deja `credential.catalog_set`).
pub async fn catalog_set(
    conn: &mut PgConnection,
    entry: &CatalogEntry,
    by: &str,
) -> Result<bool, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT set_credential_spec($1, $2, $3, $4, $5, $6, $7, $8, $9)")
            .bind(&entry.name)
            .bind(&entry.kind)
            .bind(&entry.provider)
            .bind(entry.risk)
            .bind(&entry.reason)
            .bind(entry.ttl_secs)
            .bind(&entry.env_var)
            .bind(&entry.scope)
            .bind(by)
            .fetch_one(conn)
            .await?,
    )
}

/// Rol administrativo: baja; `true` si existía (deja `credential.catalog_removed`).
pub async fn catalog_remove(
    conn: &mut PgConnection,
    name: &str,
    by: &str,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT remove_credential_spec($1, $2)")
        .bind(name)
        .bind(by)
        .fetch_one(conn)
        .await?)
}

/// Pedido de emisión ya autorizado por el PDP. Solo el nombre: tipo, proveedor, scope, riesgo y
/// TTL los pone la base desde `credential_catalog`.
#[derive(Debug, Clone)]
pub struct NewCredential<'a> {
    pub run_id: RunId,
    pub name: &'a str,
    pub policy_digest: &'a str,
    pub policies: &'a [String],
    pub run_max_secs: i32,
    pub approval_id: Option<Uuid>,
    /// Hash del artefacto aprobado (ADR-0062): una R3 solo sale si es el de la aprobación.
    pub approval_hash: Option<&'a str>,
}

/// Lo que la base registró (y con lo que el proveedor debe emitir).
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedRecord {
    pub id: Uuid,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub kind: String,
    pub provider: String,
    pub scope: serde_json::Value,
    pub risk: i16,
    pub env_var: String,
}

pub async fn issue(
    conn: &mut PgConnection,
    c: &NewCredential<'_>,
) -> Result<IssuedRecord, StoreError> {
    let row = sqlx::query(
        "SELECT out_id, out_issued_at, out_expires_at, out_kind, out_provider, out_scope,
                out_risk, out_env_var
         FROM issue_credential($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(c.run_id.as_uuid())
    .bind(c.name)
    .bind(c.policy_digest)
    .bind(c.policies)
    .bind(c.run_max_secs)
    .bind(c.approval_id)
    .bind(c.approval_hash)
    .fetch_one(conn)
    .await?;
    Ok(IssuedRecord {
        id: row.try_get("out_id")?,
        issued_at: row.try_get("out_issued_at")?,
        expires_at: row.try_get("out_expires_at")?,
        kind: row.try_get("out_kind")?,
        provider: row.try_get("out_provider")?,
        scope: row.try_get("out_scope")?,
        risk: row.try_get("out_risk")?,
        env_var: row.try_get("out_env_var")?,
    })
}

/// Credencial del merge de un pedido (E8-S5, ADR-0052): la corrida ya terminó, así que la
/// base la ata al pedido vivo (`issue_merge_credential`) en vez de a la corrida activa. Solo
/// identificadores: el resto sale del catálogo; nunca R3 y vida ≤ 10 minutos.
pub async fn issue_merge(
    conn: &mut PgConnection,
    merge_request_id: Uuid,
    name: &str,
    policy_digest: &str,
    policies: &[String],
) -> Result<IssuedRecord, StoreError> {
    let row = sqlx::query(
        "SELECT out_id, out_issued_at, out_expires_at, out_kind, out_provider, out_scope,
                out_risk, out_env_var
         FROM issue_merge_credential($1, $2, $3, $4)",
    )
    .bind(merge_request_id)
    .bind(name)
    .bind(policy_digest)
    .bind(policies)
    .fetch_one(conn)
    .await?;
    Ok(IssuedRecord {
        id: row.try_get("out_id")?,
        issued_at: row.try_get("out_issued_at")?,
        expires_at: row.try_get("out_expires_at")?,
        kind: row.try_get("out_kind")?,
        provider: row.try_get("out_provider")?,
        scope: row.try_get("out_scope")?,
        risk: row.try_get("out_risk")?,
        env_var: row.try_get("out_env_var")?,
    })
}

/// Credencial de un verificador (E8-S2, ADR-0058: el canary). La corrida ya terminó y su
/// verificación está en curso: la base la ata al lease de verificación vivo
/// (`issue_verification_credential`), nunca R3, vida ≤ 60 minutos y se revoca sola al cerrarse
/// la verificación (`verification_done`). Solo identificadores.
pub async fn issue_verification(
    conn: &mut PgConnection,
    run_id: RunId,
    name: &str,
    policy_digest: &str,
    policies: &[String],
) -> Result<IssuedRecord, StoreError> {
    let row = sqlx::query(
        "SELECT out_id, out_issued_at, out_expires_at, out_kind, out_provider, out_scope,
                out_risk, out_env_var
         FROM issue_verification_credential($1, $2, $3, $4)",
    )
    .bind(run_id.as_uuid())
    .bind(name)
    .bind(policy_digest)
    .bind(policies)
    .fetch_one(conn)
    .await?;
    Ok(IssuedRecord {
        id: row.try_get("out_id")?,
        issued_at: row.try_get("out_issued_at")?,
        expires_at: row.try_get("out_expires_at")?,
        kind: row.try_get("out_kind")?,
        provider: row.try_get("out_provider")?,
        scope: row.try_get("out_scope")?,
        risk: row.try_get("out_risk")?,
        env_var: row.try_get("out_env_var")?,
    })
}

/// Credencial de publicación (T-16a, ADR-0074 §5.3, ADR-0075 §4). La corrida ya terminó y su
/// verificación está en curso: la base la ata al lease de verificación vivo y exige
/// `runs.workspace_repo` no nulo, issue en `verifying`, nunca R3, vida ≤ 10 minutos y tenant no
/// parado (SQLSTATE 55000). Al cerrarse la verificación se revoca lo vigente (`verification_done`).
/// Solo identificadores.
pub async fn issue_publish(
    conn: &mut PgConnection,
    run_id: RunId,
    name: &str,
    policy_digest: &str,
    policies: &[String],
) -> Result<IssuedRecord, StoreError> {
    let row = sqlx::query(
        "SELECT out_id, out_issued_at, out_expires_at, out_kind, out_provider, out_scope,
                out_risk, out_env_var
         FROM issue_publish_credential($1, $2, $3, $4)",
    )
    .bind(run_id.as_uuid())
    .bind(name)
    .bind(policy_digest)
    .bind(policies)
    .fetch_one(conn)
    .await?;
    Ok(IssuedRecord {
        id: row.try_get("out_id")?,
        issued_at: row.try_get("out_issued_at")?,
        expires_at: row.try_get("out_expires_at")?,
        kind: row.try_get("out_kind")?,
        provider: row.try_get("out_provider")?,
        scope: row.try_get("out_scope")?,
        risk: row.try_get("out_risk")?,
        env_var: row.try_get("out_env_var")?,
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
    /// El catálogo cambió entre la decisión del PDP y el registro.
    CatalogChanged,
    Manual,
    /// La credencial de un merge ya se usó (E8-S5).
    MergeDone,
    /// La credencial de un verificador ya se usó o su verificación terminó (E8-S2).
    VerificationDone,
    /// La credencial de publicación ya se usó (T-16a, ADR-0074 §5.3).
    PublishDone,
}

impl RevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunEnded => "run_ended",
            Self::ProviderError => "provider_error",
            Self::CatalogChanged => "catalog_changed",
            Self::Manual => "manual",
            Self::MergeDone => "merge_done",
            Self::VerificationDone => "verification_done",
            Self::PublishDone => "publish_done",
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

pub async fn get(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<CredentialRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT id, run_id, name, kind, provider, scope, expires_at, revoked_at
         FROM credentials_issued WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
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
    .transpose()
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
