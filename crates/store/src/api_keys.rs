//! API keys de la API HTTP (E9-S1, ADR-0021). El store guarda y busca; generar el secreto y
//! calcular el hash es de `ak-api`. La aplicación solo tiene SELECT sobre `api_keys`: crear y
//! revocar pasan por funciones SECURITY DEFINER que dejan el evento de auditoría.

use ak_domain::TenantId;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

/// Key nueva. `secret_sha256` es el hash en hex del secreto; el secreto nunca llega acá.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApiKey {
    pub tenant_id: TenantId,
    pub prefix: String,
    pub secret_sha256: String,
    pub owner: String,
    pub label: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub prefix: String,
    pub secret_sha256: String,
    pub owner: String,
    pub label: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

pub async fn create(conn: &mut PgConnection, key: &NewApiKey) -> Result<Uuid, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT create_api_key($1, $2, $3, $4, $5, $6)")
            .bind(key.tenant_id.as_uuid())
            .bind(&key.prefix)
            .bind(&key.secret_sha256)
            .bind(&key.owner)
            .bind(&key.label)
            .bind(&key.scopes)
            .fetch_one(conn)
            .await?,
    )
}

/// Revoca la key vigente con ese prefijo. `false` si no hay ninguna (no existe o ya estaba
/// revocada).
pub async fn revoke(conn: &mut PgConnection, prefix: &str, by: &str) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT revoke_api_key($1, $2)")
        .bind(prefix)
        .bind(by)
        .fetch_one(conn)
        .await?)
}

/// La key con ese prefijo, vigente o no.
pub async fn find_by_prefix(
    conn: &mut PgConnection,
    prefix: &str,
) -> Result<Option<ApiKeyRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, prefix, secret_sha256, owner, label, scopes, created_at,
            revoked_at
         FROM api_keys WHERE prefix = $1",
    )
    .bind(prefix)
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        Ok(ApiKeyRecord {
            id: row.try_get("id")?,
            tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
            prefix: row.try_get("prefix")?,
            secret_sha256: row.try_get("secret_sha256")?,
            owner: row.try_get("owner")?,
            label: row.try_get("label")?,
            scopes: row.try_get("scopes")?,
            created_at: row.try_get("created_at")?,
            revoked_at: row.try_get("revoked_at")?,
        })
    })
    .transpose()
}
