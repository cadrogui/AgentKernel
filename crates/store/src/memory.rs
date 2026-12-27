//! Memoria de los agentes (E10-S5, ADR-0037, ADR-0068): `memory_entries`. El worker inserta
//! (la base fija tenant, rol, issue, fechas y vencimiento a partir de la corrida); la lectura es
//! por `(rol, proyecto)` para la instantánea y por filtros para la API. La purga es humana y
//! prueba el secreto de la key en la base ([`purge_with_key`]).

use ak_domain::memory::{MemoryDraft, MemoryKind, MemoryProvenance};
use ak_domain::{EventId, IssueId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub role: String,
    pub project: String,
    pub kind: MemoryKind,
    pub provenance: MemoryProvenance,
    pub title: String,
    pub body: String,
    pub source_run_id: RunId,
    pub source_issue_id: IssueId,
    pub source_event_id: Option<EventId>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub purged_at: Option<DateTime<Utc>>,
    pub purged_by: Option<String>,
}

/// Una entrada a insertar. `slot` la identifica dentro de su corrida (`progress`, `note:3`):
/// reinsertar el mismo slot no duplica.
#[derive(Debug, Clone)]
pub struct NewEntry<'a> {
    pub id: Uuid,
    pub run_id: RunId,
    pub project: &'a str,
    pub draft: &'a MemoryDraft,
    pub source_event_id: Option<EventId>,
    pub slot: &'a str,
}

const COLUMNS: &str = "id, tenant_id, role, project, kind::text AS kind, \
                       provenance::text AS provenance, title, body, source_run_id, \
                       source_issue_id, source_event_id, created_at, expires_at, purged_at, \
                       purged_by";

fn decode(row: &PgRow) -> Result<MemoryEntry, StoreError> {
    let kind: String = row.try_get("kind")?;
    let provenance: String = row.try_get("provenance")?;
    let purged_at: Option<DateTime<Utc>> = row.try_get("purged_at")?;
    let body = if purged_at.is_some() {
        String::new()
    } else {
        row.try_get("body")?
    };
    Ok(MemoryEntry {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        role: row.try_get("role")?,
        project: row.try_get("project")?,
        kind: MemoryKind::parse(&kind).ok_or(StoreError::Corrupt {
            column: "memory_entries.kind",
            value: kind.clone(),
        })?,
        provenance: MemoryProvenance::parse(&provenance).ok_or(StoreError::Corrupt {
            column: "memory_entries.provenance",
            value: provenance.clone(),
        })?,
        title: row.try_get("title")?,
        body,
        source_run_id: RunId::from_uuid(row.try_get("source_run_id")?),
        source_issue_id: IssueId::from_uuid(row.try_get("source_issue_id")?),
        source_event_id: row
            .try_get::<Option<Uuid>, _>("source_event_id")?
            .map(EventId::from_uuid),
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        purged_at,
        purged_by: row.try_get("purged_by")?,
    })
}

/// Inserta la entrada; `false` si ese slot de la corrida ya estaba.
pub async fn insert(conn: &mut PgConnection, entry: &NewEntry<'_>) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO memory_entries
             (id, project, kind, provenance, title, body, source_run_id, source_event_id, slot)
         VALUES ($1, $2, $3::memory_kind, $4::memory_provenance, $5, $6, $7, $8, $9)
         ON CONFLICT (source_run_id, slot) DO NOTHING",
    )
    .bind(entry.id)
    .bind(entry.project)
    .bind(entry.draft.kind.as_str())
    .bind(entry.draft.provenance.as_str())
    .bind(&entry.draft.title)
    .bind(&entry.draft.body)
    .bind(entry.run_id.as_uuid())
    .bind(entry.source_event_id.map(|e| e.as_uuid()))
    .bind(entry.slot)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Entradas vigentes de `(rol, proyecto)` a `now`, las más recientes primero.
pub async fn snapshot(
    conn: &mut PgConnection,
    tenant: TenantId,
    role: &str,
    project: &str,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<MemoryEntry>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM memory_entries
         WHERE tenant_id = $1 AND role = $2 AND project = $3
           AND purged_at IS NULL AND expires_at > $4
         ORDER BY created_at DESC, ord DESC
         LIMIT $5"
    ))
    .bind(tenant.as_uuid())
    .bind(role)
    .bind(project)
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Filtros de la lista de la API. Por defecto, solo lo vigente.
#[derive(Debug, Clone, Default)]
pub struct ListFilter<'a> {
    pub role: Option<&'a str>,
    pub project: Option<&'a str>,
    pub kind: Option<MemoryKind>,
    /// Búsqueda de texto (`websearch_to_tsquery('simple', ...)` sobre título y cuerpo).
    pub query: Option<&'a str>,
    /// También las purgadas y las vencidas (auditoría).
    pub include_inactive: bool,
}

pub async fn list(
    conn: &mut PgConnection,
    tenant: TenantId,
    filter: &ListFilter<'_>,
    before: Option<(DateTime<Utc>, Uuid)>,
    limit: i64,
) -> Result<Vec<MemoryEntry>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM memory_entries
         WHERE tenant_id = $1
           AND ($2::text IS NULL OR role = $2)
           AND ($3::text IS NULL OR project = $3)
           AND ($4::memory_kind IS NULL OR kind = $4::memory_kind)
           AND ($5::text IS NULL OR search @@ websearch_to_tsquery('simple', $5))
           AND ($6 OR (purged_at IS NULL AND expires_at > now()))
           AND ($7::timestamptz IS NULL OR (created_at, id) < ($7, $8))
         ORDER BY created_at DESC, id DESC
         LIMIT $9"
    ))
    .bind(tenant.as_uuid())
    .bind(filter.role)
    .bind(filter.project)
    .bind(filter.kind.map(MemoryKind::as_str))
    .bind(filter.query)
    .bind(filter.include_inactive)
    .bind(before.map(|(at, _)| at))
    .bind(before.map(|(_, id)| id))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

pub async fn get(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<MemoryEntry>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM memory_entries WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant.as_uuid())
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Purga humana (ADR-0037 §4): la base prueba el secreto de la key, exige `operate`, marca
/// `purged_*` y emite `memory.purged` con el humano. Devuelve los ids purgados (vacío si no
/// había nada vigente que coincidiera).
pub async fn purge_with_key(
    conn: &mut PgConnection,
    prefix: &str,
    // Solo como parámetro ligado; quien llama lo guarda en un `Secret`.
    secret: &str,
    role: &str,
    project: &str,
    id: Option<Uuid>,
) -> Result<Vec<Uuid>, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT purge_memory_with_key($1, $2, $3, $4, $5)")
            .bind(prefix)
            .bind(secret)
            .bind(role)
            .bind(project)
            .bind(id)
            .fetch_all(conn)
            .await?,
    )
}
