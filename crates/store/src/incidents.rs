//! Paquete de incidente (E12-S2, ADR-0070): uno por issue, lo arma el worker en el primer wake
//! y se reusa en los siguientes. Además, las lecturas del log que necesita el enriquecedor.

use ak_domain::{EventId, EventSource, IssueId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;
use crate::events::{SELECT_EVENT, StoredEvent, decode};

#[derive(Debug, Clone, PartialEq)]
pub struct StoredPackage {
    pub issue_id: IssueId,
    pub origin_event_id: EventId,
    pub package: serde_json::Value,
    pub tokens: i32,
    pub build_ms: i32,
    pub created_at: DateTime<Utc>,
}

pub async fn get(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<Option<StoredPackage>, StoreError> {
    let row = sqlx::query(
        "SELECT issue_id, origin_event_id, package, tokens, build_ms, created_at
         FROM incident_packages WHERE issue_id = $1",
    )
    .bind(issue.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(StoredPackage {
            issue_id: IssueId::from_uuid(r.try_get("issue_id")?),
            origin_event_id: EventId::from_uuid(r.try_get("origin_event_id")?),
            package: r.try_get("package")?,
            tokens: r.try_get("tokens")?,
            build_ms: r.try_get("build_ms")?,
            created_at: r.try_get("created_at")?,
        })
    })
    .transpose()
}

/// Guarda el paquete si el issue todavía no tiene uno. `false` si ya había (otro worker ganó).
pub async fn insert(
    conn: &mut PgConnection,
    issue: IssueId,
    origin_event: EventId,
    package: &serde_json::Value,
    tokens: u32,
    build_ms: u32,
) -> Result<bool, StoreError> {
    let tokens = i32::try_from(tokens).map_err(|_| StoreError::Invalid("tokens fuera de rango"))?;
    let build_ms = i32::try_from(build_ms).unwrap_or(i32::MAX);
    let done = sqlx::query(
        "INSERT INTO incident_packages (issue_id, tenant_id, origin_event_id, package, tokens, build_ms)
         SELECT i.id, i.tenant_id, $2, $3, $4, $5 FROM issues i WHERE i.id = $1
         ON CONFLICT (issue_id) DO NOTHING",
    )
    .bind(issue.as_uuid())
    .bind(origin_event.as_uuid())
    .bind(package)
    .bind(tokens)
    .bind(build_ms)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Pushes de una forja específica (`github` o `gitlab`, RH-27) al repo con
/// `after < occurred_at <= before`, del más nuevo al más viejo. Otra fuente devuelve vacío.
pub async fn pushes_for_repo(
    conn: &mut PgConnection,
    tenant: TenantId,
    source: EventSource,
    repo: &str,
    after: DateTime<Utc>,
    before: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<StoredEvent>, StoreError> {
    let forge = match source {
        EventSource::Github => "github",
        EventSource::Gitlab => "gitlab",
        _ => return Ok(Vec::new()),
    };
    let rows = sqlx::query(&format!(
        "{SELECT_EVENT} WHERE tenant_id = $1 AND kind = 'push' AND source = $2::event_source
            AND subject->>'repo' = $3 AND occurred_at > $4 AND occurred_at <= $5
         ORDER BY seq DESC LIMIT $6"
    ))
    .bind(tenant.as_uuid())
    .bind(forge)
    .bind(repo)
    .bind(after)
    .bind(before)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Un issue anterior con la misma huella.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousIssue {
    pub id: IssueId,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

/// Issues del tenant con la huella, sin `exclude`, del más nuevo al más viejo.
pub async fn previous_by_fingerprint(
    conn: &mut PgConnection,
    tenant: TenantId,
    fingerprint: &str,
    exclude: IssueId,
    limit: i64,
) -> Result<Vec<PreviousIssue>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, state::text AS state, created_at FROM issues
         WHERE tenant_id = $1 AND fingerprint = $2 AND id <> $3
         ORDER BY created_at DESC, id DESC LIMIT $4",
    )
    .bind(tenant.as_uuid())
    .bind(fingerprint)
    .bind(exclude.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(PreviousIssue {
                id: IssueId::from_uuid(r.try_get("id")?),
                state: r.try_get("state")?,
                created_at: r.try_get("created_at")?,
            })
        })
        .collect()
}
