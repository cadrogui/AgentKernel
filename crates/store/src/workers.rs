//! Latido de los workers (E7-S5, ADR-0034 §2). Cada vuelta del worker hace upsert de su fila;
//! la base fecha el latido (`worker_heartbeats_guard`). La detección de "sin worker" es SQL y
//! los episodios se leen del log (`worker.missing` / `worker.back`).

use ak_domain::TenantId;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub worker_id: String,
    pub host: String,
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

pub async fn beat(
    conn: &mut PgConnection,
    worker_id: &str,
    host: &str,
    version: &str,
    started_at: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO worker_heartbeats (worker_id, host, version, started_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (worker_id) DO UPDATE
         SET host = EXCLUDED.host, version = EXCLUDED.version,
             started_at = EXCLUDED.started_at, last_seen_at = now()",
    )
    .bind(worker_id)
    .bind(host)
    .bind(version)
    .bind(started_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Workers conocidos, del latido más nuevo al más viejo.
pub async fn list(conn: &mut PgConnection, limit: i64) -> Result<Vec<Heartbeat>, StoreError> {
    let rows = sqlx::query(
        "SELECT worker_id, host, version, started_at, last_seen_at FROM worker_heartbeats
         ORDER BY last_seen_at DESC, worker_id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(Heartbeat {
                worker_id: row.try_get("worker_id")?,
                host: row.try_get("host")?,
                version: row.try_get("version")?,
                started_at: row.try_get("started_at")?,
                last_seen_at: row.try_get("last_seen_at")?,
            })
        })
        .collect()
}

/// Algún latido posterior a `since`.
pub async fn any_alive_since(
    conn: &mut PgConnection,
    since: DateTime<Utc>,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM worker_heartbeats WHERE last_seen_at > $1)",
    )
    .bind(since)
    .fetch_one(conn)
    .await?)
}

pub async fn last_seen(conn: &mut PgConnection) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT max(last_seen_at) FROM worker_heartbeats")
            .fetch_one(conn)
            .await?,
    )
}

/// Estado del episodio de un tenant: trabajo en cola y último `worker.*` del log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantEpisode {
    pub tenant_id: TenantId,
    pub queued: i64,
    /// `seq` del último `worker.missing` si es lo último del log (episodio abierto).
    pub open_since_seq: Option<i64>,
    /// `seq` del último evento de episodio (cualquiera), o 0.
    pub last_episode_seq: i64,
}

/// Tenants con trabajo en cola o con un episodio abierto.
pub async fn episodes(conn: &mut PgConnection) -> Result<Vec<TenantEpisode>, StoreError> {
    let rows = sqlx::query(
        "WITH queued AS (
             SELECT tenant_id, count(*) AS n FROM jobs WHERE state = 'queued' GROUP BY tenant_id
         ), last AS (
             SELECT DISTINCT ON (tenant_id) tenant_id, kind, seq FROM events
             WHERE kind IN ('worker.missing', 'worker.back')
             ORDER BY tenant_id, seq DESC
         )
         SELECT COALESCE(q.tenant_id, l.tenant_id) AS tenant_id, COALESCE(q.n, 0) AS queued,
             CASE WHEN l.kind = 'worker.missing' THEN l.seq END AS open_since_seq,
             COALESCE(l.seq, 0) AS last_seq
         FROM queued q FULL JOIN last l ON l.tenant_id = q.tenant_id
         WHERE q.tenant_id IS NOT NULL OR l.kind = 'worker.missing'
         ORDER BY 1",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(TenantEpisode {
                tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
                queued: row.try_get("queued")?,
                open_since_seq: row.try_get("open_since_seq")?,
                last_episode_seq: row.try_get("last_seq")?,
            })
        })
        .collect()
}

/// Si el tenant está en un episodio "sin worker" (el último `worker.*` es `missing`).
pub async fn missing_for(conn: &mut PgConnection, tenant: TenantId) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE((SELECT kind = 'worker.missing' FROM events
             WHERE tenant_id = $1 AND kind IN ('worker.missing', 'worker.back')
             ORDER BY seq DESC LIMIT 1), false)",
    )
    .bind(tenant.as_uuid())
    .fetch_one(conn)
    .await?)
}
