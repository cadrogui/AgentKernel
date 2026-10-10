use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use chrono::{DateTime, Utc};
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::LedgerError;
use crate::entry::{LedgerEntry, PricedEntry};

/// Suma de todos los asientos. `cost_micros` ignora los `unpriced` sin costo del proveedor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedgerTotals {
    pub entries: u64,
    pub weighted_tokens: u64,
    pub unpriced_entries: u64,
    pub cost_micros: u64,
}

/// Repositorio append-only de `ledger_entries`. A propósito no tiene `update` ni `delete`.
#[derive(Clone)]
pub struct LedgerRepository {
    pool: PgPool,
}

const COLUMNS: &str = "id, tenant_id, run_id, role, profile, provider, model, input_tokens, \
    cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens, weighted_tokens, \
    cost_micros, unpriced, price_version, rtk_bytes_saved, recorded_at";

impl LedgerRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn append(&self, entry: &PricedEntry) -> Result<LedgerEntry, LedgerError> {
        let mut conn = self.pool.acquire().await?;
        insert(&mut conn, entry).await
    }

    /// Asienta todos los borradores de una corrida **una sola vez** (ADR-0018): bajo un lock
    /// por corrida, si la corrida ya tiene asientos no inserta nada y devuelve `None`. Como
    /// los borradores de una corrida entran juntos en la transacción, "alguno" equivale a
    /// "todos". Lo usan el worker y la recuperación desde el spool, que pueden competir.
    pub async fn append_run_once(
        &self,
        run_id: RunId,
        entries: &[PricedEntry],
    ) -> Result<Option<Vec<LedgerEntry>>, LedgerError> {
        if entries.iter().any(|e| e.draft().run_id != run_id) {
            return Err(LedgerError::OutOfRange("asiento de otra corrida"));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 7))")
            .bind(run_id.as_uuid())
            .execute(&mut *tx)
            .await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM ledger_entries WHERE run_id = $1)")
                .bind(run_id.as_uuid())
                .fetch_one(&mut *tx)
                .await?;
        if exists {
            return Ok(None);
        }
        let mut stored = Vec::with_capacity(entries.len());
        for entry in entries {
            stored.push(insert(&mut tx, entry).await?);
        }
        tx.commit().await?;
        Ok(Some(stored))
    }
}

async fn insert(conn: &mut PgConnection, entry: &PricedEntry) -> Result<LedgerEntry, LedgerError> {
    let d = entry.draft();
    let sql = format!(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model, \
             input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens, \
             weighted_tokens, cost_micros, unpriced, price_version, rtk_bytes_saved) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
             RETURNING {COLUMNS}"
    );
    let row = sqlx::query(&sql)
        .bind(d.tenant_id.as_uuid())
        .bind(d.run_id.as_uuid())
        .bind(&d.role)
        .bind(&d.profile)
        .bind(&d.provider)
        .bind(&d.model)
        .bind(to_i64(d.usage.input_tokens, "input_tokens")?)
        .bind(to_i64(d.usage.cache_write_tokens, "cache_write_tokens")?)
        .bind(ttl_to_sql(d.usage.cache_write_ttl))
        .bind(to_i64(d.usage.cache_read_tokens, "cache_read_tokens")?)
        .bind(to_i64(d.usage.output_tokens, "output_tokens")?)
        .bind(to_i64(entry.weighted_tokens(), "weighted_tokens")?)
        .bind(
            entry
                .cost_micros()
                .map(|c| to_i64(c, "cost_micros"))
                .transpose()?,
        )
        .bind(entry.unpriced())
        .bind(entry.price_version().as_str())
        // Campo opcional: un valor fuera de rango se descarta, nunca impide el asiento
        // (invariante 3, QA D1).
        .bind(
            d.rtk_bytes_saved
                .and_then(|b| i64::try_from(b).ok())
                .filter(|b| *b >= 0),
        )
        .fetch_one(conn)
        .await?;
    from_row(&row)
}

impl LedgerRepository {
    /// Totales de todos los asientos (`akctl status`).
    pub async fn totals(&self) -> Result<LedgerTotals, LedgerError> {
        let row = sqlx::query(
            "SELECT count(*) AS entries, \
                COALESCE(sum(weighted_tokens), 0)::bigint AS weighted, \
                count(*) FILTER (WHERE unpriced) AS unpriced, \
                COALESCE(sum(cost_micros), 0)::bigint AS cost \
             FROM ledger_entries",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(LedgerTotals {
            entries: to_u64(row.try_get("entries")?, "entries")?,
            weighted_tokens: to_u64(row.try_get("weighted")?, "weighted_tokens")?,
            unpriced_entries: to_u64(row.try_get("unpriced")?, "unpriced")?,
            cost_micros: to_u64(row.try_get("cost")?, "cost_micros")?,
        })
    }

    /// Asientos de una corrida en orden de registro.
    pub async fn entries_for_run(&self, run_id: RunId) -> Result<Vec<LedgerEntry>, LedgerError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM ledger_entries WHERE run_id = $1 ORDER BY recorded_at, id"
        );
        let rows = sqlx::query(&sql)
            .bind(run_id.as_uuid())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(from_row).collect()
    }
}

/// Página de asientos de un tenant, del más nuevo al más viejo (API, E9-S1). El cursor es
/// `(recorded_at, id)` del último asiento de la página; `None` si no hay más.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerPage {
    pub entries: Vec<LedgerEntry>,
    pub next: Option<(DateTime<Utc>, Uuid)>,
}

impl LedgerRepository {
    pub async fn page(
        &self,
        tenant: TenantId,
        run_id: Option<RunId>,
        after: Option<(DateTime<Utc>, Uuid)>,
        limit: i64,
    ) -> Result<LedgerPage, LedgerError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM ledger_entries \
             WHERE tenant_id = $1 AND ($2::uuid IS NULL OR run_id = $2) \
               AND ($3::timestamptz IS NULL OR (recorded_at, id) < ($3, $4)) \
             ORDER BY recorded_at DESC, id DESC LIMIT $5"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant.as_uuid())
            .bind(run_id.map(|r| r.as_uuid()))
            .bind(after.map(|(at, _)| at))
            .bind(after.map(|(_, id)| id))
            .bind(limit + 1)
            .fetch_all(&self.pool)
            .await?;
        let mut entries = rows.iter().map(from_row).collect::<Result<Vec<_>, _>>()?;
        let limit = usize::try_from(limit).unwrap_or(0);
        let next = if entries.len() > limit {
            entries.truncate(limit);
            entries.last().map(|e| (e.recorded_at, e.id))
        } else {
            None
        };
        Ok(LedgerPage { entries, next })
    }
}

fn to_i64(v: u64, field: &'static str) -> Result<i64, LedgerError> {
    i64::try_from(v).map_err(|_| LedgerError::OutOfRange(field))
}

fn to_u64(v: i64, field: &'static str) -> Result<u64, LedgerError> {
    u64::try_from(v).map_err(|_| LedgerError::OutOfRange(field))
}

fn ttl_to_sql(ttl: CacheTtl) -> &'static str {
    match ttl {
        CacheTtl::FiveMinutes => "5m",
        CacheTtl::OneHour => "1h",
        CacheTtl::None => "none",
    }
}

fn ttl_from_sql(s: &str) -> Result<CacheTtl, LedgerError> {
    match s {
        "5m" => Ok(CacheTtl::FiveMinutes),
        "1h" => Ok(CacheTtl::OneHour),
        "none" => Ok(CacheTtl::None),
        _ => Err(LedgerError::OutOfRange("cache_write_ttl")),
    }
}

fn from_row(row: &PgRow) -> Result<LedgerEntry, LedgerError> {
    let ttl: String = row.try_get("cache_write_ttl")?;
    let recorded_at: DateTime<Utc> = row.try_get("recorded_at")?;
    let tenant: Uuid = row.try_get("tenant_id")?;
    let run: Uuid = row.try_get("run_id")?;
    Ok(LedgerEntry {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(tenant),
        run_id: RunId::from_uuid(run),
        role: row.try_get("role")?,
        profile: row.try_get("profile")?,
        provider: row.try_get("provider")?,
        model: row.try_get("model")?,
        usage: Usage {
            input_tokens: to_u64(row.try_get("input_tokens")?, "input_tokens")?,
            cache_write_tokens: to_u64(row.try_get("cache_write_tokens")?, "cache_write_tokens")?,
            cache_write_ttl: ttl_from_sql(&ttl)?,
            cache_read_tokens: to_u64(row.try_get("cache_read_tokens")?, "cache_read_tokens")?,
            output_tokens: to_u64(row.try_get("output_tokens")?, "output_tokens")?,
            provider_cost_micros: None,
        },
        weighted_tokens: to_u64(row.try_get("weighted_tokens")?, "weighted_tokens")?,
        cost_micros: row
            .try_get::<Option<i64>, _>("cost_micros")?
            .map(|c| to_u64(c, "cost_micros"))
            .transpose()?,
        unpriced: row.try_get("unpriced")?,
        price_version: row.try_get("price_version")?,
        rtk_bytes_saved: row
            .try_get::<Option<i64>, _>("rtk_bytes_saved")?
            .map(|b| to_u64(b, "rtk_bytes_saved"))
            .transpose()?,
        recorded_at,
    })
}
