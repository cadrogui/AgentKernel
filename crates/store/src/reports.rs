//! Lecturas de solo consulta para operadores (`akctl status`) y páginas por cursor de la API
//! (E9-S1). No cambian estado. Las páginas filtran siempre por tenant y usan keyset: el cursor
//! es la clave de orden del último elemento, nunca un offset.

use ak_domain::{AgentState, IssueId, IssueState, PauseCause, RoleHold, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::events::StoredEvent;
use crate::issues::IssueRecord;
use crate::pauses::RolePauseReason;
use crate::runs::RunRecord;
use crate::{StoreError, codec, events, issues, runs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateCount {
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueSummary {
    pub id: IssueId,
    pub title: String,
    pub role: String,
    pub state: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub block_reason: Option<String>,
    pub pause_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub id: RunId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub state: String,
    pub outcome: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

/// Issues por estado, en el orden del enum de Postgres.
pub async fn issue_counts(conn: &mut PgConnection) -> Result<Vec<StateCount>, StoreError> {
    let rows = sqlx::query(
        "SELECT state::text AS state, count(*) AS n FROM issues GROUP BY state ORDER BY state",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(StateCount {
                state: row.try_get("state")?,
                count: row.try_get("n")?,
            })
        })
        .collect()
}

/// Los últimos issues creados.
pub async fn recent_issues(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, title, role, state::text AS state, attempts, max_attempts,
            block_reason::text AS block_reason, pause_reason::text AS pause_reason
         FROM issues ORDER BY created_at DESC, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(IssueSummary {
                id: IssueId::from_uuid(row.try_get("id")?),
                title: row.try_get("title")?,
                role: row.try_get("role")?,
                state: row.try_get("state")?,
                attempts: row.try_get("attempts")?,
                max_attempts: row.try_get("max_attempts")?,
                block_reason: row.try_get("block_reason")?,
                pause_reason: row.try_get("pause_reason")?,
            })
        })
        .collect()
}

/// Las últimas corridas, de la más nueva a la más vieja.
pub async fn recent_runs(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<RunSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, issue_id, role, worker_id, state::text AS state, outcome::text AS outcome,
            started_at, ended_at
         FROM runs ORDER BY started_at DESC, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RunSummary {
                id: RunId::from_uuid(row.try_get("id")?),
                issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
                role: row.try_get("role")?,
                worker_id: row.try_get("worker_id")?,
                state: row.try_get("state")?,
                outcome: row.try_get("outcome")?,
                started_at: row.try_get("started_at")?,
                ended_at: row.try_get("ended_at")?,
            })
        })
        .collect()
}

/// Clave de orden de las páginas de issues y runs: (momento, id), de la más nueva a la más vieja.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyset {
    pub at: DateTime<Utc>,
    pub id: Uuid,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Page<T, C> {
    pub items: Vec<T>,
    /// Cursor para la página siguiente; `None` si esta es la última.
    pub next: Option<C>,
}

/// Issue con su momento de creación (la clave de orden de la página).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRow {
    pub issue: IssueRecord,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Estado visible del agente (E7-S5): el del issue más la pausa de su rol y la ausencia de
    /// workers. `None` para un issue `open`.
    pub agent_state: Option<AgentState>,
}

/// Pausa vigente del rol del issue (breaker antes que cuota: la del breaker espera a un humano),
/// hold de cuota vigente que retiene el job en cola del issue (`role_holds`, E4-S6; el mismo
/// `role_held` que usa `job_dispatchable`) y episodio "sin worker" abierto del tenant
/// (ADR-0034 §2).
const AGENT_ENV_COLUMNS: &str = "(SELECT p.reason::text FROM role_pauses p
        WHERE p.tenant_id = issues.tenant_id AND p.role = issues.role AND p.cleared_at IS NULL
          AND (p.resets_at IS NULL OR p.resets_at > now())
        ORDER BY (p.reason = 'subscription_quota'), p.paused_at LIMIT 1) AS role_pause,
    COALESCE((SELECT bool_or(role_held(j.tenant_id, j.role, job_severity(j), now()))
        FROM jobs j WHERE j.issue_id = issues.id AND j.state = 'queued'), false) AS quota_held,
    COALESCE((SELECT e.kind = 'worker.missing' FROM events e
        WHERE e.tenant_id = issues.tenant_id AND e.kind IN ('worker.missing', 'worker.back')
        ORDER BY e.seq DESC LIMIT 1), false) AS worker_missing";

fn decode_issue_row(row: &sqlx::postgres::PgRow) -> Result<IssueRow, StoreError> {
    let issue = issues::decode(row)?;
    let pause = issue.pause_reason.map(|p| match p {
        issues::PauseReason::BudgetHard => PauseCause::Budget,
        issues::PauseReason::NoProgress | issues::PauseReason::ConsecutiveFailures => {
            PauseCause::Breaker
        }
        issues::PauseReason::Manual => PauseCause::Manual,
    });
    let hold = row
        .try_get::<Option<String>, _>("role_pause")?
        .as_deref()
        .map(RolePauseReason::parse)
        .transpose()?
        .map(|r| match r {
            RolePauseReason::SubscriptionQuota => RoleHold::Quota,
            RolePauseReason::TokenSpike | RolePauseReason::ConsecutiveFailures => RoleHold::Breaker,
            RolePauseReason::Manual => RoleHold::Manual,
        });
    let hold = match hold {
        Some(hold) => Some(hold),
        None if row.try_get::<bool, _>("quota_held")? => Some(RoleHold::Quota),
        None => None,
    };
    let worker_missing: bool = row.try_get("worker_missing")?;
    let agent_state =
        AgentState::derive(issue.state, pause).map(|s| s.with_environment(hold, worker_missing));
    Ok(IssueRow {
        issue,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        agent_state,
    })
}

#[derive(Debug, Clone, Default)]
pub struct IssueFilter {
    pub state: Option<IssueState>,
    pub role: Option<String>,
    pub objective_id: Option<Uuid>,
}

/// Issues del tenant, de la más nueva a la más vieja.
pub async fn issues_page(
    conn: &mut PgConnection,
    tenant: TenantId,
    filter: &IssueFilter,
    after: Option<Keyset>,
    limit: i64,
) -> Result<Page<IssueRow, Keyset>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {cols}, created_at, updated_at, {env} FROM issues
         WHERE tenant_id = $1
           AND ($2::issue_state IS NULL OR state = $2::issue_state)
           AND ($3::text IS NULL OR role = $3)
           AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5))
           AND ($7::uuid IS NULL OR objective_id = $7)
         ORDER BY created_at DESC, id DESC
         LIMIT $6",
        cols = issues::COLUMNS,
        env = AGENT_ENV_COLUMNS
    ))
    .bind(tenant.as_uuid())
    .bind(filter.state.map(codec::issue_state))
    .bind(&filter.role)
    .bind(after.map(|k| k.at))
    .bind(after.map(|k| k.id))
    .bind(limit + 1)
    .bind(filter.objective_id)
    .fetch_all(conn)
    .await?;
    let items = rows
        .iter()
        .map(decode_issue_row)
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(paginate(items, limit, |r| Keyset {
        at: r.created_at,
        id: r.issue.id.as_uuid(),
    }))
}

/// Un issue del tenant con sus momentos; `None` si no existe o es de otro tenant.
pub async fn issue_row(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: IssueId,
) -> Result<Option<IssueRow>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {cols}, created_at, updated_at, {env} FROM issues
         WHERE id = $1 AND tenant_id = $2",
        cols = issues::COLUMNS,
        env = AGENT_ENV_COLUMNS
    ))
    .bind(id.as_uuid())
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_issue_row).transpose()
}

/// Corridas del tenant (opcionalmente de un issue), de la más nueva a la más vieja.
pub async fn runs_page(
    conn: &mut PgConnection,
    tenant: TenantId,
    issue: Option<IssueId>,
    after: Option<Keyset>,
    limit: i64,
) -> Result<Page<RunRecord, Keyset>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {cols} FROM runs
         WHERE tenant_id = $1
           AND ($2::uuid IS NULL OR issue_id = $2)
           AND ($3::timestamptz IS NULL OR (started_at, id) < ($3, $4))
         ORDER BY started_at DESC, id DESC
         LIMIT $5",
        cols = runs::COLUMNS
    ))
    .bind(tenant.as_uuid())
    .bind(issue.map(|i| i.as_uuid()))
    .bind(after.map(|k| k.at))
    .bind(after.map(|k| k.id))
    .bind(limit + 1)
    .fetch_all(conn)
    .await?;
    let items = rows
        .iter()
        .map(runs::decode)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(paginate(items, limit, |r| Keyset {
        at: r.started_at,
        id: r.id.as_uuid(),
    }))
}

/// Una corrida del tenant; `None` si no existe o es de otro tenant.
pub async fn run(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: RunId,
) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {cols} FROM runs WHERE id = $1 AND tenant_id = $2",
        cols = runs::COLUMNS
    ))
    .bind(id.as_uuid())
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(runs::decode).transpose()
}

/// Eventos del tenant en orden de `seq` (el orden del log), desde `after_seq` exclusive.
pub async fn events_page(
    conn: &mut PgConnection,
    tenant: TenantId,
    kind: Option<&str>,
    after_seq: Option<i64>,
    limit: i64,
) -> Result<Page<StoredEvent, i64>, StoreError> {
    let rows = sqlx::query(&format!(
        "{select} WHERE tenant_id = $1 AND ($2::text IS NULL OR kind = $2) AND seq > $3
         ORDER BY seq LIMIT $4",
        select = events::SELECT_EVENT
    ))
    .bind(tenant.as_uuid())
    .bind(kind)
    .bind(after_seq.unwrap_or(0))
    .bind(limit + 1)
    .fetch_all(conn)
    .await?;
    let items = rows
        .iter()
        .map(events::decode)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(paginate(items, limit, |e| e.seq))
}

/// Un evento del tenant por id; `None` si no existe o es de otro tenant.
pub async fn event(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<StoredEvent>, StoreError> {
    let row = sqlx::query(&format!(
        "{select} WHERE id = $1 AND tenant_id = $2",
        select = events::SELECT_EVENT
    ))
    .bind(id)
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(events::decode).transpose()
}

/// Ventana de `stats`. `Day` y `Month` son calendario UTC (el mismo corte que el tope diario
/// del worker); `All`, desde el principio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsPeriod {
    Day,
    Month,
    All,
}

impl StatsPeriod {
    fn as_sql(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Month => "month",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantStats {
    /// Comienzo de la ventana; `None` con `All`.
    pub since: Option<DateTime<Utc>>,
    pub until: DateTime<Utc>,
    /// Foto actual, sin ventana.
    pub issues_by_state: Vec<StateCount>,
    /// Corridas empezadas en la ventana, por resultado (`running` si no terminó).
    pub runs_by_outcome: Vec<StateCount>,
    /// Issues que pasaron a `done` en la ventana (`issues.done_at`, ADR-0056).
    pub delivered_issues: i64,
    pub ledger_entries: i64,
    pub weighted_tokens: i64,
    pub unpriced_entries: i64,
    pub cost_micros: i64,
    /// Métricas de eficiencia por rol en la ventana (E5-S4, `role_efficiency`).
    pub by_role: Vec<RoleEfficiency>,
}

/// Contadores crudos de un rol en una ventana (función SQL `role_efficiency`, ADR-0056). Los
/// derivados (por issue, ratio de cache) los calcula `ak_ledger::efficiency`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleEfficiency {
    pub role: String,
    pub weighted_tokens: i64,
    /// Entrada + escritura de cache + lectura de cache.
    pub prompt_tokens: i64,
    pub cache_read_tokens: i64,
    pub rtk_bytes_saved: i64,
    pub delivered_issues: i64,
    pub runs: i64,
    pub runs_without_progress: i64,
    pub wakes_idle: i64,
}

/// Métricas por rol del tenant en `[since, until)`; `since = None` es desde el principio.
pub async fn role_efficiency(
    conn: &mut PgConnection,
    tenant: TenantId,
    since: Option<DateTime<Utc>>,
    until: DateTime<Utc>,
) -> Result<Vec<RoleEfficiency>, StoreError> {
    let rows = sqlx::query(
        "SELECT role, weighted_tokens, prompt_tokens, cache_read_tokens, rtk_bytes_saved,
            delivered_issues, runs, runs_without_progress, wakes_idle
         FROM role_efficiency($1, $2, $3)",
    )
    .bind(tenant.as_uuid())
    .bind(since)
    .bind(until)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RoleEfficiency {
                role: row.try_get("role")?,
                weighted_tokens: row.try_get("weighted_tokens")?,
                prompt_tokens: row.try_get("prompt_tokens")?,
                cache_read_tokens: row.try_get("cache_read_tokens")?,
                rtk_bytes_saved: row.try_get("rtk_bytes_saved")?,
                delivered_issues: row.try_get("delivered_issues")?,
                runs: row.try_get("runs")?,
                runs_without_progress: row.try_get("runs_without_progress")?,
                wakes_idle: row.try_get("wakes_idle")?,
            })
        })
        .collect()
}

/// Tenants con algo que medir en `[since, until)`: asientos, corridas empezadas, progreso fijado
/// o issues entregados (`done_at`), las mismas ventanas que `role_efficiency`.
pub async fn tenants_with_activity(
    conn: &mut PgConnection,
    since: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Vec<TenantId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM ledger_entries WHERE recorded_at >= $1 AND recorded_at < $2
         UNION
         SELECT tenant_id FROM runs WHERE started_at >= $1 AND started_at < $2
         UNION
         SELECT tenant_id FROM runs WHERE progressed_at >= $1 AND progressed_at < $2
         UNION
         SELECT tenant_id FROM issues WHERE done_at >= $1 AND done_at < $2
         ORDER BY 1",
    )
    .bind(since)
    .bind(until)
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().map(TenantId::from_uuid).collect())
}

fn state_counts(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<StateCount>, StoreError> {
    rows.iter()
        .map(|row| {
            Ok(StateCount {
                state: row.try_get("state")?,
                count: row.try_get("n")?,
            })
        })
        .collect()
}

/// Cifras del tenant en la ventana (`akctl stats`, `GET /v1/stats`).
pub async fn stats(
    conn: &mut PgConnection,
    tenant: TenantId,
    period: StatsPeriod,
) -> Result<TenantStats, StoreError> {
    let (since, until): (Option<DateTime<Utc>>, DateTime<Utc>) = sqlx::query_as(
        "SELECT CASE $1
                WHEN 'day' THEN date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                WHEN 'month' THEN date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
            END,
            now()",
    )
    .bind(period.as_sql())
    .fetch_one(&mut *conn)
    .await?;
    let issues_by_state = state_counts(
        &sqlx::query(
            "SELECT state::text AS state, count(*) AS n FROM issues WHERE tenant_id = $1
             GROUP BY state ORDER BY state",
        )
        .bind(tenant.as_uuid())
        .fetch_all(&mut *conn)
        .await?,
    )?;
    let runs_by_outcome = state_counts(
        &sqlx::query(
            "SELECT COALESCE(outcome::text, 'running') AS state, count(*) AS n FROM runs
             WHERE tenant_id = $1 AND ($2::timestamptz IS NULL OR started_at >= $2)
             GROUP BY 1 ORDER BY 1",
        )
        .bind(tenant.as_uuid())
        .bind(since)
        .fetch_all(&mut *conn)
        .await?,
    )?;
    let delivered_issues: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM issues
         WHERE tenant_id = $1 AND done_at >= COALESCE($2::timestamptz, '-infinity')
           AND done_at < $3",
    )
    .bind(tenant.as_uuid())
    .bind(since)
    .bind(until)
    .fetch_one(&mut *conn)
    .await?;
    let ledger = sqlx::query(
        "SELECT count(*) AS entries,
            COALESCE(sum(weighted_tokens), 0)::bigint AS weighted,
            count(*) FILTER (WHERE unpriced) AS unpriced,
            COALESCE(sum(cost_micros), 0)::bigint AS cost
         FROM ledger_entries
         WHERE tenant_id = $1 AND ($2::timestamptz IS NULL OR recorded_at >= $2)
           AND recorded_at < $3",
    )
    .bind(tenant.as_uuid())
    .bind(since)
    .bind(until)
    .fetch_one(&mut *conn)
    .await?;
    let by_role = role_efficiency(&mut *conn, tenant, since, until).await?;
    Ok(TenantStats {
        since,
        until,
        issues_by_state,
        runs_by_outcome,
        delivered_issues,
        ledger_entries: ledger.try_get("entries")?,
        weighted_tokens: ledger.try_get("weighted")?,
        unpriced_entries: ledger.try_get("unpriced")?,
        cost_micros: ledger.try_get("cost")?,
        by_role,
    })
}

/// Recorta a `limit` (se pidió uno de más para saber si hay otra página) y arma el cursor.
pub(crate) fn paginate<T, C>(mut items: Vec<T>, limit: i64, key: impl Fn(&T) -> C) -> Page<T, C> {
    let limit = usize::try_from(limit).unwrap_or(0);
    let next = if items.len() > limit {
        items.truncate(limit);
        items.last().map(key)
    } else {
        None
    };
    Page { items, next }
}
