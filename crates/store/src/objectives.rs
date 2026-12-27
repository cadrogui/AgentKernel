//! Objetivos y key results (E8-S3, ADR-0026).
//!
//! Dos lados con permisos distintos:
//! - **Operador humano** (`create`, `add_key_result`, `close`): funciones SECURITY DEFINER sin
//!   GRANT a `agentkernel_app`; quien llama usa una conexión de operador.
//! - **Plano de control** (lecturas, `record_measurement`, `record_source_error`,
//!   `save_progress`, `append_event`): la aplicación, con UPDATE solo sobre las columnas de
//!   medición y progreso. La base rechaza `done` sin todos los KR cumplidos y un `met` que no
//!   coincide con `current`.

use ak_domain::{
    CanonicalEvent, Comparator, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId,
    MetricSource, ObjectiveProgress, ObjectiveStatus, RawRef, Subject, TenantId, VerifierMetric,
};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;
use crate::events::{self, AppendOutcome};
use crate::reports::{Keyset, Page, paginate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewObjective {
    pub tenant_id: TenantId,
    pub title: String,
    pub description: String,
    pub owner_role: String,
    pub deadline: Option<DateTime<Utc>>,
    pub stall_after_runs: u32,
    pub stall_after_days: u32,
    /// Humano que lo define; queda en `objective.created`.
    pub created_by: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NewKeyResult {
    pub objective_id: Uuid,
    pub metric: String,
    pub comparator: Comparator,
    pub target: f64,
    pub source: MetricSource,
    pub query: String,
    pub added_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectiveRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub title: String,
    pub description: String,
    pub owner_role: String,
    pub status: ObjectiveStatus,
    pub deadline: Option<DateTime<Utc>>,
    pub stall_after_runs: i32,
    pub stall_after_days: i32,
    pub runs_without_progress: i32,
    pub last_progress_at: DateTime<Utc>,
    pub stalled_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub closed_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
}

impl ObjectiveRecord {
    pub fn progress(&self) -> ObjectiveProgress {
        ObjectiveProgress {
            runs_without_progress: u32::try_from(self.runs_without_progress).unwrap_or(0),
            last_progress_at: self.last_progress_at,
            stalled_at: self.stalled_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeyResultRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub objective_id: Uuid,
    pub metric: String,
    pub comparator: Comparator,
    pub target: f64,
    pub source: MetricSource,
    pub query: String,
    pub current: Option<f64>,
    pub met: bool,
    pub measured_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn to_db(value: u32) -> Result<i32, StoreError> {
    i32::try_from(value).map_err(|_| StoreError::Invalid("valor fuera de rango para integer"))
}

/// Operador: crea el objetivo (función `create_objective`, sin GRANT a la aplicación).
pub async fn create(conn: &mut PgConnection, new: &NewObjective) -> Result<Uuid, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT create_objective($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(new.tenant_id.as_uuid())
            .bind(&new.title)
            .bind(&new.description)
            .bind(&new.owner_role)
            .bind(new.deadline)
            .bind(to_db(new.stall_after_runs)?)
            .bind(to_db(new.stall_after_days)?)
            .bind(&new.created_by)
            .fetch_one(conn)
            .await?,
    )
}

/// Operador: agrega un KR a un objetivo activo (función `add_key_result`).
pub async fn add_key_result(
    conn: &mut PgConnection,
    new: &NewKeyResult,
) -> Result<Uuid, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT add_key_result($1, $2, $3, $4, $5::kr_source, $6, $7)")
            .bind(new.objective_id)
            .bind(&new.metric)
            .bind(new.comparator.as_str())
            .bind(new.target)
            .bind(new.source.as_str())
            .bind(&new.query)
            .bind(&new.added_by)
            .fetch_one(conn)
            .await?,
    )
}

/// Operador: cierre humano (`close_objective`). `false` si ya no estaba activo.
pub async fn close(conn: &mut PgConnection, id: Uuid, by: &str) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT close_objective($1, $2)")
        .bind(id)
        .bind(by)
        .fetch_one(conn)
        .await?)
}

const COLUMNS: &str = "id, tenant_id, title, description, owner_role, status::text AS status,
    deadline, stall_after_runs, stall_after_days, runs_without_progress, last_progress_at,
    stalled_at, created_by, closed_by, created_at, updated_at, ended_at";

const KR_COLUMNS: &str = "id, tenant_id, objective_id, metric, comparator, target,
    source::text AS source, query, current, met, measured_at, last_error, created_at,
    updated_at";

fn parse_status(value: &str) -> Result<ObjectiveStatus, StoreError> {
    Ok(match value {
        "active" => ObjectiveStatus::Active,
        "done" => ObjectiveStatus::Done,
        "closed" => ObjectiveStatus::Closed,
        _ => {
            return Err(StoreError::Corrupt {
                column: "objective_status",
                value: value.to_owned(),
            });
        }
    })
}

pub const fn status_db(status: ObjectiveStatus) -> &'static str {
    match status {
        ObjectiveStatus::Active => "active",
        ObjectiveStatus::Done => "done",
        ObjectiveStatus::Closed => "closed",
    }
}

fn decode(row: &sqlx::postgres::PgRow) -> Result<ObjectiveRecord, StoreError> {
    let status: String = row.try_get("status")?;
    Ok(ObjectiveRecord {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        title: row.try_get("title")?,
        description: row.try_get("description")?,
        owner_role: row.try_get("owner_role")?,
        status: parse_status(&status)?,
        deadline: row.try_get("deadline")?,
        stall_after_runs: row.try_get("stall_after_runs")?,
        stall_after_days: row.try_get("stall_after_days")?,
        runs_without_progress: row.try_get("runs_without_progress")?,
        last_progress_at: row.try_get("last_progress_at")?,
        stalled_at: row.try_get("stalled_at")?,
        created_by: row.try_get("created_by")?,
        closed_by: row.try_get("closed_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
        ended_at: row.try_get("ended_at")?,
    })
}

fn decode_kr(row: &sqlx::postgres::PgRow) -> Result<KeyResultRecord, StoreError> {
    let comparator: String = row.try_get("comparator")?;
    let source: String = row.try_get("source")?;
    Ok(KeyResultRecord {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        objective_id: row.try_get("objective_id")?,
        metric: row.try_get("metric")?,
        comparator: Comparator::parse(&comparator).ok_or_else(|| StoreError::Corrupt {
            column: "comparator",
            value: comparator.clone(),
        })?,
        target: row.try_get("target")?,
        source: MetricSource::parse(&source).ok_or_else(|| StoreError::Corrupt {
            column: "kr_source",
            value: source.clone(),
        })?,
        query: row.try_get("query")?,
        current: row.try_get("current")?,
        met: row.try_get("met")?,
        measured_at: row.try_get("measured_at")?,
        last_error: row.try_get("last_error")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// El objetivo del tenant; `None` si no existe o es de otro tenant.
pub async fn get(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<ObjectiveRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM objectives WHERE id = $1 AND tenant_id = $2"
    ))
    .bind(id)
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// El objetivo del tenant con su fila bloqueada hasta el fin de la transacción (`FOR UPDATE`).
/// `None` si no existe o es de otro tenant.
pub async fn get_for_update_in_tenant(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<ObjectiveRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM objectives WHERE id = $1 AND tenant_id = $2 FOR UPDATE"
    ))
    .bind(id)
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// El objetivo con su fila bloqueada hasta el fin de la transacción (sin filtro de tenant: lo
/// usa el plano de control).
pub async fn get_for_update(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<ObjectiveRecord, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM objectives WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "objective",
        id,
    })?;
    decode(&row)
}

/// Los KR del objetivo, en orden de alta.
pub async fn key_results(
    conn: &mut PgConnection,
    objective_id: Uuid,
) -> Result<Vec<KeyResultRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {KR_COLUMNS} FROM key_results WHERE objective_id = $1 ORDER BY position"
    ))
    .bind(objective_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_kr).collect()
}

/// Los KR de varios objetivos (una página de la API), en orden de creación.
pub async fn key_results_of(
    conn: &mut PgConnection,
    objective_ids: &[Uuid],
) -> Result<Vec<KeyResultRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {KR_COLUMNS} FROM key_results WHERE objective_id = ANY($1)
         ORDER BY position"
    ))
    .bind(objective_ids)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_kr).collect()
}

/// Un KR del tenant; `None` si no existe o es de otro tenant.
pub async fn key_result(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<KeyResultRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {KR_COLUMNS} FROM key_results WHERE id = $1 AND tenant_id = $2"
    ))
    .bind(id)
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_kr).transpose()
}

/// Objetivos del tenant, del más nuevo al más viejo.
pub async fn page(
    conn: &mut PgConnection,
    tenant: TenantId,
    status: Option<ObjectiveStatus>,
    after: Option<Keyset>,
    limit: i64,
) -> Result<Page<ObjectiveRecord, Keyset>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM objectives
         WHERE tenant_id = $1
           AND ($2::objective_status IS NULL OR status = $2::objective_status)
           AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4))
         ORDER BY created_at DESC, id DESC
         LIMIT $5"
    ))
    .bind(tenant.as_uuid())
    .bind(status.map(status_db))
    .bind(after.map(|k| k.at))
    .bind(after.map(|k| k.id))
    .bind(limit + 1)
    .fetch_all(conn)
    .await?;
    let items = rows.iter().map(decode).collect::<Result<Vec<_>, _>>()?;
    Ok(paginate(items, limit, |o| Keyset {
        at: o.created_at,
        id: o.id,
    }))
}

/// Ids de los objetivos activos de todos los tenants (recomputación periódica).
pub async fn active_ids(conn: &mut PgConnection, limit: i64) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM objectives WHERE status = 'active' ORDER BY created_at, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?)
}

/// El objetivo al que está vinculado el issue, si tiene.
pub async fn objective_of_issue(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<Option<Uuid>, StoreError> {
    Ok(
        sqlx::query_scalar::<_, Option<Uuid>>("SELECT objective_id FROM issues WHERE id = $1")
            .bind(issue.as_uuid())
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// Valor de una métrica de la fuente `verifier`: issues del objetivo cerrados en `done` (solo
/// llegan ahí si pasaron la verificación) o veredictos de sus corridas (`verifications`).
pub async fn verifier_metric(
    conn: &mut PgConnection,
    objective_id: Uuid,
    metric: VerifierMetric,
) -> Result<f64, StoreError> {
    let sql = match metric {
        // Los issues de planificación (E8-S4) no son trabajo del objetivo: no cuentan.
        VerifierMetric::IssuesDone | VerifierMetric::IssuesDonePct => {
            "SELECT count(*) FILTER (WHERE i.state = 'done'), count(*)
             FROM issues i WHERE i.objective_id = $1
               AND NOT EXISTS (SELECT 1 FROM objective_plans p WHERE p.issue_id = i.id)"
        }
        VerifierMetric::VerificationsPassedPct => {
            "SELECT count(*) FILTER (WHERE v.passed), count(*)
             FROM verifications v JOIN issues i ON i.id = v.issue_id
             WHERE i.objective_id = $1
               AND NOT EXISTS (SELECT 1 FROM objective_plans p WHERE p.issue_id = i.id)"
        }
    };
    let (done, total): (i64, i64) = sqlx::query_as(sql)
        .bind(objective_id)
        .fetch_one(conn)
        .await?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    Ok(metric.value(count(done), count(total)))
}

/// Plano de control: guarda una medición buena. `met` lo calcula el código; la base lo verifica.
pub async fn record_measurement(
    conn: &mut PgConnection,
    kr_id: Uuid,
    current: f64,
    met: bool,
    at: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE key_results SET current = $2, met = $3, measured_at = $4, last_error = NULL,
            updated_at = now()
         WHERE id = $1",
    )
    .bind(kr_id)
    .bind(current)
    .bind(met)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Plano de control: la fuente no respondió; el último valor queda como estaba.
pub async fn record_source_error(
    conn: &mut PgConnection,
    kr_id: Uuid,
    error: &str,
) -> Result<(), StoreError> {
    let error: String = error.chars().take(2000).collect();
    sqlx::query("UPDATE key_results SET last_error = $2, updated_at = now() WHERE id = $1")
        .bind(kr_id)
        .bind(error)
        .execute(conn)
        .await?;
    Ok(())
}

/// Plano de control: contadores de progreso y, si `done`, el cierre automático.
pub async fn save_progress(
    conn: &mut PgConnection,
    id: Uuid,
    progress: &ObjectiveProgress,
    done: bool,
    at: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE objectives SET runs_without_progress = $2, last_progress_at = $3,
            stalled_at = $4,
            status = CASE WHEN $5 THEN 'done'::objective_status ELSE status END,
            ended_at = CASE WHEN $5 THEN $6 ELSE ended_at END,
            updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(to_db(progress.runs_without_progress)?)
    .bind(progress.last_progress_at)
    .bind(progress.stalled_at)
    .bind(done)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Evento interno del objetivo (`key_result.changed`, `objective.stalled`, `objective.done`).
/// El `correlation_id` es el id del objetivo: todo lo del objetivo se sigue con él.
pub async fn append_event(
    conn: &mut PgConnection,
    objective: &ObjectiveRecord,
    kind: &str,
    payload: serde_json::Value,
) -> Result<AppendOutcome, StoreError> {
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: objective.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("{kind}:{}:{id}", objective.id)),
        correlation_id: CorrelationId::from_uuid(objective.id),
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(format!("internal:objectives/{}", objective.id)),
    };
    events::append(conn, &event).await
}
