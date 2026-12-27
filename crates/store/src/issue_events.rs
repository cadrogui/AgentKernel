//! Relación evento ↔ issue (↔ job que lo cubrió): E2-S1 y E2-S2, ADR-0020. Paga la deuda de
//! ADR-0003: lo pendiente de un issue son sus eventos `create`/`update` sin job, no un par de
//! contadores, así que un evento asociado fuera de orden no se da por atendido.

use ak_domain::{EventId, IssueId, JobId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{StoreError, issues};

/// Qué hace la asociación con el issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// El evento originó el issue.
    Create,
    /// Trabajo nuevo para el issue: lo vuelve accionable.
    Update,
    /// Queda registrado en el issue sin despertar a nadie (p. ej. el eco del propio agente).
    Annotate,
}

impl Action {
    const fn as_db(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Annotate => "annotate",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "create" => Self::Create,
            "update" => Self::Update,
            "annotate" => Self::Annotate,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "issue_event_action",
                    value: value.to_string(),
                });
            }
        })
    }
}

/// Severidad de un evento para la prioridad del job (E2-S4, ADR-0031). La decide el router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Severity {
    Low,
    #[default]
    Normal,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 4] = [Self::Low, Self::Normal, Self::High, Self::Critical];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == value)
    }

    /// Nivel en la base (`issue_events.severity`, 0..3).
    pub const fn level(self) -> i16 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    fn from_level(level: i16) -> Result<Self, StoreError> {
        Self::ALL
            .into_iter()
            .find(|s| s.level() == level)
            .ok_or(StoreError::Corrupt {
                column: "issue_events.severity",
                value: level.to_string(),
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attach {
    pub issue_id: IssueId,
    pub event_id: EventId,
    pub action: Action,
    /// Regla del router que decidió la asociación.
    pub rule: String,
    pub coalesce_key: Option<String>,
    /// Ventana de coalescing en segundos (0 = urgente: el job sale ya).
    pub window_secs: u32,
    pub summary: serde_json::Value,
    pub severity: Severity,
    /// Mención humana directa (sube la prioridad del job que lo cubra).
    pub human_mention: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attached {
    /// Queda pendiente: el scheduler crea (o crea detrás del arrendado) el job que lo cubre.
    Pending,
    /// Se sumó al job en cola del issue (ventana abierta); `not_before` es el del job después
    /// de sumarlo (`None` = sale ya).
    Coalesced {
        job_id: JobId,
        not_before: Option<DateTime<Utc>>,
    },
    /// Anotación: no crea trabajo.
    Annotated,
    /// El evento ya estaba asociado a ese issue (entrega repetida): no cambia nada.
    Duplicate,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IssueEventRecord {
    pub issue_id: IssueId,
    pub event_id: EventId,
    pub seq: i64,
    pub action: Action,
    pub rule: String,
    pub coalesce_key: Option<String>,
    pub window_secs: i32,
    pub summary: serde_json::Value,
    pub job_id: Option<JobId>,
    pub severity: Severity,
    pub human_mention: bool,
}

/// Asocia el evento al issue. Quien llama tiene la fila del issue bloqueada
/// (`issues::get_for_update`). `create`/`update` suben `last_event_seq` y, si el issue tiene un
/// job en cola (ventana abierta), se suman a ese job: un evento urgente adelanta su
/// `not_before` a ya. `annotate` no toca contadores ni jobs (no dispara `PendingEvents`).
pub async fn attach(conn: &mut PgConnection, attach: &Attach) -> Result<Attached, StoreError> {
    let window = i32::try_from(attach.window_secs)
        .map_err(|_| StoreError::Invalid("ventana fuera de rango"))?;
    let seq: Option<i64> = sqlx::query_scalar(
        "INSERT INTO issue_events (issue_id, event_id, tenant_id, seq, action, rule,
            coalesce_key, window_secs, summary, severity, human_mention)
         SELECT $1, e.id, e.tenant_id, e.seq, $3::issue_event_action, $4, $5, $6, $7, $8, $9
         FROM events e WHERE e.id = $2
         ON CONFLICT (issue_id, event_id) DO NOTHING
         RETURNING seq",
    )
    .bind(attach.issue_id.as_uuid())
    .bind(attach.event_id.as_uuid())
    .bind(attach.action.as_db())
    .bind(&attach.rule)
    .bind(&attach.coalesce_key)
    .bind(window)
    .bind(&attach.summary)
    .bind(attach.severity.level())
    .bind(attach.human_mention)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(seq) = seq else {
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM events WHERE id = $1)")
            .bind(attach.event_id.as_uuid())
            .fetch_one(&mut *conn)
            .await?;
        if !exists {
            return Err(StoreError::NotFound {
                entity: "event",
                id: attach.event_id.as_uuid(),
            });
        }
        return Ok(Attached::Duplicate);
    };
    if attach.action == Action::Annotate {
        return Ok(Attached::Annotated);
    }
    issues::attach_event(conn, attach.issue_id, seq).await?;
    let queued = sqlx::query(
        "UPDATE jobs SET
            not_before = CASE WHEN $3 = 0 OR jobs.not_before IS NULL THEN NULL
                ELSE LEAST(jobs.not_before,
                    e.received_at + make_interval(secs => $3::float8)) END,
            updated_at = now()
         FROM events e
         WHERE jobs.issue_id = $1 AND jobs.state = 'queued' AND e.id = $2
         RETURNING jobs.id, jobs.not_before",
    )
    .bind(attach.issue_id.as_uuid())
    .bind(attach.event_id.as_uuid())
    .bind(window)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(queued) = queued else {
        return Ok(Attached::Pending);
    };
    let job_id = JobId::from_uuid(queued.try_get("id")?);
    sqlx::query("UPDATE issue_events SET job_id = $3 WHERE issue_id = $1 AND event_id = $2")
        .bind(attach.issue_id.as_uuid())
        .bind(attach.event_id.as_uuid())
        .bind(job_id.as_uuid())
        .execute(&mut *conn)
        .await?;
    Ok(Attached::Coalesced {
        job_id,
        not_before: queued.try_get("not_before")?,
    })
}

/// Ventana del trabajo pendiente del issue: cuándo puede salir el job que lo cubra y con qué
/// `coalesce_key`. `not_before` es `received_at + ventana` del primer evento pendiente; si
/// alguno es urgente (ventana 0) o no hay pendientes, `None` (sale ya).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingWindow {
    pub events: i64,
    pub not_before: Option<DateTime<Utc>>,
    pub coalesce_key: Option<String>,
}

pub async fn pending_window(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<PendingWindow, StoreError> {
    let row = sqlx::query(
        "SELECT count(*) AS events,
            CASE WHEN bool_or(ie.window_secs = 0) THEN NULL
                ELSE min(e.received_at + make_interval(secs => ie.window_secs::float8)) END AS not_before,
            (array_agg(ie.coalesce_key ORDER BY ie.seq)
                FILTER (WHERE ie.coalesce_key IS NOT NULL))[1] AS coalesce_key
         FROM issue_events ie JOIN events e ON e.id = ie.event_id
         WHERE ie.issue_id = $1 AND ie.job_id IS NULL AND ie.action <> 'annotate'",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(PendingWindow {
        events: row.try_get("events")?,
        not_before: row.try_get("not_before")?,
        coalesce_key: row.try_get("coalesce_key")?,
    })
}

/// El job cubre todo lo pendiente del issue, y también lo que cubría un job cancelado (abortado
/// por presupuesto o por un humano): tras un `Reset` o un `Reopen`, la corrida siguiente lo ve.
/// Devuelve cuántos eventos asignó.
pub async fn assign_pending(
    conn: &mut PgConnection,
    issue_id: IssueId,
    job_id: JobId,
) -> Result<u64, StoreError> {
    Ok(sqlx::query(
        "UPDATE issue_events SET job_id = $2
         WHERE issue_id = $1 AND action <> 'annotate'
           AND (job_id IS NULL OR job_id IN (
               SELECT j.id FROM jobs j WHERE j.issue_id = $1 AND j.state = 'cancelled'))",
    )
    .bind(issue_id.as_uuid())
    .bind(job_id.as_uuid())
    .execute(conn)
    .await?
    .rows_affected())
}

/// ¿El issue tiene eventos sin job que los cubra?
pub async fn has_pending(conn: &mut PgConnection, issue_id: IssueId) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM issue_events
            WHERE issue_id = $1 AND job_id IS NULL AND action <> 'annotate')",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Marca de tiempo (`attached_at`) del primer evento pendiente del issue (sin job y distinto de
/// `annotate`), usando el índice `issue_events_pending`. `None` si no hay ninguno (ADR-0077 §4.5).
pub async fn first_pending_attached_at(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT min(attached_at) FROM issue_events
         WHERE issue_id = $1 AND job_id IS NULL AND action <> 'annotate'",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Último instante efectivo de despacho (`received_at + window_secs`) de un comentario humano
/// con mención ya asociado al issue en o antes de `GREATEST(at_or_before, now())`, incluyendo
/// siempre las menciones inmediatas (`window_secs = 0`) ya confirmadas (RH-20). Sirve para imponer
/// un intervalo mínimo por issue sin empujar indefinidamente una ráfaga en curso ni permitir
/// bypass en ráfagas concurrentes o fuera de orden.
pub async fn last_mention_effective_at(
    conn: &mut PgConnection,
    issue_id: IssueId,
    exclude_event: EventId,
    at_or_before: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT max(e.received_at + make_interval(secs => ie.window_secs::float8))
         FROM issue_events ie
         JOIN events e ON e.id = ie.event_id
         WHERE ie.issue_id = $1
           AND ie.action <> 'annotate'
           AND ie.human_mention
           AND e.kind = 'comment.human'
           AND e.id <> $2
           AND (ie.window_secs = 0
                OR (e.received_at + make_interval(secs => ie.window_secs::float8))
                    <= GREATEST($3, now()))",
    )
    .bind(issue_id.as_uuid())
    .bind(exclude_event.as_uuid())
    .bind(at_or_before)
    .fetch_one(conn)
    .await?)
}

/// Eventos que cubre el job, en orden de `seq`: el contenido agregado de la ventana.
pub async fn for_job(
    conn: &mut PgConnection,
    job_id: JobId,
) -> Result<Vec<IssueEventRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issue_events WHERE job_id = $1 ORDER BY seq"
    ))
    .bind(job_id.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Todas las asociaciones del issue (incluidas las anotaciones), en orden de `seq`.
pub async fn for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Vec<IssueEventRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issue_events WHERE issue_id = $1 ORDER BY seq"
    ))
    .bind(issue_id.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

const COLUMNS: &str = "issue_id, event_id, seq, action::text AS action, rule, coalesce_key,
    window_secs, summary, job_id, severity, human_mention";

fn decode(row: &sqlx::postgres::PgRow) -> Result<IssueEventRecord, StoreError> {
    Ok(IssueEventRecord {
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        event_id: EventId::from_uuid(row.try_get("event_id")?),
        seq: row.try_get("seq")?,
        action: Action::parse(row.try_get::<&str, _>("action")?)?,
        rule: row.try_get("rule")?,
        coalesce_key: row.try_get("coalesce_key")?,
        window_secs: row.try_get("window_secs")?,
        summary: row.try_get("summary")?,
        job_id: row
            .try_get::<Option<Uuid>, _>("job_id")?
            .map(JobId::from_uuid),
        severity: Severity::from_level(row.try_get("severity")?)?,
        human_mention: row.try_get("human_mention")?,
    })
}
