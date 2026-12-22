//! Repositorio de jobs (ADR-0014). Cada transición del job deriva la del issue en la misma
//! llamada (`From<JobEvent> for IssueEvent`), así que ambos cambian juntos o ninguno.

use std::collections::BTreeMap;

use ak_domain::{IssueId, IssueState, Job, JobEvent, JobId, JobState, StateMachine, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::issues::{BlockReason, PauseReason, RequeueReason};
use crate::{StoreError, codec, issues};

/// Motivo por el que existe el job (E2-S5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobTrigger {
    /// Un evento nuevo asociado al issue (`trigger_seq` es su `seq`).
    Event,
    /// El issue volvió a `queued` sin job activo (aprobación, falla recuperable, reset, reapertura).
    Requeued,
}

impl JobTrigger {
    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "event" => Ok(Self::Event),
            "requeued" => Ok(Self::Requeued),
            _ => Err(StoreError::Corrupt {
                column: "job_trigger",
                value: value.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewJob {
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub role: String,
    pub priority: i32,
    pub max_attempts: u32,
    pub not_before: Option<DateTime<Utc>>,
    pub coalesce_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    pub id: JobId,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub role: String,
    pub state: JobState,
    pub priority: i32,
    pub lease_until: Option<DateTime<Utc>>,
    pub worker_id: Option<String>,
    pub attempts: u32,
    pub max_attempts: u32,
    pub not_before: Option<DateTime<Utc>>,
    pub coalesce_key: Option<String>,
    /// `None` solo si el job se insertó sin pasar por este repositorio.
    pub trigger: Option<JobTrigger>,
    pub trigger_seq: Option<i64>,
    pub requeue_reason: Option<RequeueReason>,
    /// `issues.handled_seq` al crear el job (lo fija el insert, no quien llama).
    pub handled_seq_before: i64,
    /// Eventos asociados al issue que cubre este job (`issue_events.job_id`, E2-S2).
    pub covered_events: i64,
}

impl JobRecord {
    /// Motivo accionable medido sobre los datos (E2-S5): un evento posterior a lo que ya estaba
    /// atendido al crear el job, o un reencolado con motivo registrado. Un lease de un job sin
    /// ninguno de los dos es un wake ocioso.
    /// También cuenta un evento asociado fuera de orden (`seq` menor que lo atendido): lo cubre
    /// el job aunque los contadores no lo vean (deuda de ADR-0003).
    pub fn has_actionable_reason(&self) -> bool {
        self.requeue_reason.is_some()
            || self.covered_events > 0
            || self
                .trigger_seq
                .is_some_and(|seq| seq > self.handled_seq_before)
    }
}

/// Resultado de una transición del job: estado nuevo del job y del issue que lo contiene.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobTransition {
    pub job: JobState,
    pub attempts: u32,
    pub issue_id: IssueId,
    pub issue_before: IssueState,
    pub issue: IssueState,
}

/// Inserta el job. El motivo (`trigger`, `trigger_seq`, `requeue_reason`, `handled_seq_before`)
/// lo deriva el SQL del issue en ese momento, no quien llama. Devuelve `None` si el issue ya
/// tiene un job en cola: el índice único `jobs_one_queued_per_issue` es la barrera contra
/// duplicados. Puede haber además uno arrendado (el nuevo espera detrás, E2-S2).
pub async fn insert(
    conn: &mut PgConnection,
    job: &NewJob,
) -> Result<Option<JobRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO jobs AS j (tenant_id, issue_id, role, priority, max_attempts, not_before,
            coalesce_key, trigger, trigger_seq, requeue_reason, handled_seq_before)
         SELECT $1, $2, $3, $4, $5, $6, $7,
            CASE WHEN i.requeue_reason IS NULL THEN 'event' ELSE 'requeued' END::job_trigger,
            CASE WHEN i.last_event_seq > i.handled_seq THEN i.last_event_seq END,
            i.requeue_reason, i.handled_seq
         FROM issues i WHERE i.id = $2
         ON CONFLICT (issue_id) WHERE state = 'queued' DO NOTHING
         RETURNING {COLUMNS}"
    ))
    .bind(job.tenant_id.as_uuid())
    .bind(job.issue_id.as_uuid())
    .bind(&job.role)
    .bind(job.priority)
    .bind(to_db_count(job.max_attempts)?)
    .bind(job.not_before)
    .bind(&job.coalesce_key)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

pub async fn get(conn: &mut PgConnection, id: JobId) -> Result<Option<JobRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM jobs j WHERE j.id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// Topes de concurrencia (Bulkhead, E2-S4): corridas simultáneas (jobs `leased`) por rol y por
/// tenant. Sin tope configurado, no hay límite.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bulkheads {
    pub per_role: BTreeMap<String, u32>,
    /// Tope de los roles que no están en `per_role`.
    pub default_per_role: Option<u32>,
    /// Tope de cada tenant (el mismo para todos; cuotas justas entre tenants son de la fase 4).
    pub per_tenant: Option<u32>,
}

impl Bulkheads {
    pub fn is_unlimited(&self) -> bool {
        self.per_role.is_empty() && self.default_per_role.is_none() && self.per_tenant.is_none()
    }
}

/// Qué job puede salir en un checkout (E2-S3, E2-S4).
#[derive(Debug, Clone, Copy)]
pub struct ReadyFilter<'a> {
    pub now: DateTime<Utc>,
    /// Roles que el worker sabe correr y no tiene en pausa. `None`: cualquiera; `Some(&[])`:
    /// ninguno.
    pub roles: Option<&'a [String]>,
    /// Puntos de prioridad que gana un job por minuto de espera (aging).
    pub aging_per_minute: u32,
    /// Con topes, quien llama serializa los checkouts (advisory lock) para que la cuenta de
    /// corridas sea exacta.
    pub bulkheads: &'a Bulkheads,
}

/// Checkout (Competing Consumers + Priority Queue + Bulkhead): bloquea el job listo de mayor
/// prioridad efectiva y su issue con `FOR UPDATE SKIP LOCKED`, así N workers no se esperan
/// entre sí ni toman el mismo job. Listo = job e issue en `queued`, `not_before` cumplido,
/// `job_dispatchable` (punto de composición en SQL) y el rol y el tenant con cupo. La prioridad
/// es `job_effective_priority` (severidad, mención humana, prioridad del objetivo y aging).
pub async fn lock_next_ready(
    conn: &mut PgConnection,
    filter: &ReadyFilter<'_>,
) -> Result<Option<JobRecord>, StoreError> {
    let (cap_roles, cap_values): (Vec<&str>, Vec<i64>) = filter
        .bulkheads
        .per_role
        .iter()
        .map(|(role, cap)| (role.as_str(), i64::from(*cap)))
        .unzip();
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM jobs j JOIN issues i ON i.id = j.issue_id
         WHERE j.state = 'queued' AND i.state = 'queued'
           AND (j.not_before IS NULL OR j.not_before <= $1)
           AND ($2::text[] IS NULL OR j.role = ANY($2))
           AND job_dispatchable(j, $1)
           AND COALESCE(
               (SELECT count(*) FROM jobs l WHERE l.state = 'leased' AND l.role = j.role)
               < COALESCE(
                   (SELECT c.cap FROM unnest($4::text[], $5::bigint[]) AS c(role, cap)
                    WHERE c.role = j.role),
                   $6::bigint),
               true)
           AND ($7::bigint IS NULL
                OR (SELECT count(*) FROM jobs l
                    WHERE l.state = 'leased' AND l.tenant_id = j.tenant_id) < $7)
         ORDER BY job_effective_priority(j, $1, $3) DESC, j.created_at, i.created_at, j.id
         LIMIT 1
         FOR UPDATE OF j, i SKIP LOCKED"
    ))
    .bind(filter.now)
    .bind(filter.roles)
    .bind(i32::try_from(filter.aging_per_minute).unwrap_or(i32::MAX))
    .bind(&cap_roles)
    .bind(&cap_values)
    .bind(filter.bulkheads.default_per_role.map(i64::from))
    .bind(filter.bulkheads.per_tenant.map(i64::from))
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Componentes de la prioridad efectiva de un job en `now` (los calcula la base).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobPriority {
    /// 0 baja, 1 normal, 2 alta, 3 crítica.
    pub severity: i32,
    pub human_mention: bool,
    /// Prioridad del issue/objetivo (`jobs.priority`), sin acotar.
    pub objective: i32,
    pub base: i32,
    pub effective: i64,
}

pub async fn priority(
    conn: &mut PgConnection,
    id: JobId,
    now: DateTime<Utc>,
    aging_per_minute: u32,
) -> Result<JobPriority, StoreError> {
    let row = sqlx::query(
        "SELECT job_severity(j) AS severity, job_human_mention(j) AS human_mention,
            j.priority, job_base_priority(j) AS base,
            job_effective_priority(j, $2, $3) AS effective
         FROM jobs j WHERE j.id = $1",
    )
    .bind(id.as_uuid())
    .bind(now)
    .bind(i32::try_from(aging_per_minute).unwrap_or(i32::MAX))
    .fetch_optional(conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "job",
        id: id.as_uuid(),
    })?;
    Ok(JobPriority {
        severity: row.try_get("severity")?,
        human_mention: row.try_get("human_mention")?,
        objective: row.try_get("priority")?,
        base: row.try_get("base")?,
        effective: row.try_get("effective")?,
    })
}

/// Cola por rol: jobs en cola y corridas en curso de cada rol con alguno de los dos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleQueue {
    pub role: String,
    pub queued: i64,
    pub leased: i64,
}

pub async fn queues_by_role(conn: &mut PgConnection) -> Result<Vec<RoleQueue>, StoreError> {
    let rows = sqlx::query(
        "SELECT role, count(*) FILTER (WHERE state = 'queued') AS queued,
            count(*) FILTER (WHERE state = 'leased') AS leased
         FROM jobs WHERE state IN ('queued', 'leased')
         GROUP BY role ORDER BY role",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RoleQueue {
                role: row.try_get("role")?,
                queued: row.try_get("queued")?,
                leased: row.try_get("leased")?,
            })
        })
        .collect()
}

/// Jobs arrendados cuyo lease venció antes de `cutoff` (vencimiento + gracia), bloqueados con
/// su issue. `SKIP LOCKED`: un job cuyo worker está terminando ahora no se toca.
pub async fn lock_expired(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<JobRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM jobs j JOIN issues i ON i.id = j.issue_id
         WHERE j.state = 'leased' AND j.lease_until < $1
         ORDER BY j.lease_until, j.id
         LIMIT $2
         FOR UPDATE OF j, i SKIP LOCKED"
    ))
    .bind(cutoff)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Bloquea el job (y su issue) si está arrendado; con `worker_id`, solo si es de ese worker.
pub async fn lock_leased(
    conn: &mut PgConnection,
    id: JobId,
    worker_id: Option<&str>,
) -> Result<Option<JobRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM jobs j JOIN issues i ON i.id = j.issue_id
         WHERE j.id = $1 AND j.state = 'leased' AND ($2::text IS NULL OR j.worker_id = $2)
         FOR UPDATE OF j, i"
    ))
    .bind(id.as_uuid())
    .bind(worker_id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// queued → leased para `worker_id` hasta `lease_until`; el issue pasa a `leased`.
pub async fn lease(
    conn: &mut PgConnection,
    id: JobId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<JobTransition, StoreError> {
    transition(
        conn,
        id,
        JobEvent::Lease,
        Some((worker_id, lease_until)),
        None,
        None,
    )
    .await
}

/// Cualquier otro evento del job: libera el lease (worker y vencimiento quedan en NULL).
pub async fn release(
    conn: &mut PgConnection,
    id: JobId,
    event: JobEvent,
) -> Result<JobTransition, StoreError> {
    match event {
        JobEvent::Lease => Err(StoreError::Invalid(
            "JobEvent::Lease va por jobs::lease, que fija worker y vencimiento",
        )),
        JobEvent::Complete
        | JobEvent::CompleteAwaitingApproval
        | JobEvent::CompleteAwaitingTool
        | JobEvent::Fail
        | JobEvent::Cancel
        | JobEvent::ExpireLease
        | JobEvent::Defer
        | JobEvent::ExhaustLease
        | JobEvent::AbortBudget
        | JobEvent::Supersede => transition(conn, id, event, None, None, None).await,
    }
}

/// No se vuelve a arrendar antes de `at` (backoff tras una falla del proveedor, ADR-0030).
pub async fn set_not_before(
    conn: &mut PgConnection,
    id: JobId,
    at: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE jobs SET not_before = $2, updated_at = now() WHERE id = $1")
        .bind(id.as_uuid())
        .bind(at)
        .execute(conn)
        .await?;
    Ok(())
}

/// El job arrendado del issue (a lo sumo uno), bloqueado.
pub async fn lock_leased_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<JobRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM jobs j WHERE j.issue_id = $1 AND j.state = 'leased' FOR UPDATE"
    ))
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// El job en cola del issue (a lo sumo uno), bloqueado.
pub async fn lock_queued_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<JobRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM jobs j WHERE j.issue_id = $1 AND j.state = 'queued' FOR UPDATE"
    ))
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Cancela el job en cola del issue (`Supersede`, queued → cancelled) y pasa los eventos que
/// cubría a `into` (el job que lo absorbe), si hay uno. Devuelve el job cancelado. Quien llama
/// tiene bloqueado el issue.
pub async fn supersede_queued(
    conn: &mut PgConnection,
    issue_id: IssueId,
    into: Option<JobId>,
) -> Result<Option<JobId>, StoreError> {
    let Some(waiting) = lock_queued_for_issue(conn, issue_id).await? else {
        return Ok(None);
    };
    transition(conn, waiting.id, JobEvent::Supersede, None, None, None).await?;
    if let Some(into) = into {
        sqlx::query("UPDATE issue_events SET job_id = $2 WHERE job_id = $1")
            .bind(waiting.id.as_uuid())
            .bind(into.as_uuid())
            .execute(&mut *conn)
            .await?;
    }
    Ok(Some(waiting.id))
}

/// Falla no reintentable (E10-S1, p. ej. el contexto no compila) o intentos agotados por el
/// proveedor (ADR-0030): job `failed` e issue `blocked` con `reason`, por la misma transición
/// que un lease agotado.
pub async fn release_unrecoverable(
    conn: &mut PgConnection,
    id: JobId,
    reason: BlockReason,
) -> Result<JobTransition, StoreError> {
    transition(conn, id, JobEvent::ExhaustLease, None, Some(reason), None).await
}

/// La corrida terminó pidiendo criterio humano (ADR-0034 §4): job `cancelled` (no se
/// reintenta solo) e issue `blocked` con `needs_human` y la pregunta, en un solo UPDATE.
pub async fn release_needs_human(
    conn: &mut PgConnection,
    id: JobId,
    question: &str,
) -> Result<JobTransition, StoreError> {
    transition(
        conn,
        id,
        JobEvent::Cancel,
        None,
        Some(BlockReason::NeedsHuman),
        Some(question),
    )
    .await
}

/// Heartbeat: extiende el lease solo si sigue siendo de `worker_id`. Devuelve el nuevo
/// vencimiento, o `None` si el lease ya no le pertenece (vencido y reasignado, o terminado).
pub async fn extend_lease(
    conn: &mut PgConnection,
    id: JobId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    let until = sqlx::query_scalar(
        "UPDATE jobs SET lease_until = GREATEST(lease_until, $3), updated_at = now()
         WHERE id = $1 AND state = 'leased' AND worker_id = $2
         RETURNING lease_until",
    )
    .bind(id.as_uuid())
    .bind(worker_id)
    .bind(lease_until)
    .fetch_optional(conn)
    .await?;
    Ok(until)
}

async fn transition(
    conn: &mut PgConnection,
    id: JobId,
    event: JobEvent,
    lease: Option<(&str, DateTime<Utc>)>,
    block_override: Option<BlockReason>,
    question: Option<&str>,
) -> Result<JobTransition, StoreError> {
    // Orden de locks fijo en todo el crate y el scheduler: job y después issue.
    let row = sqlx::query(
        "SELECT j.issue_id, j.state::text AS job_state, j.attempts, i.state::text AS issue_state
         FROM jobs j JOIN issues i ON i.id = j.issue_id
         WHERE j.id = $1
         FOR UPDATE OF j, i",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "job",
        id: id.as_uuid(),
    })?;

    let issue_id = IssueId::from_uuid(row.try_get("issue_id")?);
    let job_state = codec::parse_job_state(row.try_get::<&str, _>("job_state")?)?;
    let attempts = from_db_count(row.try_get("attempts")?)?;
    let issue_before = codec::parse_issue_state(row.try_get::<&str, _>("issue_state")?)?;

    let mut job = Job::restore(id, issue_id, job_state, attempts);
    job.apply(event)?;
    let issue = match event.issue_event() {
        Some(issue_event) => issue_before.apply(issue_event)?,
        None => issue_before,
    };

    let (worker_id, lease_until) = match lease {
        Some((worker, until)) => (Some(worker), Some(until)),
        None => (None, None),
    };
    sqlx::query(
        "UPDATE jobs SET state = $2::job_state, attempts = $3, worker_id = $4,
            lease_until = $5, updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(codec::job_state(job.state()))
    .bind(to_db_count(job.attempts())?)
    .bind(worker_id)
    .bind(lease_until)
    .execute(&mut *conn)
    .await?;
    let block_reason = block_override.or(match event {
        JobEvent::Cancel => Some(BlockReason::HumanCancel),
        JobEvent::ExhaustLease => Some(BlockReason::LeaseExhausted),
        JobEvent::Lease
        | JobEvent::Complete
        | JobEvent::CompleteAwaitingApproval
        | JobEvent::CompleteAwaitingTool
        | JobEvent::Fail
        | JobEvent::ExpireLease
        | JobEvent::Defer
        | JobEvent::AbortBudget
        | JobEvent::Supersede => None,
    });
    // El presupuesto agotado en la corrida deja la pausa con su motivo (ADR-0022).
    let pause_reason = matches!(event, JobEvent::AbortBudget).then_some(PauseReason::BudgetHard);
    if event.issue_event().is_some() {
        issues::set_state(conn, issue_id, issue, block_reason, pause_reason, question).await?;
    }

    Ok(JobTransition {
        job: job.state(),
        attempts: job.attempts(),
        issue_id,
        issue_before,
        issue,
    })
}

// Con alias `j`: las consultas de checkout hacen join con issues.
const COLUMNS: &str = "j.id, j.tenant_id, j.issue_id, j.role, j.state::text AS state, j.priority,
    j.lease_until, j.worker_id, j.attempts, j.max_attempts, j.not_before, j.coalesce_key,
    j.trigger::text AS trigger, j.trigger_seq, j.requeue_reason::text AS requeue_reason,
    j.handled_seq_before,
    (SELECT count(*) FROM issue_events ie WHERE ie.job_id = j.id) AS covered_events";

fn decode(row: &sqlx::postgres::PgRow) -> Result<JobRecord, StoreError> {
    let state: String = row.try_get("state")?;
    let trigger: Option<String> = row.try_get("trigger")?;
    Ok(JobRecord {
        id: JobId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        role: row.try_get("role")?,
        state: codec::parse_job_state(&state)?,
        priority: row.try_get("priority")?,
        lease_until: row.try_get("lease_until")?,
        worker_id: row.try_get("worker_id")?,
        attempts: from_db_count(row.try_get("attempts")?)?,
        max_attempts: from_db_count(row.try_get("max_attempts")?)?,
        not_before: row.try_get("not_before")?,
        coalesce_key: row.try_get("coalesce_key")?,
        trigger: trigger.as_deref().map(JobTrigger::parse).transpose()?,
        trigger_seq: row.try_get("trigger_seq")?,
        requeue_reason: row
            .try_get::<Option<String>, _>("requeue_reason")?
            .as_deref()
            .map(RequeueReason::parse)
            .transpose()?,
        handled_seq_before: row.try_get("handled_seq_before")?,
        covered_events: row.try_get("covered_events")?,
    })
}

fn to_db_count(value: u32) -> Result<i32, StoreError> {
    i32::try_from(value).map_err(|_| StoreError::Invalid("contador fuera de rango para integer"))
}

fn from_db_count(value: i32) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::Corrupt {
        column: "jobs.attempts",
        value: value.to_string(),
    })
}
