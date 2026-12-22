//! Planificación por objetivo (E8-S4, ADR-0054): planes (`objective_plans`) y los issues que
//! crearon (`planned_issues`). Lo escribe la aplicación; las guardas de la base acotan cuántos
//! planes e issues hay y la profundidad (un issue planificado nunca planifica).

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId,
    PlanTrigger, PlanningHistory, RawRef, Subject, TenantId,
};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;
use crate::events::{self, AppendOutcome};

/// Estados de issue que ya no avanzan solos (no cuentan como trabajo vivo ni ocupan cupo).
const TERMINAL: &str = "('done', 'failed')";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub objective_id: Uuid,
    pub issue_id: IssueId,
    pub seq: i32,
    pub trigger: PlanTrigger,
    pub trigger_event_id: EventId,
    pub status: String,
    pub issues_created: Option<i32>,
}

fn decode(row: &sqlx::postgres::PgRow) -> Result<PlanRecord, StoreError> {
    let trigger: String = row.try_get("trigger")?;
    Ok(PlanRecord {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        objective_id: row.try_get("objective_id")?,
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        seq: row.try_get("seq")?,
        trigger: PlanTrigger::parse(&trigger)
            .ok_or(StoreError::Invalid("disparador de plan desconocido"))?,
        trigger_event_id: EventId::from_uuid(row.try_get("trigger_event_id")?),
        status: row.try_get("status")?,
        issues_created: row.try_get("issues_created")?,
    })
}

const COLUMNS: &str = "id, tenant_id, objective_id, issue_id, seq, trigger, trigger_event_id,
    status::text AS status, issues_created";

/// Planes anteriores del objetivo. "Activo" sale del estado del issue de planificación, no de
/// `status`: un issue que terminó por otro camino (lease vencido) no traba la próxima.
pub async fn history(
    conn: &mut PgConnection,
    objective_id: Uuid,
) -> Result<PlanningHistory, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT count(*) AS plans, max(p.created_at) AS last,
            bool_or(i.state NOT IN {TERMINAL}) AS active
         FROM objective_plans p JOIN issues i ON i.id = p.issue_id
         WHERE p.objective_id = $1"
    ))
    .bind(objective_id)
    .fetch_one(conn)
    .await?;
    let plans: i64 = row.try_get("plans")?;
    Ok(PlanningHistory {
        plans: u32::try_from(plans).unwrap_or(u32::MAX),
        last_planned_at: row.try_get("last")?,
        active: row.try_get::<Option<bool>, _>("active")?.unwrap_or(false),
    })
}

/// Registra el plan del issue de planificación recién creado. La base numera `seq`.
pub async fn insert_plan(
    conn: &mut PgConnection,
    tenant: TenantId,
    objective_id: Uuid,
    issue_id: IssueId,
    trigger: PlanTrigger,
    trigger_event: EventId,
) -> Result<PlanRecord, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO objective_plans (tenant_id, objective_id, issue_id, seq, trigger,
            trigger_event_id)
         VALUES ($1, $2, $3, 1, $4, $5)
         RETURNING {COLUMNS}"
    ))
    .bind(tenant.as_uuid())
    .bind(objective_id)
    .bind(issue_id.as_uuid())
    .bind(trigger.as_str())
    .bind(trigger_event.as_uuid())
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// El plan cuyo issue de planificación es `issue`.
pub async fn plan_of_issue(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<Option<PlanRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM objective_plans WHERE issue_id = $1"
    ))
    .bind(issue.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

pub async fn is_planning_issue(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<bool, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM objective_plans WHERE issue_id = $1)")
            .bind(issue.as_uuid())
            .fetch_one(conn)
            .await?,
    )
}

/// Cierra el plan: `planned` con los issues creados o `failed`.
pub async fn finish_plan(
    conn: &mut PgConnection,
    plan_id: Uuid,
    created: Option<i32>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE objective_plans
         SET status = CASE WHEN $2::int IS NULL THEN 'failed' ELSE 'planned' END::plan_status,
             issues_created = $2
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(plan_id)
    .bind(created)
    .execute(conn)
    .await?;
    Ok(())
}

/// Issue planificado huérfano: abierto, sin liberar y con alguna dependencia `failed` (nunca
/// va a despertar por su cuenta). Una dependencia `blocked` puede reabrirse: no lo deja huérfano.
const ORPHAN: &str = "i.state = 'open' AND EXISTS (
    SELECT 1 FROM planned_issues pi
    WHERE pi.issue_id = i.id AND pi.released_at IS NULL AND EXISTS (
        SELECT 1 FROM unnest(pi.depends_on) d JOIN issues di ON di.id = d
        WHERE di.state = 'failed'
    )
)";

/// Issues del objetivo que ocupan cupo: los no terminales, sin contar los de planificación ni
/// los huérfanos.
pub async fn active_linked_issues(
    conn: &mut PgConnection,
    objective_id: Uuid,
) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT count(*) FROM issues i
         WHERE i.objective_id = $1 AND i.state NOT IN {TERMINAL}
           AND NOT EXISTS (SELECT 1 FROM objective_plans p WHERE p.issue_id = i.id)
           AND NOT ({ORPHAN})"
    ))
    .bind(objective_id)
    .fetch_one(conn)
    .await?)
}

/// ¿Queda algo del objetivo que pueda avanzar sin intervención? Un issue en cola, corriendo,
/// verificando, esperando aprobación, el merge (E8-S5), una herramienta larga (E3-S4), revisión
/// de su PR (T-18c, ADR-0077) o pausado (se reanuda solo), uno abierto con un evento
/// pendiente o uno planificado que espera dependencias que todavía pueden terminar (su
/// liberación la hace el consumidor, después). Un issue `blocked` espera a un humano y uno que
/// depende de un `failed` o `blocked` no va a despertar: ninguno cuenta.
pub async fn has_live_work(
    conn: &mut PgConnection,
    objective_id: Uuid,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM issues i
            WHERE i.objective_id = $1 AND (
                i.state IN ('queued', 'leased', 'verifying', 'waiting_approval', 'paused', 'merging',
                            'awaiting_tool', 'awaiting_pr')
                OR (i.state = 'open' AND (i.last_event_seq > i.handled_seq OR EXISTS (
                    SELECT 1 FROM issue_events ie
                    WHERE ie.issue_id = i.id AND ie.job_id IS NULL AND ie.action <> 'annotate'
                ) OR EXISTS (
                    SELECT 1 FROM planned_issues p
                    WHERE p.issue_id = i.id AND p.released_at IS NULL
                      AND cardinality(p.depends_on) > 0
                      AND NOT EXISTS (
                          SELECT 1 FROM unnest(p.depends_on) d JOIN issues di ON di.id = d
                          WHERE di.state IN ('failed', 'blocked')
                      )
                )))
            )
        )",
    )
    .bind(objective_id)
    .fetch_one(conn)
    .await?)
}

/// Registra un issue del plan con sus dependencias (ids de issues anteriores del plan).
pub async fn insert_planned(
    conn: &mut PgConnection,
    issue: IssueId,
    plan_id: Uuid,
    position: i32,
    depends_on: &[Uuid],
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO planned_issues (issue_id, plan_id, position, depends_on)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(issue.as_uuid())
    .bind(plan_id)
    .bind(position)
    .bind(depends_on)
    .execute(conn)
    .await?;
    Ok(())
}

/// Issues planificados que dependían de `done_issue` y ya tienen todas sus dependencias en
/// `done`: quedan liberados (una sola vez) y se devuelven bloqueados para asociarles su evento.
pub async fn release_dependents(
    conn: &mut PgConnection,
    done_issue: IssueId,
) -> Result<Vec<(IssueId, Uuid)>, StoreError> {
    let rows = sqlx::query(
        "WITH ready AS (
            SELECT p.issue_id FROM planned_issues p JOIN issues i ON i.id = p.issue_id
            WHERE p.depends_on @> ARRAY[$1]::uuid[] AND p.released_at IS NULL
              AND i.state = 'open'
              AND NOT EXISTS (
                  SELECT 1 FROM unnest(p.depends_on) d JOIN issues di ON di.id = d
                  WHERE di.state <> 'done'
              )
            ORDER BY p.position
            FOR UPDATE OF i, p
        )
        UPDATE planned_issues p SET released_at = now()
        FROM ready WHERE p.issue_id = ready.issue_id
        RETURNING p.issue_id, p.plan_id",
    )
    .bind(done_issue.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                IssueId::from_uuid(r.try_get("issue_id")?),
                r.try_get("plan_id")?,
            ))
        })
        .collect()
}

pub async fn is_orphan(conn: &mut PgConnection, issue: IssueId) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT EXISTS (SELECT 1 FROM issues i WHERE i.id = $1 AND {ORPHAN})"
    ))
    .bind(issue.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Una replanificación que vuelve a proponer un huérfano lo libera (sus dependencias ya no
/// cuentan): devuelve su plan si lo liberó.
pub async fn release_orphan(
    conn: &mut PgConnection,
    issue: IssueId,
) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(&format!(
        "UPDATE planned_issues p SET released_at = now()
         FROM issues i WHERE i.id = p.issue_id AND p.issue_id = $1 AND {ORPHAN}
         RETURNING p.plan_id"
    ))
    .bind(issue.as_uuid())
    .fetch_optional(conn)
    .await?)
}

/// Issue vinculado al objetivo, para el estado compacto del planner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedIssue {
    pub title: String,
    pub role: String,
    pub state: String,
}

/// Los issues del objetivo (sin los de planificación), los más recientes primero.
pub async fn linked_issues(
    conn: &mut PgConnection,
    objective_id: Uuid,
    limit: i64,
) -> Result<Vec<LinkedIssue>, StoreError> {
    let rows = sqlx::query(
        "SELECT i.title, i.role, i.state::text AS state FROM issues i
         WHERE i.objective_id = $1
           AND NOT EXISTS (SELECT 1 FROM objective_plans p WHERE p.issue_id = i.id)
         ORDER BY i.created_at DESC, i.id DESC LIMIT $2",
    )
    .bind(objective_id)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(LinkedIssue {
                title: r.try_get("title")?,
                role: r.try_get("role")?,
                state: r.try_get("state")?,
            })
        })
        .collect()
}

/// Evento interno de la planificación, con correlación = objetivo y una `dedupe_key` estable
/// (una entrega repetida no duplica).
pub async fn append_event(
    conn: &mut PgConnection,
    tenant: TenantId,
    objective_id: Uuid,
    kind: &str,
    dedupe: &str,
    payload: serde_json::Value,
) -> Result<AppendOutcome, StoreError> {
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("{kind}:{dedupe}")),
        correlation_id: CorrelationId::from_uuid(objective_id),
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(format!("internal:objectives/{objective_id}/planning")),
    };
    events::append(conn, &event).await
}

/// Tokens ponderados y asientos del ledger atribuidos al objetivo (corridas de sus issues,
/// incluidas las de planificación).
pub async fn objective_usage(
    conn: &mut PgConnection,
    objective_id: Uuid,
) -> Result<(i64, i64), StoreError> {
    Ok(sqlx::query_as(
        "SELECT count(*), COALESCE(sum(l.weighted_tokens), 0)::bigint
         FROM ledger_entries l JOIN runs r ON r.id = l.run_id JOIN issues i ON i.id = r.issue_id
         WHERE i.objective_id = $1",
    )
    .bind(objective_id)
    .fetch_one(conn)
    .await?)
}
