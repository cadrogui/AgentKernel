//! Pedidos de merge (E8-S5, ADR-0052). Una fila por intento de merge de un issue en
//! `merging`; la base acota quién la crea (corrida verificada en verde), cómo cambia y que
//! `merged` exige el webhook de la forja (`merge_requests_guard`).

use ak_domain::{
    CanonicalEvent, DedupeKey, EventId, EventKind, EventSource, IssueId, RawRef, RunId, Subject,
    TenantId,
};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{StoreError, events};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeState {
    /// Falta decidir o reintentar.
    Pending,
    /// El PDP pidió revisión humana; se reevalúa con eventos nuevos del PR.
    AwaitingReview,
    /// La forja aceptó el merge; falta su webhook.
    Requested,
    Merged,
    Blocked,
    /// El issue volvió a la cola por eventos nuevos antes del merge.
    Superseded,
}

impl MergeState {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::AwaitingReview => "awaiting_review",
            Self::Requested => "requested",
            Self::Merged => "merged",
            Self::Blocked => "blocked",
            Self::Superseded => "superseded",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "pending" => Self::Pending,
            "awaiting_review" => Self::AwaitingReview,
            "requested" => Self::Requested,
            "merged" => Self::Merged,
            "blocked" => Self::Blocked,
            "superseded" => Self::Superseded,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "merge_requests.state",
                    value: value.to_owned(),
                });
            }
        })
    }

    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Merged | Self::Blocked | Self::Superseded => true,
            Self::Pending | Self::AwaitingReview | Self::Requested => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MergeRequest {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub repo: String,
    pub head_sha: String,
    pub pr_number: Option<i64>,
    pub state: MergeState,
    pub reason: Option<String>,
    pub attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub event_cursor: i64,
    pub decision: Option<serde_json::Value>,
    pub requested_at: Option<DateTime<Utc>>,
    pub confirm_event_id: Option<EventId>,
    pub created_at: DateTime<Utc>,
}

const COLUMNS: &str = "id, tenant_id, issue_id, run_id, repo, head_sha, pr_number, state::text AS state, \
    reason, attempts, next_attempt_at, event_cursor, decision, requested_at, confirm_event_id, created_at";

fn decode(row: &sqlx::postgres::PgRow) -> Result<MergeRequest, StoreError> {
    let state: String = row.try_get("state")?;
    Ok(MergeRequest {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        run_id: RunId::from_uuid(row.try_get("run_id")?),
        repo: row.try_get("repo")?,
        head_sha: row.try_get("head_sha")?,
        pr_number: row.try_get("pr_number")?,
        state: MergeState::parse(&state)?,
        reason: row.try_get("reason")?,
        attempts: row.try_get("attempts")?,
        next_attempt_at: row.try_get("next_attempt_at")?,
        event_cursor: row.try_get("event_cursor")?,
        decision: row.try_get("decision")?,
        requested_at: row.try_get("requested_at")?,
        confirm_event_id: row
            .try_get::<Option<Uuid>, _>("confirm_event_id")?
            .map(EventId::from_uuid),
        created_at: row.try_get("created_at")?,
    })
}

/// Crea el pedido de merge del issue (ya en `merging`). El cursor arranca en el último `seq`
/// del log: la espera de revisión solo se reevalúa con eventos posteriores.
pub async fn create(
    conn: &mut PgConnection,
    issue_id: IssueId,
    run_id: RunId,
    repo: &str,
    head_sha: &str,
) -> Result<MergeRequest, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO merge_requests (tenant_id, issue_id, run_id, repo, head_sha, event_cursor)
         SELECT i.tenant_id, i.id, $2, $3, $4, COALESCE((SELECT max(seq) FROM events), 0)
         FROM issues i WHERE i.id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(issue_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(repo)
    .bind(head_sha)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Pedidos vivos cuyo próximo intento ya venció (sin bloquear: cada uno se bloquea después,
/// issue primero).
pub async fn due_ids(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM merge_requests
         WHERE state IN ('pending', 'awaiting_review', 'requested') AND next_attempt_at <= $1
         ORDER BY next_attempt_at, id LIMIT $2",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await?)
}

/// Bloquea el pedido. `None` si otra transacción lo tiene (`SKIP LOCKED`).
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<MergeRequest>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM merge_requests WHERE id = $1 FOR UPDATE SKIP LOCKED"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Bloquea el pedido esperando al que lo tenga.
pub async fn lock_wait(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<Option<MergeRequest>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM merge_requests WHERE id = $1 FOR UPDATE"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> Result<Option<MergeRequest>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM merge_requests WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Último pedido del issue (vivo o no).
pub async fn last_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<MergeRequest>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM merge_requests WHERE issue_id = $1
         ORDER BY created_at DESC, id DESC LIMIT 1"
    ))
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Cambios de un pedido. `None` deja el campo como está.
#[derive(Debug, Clone, Default)]
pub struct MergeUpdate {
    pub state: Option<MergeState>,
    pub reason: Option<String>,
    pub pr_number: Option<i64>,
    pub count_attempt: bool,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub event_cursor: Option<i64>,
    pub decision: Option<serde_json::Value>,
}

pub async fn update(
    conn: &mut PgConnection,
    id: Uuid,
    change: &MergeUpdate,
) -> Result<MergeRequest, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE merge_requests SET
            state = COALESCE($2::merge_request_state, state),
            reason = COALESCE($3, reason),
            pr_number = COALESCE($4, pr_number),
            attempts = attempts + $5,
            next_attempt_at = COALESCE($6, next_attempt_at),
            event_cursor = GREATEST(event_cursor, COALESCE($7, event_cursor)),
            decision = COALESCE($8, decision)
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(change.state.map(MergeState::as_db))
    .bind(change.reason.as_deref())
    .bind(change.pr_number)
    .bind(i32::from(change.count_attempt))
    .bind(change.next_attempt_at)
    .bind(change.event_cursor)
    .bind(change.decision.as_ref())
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Confirma el merge con el webhook `event_id` (la base verifica que coincida).
pub async fn confirm(
    conn: &mut PgConnection,
    id: Uuid,
    event_id: EventId,
) -> Result<MergeRequest, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE merge_requests SET state = 'merged', confirm_event_id = $2
         WHERE id = $1 RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(event_id.as_uuid())
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Cierre del PR según la forja: el último `pr.closed`/`pr.reopened` firmado del PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrClosure {
    pub event_id: EventId,
    pub merged: bool,
    pub head_sha: Option<String>,
    /// Lo cerró o mergeó la identidad del agente (`subject.self_actor`, lo pone ingress).
    pub self_actor: bool,
}

/// (id, kind, merged, head_sha, self_actor) del último cierre o reapertura.
type ClosureRow = (Uuid, String, Option<bool>, Option<String>, Option<bool>);

/// Último cierre del PR del pedido (`None` si nunca se cerró o se reabrió después).
pub async fn pr_closure(
    conn: &mut PgConnection,
    mr: &MergeRequest,
) -> Result<Option<PrClosure>, StoreError> {
    let Some(pr) = mr.pr_number else {
        return Ok(None);
    };
    let row: Option<ClosureRow> = sqlx::query_as(
        "SELECT e.id, e.kind, (e.payload -> 'merged') = 'true'::jsonb, e.payload ->> 'head_sha',
                (e.subject -> 'self_actor') = 'true'::jsonb
         FROM events e
         WHERE e.tenant_id = $1 AND e.source = 'github'
           AND e.kind IN ('pr.closed', 'pr.reopened')
           AND e.subject ->> 'repo' = $2 AND e.subject -> 'pr' = to_jsonb($3::bigint)
         ORDER BY e.seq DESC LIMIT 1",
    )
    .bind(mr.tenant_id.as_uuid())
    .bind(&mr.repo)
    .bind(pr)
    .fetch_optional(conn)
    .await?;
    Ok(match row {
        Some((id, kind, merged, head_sha, self_actor)) if kind == "pr.closed" => Some(PrClosure {
            event_id: EventId::from_uuid(id),
            merged: merged.unwrap_or(false),
            head_sha,
            self_actor: self_actor.unwrap_or(false),
        }),
        _ => None,
    })
}

/// ¿La plataforma intentó este merge? Solo emite una credencial del pedido justo antes del
/// `PUT` de merge; sin ninguna, un merge de la identidad del agente lo hizo el agente.
pub async fn platform_attempted(conn: &mut PgConnection, id: Uuid) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM credentials_issued c WHERE c.merge_request_id = $1)",
    )
    .bind(id)
    .fetch_one(conn)
    .await?)
}

/// `seq` del último evento de GitHub del PR del pedido (reseñas, comentarios, pushes al PR).
pub async fn last_pr_event_seq(
    conn: &mut PgConnection,
    mr: &MergeRequest,
) -> Result<i64, StoreError> {
    let Some(pr) = mr.pr_number else {
        return Ok(0);
    };
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(max(e.seq), 0) FROM events e
         WHERE e.tenant_id = $1 AND e.source = 'github'
           AND e.subject ->> 'repo' = $2 AND e.subject -> 'pr' = to_jsonb($3::bigint)",
    )
    .bind(mr.tenant_id.as_uuid())
    .bind(&mr.repo)
    .bind(pr)
    .fetch_one(conn)
    .await?)
}

/// Evento interno `merge.<what>` del pedido, con la correlación del issue. El payload nunca
/// lleva secretos: ids, repo, PR, commit, motivo y la decisión del PDP.
pub async fn emit(
    conn: &mut PgConnection,
    mr: &MergeRequest,
    what: &str,
    payload: serde_json::Value,
) -> Result<(), StoreError> {
    let (id, now, correlation): (Uuid, DateTime<Utc>, Uuid) = sqlx::query_as(
        "SELECT gen_random_uuid(), now(), i.correlation_id FROM issues i WHERE i.id = $1",
    )
    .bind(mr.issue_id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let mut body = serde_json::json!({
        "merge_request_id": mr.id,
        "issue_id": mr.issue_id,
        "repo": mr.repo,
        "pr": mr.pr_number,
        "head_sha": mr.head_sha,
    });
    if let (Some(map), serde_json::Value::Object(extra)) = (body.as_object_mut(), payload) {
        map.extend(extra);
    }
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: mr.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(format!("merge.{what}")),
        dedupe_key: DedupeKey::new(format!("merge.{what}:{id}")),
        correlation_id: ak_domain::CorrelationId::from_uuid(correlation),
        occurred_at: now,
        subject: Subject::default(),
        payload: body,
        raw_ref: RawRef::new(format!("internal:merge_requests/{}", mr.id)),
    };
    events::append(conn, &event).await?;
    Ok(())
}
