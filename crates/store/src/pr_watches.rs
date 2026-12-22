//! Esperas de PR en modo manual (T-18c-3, ADR-0077 §4.2, §4.5–§4.7 y §6). Una fila en
//! `pr_watches` por ronda de espera de un issue en `awaiting_pr`, o de cierre tardío asentado
//! mediante `settle_pr_closure_for_issue`. Las guardas de integridad viven en `pr_watches_guard`
//! e `issues_guard`; acá vive el SQL y la envoltura tipada.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, IssueState,
    PrClosureObservation, RawRef, RunId, Subject, TenantId,
};
use chrono::{DateTime, SecondsFormat, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

pub use ak_domain::PrWatchState;

use crate::{StoreError, codec, events};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrWatch {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub source: String,
    pub repo: String,
    pub pr_number: i64,
    pub head_sha: String,
    pub state: PrWatchState,
    pub reason: Option<String>,
    pub next_check_at: DateTime<Utc>,
    pub stale_notified_at: Option<DateTime<Utc>>,
    pub confirm_event_id: Option<EventId>,
    pub close_event_id: Option<EventId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const COLUMNS: &str = "id, tenant_id, issue_id, run_id, source, repo, pr_number, head_sha, \
    state::text AS state, reason, next_check_at, stale_notified_at, confirm_event_id, \
    close_event_id, created_at, updated_at";

fn decode(row: &sqlx::postgres::PgRow) -> Result<PrWatch, StoreError> {
    let state: String = row.try_get("state")?;
    Ok(PrWatch {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        run_id: RunId::from_uuid(row.try_get("run_id")?),
        source: row.try_get("source")?,
        repo: row.try_get("repo")?,
        pr_number: row.try_get("pr_number")?,
        head_sha: row.try_get("head_sha")?,
        state: codec::parse_pr_watch_state(&state)?,
        reason: row.try_get("reason")?,
        next_check_at: row.try_get("next_check_at")?,
        stale_notified_at: row.try_get("stale_notified_at")?,
        confirm_event_id: row
            .try_get::<Option<Uuid>, _>("confirm_event_id")?
            .map(EventId::from_uuid),
        close_event_id: row
            .try_get::<Option<Uuid>, _>("close_event_id")?
            .map(EventId::from_uuid),
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Inserta una espera activa (`waiting`) para un issue ya en `awaiting_pr`. La base valida la
/// corrida verificada en verde, `workspace_repo`, `published_commit` y la huella del PR en
/// `issue_fingerprints`.
pub async fn create(
    conn: &mut PgConnection,
    issue_id: IssueId,
    run_id: RunId,
    repo: &str,
    pr_number: i64,
    head_sha: &str,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, source, repo, pr_number, head_sha)
         SELECT i.tenant_id, i.id, $2, 'github', $3, $4, $5
         FROM issues i WHERE i.id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(issue_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(repo)
    .bind(pr_number)
    .bind(head_sha)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> Result<Option<PrWatch>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM pr_watches WHERE id = $1"))
        .bind(id)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// Bloquea la espera. `None` si otra transacción ya la tiene (`SKIP LOCKED`).
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<PrWatch>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM pr_watches WHERE id = $1 FOR UPDATE SKIP LOCKED"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Última espera del issue (activa o terminada).
pub async fn last_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<PrWatch>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM pr_watches WHERE issue_id = $1
         ORDER BY created_at DESC, id DESC LIMIT 1"
    ))
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Consulta de esperas vencidas (`due_ids`). Exportada para que los tests de `EXPLAIN`
/// verifiquen exactamente el SQL de producción.
pub const DUE_IDS_SQL: &str = "SELECT id FROM pr_watches
 WHERE state = 'waiting' AND next_check_at <= $1
 ORDER BY next_check_at, id
 LIMIT $2";

/// Consulta de issues `blocked`/`pr_closed` con un merge humano pendiente de asentar
/// (`blocked_pr_closed_issue_ids`, H1). Exportada para que los tests de `EXPLAIN` verifiquen
/// exactamente el SQL de producción.
///
/// Usa `issues_blocked_pr_closed` sobre `issues` y `events_github_pr_ci` sobre `events`
/// (`source = 'github'` literal, `lower(...)` sobre repo y `to_jsonb(<bigint>)` sobre PR).
/// El patrón de la huella acota el número de PR a 1..18 dígitos para evitar desbordes de `bigint`.
pub const BLOCKED_PR_CLOSED_ISSUE_IDS_SQL: &str = "SELECT i.id
 FROM issues i
 WHERE i.state = 'blocked'
   AND i.block_reason = 'pr_closed'
   AND EXISTS (
       SELECT 1
       FROM issue_fingerprints f
       CROSS JOIN LATERAL (
           SELECT substring(f.fingerprint FROM '^github:pr:([^[:cntrl:][:space:]#]+)#[1-9][0-9]{0,17}$') AS repo,
                  substring(f.fingerprint FROM '^github:pr:[^[:cntrl:][:space:]#]+#([1-9][0-9]{0,17})$')::bigint AS pr_number
       ) pr
       CROSS JOIN LATERAL (
           SELECT e.id, e.seq, e.kind, e.payload, e.subject
           FROM events e
           WHERE e.tenant_id = i.tenant_id
             AND e.source = 'github'
             AND e.kind IN ('pr.closed', 'pr.reopened')
             AND lower(e.subject ->> 'repo') = lower(pr.repo)
             AND e.subject -> 'pr' = to_jsonb(pr.pr_number)
           ORDER BY e.seq DESC
           LIMIT 1
       ) last_ev
       WHERE f.tenant_id = i.tenant_id
         AND f.issue_id = i.id
         AND f.fingerprint ~ '^github:pr:[^[:cntrl:][:space:]#]+#[1-9][0-9]{0,17}$'
         AND last_ev.kind = 'pr.closed'
         AND (last_ev.payload -> 'merged') = 'true'::jsonb
         AND COALESCE((last_ev.subject -> 'self_actor') = 'true'::jsonb, false) = false
         AND NOT EXISTS (
             SELECT 1
             FROM pr_watches pw
             WHERE pw.issue_id = i.id
               AND (pw.confirm_event_id = last_ev.id OR pw.close_event_id = last_ev.id)
         )
         AND last_ev.seq > COALESCE(
             (SELECT max(ce.seq)
              FROM pr_watches pw
              JOIN events ce ON ce.id = pw.close_event_id
              WHERE pw.issue_id = i.id),
             0
         )
   )
 ORDER BY i.updated_at ASC, i.id ASC
 LIMIT $1";

/// Consulta del último evento de cierre o reapertura de un PR (`pr_closure`). Exportada para
/// que los tests de `EXPLAIN` verifiquen exactamente el SQL de producción.
pub const PR_CLOSURE_SQL: &str = "SELECT e.id, e.seq, e.kind,
        (e.payload -> 'merged') = 'true'::jsonb,
        e.payload ->> 'head_sha',
        (e.subject -> 'self_actor') = 'true'::jsonb
 FROM events e
 WHERE e.tenant_id = $1
   AND e.source = 'github'
   AND e.kind IN ('pr.closed', 'pr.reopened')
   AND lower(e.subject ->> 'repo') = lower($2)
   AND e.subject -> 'pr' = to_jsonb($3::bigint)
 ORDER BY e.seq DESC
 LIMIT 1";

/// Esperas activas (`waiting`) vencidas para sondear en esta vuelta, usando `pr_watches_due`.
pub async fn due_ids(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar(DUE_IDS_SQL)
        .bind(now)
        .bind(limit)
        .fetch_all(conn)
        .await?)
}

/// Issues `blocked`/`pr_closed` que tienen un merge humano pendiente de asentar (ADR-0077
/// §4.2.3, H1): filtra en SQL para que los issues bloqueados sin novedad no ocupen lugar en el
/// lote ni tapen a los nuevos.
pub async fn blocked_pr_closed_issue_ids(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(BLOCKED_PR_CLOSED_ISSUE_IDS_SQL)
        .bind(limit)
        .fetch_all(conn)
        .await?;
    Ok(ids.into_iter().map(IssueId::from_uuid).collect())
}

/// Confirma el merge humano de la espera con `event_id` (la base verifica coincidencia sin
/// exigir `head_sha` igual ni permitir `self_actor` ni `pr.reopened` posterior).
pub async fn confirm_merged(
    conn: &mut PgConnection,
    id: Uuid,
    event_id: EventId,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET state = 'merged', confirm_event_id = $2
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(event_id.as_uuid())
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Marca la espera como cerrada sin mergear con `event_id` y `reason`.
pub async fn mark_closed(
    conn: &mut PgConnection,
    id: Uuid,
    event_id: EventId,
    reason: &str,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET state = 'closed', close_event_id = $2, reason = $3
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(event_id.as_uuid())
    .bind(reason)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Marca la espera como reemplazada (`superseded`) con `reason` (p. ej. `pending_events`).
pub async fn mark_superseded(
    conn: &mut PgConnection,
    id: Uuid,
    reason: &str,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET state = 'superseded', reason = $2
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(reason)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Marca la espera como bloqueada (`blocked`) con `reason` (`review_limit`, `merged_outside_platform`).
pub async fn mark_blocked(
    conn: &mut PgConnection,
    id: Uuid,
    reason: &str,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET state = 'blocked', reason = $2
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(reason)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Reprograma el próximo sondeo de una espera activa.
pub async fn reschedule(
    conn: &mut PgConnection,
    id: Uuid,
    next_check_at: DateTime<Utc>,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET next_check_at = $2
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(next_check_at)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Registra el aviso único de espera larga (`stale_notified_at = now()`, escritura única en SQL)
/// y reprograma `next_check_at`.
pub async fn mark_stale_notified(
    conn: &mut PgConnection,
    id: Uuid,
    next_check_at: DateTime<Utc>,
) -> Result<PrWatch, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE pr_watches SET stale_notified_at = now(), next_check_at = $2
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id)
    .bind(next_check_at)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Cierre vigente del PR según la forja: el último `pr.closed`/`pr.reopened` firmado del PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrClosure {
    pub event_id: EventId,
    pub seq: i64,
    pub merged: bool,
    pub head_sha: Option<String>,
    /// Lo cerró o mergeó la identidad del agente (`subject.self_actor`, lo pone ingress).
    pub self_actor: bool,
}

impl PrClosure {
    pub fn to_observation(&self) -> PrClosureObservation {
        PrClosureObservation {
            event_id: self.event_id,
            merged: self.merged,
            head_sha: self.head_sha.clone(),
            self_actor: self.self_actor,
        }
    }
}

/// (id, seq, kind, merged, head_sha, self_actor) del último cierre o reapertura.
type ClosureRow = (
    Uuid,
    i64,
    String,
    Option<bool>,
    Option<String>,
    Option<bool>,
);

/// Último cierre del PR en `events` (`None` si nunca se cerró o si hubo `pr.reopened` posterior).
/// Usa `source = 'github'` como constante, `lower(...)` en ambos lados del repo y
/// `subject -> 'pr' = to_jsonb(...)` para cubrirse con el índice parcial `events_github_pr_ci`.
pub async fn pr_closure(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    repo: &str,
    pr_number: i64,
) -> Result<Option<PrClosure>, StoreError> {
    let row: Option<ClosureRow> = sqlx::query_as(PR_CLOSURE_SQL)
        .bind(tenant_id.as_uuid())
        .bind(repo)
        .bind(pr_number)
        .fetch_optional(conn)
        .await?;
    Ok(match row {
        Some((id, seq, kind, merged, head_sha, self_actor)) if kind == "pr.closed" => {
            Some(PrClosure {
                event_id: EventId::from_uuid(id),
                seq,
                merged: merged.unwrap_or(false),
                head_sha,
                self_actor: self_actor.unwrap_or(false),
            })
        }
        _ => None,
    })
}

/// Comprueba si un cierre ya observado (`closure`) sigue sin asentar para el issue (ni su
/// `event_id` figura en `pr_watches` ni su `seq` es menor o igual al último cierre asentado).
/// Cuando `same_pr_only` es `true`, el máximo se acota al mismo `(repo, pr_number)`; cuando es
/// `false` (caso `blocked`/`pr_closed`), abarca todo el issue (ADR-0077 §4.2.3 y §4.2.4).
pub async fn is_closure_unsettled(
    conn: &mut PgConnection,
    issue_id: IssueId,
    repo: &str,
    pr_number: i64,
    closure: &PrClosure,
    same_pr_only: bool,
) -> Result<bool, StoreError> {
    let already_settled: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pr_watches pw
             WHERE pw.issue_id = $1
               AND (pw.confirm_event_id = $2 OR pw.close_event_id = $2)
         )",
    )
    .bind(issue_id.as_uuid())
    .bind(closure.event_id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    if already_settled {
        return Ok(false);
    }
    let max_settled_seq: i64 = if same_pr_only {
        sqlx::query_scalar(
            "SELECT COALESCE(max(ce.seq), 0)
             FROM pr_watches pw
             JOIN events ce ON ce.id = pw.close_event_id
             WHERE pw.issue_id = $1
               AND lower(pw.repo) = lower($2)
               AND pw.pr_number = $3",
        )
        .bind(issue_id.as_uuid())
        .bind(repo)
        .bind(pr_number)
        .fetch_one(&mut *conn)
        .await?
    } else {
        sqlx::query_scalar(
            "SELECT COALESCE(max(ce.seq), 0)
             FROM pr_watches pw
             JOIN events ce ON ce.id = pw.close_event_id
             WHERE pw.issue_id = $1",
        )
        .bind(issue_id.as_uuid())
        .fetch_one(&mut *conn)
        .await?
    };
    Ok(closure.seq > max_settled_seq)
}

/// Último cierre vigente del PR descartando cierres ya asentados para el issue (mismo `event_id`
/// o `seq <= max_settled_close_seq`). Cuando `same_pr_only` es `true`, el máximo se acota al
/// mismo `(repo, pr_number)`; cuando es `false` (caso `blocked`/`pr_closed`), abarca todo el
/// issue, reflejando la regla de `settle_pr_closure_for_issue` (ADR-0077 §4.2.3 y §4.2.4).
pub async fn unsettled_pr_closure(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    issue_id: IssueId,
    repo: &str,
    pr_number: i64,
    same_pr_only: bool,
) -> Result<Option<PrClosure>, StoreError> {
    let Some(closure) = pr_closure(conn, tenant_id, repo, pr_number).await? else {
        return Ok(None);
    };
    if !is_closure_unsettled(conn, issue_id, repo, pr_number, &closure, same_pr_only).await? {
        return Ok(None);
    }
    Ok(Some(closure))
}

/// PR de GitHub vinculado a un issue en `issue_fingerprints`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedPr {
    pub source: String,
    pub repo: String,
    pub pr_number: i64,
    pub run_id: Option<RunId>,
    pub seq: i64,
}

/// PRs de GitHub vinculados al issue en `issue_fingerprints`, del más reciente al más antiguo
/// (`seq DESC`).
pub async fn linked_github_prs(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Vec<LinkedPr>, StoreError> {
    let rows = sqlx::query(
        "SELECT seq, fingerprint, run_id
         FROM issue_fingerprints
         WHERE issue_id = $1
           AND fingerprint ~ '^github:pr:[^[:cntrl:][:space:]#]+#[1-9][0-9]*$'
         ORDER BY seq DESC",
    )
    .bind(issue_id.as_uuid())
    .fetch_all(conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let seq: i64 = row.try_get("seq")?;
        let fp: String = row.try_get("fingerprint")?;
        let run_id = row
            .try_get::<Option<Uuid>, _>("run_id")?
            .map(RunId::from_uuid);
        let Some(rest) = fp.strip_prefix("github:pr:") else {
            continue;
        };
        let Some((repo, num_str)) = rest.rsplit_once('#') else {
            continue;
        };
        let Ok(pr_number) = num_str.parse::<i64>() else {
            continue;
        };
        out.push(LinkedPr {
            source: "github".to_owned(),
            repo: repo.to_owned(),
            pr_number,
            run_id,
            seq,
        });
    }
    Ok(out)
}

/// Corrida más reciente del issue que publicó un commit en el repositorio indicado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedRun {
    pub run_id: RunId,
    pub repo: String,
    pub head_sha: String,
}

/// Elige la corrida publicada asociada al PR en cuestión (ADR-0077 §4.2.3 y §4.2.4, H3):
/// 1. la corrida de la última fila de `pr_watches` de ese `(issue, repo, pr_number)` con
///    `workspace_repo` coincidente y `published_commit` no nulo;
/// 2. si no hay, la corrida que vinculó la huella del PR (`linked_run_id`) si pertenece al issue,
///    coincide en `workspace_repo` y tiene `published_commit` no nulo;
/// 3. solo como último recurso, la última corrida publicada del issue en ese `repo`.
pub async fn published_run_for_pr(
    conn: &mut PgConnection,
    issue_id: IssueId,
    repo: &str,
    pr_number: i64,
    linked_run_id: Option<RunId>,
) -> Result<Option<PublishedRun>, StoreError> {
    let from_watch = sqlx::query(
        "SELECT r.id, r.workspace_repo, r.published_commit
         FROM pr_watches pw
         JOIN runs r ON r.id = pw.run_id
         WHERE pw.issue_id = $1
           AND lower(pw.repo) = lower($2)
           AND pw.pr_number = $3
           AND r.issue_id = $1
           AND r.workspace_repo IS NOT NULL
           AND lower(r.workspace_repo) = lower($2)
           AND r.published_commit IS NOT NULL
         ORDER BY pw.created_at DESC, pw.id DESC
         LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .bind(repo)
    .bind(pr_number)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(r) = from_watch {
        return Ok(Some(PublishedRun {
            run_id: RunId::from_uuid(r.try_get("id")?),
            repo: r.try_get("workspace_repo")?,
            head_sha: r.try_get("published_commit")?,
        }));
    }

    if let Some(run_id) = linked_run_id {
        let from_fp = sqlx::query(
            "SELECT r.id, r.workspace_repo, r.published_commit
             FROM runs r
             WHERE r.id = $1
               AND r.issue_id = $2
               AND r.workspace_repo IS NOT NULL
               AND lower(r.workspace_repo) = lower($3)
               AND r.published_commit IS NOT NULL",
        )
        .bind(run_id.as_uuid())
        .bind(issue_id.as_uuid())
        .bind(repo)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(r) = from_fp {
            return Ok(Some(PublishedRun {
                run_id: RunId::from_uuid(r.try_get("id")?),
                repo: r.try_get("workspace_repo")?,
                head_sha: r.try_get("published_commit")?,
            }));
        }
    }

    latest_published_run_for_repo(conn, issue_id, repo).await
}

/// Busca la corrida más reciente del issue con `published_commit` no nulo sobre `repo` (sin
/// distinguir mayúsculas). No exige veredicto en verde ni corrida cerrada, para cubrir la parada
/// tras `pre_publish_push` (ADR-0077 §4.2.4).
pub async fn latest_published_run_for_repo(
    conn: &mut PgConnection,
    issue_id: IssueId,
    repo: &str,
) -> Result<Option<PublishedRun>, StoreError> {
    let row = sqlx::query(
        "SELECT id, workspace_repo, published_commit
         FROM runs
         WHERE issue_id = $1
           AND workspace_repo IS NOT NULL
           AND lower(workspace_repo) = lower($2)
           AND published_commit IS NOT NULL
         ORDER BY started_at DESC, id DESC
         LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .bind(repo)
    .fetch_optional(conn)
    .await?;
    row.map(|r| {
        Ok(PublishedRun {
            run_id: RunId::from_uuid(r.try_get("id")?),
            repo: r.try_get("workspace_repo")?,
            head_sha: r.try_get("published_commit")?,
        })
    })
    .transpose()
}

/// Resultado de `settle_pr_closure_for_issue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledPrClosure {
    pub watch_id: Uuid,
    pub watch_state: PrWatchState,
    pub issue_state: IssueState,
}

/// Envoltura de la función SQL `settle_pr_closure_for_issue` (SECURITY DEFINER, ADR-0077 §4.2.3,
/// §4.2.4 y §6). Orden interno de candados: `jobs → issue → corridas → pr_watches → event_seq`.
#[allow(clippy::too_many_arguments)]
pub async fn settle_closure(
    conn: &mut PgConnection,
    issue_id: IssueId,
    run_id: RunId,
    source: &str,
    repo: &str,
    pr_number: i64,
    head_sha: &str,
    event_id: EventId,
) -> Result<SettledPrClosure, StoreError> {
    let row = sqlx::query(
        "SELECT watch_id, watch_state::text AS watch_state, issue_state::text AS issue_state
         FROM settle_pr_closure_for_issue($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(issue_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(source)
    .bind(repo)
    .bind(pr_number)
    .bind(head_sha)
    .bind(event_id.as_uuid())
    .fetch_one(conn)
    .await?;
    let watch_state: String = row.try_get("watch_state")?;
    let issue_state: String = row.try_get("issue_state")?;
    Ok(SettledPrClosure {
        watch_id: row.try_get("watch_id")?,
        watch_state: codec::parse_pr_watch_state(&watch_state)?,
        issue_state: codec::parse_issue_state(&issue_state)?,
    })
}

/// Emite un evento interno `pr_watch.<what>` con los campos comunes que comparte con
/// `settle_pr_closure_for_issue` (`pr_watch_id`, `issue_id`, `run_id`, `role`, `repo`, `pr`,
/// `head_sha`) más `payload`, y dedupe `pr_watch.<what>:<watch.id>`.
pub async fn emit(
    conn: &mut PgConnection,
    watch: &PrWatch,
    what: &str,
    payload: serde_json::Value,
) -> Result<(), StoreError> {
    let (id, now, correlation, role): (Uuid, DateTime<Utc>, Uuid, String) = sqlx::query_as(
        "SELECT gen_random_uuid(), now(), i.correlation_id, i.role
         FROM issues i WHERE i.id = $1",
    )
    .bind(watch.issue_id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let mut body = serde_json::json!({
        "pr_watch_id": watch.id,
        "issue_id": watch.issue_id,
        "run_id": watch.run_id,
        "role": role,
        "repo": watch.repo,
        "pr": watch.pr_number,
        "head_sha": watch.head_sha,
    });
    if let (Some(map), serde_json::Value::Object(extra)) = (body.as_object_mut(), payload) {
        map.extend(extra);
    }
    let kind = format!("pr_watch.{what}");
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: watch.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(kind.clone()),
        dedupe_key: DedupeKey::new(format!("{kind}:{}", watch.id)),
        correlation_id: CorrelationId::from_uuid(correlation),
        occurred_at: now,
        subject: Subject::default(),
        payload: body,
        raw_ref: RawRef::new(format!("internal:pr_watches/{}", watch.id)),
    };
    events::append(conn, &event).await?;
    Ok(())
}

/// Emite el aviso único `pr_watch.stale` con clave de deduplicación estable
/// `pr_watch.stale:<watch.id>` y payload `{ pr_watch_id, issue_id, role, repo, pr, waiting_since }`
/// (ADR-0077 §4.6).
pub async fn emit_stale(conn: &mut PgConnection, watch: &PrWatch) -> Result<(), StoreError> {
    let (id, now, correlation, role): (Uuid, DateTime<Utc>, Uuid, String) = sqlx::query_as(
        "SELECT gen_random_uuid(), now(), i.correlation_id, i.role
         FROM issues i WHERE i.id = $1",
    )
    .bind(watch.issue_id.as_uuid())
    .fetch_one(&mut *conn)
    .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: watch.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new("pr_watch.stale"),
        dedupe_key: DedupeKey::new(format!("pr_watch.stale:{}", watch.id)),
        correlation_id: CorrelationId::from_uuid(correlation),
        occurred_at: now,
        subject: Subject::default(),
        payload: serde_json::json!({
            "pr_watch_id": watch.id,
            "issue_id": watch.issue_id,
            "role": role,
            "repo": watch.repo,
            "pr": watch.pr_number,
            "waiting_since": watch.created_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        }),
        raw_ref: RawRef::new(format!("internal:pr_watches/{}", watch.id)),
    };
    events::append(conn, &event).await?;
    Ok(())
}
