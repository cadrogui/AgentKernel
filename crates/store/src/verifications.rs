//! Veredictos de los verificadores (E8-S1, ADR-0042): una fila append-only por corrida
//! verificada. El store no conoce el framework: recibe el JSON ya armado.

use ak_domain::{CorrelationId, IssueEvent, IssueId, IssueState, RunId, StateMachine};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{StoreError, issues};

#[derive(Debug, Clone, PartialEq)]
pub struct VerificationRecord {
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub passed: bool,
    pub verdict: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Registra el veredicto de `run_id`. La base exige que la corrida sea del issue y haya
/// terminado, que el issue esté en `verifying` y que `passed` coincida con el JSON.
pub async fn insert(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    passed: bool,
    verdict: &serde_json::Value,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict) VALUES ($1, $2, $3, $4)",
    )
    .bind(run_id.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(passed)
    .bind(verdict)
    .execute(conn)
    .await?;
    Ok(())
}

/// Último veredicto del issue (el que va a L2 del wake siguiente si falló).
pub async fn last_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<VerificationRecord>, StoreError> {
    let row: Option<(Uuid, Uuid, bool, serde_json::Value, DateTime<Utc>)> = sqlx::query_as(
        "SELECT run_id, issue_id, passed, verdict, created_at FROM verifications
         WHERE issue_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(run, issue, passed, verdict, created_at)| VerificationRecord {
            run_id: RunId::from_uuid(run),
            issue_id: IssueId::from_uuid(issue),
            passed,
            verdict,
            created_at,
        },
    ))
}

/// Push de la identidad del agente al repo de un verificador `github_checks`/`gitlab_checks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPush {
    pub git_ref: String,
    pub after: String,
}

/// Condición común de "push propio de la corrida": un push de una forja con ingress verificado
/// (GitHub o GitLab, E12-S1), la identidad del agente (`subject.self_actor`, que ingress solo pone
/// tras verificar la firma o el token del webhook), el tenant de la corrida y la
/// ventana `[started_at, ended_at + gracia]` con la hora de la base en los dos lados (E8-S8, D3:
/// antes no tenía tope y el push de una corrida posterior contaba). La gracia cubre el webhook que
/// llega después de que terminó la corrida; mientras la corrida no terminó, el tope es `now()`.
///
/// T-18b (ADR-0074 §5.5): un `push` cuyo `after` es el `runs.published_commit` de alguna corrida
/// del mismo tenant **en el mismo repo** (comparado sin distinguir mayúsculas) lo publicó la
/// plataforma (ya verificado por su propia corrida) y no cuenta como push del agente. `$1` es la
/// corrida y `$3` la gracia en segundos.
const OWN_PUSH: &str = "FROM runs r JOIN events e ON e.tenant_id = r.tenant_id
         WHERE r.id = $1
           AND e.source IN ('github', 'gitlab') AND e.kind = 'push'
           AND e.subject -> 'self_actor' = 'true'::jsonb
           AND e.received_at >= r.started_at
           AND e.received_at <= COALESCE(r.ended_at, now()) + make_interval(secs => $3)
           AND jsonb_typeof(e.payload -> 'ref') = 'string'
           AND jsonb_typeof(e.payload -> 'after') = 'string'
           AND e.payload ->> 'after' ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'
           AND e.payload ->> 'after' !~ '^0+$'
           AND e.payload -> 'deleted' IS DISTINCT FROM 'true'::jsonb
           AND NOT EXISTS (
               SELECT 1 FROM runs pub
               WHERE pub.tenant_id = r.tenant_id
                 AND lower(pub.workspace_repo) = lower(e.subject ->> 'repo')
                 AND pub.published_commit = e.payload ->> 'after'
           )";

/// Último push de cada rama hecho por la identidad del agente en `repo` de la forja `source`
/// durante la corrida ([`OWN_PUSH`]). El commit lo dice la forja, no el agente, y un evento que
/// no es su push (un `check_suite` de otro commit, un push humano, un push al proyecto del mismo
/// nombre en otra forja) nunca decide qué se verifica (E8-S7, E12-S1). Más de una rama: quien
/// llama decide (ambiguo).
pub async fn agent_pushes(
    conn: &mut PgConnection,
    run_id: RunId,
    source: ak_domain::EventSource,
    repo: &str,
    grace: std::time::Duration,
) -> Result<Vec<AgentPush>, StoreError> {
    let rows: Vec<(String, String)> = sqlx::query_as(&format!(
        "SELECT DISTINCT ON (e.payload ->> 'ref') e.payload ->> 'ref', e.payload ->> 'after'
         {OWN_PUSH} AND lower(e.subject ->> 'repo') = lower($2) AND e.source = $4::event_source
         ORDER BY e.payload ->> 'ref', e.seq DESC"
    ))
    .bind(run_id.as_uuid())
    .bind(repo)
    .bind(grace.as_secs_f64())
    .bind(crate::codec::event_source(source))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(git_ref, after)| AgentPush { git_ref, after })
        .collect())
}

/// `after` de CADA push propio de la corrida ([`OWN_PUSH`]), de todas las ramas, en `repo` o en
/// cualquiera (`None`), por orden de llegada y sin repetir (E8-S8, D1): lo publicado que el
/// `diff` compara contra la base. Un force-push no borra lo que ya se publicó.
pub async fn agent_push_commits(
    conn: &mut PgConnection,
    run_id: RunId,
    repo: Option<&str>,
    grace: std::time::Duration,
) -> Result<Vec<String>, StoreError> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT after FROM (
             SELECT e.payload ->> 'after' AS after, min(e.seq) AS first
             {OWN_PUSH} AND ($2::text IS NULL OR lower(e.subject ->> 'repo') = lower($2))
             GROUP BY 1
         ) p ORDER BY first"
    ))
    .bind(run_id.as_uuid())
    .bind(repo)
    .bind(grace.as_secs_f64())
    .fetch_all(conn)
    .await?)
}

/// Mayor clase de riesgo (`R0`..`R3`) de las decisiones `allow` de la política en la correlación
/// del issue (`policy.decided`, ADR-0038): un issue R1 cuyo agente ejecutó algo R2 es un cambio
/// R2 para la verificación (E8-S8, D4).
pub async fn max_allowed_risk(
    conn: &mut PgConnection,
    correlation_id: CorrelationId,
) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT max(e.payload ->> 'risk') FROM events e
         WHERE e.kind = 'policy.decided' AND e.source = 'internal'
           AND e.correlation_id = $1 AND e.payload ->> 'decision' = 'allow'
           AND e.payload ->> 'risk' IN ('R0', 'R1', 'R2', 'R3')",
    )
    .bind(correlation_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Lease de la verificación de `run_id` (E8-S7): nace con la transición a `verifying`.
pub async fn insert_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
         SELECT $1, $2, r.tenant_id, $3, $4 FROM runs r WHERE r.id = $1",
    )
    .bind(run_id.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(worker_id)
    .bind(lease_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// Renueva el lease de verificación. `None`: ya no es de este worker (el reaper la cerró).
pub async fn extend_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    Ok(sqlx::query_scalar(
        "UPDATE verification_leases SET lease_until = $3
         WHERE run_id = $1 AND worker_id = $2 RETURNING lease_until",
    )
    .bind(run_id.as_uuid())
    .bind(worker_id)
    .bind(lease_until)
    .fetch_optional(conn)
    .await?)
}

/// Bloquea `FOR UPDATE` el lease de verificación de `run_id` (y opcionalmente exige `worker_id`)
/// sin borrarlo ni disparar `event_seq` todavía (ADR-0014, RH-26 B2/B5).
pub async fn lock_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: Option<&str>,
) -> Result<bool, StoreError> {
    let found: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM verification_leases
         WHERE run_id = $1 AND ($2::text IS NULL OR worker_id = $2)
         FOR UPDATE",
    )
    .bind(run_id.as_uuid())
    .bind(worker_id)
    .fetch_optional(conn)
    .await?;
    Ok(found.is_some())
}

/// `true` si la corrida todavía tiene un canary abierto (`active` o `rollback_pending`).
pub async fn has_open_canary(conn: &mut PgConnection, run_id: RunId) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM canary_deployments
             WHERE run_id = $1 AND state IN ('active', 'rollback_pending')
         )",
    )
    .bind(run_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// `true` si el issue todavía tiene algún canary abierto (`active` o `rollback_pending`), en
/// correspondencia exacta con `issues_open_canary_guard` (RH-26 B2).
pub async fn has_open_canary_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM canary_deployments
             WHERE issue_id = $1 AND state IN ('active', 'rollback_pending')
         )",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Pre-bloquea `FOR UPDATE` las credenciales vigentes de verificación/publicación de `run_id`
/// antes de emitir eventos (`event_seq`), respetando el orden global ADR-0014 (RH-26 B5).
pub async fn lock_verification_credentials(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<(), StoreError> {
    sqlx::query("SELECT lock_run_verification_credentials($1)")
        .bind(run_id.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

/// Pre-bloquea `runs` en modo `FOR KEY SHARE` antes de borrar `verification_leases` (que puede
/// tomar `event_seq` al revocar credenciales), para que un `insert_lease` posterior no tome
/// candados nuevos sobre `runs` después de `event_seq` (ADR-0014, RH-26 B5).
pub async fn lock_run_for_key_share(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<(), StoreError> {
    sqlx::query("SELECT 1 FROM runs WHERE id = $1 FOR KEY SHARE")
        .bind(run_id.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

/// Borra el lease de verificación de `run_id` solo si no hay un canary abierto; `false` si no
/// había lease o si el canary sigue abierto (`active`/`rollback_pending`, RH-26 B2).
pub async fn take_lease(conn: &mut PgConnection, run_id: RunId) -> Result<bool, StoreError> {
    take_lease_checked(conn, run_id, None).await
}

/// Como [`take_lease`], exigiendo además que el lease pertenezca a `worker_id` (RH-26 B2).
pub async fn take_lease_for_worker(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: &str,
) -> Result<bool, StoreError> {
    take_lease_checked(conn, run_id, Some(worker_id)).await
}

async fn take_lease_checked(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: Option<&str>,
) -> Result<bool, StoreError> {
    Ok(sqlx::query(
        "DELETE FROM verification_leases
         WHERE run_id = $1
           AND ($2::text IS NULL OR worker_id = $2)
           AND NOT EXISTS (
               SELECT 1 FROM canary_deployments c
               WHERE c.run_id = $1 AND c.state IN ('active', 'rollback_pending')
           )",
    )
    .bind(run_id.as_uuid())
    .bind(worker_id)
    .execute(conn)
    .await?
    .rows_affected()
        > 0)
}

/// Borra el lease de verificación de `run_id` sin exigir que `canary_deployments` esté cerrado.
/// Reservado para `claim_stale_canary_rollback`, que reemplaza el lease del worker muerto por el
/// del recuperador en la misma transacción.
pub async fn take_lease_for_recovery_claim(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<bool, StoreError> {
    Ok(
        sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .execute(conn)
            .await?
            .rows_affected()
            > 0,
    )
}

/// Corta una verificación viva por parada de emergencia (T-13b, ADR-0075 §5): en la misma
/// transacción toma el lock del issue, valida la transición de dominio `Verifying → Queued` por
/// `ReleaseLease`, y ejecuta `abort_verification_for_halt` (SECURITY DEFINER), que consume el
/// lease de verificación y devuelve el issue a `queued` con `requeue_reason = 'platform_halted'`
/// sin contar intento, sin veredicto y dejando `runs.progressed = NULL`.
///
/// Devuelve `false` si el lease de verificación ya no existía, pertenece a otro worker o hay un
/// canary abierto (RH-26 B2).
pub async fn abort_for_halt(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    worker_id: Option<&str>,
) -> Result<bool, StoreError> {
    let issue = issues::get_for_update(conn, issue_id).await?;
    if has_open_canary(conn, run_id).await? {
        return Ok(false);
    }
    if let Some(worker_id) = worker_id
        && !lock_lease(conn, run_id, Some(worker_id)).await?
    {
        return Ok(false);
    }
    if issue.state == IssueState::Verifying {
        let next = issue.state.apply(IssueEvent::ReleaseLease)?;
        debug_assert_eq!(next, IssueState::Queued);
    }
    let aborted: bool = sqlx::query_scalar("SELECT abort_verification_for_halt($1, $2)")
        .bind(run_id.as_uuid())
        .bind(issue_id.as_uuid())
        .fetch_one(&mut *conn)
        .await?;
    Ok(aborted)
}

/// Bloquea un issue en `verifying` cuando el escaneo previo a publicar encontró secretos o `.home`
/// en la raíz (T-14, ADR-0074 §5.2): valida la transición de dominio `Verifying → Blocked` por
/// `IssueEvent::Block` y ejecuta `block_verification_secret_detected` (SECURITY DEFINER), que en
/// una sola transacción consume el lease de verificación, escribe el veredicto en `verifications`,
/// bloquea el issue con `block_reason = 'secret_detected'`, fija `runs.progressed = false` y emite
/// `repo.secret_detected` sin contenido del secreto.
///
/// Devuelve `false` si el lease de verificación ya no existía, pertenece a otro worker o hay un
/// canary abierto (RH-26 B2).
#[allow(clippy::too_many_arguments)]
pub async fn block_for_secret_detected(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    worker_id: Option<&str>,
    verdict: &serde_json::Value,
    repo: &str,
    classes: &[String],
    total_findings: i32,
) -> Result<bool, StoreError> {
    let issue = issues::get_for_update(conn, issue_id).await?;
    if has_open_canary(conn, run_id).await? {
        return Ok(false);
    }
    if let Some(worker_id) = worker_id
        && !lock_lease(conn, run_id, Some(worker_id)).await?
    {
        return Ok(false);
    }
    if issue.state == IssueState::Verifying {
        let next = issue.state.apply(IssueEvent::Block)?;
        debug_assert_eq!(next, IssueState::Blocked);
    }
    let blocked: bool =
        sqlx::query_scalar("SELECT block_verification_secret_detected($1, $2, $3, $4, $5, $6)")
            .bind(run_id.as_uuid())
            .bind(issue_id.as_uuid())
            .bind(verdict)
            .bind(repo)
            .bind(classes)
            .bind(total_findings)
            .fetch_one(&mut *conn)
            .await?;
    Ok(blocked)
}

/// Bloquea un issue en `verifying` cuando la publicación (`git push`) falló de forma permanente,
/// agotó los reintentos o la credencial fue denegada (T-16b, ADR-0074 §5.3): valida la transición
/// de dominio `Verifying → Blocked` por `IssueEvent::Block` y ejecuta
/// `block_verification_push_failed` (SECURITY DEFINER), que en una sola transacción consume el
/// lease de verificación, escribe el veredicto en `verifications`, bloquea el issue con
/// `block_reason = 'push_failed'`, fija `runs.progressed = false` y emite `repo.push_failed` sin
/// texto de git.
///
/// Devuelve `false` si el lease de verificación ya no existía, pertenece a otro worker o hay un
/// canary abierto (RH-26 B2).
#[allow(clippy::too_many_arguments)]
pub async fn block_for_push_failed(
    conn: &mut PgConnection,
    run_id: RunId,
    issue_id: IssueId,
    worker_id: Option<&str>,
    verdict: &serde_json::Value,
    repo: &str,
    commit: &str,
    reason: &str,
    attempts: i32,
    pr_number: Option<i64>,
) -> Result<bool, StoreError> {
    let issue = issues::get_for_update(conn, issue_id).await?;
    if has_open_canary(conn, run_id).await? {
        return Ok(false);
    }
    if let Some(worker_id) = worker_id
        && !lock_lease(conn, run_id, Some(worker_id)).await?
    {
        return Ok(false);
    }
    if issue.state == IssueState::Verifying {
        let next = issue.state.apply(IssueEvent::Block)?;
        debug_assert_eq!(next, IssueState::Blocked);
    }
    let blocked: bool =
        sqlx::query_scalar("SELECT block_verification_push_failed($1, $2, $3, $4, $5, $6, $7, $8)")
            .bind(run_id.as_uuid())
            .bind(issue_id.as_uuid())
            .bind(verdict)
            .bind(repo)
            .bind(commit)
            .bind(reason)
            .bind(attempts)
            .bind(pr_number)
            .fetch_one(&mut *conn)
            .await?;
    Ok(blocked)
}

/// Verificación trabada: issue en `verifying` cuya última corrida terminó sin veredicto y
/// cuyo lease venció antes de `cutoff` (o no tiene lease y terminó antes de `cutoff`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleVerification {
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub worker_id: Option<String>,
    pub lease_until: Option<DateTime<Utc>>,
}

/// Bloquea (`SKIP LOCKED`) hasta `limit` verificaciones trabadas. Orden de locks: issue.
pub async fn lock_stale(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<StaleVerification>, StoreError> {
    type Row = (Uuid, Uuid, Option<String>, Option<DateTime<Utc>>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.id, r.id, l.worker_id, l.lease_until
         FROM issues i
         JOIN LATERAL (SELECT id, ended_at FROM runs WHERE issue_id = i.id
                       ORDER BY started_at DESC, id DESC LIMIT 1) r ON true
         LEFT JOIN verification_leases l ON l.run_id = r.id
         WHERE i.state = 'verifying'
           AND r.ended_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM verifications v WHERE v.run_id = r.id)
           AND NOT EXISTS (SELECT 1 FROM canary_deployments c
                           WHERE c.issue_id = i.id AND c.state IN ('active', 'rollback_pending'))
           AND COALESCE(l.lease_until, r.ended_at) < $1
         ORDER BY COALESCE(l.lease_until, r.ended_at), i.id
         LIMIT $2
         FOR UPDATE OF i SKIP LOCKED",
    )
    .bind(cutoff)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(issue, run, worker_id, lease_until)| StaleVerification {
            issue_id: IssueId::from_uuid(issue),
            run_id: RunId::from_uuid(run),
            worker_id,
            lease_until,
        })
        .collect())
}

/// Obligaciones de verificación (`@verifiers` de Cedar, ADR-0038) de las decisiones `allow` de
/// la correlación del issue. Solo endurecen la verificación: cada una tiene que estar cubierta.
pub async fn obligations(
    conn: &mut PgConnection,
    correlation_id: CorrelationId,
) -> Result<Vec<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT v FROM events e,
             jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(e.payload -> 'verifiers') = 'array'
                      THEN e.payload -> 'verifiers' ELSE '[]'::jsonb END) AS v
         WHERE e.kind = 'policy.decided' AND e.source = 'internal'
           AND e.correlation_id = $1 AND e.payload ->> 'decision' = 'allow'
         ORDER BY v",
    )
    .bind(correlation_id.as_uuid())
    .fetch_all(conn)
    .await?)
}

// --- RH-26: candado por deployment y recuperación de canarios huérfanos -------------------------

/// Canoniza una URL `https://host[:puerto][/ruta]` para identidad de candado por deployment
/// (esquema/host en minúsculas, sin `:443` por defecto y sin `/` final redundante). Coincide
/// exactamente con `canonicalize_canary_server` en Postgres (RH-26 B5).
pub fn canonicalize_canary_server(server: &str) -> String {
    let trimmed = server.trim_end_matches('/');
    let Some(rest) = trimmed
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
    else {
        return trimmed.to_owned();
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let authority_lower = authority.to_ascii_lowercase();
    let authority_norm = authority_lower
        .strip_suffix(":443")
        .unwrap_or(&authority_lower);
    format!("https://{authority_norm}{path}")
}

/// Estado terminal al cerrar un candado canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryLockState {
    Healthy,
    RolledBack,
    RollbackFailed,
    Released,
}

impl CanaryLockState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
            Self::Released => "released",
        }
    }
}

/// Resultado de comprobar antes de fijar la base (`pin_base`) si el deployment admite un canary
/// nuevo (RH-26 B4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryPinStatus {
    Allowed,
    ActiveCanary,
    RollbackFailed { pinned_hash: String },
}

/// Resultado de intentar adquirir el candado por deployment en Postgres (RH-26 B4/B5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryLockAcquireResult {
    Acquired,
    Busy,
    RollbackFailed { pinned_hash: String },
}

/// Parámetros para tomar el candado de un deployment canary.
#[derive(Debug, Clone)]
pub struct CanaryLockSpec<'a> {
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub verifier_name: &'a str,
    pub platform: &'a str,
    pub server: &'a str,
    pub namespace: &'a str,
    pub deployment: &'a str,
    pub credential: &'a str,
    pub ca_data: Option<&'a str>,
    pub pinned_revision: i64,
    pub pinned_hash: &'a str,
    pub rollout_timeout_secs: i64,
    pub timeout_secs: i64,
}

/// Canary cuyo worker murió en medio de la ventana y debe revertirse antes de liberar el candado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleCanaryRollback {
    pub id: Uuid,
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub verifier_name: String,
    pub platform: String,
    pub server: String,
    pub namespace: String,
    pub deployment: String,
    pub credential: String,
    pub ca_data: Option<String>,
    pub pinned_revision: u64,
    pub pinned_hash: String,
    pub rollout_timeout_secs: u64,
    pub timeout_secs: u64,
    pub previous_worker_id: Option<String>,
    pub recovery_attempts: i32,
}

/// Comprueba antes de `pin_base` si el deployment tiene un canary abierto o quedó en
/// `rollback_failed` sin haber vuelto al `pinned_hash` bueno (RH-26 B4).
type CanaryLatestRow = (String, String, Option<DateTime<Utc>>, DateTime<Utc>);

pub async fn check_canary_pin(
    conn: &mut PgConnection,
    run_id: RunId,
    platform: &str,
    server: &str,
    namespace: &str,
    deployment: &str,
    observed_hash: &str,
) -> Result<CanaryPinStatus, StoreError> {
    let canonical = canonicalize_canary_server(server);
    let latest: Option<CanaryLatestRow> = sqlx::query_as(
        "SELECT c.state, c.pinned_hash, c.closed_at, r.started_at
         FROM canary_deployments c
         JOIN runs r ON r.id = $1
         WHERE c.tenant_id = r.tenant_id
           AND c.platform = $2
           AND c.server = $3
           AND c.namespace = $4
           AND c.deployment = $5
           AND c.state <> 'released'
         ORDER BY c.created_at DESC, c.id DESC
         LIMIT 1",
    )
    .bind(run_id.as_uuid())
    .bind(platform)
    .bind(&canonical)
    .bind(namespace)
    .bind(deployment)
    .fetch_optional(conn)
    .await?;
    match latest
        .as_ref()
        .map(|(s, h, closed_at, started_at)| (s.as_str(), h.as_str(), *closed_at, *started_at))
    {
        Some(("active" | "rollback_pending", _, _, _)) => Ok(CanaryPinStatus::ActiveCanary),
        Some(("rollback_failed", pinned_hash, closed_at, started_at))
            if pinned_hash != observed_hash
                || closed_at.is_none_or(|closed| started_at < closed) =>
        {
            Ok(CanaryPinStatus::RollbackFailed {
                pinned_hash: pinned_hash.to_owned(),
            })
        }
        _ => Ok(CanaryPinStatus::Allowed),
    }
}

/// Toma el candado del deployment para `run_id` + `verifier_name`.
/// Devuelve `Acquired`, `Busy` (otro canary abierto) o `RollbackFailed` si el último canary del
/// deployment falló el rollback y la corrida empezó antes del cierre o la base propuesta no
/// coincide con el `pinned_hash` bueno.
pub async fn acquire_canary_lock(
    conn: &mut PgConnection,
    spec: &CanaryLockSpec<'_>,
) -> Result<CanaryLockAcquireResult, StoreError> {
    let canonical_server = canonicalize_canary_server(spec.server);
    let latest: Option<CanaryLatestRow> = sqlx::query_as(
        "SELECT c.state, c.pinned_hash, c.closed_at, r.started_at
         FROM canary_deployments c
         JOIN runs r ON r.id = $1
         WHERE c.tenant_id = r.tenant_id
           AND c.platform = $2
           AND c.server = $3
           AND c.namespace = $4
           AND c.deployment = $5
           AND c.state <> 'released'
         ORDER BY c.created_at DESC, c.id DESC
         LIMIT 1",
    )
    .bind(spec.run_id.as_uuid())
    .bind(spec.platform)
    .bind(&canonical_server)
    .bind(spec.namespace)
    .bind(spec.deployment)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((ref state, ref pinned_hash, closed_at, started_at)) = latest
        && state == "rollback_failed"
        && (pinned_hash != spec.pinned_hash || closed_at.is_none_or(|closed| started_at < closed))
    {
        return Ok(CanaryLockAcquireResult::RollbackFailed {
            pinned_hash: pinned_hash.clone(),
        });
    }
    let rows = sqlx::query(
        "INSERT INTO canary_deployments (
             tenant_id, run_id, issue_id, verifier_name, platform, server, namespace, deployment,
             credential, ca_data, pinned_revision, pinned_hash, rollout_timeout_secs, timeout_secs,
             state
         )
         SELECT r.tenant_id, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'active'
         FROM runs r
         WHERE r.id = $1
         ON CONFLICT (tenant_id, platform, server, namespace, deployment)
             WHERE state IN ('active', 'rollback_pending')
         DO NOTHING",
    )
    .bind(spec.run_id.as_uuid())
    .bind(spec.issue_id.as_uuid())
    .bind(spec.verifier_name)
    .bind(spec.platform)
    .bind(&canonical_server)
    .bind(spec.namespace)
    .bind(spec.deployment)
    .bind(spec.credential)
    .bind(spec.ca_data)
    .bind(spec.pinned_revision)
    .bind(spec.pinned_hash)
    .bind(spec.rollout_timeout_secs)
    .bind(spec.timeout_secs)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(if rows > 0 {
        CanaryLockAcquireResult::Acquired
    } else {
        CanaryLockAcquireResult::Busy
    })
}

/// Cierra un candado canary que estaba en `active`, liberando el deployment.
/// Si ya fue reclamado por recuperación (`rollback_pending`) o cerrado, devuelve `false`.
pub async fn close_active_canary_lock(
    conn: &mut PgConnection,
    run_id: RunId,
    verifier_name: &str,
    state: CanaryLockState,
) -> Result<bool, StoreError> {
    let rows = sqlx::query(
        "UPDATE canary_deployments
         SET state = $3
         WHERE run_id = $1 AND verifier_name = $2 AND state = 'active'",
    )
    .bind(run_id.as_uuid())
    .bind(verifier_name)
    .bind(state.as_str())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(rows > 0)
}

/// Bloquea (`FOR UPDATE OF i, c SKIP LOCKED`) un canary abierto cuyo lease (incluyendo
/// `recovery_lease_until`) venció antes de `cutoff` y cuyo backoff ya venció (RH-26 B3/B5).
/// Orden de locks: `issues` → `canary_deployments` (ADR-0014).
pub async fn lock_stale_canary(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Option<StaleCanaryRollback>, StoreError> {
    type Row = (
        Uuid,
        Uuid,
        Uuid,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
        i64,
        String,
        i64,
        i64,
        Option<String>,
        i32,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT c.id, c.run_id, c.issue_id, c.verifier_name, c.platform, c.server, c.namespace,
                c.deployment, c.credential, c.ca_data, c.pinned_revision, c.pinned_hash,
                c.rollout_timeout_secs, c.timeout_secs, l.worker_id, c.recovery_attempts
         FROM canary_deployments c
         JOIN issues i ON i.id = c.issue_id
         LEFT JOIN verification_leases l ON l.run_id = c.run_id
         WHERE c.state IN ('active', 'rollback_pending')
           AND i.state = 'verifying'
           AND NOT EXISTS (SELECT 1 FROM verifications v WHERE v.run_id = c.run_id)
           AND COALESCE(GREATEST(l.lease_until, c.recovery_lease_until), c.updated_at) < $1
           AND (c.recovery_next_attempt_at IS NULL OR c.recovery_next_attempt_at <= $2)
         ORDER BY COALESCE(GREATEST(l.lease_until, c.recovery_lease_until), c.updated_at), c.id
         LIMIT 1
         FOR UPDATE OF i, c SKIP LOCKED",
    )
    .bind(cutoff)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(
            id,
            run_id,
            issue_id,
            verifier_name,
            platform,
            server,
            namespace,
            deployment,
            credential,
            ca_data,
            pinned_revision,
            pinned_hash,
            rollout_timeout_secs,
            timeout_secs,
            previous_worker_id,
            recovery_attempts,
        )| StaleCanaryRollback {
            id,
            run_id: RunId::from_uuid(run_id),
            issue_id: IssueId::from_uuid(issue_id),
            verifier_name,
            platform,
            server,
            namespace,
            deployment,
            credential,
            ca_data,
            pinned_revision: u64::try_from(pinned_revision).unwrap_or(1),
            pinned_hash,
            rollout_timeout_secs: u64::try_from(rollout_timeout_secs).unwrap_or(300),
            timeout_secs: u64::try_from(timeout_secs).unwrap_or(60),
            previous_worker_id,
            recovery_attempts,
        },
    ))
}

/// Pasa el canary a `rollback_pending` asignado al worker de recuperación, manteniendo el candado
/// e incrementando `recovery_attempts`.
pub async fn mark_canary_rollback_pending(
    conn: &mut PgConnection,
    id: Uuid,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE canary_deployments
         SET state = 'rollback_pending',
             recovery_worker_id = $2,
             recovery_lease_until = $3,
             recovery_attempts = recovery_attempts + 1,
             recovery_next_attempt_at = NULL
         WHERE id = $1 AND state IN ('active', 'rollback_pending')",
    )
    .bind(id)
    .bind(worker_id)
    .bind(lease_until)
    .execute(conn)
    .await?;
    Ok(())
}

/// Renueva `recovery_lease_until` y el `verification_leases` del worker recuperador en orden
/// `canary_deployments` → `verification_leases` (RH-26 B3/B5). `None` si ya perdió la propiedad.
pub async fn extend_canary_recovery_lease(
    conn: &mut PgConnection,
    run_id: RunId,
    verifier_name: &str,
    worker_id: &str,
    lease_until: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, StoreError> {
    let updated = sqlx::query(
        "UPDATE canary_deployments
         SET recovery_lease_until = $4
         WHERE run_id = $1 AND verifier_name = $2
           AND state = 'rollback_pending' AND recovery_worker_id = $3",
    )
    .bind(run_id.as_uuid())
    .bind(verifier_name)
    .bind(worker_id)
    .bind(lease_until)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(None);
    }
    extend_lease(conn, run_id, worker_id, lease_until).await
}

/// Pospone el siguiente intento de recuperación con backoff tras un fallo transitorio al cerrar
/// el rollback (RH-26 B3).
pub async fn defer_canary_recovery(
    conn: &mut PgConnection,
    id: Uuid,
    worker_id: &str,
    next_attempt_at: DateTime<Utc>,
) -> Result<bool, StoreError> {
    let rows = sqlx::query(
        "UPDATE canary_deployments
         SET recovery_next_attempt_at = $3
         WHERE id = $1 AND state = 'rollback_pending' AND recovery_worker_id = $2",
    )
    .bind(id)
    .bind(worker_id)
    .bind(next_attempt_at)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(rows > 0)
}

/// Cierra en `rollback_failed` un canary que agotó el tope de intentos de recuperación (RH-26 B3).
pub async fn force_close_canary_rollback_failed(
    conn: &mut PgConnection,
    id: Uuid,
) -> Result<bool, StoreError> {
    let rows = sqlx::query(
        "UPDATE canary_deployments
         SET state = 'rollback_failed'
         WHERE id = $1 AND state IN ('active', 'rollback_pending')",
    )
    .bind(id)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(rows > 0)
}

/// Cierra un canary en `rollback_pending` tras completar (o fallar) el rollback de recuperación.
pub async fn close_canary_recovery(
    conn: &mut PgConnection,
    run_id: RunId,
    verifier_name: &str,
    worker_id: &str,
    rolled_back: bool,
) -> Result<bool, StoreError> {
    let state = if rolled_back {
        CanaryLockState::RolledBack
    } else {
        CanaryLockState::RollbackFailed
    };
    let rows = sqlx::query(
        "UPDATE canary_deployments
         SET state = $4
         WHERE run_id = $1 AND verifier_name = $2
           AND state = 'rollback_pending' AND recovery_worker_id = $3",
    )
    .bind(run_id.as_uuid())
    .bind(verifier_name)
    .bind(worker_id)
    .bind(state.as_str())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(rows > 0)
}
