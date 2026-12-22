//! Repositorio de corridas. Una corrida termina una sola vez (`end`) y ahí se registra si el
//! issue avanzó (E2-S5, insumo del breaker E5-S3).

use ak_domain::{IssueId, IssueState, JobId, RunEvent, RunId, RunState, StateMachine, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::{StoreError, codec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Completed,
    AwaitingApproval,
    /// Terminó delegando una herramienta larga (E3-S4, ADR-0057).
    AwaitingTool,
    Failed,
    AbortedBudget,
    InfraFailure,
    LeaseExpired,
    Cancelled,
}

impl RunOutcome {
    const fn as_db(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::AwaitingApproval => "awaiting_approval",
            Self::AwaitingTool => "awaiting_tool",
            Self::Failed => "failed",
            Self::AbortedBudget => "aborted_budget",
            Self::InfraFailure => "infra_failure",
            Self::LeaseExpired => "lease_expired",
            Self::Cancelled => "cancelled",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "completed" => Self::Completed,
            "awaiting_approval" => Self::AwaitingApproval,
            "awaiting_tool" => Self::AwaitingTool,
            "failed" => Self::Failed,
            "aborted_budget" => Self::AbortedBudget,
            "infra_failure" => Self::InfraFailure,
            "lease_expired" => Self::LeaseExpired,
            "cancelled" => Self::Cancelled,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "run_outcome",
                    value: value.to_string(),
                });
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRun {
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub issue_state_at_start: IssueState,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRecord {
    pub id: RunId,
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    pub worker_id: String,
    pub state: RunState,
    pub issue_state_at_start: IssueState,
    /// `None` mientras la corrida no terminó.
    pub progressed: Option<bool>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub outcome: Option<RunOutcome>,
    /// Última actividad vista en el stream (E7-S5); `None` hasta la primera.
    pub last_activity_at: Option<DateTime<Utc>>,
    /// Nombre de la última herramienta pedida, nunca su entrada.
    pub current_tool: Option<String>,
    /// Repositorio gestionado del clon de la corrida (`dueño/repo`, ADR-0074).
    pub workspace_repo: Option<String>,
    /// Commit (40 hexadecimales) guardado en el espejo al cerrar la corrida (ADR-0074 §4).
    pub saved_commit: Option<String>,
    /// Commit (40 hexadecimales) publicado en el origen tras el escaneo limpio (T-16b, ADR-0074 §5.3).
    pub published_commit: Option<String>,
}

/// Cómo terminó una corrida: resultado, momento y estado del issue al cerrarla.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunEnd {
    pub outcome: RunOutcome,
    pub ended_at: DateTime<Utc>,
    pub issue_state: IssueState,
}

pub async fn insert(conn: &mut PgConnection, run: &NewRun) -> Result<RunRecord, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at)
         VALUES ($1, $2, $3, $4, $5, $6::issue_state, $7)
         RETURNING {COLUMNS}"
    ))
    .bind(run.tenant_id.as_uuid())
    .bind(run.job_id.as_uuid())
    .bind(run.issue_id.as_uuid())
    .bind(&run.role)
    .bind(&run.worker_id)
    .bind(codec::issue_state(run.issue_state_at_start))
    .bind(run.started_at)
    .fetch_one(conn)
    .await?;
    decode(&row)
}

pub async fn get(conn: &mut PgConnection, id: RunId) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM runs WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// Todas las corridas del issue, de la más vieja a la más nueva (harness de evals, E13-S1).
pub async fn for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Vec<RunRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM runs WHERE issue_id = $1 ORDER BY started_at, id"
    ))
    .bind(issue_id.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// La corrida sin terminar del job, si la hay (a lo sumo una por índice único).
pub async fn active_for_job(
    conn: &mut PgConnection,
    job_id: JobId,
) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM runs WHERE job_id = $1 AND ended_at IS NULL"
    ))
    .bind(job_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Corridas abiertas desde `since` (todas, de cualquier worker). Base del tope diario del
/// worker: cuenta lo que ya se gastó aunque el proceso se haya reiniciado.
pub async fn count_started_since(
    conn: &mut PgConnection,
    since: DateTime<Utc>,
) -> Result<i64, StoreError> {
    Ok(
        // Las corridas cortadas por la cuota (E4-S6), por parada de emergencia (ADR-0075 §5)
        // o por cierre de PR previo al lanzamiento (ADR-0077 §4.2.4) no cuentan para el tope diario.
        sqlx::query_scalar(
            "SELECT count(*) FROM runs
             WHERE started_at >= $1
               AND driver_outcome IS DISTINCT FROM 'usage_limit'
               AND driver_outcome IS DISTINCT FROM 'platform_halted'
               AND driver_outcome IS DISTINCT FROM 'pr_settled'",
        )
        .bind(since)
        .fetch_one(conn)
        .await?,
    )
}

/// Corrida que puede necesitar recuperación (ADR-0018): abierta, o reciente y sin asiento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCandidate {
    pub run_id: RunId,
    pub tenant_id: TenantId,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub role: String,
    /// Perfil con el que corrió (`runs.profile->>'name'`), si se registró (ADR-0030).
    pub profile: Option<String>,
    /// Experimento y brazo con que corrió (E13-S2), si tuvo uno.
    pub experiment: Option<String>,
    pub experiment_arm: Option<String>,
    pub ended: bool,
    pub has_ledger: bool,
    /// El job sigue `leased` (para una corrida abierta, el lease es el de esta corrida).
    pub job_leased: bool,
    pub job_worker_id: Option<String>,
    pub lease_until: Option<DateTime<Utc>>,
    /// `lease_until` ya pasó según el reloj de la base.
    pub lease_expired: bool,
    /// Lo que hay que matar de la corrida, si ya se lanzó (ADR-0019).
    pub sandbox: Option<SandboxRef>,
    /// Ya se confirmó muerto: no se vuelve a matar (el pid pudo reutilizarse).
    pub sandbox_released: bool,
}

/// Qué matar de una corrida (deuda R2: vive en la base, no en el spool).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxRef {
    Host { pgid: i32 },
    Docker { container: String },
}

/// Registra qué matar de la corrida apenas se lanzó el proceso.
pub async fn set_sandbox(
    conn: &mut PgConnection,
    id: RunId,
    sandbox: &SandboxRef,
) -> Result<(), StoreError> {
    let (kind, pgid, container) = match sandbox {
        SandboxRef::Host { pgid } => ("host", Some(*pgid), None),
        SandboxRef::Docker { container } => ("docker", None, Some(container.as_str())),
    };
    sqlx::query(
        "UPDATE runs SET sandbox = $2, sandbox_pgid = $3, sandbox_container = $4,
            sandbox_released_at = NULL
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(kind)
    .bind(pgid)
    .bind(container)
    .execute(conn)
    .await?;
    Ok(())
}

/// El sandbox de la corrida se confirmó muerto o destruido.
pub async fn release_sandbox(conn: &mut PgConnection, id: RunId) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE runs SET sandbox_released_at = now()
         WHERE id = $1 AND sandbox IS NOT NULL AND sandbox_released_at IS NULL",
    )
    .bind(id.as_uuid())
    .execute(conn)
    .await?;
    Ok(())
}

/// Resultado del driver con su motivo (`completed`, `oom`, `timeout`, ...).
pub async fn set_driver_outcome(
    conn: &mut PgConnection,
    id: RunId,
    outcome: &str,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET driver_outcome = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(outcome)
        .execute(conn)
        .await?;
    Ok(())
}

/// Estado final que declaró el agente (`AK-STATUS`, E7-S7): una sola vez y con la corrida
/// abierta (la base lo exige). `status` es el token del estado; `reason`, dato de terceros ya
/// redactado y acotado.
pub async fn set_declared_status(
    conn: &mut PgConnection,
    id: RunId,
    status: &str,
    reason: &str,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET declared_status = $2, declared_reason = $3 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(status)
        .bind(reason)
        .execute(conn)
        .await?;
    Ok(())
}

/// Clave de fatiga del aviso de estado declarado `kind` (`run.concerns` o `run.agent_blocked`)
/// de la corrida: `{role, failure_class, fatigue: {repeats, since}}` para sumar al payload, o
/// `None` si el aviso ya se emitió (la clave sube una vez por corrida). La decide la base
/// (`declared_notice_fatigue`, SECURITY DEFINER): rol y tenant salen de la corrida.
pub async fn declared_notice_fatigue(
    conn: &mut PgConnection,
    id: RunId,
    kind: &str,
) -> Result<Option<serde_json::Value>, StoreError> {
    let fatigue = sqlx::query_scalar("SELECT declared_notice_fatigue($1, $2)")
        .bind(id.as_uuid())
        .bind(kind)
        .fetch_one(conn)
        .await?;
    Ok(fatigue)
}

/// `driver_outcome` de la última corrida terminada del issue, sin contar `exclude` (la corrida
/// en curso) ni las corridas cortadas por cierre de PR previo al lanzamiento (`pr_settled`).
/// `None` si no hay o si no lo registró.
pub async fn previous_driver_outcome(
    conn: &mut PgConnection,
    issue: IssueId,
    exclude: RunId,
) -> Result<Option<String>, StoreError> {
    let previous: Option<Option<String>> = sqlx::query_scalar(
        "SELECT driver_outcome FROM runs
         WHERE issue_id = $1 AND id <> $2 AND ended_at IS NOT NULL
           AND driver_outcome IS DISTINCT FROM 'pr_settled'
         ORDER BY started_at DESC, id DESC LIMIT 1",
    )
    .bind(issue.as_uuid())
    .bind(exclude.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(previous.flatten())
}

/// Estado de una corrida para el reconciliador de contenedores (ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLiveness {
    pub ended: bool,
    pub job_leased: bool,
    pub job_worker_id: Option<String>,
    pub lease_expired: bool,
}

/// `None` si la corrida no existe (p. ej. el contenedor es de otra base).
pub async fn liveness(
    conn: &mut PgConnection,
    id: RunId,
) -> Result<Option<RunLiveness>, StoreError> {
    let row = sqlx::query(
        "SELECT r.ended_at IS NOT NULL AS ended, j.state = 'leased' AS job_leased, j.worker_id,
            COALESCE(j.lease_until < now(), false) AS lease_expired
         FROM runs r JOIN jobs j ON j.id = r.job_id
         WHERE r.id = $1",
    )
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        Ok(RunLiveness {
            ended: row.try_get("ended")?,
            job_leased: row.try_get("job_leased")?,
            job_worker_id: row.try_get("worker_id")?,
            lease_expired: row.try_get("lease_expired")?,
        })
    })
    .transpose()
}

fn decode_sandbox(row: &sqlx::postgres::PgRow) -> Result<Option<SandboxRef>, StoreError> {
    let kind: Option<String> = row.try_get("sandbox")?;
    let pgid: Option<i32> = row.try_get("sandbox_pgid")?;
    let container: Option<String> = row.try_get("sandbox_container")?;
    match (kind.as_deref(), pgid, container) {
        (None, _, _) => Ok(None),
        (Some("host"), Some(pgid), _) => Ok(Some(SandboxRef::Host { pgid })),
        (Some("docker"), _, Some(container)) => Ok(Some(SandboxRef::Docker { container })),
        (Some(other), _, _) => Err(StoreError::Corrupt {
            column: "sandbox",
            value: other.to_string(),
        }),
    }
}

/// Perfil con el que corre la corrida (`{"name": ...}`, ADR-0030).
pub async fn set_profile(
    conn: &mut PgConnection,
    id: RunId,
    profile: &str,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET profile = jsonb_build_object('name', $2::text) WHERE id = $1")
        .bind(id.as_uuid())
        .bind(profile)
        .execute(conn)
        .await?;
    Ok(())
}

/// Corrida anterior del mismo issue, para la política resume vs handoff (E4-S4, ADR-0051).
#[derive(Debug, Clone, PartialEq)]
pub struct PreviousRunRecord {
    pub id: RunId,
    /// Dueña del directorio de trabajo: la propia o la que esta reanudó.
    pub workspace_run_id: RunId,
    pub session_ref: Option<String>,
    pub ended_at: DateTime<Utc>,
    pub outcome: Option<RunOutcome>,
    pub driver_outcome: Option<String>,
    pub l0_hash: Option<String>,
    pub profile: Option<String>,
    pub handoff: Option<serde_json::Value>,
    pub context_tokens: Option<i64>,
    /// La corrida asentó escritura de cache con TTL de 1 h.
    pub wrote_1h_cache: bool,
}

/// La última corrida terminada del issue (distinta de `exclude` y excluyendo corridas cortadas
/// por cierre de PR previo al lanzamiento `pr_settled`, que nunca lanzaron al agente). Solo la
/// inmediata anterior: su handoff y su sesión son los que valen para este wake (L-370).
pub async fn previous_for_issue(
    conn: &mut PgConnection,
    issue: IssueId,
    exclude: RunId,
) -> Result<Option<PreviousRunRecord>, StoreError> {
    let row = sqlx::query(
        "SELECT r.id, COALESCE(r.workspace_run_id, r.id) AS workspace_run_id, r.session_ref,
                r.ended_at, r.outcome::text AS outcome, r.driver_outcome, r.l0_hash,
                r.profile->>'name' AS profile, r.handoff, r.context_tokens,
                EXISTS (SELECT 1 FROM ledger_entries l
                        WHERE l.run_id = r.id AND l.cache_write_ttl = '1h'
                          AND l.cache_write_tokens > 0) AS wrote_1h_cache
         FROM runs r
         WHERE r.issue_id = $1 AND r.id <> $2 AND r.ended_at IS NOT NULL
           AND r.driver_outcome IS DISTINCT FROM 'pr_settled'
         ORDER BY r.started_at DESC, r.id DESC LIMIT 1",
    )
    .bind(issue.as_uuid())
    .bind(exclude.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        let outcome: Option<String> = row.try_get("outcome")?;
        Ok(PreviousRunRecord {
            id: RunId::from_uuid(row.try_get("id")?),
            workspace_run_id: RunId::from_uuid(row.try_get("workspace_run_id")?),
            session_ref: row.try_get("session_ref")?,
            ended_at: row.try_get("ended_at")?,
            outcome: outcome.as_deref().map(RunOutcome::parse).transpose()?,
            driver_outcome: row.try_get("driver_outcome")?,
            l0_hash: row.try_get("l0_hash")?,
            profile: row.try_get("profile")?,
            handoff: row.try_get("handoff")?,
            context_tokens: row.try_get("context_tokens")?,
            wrote_1h_cache: row.try_get("wrote_1h_cache")?,
        })
    })
    .transpose()
}

/// Dueña del directorio de trabajo de `run_id`: la propia o la que reanudó (E4-S4). `None` si
/// la corrida no existe.
pub async fn workspace_owner(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Option<RunId>, StoreError> {
    let owner: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT COALESCE(workspace_run_id, id) FROM runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(owner.map(RunId::from_uuid))
}

/// Decisión de sesión de la corrida (escritura única). `workspace_run` solo con `resume`.
pub async fn set_session_decision(
    conn: &mut PgConnection,
    id: RunId,
    mode: &str,
    reason: &str,
    workspace_run: Option<RunId>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE runs SET wake_mode = $2, wake_reason = $3, workspace_run_id = $4 WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(mode)
    .bind(reason)
    .bind(workspace_run.map(|r| r.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// Sesión de la CLI y tamaño del contexto al cerrar la corrida (escritura única).
pub async fn set_session_result(
    conn: &mut PgConnection,
    id: RunId,
    session_ref: Option<&str>,
    context_tokens: Option<i64>,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE runs SET session_ref = COALESCE($2, session_ref),
                         context_tokens = COALESCE($3, context_tokens)
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(session_ref)
    .bind(context_tokens)
    .execute(conn)
    .await?;
    Ok(())
}

/// Bases de los verificadores `diff` fijadas al crear el directorio de trabajo (ADR-0042).
pub async fn set_base_pins(
    conn: &mut PgConnection,
    id: RunId,
    pins: &serde_json::Value,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET base_pins = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(pins)
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn base_pins(
    conn: &mut PgConnection,
    id: RunId,
) -> Result<Option<serde_json::Value>, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT base_pins FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// Handoff de la corrida (`ARCHITECTURE.md §8.4`).
pub async fn set_handoff(
    conn: &mut PgConnection,
    id: RunId,
    handoff: &serde_json::Value,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET handoff = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(handoff)
        .execute(conn)
        .await?;
    Ok(())
}

/// Perfil que pidió el plan de reintento de la última corrida terminada del issue, si lo
/// hubo (`handoff.retry.profile`, ADR-0030), excluyendo corridas cortadas `pr_settled`.
pub async fn retry_profile_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Option<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT handoff->'retry'->>'profile' FROM runs
         WHERE issue_id = $1 AND ended_at IS NOT NULL
           AND driver_outcome IS DISTINCT FROM 'pr_settled'
         ORDER BY started_at DESC, id DESC LIMIT 1",
    )
    .bind(issue_id.as_uuid())
    .fetch_optional(conn)
    .await?
    .flatten())
}

/// Registra dónde quedó el spool local de la corrida (`<host>:<directorio>`, ADR-0018).
pub async fn set_spool_ref(
    conn: &mut PgConnection,
    id: RunId,
    spool_ref: &str,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET spool_ref = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(spool_ref)
        .execute(conn)
        .await?;
    Ok(())
}

/// Registra el hash de L0 de la corrida (E10-S1, ADR-0025). Es de escritura única: un trigger
/// rechaza cambiarlo una vez registrado (repetir el mismo valor es inocuo).
pub async fn set_l0_hash(
    conn: &mut PgConnection,
    id: RunId,
    l0_hash: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET l0_hash = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(l0_hash)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Instantáneas de `context_prefixes` que se conservan por `(tenant, rol)`, las usadas más
/// recientemente (H26; espejo del trigger de la migración 20261020190100).
pub const CONTEXT_PREFIXES_PER_ROLE: i64 = 64;

/// Registra el prefijo de la corrida (E10-S4, ADR-0064): guarda la instantánea en
/// `context_prefixes` (una por `(tenant, hash)`; si ya está, solo marca `last_used_at`, que
/// decide la retención de [`CONTEXT_PREFIXES_PER_ROLE`] por rol) y fija
/// `runs.prefix_hash` (escritura única). `spans` son los rangos de las secciones.
pub async fn record_prefix(
    conn: &mut PgConnection,
    id: RunId,
    role: &str,
    l0_hash: &str,
    hash: &str,
    body: &str,
    spans: &[ak_domain::PrefixSpan],
) -> Result<(), StoreError> {
    let spans = serde_json::to_value(spans).expect("los rangos siempre serializan");
    let updated = sqlx::query(
        "WITH run AS (SELECT tenant_id FROM runs WHERE id = $1),
              snapshot AS (
                  INSERT INTO context_prefixes (tenant_id, hash, role, l0_hash, body, spans)
                  SELECT tenant_id, $2, $3, $4, $5, $6 FROM run
                  ON CONFLICT (tenant_id, hash) DO UPDATE SET last_used_at = now()
              )
         UPDATE runs SET prefix_hash = $2 WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(hash)
    .bind(role)
    .bind(l0_hash)
    .bind(body)
    .bind(spans)
    .execute(conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Registra la huella del plan de herramientas de la corrida (H28, ADR-0066; escritura única).
/// Las definiciones viajan antes del system prompt en el prefijo cacheado y no entran en el
/// texto de `context_prefixes`: el diagnóstico de cache la compara aparte (`tools_changed`).
pub async fn set_tools_fingerprint(
    conn: &mut PgConnection,
    id: RunId,
    fingerprint: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET tools_fingerprint = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(fingerprint)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Registra el nombre `dueño/repo` clonado por la plataforma en el directorio de la corrida
/// (T-09b, ADR-0074 §4; escritura única).
pub async fn set_workspace_repo(
    conn: &mut PgConnection,
    id: RunId,
    repo: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET workspace_repo = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(repo)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Lee el nombre `dueño/repo` registrado para la corrida, si trabajó sobre un clon de la
/// plataforma (T-09b, ADR-0074 §4).
pub async fn workspace_repo(
    conn: &mut PgConnection,
    id: RunId,
) -> Result<Option<String>, StoreError> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT workspace_repo FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.flatten())
}

/// Registra el commit que quedó en `refs/heads/ak/issue-<id>` del espejo al cerrar la corrida
/// (T-09b, ADR-0074 §4; escritura única).
pub async fn set_saved_commit(
    conn: &mut PgConnection,
    id: RunId,
    commit: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET saved_commit = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(commit)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Lee el commit guardado en el espejo al cierre de la corrida, si se registró (T-09b).
pub async fn saved_commit(
    conn: &mut PgConnection,
    id: RunId,
) -> Result<Option<String>, StoreError> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT saved_commit FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.flatten())
}

/// Registra el commit exacto publicado en `refs/heads/ak/issue-<id>` del origen tras el escaneo
/// limpio (T-16b, ADR-0074 §5.3; escritura única vía `record_published_commit` SECURITY DEFINER).
///
/// Exige el lease de verificación vivo de `(id, worker_id)` (`lease_until > now()`). Devuelve
/// `Ok(true)` si se registró (o ya tenía el mismo SHA, idempotente) y `Ok(false)` si el lease ya
/// no existe, venció o pertenece a otro worker.
pub async fn record_published_commit(
    conn: &mut PgConnection,
    id: RunId,
    worker_id: &str,
    commit: &str,
) -> Result<bool, StoreError> {
    let recorded: bool = sqlx::query_scalar("SELECT record_published_commit($1, $2, $3)")
        .bind(id.as_uuid())
        .bind(worker_id)
        .bind(commit)
        .fetch_one(conn)
        .await?;
    Ok(recorded)
}

/// Lee el commit publicado en el origen para la corrida, si se registró (T-16b).
pub async fn published_commit(
    conn: &mut PgConnection,
    id: RunId,
) -> Result<Option<String>, StoreError> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT published_commit FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.flatten())
}

/// Registra la deriva de L0 que detectó la compilación (escritura única).
pub async fn set_l0_drift(
    conn: &mut PgConnection,
    id: RunId,
    drift: &ak_domain::PrefixDivergence,
) -> Result<(), StoreError> {
    let drift = serde_json::to_value(drift).expect("la deriva siempre serializa");
    let updated = sqlx::query("UPDATE runs SET l0_drift = $2 WHERE id = $1")
        .bind(id.as_uuid())
        .bind(drift)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// Hash de L0 registrado para la corrida, si lo hay.
pub async fn l0_hash(conn: &mut PgConnection, id: RunId) -> Result<Option<String>, StoreError> {
    Ok(
        sqlx::query_scalar::<_, Option<String>>("SELECT l0_hash FROM runs WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

/// Corridas con spool en `spool_ref` que pueden necesitar recuperación, de la más vieja a la
/// más nueva: abiertas, de la última semana sin ningún asiento, cerradas por lease vencido en
/// la última hora (su CLI puede seguir viva) o del último día con un sandbox sin confirmar
/// muerto. Solo las de este host y directorio: las de otros no ocupan el lote.
pub async fn recovery_candidates(
    conn: &mut PgConnection,
    spool_ref: &str,
    limit: i64,
) -> Result<Vec<RecoveryCandidate>, StoreError> {
    let rows = sqlx::query(
        "SELECT r.id, r.tenant_id, r.job_id, r.issue_id, r.role, r.profile->>'name' AS profile,
            r.experiment, r.experiment_arm, r.ended_at IS NOT NULL AS ended,
            EXISTS (SELECT 1 FROM ledger_entries l WHERE l.run_id = r.id) AS has_ledger,
            j.state = 'leased' AS job_leased, j.worker_id, j.lease_until,
            COALESCE(j.lease_until < now(), false) AS lease_expired,
            r.sandbox, r.sandbox_pgid, r.sandbox_container,
            r.sandbox_released_at IS NOT NULL AS sandbox_released
         FROM runs r JOIN jobs j ON j.id = r.job_id
         WHERE r.spool_ref = $1
           AND (r.ended_at IS NULL
                OR (r.started_at > now() - interval '7 days'
                    AND r.driver_outcome IS DISTINCT FROM 'pr_settled'
                    AND NOT EXISTS (SELECT 1 FROM ledger_entries l WHERE l.run_id = r.id))
                OR (r.outcome = 'lease_expired' AND r.ended_at > now() - interval '1 hour')
                OR (r.sandbox IS NOT NULL AND r.sandbox_released_at IS NULL
                    AND r.started_at > now() - interval '1 day'))
         ORDER BY r.started_at, r.id
         LIMIT $2",
    )
    .bind(spool_ref)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(RecoveryCandidate {
                run_id: RunId::from_uuid(row.try_get("id")?),
                tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
                job_id: JobId::from_uuid(row.try_get("job_id")?),
                issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
                role: row.try_get("role")?,
                profile: row.try_get("profile")?,
                experiment: row.try_get("experiment")?,
                experiment_arm: row.try_get("experiment_arm")?,
                ended: row.try_get("ended")?,
                has_ledger: row.try_get("has_ledger")?,
                job_leased: row.try_get("job_leased")?,
                job_worker_id: row.try_get("worker_id")?,
                lease_until: row.try_get("lease_until")?,
                lease_expired: row.try_get("lease_expired")?,
                sandbox: decode_sandbox(row)?,
                sandbox_released: row.try_get("sandbox_released")?,
            })
        })
        .collect()
}

/// Transición no terminal (`start`, `await_tool`, `tool_returned`). Las terminales van por `end`.
pub async fn apply(
    conn: &mut PgConnection,
    id: RunId,
    event: RunEvent,
) -> Result<RunState, StoreError> {
    let next = lock_state(conn, id).await?.apply(event)?;
    if next.is_terminal() {
        return Err(StoreError::Invalid(
            "una transición terminal de la corrida va por runs::end",
        ));
    }
    sqlx::query("UPDATE runs SET state = $2::run_state WHERE id = $1")
        .bind(id.as_uuid())
        .bind(codec::run_state(next))
        .execute(conn)
        .await?;
    Ok(next)
}

/// Transición terminal: fija resultado, fin y `progressed` (el issue terminó en otro estado
/// que el del arranque). Si el issue queda en `verifying`, el progreso se decide al verificar
/// ([`settle_progress`]): una corrida cuya verificación devuelve el issue a `queued` no avanzó.
pub async fn end(
    conn: &mut PgConnection,
    id: RunId,
    event: RunEvent,
    end: RunEnd,
) -> Result<RunRecord, StoreError> {
    let next = lock_state(conn, id).await?.apply(event)?;
    if !next.is_terminal() {
        return Err(StoreError::Invalid(
            "runs::end exige una transición terminal",
        ));
    }
    let row = sqlx::query(&format!(
        "UPDATE runs SET state = $2::run_state, outcome = $3::run_outcome, ended_at = $4,
            progressed = CASE WHEN $5::issue_state = 'verifying' THEN NULL
                              ELSE issue_state_at_start <> $5::issue_state END
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(id.as_uuid())
    .bind(codec::run_state(next))
    .bind(end.outcome.as_db())
    .bind(end.ended_at)
    .bind(codec::issue_state(end.issue_state))
    .fetch_one(conn)
    .await?;
    decode(&row)
}

/// Fija el progreso de la última corrida terminada del issue que lo tiene pendiente (pasó por
/// `verifying`), con el estado en que quedó el issue al verificar. Devuelve esa corrida.
pub async fn settle_progress(
    conn: &mut PgConnection,
    issue_id: IssueId,
    issue_state: IssueState,
) -> Result<Option<RunRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "UPDATE runs SET progressed = issue_state_at_start <> $2::issue_state
         WHERE id = (SELECT id FROM runs
                     WHERE issue_id = $1 AND ended_at IS NOT NULL AND progressed IS NULL
                     ORDER BY started_at DESC, id DESC LIMIT 1)
         RETURNING {COLUMNS}"
    ))
    .bind(issue_id.as_uuid())
    .bind(codec::issue_state(issue_state))
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Progreso y resultado de una corrida terminada, para el breaker (E5-S3). Las cortadas por la
/// cuota (`driver_outcome = usage_limit`, ADR-0035), por parada de emergencia
/// (`driver_outcome = platform_halted`, ADR-0075 §5) o por cierre de PR previo al lanzamiento
/// (`driver_outcome = pr_settled`, ADR-0077 §4.2.4) no llegan acá: no son culpa del agente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunTrace {
    pub progressed: Option<bool>,
    pub outcome: RunOutcome,
}

impl RunTrace {
    /// La corrida terminó mal: falla del agente, de infraestructura o lease vencido.
    pub const fn failed(&self) -> bool {
        match self.outcome {
            RunOutcome::Failed | RunOutcome::InfraFailure | RunOutcome::LeaseExpired => true,
            RunOutcome::Completed
            | RunOutcome::AwaitingApproval
            | RunOutcome::AwaitingTool
            | RunOutcome::AbortedBudget
            | RunOutcome::Cancelled => false,
        }
    }
}

/// Las últimas `limit` corridas terminadas del issue que empezaron después de `since`, de la
/// más nueva a la más vieja.
pub async fn recent_for_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
    since: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<RunTrace>, StoreError> {
    let rows = sqlx::query(
        "SELECT progressed, outcome::text AS outcome FROM runs
         WHERE issue_id = $1 AND ended_at IS NOT NULL AND ($2::timestamptz IS NULL OR started_at > $2)
           AND driver_outcome IS DISTINCT FROM 'usage_limit'
           AND driver_outcome IS DISTINCT FROM 'platform_halted'
           AND driver_outcome IS DISTINCT FROM 'pr_settled'
         ORDER BY started_at DESC, id DESC
         LIMIT $3",
    )
    .bind(issue_id.as_uuid())
    .bind(since)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_trace).collect()
}

/// Las últimas `limit` corridas terminadas del rol (en el tenant) que empezaron después de
/// `since`, de la más nueva a la más vieja.
pub async fn recent_for_role(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    since: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<RunTrace>, StoreError> {
    let rows = sqlx::query(
        "SELECT progressed, outcome::text AS outcome FROM runs
         WHERE tenant_id = $1 AND role = $2 AND ended_at IS NOT NULL
           AND driver_outcome IS DISTINCT FROM 'usage_limit'
           AND driver_outcome IS DISTINCT FROM 'platform_halted'
           AND driver_outcome IS DISTINCT FROM 'pr_settled'
           AND ($3::timestamptz IS NULL OR started_at > $3)
         ORDER BY ended_at DESC, id DESC
         LIMIT $4",
    )
    .bind(tenant_id.as_uuid())
    .bind(role)
    .bind(since)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_trace).collect()
}

fn decode_trace(row: &sqlx::postgres::PgRow) -> Result<RunTrace, StoreError> {
    let outcome: String = row.try_get("outcome")?;
    Ok(RunTrace {
        progressed: row.try_get("progressed")?,
        outcome: RunOutcome::parse(&outcome)?,
    })
}

/// Pico de tokens de una corrida frente al p95 móvil de su rol (E5-S3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TokenSpike {
    pub run_weighted: i64,
    pub p95: f64,
    pub samples: i64,
}

/// Compara los tokens ponderados de `run_id` con el p95 de las últimas `window` corridas
/// terminadas del rol con asientos (sin contar esta, y solo las que empezaron después de
/// `since`). `None` si hay menos de `min_samples` o si no supera `factor × p95`.
pub async fn token_spike(
    conn: &mut PgConnection,
    run_id: RunId,
    since: Option<DateTime<Utc>>,
    window: i64,
    min_samples: i64,
    factor: i64,
) -> Result<Option<TokenSpike>, StoreError> {
    let row = sqlx::query(
        "WITH me AS (
             SELECT r.id, r.tenant_id, r.role,
                 (SELECT COALESCE(sum(l.weighted_tokens), 0)::bigint FROM ledger_entries l
                  WHERE l.run_id = r.id) AS w
             FROM runs r WHERE r.id = $1
         ), sample AS (
             SELECT (SELECT sum(l.weighted_tokens) FROM ledger_entries l WHERE l.run_id = r.id) AS w
             FROM runs r, me
             WHERE r.tenant_id = me.tenant_id AND r.role = me.role AND r.id <> me.id
               AND r.ended_at IS NOT NULL
               AND ($2::timestamptz IS NULL OR r.started_at > $2)
               AND EXISTS (SELECT 1 FROM ledger_entries l WHERE l.run_id = r.id)
             ORDER BY r.ended_at DESC, r.id DESC
             LIMIT $3
         )
         SELECT me.w AS run_weighted,
             (SELECT percentile_cont(0.95) WITHIN GROUP (ORDER BY sample.w) FROM sample) AS p95,
             (SELECT count(*) FROM sample) AS samples
         FROM me",
    )
    .bind(run_id.as_uuid())
    .bind(since)
    .bind(window)
    .fetch_optional(conn)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let spike = TokenSpike {
        run_weighted: row.try_get("run_weighted")?,
        p95: row.try_get::<Option<f64>, _>("p95")?.unwrap_or(0.0),
        samples: row.try_get("samples")?,
    };
    // Enteros chicos frente a un p95 en f64: la comparación es exacta para los rangos reales.
    #[allow(clippy::cast_precision_loss)]
    let over = spike.p95 > 0.0 && spike.run_weighted as f64 > factor as f64 * spike.p95;
    Ok((spike.samples >= min_samples && over).then_some(spike))
}

async fn lock_state(conn: &mut PgConnection, id: RunId) -> Result<RunState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT state::text FROM runs WHERE id = $1 FOR UPDATE")
        .bind(id.as_uuid())
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "run",
            id: id.as_uuid(),
        })?;
    codec::parse_run_state(&state)
}

pub(crate) const COLUMNS: &str =
    "id, tenant_id, job_id, issue_id, role, worker_id, state::text AS state,
    issue_state_at_start::text AS issue_state_at_start, progressed, started_at, ended_at,
    outcome::text AS outcome, last_activity_at, current_tool, workspace_repo, saved_commit,
    published_commit";

pub(crate) fn decode(row: &sqlx::postgres::PgRow) -> Result<RunRecord, StoreError> {
    let state: String = row.try_get("state")?;
    let at_start: String = row.try_get("issue_state_at_start")?;
    let outcome: Option<String> = row.try_get("outcome")?;
    Ok(RunRecord {
        id: RunId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        job_id: JobId::from_uuid(row.try_get("job_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        role: row.try_get("role")?,
        worker_id: row.try_get("worker_id")?,
        state: codec::parse_run_state(&state)?,
        issue_state_at_start: codec::parse_issue_state(&at_start)?,
        progressed: row.try_get("progressed")?,
        started_at: row.try_get("started_at")?,
        ended_at: row.try_get("ended_at")?,
        outcome: outcome.as_deref().map(RunOutcome::parse).transpose()?,
        last_activity_at: row.try_get("last_activity_at")?,
        current_tool: row.try_get("current_tool")?,
        workspace_repo: row.try_get("workspace_repo")?,
        saved_commit: row.try_get("saved_commit")?,
        published_commit: row.try_get("published_commit")?,
    })
}

/// Nombre de herramienta que se puede guardar (`runs.current_tool`, CHECK de la base): letras,
/// dígitos y `_.:-`, hasta 128. Lo demás no se guarda.
pub fn is_tool_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

/// Señal de vida de una corrida abierta (E7-S5): la hora la pone la base. `tool` solo cambia
/// si viene un nombre válido. Devuelve si la corrida seguía abierta.
pub async fn record_activity(
    conn: &mut PgConnection,
    id: RunId,
    tool: Option<&str>,
) -> Result<bool, StoreError> {
    let tool = tool.filter(|t| is_tool_name(t));
    let updated = sqlx::query(
        "UPDATE runs SET last_activity_at = now(), current_tool = COALESCE($2, current_tool)
         WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(id.as_uuid())
    .bind(tool)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(updated == 1)
}

/// Corrida abierta sin actividad desde antes del corte: se marca una sola vez.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StalledRun {
    pub id: RunId,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub role: String,
    pub last_activity_at: DateTime<Utc>,
    pub current_tool: Option<String>,
}

/// Marca `stalled_at` en las corridas abiertas cuya última actividad (o su arranque) es
/// anterior a `cutoff`. Cada corrida se marca una vez (`stalled_at IS NULL` + guarda).
pub async fn mark_stalled(
    conn: &mut PgConnection,
    cutoff: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<StalledRun>, StoreError> {
    let rows = sqlx::query(
        "UPDATE runs SET stalled_at = now()
         WHERE id IN (
             SELECT id FROM runs
             WHERE ended_at IS NULL AND stalled_at IS NULL
               AND COALESCE(last_activity_at, started_at) < $1
             ORDER BY COALESCE(last_activity_at, started_at)
             LIMIT $2
             FOR UPDATE SKIP LOCKED)
         RETURNING id, tenant_id, issue_id, role,
             COALESCE(last_activity_at, started_at) AS last_activity_at, current_tool",
    )
    .bind(cutoff)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(StalledRun {
                id: RunId::from_uuid(row.try_get("id")?),
                tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
                issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
                role: row.try_get("role")?,
                last_activity_at: row.try_get("last_activity_at")?,
                current_tool: row.try_get("current_tool")?,
            })
        })
        .collect()
}
