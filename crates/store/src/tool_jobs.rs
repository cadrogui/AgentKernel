//! Herramientas largas en background (E3-S4, ADR-0057). La app solo lee `tool_jobs`; pedir,
//! arrancar, cerrar y vencer van por funciones SECURITY DEFINER (`request_tool_job`,
//! `start_tool_job`, `complete_tool_job`, `expire_tool_jobs`, `lose_worker_tool_jobs`). Cerrar
//! lleva el issue de `awaiting_tool` a `queued` (`tool_completed`) y emite `tool.completed`.

use ak_domain::{IssueId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;
use crate::objects::ObjectKey;
use crate::traces::PREFIX;

/// Tope de herramientas largas por issue dentro de [`WINDOW_SECS`] (lo impone `request_tool_job`,
/// RH-21). No se reinicia intercalando corridas sin herramienta.
pub const MAX_CHAIN_DEPTH: i32 = 10;
/// Ventana deslizante (24 horas) sobre la que cuenta [`MAX_CHAIN_DEPTH`] (`tool_chain_depth`).
pub const WINDOW_SECS: i64 = 24 * 60 * 60;
/// Tope del plazo de una herramienta (CHECK de `tool_jobs.timeout_secs`).
pub const MAX_TIMEOUT_SECS: u32 = 7200;
/// Tope de la gracia sobre el plazo antes de darla por perdida.
pub const MAX_GRACE_SECS: u32 = 3600;
/// Tope del resumen que llega al próximo wake (CHECK de `tool_jobs`).
pub const MAX_SUMMARY_LINES: usize = 50;
pub const MAX_SUMMARY_BYTES: usize = 8192;
/// Tope del comando guardado.
pub const MAX_COMMAND_CHARS: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolJobState {
    Queued,
    Running,
    Completed,
    TimedOut,
    Lost,
    Failed,
}

impl ToolJobState {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::TimedOut => "timed_out",
            Self::Lost => "lost",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "timed_out" => Self::TimedOut,
            "lost" => Self::Lost,
            "failed" => Self::Failed,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "tool_job_state",
                    value: value.to_owned(),
                });
            }
        })
    }

    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Queued | Self::Running => false,
            Self::Completed | Self::TimedOut | Self::Lost | Self::Failed => true,
        }
    }
}

/// Pedido revalidado en el host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewToolJob<'a> {
    pub id: Uuid,
    pub run_id: RunId,
    pub job_ref: &'a str,
    pub name: &'a str,
    pub command: &'a str,
    pub artifact_hash: &'a str,
    pub rtk_filter: Option<&'a str>,
    pub worker_id: &'a str,
    pub spool_ref: &'a str,
    pub timeout_secs: u32,
    pub grace_secs: u32,
}

/// Resultado que informa el worker al cerrar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutcome {
    pub state: ToolJobState,
    pub exit_code: Option<i32>,
    pub summary: Option<String>,
    pub summary_lines: Option<i32>,
    pub log_ref: Option<String>,
    pub log_bytes: Option<i64>,
    pub log_truncated: Option<bool>,
    pub recall_hash: Option<String>,
    pub detail: Option<String>,
    /// Commit que quedó en `refs/heads/ak/issue-<id>` del espejo tras guardar la rama al terminar
    /// la herramienta (T-09d, ADR-0074 §4). `None` si la corrida no tenía `workspace_repo` o si el
    /// guardado falló.
    pub saved_commit: Option<String>,
}

impl ToolOutcome {
    /// Cierre sin resultado del comando (no se pudo lanzar, se perdió).
    pub fn without_result(state: ToolJobState, detail: impl Into<String>) -> Self {
        Self {
            state,
            exit_code: None,
            summary: None,
            summary_lines: None,
            log_ref: None,
            log_bytes: None,
            log_truncated: None,
            recall_hash: None,
            detail: Some(detail.into()),
            saved_commit: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolJobRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub role: String,
    pub job_ref: String,
    pub name: String,
    pub command: String,
    pub artifact_hash: String,
    pub rtk_filter: Option<String>,
    pub worker_id: String,
    pub spool_ref: String,
    pub timeout_secs: i32,
    pub state: ToolJobState,
    pub requested_at: DateTime<Utc>,
    pub started_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub container: Option<String>,
    pub exit_code: Option<i32>,
    pub summary: Option<String>,
    pub summary_lines: Option<i32>,
    pub log_ref: Option<String>,
    pub log_bytes: Option<i64>,
    pub log_truncated: Option<bool>,
    pub recall_hash: Option<String>,
    pub detail: Option<String>,
    pub saved_commit: Option<String>,
}

const COLUMNS: &str = "id, tenant_id, issue_id, run_id, role, job_ref, name, command, \
    artifact_hash, rtk_filter, worker_id, spool_ref, timeout_secs, state::text AS state, \
    requested_at, started_at, expires_at, ended_at, container, exit_code, summary, \
    summary_lines, log_ref, log_bytes, log_truncated, recall_hash, detail, saved_commit";

fn record(row: &sqlx::postgres::PgRow) -> Result<ToolJobRecord, StoreError> {
    Ok(ToolJobRecord {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
        run_id: RunId::from_uuid(row.try_get("run_id")?),
        role: row.try_get("role")?,
        job_ref: row.try_get("job_ref")?,
        name: row.try_get("name")?,
        command: row.try_get("command")?,
        artifact_hash: row.try_get("artifact_hash")?,
        rtk_filter: row.try_get("rtk_filter")?,
        worker_id: row.try_get("worker_id")?,
        spool_ref: row.try_get("spool_ref")?,
        timeout_secs: row.try_get("timeout_secs")?,
        state: ToolJobState::parse(row.try_get::<&str, _>("state")?)?,
        requested_at: row.try_get("requested_at")?,
        started_at: row.try_get("started_at")?,
        expires_at: row.try_get("expires_at")?,
        ended_at: row.try_get("ended_at")?,
        container: row.try_get("container")?,
        exit_code: row.try_get("exit_code")?,
        summary: row.try_get("summary")?,
        summary_lines: row.try_get("summary_lines")?,
        log_ref: row.try_get("log_ref")?,
        log_bytes: row.try_get("log_bytes")?,
        log_truncated: row.try_get("log_truncated")?,
        recall_hash: row.try_get("recall_hash")?,
        detail: row.try_get("detail")?,
        saved_commit: row.try_get("saved_commit")?,
    })
}

/// Clave del log completo: `traces/<tenant>/tools/<id>.log` (misma retención que las trazas).
pub fn log_key(tenant: TenantId, id: Uuid) -> ObjectKey {
    let key = format!("{PREFIX}{}/tools/{id}.log", tenant.as_uuid());
    ObjectKey::parse(&key).unwrap_or_else(|e| unreachable!("uuid forma una clave: {e}"))
}

/// Registra el pedido. La corrida ya terminó `awaiting_tool` con handoff y el issue espera en
/// `awaiting_tool`. Si el issue superó [`MAX_CHAIN_DEPTH`] herramientas largas en las últimas 24 h
/// ([`WINDOW_SECS`]), la base responde 54000 ([`is_chain_limit`]).
pub async fn request(conn: &mut PgConnection, r: &NewToolJob<'_>) -> Result<Uuid, StoreError> {
    let id: Uuid =
        sqlx::query_scalar("SELECT request_tool_job($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)")
            .bind(r.id)
            .bind(r.run_id.as_uuid())
            .bind(r.job_ref)
            .bind(r.name)
            .bind(r.command)
            .bind(r.artifact_hash)
            .bind(r.rtk_filter)
            .bind(r.worker_id)
            .bind(r.spool_ref)
            .bind(i32::try_from(r.timeout_secs.min(MAX_TIMEOUT_SECS)).unwrap_or(i32::MAX))
            .bind(i32::try_from(r.grace_secs.min(MAX_GRACE_SECS)).unwrap_or(i32::MAX))
            .fetch_one(conn)
            .await?;
    Ok(id)
}

/// ¿El error es el tope de profundidad de `request_tool_job`?
pub fn is_chain_limit(err: &StoreError) -> bool {
    match err {
        StoreError::Db(sqlx::Error::Database(db)) => db.code().as_deref() == Some("54000"),
        _ => false,
    }
}

/// `queued → running` (solo el worker dueño). `false` si ya no estaba en cola.
pub async fn start(conn: &mut PgConnection, id: Uuid, worker_id: &str) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT start_tool_job($1, $2)")
        .bind(id)
        .bind(worker_id)
        .fetch_one(conn)
        .await?)
}

/// Cierre del worker dueño: reencola el issue y emite `tool.completed`. Idempotente: `false`
/// si ya estaba cerrada (venció o se dio por perdida antes).
pub async fn complete(
    conn: &mut PgConnection,
    id: Uuid,
    worker_id: &str,
    outcome: &ToolOutcome,
) -> Result<bool, StoreError> {
    if !outcome.state.is_terminal() {
        return Err(StoreError::Invalid(
            "tool_jobs::complete exige un estado final",
        ));
    }
    Ok(sqlx::query_scalar(
        "SELECT complete_tool_job($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(worker_id)
    .bind(outcome.state.as_db())
    .bind(outcome.exit_code)
    .bind(outcome.summary.as_deref())
    .bind(outcome.summary_lines)
    .bind(outcome.log_ref.as_deref())
    .bind(outcome.log_bytes)
    .bind(outcome.log_truncated)
    .bind(outcome.recall_hash.as_deref())
    .bind(outcome.detail.as_deref())
    .bind(outcome.saved_commit.as_deref())
    .fetch_one(conn)
    .await?)
}

/// Cierre del worker dueño cuando falló guardar la rama del issue tras la herramienta (T-09d,
/// ADR-0074 §4): cierra la herramienta con su resultado real (`saved_commit = NULL`), bloquea
/// el issue (`awaiting_tool -> blocked` con `repo_save_failed`, sin reencolar) y emite
/// `tool.completed` y `repo.save_failed` en una sola transacción. Idempotente: `false` si ya
/// estaba cerrada.
pub async fn complete_save_failed(
    conn: &mut PgConnection,
    id: Uuid,
    worker_id: &str,
    outcome: &ToolOutcome,
    repo: &str,
    reason: &str,
) -> Result<bool, StoreError> {
    if !outcome.state.is_terminal() {
        return Err(StoreError::Invalid(
            "tool_jobs::complete_save_failed exige un estado final",
        ));
    }
    Ok(sqlx::query_scalar(
        "SELECT complete_tool_job_save_failed($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(id)
    .bind(worker_id)
    .bind(outcome.state.as_db())
    .bind(outcome.exit_code)
    .bind(outcome.summary.as_deref())
    .bind(outcome.summary_lines)
    .bind(outcome.log_ref.as_deref())
    .bind(outcome.log_bytes)
    .bind(outcome.log_truncated)
    .bind(outcome.recall_hash.as_deref())
    .bind(outcome.detail.as_deref())
    .bind(repo)
    .bind(reason)
    .fetch_one(conn)
    .await?)
}

/// Vence lo vivo cuyo `expires_at` pasó (reloj de la base): `lost` y el issue despierta.
pub async fn expire(conn: &mut PgConnection, limit: i32) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar("SELECT expire_tool_jobs($1)")
        .bind(limit)
        .fetch_all(conn)
        .await?)
}

/// Al arrancar: lo vivo del worker se da por perdido (el proceso que lo seguía murió).
pub async fn lose_for_worker(
    conn: &mut PgConnection,
    worker_id: &str,
    detail: &str,
) -> Result<Vec<Uuid>, StoreError> {
    Ok(sqlx::query_scalar("SELECT lose_worker_tool_jobs($1, $2)")
        .bind(worker_id)
        .bind(detail)
        .fetch_all(conn)
        .await?)
}

pub async fn get(conn: &mut PgConnection, id: Uuid) -> Result<Option<ToolJobRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM tool_jobs WHERE id = $1"))
        .bind(id)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(record).transpose()
}

/// La herramienta que pidió la corrida `run_id`, si pidió alguna.
pub async fn for_run(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Option<ToolJobRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM tool_jobs WHERE run_id = $1"
    ))
    .bind(run_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(record).transpose()
}

/// Lo vivo del worker (en cola y corriendo), de la más vieja a la más nueva.
pub async fn live_for_worker(
    conn: &mut PgConnection,
    worker_id: &str,
) -> Result<Vec<ToolJobRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM tool_jobs
         WHERE worker_id = $1 AND state IN ('queued', 'running')
         ORDER BY requested_at, id"
    ))
    .bind(worker_id)
    .fetch_all(conn)
    .await?;
    rows.iter().map(record).collect()
}

/// ¿Sigue viva la herramienta del contenedor `ak-tool-<id>`? (reconciliador del worker).
pub async fn is_live(conn: &mut PgConnection, id: Uuid) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tool_jobs
                        WHERE id = $1 AND state IN ('queued', 'running') AND expires_at > now())",
    )
    .bind(id)
    .fetch_one(conn)
    .await?)
}

/// Referencia del log completo de una herramienta del tenant: `None` si no existe (o es de otro
/// tenant); `Some(None)` si todavía no tiene log.
pub async fn log_ref_for(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: Uuid,
) -> Result<Option<Option<String>>, StoreError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT log_ref FROM tool_jobs WHERE id = $1 AND tenant_id = $2")
            .bind(id)
            .bind(tenant.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(r,)| r))
}
