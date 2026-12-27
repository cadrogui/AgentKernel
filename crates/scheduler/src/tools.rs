//! Herramientas largas en background (E3-S4, ADR-0057) del lado del scheduler: cerrar la corrida
//! que delegó una herramienta y registrarla en la misma transacción, arrancarla, cerrarla y vencer
//! lo que nadie informó. Correrla es del worker (`ak_worker::tools`).

use std::time::Duration;

use ak_domain::{IssueState, JobEvent, RunEvent};
use ak_store::jobs;
use ak_store::runs::RunOutcome;
use ak_store::tool_jobs::{self, NewToolJob, ToolOutcome};
use uuid::Uuid;

use crate::{Finished, Lease, Scheduler, SchedulerError, end_job};

/// Herramientas vencidas por pasada como máximo.
const EXPIRE_BATCH: i32 = 100;

/// El pedido tal como lo revalidó el worker (hash recalculado y misma tabla de herramientas).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolRequest {
    pub job_ref: String,
    pub name: String,
    pub command: String,
    pub artifact_hash: String,
    pub rtk_filter: Option<String>,
    pub spool_ref: String,
    pub timeout: Duration,
    /// Margen sobre el plazo antes de dar la herramienta por perdida si el worker no informa.
    pub grace: Duration,
}

/// Resultado de `finish_awaiting_tool`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolFinish {
    /// Corrida cerrada `awaiting_tool`, issue en `awaiting_tool` y la herramienta en cola.
    Requested { finished: Finished, tool_job: Uuid },
    /// El issue superó el tope de herramientas largas en la ventana de 24 h: la corrida se cerró
    /// como falla y el issue quedó `blocked` con `tool_limit`.
    ChainLimit { finished: Finished },
}

impl Scheduler {
    /// La corrida salió delegando una herramienta larga: job completado, corrida `finished` con
    /// `awaiting_tool` (el handoff ya lo escribió el worker), issue en `awaiting_tool` y la
    /// herramienta registrada, todo en una transacción. Nadie despierta hasta que termine.
    pub async fn finish_awaiting_tool(
        &self,
        lease: &Lease,
        request: &ToolRequest,
    ) -> Result<ToolFinish, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let Some(job) =
            jobs::lock_leased(&mut tx, lease.job_id, Some(lease.worker_id.as_str())).await?
        else {
            tx.rollback().await?;
            return Err(SchedulerError::LeaseLost {
                job_id: lease.job_id,
            });
        };
        let finished = end_job(
            &mut tx,
            &job,
            JobEvent::CompleteAwaitingTool,
            RunEvent::Finish,
            RunOutcome::AwaitingTool,
            now,
        )
        .await?;
        debug_assert_eq!(finished.issue, IssueState::AwaitingTool);
        let id: Uuid = sqlx::query_scalar("SELECT gen_random_uuid()")
            .fetch_one(&mut *tx)
            .await?;
        let requested = tool_jobs::request(
            &mut tx,
            &NewToolJob {
                id,
                run_id: lease.run_id,
                job_ref: &request.job_ref,
                name: &request.name,
                command: &request.command,
                artifact_hash: &request.artifact_hash,
                rtk_filter: request.rtk_filter.as_deref(),
                worker_id: lease.worker_id.as_str(),
                spool_ref: &request.spool_ref,
                timeout_secs: u32::try_from(request.timeout.as_secs()).unwrap_or(u32::MAX),
                grace_secs: u32::try_from(request.grace.as_secs()).unwrap_or(u32::MAX),
            },
        )
        .await;
        match requested {
            Ok(tool_job) => {
                let finished = self.close_with_breaker(tx, &job, finished, now).await?;
                Ok(ToolFinish::Requested { finished, tool_job })
            }
            Err(err) if tool_jobs::is_chain_limit(&err) => {
                tx.rollback().await?;
                tracing::warn!(run_id = %lease.run_id, issue_id = %lease.issue_id, "tope de herramientas largas en ventana de 24 h: issue bloqueado");
                let finished = self.finish(lease, crate::JobOutcome::ToolLimit).await?;
                Ok(ToolFinish::ChainLimit { finished })
            }
            Err(err) => {
                tx.rollback().await?;
                Err(err.into())
            }
        }
    }

    /// `queued → running` (solo el worker dueño). `false` si ya no estaba en cola.
    pub async fn start_tool_job(&self, id: Uuid, worker_id: &str) -> Result<bool, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(tool_jobs::start(&mut conn, id, worker_id).await?)
    }

    /// Cierre del worker dueño: resultado, issue a `queued` (`tool_completed`) y
    /// `tool.completed`. `false` si ya estaba cerrada.
    pub async fn complete_tool_job(
        &self,
        id: Uuid,
        worker_id: &str,
        outcome: &ToolOutcome,
    ) -> Result<bool, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(tool_jobs::complete(&mut conn, id, worker_id, outcome).await?)
    }

    /// Cierre del worker dueño cuando falló guardar la rama del issue tras la herramienta (T-09d,
    /// ADR-0074 §4). Valida `repo` y `code` antes de tocar la base y ejecuta
    /// `complete_tool_job_save_failed` en una sola transacción: la herramienta queda cerrada con
    /// su resultado real (`saved_commit = None`), el issue pasa de `awaiting_tool` a `blocked` con
    /// `repo_save_failed` sin reencolar y se emiten `tool.completed` y `repo.save_failed`. No
    /// cuenta para el breaker (la corrida ya cerró `finished`/`awaiting_tool` y el issue quedó
    /// bloqueado sin volver a despertar).
    pub async fn complete_tool_job_save_failed(
        &self,
        id: Uuid,
        worker_id: &str,
        outcome: &ToolOutcome,
        repo: &str,
        code: &str,
    ) -> Result<bool, SchedulerError> {
        if !ak_domain::is_safe_project_field(repo) {
            return Err(SchedulerError::InvalidArgument {
                field: "repo",
                value: repo.to_owned(),
            });
        }
        if !crate::is_valid_repo_save_code(code) {
            return Err(SchedulerError::InvalidArgument {
                field: "code",
                value: code.to_owned(),
            });
        }
        let mut conn = self.pool.acquire().await?;
        Ok(tool_jobs::complete_save_failed(&mut conn, id, worker_id, outcome, repo, code).await?)
    }

    /// Vence con la hora de la base lo vivo que pasó su `expires_at` sin informe.
    pub async fn expire_tool_jobs(&self) -> Result<Vec<Uuid>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(tool_jobs::expire(&mut conn, EXPIRE_BATCH).await?)
    }

    /// Al arrancar el worker: lo suyo que seguía vivo se da por perdido.
    pub async fn lose_worker_tool_jobs(
        &self,
        worker_id: &str,
        detail: &str,
    ) -> Result<Vec<Uuid>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(tool_jobs::lose_for_worker(&mut conn, worker_id, detail).await?)
    }
}
