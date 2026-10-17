//! Saga de aprobación R3 (E6-S3, ADR-0047) del lado del scheduler: cerrar la corrida que pidió
//! una acción R3 y registrar el pedido en la misma transacción, y vencer lo que nadie decidió.
//! Decidir es humano y va por la API (`ak_store::approvals::decide_with_key`).

use std::time::Duration;

use ak_domain::{ApprovalId, IssueState, JobEvent, RunEvent};
use ak_store::approvals::{self, NewRequest};
use ak_store::jobs;
use ak_store::runs::RunOutcome;
use uuid::Uuid;

use crate::{Finished, Lease, Scheduler, SchedulerError, end_job};

/// Solicitudes vencidas por pasada como máximo.
const EXPIRE_BATCH: i32 = 100;

/// Plazo para decidir: 1 s a 7 días (la base lo vuelve a acotar).
pub const MAX_APPROVAL_TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);

/// El pedido de aprobación tal como lo revalidó el worker (hash recalculado en el host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub env: String,
    pub tool: String,
    pub input: serde_json::Value,
    pub subject: String,
    pub risk_reason: String,
    pub artifact_hash: String,
    pub confirm_text: Option<String>,
    pub summary: serde_json::Value,
    pub timeout: Duration,
}

impl Scheduler {
    /// La corrida salió pidiendo una acción R3: job completado, corrida `finished` con
    /// `awaiting_approval` (el handoff ya lo escribió el worker), issue en `waiting_approval` y
    /// el pedido registrado, todo en una transacción. Pedir no gasta tokens: nadie despierta
    /// hasta que decida un humano o venza el plazo.
    pub async fn finish_awaiting_approval(
        &self,
        lease: &Lease,
        request: &ApprovalRequest,
    ) -> Result<(Finished, ApprovalId), SchedulerError> {
        let timeout = request
            .timeout
            .clamp(Duration::from_secs(1), MAX_APPROVAL_TIMEOUT);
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
            JobEvent::CompleteAwaitingApproval,
            RunEvent::Finish,
            RunOutcome::AwaitingApproval,
            now,
        )
        .await?;
        debug_assert_eq!(finished.issue, IssueState::WaitingApproval);
        let id: Uuid = sqlx::query_scalar("SELECT gen_random_uuid()")
            .fetch_one(&mut *tx)
            .await?;
        let id = approvals::request(
            &mut tx,
            &NewRequest {
                id: ApprovalId::from_uuid(id),
                run_id: lease.run_id,
                env: &request.env,
                tool: &request.tool,
                input: &request.input,
                subject: &request.subject,
                risk_reason: &request.risk_reason,
                artifact_hash: &request.artifact_hash,
                confirm_text: request.confirm_text.as_deref(),
                summary: &request.summary,
                timeout_secs: u32::try_from(timeout.as_secs()).unwrap_or(u32::MAX),
            },
        )
        .await?;
        let finished = self.close_with_breaker(tx, &job, finished, now).await?;
        Ok((finished, id))
    }

    /// Vence las solicitudes cuyo plazo pasó (reloj de la base): `expired`, el issue a `blocked`
    /// con `approval_denied` y `approval.expired`. Actualiza `approvals_pending_age_seconds`.
    pub async fn expire_approvals(&self) -> Result<Vec<ApprovalId>, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let expired = approvals::expire(&mut tx, EXPIRE_BATCH).await?;
        let age = approvals::oldest_pending_age_secs(&mut tx).await?;
        tx.commit().await?;
        self.metrics.approvals_pending_age_seconds.set(age);
        Ok(expired)
    }
}
