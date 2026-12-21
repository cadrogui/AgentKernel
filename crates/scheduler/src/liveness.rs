//! Señales de vida del plano de control (E7-S5, ADR-0033 §2 y ADR-0034 §2 y §4): corridas
//! trabadas, ausencia de workers y salida `needs_human`. Todo es SQL y plantillas: nada de esto
//! despierta a un agente (invariante 2).

use std::time::Duration;

use ak_domain::{RunEvent, TenantId};
use ak_store::runs::{self, RunOutcome, StalledRun};
use ak_store::{issues, jobs, workers};

use crate::{Finished, Lease, Scheduler, SchedulerError, emit_internal, end_run};

/// Corridas marcadas por pasada como máximo.
const STALL_BATCH: i64 = 100;

/// Lo que hizo una pasada del latido de workers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerReport {
    /// Tenants con trabajo en cola y sin latidos: se emitió `worker.missing`.
    pub missing: Vec<TenantId>,
    /// Tenants cuyo episodio se cerró: se emitió `worker.back`.
    pub back: Vec<TenantId>,
}

impl Scheduler {
    /// Emite un `run.stalled` por cada corrida abierta sin actividad en el stream desde hace
    /// `stall` (ADR-0033 §2). Una vez por corrida: la marca `stalled_at` es de escritura única.
    pub async fn detect_stalled(&self, stall: Duration) -> Result<Vec<StalledRun>, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let cutoff = now - self.delta(stall)?;
        let stalled = runs::mark_stalled(&mut tx, cutoff, STALL_BATCH).await?;
        for run in &stalled {
            emit_internal(
                &mut tx,
                run.tenant_id,
                "run.stalled",
                Some(format!("run.stalled:{}", run.id)),
                None,
                now,
                serde_json::json!({
                    "issue_id": run.issue_id,
                    "run_id": run.id,
                    "role": run.role,
                    "last_activity_at": run.last_activity_at,
                    "current_tool": run.current_tool,
                    "stall_secs": stall.as_secs(),
                }),
                format!("internal:runs/{}", run.id),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(stalled)
    }

    /// Latido de workers (ADR-0034 §2): con trabajo en cola y ningún latido en `stale`, un
    /// `worker.missing` por episodio y tenant; al volver un latido, `worker.back`. El dedupe
    /// incluye el último evento del episodio, así que dos servers a la vez emiten uno solo.
    pub async fn check_workers(&self, stale: Duration) -> Result<WorkerReport, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let since = now - self.delta(stale)?;
        let alive = workers::any_alive_since(&mut tx, since).await?;
        let last_seen = workers::last_seen(&mut tx).await?;
        let mut report = WorkerReport::default();
        for episode in workers::episodes(&mut tx).await? {
            match (alive, episode.open_since_seq) {
                (false, None) if episode.queued > 0 => {
                    // Con el tenant parado no se emite `worker.missing` (ADR-0075 §2);
                    // `worker.back` sigue saliendo abajo para cerrar episodios previos.
                    if ak_store::platform_halts::is_halted(&mut tx, episode.tenant_id).await? {
                        continue;
                    }
                    emit_internal(
                        &mut tx,
                        episode.tenant_id,
                        "worker.missing",
                        Some(format!("worker.missing:after:{}", episode.last_episode_seq)),
                        None,
                        now,
                        serde_json::json!({
                            "queued": episode.queued,
                            "stale_secs": stale.as_secs(),
                            "last_seen_at": last_seen,
                        }),
                        "internal:workers".to_owned(),
                    )
                    .await?;
                    report.missing.push(episode.tenant_id);
                }
                (true, Some(seq)) => {
                    emit_internal(
                        &mut tx,
                        episode.tenant_id,
                        "worker.back",
                        Some(format!("worker.back:after:{seq}")),
                        None,
                        now,
                        serde_json::json!({
                            "queued": episode.queued,
                            "missing_seq": seq,
                            "last_seen_at": last_seen,
                        }),
                        "internal:workers".to_owned(),
                    )
                    .await?;
                    report.back.push(episode.tenant_id);
                }
                _ => {}
            }
        }
        tx.commit().await?;
        Ok(report)
    }

    /// La corrida terminó con `AK-NEEDS-HUMAN` y el rol lo permite (ADR-0034 §4): job
    /// `cancelled`, issue `blocked` con `needs_human` y la pregunta, `run.needs_human` en el log.
    /// No es una aprobación: no crea ni resuelve ningún `approval_request`. No cuenta como
    /// falla para el breaker (no es culpa del agente preguntar).
    pub async fn finish_needs_human(
        &self,
        lease: &Lease,
        question: &str,
    ) -> Result<Finished, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let Some(job) =
            jobs::lock_leased(&mut tx, lease.job_id, Some(lease.worker_id.as_str())).await?
        else {
            return Err(SchedulerError::LeaseLost {
                job_id: lease.job_id,
            });
        };
        let repeated = previous_run_needed_human(&mut tx, lease).await?;
        let transition = jobs::release_needs_human(&mut tx, job.id, question).await?;
        let finished = end_run(
            &mut tx,
            &job,
            transition,
            RunEvent::Finish,
            RunOutcome::Completed,
            now,
        )
        .await?;
        let issue = issues::get(&mut tx, job.issue_id).await?;
        emit_internal(
            &mut tx,
            job.tenant_id,
            "run.needs_human",
            Some(format!("run.needs_human:{}", lease.run_id)),
            issue.map(|i| i.correlation_id),
            now,
            serde_json::json!({
                "issue_id": job.issue_id,
                "run_id": lease.run_id,
                "role": job.role,
                "repeated": repeated,
            }),
            format!("internal:runs/{}", lease.run_id),
        )
        .await?;
        tx.commit().await?;
        self.metrics
            .needs_human_total
            .with_label_values(&[job.role.as_str()])
            .inc();
        self.record_end(&job.role, finished.progressed);
        Ok(finished)
    }
}

/// La corrida anterior del issue también terminó pidiendo criterio humano: dos preguntas
/// seguidas sin que el issue avance (el issue queda `blocked` igual y no se reabre solo).
async fn previous_run_needed_human(
    conn: &mut ak_store::PgConnection,
    lease: &Lease,
) -> Result<bool, SchedulerError> {
    let previous = runs::previous_driver_outcome(conn, lease.issue_id, lease.run_id).await?;
    Ok(previous.as_deref() == Some(NEEDS_HUMAN_OUTCOME))
}

/// `runs.driver_outcome` de una corrida que terminó con `AK-NEEDS-HUMAN` aceptado.
pub const NEEDS_HUMAN_OUTCOME: &str = "needs_human";
