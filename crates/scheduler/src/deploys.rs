//! Registro de los deploys que observa un canary (E8-S2, ADR-0058). El veredicto lo decide el
//! verificador (`ak-verifiers`, que el scheduler no conoce); acá solo queda el hecho en el log de
//! eventos, que el modelo del mundo proyecta (E12-S5). El evento no se asocia al issue: el
//! veredicto ya lo devuelve a la cola, y un deploy no es trabajo nuevo para nadie.

use std::time::Duration;

use ak_domain::{IssueId, IssueState, RunId};
use ak_store::verifications::{
    self, CanaryLockAcquireResult, CanaryLockSpec, CanaryLockState, CanaryPinStatus,
    StaleCanaryRollback,
};
use ak_store::{issues, runs};
use uuid::Uuid;

use crate::{Heartbeat, LeaseRelease, Scheduler, SchedulerError, WorkerId, emit_internal};

/// Tope de intentos de recuperación de un canary huérfano antes de cerrarlo en `rollback_failed`
/// sin seguir emitiendo credenciales ni agotar `MAX_ISSUES_PER_VERIFICATION` (RH-26 B3).
pub const MAX_CANARY_RECOVERY_ATTEMPTS: i32 = 3;

/// Resultado de un deploy observado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployEvent {
    Healthy,
    RolledBack,
    RollbackFailed,
}

impl DeployEvent {
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Healthy => "deploy.healthy",
            Self::RolledBack => "deploy.rolled_back",
            Self::RollbackFailed => "deploy.rollback_failed",
        }
    }
}

/// Estado terminal al liberar un candado de deployment canary (RH-26).
pub type CanaryLockOutcome = CanaryLockState;

/// Resultado de intentar adquirir un candado por deployment (RH-26 B4/B5).
pub type CanaryLockAcquire = CanaryLockAcquireResult;

/// Resultado de comprobar `pin_base` sobre el estado persistido del deployment (RH-26 B4).
pub type CanaryPinCheck = CanaryPinStatus;

/// Parámetros para adquirir el candado por deployment al entrar a la ventana canary (RH-26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryLockParams {
    pub run_id: RunId,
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
}

/// Canary huérfano reclamado por un worker vivo para ejecutar el rollback idempotente (RH-26).
pub type ClaimedCanaryRollback = StaleCanaryRollback;

impl Scheduler {
    /// Comprueba antes de `pin_base` que el deployment no tenga un canary abierto ni haya quedado
    /// en `rollback_failed` con otro `pod-template-hash` (RH-26 B4).
    pub async fn check_canary_pin(
        &self,
        run_id: RunId,
        platform: &str,
        server: &str,
        namespace: &str,
        deployment: &str,
        observed_hash: &str,
    ) -> Result<CanaryPinCheck, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(verifications::check_canary_pin(
            &mut conn,
            run_id,
            platform,
            server,
            namespace,
            deployment,
            observed_hash,
        )
        .await?)
    }

    /// Toma el candado del deployment en Postgres (índice único parcial `canary_deployments_active_lock`).
    /// Orden global ADR-0014: bloquea `issues` (`FOR UPDATE`) antes de mutar `canary_deployments`
    /// y verificar `verification_leases` (RH-26 B5).
    pub async fn acquire_canary_lock(
        &self,
        params: &CanaryLockParams,
    ) -> Result<CanaryLockAcquire, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let Some(run) = runs::get(&mut tx, params.run_id).await? else {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost {
                run_id: params.run_id,
            });
        };
        // Orden global ADR-0014: `issues` primero (coherente con `claim_stale_canary_rollback` y
        // `record_verification`).
        issues::get_for_update(&mut tx, run.issue_id).await?;
        let pinned_revision =
            i64::try_from(params.pinned_revision).map_err(|_| SchedulerError::InvalidArgument {
                field: "pinned_revision",
                value: params.pinned_revision.to_string(),
            })?;
        let rollout_timeout_secs = i64::try_from(params.rollout_timeout_secs).map_err(|_| {
            SchedulerError::InvalidArgument {
                field: "rollout_timeout_secs",
                value: params.rollout_timeout_secs.to_string(),
            }
        })?;
        let timeout_secs =
            i64::try_from(params.timeout_secs).map_err(|_| SchedulerError::InvalidArgument {
                field: "timeout_secs",
                value: params.timeout_secs.to_string(),
            })?;
        let spec = CanaryLockSpec {
            run_id: params.run_id,
            issue_id: run.issue_id,
            verifier_name: &params.verifier_name,
            platform: &params.platform,
            server: &params.server,
            namespace: &params.namespace,
            deployment: &params.deployment,
            credential: &params.credential,
            ca_data: params.ca_data.as_deref(),
            pinned_revision,
            pinned_hash: &params.pinned_hash,
            rollout_timeout_secs,
            timeout_secs,
        };
        let acquired = verifications::acquire_canary_lock(&mut tx, &spec).await?;
        tx.commit().await?;
        Ok(acquired)
    }

    /// Libera el candado de un canary que terminó normalmente (`active` → estado terminal).
    pub async fn release_canary_lock(
        &self,
        run_id: RunId,
        verifier_name: &str,
        outcome: CanaryLockOutcome,
    ) -> Result<bool, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(
            verifications::close_active_canary_lock(&mut conn, run_id, verifier_name, outcome)
                .await?,
        )
    }

    /// Reclama un canary cuyo worker murió durante la ventana (lease vencido + gracia):
    /// - Si agotó [`MAX_CANARY_RECOVERY_ATTEMPTS`], lo cierra en `rollback_failed` sin emitir más
    ///   credenciales ni entrar en loop ciego (RH-26 B3).
    /// - En caso contrario pasa `canary_deployments` a `rollback_pending` ANTES de tocar
    ///   `verification_leases`/`event_seq` (ADR-0014, RH-26 B5) y devuelve los datos necesarios
    ///   para ejecutar el rollback idempotente al `pod-template-hash` fijado.
    pub async fn claim_stale_canary_rollback(
        &self,
        worker_id: &WorkerId,
    ) -> Result<Option<ClaimedCanaryRollback>, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let cutoff = now - self.delta(self.config.lease.grace)?;
        let Some(stale) = verifications::lock_stale_canary(&mut tx, cutoff, now).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        if stale.recovery_attempts >= MAX_CANARY_RECOVERY_ATTEMPTS {
            // Tope alcanzado: cierra fail-closed en `rollback_failed` siguiendo el orden global
            // `issues` → `canary_deployments` → `verification_leases` (FOR UPDATE) →
            // `credentials_issued` → `verifications` → mutaciones de cierre → `DELETE
            // verification_leases` (`event_seq`) al final.
            verifications::force_close_canary_rollback_failed(&mut tx, stale.id).await?;
            verifications::lock_lease(&mut tx, stale.run_id, None).await?;
            verifications::lock_verification_credentials(&mut tx, stale.run_id).await?;
            let verdict = serde_json::json!({
                "passed": false,
                "checks": [{
                    "name": stale.verifier_name,
                    "kind": "canary",
                    "passed": false,
                    "reason": "rollback_failed",
                    "evidence": {
                        "platform": stale.platform,
                        "namespace": stale.namespace,
                        "deployment": stale.deployment,
                        "pinned_revision": stale.pinned_revision,
                        "pinned_hash": stale.pinned_hash,
                        "outcome": "rollback_failed",
                        "rolled_back": false,
                        "recovery_attempts": stale.recovery_attempts,
                        "error": "tope de intentos de recuperación de canary agotado",
                    },
                }],
            });
            verifications::insert(&mut tx, stale.run_id, stale.issue_id, false, &verdict).await?;
            let state = self
                .failed_in_releasing(
                    tx,
                    stale.issue_id,
                    LeaseRelease::Take {
                        run_id: stale.run_id,
                        worker_id: None,
                        require_deleted: false,
                    },
                )
                .await?;
            self.metrics.verifications_lost_total.inc();
            tracing::error!(
                issue_id = %stale.issue_id,
                run_id = %stale.run_id,
                deployment = %stale.deployment,
                recovery_attempts = stale.recovery_attempts,
                issue_state = ?state,
                "canary huérfano cerrado en rollback_failed tras agotar intentos de recuperación"
            );
            return Ok(None);
        }
        let lease_until = now + self.delta(self.config.lease.ttl)?;
        // Orden global ADR-0014: `issues` (ya bloqueado) → `canary_deployments` →
        // `verification_leases` (FOR UPDATE) → `runs` (FOR KEY SHARE) → `credentials_issued` →
        // `DELETE verification_leases` (revoca credenciales del worker muerto y toma `event_seq` al
        // final) → `INSERT verification_leases` (sin candados nuevos sobre `runs` ni `issues`).
        verifications::mark_canary_rollback_pending(
            &mut tx,
            stale.id,
            worker_id.as_str(),
            lease_until,
        )
        .await?;
        verifications::lock_lease(&mut tx, stale.run_id, None).await?;
        verifications::lock_run_for_key_share(&mut tx, stale.run_id).await?;
        verifications::lock_verification_credentials(&mut tx, stale.run_id).await?;
        verifications::take_lease_for_recovery_claim(&mut tx, stale.run_id).await?;
        verifications::insert_lease(
            &mut tx,
            stale.run_id,
            stale.issue_id,
            worker_id.as_str(),
            lease_until,
        )
        .await?;
        tx.commit().await?;
        tracing::warn!(
            issue_id = %stale.issue_id,
            run_id = %stale.run_id,
            deployment = %stale.deployment,
            namespace = %stale.namespace,
            previous_worker = ?stale.previous_worker_id,
            recovery_worker = worker_id.as_str(),
            recovery_attempt = stale.recovery_attempts + 1,
            "canary sin worker reclamado para rollback de recuperación"
        );
        Ok(Some(stale))
    }

    /// Renueva `recovery_lease_until` y `verification_leases` del worker recuperador mientras
    /// corre `rollout undo` / `rollout status` (RH-26 B3).
    pub async fn heartbeat_canary_recovery(
        &self,
        run_id: RunId,
        verifier_name: &str,
        worker_id: &WorkerId,
    ) -> Result<Heartbeat, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let until = self.now(&mut tx).await? + self.delta(self.config.lease.ttl)?;
        let extended = verifications::extend_canary_recovery_lease(
            &mut tx,
            run_id,
            verifier_name,
            worker_id.as_str(),
            until,
        )
        .await?;
        tx.commit().await?;
        Ok(match extended {
            Some(lease_until) => Heartbeat::Extended { lease_until },
            None => Heartbeat::Lost,
        })
    }

    /// Aplica backoff antes del próximo intento de recuperación tras un error transitorio al
    /// cerrar el rollback (RH-26 B3).
    pub async fn defer_canary_recovery(
        &self,
        id: Uuid,
        worker_id: &WorkerId,
        backoff: Duration,
    ) -> Result<bool, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let next_attempt_at = self.now(&mut tx).await? + self.delta(backoff)?;
        let deferred =
            verifications::defer_canary_recovery(&mut tx, id, worker_id.as_str(), next_attempt_at)
                .await?;
        tx.commit().await?;
        Ok(deferred)
    }

    /// Cierra un canary en `rollback_pending` después de ejecutar el rollback de recuperación:
    /// sigue el orden global ADR-0014 (`issues` → `canary_deployments` → `verification_leases` →
    /// `verifications` → `event_seq` al final), cierra `canary_deployments` (`rolled_back` o
    /// `rollback_failed`), registra el veredicto en `verifications`, consume el lease del
    /// recuperador y aplica `verification_failed`.
    pub async fn complete_canary_rollback(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verifier_name: &str,
        worker_id: &WorkerId,
        rolled_back: bool,
        verdict: &serde_json::Value,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        issues::get_for_update(&mut tx, issue_id).await?;
        if !verifications::close_canary_recovery(
            &mut tx,
            run_id,
            verifier_name,
            worker_id.as_str(),
            rolled_back,
        )
        .await?
        {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        if !verifications::lock_lease(&mut tx, run_id, Some(worker_id.as_str())).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        verifications::lock_verification_credentials(&mut tx, run_id).await?;
        verifications::insert(&mut tx, run_id, issue_id, false, verdict).await?;
        let state = self
            .failed_in_releasing(
                tx,
                issue_id,
                LeaseRelease::Take {
                    run_id,
                    worker_id: Some(worker_id.as_str()),
                    require_deleted: true,
                },
            )
            .await?;
        self.metrics.verifications_lost_total.inc();
        Ok(state)
    }

    /// Emite el evento del deploy de `run_id`, uno por corrida y verificador (dedupe). `report`
    /// es el registro del verificador (plataforma, recurso, revisiones, causa): datos de la
    /// plataforma y del rol, ya redactados; el worker agrega la corrida y el issue.
    pub async fn record_deploy(
        &self,
        run_id: RunId,
        event: DeployEvent,
        verifier: &str,
        report: serde_json::Value,
    ) -> Result<(), SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let Some(run) = runs::get(&mut tx, run_id).await? else {
            tx.rollback().await?;
            return Ok(());
        };
        let correlation = issues::get(&mut tx, run.issue_id)
            .await?
            .map(|i| i.correlation_id);
        let now = self.now(&mut tx).await?;
        let mut payload = serde_json::json!({
            "issue_id": run.issue_id,
            "run_id": run_id,
            "role": run.role,
        });
        if let (Some(map), serde_json::Value::Object(extra)) = (payload.as_object_mut(), report) {
            for (k, v) in extra {
                map.entry(k).or_insert(v);
            }
        }
        emit_internal(
            &mut tx,
            run.tenant_id,
            event.kind(),
            Some(format!("{}:{run_id}:{verifier}", event.kind())),
            correlation,
            now,
            payload,
            format!("internal:runs/{run_id}"),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
