//! Registro de los deploys que observa un canary (E8-S2, ADR-0058). El veredicto lo decide el
//! verificador (`ak-verifiers`, que el scheduler no conoce); acá solo queda el hecho en el log de
//! eventos, que el modelo del mundo proyecta (E12-S5). El evento no se asocia al issue: el
//! veredicto ya lo devuelve a la cola, y un deploy no es trabajo nuevo para nadie.

use ak_domain::{IssueId, IssueState, RunId};
use ak_store::verifications::{self, CanaryLockSpec, CanaryLockState, StaleCanaryRollback};
use ak_store::{issues, runs};

use crate::{Scheduler, SchedulerError, WorkerId, emit_internal};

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
    /// Toma el candado del deployment en Postgres (índice único parcial `canary_deployments_active_lock`).
    /// Devuelve `true` si se adquirió o `false` si otro canary activo/en recuperación ya lo tiene.
    pub async fn acquire_canary_lock(
        &self,
        params: &CanaryLockParams,
    ) -> Result<bool, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let Some(run) = runs::get(&mut tx, params.run_id).await? else {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost {
                run_id: params.run_id,
            });
        };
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

    /// Reclama un canary cuyo worker murió durante la ventana (lease vencido + gracia): revoca las
    /// credenciales del worker muerto al reemplazar `verification_leases`, pasa la fila a
    /// `rollback_pending` manteniendo el candado del deployment y devuelve los datos necesarios
    /// para ejecutar el rollback idempotente al `pod-template-hash` fijado.
    pub async fn claim_stale_canary_rollback(
        &self,
        worker_id: &WorkerId,
    ) -> Result<Option<ClaimedCanaryRollback>, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let cutoff = now - self.delta(self.config.lease.grace)?;
        let Some(stale) = verifications::lock_stale_canary(&mut tx, cutoff).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        let lease_until = now + self.delta(self.config.lease.ttl)?;
        // Reemplaza el lease de verificación: el DELETE dispara `verification_leases_revoke_credentials`
        // y revoca cualquier credencial vigente del worker muerto; el INSERT habilita al worker
        // recuperador para emitir su propia credencial de verificación.
        verifications::take_lease(&mut tx, stale.run_id).await?;
        verifications::insert_lease(
            &mut tx,
            stale.run_id,
            stale.issue_id,
            worker_id.as_str(),
            lease_until,
        )
        .await?;
        verifications::mark_canary_rollback_pending(
            &mut tx,
            stale.id,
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
            "canary sin worker reclamado para rollback de recuperación"
        );
        Ok(Some(stale))
    }

    /// Cierra un canary en `rollback_pending` después de ejecutar el rollback de recuperación:
    /// consume el lease, cierra `canary_deployments` (`rolled_back` o `rollback_failed`, liberando
    /// el candado), registra el veredicto en `verifications` y aplica `verification_failed`.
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
        if !verifications::take_lease(&mut tx, run_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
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
        verifications::insert(&mut tx, run_id, issue_id, false, verdict).await?;
        let state = self.failed_in(tx, issue_id).await?;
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
