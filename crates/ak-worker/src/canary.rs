//! Puertos del canary (E8-S2, ADR-0058) del lado del worker: Prometheus (el cliente de los
//! objetivos, ADR-0026), el broker de credenciales y el registro de cada deploy en el log.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ak_domain::RunId;
use ak_drivers::{CancelFlag, Launcher, Mount, SandboxEnv};
use ak_scheduler::deploys::{
    CanaryLockAcquire as StoreLockAcquire, CanaryLockOutcome, CanaryLockParams, CanaryPinCheck,
    DeployEvent,
};
use ak_scheduler::objectives::Prometheus;
use ak_scheduler::{Heartbeat, Scheduler, SchedulerError, WorkerId};
use ak_verifiers::{
    BoxFuture, CanaryBasePin, CanaryCheck, CanaryLock, CanaryLockAcquire, CanaryLockClose,
    CanaryLockRequest, CanaryPlatform, CheckResult, CredentialPhase, DeployOutcome, DeployRecorder,
    DeployReport, FailReason, SandboxExec, SloSource, SuiteDeps, Verdict, VerifierCredentials,
    VerifierSecret,
};

use crate::config::SandboxMode;

/// Vida pedida para la credencial que fija la revisión antes de la corrida: se usa una vez, en
/// segundos, y se revoca enseguida.
const PIN_RUN_MAX: Duration = Duration::from_secs(600);

/// SLO por el cliente de Prometheus de los objetivos: sin redirecciones, cuerpo ≤ 1 MiB,
/// timeout 10 s y exactamente una serie.
pub(crate) struct PrometheusSlo(pub Prometheus);

impl SloSource for PrometheusSlo {
    fn query<'a>(&'a self, promql: &'a str) -> BoxFuture<'a, Result<f64, String>> {
        Box::pin(async move { self.0.query(promql).await.map_err(|e| e.to_string()) })
    }
}

/// Credenciales de los verificadores por el broker. Para fijar la revisión, la corrida está
/// activa: [`ak_broker::Broker::issue`]. Para verificar, ya terminó:
/// [`ak_broker::Broker::issue_for_verification`] (atada al lease de verificación).
pub(crate) struct BrokerCredentials(pub Arc<ak_broker::Broker>);

impl VerifierCredentials for BrokerCredentials {
    fn issue<'a>(
        &'a self,
        run_id: RunId,
        name: &'a str,
        phase: CredentialPhase,
    ) -> BoxFuture<'a, Result<VerifierSecret, String>> {
        Box::pin(async move {
            let issued = match phase {
                CredentialPhase::Pin => {
                    self.0
                        .issue(&ak_broker::IssueRequest {
                            run_id,
                            name,
                            run_max: PIN_RUN_MAX,
                            approval: None,
                        })
                        .await
                }
                CredentialPhase::Verify => self.0.issue_for_verification(run_id, name).await,
            }
            .map_err(|e| e.to_string())?;
            // La redacción no lo taparía: no se entrega (ADR-0048, L-470).
            if !ak_drivers::redactable(issued.secret().expose()) {
                if let Err(err) = self.0.revoke_verifier(&issued).await {
                    tracing::error!(run_id = %run_id, error = %err, "no se pudo revocar la credencial del verificador");
                }
                return Err(format!(
                    "credencial {name}: el secreto no se puede redactar"
                ));
            }
            tracing::info!(
                run_id = %run_id,
                credential = %issued.name(),
                phase = ?phase,
                expires_at = %issued.expires_at(),
                "credencial de verificador emitida"
            );
            let value = issued.secret().expose().clone();
            Ok(VerifierSecret::new(value, Box::new(issued)))
        })
    }

    fn release<'a>(&'a self, secret: VerifierSecret) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(issued) = secret
                .handle()
                .downcast_ref::<ak_broker::IssuedCredential>()
            else {
                return;
            };
            if let Err(err) = self.0.revoke_verifier(issued).await {
                // La base la revoca igual al cerrarse la verificación (o al vencer).
                tracing::error!(credential = %issued.id(), error = %err, "no se pudo revocar la credencial del verificador");
            }
        })
    }
}

/// Cada deploy observado va al log como `deploy.*` (el modelo del mundo lo proyecta, E12-S5).
pub(crate) struct EventRecorder(pub Scheduler);

impl DeployRecorder for EventRecorder {
    fn record<'a>(&'a self, run_id: RunId, report: &'a DeployReport) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let event = match report.outcome {
                DeployOutcome::Healthy => DeployEvent::Healthy,
                DeployOutcome::RolledBack => DeployEvent::RolledBack,
                DeployOutcome::RollbackFailed => DeployEvent::RollbackFailed,
            };
            let payload = serde_json::to_value(report).unwrap_or(serde_json::Value::Null);
            match self
                .0
                .record_deploy(run_id, event, &report.verifier, payload)
                .await
            {
                Ok(()) => tracing::info!(
                    run_id = %run_id,
                    kind = event.kind(),
                    deployment = %report.deployment,
                    "deploy registrado"
                ),
                Err(err) => tracing::error!(
                    run_id = %run_id,
                    kind = event.kind(),
                    error = %err,
                    "no se pudo registrar el deploy"
                ),
            }
        })
    }
}

/// Candado por deployment en Postgres (RH-26): dos canarios del mismo deployment no corren a la
/// vez entre workers, y la base fijada queda persistida para recuperación si el worker muere.
pub(crate) struct StoreCanaryLocks(pub Scheduler);

impl CanaryLock for StoreCanaryLocks {
    fn acquire<'a>(
        &'a self,
        req: &'a CanaryLockRequest,
    ) -> BoxFuture<'a, Result<CanaryLockAcquire, String>> {
        Box::pin(async move {
            let params = CanaryLockParams {
                run_id: req.run_id,
                verifier_name: req.verifier.clone(),
                platform: req.platform.to_owned(),
                server: req.server.clone(),
                namespace: req.namespace.clone(),
                deployment: req.deployment.clone(),
                credential: req.credential.clone(),
                ca_data: req.ca_data.clone(),
                pinned_revision: req.pinned_revision,
                pinned_hash: req.pinned_hash.clone(),
                rollout_timeout_secs: req.rollout_timeout_secs,
                timeout_secs: req.timeout_secs,
            };
            match self.0.acquire_canary_lock(&params).await {
                Ok(StoreLockAcquire::Acquired) => Ok(CanaryLockAcquire::Acquired),
                Ok(StoreLockAcquire::Busy) => Ok(CanaryLockAcquire::Busy),
                Ok(StoreLockAcquire::RollbackFailed { pinned_hash }) => {
                    Ok(CanaryLockAcquire::RollbackFailed { pinned_hash })
                }
                Err(err) => Err(err.to_string()),
            }
        })
    }

    fn release<'a>(
        &'a self,
        run_id: RunId,
        verifier: &'a str,
        outcome: CanaryLockClose,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mapped = match outcome {
                CanaryLockClose::Healthy => CanaryLockOutcome::Healthy,
                CanaryLockClose::RolledBack => CanaryLockOutcome::RolledBack,
                CanaryLockClose::RollbackFailed => CanaryLockOutcome::RollbackFailed,
                CanaryLockClose::Released => CanaryLockOutcome::Released,
            };
            self.0
                .release_canary_lock(run_id, verifier, mapped)
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn check_pin<'a>(
        &'a self,
        run_id: RunId,
        platform: &'a str,
        server: &'a str,
        namespace: &'a str,
        deployment: &'a str,
        observed_hash: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            match self
                .0
                .check_canary_pin(
                    run_id,
                    platform,
                    server,
                    namespace,
                    deployment,
                    observed_hash,
                )
                .await
            {
                Ok(CanaryPinCheck::Allowed) => Ok(()),
                Ok(CanaryPinCheck::ActiveCanary) => Err(format!(
                    "deployment/{deployment} tiene un canary activo o en recuperación; no se puede fijar base"
                )),
                Ok(CanaryPinCheck::RollbackFailed { pinned_hash }) => Err(format!(
                    "el último canary de deployment/{deployment} terminó en rollback_failed (pinned_hash esperado {pinned_hash}); el clúster tiene {observed_hash}"
                )),
                Err(err) => Err(err.to_string()),
            }
        })
    }
}

struct RecoveryHeartbeatGuard(tokio::task::JoinHandle<()>);

impl Drop for RecoveryHeartbeatGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn recovery_heartbeat_loop(
    scheduler: Scheduler,
    run_id: RunId,
    verifier_name: String,
    worker_id: WorkerId,
    interval: Duration,
    lost: CancelFlag,
) {
    loop {
        tokio::time::sleep(interval).await;
        match scheduler
            .heartbeat_canary_recovery(run_id, &verifier_name, &worker_id)
            .await
        {
            Ok(Heartbeat::Extended { .. }) => {}
            Ok(Heartbeat::Lost) => {
                tracing::warn!(
                    run_id = %run_id,
                    verifier = %verifier_name,
                    "latido de recuperación canary: lease perdido, se corta el rollback local"
                );
                lost.cancel();
                return;
            }
            Err(err) => {
                tracing::error!(
                    run_id = %run_id,
                    verifier = %verifier_name,
                    error = %err,
                    "latido de recuperación canary con error; se reintenta"
                );
            }
        }
    }
}

/// Recuperación de canarios huérfanos (RH-26): cuando un worker muere en medio de la ventana
/// canary, el barrido reclama la fila vencida, sostiene su lease con heartbeat periódico mientras
/// ejecuta el rollback idempotente verificando el `pod-template-hash` fijado, registra el evento
/// `deploy.*` y cierra la verificación liberando el candado del deployment.
pub(crate) async fn recover_stale_canaries(
    scheduler: &Scheduler,
    worker_id: &WorkerId,
    launcher: &Arc<dyn Launcher>,
    sandbox_mode: &SandboxMode,
    workspaces_dir: &Path,
    agent_env: &SandboxEnv,
    suite_deps: &SuiteDeps,
) -> Result<usize, SchedulerError> {
    let mut recovered = 0usize;
    let max_per_tick = scheduler.config().batch_size.max(1);
    for _ in 0..max_per_tick {
        let Some(claimed) = scheduler.claim_stale_canary_rollback(worker_id).await? else {
            break;
        };
        let workdir = workspaces_dir.join(format!("canary-recover-{}", claimed.run_id));
        let _ = std::fs::create_dir_all(&workdir);
        let (cwd, mounts, env) = match sandbox_mode {
            SandboxMode::Host => {
                let mut env = SandboxEnv::new();
                if let Some(path) = agent_env.get("PATH") {
                    env.set("PATH", path);
                } else if let Ok(path) = std::env::var("PATH") {
                    env.set("PATH", path);
                }
                (workdir.clone(), Vec::new(), env)
            }
            SandboxMode::Docker(_) => (
                PathBuf::from("/workspace"),
                vec![Mount {
                    host: workdir.clone(),
                    target: "/workspace".into(),
                    read_only: false,
                }],
                SandboxEnv::new(),
            ),
        };
        let recovery_lost = CancelFlag::new();
        let heartbeat = RecoveryHeartbeatGuard(tokio::spawn(recovery_heartbeat_loop(
            scheduler.clone(),
            claimed.run_id,
            claimed.verifier_name.clone(),
            worker_id.clone(),
            scheduler.config().lease.heartbeat_interval(),
            recovery_lost.clone(),
        )));
        let sandbox = SandboxExec::new(
            Arc::clone(launcher),
            claimed.run_id,
            cwd,
            mounts,
            env,
            agent_env.clone(),
        )
        .with_cancel(recovery_lost.clone());
        let check = CanaryCheck {
            name: claimed.verifier_name.clone(),
            platform: CanaryPlatform::Kubernetes,
            namespace: claimed.namespace.clone(),
            deployment: claimed.deployment.clone(),
            server: claimed.server.clone(),
            ca_data: claimed.ca_data.clone(),
            credential: claimed.credential.clone(),
            rollout_timeout: Duration::from_secs(claimed.rollout_timeout_secs),
            window: Duration::from_secs(0),
            interval: Duration::from_secs(1),
            slo: Vec::new(),
            timeout: Duration::from_secs(claimed.timeout_secs),
            slo_source: None,
            credentials: suite_deps.credentials.clone(),
            recorder: suite_deps.deploys.clone(),
            locks: None,
        };
        let pinned = CanaryBasePin {
            revision: claimed.pinned_revision,
            pod_template_hash: claimed.pinned_hash.clone(),
        };
        let (ok, detail) = check
            .recover_rollback_with_credentials(&sandbox, &pinned)
            .await;
        drop(heartbeat);
        let _ = std::fs::remove_dir_all(&workdir);
        if recovery_lost.is_cancelled() {
            tracing::warn!(
                issue_id = %claimed.issue_id,
                run_id = %claimed.run_id,
                deployment = %claimed.deployment,
                "recuperación canary abortada al perder el lease de recuperación"
            );
            continue;
        }
        let reason = if ok {
            FailReason::VerificationLost
        } else {
            FailReason::RollbackFailed
        };
        let check_result = CheckResult::fail(
            &claimed.verifier_name,
            "canary",
            reason,
            serde_json::json!({
                "platform": claimed.platform,
                "namespace": claimed.namespace,
                "deployment": claimed.deployment,
                "pinned_revision": claimed.pinned_revision,
                "pinned_hash": claimed.pinned_hash,
                "outcome": if ok { "rolled_back" } else { "rollback_failed" },
                "rolled_back": ok,
                "recovered_from_worker": claimed.previous_worker_id,
                "recovery_worker": worker_id.as_str(),
                "rollback": detail,
            }),
        );
        let verdict = Verdict {
            passed: false,
            checks: Vec::new(),
        }
        .with_check(check_result)
        .to_json();
        const COMPLETE_RETRIES: usize = 3;
        let mut completed = false;
        let mut lost = false;
        let mut last_err = None;
        for attempt in 0..COMPLETE_RETRIES {
            match scheduler
                .complete_canary_rollback(
                    claimed.run_id,
                    claimed.issue_id,
                    &claimed.verifier_name,
                    worker_id,
                    ok,
                    &verdict,
                )
                .await
            {
                Ok(state) => {
                    tracing::warn!(
                        issue_id = %claimed.issue_id,
                        run_id = %claimed.run_id,
                        deployment = %claimed.deployment,
                        rolled_back = ok,
                        issue_state = ?state,
                        "canary huérfano recuperado y cerrado"
                    );
                    recovered += 1;
                    completed = true;
                    break;
                }
                Err(SchedulerError::VerificationLost { .. }) => {
                    tracing::warn!(
                        issue_id = %claimed.issue_id,
                        run_id = %claimed.run_id,
                        "canary recuperado ya cerrado o reclamado por otro worker"
                    );
                    lost = true;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    if attempt + 1 < COMPLETE_RETRIES {
                        tokio::time::sleep(Duration::from_millis(200 * (attempt as u64 + 1))).await;
                    }
                }
            }
        }
        if !completed
            && !lost
            && let Some(err) = last_err
        {
            let shift = u32::try_from(claimed.recovery_attempts.clamp(0, 3)).unwrap_or(0);
            let backoff = Duration::from_secs(30u64.saturating_mul(1u64 << shift));
            tracing::error!(
                issue_id = %claimed.issue_id,
                run_id = %claimed.run_id,
                backoff_secs = backoff.as_secs(),
                error = %err,
                "no se pudo cerrar el canary recuperado; se pospone con backoff"
            );
            let _ = scheduler
                .defer_canary_recovery(claimed.id, worker_id, backoff)
                .await;
            break;
        }
    }
    Ok(recovered)
}
