//! Puertos del canary (E8-S2, ADR-0058) del lado del worker: Prometheus (el cliente de los
//! objetivos, ADR-0026), el broker de credenciales y el registro de cada deploy en el log.

use std::sync::Arc;
use std::time::Duration;

use ak_domain::RunId;
use ak_scheduler::Scheduler;
use ak_scheduler::deploys::DeployEvent;
use ak_scheduler::objectives::Prometheus;
use ak_verifiers::{
    BoxFuture, CredentialPhase, DeployOutcome, DeployRecorder, DeployReport, SloSource,
    VerifierCredentials, VerifierSecret,
};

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
                            approval_id: None,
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
