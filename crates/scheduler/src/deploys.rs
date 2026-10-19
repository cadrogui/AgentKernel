//! Registro de los deploys que observa un canary (E8-S2, ADR-0058). El veredicto lo decide el
//! verificador (`ak-verifiers`, que el scheduler no conoce); acá solo queda el hecho en el log de
//! eventos, que el modelo del mundo proyecta (E12-S5). El evento no se asocia al issue: el
//! veredicto ya lo devuelve a la cola, y un deploy no es trabajo nuevo para nadie.

use ak_domain::RunId;
use ak_store::{issues, runs};

use crate::{Scheduler, SchedulerError, emit_internal};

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

impl Scheduler {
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
