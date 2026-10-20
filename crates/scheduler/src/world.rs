//! Hechos que afirma un agente para el modelo del mundo (E12-S5, ADR-0067 §3). El worker valida
//! las líneas `AK-WORLD-ASSERT` con `ak-worldmodel` y acá quedan en el log: `world.asserted` con
//! el hecho ya validado (lo proyecta el consumidor `worldmodel`) y `world.assert_rejected` con el
//! motivo, nunca con el contenido. Ninguno se asocia al issue: no es trabajo nuevo.

use ak_domain::RunId;
use ak_store::{issues, runs};

use crate::{Scheduler, SchedulerError, emit_internal};

pub const ASSERTED_KIND: &str = "world.asserted";
pub const REJECTED_KIND: &str = "world.assert_rejected";

/// Lo que dejó una corrida: hechos validados y rechazos (posición de la línea + motivo).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WorldAsserts {
    pub accepted: Vec<(u32, serde_json::Value)>,
    pub rejected: Vec<(u32, &'static str)>,
    /// Rechazos que pasaron el tope de registro.
    pub dropped: u32,
}

impl Scheduler {
    /// Emite un evento por hecho y por rechazo de `run_id`, en una transacción (dedupe por
    /// corrida y posición: repetir la llamada no duplica). Devuelve cuántos eventos nuevos quedaron.
    pub async fn record_world_asserts(
        &self,
        run_id: RunId,
        asserts: &WorldAsserts,
    ) -> Result<usize, SchedulerError> {
        if asserts.accepted.is_empty() && asserts.rejected.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let Some(run) = runs::get(&mut tx, run_id).await? else {
            tx.rollback().await?;
            return Ok(0);
        };
        let correlation = issues::get(&mut tx, run.issue_id)
            .await?
            .map(|i| i.correlation_id);
        let now = self.now(&mut tx).await?;
        let base = serde_json::json!({
            "issue_id": run.issue_id,
            "run_id": run_id,
            "role": run.role,
        });
        let mut emitted = 0;
        let events = asserts
            .accepted
            .iter()
            .map(|(index, fact)| (ASSERTED_KIND, *index, "fact", fact.clone()))
            .chain(asserts.rejected.iter().map(|(index, reason)| {
                (REJECTED_KIND, *index, "reason", serde_json::json!(reason))
            }));
        for (kind, index, field, value) in events {
            let mut payload = base.clone();
            if let Some(map) = payload.as_object_mut() {
                map.insert("index".into(), serde_json::json!(index));
                map.insert(field.into(), value);
                if kind == REJECTED_KIND && asserts.dropped > 0 {
                    map.insert("dropped".into(), serde_json::json!(asserts.dropped));
                }
            }
            let outcome = emit_internal(
                &mut tx,
                run.tenant_id,
                kind,
                Some(format!("{kind}:{run_id}:{index}")),
                correlation,
                now,
                payload,
                format!("internal:runs/{run_id}"),
            )
            .await?;
            if matches!(outcome, ak_store::events::AppendOutcome::Inserted { .. }) {
                emitted += 1;
            }
        }
        tx.commit().await?;
        Ok(emitted)
    }
}
