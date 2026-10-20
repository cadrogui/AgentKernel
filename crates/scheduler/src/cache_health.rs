//! Aviso de cache degradado por rol (E10-S4, ADR-0064). Tras cada corrida de un rol con umbral,
//! si sus últimas corridas medidas están bajo el umbral se emite `cache.degraded` (interno, uno
//! por racha). Sin LLM: la decisión es aritmética sobre el ledger. No despierta agentes (la
//! tabla de ruteo lo ignora).

use ak_domain::TenantId;
use ak_ledger::cache::{
    DEGRADED_KIND, DEGRADED_WINDOW, degraded_streak, diagnose, recent_measured_runs, run_facts,
};
use ak_store::events::AppendOutcome;

use crate::{Scheduler, SchedulerError, emit_internal};

/// Qué hizo una evaluación.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DegradationCheck {
    /// No hay racha bajo el umbral (o ya superó el tope).
    Healthy,
    /// Racha nueva: se emitió `cache.degraded`.
    Emitted,
    /// La racha ya tenía su aviso.
    AlreadyReported,
}

impl Scheduler {
    /// Evalúa el `(tenant, rol)` contra `threshold_pct` (0..=100). Idempotente: la clave del
    /// evento es la corrida más vieja de la racha, así que una racha que crece no repite el
    /// aviso y una evaluación perdida la recupera la siguiente.
    pub async fn check_cache_degradation(
        &self,
        tenant: TenantId,
        role: &str,
        threshold_pct: u8,
    ) -> Result<DegradationCheck, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let runs = recent_measured_runs(&mut conn, tenant, role).await?;
        let Some(streak) = degraded_streak(&runs, threshold_pct) else {
            return Ok(DegradationCheck::Healthy);
        };
        let first = runs[streak - 1].run_id;
        let latest = runs[0].run_id;
        let diagnosis = run_facts(&mut conn, tenant, latest)
            .await?
            .map(|facts| diagnose(&facts));
        let window: Vec<_> = runs[..DEGRADED_WINDOW]
            .iter()
            .map(|r| {
                serde_json::json!({
                    "run_id": r.run_id,
                    "cache_hit_ratio": r.cache_hit_ratio(),
                })
            })
            .collect();
        let payload = serde_json::json!({
            "role": role,
            "threshold_pct": threshold_pct,
            "streak": streak,
            "first_run": first,
            "latest_run": latest,
            "runs": window,
            "reasons": diagnosis.as_ref().map(|d| &d.reasons),
        });
        let now = self.now(&mut conn).await?;
        let outcome = emit_internal(
            &mut conn,
            tenant,
            DEGRADED_KIND,
            Some(format!("{DEGRADED_KIND}:{role}:{first}")),
            None,
            now,
            payload,
            format!("internal:cache/{role}/{first}"),
        )
        .await?;
        Ok(match outcome {
            AppendOutcome::Inserted { .. } => {
                tracing::warn!(%tenant, role, threshold_pct, streak, "cache del rol degradado");
                DegradationCheck::Emitted
            }
            AppendOutcome::Duplicate { .. } => DegradationCheck::AlreadyReported,
        })
    }
}
