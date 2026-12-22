use axum::Router;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use prometheus::{
    Encoder, Gauge, GaugeVec, IntCounter, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder,
};

use crate::TelemetryError;
use crate::correlation::propagate_correlation_id;

/// Valor de `role` de la serie inicial: sin ella, una familia etiquetada no aparece en
/// `/metrics` hasta el primer uso (R11).
pub const NO_ROLE: &str = "none";

/// Métricas base de `ARCHITECTURE.md §12` más `runs_without_progress{role}` (BACKLOG E5).
/// Clonar es barato: comparte los contadores y el registro.
#[derive(Clone)]
pub struct Metrics {
    registry: Registry,
    pub wakes_idle_total: IntCounter,
    pub runs_without_progress: IntCounterVec,
    pub cache_hit_ratio: GaugeVec,
    pub weighted_tokens_per_delivered_issue: Gauge,
    pub rtk_bytes_saved_total: IntCounter,
    /// Lecturas que bloqueó la guarda de `Read` del sandbox, por rol (E3-S6, ADR-0034 §5).
    pub read_guard_blocks_total: IntCounterVec,
    pub approvals_pending_age_seconds: Gauge,
    pub crystallization_rate: Gauge,
    pub breaker_trips_total: IntCounter,
    /// Presupuestos que llegaron a su umbral duro, una vez por período (E5-S2).
    pub budget_exhausted_total: IntCounter,
    /// Vueltas verifying → queued por eventos llegados durante la corrida (E2-S5).
    pub pending_events_reentries_total: IntCounter,
    /// Verificaciones cerradas por el reaper porque el worker dejó de renovar su lease (E8-S7).
    pub verifications_lost_total: IntCounter,
    /// Cola por rol (E2-S4): jobs en cola y corridas en curso.
    pub jobs_queued: IntGaugeVec,
    pub jobs_leased: IntGaugeVec,
    /// Consumos del router re-enrutados en seco por el reconciliador (riesgo 3a, ADR-0031).
    pub router_reconcile_checked_total: IntCounter,
    /// Consumos cuya decisión registrada no coincide con la ruta en seco; debe ser 0.
    pub router_reconcile_mismatches_total: IntCounter,
    /// Corridas que terminaron con `AK-NEEDS-HUMAN` y bloquearon el issue (ADR-0034 §4).
    pub needs_human_total: IntCounterVec,
    /// Marcadores `AK-NEEDS-HUMAN` ignorados porque el rol no tiene `allow_needs_human`.
    pub needs_human_ignored_total: IntCounterVec,
    /// Checkpoints aceptados y guardados (`AK-CHECKPOINT`, E7-S7).
    pub checkpoints_total: IntCounterVec,
    /// Checkpoints descartados por el intervalo mínimo o el tope por corrida.
    pub checkpoints_dropped_total: IntCounterVec,
    /// Corridas terminadas bien sin línea `AK-STATUS` (calidad del rol, ADR-0036).
    pub missing_status_total: IntCounterVec,
    /// `AK-STATUS: done` que el verificador rechazó (sobreconfianza del rol).
    pub status_mismatch_total: IntCounterVec,
    /// Corridas que se declararon `blocked` y no pasaron por el verificador.
    pub agent_blocked_total: IntCounterVec,
    /// Corridas que terminaron con `done_with_concerns`.
    pub run_concerns_total: IntCounterVec,
    /// Decisiones de la política resume vs handoff por rol, modo y motivo (E4-S4, ADR-0051).
    pub session_decisions_total: IntCounterVec,
    /// Entradas de memoria guardadas, por rol y `kind` (E10-S5, ADR-0037).
    pub memory_entries_total: IntCounterVec,
    /// Notas del outbox y entradas de memoria descartadas, por rol y motivo (E10-S5).
    pub memory_dropped_total: IntCounterVec,
    /// Estado de la parada de emergencia por tenant (ADR-0075 §8): 0 operativa, 1 parada.
    pub platform_halted: IntGaugeVec,
    /// Webhooks autenticados descartados en ingress antes de normalizar (T-19, ADR-0023), por fuente y motivo.
    pub ingress_rejected_total: IntCounterVec,
}

impl Metrics {
    pub fn new() -> Result<Self, TelemetryError> {
        let registry = Registry::new();
        let metrics = Self {
            wakes_idle_total: IntCounter::new(
                "wakes_idle_total",
                "Despertares sin trabajo accionable; debe ser 0 (invariante 2).",
            )?,
            runs_without_progress: IntCounterVec::new(
                Opts::new(
                    "runs_without_progress",
                    "Corridas que terminaron sin cambiar el estado del issue.",
                ),
                &["role"],
            )?,
            cache_hit_ratio: GaugeVec::new(
                Opts::new(
                    "cache_hit_ratio",
                    "Tokens leídos de cache sobre tokens de entrada, por rol.",
                ),
                &["role"],
            )?,
            weighted_tokens_per_delivered_issue: Gauge::new(
                "weighted_tokens_per_delivered_issue",
                "Tokens ponderados por issue entregado (ADR-0010).",
            )?,
            rtk_bytes_saved_total: IntCounter::new(
                "rtk_bytes_saved_total",
                "Bytes de salida de herramientas recortados por RTK.",
            )?,
            read_guard_blocks_total: IntCounterVec::new(
                Opts::new(
                    "read_guard_blocks_total",
                    "Lecturas sin offset/limit bloqueadas por superar max_read_lines del rol.",
                ),
                &["role"],
            )?,
            approvals_pending_age_seconds: Gauge::new(
                "approvals_pending_age_seconds",
                "Edad de la aprobación R3 pendiente más vieja.",
            )?,
            crystallization_rate: Gauge::new(
                "crystallization_rate",
                "Fracción de trabajo resuelto por procedimientos cristalizados.",
            )?,
            budget_exhausted_total: IntCounter::new(
                "budget_exhausted_total",
                "Presupuestos agotados (umbral duro), una vez por presupuesto y período.",
            )?,
            breaker_trips_total: IntCounter::new(
                "breaker_trips_total",
                "Disparos del circuit breaker de presupuesto o progreso.",
            )?,
            pending_events_reentries_total: IntCounter::new(
                "pending_events_reentries_total",
                "Issues que volvieron a la cola por eventos llegados durante su corrida.",
            )?,
            verifications_lost_total: IntCounter::new(
                "verifications_lost_total",
                "Verificaciones cerradas por el reaper con el lease vencido (worker caído).",
            )?,
            jobs_queued: IntGaugeVec::new(
                Opts::new("jobs_queued", "Jobs en cola por rol (E2-S4)."),
                &["role"],
            )?,
            jobs_leased: IntGaugeVec::new(
                Opts::new(
                    "jobs_leased",
                    "Corridas en curso (jobs arrendados) por rol.",
                ),
                &["role"],
            )?,
            router_reconcile_checked_total: IntCounter::new(
                "router_reconcile_checked_total",
                "Consumos del router re-enrutados en seco por el reconciliador.",
            )?,
            router_reconcile_mismatches_total: IntCounter::new(
                "router_reconcile_mismatches_total",
                "Consumos del router cuya decisión no coincide con la ruta en seco; debe ser 0.",
            )?,
            needs_human_total: IntCounterVec::new(
                Opts::new(
                    "needs_human_total",
                    "Corridas que pidieron criterio humano (AK-NEEDS-HUMAN), por rol.",
                ),
                &["role"],
            )?,
            needs_human_ignored_total: IntCounterVec::new(
                Opts::new(
                    "needs_human_ignored_total",
                    "Marcadores AK-NEEDS-HUMAN ignorados (rol sin allow_needs_human).",
                ),
                &["role"],
            )?,
            checkpoints_total: IntCounterVec::new(
                Opts::new(
                    "checkpoints_total",
                    "Checkpoints de corrida aceptados (AK-CHECKPOINT), por rol.",
                ),
                &["role"],
            )?,
            checkpoints_dropped_total: IntCounterVec::new(
                Opts::new(
                    "checkpoints_dropped_total",
                    "Checkpoints descartados por intervalo o tope por corrida, por rol.",
                ),
                &["role"],
            )?,
            missing_status_total: IntCounterVec::new(
                Opts::new(
                    "missing_status_total",
                    "Corridas completadas sin línea AK-STATUS, por rol.",
                ),
                &["role"],
            )?,
            status_mismatch_total: IntCounterVec::new(
                Opts::new(
                    "status_mismatch_total",
                    "AK-STATUS done rechazados por el verificador, por rol.",
                ),
                &["role"],
            )?,
            agent_blocked_total: IntCounterVec::new(
                Opts::new(
                    "agent_blocked_total",
                    "Corridas declaradas blocked (AK-STATUS), por rol.",
                ),
                &["role"],
            )?,
            run_concerns_total: IntCounterVec::new(
                Opts::new(
                    "run_concerns_total",
                    "Corridas declaradas done_with_concerns (AK-STATUS), por rol.",
                ),
                &["role"],
            )?,
            session_decisions_total: IntCounterVec::new(
                Opts::new(
                    "session_decisions_total",
                    "Decisiones resume vs fresh+handoff de las corridas, por rol, modo y motivo.",
                ),
                &["role", "mode", "reason"],
            )?,
            memory_entries_total: IntCounterVec::new(
                Opts::new(
                    "memory_entries_total",
                    "Entradas de memoria guardadas (sin LLM), por rol y kind.",
                ),
                &["role", "kind"],
            )?,
            memory_dropped_total: IntCounterVec::new(
                Opts::new(
                    "memory_dropped_total",
                    "Notas del outbox y entradas de memoria descartadas, por rol y motivo.",
                ),
                &["role", "reason"],
            )?,
            platform_halted: IntGaugeVec::new(
                Opts::new(
                    "platform_halted",
                    "Estado de la parada de emergencia por tenant (0 operativa, 1 parada).",
                ),
                &["tenant"],
            )?,
            ingress_rejected_total: IntCounterVec::new(
                Opts::new(
                    "ingress_rejected_total",
                    "Webhooks autenticados descartados en ingress antes de normalizar, por fuente y motivo.",
                ),
                &["source", "reason"],
            )?,
            registry,
        };
        metrics.register_all()?;
        metrics.runs_without_progress.with_label_values(&[NO_ROLE]);
        metrics.cache_hit_ratio.with_label_values(&[NO_ROLE]);
        metrics.jobs_queued.with_label_values(&[NO_ROLE]);
        metrics.jobs_leased.with_label_values(&[NO_ROLE]);
        metrics.needs_human_total.with_label_values(&[NO_ROLE]);
        metrics
            .needs_human_ignored_total
            .with_label_values(&[NO_ROLE]);
        metrics
            .read_guard_blocks_total
            .with_label_values(&[NO_ROLE]);
        metrics.checkpoints_total.with_label_values(&[NO_ROLE]);
        metrics
            .checkpoints_dropped_total
            .with_label_values(&[NO_ROLE]);
        metrics.missing_status_total.with_label_values(&[NO_ROLE]);
        metrics.status_mismatch_total.with_label_values(&[NO_ROLE]);
        metrics.agent_blocked_total.with_label_values(&[NO_ROLE]);
        metrics.run_concerns_total.with_label_values(&[NO_ROLE]);
        for source in ["github", "gitlab"] {
            for reason in ["repo_not_allowed", "missing_repo"] {
                metrics
                    .ingress_rejected_total
                    .with_label_values(&[source, reason]);
            }
        }
        Ok(metrics)
    }

    fn register_all(&self) -> Result<(), TelemetryError> {
        let r = &self.registry;
        r.register(Box::new(self.wakes_idle_total.clone()))?;
        r.register(Box::new(self.runs_without_progress.clone()))?;
        r.register(Box::new(self.cache_hit_ratio.clone()))?;
        r.register(Box::new(self.weighted_tokens_per_delivered_issue.clone()))?;
        r.register(Box::new(self.rtk_bytes_saved_total.clone()))?;
        r.register(Box::new(self.read_guard_blocks_total.clone()))?;
        r.register(Box::new(self.approvals_pending_age_seconds.clone()))?;
        r.register(Box::new(self.crystallization_rate.clone()))?;
        r.register(Box::new(self.breaker_trips_total.clone()))?;
        r.register(Box::new(self.budget_exhausted_total.clone()))?;
        r.register(Box::new(self.pending_events_reentries_total.clone()))?;
        r.register(Box::new(self.verifications_lost_total.clone()))?;
        r.register(Box::new(self.jobs_queued.clone()))?;
        r.register(Box::new(self.jobs_leased.clone()))?;
        r.register(Box::new(self.router_reconcile_checked_total.clone()))?;
        r.register(Box::new(self.router_reconcile_mismatches_total.clone()))?;
        r.register(Box::new(self.needs_human_total.clone()))?;
        r.register(Box::new(self.needs_human_ignored_total.clone()))?;
        r.register(Box::new(self.checkpoints_total.clone()))?;
        r.register(Box::new(self.checkpoints_dropped_total.clone()))?;
        r.register(Box::new(self.missing_status_total.clone()))?;
        r.register(Box::new(self.status_mismatch_total.clone()))?;
        r.register(Box::new(self.agent_blocked_total.clone()))?;
        r.register(Box::new(self.run_concerns_total.clone()))?;
        r.register(Box::new(self.session_decisions_total.clone()))?;
        r.register(Box::new(self.memory_entries_total.clone()))?;
        r.register(Box::new(self.memory_dropped_total.clone()))?;
        r.register(Box::new(self.platform_halted.clone()))?;
        r.register(Box::new(self.ingress_rejected_total.clone()))?;
        Ok(())
    }

    /// Actualiza la métrica `platform_halted{tenant}` (0 operativa, 1 parada).
    pub fn set_platform_halted(&self, tenant: &str, halted: bool) {
        self.platform_halted
            .with_label_values(&[tenant])
            .set(i64::from(halted));
    }

    /// Exposición en formato de texto de Prometheus 0.0.4.
    pub fn render(&self) -> Result<String, prometheus::Error> {
        let mut buf = Vec::new();
        TextEncoder::new().encode(&self.registry.gather(), &mut buf)?;
        String::from_utf8(buf).map_err(|err| prometheus::Error::Msg(err.to_string()))
    }
}

/// Monta `GET /metrics` y el middleware de `correlation_id` sobre un router ya con estado.
pub fn with_observability(router: Router, metrics: Metrics) -> Router {
    router
        .route("/metrics", get(move || serve_metrics(metrics.clone())))
        .layer(middleware::from_fn(propagate_correlation_id))
}

async fn serve_metrics(metrics: Metrics) -> Response {
    match metrics.render() {
        Ok(body) => ([(CONTENT_TYPE, prometheus::TEXT_FORMAT)], body).into_response(),
        Err(err) => {
            tracing::error!(error = %err, "no se pudieron serializar las métricas");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
