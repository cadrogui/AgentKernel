use crate::capabilities::Capabilities;
use crate::port::{ExecutionPort, RunRequest, RunResult};
use crate::usage::LedgerContext;

/// Span `run` alrededor del puerto, log del resultado y `cache_hit_ratio{role}`.
pub struct TelemetryDecorator<P> {
    inner: P,
    ctx: LedgerContext,
    cache_hit_ratio: Option<prometheus::GaugeVec>,
}

impl<P> TelemetryDecorator<P> {
    pub fn new(
        inner: P,
        ctx: LedgerContext,
        cache_hit_ratio: Option<prometheus::GaugeVec>,
    ) -> Self {
        Self {
            inner,
            ctx,
            cache_hit_ratio,
        }
    }
}

impl<P: ExecutionPort> ExecutionPort for TelemetryDecorator<P> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        let span = tracing::info_span!(
            "run",
            run_id = %request.run_id,
            role = %self.ctx.role,
            profile = %self.ctx.profile,
            provider = %self.ctx.provider,
            model = %self.ctx.default_model,
        );
        let _entered = span.enter();
        let result = self.inner.run(request);
        if result.usage.matches_reported() == Some(false) {
            tracing::warn!(run_id = %request.run_id, "la suma por turno no coincide con el total informado por la CLI");
        }
        let t = result.usage.turn_total();
        let logged = result.usage.reported_main_loop.unwrap_or(t);
        tracing::info!(
            run_id = %request.run_id,
            outcome = %result.outcome,
            turns = result.usage.turns.len(),
            input = logged.input,
            cache_write = logged.cache_write(),
            cache_read = logged.cache_read,
            output = logged.output,
            "corrida terminada"
        );
        let prompt = t.input + t.cache_write() + t.cache_read;
        if let Some(gauge) = &self.cache_hit_ratio
            && prompt > 0
        {
            #[allow(clippy::cast_precision_loss)]
            let ratio = t.cache_read as f64 / prompt as f64;
            gauge
                .with_label_values(&[self.ctx.role.as_str()])
                .set(ratio);
        }
        result
    }
}
