use std::sync::Arc;

use ak_ledger::PriceTable;

use crate::capabilities::Capabilities;
use crate::decorators::weighted;
use crate::handoff::{Handoff, RetryPlan};
use crate::port::{ExecutionPort, FailureKind, RunOutcome, RunRequest, RunResult};
use crate::usage::LedgerContext;

/// Códigos de error de API de la CLI que son transitorios del proveedor
/// (`docs/reference/claude-code-headless.md`): 529 y 5xx.
const TRANSIENT_API_CODES: [&str; 2] = ["overloaded", "server_error"];

/// Reintento solo entre wakes: nunca vuelve a llamar al perfil dentro de la corrida (el cache
/// no viaja entre proveedores, ADR-0006). Marca el resultado con un [`RetryPlan`] y handoff;
/// el worker devuelve el job a la cola y el wake siguiente usa el perfil del plan.
pub struct RetryDecorator<P> {
    inner: P,
    ctx: LedgerContext,
    fallback_profile: Option<String>,
    prices: Arc<PriceTable>,
}

impl<P> RetryDecorator<P> {
    pub fn new(
        inner: P,
        ctx: LedgerContext,
        fallback_profile: Option<String>,
        prices: Arc<PriceTable>,
    ) -> Self {
        Self {
            inner,
            ctx,
            fallback_profile,
            prices,
        }
    }
}

impl<P: ExecutionPort> ExecutionPort for RetryDecorator<P> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        let mut result = self.inner.run(request);
        let RunOutcome::Failed(FailureKind::Api { code, .. }) = &result.outcome else {
            return result;
        };
        if !TRANSIENT_API_CODES.contains(&code.as_str()) {
            return result;
        }
        let plan = RetryPlan {
            reason: code.clone(),
            profile: self
                .fallback_profile
                .clone()
                .unwrap_or_else(|| self.ctx.profile.clone()),
            retry_after_secs: None,
        };
        tracing::warn!(
            run_id = %request.run_id,
            reason = %plan.reason,
            next_profile = %plan.profile,
            "falla transitoria del proveedor: se reintenta en un wake nuevo"
        );
        let used = weighted(&self.ctx, &result.usage, &self.prices);
        let mut handoff = Handoff::interrupted(
            result.handoff.take(),
            request.run_id,
            format!("el proveedor respondió {} a mitad de corrida", plan.reason),
            format!(
                "retomar la tarea en un wake nuevo con el perfil {}",
                plan.profile
            ),
            used,
        );
        handoff.retry = Some(plan.clone());
        result.handoff = Some(handoff);
        result.retry = Some(plan);
        result
    }
}
