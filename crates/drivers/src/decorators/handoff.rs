use std::sync::Arc;

use ak_ledger::PriceTable;

use crate::capabilities::Capabilities;
use crate::decorators::weighted;
use crate::handoff::Handoff;
use crate::port::{ExecutionPort, FailureKind, RunOutcome, RunRequest, RunResult};
use crate::usage::LedgerContext;

/// Toda corrida sale con handoff (E4-S4, ADR-0051): el que extrajo el arnés del transcript o
/// uno vacío, con el motivo si falló, un siguiente paso y el uso ponderado. Va encima de la
/// redacción (lo que recibe ya está redactado) y debajo de presupuesto y reintento, que le
/// suman su corte.
pub struct HandoffDecorator<P> {
    inner: P,
    ctx: LedgerContext,
    prices: Arc<PriceTable>,
}

impl<P> HandoffDecorator<P> {
    pub fn new(inner: P, ctx: LedgerContext, prices: Arc<PriceTable>) -> Self {
        Self { inner, ctx, prices }
    }
}

impl<P: ExecutionPort> ExecutionPort for HandoffDecorator<P> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        let mut result = self.inner.run(request);
        let mut handoff = result
            .handoff
            .take()
            .unwrap_or_else(|| Handoff::empty(request.run_id));
        let default_next = match &result.outcome {
            RunOutcome::Completed => "revisar el veredicto de la verificación y los eventos nuevos",
            RunOutcome::MaxTurns => "seguir con lo pendiente: la corrida alcanzó el tope de turnos",
            RunOutcome::AbortedBudget => "seguir con la tarea cuando el presupuesto se libere",
            // Una cancelación la decide quien corta (la guarda de presupuesto suma su motivo; un
            // lease perdido no deja wake siguiente para esta corrida).
            RunOutcome::Failed(FailureKind::Cancelled { .. }) => {
                "retomar la tarea desde lo pendiente"
            }
            RunOutcome::Failed(kind) => {
                handoff
                    .blockers
                    .push(format!("la corrida terminó con {}", kind.reason()));
                "retomar la tarea desde lo pendiente"
            }
        };
        if handoff.next_step.is_empty() {
            default_next.clone_into(&mut handoff.next_step);
        }
        handoff.budget_used = weighted(&self.ctx, &result.usage, &self.prices);
        result.handoff = Some(handoff);
        result
    }
}
