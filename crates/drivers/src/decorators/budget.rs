use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use ak_domain::{RunId, TenantId};
use ak_ledger::PriceTable;

use crate::capabilities::Capabilities;
use crate::decorators::weighted;
use crate::handoff::Handoff;
use crate::port::{ExecutionPort, FailureKind, RunOutcome, RunRequest, RunResult};
use crate::usage::{LedgerContext, RunUsage};

/// Alcance de un presupuesto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetScope {
    pub tenant_id: TenantId,
    pub role: String,
    pub run_id: RunId,
}

/// Consulta de presupuesto. E5-S2 la implementa con sus `budgets` (el límite más restrictivo
/// de tenant, objetivo, rol y procedimiento) y el worker la inyecta con `set_budget_gate`. Se
/// llama desde el hilo del driver: puede bloquear.
pub trait BudgetGate: Send + Sync {
    /// Tokens ponderados que quedan antes del límite duro. `None`: sin límite.
    fn remaining(&self, scope: &BudgetScope) -> Option<u64>;
}

/// Null Object: sin presupuestos (hasta E5-S2).
#[derive(Debug, Clone, Copy, Default)]
pub struct Unlimited;

impl BudgetGate for Unlimited {
    fn remaining(&self, _: &BudgetScope) -> Option<u64> {
        None
    }
}

const WATCH_POLL: Duration = Duration::from_millis(20);

/// Chequeo previo y guarda por turno: si el uso de los turnos cerrados alcanza lo que
/// quedaba, corta la corrida antes del turno siguiente (`aborted_budget` con handoff).
pub struct BudgetGuardDecorator<P> {
    inner: P,
    gate: Arc<dyn BudgetGate>,
    ctx: LedgerContext,
    prices: Arc<PriceTable>,
}

impl<P> BudgetGuardDecorator<P> {
    pub fn new(
        inner: P,
        gate: Arc<dyn BudgetGate>,
        ctx: LedgerContext,
        prices: Arc<PriceTable>,
    ) -> Self {
        Self {
            inner,
            gate,
            ctx,
            prices,
        }
    }

    fn aborted(&self, run_id: RunId, mut result: RunResult, remaining: u64) -> RunResult {
        let used = weighted(&self.ctx, &result.usage, &self.prices);
        result.outcome = RunOutcome::AbortedBudget;
        result.handoff = Some(Handoff::interrupted(
            result.handoff.take(),
            run_id,
            format!(
                "presupuesto duro agotado: la corrida usó {used} tokens ponderados y quedaban {remaining}"
            ),
            "seguir con la tarea cuando el presupuesto se libere".to_owned(),
            used,
        ));
        result
    }
}

impl<P: ExecutionPort> ExecutionPort for BudgetGuardDecorator<P> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        let scope = BudgetScope {
            tenant_id: self.ctx.tenant_id,
            role: self.ctx.role.clone(),
            run_id: request.run_id,
        };
        let Some(remaining) = self.gate.remaining(&scope) else {
            return self.inner.run(request);
        };
        if remaining == 0 {
            tracing::warn!(run_id = %request.run_id, role = %scope.role, "presupuesto agotado: la corrida no se lanza");
            let empty = RunResult {
                outcome: RunOutcome::Failed(FailureKind::Cancelled { after_ms: 0 }),
                session_id: None,
                num_turns: None,
                usage: RunUsage::default(),
                directive: None,
                handoff: None,
                retry: None,
                needs_human: None,
                final_text: None,
                declared: crate::declared::Declared::default(),
            };
            return self.aborted(request.run_id, empty, 0);
        }

        let (tx, rx) = mpsc::channel();
        let cancel = request.cancel.child();
        let mut guarded = request.clone();
        guarded.on_turn = Some(tx);
        guarded.cancel = cancel.clone();
        let downstream = request.on_turn.clone();
        let done = AtomicBool::new(false);
        let tripped = AtomicBool::new(false);

        let ctx = &self.ctx;
        let prices: &PriceTable = &self.prices;
        let (done_ref, tripped_ref, cancel_ref) = (&done, &tripped, &cancel);
        let run_id = request.run_id;
        let result = std::thread::scope(|s| {
            s.spawn(move || {
                let mut seen = RunUsage::default();
                loop {
                    match rx.recv_timeout(WATCH_POLL) {
                        Ok(turn) => {
                            if let Some(tx) = &downstream {
                                let _ = tx.send(turn.clone());
                            }
                            seen.turns.push(turn);
                            let used = weighted(ctx, &seen, prices);
                            if used >= remaining && !tripped_ref.swap(true, Ordering::SeqCst) {
                                tracing::warn!(
                                    run_id = %run_id,
                                    used,
                                    remaining,
                                    "presupuesto duro alcanzado al cerrar el turno: se corta la corrida"
                                );
                                cancel_ref.cancel();
                            }
                        }
                        // El arnés puede dejar un lector colgado con el emisor: se sale al
                        // terminar la corrida aunque el canal siga abierto.
                        Err(RecvTimeoutError::Timeout) if done_ref.load(Ordering::SeqCst) => break,
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
            let result = self.inner.run(&guarded);
            drop(guarded);
            done.store(true, Ordering::SeqCst);
            result
        });

        let cut = matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Cancelled { .. })
        );
        if tripped.load(Ordering::SeqCst) && cut {
            self.aborted(request.run_id, result, remaining)
        } else {
            result
        }
    }
}
