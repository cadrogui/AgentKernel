//! Decoradores del puerto de ejecución (E4-S3, ADR-0030). Lo transversal de una corrida no
//! vive en los arneses: se apila sobre cualquier [`ExecutionPort`] en una cadena fija.
//!
//! ```text
//! MeteringDecorator          asiento siempre (también si algo de abajo entra en pánico)
//!   TelemetryDecorator       span `run`, log del resultado, cache_hit_ratio{role}
//!     BudgetGuardDecorator   chequeo previo y corte al cerrar el turno que agota el presupuesto
//!       RetryDecorator       falla transitoria del proveedor → wake nuevo, nunca a mitad de corrida
//!         HandoffDecorator   toda corrida sale con handoff (E4-S4, ADR-0051)
//!           RedactionDecorator todo texto del resultado redactado antes de subir
//!             perfil (arnés × proveedor)
//! ```

mod budget;
mod handoff;
mod metering;
mod redaction;
mod retry;
mod telemetry;

use std::sync::Arc;

use ak_ledger::{PriceTable, price};

pub use budget::{BudgetGate, BudgetGuardDecorator, BudgetScope, Unlimited};
pub use handoff::HandoffDecorator;
pub use metering::{LedgerSink, LedgerStatus, MeteredRun, MeteringDecorator};
pub use redaction::RedactionDecorator;
pub use retry::RetryDecorator;
pub use telemetry::TelemetryDecorator;

use crate::capabilities::Capabilities;
use crate::launcher::Launcher;
use crate::port::{ExecutionPort, RunRequest};
use crate::usage::{LedgerContext, RunUsage, ledger_drafts};

/// Lo que la pila necesita del mundo de afuera. El sumidero del ledger es obligatorio: no
/// hay pila sin medición.
#[derive(Clone)]
pub struct StackDeps {
    pub ledger: Arc<dyn LedgerSink>,
    /// [`Unlimited`] hasta E5-S2.
    pub budget: Arc<dyn BudgetGate>,
    /// Para ponderar el uso de la corrida (guarda de presupuesto y handoff).
    pub prices: Arc<PriceTable>,
    /// `cache_hit_ratio{role}` de `ak_telemetry::Metrics`, si se exporta.
    pub cache_hit_ratio: Option<prometheus::GaugeVec>,
    /// El mismo que usa el arnés: la medición mata el sandbox tras un pánico del driver antes
    /// de leer su `stream.jsonl`.
    pub launcher: Arc<dyn Launcher>,
}

/// Capas debajo de la medición, en el orden fijo de ADR-0030 (con el handoff de ADR-0051).
pub type Layers<P> = TelemetryDecorator<
    BudgetGuardDecorator<RetryDecorator<HandoffDecorator<RedactionDecorator<P>>>>,
>;

/// Pila completa de una corrida. Es lo único que produce un [`MeteredRun`], el tipo que
/// consume el worker.
pub struct ExecutionStack<P> {
    metering: MeteringDecorator<Layers<P>>,
}

impl<P: ExecutionPort> ExecutionStack<P> {
    /// `ctx` es el contexto del asiento de esta corrida (perfil, proveedor, `run_id`);
    /// `fallback_profile`, el perfil que el rol declara para reintentar en otro wake.
    pub fn new(
        inner: P,
        ctx: LedgerContext,
        fallback_profile: Option<String>,
        deps: &StackDeps,
    ) -> Self {
        let redaction = RedactionDecorator::new(inner);
        let handoff = HandoffDecorator::new(redaction, ctx.clone(), Arc::clone(&deps.prices));
        let retry = RetryDecorator::new(
            handoff,
            ctx.clone(),
            fallback_profile,
            Arc::clone(&deps.prices),
        );
        let budget = BudgetGuardDecorator::new(
            retry,
            Arc::clone(&deps.budget),
            ctx.clone(),
            Arc::clone(&deps.prices),
        );
        let telemetry = TelemetryDecorator::new(budget, ctx.clone(), deps.cache_hit_ratio.clone());
        Self {
            metering: MeteringDecorator::new(
                telemetry,
                ctx,
                Arc::clone(&deps.ledger),
                Arc::clone(&deps.launcher),
            ),
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        self.metering.capabilities()
    }

    pub fn run(&self, request: &RunRequest) -> MeteredRun {
        self.metering.run(request)
    }

    /// Asiento en cero de una corrida que no se pudo lanzar (falló la preparación).
    pub fn record_unlaunched(&self, message: String) -> MeteredRun {
        self.metering.record_unlaunched(message)
    }

    /// Mutación para el test que prueba que el e2e detecta una pila sin medición.
    #[cfg(feature = "mutation-testing")]
    pub fn without_metering_for_mutation_test(self) -> Self {
        Self {
            metering: self.metering.without_ledger_for_mutation_test(),
        }
    }
}

/// Tokens ponderados de un uso (ADR-0010), con la misma valorización que el asiento.
pub(crate) fn weighted(ctx: &LedgerContext, usage: &RunUsage, prices: &PriceTable) -> u64 {
    ledger_drafts(ctx, usage)
        .into_iter()
        .map(|d| price(prices, d).weighted_tokens())
        .sum()
}
