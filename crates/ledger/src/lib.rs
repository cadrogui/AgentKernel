#![forbid(unsafe_code)]
//! Ledger de uso (E5-S1), métricas de eficiencia (E5-S4, `efficiency`) y chequeo de retiro de modelos (E5-S5, `retirement`): uso canónico, precios versionados y tokens ponderados
//! (`docs/ARCHITECTURE.md §8.2`, ADR-0010).
//!
//! Plano de control: no conoce modelos ni clientes de LLM. Recibe `Usage` ya medido por un
//! driver o el gateway (invariante 3) y lo convierte en un asiento inmutable.

pub mod budgets;
pub mod cache;
pub mod efficiency;
mod entry;
pub mod experiments;
mod prices;
mod repo;
pub mod retirement;
mod weighted;

pub use budgets::{BudgetLevel, BudgetPeriod, BudgetScope, BudgetSpec, BudgetStatus};
pub use entry::{EntryDraft, LedgerEntry, PricedEntry, price};
pub use prices::{ModelPrice, PriceTable, PriceVersion};
pub use repo::{LedgerPage, LedgerRepository, LedgerTotals};
pub use weighted::{cost_micros, weighted_tokens};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("tabla de precios inválida: {0}")]
    InvalidPriceTable(String),
    #[error("modelo sin precio en la tabla: {0}")]
    UnknownModel(String),
    #[error("valor fuera de rango para la base: {0}")]
    OutOfRange(&'static str),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
}
