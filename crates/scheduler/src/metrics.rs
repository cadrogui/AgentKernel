use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

/// Contadores del scheduler (E2-S5). En proceso hasta que exista el exportador de Prometheus;
/// los nombres son los de `docs/ARCHITECTURE.md §12`.
#[derive(Debug, Default)]
pub struct Metrics {
    wakes_total: AtomicU64,
    wakes_idle_total: AtomicU64,
    runs_without_progress: Mutex<BTreeMap<String, u64>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    /// Leases entregados: cada uno despierta a un agente.
    pub wakes_total: u64,
    /// Leases de jobs sin motivo registrado (`jobs.trigger` NULL). Invariante 2: debe ser 0.
    pub wakes_idle_total: u64,
    /// `runs_without_progress{role}`: corridas que terminaron con el issue en su estado inicial.
    pub runs_without_progress: BTreeMap<String, u64>,
}

impl Metrics {
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            wakes_total: self.wakes_total.load(Ordering::Relaxed),
            wakes_idle_total: self.wakes_idle_total.load(Ordering::Relaxed),
            runs_without_progress: self
                .runs_without_progress
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    pub(crate) fn record_wake(&self, idle: bool) {
        self.wakes_total.fetch_add(1, Ordering::Relaxed);
        if idle {
            self.wakes_idle_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_run_without_progress(&self, role: &str) {
        *self
            .runs_without_progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(role.to_string())
            .or_default() += 1;
    }
}
