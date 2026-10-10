//! Nota de traspaso entre wakes (Memento, `docs/ARCHITECTURE.md §8.4`).

use std::time::Duration;

use ak_domain::{IssueId, RunId};
use serde::{Deserialize, Serialize};

use crate::env::SandboxEnv;

/// Lo mínimo para que el wake siguiente sepa por qué se cortó la corrida. Las listas que
/// salen del transcript (`done`, `pending`, `decisions`, `files_touched`) las llena E4-S4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    /// Lo completa el worker: el puerto no conoce el issue.
    pub issue_id: Option<IssueId>,
    pub run_id: RunId,
    pub done: Vec<String>,
    pub pending: Vec<String>,
    pub decisions: Vec<String>,
    pub files_touched: Vec<String>,
    pub next_step: String,
    pub blockers: Vec<String>,
    /// Tokens ponderados de la corrida (ADR-0010).
    pub budget_used: u64,
    pub retry: Option<RetryPlan>,
}

impl Handoff {
    /// Handoff determinista de una corrida cortada por una capa del puerto (ADR-0030).
    pub fn interrupted(
        run_id: RunId,
        blocker: String,
        next_step: String,
        budget_used: u64,
    ) -> Self {
        Self {
            issue_id: None,
            run_id,
            done: Vec::new(),
            pending: Vec::new(),
            decisions: Vec::new(),
            files_touched: Vec::new(),
            next_step,
            blockers: vec![blocker],
            budget_used,
            retry: None,
        }
    }

    pub fn redacted(self, env: &SandboxEnv) -> Self {
        let r = |s: String| env.redact(&s);
        let all = |v: Vec<String>| v.into_iter().map(r).collect();
        Self {
            issue_id: self.issue_id,
            run_id: self.run_id,
            done: all(self.done),
            pending: all(self.pending),
            decisions: all(self.decisions),
            files_touched: all(self.files_touched),
            next_step: r(self.next_step),
            blockers: all(self.blockers),
            budget_used: self.budget_used,
            retry: self.retry.map(|p| p.redacted(env)),
        }
    }
}

/// Reintento en un wake nuevo, nunca dentro de la corrida (el cache no viaja entre
/// proveedores, ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPlan {
    /// Motivo de la falla transitoria (`overloaded`, `server_error`).
    pub reason: String,
    /// Perfil del wake siguiente: el `fallback_profile` del rol o el mismo.
    pub profile: String,
    /// `retry-after` del proveedor, si lo informó. La CLI de Claude Code no lo expone hoy.
    pub retry_after_secs: Option<u64>,
}

/// Espera antes del reintento `n` (0 = primero): 30 s, 2 min, 8 min... con tope.
const BACKOFF_BASE_SECS: u64 = 30;
const BACKOFF_FACTOR: u64 = 4;
const BACKOFF_CAP_SECS: u64 = 15 * 60;
/// Hasta un 20 % más, para que los jobs que chocaron a la vez no vuelvan juntos.
const BACKOFF_JITTER: f64 = 0.2;

impl RetryPlan {
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        Self {
            reason: env.redact(&self.reason),
            profile: self.profile,
            retry_after_secs: self.retry_after_secs,
        }
    }

    /// Cuándo puede volver el job: backoff exponencial con jitter (`jitter` en [0, 1)) y nunca
    /// antes del `retry-after` del proveedor.
    pub fn backoff(&self, attempt: u32, jitter: f64) -> Duration {
        let exp = BACKOFF_FACTOR.saturating_pow(attempt);
        let base = BACKOFF_BASE_SECS.saturating_mul(exp).min(BACKOFF_CAP_SECS);
        let jittered =
            Duration::from_secs(base).mul_f64(1.0 + BACKOFF_JITTER * jitter.clamp(0.0, 1.0));
        let floor = Duration::from_secs(self.retry_after_secs.unwrap_or(0));
        jittered.max(floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(retry_after_secs: Option<u64>) -> RetryPlan {
        RetryPlan {
            reason: "overloaded".into(),
            profile: "p".into(),
            retry_after_secs,
        }
    }

    #[test]
    fn backoff_grows_exponentially_with_a_cap() {
        let secs = |n| plan(None).backoff(n, 0.0).as_secs();
        assert_eq!(
            [secs(0), secs(1), secs(2), secs(3), secs(30)],
            [30, 120, 480, 900, 900]
        );
    }

    #[test]
    fn jitter_adds_at_most_twenty_percent() {
        assert_eq!(plan(None).backoff(0, 0.999_999).as_secs(), 35);
        assert_eq!(plan(None).backoff(0, 5.0).as_secs(), 36);
    }

    #[test]
    fn retry_after_from_the_provider_is_a_floor() {
        assert_eq!(plan(Some(600)).backoff(0, 0.0).as_secs(), 600);
        assert_eq!(plan(Some(10)).backoff(1, 0.0).as_secs(), 120);
    }
}
