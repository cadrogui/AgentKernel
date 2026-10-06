//! Nota de traspaso entre wakes (Memento, `docs/ARCHITECTURE.md §8.4`).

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
}

impl RetryPlan {
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        Self {
            reason: env.redact(&self.reason),
            profile: self.profile,
        }
    }
}
