#![forbid(unsafe_code)]
//! Plano de ejecución: puerto de ejecución y Bridge arnés × proveedor (E4-S1, ADR-0006),
//! arnés Claude Code CLI (E4-S2) y proveedor "suscripción" (E4-S5).
//!
//! Toda corrida devuelve un [`RunResult`] con su uso, aunque falle, y [`ledger_drafts`] lo
//! convierte en asientos (invariante 3). Las credenciales viajan solo en [`SandboxEnv`],
//! nunca en argumentos, prompts ni logs (invariante 5).

mod capabilities;
mod claude_cli;
mod env;
mod factory;
mod kinds;
mod launcher;
mod port;
mod subscription;
mod trace;
mod usage;

pub use capabilities::{CacheBreakpoints, Capabilities, PromptLayer};
pub use claude_cli::{ClaudeCodeCli, usage_from_stream};
pub use env::SandboxEnv;
pub use factory::{FactoryConfig, FactoryError, Profile, ProfileFactory, ProfileSpec, Role};
pub use kinds::{HarnessKind, ProviderKind};
pub use launcher::{
    HostLauncher, Invocation, Launcher, Mount, SandboxExit, SandboxHandle, kill_group,
};
pub use port::{
    CancelFlag, ExecutionPort, FailureKind, Harness, HealthError, Notification, PauseReason,
    ProviderAdapter, RoleDirective, RunOutcome, RunRequest, RunResult,
};
pub use subscription::SubscriptionAdapter;
pub use trace::{TRUNCATED_TYPE, TraceLimits};
pub use usage::{LedgerContext, RtkGain, RunUsage, TokenCounts, TurnUsage, ledger_drafts};
