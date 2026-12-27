#![forbid(unsafe_code)]
//! Plano de ejecución: puerto de ejecución y Bridge arnés × proveedor (E4-S1, ADR-0006),
//! arnés Claude Code CLI (E4-S2), decoradores del puerto (E4-S3, ADR-0030) y proveedor
//! "suscripción" (E4-S5).
//!
//! Toda corrida devuelve un [`RunResult`] con su uso, aunque falle. Fuera de los tests, se
//! corre a través de [`ExecutionStack`], cuyo [`MeteringDecorator`] lo convierte en asientos
//! con [`ledger_drafts`] y los entrega a un [`LedgerSink`] (invariante 3). Las credenciales viajan solo en [`SandboxEnv`],
//! nunca en argumentos, prompts ni logs (invariante 5).

#[cfg(all(feature = "mutation-testing", not(debug_assertions)))]
compile_error!("la feature `mutation-testing` saca la medición de la pila: solo para tests");

mod anthropic_api;
mod capabilities;
mod claude_cli;
mod declared;
mod decorators;
mod env;
mod factory;
mod handoff;
mod kinds;
mod launcher;
mod own_loop;
mod port;
mod subscription;
mod trace;
mod usage;

pub use anthropic_api::{API_KEY_CREDENTIAL_KIND, API_KEY_ENV, AnthropicApiAdapter};
pub use capabilities::{CacheBreakpoints, Capabilities, PromptLayer};
pub use claude_cli::{ClaudeCodeCli, TOOL_SEARCH_ENV, usage_from_stream};
pub use declared::{
    CHECKPOINT_MARKER, CHECKPOINT_MAX_CHARS, CHECKPOINT_MAX_PER_RUN, CHECKPOINT_MIN_INTERVAL,
    Checkpoint, Declared, DeclaredStatus, STATUS_MARKER, STATUS_MAX_CHARS, StatusLine,
};
pub use decorators::{
    BudgetGate, BudgetGuardDecorator, BudgetScope, ExecutionStack, HandoffDecorator, Layers,
    LedgerSink, LedgerStatus, MeteredRun, MeteringDecorator, RedactionDecorator, RetryDecorator,
    StackDeps, TelemetryDecorator, Unlimited,
};
pub use env::{MIN_REDACTED_LEN, SandboxEnv, redactable};
pub use factory::{
    DEFAULT_MAX_READ_LINES, FactoryConfig, FactoryError, MAX_ROLE_CREDENTIALS, Profile,
    ProfileFactory, ProfileSpec, Role, RoleAgent, RoleBreaker, RolePlanning,
};
pub use handoff::{
    HANDOFF_MAX_ITEM_CHARS, HANDOFF_MAX_ITEMS, HANDOFF_MAX_SUMMARY_CHARS, HANDOFF_MAX_TOKENS,
    Handoff, RetryPlan, TranscriptNotes, retry_backoff,
};
pub use kinds::{HarnessKind, ProviderKind};
pub use launcher::{
    API_KEY_MAX_BYTES, API_KEY_RELAY_ENV, ApiKey, HostLauncher, Invocation, Launcher, Mount,
    OAUTH_FD_TRAMPOLINE, OAUTH_RELAY_ENV, OAUTH_TOKEN_MAX_BYTES, OAuthToken, SandboxExit,
    SandboxHandle, SandboxNetwork, kill_group,
};
pub use own_loop::{
    ANTHROPIC_VERSION, DEFAULT_API_URL, DEFAULT_PERL, OWN_LOOP_TOOL_SERVER, OWN_LOOP_TOOLS,
    OwnLoop, OwnLoopConfig, TOOL_SEARCH_NAME, TOOL_SEARCH_TYPE,
};
pub use port::{
    CancelFlag, ExecutionPort, FailureKind, GitIdentity, Harness, HealthError, Notification,
    PauseReason, ProviderAdapter, RoleDirective, RunOutcome, RunRequest, RunResult,
};
pub use subscription::{OAUTH_TOKEN_ENV, SubscriptionAdapter};

/// Tope del texto final que guarda el [`RunResult`] (E8-S4): un plan de 25 issues entra holgado.
pub const MAX_FINAL_TEXT_BYTES: usize = 64 * 1024;
pub use trace::{TRUNCATED_TYPE, TraceLimits};
pub use usage::{
    LedgerContext, READ_GUARD_MARKER, RtkGain, RunUsage, TokenCounts, TurnUsage, ledger_drafts,
};
