use std::fmt;
use std::path::PathBuf;

use ak_domain::{RunId, RunState};

use crate::capabilities::Capabilities;
use crate::env::SandboxEnv;
use crate::factory::ProfileSpec;
use crate::kinds::{HarnessKind, ProviderKind};
use crate::usage::RunUsage;

/// Puerto de ejecución (`docs/ARCHITECTURE.md §8.3`). Lo implementa [`crate::Profile`].
pub trait ExecutionPort {
    fn capabilities(&self) -> Capabilities;
    /// Nunca falla sin resultado: los errores son un [`RunOutcome::Failed`] con el uso que
    /// se alcanzó a medir, para que siempre haya asiento (invariante 3).
    fn run(&self, request: &RunRequest) -> RunResult;
}

/// Lado "abstracción" del Bridge: conduce el loop del agente.
pub trait Harness: Send + Sync {
    fn kind(&self) -> HarnessKind;
    fn capabilities(&self) -> Capabilities;
    fn run(
        &self,
        spec: &ProfileSpec,
        provider: &dyn ProviderAdapter,
        request: &RunRequest,
    ) -> RunResult;
}

/// Lado "implementación" del Bridge: quién sirve el modelo y cómo se paga.
pub trait ProviderAdapter: Send + Sync {
    fn kind(&self) -> ProviderKind;
    fn capabilities(&self) -> Capabilities;
    /// Ajusta el entorno del agente para este proveedor (p. ej. quita claves de API).
    fn prepare_env(&self, env: &mut SandboxEnv);
    /// Costo que informa el proveedor y que manda sobre la tabla de precios (0 en tarifa
    /// plana). `None`: se valoriza con la tabla.
    fn provider_cost_micros(&self) -> Option<u64>;
    /// Qué hacer con el rol después de una corrida (p. ej. pausarlo si se agotó la cuota).
    fn directive_for(&self, role: &str, outcome: &RunOutcome) -> Option<RoleDirective>;
    /// Verificación al arrancar el worker.
    fn health_check(&self, profile: &str) -> Result<(), HealthError>;
}

/// Pedido de una corrida. Rutas absolutas dentro del sandbox.
#[derive(Debug, Clone)]
pub struct RunRequest {
    pub run_id: RunId,
    pub cwd: PathBuf,
    /// L0 + L1: reemplaza el system prompt de la CLI.
    pub system_prompt_file: PathBuf,
    /// L2: tarea, handoff y contexto del wake.
    pub append_system_prompt_file: Option<PathBuf>,
    /// Settings explícitos (hooks de RTK y del PEP). Los de usuario/proyecto no se cargan.
    pub settings_file: PathBuf,
    pub mcp_config: Option<PathBuf>,
    /// Instrucción de la tarea. Va por stdin, no por argumentos.
    pub task: String,
    pub resume_session: Option<String>,
    pub env: SandboxEnv,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Completed,
    /// Se alcanzó `--max-turns`. La corrida termina `finished` y el siguiente wake sigue con
    /// handoff (E4-S4).
    MaxTurns,
    Failed(FailureKind),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureKind {
    /// No se pudo lanzar el proceso.
    Spawn { message: String },
    /// La CLI no tiene credenciales válidas.
    NotLoggedIn { message: String },
    /// Límite de uso agotado (suscripción o cuota). `resets_at` en segundos epoch.
    UsageLimit {
        resets_at: Option<i64>,
        limit_type: Option<String>,
        message: String,
    },
    /// Error de API distinto de límite o login (`overloaded`, `server_error`, ...).
    Api { code: String, message: String },
    /// Resultado de error de la CLI (`error_during_execution`, `error_max_budget_usd`, ...).
    Execution {
        subtype: String,
        errors: Vec<String>,
    },
    /// Una línea de stdout no es un evento stream-json válido.
    CorruptOutput { line: usize, excerpt: String },
    /// El proceso terminó sin evento `result`.
    MissingResult {
        exit_code: Option<i32>,
        stderr_tail: String,
    },
}

impl FailureKind {
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Spawn { .. } => "spawn_failed",
            Self::NotLoggedIn { .. } => "not_logged_in",
            Self::UsageLimit { .. } => "usage_limit",
            Self::Api { .. } => "api_error",
            Self::Execution { .. } => "execution_error",
            Self::CorruptOutput { .. } => "corrupt_output",
            Self::MissingResult { .. } => "missing_result",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    pub outcome: RunOutcome,
    pub session_id: Option<String>,
    pub num_turns: Option<u32>,
    pub usage: RunUsage,
    /// Indicación para el rol que emitió el proveedor (E4-S5).
    pub directive: Option<RoleDirective>,
}

impl RunResult {
    /// Estado terminal de la corrida y motivo (`docs/ARCHITECTURE.md §6`).
    pub fn terminal_state(&self) -> (RunState, &'static str) {
        match &self.outcome {
            RunOutcome::Completed => (RunState::Finished, "completed"),
            RunOutcome::MaxTurns => (RunState::Finished, "max_turns"),
            RunOutcome::Failed(kind) => (RunState::Failed, kind.reason()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseReason {
    SubscriptionQuota,
}

impl PauseReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SubscriptionQuota => "subscription_quota",
        }
    }
}

/// Notificación a emitir por el canal (E7-S3). El texto no lleva datos sensibles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub kind: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleDirective {
    /// El rol pasa a `paused` hasta `resets_at` (o hasta un reset manual).
    Pause {
        role: String,
        reason: PauseReason,
        resets_at: Option<i64>,
        notification: Notification,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HealthError {
    #[error("perfil {profile}: la CLI no tiene login; ejecutar `claude auth login` en el worker")]
    NotLoggedIn { profile: String },
    #[error(
        "perfil {profile}: la CLI está autenticada con {auth_method:?}, no con la suscripción (claude.ai)"
    )]
    NotSubscription {
        profile: String,
        auth_method: String,
    },
    #[error("perfil {profile}: no se pudo verificar el login: {message}")]
    Probe { profile: String, message: String },
}

impl fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Completed => f.write_str("completed"),
            Self::MaxTurns => f.write_str("max_turns"),
            Self::Failed(kind) => f.write_str(kind.reason()),
        }
    }
}
