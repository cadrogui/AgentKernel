use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;

use ak_domain::{RunId, RunState};

use crate::capabilities::Capabilities;
use crate::declared::{Checkpoint, Declared};
use crate::env::SandboxEnv;
use crate::factory::ProfileSpec;
use crate::handoff::{Handoff, RetryPlan};
use crate::kinds::{HarnessKind, ProviderKind};
use crate::launcher::{Mount, SandboxHandle};
use crate::usage::{RunUsage, TurnUsage};

/// Puerto de ejecución (`docs/ARCHITECTURE.md §8.3`). Lo implementa [`crate::Profile`].
pub trait ExecutionPort {
    fn capabilities(&self) -> Capabilities;
    /// Nunca falla sin resultado: los errores son un [`RunOutcome::Failed`] con el uso que
    /// se alcanzó a medir, para que siempre haya asiento (invariante 3).
    fn run(&self, request: &RunRequest) -> RunResult;
}

impl<P: ExecutionPort + ?Sized> ExecutionPort for &P {
    fn capabilities(&self) -> Capabilities {
        (**self).capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        (**self).run(request)
    }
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
    /// Si una credencial del broker puede llegar al proceso con este nombre. Por defecto, nunca
    /// uno que cambie de proveedor, de credencial o de endpoint (`ANTHROPIC_*`, ...), aunque el
    /// catálogo ya los prohíba: una corrida por suscripción no puede terminar facturando por
    /// token (ADR-0059).
    fn admits_credential(&self, name: &str) -> bool {
        !crate::subscription::is_blocked(name)
    }
    /// Costo que informa el proveedor y que manda sobre la tabla de precios (0 en tarifa
    /// plana). `None`: se valoriza con la tabla.
    fn provider_cost_micros(&self) -> Option<u64>;
    /// Reclasifica el resultado con lo que solo sabe el proveedor. P. ej. un 429 sin señal
    /// de cuota es cuota agotada solo en la suscripción.
    fn refine_outcome(&self, outcome: RunOutcome) -> RunOutcome {
        outcome
    }
    /// Qué hacer con el rol después de una corrida (p. ej. pausarlo si se agotó la cuota).
    fn directive_for(&self, role: &str, outcome: &RunOutcome) -> Option<RoleDirective>;
    /// Verificación al arrancar el worker.
    fn health_check(&self, profile: &str) -> Result<(), HealthError>;
}

/// Identidad git del agente para commits hechos dentro del sandbox (H40, ADR-0074).
/// No es un secreto (no entra al redactor ni viaja en [`RunRequest::env`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitIdentity {
    pub name: String,
    pub email: String,
}

/// Valida el slug de un rol (`^[a-z0-9][a-z0-9_-]{0,62}$`), compartido entre `GitIdentity`
/// (ADR-0074) y `[planning].target_roles` (RH-22).
pub(crate) fn is_valid_role_slug(role: &str) -> bool {
    let bytes = role.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

impl GitIdentity {
    /// Construye la identidad para un rol: `AgentKernel (<rol>)` y `<rol>@agents.agentkernel.local`.
    /// Devuelve `None` si `role` no cumple `^[a-z0-9][a-z0-9_-]{0,62}$`, para evitar caracteres
    /// problemáticos (`<`, `>`, espacios, saltos de línea) en el entorno de `git`.
    pub fn for_role(role: &str) -> Option<Self> {
        if !is_valid_role_slug(role) {
            return None;
        }
        Some(Self {
            name: format!("AgentKernel ({role})"),
            email: format!("{role}@agents.agentkernel.local"),
        })
    }

    /// Los cuatro pares nombre-valor que fijan autor y committer en `git`.
    pub fn env_vars(&self) -> [(&'static str, &str); 4] {
        [
            ("GIT_AUTHOR_NAME", self.name.as_str()),
            ("GIT_AUTHOR_EMAIL", self.email.as_str()),
            ("GIT_COMMITTER_NAME", self.name.as_str()),
            ("GIT_COMMITTER_EMAIL", self.email.as_str()),
        ]
    }
}

/// Pedido de una corrida. `cwd` y los archivos son rutas absolutas tal como las ve el proceso
/// (en Docker, del contenedor); `mounts` dice de dónde salen en el host.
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
    /// Herramientas que la corrida declara y permite (`--tools` y `--allowedTools`): el plan de
    /// herramientas del rol para la capacidad del perfil (E10-S3, ADR-0066), no `tools` entero.
    pub tools: Vec<String>,
    /// Las de `tools` que viajan diferidas (`defer_loading`) en un perfil con búsqueda de
    /// herramientas (ADR-0066 §6). La CLI no las distingue: las declara todas.
    pub deferred_tools: Vec<String>,
    /// PEP en el host del loop propio (E11-S1, ADR-0069): `policies_dir` y `log_file` son rutas
    /// del host; `cwd`, la del agente. Sin él, el loop propio no ejecuta ninguna herramienta. La
    /// CLI usa el hook de sus settings (ADR-0045) e ignora este campo.
    pub pep: Option<ak_policy::pep::PepConfig>,
    /// Hook de RTK tal como lo ve el sandbox (solo en docker, ADR-0029). Lo usa el loop propio
    /// para el `Bash` de sus herramientas; la CLI lo lee de sus settings.
    pub rtk_hook: Option<PathBuf>,
    /// Instrucción de la tarea. Va por stdin, no por argumentos.
    pub task: String,
    pub resume_session: Option<String>,
    pub env: SandboxEnv,
    /// Credenciales que emitió el broker para la corrida (E3-S2, ADR-0048): llegan al proceso
    /// después del filtro del proveedor (su nombre ya pasó la lista negra del catálogo) y
    /// redactan todo texto igual que `env`. Nunca van a un archivo ni al spool.
    pub credentials: SandboxEnv,
    /// Identidad git para commits del agente (H40, ADR-0074). Se inyecta después de
    /// `prepare_env` y de `credentials` sin entrar al redactor.
    pub git_identity: Option<GitIdentity>,
    /// Tope de tiempo de la corrida. Al vencer se mata el grupo de procesos completo y la
    /// corrida termina `Failed(Timeout)` con el uso medido hasta ese momento.
    pub timeout: Duration,
    /// Aborto externo: el worker la activa si pierde el lease. El arnés mata el grupo de
    /// procesos y la corrida termina `Failed(Cancelled)` con el uso medido hasta ahí.
    pub cancel: CancelFlag,
    /// Spool local de la corrida (ADR-0018), en el host y fuera del sandbox: el arnés deja
    /// `stream.jsonl` (stdout redactado, línea a línea, a medida que llega) para poder
    /// reconstruir el uso si el worker muere. Es también la traza de la corrida (E3-S5).
    pub spool_dir: Option<PathBuf>,
    /// Topes de tamaño de la traza del spool (por línea y total, ADR-0028).
    pub trace_limits: crate::trace::TraceLimits,
    /// Directorios del host visibles en el sandbox (vacío en modo host).
    pub mounts: Vec<Mount>,
    /// Aviso con lo que hay que matar, apenas se lanza el proceso: el worker lo guarda en
    /// `runs` para que la recuperación lo lea de la base (ADR-0019, deuda R2).
    pub on_spawn: Option<Sender<SandboxHandle>>,
    /// Aviso de cada turno del loop principal apenas cierra, con su uso redactado. Lo usa la
    /// guarda de presupuesto para cortar antes del turno siguiente (ADR-0030).
    pub on_turn: Option<Sender<TurnUsage>>,
    /// Aviso de cada `AK-CHECKPOINT` aceptado apenas llega, ya redactado y acotado (E7-S7): el
    /// worker lo guarda y lo publica mientras la corrida sigue.
    pub on_checkpoint: Option<Sender<Checkpoint>>,
    /// Separación mínima entre checkpoints aceptados: [`crate::CHECKPOINT_MIN_INTERVAL`] salvo en
    /// tests. El tope por corrida y el de caracteres no se configuran.
    pub checkpoint_interval: Duration,
}

impl RunRequest {
    /// Entorno con el que se redacta todo texto del proceso: el del pedido más las credenciales
    /// (invariante 5).
    pub fn redactor(&self) -> SandboxEnv {
        let mut all = self.env.clone();
        for (name, value) in self.credentials.iter() {
            all.set(name, value);
        }
        all
    }
}

/// Bandera de aborto compartida entre el worker (async) y el arnés (síncrono).
#[derive(Debug, Clone, Default)]
pub struct CancelFlag {
    own: Arc<AtomicBool>,
    ancestors: Vec<Arc<AtomicBool>>,
}

impl CancelFlag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.own.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.own.load(Ordering::SeqCst) || self.ancestors.iter().any(|a| a.load(Ordering::SeqCst))
    }

    /// Bandera que se activa con esta o por su cuenta, sin activar esta: un decorador corta
    /// la corrida sin que el worker crea que perdió el lease (ADR-0030).
    pub fn child(&self) -> Self {
        let mut ancestors = self.ancestors.clone();
        ancestors.push(Arc::clone(&self.own));
        Self {
            own: Arc::default(),
            ancestors,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    Completed,
    /// Se alcanzó `--max-turns`. La corrida termina `finished` y el siguiente wake sigue con
    /// handoff (E4-S4).
    MaxTurns,
    /// La guarda de presupuesto cortó la corrida al cerrar un turno, o no la dejó empezar
    /// (ADR-0030). La corrida termina `aborted_budget` y el issue queda `paused`.
    AbortedBudget,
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
    /// 429 o `error: rate_limit` sin señal explícita de cuota. El proveedor decide si es
    /// cuota agotada (`ProviderAdapter::refine_outcome`).
    RateLimited { message: String },
    /// Venció `RunRequest::timeout`; se mató el grupo de procesos.
    Timeout { after_ms: u64 },
    /// Abortada desde afuera (`RunRequest::cancel`, p. ej. lease perdido); se mató el grupo.
    Cancelled { after_ms: u64 },
    /// El kernel mató un proceso del sandbox por exceder el tope de memoria (ADR-0019).
    OutOfMemory { after_ms: u64 },
    /// Error de API distinto de límite o login (`overloaded`, `server_error`, ...).
    Api { code: String, message: String },
    /// Resultado de error de la CLI (`error_during_execution`, `error_max_budget_usd`, ...).
    Execution {
        subtype: String,
        errors: Vec<String>,
    },
    /// El driver entró en pánico; lo atrapó la medición (ADR-0030).
    DriverPanic { message: String },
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
            Self::RateLimited { .. } => "rate_limited",
            Self::Timeout { .. } => "timeout",
            Self::Cancelled { .. } => "cancelled",
            Self::OutOfMemory { .. } => "oom",
            Self::Api { .. } => "api_error",
            Self::Execution { .. } => "execution_error",
            Self::DriverPanic { .. } => "driver_panic",
            Self::CorruptOutput { .. } => "corrupt_output",
            Self::MissingResult { .. } => "missing_result",
        }
    }

    /// Redacta con `env` todo texto que vino del proceso (invariante 5).
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        let r = |s: String| env.redact(&s);
        match self {
            Self::Spawn { message } => Self::Spawn {
                message: r(message),
            },
            Self::NotLoggedIn { message } => Self::NotLoggedIn {
                message: r(message),
            },
            Self::UsageLimit {
                resets_at,
                limit_type,
                message,
            } => Self::UsageLimit {
                resets_at,
                limit_type: limit_type.map(r),
                message: r(message),
            },
            Self::RateLimited { message } => Self::RateLimited {
                message: r(message),
            },
            Self::Timeout { after_ms } => Self::Timeout { after_ms },
            Self::Cancelled { after_ms } => Self::Cancelled { after_ms },
            Self::OutOfMemory { after_ms } => Self::OutOfMemory { after_ms },
            Self::Api { code, message } => Self::Api {
                code: r(code),
                message: r(message),
            },
            Self::Execution { subtype, errors } => Self::Execution {
                subtype: r(subtype),
                errors: errors.into_iter().map(r).collect(),
            },
            Self::DriverPanic { message } => Self::DriverPanic {
                message: r(message),
            },
            Self::CorruptOutput { line, excerpt } => Self::CorruptOutput {
                line,
                excerpt: r(excerpt),
            },
            Self::MissingResult {
                exit_code,
                stderr_tail,
            } => Self::MissingResult {
                exit_code,
                stderr_tail: r(stderr_tail),
            },
        }
    }
}

impl RunOutcome {
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        match self {
            Self::Completed => Self::Completed,
            Self::MaxTurns => Self::MaxTurns,
            Self::AbortedBudget => Self::AbortedBudget,
            Self::Failed(kind) => Self::Failed(kind.redacted(env)),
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
    /// Nota de traspaso para el wake siguiente (`ARCHITECTURE.md §8.4`). Hoy la escriben las
    /// capas que cortan la corrida (presupuesto, reintento); E4-S4 la genera siempre.
    pub handoff: Option<Handoff>,
    /// La corrida se reintenta en un wake nuevo (nunca dentro de esta corrida).
    pub retry: Option<RetryPlan>,
    /// Pregunta de `AK-NEEDS-HUMAN: <pregunta>` en el texto final del agente (ADR-0034 §4):
    /// dato de terceros, redactado y acotado. Si el rol no lo permite, se ignora y se cuenta.
    pub needs_human: Option<String>,
    /// Texto final (`result.result`) de una corrida que no terminó en error, redactado y
    /// acotado a [`crate::MAX_FINAL_TEXT_BYTES`] (E8-S4: la salida estructurada del planner). Dato
    /// del agente: quien lo lea lo valida antes de usarlo.
    pub final_text: Option<String>,
    /// Checkpoints y estado final que declaró el agente (E7-S7, ADR-0053): dato de terceros,
    /// redactado y acotado. El estado solo sale del texto final de una corrida sin error.
    pub declared: Declared,
}

impl RunResult {
    /// Estado terminal de la corrida y motivo (`docs/ARCHITECTURE.md §6`).
    pub fn terminal_state(&self) -> (RunState, &'static str) {
        match &self.outcome {
            RunOutcome::Completed => (RunState::Finished, "completed"),
            RunOutcome::MaxTurns => (RunState::Finished, "max_turns"),
            RunOutcome::AbortedBudget => (RunState::AbortedBudget, "aborted_budget"),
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
            Self::AbortedBudget => f.write_str("aborted_budget"),
            Self::Failed(kind) => f.write_str(kind.reason()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_identity_for_role_formats_valid_roles() {
        let id = GitIdentity::for_role("dev").expect("rol válido");
        assert_eq!(id.name, "AgentKernel (dev)");
        assert_eq!(id.email, "dev@agents.agentkernel.local");
        assert_eq!(
            id.env_vars(),
            [
                ("GIT_AUTHOR_NAME", "AgentKernel (dev)"),
                ("GIT_AUTHOR_EMAIL", "dev@agents.agentkernel.local"),
                ("GIT_COMMITTER_NAME", "AgentKernel (dev)"),
                ("GIT_COMMITTER_EMAIL", "dev@agents.agentkernel.local"),
            ]
        );

        let max_len = format!("a{}", "b0_-".repeat(15) + "xy");
        assert_eq!(max_len.len(), 63);
        let id63 = GitIdentity::for_role(&max_len).expect("63 bytes válidos");
        assert_eq!(id63.name, format!("AgentKernel ({max_len})"));
        assert_eq!(id63.email, format!("{max_len}@agents.agentkernel.local"));

        assert!(GitIdentity::for_role("0").is_some());
        assert!(GitIdentity::for_role("sre_on-call-2").is_some());
    }

    #[test]
    fn git_identity_for_role_rejects_invalid_roles() {
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "Dev",
            "DEV",
            "dev ops",
            "dev<1>",
            "dev>1",
            "dev\nops",
            "-dev",
            "_dev",
            "dev.ops",
            too_long.as_str(),
        ] {
            assert_eq!(GitIdentity::for_role(bad), None, "debió rechazar {bad:?}");
        }
    }
}
