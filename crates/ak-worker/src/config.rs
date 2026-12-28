//! Configuración del worker desde el entorno. Las salvaguardas de gasto (ADR-0018) se
//! validan acá, antes de tocar la base: sin `AK_CLAUDE_BIN` explícito el worker no arranca.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use ak_domain::{
    FailoverPolicy, MAX_FAILOVER_RUNS_PER_HOLD, QuotaGate, TenantId, WindowThresholds,
};
use ak_drivers::{SandboxEnv, TraceLimits};
use ak_scheduler::{Bulkheads, DEFAULT_AGING_PER_MINUTE, RoleCachePolicy, TtlPolicy};
use ak_supervisor::{CLIENT_ENV, DockerSettings};
use uuid::Uuid;

pub const DEFAULT_MAX_RUNS_PER_DAY: u32 = 5;
/// Techo de `AK_MAX_RUNS_PER_DAY`: un valor mayor es casi seguro un error de tipeo.
pub const MAX_RUNS_PER_DAY_LIMIT: u32 = 1000;
const DEFAULT_LEDGER_RETRIES: u64 = 5;
const DEFAULT_LEDGER_RETRY_BASE_MS: u64 = 500;
const DEFAULT_RUN_TIMEOUT_SECS: u64 = 1800;
const DEFAULT_VERIFY_TIMEOUT_SECS: u64 = 300;
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 3600;
const DEFAULT_LEASE_TTL_SECS: u64 = 60;
const DEFAULT_LEASE_GRACE_SECS: u64 = 10;
const DEFAULT_POLL_INTERVAL_MS: u64 = 1000;
/// Cada cuánto sondea la parada de emergencia en corridas vivas (`AK_HALT_POLL_INTERVAL_MS`,
/// ADR-0075 §5).
pub const DEFAULT_HALT_POLL_INTERVAL_MS: u64 = 2000;
const MIN_HALT_POLL_INTERVAL_MS: u64 = 200;
const MAX_HALT_POLL_INTERVAL_MS: u64 = 10_000;
const DEFAULT_PRICES_FILE: &str = "policies/prices.toml";
const DEFAULT_QUOTA_POLICY_FILE: &str = "policies/quota.toml";
const DEFAULT_ROUTING_FILE: &str = "policies/routing.toml";
const DEFAULT_OBJECTIVES_RECOMPUTE_SECS: u64 = 3600;
const DEFAULT_SANDBOX_IMAGE: &str = "ak-sandbox:dev";
const DEFAULT_SANDBOX_CPUS: &str = "2";
const DEFAULT_SANDBOX_MEMORY: &str = "2g";
const DEFAULT_SANDBOX_PIDS: u64 = 512;
const DEFAULT_TRACE_RETENTION_DAYS: u64 = 30;
/// Piso del tope por línea: el marcador de recorte necesita lugar para el comienzo de la línea.
const MIN_TRACE_LINE_BYTES: u64 = 4096;
/// Techo de `AK_PRIORITY_AGING_PER_MIN` (con 1000 un minuto de espera vale una severidad).
const MAX_AGING_PER_MINUTE: u64 = 1000;
const DEFAULT_TTL_BATCH_WINDOW_SECS: u64 = 600;
const MAX_TTL_BATCH_WINDOW_SECS: u64 = 3600;
const DEFAULT_TTL_BATCH_MIN: u64 = 3;
const MAX_TTL_BATCH_MIN: u64 = 1000;
const DEFAULT_RESUME_MAX_CONTEXT_TOKENS: u64 = 60_000;
const DEFAULT_TOOL_MAX_CONCURRENCY: u64 = 2;
const MAX_TOOL_MAX_CONCURRENCY: u64 = 8;
const DEFAULT_TOOL_MAX_SECS: u64 = 3600;
const DEFAULT_TOOL_MAX_LOG_BYTES: u64 = 8 << 20;
const MIN_TOOL_MAX_LOG_BYTES: u64 = 4096;
const MAX_TOOL_MAX_LOG_BYTES: u64 = 64 << 20;
/// Margen sobre el plazo de una herramienta antes de que la base la dé por perdida.
pub const DEFAULT_TOOL_GRACE: Duration = Duration::from_secs(300);
const LONG_TOOLS_FILE: &str = "long_tools.toml";
const OWN_LOOP_FILE: &str = "own_loop.toml";
const MAX_RESUME_MAX_CONTEXT_TOKENS: u64 = 1_000_000;
pub const DEFAULT_REPO_GIT_TIMEOUT_SECS: u64 = 300;
const MIN_REPO_GIT_TIMEOUT_SECS: u64 = 10;
const MAX_REPO_GIT_TIMEOUT_SECS: u64 = 3600;
/// Intervalo mínimo por defecto entre wakes de revisión de un PR (`AK_PR_REVIEW_MIN_INTERVAL_SECS`,
/// ADR-0077 §4.5).
pub const DEFAULT_PR_REVIEW_MIN_INTERVAL_SECS: u64 = 300;
pub const MAX_PR_REVIEW_MIN_INTERVAL_SECS: u64 = 3600;
/// Plazo por defecto para esperar revisión humana en `awaiting_review`
/// (`AK_MERGE_REVIEW_TIMEOUT_SECS`, 24 horas; RH-17, ADR-0052).
pub const DEFAULT_MERGE_REVIEW_TIMEOUT_SECS: u64 = 24 * 3600;
/// Techo de `AK_MERGE_REVIEW_TIMEOUT_SECS` (90 días).
pub const MAX_MERGE_REVIEW_TIMEOUT_SECS: u64 = 90 * 24 * 3600;
/// Plazo por defecto para emitir el aviso único `pr_watch.stale` (`AK_PR_STALE_NOTIFY_SECS`,
/// 3 días; `0` apaga el aviso; ADR-0077 §4.6).
pub const DEFAULT_PR_STALE_NOTIFY_SECS: u64 = 259_200;
/// Techo de `AK_PR_STALE_NOTIFY_SECS` (90 días): un valor mayor es casi seguro un error de tipeo.
pub const MAX_PR_STALE_NOTIFY_SECS: u64 = 90 * 24 * 3600;
/// Largo máximo de `AK_WORKER_ID` (coincide con `verification_leases` y `link_issue_fingerprint`).
const MAX_WORKER_ID_CHARS: usize = 200;

/// Variable que siempre pasa del worker al agente. `HOME` no: cada corrida tiene el suyo,
/// vacío (`<run>/.home`), y el login llega por `CLAUDE_CODE_OAUTH_TOKEN` en `AK_AGENT_ENV`.
const BASE_AGENT_ENV: [&str; 1] = ["PATH"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error(
        "falta AK_CLAUDE_BIN: el worker no usa el `claude` del PATH por defecto; definir la ruta \
         del binario a propósito (el falso de los tests o la CLI real)"
    )]
    MissingClaudeBin,
    #[error("AK_CLAUDE_BIN debe ser una ruta absoluta: {0:?}")]
    RelativeClaudeBin(String),
    #[error("falta la variable de entorno {0}")]
    Missing(&'static str),
    #[error("valor inválido en {name}: {value:?}")]
    Invalid { name: &'static str, value: String },
    /// Variable de URL inválida: nunca incluye el valor porque puede traer credenciales embebidas.
    #[error("URL inválida en {name}")]
    InvalidUrl { name: &'static str },
    /// Token OAuth inválido: nunca incluye el valor ni su largo (ADR-0078 §6/§8).
    #[error(
        "valor inválido en CLAUDE_CODE_OAUTH_TOKEN: debe ser redactable (al menos 8 bytes, sin \
         comillas, barra invertida ni caracteres de control) y no superar 4096 bytes"
    )]
    InvalidOAuthToken,
}

/// Valida `CLAUDE_CODE_OAUTH_TOKEN` si está presente en el entorno del agente (ADR-0078 §6/§8):
/// debe ser redactable y no superar [`ak_drivers::OAUTH_TOKEN_MAX_BYTES`]. El error nunca incluye
/// el valor ni su largo.
pub fn validate_oauth_token(env: &SandboxEnv) -> Result<(), ConfigError> {
    if let Some(token) = env.get(ak_drivers::OAUTH_TOKEN_ENV)
        && (!ak_drivers::redactable(token) || token.len() > ak_drivers::OAUTH_TOKEN_MAX_BYTES)
    {
        return Err(ConfigError::InvalidOAuthToken);
    }
    Ok(())
}

/// Dónde corre la CLI de cada corrida (ADR-0019, `AK_SANDBOX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxMode {
    /// Proceso del host con `HOME` y entorno aislados (ADR-0018). No es una frontera de
    /// seguridad: mismo uid que el worker.
    Host,
    /// Un contenedor por corrida (E3-S1).
    Docker(DockerSettings),
}

/// Herramientas largas en background (E3-S4, ADR-0057).
#[derive(Debug, Clone)]
pub struct ToolSettings {
    /// Tabla de `AK_LONG_TOOLS_FILE` (por defecto `<AK_POLICIES_DIR>/long_tools.toml`, opcional
    /// y protegida). Vacía: nada corre en background. Solo vale en `AK_SANDBOX=docker` (PEP).
    pub long_tools: ak_policy::long_tools::LongTools,
    /// Herramientas simultáneas de este worker (`AK_TOOL_MAX_CONCURRENCY`, 2, 1..8); las demás
    /// esperan en cola.
    pub max_concurrency: usize,
    /// Tope del plazo de cualquier herramienta (`AK_TOOL_MAX_SECS`, 3600, 1..7200).
    pub max_timeout: Duration,
    /// Tope del log completo, recortado en origen (`AK_TOOL_MAX_LOG_BYTES`, 8 MiB, 4 KiB..64 MiB).
    pub max_log_bytes: u64,
    /// Margen antes de darla por perdida si el worker no informa ([`DEFAULT_TOOL_GRACE`]; sin
    /// variable de entorno, solo los tests lo bajan).
    pub grace: Duration,
}

impl Default for ToolSettings {
    fn default() -> Self {
        Self {
            long_tools: ak_policy::long_tools::LongTools::default(),
            max_concurrency: 2,
            max_timeout: Duration::from_secs(DEFAULT_TOOL_MAX_SECS),
            max_log_bytes: DEFAULT_TOOL_MAX_LOG_BYTES,
            grace: DEFAULT_TOOL_GRACE,
        }
    }
}

/// Configuración completa del worker. Sin `Debug`: `agent_env` puede llevar credenciales.
#[derive(Clone)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub tenant: TenantId,
    pub claude_bin: PathBuf,
    pub roles_dir: PathBuf,
    /// Cada corrida trabaja en `<workspaces_dir>/<run_id>`, que se crea vacío.
    pub workspaces_dir: PathBuf,
    pub prices_file: PathBuf,
    /// Tabla de ruteo (`AK_ROUTING_FILE`, E2-S1; por defecto `policies/routing.toml`, D4). Sin
    /// ella (solo tests que arman la config a mano) el worker no enruta eventos: solo corre lo
    /// que ya es un issue (provisional, como las pasadas del scheduler).
    pub routing_file: Option<PathBuf>,
    /// Tabla del router de modelos (`AK_MODEL_ROUTING_FILE`, E11-S2, ADR-0072). Sin ella el
    /// router está apagado y cada corrida usa el perfil de siempre.
    pub model_routing_file: Option<PathBuf>,
    /// `git_sha` de la tabla de precios que se congela en cada asiento (ADR-0010).
    pub price_version: String,
    /// Tope de corridas por día UTC (todas las de la base, de cualquier worker).
    pub max_runs_per_day: u32,
    /// Tope de cada corrida si el rol no declara `run_timeout_secs`.
    pub default_run_timeout: Duration,
    pub verify_timeout: Duration,
    /// API de GitHub del verificador `github_checks` (`AK_GITHUB_API_URL`, por defecto
    /// `https://api.github.com`; los tests apuntan a un falso local).
    pub github_api_url: String,
    /// Token de solo lectura de checks (`AK_GITHUB_TOKEN`, opcional). Secreto: nunca se loguea.
    pub github_token: Option<String>,
    /// API v4 de GitLab del verificador `gitlab_checks` (`AK_GITLAB_API_URL`, por defecto
    /// `https://gitlab.com/api/v4`; los tests apuntan a un falso local). E12-S1.
    pub gitlab_api_url: String,
    /// Token de solo lectura (`read_api`) de GitLab (`AK_GITLAB_TOKEN`, opcional). Secreto.
    pub gitlab_token: Option<String>,
    /// Cada cuánto se vuelve a consultar un CI sin terminar (`AK_CI_POLL_SECS`, 15).
    pub ci_poll_interval: Duration,
    /// Logins de la identidad del agente en la forja (`AK_GITHUB_SELF_LOGINS`, los mismos que
    /// ingress): su aprobación de un PR nunca cuenta como revisión humana (E8-S5).
    pub github_self_logins: Vec<String>,
    /// Ids de las apps de GitHub de la plataforma (`AK_GITHUB_SELF_APP_IDS`, los mismos que
    /// ingress): un check requerido atado a una de ellas lo podría crear el propio agente con su
    /// token, así que un rol así no arranca (E8-S8).
    pub github_self_app_ids: Vec<u64>,
    /// Cuánto después de que termina la corrida puede llegar el webhook de un push suyo
    /// (`AK_PUSH_WEBHOOK_GRACE_SECS`, 300): la ventana de los pushes propios es
    /// `[started_at, ended_at + gracia]` (E8-S8).
    pub push_webhook_grace: Duration,
    /// Tope para que llegue el webhook del merge una vez que la forja lo aceptó
    /// (`AK_MERGE_CONFIRM_TIMEOUT_SECS`, 1800); vencido, el issue queda bloqueado.
    pub merge_confirm_timeout: Duration,
    /// Tope para esperar revisión humana en `awaiting_review` (`AK_MERGE_REVIEW_TIMEOUT_SECS`,
    /// 86400 = 24 h, techo 90 días; RH-17). Al vencer emite `merge.review_timeout` y bloquea el
    /// issue con motivo `review_timeout` sin mergear.
    pub merge_review_timeout: Duration,
    /// Cada cuánto se revisa un merge en espera (`AK_MERGE_POLL_SECS`, 15; solo base).
    pub merge_poll_interval: Duration,
    /// Intervalo mínimo entre wakes de revisión y ventana de agrupación para PRs en espera
    /// (`AK_PR_REVIEW_MIN_INTERVAL_SECS`, 300, 0..=3600; ADR-0077 §4.5).
    pub pr_review_min_interval: Duration,
    /// Plazo para emitir el aviso único `pr_watch.stale` (`AK_PR_STALE_NOTIFY_SECS`, 259200 =
    /// 3 días; `0` lo apaga → `None`; techo 90 días; ADR-0077 §4.6).
    pub pr_stale_notify: Option<Duration>,
    pub lease_ttl: Duration,
    pub lease_grace: Duration,
    pub poll_interval: Duration,
    /// Cada cuánto sondea la parada de emergencia en corridas vivas (`AK_HALT_POLL_INTERVAL_MS`,
    /// 2000 ms, acotado 200..=10000 ms; ADR-0075 §5). Los tests pueden bajarlo en `WorkerConfig`.
    pub halt_poll_interval: Duration,
    /// Reintentos del asiento antes de dejarlo en el spool, con espera `base × 2ⁿ`.
    pub ledger_retries: u32,
    pub ledger_retry_base: Duration,
    /// Entorno del agente: `PATH` y las variables de `AK_AGENT_ENV` (`HOME` lo pone cada
    /// corrida).
    pub agent_env: SandboxEnv,
    /// Nombres extra de la lista blanca del proveedor (los de `AK_AGENT_ENV`).
    pub allowed_env: Vec<String>,
    /// Fuente Prometheus de los KR (`AK_PROMETHEUS_URL`, E8-S3); sin ella esos KR quedan con
    /// error.
    pub prometheus_url: Option<String>,
    /// Cada cuánto se recomputan todos los objetivos activos (`AK_OBJECTIVES_RECOMPUTE_SECS`,
    /// por defecto una hora). Además, cada corrida recomputa el objetivo de su issue.
    pub objectives_interval: Duration,
    /// Paquete de incidente (E12-S2, ADR-0070): Loki para los errores de log (`AK_LOKI_URL`) y
    /// su consulta (`AK_ENRICH_LOKI_QUERY`, con `{service}`); Prometheus es `prometheus_url`.
    pub loki_url: Option<String>,
    pub enrich_loki_query: Option<String>,
    /// Timeout de cada llamada externa y plazo total (`AK_ENRICH_CALL_TIMEOUT_MS`, 4000;
    /// `AK_ENRICH_DEADLINE_MS`, 8000, máx. 9500).
    pub enrich_call_timeout: Duration,
    pub enrich_deadline: Duration,
    pub sandbox: SandboxMode,
    /// Cliente `docker` (`AK_DOCKER_BIN`, por defecto `docker` del `PATH`) y su entorno
    /// (`HOME`, `PATH`, `DOCKER_*` del worker). También en modo host: la recuperación puede
    /// tener que eliminar contenedores de una corrida anterior en modo docker.
    pub docker_bin: PathBuf,
    pub docker_env: SandboxEnv,
    /// Raíz del object store local de trazas (`AK_TRACES_DIR`, por defecto
    /// `<temporal del sistema>/ak-traces`, fuera de `workspaces_dir`). `ak-server` tiene que apuntar al mismo directorio.
    pub traces_dir: PathBuf,
    /// Antigüedad a partir de la cual la retención borra una traza (`AK_TRACE_RETENTION_DAYS`).
    pub trace_retention: Duration,
    /// `AK_TRACE_MAX_BYTES` y `AK_TRACE_MAX_LINE_BYTES` (ADR-0028).
    pub trace_limits: TraceLimits,
    /// Puntos de prioridad por minuto de espera (`AK_PRIORITY_AGING_PER_MIN`, E2-S4).
    pub aging_per_minute: u32,
    /// Topes de corridas simultáneas (`AK_ROLE_MAX_CONCURRENCY`,
    /// `AK_DEFAULT_ROLE_MAX_CONCURRENCY`, `AK_TENANT_MAX_CONCURRENCY`; E2-S4). Los cuenta la
    /// base sobre todos los workers; conviene que todos tengan los mismos valores.
    pub bulkheads: Bulkheads,
    /// Políticas que el PEP del sandbox evalúa (`AK_POLICIES_DIR`, por defecto `policies`;
    /// E6-S5, ADR-0045). Se copian a cada corrida en docker; si no cargan, la corrida no arranca.
    pub policies_dir: PathBuf,
    /// Entorno de las decisiones del PEP y del broker (`AK_ENV`, obligatoria: `dev`, `staging`
    /// o `prod`; H17). Sin default: un worker de prod sin la variable no decide como dev.
    pub policy_env: String,
    /// Plazo para decidir una aprobación R3 (`AK_APPROVAL_TIMEOUT_SECS`, 3600, 60..604800;
    /// E6-S3, ADR-0047). Al vencer, la aprobación pasa a `expired`: el timeout rechaza.
    pub approval_timeout: Duration,
    /// Proveedor estático de credenciales (solo desarrollo, ADR-0043): un archivo por nombre en
    /// `AK_CREDENTIALS_DIR`. Si falta, los valores de `static_credentials`.
    pub credentials_dir: Option<PathBuf>,
    /// Variables `AK_CRED_<NOMBRE>` del entorno del worker (las toma [`WorkerConfig::from_env`];
    /// `from_lookup` no puede enumerarlas). Secretos: nunca al agente salvo por el broker.
    pub static_credentials: SandboxEnv,
    /// Agrupación por TTL (E2-S6): `AK_ROLE_TTL_POLICY="dev=1h,sre=auto"` (`5m`, `1h`, `auto`)
    /// con `AK_TTL_BATCH_WINDOW_SECS` (600, máx. 3600) y `AK_TTL_BATCH_MIN` (3, 1..1000). Un rol
    /// que no está no se agrupa. El worker la publica en la base al arrancar.
    pub cache_by_role: BTreeMap<String, RoleCachePolicy>,
    /// Separación mínima entre checkpoints aceptados de una corrida (E7-S7): siempre
    /// `ak_drivers::CHECKPOINT_MIN_INTERVAL` (60 s); sin variable de entorno, solo los tests la
    /// bajan al armar la configuración a mano.
    pub checkpoint_interval: Duration,
    /// Umbrales del `QuotaGate` (E4-S6, ADR-0033 §1): los del código, o los de
    /// `AK_QUOTA_POLICY_FILE` (por defecto `policies/quota.toml`, opcional y protegido).
    pub quota_gate: QuotaGate,
    /// `[failover]` del mismo archivo (E4-S7, ADR-0059): apagado sin el archivo o sin la sección.
    pub quota_failover: FailoverPolicy,
    /// Tope de contexto acumulado para reanudar una sesión (`AK_RESUME_MAX_CONTEXT_TOKENS`,
    /// 60000, máx. 1000000; 0 apaga la reanudación). E4-S4, ADR-0051.
    pub resume_max_context_tokens: u64,
    /// Planificación por objetivo (E8-S4, ADR-0054): `AK_PLANNING_ROLE` y `AK_PLANNING_*`.
    /// `None` = apagada (no se consumen los disparadores ni se crean planificaciones).
    pub planning: Option<ak_scheduler::PlanningConfig>,
    /// Herramientas largas en background (E3-S4, ADR-0057).
    pub tools: ToolSettings,
    /// Loop propio (E11-S1, ADR-0069): `[own_loop]` de `AK_OWN_LOOP_FILE` (por defecto
    /// `<AK_POLICIES_DIR>/own_loop.toml`, protegido). Sin el archivo, apagado: un rol con un perfil
    /// `own_loop` no carga.
    pub own_loop: ak_drivers::OwnLoopConfig,
    /// Experimentos A/B por rol (E13-S2, ADR-0073): `AK_EXPERIMENTS_FILE` (protegido; sin la
    /// variable, ninguno). Se validan contra los roles en `Worker::new`.
    pub experiments: crate::experiments::Experiments,
    /// Registro de repositorios (ADR-0074 §1): `AK_REPOS_FILE` (por defecto
    /// `<AK_POLICIES_DIR>/repos.toml`, opcional y protegido).
    pub repos: ak_policy::repos::RepoRegistry,
    /// Directorio raíz de espejos bare en el host (ADR-0074 §2): `AK_REPOS_DIR`. Sin valor por
    /// defecto; obligatorio si `repos` tiene al menos una entrada, y disjunto de `workspaces_dir`.
    pub repos_dir: Option<PathBuf>,
    /// Plazo total por llamada a `ensure_mirror` sobre el espejo (espera del candado y todas las
    /// operaciones `git`; `AK_REPO_GIT_TIMEOUT_SECS`, 300, 10..=3600; ADR-0074 §2).
    pub repo_git_timeout: Duration,
    /// Binario `git` para el mantenimiento de espejos al arrancar (solo tests, sin variable de
    /// entorno; por defecto `"git"`).
    pub repo_git_bin: PathBuf,
}

impl WorkerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut config = Self::from_lookup(|name| std::env::var(name).ok())?;
        for (name, value) in std::env::vars() {
            if name.starts_with(ak_broker::STATIC_ENV_PREFIX) && !value.is_empty() {
                config.static_credentials.set(name, value);
            }
        }
        Ok(config)
    }

    /// Lee la configuración con `lookup` (los tests no tocan el entorno del proceso, L-056).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &str| lookup(name).filter(|v| !v.trim().is_empty());
        let claude_bin = get("AK_CLAUDE_BIN")
            .map(PathBuf::from)
            .ok_or(ConfigError::MissingClaudeBin)?;
        if !claude_bin.is_absolute() {
            return Err(ConfigError::RelativeClaudeBin(
                claude_bin.display().to_string(),
            ));
        }
        let roles_dir = get("AK_ROLES_DIR")
            .map(PathBuf::from)
            .ok_or(ConfigError::Missing("AK_ROLES_DIR"))?;
        let price_version =
            get("AK_PRICE_VERSION").ok_or(ConfigError::Missing("AK_PRICE_VERSION"))?;
        let workspaces_dir = get("AK_WORKSPACES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("ak-workspaces"));
        let prices_file =
            PathBuf::from(get("AK_PRICES_FILE").unwrap_or_else(|| DEFAULT_PRICES_FILE.to_owned()));
        let routing_file = Some(PathBuf::from(
            get("AK_ROUTING_FILE").unwrap_or_else(|| DEFAULT_ROUTING_FILE.to_owned()),
        ));
        let model_routing_file = get("AK_MODEL_ROUTING_FILE").map(PathBuf::from);
        let tenant = match get("AK_TENANT_ID") {
            None => TenantId::INTERNAL,
            Some(value) => Uuid::parse_str(&value)
                .map(TenantId::from_uuid)
                .map_err(|_| ConfigError::Invalid {
                    name: "AK_TENANT_ID",
                    value,
                })?,
        };
        let number = |name: &'static str, default: u64| -> Result<u64, ConfigError> {
            match get(name) {
                None => Ok(default),
                Some(value) => value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| ConfigError::Invalid { name, value }),
            }
        };
        let positive = |name: &'static str, default: u64| -> Result<u64, ConfigError> {
            let n = number(name, default)?;
            if n == 0 {
                return Err(ConfigError::Invalid {
                    name,
                    value: "0".to_owned(),
                });
            }
            Ok(n)
        };
        let max_runs_per_day = u32::try_from(number(
            "AK_MAX_RUNS_PER_DAY",
            u64::from(DEFAULT_MAX_RUNS_PER_DAY),
        )?)
        .ok()
        .filter(|n| *n <= MAX_RUNS_PER_DAY_LIMIT)
        .ok_or_else(|| ConfigError::Invalid {
            name: "AK_MAX_RUNS_PER_DAY",
            value: get("AK_MAX_RUNS_PER_DAY").unwrap_or_default(),
        })?;
        let aging_per_minute = u32::try_from(number(
            "AK_PRIORITY_AGING_PER_MIN",
            u64::from(DEFAULT_AGING_PER_MINUTE),
        )?)
        .ok()
        .filter(|n| u64::from(*n) <= MAX_AGING_PER_MINUTE)
        .ok_or_else(|| ConfigError::Invalid {
            name: "AK_PRIORITY_AGING_PER_MIN",
            value: get("AK_PRIORITY_AGING_PER_MIN").unwrap_or_default(),
        })?;
        let cap = |name: &'static str| -> Result<Option<u32>, ConfigError> {
            get(name)
                .map(|value| parse_cap(&value).ok_or(ConfigError::Invalid { name, value }))
                .transpose()
        };
        let mut per_role = BTreeMap::new();
        if let Some(list) = get("AK_ROLE_MAX_CONCURRENCY") {
            for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                let invalid = || ConfigError::Invalid {
                    name: "AK_ROLE_MAX_CONCURRENCY",
                    value: item.to_owned(),
                };
                let (role, value) = item.split_once('=').ok_or_else(invalid)?;
                let role = role.trim();
                let value = parse_cap(value).ok_or_else(invalid)?;
                if role.is_empty() || per_role.insert(role.to_owned(), value).is_some() {
                    return Err(invalid());
                }
            }
        }
        let bulkheads = Bulkheads {
            per_role,
            default_per_role: cap("AK_DEFAULT_ROLE_MAX_CONCURRENCY")?,
            per_tenant: cap("AK_TENANT_MAX_CONCURRENCY")?,
        };
        let batch_window = number("AK_TTL_BATCH_WINDOW_SECS", DEFAULT_TTL_BATCH_WINDOW_SECS)?;
        if batch_window > MAX_TTL_BATCH_WINDOW_SECS {
            return Err(ConfigError::Invalid {
                name: "AK_TTL_BATCH_WINDOW_SECS",
                value: batch_window.to_string(),
            });
        }
        let batch_min = u32::try_from(number("AK_TTL_BATCH_MIN", DEFAULT_TTL_BATCH_MIN)?)
            .ok()
            .filter(|n| (1..=MAX_TTL_BATCH_MIN).contains(&u64::from(*n)))
            .ok_or_else(|| ConfigError::Invalid {
                name: "AK_TTL_BATCH_MIN",
                value: get("AK_TTL_BATCH_MIN").unwrap_or_default(),
            })?;
        let mut cache_by_role = BTreeMap::new();
        if let Some(list) = get("AK_ROLE_TTL_POLICY") {
            for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                let invalid = || ConfigError::Invalid {
                    name: "AK_ROLE_TTL_POLICY",
                    value: item.to_owned(),
                };
                let (role, policy) = item.split_once('=').ok_or_else(invalid)?;
                let role = role.trim();
                let ttl_policy: TtlPolicy = policy.trim().parse().map_err(|_| invalid())?;
                let policy = RoleCachePolicy {
                    ttl_policy,
                    batch_window: Duration::from_secs(batch_window),
                    batch_min,
                };
                if role.is_empty() || cache_by_role.insert(role.to_owned(), policy).is_some() {
                    return Err(invalid());
                }
            }
        }
        let ledger_retries = u32::try_from(number("AK_LEDGER_RETRIES", DEFAULT_LEDGER_RETRIES)?)
            .ok()
            .filter(|n| *n <= 20)
            .ok_or_else(|| ConfigError::Invalid {
                name: "AK_LEDGER_RETRIES",
                value: get("AK_LEDGER_RETRIES").unwrap_or_default(),
            })?;

        let passthrough: Vec<String> = get("AK_AGENT_ENV")
            .map(|list| {
                list.split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        // Las fuentes del proveedor estático no pasan al agente por la lista (ADR-0048): solo el
        // broker entrega credenciales, y con el nombre del catálogo.
        if let Some(name) = passthrough
            .iter()
            .find(|n| n.starts_with(ak_broker::STATIC_ENV_PREFIX))
        {
            return Err(ConfigError::Invalid {
                name: "AK_AGENT_ENV",
                value: name.clone(),
            });
        }
        let mut agent_env = SandboxEnv::new();
        for name in BASE_AGENT_ENV
            .iter()
            .copied()
            .chain(passthrough.iter().map(String::as_str))
        {
            if let Some(value) = lookup(name) {
                agent_env.set(name, value);
            }
        }
        validate_oauth_token(&agent_env)?;

        let sandbox = match get("AK_SANDBOX").as_deref().map(str::trim) {
            None => return Err(ConfigError::Missing("AK_SANDBOX")),
            Some("host") => SandboxMode::Host,
            Some("docker") => {
                let cpus =
                    get("AK_SANDBOX_CPUS").unwrap_or_else(|| DEFAULT_SANDBOX_CPUS.to_owned());
                if !cpus.trim().parse::<f64>().is_ok_and(|n| n > 0.0) {
                    return Err(ConfigError::Invalid {
                        name: "AK_SANDBOX_CPUS",
                        value: cpus,
                    });
                }
                let memory =
                    get("AK_SANDBOX_MEMORY").unwrap_or_else(|| DEFAULT_SANDBOX_MEMORY.to_owned());
                if !valid_memory(&memory) {
                    return Err(ConfigError::Invalid {
                        name: "AK_SANDBOX_MEMORY",
                        value: memory,
                    });
                }
                let pids_limit = u32::try_from(positive("AK_SANDBOX_PIDS", DEFAULT_SANDBOX_PIDS)?)
                    .map_err(|_| ConfigError::Invalid {
                        name: "AK_SANDBOX_PIDS",
                        value: get("AK_SANDBOX_PIDS").unwrap_or_default(),
                    })?;
                let network = get("AK_SANDBOX_NETWORK").unwrap_or_else(|| "none".to_owned());
                // Redes con salida libre: nunca. Otra red se verifica interna al arrancar.
                if ["host", "bridge", "default"].contains(&network.trim()) {
                    return Err(ConfigError::Invalid {
                        name: "AK_SANDBOX_NETWORK",
                        value: network,
                    });
                }
                let proxy = get("AK_SANDBOX_PROXY");
                if proxy.is_some() && network == "none" {
                    return Err(ConfigError::Invalid {
                        name: "AK_SANDBOX_PROXY",
                        value: "con AK_SANDBOX_NETWORK=none el proxy es inalcanzable".to_owned(),
                    });
                }
                SandboxMode::Docker(DockerSettings {
                    image: get("AK_SANDBOX_IMAGE")
                        .unwrap_or_else(|| DEFAULT_SANDBOX_IMAGE.to_owned()),
                    cpus: cpus.trim().to_owned(),
                    memory: memory.trim().to_owned(),
                    pids_limit,
                    network: network.trim().to_owned(),
                    proxy,
                })
            }
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "AK_SANDBOX",
                    value: other.to_owned(),
                });
            }
        };
        // En docker el id es lo que reconoce los contenedores y las herramientas largas propias
        // tras un reinicio (H25): con el pid de default, lo de antes del reinicio queda ajeno.
        let worker_id = match (get("AK_WORKER_ID"), &sandbox) {
            (Some(id), _) => id.trim().to_owned(),
            (None, SandboxMode::Docker(_)) => return Err(ConfigError::Missing("AK_WORKER_ID")),
            (None, SandboxMode::Host) => format!("ak-worker-{}", std::process::id()),
        };
        if worker_id.is_empty() || worker_id.chars().count() > MAX_WORKER_ID_CHARS {
            return Err(ConfigError::Invalid {
                name: "AK_WORKER_ID",
                value: worker_id,
            });
        }
        let max_total = positive("AK_TRACE_MAX_BYTES", TraceLimits::DEFAULT_MAX_TOTAL_BYTES)?;
        let max_line = number(
            "AK_TRACE_MAX_LINE_BYTES",
            TraceLimits::DEFAULT_MAX_LINE_BYTES as u64,
        )?;
        if max_line < MIN_TRACE_LINE_BYTES || max_line > max_total {
            return Err(ConfigError::Invalid {
                name: "AK_TRACE_MAX_LINE_BYTES",
                value: max_line.to_string(),
            });
        }
        let trace_limits = TraceLimits {
            max_line_bytes: usize::try_from(max_line).map_err(|_| ConfigError::Invalid {
                name: "AK_TRACE_MAX_LINE_BYTES",
                value: max_line.to_string(),
            })?,
            max_total_bytes: max_total,
        };
        let retention_days = positive("AK_TRACE_RETENTION_DAYS", DEFAULT_TRACE_RETENTION_DAYS)?;
        if retention_days > 3650 {
            return Err(ConfigError::Invalid {
                name: "AK_TRACE_RETENTION_DAYS",
                value: retention_days.to_string(),
            });
        }
        // Fuera de AK_WORKSPACES_DIR (QA D7): ahí escribe el agente en modo docker en Linux.
        let traces_dir = get("AK_TRACES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("ak-traces"));

        let policies_dir = get("AK_POLICIES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("policies"));
        let approval_timeout = number("AK_APPROVAL_TIMEOUT_SECS", DEFAULT_APPROVAL_TIMEOUT_SECS)?;
        if !(60..=604_800).contains(&approval_timeout) {
            return Err(ConfigError::Invalid {
                name: "AK_APPROVAL_TIMEOUT_SECS",
                value: approval_timeout.to_string(),
            });
        }
        let approval_timeout = Duration::from_secs(approval_timeout);
        let policy_env = get("AK_ENV").ok_or(ConfigError::Missing("AK_ENV"))?;
        let policy_env = match policy_env.trim() {
            env @ ("dev" | "staging" | "prod") => env.to_owned(),
            _ => {
                return Err(ConfigError::Invalid {
                    name: "AK_ENV",
                    value: policy_env,
                });
            }
        };
        let credentials_dir = get("AK_CREDENTIALS_DIR").map(PathBuf::from);

        let mut docker_env = SandboxEnv::new();
        for name in CLIENT_ENV {
            if let Some(value) = lookup(name) {
                docker_env.set(name, value);
            }
        }

        let (quota_gate, quota_failover) = load_quota_policy(get("AK_QUOTA_POLICY_FILE"))?;
        let resume_max_context_tokens = number(
            "AK_RESUME_MAX_CONTEXT_TOKENS",
            DEFAULT_RESUME_MAX_CONTEXT_TOKENS,
        )?;
        if resume_max_context_tokens > MAX_RESUME_MAX_CONTEXT_TOKENS {
            return Err(ConfigError::Invalid {
                name: "AK_RESUME_MAX_CONTEXT_TOKENS",
                value: resume_max_context_tokens.to_string(),
            });
        }
        let tools = {
            let concurrency = number("AK_TOOL_MAX_CONCURRENCY", DEFAULT_TOOL_MAX_CONCURRENCY)?;
            if !(1..=MAX_TOOL_MAX_CONCURRENCY).contains(&concurrency) {
                return Err(ConfigError::Invalid {
                    name: "AK_TOOL_MAX_CONCURRENCY",
                    value: concurrency.to_string(),
                });
            }
            let max_secs = number("AK_TOOL_MAX_SECS", DEFAULT_TOOL_MAX_SECS)?;
            if !(1..=u64::from(ak_policy::long_tools::MAX_TIMEOUT_SECS)).contains(&max_secs) {
                return Err(ConfigError::Invalid {
                    name: "AK_TOOL_MAX_SECS",
                    value: max_secs.to_string(),
                });
            }
            let max_log = number("AK_TOOL_MAX_LOG_BYTES", DEFAULT_TOOL_MAX_LOG_BYTES)?;
            if !(MIN_TOOL_MAX_LOG_BYTES..=MAX_TOOL_MAX_LOG_BYTES).contains(&max_log) {
                return Err(ConfigError::Invalid {
                    name: "AK_TOOL_MAX_LOG_BYTES",
                    value: max_log.to_string(),
                });
            }
            ToolSettings {
                long_tools: load_long_tools(get("AK_LONG_TOOLS_FILE"), &policies_dir)?,
                max_concurrency: usize::try_from(concurrency).unwrap_or(1),
                max_timeout: Duration::from_secs(max_secs),
                max_log_bytes: max_log,
                grace: DEFAULT_TOOL_GRACE,
            }
        };
        let own_loop = load_own_loop(get("AK_OWN_LOOP_FILE"), &policies_dir)?;
        let repos = load_repos(get("AK_REPOS_FILE"), &policies_dir)?;
        let repos_dir = match get("AK_REPOS_DIR") {
            None => {
                if repos.iter().next().is_some() {
                    return Err(ConfigError::Missing("AK_REPOS_DIR"));
                }
                None
            }
            Some(raw) => Some(validate_repos_dir(raw, &workspaces_dir)?),
        };
        let repo_git_timeout_secs =
            number("AK_REPO_GIT_TIMEOUT_SECS", DEFAULT_REPO_GIT_TIMEOUT_SECS)?;
        if !(MIN_REPO_GIT_TIMEOUT_SECS..=MAX_REPO_GIT_TIMEOUT_SECS).contains(&repo_git_timeout_secs)
        {
            return Err(ConfigError::Invalid {
                name: "AK_REPO_GIT_TIMEOUT_SECS",
                value: repo_git_timeout_secs.to_string(),
            });
        }
        let repo_git_timeout = Duration::from_secs(repo_git_timeout_secs);
        let halt_poll_ms = number("AK_HALT_POLL_INTERVAL_MS", DEFAULT_HALT_POLL_INTERVAL_MS)?;
        if !(MIN_HALT_POLL_INTERVAL_MS..=MAX_HALT_POLL_INTERVAL_MS).contains(&halt_poll_ms) {
            return Err(ConfigError::Invalid {
                name: "AK_HALT_POLL_INTERVAL_MS",
                value: halt_poll_ms.to_string(),
            });
        }
        let halt_poll_interval = Duration::from_millis(halt_poll_ms);
        let pr_review_min_interval_secs = number(
            "AK_PR_REVIEW_MIN_INTERVAL_SECS",
            DEFAULT_PR_REVIEW_MIN_INTERVAL_SECS,
        )?;
        if pr_review_min_interval_secs > MAX_PR_REVIEW_MIN_INTERVAL_SECS {
            return Err(ConfigError::Invalid {
                name: "AK_PR_REVIEW_MIN_INTERVAL_SECS",
                value: pr_review_min_interval_secs.to_string(),
            });
        }
        let pr_review_min_interval = Duration::from_secs(pr_review_min_interval_secs);
        let pr_stale_notify_secs = number("AK_PR_STALE_NOTIFY_SECS", DEFAULT_PR_STALE_NOTIFY_SECS)?;
        if pr_stale_notify_secs > MAX_PR_STALE_NOTIFY_SECS {
            return Err(ConfigError::Invalid {
                name: "AK_PR_STALE_NOTIFY_SECS",
                value: pr_stale_notify_secs.to_string(),
            });
        }
        let pr_stale_notify =
            (pr_stale_notify_secs > 0).then(|| Duration::from_secs(pr_stale_notify_secs));
        let experiments = match get("AK_EXPERIMENTS_FILE") {
            None => crate::experiments::Experiments::default(),
            Some(path) => crate::experiments::Experiments::load(std::path::Path::new(&path))
                .map_err(|value| ConfigError::Invalid {
                    name: "AK_EXPERIMENTS_FILE",
                    value,
                })?,
        };
        Ok(Self {
            experiments,
            repos,
            repos_dir,
            repo_git_timeout,
            repo_git_bin: PathBuf::from("git"),
            tools,
            own_loop,
            resume_max_context_tokens,
            policies_dir,
            policy_env,
            approval_timeout,
            credentials_dir,
            static_credentials: SandboxEnv::new(),
            quota_gate,
            quota_failover,
            worker_id,
            tenant,
            claude_bin,
            roles_dir,
            workspaces_dir,
            prices_file,
            routing_file,
            model_routing_file,
            price_version,
            max_runs_per_day,
            default_run_timeout: Duration::from_secs(positive(
                "AK_RUN_TIMEOUT_SECS",
                DEFAULT_RUN_TIMEOUT_SECS,
            )?),
            verify_timeout: Duration::from_secs(positive(
                "AK_VERIFY_TIMEOUT_SECS",
                DEFAULT_VERIFY_TIMEOUT_SECS,
            )?),
            github_api_url: {
                let url =
                    get("AK_GITHUB_API_URL").unwrap_or_else(|| "https://api.github.com".to_owned());
                if ak_verifiers::forge::validate_base_url(&url).is_err() {
                    return Err(ConfigError::InvalidUrl {
                        name: "AK_GITHUB_API_URL",
                    });
                }
                url
            },
            github_token: get("AK_GITHUB_TOKEN"),
            gitlab_api_url: {
                let url = get("AK_GITLAB_API_URL")
                    .unwrap_or_else(|| "https://gitlab.com/api/v4".to_owned());
                if ak_verifiers::forge::validate_base_url(&url).is_err() {
                    return Err(ConfigError::InvalidUrl {
                        name: "AK_GITLAB_API_URL",
                    });
                }
                url
            },
            gitlab_token: get("AK_GITLAB_TOKEN"),
            ci_poll_interval: Duration::from_secs(positive("AK_CI_POLL_SECS", 15)?),
            github_self_app_ids: match get("AK_GITHUB_SELF_APP_IDS") {
                None => Vec::new(),
                Some(v) => v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.parse::<u64>().map_err(|_| ConfigError::Invalid {
                            name: "AK_GITHUB_SELF_APP_IDS",
                            value: v.clone(),
                        })
                    })
                    .collect::<Result<_, _>>()?,
            },
            push_webhook_grace: Duration::from_secs(positive("AK_PUSH_WEBHOOK_GRACE_SECS", 300)?),
            github_self_logins: get("AK_GITHUB_SELF_LOGINS")
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            merge_confirm_timeout: Duration::from_secs(positive(
                "AK_MERGE_CONFIRM_TIMEOUT_SECS",
                1800,
            )?),
            merge_review_timeout: {
                let secs = positive(
                    "AK_MERGE_REVIEW_TIMEOUT_SECS",
                    DEFAULT_MERGE_REVIEW_TIMEOUT_SECS,
                )?;
                if secs > MAX_MERGE_REVIEW_TIMEOUT_SECS {
                    return Err(ConfigError::Invalid {
                        name: "AK_MERGE_REVIEW_TIMEOUT_SECS",
                        value: secs.to_string(),
                    });
                }
                Duration::from_secs(secs)
            },
            merge_poll_interval: Duration::from_secs(positive("AK_MERGE_POLL_SECS", 15)?),
            pr_review_min_interval,
            pr_stale_notify,
            lease_ttl: Duration::from_secs(positive("AK_LEASE_TTL_SECS", DEFAULT_LEASE_TTL_SECS)?),
            lease_grace: Duration::from_secs(number(
                "AK_LEASE_GRACE_SECS",
                DEFAULT_LEASE_GRACE_SECS,
            )?),
            poll_interval: Duration::from_millis(positive(
                "AK_POLL_INTERVAL_MS",
                DEFAULT_POLL_INTERVAL_MS,
            )?),
            halt_poll_interval,
            ledger_retries,
            ledger_retry_base: Duration::from_millis(positive(
                "AK_LEDGER_RETRY_BASE_MS",
                DEFAULT_LEDGER_RETRY_BASE_MS,
            )?),
            agent_env,
            allowed_env: passthrough,
            prometheus_url: get("AK_PROMETHEUS_URL"),
            objectives_interval: Duration::from_secs(positive(
                "AK_OBJECTIVES_RECOMPUTE_SECS",
                DEFAULT_OBJECTIVES_RECOMPUTE_SECS,
            )?),
            loki_url: get("AK_LOKI_URL"),
            enrich_loki_query: get("AK_ENRICH_LOKI_QUERY"),
            enrich_call_timeout: Duration::from_millis(positive(
                "AK_ENRICH_CALL_TIMEOUT_MS",
                4000,
            )?),
            enrich_deadline: Duration::from_millis(positive("AK_ENRICH_DEADLINE_MS", 8000)?),
            sandbox,
            docker_bin: PathBuf::from(get("AK_DOCKER_BIN").unwrap_or_else(|| "docker".to_owned())),
            docker_env,
            traces_dir,
            trace_retention: Duration::from_secs(retention_days * 24 * 3600),
            trace_limits,
            aging_per_minute,
            bulkheads,
            cache_by_role,
            planning: ak_scheduler::PlanningConfig::from_lookup(&lookup)
                .map_err(|(name, value)| ConfigError::Invalid { name, value })?,
            checkpoint_interval: ak_drivers::CHECKPOINT_MIN_INTERVAL,
        })
    }

    /// Tiempos de seguimiento de PRs en modo manual (ADR-0077 §4.5–§4.6). El intervalo de sondeo
    /// en la base queda en su constante por defecto.
    pub fn pr_watch_timing(&self) -> ak_scheduler::pr_watches::PrWatchTiming {
        ak_scheduler::pr_watches::PrWatchTiming {
            poll: ak_scheduler::pr_watches::DEFAULT_PR_WATCH_POLL,
            min_review_interval: self.pr_review_min_interval,
            stale_after: self.pr_stale_notify,
        }
    }
}

/// Tope de concurrencia: entero de 1 a 1000 (0 dejaría al rol sin despachar nunca; para eso
/// está la pausa).
fn parse_cap(value: &str) -> Option<u32> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=1000).contains(n))
}

/// `<n>[b|k|m|g]`, como `docker run --memory`, y al menos 6 MiB (el mínimo de Docker).
fn valid_memory(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    let (digits, unit) = match v.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => (&v[..i], &v[i..]),
        _ => (v.as_str(), "b"),
    };
    let factor: u64 = match unit {
        "b" => 1,
        "k" => 1 << 10,
        "m" => 1 << 20,
        "g" => 1 << 30,
        _ => return false,
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .is_some_and(|bytes| bytes >= 6 << 20)
}

fn validate_repos_dir(raw: String, workspaces_dir: &Path) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(&raw);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ConfigError::Invalid {
            name: "AK_REPOS_DIR",
            value: raw,
        });
    }
    let norm_repos = lexical_absolute(&path).ok_or_else(|| ConfigError::Invalid {
        name: "AK_REPOS_DIR",
        value: raw.clone(),
    })?;
    let norm_workspaces = lexical_absolute(workspaces_dir).ok_or_else(|| ConfigError::Invalid {
        name: "AK_REPOS_DIR",
        value: raw.clone(),
    })?;
    if norm_repos.starts_with(&norm_workspaces) || norm_workspaces.starts_with(&norm_repos) {
        return Err(ConfigError::Invalid {
            name: "AK_REPOS_DIR",
            value: raw,
        });
    }
    Ok(path)
}

/// Normaliza una ruta de forma léxica a absoluta (sin `canonicalize`, porque el directorio puede
/// no existir todavía). Si es relativa, la resuelve contra `current_dir` para que un
/// `AK_WORKSPACES_DIR` relativo no esquive la comprobación de solapamiento.
fn lexical_absolute(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    const MINIMAL: [(&str, &str); 5] = [
        ("AK_CLAUDE_BIN", "/opt/fake-claude"),
        ("AK_ROLES_DIR", "/tmp/roles"),
        ("AK_PRICE_VERSION", "abc123"),
        ("AK_ENV", "dev"),
        ("AK_SANDBOX", "host"),
    ];

    #[test]
    fn ak_env_is_required_and_validated() {
        let without: Vec<_> = MINIMAL
            .iter()
            .copied()
            .filter(|(k, _)| *k != "AK_ENV")
            .collect();
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&without)).err(),
            Some(ConfigError::Missing("AK_ENV"))
        );
        for bad in ["produccion", "Dev", "test"] {
            let mut vars = without.clone();
            vars.push(("AK_ENV", bad));
            assert!(
                matches!(
                    WorkerConfig::from_lookup(lookup(&vars)).err(),
                    Some(ConfigError::Invalid { name: "AK_ENV", .. })
                ),
                "{bad}"
            );
        }
        for good in ["dev", "staging", "prod"] {
            let mut vars = without.clone();
            vars.push(("AK_ENV", good));
            assert_eq!(
                WorkerConfig::from_lookup(lookup(&vars)).unwrap().policy_env,
                good
            );
        }
    }

    #[test]
    fn ak_sandbox_is_required_and_validated() {
        let without: Vec<_> = MINIMAL
            .iter()
            .copied()
            .filter(|(k, _)| *k != "AK_SANDBOX")
            .collect();
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&without)).err(),
            Some(ConfigError::Missing("AK_SANDBOX"))
        );
        let mut blank = without.clone();
        blank.push(("AK_SANDBOX", "  "));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&blank)).err(),
            Some(ConfigError::Missing("AK_SANDBOX"))
        );
        for bad in ["vm", "Host", "Docker"] {
            let mut vars = without.clone();
            vars.push(("AK_SANDBOX", bad));
            assert!(
                matches!(
                    WorkerConfig::from_lookup(lookup(&vars)).err(),
                    Some(ConfigError::Invalid {
                        name: "AK_SANDBOX",
                        ..
                    })
                ),
                "{bad}"
            );
        }
        let mut host = without.clone();
        host.push(("AK_SANDBOX", "host"));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&host)).unwrap().sandbox,
            SandboxMode::Host
        );
        let mut docker = without;
        docker.extend([("AK_SANDBOX", "docker"), ("AK_WORKER_ID", "worker-a")]);
        assert!(matches!(
            WorkerConfig::from_lookup(lookup(&docker)).unwrap().sandbox,
            SandboxMode::Docker(_)
        ));
    }

    #[test]
    fn static_credential_sources_never_pass_through_agent_env() {
        let mut vars = MINIMAL.to_vec();
        vars.extend([
            ("AK_AGENT_ENV", "FAKE_CLAUDE_SCENARIO,AK_CRED_GITHUB_DEV"),
            ("AK_CRED_GITHUB_DEV", "ghs_secreto"),
        ]);
        assert!(matches!(
            WorkerConfig::from_lookup(lookup(&vars)).err(),
            Some(ConfigError::Invalid {
                name: "AK_AGENT_ENV",
                ..
            })
        ));
    }

    #[test]
    fn non_redactable_or_oversized_oauth_token_is_rejected_without_leaking_value() {
        let oversized = "a".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1);
        let cases: [(&str, &str); 6] = [
            ("vacío", ""),
            ("corto (< 8 bytes)", "corto77"),
            ("con comilla doble", "ak-test-\"comilla-0123"),
            ("con barra invertida", "ak-test-\\barra-0123"),
            ("con control ASCII", "ak-test-\ncontrol-0123"),
            ("supera 4096 bytes", &oversized),
        ];
        for (label, bad) in cases {
            let mut vars = MINIMAL.to_vec();
            vars.extend([
                ("AK_AGENT_ENV", "CLAUDE_CODE_OAUTH_TOKEN"),
                ("CLAUDE_CODE_OAUTH_TOKEN", bad),
            ]);
            let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
            assert_eq!(err, ConfigError::InvalidOAuthToken, "{label}");
            let msg = err.to_string();
            if !bad.is_empty() {
                assert!(
                    !msg.contains(bad),
                    "{label}: el mensaje filtró el valor del token: {msg}"
                );
                assert!(
                    !msg.contains(&bad.len().to_string()),
                    "{label}: el mensaje filtró el largo del token: {msg}"
                );
            }
        }

        // Borde mínimo exacto de 8 bytes redactable: permitido.
        let mut min_ok_vars = MINIMAL.to_vec();
        min_ok_vars.extend([
            ("AK_AGENT_ENV", "CLAUDE_CODE_OAUTH_TOKEN"),
            ("CLAUDE_CODE_OAUTH_TOKEN", "abcdefgh"),
        ]);
        assert!(WorkerConfig::from_lookup(lookup(&min_ok_vars)).is_ok());

        // Borde máximo exacto de 4096 bytes redactable: permitido.
        let exact_max = "b".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES);
        let mut ok_vars = MINIMAL.to_vec();
        ok_vars.extend([
            ("AK_AGENT_ENV", "CLAUDE_CODE_OAUTH_TOKEN"),
            ("CLAUDE_CODE_OAUTH_TOKEN", &exact_max),
        ]);
        assert!(WorkerConfig::from_lookup(lookup(&ok_vars)).is_ok());

        // Sin token: permitido.
        assert!(WorkerConfig::from_lookup(lookup(&MINIMAL)).is_ok());
    }

    #[test]
    fn refuses_without_explicit_claude_bin() {
        let vars = [("AK_ROLES_DIR", "/tmp/roles"), ("AK_PRICE_VERSION", "abc")];
        let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
        assert_eq!(err, ConfigError::MissingClaudeBin);
        // Una ruta relativa se resolvería contra el PATH o el cwd: también se rechaza.
        let vars = [
            ("AK_CLAUDE_BIN", "claude"),
            ("AK_ROLES_DIR", "/tmp/roles"),
            ("AK_PRICE_VERSION", "abc"),
        ];
        let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
        assert_eq!(err, ConfigError::RelativeClaudeBin("claude".into()));
        // Vacía cuenta como ausente: nada de caer al `claude` del PATH.
        let vars = [
            ("AK_CLAUDE_BIN", " "),
            ("AK_ROLES_DIR", "/tmp/roles"),
            ("AK_PRICE_VERSION", "abc"),
            ("PATH", "/usr/local/bin:/usr/bin"),
        ];
        let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
        assert_eq!(err, ConfigError::MissingClaudeBin);
    }

    /// H25: en docker no hay id por defecto (con el pid, tras un reinicio el worker no reconoce
    /// sus contenedores ni sus herramientas largas); en host sigue el default.
    #[test]
    fn worker_id_is_required_in_docker() {
        let mut docker: Vec<_> = MINIMAL
            .iter()
            .copied()
            .filter(|(k, _)| *k != "AK_SANDBOX")
            .collect();
        docker.push(("AK_SANDBOX", "docker"));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&docker)).err(),
            Some(ConfigError::Missing("AK_WORKER_ID"))
        );
        let mut blank = docker.clone();
        blank.push(("AK_WORKER_ID", "  "));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&blank)).err(),
            Some(ConfigError::Missing("AK_WORKER_ID"))
        );
        docker.push(("AK_WORKER_ID", " worker-a "));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&docker))
                .unwrap()
                .worker_id,
            "worker-a"
        );
        let host = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(host.worker_id, format!("ak-worker-{}", std::process::id()));
    }

    #[test]
    fn routing_file_defaults_to_the_production_table() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(
            config.routing_file,
            Some(PathBuf::from("policies/routing.toml"))
        );
        let mut vars = MINIMAL.to_vec();
        vars.push(("AK_ROUTING_FILE", "/etc/ak/routing.toml"));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&vars))
                .unwrap()
                .routing_file,
            Some(PathBuf::from("/etc/ak/routing.toml"))
        );
    }

    #[test]
    fn daily_cap_defaults_to_five_and_is_validated() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(config.max_runs_per_day, 5);
        assert_eq!(config.tenant, TenantId::INTERNAL);
        for bad in ["muchas", "1001", "-1"] {
            let mut vars = MINIMAL.to_vec();
            vars.push(("AK_MAX_RUNS_PER_DAY", bad));
            let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "AK_MAX_RUNS_PER_DAY",
                        ..
                    }
                ),
                "{bad}"
            );
        }
        let mut vars = MINIMAL.to_vec();
        vars.push(("AK_MAX_RUNS_PER_DAY", "1000"));
        assert_eq!(
            WorkerConfig::from_lookup(lookup(&vars))
                .unwrap()
                .max_runs_per_day,
            1000
        );
    }

    #[test]
    fn trace_settings_default_and_are_validated() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(config.trace_limits, TraceLimits::default());
        assert_eq!(config.trace_retention, Duration::from_secs(30 * 86_400));
        assert_eq!(config.traces_dir, std::env::temp_dir().join("ak-traces"));
        assert!(!config.traces_dir.starts_with(&config.workspaces_dir));
        for (name, bad) in [
            ("AK_TRACE_MAX_LINE_BYTES", "100"),
            ("AK_TRACE_MAX_BYTES", "0"),
            ("AK_TRACE_RETENTION_DAYS", "0"),
            ("AK_TRACE_RETENTION_DAYS", "9999"),
        ] {
            let mut vars = MINIMAL.to_vec();
            vars.push((name, bad));
            assert!(
                WorkerConfig::from_lookup(lookup(&vars)).is_err(),
                "{name}={bad}"
            );
        }
        // Un tope por línea mayor que el total no tiene sentido.
        let mut vars = MINIMAL.to_vec();
        vars.push(("AK_TRACE_MAX_BYTES", "8192"));
        vars.push(("AK_TRACE_MAX_LINE_BYTES", "16384"));
        assert!(WorkerConfig::from_lookup(lookup(&vars)).is_err());
        let mut vars = MINIMAL.to_vec();
        vars.push(("AK_TRACES_DIR", "/srv/traces"));
        vars.push(("AK_TRACE_MAX_BYTES", "1048576"));
        vars.push(("AK_TRACE_MAX_LINE_BYTES", "65536"));
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        assert_eq!(config.traces_dir, PathBuf::from("/srv/traces"));
        assert_eq!(config.trace_limits.max_total_bytes, 1_048_576);
        assert_eq!(config.trace_limits.max_line_bytes, 65_536);
    }

    #[test]
    fn priority_and_bulkheads_come_from_the_environment() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(config.aging_per_minute, DEFAULT_AGING_PER_MINUTE);
        assert!(config.bulkheads.is_unlimited());

        let mut vars = MINIMAL.to_vec();
        vars.extend([
            ("AK_PRIORITY_AGING_PER_MIN", "25"),
            ("AK_ROLE_MAX_CONCURRENCY", "dev=3, sre = 2"),
            ("AK_DEFAULT_ROLE_MAX_CONCURRENCY", "5"),
            ("AK_TENANT_MAX_CONCURRENCY", "8"),
        ]);
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        assert_eq!(config.aging_per_minute, 25);
        assert_eq!(
            config.bulkheads.per_role,
            BTreeMap::from([("dev".to_owned(), 3), ("sre".to_owned(), 2)])
        );
        assert_eq!(config.bulkheads.default_per_role, Some(5));
        assert_eq!(config.bulkheads.per_tenant, Some(8));

        for (name, bad) in [
            ("AK_PRIORITY_AGING_PER_MIN", "1001"),
            ("AK_PRIORITY_AGING_PER_MIN", "-1"),
            ("AK_ROLE_MAX_CONCURRENCY", "dev"),
            ("AK_ROLE_MAX_CONCURRENCY", "dev=0"),
            ("AK_ROLE_MAX_CONCURRENCY", "=3"),
            ("AK_ROLE_MAX_CONCURRENCY", "dev=3,dev=4"),
            ("AK_DEFAULT_ROLE_MAX_CONCURRENCY", "0"),
            ("AK_TENANT_MAX_CONCURRENCY", "muchos"),
        ] {
            let mut vars = MINIMAL.to_vec();
            vars.push((name, bad));
            let err = WorkerConfig::from_lookup(lookup(&vars)).err();
            assert!(
                matches!(err, Some(ConfigError::Invalid { name: n, .. }) if n == name),
                "{name}={bad}: {err:?}"
            );
        }
    }

    #[test]
    fn ttl_batching_comes_from_the_environment() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert!(config.cache_by_role.is_empty());

        let mut vars = MINIMAL.to_vec();
        vars.extend([
            ("AK_ROLE_TTL_POLICY", "dev=1h, sre = auto,ops=5m"),
            ("AK_TTL_BATCH_WINDOW_SECS", "900"),
            ("AK_TTL_BATCH_MIN", "4"),
        ]);
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        let policy = |ttl_policy| RoleCachePolicy {
            ttl_policy,
            batch_window: Duration::from_secs(900),
            batch_min: 4,
        };
        assert_eq!(
            config.cache_by_role,
            BTreeMap::from([
                ("dev".to_owned(), policy(TtlPolicy::OneHour)),
                ("ops".to_owned(), policy(TtlPolicy::FiveMinutes)),
                ("sre".to_owned(), policy(TtlPolicy::Auto)),
            ])
        );

        for (name, bad) in [
            ("AK_ROLE_TTL_POLICY", "dev"),
            ("AK_ROLE_TTL_POLICY", "dev=2h"),
            ("AK_ROLE_TTL_POLICY", "=1h"),
            ("AK_ROLE_TTL_POLICY", "dev=1h,dev=5m"),
            ("AK_TTL_BATCH_WINDOW_SECS", "3601"),
            ("AK_TTL_BATCH_MIN", "0"),
            ("AK_TTL_BATCH_MIN", "1001"),
        ] {
            let mut vars = MINIMAL.to_vec();
            vars.push((name, bad));
            let err = WorkerConfig::from_lookup(lookup(&vars)).err();
            assert!(
                matches!(err, Some(ConfigError::Invalid { name: n, .. }) if n == name),
                "{name}={bad}: {err:?}"
            );
        }
    }

    #[test]
    fn resume_context_cap_defaults_and_is_bounded() {
        let config = WorkerConfig::from_lookup(lookup(&MINIMAL)).unwrap();
        assert_eq!(config.resume_max_context_tokens, 60_000);
        let mut vars = MINIMAL.to_vec();
        vars.push(("AK_RESUME_MAX_CONTEXT_TOKENS", "0"));
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        assert_eq!(config.resume_max_context_tokens, 0);
        for bad in ["1000001", "-1", "mucho"] {
            let mut vars = MINIMAL.to_vec();
            vars.push(("AK_RESUME_MAX_CONTEXT_TOKENS", bad));
            assert!(matches!(
                WorkerConfig::from_lookup(lookup(&vars)).err(),
                Some(ConfigError::Invalid {
                    name: "AK_RESUME_MAX_CONTEXT_TOKENS",
                    ..
                })
            ));
        }
    }

    #[test]
    fn docker_sandbox_is_validated() {
        let without_sandbox: Vec<_> = MINIMAL
            .iter()
            .copied()
            .filter(|(k, _)| *k != "AK_SANDBOX")
            .collect();
        let mut vars = without_sandbox.clone();
        vars.extend([
            ("AK_SANDBOX", "docker"),
            ("AK_WORKER_ID", "worker-a"),
            ("HOME", "/Users/w"),
            ("DOCKER_HOST", "unix:///x"),
        ]);
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        let SandboxMode::Docker(docker) = &config.sandbox else {
            panic!("se esperaba docker");
        };
        assert_eq!(docker.image, "ak-sandbox:dev");
        assert_eq!(docker.network, "none");
        assert_eq!((docker.cpus.as_str(), docker.memory.as_str()), ("2", "2g"));
        assert_eq!(docker.pids_limit, 512);
        let keys: Vec<&str> = config.docker_env.keys().collect();
        assert_eq!(keys, ["DOCKER_HOST", "HOME"]);
        for (name, bad) in [
            ("AK_SANDBOX", "vm"),
            ("AK_SANDBOX_NETWORK", "bridge"),
            ("AK_SANDBOX_NETWORK", "host"),
            ("AK_SANDBOX_MEMORY", "1k"),
            ("AK_SANDBOX_MEMORY", "mucho"),
            ("AK_SANDBOX_CPUS", "0"),
            ("AK_SANDBOX_PIDS", "0"),
            ("AK_SANDBOX_PROXY", "http://p:3128"),
        ] {
            let mut vars = without_sandbox.clone();
            if name == "AK_SANDBOX" {
                vars.push((name, bad));
            } else {
                vars.extend([("AK_SANDBOX", "docker"), (name, bad)]);
            }
            let err = WorkerConfig::from_lookup(lookup(&vars)).err();
            assert!(
                matches!(err, Some(ConfigError::Invalid { name: n, .. }) if n == name),
                "{name}={bad}: {err:?}"
            );
        }
    }

    #[test]
    fn agent_env_is_path_and_the_declared_passthrough_only() {
        let mut vars = MINIMAL.to_vec();
        vars.extend([
            ("PATH", "/usr/bin"),
            ("HOME", "/home/ak"),
            ("AK_AGENT_ENV", "FAKE_CLAUDE_SCENARIO, GH_TOKEN"),
            ("FAKE_CLAUDE_SCENARIO", "success"),
            ("DATABASE_URL", "postgres://dueño:secreto@db/ak"),
        ]);
        let config = WorkerConfig::from_lookup(lookup(&vars)).unwrap();
        let keys: Vec<&str> = config.agent_env.keys().collect();
        // `HOME` del usuario nunca: cada corrida pone el suyo.
        assert_eq!(keys, ["FAKE_CLAUDE_SCENARIO", "PATH"]);
        assert_eq!(config.allowed_env, ["FAKE_CLAUDE_SCENARIO", "GH_TOKEN"]);
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaPolicyFile {
    five_hour: Option<WindowFile>,
    weekly: Option<WindowFile>,
    failover: Option<FailoverFile>,
}

/// `[failover]` (E4-S7, ADR-0035 §4): apagado salvo `critical_to_api = true`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FailoverFile {
    #[serde(default)]
    critical_to_api: bool,
    max_runs_per_hold: Option<u32>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowFile {
    warn: Option<f64>,
    reserve: Option<f64>,
    defer_window_secs: Option<u32>,
}

/// Umbrales del gate. Sin `AK_QUOTA_POLICY_FILE`, el archivo por defecto es opcional; uno
/// nombrado a propósito tiene que existir. Valores fuera de `0 < warn < reserve ≤ 1` o una
/// ventana de diferimiento de más de 6 h no arrancan.
pub fn load_quota_gate(path: Option<String>) -> Result<QuotaGate, ConfigError> {
    load_quota_policy(path).map(|(gate, _)| gate)
}

/// Umbrales y `[failover]` de `policies/quota.toml` (mismas reglas de archivo que
/// [`load_quota_gate`]).
/// Tabla de herramientas largas (E3-S4): `AK_LONG_TOOLS_FILE` o, sin ella,
/// `<policies>/long_tools.toml` si existe. Explícita y ausente, o inválida: el worker no arranca.
pub fn load_long_tools(
    path: Option<String>,
    policies_dir: &std::path::Path,
) -> Result<ak_policy::long_tools::LongTools, ConfigError> {
    let explicit = path.is_some();
    let path = path
        .map(PathBuf::from)
        .unwrap_or_else(|| policies_dir.join(LONG_TOOLS_FILE));
    let invalid = |value: String| ConfigError::Invalid {
        name: "AK_LONG_TOOLS_FILE",
        value,
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(ak_policy::long_tools::LongTools::default());
        }
        Err(e) => return Err(invalid(format!("{}: {e}", path.display()))),
    };
    ak_policy::long_tools::LongTools::parse(&text)
        .map_err(|e| invalid(format!("{}: {e}", path.display())))
}

/// `[own_loop]` (ADR-0069). Un archivo nombrado explícitamente tiene que existir.
pub fn load_own_loop(
    path: Option<String>,
    policies_dir: &std::path::Path,
) -> Result<ak_drivers::OwnLoopConfig, ConfigError> {
    let invalid = |value: String| ConfigError::Invalid {
        name: "AK_OWN_LOOP_FILE",
        value,
    };
    let explicit = path.is_some();
    let path = path
        .map(PathBuf::from)
        .unwrap_or_else(|| policies_dir.join(OWN_LOOP_FILE));
    if explicit && !path.exists() {
        return Err(invalid(format!("{}: no existe", path.display())));
    }
    ak_drivers::OwnLoopConfig::load(&path).map_err(invalid)
}

/// Registro de repositorios (ADR-0074 §1): `AK_REPOS_FILE` o, sin ella,
/// `<policies>/repos.toml` si existe. Explícito y ausente, inválido o con un `origin` local
/// inexistente (o que no es directorio): el worker no arranca.
pub fn load_repos(
    path: Option<String>,
    policies_dir: &std::path::Path,
) -> Result<ak_policy::repos::RepoRegistry, ConfigError> {
    ak_policy::repos::RepoRegistry::load(path.as_deref().map(std::path::Path::new), policies_dir)
        .map_err(|e| ConfigError::Invalid {
            name: "AK_REPOS_FILE",
            value: e.to_string(),
        })
}

pub fn load_quota_policy(path: Option<String>) -> Result<(QuotaGate, FailoverPolicy), ConfigError> {
    let explicit = path.is_some();
    let path = path.unwrap_or_else(|| DEFAULT_QUOTA_POLICY_FILE.to_owned());
    let invalid = |value: String| ConfigError::Invalid {
        name: "AK_QUOTA_POLICY_FILE",
        value,
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok((QuotaGate::default(), FailoverPolicy::default()));
        }
        Err(e) => return Err(invalid(format!("{path}: {e}"))),
    };
    parse_quota_policy(&text).map_err(|e| invalid(format!("{path}: {e}")))
}

pub fn parse_quota_gate(text: &str) -> Result<QuotaGate, String> {
    parse_quota_policy(text).map(|(gate, _)| gate)
}

pub fn parse_quota_policy(text: &str) -> Result<(QuotaGate, FailoverPolicy), String> {
    let file: QuotaPolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut failover = FailoverPolicy::default();
    if let Some(f) = file.failover {
        failover.critical_to_api = f.critical_to_api;
        if let Some(max) = f.max_runs_per_hold {
            failover.max_runs_per_hold = u8::try_from(max)
                .ok()
                .filter(|m| (1..=MAX_FAILOVER_RUNS_PER_HOLD).contains(m))
                .ok_or_else(|| {
                    format!(
                        "[failover]: max_runs_per_hold fuera de 1..={MAX_FAILOVER_RUNS_PER_HOLD}"
                    )
                })?;
        }
    }
    let mut gate = QuotaGate::default();
    for (name, src, dst) in [
        ("five_hour", file.five_hour, &mut gate.five_hour),
        ("weekly", file.weekly, &mut gate.weekly),
    ] {
        let Some(src) = src else { continue };
        let warn = src.warn.unwrap_or(dst.warn);
        let reserve = src.reserve.unwrap_or(dst.reserve);
        if !(warn > 0.0 && warn < reserve && reserve <= 1.0) {
            return Err(format!("[{name}]: se exige 0 < warn < reserve <= 1"));
        }
        let defer = src.defer_window_secs.map_or(dst.defer_window, |s| {
            chrono::TimeDelta::seconds(i64::from(s))
        });
        if defer > chrono::TimeDelta::hours(6) {
            return Err(format!("[{name}]: defer_window_secs > 6 h"));
        }
        *dst = WindowThresholds {
            warn,
            reserve,
            defer_window: defer,
        };
    }
    Ok((gate, failover))
}

#[cfg(test)]
mod quota_policy_tests {
    use super::*;

    #[test]
    fn quota_policy_overrides_defaults_and_rejects_nonsense() {
        let gate = parse_quota_gate("[weekly]\nwarn = 0.6\n").unwrap();
        assert_eq!(gate.weekly.warn, 0.6);
        assert_eq!(gate.weekly.reserve, 0.90);
        assert_eq!(gate.five_hour, QuotaGate::default().five_hour);
        assert!(parse_quota_gate("[five_hour]\nwarn = 0.97\n").is_err());
        assert!(parse_quota_gate("[five_hour]\nreserve = 1.5\n").is_err());
        assert!(parse_quota_gate("[otra]\nwarn = 0.5\n").is_err());
        assert!(parse_quota_gate("[failover]\ncritical_to_api = true\n").is_ok());
        // E4-S7: apagado por defecto, tope 2, acotado a 1..=10 y sin claves desconocidas.
        let (_, off) = parse_quota_policy("[weekly]\nwarn = 0.6\n").unwrap();
        assert_eq!(off, FailoverPolicy::default());
        assert!(!off.critical_to_api);
        let (_, on) = parse_quota_policy("[failover]\ncritical_to_api = true\n").unwrap();
        assert!(on.critical_to_api);
        assert_eq!(on.max_runs_per_hold, 2);
        let (_, three) =
            parse_quota_policy("[failover]\ncritical_to_api = true\nmax_runs_per_hold = 3\n")
                .unwrap();
        assert_eq!(three.max_runs_per_hold, 3);
        for bad in ["0", "11", "1000"] {
            assert!(
                parse_quota_policy(&format!("[failover]\nmax_runs_per_hold = {bad}\n")).is_err(),
                "{bad}"
            );
        }
        assert!(parse_quota_policy("[failover]\ncritical_to_api = \"si\"\n").is_err());
        assert!(parse_quota_policy("[failover]\notra = 1\n").is_err());
        // El ejemplo del repo (borrador) parsea y deja el failover apagado.
        let example = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../policies/quota.toml.example"),
        )
        .unwrap();
        let (_, ex) = parse_quota_policy(&example).unwrap();
        assert!(!ex.critical_to_api);
        assert_eq!(ex.max_runs_per_hold, 2);
        assert_eq!(load_quota_gate(None).unwrap(), QuotaGate::default());
        assert!(load_quota_gate(Some("/no/existe/quota.toml".into())).is_err());
    }
}

#[cfg(test)]
mod repos_tests {
    use super::*;

    #[test]
    fn repos_file_loading_and_local_origin_checks() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let local_repo = dir.path().join("local-repo");
        std::fs::create_dir_all(&local_repo).unwrap();
        let regular_file = dir.path().join("not-a-dir");
        std::fs::write(&regular_file, "x").unwrap();

        let policies_str = policies_dir.to_str().unwrap();
        let base = |extra: &[(&str, &str)]| {
            let mut vars = vec![
                ("AK_CLAUDE_BIN", "/opt/fake-claude"),
                ("AK_ROLES_DIR", "/tmp/roles"),
                ("AK_PRICE_VERSION", "abc123"),
                ("AK_ENV", "dev"),
                ("AK_SANDBOX", "host"),
                ("AK_POLICIES_DIR", policies_str),
            ];
            vars.extend_from_slice(extra);
            WorkerConfig::from_lookup(move |name| {
                vars.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            })
        };

        // Sin variable y sin archivo por defecto -> registro vacío.
        let cfg = base(&[]).unwrap();
        assert_eq!(cfg.repos, ak_policy::repos::RepoRegistry::default());

        // Variable definida y archivo ausente -> error.
        let missing = dir.path().join("no-existe.toml");
        let err = base(&[("AK_REPOS_FILE", missing.to_str().unwrap())])
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "AK_REPOS_FILE",
                ..
            }
        ));

        // Archivo inválido -> error.
        let bad_file = dir.path().join("bad.toml");
        std::fs::write(&bad_file, "extra = 1\n").unwrap();
        let err = base(&[("AK_REPOS_FILE", bad_file.to_str().unwrap())])
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "AK_REPOS_FILE",
                ..
            }
        ));

        // Archivo válido con URL https y ruta local existente -> registro cargado.
        let valid_file = dir.path().join("valid.toml");
        std::fs::write(
            &valid_file,
            format!(
                r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
publish_credential = "limceron-push"

[repos."org/local"]
origin = {:?}
default_branch = "main"
"#,
                local_repo.to_str().unwrap()
            ),
        )
        .unwrap();
        let repos_dir = dir.path().join("mirrors");
        let cfg = base(&[
            ("AK_REPOS_FILE", valid_file.to_str().unwrap()),
            ("AK_REPOS_DIR", repos_dir.to_str().unwrap()),
        ])
        .unwrap();
        assert!(cfg.repos.get("limceron-lang/limceron").is_some());
        assert!(cfg.repos.get("org/local").is_some());

        // Origin local inexistente -> error nombrando el repo.
        let missing_local_file = dir.path().join("missing-local.toml");
        let nonexistent_dir = dir.path().join("does-not-exist");
        std::fs::write(
            &missing_local_file,
            format!(
                "[repos.\"org/ausente\"]\norigin = {:?}\ndefault_branch = \"main\"\n",
                nonexistent_dir.to_str().unwrap()
            ),
        )
        .unwrap();
        let err = base(&[("AK_REPOS_FILE", missing_local_file.to_str().unwrap())])
            .err()
            .unwrap();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    name: "AK_REPOS_FILE",
                    ref value,
                } if value.contains("org/ausente")
            ),
            "{err}"
        );

        // Origin local que es un archivo regular (no directorio) -> error nombrando el repo.
        let file_origin = dir.path().join("file-origin.toml");
        std::fs::write(
            &file_origin,
            format!(
                "[repos.\"org/archivo\"]\norigin = {:?}\ndefault_branch = \"main\"\n",
                regular_file.to_str().unwrap()
            ),
        )
        .unwrap();
        let err = base(&[("AK_REPOS_FILE", file_origin.to_str().unwrap())])
            .err()
            .unwrap();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    name: "AK_REPOS_FILE",
                    ref value,
                } if value.contains("org/archivo")
            ),
            "{err}"
        );

        // Sin variable, pero archivo por defecto inválido -> error.
        std::fs::write(
            policies_dir.join("repos.toml"),
            "clave_desconocida = true\n",
        )
        .unwrap();
        let err = base(&[]).err().unwrap();
        assert!(matches!(
            err,
            ConfigError::Invalid {
                name: "AK_REPOS_FILE",
                ..
            }
        ));
    }
}

#[cfg(test)]
mod repo_mirror_config_tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    fn base_vars<'a>(
        policies_dir: &'a str,
        extra: &[(&'a str, &'a str)],
    ) -> Vec<(&'a str, &'a str)> {
        let mut vars = vec![
            ("AK_CLAUDE_BIN", "/opt/fake-claude"),
            ("AK_ROLES_DIR", "/tmp/roles"),
            ("AK_PRICE_VERSION", "abc123"),
            ("AK_ENV", "dev"),
            ("AK_SANDBOX", "host"),
            ("AK_POLICIES_DIR", policies_dir),
            ("AK_WORKSPACES_DIR", "/srv/ak/workspaces"),
        ];
        vars.extend_from_slice(extra);
        vars
    }

    #[test]
    fn repos_dir_optional_when_registry_empty_and_required_when_non_empty() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        // Registro vacío sin AK_REPOS_DIR -> Ok(None).
        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(policies_str, &[]))).unwrap();
        assert_eq!(cfg.repos_dir, None);

        // Registro vacío con AK_REPOS_DIR válido -> Ok(Some(..)).
        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[("AK_REPOS_DIR", "/srv/ak/repos")],
        )))
        .unwrap();
        assert_eq!(cfg.repos_dir, Some(PathBuf::from("/srv/ak/repos")));

        // Registro con al menos un repo y sin AK_REPOS_DIR -> Missing("AK_REPOS_DIR").
        let repos_file = dir.path().join("repos.toml");
        std::fs::write(
            &repos_file,
            "[repos.\"org/app\"]\norigin = \"https://github.com/org/app.git\"\ndefault_branch = \"main\"\n",
        )
        .unwrap();
        let err = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[("AK_REPOS_FILE", repos_file.to_str().unwrap())],
        )))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Missing("AK_REPOS_DIR"));

        // Con AK_REPOS_DIR válido -> Ok.
        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[
                ("AK_REPOS_FILE", repos_file.to_str().unwrap()),
                ("AK_REPOS_DIR", "/srv/ak/repos"),
            ],
        )))
        .unwrap();
        assert_eq!(cfg.repos_dir, Some(PathBuf::from("/srv/ak/repos")));
    }

    #[test]
    fn repos_dir_rejects_relative_parent_dir_and_workspaces_overlap() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        for bad in [
            "repos",
            "./repos",
            "/srv/ak/repos/../other",
            "/srv/ak/workspaces",
            "/srv/ak/workspaces/mirrors",
            "/srv/ak/workspaces/.",
            "/srv/ak",
            "/",
        ] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_REPOS_DIR", bad)],
            )))
            .err()
            .unwrap();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "AK_REPOS_DIR",
                        ..
                    }
                ),
                "esperaba Invalid para {bad:?}, obtuve {err:?}"
            );
        }

        // Prefijo de nombre similar pero directorio distinto -> válido.
        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[("AK_REPOS_DIR", "/srv/ak/workspaces-mirrors")],
        )))
        .unwrap();
        assert_eq!(
            cfg.repos_dir,
            Some(PathBuf::from("/srv/ak/workspaces-mirrors"))
        );
    }

    #[test]
    fn repos_dir_overlap_check_resolves_relative_workspaces_dir() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        let cwd = std::env::current_dir().unwrap();
        let rel_ws = "ak-rel-workspaces-check";
        let abs_ws = cwd.join(rel_ws);
        let inside_ws = abs_ws.join("mirrors");
        let parent_of_ws = cwd.clone();

        for bad in [
            abs_ws.to_str().unwrap(),
            inside_ws.to_str().unwrap(),
            parent_of_ws.to_str().unwrap(),
        ] {
            let vars = vec![
                ("AK_CLAUDE_BIN", "/opt/fake-claude"),
                ("AK_ROLES_DIR", "/tmp/roles"),
                ("AK_PRICE_VERSION", "abc123"),
                ("AK_ENV", "dev"),
                ("AK_SANDBOX", "host"),
                ("AK_POLICIES_DIR", policies_str),
                ("AK_WORKSPACES_DIR", rel_ws),
                ("AK_REPOS_DIR", bad),
            ];
            let err = WorkerConfig::from_lookup(lookup(&vars)).err().unwrap();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "AK_REPOS_DIR",
                        ..
                    }
                ),
                "esperaba Invalid para {bad:?} con workspaces relativo {rel_ws:?}, obtuve {err:?}"
            );
        }
    }

    #[test]
    fn repo_git_timeout_default_bounds_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(policies_str, &[]))).unwrap();
        assert_eq!(cfg.repo_git_timeout, Duration::from_secs(300));

        for (raw, expected) in [("10", 10), ("3600", 3600), ("120", 120)] {
            let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_REPO_GIT_TIMEOUT_SECS", raw)],
            )))
            .unwrap();
            assert_eq!(cfg.repo_git_timeout, Duration::from_secs(expected));
        }

        for bad in ["0", "9", "3601", "-5", "abc"] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_REPO_GIT_TIMEOUT_SECS", bad)],
            )))
            .err()
            .unwrap();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "AK_REPO_GIT_TIMEOUT_SECS",
                        ..
                    }
                ),
                "esperaba Invalid para {bad:?}, obtuve {err:?}"
            );
        }
    }

    #[test]
    fn halt_poll_interval_default_bounds_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(policies_str, &[]))).unwrap();
        assert_eq!(cfg.halt_poll_interval, Duration::from_millis(2000));

        for (raw, expected) in [("200", 200), ("10000", 10_000), ("500", 500)] {
            let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_HALT_POLL_INTERVAL_MS", raw)],
            )))
            .unwrap();
            assert_eq!(cfg.halt_poll_interval, Duration::from_millis(expected));
        }

        for bad in ["0", "199", "10001", "-1", "abc"] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_HALT_POLL_INTERVAL_MS", bad)],
            )))
            .err()
            .unwrap();
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        name: "AK_HALT_POLL_INTERVAL_MS",
                        ..
                    }
                ),
                "esperaba Invalid para {bad:?}, obtuve {err:?}"
            );
        }
    }

    #[test]
    fn github_api_url_validation_rejects_non_loopback_http_and_malformed_urls() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        for good in [
            "https://api.github.com",
            "https://ghe.example.com/api/v3",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_GITHUB_API_URL", good)],
            )))
            .unwrap();
            assert_eq!(cfg.github_api_url, good);
        }

        for bad in [
            "http://api.github.com",
            "http://10.0.0.1:8080",
            "https://usuario-secreto:clave-secreta-123@api.github.com",
            "https://api.github.com?token=secreto-query",
            "https://api.github.com#frag",
            "https://api.github.com/with space",
        ] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_GITHUB_API_URL", bad)],
            )))
            .err()
            .unwrap();
            assert_eq!(
                err,
                ConfigError::InvalidUrl {
                    name: "AK_GITHUB_API_URL",
                },
                "esperaba InvalidUrl para {bad:?}, obtuve {err:?}"
            );
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(
                !display.contains(bad),
                "Display no debe filtrar la URL: {display}"
            );
            assert!(
                !debug.contains(bad),
                "Debug no debe filtrar la URL: {debug}"
            );
            for secret in ["usuario-secreto", "clave-secreta-123", "secreto-query"] {
                assert!(
                    !display.contains(secret),
                    "Display filtró {secret}: {display}"
                );
                assert!(!debug.contains(secret), "Debug filtró {secret}: {debug}");
            }
        }
    }

    #[test]
    fn gitlab_api_url_validation_rejects_non_loopback_http_and_malformed_urls() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        for good in [
            "https://gitlab.com/api/v4",
            "https://gitlab.example.com/api/v4",
            "http://127.0.0.1:8080/api/v4",
            "http://localhost:8080/api/v4",
            "http://[::1]:8080/api/v4",
        ] {
            let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_GITLAB_API_URL", good)],
            )))
            .unwrap();
            assert_eq!(cfg.gitlab_api_url, good);
        }

        for bad in [
            "http://gitlab.com/api/v4",
            "http://10.0.0.1:8080/api/v4",
            "https://usuario-secreto:clave-secreta-123@gitlab.com/api/v4",
            "https://gitlab.com/api/v4?token=secreto-query",
            "https://gitlab.com/api/v4#frag",
            "https://gitlab.com/api/v4 con espacio",
        ] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(
                policies_str,
                &[("AK_GITLAB_API_URL", bad)],
            )))
            .err()
            .unwrap();
            assert_eq!(
                err,
                ConfigError::InvalidUrl {
                    name: "AK_GITLAB_API_URL",
                },
                "esperaba InvalidUrl para {bad:?}, obtuve {err:?}"
            );
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(
                !display.contains(bad),
                "Display no debe filtrar la URL: {display}"
            );
            assert!(
                !debug.contains(bad),
                "Debug no debe filtrar la URL: {debug}"
            );
            for secret in ["usuario-secreto", "clave-secreta-123", "secreto-query"] {
                assert!(
                    !display.contains(secret),
                    "Display filtró {secret}: {display}"
                );
                assert!(!debug.contains(secret), "Debug filtró {secret}: {debug}");
            }
        }
    }

    #[test]
    fn worker_id_length_is_bounded_to_200_chars() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        let exact_200 = "w".repeat(200);
        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[("AK_WORKER_ID", &exact_200)],
        )))
        .unwrap();
        assert_eq!(cfg.worker_id, exact_200);

        let too_long = "w".repeat(201);
        let err = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[("AK_WORKER_ID", &too_long)],
        )))
        .err()
        .unwrap();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    name: "AK_WORKER_ID",
                    ..
                }
            ),
            "esperaba Invalid para AK_WORKER_ID de 201 caracteres, obtuve {err:?}"
        );
    }

    #[test]
    fn pr_watch_timing_defaults_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let policies_str = policies_dir.to_str().unwrap();

        let cfg = WorkerConfig::from_lookup(lookup(&base_vars(policies_str, &[]))).unwrap();
        assert_eq!(cfg.pr_review_min_interval, Duration::from_secs(300));
        assert_eq!(cfg.pr_stale_notify, Some(Duration::from_secs(259_200)));
        assert_eq!(
            cfg.pr_watch_timing(),
            ak_scheduler::pr_watches::PrWatchTiming::default()
        );

        let cfg_zero = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[
                ("AK_PR_REVIEW_MIN_INTERVAL_SECS", "0"),
                ("AK_PR_STALE_NOTIFY_SECS", "0"),
            ],
        )))
        .unwrap();
        assert_eq!(cfg_zero.pr_review_min_interval, Duration::ZERO);
        assert_eq!(cfg_zero.pr_stale_notify, None);
        assert_eq!(cfg_zero.pr_watch_timing().stale_after, None);

        let cfg_max = WorkerConfig::from_lookup(lookup(&base_vars(
            policies_str,
            &[
                ("AK_PR_REVIEW_MIN_INTERVAL_SECS", "3600"),
                (
                    "AK_PR_STALE_NOTIFY_SECS",
                    &MAX_PR_STALE_NOTIFY_SECS.to_string(),
                ),
            ],
        )))
        .unwrap();
        assert_eq!(cfg_max.pr_review_min_interval, Duration::from_secs(3600));
        assert_eq!(
            cfg_max.pr_stale_notify,
            Some(Duration::from_secs(MAX_PR_STALE_NOTIFY_SECS))
        );

        for (var, bad) in [
            ("AK_PR_REVIEW_MIN_INTERVAL_SECS", "3601"),
            ("AK_PR_REVIEW_MIN_INTERVAL_SECS", "-1"),
            ("AK_PR_REVIEW_MIN_INTERVAL_SECS", "abc"),
            (
                "AK_PR_STALE_NOTIFY_SECS",
                &(MAX_PR_STALE_NOTIFY_SECS + 1).to_string(),
            ),
            ("AK_PR_STALE_NOTIFY_SECS", "-5"),
            ("AK_PR_STALE_NOTIFY_SECS", "tres-dias"),
        ] {
            let err = WorkerConfig::from_lookup(lookup(&base_vars(policies_str, &[(var, bad)])))
                .err()
                .unwrap();
            assert!(
                matches!(err, ConfigError::Invalid { name, .. } if name == var),
                "esperaba Invalid para {var}={bad:?}, obtuve {err:?}"
            );
        }
    }
}
