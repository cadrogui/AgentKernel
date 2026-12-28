#![forbid(unsafe_code)]
//! Plano de ejecución (ADR-0013, ADR-0018): toma jobs con lease, corre el driver del rol,
//! asienta el uso en el ledger, cierra el job y verifica.
//!
//! Esqueleto vertical: el worker también corre las pasadas del scheduler (`reap_expired` y
//! `schedule_actionable`) en cada vuelta. Es provisional; cuando `ak-server` tenga su loop de
//! scheduler, el worker solo hará checkout.

pub mod activity;
pub mod budget;
mod canary;
pub mod config;
pub mod experiments;
mod memory;
mod merge;
pub mod model_router;
pub mod repo;
pub mod repo_pr;
pub mod repo_publish;
pub mod repo_save;
pub mod secret_scan;
pub mod skills;
pub mod spool;
pub mod tools;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ak_context::{
    BreakpointPolicy, CompiledPrompt, ContextCompiler, ContextError, EventInput,
    HeuristicEstimator, HumanExchange, Layer, PinnedL0, ProjectContext, RoleContext,
    TokenEstimator, ToolPlan, ToolSearch, WakeContext,
};
use ak_domain::{
    ApprovalId, ApprovalState, CacheTtl, CanonicalEvent, CorrelationId, DedupeKey, EventId,
    EventKind, EventSource, IssueId, IssueState, PreviousOutcome, PreviousRun, RawRef, RiskClass,
    RunId, SessionDecision, SessionInputs, SessionPlan, Subject, TenantId, WakeCause,
    decide_session, valid_session_ref,
};
use ak_drivers::{
    BudgetGate, CHECKPOINT_MAX_CHARS, CacheBreakpoints, CancelFlag, Capabilities, Checkpoint,
    DeclaredStatus, ExecutionPort, ExecutionStack, FactoryConfig, FactoryError, FailureKind,
    HealthError, HostLauncher, Launcher, LedgerContext, LedgerSink, LedgerStatus, MeteredRun,
    Mount, Profile, ProfileFactory, PromptLayer, Role, RoleBreaker, RoleDirective, RunOutcome,
    RunRequest, RunResult, RunUsage, SandboxEnv, SandboxHandle, StackDeps, usage_from_stream,
};
use ak_ledger::{EntryDraft, LedgerError, LedgerRepository, PriceTable, PriceVersion, price};
use ak_rules::{ConfigError as RoutingError, Router, RouterConsumer};
use ak_scheduler::merges::MergeStep;
use ak_scheduler::objectives::{MetricSources, ObjectiveTracker};
use ak_scheduler::pr_watches::{PrClosureSettlement, PrWatchStep};
use ak_scheduler::quota::{QuotaRun, UsageLimitSignal};
use ak_scheduler::{
    BreakerConfig, Checkout, DeclaredNotice, Heartbeat, JobOutcome, Lease, LeaseConfig, Metrics,
    PlanVerdict, PlannerConsumer, Scheduler, SchedulerConfig, SchedulerError, WorkerId,
};
use ak_store::issue_events::IssueEventRecord;
use ak_store::objects::{FsObjectStore, ObjectStore, ObjectStoreError};
use ak_store::pauses;
use ak_store::quota;
use ak_store::runs::{RecoveryCandidate, SandboxRef};
use ak_store::{
    PgPool, StoreError, approvals, bus, events, issue_events, issues, jobs, runs, tool_jobs,
    traces, verifications, workers,
};
use ak_supervisor::{
    CONTAINER_INPUT, CONTAINER_WORKDIR, CliNonDumpableIssue, CliNonDumpableStatus, DockerClient,
    DockerError, DockerLauncher, Removal, pep, read_guard, rtk,
};
use ak_verifiers::{
    BasePin, BasePins, CheckResult, ExpectedWorktreeTree, FailReason, GithubApi, HeadRef,
    HeadRefSource, SandboxExec, Suite, SuiteDeps, VerifierSpec, VerifyContext,
};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub use ak_verifiers::Verdict;
pub use config::{ConfigError, SandboxMode, ToolSettings, WorkerConfig};
pub use spool::RunPaths;

/// Tope del guardado de la rama del issue cuando una corrida fue cortada por parada de
/// emergencia (T-13a, ADR-0075 §5).
pub(crate) const HALT_REPO_SAVE_CAP: Duration = Duration::from_secs(30);

const HALTED_HANDOFF_SUMMARY: &str = "corrida interrumpida por parada de emergencia de la plataforma; los cambios locales no guardados pudieron perderse";
const HALTED_HANDOFF_NEXT_STEP: &str =
    "revisar el estado del repositorio antes de seguir y retomar la tarea desde lo pendiente";

/// Aborta una tarea en segundo plano al salir del ámbito, evitando fugas ante un `?`.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Resultado de pedir al broker las credenciales de una corrida.
enum IssuedCredentials {
    Issued {
        env: SandboxEnv,
        has_r3: bool,
    },
    Denied(String),
    /// El broker rechazó por parada de emergencia (`reason == "platform_halted"`): no bloquea el
    /// issue con `CredentialDenied` sino que difiere con `PlatformHalted` (ADR-0075 §4).
    PlatformHalted,
}

/// Cómo se invoca el perfil, en el fondo de la pila de decoradores (ADR-0030). Seam para
/// tests (p. ej. simular un pánico del driver); en producción es `Profile::run`.
pub type DriverFn = fn(&Profile, &RunRequest) -> RunResult;

fn run_profile(profile: &Profile, request: &RunRequest) -> RunResult {
    profile.run(request)
}

/// El perfil con la invocación del worker, como fondo de la pila.
struct DriverPort<'a> {
    profile: &'a Profile,
    driver: DriverFn,
}

impl ExecutionPort for DriverPort<'_> {
    fn capabilities(&self) -> Capabilities {
        self.profile.capabilities()
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        (self.driver)(self.profile, request)
    }
}

/// Pila fija de decoradores de una corrida (ADR-0030) sobre el perfil elegido.
fn build_stack<'a>(
    role: &'a Role,
    profile: &str,
    driver: DriverFn,
    tenant_id: TenantId,
    run_id: RunId,
    deps: &StackDeps,
    metering_removed: bool,
) -> ExecutionStack<DriverPort<'a>> {
    let profile = role.profile(profile).unwrap_or_else(|| first_profile(role));
    let stack = ExecutionStack::new(
        DriverPort { profile, driver },
        profile.ledger_context(tenant_id, run_id),
        role.fallback_profile.clone(),
        deps,
    );
    #[cfg(feature = "mutation-testing")]
    if metering_removed {
        return stack.without_metering_for_mutation_test();
    }
    #[cfg(not(feature = "mutation-testing"))]
    let _ = metering_removed;
    stack
}

/// Escritura en el ledger con valorización y reintentos (corrida y recuperación).
#[derive(Clone)]
struct LedgerWriter {
    ledger: LedgerRepository,
    prices: Arc<PriceTable>,
    retries: u32,
    retry_base: Duration,
}

impl LedgerWriter {
    async fn append_once(&self, run_id: RunId, drafts: &[EntryDraft]) -> Result<bool, LedgerError> {
        let priced: Vec<_> = drafts
            .iter()
            .map(|d| {
                let entry = price(&self.prices, d.clone());
                if entry.unpriced() {
                    tracing::warn!(run_id = %run_id, model = %d.model, "asiento sin precio (unpriced)");
                }
                entry
            })
            .collect();
        Ok(self
            .ledger
            .append_run_once(run_id, &priced)
            .await?
            .is_some())
    }

    /// Reintenta con espera creciente (`ledger_retry_base` × 2ⁿ). "Ya asentada" (por la
    /// recuperación de otro worker) cuenta como éxito.
    async fn append_with_retry(
        &self,
        run_id: RunId,
        drafts: &[EntryDraft],
    ) -> Result<(), LedgerError> {
        let mut delay = self.retry_base;
        let mut attempt = 0;
        loop {
            match self.append_once(run_id, drafts).await {
                Ok(_) => return Ok(()),
                Err(err) if attempt < self.retries => {
                    attempt += 1;
                    tracing::warn!(run_id = %run_id, attempt, error = %err, "asiento rechazado; se reintenta");
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
                Err(err) => return Err(err),
            }
        }
    }
}

/// Sumidero del `MeteringDecorator` (ADR-0018, ADR-0030): primero la copia durable en el
/// spool (`usage.json`) y después el ledger con reintentos. Corre en el hilo del driver.
struct WorkerLedgerSink {
    writer: LedgerWriter,
    workspaces_dir: std::path::PathBuf,
    runtime: tokio::runtime::Handle,
}

impl LedgerSink for WorkerLedgerSink {
    fn record(&self, run_id: RunId, drafts: &[EntryDraft]) -> LedgerStatus {
        let paths = RunPaths::new(&self.workspaces_dir, run_id);
        let spooled = paths.spool.is_dir() && spool::write_usage(&paths, drafts).is_ok();
        match self
            .runtime
            .block_on(self.writer.append_with_retry(run_id, drafts))
        {
            Ok(()) => LedgerStatus::Recorded {
                entries: drafts.len(),
            },
            Err(err) => {
                tracing::error!(
                    run_id = %run_id,
                    error = %err,
                    spooled,
                    "el ledger no aceptó el asiento; queda en el spool para la recuperación"
                );
                LedgerStatus::Pending { spooled }
            }
        }
    }
}

const RECOVERY_BATCH: i64 = 100;
/// Cada cuánto barre la retención de trazas (como mucho).
const TRACE_PURGE_EVERY: Duration = Duration::from_secs(3600);
/// Tope de eventos cubiertos que entran a L2 (los más recientes).
const COVERED_EVENTS_LIMIT: usize = 50;
/// Lote del relay del outbox y del router por vuelta (E1-S5, E2-S1).
const BUS_BATCH: i32 = 500;

/// Pausa por cuota cuando el proveedor no informa cuándo se reinicia la ventana.

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("tabla de precios {path}: {message}")]
    Prices { path: String, message: String },
    #[error("roles en {path}: {message}")]
    Roles { path: String, message: String },
    #[error("tabla del router de modelos {path}: {message}")]
    ModelRouting { path: String, message: String },
    #[error(transparent)]
    Verifiers(#[from] ak_verifiers::SpecError),
    #[error("cliente de GitHub de los verificadores: {0}")]
    Github(String),
    #[error(transparent)]
    Role(#[from] FactoryError),
    #[error(transparent)]
    Routing(#[from] RoutingError),
    #[error(transparent)]
    Health(#[from] HealthError),
    #[error(transparent)]
    Context(#[from] ContextError),
    #[error(transparent)]
    Scheduler(#[from] SchedulerError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("directorio de trabajo {path}: {message}")]
    Workspace { path: String, message: String },
    #[error("la tarea del driver terminó mal: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Objectives(#[from] ak_scheduler::objectives::ObjectiveError),
    #[error("sandbox docker: {0}")]
    Sandbox(#[from] ak_supervisor::DockerError),
    #[error(transparent)]
    Traces(#[from] ObjectStoreError),
    #[error("broker de credenciales: {0}")]
    Broker(String),
    #[error("router de modelos: {0}")]
    ModelUnavailable(String),
    #[error("repositorio: {0}")]
    RepoUnavailable(String),
    #[error("paquete de incidente: {0}")]
    Enrich(#[from] ak_enricher::EnrichError),
}

/// Resultado de [`Worker::run_until_idle_with_timeout`]: corridas cerradas, si venció el
/// plazo y cualquier sandbox o contenedor que siguiera vivo tras cortar y recuperar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdleUntilReport {
    pub runs: Vec<RunReport>,
    pub timed_out: bool,
    pub surviving_sandboxes: Vec<String>,
}

/// Qué pasó con una corrida tomada por el worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub run_id: RunId,
    pub issue_id: IssueId,
    pub role: String,
    /// `completed`, `max_turns`, `driver_panic` o el motivo de falla del driver.
    pub outcome: String,
    /// `None` si el lease se perdió antes de cerrar el job.
    pub job_outcome: Option<JobOutcome>,
    /// Estado del issue al terminar (después de verificar, si correspondía).
    pub issue_state: Option<IssueState>,
    pub verdict: Option<Verdict>,
    /// Asientos escritos por esta corrida (0 si quedaron pendientes en el spool).
    pub ledger_entries: usize,
    /// El ledger no aceptó el asiento después de los reintentos: queda en `.ak/usage.json`
    /// y lo escribe la recuperación de una vuelta siguiente.
    pub ledger_pending: bool,
    pub lease_lost: bool,
    /// Clave de la traza en el object store (`runs.trace_ref`); `None` si no se pudo guardar.
    pub trace_ref: Option<String>,
    /// Decisiones del PEP registradas como `policy.decided` (E6-S5; 0 en modo host).
    pub pep_decisions: usize,
    /// Aprobación R3 pedida por esta corrida (E6-S3): el issue quedó en `waiting_approval`.
    pub approval_id: Option<ApprovalId>,
    /// Herramienta larga que delegó esta corrida (E3-S4): el issue quedó en `awaiting_tool`.
    pub tool_job: Option<Uuid>,
    /// Commit que quedó en `refs/heads/ak/issue-<id>` del espejo al cerrar la corrida (T-09b).
    pub saved_commit: Option<String>,
    /// Commit exacto publicado en el origen tras el escaneo limpio (T-16b, ADR-0074 §5.3).
    pub published_commit: Option<String>,
    /// Resultado del paso de PR tras el `push` (T-17b, ADR-0074 §5.4). `None` si no se publicó o
    /// si el paso de PR falló o se cortó.
    pub published_pr: Option<PublishedPr>,
    /// Resultado resumido del escaneo de secretos previo a publicar (T-14, ADR-0074 §5.2).
    /// `None` si el escaneo no aplicó (sin repo o sin `publish_credential`) o no llegó a correr.
    pub secret_scan: Option<SecretScanSummary>,
}

/// Resultado del paso de PR tras un `push` exitoso en [`RunReport`] (T-17b, ADR-0074 §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishedPr {
    /// Se creó un PR nuevo en la forja y se vinculó su huella al issue.
    Created { number: u64, fingerprint: String },
    /// Ya existía un PR abierto para la rama; se reutilizó y aseguró su huella.
    Reused { number: u64, fingerprint: String },
    /// El origen del repo es local: se publicó la rama sin abrir PR.
    SkippedLocalOrigin,
}

/// Resultado resumido del escaneo previo a publicar en [`RunReport`]. Nunca incluye contenido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretScanSummary {
    Clean {
        commit: String,
        base_commit: String,
    },
    Detected {
        commit: String,
        base_commit: String,
        classes: Vec<String>,
        total_findings: usize,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Eventos que el router consumió en esta vuelta.
    pub routed: usize,
    pub scheduled: usize,
    pub runs: Vec<RunReport>,
    pub daily_cap_reached: bool,
    pub recovery: RecoveryReport,
    /// Pedidos de merge que se cerraron en esta vuelta (confirmados, bloqueados o devueltos a
    /// la cola; E8-S5).
    pub merges_settled: usize,
    /// Esperas de PR en modo manual que cerraron o despertaron un issue en esta vuelta (incluido
    /// cierre tardío desde `blocked`/`pr_closed`; T-18c-4, ADR-0077 §4.7).
    pub pr_watches_settled: usize,
    /// Herramientas largas de este worker que siguen corriendo o en cola al final de la vuelta
    /// (E3-S4): con alguna, `--until-idle` no termina.
    pub tools_live: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Corridas asentadas desde el spool.
    pub recorded: Vec<RunId>,
    /// Corridas con un grupo de procesos vivo o un contenedor que se mató.
    pub killed: Vec<RunId>,
    /// Contenedores propios (etiqueta `ak.owner`) sin corrida viva que el reconciliador
    /// eliminó.
    pub containers_removed: Vec<String>,
    /// Corridas propias abiertas que se cerraron como falla de infraestructura (arranque).
    pub closed: Vec<RunId>,
}

/// Resumen del barrido de temporales `.save-*` y `.askpass-*` y mantenimiento de espejos al
/// arrancar el worker (ADR-0074 §2, §4 y §5.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupRepoMaintenance {
    /// Cantidad de temporales `.save-<repo>-<run_id>` borrados en este arranque.
    pub save_temps_removed: usize,
    /// Cantidad de temporales `.askpass-<repo>` borrados en este arranque (H3).
    pub askpass_temps_removed: usize,
    /// Repositorios cuyo espejo se compactó en este arranque.
    pub mirrors_compacted: Vec<String>,
    /// Fallas (candado ocupado, error de E/S o `git`) registradas sin impedir el arranque.
    pub errors: usize,
}

pub struct Worker {
    config: WorkerConfig,
    /// Fuentes del paquete de incidente (E12-S2, ADR-0070).
    enrich: ak_enricher::EnrichConfig,
    pool: PgPool,
    scheduler: Scheduler,
    writer: LedgerWriter,
    /// Presupuesto de la guarda (ADR-0030): por defecto los `budgets` de la base (E5-S2).
    budget: Arc<dyn BudgetGate>,
    worker_id: WorkerId,
    roles: BTreeMap<String, Arc<Role>>,
    /// Entrada de L0 y L0 fijada por rol (E10-S1): se compila una vez al cargar el rol.
    contexts: BTreeMap<String, (RoleContext, PinnedL0)>,
    /// `[[verifiers]]` de cada rol (E8-S1, ADR-0042), validados al cargar.
    verifier_specs: BTreeMap<String, Vec<VerifierSpec>>,
    /// Experimento activo de cada rol (E13-S2, ADR-0073) y la variante cargada de cada brazo que
    /// no es `control`, por `(rol, brazo)`. Vacíos sin `AK_EXPERIMENTS_FILE`.
    experiments: BTreeMap<String, experiments::ExperimentSpec>,
    variants: BTreeMap<(String, String), Variant>,
    /// Brazo de la corrida en curso (si no es `control`): las búsquedas por rol de esa corrida
    /// usan la variante. Lo fija `run_job` y vale solo para ese `run_id`.
    current_arm: Option<(RunId, String)>,
    suite_deps: SuiteDeps,
    compiler: ContextCompiler,
    cap_logged_since: Option<DateTime<Utc>>,
    driver: DriverFn,
    /// Router de eventos (E2-S1), si hay `AK_ROUTING_FILE`.
    router: Option<RouterConsumer>,
    /// Router de modelos (E11-S2, ADR-0072), si hay `AK_MODEL_ROUTING_FILE`.
    model_router: Option<model_router::ModelRouter>,
    /// Consumidor `planner` (E8-S4), si la planificación está activada (`AK_PLANNING_ROLE`).
    planner: Option<PlannerConsumer>,
    startup_recovery: RecoveryReport,
    startup_repo_maintenance: StartupRepoMaintenance,
    /// `<host>:<AK_WORKSPACES_DIR>`: dónde viven los spools de este worker (N3). También es la
    /// etiqueta `ak.owner` de sus contenedores.
    spool_ref: String,
    /// Recomputación de objetivos (E8-S3): tras cada corrida y cada `objectives_interval`.
    objectives: ObjectiveTracker,
    objectives_due: Instant,
    /// Para eliminar contenedores en la recuperación (en cualquier modo).
    docker: DockerClient,
    /// Solo en modo docker: el reconciliador lista los contenedores con su etiqueta.
    docker_owner: Option<String>,
    /// Object store de trazas (E3-S5, ADR-0028).
    traces: Arc<dyn ObjectStore>,
    last_trace_purge: Option<std::time::Instant>,
    /// Dónde corren las corridas: la medición lo usa para matar el sandbox tras un pánico.
    launcher: Arc<dyn Launcher>,
    /// Broker de credenciales (E3-S2, ADR-0048): solo si algún rol declara `credentials` o
    /// `[merge]`.
    broker: Option<Arc<ak_broker::Broker>>,
    /// Merge autónomo (E8-S5, ADR-0052): solo si algún rol declara `[merge]`.
    merger: Option<merge::Merger>,
    /// Latido (E7-S5, ADR-0034 §2): host y arranque de este proceso.
    host: String,
    started_at: DateTime<Utc>,
    /// Herramientas largas en curso (E3-S4, ADR-0057).
    tools: tools::ToolRunner,
    tool_ctx: tools::ToolContext,
    /// Binario `git` usado al preparar el espejo y clon de la corrida (por defecto `"git"`;
    /// sobreescribible en tests para probar orígenes `https://` sin salir a la red, L-056).
    repo_git_bin: std::path::PathBuf,
    /// Binario `git` usado al publicar desde el espejo (por defecto `"git"`; sobreescribible en
    /// tests para inyectar un `git` sustituto sin tocar `PATH`, L-056).
    publish_git_bin: std::path::PathBuf,
    /// Cliente de la forja GitHub para abrir/reutilizar PRs tras el `push` (T-17b, ADR-0074 §5.4).
    publish_forge: ak_verifiers::forge::GithubForge,
    /// Espera inicial entre reintentos transitorios de `git push` y de PR (por defecto
    /// `repo_publish::INITIAL_RETRY_BACKOFF`; sobreescribible en tests).
    publish_retry_backoff: Duration,
    /// Plazo límite opcional para [`Worker::run_until_idle_with_timeout`]. Cuando vence, se
    /// cancela la corrida o verificación en curso por su camino normal en vez de soltar el futuro.
    deadline: Option<Instant>,
    #[cfg(feature = "mutation-testing")]
    unmetered: bool,
}

impl Worker {
    /// Carga precios y roles (`*.toml` de `roles_dir`, nunca `*.example`), verifica el login
    /// de cada perfil con un `HOME` aislado y recupera lo que haya dejado un worker caído:
    /// mata grupos de procesos huérfanos, asienta desde el spool y cierra sus corridas.
    pub async fn new(
        config: WorkerConfig,
        pool: PgPool,
        metrics: Metrics,
    ) -> Result<Self, WorkerError> {
        config::validate_oauth_token(&config.agent_env)?;
        let prices = load_prices(&config.prices_file, &config.price_version)?;
        // Una regla inválida impide arrancar (E2-S1).
        let router = match &config.routing_file {
            Some(path) => Some(RouterConsumer::new(Arc::new(Router::load(path)?))),
            None => {
                tracing::warn!("sin AK_ROUTING_FILE: el worker no enruta eventos");
                None
            }
        };
        let probe_home = config.workspaces_dir.join(".probe-home");
        std::fs::create_dir_all(&probe_home).map_err(|e| WorkerError::Workspace {
            path: probe_home.display().to_string(),
            message: e.to_string(),
        })?;
        let host = rustix::system::uname()
            .nodename()
            .to_string_lossy()
            .chars()
            .take(255)
            .collect::<String>();
        let spool_ref = format!(
            "{}:{}",
            host,
            std::fs::canonicalize(&config.workspaces_dir)
                .unwrap_or_else(|_| config.workspaces_dir.clone())
                .display()
        );
        let traces: Arc<dyn ObjectStore> = Arc::new(FsObjectStore::open(&config.traces_dir)?);
        let docker = DockerClient::new(config.docker_bin.clone(), &config.docker_env);
        let (launcher, docker_owner): (Arc<dyn Launcher>, Option<String>) = match &config.sandbox {
            SandboxMode::Host => {
                tracing::warn!(
                    "AK_SANDBOX=host: la CLI corre con el uid del worker; el aislamiento es solo de HOME y entorno (ADR-0018)"
                );
                tracing::warn!(
                    "AK_SANDBOX=host: sin hook de RTK ni `rtk gain`; la salida de bash llega sin comprimir (invariante 8 solo en docker, ADR-0029)"
                );
                (Arc::new(HostLauncher), None)
            }
            SandboxMode::Docker(settings) => {
                let launcher = DockerLauncher::new(docker.clone(), settings.clone(), &spool_ref);
                let check = launcher.clone();
                let claude_bin = config.claude_bin.clone();
                let cli_status = tokio::task::spawn_blocking(
                    move || -> Result<CliNonDumpableStatus, DockerError> {
                        check.check()?;
                        check.check_cli_non_dumpable(&claude_bin)
                    },
                )
                .await??;
                match decide_cli_non_dumpable(
                    &config.policy_env,
                    &settings.image,
                    &config.claude_bin,
                    &cli_status,
                ) {
                    CliNonDumpableDecision::Allow => {}
                    CliNonDumpableDecision::Warn(msg) => {
                        tracing::warn!("{msg}");
                    }
                    CliNonDumpableDecision::Reject(msg) => {
                        return Err(WorkerError::Sandbox(DockerError::Failed {
                            command: "run (sonda de CLI no volcable)".to_owned(),
                            stderr: msg,
                        }));
                    }
                }
                // Las políticas del PEP (E6-S5) se validan al arrancar: si no cargan, ninguna
                // corrida en docker podría empezar y el worker no debe quedar vivo sin decirlo.
                ak_policy::PolicyEngine::load_dir(&config.policies_dir).map_err(|e| {
                    WorkerError::Workspace {
                        path: config.policies_dir.display().to_string(),
                        message: format!(
                            "políticas del PEP (AK_POLICIES_DIR): {e}; el worker en docker no arranca"
                        ),
                    }
                })?;
                (Arc::new(launcher), Some(spool_ref.clone()))
            }
        };
        let mut probe_env = config.agent_env.clone();
        match config.sandbox {
            SandboxMode::Host => {
                probe_env.set("HOME", probe_home.display().to_string());
            }
            // En el contenedor, `HOME` y `PATH` son los de la imagen.
            SandboxMode::Docker(_) => {
                probe_env.remove("PATH");
            }
        }
        let factory = ProfileFactory::new(FactoryConfig {
            tenant: config.tenant,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: config.claude_bin.clone(),
            launcher: Arc::clone(&launcher),
            probe_env,
            allowed_env: config.allowed_env.clone(),
            own_loop: config.own_loop.clone(),
        });
        let compiler = ContextCompiler::standard();
        let mut roles = BTreeMap::new();
        let mut contexts = BTreeMap::new();
        let mut verifier_specs = BTreeMap::new();
        let mut merge_specs = BTreeMap::new();
        let mut variants = BTreeMap::new();
        let mut active_experiments = BTreeMap::new();
        for path in role_files(&config.roles_dir)? {
            let role = factory.load_role_file(&path)?;
            let context = RoleContext::load_file(&path)?;
            let specs = ak_verifiers::load_role_file(&path)?;
            reject_self_app_checks(&path, &specs, &config.github_self_app_ids)?;
            if let Some(spec) = ak_verifiers::merge::load_role_merge(&path, &specs)? {
                merge_specs.insert(role.name.clone(), spec);
            }
            verifier_specs.insert(role.name.clone(), specs);
            // Presupuestos absurdos o deriva fallan acá, al arrancar (E10-S1).
            let pinned = compiler.check_role(&context)?;
            tracing::info!(
                role = %role.name,
                l0_hash = %pinned.hash,
                l0_tokens = pinned.layer.tokens,
                "L0 del rol compilada"
            );
            for skill in &context.skills {
                tracing::info!(
                    role = %role.name,
                    skill = %skill.name,
                    sha256 = %skill.sha256,
                    preload = skill.preload,
                    license = %skill.license,
                    "skill del rol"
                );
            }
            // Plan de herramientas por perfil (E10-S3, ADR-0066): se valida al cargar el rol y
            // queda la diferencia de tokens contra cargarlas todas.
            for profile in &role.profiles {
                let plan = context.tool_plan(ToolSearch::from_capability(
                    profile.capabilities().tool_search,
                ));
                tracing::info!(
                    role = %role.name,
                    profile = %profile.spec().name,
                    mode = ?plan.mode,
                    loaded = plan.loaded.len(),
                    deferred = plan.deferred.len(),
                    excluded = plan.excluded.len(),
                    tool_tokens_loaded = plan.loaded_tokens,
                    tool_tokens_saved = plan.saved_tokens,
                    "plan de herramientas del perfil"
                );
            }
            if let Some(spec) = config.experiments.active_for(&role.name) {
                for (arm, variant) in
                    load_variants(&factory, &compiler, &path, &role, &pinned, spec)?
                {
                    let probe = Arc::clone(&variant.role);
                    tokio::task::spawn_blocking(move || probe.health_check()).await??;
                    variants.insert((role.name.clone(), arm), variant);
                }
                active_experiments.insert(role.name.clone(), spec.clone());
            }
            contexts.insert(role.name.clone(), (context, pinned));
            if role.profiles.len() > 1 {
                tracing::warn!(
                    role = %role.name,
                    "el rol declara varios perfiles; el esqueleto usa solo el primero"
                );
            }
            if ak_drivers::GitIdentity::for_role(&role.name).is_none() {
                tracing::warn!(
                    role = %role.name,
                    "el nombre del rol no admite identidad git (H40, ADR-0074); las corridas irán sin identidad git"
                );
            }
            let role = Arc::new(role);
            let probe = Arc::clone(&role);
            tokio::task::spawn_blocking(move || probe.health_check()).await??;
            tracing::info!(role = %role.name, path = %path.display(), "rol cargado");
            roles.insert(role.name.clone(), role);
        }
        if roles.is_empty() {
            return Err(WorkerError::Roles {
                path: config.roles_dir.display().to_string(),
                message: "no hay ningún rol (*.toml)".to_owned(),
            });
        }
        // RH-22 (H22): si la planificación está activada, el rol planner debe existir en `roles`
        // y declarar `[planning].target_roles` no vacío con al menos un rol destino cargado; falla
        // cerrado si falta, no existe o está vacío.
        if let Some(planning) = &config.planning {
            let Some(planner) = roles.get(&planning.role) else {
                return Err(WorkerError::Roles {
                    path: config.roles_dir.display().to_string(),
                    message: format!(
                        "planificación (AK_PLANNING_ROLE): el rol {:?} no está cargado",
                        planning.role
                    ),
                });
            };
            if planner.planning.target_roles.is_empty() {
                return Err(WorkerError::Roles {
                    path: config.roles_dir.display().to_string(),
                    message: format!(
                        "el rol planner {:?} exige [planning].target_roles no vacío (RH-22)",
                        planning.role
                    ),
                });
            }
            let has_loaded_target = planner
                .planning
                .target_roles
                .iter()
                .any(|name| name != &planning.role && roles.contains_key(name.as_str()));
            if !has_loaded_target {
                return Err(WorkerError::Roles {
                    path: config.roles_dir.display().to_string(),
                    message: format!(
                        "el rol planner {:?} declara [planning].target_roles = {:?}, pero ninguno \
                         de esos roles está cargado",
                        planning.role, planner.planning.target_roles
                    ),
                });
            }
        }
        check_publish_credentials(
            &config.roles_dir,
            &roles,
            &variants,
            &verifier_specs,
            &merge_specs,
            &config.repos,
        )?;
        check_merge_credentials(
            &config.roles_dir,
            &roles,
            &variants,
            &verifier_specs,
            &merge_specs,
            &config.repos,
        )?;
        check_verifier_repo_casing(&config.roles_dir, &verifier_specs, &config.repos)?;
        check_publish_forge_hosts(&config.github_api_url, &config.repos)?;
        if let Some(spec) = config
            .experiments
            .all()
            .iter()
            .find(|s| s.enabled && !roles.contains_key(&s.role))
        {
            return Err(WorkerError::Roles {
                path: config.roles_dir.display().to_string(),
                message: format!(
                    "experimento {:?}: el rol {:?} no está cargado",
                    spec.id, spec.role
                ),
            });
        }
        // Una tabla del router de modelos inválida impide arrancar (ADR-0072 §3).
        let model_router = match &config.model_routing_file {
            Some(path) => {
                let loaded = model_router::ModelRouter::load(path, &roles, &prices)?;
                // Un brazo de un experimento (E13-S2) puede pisar `profiles`: si el rol se
                // enruta, el brazo también tiene que resolver los tres tiers, o cada issue que
                // le toque quedaría `blocked` en vez de no arrancar (QA E11-S2).
                for ((role_name, arm), variant) in &variants {
                    loaded.check_role(&variant.role).map_err(|message| {
                        WorkerError::ModelRouting {
                            path: path.display().to_string(),
                            message: format!("rol {role_name:?}, brazo {arm:?}: {message}"),
                        }
                    })?;
                }
                tracing::info!(path = %path.display(), "router de modelos encendido");
                Some(loaded)
            }
            None => None,
        };
        // Credenciales que pide la plataforma después de la corrida (merge, E8-S5) o para un
        // verificador (canary, E8-S2): el agente nunca las recibe.
        let canary_credentials: Vec<&str> = verifier_specs
            .values()
            .flatten()
            .filter_map(|s: &VerifierSpec| match s {
                VerifierSpec::Canary { credential, .. } => Some(credential.as_str()),
                VerifierSpec::Command { .. }
                | VerifierSpec::Diff { .. }
                | VerifierSpec::GithubChecks { .. }
                | VerifierSpec::GitlabChecks { .. }
                | VerifierSpec::Findings { .. } => None,
            })
            .collect();
        if !canary_credentials.is_empty() && config.prometheus_url.is_none() {
            return Err(WorkerError::Roles {
                path: config.roles_dir.display().to_string(),
                message: "un verificador canary necesita AK_PROMETHEUS_URL (los SLO de la ventana)"
                    .to_owned(),
            });
        }
        let platform_credentials: Vec<&str> = merge_specs
            .values()
            .map(|s: &ak_verifiers::merge::MergeSpec| s.credential.as_str())
            .chain(canary_credentials.iter().copied())
            .collect();
        check_credential_ttls(&config, &pool, &roles, &variants).await?;
        let broker = build_broker(&config, &pool, &roles, &platform_credentials).await?;
        let merger = match (&broker, merge_specs.is_empty()) {
            (_, true) => None,
            (None, false) => unreachable!("con [merge] el broker siempre se arma"),
            (Some(broker), false) => {
                // Sin la identidad del agente en la forja, su propia aprobación contaría como
                // revisión humana (falla cerrado, como sin `merge.toml`).
                if config.github_self_logins.is_empty() {
                    return Err(WorkerError::Github(
                        "[merge] exige AK_GITHUB_SELF_LOGINS (la identidad del agente en la forja)"
                            .to_owned(),
                    ));
                }
                let rules = ak_verifiers::merge::MergeRules::load_dir(&config.policies_dir)
                    .map_err(|message| WorkerError::Workspace {
                        path: config.policies_dir.display().to_string(),
                        message: format!("rutas de revisión humana del merge: {message}"),
                    })?;
                let publish_credentials = config
                    .repos
                    .iter()
                    .filter_map(|r| r.publish_credential.clone())
                    .collect();
                tracing::info!(roles = ?merge_specs.keys().collect::<Vec<_>>(), "merge autónomo habilitado");
                Some(merge::Merger {
                    specs: merge_specs,
                    rules,
                    forge: ak_verifiers::forge::GithubForge::new(&config.github_api_url)
                        .map_err(WorkerError::Github)?,
                    broker: Arc::clone(broker),
                    read_token: config.github_token.clone(),
                    self_logins: config.github_self_logins.clone(),
                    publish_credentials,
                    timing: ak_scheduler::merges::MergeTiming {
                        poll: config.merge_poll_interval,
                        confirm_timeout: config.merge_confirm_timeout,
                        review_timeout: config.merge_review_timeout,
                    },
                })
            }
        };
        let mut scheduler_config = SchedulerConfig::new(LeaseConfig {
            ttl: config.lease_ttl,
            grace: config.lease_grace,
        });
        scheduler_config.aging_per_minute = config.aging_per_minute;
        scheduler_config.bulkheads = config.bulkheads.clone();
        scheduler_config.cache_by_role = config.cache_by_role.clone();
        scheduler_config.quota = config.quota_gate;
        scheduler_config.failover = failover_policies(config.quota_failover, &roles);
        for (name, role) in &roles {
            let breaker = breaker_config(&role.breaker, scheduler_config.default_breaker);
            scheduler_config
                .breaker_by_role
                .insert(name.clone(), breaker);
        }
        let scheduler = Scheduler::new(pool.clone(), scheduler_config, metrics);
        scheduler.publish_cache_policies().await?;
        scheduler.publish_failover_policies().await?;
        let objectives = ObjectiveTracker::new(
            pool.clone(),
            MetricSources::from_url(config.prometheus_url.as_deref())?,
        );
        let suite_deps = SuiteDeps {
            default_timeout: config.verify_timeout,
            checks: Arc::new(
                GithubApi::new(&config.github_api_url, config.github_token.clone())
                    .map_err(WorkerError::Github)?,
            ),
            gitlab_checks: Arc::new(
                ak_verifiers::GitlabApi::new(&config.gitlab_api_url, config.gitlab_token.clone())
                    .map_err(WorkerError::Github)?,
            ),
            ci_poll_interval: config.ci_poll_interval,
            slo: match &config.prometheus_url {
                Some(url) => Some(Arc::new(canary::PrometheusSlo(
                    ak_scheduler::objectives::Prometheus::new(url)?,
                )) as Arc<dyn ak_verifiers::SloSource>),
                None => None,
            },
            credentials: broker.as_ref().map(|b| {
                Arc::new(canary::BrokerCredentials(Arc::clone(b)))
                    as Arc<dyn ak_verifiers::VerifierCredentials>
            }),
            deploys: Some(Arc::new(canary::EventRecorder(scheduler.clone()))),
            canary_locks: Some(Arc::new(canary::StoreCanaryLocks(scheduler.clone()))),
        };
        let tool_ctx = tools::ToolContext {
            pool: pool.clone(),
            scheduler: scheduler.clone(),
            launcher: Arc::clone(&launcher),
            docker: docker.clone(),
            store: Arc::clone(&traces),
            sandbox: config.sandbox.clone(),
            workspaces: config.workspaces_dir.clone(),
            worker_id: config.worker_id.clone(),
            settings: config.tools.clone(),
            host_path: config.agent_env.get("PATH").map(str::to_owned),
            repos: config.repos.clone(),
            repos_dir: config.repos_dir.clone(),
            repo_git_timeout: config.repo_git_timeout,
            halt_poll_interval: config.halt_poll_interval,
        };
        let enrich = ak_enricher::EnrichConfig::new(
            config.prometheus_url.as_deref(),
            config.loki_url.as_deref(),
            config.enrich_loki_query.clone(),
            config.enrich_call_timeout,
            config.enrich_deadline,
        )?;
        let publish_forge = ak_verifiers::forge::GithubForge::new(&config.github_api_url)
            .map_err(WorkerError::Github)?;
        let mut worker = Self {
            enrich,
            tools: tools::ToolRunner::default(),
            tool_ctx,
            verifier_specs,
            experiments: active_experiments,
            variants,
            current_arm: None,
            suite_deps,
            objectives,
            objectives_due: Instant::now(),
            worker_id: WorkerId::new(config.worker_id.clone()),
            writer: LedgerWriter {
                ledger: LedgerRepository::new(pool.clone()),
                prices: Arc::new(prices),
                retries: config.ledger_retries,
                retry_base: config.ledger_retry_base,
            },
            // Presupuestos reales (E5-S2); `set_budget_gate` lo reemplaza (tests).
            budget: Arc::new(budget::DbBudgetGate::new(
                pool.clone(),
                tokio::runtime::Handle::current(),
            )),
            scheduler,
            roles,
            contexts,
            compiler,
            cap_logged_since: None,
            driver: run_profile,
            router,
            model_router,
            planner: config.planning.clone().map(PlannerConsumer::new),
            startup_recovery: RecoveryReport::default(),
            startup_repo_maintenance: StartupRepoMaintenance::default(),
            spool_ref,
            docker,
            docker_owner,
            traces,
            last_trace_purge: None,
            launcher,
            broker,
            merger,
            host,
            started_at: Utc::now(),
            config,
            pool,
            repo_git_bin: std::path::PathBuf::from("git"),
            publish_git_bin: std::path::PathBuf::from("git"),
            publish_forge,
            publish_retry_backoff: repo_publish::INITIAL_RETRY_BACKOFF,
            deadline: None,
            #[cfg(feature = "mutation-testing")]
            unmetered: false,
        };
        // Las herramientas que seguía este worker murieron con él (E3-S4): se dan por perdidas
        // antes del reconciliador, que entonces elimina sus contenedores.
        let lost = worker
            .scheduler
            .lose_worker_tool_jobs(
                worker.worker_id.as_str(),
                "el worker se reinició mientras corría o esperaba",
            )
            .await?;
        if !lost.is_empty() {
            tracing::warn!(
                tools = lost.len(),
                "herramientas largas perdidas al reiniciar"
            );
        }
        worker.startup_recovery = worker.recover(true).await?;
        worker.startup_repo_maintenance = worker.maintain_repos_on_startup().await;
        Ok(worker)
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    /// Deja en memoria el comando sin redactar y el redactor de una herramienta larga ya
    /// registrada (E3-S4): lo hace `run_job` al delegarla. Público para los tests en modo host,
    /// donde no hay PEP que la pida.
    pub fn remember_tool(&mut self, tool_job: Uuid, command: String, redactor: SandboxEnv) {
        self.tools.remember(tool_job, command, redactor);
    }

    /// Lo que recuperó el arranque (huérfanos, asientos del spool, corridas cerradas).
    pub fn startup_recovery(&self) -> &RecoveryReport {
        &self.startup_recovery
    }

    /// Resultado del barrido de temporales `.save-*` y mantenimiento de espejos al arrancar.
    pub fn startup_repo_maintenance(&self) -> &StartupRepoMaintenance {
        &self.startup_repo_maintenance
    }

    /// Reemplaza la invocación del driver (solo tests).
    pub fn set_driver(&mut self, driver: DriverFn) {
        self.driver = driver;
    }

    /// Reemplaza el binario `git` usado para preparar el espejo y clon de la corrida (solo tests,
    /// L-056).
    pub fn set_repo_git_bin(&mut self, path: std::path::PathBuf) {
        self.repo_git_bin = path;
    }

    /// Reemplaza el binario `git` usado para publicar desde el espejo (solo tests, L-056).
    pub fn set_publish_git_bin(&mut self, path: std::path::PathBuf) {
        self.publish_git_bin = path;
    }

    /// Reemplaza el cliente de la forja usado al abrir PRs tras el `push` (solo tests, L-056).
    pub fn set_publish_forge(&mut self, forge: ak_verifiers::forge::GithubForge) {
        self.publish_forge = forge;
    }

    /// Reemplaza la espera inicial entre reintentos transitorios de `git push` (solo tests).
    pub fn set_publish_retry_backoff(&mut self, backoff: Duration) {
        self.publish_retry_backoff = backoff;
    }

    /// Presupuesto que consulta la guarda de cada corrida (ADR-0030). Punto de integración de
    /// E5-S2; por defecto `DbBudgetGate` (presupuestos de la base).
    /// Reloj del scheduler del worker (tests: `Clock::Manual` para simular minutos u horas
    /// entre wakes; ADR-0051).
    pub fn set_clock(&mut self, clock: ak_scheduler::Clock) {
        self.scheduler = self.scheduler.clone().with_clock(clock);
        self.tool_ctx.scheduler = self.scheduler.clone();
    }

    pub fn set_budget_gate(&mut self, gate: Arc<dyn BudgetGate>) {
        self.budget = gate;
    }

    /// Prueba de mutación (ADR-0030): las corridas siguientes no pasan por la medición.
    #[cfg(feature = "mutation-testing")]
    pub fn remove_metering_for_mutation_test(&mut self) {
        self.unmetered = true;
    }

    fn metering_removed(&self) -> bool {
        #[cfg(feature = "mutation-testing")]
        {
            self.unmetered
        }
        #[cfg(not(feature = "mutation-testing"))]
        {
            false
        }
    }

    /// Roles del tenant del worker en pausa ahora (`role_pauses`: cuota de suscripción o
    /// breaker). Persistidas: sobreviven a reinicios y valen para todos los workers.
    pub async fn paused_roles(&self) -> Result<Vec<String>, WorkerError> {
        let mut conn = self.pool.acquire().await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&mut *conn)
            .await?;
        let mut roles: Vec<String> = pauses::active(&mut conn, self.config.tenant, now)
            .await?
            .into_iter()
            .map(|p| p.role)
            .collect();
        roles.dedup();
        Ok(roles)
    }

    /// Roles del tenant del worker con un hold de cuota vigente (`role_holds`, E4-S6).
    /// Persistidos: sobreviven a reinicios y valen para todos los workers.
    pub async fn held_roles(&self) -> Result<Vec<String>, WorkerError> {
        let mut conn = self.pool.acquire().await?;
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&mut *conn)
            .await?;
        Ok(quota::held_roles(&mut conn, self.config.tenant, now)
            .await?
            .into_iter()
            .map(|h| h.role)
            .collect())
    }

    /// Una vuelta: recupera (mata huérfanos y asienta desde el spool) ANTES de reencolar
    /// leases vencidos, para que el reaper nunca cierre una corrida con la CLI todavía viva
    /// (re-QA N2); después crea jobs para issues accionables y corre los jobs listos de los
    /// roles cargados y no pausados, hasta el tope diario.
    pub async fn tick(&mut self) -> Result<TickReport, WorkerError> {
        self.beat().await;
        self.refresh_platform_halt_metrics().await;
        let mut report = TickReport {
            recovery: self.recover(false).await?,
            ..TickReport::default()
        };
        self.purge_traces().await;
        report.routed = self.route_pending().await?;
        report.merges_settled = self.process_merges().await;
        report.pr_watches_settled = self.process_pr_watches().await;
        let reaped = self.scheduler.reap_expired().await?;
        if !reaped.requeued.is_empty() || !reaped.failed.is_empty() {
            tracing::warn!(
                requeued = reaped.requeued.len(),
                failed = reaped.failed.len(),
                "leases vencidos reencolados"
            );
        }
        // Saga R3 (E6-S3): lo que nadie decidió a tiempo vence (rechazo). Provisional acá,
        // como el reaper; `ak-server` también lo corre en su loop de señales de vida.
        match self.scheduler.expire_approvals().await {
            Ok(expired) if !expired.is_empty() => {
                tracing::warn!(
                    approvals = expired.len(),
                    "aprobaciones R3 vencidas: rechazadas"
                );
            }
            Ok(_) => {}
            Err(err) => tracing::error!(error = %err, "no se pudieron vencer aprobaciones"),
        }
        let lost = self.scheduler.reap_stale_verifications().await?;
        if !lost.is_empty() {
            tracing::warn!(issues = lost.len(), "verificaciones sin worker cerradas");
        }
        let recovered_canaries = canary::recover_stale_canaries(
            &self.scheduler,
            &self.worker_id,
            &self.launcher,
            &self.config.sandbox,
            &self.config.workspaces_dir,
            &self.config.agent_env,
            &self.suite_deps,
        )
        .await?;
        if recovered_canaries > 0 {
            tracing::warn!(
                canaries = recovered_canaries,
                "canarios sin worker revertidos y cerrados"
            );
        }
        // Herramientas largas (E3-S4): lo que nadie informó a tiempo se da por perdido (y
        // despierta a su issue); lo que espera lugar arranca.
        match self.scheduler.expire_tool_jobs().await {
            Ok(expired) if !expired.is_empty() => {
                tracing::warn!(
                    tools = expired.len(),
                    "herramientas largas vencidas sin informe"
                );
            }
            Ok(_) => {}
            Err(err) => tracing::error!(error = %err, "no se pudieron vencer herramientas largas"),
        }
        self.tools.start_queued(&self.tool_ctx).await;
        self.recompute_objectives_if_due().await;
        // Antes de encolar: una herramienta que termina después de esta cuenta deja el issue
        // para la vuelta siguiente, y `--until-idle` la espera (E3-S4).
        report.tools_live = self.tools.live();
        report.scheduled = self.scheduler.schedule_actionable().await?.len();
        // E4-S7: los críticos que esperan el hold con el failover encendido se avisan.
        if let Err(err) = self.scheduler.audit_failover().await {
            tracing::error!(error = %err, "no se pudo revisar el failover a la API");
        }
        // Roles pausados y presupuestos agotados los excluye el SQL del checkout.
        let roles: Vec<String> = self.roles.keys().cloned().collect();
        loop {
            if self.deadline_reached() {
                break;
            }
            let lease = match self
                .scheduler
                .checkout_capped(&self.worker_id, &roles, self.config.max_runs_per_day)
                .await?
            {
                Checkout::Leased(lease) => lease,
                Checkout::Empty => break,
                Checkout::DailyCapReached { started, day_start } => {
                    self.note_daily_cap(started, day_start).await?;
                    report.daily_cap_reached = true;
                    break;
                }
            };
            let tenant = lease.tenant_id;
            let run = self.run_job(lease).await?;
            let verification_halted = run.job_outcome == Some(JobOutcome::Completed)
                && run.issue_state == Some(IssueState::Queued)
                && run.verdict.is_none()
                && !run.lease_lost;
            // Una corrida o verificación cortada por parada no cuenta para el estancamiento de objetivos (ADR-0075 §5).
            if run.job_outcome != Some(JobOutcome::PlatformHalted) && !verification_halted {
                self.recompute_objective_after(run.issue_id).await;
            }
            self.check_cache_after(tenant, &run.role).await;
            // Una falla de infraestructura, cuota diferida o parada de emergencia corta la vuelta (L-071, ADR-0075 §5).
            let backoff = verification_halted
                || matches!(
                    run.job_outcome,
                    Some(
                        JobOutcome::InfraFailure
                            | JobOutcome::QuotaDeferred
                            | JobOutcome::PlatformHalted
                    )
                );
            report.runs.push(run);
            if backoff {
                break;
            }
        }
        Ok(report)
    }

    /// Latido de la vuelta (ADR-0034 §2). Si falla, se loguea: sin latido, el server avisa
    /// `worker.missing` y eso es lo correcto.
    async fn beat(&self) {
        let beat = match self.pool.acquire().await {
            Ok(mut conn) => {
                workers::beat(
                    &mut conn,
                    self.worker_id.as_str(),
                    &self.host,
                    env!("CARGO_PKG_VERSION"),
                    self.started_at,
                )
                .await
            }
            Err(err) => Err(err.into()),
        };
        if let Err(err) = beat {
            tracing::error!(error = %err, "no se pudo registrar el latido del worker");
        }
    }

    /// Actualiza la métrica `platform_halted{tenant}` en cada vuelta del worker (ADR-0075 §8).
    async fn refresh_platform_halt_metrics(&self) {
        let states = match self.pool.acquire().await {
            Ok(mut conn) => ak_store::platform_halts::current_states(&mut conn).await,
            Err(err) => Err(err.into()),
        };
        match states {
            Ok(states) => {
                let metrics = self.scheduler.metrics();
                let mut saw_own = false;
                for (tenant, halted) in states {
                    if tenant == self.config.tenant {
                        saw_own = true;
                    }
                    metrics.set_platform_halted(&tenant.as_uuid().to_string(), halted);
                }
                if !saw_own {
                    metrics.set_platform_halted(&self.config.tenant.as_uuid().to_string(), false);
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "no se pudo leer el estado de parada de emergencia");
            }
        }
    }

    /// Relay del outbox y router (provisional en el worker, como las pasadas del scheduler,
    /// ADR-0020): publica lo pendiente y enruta lo que el router no consumió. Un evento que
    /// falla al enrutarse no frena a los demás; se reintenta en la próxima vuelta.
    async fn route_pending(&self) -> Result<usize, WorkerError> {
        bus::publish_all_pending(&self.pool, BUS_BATCH).await?;
        let Some(router) = &self.router else {
            return Ok(0);
        };
        let report = bus::catch_up(&self.pool, router, i64::from(BUS_BATCH)).await?;
        for (event_id, error) in &report.failed {
            tracing::error!(%event_id, %error, "no se pudo enrutar el evento");
        }
        // Planificación (E8-S4): provisional en el worker, como el router.
        if let Some(planner) = &self.planner {
            let planned = bus::catch_up(&self.pool, planner, i64::from(BUS_BATCH)).await?;
            for (event_id, error) in &planned.failed {
                tracing::error!(%event_id, %error, "el planificador no pudo consumir el evento");
            }
        }
        Ok(report.processed)
    }

    /// ¿Es una corrida del planner? Solo con la planificación activada.
    fn is_planner(&self, role: &str) -> bool {
        self.config
            .planning
            .as_ref()
            .is_some_and(|planning| planning.role == role)
    }

    /// Roles destino a los que un plan puede asignar issues: `[planning].target_roles` del rol
    /// planner intersecado con los roles cargados (sin el propio planner; RH-22). Si falta o
    /// está vacío, devuelve vacío y la validación falla cerrado.
    fn plannable_roles(&self) -> Vec<String> {
        let Some(planning) = &self.config.planning else {
            return Vec::new();
        };
        let Some(planner) = self.roles.get(&planning.role) else {
            return Vec::new();
        };
        planner
            .planning
            .target_roles
            .iter()
            .filter(|name| !self.is_planner(name) && self.roles.contains_key(name.as_str()))
            .cloned()
            .collect()
    }

    /// Check `plan` (E8-S4): valida el texto final del planner contra el schema y los topes
    /// estáticos. El plan validado va aparte (la evidencia solo lleva conteos y errores).
    fn plan_check(
        &self,
        result: &RunResult,
        slots: usize,
    ) -> (CheckResult, Option<ak_domain::ValidPlan>) {
        let Some(planning) = &self.config.planning else {
            return (
                CheckResult::fail(
                    "plan",
                    "plan",
                    FailReason::InvalidPlan,
                    serde_json::json!({}),
                ),
                None,
            );
        };
        let roles = self.plannable_roles();
        let rules = ak_domain::PlanRules {
            roles: &roles,
            planner_role: &planning.role,
            // El mismo cupo que leyó el planner en su tarea (`brief`).
            max_issues: slots,
        };
        let parsed = match result.final_text.as_deref() {
            Some(text) => ak_domain::parse_plan(text, &rules),
            None => Err(vec![
                "la corrida no dejó texto final con el plan".to_owned(),
            ]),
        };
        match parsed {
            Ok(plan) => (
                CheckResult::pass(
                    "plan",
                    "plan",
                    serde_json::json!({ "issues": plan.issues.len() }),
                ),
                Some(plan),
            ),
            Err(errors) => (
                CheckResult::fail(
                    "plan",
                    "plan",
                    FailReason::InvalidPlan,
                    serde_json::json!({ "errors": errors }),
                ),
                None,
            ),
        }
    }

    /// Pedidos de merge vencidos (E8-S5, ADR-0052): confirmación, esperas y decisiones. Un
    /// error en un pedido se registra y no frena a los demás ni la vuelta.
    async fn process_merges(&self) -> usize {
        let timing = self
            .merger
            .as_ref()
            .map_or_else(ak_scheduler::merges::MergeTiming::default, |m| m.timing);
        let ids = match self.scheduler.due_merges(i64::from(BUS_BATCH)).await {
            Ok(ids) => ids,
            Err(err) => {
                tracing::error!(error = %err, "no se pudieron listar los pedidos de merge");
                return 0;
            }
        };
        let mut settled = 0;
        for id in ids {
            let step = self.scheduler.merge_step(id, timing).await;
            let result = match step {
                Ok(MergeStep::Idle) => continue,
                Ok(MergeStep::Settled(issue_id, state)) => Ok((issue_id, state)),
                Ok(MergeStep::Evaluate(mr)) => {
                    let resolution = match &self.merger {
                        Some(merger) => merger.evaluate(&self.pool, &mr).await,
                        // Ningún rol mergea (se quitó `[merge]`): el pedido no queda vivo para
                        // siempre; el issue espera a un humano.
                        None => ak_scheduler::merges::MergeResolution::Block {
                            pr: mr.pr_number,
                            reason: "role_without_merge".to_owned(),
                            decision: serde_json::json!({}),
                        },
                    };
                    tracing::info!(merge_request = %id, issue_id = %mr.issue_id, ?resolution, "decisión de merge");
                    self.scheduler
                        .merge_resolve(id, resolution, timing)
                        .await
                        .map(|state| (mr.issue_id, state))
                }
                Err(err) => Err(err),
            };
            match result {
                Ok((issue_id, state)) if state != IssueState::Merging => {
                    tracing::info!(merge_request = %id, %issue_id, issue_state = ?state, "pedido de merge cerrado");
                    settled += 1;
                    // Un issue `done` por merge cuenta para su objetivo (E8-S3).
                    self.recompute_objective_after(issue_id).await;
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::error!(merge_request = %id, error = %err, "pedido de merge con error");
                }
            }
        }
        settled
    }

    /// Esperas de PR en modo manual vencidas y cierres tardíos desde `blocked`/`pr_closed`
    /// (T-18c-4, ADR-0077 §4.7). Un error en un ítem se registra y no frena a los demás ni la
    /// vuelta.
    async fn process_pr_watches(&self) -> usize {
        let timing = self.config.pr_watch_timing();
        let mut settled = 0;

        match self.scheduler.due_pr_watches(i64::from(BUS_BATCH)).await {
            Ok(ids) => {
                for id in ids {
                    match self.scheduler.pr_watch_step(id, timing).await {
                        Ok(PrWatchStep::Idle) => {}
                        Ok(PrWatchStep::StaleNotified(issue_id)) => {
                            tracing::info!(
                                pr_watch = %id,
                                %issue_id,
                                "aviso de PR esperando revisión emitido"
                            );
                        }
                        Ok(PrWatchStep::Settled(issue_id, state)) => {
                            tracing::info!(
                                pr_watch = %id,
                                %issue_id,
                                issue_state = ?state,
                                "espera de PR resuelta"
                            );
                            settled += 1;
                            if matches!(state, IssueState::Done | IssueState::Blocked) {
                                self.recompute_objective_after(issue_id).await;
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                pr_watch = %id,
                                error = %err,
                                "espera de PR con error"
                            );
                            if let Err(reschedule_err) = self
                                .scheduler
                                .reschedule_pr_watch_after_error(id, timing)
                                .await
                            {
                                tracing::warn!(
                                    pr_watch = %id,
                                    error = %reschedule_err,
                                    "no se pudo reprogramar la espera de PR tras el error"
                                );
                            }
                        }
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "no se pudieron listar las esperas de PR");
            }
        }

        match self
            .scheduler
            .due_blocked_pr_closed(i64::from(BUS_BATCH))
            .await
        {
            Ok(issue_ids) => {
                for issue_id in issue_ids {
                    match self.scheduler.settle_pr_closure_if_closed(issue_id).await {
                        Ok(PrClosureSettlement::Open) => {}
                        Ok(PrClosureSettlement::Settled {
                            watch_id,
                            watch_state,
                            issue_state,
                        }) => {
                            tracing::info!(
                                pr_watch = %watch_id,
                                %issue_id,
                                watch_state = ?watch_state,
                                issue_state = ?issue_state,
                                "cierre tardío de PR resuelto desde blocked"
                            );
                            settled += 1;
                            if matches!(issue_state, IssueState::Done | IssueState::Blocked) {
                                self.recompute_objective_after(issue_id).await;
                            }
                        }
                        Err(err) => {
                            tracing::error!(
                                %issue_id,
                                error = %err,
                                "cierre tardío de PR con error"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "no se pudieron listar los issues bloqueados por PR cerrado"
                );
            }
        }

        settled
    }

    /// Recomputa el objetivo del issue tras su corrida (E8-S3). Un error se registra y no corta
    /// la vuelta: medir no es parte de la corrida ni de su asiento.
    async fn recompute_objective_after(&self, issue: IssueId) {
        if let Err(err) = self.objectives.after_run(issue).await {
            tracing::error!(issue_id = %issue, error = %err, "recomputación del objetivo fallida");
        }
    }

    /// Aviso de cache degradado del rol tras su corrida (E10-S4, ADR-0064), solo si el rol
    /// declara `[context] cache_hit_threshold_pct`. Un error se registra y no corta la vuelta.
    async fn check_cache_after(&self, tenant: TenantId, role: &str) {
        let Some(threshold) = self
            .contexts
            .get(role)
            .and_then(|(context, _)| context.cache_hit_threshold_pct)
        else {
            return;
        };
        if let Err(err) = self
            .scheduler
            .check_cache_degradation(tenant, role, threshold)
            .await
        {
            tracing::error!(role, error = %err, "no se pudo evaluar el cache del rol");
        }
    }

    /// Pasada periódica sobre todos los objetivos activos (por defecto cada hora).
    async fn recompute_objectives_if_due(&mut self) {
        if Instant::now() < self.objectives_due {
            return;
        }
        self.objectives_due = Instant::now() + self.config.objectives_interval;
        if let Err(err) = self.objectives.recompute_active().await {
            tracing::error!(error = %err, "recomputación periódica de objetivos fallida");
        }
    }

    /// Vueltas hasta que una no cree jobs ni corra nada (`ak-worker --until-idle`, demo).
    pub async fn run_until_idle(&mut self) -> Result<Vec<RunReport>, WorkerError> {
        let mut all = Vec::new();
        loop {
            let report = self.tick().await?;
            let quiet =
                report.runs.is_empty() && report.scheduled == 0 && report.pr_watches_settled == 0;
            all.extend(report.runs);
            if quiet && report.tools_live == 0 {
                return Ok(all);
            }
            // Solo esperan herramientas largas (E3-S4): sin girar en vacío contra la base.
            if quiet {
                tokio::time::sleep(self.config.poll_interval).await;
            }
        }
    }

    /// Igual que [`Self::run_until_idle`], pero con un plazo total acotado: al vencer `timeout`,
    /// cancela la corrida o verificación en curso por su camino normal (`CancelFlag` + muerte
    /// confirmada del sandbox y cierre en la base) en vez de soltar el futuro. Tras el corte,
    /// pasa por [`Self::recover`] para confirmar que no quedó vivo ningún proceso ni contenedor
    /// propio y que el uso quedó asentado en el ledger.
    pub async fn run_until_idle_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<IdleUntilReport, WorkerError> {
        const TOOL_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);
        let deadline = Instant::now() + timeout;
        self.deadline = Some(deadline);
        let mut all = Vec::new();
        let mut timed_out = false;
        let loop_res: Result<(), WorkerError> = loop {
            if self.deadline_reached() {
                timed_out = true;
                break Ok(());
            }
            let report = match self.tick().await {
                Ok(report) => report,
                Err(err) => break Err(err),
            };
            let quiet =
                report.runs.is_empty() && report.scheduled == 0 && report.pr_watches_settled == 0;
            all.extend(report.runs);
            if quiet && report.tools_live == 0 {
                break Ok(());
            }
            if self.deadline_reached() {
                timed_out = true;
                break Ok(());
            }
            if quiet {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    timed_out = true;
                    break Ok(());
                }
                tokio::time::sleep(self.config.poll_interval.min(remaining)).await;
            }
        };
        self.deadline = None;
        loop_res?;
        if !timed_out {
            return Ok(IdleUntilReport {
                runs: all,
                timed_out: false,
                surviving_sandboxes: Vec::new(),
            });
        }
        self.tools.cancel_all_and_wait(TOOL_SHUTDOWN_GRACE).await;
        let _ = self
            .scheduler
            .lose_worker_tool_jobs(
                self.worker_id.as_str(),
                "venció el plazo de run_until_idle_with_timeout",
            )
            .await?;
        let surviving_sandboxes = self.confirm_sandboxes_dead().await?;
        Ok(IdleUntilReport {
            runs: all,
            timed_out: true,
            surviving_sandboxes,
        })
    }

    fn deadline_reached(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    fn spawn_deadline_cancel(&self, cancel: CancelFlag) -> Option<AbortOnDrop> {
        let deadline = self.deadline?;
        Some(AbortOnDrop(tokio::spawn(async move {
            let now = Instant::now();
            if deadline > now {
                tokio::time::sleep(deadline - now).await;
            }
            cancel.cancel();
        })))
    }

    /// Confirma mediante [`Self::recover`] que no quedó vivo ningún proceso ni contenedor propio
    /// tras un corte por plazo. Reintenta dentro de un plazo acotado y devuelve los
    /// identificadores de lo que siga vivo sin colgarse.
    async fn confirm_sandboxes_dead(&mut self) -> Result<Vec<String>, WorkerError> {
        const CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);
        const RETRY_SLEEP: Duration = Duration::from_millis(100);
        let confirm_deadline = Instant::now() + CONFIRM_TIMEOUT;
        loop {
            let _ = self.recover(true).await?;
            let mut survivors = Vec::new();
            {
                let mut conn = self.pool.acquire().await?;
                let candidates =
                    runs::recovery_candidates(&mut conn, &self.spool_ref, RECOVERY_BATCH).await?;
                for c in candidates {
                    if let Some(sandbox) = c.sandbox.as_ref().filter(|_| !c.sandbox_released) {
                        let id = match sandbox {
                            SandboxRef::Host { pgid } => {
                                format!("run {}: pgid={pgid}", c.run_id)
                            }
                            SandboxRef::Docker { container } => {
                                format!("run {}: container={container}", c.run_id)
                            }
                        };
                        survivors.push(id);
                    }
                }
            }
            if let Some(owner) = self.docker_owner.clone() {
                let docker = self.docker.clone();
                match tokio::task::spawn_blocking(move || docker.owned(&owner)).await {
                    Ok(Ok(owned)) => {
                        for container in owned {
                            if !survivors.iter().any(|s| s.contains(&container.name)) {
                                survivors.push(format!("container={}", container.name));
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        tracing::error!(error = %err, "no se pudieron verificar contenedores propios tras el corte");
                        survivors.push(format!("docker_inspect_error={err}"));
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "tarea de verificación de contenedores terminó mal");
                        survivors.push(format!("docker_inspect_join_error={err}"));
                    }
                }
            }
            if survivors.is_empty() || Instant::now() >= confirm_deadline {
                return Ok(survivors);
            }
            tokio::time::sleep(RETRY_SLEEP).await;
        }
    }

    /// Loop del binario: una vuelta cada `poll_interval` hasta `shutdown`. Un error de una
    /// vuelta se registra y no corta el loop.
    pub async fn run_forever(
        &mut self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), WorkerError> {
        tokio::pin!(shutdown);
        loop {
            if let Err(err) = self.tick().await {
                tracing::error!(error = %err, "vuelta del worker con error");
            }
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                () = tokio::time::sleep(self.config.poll_interval) => {}
            }
        }
    }

    /// Recuperación (ADR-0018, ADR-0019). Nunca toca una corrida viva (re-QA N1): solo
    /// corridas terminadas, con lease vencido, o (al arrancar) abiertas de este mismo
    /// `AK_WORKER_ID`. Primero el reconciliador elimina los contenedores propios (etiqueta
    /// `ak.owner`) sin corrida viva. Después, para cada corrida muerta, confirma que su sandbox
    /// (grupo de procesos o contenedor, leído de `runs`, nunca del spool) está muerto: si vive,
    /// lo mata y espera (también en corridas ya cerradas por el reaper, N2). A una corrida sin
    /// asiento la asienta con el máximo campo a campo entre `usage.json` y `stream.jsonl`. Al
    /// arrancar cierra las propias como falla de infraestructura. Todo es idempotente.
    pub async fn recover(&mut self, startup: bool) -> Result<RecoveryReport, WorkerError> {
        let mut report = RecoveryReport::default();
        self.reconcile_containers(startup, &mut report).await;
        let candidates = {
            let mut conn = self.pool.acquire().await?;
            runs::recovery_candidates(&mut conn, &self.spool_ref, RECOVERY_BATCH).await?
        };
        for c in candidates {
            let own_orphan = startup
                && !c.ended
                && c.job_leased
                && c.job_worker_id.as_deref() == Some(self.worker_id.as_str());
            let live = !c.ended && c.job_leased && !c.lease_expired && !own_orphan;
            if live {
                continue;
            }
            if let Some(sandbox) = c.sandbox.as_ref().filter(|_| !c.sandbox_released) {
                match self.ensure_sandbox_dead(sandbox).await {
                    spool::GroupState::NotRunning => {}
                    spool::GroupState::Killed => {
                        tracing::warn!(run_id = %c.run_id, sandbox = ?sandbox, "sandbox huérfano de la corrida: muerto");
                        report.killed.push(c.run_id);
                    }
                    spool::GroupState::StillAlive => {
                        tracing::error!(run_id = %c.run_id, sandbox = ?sandbox, "el sandbox sigue vivo después de matarlo; se reintenta en la próxima vuelta");
                        continue;
                    }
                }
                let mut conn = self.pool.acquire().await?;
                runs::release_sandbox(&mut conn, c.run_id).await?;
            }
            let paths = RunPaths::new(&self.config.workspaces_dir, c.run_id);
            if !c.has_ledger && paths.spool.is_dir() {
                let from_file = spool::read_usage(&paths);
                let from_stream = spool::read_stream(&paths)
                    .map(|text| usage_from_stream(&text, &self.config.agent_env));
                let drafts = spool::recovered_drafts(
                    &self.recovery_context(&c),
                    from_file.as_deref(),
                    from_stream.as_ref(),
                );
                match self.writer.append_once(c.run_id, &drafts).await {
                    Ok(true) => {
                        tracing::warn!(run_id = %c.run_id, "asiento recuperado desde el spool");
                        report.recorded.push(c.run_id);
                        // Las credenciales de esa corrida ya no se conocen: el arnés redactó el stream
                        // con ellas al escribirlo; acá se repasa con el entorno del agente.
                        self.capture_trace(c.tenant_id, c.run_id, &paths, &self.config.agent_env)
                            .await;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::error!(run_id = %c.run_id, error = %err, "no se pudo asentar desde el spool; se reintenta en la próxima vuelta");
                    }
                }
            }
            if own_orphan {
                let lease = Lease {
                    job_id: c.job_id,
                    issue_id: c.issue_id,
                    run_id: c.run_id,
                    tenant_id: c.tenant_id,
                    role: c.role.clone(),
                    worker_id: self.worker_id.clone(),
                    lease_until: c.lease_until.unwrap_or_default(),
                    attempts: 0,
                };
                match self
                    .scheduler
                    .finish(&lease, JobOutcome::InfraFailure)
                    .await
                {
                    Ok(_) => report.closed.push(c.run_id),
                    Err(SchedulerError::LeaseLost { .. }) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }
        Ok(report)
    }

    /// Barrido de temporales `.save-<repo>-<run_id>` huérfanos y mantenimiento conservador de
    /// espejos bare (ADR-0074 §2 y §4). Corre solo una vez al arrancar, después de
    /// `recover(true)` para que toda corrida huérfana propia ya tenga `ended_at` fijado.
    /// Ningún error ni vencimiento de plazo impide el arranque.
    async fn maintain_repos_on_startup(&self) -> StartupRepoMaintenance {
        let mut report = StartupRepoMaintenance::default();
        let Some(repos_dir) = self.config.repos_dir.clone() else {
            return report;
        };
        let entries: Vec<_> = self.config.repos.iter().cloned().collect();
        if entries.is_empty() {
            return report;
        }
        let repo_count = entries.len();
        let timeout = self.config.repo_git_timeout;
        let git_bin = self.config.repo_git_bin.clone();

        for entry in entries {
            let repo_name = entry.name.clone();
            let repos_dir_c = repos_dir.clone();
            let entry_c = entry.clone();
            let sweep_deadline = Instant::now() + timeout;

            let locked_and_candidates = tokio::task::spawn_blocking(move || {
                let Some(locked) =
                    repo::lock_existing_owner_dir(&repos_dir_c, &entry_c, timeout, sweep_deadline)?
                else {
                    return Ok::<_, repo::RepoMirrorError>(None);
                };
                let candidates = repo::list_save_temp_candidates(&locked.owner_dir, &locked.repo)?;
                Ok(Some((locked, candidates)))
            })
            .await;

            let (locked, candidates) = match locked_and_candidates {
                Ok(Ok(Some(pair))) => pair,
                Ok(Ok(None)) => continue,
                Ok(Err(err)) => {
                    tracing::warn!(
                        repo = %repo_name,
                        error = %err,
                        "no se pudo tomar el candado ni listar temporales del repositorio al arrancar"
                    );
                    report.errors += 1;
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_name,
                        error = %err,
                        "tarea de barrido de temporales interrumpida al arrancar"
                    );
                    report.errors += 1;
                    continue;
                }
            };

            // Con el candado del repo tomado, decidimos qué temporales ya no pueden estar en uso:
            // solo corridas cerradas (`ended_at IS NOT NULL`, incluidas las huérfanas propias que
            // `recover(true)` acaba de cerrar) o inexistentes en la base. Ante cualquier duda o
            // error de base, se conserva el temporal.
            let mut to_remove = Vec::new();
            for (path, run_id) in candidates {
                if Instant::now() >= sweep_deadline {
                    tracing::warn!(
                        repo = %repo_name,
                        "venció el plazo consultando corridas en el barrido de temporales"
                    );
                    report.errors += 1;
                    break;
                }
                let liveness = match self.pool.acquire().await {
                    Ok(mut conn) => runs::liveness(&mut conn, run_id).await,
                    Err(err) => Err(err.into()),
                };
                match liveness {
                    Ok(Some(l)) if l.ended => to_remove.push((path, run_id)),
                    Ok(None) => to_remove.push((path, run_id)),
                    Ok(Some(_)) => {}
                    Err(err) => {
                        tracing::warn!(
                            repo = %repo_name,
                            run_id = %run_id,
                            error = %err,
                            "no se pudo consultar el estado de la corrida del temporal; se conserva"
                        );
                        report.errors += 1;
                    }
                }
            }

            let repo_name_c = repo_name.clone();
            let git_bin_c = git_bin.clone();
            let step = tokio::task::spawn_blocking(move || {
                // `locked` permanece tomado durante todo el borrado y la compactación del espejo.
                let mut removed = 0usize;
                let mut errors = 0usize;
                for (path, run_id) in to_remove {
                    if Instant::now() >= sweep_deadline {
                        tracing::warn!(
                            repo = %repo_name_c,
                            "venció el plazo borrando temporales de guardado al arrancar"
                        );
                        errors += 1;
                        break;
                    }
                    match repo::remove_path_no_follow(&path) {
                        Ok(()) => removed += 1,
                        Err(err) => {
                            errors += 1;
                            tracing::warn!(
                                repo = %repo_name_c,
                                run_id = %run_id,
                                error_kind = ?err.kind(),
                                "no se pudo borrar temporal de guardado huérfano"
                            );
                        }
                    }
                }

                let mut askpass_removed = 0usize;
                let askpass_dir = repo::askpass_temp_dir(&locked.owner_dir, &locked.repo);
                if std::fs::symlink_metadata(&askpass_dir).is_ok() {
                    match repo::remove_path_no_follow(&askpass_dir) {
                        Ok(()) => askpass_removed = 1,
                        Err(err) => {
                            errors += 1;
                            tracing::warn!(
                                repo = %repo_name_c,
                                error_kind = ?err.kind(),
                                "no se pudo borrar temporal de GIT_ASKPASS huérfano"
                            );
                        }
                    }
                }

                let maint_deadline = Instant::now() + timeout;
                let compacted = match repo::maintain_mirror_locked(
                    &locked.mirror_path,
                    &git_bin_c,
                    timeout,
                    maint_deadline,
                ) {
                    Ok(repo::MirrorMaintenanceOutcome::Compacted { before }) => {
                        tracing::info!(
                            repo = %repo_name_c,
                            loose_before = before.loose_objects,
                            packs_before = before.packs,
                            "espejo compactado al arrancar"
                        );
                        true
                    }
                    Ok(
                        repo::MirrorMaintenanceOutcome::Skipped(_)
                        | repo::MirrorMaintenanceOutcome::Missing,
                    ) => false,
                    Err(err) => {
                        errors += 1;
                        tracing::warn!(
                            repo = %repo_name_c,
                            error = %err,
                            "falló el mantenimiento del espejo al arrancar; el worker sigue"
                        );
                        false
                    }
                };
                drop(locked);
                (removed, askpass_removed, compacted, errors)
            })
            .await;

            match step {
                Ok((removed, askpass_removed, compacted, errors)) => {
                    report.save_temps_removed += removed;
                    report.askpass_temps_removed += askpass_removed;
                    report.errors += errors;
                    if compacted {
                        report.mirrors_compacted.push(repo_name);
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_name,
                        error = %err,
                        "tarea de mantenimiento del repositorio interrumpida al arrancar"
                    );
                    report.errors += 1;
                }
            }
        }

        tracing::info!(
            repos = repo_count,
            save_temps_removed = report.save_temps_removed,
            mirrors_compacted = report.mirrors_compacted.len(),
            errors = report.errors,
            "mantenimiento de repositorios al arrancar"
        );
        report
    }

    /// Reconciliador (E3-S1): elimina los contenedores con la etiqueta `ak.owner` de este
    /// worker cuya corrida no está viva (terminada, con lease vencido, propia al arrancar o
    /// inexistente en la base). Solo en modo docker. Un error de Docker se registra y la vuelta
    /// sigue.
    async fn reconcile_containers(&self, startup: bool, report: &mut RecoveryReport) {
        let Some(owner) = self.docker_owner.clone() else {
            return;
        };
        let docker = self.docker.clone();
        let owned = match tokio::task::spawn_blocking(move || docker.owned(&owner)).await {
            Ok(Ok(owned)) => owned,
            Ok(Err(err)) => {
                tracing::error!(error = %err, "reconciliador: no se pudieron listar los contenedores");
                return;
            }
            Err(err) => {
                tracing::error!(error = %err, "reconciliador: la tarea terminó mal");
                return;
            }
        };
        for container in owned {
            let run_id = container
                .run_id
                .as_deref()
                .and_then(|id| Uuid::parse_str(id).ok())
                .map(RunId::from_uuid);
            // Herramienta larga (E3-S4): vive mientras su `tool_jobs` siga vivo, aunque la
            // corrida que la pidió haya terminado. Al arrancar ya se dieron por perdidas.
            let tool_job = container
                .tool_job
                .as_deref()
                .map(|id| Uuid::parse_str(id).ok());
            let live = match (tool_job, run_id) {
                (Some(None), _) => false,
                (Some(Some(id)), _) => {
                    let live = match self.pool.acquire().await {
                        Ok(mut conn) => tool_jobs::is_live(&mut conn, id).await,
                        Err(err) => Err(err.into()),
                    };
                    match live {
                        Ok(live) => live,
                        Err(err) => {
                            tracing::error!(error = %err, "reconciliador: no se pudo leer la herramienta");
                            true
                        }
                    }
                }
                (None, run_id) => match run_id {
                    // Sin `ak.run_id` es una sonda (`--rm`): se borra sola.
                    None => true,
                    Some(run_id) => {
                        let liveness = match self.pool.acquire().await {
                            Ok(mut conn) => runs::liveness(&mut conn, run_id).await,
                            Err(err) => Err(err.into()),
                        };
                        match liveness {
                            Ok(Some(l)) => {
                                let own = startup
                                    && l.job_worker_id.as_deref() == Some(self.worker_id.as_str());
                                !l.ended && l.job_leased && !l.lease_expired && !own
                            }
                            Ok(None) => false,
                            Err(err) => {
                                tracing::error!(error = %err, "reconciliador: no se pudo leer la corrida");
                                true
                            }
                        }
                    }
                },
            };
            if live {
                continue;
            }
            let docker = self.docker.clone();
            let name = container.name.clone();
            match tokio::task::spawn_blocking(move || docker.remove(&name)).await {
                Ok(Ok(Removal::Removed)) => {
                    tracing::warn!(container = %container.name, "reconciliador: contenedor huérfano eliminado");
                    report.containers_removed.push(container.name);
                }
                Ok(Ok(Removal::Absent)) => {}
                Ok(Err(err)) => {
                    tracing::error!(container = %container.name, error = %err, "reconciliador: no se pudo eliminar");
                }
                Err(err) => tracing::error!(error = %err, "reconciliador: la tarea terminó mal"),
            }
        }
    }

    /// Mata el sandbox de una corrida muerta y lo confirma. El contenedor se elimina aunque
    /// el worker esté ahora en modo host.
    async fn ensure_sandbox_dead(&self, sandbox: &SandboxRef) -> spool::GroupState {
        match sandbox {
            SandboxRef::Host { pgid } => spool::ensure_group_dead(*pgid).await,
            SandboxRef::Docker { container } => {
                let docker = self.docker.clone();
                let name = container.clone();
                match tokio::task::spawn_blocking(move || docker.remove(&name)).await {
                    Ok(Ok(Removal::Removed)) => spool::GroupState::Killed,
                    Ok(Ok(Removal::Absent)) => spool::GroupState::NotRunning,
                    Ok(Err(err)) => {
                        tracing::error!(container = %container, error = %err, "no se pudo eliminar el contenedor");
                        spool::GroupState::StillAlive
                    }
                    Err(_) => spool::GroupState::StillAlive,
                }
            }
        }
    }

    /// Brazo del experimento activo del rol para el issue de la corrida (E13-S2). Lo registra en
    /// `runs` y devuelve el rol del brazo si no es `control`.
    async fn assign_arm(&mut self, lease: &Lease) -> Result<Option<Arc<Role>>, WorkerError> {
        self.current_arm = None;
        let Some(spec) = self.experiments.get(&lease.role) else {
            return Ok(None);
        };
        let arm = spec.assignment.assign(lease.issue_id).to_owned();
        {
            let mut conn = self.pool.acquire().await?;
            ak_store::experiments::set_arm(&mut conn, lease.run_id, &spec.id, &arm).await?;
        }
        tracing::info!(
            run_id = %lease.run_id,
            issue_id = %lease.issue_id,
            role = %lease.role,
            experiment = %spec.id,
            arm = %arm,
            "brazo del experimento asignado"
        );
        if arm == ak_domain::experiment::CONTROL_ARM {
            return Ok(None);
        }
        let role = Arc::clone(
            &self
                .variants
                .get(&(lease.role.clone(), arm.clone()))
                .expect("cada brazo del experimento activo se cargó al arrancar")
                .role,
        );
        self.current_arm = Some((lease.run_id, arm));
        Ok(Some(role))
    }

    /// Contexto del rol para la corrida: el de su brazo si corre con uno (E13-S2), si no el del
    /// rol.
    fn context_of(&self, lease: &Lease) -> Option<&(RoleContext, PinnedL0)> {
        let variant = match &self.current_arm {
            Some((run, arm)) if *run == lease.run_id => {
                self.variants.get(&(lease.role.clone(), arm.clone()))
            }
            _ => None,
        };
        variant
            .map(|v| &v.context)
            .or_else(|| self.contexts.get(&lease.role))
    }

    fn recovery_context(&self, c: &RecoveryCandidate) -> LedgerContext {
        // La corrida de un brazo se asienta con los perfiles del brazo (E13-S2): un brazo que
        // pisa `profiles` puede tener un perfil que el rol no tiene, o el mismo nombre con otro
        // modelo.
        let variant = self
            .experiments
            .get(&c.role)
            .filter(|spec| c.experiment.as_deref() == Some(spec.id.as_str()))
            .and(c.experiment_arm.as_ref())
            .and_then(|arm| self.variants.get(&(c.role.clone(), arm.clone())))
            .map(|v| &v.role);
        match variant.or_else(|| self.roles.get(&c.role)) {
            Some(role) => c
                .profile
                .as_deref()
                .and_then(|name| role.profile(name))
                .unwrap_or_else(|| first_profile(role))
                .ledger_context(c.tenant_id, c.run_id),
            None => LedgerContext {
                tenant_id: c.tenant_id,
                run_id: c.run_id,
                role: c.role.clone(),
                profile: "desconocido".to_owned(),
                provider: "desconocido".to_owned(),
                default_model: "desconocido".to_owned(),
                provider_cost_micros: None,
            },
        }
    }

    async fn note_daily_cap(
        &mut self,
        started: i64,
        since: DateTime<Utc>,
    ) -> Result<(), WorkerError> {
        if self.cap_logged_since == Some(since) {
            return Ok(());
        }
        self.cap_logged_since = Some(since);
        tracing::warn!(
            started,
            max_runs_per_day = self.config.max_runs_per_day,
            "tope diario de corridas alcanzado: el worker deja de tomar jobs hasta mañana (UTC)"
        );
        let day = since.format("%Y-%m-%d").to_string();
        let mut conn = self.pool.acquire().await?;
        let event = internal_event(
            &mut conn,
            self.config.tenant,
            "worker.daily_cap_reached",
            format!("worker.daily_cap_reached:{}:{day}", self.worker_id.as_str()),
            CorrelationId::from_uuid(Uuid::now_v7()),
            serde_json::json!({
                "worker_id": self.worker_id.as_str(),
                "day": day,
                "runs_started": started,
                "max_runs_per_day": self.config.max_runs_per_day,
            }),
        )
        .await?;
        events::append(&mut conn, &event).await?;
        Ok(())
    }

    async fn run_job(&mut self, lease: Lease) -> Result<RunReport, WorkerError> {
        let role = Arc::clone(
            self.roles
                .get(&lease.role)
                .expect("checkout solo devuelve roles cargados"),
        );
        self.scheduler.start_run(&lease).await?;
        {
            let mut conn = self.pool.acquire().await?;
            runs::set_spool_ref(&mut conn, lease.run_id, &self.spool_ref).await?;
        }
        let issue = {
            let mut conn = self.pool.acquire().await?;
            issues::get(&mut conn, lease.issue_id)
                .await?
                .ok_or(StoreError::NotFound {
                    entity: "issue",
                    id: lease.issue_id.as_uuid(),
                })?
        };
        // Primera revalidación pre-lanzamiento (T-13a, ADR-0075 §4): antes de asignar brazo y de
        // reclamar aprobaciones R3 (un solo uso). Un error de base falla cerrado.
        let halted_early = {
            let mut conn = self.pool.acquire().await?;
            ak_store::platform_halts::is_halted(&mut conn, lease.tenant_id).await?
        };
        if halted_early {
            return self.finish_halted_before_setup(&lease, &role).await;
        }
        // Solo un issue creado por el consumidor `planner` aplica un plan; otro issue del rol se
        // verifica como cualquiera. Se calcula acá para acotar también el cierre por PR (ADR-0077
        // §4.2.4).
        let has_merge = self
            .merger
            .as_ref()
            .is_some_and(|m| m.specs.contains_key(&lease.role));
        let planning_issue = self.is_planner(&lease.role) && {
            let mut conn = self.pool.acquire().await?;
            ak_store::planning::is_planning_issue(&mut conn, lease.issue_id).await?
        };
        let check_pr_closure = !has_merge && !planning_issue;
        // Primera consulta de cierre de PR (T-18c-4, ADR-0077 §4.2.4): antes de asignar brazo,
        // reclamar aprobaciones R3, pedir credenciales o preparar el directorio de trabajo.
        if check_pr_closure {
            match self
                .scheduler
                .settle_pr_closure_if_closed(lease.issue_id)
                .await?
            {
                PrClosureSettlement::Open => {}
                PrClosureSettlement::Settled {
                    watch_id,
                    watch_state,
                    issue_state,
                } => {
                    tracing::info!(
                        run_id = %lease.run_id,
                        issue_id = %lease.issue_id,
                        pr_watch = %watch_id,
                        watch_state = ?watch_state,
                        issue_state = ?issue_state,
                        "PR cerrado antes de lanzar al agente: corrida cerrada sin ejecutar"
                    );
                    return Ok(RunReport {
                        run_id: lease.run_id,
                        issue_id: lease.issue_id,
                        role: lease.role,
                        outcome: "pr_settled".to_owned(),
                        job_outcome: None,
                        issue_state: Some(issue_state),
                        verdict: None,
                        ledger_entries: 0,
                        ledger_pending: false,
                        lease_lost: false,
                        trace_ref: None,
                        pep_decisions: 0,
                        approval_id: None,
                        tool_job: None,
                        saved_commit: None,
                        published_commit: None,
                        published_pr: None,
                        secret_scan: None,
                    });
                }
            }
        }
        // Experimento A/B del rol (E13-S2, ADR-0073): el brazo sale del hash del issue, queda en la
        // corrida y, si no es `control`, la corrida usa el rol del brazo.
        let role = self.assign_arm(&lease).await?.unwrap_or(role);
        // Eventos que cubre este job (router y coalescing, E2-S1/E2-S2): van a L2.
        let updates = {
            let mut conn = self.pool.acquire().await?;
            issue_events::for_job(&mut conn, lease.job_id).await?
        };
        // Perfil: el del failover a la API si el checkout lo asignó (E4-S7, ya marcado en
        // `runs.profile` con el motivo); si no, el que pidió el plan de reintento de la corrida
        // anterior del issue, si el rol lo declara y no es el perfil API (QA E4-S7: la API solo
        // por failover; validado contra retiros si el router enruta el rol, RH-28); si no, el que
        // elige el router de modelos si la tabla lista el rol (E11-S2, ADR-0072); si no, el
        // primero (ADR-0030; la fábrica rechaza un primero API).
        let now = self.scheduler.current_time().await?;
        let (profile_name, failover_mismatch, model_unavailable) = {
            let mut conn = self.pool.acquire().await?;
            match ak_store::failover::profile_for_run(&mut conn, lease.run_id).await? {
                Some(name) if is_api_profile(&role, &name) => (name, None, None),
                // La marca del failover no se reescribe (trigger) y la corrida no sale por la
                // suscripción con el hold `exhausted`: falla cerrada, sin lanzar nada.
                Some(api) => {
                    tracing::error!(run_id = %lease.run_id, profile = %api, "failover a un perfil API que el rol no declara: la corrida no se lanza");
                    (
                        first_profile(&role).spec().name.clone(),
                        Some(format!(
                            "failover a la API con el perfil {api}, que el rol no declara con provider = \"anthropic_api\""
                        )),
                        None,
                    )
                }
                None => {
                    let retry = runs::retry_profile_for_issue(&mut conn, lease.issue_id)
                        .await?
                        .filter(|name| {
                            role.profile(name).is_some() && !is_api_profile(&role, name)
                        });
                    match (retry, &self.model_router) {
                        // El reintento del proveedor manda: el cambio de perfil (y de
                        // proveedor) tras una falla transitoria es del plan, en este wake nuevo.
                        // Con el router encendido sobre el rol, el perfil del plan también se
                        // valida contra retiros y precios (RH-28, ADR-0072).
                        (Some(name), Some(router)) if router.routes(&role.name) => {
                            match router
                                .check_retry_profile(
                                    &mut conn,
                                    &role,
                                    &name,
                                    &self.writer.prices,
                                    now,
                                )
                                .await?
                            {
                                model_router::RetryProfileCheck::Eligible => {
                                    runs::set_profile(&mut conn, lease.run_id, &name).await?;
                                    (name, None, None)
                                }
                                model_router::RetryProfileCheck::Ineligible { model, why } => {
                                    let message = format!(
                                        "el perfil del plan de reintento {name:?} ({model}) no es elegible ({})",
                                        why.as_str()
                                    );
                                    tracing::error!(
                                        run_id = %lease.run_id,
                                        issue_id = %lease.issue_id,
                                        profile = %name,
                                        model = %model,
                                        why = why.as_str(),
                                        "router de modelos: el perfil del plan de reintento no es elegible; la corrida no se lanza"
                                    );
                                    ak_store::model_routing::set_routed_profile(
                                        &mut conn,
                                        lease.run_id,
                                        &router.record_retry_unavailable(&name, &model, why),
                                    )
                                    .await?;
                                    (name, None, Some(message))
                                }
                            }
                        }
                        (None, Some(router)) if router.routes(&role.name) => {
                            match router
                                .route(
                                    &mut conn,
                                    &role,
                                    &issue,
                                    lease.run_id,
                                    &self.writer.prices,
                                    now,
                                )
                                .await?
                            {
                                model_router::Routed::Chosen(d) => {
                                    tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, profile = %d.profile, model = %d.model, tier = d.tier.as_str(), reason = d.reason.as_str(), task = d.task.as_str(), failures = d.failures, "router de modelos");
                                    ak_store::model_routing::set_routed_profile(
                                        &mut conn,
                                        lease.run_id,
                                        &router.record(&d),
                                    )
                                    .await?;
                                    (d.profile, None, None)
                                }
                                model_router::Routed::Unavailable(none) => {
                                    tracing::error!(run_id = %lease.run_id, issue_id = %lease.issue_id, error = %none, "router de modelos: ningún perfil elegible; la corrida no se lanza");
                                    let first = first_profile(&role).spec().name.clone();
                                    ak_store::model_routing::set_routed_profile(
                                        &mut conn,
                                        lease.run_id,
                                        &router.record_unavailable(&first, &none),
                                    )
                                    .await?;
                                    (first, None, Some(none.to_string()))
                                }
                                model_router::Routed::Unresolved(message) => {
                                    tracing::error!(run_id = %lease.run_id, issue_id = %lease.issue_id, error = %message, "router de modelos: los perfiles de la corrida no resuelven la tabla; la corrida no se lanza");
                                    let first = first_profile(&role).spec().name.clone();
                                    ak_store::model_routing::set_routed_profile(
                                        &mut conn,
                                        lease.run_id,
                                        &router.record_unresolved(&first, &message),
                                    )
                                    .await?;
                                    (first, None, Some(message))
                                }
                            }
                        }
                        (retry, _) => {
                            let name =
                                retry.unwrap_or_else(|| first_profile(&role).spec().name.clone());
                            runs::set_profile(&mut conn, lease.run_id, &name).await?;
                            (name, None, None)
                        }
                    }
                }
            }
        };
        let routing_failed = model_unavailable.is_some();
        // Aprobación R3 concedida (E6-S3): se entrega a esta corrida y a ninguna otra (un solo
        // uso, ADR-0062). Después de elegir el perfil para que una corrida que no llega a
        // lanzarse por `model_unavailable` (RH-28) no la consuma, y antes de compilar (L2 dice
        // qué se aprobó), de pedir credenciales y de escribir `pep.json`, que salen de esto y no
        // de `approved`.
        let claimed = if routing_failed {
            Vec::new()
        } else {
            let mut conn = self.pool.acquire().await?;
            approvals::claim_for_run(&mut conn, lease.run_id).await?
        };
        if let Some(a) = claimed.first() {
            tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, approval_id = %a.id, "aprobación R3 entregada a la corrida");
        }
        // Resume vs handoff (E4-S4, ADR-0051): antes de compilar, porque el handoff entra en L2
        // solo si la sesión es nueva.
        let session = self.plan_session(&lease, &profile_name).await?;
        // Wake tras una herramienta larga (E3-S4): la de la corrida inmediata anterior, solo si
        // este job nació de su cierre (L-370). Su resultado va a L2 y su `rtk recall`, al sandbox.
        let previous_tool = self.previous_tool(&lease).await?;
        let paths = match session.workspace_run {
            Some(owner) => RunPaths::resuming(&self.config.workspaces_dir, lease.run_id, owner),
            None => RunPaths::new(&self.config.workspaces_dir, lease.run_id),
        };
        // Memoria del rol en el proyecto (E10-S5): instantánea y puntero, de la misma lectura.
        let memory_run = self.memory_run(&lease, &issue, &paths).await?;
        let prompt = self
            .compile_context(
                &lease,
                &issue,
                &updates,
                session.previous_handoff.clone(),
                WakeExtras {
                    previous_tool: previous_tool.as_ref(),
                    claimed: &claimed,
                    memory_run: memory_run.as_ref(),
                },
            )
            .await?;
        let recall_db = previous_tool
            .as_ref()
            .and_then(|t| tools::recall_db_for(&self.config.workspaces_dir, t.run_id));
        let tool_plan = self.tool_plan(&lease, &role, &profile_name);
        let own_loop = role
            .profile(&profile_name)
            .is_some_and(|p| p.spec().harness == ak_drivers::HarnessKind::OwnLoop);
        match &prompt {
            Ok(prompt) => {
                // Prefijo para el diagnóstico de cache (E10-S4, ADR-0064).
                let prefix = prompt.prefix();
                let mut conn = self.pool.acquire().await?;
                runs::set_l0_hash(&mut conn, lease.run_id, prompt.l0_hash.as_str()).await?;
                runs::record_prefix(
                    &mut conn,
                    lease.run_id,
                    &lease.role,
                    prompt.l0_hash.as_str(),
                    &prefix.hash,
                    &prefix.text,
                    &prefix.spans,
                )
                .await?;
                runs::set_tools_fingerprint(&mut conn, lease.run_id, &tool_plan.fingerprint)
                    .await?;
            }
            Err(ContextError::L0Drift {
                offset, section, ..
            }) => {
                let drift = ak_domain::PrefixDivergence {
                    offset: *offset,
                    layer: Some(ak_domain::PrefixLayer::L0),
                    section: section.clone(),
                };
                let mut conn = self.pool.acquire().await?;
                runs::set_l0_drift(&mut conn, lease.run_id, &drift).await?;
            }
            Err(_) => {}
        }
        let verify_command = self
            .issue_verify_command(&issue)
            .await?
            .or_else(|| role.verify_command.clone());
        tracing::info!(
            run_id = %lease.run_id,
            issue_id = %lease.issue_id,
            role = %lease.role,
            correlation_id = %issue.correlation_id,
            "corrida tomada"
        );

        // Credenciales del rol (E3-S2, ADR-0048): las emite el broker antes de lanzar y solo
        // viajan en el entorno del proceso. Una denegada no se arregla reintentando, salvo
        // `platform_halted` que difiere la corrida (ADR-0075 §4). Antes del heartbeat: un error de
        // la base sale con `?` sin dejar el lease sostenido.
        let mut broker_halted = false;
        let mut has_r3_credential = false;
        let credentials = if prompt.is_err() {
            Ok(SandboxEnv::new())
        } else if let Some(reason) = failover_mismatch {
            Err(reason)
        } else if let Some(reason) = model_unavailable {
            Err(reason)
        } else {
            match self
                .issue_credentials(&role, &profile_name, &lease, claimed.first())
                .await?
            {
                IssuedCredentials::Issued { env, has_r3 } => {
                    has_r3_credential = has_r3;
                    Ok(env)
                }
                IssuedCredentials::Denied(reason) => Err(reason),
                IssuedCredentials::PlatformHalted => {
                    broker_halted = true;
                    Err("parada de emergencia activa (broker)".to_owned())
                }
            }
        };
        // Repositorio del issue (T-08/T-09b, ADR-0074 §3-4): en wake `Fresh` se lee el origen
        // antes del heartbeat; en `Resume` se hereda `workspace_repo` de la corrida dueña del
        // directorio y se copia en la corrida nueva, también antes del heartbeat para que un error
        // de la base salga con `?` sin dejar el lease sostenido.
        let origin_repo =
            if session.workspace_run.is_none() && prompt.is_ok() && credentials.is_ok() {
                self.issue_origin_repo(&issue).await?
            } else {
                None
            };
        let mut workspace_repo = if let Some(owner_run_id) = session.workspace_run {
            let mut conn = self.pool.acquire().await?;
            let inherited = runs::workspace_repo(&mut conn, owner_run_id).await?;
            if let Some(repo_name) = &inherited {
                runs::set_workspace_repo(&mut conn, lease.run_id, repo_name).await?;
            }
            inherited
        } else {
            None
        };

        let resume_session = match &session.plan.decision {
            SessionDecision::Resume { session } => Some(session.clone()),
            SessionDecision::Fresh => None,
        };
        let lease_cancel = CancelFlag::new();
        let halt_cancel = lease_cancel.child();
        let run_cancel = halt_cancel.child();
        // El heartbeat sostiene el lease durante la corrida, los reintentos del asiento y el
        // cierre limpio previo al guardado de la rama (ADR-0075 §5).
        let heartbeat = AbortOnDrop(tokio::spawn(heartbeat_loop(
            self.scheduler.clone(),
            lease.clone(),
            self.scheduler.config().lease.heartbeat_interval(),
            lease_cancel.clone(),
        )));
        // Señal de vida desde el stream del spool (E7-S5): como máximo cada 30 s.
        let activity = AbortOnDrop(tokio::spawn(activity::activity_loop(
            self.pool.clone(),
            lease.run_id,
            activity::Watcher::new(&paths.stream_file()),
            activity::ACTIVITY_INTERVAL,
        )));
        // La aprobación entregada a esta corrida (E6-S3, ADR-0062): el PEP la acepta solo por su
        // hash, antes de `use_by` y una vez.
        let approved = claimed
            .iter()
            .map(|a| ak_policy::pep::ApprovedArtifact {
                approval_id: a.id.to_string(),
                artifact_hash: a.artifact_hash.clone(),
                use_by_epoch_secs: a.use_by.map_or(0, |t| t.timestamp()),
            })
            .collect::<Vec<_>>();
        // Un contexto que no compila no se arregla reintentando (E10-S1, re-QA).
        let context_failed = prompt.is_err();
        let credential_failed = credentials.is_err() && !broker_halted;
        // Redacción de todo texto de la corrida que guarda el worker (invariante 5).
        let mut redactor = self.config.agent_env.clone();
        // Lo que, si aparece en una entrada de memoria, la rechaza entera (E10-S5).
        let mut secret_values = self.config.agent_env.clone();
        secret_values.retain(memory::is_secret_name);
        if let Ok(issued) = &credentials {
            for (name, value) in issued.iter() {
                redactor.set(name, value);
                secret_values.set(name, value);
            }
        }
        // Sincronizar espejo y clonar en `<workspaces_dir>/<run_id>` (T-08, ADR-0074 §3) en un
        // hilo bloqueante, con el heartbeat del lease ya corriendo.
        let mut workdir_prepared = false;
        let mut repo_error: Option<String> = None;
        if let Some(repo_name) = origin_repo.as_deref() {
            match self.config.repos.get(repo_name) {
                Some(entry) => {
                    if let Some(repos_dir) = self.config.repos_dir.clone() {
                        let entry = entry.clone();
                        let workdir = paths.workdir.clone();
                        let issue_id = lease.issue_id;
                        let docker_permissions =
                            matches!(self.config.sandbox, SandboxMode::Docker(_));
                        let timeout = self.config.repo_git_timeout;
                        let git_bin = self.repo_git_bin.clone();
                        let prep = tokio::task::spawn_blocking(move || {
                            repo::prepare_run_workspace_with_git(
                                &repos_dir,
                                &entry,
                                issue_id,
                                &workdir,
                                docker_permissions,
                                timeout,
                                &git_bin,
                            )
                        })
                        .await;
                        match prep {
                            Ok(Ok(_)) => {
                                let persisted = match self.pool.acquire().await {
                                    Ok(mut conn) => {
                                        runs::set_workspace_repo(&mut conn, lease.run_id, repo_name)
                                            .await
                                            .map_err(|e| e.to_string())
                                    }
                                    Err(e) => Err(e.to_string()),
                                };
                                match persisted {
                                    Ok(()) => {
                                        workdir_prepared = true;
                                        workspace_repo = Some(repo_name.to_owned());
                                    }
                                    Err(err) => {
                                        let _ = std::fs::remove_dir_all(&paths.workdir);
                                        let msg = redactor.redact(&format!(
                                            "no se pudo registrar el repositorio de la corrida: {err}"
                                        ));
                                        tracing::error!(
                                            run_id = %lease.run_id,
                                            issue_id = %lease.issue_id,
                                            repo = %repo_name,
                                            error = %msg,
                                            "no se pudo preparar el repositorio de la corrida"
                                        );
                                        repo_error = Some(msg);
                                    }
                                }
                            }
                            Ok(Err(err)) => {
                                let msg = redactor.redact(&err.to_string());
                                tracing::error!(
                                    run_id = %lease.run_id,
                                    issue_id = %lease.issue_id,
                                    repo = %repo_name,
                                    error = %msg,
                                    "no se pudo preparar el repositorio de la corrida"
                                );
                                repo_error = Some(msg);
                            }
                            Err(err) => {
                                let msg = redactor.redact(&format!(
                                    "la tarea de preparación del repositorio terminó mal: {err}"
                                ));
                                tracing::error!(
                                    run_id = %lease.run_id,
                                    issue_id = %lease.issue_id,
                                    repo = %repo_name,
                                    error = %msg,
                                    "no se pudo preparar el repositorio de la corrida"
                                );
                                repo_error = Some(msg);
                            }
                        }
                    } else {
                        let msg =
                            "AK_REPOS_DIR no configurado para un repositorio registrado".to_owned();
                        tracing::error!(
                            run_id = %lease.run_id,
                            issue_id = %lease.issue_id,
                            repo = %repo_name,
                            error = %msg,
                            "no se pudo preparar el repositorio de la corrida"
                        );
                        repo_error = Some(msg);
                    }
                }
                None if self.config.repos.iter().next().is_some() => {
                    tracing::warn!(
                        run_id = %lease.run_id,
                        issue_id = %lease.issue_id,
                        repo = %repo_name,
                        "el repositorio del issue no está en el registro del worker; la corrida corre en directorio vacío"
                    );
                }
                None => {}
            }
        }
        let repo_failed = repo_error.is_some();
        let prepared = match (prompt, credentials, repo_error) {
            (Err(err), _, _) => Err(WorkerError::from(err)),
            (Ok(_), Err(reason), _) if routing_failed => Err(WorkerError::ModelUnavailable(reason)),
            (Ok(_), Err(reason), _) => Err(WorkerError::Broker(reason)),
            (Ok(_), Ok(_), Some(reason)) => Err(WorkerError::RepoUnavailable(reason)),
            (Ok(prompt), Ok(credentials), None) => {
                let req = self
                    .prepare_request(
                        &role,
                        &lease,
                        &prompt,
                        &paths,
                        run_cancel.clone(),
                        Grants {
                            credentials,
                            has_r3_credential,
                            approved: &approved,
                            recall_db,
                            tool_plan: &tool_plan,
                            own_loop,
                            memory: memory_run.as_ref(),
                            workdir_prepared,
                        },
                    )
                    .map(|mut request| {
                        request.resume_session = resume_session;
                        request
                    });
                if req.is_err() && workdir_prepared {
                    // Esta llamada creó `workdir`; si falló terminar de armar el spool o `.home`,
                    // no dejamos un directorio a medias (L-1007).
                    let _ = std::fs::remove_dir_all(&paths.workdir);
                }
                req
            }
        }
        .map_err(|err| {
            let message = redactor.redact(&err.to_string());
            tracing::error!(run_id = %lease.run_id, error = %message, "no se pudo preparar la corrida");
            message
        });
        // La base de los `diff` se fija antes de que el agente toque el repo (ADR-0042).
        let mut prepared = prepared;
        let mut prepared_ok = prepared.is_ok();
        let base_pins = if prepared_ok {
            self.pin_bases(&lease, &paths, &redactor, session.workspace_run)
                .await
        } else {
            BasePins::new()
        };
        // Segunda revalidación pre-lanzamiento (T-13a, ADR-0075 §4): justo antes de lanzar el
        // driver, por si la parada llegó durante la compilación del contexto, la emisión de
        // credenciales o el clon. Un error de base falla cerrado (limpiando lo creado).
        let halted_before_launch = if prepared_ok {
            let check = match self.pool.acquire().await {
                Ok(mut conn) => ak_store::platform_halts::is_halted(&mut conn, lease.tenant_id)
                    .await
                    .map_err(WorkerError::from),
                Err(err) => Err(WorkerError::from(err)),
            };
            match check {
                Ok(true) => {
                    tracing::info!(
                        run_id = %lease.run_id,
                        issue_id = %lease.issue_id,
                        "parada de emergencia activa justo antes de lanzar el driver: se revocan credenciales y no se lanza"
                    );
                    if !role.credentials.is_empty()
                        || api_key_credential(&role, &profile_name).is_some()
                    {
                        self.revoke_credentials(lease.run_id).await;
                    }
                    // Solo se descarta el directorio de trabajo si lo creó esta corrida (`Fresh`),
                    // nunca el heredado de un `Resume`.
                    if session.workspace_run.is_none() {
                        let _ = std::fs::remove_dir_all(&paths.workdir);
                    }
                    prepared = Err("parada de emergencia activa antes de lanzar".to_owned());
                    prepared_ok = false;
                    true
                }
                Ok(false) => false,
                Err(err) => {
                    if !role.credentials.is_empty()
                        || api_key_credential(&role, &profile_name).is_some()
                    {
                        self.revoke_credentials(lease.run_id).await;
                    }
                    if session.workspace_run.is_none() {
                        let _ = std::fs::remove_dir_all(&paths.workdir);
                    }
                    if memory_run.is_some() {
                        memory::remove_snapshot(&paths.input);
                    }
                    return Err(err);
                }
            }
        } else {
            false
        };
        let pre_launch_halted = broker_halted || halted_before_launch;
        let deps = StackDeps {
            ledger: Arc::new(WorkerLedgerSink {
                writer: self.writer.clone(),
                workspaces_dir: self.config.workspaces_dir.clone(),
                runtime: tokio::runtime::Handle::current(),
            }),
            budget: Arc::clone(&self.budget),
            prices: Arc::clone(&self.writer.prices),
            cache_hit_ratio: Some(self.scheduler.metrics().cache_hit_ratio.clone()),
            launcher: Arc::clone(&self.launcher),
        };
        // Qué matar llega apenas se lanza y va a `runs` (deuda R2): si el worker muere, la
        // recuperación lo lee de la base.
        let (spawned_tx, spawned_rx) = std::sync::mpsc::channel();
        let recorder = tokio::spawn(record_sandbox(self.pool.clone(), lease.run_id, spawned_rx));
        // Checkpoints (E7-S7): se guardan y publican apenas llegan, con la corrida abierta.
        let (checkpoint_tx, checkpoint_rx) = std::sync::mpsc::channel();
        let checkpoint_recorder = tokio::spawn(record_checkpoints(
            self.scheduler.clone(),
            lease.clone(),
            redactor.clone(),
            checkpoint_rx,
        ));
        // Sondeo dedicado de parada de emergencia mientras corre el driver (T-13a, ADR-0075 §5).
        // Se aborta apenas vuelve el driver para no activar `halt_cancel` durante el cierre.
        let halt_watch = prepared_ok.then(|| {
            AbortOnDrop(tokio::spawn(halt_watch_loop(
                self.pool.clone(),
                lease.tenant_id,
                self.config.halt_poll_interval,
                halt_cancel.clone(),
            )))
        });
        let deadline_watch = if prepared_ok {
            self.spawn_deadline_cancel(run_cancel.clone())
        } else {
            None
        };
        let runner = Arc::clone(&role);
        let driver = self.driver;
        let metering_removed = self.metering_removed();
        let (tenant_id, run_id, profile) = (lease.tenant_id, lease.run_id, profile_name.clone());
        // Invariante 3: la medición (capa exterior de la pila) asienta toda corrida, también si
        // falla, se corta, entra en pánico o no se pudo preparar.
        let joined = tokio::task::spawn_blocking(move || {
            let stack = build_stack(
                &runner,
                &profile,
                driver,
                tenant_id,
                run_id,
                &deps,
                metering_removed,
            );
            match prepared {
                Ok(mut request) => {
                    request.on_spawn = Some(spawned_tx);
                    request.on_checkpoint = Some(checkpoint_tx);
                    stack.run(&request)
                }
                Err(message) => {
                    drop(spawned_tx);
                    drop(checkpoint_tx);
                    stack.record_unlaunched(message)
                }
            }
        })
        .await;
        drop(deadline_watch);
        drop(halt_watch);
        // El pedido (y con él el aviso) se soltó al terminar el driver.
        let sandbox = recorder.await.ok().flatten();
        let (mut result, ledger) = match joined {
            Ok(metered) => split(metered),
            Err(err) => {
                // Pánico de la propia pila: sin asiento ni copia en el spool. La corrida vuelve
                // por infraestructura y la recuperación asienta desde `stream.jsonl`.
                tracing::error!(run_id = %lease.run_id, error = %err, "la pila del driver terminó mal");
                let message = redactor.redact(&format!("pánico de la pila: {err}"));
                (
                    failed_result(FailureKind::DriverPanic { message }, RunUsage::default()),
                    LedgerStatus::Pending { spooled: false },
                )
            }
        };
        let dropped = result.declared.checkpoints_dropped;
        if dropped > 0 {
            self.scheduler
                .metrics()
                .checkpoints_dropped_total
                .with_label_values(&[lease.role.as_str()])
                .inc_by(u64::from(dropped));
        }
        let mut sandbox_still_alive = false;
        if let Some(handle) = &sandbox {
            let panicked = matches!(
                result.outcome,
                RunOutcome::Failed(FailureKind::DriverPanic { .. })
            );
            // Tras un pánico o con plazo acotado (T-27), confirmamos la muerte del sandbox antes
            // de liberarlo; sin plazo y sin pánico el camino es idéntico al de producción.
            let must_confirm_dead = panicked || self.deadline.is_some();
            if !must_confirm_dead
                || self.ensure_sandbox_dead(&sandbox_ref(handle)).await
                    != spool::GroupState::StillAlive
            {
                self.release_sandbox(lease.run_id).await;
            } else {
                sandbox_still_alive = true;
            }
        }
        // El proceso del agente ya no existe (o se acaba de matar): sus credenciales se
        // revocan antes de cualquier salida de esta función (lease perdido incluido).
        if !role.credentials.is_empty() || api_key_credential(&role, &profile_name).is_some() {
            self.revoke_credentials(lease.run_id).await;
        }
        // El arnés suelta el emisor al terminar; el tope es una red por si no lo hiciera (tras un
        // pánico el lector puede retenerlo hasta que muere el proceso). Se espera con el sandbox
        // ya muerto y las credenciales revocadas, con el lease todavía sostenido y la corrida
        // abierta (QA de E7-S7).
        let (checkpoints_stored, last_checkpoint) = match tokio::time::timeout(
            CHECKPOINT_DRAIN,
            checkpoint_recorder,
        )
        .await
        {
            Ok(joined) => joined.unwrap_or((0, None)),
            Err(_) => {
                tracing::error!(run_id = %lease.run_id, "los checkpoints no terminaron de guardarse a tiempo");
                (0, None)
            }
        };
        tracing::debug!(run_id = %lease.run_id, stored = checkpoints_stored, dropped, "checkpoints de la corrida");
        drop(activity);
        // Último vistazo antes de cerrar la corrida (después, la base ya no lo acepta).
        activity::record(
            &self.pool,
            lease.run_id,
            &mut activity::Watcher::new(&paths.stream_file()),
        )
        .await;
        // Precedencia inequívoca (T-13a, ADR-0075 §5): lease perdido > presupuesto agotado > parada.
        let mut lease_lost = lease_cancel.is_cancelled();
        let halted = !lease_lost
            && result.outcome != RunOutcome::AbortedBudget
            && (pre_launch_halted || halt_cancel.is_cancelled());
        let last_checkpoint_text = last_checkpoint.clone();

        // Decisiones del PEP (E6-S5) y pedido de aprobación R3 (E6-S3), antes del handoff: un
        // pedido necesita uno escrito (la corrida termina acá y se retoma en frío).
        let pep_outcome = if matches!(self.config.sandbox, SandboxMode::Docker(_)) || own_loop {
            match self
                .record_pep_decisions(&lease, issue.correlation_id, &paths, &redactor, &approved)
                .await
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    tracing::error!(run_id = %lease.run_id, error = %err, "no se pudieron registrar las decisiones del PEP");
                    PepOutcome::default()
                }
            }
        } else {
            PepOutcome::default()
        };
        let approval_request = pep_outcome.request.filter(|_| {
            !lease_lost
                && !halted
                && !context_failed
                && result.retry.is_none()
                && matches!(result.outcome, RunOutcome::Completed | RunOutcome::MaxTurns)
        });
        // El pedido R3 queda en el handoff aunque el driver haya dejado uno (E4-S4: toda corrida
        // deja handoff): el wake siguiente arranca en frío o reanuda sabiendo qué espera.
        if let Some(request) = &approval_request {
            result.handoff = Some(ak_drivers::Handoff::interrupted(
                result.handoff.take(),
                lease.run_id,
                format!(
                    "acción R3 pendiente de aprobación humana ({}): {}",
                    request.risk_reason, request.subject
                ),
                "si un humano la aprueba, repetir exactamente la misma acción; cualquier cambio \
                 vuelve a pedir aprobación"
                    .to_owned(),
                0,
            ));
        }

        // Herramienta larga (E3-S4, ADR-0057): un pedido R3 gana (la corrida espera al humano).
        // El handoff dice qué corre en background para que el wake siguiente no la repita.
        let tool_request = pep_outcome.tool.filter(|_| {
            approval_request.is_none()
                && !lease_lost
                && !halted
                && !context_failed
                && result.retry.is_none()
                && matches!(result.outcome, RunOutcome::Completed | RunOutcome::MaxTurns)
        });
        if let Some((request, _)) = &tool_request {
            result.handoff = Some(ak_drivers::Handoff::interrupted(
                result.handoff.take(),
                lease.run_id,
                format!(
                    "herramienta larga {} ({}) en background: {}",
                    request.job_ref, request.name, request.command
                ),
                "leer su resultado (código de salida y resumen) en el wake que la sigue; no \
                 repetir el comando salvo que haga falta otra corrida"
                    .to_owned(),
                0,
            ));
        }
        // Parada de emergencia (T-13a, ADR-0075 §5): envuelve siempre cualquier handoff previo
        // avisando que los cambios locales no guardados pudieron perderse.
        if halted {
            result.handoff = Some(ak_drivers::Handoff::interrupted(
                result.handoff.take(),
                lease.run_id,
                HALTED_HANDOFF_SUMMARY.to_owned(),
                HALTED_HANDOFF_NEXT_STEP.to_owned(),
                0,
            ));
        }

        // Sesión de la CLI y contexto acumulado: insumo de la decisión del wake siguiente.
        let session_ref = result.session_id.as_deref().filter(|s| {
            let ok = valid_session_ref(s);
            if !ok {
                tracing::warn!(run_id = %lease.run_id, "id de sesión con formato inválido: no se guarda");
            }
            ok
        });
        let context_tokens = result
            .usage
            .turns
            .last()
            .map(|t| {
                let c = &t.counts;
                c.input + c.cache_read + c.cache_write_5m + c.cache_write_1h + c.output
            })
            .and_then(|t| i64::try_from(t).ok());
        let saved = match self.pool.acquire().await {
            Ok(mut conn) => {
                runs::set_session_result(&mut conn, lease.run_id, session_ref, context_tokens)
                    .await
                    .map_err(|e| e.to_string())
            }
            Err(e) => Err(e.to_string()),
        };
        if let Err(err) = saved {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar la sesión de la corrida");
        }
        // Toda corrida deja handoff (E4-S4), acotado a 2.000 tokens estimados antes de guardarlo.
        let handoff = result.handoff.get_or_insert_with(|| {
            ak_drivers::Handoff::interrupted(
                None,
                lease.run_id,
                format!("la corrida terminó con {}", result.outcome),
                "retomar la tarea desde lo pendiente".to_owned(),
                0,
            )
        });
        {
            handoff.issue_id = Some(lease.issue_id);
            // El rastro de dónde quedó el trabajo (E7-S7): el último checkpoint guardado.
            handoff.last_checkpoint = last_checkpoint.clone();
            if handoff.fit(ak_drivers::HANDOFF_MAX_TOKENS, |text| {
                HeuristicEstimator.estimate(text)
            }) {
                tracing::warn!(run_id = %lease.run_id, "handoff recortado al tope de tokens");
            }
            let stored = match (serde_json::to_value(&*handoff), self.pool.acquire().await) {
                (Ok(json), Ok(mut conn)) => runs::set_handoff(&mut conn, lease.run_id, &json)
                    .await
                    .map_err(|e| e.to_string()),
                (Err(e), _) => Err(e.to_string()),
                (_, Err(e)) => Err(e.to_string()),
            };
            if let Err(err) = stored {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el handoff");
            }
        }
        // Cuota de la suscripción (E4-S6): observaciones, gate y holds antes de cerrar el job,
        // para que ningún worker vuelva a tomar el trabajo retenido en el medio.
        let quota_deferred = self
            .record_quota(&role, &profile_name, &result, &lease, issue.correlation_id)
            .await?;
        // El latido principal ya sostuvo el cierre de sesión, handoff y cuota; el guardado de la
        // rama levanta su propio `save_heartbeat` (ADR-0075 §5).
        drop(heartbeat);
        if lease_cancel.is_cancelled() {
            lease_lost = true;
        }
        // `AK-NEEDS-HUMAN` (ADR-0034 §4): solo de una corrida que terminó bien, sin reintento del
        // proveedor ni cuota diferida ni parada (esos caminos no bloquean el issue), y solo si el
        // rol lo permite; si no, se ignora y se cuenta.
        let needs_human = match result.needs_human.take() {
            Some(question)
                if !halted
                    && !context_failed
                    && !quota_deferred
                    && result.retry.is_none()
                    && matches!(result.outcome, RunOutcome::Completed | RunOutcome::MaxTurns) =>
            {
                if role.agent.allow_needs_human {
                    Some(question)
                } else {
                    self.scheduler
                        .metrics()
                        .needs_human_ignored_total
                        .with_label_values(&[lease.role.as_str()])
                        .inc();
                    tracing::warn!(run_id = %lease.run_id, role = %lease.role, "AK-NEEDS-HUMAN ignorado: el rol no tiene allow_needs_human");
                    None
                }
            }
            _ => None,
        };
        // `AK-STATUS` (ADR-0036 §1): con la misma condición que `AK-NEEDS-HUMAN`. El token ya
        // está validado por el driver; el motivo es dato y nunca decide nada.
        let status_eligible = !halted
            && !context_failed
            && !quota_deferred
            && result.retry.is_none()
            && matches!(result.outcome, RunOutcome::Completed | RunOutcome::MaxTurns);
        let declared = result.declared.status.take().filter(|_| status_eligible);
        // `AK-WORLD-ASSERT` (E12-S5, ADR-0067 §3): con la misma condición que `AK-STATUS`. Lo
        // inválido se rechaza y queda registrado; un error al registrar no cambia la corrida.
        if status_eligible && let Some(text) = result.final_text.as_deref() {
            self.record_world_asserts(&lease, text).await;
        }
        let mut needs_human = needs_human;
        let mut agent_blocked = None;
        let mut notice = None;
        // Una acción R3 pedida gana: la corrida espera la aprobación aunque el agente se haya
        // declarado `blocked` por eso mismo (E6-S3).
        if needs_human.is_none()
            && approval_request.is_none()
            && tool_request.is_none()
            && let Some(line) = &declared
        {
            match line.status {
                DeclaredStatus::NeedsContext if role.agent.allow_needs_human => {
                    needs_human = Some(if line.reason.is_empty() {
                        NEEDS_CONTEXT_FALLBACK.to_owned()
                    } else {
                        line.reason.clone()
                    });
                }
                DeclaredStatus::NeedsContext | DeclaredStatus::Blocked => {
                    agent_blocked = Some(line.clone());
                    notice = Some(DeclaredNotice::AgentBlocked);
                }
                DeclaredStatus::DoneWithConcerns => notice = Some(DeclaredNotice::Concerns),
                DeclaredStatus::Done => {}
            }
        }
        if status_eligible
            && declared.is_none()
            && needs_human.is_none()
            && approval_request.is_none()
            && tool_request.is_none()
            && result.outcome == RunOutcome::Completed
        {
            self.scheduler
                .metrics()
                .missing_status_total
                .with_label_values(&[lease.role.as_str()])
                .inc();
        }
        if let Some(line) = &declared
            && let Err(err) = self
                .scheduler
                .record_declared_status(&lease, line.status.as_str(), &line.reason)
                .await
        {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el estado declarado");
        }
        // Memoria (E10-S5, ADR-0037 §1-2): notas del outbox y lo que la corrida dejó estructurado
        // (checkpoint, estado declarado, handoff), antes de verificar y de cualquier salida. La
        // instantánea se borra siempre.
        if let Some(memory_run) = &memory_run {
            memory::remove_snapshot(&paths.input);
            if !lease_lost && !halted && !context_failed {
                let screen = memory::Screen {
                    redactor: &redactor,
                    secrets: &secret_values,
                };
                let notes = memory::take_outbox(&paths.workdir, screen);
                let mut drafts = Vec::new();
                if let Some(cp) = last_checkpoint_text.as_deref().and_then(memory::progress) {
                    drafts.push(("progress".to_owned(), cp));
                }
                if let Some(line) = &declared
                    && let Some(d) = memory::declared(line.status.as_str(), &line.reason)
                {
                    drafts.push(("declared".to_owned(), d));
                }
                if let Some(h) = result.handoff.as_ref().and_then(memory::handoff) {
                    drafts.push(("handoff".to_owned(), h));
                }
                self.store_memory(
                    &lease,
                    issue.correlation_id,
                    &memory_run.project,
                    drafts,
                    Some((&notes, screen)),
                )
                .await;
            }
        }
        // Guardado de la rama del issue al espejo (T-09b, ADR-0074 §4): después del outbox de
        // memoria (para que las notas borradas no entren en la foto) y antes de armar `RunReport`
        // o cerrar el job. Cubre cualquier resultado de una corrida que llegó a prepararse.
        let mut saved_commit: Option<String> = None;
        let mut repo_save_failure: Option<(String, &'static str)> = None;
        if let Some(repo_name) = workspace_repo.as_deref()
            && prepared_ok
            && !lease_lost
        {
            if sandbox_still_alive {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    "el sandbox sigue vivo tras un pánico: no se guarda la rama del issue"
                );
            } else {
                match self.scheduler.heartbeat(&lease).await? {
                    Heartbeat::Lost => {
                        lease_lost = true;
                    }
                    Heartbeat::Extended { .. } => {
                        let save_cancel = CancelFlag::new();
                        let save_heartbeat = AbortOnDrop(tokio::spawn(heartbeat_loop(
                            self.scheduler.clone(),
                            lease.clone(),
                            self.scheduler.config().lease.heartbeat_interval(),
                            save_cancel.clone(),
                        )));
                        let save_outcome: Result<repo_save::SavedBranch, (&'static str, String)> =
                            if let (Some(entry), Some(repos_dir)) = (
                                self.config.repos.get(repo_name).cloned(),
                                self.config.repos_dir.clone(),
                            ) {
                                let now = match self.scheduler.clock() {
                                    ak_scheduler::Clock::Manual(clock) => clock.now(),
                                    ak_scheduler::Clock::Database => Utc::now(),
                                };
                                let workdir = paths.workdir.clone();
                                let issue_id = lease.issue_id;
                                let run_id = lease.run_id;
                                // Con parada de emergencia, el guardado es de mejor esfuerzo con
                                // tope de 30 s (T-13a, ADR-0075 §5).
                                let timeout = if halted {
                                    self.config.repo_git_timeout.min(HALT_REPO_SAVE_CAP)
                                } else {
                                    self.config.repo_git_timeout
                                };
                                match tokio::task::spawn_blocking(move || {
                                    let req = repo_save::SaveRequest {
                                        repos_dir: &repos_dir,
                                        entry: &entry,
                                        issue_id,
                                        run_id,
                                        workdir: &workdir,
                                        now,
                                        timeout,
                                        max_snapshot_bytes: repo_save::MAX_SNAPSHOT_BYTES,
                                    };
                                    repo_save::save_run_branch(&req)
                                })
                                .await
                                {
                                    Ok(Ok(saved)) => Ok(saved),
                                    Ok(Err(err)) => Err((err.code(), err.to_string())),
                                    Err(err) => Err((
                                        "save_panicked",
                                        format!("la tarea de guardado de rama terminó mal: {err}"),
                                    )),
                                }
                            } else {
                                Err((
                                    "repo_not_registered",
                                    format!(
                                        "el repositorio {repo_name:?} no está registrado o falta AK_REPOS_DIR"
                                    ),
                                ))
                            };
                        drop(save_heartbeat);
                        if save_cancel.is_cancelled() {
                            lease_lost = true;
                        } else {
                            match save_outcome {
                                Ok(saved) => {
                                    let persisted = match self.pool.acquire().await {
                                        Ok(mut conn) => runs::set_saved_commit(
                                            &mut conn,
                                            lease.run_id,
                                            &saved.commit,
                                        )
                                        .await
                                        .map_err(|e| e.to_string()),
                                        Err(e) => Err(e.to_string()),
                                    };
                                    match persisted {
                                        Ok(()) => {
                                            tracing::info!(
                                                run_id = %lease.run_id,
                                                issue_id = %lease.issue_id,
                                                repo = %repo_name,
                                                commit = %saved.commit,
                                                snapshot = saved.snapshot,
                                                previous = ?saved.previous,
                                                "rama del issue guardada en el espejo"
                                            );
                                            saved_commit = Some(saved.commit);
                                        }
                                        Err(err) => {
                                            let detail = redactor.redact(&format!(
                                                "no se pudo registrar el commit guardado: {err}"
                                            ));
                                            if halted {
                                                // Mejor esfuerzo durante parada: nunca `finish_repo_save_failed`.
                                                tracing::warn!(
                                                    run_id = %lease.run_id,
                                                    issue_id = %lease.issue_id,
                                                    repo = %repo_name,
                                                    code = "record_failed",
                                                    error = %detail,
                                                    "guardado de rama omitido tras parada de emergencia"
                                                );
                                            } else {
                                                tracing::error!(
                                                    run_id = %lease.run_id,
                                                    issue_id = %lease.issue_id,
                                                    repo = %repo_name,
                                                    code = "record_failed",
                                                    error = %detail,
                                                    "no se pudo guardar la rama del issue"
                                                );
                                                repo_save_failure =
                                                    Some((repo_name.to_owned(), "record_failed"));
                                            }
                                        }
                                    }
                                }
                                Err((code, raw_detail)) => {
                                    let detail = redactor.redact(&raw_detail);
                                    if halted {
                                        // Mejor esfuerzo durante parada: nunca `finish_repo_save_failed`.
                                        tracing::warn!(
                                            run_id = %lease.run_id,
                                            issue_id = %lease.issue_id,
                                            repo = %repo_name,
                                            code,
                                            error = %detail,
                                            "guardado de rama omitido tras parada de emergencia"
                                        );
                                    } else {
                                        tracing::error!(
                                            run_id = %lease.run_id,
                                            issue_id = %lease.issue_id,
                                            repo = %repo_name,
                                            code,
                                            error = %detail,
                                            "no se pudo guardar la rama del issue"
                                        );
                                        repo_save_failure = Some((repo_name.to_owned(), code));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let driver_outcome = if halted {
            ak_scheduler::PLATFORM_HALTED_OUTCOME.to_owned()
        } else {
            match (&needs_human, &agent_blocked) {
                (Some(_), _) => ak_scheduler::NEEDS_HUMAN_OUTCOME.to_owned(),
                (None, Some(_)) => ak_scheduler::AGENT_BLOCKED_OUTCOME.to_owned(),
                (None, None) => result.outcome.to_string(),
            }
        };
        match self.pool.acquire().await {
            Ok(mut conn) => {
                if let Err(err) =
                    runs::set_driver_outcome(&mut conn, lease.run_id, &driver_outcome).await
                {
                    tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el resultado del driver");
                }
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el resultado del driver");
            }
        }
        if result.usage.read_guard_blocks > 0 {
            self.scheduler
                .metrics()
                .read_guard_blocks_total
                .with_label_values(&[lease.role.as_str()])
                .inc_by(result.usage.read_guard_blocks);
        }
        let (ledger_entries, ledger_pending, spooled) = match ledger {
            LedgerStatus::Recorded { entries } => {
                // Acotado por `bytes_saved` (≤ 1 TiB por corrida) y sin desbordar el contador.
                if let Some(bytes) = result.usage.rtk.and_then(|g| g.bytes_saved()) {
                    let counter = &self.scheduler.metrics().rtk_bytes_saved_total;
                    if counter.get().checked_add(bytes).is_some() {
                        counter.inc_by(bytes);
                    }
                }
                (entries, false, true)
            }
            LedgerStatus::Pending { spooled } => (0, true, spooled),
        };
        self.record_skill_loads(&lease, &paths).await;
        let mut report = RunReport {
            run_id: lease.run_id,
            issue_id: lease.issue_id,
            role: lease.role.clone(),
            outcome: driver_outcome,
            job_outcome: None,
            issue_state: None,
            verdict: None,
            ledger_entries,
            ledger_pending,
            lease_lost,
            trace_ref: self
                .capture_trace(lease.tenant_id, lease.run_id, &paths, &redactor)
                .await,
            pep_decisions: pep_outcome.recorded,
            approval_id: None,
            tool_job: None,
            saved_commit,
            published_commit: None,
            published_pr: None,
            secret_scan: None,
        };
        if lease_lost {
            tracing::warn!(run_id = %lease.run_id, "lease perdido: corrida abortada, el job queda para el reaper");
            return Ok(report);
        }
        if let Some((repo, code)) = repo_save_failure {
            match self
                .scheduler
                .finish_repo_save_failed(&lease, &repo, code)
                .await
            {
                Ok(finished) => {
                    report.job_outcome = Some(JobOutcome::RepoSaveFailed);
                    report.issue_state = Some(finished.issue);
                    return Ok(report);
                }
                Err(SchedulerError::LeaseLost { .. }) => {
                    tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                    report.lease_lost = true;
                    return Ok(report);
                }
                Err(err) => return Err(err.into()),
            }
        }

        // Si el asiento quedó pendiente y ni siquiera está en el spool, la corrida no se da
        // por buena: vuelve por infraestructura.
        let job_outcome = if report.ledger_pending && !spooled {
            JobOutcome::InfraFailure
        } else if halted {
            JobOutcome::PlatformHalted
        } else if context_failed {
            JobOutcome::ContextError
        } else if routing_failed {
            JobOutcome::ModelUnavailable
        } else if credential_failed {
            JobOutcome::CredentialDenied
        } else if repo_failed {
            // Falla al sincronizar o clonar el repositorio: wake nuevo con backoff (ADR-0074 §3, H37).
            let jitter = f64::from(Uuid::now_v7().as_u128() as u16) / f64::from(u16::MAX);
            let retry_after = ak_drivers::retry_backoff(lease.attempts, jitter);
            tracing::warn!(
                run_id = %lease.run_id,
                retry_after_secs = retry_after.as_secs(),
                "reintento del repositorio programado"
            );
            JobOutcome::RepoUnavailable { retry_after }
        } else if let Some(plan) = &result.retry {
            // Falla transitoria del proveedor: wake nuevo con backoff (ADR-0030).
            let jitter = f64::from(Uuid::now_v7().as_u128() as u16) / f64::from(u16::MAX);
            let retry_after = plan.backoff(lease.attempts, jitter);
            tracing::warn!(run_id = %lease.run_id, retry_after_secs = retry_after.as_secs(), "reintento del proveedor programado");
            JobOutcome::ProviderUnavailable { retry_after }
        } else if quota_deferred {
            JobOutcome::QuotaDeferred
        } else if agent_blocked.is_some() {
            // El agente se declaró `blocked`: falla del agente sin verificar (ADR-0036 §1).
            JobOutcome::Failed
        } else {
            job_outcome_for(&result.outcome)
        };
        // La corrida pidió una acción R3 (E6-S3): termina acá, el issue espera a un humano y
        // nadie despierta hasta la decisión o el vencimiento.
        if let Some(request) = &approval_request
            && job_outcome == JobOutcome::Completed
        {
            match self
                .scheduler
                .finish_awaiting_approval(&lease, request)
                .await
            {
                Ok((finished, approval_id)) => {
                    tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, %approval_id, "acción R3: aprobación pedida; issue en waiting_approval");
                    report.job_outcome = Some(JobOutcome::AwaitingApproval);
                    report.issue_state = Some(finished.issue);
                    report.approval_id = Some(approval_id);
                    return Ok(report);
                }
                Err(SchedulerError::LeaseLost { .. }) => {
                    tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                    report.lease_lost = true;
                    return Ok(report);
                }
                Err(err) => return Err(err.into()),
            }
        }
        // La corrida delegó una herramienta larga (E3-S4): termina acá, el issue espera en
        // `awaiting_tool` y nadie despierta hasta el resultado. La herramienta arranca ya si hay
        // lugar en este worker.
        if let Some((request, command)) = &tool_request
            && job_outcome == JobOutcome::Completed
        {
            match self.scheduler.finish_awaiting_tool(&lease, request).await {
                Ok(ak_scheduler::tools::ToolFinish::Requested { finished, tool_job }) => {
                    tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, %tool_job, job_ref = %request.job_ref, "herramienta larga delegada; issue en awaiting_tool");
                    self.tools
                        .remember(tool_job, command.clone(), redactor.clone());
                    report.job_outcome = Some(JobOutcome::AwaitingTool);
                    report.issue_state = Some(finished.issue);
                    report.tool_job = Some(tool_job);
                    self.tools.start_queued(&self.tool_ctx).await;
                    return Ok(report);
                }
                Ok(ak_scheduler::tools::ToolFinish::ChainLimit { finished }) => {
                    report.job_outcome = Some(JobOutcome::ToolLimit);
                    report.issue_state = Some(finished.issue);
                    return Ok(report);
                }
                Err(SchedulerError::LeaseLost { .. }) => {
                    tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                    report.lease_lost = true;
                    return Ok(report);
                }
                Err(err) => return Err(err.into()),
            }
        }
        if let Some(question) = &needs_human
            && job_outcome == JobOutcome::Completed
        {
            match self.scheduler.finish_needs_human(&lease, question).await {
                Ok(finished) => {
                    tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, "la corrida pidió criterio humano; issue bloqueado");
                    report.issue_state = Some(finished.issue);
                    return Ok(report);
                }
                Err(SchedulerError::LeaseLost { .. }) => {
                    tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                    report.lease_lost = true;
                    return Ok(report);
                }
                Err(err) => return Err(err.into()),
            }
        }
        report.job_outcome = Some(job_outcome);
        let finished = match self.scheduler.finish(&lease, job_outcome).await {
            Ok(finished) => finished,
            Err(SchedulerError::LeaseLost { .. }) => {
                tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                report.lease_lost = true;
                return Ok(report);
            }
            Err(err) => return Err(err.into()),
        };
        report.issue_state = Some(finished.issue);
        if let Some(kind) = notice
            && let Some(line) = &declared
            && let Err(err) = self
                .scheduler
                .notify_declared(&lease, kind, line.status.as_str(), &line.reason)
                .await
        {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo avisar el estado declarado");
        }
        if let Some(line) = &agent_blocked
            && finished.issue == IssueState::Verifying
        {
            // Sin verificadores: el veredicto lo da la propia declaración, con el motivo como
            // evidencia (dato, cercado en L2 del wake siguiente). Cuenta un intento y el breaker.
            let verdict = Verdict {
                passed: false,
                checks: vec![CheckResult {
                    name: "declared_status".to_owned(),
                    kind: "declared_status".to_owned(),
                    passed: false,
                    reason: Some(FailReason::AgentBlocked),
                    evidence: serde_json::json!({
                        "declared": line.status.as_str(),
                        "reason": line.reason,
                    }),
                }],
            };
            let state = match self
                .scheduler
                .record_verification_for_worker(
                    lease.run_id,
                    lease.issue_id,
                    &lease.worker_id,
                    false,
                    &verdict.to_json(),
                )
                .await
            {
                Ok(state) => state,
                Err(SchedulerError::VerificationLost { .. }) => {
                    report.lease_lost = true;
                    report.verdict = Some(verdict);
                    return Ok(report);
                }
                Err(err) => return Err(err.into()),
            };
            tracing::info!(run_id = %lease.run_id, issue_id = %lease.issue_id, issue_state = ?state, "la corrida se declaró blocked: sin verificar");
            report.issue_state = Some(state);
            report.verdict = Some(verdict);
            return Ok(report);
        }
        if finished.issue == IssueState::Verifying {
            // La verificación tiene su propio lease (E8-S7): el latido la sostiene; si el
            // worker muere, el reaper del scheduler la cierra y el issue vuelve a la cola.
            // Si el latido pierde el lease, los verificadores en curso se cortan (E8-S8): su
            // veredicto se descartaría igual y no tienen por qué seguir corriendo.
            // Si hay parada de emergencia (T-13b, ADR-0075 §5), `halt_cancel` (hijo de `lost`)
            // corta el verificador sin escribir veredicto ni contar intento.
            let lost = CancelFlag::new();
            let halt_cancel = lost.child();
            let verify_cancel = halt_cancel.child();
            let heartbeat = AbortOnDrop(tokio::spawn(verification_heartbeat_loop(
                self.scheduler.clone(),
                lease.clone(),
                self.scheduler.config().lease.heartbeat_interval(),
                lost.clone(),
            )));
            let halt_watch = AbortOnDrop(tokio::spawn(halt_watch_loop(
                self.pool.clone(),
                lease.tenant_id,
                self.config.halt_poll_interval,
                halt_cancel.clone(),
            )));
            let verify_deadline = self.spawn_deadline_cancel(verify_cancel.clone());
            let suite = self.build_suite(&lease, &issue, verify_command).await?;
            let suite = if let Some(repo_name) = workspace_repo.as_deref()
                && suite.has_root_diff()
            {
                let expected = self
                    .resolve_expected_worktree_tree(
                        &lease,
                        repo_name,
                        report.saved_commit.as_deref(),
                        &verify_cancel,
                    )
                    .await;
                suite.with_expected_worktree_tree(expected)
            } else {
                suite
            };
            let exec = self
                .verifier_exec(&lease, &paths, &redactor)
                .with_cancel(verify_cancel.clone());
            let head_ref = AgentPushRef {
                pool: self.pool.clone(),
                run_id: lease.run_id,
                workspace_repo: workspace_repo.clone(),
                grace: self.config.push_webhook_grace,
            };
            let ctx = VerifyContext {
                sandbox: &exec,
                head_ref: &head_ref,
                base_pins: &base_pins,
            };
            // Verificación en dos fases (T-18a, ADR-0074 §5.1):
            // 1. Fase local (incluye obligaciones y `check_risk` de todos los verificadores).
            let mut verdict = suite.run_local(&result.outcome, &ctx).await;
            // 2. Escaneo de secretos y publicación (`push` + PR), solo si la fase local quedó en
            //    verde y la corrida tiene `workspace_repo` con `publish_credential`.
            let mut secret_block: Option<secret_scan::ScanReport> = None;
            let mut push_block: Option<PushFailure> = None;
            let mut publish_lease_lost = false;
            let mut publish_halted = false;
            if verdict.passed
                && !lost.is_cancelled()
                && !halt_cancel.is_cancelled()
                && !verify_cancel.is_cancelled()
            {
                match self
                    .pre_publish_secret_scan(
                        &lease,
                        workspace_repo.as_deref(),
                        report.saved_commit.as_deref(),
                        &secret_values,
                        &verify_cancel,
                    )
                    .await
                {
                    PrePublishScan::Skipped => {}
                    PrePublishScan::BranchMovedSinceSave {
                        repo,
                        branch,
                        commit,
                    } => {
                        let failure = PushFailure {
                            repo,
                            branch,
                            commit,
                            code: "branch_moved_since_save".to_owned(),
                            attempts: 0,
                            pr_number: None,
                            commit_published: false,
                        };
                        verdict = verdict.with_check(publish_failed_check(&failure));
                        push_block = Some(failure);
                    }
                    PrePublishScan::Clean(clean) => {
                        report.secret_scan = Some(SecretScanSummary::Clean {
                            commit: clean.commit.clone(),
                            base_commit: clean.base_commit.clone(),
                        });
                        verdict = verdict.with_check(secret_scan_clean_check(&clean));
                        if !lost.is_cancelled()
                            && !halt_cancel.is_cancelled()
                            && !verify_cancel.is_cancelled()
                        {
                            // Segunda consulta de cierre de PR (T-18c-4, ADR-0077 §4.2.4): justo
                            // antes de publicar, para no empujar ni abrir un segundo PR si el PR
                            // ya se cerró durante la corrida o la verificación local.
                            if check_pr_closure {
                                match self
                                    .scheduler
                                    .settle_pr_closure_if_closed(lease.issue_id)
                                    .await?
                                {
                                    PrClosureSettlement::Open => {}
                                    PrClosureSettlement::Settled {
                                        watch_id,
                                        watch_state,
                                        issue_state,
                                    } => {
                                        drop(halt_watch);
                                        drop(heartbeat);
                                        tracing::info!(
                                            run_id = %lease.run_id,
                                            issue_id = %lease.issue_id,
                                            pr_watch = %watch_id,
                                            watch_state = ?watch_state,
                                            issue_state = ?issue_state,
                                            "PR cerrado antes de publicar: verificación cerrada sin empujar"
                                        );
                                        report.issue_state = Some(issue_state);
                                        return Ok(report);
                                    }
                                }
                            }
                            match self
                                .pre_publish_push(
                                    &lease,
                                    &issue.title,
                                    &redactor,
                                    &clean,
                                    report.saved_commit.as_deref(),
                                    &lost,
                                    &verify_cancel,
                                )
                                .await?
                            {
                                PrePublishPush::Published { push, pr } => {
                                    report.published_commit = Some(push.commit.clone());
                                    report.published_pr = Some(pr.clone());
                                    verdict = verdict.with_check(publish_passed_check(&push, &pr));
                                }
                                PrePublishPush::Halted { published_commit } => {
                                    if let Some(sha) = published_commit {
                                        report.published_commit = Some(sha);
                                    }
                                    // Solo es parada de emergencia si `halt_cancel` está activa o
                                    // si el corte no vino del plazo (p. ej. broker `platform_halted`
                                    // antes de que polleara `halt_watch`).
                                    if halt_cancel.is_cancelled() || !verify_cancel.is_cancelled() {
                                        publish_halted = true;
                                    }
                                }
                                PrePublishPush::LeaseLost { published_commit } => {
                                    if let Some(sha) = published_commit {
                                        report.published_commit = Some(sha);
                                    }
                                    publish_lease_lost = true;
                                }
                                PrePublishPush::Failed(failure) => {
                                    if failure.commit_published {
                                        report.published_commit = Some(failure.commit.clone());
                                    }
                                    verdict = verdict.with_check(publish_failed_check(&failure));
                                    push_block = Some(failure);
                                }
                            }
                        }
                    }
                    PrePublishScan::Found(scan_report) => {
                        let classes: Vec<String> = scan_report
                            .classes
                            .iter()
                            .map(|c| c.as_str().to_owned())
                            .collect();
                        report.secret_scan = Some(SecretScanSummary::Detected {
                            commit: scan_report.commit.clone(),
                            base_commit: scan_report.base_commit.clone(),
                            classes,
                            total_findings: scan_report.total_findings,
                        });
                        verdict = verdict.with_check(secret_scan_found_check(&scan_report));
                        secret_block = Some(scan_report);
                    }
                    PrePublishScan::Cancelled => {}
                    PrePublishScan::Failed { repo, branch, code } => {
                        report.secret_scan = Some(SecretScanSummary::Failed {
                            reason: code.to_owned(),
                        });
                        verdict =
                            verdict.with_check(secret_scan_failed_check(&repo, &branch, code));
                    }
                }
            }
            // 3. Fase remota (CI de la forja), solo si todo lo anterior quedó en verde (fase
            //    local, escaneo limpio o no aplicable, publicación exitosa o no aplicable) y sin
            //    parada de emergencia ni pérdida de lease.
            if verdict.passed
                && suite.has_remote()
                && !publish_lease_lost
                && !publish_halted
                && !lost.is_cancelled()
                && !halt_cancel.is_cancelled()
                && !verify_cancel.is_cancelled()
            {
                verdict = suite.run_remote(verdict, &ctx).await;
            }
            drop(verify_deadline);
            drop(halt_watch);
            drop(heartbeat);
            if publish_lease_lost || lost.is_cancelled() {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    "verificación interrumpida por pérdida de lease"
                );
                if verdict.passed {
                    verdict = verdict.with_check(ak_verifiers::CheckResult::fail(
                        "verification",
                        "verification",
                        ak_verifiers::FailReason::VerificationLost,
                        serde_json::json!({ "error": "cancelled" }),
                    ));
                }
                report.lease_lost = true;
                report.verdict = Some(verdict);
                return Ok(report);
            }
            if !lost.is_cancelled() && (halt_cancel.is_cancelled() || publish_halted) {
                return self.finish_verification_halted(&lease, report).await;
            }
            if verify_cancel.is_cancelled()
                && verdict.passed
                && (report.published_pr.is_none() || suite.has_remote())
            {
                verdict = verdict.with_check(ak_verifiers::CheckResult::fail(
                    "verification",
                    "verification",
                    ak_verifiers::FailReason::Timeout,
                    serde_json::json!({ "error": "deadline_exceeded" }),
                ));
            }
            if let Some(scan_report) = secret_block {
                let classes: Vec<String> = scan_report
                    .classes
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect();
                let state = match self
                    .scheduler
                    .block_verification_secret_detected_for_worker(
                        lease.run_id,
                        lease.issue_id,
                        &lease.worker_id,
                        &verdict.to_json(),
                        &scan_report.repo,
                        &classes,
                        scan_report.total_findings,
                    )
                    .await
                {
                    Ok(state) => state,
                    Err(SchedulerError::VerificationLost { .. }) => {
                        tracing::warn!(
                            run_id = %lease.run_id,
                            issue_id = %lease.issue_id,
                            "verificación cerrada por el reaper: el bloqueo por secreto tardío se descarta"
                        );
                        report.lease_lost = true;
                        report.verdict = Some(verdict);
                        return Ok(report);
                    }
                    Err(err) => return Err(err.into()),
                };
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %scan_report.repo,
                    branch = %scan_report.branch,
                    classes = ?classes,
                    total_findings = scan_report.total_findings,
                    issue_state = ?state,
                    "escaneo previo a publicar detectó secretos: issue bloqueado sin publicar"
                );
                if let Some(memory_run) = &memory_run
                    && let Some(draft) = memory::verdict(&verdict)
                {
                    self.store_memory(
                        &lease,
                        issue.correlation_id,
                        &memory_run.project,
                        vec![("verdict".to_owned(), draft)],
                        None,
                    )
                    .await;
                }
                report.issue_state = Some(state);
                report.verdict = Some(verdict);
                return Ok(report);
            }
            if let Some(failure) = push_block {
                let state = match self
                    .scheduler
                    .block_verification_push_failed_for_worker(
                        lease.run_id,
                        lease.issue_id,
                        &lease.worker_id,
                        &verdict.to_json(),
                        &failure.repo,
                        &failure.commit,
                        &failure.code,
                        failure.attempts,
                        failure.pr_number,
                    )
                    .await
                {
                    Ok(state) => state,
                    Err(SchedulerError::VerificationLost { .. }) => {
                        tracing::warn!(
                            run_id = %lease.run_id,
                            issue_id = %lease.issue_id,
                            "verificación cerrada por el reaper: el bloqueo por falla de publicación tardío se descarta"
                        );
                        report.lease_lost = true;
                        report.verdict = Some(verdict);
                        return Ok(report);
                    }
                    Err(err) => return Err(err.into()),
                };
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %failure.repo,
                    branch = %failure.branch,
                    commit = %failure.commit,
                    reason = %failure.code,
                    attempts = failure.attempts,
                    issue_state = ?state,
                    "publicación de la rama del issue falló: issue bloqueado (push_failed)"
                );
                if let Some(memory_run) = &memory_run
                    && let Some(draft) = memory::verdict(&verdict)
                {
                    self.store_memory(
                        &lease,
                        issue.correlation_id,
                        &memory_run.project,
                        vec![("verdict".to_owned(), draft)],
                        None,
                    )
                    .await;
                }
                report.issue_state = Some(state);
                report.verdict = Some(verdict);
                return Ok(report);
            }
            let recorded = if planning_issue {
                // Planner (E8-S4): la salida estructurada es un check más; los issues se crean
                // en la misma transacción que cierra la planificación.
                let mut plan = None;
                if verdict.passed {
                    let slots = {
                        let mut conn = self.pool.acquire().await?;
                        match ak_store::planning::plan_of_issue(&mut conn, lease.issue_id).await? {
                            Some(plan) => {
                                let active = ak_store::planning::active_linked_issues(
                                    &mut conn,
                                    plan.objective_id,
                                )
                                .await?;
                                let max = self
                                    .config
                                    .planning
                                    .as_ref()
                                    .map_or(0, |p| i64::from(p.limits.max_issues));
                                usize::try_from((max - active).max(0)).unwrap_or(0)
                            }
                            None => 0,
                        }
                    };
                    let (check, valid) = self.plan_check(&result, slots);
                    verdict = verdict.with_check(check);
                    plan = valid;
                }
                let max_issues = self
                    .config
                    .planning
                    .as_ref()
                    .map_or(0, |p| p.limits.max_issues);
                let allowed_roles = self.plannable_roles();
                self.scheduler
                    .record_planning(
                        lease.run_id,
                        lease.issue_id,
                        PlanVerdict {
                            passed: verdict.passed,
                            verdict: verdict.to_json(),
                            plan: plan.as_ref(),
                            allowed_roles: &allowed_roles,
                            max_issues,
                        },
                    )
                    .await
                    .map(|recorded| recorded.state)
            } else {
                let merge_spec = self.merger.as_ref().and_then(|m| m.specs.get(&lease.role));
                match merge_spec {
                    // E8-S5: un rol con `[merge]` no cierra con el veredicto; espera el merge.
                    // En repos gestionados donde la plataforma abrió o reutilizó un PR (T-18b H3),
                    // el pedido nace atado a ese número de PR en la misma transacción.
                    Some(spec) if verdict.passed => {
                        let target = ak_verifiers::merge::merge_target(spec, &verdict);
                        let pr_number = target.as_ref().and_then(|(repo, _)| {
                            let same_repo = workspace_repo
                                .as_deref()
                                .is_some_and(|w| w.eq_ignore_ascii_case(repo));
                            if !same_repo {
                                return None;
                            }
                            match &report.published_pr {
                                Some(
                                    PublishedPr::Created { number, .. }
                                    | PublishedPr::Reused { number, .. },
                                ) => i64::try_from(*number).ok(),
                                Some(PublishedPr::SkippedLocalOrigin) | None => None,
                            }
                        });
                        self.scheduler
                            .record_verification_then_merge(
                                lease.run_id,
                                lease.issue_id,
                                &verdict.to_json(),
                                target.as_ref().map(|(r, s)| (r.as_str(), s.as_str())),
                                pr_number,
                            )
                            .await
                    }
                    // T-18c-4 (ADR-0077 §4.1): rol sin `[merge]` con PR abierto o reutilizado en
                    // verde → `awaiting_pr` (o `queued` si llegó trabajo pendiente).
                    None if verdict.passed => {
                        let published_pr = match (
                            workspace_repo.as_deref(),
                            report.published_commit.as_deref(),
                            &report.published_pr,
                        ) {
                            (
                                Some(repo),
                                Some(head_sha),
                                Some(
                                    PublishedPr::Created { number, .. }
                                    | PublishedPr::Reused { number, .. },
                                ),
                            ) => i64::try_from(*number)
                                .ok()
                                .map(|pr_number| (repo, pr_number, head_sha)),
                            _ => None,
                        };
                        if let Some((repo, pr_number, head_sha)) = published_pr {
                            self.scheduler
                                .record_verification_awaiting_pr(
                                    lease.run_id,
                                    lease.issue_id,
                                    &verdict.to_json(),
                                    repo,
                                    pr_number,
                                    head_sha,
                                )
                                .await
                        } else {
                            self.scheduler
                                .record_verification_for_worker(
                                    lease.run_id,
                                    lease.issue_id,
                                    &lease.worker_id,
                                    verdict.passed,
                                    &verdict.to_json(),
                                )
                                .await
                        }
                    }
                    Some(_) | None => {
                        self.scheduler
                            .record_verification_for_worker(
                                lease.run_id,
                                lease.issue_id,
                                &lease.worker_id,
                                verdict.passed,
                                &verdict.to_json(),
                            )
                            .await
                    }
                }
            };
            let state = match recorded {
                Ok(state) => state,
                Err(SchedulerError::VerificationLost { .. }) => {
                    tracing::warn!(
                        run_id = %lease.run_id,
                        issue_id = %lease.issue_id,
                        "verificación cerrada por el reaper: el veredicto tardío se descarta"
                    );
                    report.lease_lost = true;
                    report.verdict = Some(verdict);
                    return Ok(report);
                }
                Err(err) => {
                    tracing::error!(
                        run_id = %lease.run_id,
                        issue_id = %lease.issue_id,
                        error = %err,
                        "no se pudo cerrar la verificación"
                    );
                    return Err(err.into());
                }
            };
            tracing::info!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                verdict = ?verdict,
                issue_state = ?state,
                "verificación"
            );
            if !verdict.passed && declared.as_ref().map(|l| l.status) == Some(DeclaredStatus::Done)
            {
                // Sobreconfianza del rol: dijo `done` y el verificador lo rechazó (ADR-0036 §1).
                self.scheduler
                    .metrics()
                    .status_mismatch_total
                    .with_label_values(&[lease.role.as_str()])
                    .inc();
                tracing::warn!(run_id = %lease.run_id, role = %lease.role, "status_mismatch: AK-STATUS done rechazado por el verificador");
            }
            // Veredicto en rojo (E10-S5): checks y motivo, nunca la evidencia.
            if let Some(memory_run) = &memory_run
                && let Some(draft) = memory::verdict(&verdict)
            {
                self.store_memory(
                    &lease,
                    issue.correlation_id,
                    &memory_run.project,
                    vec![("verdict".to_owned(), draft)],
                    None,
                )
                .await;
            }
            report.issue_state = Some(state);
            report.verdict = Some(verdict);
        }
        Ok(report)
    }

    async fn finish_verification_halted(
        &self,
        lease: &Lease,
        mut report: RunReport,
    ) -> Result<RunReport, WorkerError> {
        let state = match self
            .scheduler
            .abort_verification_for_halt_for_worker(lease.run_id, lease.issue_id, &lease.worker_id)
            .await
        {
            Ok(state) => state,
            Err(SchedulerError::VerificationLost { .. }) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    "verificación cortada por parada pero el lease ya se había perdido"
                );
                report.lease_lost = true;
                return Ok(report);
            }
            Err(err) => return Err(err.into()),
        };
        tracing::warn!(
            run_id = %lease.run_id,
            issue_id = %lease.issue_id,
            issue_state = ?state,
            "verificación interrumpida por parada de emergencia: issue devuelto a queued"
        );
        report.issue_state = Some(state);
        Ok(report)
    }

    /// Resuelve en el host el identificador del árbol de `runs.saved_commit` para los
    /// verificadores `diff` de raíz (T-18e, ADR-0042). Vale siempre que la corrida tenga
    /// `workspace_repo` (también sin `publish_credential`).
    ///
    /// Comprueba en el espejo bare (bajo candado de repo y con git endurecido sin protocolos) que
    /// `refs/heads/ak/issue-<id>` sigue apuntando a `saved_commit` y resuelve
    /// `<saved_commit>^{tree}`. Si falta `saved_commit`, la rama se movió o hay error, devuelve
    /// [`ExpectedWorktreeTree::Missing`] para que el `diff` falle cerrado con `snapshot_mismatch`.
    async fn resolve_expected_worktree_tree(
        &self,
        lease: &Lease,
        repo_name: &str,
        saved_commit: Option<&str>,
        cancel: &CancelFlag,
    ) -> ExpectedWorktreeTree {
        if cancel.is_cancelled() {
            return ExpectedWorktreeTree::Missing;
        }
        let Some(saved_commit) = saved_commit.map(str::to_owned) else {
            tracing::warn!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                repo = %repo_name,
                "la corrida no tiene saved_commit al resolver el árbol esperado para diff (falla cerrado)"
            );
            return ExpectedWorktreeTree::Missing;
        };
        let (Some(entry), Some(repos_dir)) = (
            self.config.repos.get(repo_name).cloned(),
            self.config.repos_dir.clone(),
        ) else {
            tracing::warn!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                repo = %repo_name,
                "repositorio no registrado o AK_REPOS_DIR ausente al resolver el árbol esperado para diff"
            );
            return ExpectedWorktreeTree::Missing;
        };
        let issue_id = lease.issue_id;
        let timeout = self.config.repo_git_timeout;
        let git_bin = self.repo_git_bin.clone();
        let cancel_flag = cancel.clone();
        let commit_for_task = saved_commit.clone();
        match tokio::task::spawn_blocking(move || {
            repo::resolve_saved_commit_tree_with_git(
                &repos_dir,
                &entry,
                issue_id,
                &commit_for_task,
                timeout,
                Some(&cancel_flag),
                &git_bin,
            )
        })
        .await
        {
            Ok(Ok(Some(tree))) => ExpectedWorktreeTree::Tree(tree),
            Ok(Ok(None)) if cancel.is_cancelled() => ExpectedWorktreeTree::Missing,
            Ok(Ok(None)) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    saved_commit = %saved_commit,
                    "no se pudo confirmar refs/heads/ak/issue-<id> == saved_commit o resolver su árbol (falla cerrado)"
                );
                ExpectedWorktreeTree::Missing
            }
            Ok(Err(err)) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    saved_commit = %saved_commit,
                    error = %err,
                    "error al resolver el árbol de saved_commit en el espejo (falla cerrado)"
                );
                ExpectedWorktreeTree::Missing
            }
            Err(err) => {
                tracing::error!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    error = %err,
                    "la tarea de resolución del árbol esperado terminó mal (falla cerrado)"
                );
                ExpectedWorktreeTree::Missing
            }
        }
    }

    /// Paso previo a publicar (T-14, ADR-0074 §5.2): escanea la rama `ak/issue-<id>` en el espejo
    /// bare del host únicamente si la corrida tiene `workspace_repo` y ese repo declara
    /// `publish_credential` en el registro. Exige además que la punta del espejo coincida con
    /// `saved_commit` (H6).
    async fn pre_publish_secret_scan(
        &self,
        lease: &Lease,
        workspace_repo: Option<&str>,
        saved_commit: Option<&str>,
        secret_values: &SandboxEnv,
        cancel: &CancelFlag,
    ) -> PrePublishScan {
        let Some(repo_name) = workspace_repo else {
            return PrePublishScan::Skipped;
        };
        let Some(entry) = self.config.repos.get(repo_name).cloned() else {
            return PrePublishScan::Skipped;
        };
        if entry.publish_credential.is_none() {
            return PrePublishScan::Skipped;
        }
        let branch = repo::issue_branch_name(lease.issue_id);
        let Some(expected_commit) = saved_commit.map(str::to_owned) else {
            tracing::warn!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                repo = %repo_name,
                branch = %branch,
                "la corrida no tiene saved_commit al entrar a la publicación (falla cerrado)"
            );
            return PrePublishScan::BranchMovedSinceSave {
                repo: repo_name.to_owned(),
                branch,
                commit: "0".repeat(40),
            };
        };
        let Some(repos_dir) = self.config.repos_dir.clone() else {
            tracing::error!(
                run_id = %lease.run_id,
                repo = %repo_name,
                "AK_REPOS_DIR ausente al ejecutar el escaneo previo a publicar"
            );
            return PrePublishScan::Failed {
                repo: repo_name.to_owned(),
                branch,
                code: "repos_dir_missing",
            };
        };
        let issue_id = lease.issue_id;
        let expected_for_scan = expected_commit.clone();
        let secrets = secret_values.clone();
        let timeout = self.config.repo_git_timeout;
        let cancel_flag = cancel.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let req = secret_scan::ScanRequest {
                repos_dir: &repos_dir,
                entry: &entry,
                issue_id,
                expected_commit: Some(&expected_for_scan),
                secrets: &secrets,
                timeout,
                limits: secret_scan::ScanLimits::default(),
                cancel: Some(&cancel_flag),
            };
            secret_scan::scan_branch(&req)
        })
        .await;
        match outcome {
            Ok(Ok(secret_scan::ScanOutcome::Clean(clean))) => PrePublishScan::Clean(clean),
            Ok(Ok(secret_scan::ScanOutcome::Found(scan_report))) => {
                PrePublishScan::Found(scan_report)
            }
            Ok(Err(secret_scan::ScanError::BranchMovedSinceSave)) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    branch = %branch,
                    saved_commit = %expected_commit,
                    "la rama del espejo avanzó desde saved_commit durante la verificación"
                );
                PrePublishScan::BranchMovedSinceSave {
                    repo: repo_name.to_owned(),
                    branch,
                    commit: expected_commit,
                }
            }
            Ok(Err(secret_scan::ScanError::Cancelled)) => PrePublishScan::Cancelled,
            Ok(Err(err)) => {
                let code = err.code();
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    branch = %branch,
                    reason = code,
                    "escaneo previo a publicar no pudo completarse (falla cerrado)"
                );
                PrePublishScan::Failed {
                    repo: repo_name.to_owned(),
                    branch,
                    code,
                }
            }
            Err(_) => {
                tracing::error!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %repo_name,
                    "pánico en spawn_blocking del escaneo previo a publicar (falla cerrado)"
                );
                PrePublishScan::Failed {
                    repo: repo_name.to_owned(),
                    branch,
                    code: "scan_panicked",
                }
            }
        }
    }

    /// Publicación de la rama del issue y apertura/vinculación del PR tras verificadores en
    /// verde y escaneo limpio (T-16b/T-17b, ADR-0074 §5.3 y §5.4).
    ///
    /// Orden de pasos con la **misma** credencial de publicación (revocada siempre al salir):
    /// 1. Emite credencial (`Broker::issue_for_publish`).
    /// 2. `git push` del SHA exacto desde el espejo.
    /// 3. Registra `runs.published_commit` (`record_published_commit`, exigiendo lease vivo).
    /// 4. Solo si `origin` es `https://`: busca el PR abierto de `ak/issue-<id>` contra
    ///    `default_branch`, lo crea si no existe y vincula `github:pr:<repo>#<n>` con
    ///    `issues::link_fingerprint(..., "publish_pr")`.
    /// 5. Revoca siempre la credencial (`Broker::revoke_publish`), en éxito, error o salida temprana.
    #[allow(clippy::too_many_arguments)]
    async fn pre_publish_push(
        &self,
        lease: &Lease,
        issue_title: &str,
        redactor: &SandboxEnv,
        clean: &secret_scan::CleanScan,
        saved_commit: Option<&str>,
        lost: &CancelFlag,
        halt_cancel: &CancelFlag,
    ) -> Result<PrePublishPush, WorkerError> {
        let make_fail = |code: String, attempts: u32| {
            PrePublishPush::Failed(PushFailure {
                repo: clean.repo.clone(),
                branch: clean.branch.clone(),
                commit: clean.commit.clone(),
                code: sanitize_push_code(&code),
                attempts,
                pr_number: None,
                commit_published: false,
            })
        };

        // Defensa en profundidad (H6): el commit a publicar debe ser exactamente el `saved_commit`
        // de esta corrida, nunca otro commit que haya aparecido en el espejo.
        if saved_commit != Some(clean.commit.as_str()) {
            return Ok(make_fail("branch_moved_since_save".to_owned(), 0));
        }

        let Some(entry) = self.config.repos.get(&clean.repo).cloned() else {
            return Ok(make_fail("repo_not_registered".to_owned(), 0));
        };
        let Some(cred_name) = entry.publish_credential.clone() else {
            return Ok(make_fail("repo_without_publish_credential".to_owned(), 0));
        };
        let Some(repos_dir) = self.config.repos_dir.clone() else {
            tracing::error!(
                run_id = %lease.run_id,
                repo = %clean.repo,
                "AK_REPOS_DIR ausente al publicar la rama del issue"
            );
            return Ok(make_fail("repos_dir_missing".to_owned(), 0));
        };
        let Some(broker) = self.broker.as_ref() else {
            tracing::error!(
                run_id = %lease.run_id,
                repo = %clean.repo,
                "broker ausente al publicar la rama del issue"
            );
            return Ok(make_fail("broker_unavailable".to_owned(), 0));
        };

        if lost.is_cancelled() {
            return Ok(PrePublishPush::LeaseLost {
                published_commit: None,
            });
        }
        if halt_cancel.is_cancelled() {
            return Ok(PrePublishPush::Halted {
                published_commit: None,
            });
        }

        let cred = match broker.issue_for_publish(lease.run_id, &cred_name).await {
            Ok(cred) => cred,
            Err(ak_broker::BrokerError::Denied { reason }) if reason == "platform_halted" => {
                return Ok(PrePublishPush::Halted {
                    published_commit: None,
                });
            }
            Err(ak_broker::BrokerError::Denied { reason }) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %clean.repo,
                    branch = %clean.branch,
                    reason = %reason,
                    "credencial de publicación denegada por el broker"
                );
                return Ok(make_fail(reason, 0));
            }
            Err(ak_broker::BrokerError::Provider(_)) => {
                return Ok(make_fail("provider_error".to_owned(), 0));
            }
            Err(ak_broker::BrokerError::Catalog(_)) => {
                return Ok(make_fail("catalog_invalid".to_owned(), 0));
            }
            // H8: una falla de infraestructura de la base al pedir la credencial se propaga como
            // error del worker (la verificación la recupera el reaper), nunca `push_failed`.
            Err(ak_broker::BrokerError::Store(err)) => {
                return Err(WorkerError::Store(err));
            }
        };

        let result = self
            .pre_publish_with_credential(
                lease,
                issue_title,
                redactor,
                clean,
                repos_dir,
                entry,
                &cred,
                lost,
                halt_cancel,
            )
            .await;

        // Revocación explícita siempre al terminar `push` + PR + vinculación (éxito, error,
        // falla transitoria de base, cancelación o pánico en spawn_blocking).
        if let Err(err) = broker.revoke_publish(&cred).await {
            tracing::warn!(
                run_id = %lease.run_id,
                credential_id = %cred.id(),
                error = %err,
                "no se pudo revocar explícitamente la credencial de publicación"
            );
        }

        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn pre_publish_with_credential(
        &self,
        lease: &Lease,
        issue_title: &str,
        redactor: &SandboxEnv,
        clean: &secret_scan::CleanScan,
        repos_dir: std::path::PathBuf,
        entry: ak_policy::repos::RepoEntry,
        cred: &ak_broker::IssuedCredential,
        lost: &CancelFlag,
        halt_cancel: &CancelFlag,
    ) -> Result<PrePublishPush, WorkerError> {
        let make_push_fail = |code: String, attempts: u32| {
            PrePublishPush::Failed(PushFailure {
                repo: clean.repo.clone(),
                branch: clean.branch.clone(),
                commit: clean.commit.clone(),
                code: sanitize_push_code(&code),
                attempts,
                pr_number: None,
                commit_published: false,
            })
        };

        let issue_id = lease.issue_id;
        let commit = clean.commit.clone();
        let token = cred.secret().clone();
        let token_expires_at = cred.expires_at();
        let timeout = self.config.repo_git_timeout;
        let initial_backoff = self.publish_retry_backoff;
        let cancel_flag = halt_cancel.clone();
        let git_bin = self.publish_git_bin.clone();
        let push_entry = entry.clone();

        let outcome = tokio::task::spawn_blocking(move || {
            let req = repo_publish::PublishRequest {
                repos_dir: &repos_dir,
                entry: &push_entry,
                issue_id,
                commit: &commit,
                token: &token,
                token_expires_at,
                timeout,
                max_attempts: repo_publish::MAX_PUSH_ATTEMPTS,
                initial_backoff,
                cancel: Some(&cancel_flag),
            };
            repo_publish::publish_commit_with_git(&req, &git_bin)
        })
        .await;

        let published = match outcome {
            Ok(Ok(published)) => published,
            Ok(Err(err)) if err.is_cancelled() => {
                return if !lost.is_cancelled() && halt_cancel.is_cancelled() {
                    Ok(PrePublishPush::Halted {
                        published_commit: None,
                    })
                } else {
                    Ok(PrePublishPush::LeaseLost {
                        published_commit: None,
                    })
                };
            }
            Ok(Err(err)) => {
                let code = err.code().to_owned();
                let attempts = err.attempts();
                return Ok(make_push_fail(code, attempts));
            }
            Err(_) => {
                tracing::error!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %clean.repo,
                    "pánico en spawn_blocking durante la publicación (falla cerrado)"
                );
                return Ok(make_push_fail("publish_panicked".to_owned(), 0));
            }
        };

        if lost.is_cancelled() {
            return Ok(PrePublishPush::LeaseLost {
                published_commit: None,
            });
        }
        // H8 y H9: registrar `published_commit` apenas termina el `push`, exigiendo el lease
        // vivo de este worker, con reintentos cortos ante fallas pasajeras de Postgres y ANTES
        // de devolver un corte por parada o abrir el PR.
        let recorded = record_published_commit_with_retry(
            &self.pool,
            lease.run_id,
            self.worker_id.as_str(),
            &published.commit,
        )
        .await?;
        if !recorded {
            tracing::warn!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                repo = %published.repo,
                commit = %published.commit,
                "lease de verificación perdido antes de registrar runs.published_commit"
            );
            return Ok(PrePublishPush::LeaseLost {
                published_commit: None,
            });
        }
        if halt_cancel.is_cancelled() {
            return Ok(PrePublishPush::Halted {
                published_commit: Some(published.commit),
            });
        }

        // Con origen local no hay forja: la rama queda publicada sin abrir PR.
        let origin_url = match &entry.origin {
            ak_policy::repos::RepoOrigin::Local(_) => {
                return Ok(PrePublishPush::Published {
                    push: published,
                    pr: PublishedPr::SkippedLocalOrigin,
                });
            }
            ak_policy::repos::RepoOrigin::Https(url) => url.as_str(),
        };

        let make_pr_fail = |code: &str, attempts: u32, pr_number: Option<u64>| {
            PrePublishPush::Failed(PushFailure {
                repo: published.repo.clone(),
                branch: published.branch.clone(),
                commit: published.commit.clone(),
                code: sanitize_pr_code(code),
                attempts,
                pr_number,
                commit_published: true,
            })
        };

        // H2: antes de enviar el token a la forja, verificar que el host de la API corresponde al
        // host del origen del repo (loopback, mismo host, o `api.` + host).
        if !self.publish_forge.host_matches_origin(origin_url) {
            tracing::warn!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                repo = %published.repo,
                "el host de la API de la forja no corresponde al origen del repositorio; no se envía el token"
            );
            return Ok(make_pr_fail("pr_forge_host_mismatch", 0, None));
        }

        // T-18c-4 (ADR-0077 §4.4): evaluar el tope de huellas adicionales antes de llamar a
        // `POST /pulls` cuando no hay PR abierto que reutilizar, para no dejar un PR huérfano.
        let allow_create = {
            let mut conn = self.pool.acquire().await?;
            issues::list_fingerprints(&mut conn, lease.issue_id)
                .await?
                .len()
                < issues::MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE
        };

        let pr_title = repo_pr::build_pr_title(lease.issue_id, issue_title, redactor);
        let pr_body = repo_pr::build_pr_body(lease.issue_id, lease.run_id, &published.commit);
        let pr_req = repo_pr::EnsurePrRequest {
            forge: &self.publish_forge,
            repo: &published.repo,
            head_branch: &published.branch,
            base_branch: &entry.default_branch,
            title: &pr_title,
            body: &pr_body,
            token: cred.secret(),
            token_expires_at: cred.expires_at(),
            timeout: self.config.repo_git_timeout,
            max_attempts: repo_pr::MAX_PR_ATTEMPTS,
            initial_backoff: self.publish_retry_backoff,
            cancel: Some(halt_cancel),
            allow_create,
        };
        let pr_outcome = match repo_pr::ensure_open_pr(&pr_req).await {
            Ok(outcome) => outcome,
            Err(err) if err.is_cancelled() => {
                return if !lost.is_cancelled() && halt_cancel.is_cancelled() {
                    Ok(PrePublishPush::Halted {
                        published_commit: Some(published.commit),
                    })
                } else {
                    Ok(PrePublishPush::LeaseLost {
                        published_commit: Some(published.commit),
                    })
                };
            }
            Err(err) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %published.repo,
                    branch = %published.branch,
                    reason = err.code(),
                    attempts = err.attempts(),
                    "falló la apertura o búsqueda del PR tras el push"
                );
                return Ok(make_pr_fail(err.code(), err.attempts(), None));
            }
        };

        if lost.is_cancelled() {
            return Ok(PrePublishPush::LeaseLost {
                published_commit: Some(published.commit),
            });
        }
        if halt_cancel.is_cancelled() {
            return Ok(PrePublishPush::Halted {
                published_commit: Some(published.commit),
            });
        }

        // Vinculación de la huella del PR en transacción propia (contrato de `link_fingerprint`:
        // `event_seq` siempre último).
        let fingerprint = format!("github:pr:{}#{}", published.repo, pr_outcome.number);
        let link_res = {
            let mut conn = self.pool.acquire().await?;
            issues::link_fingerprint(
                &mut conn,
                lease.run_id,
                self.worker_id.as_str(),
                &fingerprint,
                "publish_pr",
            )
            .await
        };
        match link_res {
            Ok(_) => {}
            Err(issues::LinkFingerprintError::LeaseLost) => {
                tracing::warn!(
                    run_id = %lease.run_id,
                    issue_id = %lease.issue_id,
                    repo = %published.repo,
                    pr = pr_outcome.number,
                    "lease de verificación perdido al vincular la huella del PR"
                );
                return Ok(PrePublishPush::LeaseLost {
                    published_commit: Some(published.commit),
                });
            }
            Err(issues::LinkFingerprintError::AlreadyActive) => {
                return Ok(make_pr_fail(
                    "pr_fingerprint_in_use",
                    pr_outcome.attempts,
                    Some(pr_outcome.number),
                ));
            }
            Err(issues::LinkFingerprintError::LimitExceeded) => {
                return Ok(make_pr_fail(
                    "pr_fingerprint_limit",
                    pr_outcome.attempts,
                    Some(pr_outcome.number),
                ));
            }
            Err(issues::LinkFingerprintError::InvalidInput(_)) => {
                return Ok(make_pr_fail(
                    "pr_fingerprint_invalid",
                    pr_outcome.attempts,
                    Some(pr_outcome.number),
                ));
            }
            Err(issues::LinkFingerprintError::IssueNotVerifying) => {
                return Ok(make_pr_fail(
                    "pr_issue_not_verifying",
                    pr_outcome.attempts,
                    Some(pr_outcome.number),
                ));
            }
            // Falla pasajera de Postgres: se propaga como error del worker, sin bloquear el issue.
            Err(issues::LinkFingerprintError::Store(err)) => {
                return Err(WorkerError::Store(err));
            }
        }

        if lost.is_cancelled() {
            return Ok(PrePublishPush::LeaseLost {
                published_commit: Some(published.commit),
            });
        }
        if halt_cancel.is_cancelled() {
            return Ok(PrePublishPush::Halted {
                published_commit: Some(published.commit),
            });
        }

        let pr_summary = match pr_outcome.action {
            repo_pr::PrAction::Created => PublishedPr::Created {
                number: pr_outcome.number,
                fingerprint,
            },
            repo_pr::PrAction::Reused => PublishedPr::Reused {
                number: pr_outcome.number,
                fingerprint,
            },
        };
        Ok(PrePublishPush::Published {
            push: published,
            pr: pr_summary,
        })
    }

    /// Arma la [`Suite`] de verificadores del rol (y el `verify_cmd` del issue o `verify_command`
    /// del rol) con las obligaciones de la política y la clase de riesgo efectiva de la corrida.
    async fn build_suite(
        &self,
        lease: &Lease,
        issue: &issues::IssueRecord,
        verify_command: Option<String>,
    ) -> Result<Suite, WorkerError> {
        let mut specs = self
            .verifier_specs
            .get(&lease.role)
            .cloned()
            .unwrap_or_default();
        if let Some(cmd) = &verify_command {
            specs.push(VerifierSpec::command("verify_cmd", cmd));
        }
        let (obligations, decided_risk) = {
            let mut conn = self.pool.acquire().await?;
            (
                verifications::obligations(&mut conn, issue.correlation_id).await?,
                verifications::max_allowed_risk(&mut conn, issue.correlation_id).await?,
            )
        };
        // La clase del cambio es la del issue o la mayor que la política permitió en la
        // correlación (un issue R1 cuyo agente ejecutó algo R2 es R2, E8-S8).
        let risk = decided_risk
            .as_deref()
            .and_then(parse_risk)
            .map_or(issue.risk_class, |decided| decided.max(issue.risk_class));
        Ok(Suite::from_specs(&specs, &self.suite_deps)
            .with_obligations(obligations)
            .with_risk(risk))
    }

    /// Sandbox de los verificadores: el mismo `Launcher` que el agente con `verifier = true`,
    /// sin sus credenciales.
    /// `redactor` es el de la corrida (entorno del agente + credenciales): el agente pudo dejar
    /// una credencial en el workspace y la evidencia va a `verifications` y a L2 (QA de E3-S2).
    fn verifier_exec(&self, lease: &Lease, paths: &RunPaths, redactor: &SandboxEnv) -> SandboxExec {
        let (cwd, mounts, env) = match &self.config.sandbox {
            SandboxMode::Host => {
                let full = self.host_env(paths);
                let mut env = SandboxEnv::new();
                for key in ["PATH", "HOME"] {
                    if let Some(value) = full.get(key) {
                        env.set(key, value);
                    }
                }
                (paths.workdir.clone(), Vec::new(), env)
            }
            // `HOME` y `PATH` son los de la imagen; ninguna variable del agente.
            SandboxMode::Docker(_) => (
                std::path::PathBuf::from(CONTAINER_WORKDIR),
                vec![Mount {
                    host: paths.workdir.clone(),
                    target: CONTAINER_WORKDIR.into(),
                    read_only: false,
                }],
                SandboxEnv::new(),
            ),
        };
        SandboxExec::new(
            Arc::clone(&self.launcher),
            lease.run_id,
            cwd,
            mounts,
            env,
            redactor.clone(),
        )
    }

    /// Bases de los `diff` del rol, fijadas antes de lanzar al agente. Un rol sin `diff` no
    /// lanza nada.
    ///
    /// Una corrida que reanuda (E4-S4) usa las bases que fijó la dueña del directorio: el repo ya
    /// lo tocó el agente y resolverlas de nuevo escondería esos cambios. Sin ellas, el `diff`
    /// falla cerrado (`base_unpinned`).
    ///
    /// El canary, en cambio, se fija en cada corrida (QA de E8-S2): la revisión de la dueña ya
    /// no es la de antes de esta corrida, y tras un `rollout undo` Kubernetes la renumera, así
    /// que revertir a ella fallaría.
    async fn pin_bases(
        &self,
        lease: &Lease,
        paths: &RunPaths,
        redactor: &SandboxEnv,
        workspace_run: Option<RunId>,
    ) -> BasePins {
        let specs = self
            .verifier_specs
            .get(&lease.role)
            .map(Vec::as_slice)
            .unwrap_or_default();
        if !specs
            .iter()
            .any(|s| matches!(s, VerifierSpec::Diff { .. } | VerifierSpec::Canary { .. }))
        {
            return BasePins::new();
        }
        if let Some(owner) = workspace_run {
            let stored = match self.pool.acquire().await {
                Ok(mut conn) => runs::base_pins(&mut conn, owner).await.ok().flatten(),
                Err(_) => None,
            };
            let mut pins: BasePins = stored.as_ref().map(pins_from_json).unwrap_or_default();
            let canaries: Vec<VerifierSpec> = specs
                .iter()
                .filter(|s| matches!(s, VerifierSpec::Canary { .. }))
                .cloned()
                .collect();
            if canaries.is_empty() {
                return pins;
            }
            let exec = self.verifier_exec(lease, paths, redactor);
            let fresh = Suite::from_specs(&canaries, &self.suite_deps)
                .pin_bases(&exec, &paths.workdir)
                .await;
            pins.extend(fresh);
            return pins;
        }
        let exec = self.verifier_exec(lease, paths, redactor);
        let pins = Suite::from_specs(specs, &self.suite_deps)
            .pin_bases(&exec, &paths.workdir)
            .await;
        let stored = match self.pool.acquire().await {
            Ok(mut conn) => runs::set_base_pins(&mut conn, lease.run_id, &pins_to_json(&pins))
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(err) = stored {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudieron guardar las bases fijadas");
        }
        pins
    }

    /// Plan de herramientas del perfil que corre (E10-S3, ADR-0066): depende solo del rol y de la
    /// capacidad `tool_search` del perfil, así la lista visible es la misma en cada corrida.
    fn tool_plan(&self, lease: &Lease, role: &Role, profile: &str) -> ToolPlan {
        let (context, _) = self
            .context_of(lease)
            .expect("cada rol cargado tiene su contexto");
        let profile = role.profile(profile).unwrap_or_else(|| first_profile(role));
        context.tool_plan(ToolSearch::from_capability(
            profile.capabilities().tool_search,
        ))
    }

    /// Resume vs handoff (E4-S4, ADR-0051): la decide `ak_domain::decide_session` (código puro,
    /// invariante 1) con la corrida anterior del issue, el TTL del rol y el motivo del wake, y
    /// queda en la corrida con su motivo.
    async fn plan_session(
        &self,
        lease: &Lease,
        profile: &str,
    ) -> Result<SessionSetup, WorkerError> {
        let (_, pinned) = self
            .context_of(lease)
            .expect("cada rol cargado tiene su contexto");
        let (job, previous) = {
            let mut conn = self.pool.acquire().await?;
            let job = jobs::get(&mut conn, lease.job_id)
                .await?
                .ok_or(StoreError::NotFound {
                    entity: "job",
                    id: lease.job_id.as_uuid(),
                })?;
            let previous =
                runs::previous_for_issue(&mut conn, lease.issue_id, lease.run_id).await?;
            (job, previous)
        };
        let cause = match job.requeue_reason {
            None => WakeCause::Event,
            Some(issues::RequeueReason::ApprovalGranted) => WakeCause::ApprovalGranted,
            Some(issues::RequeueReason::RecoverableFailure) => WakeCause::RecoverableFailure,
            Some(issues::RequeueReason::Reset) => WakeCause::Reset,
            Some(issues::RequeueReason::Reopen) => WakeCause::Reopen,
            // El resultado de la herramienta larga es trabajo nuevo de la misma tarea, como un
            // evento (E3-S4).
            Some(issues::RequeueReason::ToolCompleted) => WakeCause::Event,
            Some(issues::RequeueReason::PlatformHalted) => WakeCause::PlatformHalted,
        };
        let inputs = SessionInputs {
            now: self.scheduler.current_time().await?,
            cause,
            profile,
            l0_hash: pinned.hash.as_str(),
            role_ttl: match self.scheduler.cache_ttl(&lease.role).await? {
                ak_scheduler::CacheTtl::FiveMinutes => CacheTtl::FiveMinutes,
                ak_scheduler::CacheTtl::OneHour => CacheTtl::OneHour,
            },
            max_context_tokens: self.config.resume_max_context_tokens,
            // La sesión de la CLI vive en el `.home` del directorio de trabajo: en docker el
            // `HOME` es el de la imagen y muere con el contenedor.
            session_store: matches!(self.config.sandbox, SandboxMode::Host),
            workspace_available: previous.as_ref().is_some_and(|p| {
                RunPaths::workdir_available(&self.config.workspaces_dir, p.workspace_run_id)
            }),
            previous: previous.as_ref().map(|p| PreviousRun {
                session: p.session_ref.clone(),
                outcome: PreviousOutcome::parse(p.driver_outcome.as_deref()),
                profile: p.profile.clone(),
                l0_hash: p.l0_hash.clone(),
                ended_at: p.ended_at,
                context_tokens: p.context_tokens.and_then(|t| u64::try_from(t).ok()),
                wrote_1h_cache: p.wrote_1h_cache,
            }),
        };
        let plan = decide_session(&inputs);
        let workspace_run = match &plan.decision {
            SessionDecision::Resume { .. } => previous.as_ref().map(|p| p.workspace_run_id),
            SessionDecision::Fresh => None,
        };
        {
            let mut conn = self.pool.acquire().await?;
            runs::set_session_decision(
                &mut conn,
                lease.run_id,
                plan.decision.mode(),
                plan.reason.as_str(),
                workspace_run,
            )
            .await?;
        }
        self.scheduler
            .metrics()
            .session_decisions_total
            .with_label_values(&[
                lease.role.as_str(),
                plan.decision.mode(),
                plan.reason.as_str(),
            ])
            .inc();
        tracing::info!(
            run_id = %lease.run_id,
            issue_id = %lease.issue_id,
            mode = plan.decision.mode(),
            reason = plan.reason.as_str(),
            ttl_secs = plan.ttl_secs,
            elapsed_secs = ?plan.elapsed_secs,
            "decisión de sesión"
        );
        let previous_handoff = match &plan.decision {
            SessionDecision::Resume { .. } => None,
            SessionDecision::Fresh if !cause.carries_handoff() => None,
            SessionDecision::Fresh => match previous {
                Some(p) => match p.handoff {
                    Some(handoff) => {
                        let unapproved = if cause != WakeCause::ApprovalGranted
                            && p.outcome == Some(runs::RunOutcome::AwaitingApproval)
                        {
                            let mut conn = self.pool.acquire().await?;
                            approvals::state_for_run(&mut conn, p.id)
                                .await?
                                .and_then(UnapprovedOutcome::from_state)
                        } else {
                            None
                        };
                        Some(handoff_for_l2(handoff, unapproved))
                    }
                    None => None,
                },
                None => None,
            },
        };
        Ok(SessionSetup {
            plan,
            workspace_run,
            previous_handoff,
        })
    }

    /// Comando de verificación del issue: `verify_cmd` del evento que lo originó, solo si el
    /// evento es interno (lo creó `akctl`). De cualquier otra fuente se ignora (ADR-0018).
    async fn issue_verify_command(
        &self,
        issue: &issues::IssueRecord,
    ) -> Result<Option<String>, WorkerError> {
        let Some(event_id) = issue.created_from_event else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        let Some(stored) = events::get(&mut conn, event_id).await? else {
            return Ok(None);
        };
        let cmd = stored
            .event
            .payload
            .get("verify_cmd")
            .and_then(|v| v.as_str())
            .filter(|cmd| !cmd.trim().is_empty())
            .map(str::to_owned);
        if cmd.is_some() && stored.event.source != EventSource::Internal {
            tracing::warn!(
                issue_id = %issue.id,
                source = ?stored.event.source,
                "verify_cmd ignorado: solo se acepta de eventos internos (akctl)"
            );
            return Ok(None);
        }
        Ok(cmd)
    }

    /// Directorio de skills que ve el agente (E10-S2): `/ak/skills` en Docker; en el host, el
    /// `input/skills` del spool propio de la corrida (también si reanuda: el spool es propio).
    fn skills_dir(&self, run_id: RunId) -> String {
        match &self.config.sandbox {
            SandboxMode::Host => RunPaths::new(&self.config.workspaces_dir, run_id)
                .input
                .join(skills::INPUT_DIR)
                .display()
                .to_string(),
            SandboxMode::Docker(_) => format!("{CONTAINER_INPUT}/{}", skills::INPUT_DIR),
        }
    }

    /// Registra qué skills leyó la corrida (E10-S2), desde el stream del spool. Un fallo no
    /// cambia el resultado: solo alimenta la regla de promoción.
    async fn record_skill_loads(&self, lease: &Lease, paths: &RunPaths) {
        let Some((context, _)) = self.context_of(lease) else {
            return;
        };
        if skills::on_demand(context).next().is_none() {
            return;
        }
        let Some(stream) = spool::read_stream(paths) else {
            return;
        };
        let loaded = skills::loads_from_stream(&stream, &self.skills_dir(lease.run_id), context);
        if loaded.is_empty() {
            return;
        }
        let saved = match self.pool.acquire().await {
            Ok(mut conn) => ak_store::skills::record_loads(&mut conn, lease.run_id, &loaded).await,
            Err(err) => Err(err.into()),
        };
        match saved {
            Ok(()) => tracing::info!(run_id = %lease.run_id, skills = ?loaded, "skills leídas"),
            Err(err) => {
                tracing::warn!(run_id = %lease.run_id, error = %err, "no se pudieron registrar las skills leídas")
            }
        }
    }

    /// Entorno en el host (agente en modo host y verificador): el `HOME` es el aislado de la
    /// corrida, nunca el del usuario (las credenciales llegan por `AK_AGENT_ENV`).
    fn host_env(&self, paths: &RunPaths) -> SandboxEnv {
        let mut env = self.config.agent_env.clone();
        env.set("HOME", paths.home.display().to_string());
        env
    }

    /// Sube `stream.jsonl` del spool (ya redactado y con topes, lo escribe el arnés) al object
    /// store y guarda la clave en `runs.trace_ref` (E3-S5). Se vuelve a redactar con el entorno
    /// del agente antes de subir (defensa en profundidad, invariante 5). Un fallo no cambia el
    /// resultado de la corrida: se registra y la traza queda en el spool.
    async fn capture_trace(
        &self,
        tenant: TenantId,
        run_id: RunId,
        paths: &RunPaths,
        redactor: &SandboxEnv,
    ) -> Option<String> {
        let stream = paths.stream_file();
        let bytes = match std::fs::read(&stream) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(run_id = %run_id, error = %err, "sin traza en el spool");
                return None;
            }
        };
        let text = redactor
            .redact(&String::from_utf8_lossy(&bytes))
            .into_bytes();
        let key = traces::key(
            tenant,
            run_id,
            DateTime::<Utc>::from(std::time::SystemTime::now()),
        );
        let store = Arc::clone(&self.traces);
        let put_key = key.clone();
        match tokio::task::spawn_blocking(move || store.put(&put_key, &text)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::error!(run_id = %run_id, error = %err, "no se pudo guardar la traza");
                return None;
            }
            Err(err) => {
                tracing::error!(run_id = %run_id, error = %err, "no se pudo guardar la traza");
                return None;
            }
        }
        let saved = match self.pool.acquire().await {
            Ok(mut conn) => traces::set_ref(&mut conn, run_id, &key).await,
            Err(err) => Err(err.into()),
        };
        if let Err(err) = saved {
            tracing::error!(run_id = %run_id, error = %err, "no se pudo guardar trace_ref");
            return None;
        }
        Some(key.to_string())
    }

    /// Retención de trazas (`AK_TRACE_RETENTION_DAYS`): como mucho una vez por hora.
    async fn purge_traces(&mut self) {
        if self
            .last_trace_purge
            .is_some_and(|at| at.elapsed() < TRACE_PURGE_EVERY)
        {
            return;
        }
        self.last_trace_purge = Some(std::time::Instant::now());
        let store = Arc::clone(&self.traces);
        let retention = chrono::Duration::from_std(self.config.trace_retention)
            .unwrap_or(chrono::Duration::days(30));
        let now = DateTime::<Utc>::from(std::time::SystemTime::now());
        match tokio::task::spawn_blocking(move || {
            traces::purge_expired(store.as_ref(), now, retention)
        })
        .await
        {
            Ok(Ok(0)) => {}
            Ok(Ok(purged)) => tracing::info!(purged, "trazas vencidas borradas"),
            Ok(Err(err)) => tracing::error!(error = %err, "retención de trazas"),
            Err(err) => tracing::error!(error = %err, "retención de trazas"),
        }
    }

    /// Entradas de L1 y L2 de la corrida y compilación de las tres capas. Un error de contexto
    /// (deriva de L0) no corta la vuelta: la corrida falla al prepararse.
    async fn compile_context(
        &self,
        lease: &Lease,
        issue: &issues::IssueRecord,
        updates: &[IssueEventRecord],
        handoff: Option<String>,
        extras: WakeExtras<'_>,
    ) -> Result<Result<CompiledPrompt, ContextError>, WorkerError> {
        let WakeExtras {
            previous_tool,
            claimed,
            memory_run,
        } = extras;
        let (role, pinned) = self
            .context_of(lease)
            .expect("cada rol cargado tiene su contexto");
        let mut conn = self.pool.acquire().await?;
        let job = jobs::get(&mut conn, lease.job_id)
            .await?
            .ok_or(StoreError::NotFound {
                entity: "job",
                id: lease.job_id.as_uuid(),
            })?;
        let origin = match issue.created_from_event {
            Some(id) => events::get(&mut conn, id).await?,
            None => None,
        };
        // Eventos que cubre el job: las asociaciones `update` de `issue_events` (el router las
        // pasa al job que absorbe la ventana). `create` ya es la tarea y `annotate` no despierta.
        let updates: Vec<_> = updates
            .iter()
            .filter(|u| u.action == issue_events::Action::Update)
            .collect();
        let mut events = Vec::new();
        for update in &updates[updates.len().saturating_sub(COVERED_EVENTS_LIMIT)..] {
            let stored = events::get(&mut conn, update.event_id).await?;
            let (kind, source, occurred_at) = match &stored {
                Some(e) => (
                    e.event.kind.as_str().to_owned(),
                    serde_json::to_value(e.event.source)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    e.event.occurred_at.to_rfc3339(),
                ),
                None => (update.rule.clone(), String::new(), String::new()),
            };
            events.push(EventInput {
                seq: update.seq,
                kind,
                source,
                occurred_at,
                summary: update.summary.clone(),
            });
        }
        // La pregunta de `AK-NEEDS-HUMAN` entra solo si esta reapertura la contesta: la corrida
        // anterior terminó con el marcador. `needs_human_question` no se borra al reabrir, así
        // que una reapertura por otro bloqueo no puede mostrar una pregunta vieja (QA de E7-S5).
        let is_reopen = job.requeue_reason == Some(issues::RequeueReason::Reopen);
        let answers_needs_human = is_reopen
            && runs::previous_driver_outcome(&mut conn, lease.issue_id, lease.run_id)
                .await?
                .as_deref()
                == Some(ak_scheduler::NEEDS_HUMAN_OUTCOME);
        // Paquete de incidente (E12-S2, ADR-0070): si el issue nació de una alerta y el rol lo
        // pide, el guardado o uno nuevo (una sola ronda de llamadas externas por issue).
        let incident = match (&origin, role.incident) {
            (Some(origin), true) => self.incident_package(lease, issue, origin).await,
            _ => None,
        };
        // Proyecto: el `subject` del evento de origen. Sin fuente de briefs todavía (ADR-0025).
        let world_repo = origin.as_ref().and_then(|o| {
            let repo = o.event.subject.repo.as_deref()?;
            match o.event.source {
                EventSource::Github | EventSource::Gitlab => {
                    ak_worldmodel::scoped_repo_key(o.event.source, repo)
                }
                _ => ak_worldmodel::canonical_repo_key(repo),
            }
        });
        let subject = origin.map(|o| o.event.subject).unwrap_or_default();
        // Modelo del mundo (E12-S5, ADR-0067; RH-27: repo con prefijo de forja): un extracto
        // acotado del servicio o repo del `subject`, solo para los roles con `[context] world = true`.
        let world = if role.world {
            let anchor = ak_worldmodel::Anchor {
                service: subject.service.clone(),
                repo: world_repo,
            };
            let now = self.scheduler.current_time().await?;
            ak_worldmodel::cite(&mut conn, lease.tenant_id, &anchor, now).await?
        } else {
            None
        };
        // El `subject` lo controla un tercero: lo que no es una línea segura no entra en L1
        // (system prompt) y va a L2 como dato cercado.
        let (project, rejected) =
            ProjectContext::from_untrusted(subject.repo, subject.service, subject.env);
        for field in &rejected {
            tracing::warn!(
                run_id = %lease.run_id,
                field = field.name,
                value = ?field.value,
                "campo del proyecto inválido: fuera de L1, va a L2 como dato"
            );
        }
        let last_verdict = verifications::last_for_issue(&mut conn, issue.id)
            .await?
            .filter(|v| !v.passed)
            .and_then(|v| serde_json::from_value::<Verdict>(v.verdict).ok())
            .and_then(|v| v.failure_summary());
        // Planificación (E8-S4): la tarea es el estado compacto del objetivo, armado por código.
        let body = match &self.config.planning {
            Some(planning) if planning.role == lease.role => ak_scheduler::planning::brief(
                &mut conn,
                issue.id,
                planning,
                &self.plannable_roles(),
            )
            .await?
            .unwrap_or_else(|| issue.body.clone()),
            _ => issue.body.clone(),
        };
        // Wake tras una aprobación R3 (E6-S3): qué se aprobó, como dato cercado. Solo la que esta
        // corrida reclamó (un solo uso, ADR-0062; L-370): el PEP es quien la hace valer.
        let approved_handoff = {
            (!claimed.is_empty()).then(|| {
                claimed
                    .iter()
                    .map(|a| {
                        format!(
                            "Aprobación humana {} concedida para la herramienta {} (artefacto {}): {}\n\
                             Repetí exactamente esa acción; con cualquier cambio el PEP vuelve a pedir aprobación.",
                            a.id,
                            a.tool,
                            &a.artifact_hash[..12],
                            a.subject
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n\n")
            })
        };
        let tool_result = previous_tool.map(tool_result_text);
        // Pregunta y respuesta humana (ADR-0037 §1, `qa`): se recuerdan desde el wake que las lee.
        if let (Some(memory_run), Some(question), true) = (
            memory_run,
            issue.needs_human_question.as_deref(),
            answers_needs_human,
        ) && let Some(draft) = memory::qa(question, issue.human_answer.as_deref())
        {
            self.store_memory(
                lease,
                issue.correlation_id,
                &memory_run.project,
                vec![("qa".to_owned(), draft)],
                None,
            )
            .await;
        }
        let human_exchange = match &issue.needs_human_question {
            Some(question) if answers_needs_human => Some(HumanExchange {
                question: question.clone(),
                answer: issue.human_answer.clone(),
            }),
            _ => None,
        };
        // Comentario humano al reabrir sin pregunta `AK-NEEDS-HUMAN` previa (T-10f, H49): nunca
        // en wakes que no son por `Reopen` y nunca duplicando `human_exchange`.
        let reopen_comment = if is_reopen && human_exchange.is_none() {
            issue
                .human_answer
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
        } else {
            None
        };
        let wake = WakeContext {
            incident,
            memory: memory_run.map(|m| m.snapshot.pointer()),
            world,
            tool_result,
            last_verdict,
            skills_dir: skills::on_demand(role)
                .next()
                .map(|_| self.skills_dir(lease.run_id)),
            title: issue.title.clone(),
            body,
            attempts: u32::try_from(issue.attempts).unwrap_or(0),
            max_attempts: u32::try_from(issue.max_attempts).unwrap_or(0),
            requeue_reason: job.requeue_reason.map(requeue_text),
            // Lo aprobado (E6-S3) va siempre en el wake aprobado; el handoff anterior, solo si
            // esta corrida no reanuda la sesión (ADR-0051).
            handoff: match (approved_handoff, handoff) {
                (Some(approved), Some(previous)) => Some(format!("{approved}\n\n{previous}")),
                (approved, previous) => approved.or(previous),
            },
            events,
            rejected_project_fields: rejected,
            // Solo en el wake que sigue a una reapertura humana (ADR-0034 §4).
            human_exchange,
            reopen_comment,
        };
        let compiled = self.compiler.compile(role, pinned, &project, &wake);
        match &compiled {
            Ok(prompt) => {
                for (layer, section) in prompt.cut() {
                    tracing::warn!(
                        run_id = %lease.run_id,
                        layer = ?layer,
                        section = %section.id,
                        status = ?section.status,
                        "sección recortada u omitida por presupuesto de contexto"
                    );
                }
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo compilar el contexto");
            }
        }
        Ok(compiled)
    }

    /// Redactor para el paquete de incidente (RH-20, H32): combina el entorno del agente con las
    /// credenciales estáticas configuradas (`AK_CRED_*` y, si está configurado, los archivos de
    /// `AK_CREDENTIALS_DIR`). Falla cerrado ante cualquier error de lectura, UTF-8 inválido o
    /// archivo por encima del tope (`MAX_CREDENTIAL_FILE_BYTES`) para no persistir un paquete
    /// sin redactar.
    fn incident_redactor(&self) -> Result<SandboxEnv, WorkerError> {
        use std::io::Read as _;
        const MAX_CREDENTIAL_FILE_BYTES: u64 = 64 * 1024;

        let mut redactor = self.config.agent_env.clone();
        for (name, value) in self.config.static_credentials.iter() {
            redactor.set(format!("static:{name}"), value);
        }
        if let Some(dir) = &self.config.credentials_dir {
            let entries = std::fs::read_dir(dir).map_err(|e| {
                WorkerError::Broker(format!(
                    "no se pudo leer AK_CREDENTIALS_DIR {}: {e}",
                    dir.display()
                ))
            })?;
            for entry in entries {
                let entry = entry.map_err(|e| {
                    WorkerError::Broker(format!(
                        "error al iterar AK_CREDENTIALS_DIR {}: {e}",
                        dir.display()
                    ))
                })?;
                let path = entry.path();
                let meta = std::fs::metadata(&path).map_err(|e| {
                    WorkerError::Broker(format!(
                        "no se pudo leer metadatos de credencial {}: {e}",
                        path.display()
                    ))
                })?;
                if !meta.is_file() {
                    continue;
                }
                if meta.len() > MAX_CREDENTIAL_FILE_BYTES {
                    return Err(WorkerError::Broker(format!(
                        "archivo de credencial {} excede el tope de {MAX_CREDENTIAL_FILE_BYTES} bytes",
                        path.display()
                    )));
                }
                let file = std::fs::File::open(&path).map_err(|e| {
                    WorkerError::Broker(format!(
                        "no se pudo abrir credencial {}: {e}",
                        path.display()
                    ))
                })?;
                let mut buf = Vec::new();
                file.take(MAX_CREDENTIAL_FILE_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| {
                        WorkerError::Broker(format!(
                            "no se pudo leer credencial {}: {e}",
                            path.display()
                        ))
                    })?;
                if buf.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
                    return Err(WorkerError::Broker(format!(
                        "archivo de credencial {} excede el tope de {MAX_CREDENTIAL_FILE_BYTES} bytes",
                        path.display()
                    )));
                }
                let text = String::from_utf8(buf).map_err(|e| {
                    WorkerError::Broker(format!(
                        "archivo de credencial {} no es UTF-8 válido: {e}",
                        path.display()
                    ))
                })?;
                let value = text.trim_end_matches(['\n', '\r']);
                if !value.is_empty() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    redactor.set(format!("static_dir:{name}"), value);
                }
            }
        }
        Ok(redactor)
    }

    /// Texto del paquete de incidente del issue: el guardado, o uno nuevo que se guarda. Un error
    /// no corta la corrida: el agente sigue sin paquete y queda en el log.
    async fn incident_package(
        &self,
        lease: &Lease,
        issue: &issues::IssueRecord,
        origin: &ak_store::events::StoredEvent,
    ) -> Option<String> {
        let result: Result<Option<String>, WorkerError> = async {
            let mut conn = self.pool.acquire().await?;
            if let Some(stored) = ak_store::incidents::get(&mut conn, issue.id).await? {
                return Ok(
                    ak_enricher::from_stored(&stored.package).map(|p| ak_enricher::render(&p))
                );
            }
            drop(conn);
            let now = self.scheduler.current_time().await?;
            let redactor = self.incident_redactor()?;
            let redact = move |text: &str| redactor.redact(text);
            let issue_ref = ak_enricher::IssueRef {
                id: issue.id,
                tenant: issue.tenant_id,
                fingerprint: issue.fingerprint.as_deref(),
            };
            let Some(built) =
                ak_enricher::build(&self.pool, issue_ref, origin, now, &self.enrich, &redact)
                    .await?
            else {
                return Ok(None);
            };
            let package = serde_json::to_value(&built.package).map_err(StoreError::from)?;
            let mut conn = self.pool.acquire().await?;
            let inserted = ak_store::incidents::insert(
                &mut conn,
                issue.id,
                origin.event.id,
                &package,
                built.tokens,
                built.build_ms,
            )
            .await?;
            tracing::info!(
                run_id = %lease.run_id,
                issue_id = %issue.id,
                tokens = built.tokens,
                build_ms = built.build_ms,
                metrics = ?built.package.metrics_snapshot.status,
                logs = ?built.package.log_errors_deduped.status,
                inserted,
                "paquete de incidente armado"
            );
            if inserted {
                return Ok(Some(built.text));
            }
            // Otro worker lo guardó primero: vale el suyo.
            Ok(ak_store::incidents::get(&mut conn, issue.id)
                .await?
                .and_then(|s| ak_enricher::from_stored(&s.package))
                .map(|p| ak_enricher::render(&p)))
        }
        .await;
        match result {
            Ok(text) => text,
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo armar el paquete de incidente");
                None
            }
        }
    }

    /// `subject.repo` del evento que originó el issue, si existe (T-08, ADR-0074 §3).
    async fn issue_origin_repo(
        &self,
        issue: &issues::IssueRecord,
    ) -> Result<Option<String>, WorkerError> {
        let Some(id) = issue.created_from_event else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        let origin = events::get(&mut conn, id).await?;
        Ok(origin.and_then(|o| o.event.subject.repo))
    }

    /// Memoria del rol en el proyecto del issue (E10-S5, RH-23): solo con `[context] memory = true`,
    /// un evento de origen de fuente confiable (`github`, `gitlab` o `internal`, nunca un hook
    /// genérico ni alertas) y un repo que pasa `is_safe_project_field` (la clave nunca es un dato
    /// crudo de un tercero).
    async fn memory_run(
        &self,
        lease: &Lease,
        issue: &issues::IssueRecord,
        paths: &RunPaths,
    ) -> Result<Option<memory::MemoryRun>, WorkerError> {
        let enabled = self.context_of(lease).is_some_and(|(role, _)| role.memory);
        if !enabled {
            return Ok(None);
        }
        let mut conn = self.pool.acquire().await?;
        let origin = match issue.created_from_event {
            Some(id) => events::get(&mut conn, id).await?,
            None => None,
        };
        let Some(origin) = origin else {
            return Ok(None);
        };
        if !matches!(
            origin.event.source,
            EventSource::Github | EventSource::Gitlab | EventSource::Internal
        ) {
            if origin.event.subject.repo.is_some() {
                tracing::warn!(
                    issue_id = %issue.id,
                    source = ?origin.event.source,
                    "memoria deshabilitada: subject.repo solo se acepta de github, gitlab o internal"
                );
            }
            return Ok(None);
        }
        let Some(project) = origin
            .event
            .subject
            .repo
            .filter(|r| ak_context::is_safe_project_field(r))
        else {
            return Ok(None);
        };
        let now = self.scheduler.current_time().await?;
        let entries = ak_store::memory::snapshot(
            &mut conn,
            lease.tenant_id,
            &lease.role,
            &project,
            now,
            i64::try_from(ak_domain::memory::SNAPSHOT_MAX_ENTRIES).unwrap_or(200),
        )
        .await?;
        let (dir, outbox) = match &self.config.sandbox {
            SandboxMode::Host => (
                memory::snapshot_dir(&paths.input).display().to_string(),
                memory::outbox_dir(&paths.workdir).display().to_string(),
            ),
            SandboxMode::Docker(_) => (
                format!("{CONTAINER_INPUT}/{}", memory::MEMORY_DIR),
                format!(
                    "{CONTAINER_WORKDIR}/{}/{}",
                    memory::MEMORY_DIR,
                    memory::OUTBOX_DIR
                ),
            ),
        };
        Ok(Some(memory::MemoryRun {
            project,
            snapshot: ak_context::MemorySnapshot::new(memory::items(&entries), dir, outbox),
        }))
    }

    /// Guarda entradas de memoria de la corrida. Lo que dispara el escáner se rechaza entero
    /// con `memory.rejected` (motivo y regla, nunca el contenido); un error al guardar se
    /// registra y no cambia la corrida (igual que `AK-WORLD-ASSERT`).
    async fn store_memory(
        &self,
        lease: &Lease,
        correlation_id: CorrelationId,
        project: &str,
        drafts: Vec<(String, ak_domain::memory::MemoryDraft)>,
        notes: Option<(&[memory::OutboxNote], memory::Screen<'_>)>,
    ) {
        use ak_domain::memory::NoteRejection;
        let metrics = self.scheduler.metrics();
        let none = SandboxEnv::new();
        let screen = notes.map(|(_, s)| s).unwrap_or(memory::Screen {
            redactor: &none,
            secrets: &none,
        });
        // (slot, entrada) a guardar y (slot, origen, motivo, regla) rechazados.
        let mut accepted = Vec::new();
        let mut rejected: Vec<(String, &str, &str, Option<&str>)> = Vec::new();
        for (slot, draft) in drafts {
            match screen.check(draft) {
                Ok(draft) => accepted.push((slot, draft)),
                Err(rule) => rejected.push((slot, "platform", "secret", Some(rule.as_str()))),
            }
        }
        if let Some((notes, _)) = notes {
            for note in notes {
                let slot = format!("note:{}", note.position);
                match &note.result {
                    Ok(draft) => accepted.push((slot, draft.clone())),
                    Err(NoteRejection::Secret) => {
                        rejected.push((slot, "note", NoteRejection::Secret.as_str(), None));
                    }
                    Err(reason) => {
                        metrics
                            .memory_dropped_total
                            .with_label_values(&[lease.role.as_str(), reason.as_str()])
                            .inc();
                    }
                }
            }
        }
        let mut conn = match self.pool.acquire().await {
            Ok(conn) => conn,
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar la memoria");
                return;
            }
        };
        for (slot, draft) in &accepted {
            let entry = ak_store::memory::NewEntry {
                id: Uuid::now_v7(),
                run_id: lease.run_id,
                project,
                draft,
                source_event_id: None,
                slot,
            };
            match ak_store::memory::insert(&mut conn, &entry).await {
                Ok(true) => metrics
                    .memory_entries_total
                    .with_label_values(&[lease.role.as_str(), draft.kind.as_str()])
                    .inc(),
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(run_id = %lease.run_id, slot = %slot, error = %err, "no se pudo guardar una entrada de memoria");
                }
            }
        }
        for (slot, origin, reason, rule) in rejected {
            metrics
                .memory_dropped_total
                .with_label_values(&[lease.role.as_str(), reason])
                .inc();
            let stored = async {
                let event = internal_event(
                    &mut conn,
                    lease.tenant_id,
                    "memory.rejected",
                    format!("memory.rejected:{}:{slot}", lease.run_id),
                    correlation_id,
                    serde_json::json!({
                        "run_id": lease.run_id,
                        "issue_id": lease.issue_id,
                        "role": lease.role,
                        "project": project,
                        "slot": slot,
                        "origin": origin,
                        "reason": reason,
                        "rule": rule,
                    }),
                )
                .await?;
                events::append(&mut conn, &event).await?;
                Ok::<_, WorkerError>(())
            }
            .await;
            if let Err(err) = stored {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo registrar memory.rejected");
            }
        }
        if !accepted.is_empty() || !notes.is_none_or(|(n, _)| n.is_empty()) {
            tracing::info!(run_id = %lease.run_id, entries = accepted.len(), "memoria del rol actualizada");
        }
    }

    /// Valida las líneas `AK-WORLD-ASSERT` del texto final y las deja en el log (ADR-0067 §3).
    async fn record_world_asserts(&self, lease: &Lease, text: &str) {
        let enabled = self.context_of(lease).is_some_and(|(role, _)| role.world);
        let parsed = ak_worldmodel::facts::parse(text, enabled);
        let asserts = ak_scheduler::world::WorldAsserts {
            accepted: parsed
                .accepted
                .iter()
                .filter_map(|(i, fact)| serde_json::to_value(fact).ok().map(|v| (*i, v)))
                .collect(),
            rejected: parsed
                .rejected
                .iter()
                .map(|(i, reason)| (*i, reason.as_str()))
                .collect(),
            dropped: parsed.dropped,
        };
        if asserts.accepted.is_empty() && asserts.rejected.is_empty() {
            return;
        }
        match self
            .scheduler
            .record_world_asserts(lease.run_id, &asserts)
            .await
        {
            Ok(emitted) => tracing::info!(
                run_id = %lease.run_id,
                accepted = asserts.accepted.len(),
                rejected = asserts.rejected.len() + asserts.dropped as usize,
                emitted,
                "hechos del modelo del mundo registrados"
            ),
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudieron registrar los hechos del modelo del mundo")
            }
        }
    }

    /// La herramienta larga que despertó este job (E3-S4): la de la corrida inmediata anterior
    /// del issue, ya cerrada, y solo si el job nació de su cierre (`tool_completed`, L-370).
    async fn previous_tool(
        &self,
        lease: &Lease,
    ) -> Result<Option<tool_jobs::ToolJobRecord>, WorkerError> {
        let mut conn = self.pool.acquire().await?;
        let job = jobs::get(&mut conn, lease.job_id)
            .await?
            .ok_or(StoreError::NotFound {
                entity: "job",
                id: lease.job_id.as_uuid(),
            })?;
        if job.requeue_reason != Some(issues::RequeueReason::ToolCompleted) {
            return Ok(None);
        }
        let Some(previous) =
            runs::previous_for_issue(&mut conn, lease.issue_id, lease.run_id).await?
        else {
            return Ok(None);
        };
        Ok(tool_jobs::for_run(&mut conn, previous.id)
            .await?
            .filter(|t| t.state.is_terminal()))
    }

    /// Cierra una corrida que detectó la parada de emergencia en la primera revalidación de
    /// `run_job`, antes de asignar brazo, reclamar aprobaciones R3, compilar contexto, emitir
    /// credenciales o clonar el repo (T-13a, ADR-0075 §4).
    async fn finish_halted_before_setup(
        &self,
        lease: &Lease,
        role: &Arc<Role>,
    ) -> Result<RunReport, WorkerError> {
        tracing::info!(
            run_id = %lease.run_id,
            issue_id = %lease.issue_id,
            role = %lease.role,
            "parada de emergencia activa antes de preparar la corrida: no se lanza"
        );
        let profile_name = first_profile(role).spec().name.clone();
        let deps = StackDeps {
            ledger: Arc::new(WorkerLedgerSink {
                writer: self.writer.clone(),
                workspaces_dir: self.config.workspaces_dir.clone(),
                runtime: tokio::runtime::Handle::current(),
            }),
            budget: Arc::clone(&self.budget),
            prices: Arc::clone(&self.writer.prices),
            cache_hit_ratio: Some(self.scheduler.metrics().cache_hit_ratio.clone()),
            launcher: Arc::clone(&self.launcher),
        };
        let runner = Arc::clone(role);
        let driver = self.driver;
        let metering_removed = self.metering_removed();
        let (tenant_id, run_id, profile) = (lease.tenant_id, lease.run_id, profile_name);
        let joined = tokio::task::spawn_blocking(move || {
            let stack = build_stack(
                &runner,
                &profile,
                driver,
                tenant_id,
                run_id,
                &deps,
                metering_removed,
            );
            stack.record_unlaunched("parada de emergencia activa antes de lanzar".to_owned())
        })
        .await;
        let ledger = match joined {
            Ok(metered) => split(metered).1,
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "la pila del driver terminó mal al asentar corrida parada");
                LedgerStatus::Pending { spooled: false }
            }
        };
        let mut handoff = ak_drivers::Handoff::interrupted(
            None,
            lease.run_id,
            HALTED_HANDOFF_SUMMARY.to_owned(),
            HALTED_HANDOFF_NEXT_STEP.to_owned(),
            0,
        );
        handoff.issue_id = Some(lease.issue_id);
        if handoff.fit(ak_drivers::HANDOFF_MAX_TOKENS, |text| {
            HeuristicEstimator.estimate(text)
        }) {
            tracing::warn!(run_id = %lease.run_id, "handoff recortado al tope de tokens");
        }
        let stored = match (serde_json::to_value(&handoff), self.pool.acquire().await) {
            (Ok(json), Ok(mut conn)) => runs::set_handoff(&mut conn, lease.run_id, &json)
                .await
                .map_err(|e| e.to_string()),
            (Err(e), _) => Err(e.to_string()),
            (_, Err(e)) => Err(e.to_string()),
        };
        if let Err(err) = stored {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el handoff");
        }
        let driver_outcome = ak_scheduler::PLATFORM_HALTED_OUTCOME.to_owned();
        match self.pool.acquire().await {
            Ok(mut conn) => {
                if let Err(err) =
                    runs::set_driver_outcome(&mut conn, lease.run_id, &driver_outcome).await
                {
                    tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el resultado del driver");
                }
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el resultado del driver");
            }
        }
        let (ledger_entries, ledger_pending, spooled) = match ledger {
            LedgerStatus::Recorded { entries } => (entries, false, true),
            LedgerStatus::Pending { spooled } => (0, true, spooled),
        };
        let job_outcome = if ledger_pending && !spooled {
            JobOutcome::InfraFailure
        } else {
            JobOutcome::PlatformHalted
        };
        let mut report = RunReport {
            run_id: lease.run_id,
            issue_id: lease.issue_id,
            role: lease.role.clone(),
            outcome: driver_outcome,
            job_outcome: Some(job_outcome),
            issue_state: None,
            verdict: None,
            ledger_entries,
            ledger_pending,
            lease_lost: false,
            trace_ref: None,
            pep_decisions: 0,
            approval_id: None,
            tool_job: None,
            saved_commit: None,
            published_commit: None,
            published_pr: None,
            secret_scan: None,
        };
        match self.scheduler.finish(lease, job_outcome).await {
            Ok(finished) => {
                report.issue_state = Some(finished.issue);
            }
            Err(SchedulerError::LeaseLost { .. }) => {
                tracing::warn!(run_id = %lease.run_id, "lease perdido al cerrar el job");
                report.lease_lost = true;
            }
            Err(err) => return Err(err.into()),
        }
        Ok(report)
    }

    /// Pide al broker cada credencial que declara el rol (E3-S2, ADR-0048). `Ok(Denied(motivo))`
    /// si alguna se niega (catálogo, Cedar, proveedor, tope): la corrida no se lanza y el issue
    /// queda `blocked` con `credential_denied`; `Ok(PlatformHalted)` si el broker negó por parada
    /// de emergencia (ADR-0075 §4). Un error de la base es de infraestructura.
    async fn issue_credentials(
        &self,
        role: &Role,
        profile_name: &str,
        lease: &Lease,
        claimed: Option<&approvals::ApprovalRecord>,
    ) -> Result<IssuedCredentials, WorkerError> {
        let mut env = SandboxEnv::new();
        let mut has_r3 = false;
        // La clave de la API (E4-S7, ADR-0059) solo en corridas del perfil API.
        let api_key = api_key_credential(role, profile_name);
        if role.credentials.is_empty() && api_key.is_none() {
            return Ok(IssuedCredentials::Issued { env, has_r3 });
        }
        let Some(broker) = &self.broker else {
            return Ok(IssuedCredentials::Denied(
                "sin broker de credenciales".to_owned(),
            ));
        };
        let run_max = role.run_timeout.unwrap_or(self.config.default_run_timeout);
        // Solo con el PEP en el sandbox una credencial R3 queda atada al artefacto aprobado.
        let pep = matches!(self.config.sandbox, SandboxMode::Docker(_));
        for name in role.credentials.iter().chain(api_key) {
            let is_api_key = api_key == Some(name);
            // R3 (ADR-0062): solo en el wake que reclamó una aprobación del mismo motivo R3, y
            // con la aprobación y el hash que van en `pep.json`. Sin eso no se pide (la base la
            // negaría y la corrida aprobada quedaría `blocked`): la corrida sigue sin ella y, si
            // el agente intenta la acción, el PEP pide la aprobación.
            let r3 = match broker.r3_reason(name).await {
                Ok(r3) => r3,
                Err(ak_broker::BrokerError::Store(err)) => {
                    self.revoke_credentials(lease.run_id).await;
                    return Err(err.into());
                }
                Err(err) => {
                    return Ok(IssuedCredentials::Denied(format!(
                        "credencial {name}: {err}"
                    )));
                }
            };
            let approval = match (r3, claimed) {
                (None, _) => None,
                (Some(reason), Some(a)) if pep && a.risk_reason == reason => {
                    Some(ak_broker::ApprovalRef {
                        id: a.id.as_uuid(),
                        artifact_hash: &a.artifact_hash,
                    })
                }
                (Some(_), _) => {
                    tracing::info!(run_id = %lease.run_id, credential = %name, pep, "credencial R3 sin aprobación entregada a esta corrida: no se pide");
                    continue;
                }
            };
            let request = ak_broker::IssueRequest {
                run_id: lease.run_id,
                name,
                run_max,
                approval,
            };
            match broker.issue(&request).await {
                Ok(issued) if !ak_drivers::redactable(issued.secret().expose()) => {
                    // La redacción no lo taparía (corto o con caracteres que JSON escapa): no
                    // llega al agente; lo emitido se revoca al salir de la corrida.
                    tracing::warn!(run_id = %lease.run_id, credential = %name, "credencial con un secreto que no se puede redactar");
                    return Ok(IssuedCredentials::Denied(format!(
                        "credencial {name}: el secreto no se puede redactar (menos de {} bytes o caracteres que JSON escapa)",
                        ak_drivers::MIN_REDACTED_LEN
                    )));
                }
                Ok(issued)
                    if is_api_key && issued.kind() != ak_drivers::API_KEY_CREDENTIAL_KIND =>
                {
                    tracing::warn!(run_id = %lease.run_id, credential = %name, kind = %issued.kind(), "la credencial del perfil API no es una clave de la API");
                    self.revoke_credentials(lease.run_id).await;
                    return Ok(IssuedCredentials::Denied(format!(
                        "credencial {name}: el perfil API exige kind = {}",
                        ak_drivers::API_KEY_CREDENTIAL_KIND
                    )));
                }
                Ok(issued) => {
                    if r3.is_some() {
                        has_r3 = true;
                    }
                    // La clave de la API va con el nombre que lee la CLI; el catálogo no puede
                    // nombrar `ANTHROPIC_*` (ADR-0048) y el proveedor la admite solo a ella.
                    let env_var = if is_api_key {
                        ak_drivers::API_KEY_ENV
                    } else {
                        issued.env_var()
                    };
                    tracing::info!(
                        run_id = %lease.run_id,
                        credential = %issued.name(),
                        env_var = %env_var,
                        expires_at = %issued.expires_at(),
                        "credencial emitida"
                    );
                    env.set(env_var, issued.secret().expose().as_str());
                }
                Err(ak_broker::BrokerError::Store(err)) => {
                    // Lo ya emitido no espera al cierre de la corrida.
                    self.revoke_credentials(lease.run_id).await;
                    return Err(err.into());
                }
                Err(ak_broker::BrokerError::Denied { reason })
                    if reason == ak_scheduler::PLATFORM_HALTED_OUTCOME =>
                {
                    tracing::warn!(run_id = %lease.run_id, credential = %name, "credencial denegada por parada de emergencia");
                    self.revoke_credentials(lease.run_id).await;
                    return Ok(IssuedCredentials::PlatformHalted);
                }
                Err(err) => {
                    tracing::warn!(run_id = %lease.run_id, credential = %name, error = %err, "credencial denegada");
                    return Ok(IssuedCredentials::Denied(format!(
                        "credencial {name}: {err}"
                    )));
                }
            }
        }
        Ok(IssuedCredentials::Issued { env, has_r3 })
    }

    /// Revoca en la base y en el proveedor lo emitido para la corrida. Un fallo se registra:
    /// el trigger de `runs.ended_at` revoca igual los registros al cerrar la corrida.
    async fn revoke_credentials(&self, run_id: RunId) {
        let Some(broker) = &self.broker else {
            return;
        };
        if let Err(err) = broker.revoke_run(run_id).await {
            tracing::error!(run_id = %run_id, error = %err, "no se pudieron revocar las credenciales");
        }
    }

    async fn release_sandbox(&self, run_id: RunId) {
        let released = match self.pool.acquire().await {
            Ok(mut conn) => runs::release_sandbox(&mut conn, run_id).await,
            Err(err) => Err(err.into()),
        };
        if let Err(err) = released {
            // La recuperación lo vuelve a confirmar muerto en la próxima vuelta.
            tracing::warn!(run_id = %run_id, error = %err, "no se pudo marcar el sandbox como liberado");
        }
    }

    /// Directorio de trabajo nuevo con `HOME` y spool propios. En modo docker el `cwd` se
    /// monta en `/workspace` y `input/` del spool, de solo lectura, en `/ak`; el resto del
    /// spool y el `HOME` del worker quedan fuera del contenedor. L0+L1 van como system prompt
    /// (`input/l0_l1.txt`) y L2 por stdin (copia en `l2.txt` del spool); `context.json` (spool)
    /// es el reporte de la compilación (ids y tokens, sin contenido).
    fn prepare_request(
        &self,
        role: &Role,
        lease: &Lease,
        prompt: &CompiledPrompt,
        paths: &RunPaths,
        cancel: CancelFlag,
        grants: Grants<'_>,
    ) -> Result<RunRequest, WorkerError> {
        let Grants {
            credentials,
            has_r3_credential,
            approved,
            recall_db,
            tool_plan,
            own_loop,
            memory,
            workdir_prepared,
        } = grants;
        let io = |path: &Path, e: std::io::Error| WorkerError::Workspace {
            path: path.display().to_string(),
            message: e.to_string(),
        };
        // `cwd` nuevo (falla si existe), `.home` y spool 0700 fuera del `cwd`. Si el clon ya creó
        // `cwd`, solo faltan el spool y `.home`.
        if workdir_prepared {
            paths
                .create_spool_and_home()
                .map_err(|e| io(&paths.workdir, e))?;
        } else {
            paths.create().map_err(|e| io(&paths.workdir, e))?;
        }
        // Memoria (E10-S5, ADR-0037 §3): la instantánea va en `input/` (en docker, `/ak`, de solo
        // lectura) y el outbox en el `cwd`.
        if let Some(memory) = memory {
            let shared = matches!(self.config.sandbox, SandboxMode::Docker(_));
            memory::write_snapshot(&paths.input, &memory.snapshot)
                .map_err(|e| io(&memory::snapshot_dir(&paths.input), e))?;
            memory::prepare_outbox(&paths.workdir, shared)
                .map_err(|e| io(&memory::outbox_dir(&paths.workdir), e))?;
        }
        // Cuerpos de las skills bajo demanda (E10-S2): en `input/`, nunca en el `cwd`.
        if let Some((context, _)) = self.context_of(lease) {
            skills::write_bodies(context, &paths.input)
                .map_err(|e| io(&paths.input.join(skills::INPUT_DIR), e))?;
        }
        let rendered = prompt.render(&ProfileBreakpoints(
            first_profile(role).capabilities().cache_breakpoints(),
        ));
        let system_prompt_file = paths.input.join("l0_l1.txt");
        std::fs::write(&system_prompt_file, rendered.system_prompt())
            .map_err(|e| io(&system_prompt_file, e))?;
        let task = rendered.wake_message();
        let l2_file = paths.spool.join("l2.txt");
        std::fs::write(&l2_file, &task).map_err(|e| io(&l2_file, e))?;
        let report_file = paths.spool.join("context.json");
        let mut report = prompt.report_json();
        report["tools"] = tool_plan.report_json();
        std::fs::write(&report_file, report.to_string()).map_err(|e| io(&report_file, e))?;
        // Settings explícitos (la CLI corre con `--setting-sources=`): en docker, el hook de
        // RTK (E3-S3, ADR-0029) desde `input/`, que el contenedor ve de solo lectura en /ak, la
        // guarda de `Read` del rol (E3-S6, ADR-0046) y el PEP para toda herramienta (E6-S5,
        // ADR-0045), en ese orden. En host no hay hooks (lo avisa el arranque).
        let settings = paths.input.join("settings.json");
        // El loop propio decide cada herramienta con el PEP en el host, también en modo host
        // (ADR-0069): sin PEP no ejecuta nada.
        let mut pep_config = None;
        let settings_text = match &self.config.sandbox {
            SandboxMode::Host => {
                if own_loop {
                    pep_config =
                        Some(self.prepare_pep(role, lease, paths, approved, has_r3_credential)?);
                }
                "{}\n".to_owned()
            }
            SandboxMode::Docker(_) => {
                let hook = paths.input.join(rtk::HOOK_FILE);
                std::fs::write(&hook, rtk::HOOK_SCRIPT).map_err(|e| io(&hook, e))?;
                std::fs::set_permissions(
                    &hook,
                    std::os::unix::fs::PermissionsExt::from_mode(0o644),
                )
                .map_err(|e| io(&hook, e))?;
                let base = rtk::settings_json(&format!("{CONTAINER_INPUT}/{}", rtk::HOOK_FILE));
                let settings_err = |message| WorkerError::Workspace {
                    path: settings.display().to_string(),
                    message,
                };
                // Guarda de lecturas grandes (E3-S6, ADR-0046): el ejecutable viene en la imagen.
                let base = read_guard::add_to_settings(&base, role.max_read_lines)
                    .map_err(settings_err)?;
                pep_config =
                    Some(self.prepare_pep(role, lease, paths, approved, has_r3_credential)?);
                pep::add_to_settings(&base, &format!("{CONTAINER_INPUT}/{}", pep::CONFIG_FILE))
                    .map_err(settings_err)?
            }
        };
        std::fs::write(&settings, settings_text).map_err(|e| io(&settings, e))?;
        let (cwd, input, env, mounts) = match &self.config.sandbox {
            SandboxMode::Host => (
                paths.workdir.clone(),
                paths.input.clone(),
                self.host_env(paths),
                Vec::new(),
            ),
            SandboxMode::Docker(_) => {
                // En Linux el usuario `agent` (uid 10001) del contenedor no es el del worker:
                // el `cwd` tiene que ser escribible por él (AK_WORKSPACES_DIR no debería ser
                // accesible para otros usuarios del host).
                std::fs::set_permissions(
                    &paths.workdir,
                    std::os::unix::fs::PermissionsExt::from_mode(0o777),
                )
                .map_err(|e| io(&paths.workdir, e))?;
                // `HOME` y `PATH` son los de la imagen.
                let mut env = self.config.agent_env.clone();
                env.remove("PATH");
                env.remove("HOME");
                let mounts = vec![
                    Mount {
                        host: paths.workdir.clone(),
                        target: CONTAINER_WORKDIR.into(),
                        read_only: false,
                    },
                    Mount {
                        host: paths.input.clone(),
                        target: CONTAINER_INPUT.into(),
                        read_only: true,
                    },
                    Mount {
                        host: paths.spool.join(pep::LOG_DIR),
                        target: pep::CONTAINER_LOG_DIR.into(),
                        read_only: false,
                    },
                ];
                let mut mounts = mounts;
                // `rtk recall` de la herramienta larga que despertó esta corrida (E3-S4): ya
                // revisado como archivo regular con un solo nombre (`tools::recall_db_for`).
                if let Some(db) = recall_db {
                    mounts.push(Mount {
                        host: db,
                        target: tools::IMAGE_RECALL_DB.into(),
                        read_only: false,
                    });
                }
                (
                    CONTAINER_WORKDIR.into(),
                    CONTAINER_INPUT.into(),
                    env,
                    mounts,
                )
            }
        };
        Ok(RunRequest {
            run_id: lease.run_id,
            cwd,
            system_prompt_file: input.join("l0_l1.txt"),
            append_system_prompt_file: None,
            settings_file: input.join("settings.json"),
            mcp_config: None,
            tools: tool_plan.enabled(),
            deferred_tools: tool_plan.deferred.clone(),
            // Mismo PEP que el hook de la CLI, con las rutas del host (el loop decide en el host).
            pep: pep_config
                .filter(|_| own_loop)
                .map(|c| ak_policy::pep::PepConfig {
                    policies_dir: paths.input.join(pep::POLICIES_DIR).display().to_string(),
                    log_file: paths
                        .spool
                        .join(pep::LOG_DIR)
                        .join(pep::LOG_FILE)
                        .display()
                        .to_string(),
                    ..c
                }),
            rtk_hook: (own_loop && matches!(self.config.sandbox, SandboxMode::Docker(_)))
                .then(|| std::path::PathBuf::from(format!("{CONTAINER_INPUT}/{}", rtk::HOOK_FILE))),
            task,
            resume_session: None,
            env,
            timeout: role.run_timeout.unwrap_or(self.config.default_run_timeout),
            cancel,
            spool_dir: Some(paths.spool.clone()),
            trace_limits: self.config.trace_limits,
            mounts,
            on_spawn: None,
            on_turn: None,
            on_checkpoint: None,
            checkpoint_interval: self.config.checkpoint_interval,
            credentials,
            git_identity: ak_drivers::GitIdentity::for_role(&lease.role),
        })
    }

    /// Políticas, configuración y log del PEP de una corrida en docker (E6-S5, ADR-0045) o del
    /// loop propio en cualquier modo (ADR-0069). Las políticas se validan antes de copiarlas: si
    /// no cargan, la corrida no arranca. Devuelve la configuración con las rutas del sandbox.
    fn prepare_pep(
        &self,
        role: &Role,
        lease: &Lease,
        paths: &RunPaths,
        approved: &[ak_policy::pep::ApprovedArtifact],
        r3_credential: bool,
    ) -> Result<ak_policy::pep::PepConfig, WorkerError> {
        let io = |path: &Path, e: std::io::Error| WorkerError::Workspace {
            path: path.display().to_string(),
            message: e.to_string(),
        };
        let policy = |e: ak_policy::PolicyError| WorkerError::Workspace {
            path: self.config.policies_dir.display().to_string(),
            message: format!("políticas del PEP: {e}"),
        };
        let files = ak_policy::PolicyFiles::read_dir(&self.config.policies_dir).map_err(policy)?;
        ak_policy::PolicyEngine::from_files(&files).map_err(policy)?;
        let dir = paths.input.join(pep::POLICIES_DIR);
        std::fs::create_dir(&dir).map_err(|e| io(&dir, e))?;
        let mut all = vec![
            (ak_policy::SCHEMA_FILE.to_owned(), files.schema.clone()),
            (ak_policy::RISK_FILE.to_owned(), files.risk.clone()),
        ];
        all.extend(files.policies.iter().cloned());
        for (name, text) in all {
            let path = dir.join(name);
            std::fs::write(&path, text).map_err(|e| io(&path, e))?;
        }
        let config = ak_policy::pep::PepConfig {
            role: role.name.to_string(),
            env: self.config.policy_env.clone(),
            tenant: lease.tenant_id.to_string(),
            policies_dir: format!("{CONTAINER_INPUT}/{}", pep::POLICIES_DIR),
            cwd: CONTAINER_WORKDIR.to_owned(),
            log_file: format!("{}/{}", pep::CONTAINER_LOG_DIR, pep::LOG_FILE),
            // Las escribe el worker desde `approvals`; `/ak` es de solo lectura para el agente.
            approvals: approved.to_vec(),
            long_tools: self.config.tools.long_tools.for_role(role.name.as_str()),
            r3_credential,
        };
        let path = paths.input.join(pep::CONFIG_FILE);
        let text = serde_json::to_string_pretty(&config).map_err(|e| WorkerError::Workspace {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        std::fs::write(&path, text).map_err(|e| io(&path, e))?;
        // `agent` (otro uid en Linux) escribe el log por el montaje. El archivo se inicializa acá
        // con su encabezado para que un log borrado o truncado falle cerrado en `ak-pep` (RH-18).
        let log = paths.spool.join(pep::LOG_DIR);
        std::fs::create_dir(&log).map_err(|e| io(&log, e))?;
        std::fs::set_permissions(&log, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .map_err(|e| io(&log, e))?;
        let log_file = log.join(pep::LOG_FILE);
        ak_policy::pep::init_log(&log_file).map_err(|e| io(&log_file, e))?;
        std::fs::set_permissions(
            &log_file,
            std::os::unix::fs::PermissionsExt::from_mode(0o666),
        )
        .map_err(|e| io(&log_file, e))?;
        Ok(config)
    }

    /// Cada decisión del PEP de la corrida queda como `policy.decided` (E6-S5). El log lo escribe
    /// el uid del agente: es registro, no control (el bloqueo ya ocurrió); ver ADR-0045.
    ///
    /// El primer `approval_required` que el host revalida se convierte en el pedido de
    /// aprobación (E6-S3, ADR-0047): el hash se recalcula de la entrada y la decisión se repite con
    /// el mismo PDP; si no coinciden (línea forjada o entrada recortada), el pedido se descarta.
    async fn record_pep_decisions(
        &self,
        lease: &Lease,
        correlation_id: CorrelationId,
        paths: &RunPaths,
        redactor: &SandboxEnv,
        approved: &[ak_policy::pep::ApprovedArtifact],
    ) -> Result<PepOutcome, WorkerError> {
        let log = paths.spool.join(pep::LOG_DIR).join(pep::LOG_FILE);
        let records = pep_records(&log);
        // El PEP escribe el comando tal cual, y el agente puede haber tipeado una credencial
        // que vio en claro: el log no queda en el spool y lo que va a `events` se redacta con
        // el redactor de la corrida (invariante 5, QA de E3-S2). `remove_file` no sigue enlaces.
        if let Err(err) = std::fs::remove_file(&log)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo borrar el log del PEP");
        }
        let mut outcome = PepOutcome::default();
        if records.is_empty() {
            return Ok(outcome);
        }
        let engine = ak_policy::PolicyEngine::load_dir(&self.config.policies_dir);
        let mut conn = self.pool.acquire().await?;
        let mut used = std::collections::BTreeSet::new();
        for record in records {
            let Ok(serde_json::Value::Object(mut payload)) = serde_json::to_value(&record) else {
                continue;
            };
            // Auditoría del uso único (ADR-0062): el log es del agente, así que esto no
            // controla nada (lo hizo el PEP); deja a la vista una línea forjada o repetida.
            if let Some(id) = &record.approval_id {
                let usage = if !approved.iter().any(|a| &a.approval_id == id) {
                    "unknown"
                } else if used.insert(id.clone()) {
                    "first"
                } else {
                    "repeated"
                };
                if usage != "first" {
                    tracing::warn!(run_id = %lease.run_id, approval_id = %id, usage, "uso de aprobación en el log del PEP que no es el primero de esta corrida");
                }
                payload.insert("approval_use".into(), usage.into());
            }
            // La entrada ya no hace falta en el log: queda en `approvals` si se pide.
            payload.remove("tool_input");
            payload.insert("source".into(), "sandbox_pep".into());
            payload.insert("run_id".into(), lease.run_id.to_string().into());
            payload.insert("issue_id".into(), lease.issue_id.to_string().into());
            payload.insert("role".into(), lease.role.to_string().into());
            payload.insert("env".into(), self.config.policy_env.clone().into());
            if record.decision == "approval_required" {
                let status = if outcome.request.is_some() {
                    "duplicate".to_owned()
                } else {
                    match &engine {
                        Ok(engine) => match approval_request_from(
                            engine,
                            &record,
                            &lease.role,
                            &self.config.policy_env,
                            &lease.tenant_id.to_string(),
                            self.config.approval_timeout,
                        ) {
                            Ok(mut request) => {
                                // Lo que ve el humano (y el log) va redactado como todo texto
                                // de la corrida (invariante 5); el hash ata la entrada real.
                                // Si un valor redactado cruza la estructura del JSON, la
                                // entrada se muestra como texto redactado (nunca se descarta).
                                request.input = redact_json(redactor, &request.input)
                                    .filter(serde_json::Value::is_object)
                                    .unwrap_or_else(|| {
                                        serde_json::json!({
                                            "ak_redacted": redactor.redact(&request.input.to_string()),
                                        })
                                    });
                                request.subject = redactor.redact(&request.subject);
                                request.confirm_text =
                                    request.confirm_text.map(|c| redactor.redact(&c));
                                outcome.request = Some(request);
                                // La fila aún no existe: la crea el cierre de la corrida si
                                // termina bien (QA de E6-S3 D5). La verdad es `approval.requested`.
                                "revalidated".to_owned()
                            }
                            Err(why) => {
                                tracing::warn!(run_id = %lease.run_id, why, "pedido de aprobación del PEP descartado");
                                format!("discarded:{why}")
                            }
                        },
                        Err(e) => {
                            tracing::error!(run_id = %lease.run_id, error = %e, "políticas del PEP: no se puede revalidar el pedido");
                            "discarded:policies".to_owned()
                        }
                    }
                };
                payload.insert(
                    "approval_request".into(),
                    serde_json::json!({
                        "tool": record.tool,
                        "command": record.subject,
                        "risk_reason": record.risk_reason,
                        "artifact_hash": record.artifact_hash,
                        "status": status,
                    }),
                );
            }
            if record.long_tool.is_some() {
                let status = if outcome.tool.is_some() {
                    "duplicate".to_owned()
                } else {
                    match &engine {
                        Ok(engine) => match long_tool_request_from(
                            engine,
                            &self.config.tools,
                            &record,
                            &lease.role,
                            &self.config.policy_env,
                            &lease.tenant_id.to_string(),
                            &self.spool_ref,
                        ) {
                            Ok((mut request, command)) => {
                                request.command = redactor.redact(&request.command);
                                outcome.tool = Some((request, command));
                                "requested".to_owned()
                            }
                            Err(why) => {
                                tracing::warn!(run_id = %lease.run_id, why, "pedido de herramienta larga del PEP descartado");
                                format!("discarded:{why}")
                            }
                        },
                        Err(e) => {
                            tracing::error!(run_id = %lease.run_id, error = %e, "políticas del PEP: no se puede revalidar la herramienta larga");
                            "discarded:policies".to_owned()
                        }
                    }
                };
                payload.insert(
                    "long_tool_request".into(),
                    serde_json::json!({
                        "name": record.long_tool,
                        "job_ref": record.job_ref,
                        "artifact_hash": record.artifact_hash,
                        "status": status,
                    }),
                );
            }
            let Some(payload) = redact_json(redactor, &serde_json::Value::Object(payload)) else {
                tracing::warn!(run_id = %lease.run_id, "decisión del PEP que no se pudo redactar: se descarta");
                continue;
            };
            ak_store::policies::record_decision(
                &mut conn,
                lease.tenant_id,
                correlation_id,
                payload,
            )
            .await?;
            outcome.recorded += 1;
        }
        Ok(outcome)
    }

    /// Registra la cuota de la corrida (E4-S6, ADR-0033 §1) y devuelve si la cortó la cuota:
    /// entonces el job vuelve a la cola sin consumir intento y lo retiene el hold del rol.
    async fn record_quota(
        &self,
        role: &Role,
        profile_name: &str,
        result: &RunResult,
        lease: &Lease,
        correlation_id: CorrelationId,
    ) -> Result<bool, WorkerError> {
        let Some(provider) = role.profile(profile_name).map(|p| p.spec().provider) else {
            return Ok(false);
        };
        let usage_limit = match &result.outcome {
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at,
                limit_type,
                ..
            }) => Some(UsageLimitSignal {
                resets_at: resets_at.and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0)),
                limit_type: limit_type.clone(),
                notification: result.directive.as_ref().map(|d| match d {
                    RoleDirective::Pause { notification, .. } => notification.text.clone(),
                }),
            }),
            _ => None,
        };
        let deferred = usage_limit.is_some();
        // La cuota es la de la suscripción: una corrida por la API (failover, E4-S7) no la toca
        // ni levanta su hold (ADR-0059 §5).
        if provider != ak_drivers::ProviderKind::Subscription {
            return Ok(deferred);
        }
        // Todos los roles con un perfil del mismo proveedor comparten la cuenta.
        let roles = self
            .roles
            .values()
            .filter(|r| r.profiles.iter().any(|p| p.spec().provider == provider))
            .map(|r| r.name.clone())
            .collect();
        let run = QuotaRun {
            tenant_id: lease.tenant_id,
            role: lease.role.clone(),
            profile: provider.as_str().to_owned(),
            run_id: lease.run_id,
            correlation_id: Some(correlation_id),
            samples: result.usage.quota.clone(),
            usage_limit,
            roles,
        };
        self.scheduler.record_quota(&run).await?;
        Ok(deferred)
    }
}

/// Espera máxima a que se terminen de guardar los checkpoints de una corrida que ya terminó.
const CHECKPOINT_DRAIN: Duration = Duration::from_secs(10);

/// Pregunta de un `AK-STATUS: needs_context` sin motivo, con `allow_needs_human`.
const NEEDS_CONTEXT_FALLBACK: &str = "el agente pidió más contexto sin decir cuál";

/// Guarda cada checkpoint que avisa el arnés (E7-S7) mientras la corrida sigue, hasta que el
/// pedido suelta el emisor. El texto se vuelve a redactar con el redactor de la corrida (L-471)
/// y el `seq` lo lleva esta función: una fila que no entró no deja un hueco. Devuelve cuántos
/// guardó y el texto del último (va al handoff). Un error de la base se loguea y no corta la
/// corrida.
async fn record_checkpoints(
    scheduler: Scheduler,
    lease: Lease,
    redactor: SandboxEnv,
    received: std::sync::mpsc::Receiver<Checkpoint>,
) -> (u32, Option<String>) {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut stored = 0u32;
        let mut last = None;
        while let Ok(checkpoint) = received.recv() {
            let text: String = redactor
                .redact(&checkpoint.text)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(CHECKPOINT_MAX_CHARS)
                .collect();
            let text = text.trim();
            if text.is_empty() {
                continue;
            }
            match runtime.block_on(scheduler.record_checkpoint(&lease, stored + 1, text)) {
                Ok(()) => {
                    stored += 1;
                    last = Some(text.to_owned());
                }
                Err(err) => {
                    tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo guardar el checkpoint");
                }
            }
        }
        (stored, last)
    })
    .await
    .unwrap_or((0, None))
}

/// Espera el aviso del arnés y guarda en `runs` qué matar de la corrida (deuda R2).
async fn record_sandbox(
    pool: PgPool,
    run_id: RunId,
    spawned: std::sync::mpsc::Receiver<SandboxHandle>,
) -> Option<SandboxHandle> {
    let handle = tokio::task::spawn_blocking(move || spawned.recv().ok())
        .await
        .ok()
        .flatten()?;
    let stored = match pool.acquire().await {
        Ok(mut conn) => runs::set_sandbox(&mut conn, run_id, &sandbox_ref(&handle)).await,
        Err(err) => Err(err.into()),
    };
    if let Err(err) = stored {
        // Sin el registro, la recuperación de Docker sigue por la etiqueta del contenedor; en
        // modo host el grupo quedaría sin dueño si además muere el worker.
        tracing::error!(run_id = %run_id, error = %err, "no se pudo guardar el sandbox de la corrida");
    }
    Some(handle)
}

/// Broker de credenciales (E3-S2, ADR-0048), solo si algún rol declara `credentials`: las
/// políticas se cargan y se registran en `policy_versions` (la base exige el digest al emitir) y
/// el proveedor estático (solo desarrollo) lee `AK_CREDENTIALS_DIR` o las `AK_CRED_*`.
async fn build_broker(
    config: &WorkerConfig,
    pool: &PgPool,
    roles: &BTreeMap<String, Arc<Role>>,
    platform_credentials: &[&str],
) -> Result<Option<Arc<ak_broker::Broker>>, WorkerError> {
    let mut names: Vec<&str> = roles
        .values()
        .flat_map(|r| {
            // Toda clave de la API de un perfil: la del failover (ADR-0059) y la del loop
            // propio (ADR-0069).
            r.credentials.iter().map(String::as_str).chain(
                r.profiles
                    .iter()
                    .filter_map(|p| p.spec().api_key_credential.as_deref()),
            )
        })
        .chain(platform_credentials.iter().copied())
        .chain(
            config
                .repos
                .iter()
                .filter_map(|r| r.publish_credential.as_deref()),
        )
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return Ok(None);
    }
    let engine = ak_policy::PolicyEngine::load_dir(&config.policies_dir).map_err(|e| {
        WorkerError::Workspace {
            path: config.policies_dir.display().to_string(),
            message: format!("políticas del broker (AK_POLICIES_DIR): {e}"),
        }
    })?;
    {
        let mut conn = pool.acquire().await?;
        ak_store::policies::record_version(
            &mut conn,
            &policies_git_sha(&config.policies_dir),
            engine.digest(),
            &engine.policy_ids(),
        )
        .await?;
    }
    let provider = match &config.credentials_dir {
        Some(dir) => ak_broker::StaticProvider::from_dir(&names, dir)
            .map_err(|e| WorkerError::Broker(e.to_string()))?,
        None => ak_broker::StaticProvider::from_vars(
            &names,
            config
                .static_credentials
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned())),
        ),
    };
    tracing::info!(
        credentials = ?names,
        static_secrets = provider.len(),
        env = %config.policy_env,
        "broker de credenciales listo"
    );
    let broker = ak_broker::Broker::new(pool.clone(), Arc::new(engine), &config.policy_env)
        .with_publish_credentials(config.repos.iter().filter_map(|r| {
            r.publish_credential
                .as_deref()
                .map(|c| (r.name.as_str(), c))
        }))
        .with_provider(Arc::new(provider));
    Ok(Some(Arc::new(broker)))
}

/// Decisión del worker frente al resultado de comprobar que la CLI Docker corre como proceso no
/// volcable (ADR-0078 §1b).
#[derive(Debug, Clone, PartialEq, Eq)]
enum CliNonDumpableDecision {
    /// Protegido (`0711 root:root`, `fs.suid_dumpable = 0` y `EACCES` real): continuar sin avisos.
    Allow,
    /// `AK_ENV=dev` con protección ausente: emitir un único aviso y continuar.
    Warn(String),
    /// `AK_ENV=prod`/`staging` (o cualquier entorno distinto de `dev`): impedir el arranque.
    Reject(String),
}

fn decide_cli_non_dumpable(
    policy_env: &str,
    image: &str,
    cli_bin: &Path,
    status: &CliNonDumpableStatus,
) -> CliNonDumpableDecision {
    let issues = match status {
        CliNonDumpableStatus::Protected => return CliNonDumpableDecision::Allow,
        CliNonDumpableStatus::Unprotected(issues) => issues,
    };
    let details = issues
        .iter()
        .map(CliNonDumpableIssue::describe)
        .collect::<Vec<_>>()
        .join("; ");
    if policy_env == "dev" {
        CliNonDumpableDecision::Warn(format!(
            "la memoria de la CLI ({}) en la imagen {} es legible por las herramientas del agente \
             en este entorno (AK_ENV=dev): {details}",
            cli_bin.display(),
            image,
        ))
    } else {
        CliNonDumpableDecision::Reject(format!(
            "el binario de la CLI ({}) en la imagen {} no cumple la protección no volcable \
             exigida en AK_ENV={policy_env} (ADR-0078 §1b): {details}",
            cli_bin.display(),
            image,
        ))
    }
}

/// Comando `git` con entorno limpio y sin configuración global ni del sistema para leer el HEAD
/// del directorio de políticas (evita heredar tokens o URLs del entorno del worker).
fn policies_git_sha_command_with(bin: &Path, dir: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(bin);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", "/dev/null");
    cmd.env("XDG_CONFIG_HOME", "/dev/null");
    cmd.env("XDG_CACHE_HOME", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "credential.helper=",
    ]);
    cmd.arg("-C").arg(dir).args(["rev-parse", "HEAD"]);
    cmd.stdin(std::process::Stdio::null());
    cmd
}

/// HEAD del repo que contiene las políticas, o `unknown` si no hay repo o falla `git`
/// (el digest identifica igual lo cargado; a diferencia de `ak-server`, no lee `AK_POLICIES_GIT_SHA`).
fn policies_git_sha(dir: &Path) -> String {
    policies_git_sha_command_with(Path::new("git"), dir)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|sha| sha.trim().to_owned())
        .filter(|sha| sha.len() == 40 || sha.len() == 64)
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Decisión de sesión de una corrida y lo que se deriva de ella.
struct SessionSetup {
    plan: SessionPlan,
    /// Dueña del directorio de trabajo que se reanuda.
    workspace_run: Option<RunId>,
    /// Handoff de la corrida anterior para L2 (solo en una sesión nueva).
    previous_handoff: Option<String>,
}

/// Resultado no aprobado de una solicitud R3 de la corrida anterior (T-10f, H50): sirve para
/// ajustar `next_step` al armar L2 sin reescribir `runs.handoff` (escritura única).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnapprovedOutcome {
    Rejected,
    Expired,
}

impl UnapprovedOutcome {
    const fn from_state(state: ApprovalState) -> Option<Self> {
        match state {
            ApprovalState::Rejected => Some(Self::Rejected),
            ApprovalState::Expired => Some(Self::Expired),
            ApprovalState::Requested
            | ApprovalState::Approved
            | ApprovalState::Superseded
            | ApprovalState::Consumed => None,
        }
    }

    const fn next_step(self) -> &'static str {
        match self {
            Self::Rejected => {
                "la acción R3 solicitada no fue aprobada (rechazada por un humano); no repetirla: \
                 buscar otra vía o explicar el bloqueo"
            }
            Self::Expired => {
                "la acción R3 solicitada no fue aprobada (la solicitud venció sin decisión); no \
                 repetirla: buscar otra vía o explicar el bloqueo"
            }
        }
    }
}

/// El handoff guardado, en JSON compacto y sin los ids (no le sirven al agente). Ya se acotó a
/// 2.000 tokens al guardarlo; si se ajusta `next_step` tras un rechazo o vencimiento R3 (T-10f,
/// H50), se vuelve a acotar con [`ak_drivers::Handoff::fit`].
fn handoff_for_l2(mut handoff: serde_json::Value, unapproved: Option<UnapprovedOutcome>) -> String {
    if let Some(outcome) = unapproved {
        let next_step = outcome.next_step().to_owned();
        if let Ok(mut parsed) = serde_json::from_value::<ak_drivers::Handoff>(handoff.clone()) {
            parsed.next_step = next_step;
            parsed.fit(ak_drivers::HANDOFF_MAX_TOKENS, |text| {
                HeuristicEstimator.estimate(text)
            });
            if let Ok(json) = serde_json::to_value(&parsed) {
                handoff = json;
            }
        } else if let Some(map) = handoff.as_object_mut() {
            map.insert("next_step".to_owned(), serde_json::Value::String(next_step));
        }
    }
    if let Some(map) = handoff.as_object_mut() {
        map.remove("issue_id");
        map.remove("run_id");
    }
    handoff.to_string()
}

fn pins_to_json(pins: &BasePins) -> serde_json::Value {
    let map = pins
        .iter()
        .map(|(name, pin)| {
            let value = match pin {
                BasePin::Pinned(sha) => serde_json::json!({ "pinned": sha }),
                BasePin::Unpinned(detail) => serde_json::json!({ "unpinned": detail }),
            };
            (name.clone(), value)
        })
        .collect();
    serde_json::Value::Object(map)
}

fn pins_from_json(value: &serde_json::Value) -> BasePins {
    let Some(map) = value.as_object() else {
        return BasePins::new();
    };
    map.iter()
        .filter_map(|(name, v)| {
            let pin = match (v.get("pinned"), v.get("unpinned")) {
                (Some(serde_json::Value::String(sha)), None) => BasePin::Pinned(sha.clone()),
                (None, Some(serde_json::Value::String(d))) => BasePin::Unpinned(d.clone()),
                _ => return None,
            };
            Some((name.clone(), pin))
        })
        .collect()
}

pub(crate) fn sandbox_ref(handle: &SandboxHandle) -> SandboxRef {
    match handle {
        SandboxHandle::ProcessGroup(pgid) => SandboxRef::Host { pgid: *pgid },
        SandboxHandle::Container { name, .. } => SandboxRef::Docker {
            container: name.clone(),
        },
    }
}

fn failed_result(kind: FailureKind, usage: RunUsage) -> RunResult {
    RunResult {
        outcome: RunOutcome::Failed(kind),
        session_id: None,
        num_turns: None,
        usage,
        directive: None,
        handoff: None,
        retry: None,
        needs_human: None,
        final_text: None,
        declared: ak_drivers::Declared::default(),
    }
}

fn split(metered: MeteredRun) -> (RunResult, LedgerStatus) {
    let ledger = metered.ledger();
    (metered.into_result(), ledger)
}

/// Fuente del commit a verificar en la forja (E8-S7, E8-S8, T-18b):
/// - Si el repo del verificador coincide con `runs.workspace_repo` de la corrida (repo gestionado
///   por la plataforma), lee directamente `runs.published_commit` de esa corrida sin mirar
///   ventanas ni webhooks; si la corrida no publicó nada, devuelve [`HeadRef::NotPublished`] para
///   fallar enseguida y cerrado.
/// - Para otro repo, o en una corrida sin `workspace_repo`, toma el último `push` firmado de la
///   identidad del agente al repo dentro de la ventana de la corrida (excluyendo pushes ya
///   publicados por la plataforma). Pushes a más de una rama son ambiguos (falla cerrado).
struct AgentPushRef {
    pool: PgPool,
    run_id: RunId,
    workspace_repo: Option<String>,
    grace: Duration,
}

impl HeadRefSource for AgentPushRef {
    fn head_ref<'a>(
        &'a self,
        forge: ak_verifiers::Forge,
        repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<HeadRef, String>> {
        Box::pin(async move {
            let mut conn = self.pool.acquire().await.map_err(|e| e.to_string())?;
            if self
                .workspace_repo
                .as_deref()
                .is_some_and(|w| w.eq_ignore_ascii_case(repo))
            {
                return match runs::published_commit(&mut conn, self.run_id)
                    .await
                    .map_err(|e| e.to_string())?
                {
                    Some(sha) => Ok(HeadRef::Pushed(sha)),
                    None => Ok(HeadRef::NotPublished),
                };
            }
            let pushes = verifications::agent_pushes(
                &mut conn,
                self.run_id,
                forge.source(),
                repo,
                self.grace,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok(head_ref_from(&pushes))
        })
    }

    fn pushed_commits<'a>(
        &'a self,
        repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let mut conn = self.pool.acquire().await.map_err(|e| e.to_string())?;
            verifications::agent_push_commits(&mut conn, self.run_id, repo, self.grace)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

fn parse_risk(risk: &str) -> Option<RiskClass> {
    match risk {
        "R0" => Some(RiskClass::R0),
        "R1" => Some(RiskClass::R1),
        "R2" => Some(RiskClass::R2),
        "R3" => Some(RiskClass::R3),
        _ => None,
    }
}

/// Un check requerido atado a una app propia de la plataforma lo puede crear el agente con su
/// token (`checks:write`): no ata nada, así que el rol no arranca (E8-S8).
fn reject_self_app_checks(
    path: &Path,
    specs: &[VerifierSpec],
    self_app_ids: &[u64],
) -> Result<(), WorkerError> {
    for spec in specs {
        if let VerifierSpec::GithubChecks {
            name,
            required_checks,
            ..
        } = spec
            && let Some(check) = required_checks
                .iter()
                .find(|c| c.app_id.is_some_and(|id| self_app_ids.contains(&id)))
        {
            return Err(WorkerError::Roles {
                path: path.display().to_string(),
                message: format!(
                    "{name}: el check requerido {:?} está atado a la app {} de la plataforma \
                     (AK_GITHUB_SELF_APP_IDS): el agente podría crearlo",
                    check.name,
                    check.app_id.unwrap_or_default()
                ),
            });
        }
    }
    Ok(())
}

/// Rechaza al arrancar (T-18b H2, ADR-0074 §5.5) un verificador de CI (`github_checks`,
/// `gitlab_checks`) o `diff` cuyo `repo` coincide con una clave del registro de repos salvo por
/// mayúsculas. Evita diferencias silenciosas de capitalización entre el registro y los roles (y
/// sus brazos de experimento, que heredan `[[verifiers]]` del rol).
fn check_verifier_repo_casing(
    roles_dir: &Path,
    verifier_specs: &BTreeMap<String, Vec<VerifierSpec>>,
    repos: &ak_policy::repos::RepoRegistry,
) -> Result<(), WorkerError> {
    for (role_name, specs) in verifier_specs {
        for spec in specs {
            let (verifier_name, verifier_repo) = match spec {
                VerifierSpec::GithubChecks { name, repo, .. }
                | VerifierSpec::GitlabChecks { name, repo, .. } => (name.as_str(), repo.as_str()),
                VerifierSpec::Diff {
                    name,
                    repo: Some(repo),
                    ..
                } => (name.as_str(), repo.as_str()),
                VerifierSpec::Command { .. }
                | VerifierSpec::Diff { repo: None, .. }
                | VerifierSpec::Canary { .. }
                | VerifierSpec::Findings { .. } => continue,
            };
            if let Some(entry) = repos
                .iter()
                .find(|e| e.name != verifier_repo && e.name.eq_ignore_ascii_case(verifier_repo))
            {
                return Err(WorkerError::Roles {
                    path: roles_dir.display().to_string(),
                    message: format!(
                        "el rol {role_name:?} declara el verificador {verifier_name:?} con repo \
                         {verifier_repo:?}, que solo difiere por mayúsculas de {:?} en el registro \
                         de repos",
                        entry.name
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Comprueba al arrancar (H2) que `AK_GITHUB_API_URL` es válida y que su host corresponde al
/// origen `https://` de todo repositorio registrado con `publish_credential` (loopback, mismo
/// host o `api.` + host del origen). Así se rechaza una configuración incompatible antes de
/// publicar ninguna rama.
fn check_publish_forge_hosts(
    github_api_url: &str,
    repos: &ak_policy::repos::RepoRegistry,
) -> Result<(), WorkerError> {
    let api_host =
        ak_verifiers::forge::validate_base_url(github_api_url).map_err(WorkerError::Github)?;
    for entry in repos.iter() {
        if entry.publish_credential.is_none() {
            continue;
        }
        if let ak_policy::repos::RepoOrigin::Https(origin_url) = &entry.origin
            && !ak_verifiers::forge::api_host_matches_origin(&api_host, origin_url)
        {
            return Err(WorkerError::Github(format!(
                "el host de AK_GITHUB_API_URL ({api_host}) no corresponde al origen del repositorio {}",
                entry.name
            )));
        }
    }
    Ok(())
}

/// La credencial de publicación de un repositorio la emite el broker solo en el host para
/// publicar (`issue_for_publish`): si algún rol o brazo de experimento la declara en `credentials`,
/// como `api_key_credential` de alguno de sus perfiles, en un verificador `canary` o en `[merge]`,
/// el worker no arranca (ADR-0074 §1, T-16a/T-16b).
fn check_publish_credentials(
    roles_dir: &Path,
    roles: &BTreeMap<String, Arc<Role>>,
    variants: &BTreeMap<(String, String), Variant>,
    verifier_specs: &BTreeMap<String, Vec<VerifierSpec>>,
    merge_specs: &BTreeMap<String, ak_verifiers::merge::MergeSpec>,
    repos: &ak_policy::repos::RepoRegistry,
) -> Result<(), WorkerError> {
    let check_one = |subject: String,
                     role: &Role,
                     repo_name: &str,
                     cred: &str|
     -> Result<(), WorkerError> {
        if role_credentials(role).contains(cred) {
            return Err(WorkerError::Roles {
                path: roles_dir.display().to_string(),
                message: format!(
                    "{subject} declara la credencial {cred:?}, reservada como publish_credential \
                         del repo {repo_name:?} (ADR-0074 §1)"
                ),
            });
        }
        Ok(())
    };
    for repo in repos.iter() {
        let Some(cred) = repo.publish_credential.as_deref() else {
            continue;
        };
        for role in roles.values() {
            check_one(
                format!("el rol {:?}", role.name),
                role.as_ref(),
                &repo.name,
                cred,
            )?;
        }
        for ((role_name, arm), variant) in variants {
            check_one(
                format!("el rol {role_name:?} (brazo {arm:?})"),
                variant.role.as_ref(),
                &repo.name,
                cred,
            )?;
        }
        for (role_name, specs) in verifier_specs {
            for spec in specs {
                if let VerifierSpec::Canary { credential, .. } = spec
                    && credential == cred
                {
                    return Err(WorkerError::Roles {
                        path: roles_dir.display().to_string(),
                        message: format!(
                            "el rol {role_name:?} declara la credencial {cred:?} en un verificador \
                             canary, reservada como publish_credential del repo {:?} (ADR-0074 §1)",
                            repo.name
                        ),
                    });
                }
            }
        }
        for (role_name, spec) in merge_specs {
            if spec.credential == cred {
                return Err(WorkerError::Roles {
                    path: roles_dir.display().to_string(),
                    message: format!(
                        "el rol {role_name:?} declara la credencial {cred:?} en [merge], \
                         reservada como publish_credential del repo {:?} (ADR-0074 §1)",
                        repo.name
                    ),
                });
            }
        }
    }
    Ok(())
}

/// RH-17 (criterio 5): la operación de merge exige la credencial dedicada `github-merge`,
/// distinta de `publish_credential` y nunca declarada en los roles/sandbox del agente ni en un
/// verificador `canary`.
fn check_merge_credentials(
    roles_dir: &Path,
    roles: &BTreeMap<String, Arc<Role>>,
    variants: &BTreeMap<(String, String), Variant>,
    verifier_specs: &BTreeMap<String, Vec<VerifierSpec>>,
    merge_specs: &BTreeMap<String, ak_verifiers::merge::MergeSpec>,
    repos: &ak_policy::repos::RepoRegistry,
) -> Result<(), WorkerError> {
    let merge_cred = ak_verifiers::merge::MERGE_CREDENTIAL_NAME;
    for (role_name, spec) in merge_specs {
        if spec.credential != merge_cred {
            return Err(WorkerError::Roles {
                path: roles_dir.display().to_string(),
                message: format!(
                    "el rol {role_name:?} declara [merge] credential = {:?}, pero el merge exige \
                     la credencial dedicada {merge_cred:?} (RH-17)",
                    spec.credential
                ),
            });
        }
    }
    for (role_name, specs) in verifier_specs {
        for spec in specs {
            if let VerifierSpec::Canary { credential, .. } = spec
                && credential == merge_cred
            {
                return Err(WorkerError::Roles {
                    path: roles_dir.display().to_string(),
                    message: format!(
                        "el rol {role_name:?} declara la credencial {merge_cred:?} en un \
                         verificador canary, pero {merge_cred:?} está reservada exclusivamente \
                         para [merge] (RH-17)"
                    ),
                });
            }
        }
    }
    for repo in repos.iter() {
        if repo.publish_credential.as_deref() == Some(merge_cred) {
            return Err(WorkerError::Roles {
                path: roles_dir.display().to_string(),
                message: format!(
                    "el repo {:?} declara publish_credential = {merge_cred:?}, pero {merge_cred:?} \
                     está reservada exclusivamente para [merge] (RH-17)",
                    repo.name
                ),
            });
        }
    }
    for role in roles.values() {
        if role_credentials(role).contains(merge_cred) {
            return Err(WorkerError::Roles {
                path: roles_dir.display().to_string(),
                message: format!(
                    "el rol {:?} declara la credencial {merge_cred:?}, reservada exclusivamente \
                     para [merge] (RH-17)",
                    role.name
                ),
            });
        }
    }
    for ((role_name, arm), variant) in variants {
        if role_credentials(&variant.role).contains(merge_cred) {
            return Err(WorkerError::Roles {
                path: roles_dir.display().to_string(),
                message: format!(
                    "el rol {role_name:?} (brazo {arm:?}) declara la credencial {merge_cred:?}, \
                     reservada exclusivamente para [merge] (RH-17)",
                ),
            });
        }
    }
    Ok(())
}

/// Ningún rol ni brazo de experimento puede arrancar con una credencial (`credentials` o
/// `api_key_credential` de un perfil) cuyo `ttl_secs` en el catálogo sea menor que el tope de
/// tiempo de su corrida (H18, RH-06, ADR-0048).
///
/// La base acota toda emisión a `least(now() + ttl_secs, started_at + run_max, now() + 60 min)`
/// y `credential_catalog` restringe `ttl_secs <= MAX_TTL_SECS` (3600 s), así que un rol con
/// credenciales y tope mayor a 3600 s nunca puede cumplir la regla. Las credenciales que no están
/// aún en el catálogo mantienen el comportamiento actual (arranca y el broker niega con
/// `unknown_credential` al emitir), salvo que el tope ya supere el límite del broker.
async fn check_credential_ttls(
    config: &WorkerConfig,
    pool: &PgPool,
    roles: &BTreeMap<String, Arc<Role>>,
    variants: &BTreeMap<(String, String), Variant>,
) -> Result<(), WorkerError> {
    let any_credentials = roles
        .values()
        .map(Arc::as_ref)
        .chain(variants.values().map(|v| v.role.as_ref()))
        .any(|role| !role_credentials(role).is_empty());
    if !any_credentials {
        return Ok(());
    }
    let catalog: BTreeMap<String, i32> = {
        let mut conn = pool.acquire().await?;
        ak_store::credentials::catalog_list(&mut conn)
            .await?
            .into_iter()
            .map(|entry| (entry.name, entry.ttl_secs))
            .collect()
    };
    validate_credential_ttls(
        &config.roles_dir,
        config.default_run_timeout,
        roles,
        variants,
        &catalog,
    )
}

fn validate_credential_ttls(
    roles_dir: &Path,
    default_run_timeout: Duration,
    roles: &BTreeMap<String, Arc<Role>>,
    variants: &BTreeMap<(String, String), Variant>,
    catalog_ttls: &BTreeMap<String, i32>,
) -> Result<(), WorkerError> {
    let max_broker_ttl = Duration::from_secs(u64::from(ak_broker::MAX_TTL_SECS));
    let check_one = |subject: String, role: &Role| -> Result<(), WorkerError> {
        let creds = role_credentials(role);
        if creds.is_empty() {
            return Ok(());
        }
        let run_max = role.run_timeout.unwrap_or(default_run_timeout);
        let run_max_secs = run_max.as_secs();
        for cred_name in creds {
            if run_max > max_broker_ttl {
                let catalog_note = catalog_ttls
                    .get(cred_name)
                    .map(|ttl| format!(" (en el catálogo tiene ttl_secs = {ttl} s)"))
                    .unwrap_or_default();
                return Err(WorkerError::Roles {
                    path: roles_dir.display().to_string(),
                    message: format!(
                        "{subject} declara la credencial {cred_name:?}{catalog_note}, pero el tope \
                         de corrida es {run_max_secs} s y supera el límite máximo del broker \
                         ({} s): bajar run_timeout_secs del rol o AK_RUN_TIMEOUT_SECS a <= {} s \
                         (H18, ADR-0048)",
                        ak_broker::MAX_TTL_SECS,
                        ak_broker::MAX_TTL_SECS
                    ),
                });
            }
            let Some(&raw_ttl) = catalog_ttls.get(cred_name) else {
                continue;
            };
            let ttl_secs = u64::try_from(raw_ttl).unwrap_or(0);
            if Duration::from_secs(ttl_secs) < run_max {
                return Err(WorkerError::Roles {
                    path: roles_dir.display().to_string(),
                    message: format!(
                        "{subject} declara la credencial {cred_name:?} con ttl_secs = {raw_ttl} s, \
                         menor que el tope de corrida de {run_max_secs} s: subir ttl_secs en el \
                         catálogo (hasta {} s) o bajar run_timeout_secs del rol / \
                         AK_RUN_TIMEOUT_SECS (H18, ADR-0048)",
                        ak_broker::MAX_TTL_SECS
                    ),
                });
            }
        }
        Ok(())
    };
    for role in roles.values() {
        check_one(format!("el rol {:?}", role.name), role.as_ref())?;
    }
    for ((role_name, arm), variant) in variants {
        check_one(
            format!("el rol {role_name:?} (brazo {arm:?})"),
            variant.role.as_ref(),
        )?;
    }
    Ok(())
}

fn head_ref_from(pushes: &[verifications::AgentPush]) -> HeadRef {
    match pushes {
        [] => HeadRef::Missing,
        [push] => HeadRef::Pushed(push.after.clone()),
        many => HeadRef::Ambiguous(many.iter().map(|p| p.git_ref.clone()).collect()),
    }
}

const RECORD_PUBLISHED_COMMIT_ATTEMPTS: u32 = 4;
const RECORD_PUBLISHED_COMMIT_RETRY_BASE: Duration = Duration::from_millis(150);

/// Registra `runs.published_commit` exigiendo el lease vivo de `(run_id, worker_id)` con
/// reintentos cortos ante fallas pasajeras de Postgres (H8, H9). Si persiste el error, lo propaga
/// sin bloquear el issue (el siguiente intento volverá a publicar el mismo commit de forma
/// idempotente y lo registrará).
async fn record_published_commit_with_retry(
    pool: &PgPool,
    run_id: RunId,
    worker_id: &str,
    commit: &str,
) -> Result<bool, StoreError> {
    for attempt in 1..=RECORD_PUBLISHED_COMMIT_ATTEMPTS {
        let res = match pool.acquire().await {
            Ok(mut conn) => {
                runs::record_published_commit(&mut conn, run_id, worker_id, commit).await
            }
            Err(err) => Err(StoreError::from(err)),
        };
        match res {
            Ok(recorded) => return Ok(recorded),
            Err(err) if attempt < RECORD_PUBLISHED_COMMIT_ATTEMPTS => {
                tracing::warn!(
                    run_id = %run_id,
                    attempt,
                    error = %err,
                    "falló el registro de runs.published_commit; se reintenta"
                );
                tokio::time::sleep(RECORD_PUBLISHED_COMMIT_RETRY_BASE.saturating_mul(attempt))
                    .await;
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("el bucle 1..=RECORD_PUBLISHED_COMMIT_ATTEMPTS siempre retorna")
}

enum PrePublishScan {
    Skipped,
    BranchMovedSinceSave {
        repo: String,
        branch: String,
        commit: String,
    },
    Clean(secret_scan::CleanScan),
    Found(secret_scan::ScanReport),
    Cancelled,
    Failed {
        repo: String,
        branch: String,
        code: &'static str,
    },
}

fn secret_scan_clean_check(clean: &secret_scan::CleanScan) -> CheckResult {
    CheckResult::pass(
        "secret_scan",
        "secret_scan",
        serde_json::json!({
            "repo": clean.repo,
            "branch": clean.branch,
            "commit": clean.commit,
            "base_commit": clean.base_commit,
        }),
    )
}

fn secret_scan_found_check(report: &secret_scan::ScanReport) -> CheckResult {
    CheckResult::fail(
        "secret_scan",
        "secret_scan",
        FailReason::SecretDetected,
        serde_json::json!({
            "repo": report.repo,
            "branch": report.branch,
            "commit": report.commit,
            "base_commit": report.base_commit,
            "classes": report.classes,
            "total_findings": report.total_findings,
            "truncated": report.truncated,
            "findings": report.findings,
        }),
    )
}

fn secret_scan_failed_check(repo: &str, branch: &str, code: &str) -> CheckResult {
    CheckResult::fail(
        "secret_scan",
        "secret_scan",
        FailReason::SecretScanFailed,
        serde_json::json!({
            "repo": repo,
            "branch": branch,
            "error": code,
        }),
    )
}

enum PrePublishPush {
    Published {
        push: repo_publish::PublishOutcome,
        pr: PublishedPr,
    },
    Halted {
        published_commit: Option<String>,
    },
    LeaseLost {
        published_commit: Option<String>,
    },
    Failed(PushFailure),
}

struct PushFailure {
    repo: String,
    branch: String,
    commit: String,
    code: String,
    attempts: u32,
    pr_number: Option<u64>,
    commit_published: bool,
}

fn publish_passed_check(outcome: &repo_publish::PublishOutcome, pr: &PublishedPr) -> CheckResult {
    let mut evidence = serde_json::json!({
        "repo": outcome.repo,
        "branch": outcome.branch,
        "commit": outcome.commit,
        "attempts": outcome.attempts,
        "already_up_to_date": outcome.already_up_to_date,
    });
    match pr {
        PublishedPr::Created {
            number,
            fingerprint,
        } => {
            evidence["pr"] = serde_json::json!(number);
            evidence["pr_action"] = serde_json::json!("created");
            evidence["pr_fingerprint"] = serde_json::json!(fingerprint);
        }
        PublishedPr::Reused {
            number,
            fingerprint,
        } => {
            evidence["pr"] = serde_json::json!(number);
            evidence["pr_action"] = serde_json::json!("reused");
            evidence["pr_fingerprint"] = serde_json::json!(fingerprint);
        }
        PublishedPr::SkippedLocalOrigin => {
            evidence["pr_action"] = serde_json::json!("skipped_local_origin");
        }
    }
    CheckResult::pass("publish", "publish", evidence)
}

fn publish_failed_check(failure: &PushFailure) -> CheckResult {
    let mut evidence = serde_json::json!({
        "repo": failure.repo,
        "branch": failure.branch,
        "commit": failure.commit,
        "error": failure.code,
        "attempts": failure.attempts,
    });
    if let Some(pr) = failure.pr_number {
        evidence["pr"] = serde_json::json!(pr);
    }
    CheckResult::fail("publish", "publish", FailReason::PushFailed, evidence)
}

fn sanitize_pr_code(raw: &str) -> String {
    let clean = sanitize_push_code(raw);
    if clean.starts_with("pr_") {
        clean
    } else {
        "pr_open_failed".to_owned()
    }
}

fn sanitize_push_code(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        raw.to_owned()
    } else {
        "publish_error".to_owned()
    }
}

#[cfg(test)]
mod push_ref_tests {
    use super::*;

    #[test]
    fn pushes_to_two_branches_are_ambiguous() {
        let push = |git_ref: &str, after: &str| verifications::AgentPush {
            git_ref: git_ref.into(),
            after: after.into(),
        };
        assert_eq!(head_ref_from(&[]), HeadRef::Missing);
        assert_eq!(
            head_ref_from(&[push("refs/heads/a", "1")]),
            HeadRef::Pushed("1".into())
        );
        assert_eq!(
            head_ref_from(&[push("refs/heads/a", "1"), push("refs/heads/b", "2")]),
            HeadRef::Ambiguous(vec!["refs/heads/a".into(), "refs/heads/b".into()])
        );
    }
}

/// Late el lease de la verificación cada `interval` hasta que la abortan. Si se perdió, corta
/// los verificadores en curso (`lost`, E8-S8); el veredicto tardío igual lo descarta
/// `record_verification`.
async fn verification_heartbeat_loop(
    scheduler: Scheduler,
    lease: Lease,
    interval: Duration,
    lost: CancelFlag,
) {
    loop {
        tokio::time::sleep(interval).await;
        match scheduler.heartbeat_verification(&lease).await {
            Ok(Heartbeat::Extended { .. }) => {}
            Ok(Heartbeat::Lost) => {
                tracing::warn!(run_id = %lease.run_id, "latido de verificación: lease perdido, se cortan los verificadores");
                lost.cancel();
                return;
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "latido de verificación con error; se reintenta");
            }
        }
    }
}

/// Sondea la parada de emergencia del tenant durante una corrida viva (T-13a, ADR-0075 §5).
/// Consulta **antes** del primer `sleep` para cerrar la ventana inmediata tras el lanzamiento.
/// Un error transitorio de la base se registra y se reintenta en la vuelta siguiente, sin cortar.
pub(crate) async fn halt_watch_loop(
    pool: PgPool,
    tenant_id: TenantId,
    interval: Duration,
    halt_cancel: CancelFlag,
) {
    loop {
        match pool.acquire().await {
            Ok(mut conn) => match ak_store::platform_halts::is_halted(&mut conn, tenant_id).await {
                Ok(true) => {
                    tracing::warn!(tenant_id = %tenant_id, "parada de emergencia detectada: se corta la corrida viva");
                    halt_cancel.cancel();
                    return;
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(tenant_id = %tenant_id, error = %err, "error al consultar la parada de emergencia; se reintenta");
                }
            },
            Err(err) => {
                tracing::error!(tenant_id = %tenant_id, error = %err, "no se pudo obtener conexión para consultar la parada de emergencia; se reintenta");
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// Late cada `interval`. Si el lease se perdió, aborta la corrida (`cancel`) y no cierra el
/// job: lo resuelve el reaper con quien lo tenga ahora.
async fn heartbeat_loop(
    scheduler: Scheduler,
    lease: Lease,
    interval: Duration,
    cancel: CancelFlag,
) {
    loop {
        tokio::time::sleep(interval).await;
        match scheduler.heartbeat(&lease).await {
            Ok(Heartbeat::Extended { .. }) => {}
            Ok(Heartbeat::Lost) => {
                tracing::warn!(run_id = %lease.run_id, "heartbeat: lease perdido, se aborta la corrida");
                cancel.cancel();
                return;
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "heartbeat con error; se reintenta");
            }
        }
    }
}

/// Cómo cierra el job según el resultado del driver (ADR-0018). Lo que no es culpa del
/// agente (tope de tiempo, cuota, login, lanzamiento) vuelve por el camino de
/// infraestructura, sin pasar por verificadores ni contar intento del issue.
pub fn job_outcome_for(outcome: &RunOutcome) -> JobOutcome {
    match outcome {
        RunOutcome::Completed | RunOutcome::MaxTurns => JobOutcome::Completed,
        RunOutcome::AbortedBudget => JobOutcome::AbortedBudget,
        RunOutcome::Failed(kind) => match kind {
            FailureKind::Timeout { .. }
            | FailureKind::Cancelled { .. }
            | FailureKind::Spawn { .. }
            | FailureKind::DriverPanic { .. }
            | FailureKind::NotLoggedIn { .. }
            | FailureKind::RateLimited { .. } => JobOutcome::InfraFailure,
            // Sin intento ni breaker: lo retiene el hold de cuota (E4-S6, ADR-0035 §2).
            FailureKind::UsageLimit { .. } => JobOutcome::QuotaDeferred,
            // El agente excedió la memoria del sandbox: cuenta intento (no se reintenta gratis).
            FailureKind::OutOfMemory { .. }
            | FailureKind::Api { .. }
            | FailureKind::Execution { .. }
            | FailureKind::CorruptOutput { .. }
            | FailureKind::MissingResult { .. } => JobOutcome::Failed,
        },
    }
}

/// Breakpoints de cache del perfil (ADR-0006) como política del compilador de contexto. La CLI
/// devuelve el Null Object: prefijo plano, sin marcas.
struct ProfileBreakpoints(&'static dyn CacheBreakpoints);

impl BreakpointPolicy for ProfileBreakpoints {
    fn breakpoint(&self, layer: Layer) -> Option<CacheTtl> {
        self.0.breakpoint(match layer {
            Layer::L0 => PromptLayer::L0,
            Layer::L1 => PromptLayer::L1,
            Layer::L2 => PromptLayer::L2,
        })
    }
}

/// Resultado de una herramienta larga para L2 (E3-S4, ADR-0057): estado, código de salida y el
/// resumen de RTK, nunca el log completo (va por `log_ref` y `rtk recall`).
pub fn tool_result_text(t: &tool_jobs::ToolJobRecord) -> String {
    let mut text = format!(
        "Herramienta larga {} ({}): {}\n",
        t.job_ref, t.name, t.command
    );
    let duration = match (t.started_at, t.ended_at) {
        (Some(start), Some(end)) => format!(", duró {} s", (end - start).num_seconds().max(0)),
        _ => String::new(),
    };
    let status = match t.state {
        tool_jobs::ToolJobState::Completed => match t.exit_code {
            Some(code) => format!("terminó con código de salida {code}{duration}"),
            None => format!("terminó sin código de salida{duration}"),
        },
        tool_jobs::ToolJobState::TimedOut => format!(
            "se cortó al vencer su plazo de {} s, sin código de salida",
            t.timeout_secs
        ),
        tool_jobs::ToolJobState::Lost => {
            "se perdió (el worker no informó a tiempo); no se sabe si terminó".to_owned()
        }
        tool_jobs::ToolJobState::Failed => "no se pudo lanzar".to_owned(),
        tool_jobs::ToolJobState::Queued | tool_jobs::ToolJobState::Running => {
            "sigue corriendo".to_owned()
        }
    };
    text.push_str(&format!("Estado: {} ({status}).\n", t.state.as_db()));
    if let Some(detail) = t.detail.as_deref().filter(|d| !d.is_empty()) {
        text.push_str(&format!("Detalle: {detail}\n"));
    }
    match t.summary.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(summary) => {
            text.push_str(&format!(
                "Resumen de la salida ({} líneas, filtrado por RTK en el sandbox):\n{}\n",
                t.summary_lines.unwrap_or(0),
                summary.trim_end()
            ));
        }
        None => text.push_str("Sin salida resumida.\n"),
    }
    if t.log_ref.is_some() {
        let truncated = if t.log_truncated == Some(true) {
            " (recortado en origen)"
        } else {
            ""
        };
        text.push_str(&format!(
            "El log completo{truncated} no está en este contexto: GET /v1/tool-jobs/{}/log",
            t.id
        ));
        if let Some(hash) = &t.recall_hash {
            text.push_str(&format!(" o, dentro del sandbox, `rtk recall {hash}`"));
        }
        text.push_str(".\n");
    }
    text
}

fn requeue_text(reason: issues::RequeueReason) -> String {
    match reason {
        issues::RequeueReason::ApprovalGranted => "aprobación concedida",
        issues::RequeueReason::RecoverableFailure => "falla recuperable del intento anterior",
        issues::RequeueReason::Reset => "reinicio del issue",
        issues::RequeueReason::Reopen => "reapertura por un humano",
        issues::RequeueReason::ToolCompleted => "terminó la herramienta larga que pediste",
        issues::RequeueReason::PlatformHalted => {
            "verificación interrumpida por parada de emergencia"
        }
    }
    .to_owned()
}

fn first_profile(role: &Role) -> &Profile {
    role.profiles
        .first()
        .expect("la fábrica rechaza roles sin perfiles")
}

/// El rol declara `name` con el proveedor `anthropic_api` (E4-S7).
fn is_api_profile(role: &Role, name: &str) -> bool {
    role.profile(name)
        .is_some_and(|p| p.spec().is_failover_api())
}

/// Credencial con la clave de la API si la corrida usa el perfil API del rol (E4-S7).
fn api_key_credential<'a>(role: &'a Role, profile_name: &str) -> Option<&'a String> {
    role.profile(profile_name)
        .filter(|p| p.spec().provider == ak_drivers::ProviderKind::AnthropicApi)
        .and_then(|p| p.spec().api_key_credential.as_ref())
}

/// Políticas de failover a publicar (E4-S7, ADR-0059): con `critical_to_api`, una por rol
/// cargado (perfil API o `None`, que deja el motivo `no_api_profile`); apagado, ninguna.
fn failover_policies(
    policy: ak_domain::FailoverPolicy,
    roles: &BTreeMap<String, Arc<Role>>,
) -> Vec<ak_store::failover::RoleFailoverPolicy> {
    if !policy.critical_to_api {
        return Vec::new();
    }
    roles
        .values()
        .map(|role| ak_store::failover::RoleFailoverPolicy {
            role: role.name.clone(),
            api_profile: role.api_profile().map(|p| p.spec().name.clone()),
            max_runs_per_hold: policy.max_runs_per_hold,
        })
        .collect()
}

/// Rol de un brazo de experimento (E13-S2): el TOML del rol con los `overrides` del brazo,
/// cargado con la fábrica y el compilador de siempre.
struct Variant {
    role: Arc<Role>,
    context: (RoleContext, PinnedL0),
}

/// Carga cada brazo que no es `control` del experimento activo del rol. Falla si un brazo cambia
/// L0 sin declararlo (`changes_l0`) o lo declara sin cambiarlo: L0 sigue siendo una por rol y
/// brazo, y que un brazo parta el cache del rol queda explícito (ADR-0025, ADR-0064).
fn load_variants(
    factory: &ProfileFactory,
    compiler: &ContextCompiler,
    path: &Path,
    base_role: &Role,
    base: &PinnedL0,
    spec: &experiments::ExperimentSpec,
) -> Result<Vec<(String, Variant)>, WorkerError> {
    let invalid = |message: String| WorkerError::Roles {
        path: path.display().to_string(),
        message: format!("experimento {:?}: {message}", spec.id),
    };
    let src = std::fs::read_to_string(path).map_err(|e| invalid(e.to_string()))?;
    let skills_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(ak_context::SKILLS_DIR);
    let mut out = Vec::new();
    for arm in spec
        .arms
        .iter()
        .filter(|a| a.name != ak_domain::experiment::CONTROL_ARM)
    {
        let merged = experiments::apply_overrides(&src, &arm.overrides)
            .map_err(|e| invalid(format!("brazo {:?}: {e}", arm.name)))?;
        let origin = format!("{}#{}:{}", path.display(), spec.id, arm.name);
        let role = factory.load_role_str(&merged, &origin)?;
        // Un brazo no da más de lo que el rol ya tiene (QA E13-S2): herramientas y credenciales
        // salen del rol revisado por PR; un brazo solo las acota.
        if let Some(extra) = beyond(&role_tools(&role), &role_tools(base_role)) {
            return Err(invalid(format!(
                "el brazo {:?} agrega la herramienta {extra:?}, que el rol no tiene",
                arm.name
            )));
        }
        if let Some(extra) = beyond(&role_credentials(&role), &role_credentials(base_role)) {
            return Err(invalid(format!(
                "el brazo {:?} pide la credencial {extra:?}, que el rol no pide",
                arm.name
            )));
        }
        let context = RoleContext::parse_with_skills(&merged, &origin, Some(&skills_dir))?;
        let pinned = compiler.check_role(&context)?;
        let changed = pinned.hash != base.hash;
        if changed != arm.changes_l0 {
            return Err(invalid(format!(
                "el brazo {:?} {} L0 (hash {} contra {} del rol) y declara changes_l0 = {}",
                arm.name,
                if changed { "cambia" } else { "no cambia" },
                pinned.hash,
                base.hash,
                arm.changes_l0
            )));
        }
        tracing::info!(
            role = %role.name,
            experiment = %spec.id,
            arm = %arm.name,
            l0_hash = %pinned.hash,
            changes_l0 = changed,
            "brazo de experimento cargado"
        );
        out.push((
            arm.name.clone(),
            Variant {
                role: Arc::new(role),
                context: (context, pinned),
            },
        ));
    }
    Ok(out)
}

fn role_tools(role: &Role) -> BTreeSet<&str> {
    role.profiles
        .iter()
        .flat_map(|p| p.spec().tools.iter().map(String::as_str))
        .collect()
}

/// Credenciales que una corrida del rol puede pedir al broker: las del rol y las claves de la
/// API de sus perfiles.
fn role_credentials(role: &Role) -> BTreeSet<&str> {
    role.credentials
        .iter()
        .map(String::as_str)
        .chain(
            role.profiles
                .iter()
                .filter_map(|p| p.spec().api_key_credential.as_deref()),
        )
        .collect()
}

fn beyond(variant: &BTreeSet<&str>, base: &BTreeSet<&str>) -> Option<String> {
    variant.difference(base).next().map(|s| (*s).to_owned())
}

fn role_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, WorkerError> {
    let err = |message: String| WorkerError::Roles {
        path: dir.display().to_string(),
        message,
    };
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| err(e.to_string()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    files.sort();
    Ok(files)
}

fn load_prices(path: &Path, version: &str) -> Result<PriceTable, WorkerError> {
    let err = |message: String| WorkerError::Prices {
        path: path.display().to_string(),
        message,
    };
    let source = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
    let version = PriceVersion::new(version).map_err(|e| err(e.to_string()))?;
    PriceTable::parse(&source, version).map_err(|e| err(e.to_string()))
}

/// Lo que la corrida recibe por fuera del prompt: las credenciales del broker (E3-S2) y las
/// aprobaciones humanas vigentes del issue que el PEP acepta por hash (E6-S3).
/// Lo que el wake suma a L2 además del issue y su handoff.
struct WakeExtras<'a> {
    /// La herramienta larga que despertó este job (E3-S4).
    previous_tool: Option<&'a tool_jobs::ToolJobRecord>,
    /// Aprobaciones R3 reclamadas por esta corrida (E6-S3).
    claimed: &'a [approvals::ApprovalRecord],
    /// Memoria del rol en el proyecto (E10-S5).
    memory_run: Option<&'a memory::MemoryRun>,
}

struct Grants<'a> {
    credentials: SandboxEnv,
    has_r3_credential: bool,
    approved: &'a [ak_policy::pep::ApprovedArtifact],
    /// Base de `rtk recall` de la herramienta larga que despertó esta corrida (E3-S4): se monta
    /// en la ruta por defecto de la imagen (solo en docker).
    recall_db: Option<std::path::PathBuf>,
    /// Plan de herramientas del perfil de la corrida (E10-S3): `--tools`/`--allowedTools` y
    /// `context.json`.
    tool_plan: &'a ToolPlan,
    /// El perfil de la corrida es del loop propio (ADR-0069): PEP en el host también en modo host.
    own_loop: bool,
    /// Memoria del rol (E10-S5): instantánea de solo lectura y outbox.
    memory: Option<&'a memory::MemoryRun>,
    /// `paths.workdir` ya fue creado y poblado por `repo::prepare_run_workspace` (T-08).
    workdir_prepared: bool,
}

/// Lo que dejó el PEP de una corrida: decisiones registradas y, si hubo, el pedido de
/// aprobación revalidado en el host.
#[derive(Debug, Default)]
struct PepOutcome {
    recorded: usize,
    request: Option<ak_scheduler::ApprovalRequest>,
    /// Herramienta larga revalidada (E3-S4) y su comando sin redactar, que solo vive en memoria
    /// hasta que corre (la base guarda el redactado).
    tool: Option<(ak_scheduler::tools::ToolRequest, String)>,
}

/// Revalida en el host un `approval_required` del log del PEP (que escribe el agente): la
/// entrada tiene que estar, su hash tiene que ser el del registro y el mismo PDP tiene que pedir
/// aprobación. El resumen (comando normalizado, motivo, recurso a tipear) sale de esta
/// evaluación, no del registro.
pub fn approval_request_from(
    engine: &ak_policy::PolicyEngine,
    record: &ak_policy::pep::PepRecord,
    role: &str,
    env: &str,
    tenant: &str,
    timeout: Duration,
) -> Result<ak_scheduler::ApprovalRequest, &'static str> {
    let input = record.tool_input.as_ref().ok_or("sin_entrada")?;
    if !input.is_object() {
        return Err("entrada_invalida");
    }
    let tool = ak_policy::canonical_tool(&record.tool);
    let hash = ak_policy::pep::artifact_hash(&tool, input);
    if record.artifact_hash.as_deref() != Some(hash.as_str()) {
        return Err("hash_distinto");
    }
    let who = ak_policy::ToolCaller {
        role,
        env,
        tenant,
        approval_id: None,
    };
    let (class, decision) = engine
        .evaluate_tool(&tool, input, Some(CONTAINER_WORKDIR), who)
        .map_err(|_| "error_de_politica")?;
    if decision.decision != ak_policy::Verdict::ApprovalRequired {
        return Err("no_requiere_aprobacion");
    }
    let confirm_text = ak_policy::approval::confirmation_target(&tool, input, &class);
    // Lo que ve el humano es el comando entero que el hash ata, no solo la parte que decidió la
    // clase (QA de E6-S3: en `a && b` con dos R3, la tarjeta mostraba solo `a`).
    let subject = approval_subject(&tool, input, &class.subject);
    Ok(ak_scheduler::ApprovalRequest {
        env: env.to_owned(),
        tool,
        input: input.clone(),
        subject,
        risk_reason: class.reason.as_str().to_owned(),
        artifact_hash: hash,
        confirm_text,
        summary: serde_json::json!({
            "risk": format!("{:?}", class.class),
            "policies": decision.policies,
            "policy_digest": engine.digest(),
            "tool_use_id": record.tool_use_id,
        }),
        timeout,
    })
}

/// Revalida en el host el pedido de herramienta larga del log del PEP (E3-S4, L-422): la entrada
/// tiene que estar y su hash ser el del registro, el mismo PDP tiene que permitirla, la misma
/// tabla tiene que marcarla como larga con el mismo nombre y el `job_ref` tiene que ser el del
/// hash. Devuelve el pedido y el comando tal cual (para correrlo).
pub fn long_tool_request_from(
    engine: &ak_policy::PolicyEngine,
    settings: &ToolSettings,
    record: &ak_policy::pep::PepRecord,
    role: &str,
    env: &str,
    tenant: &str,
    spool_ref: &str,
) -> Result<(ak_scheduler::tools::ToolRequest, String), &'static str> {
    let input = record.tool_input.as_ref().ok_or("sin_entrada")?;
    if !input.is_object() {
        return Err("entrada_invalida");
    }
    let tool = ak_policy::canonical_tool(&record.tool);
    let hash = ak_policy::pep::artifact_hash(&tool, input);
    if record.artifact_hash.as_deref() != Some(hash.as_str()) {
        return Err("hash_distinto");
    }
    let who = ak_policy::ToolCaller {
        role,
        env,
        tenant,
        approval_id: None,
    };
    let (_, decision) = engine
        .evaluate_tool(&tool, input, Some(CONTAINER_WORKDIR), who)
        .map_err(|_| "error_de_politica")?;
    if decision.decision != ak_policy::Verdict::Allow {
        return Err("no_permitida");
    }
    let table = settings.long_tools.for_role(role);
    let entry = ak_policy::long_tools::matching(&table, role, &tool, input).ok_or("no_es_larga")?;
    if record.long_tool.as_deref() != Some(entry.name.as_str()) {
        return Err("otra_entrada");
    }
    let job_ref = ak_policy::long_tools::job_ref(&hash).ok_or("hash_invalido")?;
    if record.job_ref.as_deref() != Some(job_ref.as_str()) {
        return Err("job_ref_distinto");
    }
    let command = input
        .get("command")
        .and_then(serde_json::Value::as_str)
        .ok_or("sin_comando")?
        .trim()
        .to_owned();
    let timeout = Duration::from_secs(u64::from(entry.timeout_secs)).min(settings.max_timeout);
    Ok((
        ak_scheduler::tools::ToolRequest {
            job_ref,
            name: entry.name.clone(),
            command: command.clone(),
            artifact_hash: hash,
            rtk_filter: entry.rtk_filter.clone(),
            spool_ref: spool_ref.to_owned(),
            timeout,
            grace: settings.grace,
        },
        command,
    ))
}

/// El texto del pedido: el comando exacto de un `Bash` (normalizado solo en sus bordes) o, para
/// las demás herramientas, lo que clasificó el PDP (la ruta). Acotado a 2000 caracteres.
fn approval_subject(tool: &str, input: &serde_json::Value, classified: &str) -> String {
    let text = match (tool, input.get("command")) {
        ("Bash", Some(serde_json::Value::String(command))) if !command.trim().is_empty() => {
            command.trim()
        }
        _ => classified,
    };
    text.chars().take(2000).collect()
}

/// Tope de decisiones que se leen del log del PEP por corrida.
const MAX_PEP_RECORDS: usize = 1000;
const MAX_PEP_LOG_BYTES: u64 = 4 << 20;

/// Líneas válidas del log del PEP, acotadas; las ilegibles se descartan.
///
/// El directorio es escribible por el agente (QA de E6-S5): un FIFO colgaría el `open` del worker
/// y un symlink le haría leer un archivo del host. Solo se abre un archivo regular; cuando esto
/// corre el contenedor ya terminó, así que nadie puede cambiarlo entre el `lstat` y el `open`.
/// `value` con todo valor de `redactor` reemplazado; `None` si el resultado ya no es JSON
/// (nunca se guarda sin redactar). Con credenciales que pasan `ak_drivers::redactable` no
/// ocurre: solo un valor del entorno del agente con comillas o `\` podría romperlo, y entonces
/// la decisión se descarta y se loguea antes que guardarla en claro.
fn redact_json(redactor: &SandboxEnv, value: &serde_json::Value) -> Option<serde_json::Value> {
    let text = serde_json::to_string(value).ok()?;
    serde_json::from_str(&redactor.redact(&text)).ok()
}

fn pep_records(path: &Path) -> Vec<ak_policy::pep::PepRecord> {
    use std::io::{BufRead, Read};
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => {
            tracing::warn!(path = %path.display(), "el log del PEP no es un archivo regular: se ignora");
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    }
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    std::io::BufReader::new(file.take(MAX_PEP_LOG_BYTES))
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str(&line).ok())
        .take(MAX_PEP_RECORDS)
        .collect()
}

async fn internal_event(
    conn: &mut sqlx::PgConnection,
    tenant_id: TenantId,
    kind: &str,
    dedupe_key: String,
    correlation_id: CorrelationId,
    payload: serde_json::Value,
) -> Result<CanonicalEvent, WorkerError> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let id = Uuid::now_v7();
    Ok(CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(dedupe_key),
        correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(format!("internal:worker/{id}")),
    })
}

/// `[breaker]` del rol sobre los valores por defecto del scheduler; `0` desactiva.
pub fn breaker_config(file: &RoleBreaker, default: BreakerConfig) -> BreakerConfig {
    let pick = |value: Option<u32>, default: Option<u32>| match value {
        Some(0) => None,
        Some(n) => Some(n),
        None => default,
    };
    BreakerConfig {
        issue_no_progress_runs: pick(file.no_progress_runs, default.issue_no_progress_runs),
        issue_consecutive_failures: pick(
            file.consecutive_failures,
            default.issue_consecutive_failures,
        ),
        role_consecutive_failures: pick(
            file.role_consecutive_failures,
            default.role_consecutive_failures,
        ),
        token_spike_factor: pick(file.token_spike_factor, default.token_spike_factor),
        p95_window: file
            .p95_window
            .filter(|&n| n > 0)
            .unwrap_or(default.p95_window),
        p95_min_samples: file.p95_min_samples.unwrap_or(default.p95_min_samples),
    }
}

#[cfg(test)]
mod pep_log_tests {
    use super::pep_records;

    const LINE: &str = r#"{"tool":"Bash","decision":"allow","reason":"allowed"}"#;

    /// QA de E6-S5: el agente escribe el directorio del log. Un FIFO no cuelga al worker y un
    /// symlink no le hace leer otro archivo del host.
    #[test]
    fn only_a_regular_file_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.jsonl");
        std::fs::write(&real, format!("{LINE}\n")).unwrap();
        assert_eq!(pep_records(&real).len(), 1);

        let link = dir.path().join("link.jsonl");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(pep_records(&link).is_empty());

        let fifo = dir.path().join("fifo.jsonl");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(pep_records(&fifo).len());
        });
        let read = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(read, Ok(0), "un FIFO colgó la lectura del log");

        assert!(pep_records(&dir.path().join("no-existe")).is_empty());
    }

    /// QA de E3-S2: la decisión que va a `events` sale redactada.
    #[test]
    fn decisions_are_redacted_before_they_are_stored() {
        let redactor = ak_drivers::SandboxEnv::new().with("GH_TOKEN", "ghs_secreto-0123456789");
        let value =
            serde_json::json!({ "subject": "git clone https://x:ghs_secreto-0123456789@h/r" });
        let out = super::redact_json(&redactor, &value).unwrap();
        assert_eq!(out["subject"], "git clone https://x:***@h/r");
    }
}

#[cfg(test)]
mod role_loading_tests {
    /// T-03 (RH-02): el camino completo de carga de roles del worker (descubrimiento `*.toml`,
    /// fábrica, `RoleContext::load_file` / `parse_with_skills`, verificadores, merge y
    /// `ContextCompiler::check_role`) acepta el rol real `roles/dev.toml`.
    #[test]
    fn worker_role_loading_accepts_real_dev_role() {
        use std::path::{Path, PathBuf};
        use std::sync::Arc;

        use ak_context::{ContextCompiler, LayerBudgets, RoleContext, ToolSearch};
        use ak_domain::TenantId;
        use ak_drivers::{ExecutionPort, FactoryConfig, HostLauncher, ProfileFactory, SandboxEnv};

        let roles_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles");
        let paths = super::role_files(&roles_dir).unwrap();
        let dev_path = paths
            .iter()
            .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("dev.toml"))
            .expect("roles/dev.toml descubierto por role_files");

        let factory = ProfileFactory::new(FactoryConfig {
            tenant: TenantId::INTERNAL,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: PathBuf::from("/usr/bin/true"),
            launcher: Arc::new(HostLauncher),
            probe_env: SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", "test"),
            allowed_env: Vec::new(),
            own_loop: Default::default(),
        });
        let role = factory.load_role_file(dev_path).unwrap();
        assert_eq!(role.name, "dev");

        let context = RoleContext::load_file(dev_path).unwrap();
        assert_eq!(context.name, "dev");
        assert_eq!(context.budgets, LayerBudgets::default());
        assert!(!context.allow_needs_human);
        assert!(!context.memory);
        assert!(!context.world);
        assert!(!context.incident);
        assert!(context.skills.is_empty());
        assert!(context.tool_selection.is_none());

        let verifiers = ak_verifiers::load_role_file(dev_path).unwrap();
        assert!(verifiers.is_empty());
        assert!(
            ak_verifiers::merge::load_role_merge(dev_path, &verifiers)
                .unwrap()
                .is_none()
        );

        let compiler = ContextCompiler::standard();
        let pinned = compiler.check_role(&context).unwrap();
        assert!(pinned.layer.tokens > 0);
        assert!(pinned.layer.tokens <= context.budgets.l0);

        for profile in &role.profiles {
            let plan = context.tool_plan(ToolSearch::from_capability(
                profile.capabilities().tool_search,
            ));
            assert_eq!(plan.loaded.len(), 6);
            assert!(plan.deferred.is_empty());
        }
    }

    #[test]
    fn validate_credential_ttls_checks_experiment_variants_independently() {
        use std::collections::BTreeMap;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::time::Duration;

        use ak_context::{ContextCompiler, RoleContext};
        use ak_domain::TenantId;
        use ak_drivers::{FactoryConfig, HostLauncher, ProfileFactory, SandboxEnv};

        let factory = ProfileFactory::new(FactoryConfig {
            tenant: TenantId::INTERNAL,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: PathBuf::from("/usr/bin/true"),
            launcher: Arc::new(HostLauncher),
            probe_env: SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", "test"),
            allowed_env: Vec::new(),
            own_loop: Default::default(),
        });
        let base_toml = r#"
name = "dev"
tools = ["Bash"]
run_timeout_secs = 600
credentials = ["github-dev"]
[[profiles]]
name = "sub"
harness = "claude_code_cli"
provider = "subscription"
model = "claude-sonnet-5-5"
max_turns = 10
"#;
        let arm_toml = base_toml.replace("run_timeout_secs = 600", "run_timeout_secs = 1200");
        let base_role = Arc::new(factory.load_role_str(base_toml, "dev.toml").unwrap());
        let arm_role = Arc::new(
            factory
                .load_role_str(&arm_toml, "dev.toml#exp:long")
                .unwrap(),
        );
        let arm_ctx = RoleContext::parse(&arm_toml, "dev.toml#exp:long").unwrap();
        let arm_pinned = ContextCompiler::standard().check_role(&arm_ctx).unwrap();

        let mut roles = BTreeMap::new();
        roles.insert("dev".to_owned(), base_role);
        let mut variants = BTreeMap::new();
        variants.insert(
            ("dev".to_owned(), "long".to_owned()),
            super::Variant {
                role: arm_role,
                context: (arm_ctx, arm_pinned),
            },
        );
        let mut catalog = BTreeMap::new();
        catalog.insert("github-dev".to_owned(), 900);

        let err = super::validate_credential_ttls(
            Path::new("roles"),
            Duration::from_secs(600),
            &roles,
            &variants,
            &catalog,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("\"dev\""), "{err}");
        assert!(err.contains("brazo \"long\""), "{err}");
        assert!(err.contains("\"github-dev\""), "{err}");
        assert!(err.contains("900"), "{err}");
        assert!(err.contains("1200"), "{err}");
    }

    /// T-18b H2: `AgentPushRef::head_ref` compara `workspace_repo` y el `repo` del verificador
    /// sin distinguir mayúsculas ASCII: sin publicar devuelve `NotPublished` enseguida y una vez
    /// registrado `published_commit` devuelve `Pushed(sha)`.
    #[sqlx::test(migrator = "ak_store::MIGRATOR")]
    async fn agent_push_ref_matches_workspace_repo_case_insensitively(pool: ak_store::PgPool) {
        use std::time::Duration;

        use ak_domain::{CorrelationId, EventId, TenantId};
        use ak_scheduler::{
            JobOutcome, LeaseConfig, Metrics, Scheduler, SchedulerConfig, WorkerId,
        };
        use ak_store::{issues, runs};
        use ak_verifiers::{Forge, HeadRef, HeadRefSource};

        let app = ak_store::connect_with(
            ak_store::app_options_for(&pool.connect_options()).unwrap(),
            2,
        )
        .await
        .unwrap();
        let sched = Scheduler::new(
            app.clone(),
            SchedulerConfig::new(LeaseConfig {
                ttl: Duration::from_secs(60),
                grace: Duration::from_secs(10),
            }),
            Metrics::new().unwrap(),
        );
        {
            let mut conn = app.acquire().await.unwrap();
            issues::request(
                &mut conn,
                &issues::IssueRequest {
                    tenant_id: TenantId::INTERNAL,
                    role: "dev".into(),
                    title: "H2 head_ref case".into(),
                    body: "test".into(),
                    verify_cmd: None,
                    max_attempts: 3,
                    max_pending_reentries: 3,
                    priority: 0,
                    objective_id: None,
                    repo: Some("acme/api".into()),
                    channel: "akctl",
                    requested_by: "test".into(),
                    event_id: EventId::from_uuid(uuid::Uuid::now_v7()),
                    correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                },
            )
            .await
            .unwrap();
        }
        sched.schedule_actionable().await.unwrap();
        let lease = sched
            .checkout(&WorkerId::new("w-h2"))
            .await
            .unwrap()
            .expect("lease");
        sched.start_run(&lease).await.unwrap();
        {
            let mut conn = app.acquire().await.unwrap();
            runs::set_workspace_repo(&mut conn, lease.run_id, "acme/api")
                .await
                .unwrap();
        }
        sched.finish(&lease, JobOutcome::Completed).await.unwrap();

        let source = super::AgentPushRef {
            pool: app.clone(),
            run_id: lease.run_id,
            workspace_repo: Some("acme/api".to_owned()),
            grace: Duration::from_secs(60),
        };
        assert_eq!(
            source.head_ref(Forge::Github, "Acme/Api").await.unwrap(),
            HeadRef::NotPublished
        );

        let sha = "a".repeat(40);
        {
            let mut conn = app.acquire().await.unwrap();
            assert!(
                runs::record_published_commit(
                    &mut conn,
                    lease.run_id,
                    lease.worker_id.as_str(),
                    &sha,
                )
                .await
                .unwrap()
            );
        }
        assert_eq!(
            source.head_ref(Forge::Github, "Acme/Api").await.unwrap(),
            HeadRef::Pushed(sha)
        );
    }

    #[test]
    fn decide_cli_non_dumpable_matrix_by_env_and_condition() {
        use ak_supervisor::{CliNonDumpableIssue, CliNonDumpableStatus};

        let bin = std::path::Path::new("/usr/local/bin/claude");
        for env in ["dev", "staging", "prod"] {
            assert_eq!(
                super::decide_cli_non_dumpable(
                    env,
                    "ak-sandbox:t21e",
                    bin,
                    &CliNonDumpableStatus::Protected,
                ),
                super::CliNonDumpableDecision::Allow,
                "{env}"
            );
        }

        let cases = [
            (
                CliNonDumpableIssue::BinaryPermissions {
                    detail: "modo 0755 dueño 0:0".into(),
                },
                "just sandbox-build",
            ),
            (
                CliNonDumpableIssue::SuidDumpable {
                    detail: "valor actual 1 (esperado 0)".into(),
                },
                "fs.suid_dumpable = 0",
            ),
            (
                CliNonDumpableIssue::ProcReadable {
                    detail: "mem=OPEN, environ=OPEN, fd=OPEN".into(),
                },
                "/proc/<pid>/{mem,environ,fd}",
            ),
        ];

        for (issue, expected_fragment) in cases {
            let status = CliNonDumpableStatus::Unprotected(vec![issue]);
            match super::decide_cli_non_dumpable("dev", "ak-sandbox:t21e", bin, &status) {
                super::CliNonDumpableDecision::Warn(msg) => {
                    assert!(msg.contains("la memoria de la CLI"), "{msg}");
                    assert!(msg.contains(expected_fragment), "{msg}");
                }
                other => panic!("en dev se esperaba Warn, llegó {other:?}"),
            }
            for strict_env in ["staging", "prod"] {
                match super::decide_cli_non_dumpable(strict_env, "ak-sandbox:t21e", bin, &status) {
                    super::CliNonDumpableDecision::Reject(msg) => {
                        assert!(msg.contains(&format!("AK_ENV={strict_env}")), "{msg}");
                        assert!(msg.contains(expected_fragment), "{msg}");
                    }
                    other => panic!("en {strict_env} se esperaba Reject, llegó {other:?}"),
                }
            }
        }
    }

    #[test]
    fn policies_git_sha_command_clears_parent_env_and_isolates_git_config() {
        use std::ffi::OsStr;
        use std::os::unix::fs::PermissionsExt;

        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "cargo test siempre define CARGO_MANIFEST_DIR en el padre (L-056)"
        );
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("fake-git.sh");
        std::fs::write(&probe, "#!/bin/sh\nenv\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = super::policies_git_sha_command_with(&probe, tmp.path());
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("-c"),
                OsStr::new("core.fsmonitor=false"),
                OsStr::new("-c"),
                OsStr::new("credential.helper="),
                OsStr::new("-C"),
                tmp.path().as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("HEAD"),
            ]
        );
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.lines().any(|l| l.starts_with("CARGO_MANIFEST_DIR=")),
            "el hijo heredó CARGO_MANIFEST_DIR del worker:\n{stdout}"
        );
        for expected in [
            "HOME=/dev/null",
            "XDG_CONFIG_HOME=/dev/null",
            "XDG_CACHE_HOME=/dev/null",
            "GIT_CONFIG_NOSYSTEM=1",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_NO_REPLACE_OBJECTS=1",
            "GIT_TERMINAL_PROMPT=0",
        ] {
            assert!(
                stdout.lines().any(|l| l == expected),
                "falta {expected} en entorno del git de políticas:\n{stdout}"
            );
        }

        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let run_git = |git_args: &[&str]| -> String {
            let mut g = std::process::Command::new("git");
            g.env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                g.env("PATH", path);
            }
            g.env("HOME", "/dev/null")
                .env("XDG_CONFIG_HOME", "/dev/null")
                .env("XDG_CACHE_HOME", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_NO_REPLACE_OBJECTS", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "credential.helper=",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "user.name=ak-test",
                    "-c",
                    "user.email=ak-test@example.invalid",
                ])
                .args(git_args)
                .current_dir(&repo_dir)
                .stdin(std::process::Stdio::null());
            let o = g.output().expect("ejecutar git");
            assert!(
                o.status.success(),
                "git {git_args:?} falló: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_owned()
        };
        run_git(&["init", "--quiet"]);
        std::fs::write(repo_dir.join("policy.cedar"), "// test\n").unwrap();
        run_git(&["add", "policy.cedar"]);
        run_git(&["commit", "--quiet", "-m", "init"]);
        let expected_sha = run_git(&["rev-parse", "HEAD"]);

        let sha = super::policies_git_sha(&repo_dir);
        assert_eq!(sha, expected_sha);
    }
}
