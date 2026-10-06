#![forbid(unsafe_code)]
//! Plano de ejecución (ADR-0013, ADR-0018): toma jobs con lease, corre el driver del rol,
//! asienta el uso en el ledger, cierra el job y verifica.
//!
//! Esqueleto vertical: el worker también corre las pasadas del scheduler (`reap_expired` y
//! `schedule_actionable`) en cada vuelta. Es provisional; cuando `ak-server` tenga su loop de
//! scheduler, el worker solo hará checkout.

pub mod config;
pub mod spool;
pub mod verify;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ak_context::{
    BreakpointPolicy, CompiledPrompt, ContextCompiler, ContextError, EventInput, Layer, PinnedL0,
    ProjectContext, RoleContext, WakeContext,
};
use ak_domain::{
    CacheTtl, CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId,
    IssueState, RawRef, RunId, Subject, TenantId,
};
use ak_drivers::{
    CacheBreakpoints, CancelFlag, ExecutionPort, FactoryConfig, FactoryError, FailureKind,
    HealthError, LedgerContext, Profile, ProfileFactory, PromptLayer, Role, RoleDirective,
    RunOutcome, RunRequest, RunResult, RunUsage, SandboxEnv, ledger_drafts, usage_from_stream,
};
use ak_ledger::{EntryDraft, LedgerError, LedgerRepository, PriceTable, PriceVersion, price};
use ak_scheduler::{
    Checkout, Heartbeat, JobOutcome, Lease, LeaseConfig, Metrics, Scheduler, SchedulerConfig,
    SchedulerError, WorkerId,
};
use ak_store::runs::RecoveryCandidate;
use ak_store::{PgPool, StoreError, events, issues, jobs, runs};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub use config::{ConfigError, WorkerConfig};
pub use spool::RunPaths;
pub use verify::Verdict;

/// Cómo se invoca el driver. Seam para tests (p. ej. simular un pánico del hilo del
/// driver); en producción es `Profile::run`.
pub type DriverFn = fn(&Profile, &RunRequest) -> RunResult;

fn run_profile(profile: &Profile, request: &RunRequest) -> RunResult {
    profile.run(request)
}

const RECOVERY_BATCH: i64 = 100;
/// Tope de eventos cubiertos que se leen para L2 (los más recientes).
const COVERED_EVENTS_LIMIT: i64 = 50;

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("tabla de precios {path}: {message}")]
    Prices { path: String, message: String },
    #[error("roles en {path}: {message}")]
    Roles { path: String, message: String },
    #[error(transparent)]
    Role(#[from] FactoryError),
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickReport {
    pub scheduled: usize,
    pub runs: Vec<RunReport>,
    pub daily_cap_reached: bool,
    pub recovery: RecoveryReport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Corridas asentadas desde el spool.
    pub recorded: Vec<RunId>,
    /// Corridas con un grupo de procesos vivo que se mató.
    pub killed: Vec<RunId>,
    /// Corridas propias abiertas que se cerraron como falla de infraestructura (arranque).
    pub closed: Vec<RunId>,
}

pub struct Worker {
    config: WorkerConfig,
    pool: PgPool,
    scheduler: Scheduler,
    ledger: LedgerRepository,
    prices: PriceTable,
    worker_id: WorkerId,
    roles: BTreeMap<String, Arc<Role>>,
    /// Entrada de L0 y L0 fijada por rol (E10-S1): se compila una vez al cargar el rol.
    contexts: BTreeMap<String, (RoleContext, PinnedL0)>,
    compiler: ContextCompiler,
    /// Roles en pausa por cuota (en memoria, ADR-0018): `resets_at` en segundos epoch, o
    /// `None` si el proveedor no informó reinicio (pausa hasta reiniciar el worker).
    paused: BTreeMap<String, Option<i64>>,
    cap_logged_since: Option<DateTime<Utc>>,
    driver: DriverFn,
    startup_recovery: RecoveryReport,
    /// `<host>:<AK_WORKSPACES_DIR>`: dónde viven los spools de este worker (N3).
    spool_ref: String,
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
        let prices = load_prices(&config.prices_file, &config.price_version)?;
        let probe_home = config.workspaces_dir.join(".probe-home");
        std::fs::create_dir_all(&probe_home).map_err(|e| WorkerError::Workspace {
            path: probe_home.display().to_string(),
            message: e.to_string(),
        })?;
        let spool_ref = format!(
            "{}:{}",
            rustix::system::uname().nodename().to_string_lossy(),
            std::fs::canonicalize(&config.workspaces_dir)
                .unwrap_or_else(|_| config.workspaces_dir.clone())
                .display()
        );
        let mut probe_env = config.agent_env.clone();
        probe_env.set("HOME", probe_home.display().to_string());
        let factory = ProfileFactory::new(FactoryConfig {
            tenant: config.tenant,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: config.claude_bin.clone(),
            probe_env,
            allowed_env: config.allowed_env.clone(),
        });
        let compiler = ContextCompiler::standard();
        let mut roles = BTreeMap::new();
        let mut contexts = BTreeMap::new();
        for path in role_files(&config.roles_dir)? {
            let role = factory.load_role_file(&path)?;
            let context = RoleContext::load_file(&path)?;
            let pinned = compiler.pin_l0(&context);
            tracing::info!(
                role = %role.name,
                l0_hash = %pinned.hash,
                l0_tokens = pinned.layer.tokens,
                "L0 del rol compilada"
            );
            contexts.insert(role.name.clone(), (context, pinned));
            if role.profiles.len() > 1 {
                tracing::warn!(
                    role = %role.name,
                    "el rol declara varios perfiles; el esqueleto usa solo el primero"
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
        let scheduler_config = SchedulerConfig::new(LeaseConfig {
            ttl: config.lease_ttl,
            grace: config.lease_grace,
        });
        let scheduler = Scheduler::new(pool.clone(), scheduler_config, metrics);
        let mut worker = Self {
            worker_id: WorkerId::new(config.worker_id.clone()),
            ledger: LedgerRepository::new(pool.clone()),
            scheduler,
            prices,
            roles,
            contexts,
            compiler,
            paused: BTreeMap::new(),
            cap_logged_since: None,
            driver: run_profile,
            startup_recovery: RecoveryReport::default(),
            spool_ref,
            config,
            pool,
        };
        worker.startup_recovery = worker.recover(true).await?;
        Ok(worker)
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    /// Lo que recuperó el arranque (huérfanos, asientos del spool, corridas cerradas).
    pub fn startup_recovery(&self) -> &RecoveryReport {
        &self.startup_recovery
    }

    /// Reemplaza la invocación del driver (solo tests).
    pub fn set_driver(&mut self, driver: DriverFn) {
        self.driver = driver;
    }

    /// Roles en pausa ahora (las pausas vencidas se levantan al consultar).
    pub fn paused_roles(&mut self) -> Vec<String> {
        let now = epoch_now();
        self.paused
            .retain(|_, resets_at| resets_at.is_none_or(|ts| ts > now));
        self.paused.keys().cloned().collect()
    }

    /// Una vuelta: recupera (mata huérfanos y asienta desde el spool) ANTES de reencolar
    /// leases vencidos, para que el reaper nunca cierre una corrida con la CLI todavía viva
    /// (re-QA N2); después crea jobs para issues accionables y corre los jobs listos de los
    /// roles cargados y no pausados, hasta el tope diario.
    pub async fn tick(&mut self) -> Result<TickReport, WorkerError> {
        let mut report = TickReport {
            recovery: self.recover(false).await?,
            ..TickReport::default()
        };
        let reaped = self.scheduler.reap_expired().await?;
        if !reaped.requeued.is_empty() || !reaped.failed.is_empty() {
            tracing::warn!(
                requeued = reaped.requeued.len(),
                failed = reaped.failed.len(),
                "leases vencidos reencolados"
            );
        }
        report.scheduled = self.scheduler.schedule_actionable().await?.len();
        loop {
            let paused = self.paused_roles();
            let active: Vec<String> = self
                .roles
                .keys()
                .filter(|name| !paused.contains(name))
                .cloned()
                .collect();
            let lease = match self
                .scheduler
                .checkout_capped(&self.worker_id, &active, self.config.max_runs_per_day)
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
            let run = self.run_job(lease).await?;
            // Una falla de infraestructura no se reintenta en la misma vuelta (L-071).
            let backoff = run.job_outcome == Some(JobOutcome::InfraFailure);
            report.runs.push(run);
            if backoff {
                break;
            }
        }
        Ok(report)
    }

    /// Vueltas hasta que una no cree jobs ni corra nada (`ak-worker --until-idle`, demo).
    pub async fn run_until_idle(&mut self) -> Result<Vec<RunReport>, WorkerError> {
        let mut all = Vec::new();
        loop {
            let report = self.tick().await?;
            let idle = report.runs.is_empty() && report.scheduled == 0;
            all.extend(report.runs);
            if idle {
                return Ok(all);
            }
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

    /// Recuperación desde el spool (ADR-0018). Nunca toca una corrida viva (re-QA N1): solo
    /// corridas terminadas, con lease vencido, o (al arrancar) abiertas de este mismo
    /// `AK_WORKER_ID`, y siempre después de confirmar que su grupo de procesos está muerto
    /// (si vive, se mata y se espera; también en corridas ya cerradas por el reaper, N2).
    /// A una corrida sin asiento la asienta con el máximo campo a campo entre `usage.json` y
    /// lo reconstruido de `stream.jsonl`. Al arrancar cierra las propias como falla de
    /// infraestructura. `append_run_once` hace que todo sea idempotente.
    pub async fn recover(&mut self, startup: bool) -> Result<RecoveryReport, WorkerError> {
        let mut report = RecoveryReport::default();
        let candidates = {
            let mut conn = self.pool.acquire().await?;
            runs::recovery_candidates(&mut conn, &self.spool_ref, RECOVERY_BATCH).await?
        };
        for c in candidates {
            let paths = RunPaths::new(&self.config.workspaces_dir, c.run_id);
            if !paths.spool.is_dir() {
                continue;
            }
            let own_orphan = startup
                && !c.ended
                && c.job_leased
                && c.job_worker_id.as_deref() == Some(self.worker_id.as_str());
            let live = !c.ended && c.job_leased && !c.lease_expired && !own_orphan;
            if live {
                continue;
            }
            match spool::ensure_group_dead(&paths).await {
                spool::GroupState::NotRunning => {}
                spool::GroupState::Killed => {
                    tracing::warn!(run_id = %c.run_id, "grupo de procesos huérfano de la corrida: muerto");
                    report.killed.push(c.run_id);
                }
                spool::GroupState::StillAlive => {
                    tracing::error!(run_id = %c.run_id, "el grupo de procesos sigue vivo después de matarlo; se reintenta en la próxima vuelta");
                    continue;
                }
            }
            if !c.has_ledger {
                let from_file = spool::read_usage(&paths);
                let from_stream = spool::read_stream(&paths)
                    .map(|text| usage_from_stream(&text, &self.config.agent_env));
                let drafts = spool::recovered_drafts(
                    &self.recovery_context(&c),
                    from_file.as_deref(),
                    from_stream.as_ref(),
                );
                match self.append_once(c.run_id, &drafts).await {
                    Ok(true) => {
                        tracing::warn!(run_id = %c.run_id, "asiento recuperado desde el spool");
                        report.recorded.push(c.run_id);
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

    fn recovery_context(&self, c: &RecoveryCandidate) -> LedgerContext {
        match self.roles.get(&c.role) {
            Some(role) => first_profile(role).ledger_context(c.tenant_id, c.run_id),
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
        let prompt = self.compile_context(&lease, &issue).await?;
        if let Ok(prompt) = &prompt {
            let mut conn = self.pool.acquire().await?;
            runs::set_l0_hash(&mut conn, lease.run_id, prompt.l0_hash.as_str()).await?;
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

        let paths = RunPaths::new(&self.config.workspaces_dir, lease.run_id);
        let cancel = CancelFlag::new();
        // El heartbeat sostiene el lease durante la corrida y los reintentos del asiento.
        let heartbeat = tokio::spawn(heartbeat_loop(
            self.scheduler.clone(),
            lease.clone(),
            self.scheduler.config().lease.heartbeat_interval(),
            cancel.clone(),
        ));
        let mut driver_panicked = false;
        let prepared = prompt.map_err(WorkerError::from).and_then(|prompt| {
            self.prepare_request(&role, &lease, &prompt, &paths, cancel.clone())
        });
        let mut result = match prepared {
            Ok(request) => {
                let runner = Arc::clone(&role);
                let driver = self.driver;
                match tokio::task::spawn_blocking(move || driver(first_profile(&runner), &request))
                    .await
                {
                    Ok(result) => {
                        // El arnés mató el grupo al terminar: el pgid ya no se toca.
                        spool::retire_pgid(&paths);
                        result
                    }
                    Err(err) => {
                        // Pánico del hilo del driver: el proceso puede seguir vivo y el uso
                        // medido hasta ahí está en el spool.
                        driver_panicked = true;
                        tracing::error!(run_id = %lease.run_id, error = %err, "el hilo del driver terminó mal");
                        spool::ensure_group_dead(&paths).await;
                        let usage = spool::read_stream(&paths)
                            .map(|text| usage_from_stream(&text, &self.config.agent_env))
                            .unwrap_or_default();
                        failed_result(format!("pánico del hilo del driver: {err}"), usage)
                    }
                }
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo preparar la corrida");
                failed_result(err.to_string(), RunUsage::default())
            }
        };
        result.outcome = result.outcome.redacted(&self.config.agent_env);

        // Invariante 3: el asiento va siempre, termine como termine la corrida. Primero al
        // spool (`usage.json`) y después al ledger con reintentos.
        let drafts = ledger_drafts(
            &first_profile(&role).ledger_context(lease.tenant_id, lease.run_id),
            &result.usage,
        );
        if result.usage.matches_reported() == Some(false) {
            tracing::warn!(run_id = %lease.run_id, "la suma por turno no coincide con el total informado por la CLI");
        }
        let spooled = paths.spool.is_dir() && spool::write_usage(&paths, &drafts).is_ok();
        let ledger = self.append_with_retry(lease.run_id, &drafts).await;
        heartbeat.abort();
        let lease_lost = cancel.is_cancelled();

        if let Some(directive) = &result.directive {
            self.apply_directive(directive, &lease, issue.correlation_id)
                .await?;
        }
        let mut report = RunReport {
            run_id: lease.run_id,
            issue_id: lease.issue_id,
            role: lease.role.clone(),
            outcome: if driver_panicked {
                "driver_panic".to_owned()
            } else {
                result.outcome.to_string()
            },
            job_outcome: None,
            issue_state: None,
            verdict: None,
            ledger_entries: 0,
            ledger_pending: false,
            lease_lost,
        };
        match ledger {
            Ok(_) => report.ledger_entries = drafts.len(),
            Err(err) => {
                report.ledger_pending = true;
                tracing::error!(
                    run_id = %lease.run_id,
                    error = %err,
                    spooled,
                    "el ledger no aceptó el asiento; queda en el spool para la recuperación"
                );
            }
        }
        if lease_lost {
            tracing::warn!(run_id = %lease.run_id, "lease perdido: corrida abortada, el job queda para el reaper");
            return Ok(report);
        }

        // Si el asiento quedó pendiente y ni siquiera está en el spool, la corrida no se da
        // por buena: vuelve por infraestructura.
        let job_outcome = if report.ledger_pending && !spooled {
            JobOutcome::InfraFailure
        } else {
            job_outcome_for(&result.outcome)
        };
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
        if finished.issue == IssueState::Verifying {
            let cwd = if paths.workdir.is_dir() {
                paths.workdir.clone()
            } else {
                self.config.workspaces_dir.clone()
            };
            let verdict = verify::verify(
                &result.outcome,
                verify_command.as_deref(),
                &cwd,
                &self.run_env(&paths),
                self.config.verify_timeout,
            )
            .await;
            let state = if verdict.passed() {
                self.scheduler.verification_passed(lease.issue_id).await?
            } else {
                self.scheduler.verification_failed(lease.issue_id).await?
            };
            tracing::info!(
                run_id = %lease.run_id,
                issue_id = %lease.issue_id,
                verdict = ?verdict,
                issue_state = ?state,
                "verificación"
            );
            report.issue_state = Some(state);
            report.verdict = Some(verdict);
        }
        Ok(report)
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

    /// Entorno del agente para esta corrida: el `HOME` es el aislado de la corrida, nunca
    /// el del usuario (las credenciales llegan por `AK_AGENT_ENV`).
    fn run_env(&self, paths: &RunPaths) -> SandboxEnv {
        let mut env = self.config.agent_env.clone();
        env.set("HOME", paths.home.display().to_string());
        env
    }

    /// Entradas de L1 y L2 de la corrida y compilación de las tres capas. Un error de contexto
    /// (deriva de L0) no corta la vuelta: la corrida falla al prepararse.
    async fn compile_context(
        &self,
        lease: &Lease,
        issue: &issues::IssueRecord,
    ) -> Result<Result<CompiledPrompt, ContextError>, WorkerError> {
        let (role, pinned) = self
            .contexts
            .get(&lease.role)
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
        // Eventos que cubre el job: los nuevos desde lo ya atendido, del mismo issue
        // (`correlation_id`), sin el de origen (ya es la tarea) ni los propios del worker.
        let covered = match job.trigger_seq {
            Some(up_to) => {
                events::correlated_in_range(
                    &mut conn,
                    issue.tenant_id,
                    issue.correlation_id,
                    job.handled_seq_before,
                    up_to,
                    COVERED_EVENTS_LIMIT,
                )
                .await?
            }
            None => Vec::new(),
        };
        let events = covered
            .into_iter()
            .filter(|e| Some(e.event.id) != issue.created_from_event)
            .filter(|e| {
                let kind = e.event.kind.as_str();
                !(kind.starts_with("role.") || kind.starts_with("worker."))
            })
            .map(|e| EventInput {
                seq: e.seq,
                kind: e.event.kind.as_str().to_owned(),
                source: serde_json::to_value(e.event.source)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default(),
                occurred_at: e.event.occurred_at.to_rfc3339(),
                subject: serde_json::to_value(&e.event.subject).unwrap_or_default(),
                payload: e.event.payload,
            })
            .collect();
        // Proyecto: el `subject` del evento de origen. Sin fuente de briefs todavía (ADR-0025).
        let subject = origin.map(|o| o.event.subject).unwrap_or_default();
        let project = ProjectContext {
            repo: subject.repo,
            service: subject.service,
            env: subject.env,
            brief: None,
        };
        let wake = WakeContext {
            title: issue.title.clone(),
            body: issue.body.clone(),
            attempts: u32::try_from(issue.attempts).unwrap_or(0),
            max_attempts: u32::try_from(issue.max_attempts).unwrap_or(0),
            requeue_reason: job.requeue_reason.map(requeue_text),
            handoff: None,
            events,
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

    /// Directorio de trabajo nuevo con `HOME` y spool propios. L0+L1 van como system prompt
    /// (`l0_l1.txt`) y L2 por stdin (copia en `l2.txt`); `context.json` es el reporte de la
    /// compilación (ids y tokens, sin contenido).
    fn prepare_request(
        &self,
        role: &Role,
        lease: &Lease,
        prompt: &CompiledPrompt,
        paths: &RunPaths,
        cancel: CancelFlag,
    ) -> Result<RunRequest, WorkerError> {
        let io = |path: &Path, e: std::io::Error| WorkerError::Workspace {
            path: path.display().to_string(),
            message: e.to_string(),
        };
        // `cwd` nuevo (falla si existe), `.home` y spool 0700 fuera del `cwd`.
        paths.create().map_err(|e| io(&paths.workdir, e))?;
        let rendered = prompt.render(&ProfileBreakpoints(
            first_profile(role).capabilities().cache_breakpoints(),
        ));
        let system_prompt_file = paths.spool.join("l0_l1.txt");
        std::fs::write(&system_prompt_file, rendered.system_prompt())
            .map_err(|e| io(&system_prompt_file, e))?;
        let task = rendered.wake_message();
        let l2_file = paths.spool.join("l2.txt");
        std::fs::write(&l2_file, &task).map_err(|e| io(&l2_file, e))?;
        let report_file = paths.spool.join("context.json");
        std::fs::write(&report_file, prompt.report_json().to_string())
            .map_err(|e| io(&report_file, e))?;
        // Sin hooks todavía: RTK y el PEP llegan con el sandbox (E3).
        let settings_file = paths.spool.join("settings.json");
        std::fs::write(&settings_file, "{}\n").map_err(|e| io(&settings_file, e))?;
        Ok(RunRequest {
            run_id: lease.run_id,
            cwd: paths.workdir.clone(),
            system_prompt_file,
            append_system_prompt_file: None,
            settings_file,
            mcp_config: None,
            task,
            resume_session: None,
            env: self.run_env(paths),
            timeout: role.run_timeout.unwrap_or(self.config.default_run_timeout),
            cancel,
            spool_dir: Some(paths.spool.clone()),
        })
    }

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
        let mut delay = self.config.ledger_retry_base;
        let mut attempt = 0;
        loop {
            match self.append_once(run_id, drafts).await {
                Ok(_) => return Ok(()),
                Err(err) if attempt < self.config.ledger_retries => {
                    attempt += 1;
                    tracing::warn!(run_id = %run_id, attempt, error = %err, "asiento rechazado; se reintenta");
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn apply_directive(
        &mut self,
        directive: &RoleDirective,
        lease: &Lease,
        correlation_id: CorrelationId,
    ) -> Result<(), WorkerError> {
        match directive {
            RoleDirective::Pause {
                role,
                reason,
                resets_at,
                notification,
            } => {
                self.paused.insert(role.clone(), *resets_at);
                tracing::warn!(
                    role = %role,
                    reason = reason.as_str(),
                    resets_at = ?resets_at,
                    "rol en pausa: el worker no toma jobs de este rol hasta el reinicio de la ventana"
                );
                let mut conn = self.pool.acquire().await?;
                let event = internal_event(
                    &mut conn,
                    lease.tenant_id,
                    "role.paused",
                    format!("role.paused:{role}:{}", lease.run_id),
                    correlation_id,
                    serde_json::json!({
                        "role": role,
                        "reason": reason.as_str(),
                        "resets_at": resets_at,
                        "run_id": lease.run_id,
                        "worker_id": self.worker_id.as_str(),
                        "notification": { "kind": notification.kind, "text": notification.text },
                    }),
                )
                .await?;
                events::append(&mut conn, &event).await?;
            }
        }
        Ok(())
    }
}

fn failed_result(message: String, usage: RunUsage) -> RunResult {
    RunResult {
        outcome: RunOutcome::Failed(FailureKind::Spawn { message }),
        session_id: None,
        num_turns: None,
        usage,
        directive: None,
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
        RunOutcome::Failed(kind) => match kind {
            FailureKind::Timeout { .. }
            | FailureKind::Cancelled { .. }
            | FailureKind::Spawn { .. }
            | FailureKind::NotLoggedIn { .. }
            | FailureKind::UsageLimit { .. }
            | FailureKind::RateLimited { .. } => JobOutcome::InfraFailure,
            FailureKind::Api { .. }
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

fn requeue_text(reason: issues::RequeueReason) -> String {
    match reason {
        issues::RequeueReason::ApprovalGranted => "aprobación concedida",
        issues::RequeueReason::RecoverableFailure => "falla recuperable del intento anterior",
        issues::RequeueReason::Reset => "reinicio del issue",
        issues::RequeueReason::Reopen => "reapertura por un humano",
    }
    .to_owned()
}

fn first_profile(role: &Role) -> &Profile {
    role.profiles
        .first()
        .expect("la fábrica rechaza roles sin perfiles")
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

fn epoch_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
