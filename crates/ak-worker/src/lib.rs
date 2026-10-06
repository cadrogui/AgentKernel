#![forbid(unsafe_code)]
//! Plano de ejecución (ADR-0013, ADR-0018): toma jobs con lease, corre el driver del rol,
//! asienta el uso en el ledger, cierra el job y verifica.
//!
//! Esqueleto vertical: el worker también corre las pasadas del scheduler (`reap_expired` y
//! `schedule_actionable`) en cada vuelta. Es provisional; cuando `ak-server` tenga su loop de
//! scheduler, el worker solo hará checkout.

pub mod config;
pub mod verify;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, IssueState,
    RawRef, RunId, Subject, TenantId,
};
use ak_drivers::{
    CancelFlag, ExecutionPort, FactoryConfig, FactoryError, FailureKind, HealthError, Profile,
    ProfileFactory, Role, RoleDirective, RunOutcome, RunRequest, RunResult, ledger_drafts,
};
use ak_ledger::{LedgerError, LedgerRepository, PriceTable, PriceVersion, price};
use ak_scheduler::{
    Heartbeat, JobOutcome, Lease, LeaseConfig, Metrics, Scheduler, SchedulerConfig, SchedulerError,
    WorkerId,
};
use ak_store::{PgPool, StoreError, events, issues, runs};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub use config::{ConfigError, WorkerConfig};
pub use verify::Verdict;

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
    /// `completed`, `max_turns` o el motivo de falla del driver.
    pub outcome: String,
    /// `None` si el lease se perdió antes de cerrar el job.
    pub job_outcome: Option<JobOutcome>,
    /// Estado del issue al terminar (después de verificar, si correspondía).
    pub issue_state: Option<IssueState>,
    pub verdict: Option<Verdict>,
    pub ledger_entries: usize,
    pub lease_lost: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickReport {
    pub scheduled: usize,
    pub runs: Vec<RunReport>,
    pub daily_cap_reached: bool,
}

pub struct Worker {
    config: WorkerConfig,
    pool: PgPool,
    scheduler: Scheduler,
    ledger: LedgerRepository,
    prices: PriceTable,
    worker_id: WorkerId,
    roles: BTreeMap<String, Arc<Role>>,
    /// Roles en pausa por cuota (en memoria, ADR-0018): `resets_at` en segundos epoch, o
    /// `None` si el proveedor no informó reinicio (pausa hasta reiniciar el worker).
    paused: BTreeMap<String, Option<i64>>,
    cap_logged_since: Option<DateTime<Utc>>,
}

impl Worker {
    /// Carga precios y roles (`*.toml` de `roles_dir`, nunca `*.example`) y verifica el login
    /// de cada perfil. Falla si no hay ningún rol: un worker sin roles no puede tomar nada.
    pub async fn new(
        config: WorkerConfig,
        pool: PgPool,
        metrics: Metrics,
    ) -> Result<Self, WorkerError> {
        let prices = load_prices(&config.prices_file, &config.price_version)?;
        let factory = ProfileFactory::new(FactoryConfig {
            tenant: config.tenant,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: config.claude_bin.clone(),
            probe_env: config.agent_env.clone(),
            allowed_env: config.allowed_env.clone(),
        });
        let mut roles = BTreeMap::new();
        for path in role_files(&config.roles_dir)? {
            let role = factory.load_role_file(&path)?;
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
        let mut scheduler_config = SchedulerConfig::new(LeaseConfig {
            ttl: config.lease_ttl,
            grace: config.lease_grace,
        });
        scheduler_config.batch_size = 100;
        let scheduler = Scheduler::new(pool.clone(), scheduler_config, metrics);
        Ok(Self {
            worker_id: WorkerId::new(config.worker_id.clone()),
            ledger: LedgerRepository::new(pool.clone()),
            scheduler,
            prices,
            roles,
            paused: BTreeMap::new(),
            cap_logged_since: None,
            config,
            pool,
        })
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    /// Roles en pausa ahora (las pausas vencidas se levantan al consultar).
    pub fn paused_roles(&mut self) -> Vec<String> {
        let now = epoch_now();
        self.paused
            .retain(|_, resets_at| resets_at.is_none_or(|ts| ts > now));
        self.paused.keys().cloned().collect()
    }

    /// Una vuelta: reencola leases vencidos, crea jobs para issues accionables y corre los
    /// jobs listos de los roles cargados y no pausados, hasta el tope diario.
    pub async fn tick(&mut self) -> Result<TickReport, WorkerError> {
        let mut report = TickReport::default();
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
            if self.daily_cap_reached().await? {
                report.daily_cap_reached = true;
                break;
            }
            let paused = self.paused_roles();
            let active: Vec<String> = self
                .roles
                .keys()
                .filter(|name| !paused.contains(name))
                .cloned()
                .collect();
            let Some(lease) = self
                .scheduler
                .checkout_for_roles(&self.worker_id, &active)
                .await?
            else {
                break;
            };
            let run = self.run_job(lease).await?;
            // Una falla de infraestructura no se reintenta en la misma vuelta: sin esto, un
            // tope de tiempo encadena corridas hasta agotar el lease.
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

    async fn daily_cap_reached(&mut self) -> Result<bool, WorkerError> {
        let mut conn = self.pool.acquire().await?;
        let since: DateTime<Utc> = sqlx::query_scalar(
            "SELECT date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
        )
        .fetch_one(&mut *conn)
        .await?;
        let started = runs::count_started_since(&mut conn, since).await?;
        if started < i64::from(self.config.max_runs_per_day) {
            return Ok(false);
        }
        if self.cap_logged_since != Some(since) {
            self.cap_logged_since = Some(since);
            tracing::warn!(
                started,
                max_runs_per_day = self.config.max_runs_per_day,
                "tope diario de corridas alcanzado: el worker deja de tomar jobs hasta mañana (UTC)"
            );
            let day = since.format("%Y-%m-%d").to_string();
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
        }
        Ok(true)
    }

    async fn run_job(&mut self, lease: Lease) -> Result<RunReport, WorkerError> {
        let role = Arc::clone(
            self.roles
                .get(&lease.role)
                .expect("checkout_for_roles solo devuelve roles cargados"),
        );
        self.scheduler.start_run(&lease).await?;
        let issue = {
            let mut conn = self.pool.acquire().await?;
            issues::get(&mut conn, lease.issue_id)
                .await?
                .ok_or(StoreError::NotFound {
                    entity: "issue",
                    id: lease.issue_id.as_uuid(),
                })?
        };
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

        let cancel = CancelFlag::new();
        let prepared = self.prepare_request(&role, &lease, &issue, cancel.clone());
        let (result, workdir) = match prepared {
            Ok((request, workdir)) => {
                let heartbeat = tokio::spawn(heartbeat_loop(
                    self.scheduler.clone(),
                    lease.clone(),
                    self.scheduler.config().lease.heartbeat_interval(),
                    cancel.clone(),
                ));
                let runner = Arc::clone(&role);
                let result =
                    tokio::task::spawn_blocking(move || first_profile(&runner).run(&request)).await;
                heartbeat.abort();
                (result?, Some(workdir))
            }
            Err(err) => {
                tracing::error!(run_id = %lease.run_id, error = %err, "no se pudo preparar la corrida");
                (
                    RunResult {
                        outcome: RunOutcome::Failed(FailureKind::Spawn {
                            message: err.to_string(),
                        }),
                        session_id: None,
                        num_turns: None,
                        usage: Default::default(),
                        directive: None,
                    },
                    None,
                )
            }
        };
        let lease_lost = cancel.is_cancelled();

        // Invariante 3: el asiento va siempre, termine como termine la corrida.
        let ledger_entries = self.record_usage(&role, &lease, &result).await?;
        if let Some(directive) = &result.directive {
            self.apply_directive(directive, &lease, issue.correlation_id)
                .await?;
        }
        let outcome = result.outcome.to_string();
        let mut report = RunReport {
            run_id: lease.run_id,
            issue_id: lease.issue_id,
            role: lease.role.clone(),
            outcome,
            job_outcome: None,
            issue_state: None,
            verdict: None,
            ledger_entries,
            lease_lost,
        };
        if lease_lost {
            tracing::warn!(run_id = %lease.run_id, "lease perdido: corrida abortada, el job queda para el reaper");
            return Ok(report);
        }

        let job_outcome = job_outcome_for(&result.outcome);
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
            let cwd = workdir.unwrap_or_else(|| self.config.workspaces_dir.clone());
            let verdict = verify::verify(
                &result.outcome,
                verify_command.as_deref(),
                &cwd,
                &self.config.agent_env,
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

    /// Comando de verificación del issue: `verify_cmd` del evento que lo originó (`akctl issue
    /// create --verify-cmd`). Sin tabla nueva: el evento es la fuente (ADR-0018).
    async fn issue_verify_command(
        &self,
        issue: &issues::IssueRecord,
    ) -> Result<Option<String>, WorkerError> {
        let Some(event_id) = issue.created_from_event else {
            return Ok(None);
        };
        let mut conn = self.pool.acquire().await?;
        let event = events::get(&mut conn, event_id).await?;
        Ok(event
            .and_then(|e| {
                e.event
                    .payload
                    .get("verify_cmd")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .filter(|cmd| !cmd.trim().is_empty()))
    }

    /// Directorio de trabajo vacío propio de la corrida y archivos del prompt fuera de él.
    fn prepare_request(
        &self,
        role: &Role,
        lease: &Lease,
        issue: &issues::IssueRecord,
        cancel: CancelFlag,
    ) -> Result<(RunRequest, PathBuf), WorkerError> {
        let base = &self.config.workspaces_dir;
        let workdir = base.join(lease.run_id.to_string());
        let prompt_dir = base.join(".ak").join(lease.run_id.to_string());
        let io = |path: &Path, e: std::io::Error| WorkerError::Workspace {
            path: path.display().to_string(),
            message: e.to_string(),
        };
        std::fs::create_dir_all(base).map_err(|e| io(base, e))?;
        std::fs::create_dir(&workdir).map_err(|e| io(&workdir, e))?;
        std::fs::create_dir_all(&prompt_dir).map_err(|e| io(&prompt_dir, e))?;
        let system_prompt_file = prompt_dir.join("l0_l1.txt");
        std::fs::write(&system_prompt_file, l0_prompt(role))
            .map_err(|e| io(&system_prompt_file, e))?;
        // Sin hooks todavía: RTK y el PEP llegan con el sandbox (E3).
        let settings_file = prompt_dir.join("settings.json");
        std::fs::write(&settings_file, "{}\n").map_err(|e| io(&settings_file, e))?;
        let request = RunRequest {
            run_id: lease.run_id,
            cwd: workdir.clone(),
            system_prompt_file,
            append_system_prompt_file: None,
            settings_file,
            mcp_config: None,
            task: format!("{}\n\n{}", issue.title, issue.body),
            resume_session: None,
            env: self.config.agent_env.clone(),
            timeout: role.run_timeout.unwrap_or(self.config.default_run_timeout),
            cancel,
        };
        Ok((request, workdir))
    }

    async fn record_usage(
        &self,
        role: &Role,
        lease: &Lease,
        result: &RunResult,
    ) -> Result<usize, WorkerError> {
        if result.usage.matches_reported() == Some(false) {
            tracing::warn!(
                run_id = %lease.run_id,
                "la suma por turno no coincide con el total informado por la CLI"
            );
        }
        let ctx = first_profile(role).ledger_context(lease.tenant_id, lease.run_id);
        let drafts = ledger_drafts(&ctx, &result.usage);
        for draft in &drafts {
            let entry = price(&self.prices, draft.clone());
            if entry.unpriced() {
                tracing::warn!(run_id = %lease.run_id, model = %draft.model, "asiento sin precio (unpriced)");
            }
            self.ledger.append(&entry).await?;
        }
        Ok(drafts.len())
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

/// L0 del rol: solo datos del rol, nada de la corrida (invariante 4, idéntico byte a byte).
/// Provisional hasta el compilador de contexto (E10).
pub fn l0_prompt(role: &Role) -> String {
    let tools = first_profile(role).spec().tools.join(", ");
    format!(
        "Sos un agente autónomo del rol `{name}` de AgentKernel.\n\
         Trabajás solo dentro del directorio actual, que es propio de esta corrida.\n\
         Herramientas disponibles: {tools}.\n\
         La tarea llega por la entrada estándar. Cumplila sin pedir confirmación y terminá con \
         un resumen breve de lo que hiciste.\n",
        name = role.name,
    )
}

fn first_profile(role: &Role) -> &Profile {
    role.profiles
        .first()
        .expect("la fábrica rechaza roles sin perfiles")
}

fn role_files(dir: &Path) -> Result<Vec<PathBuf>, WorkerError> {
    let err = |message: String| WorkerError::Roles {
        path: dir.display().to_string(),
        message,
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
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
