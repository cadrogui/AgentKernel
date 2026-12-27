#![forbid(unsafe_code)]
//! Cola de trabajo con leases (E2-S3), cero wakes sin trabajo (E2-S5, ADR-0003) y prioridad
//! con aging y bulkheads por rol y por tenant (E2-S4, ADR-0031). Agrupación por TTL de rol
//! (E2-S6, ADR-0041): un rol frío retiene sus jobs no urgentes para despertar en ráfaga.
//!
//! El scheduler decide; `ak-store` tiene el SQL y `ak-domain` valida cada transición.
//! La vivacidad es del worker (lease + heartbeat), nunca del modelo.
//!
//! Presupuestos (E5-S2) y circuit breaker (E5-S3, ADR-0022): antes de despachar, el SQL
//! decide si un alcance está agotado o pausado; al terminar una corrida, el breaker decide si
//! el issue o el rol siguen gastando.

pub mod approvals;
mod breaker;
pub mod cache_health;
mod clock;
mod declared;
pub mod deploys;
pub mod efficiency;
pub mod failover;
mod liveness;
pub mod merges;
pub mod objectives;
pub mod planning;
pub mod pr_watches;
pub mod quota;
pub mod tools;
pub mod world;

use std::collections::BTreeMap;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent, IssueId,
    IssueState, JobEvent, JobId, JobState, RawRef, RunEvent, RunId, Subject, TenantId,
};
use ak_ledger::{BudgetLevel, BudgetStatus, LedgerError, budgets};
use ak_store::events::AppendOutcome;
use ak_store::issues::BlockReason;
use ak_store::issues::PauseReason;
use ak_store::jobs::{JobRecord, NewJob, ReadyFilter};
use ak_store::runs::{NewRun, RunEnd, RunOutcome};
use ak_store::{
    PgConnection, PgPool, StoreError, cache, events, issue_events, issues, jobs, runs,
    verifications,
};
use chrono::{DateTime, TimeDelta, Utc};

pub use ak_store::cache::{CacheTtl, RoleCachePolicy, TtlPolicy, WakeStats};
pub use ak_store::jobs::Bulkheads;
pub use ak_store::runs::StalledRun;
pub use ak_telemetry::Metrics;
pub use approvals::ApprovalRequest;
pub use breaker::{BreakerConfig, BreakerTrip};
pub use clock::{Clock, ManualClock};
pub use declared::{AGENT_BLOCKED_OUTCOME, DeclaredNotice};
pub use efficiency::DigestReport;
pub use liveness::{NEEDS_HUMAN_OUTCOME, WorkerReport};

/// `runs.driver_outcome` para corridas cortadas por la parada de emergencia (T-13a, ADR-0075 §5).
pub const PLATFORM_HALTED_OUTCOME: &str = "platform_halted";
pub use planning::{
    PLANNER_CONSUMER, PlanVerdict, PlannerConsumer, PlanningConfig, PlanningRecorded,
};

/// Liberación diferida de `verification_leases` al final de la transacción de cierre de
/// verificación (ADR-0014, RH-26 B5): evita tomar `event_seq` antes de mutar `issues`, `jobs`,
/// `runs`, `notification_fatigue` e `issue_active_fingerprints`.
pub(crate) enum LeaseRelease<'a> {
    None,
    Take {
        run_id: RunId,
        worker_id: Option<&'a str>,
        require_deleted: bool,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum SchedulerError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// El lease ya no es de este worker: venció y lo reencoló el reaper, o el job terminó.
    #[error("el lease del job {job_id} ya no pertenece a este worker")]
    LeaseLost { job_id: JobId },
    #[error("el job {job_id} no está arrendado")]
    NotLeased { job_id: JobId },
    /// La verificación de la corrida ya no es de este worker: su lease venció y el reaper la
    /// cerró (E8-S7). El veredicto tardío se descarta.
    #[error("la verificación de la corrida {run_id} ya fue cerrada por el reaper")]
    VerificationLost { run_id: RunId },
    #[error("el issue {issue_id} no se puede encolar desde {state:?}")]
    NotSchedulable {
        issue_id: IssueId,
        state: IssueState,
    },
    #[error("duración fuera de rango: {0:?}")]
    DurationOutOfRange(Duration),
    /// Una corrida que delega una herramienta larga se cierra con `finish_awaiting_tool`, que
    /// registra la herramienta en la misma transacción (sin ella, nadie despertaría al issue).
    #[error("la corrida {job_id} delegó una herramienta: se cierra con finish_awaiting_tool")]
    ToolRequestRequired { job_id: JobId },
    /// Una falla al guardar la rama del issue se cierra con `finish_repo_save_failed`, que emite
    /// `repo.save_failed` con el repo y el código de error en la misma transacción.
    #[error("la corrida {job_id} falló al guardar el repo: se cierra con finish_repo_save_failed")]
    RepoSaveFailedDedicated { job_id: JobId },
    #[error("argumento inválido en {field}: {value:?}")]
    InvalidArgument { field: &'static str, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkerId(String);

impl WorkerId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseConfig {
    pub ttl: Duration,
    /// Margen después del vencimiento antes de reencolar (latencia de red, pausas del GC).
    pub grace: Duration,
}

impl LeaseConfig {
    /// Cada cuánto debe latir un worker sano: un tercio del TTL (E2-S3).
    pub fn heartbeat_interval(&self) -> Duration {
        self.ttl / 3
    }
}

pub const DEFAULT_AGING_PER_MINUTE: u32 = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct SchedulerConfig {
    pub lease: LeaseConfig,
    /// Leases vencidos tolerados por job, por rol; el resto usa `default_max_attempts`.
    pub max_attempts_by_role: BTreeMap<String, u32>,
    pub default_max_attempts: u32,
    /// Tope de issues o jobs por pasada de `schedule_actionable` y `reap_expired`.
    pub batch_size: i64,
    /// Puntos de prioridad por minuto de espera (aging, E2-S4). Con el valor por defecto, un
    /// job de severidad baja alcanza a uno crítico recién llegado en 5 horas.
    pub aging_per_minute: u32,
    /// Topes de corridas simultáneas por rol y por tenant (E2-S4).
    pub bulkheads: Bulkheads,
    /// Umbrales del breaker por rol (`[breaker]` de `roles/*.toml`); el resto usa
    /// `default_breaker`.
    pub breaker_by_role: BTreeMap<String, BreakerConfig>,
    pub default_breaker: BreakerConfig,
    /// Política de TTL y ráfaga por rol (E2-S6). Un rol que no está no se agrupa. La publica
    /// [`Scheduler::publish_cache_policies`].
    pub cache_by_role: BTreeMap<String, RoleCachePolicy>,
    /// Umbrales del `QuotaGate` (ADR-0033 §1; `policies/quota.toml` los sobrescribe).
    pub quota: ak_domain::QuotaGate,
    /// Failover a la API para trabajo crítico (E4-S7, ADR-0059), por rol. Vacío = apagado. La
    /// publica [`Scheduler::publish_failover_policies`].
    pub failover: Vec<ak_store::failover::RoleFailoverPolicy>,
}

impl SchedulerConfig {
    pub fn new(lease: LeaseConfig) -> Self {
        Self {
            lease,
            max_attempts_by_role: BTreeMap::new(),
            default_max_attempts: 3,
            batch_size: 100,
            aging_per_minute: DEFAULT_AGING_PER_MINUTE,
            bulkheads: Bulkheads::default(),
            breaker_by_role: BTreeMap::new(),
            default_breaker: BreakerConfig::default(),
            cache_by_role: BTreeMap::new(),
            quota: ak_domain::QuotaGate::default(),
            failover: Vec::new(),
        }
    }

    pub fn breaker(&self, role: &str) -> BreakerConfig {
        self.breaker_by_role
            .get(role)
            .copied()
            .unwrap_or(self.default_breaker)
    }

    pub fn max_attempts(&self, role: &str) -> u32 {
        self.max_attempts_by_role
            .get(role)
            .copied()
            .unwrap_or(self.default_max_attempts)
    }
}

/// Lo que recibe un worker al tomar un job. Lo devuelve en `heartbeat` y `finish`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub tenant_id: TenantId,
    pub role: String,
    pub worker_id: WorkerId,
    pub lease_until: DateTime<Utc>,
    pub attempts: u32,
}

/// Por qué se da por perdido un lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpiryCause {
    LeaseExpired,
    InfraFailure,
    /// Falla transitoria del proveedor (ADR-0030): vuelve con backoff y, al agotar, bloquea
    /// con `provider_unavailable`.
    ProviderUnavailable {
        retry_after: Duration,
    },
    /// Falla al sincronizar o clonar el repositorio (ADR-0074 §3, H37): mismo trato que el
    /// proveedor; al agotar, bloquea con `repo_unavailable`.
    RepoUnavailable {
        retry_after: Duration,
    },
}

impl ExpiryCause {
    const fn run_outcome(self) -> RunOutcome {
        match self {
            Self::LeaseExpired => RunOutcome::LeaseExpired,
            Self::InfraFailure
            | Self::ProviderUnavailable { .. }
            | Self::RepoUnavailable { .. } => RunOutcome::InfraFailure,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::LeaseExpired => "lease_expired",
            Self::InfraFailure => "infra_failure",
            Self::ProviderUnavailable { .. } => "provider_unavailable",
            Self::RepoUnavailable { .. } => "repo_unavailable",
        }
    }
}

/// Cómo terminó la corrida, según el worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutcome {
    /// Issue → `verifying`.
    Completed,
    /// Salió pidiendo una acción R3. Issue → `waiting_approval`.
    AwaitingApproval,
    /// Salió delegando una herramienta larga (E3-S4). Issue → `awaiting_tool`. Solo lo informa
    /// el worker: el cierre es `finish_awaiting_tool`.
    AwaitingTool,
    /// El issue encadenó demasiadas herramientas largas seguidas (E3-S4): no reintentable. Job
    /// → `failed`, issue → `blocked` con `tool_limit`.
    ToolLimit,
    /// La corrida del agente falló con artefacto. Issue → `verifying` (cuentan los verificadores).
    Failed,
    /// Presupuesto agotado. Job → `cancelled`, issue → `paused` (no se re-arrienda solo).
    AbortedBudget,
    /// Sandbox caído, worker sin recursos: se trata como lease vencido (ADR-0014).
    InfraFailure,
    /// Falla transitoria del proveedor (529, 5xx; ADR-0030): como `InfraFailure`, pero el job
    /// no se vuelve a arrendar antes de `retry_after` y, con los intentos agotados, el issue
    /// queda `blocked` con `provider_unavailable`.
    ProviderUnavailable { retry_after: Duration },
    /// No se pudo sincronizar o clonar el repositorio del issue (ADR-0074 §3, H37): mismo trato
    /// que `ProviderUnavailable` (no cuenta para el breaker, `not_before = ahora + retry_after`)
    /// y, con los intentos agotados, el issue queda `blocked` con `repo_unavailable`.
    RepoUnavailable { retry_after: Duration },
    /// No se pudo compilar el contexto (E10-S1): no reintentable. Job → `failed`, issue →
    /// `blocked` con `context_error`.
    ContextError,
    /// El broker no entregó una credencial que el rol declara (E3-S2, ADR-0048): no
    /// reintentable. Job → `failed`, issue → `blocked` con `credential_denied`.
    CredentialDenied,
    /// El router de modelos no encontró un perfil elegible (E11-S2, ADR-0072): no reintentable.
    /// Job → `failed`, issue → `blocked` con `model_unavailable`.
    ModelUnavailable,
    /// La cuota de la suscripción cortó la corrida (E4-S6, ADR-0033 §1): el job vuelve a la
    /// cola sin consumir intento ni contar para el breaker; lo retiene el hold del rol.
    QuotaDeferred,
    /// La parada de emergencia cortó la corrida (T-13a, ADR-0075 §5): el job y el issue vuelven
    /// a la cola sin consumir intento ni contar para el breaker; `job_dispatchable` los retiene
    /// hasta que un humano reanude.
    PlatformHalted,
    /// No se pudo guardar la rama del issue al espejo al cerrar la corrida (T-09b, ADR-0074 §4).
    /// Solo lo informa el worker: el cierre real es `finish_repo_save_failed`.
    RepoSaveFailed,
}

/// Resultado de un checkout con tope diario de corridas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checkout {
    Leased(Lease),
    /// No hay job listo para esos roles.
    Empty,
    /// Ya se abrieron `started` corridas desde `day_start` (00:00 UTC): no se abre otra.
    DailyCapReached {
        started: i64,
        day_start: DateTime<Utc>,
    },
}

/// Clave del advisory lock que serializa los checkouts con topes (diario o bulkheads): la cuenta
/// de corridas y la apertura de la nueva van juntas (cualquier valor fijo; solo tiene que ser el
/// mismo en todos los procesos).
const CHECKOUT_CAP_LOCK: i64 = 0x616b_5f63_6170_0001;

/// Serializa `publish_cache_policies` entre workers que arrancan a la vez (DELETE + INSERT).
const CACHE_POLICY_LOCK: i64 = 0x616b_5f63_6163_0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heartbeat {
    Extended {
        lease_until: DateTime<Utc>,
    },
    /// El lease ya no es de este worker: hay que abandonar la corrida.
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finished {
    pub job: JobState,
    pub issue: IssueState,
    /// `false` si el issue terminó la corrida en el mismo estado en que la empezó. `None` si
    /// quedó en `verifying`: el progreso se decide al verificar.
    pub progressed: Option<bool>,
    /// La corrida que se cerró, si había una abierta.
    pub run_id: Option<RunId>,
    /// El breaker pausó el issue al cerrar la corrida (`issue` es entonces `paused`).
    pub paused_by_breaker: Option<PauseReason>,
}

/// Lo que hizo una pasada de presupuestos (E5-S2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetReport {
    /// Presupuestos que cruzaron el umbral blando y avisaron por primera vez en el período.
    pub soft_notified: Vec<uuid::Uuid>,
    /// Presupuestos agotados que avisaron por primera vez en el período (`budget.exhausted`).
    pub exhausted_notified: Vec<uuid::Uuid>,
    /// Issues que pasaron a `paused` con motivo `budget_hard`.
    pub paused: Vec<IssueId>,
    /// Issues pausados por presupuesto que volvieron a `queued`.
    pub resumed: Vec<IssueId>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// Vencidos con intentos disponibles: volvieron a `queued` con `attempts + 1`.
    pub requeued: Vec<JobId>,
    /// Vencidos con `attempts == max_attempts`: `failed` y evento `job.failed`.
    pub failed: Vec<JobId>,
}

#[derive(Clone)]
pub struct Scheduler {
    pool: PgPool,
    config: SchedulerConfig,
    clock: Clock,
    metrics: Metrics,
}

impl Scheduler {
    /// `metrics` es el registro de `ak-telemetry` que expone `/metrics`; el scheduler
    /// incrementa `wakes_idle_total` y `runs_without_progress{role}`.
    pub fn new(pool: PgPool, config: SchedulerConfig, metrics: Metrics) -> Self {
        Self {
            pool,
            config,
            clock: Clock::Database,
            metrics,
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    pub fn config(&self) -> &SchedulerConfig {
        &self.config
    }

    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Reemplaza en la base las políticas de TTL por las de la configuración (E2-S6). El
    /// checkout las lee en SQL (`job_dispatchable`); todos los workers deberían publicar las
    /// mismas. Sin políticas configuradas no publica nada (no borra las de otros workers). Si
    /// difieren de las vigentes, avisa. Las publicaciones se serializan con un advisory lock.
    pub async fn publish_cache_policies(&self) -> Result<(), SchedulerError> {
        if self.config.cache_by_role.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CACHE_POLICY_LOCK)
            .execute(&mut *tx)
            .await?;
        let current = cache::policies(&mut tx).await?;
        if !current.is_empty() && current != self.config.cache_by_role {
            tracing::warn!(
                ?current,
                configured = ?self.config.cache_by_role,
                "políticas de TTL distintas de las vigentes: se reemplazan"
            );
        }
        cache::replace_policies(
            &mut tx,
            self.config
                .cache_by_role
                .iter()
                .map(|(role, policy)| (role.as_str(), policy)),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// TTL efectivo del cache del rol: el de su política, o con `auto` (y sin política) 1 h si
    /// la separación media entre wakes es menor a 60 min.
    /// Hora del scheduler (la de la base, o la manual en tests): la que usan `ended_at` y el
    /// checkout. La política de sesión (E4-S4) compara con esta, nunca con el reloj del host.
    pub async fn current_time(&self) -> Result<DateTime<Utc>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        self.now(&mut conn).await
    }

    pub async fn cache_ttl(&self, role: &str) -> Result<CacheTtl, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(cache::ttl(&mut conn, role).await?)
    }

    pub async fn wake_stats(&self, role: &str) -> Result<Option<WakeStats>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(cache::wake_stats(&mut conn, role).await?)
    }

    /// ¿El job ya no espera la ráfaga de su rol? Un job retenido sigue en cola sin corrida.
    pub async fn batch_released(&self, job_id: JobId) -> Result<bool, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        Ok(cache::batch_released(&mut conn, job_id, now).await?)
    }

    /// `issue_is_actionable` (SQL) para un issue.
    pub async fn is_actionable(&self, issue_id: IssueId) -> Result<bool, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(issues::is_actionable(&mut conn, issue_id).await?)
    }

    /// Crea un job por cada issue accionable (E2-S5) y registra su motivo. El job cubre los
    /// eventos pendientes del issue y no sale antes de que cierre su ventana de coalescing
    /// (`not_before`; urgente = ya, E2-S2). A un issue `leased` con eventos nuevos le crea un job
    /// que espera a que termine la corrida actual. Varios schedulers pueden correr a la vez: el
    /// índice `jobs_one_queued_per_issue` descarta duplicados.
    ///
    /// Antes aplica los presupuestos ([`Scheduler::enforce_budgets`]); un issue accionable
    /// alcanzado por un presupuesto agotado no recibe job: pasa a `paused` (`budget_hard`) sin
    /// consumir su motivo, que vuelve a valer cuando el presupuesto lo permita.
    pub async fn schedule_actionable(&self) -> Result<Vec<JobId>, SchedulerError> {
        let report = self.enforce_budgets().await?;
        if report != BudgetReport::default() {
            tracing::info!(?report, "pasada de presupuestos");
        }
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let mut created = Vec::new();
        for issue in issues::lock_actionable(&mut tx, self.config.batch_size).await? {
            match issue.state {
                IssueState::Open | IssueState::Queued => {}
                IssueState::Leased
                | IssueState::Verifying
                | IssueState::WaitingApproval
                | IssueState::Blocked
                | IssueState::Paused
                | IssueState::Merging
                | IssueState::AwaitingTool
                | IssueState::AwaitingPr
                | IssueState::Done
                | IssueState::Failed => {
                    return Err(SchedulerError::NotSchedulable {
                        issue_id: issue.id,
                        state: issue.state,
                    });
                }
            }
            if let Some(budget) = issues::exhausted_budget(&mut tx, issue.id, now).await? {
                if issue.state == IssueState::Open {
                    issues::apply(&mut tx, issue.id, IssueEvent::MarkActionable).await?;
                }
                issues::pause(&mut tx, issue.id, PauseReason::BudgetHard).await?;
                tracing::warn!(issue_id = %issue.id, %budget, "presupuesto agotado: issue en pausa sin job");
                continue;
            }
            let Some(job) = self.insert_covering_job(&mut tx, &issue).await? else {
                continue;
            };
            if issue.state == IssueState::Open {
                issues::apply(&mut tx, issue.id, IssueEvent::MarkActionable).await?;
            }
            created.push(job);
        }
        for issue in issues::lock_leased_with_pending(&mut tx, self.config.batch_size).await? {
            if let Some(job) = self.insert_covering_job(&mut tx, &issue).await? {
                created.push(job);
            }
        }
        tx.commit().await?;
        self.refresh_queue_metrics().await?;
        Ok(created)
    }

    /// Presupuestos (E5-S2), en tres pasos cortos:
    /// 1. avisa una vez por período cada presupuesto que cruzó el umbral blando
    ///    (`budget.soft_threshold`) o el duro (`budget.exhausted`); la unicidad la da la
    ///    `dedupe_key` del event log, con el inicio del período;
    /// 2. pausa (`budget_hard`) los issues `queued` alcanzados por un presupuesto agotado;
    /// 3. reanuda los pausados por presupuesto cuando el SQL ve que ya no hay ninguno agotado.
    pub async fn enforce_budgets(&self) -> Result<BudgetReport, SchedulerError> {
        let mut report = BudgetReport::default();
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        for budget in budgets::over_soft(&mut tx, now).await? {
            if self
                .notify_budget(&mut tx, &budget, BudgetLevel::Soft, now)
                .await?
            {
                report.soft_notified.push(budget.id);
            }
            if budget.level == BudgetLevel::Hard
                && self
                    .notify_budget(&mut tx, &budget, BudgetLevel::Hard, now)
                    .await?
            {
                report.exhausted_notified.push(budget.id);
            }
        }
        tx.commit().await?;
        let exhausted = u64::try_from(report.exhausted_notified.len()).unwrap_or(u64::MAX);
        self.metrics.budget_exhausted_total.inc_by(exhausted);

        let mut tx = self.pool.begin().await?;
        for issue_id in
            issues::lock_queued_over_budget(&mut tx, now, self.config.batch_size).await?
        {
            issues::pause(&mut tx, issue_id, PauseReason::BudgetHard).await?;
            report.paused.push(issue_id);
        }
        tx.commit().await?;

        let mut conn = self.pool.acquire().await?;
        for issue_id in issues::budget_paused(&mut conn, self.config.batch_size).await? {
            if issues::resume_budget_paused(&mut conn, issue_id).await? {
                report.resumed.push(issue_id);
            }
        }
        Ok(report)
    }

    /// Agrega el aviso del nivel si es el primero del período; devuelve si lo agregó.
    async fn notify_budget(
        &self,
        conn: &mut PgConnection,
        budget: &BudgetStatus,
        level: BudgetLevel,
        now: DateTime<Utc>,
    ) -> Result<bool, SchedulerError> {
        let kind = match level {
            BudgetLevel::Soft => "budget.soft_threshold",
            BudgetLevel::Hard => "budget.exhausted",
            BudgetLevel::Ok => return Ok(false),
        };
        let period_start = budget.period_start.format("%Y-%m-%dT%H:%MZ");
        let appended = emit_internal(
            conn,
            budget.tenant_id,
            kind,
            Some(format!("{kind}:{}:{period_start}", budget.id)),
            None,
            now,
            serde_json::json!({
                "budget_id": budget.id,
                "scope_kind": budget.scope.as_str(),
                "scope_id": budget.scope_id,
                "period": budget.period.as_str(),
                "period_start": budget.period_start,
                "limit_weighted": budget.limit_weighted,
                "limit_cost_micros": budget.limit_cost_micros,
                "spent_weighted": budget.spent_weighted,
                "spent_cost_micros": budget.spent_cost_micros,
                "soft_pct": budget.soft_pct,
                "hard_pct": budget.hard_pct,
            }),
            format!("internal:budgets/{}", budget.id),
        )
        .await?;
        let inserted = matches!(appended, AppendOutcome::Inserted { .. });
        if inserted {
            tracing::warn!(
                budget_id = %budget.id,
                scope = budget.scope.as_str(),
                scope_id = %budget.scope_id,
                level = level.as_str(),
                spent = budget.spent_weighted,
                limit = budget.limit_weighted,
                "presupuesto: umbral cruzado"
            );
        }
        Ok(inserted)
    }

    /// Job que cubre lo pendiente del issue (bloqueado por quien llama). El motivo (evento nuevo
    /// o reencolado) lo deriva el insert del issue; la ventana, los eventos pendientes.
    async fn insert_covering_job(
        &self,
        conn: &mut PgConnection,
        issue: &issues::IssueRecord,
    ) -> Result<Option<JobId>, SchedulerError> {
        let window = issue_events::pending_window(conn, issue.id).await?;
        let inserted = jobs::insert(
            conn,
            &NewJob {
                tenant_id: issue.tenant_id,
                issue_id: issue.id,
                max_attempts: self.config.max_attempts(&issue.role),
                role: issue.role.clone(),
                priority: issue.priority,
                not_before: window.not_before,
                coalesce_key: window.coalesce_key,
            },
        )
        .await?;
        let Some(job) = inserted else {
            return Ok(None);
        };
        issue_events::assign_pending(conn, issue.id, job.id).await?;
        issues::consume_triggers(conn, issue.id, issue.last_event_seq).await?;
        Ok(Some(job.id))
    }

    /// Cola por rol (E2-S4): actualiza `jobs_queued{role}` y `jobs_leased{role}` con lo que hay
    /// en la base. Lo llama `schedule_actionable` en cada pasada.
    pub async fn refresh_queue_metrics(&self) -> Result<Vec<jobs::RoleQueue>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let queues = jobs::queues_by_role(&mut conn).await?;
        for gauge in [&self.metrics.jobs_queued, &self.metrics.jobs_leased] {
            gauge.reset();
            gauge.with_label_values(&[ak_telemetry::NO_ROLE]).set(0);
        }
        for queue in &queues {
            self.metrics
                .jobs_queued
                .with_label_values(&[queue.role.as_str()])
                .set(queue.queued);
            self.metrics
                .jobs_leased
                .with_label_values(&[queue.role.as_str()])
                .set(queue.leased);
        }
        Ok(queues)
    }

    /// Prioridad efectiva de un job ahora (con el aging de la configuración).
    pub async fn priority(&self, job_id: JobId) -> Result<jobs::JobPriority, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        Ok(jobs::priority(&mut conn, job_id, now, self.config.aging_per_minute).await?)
    }

    /// Los verificadores aprobaron la corrida. Si llegaron eventos durante ella (o hay un job
    /// esperando detrás), el issue no se cierra: vuelve a `queued` para atenderlos
    /// (`PendingEvents`). Las anotaciones no cuentan (eco del propio agente, E2-S1). El store
    /// corta el bucle: al
    /// pasar `max_pending_reentries` el issue queda `blocked` (motivo `pending_events_limit`) y se
    /// emite `issue.blocked`.
    pub async fn verification_passed(
        &self,
        issue_id: IssueId,
    ) -> Result<IssueState, SchedulerError> {
        let tx = self.pool.begin().await?;
        self.passed_in(tx, issue_id).await
    }

    /// Veredicto de los verificadores de `run_id` (E8-S1, ADR-0042): registra la fila de
    /// `verifications` y aplica `verification_passed` o `verification_failed` en la misma
    /// transacción. Sin fila no hay transición, y viceversa. Consume el lease de la
    /// verificación; si ya no está o hay un canary abierto, `VerificationLost` (E8-S7, RH-26 B2).
    pub async fn record_verification(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        passed: bool,
        verdict: &serde_json::Value,
    ) -> Result<IssueState, SchedulerError> {
        self.record_verification_inner(run_id, issue_id, None, passed, verdict)
            .await
    }

    /// Como [`Self::record_verification`], exigiendo además que el lease de verificación siga
    /// perteneciendo a `worker_id` (impide que un worker zombi robe el lease de un recuperador,
    /// RH-26 B2).
    pub async fn record_verification_for_worker(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: &WorkerId,
        passed: bool,
        verdict: &serde_json::Value,
    ) -> Result<IssueState, SchedulerError> {
        self.record_verification_inner(run_id, issue_id, Some(worker_id.as_str()), passed, verdict)
            .await
    }

    async fn record_verification_inner(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: Option<&str>,
        passed: bool,
        verdict: &serde_json::Value,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        issues::get_for_update(&mut tx, issue_id).await?;
        // Orden global ADR-0014: `issues` → `canary_deployments` → `verification_leases` →
        // `credentials_issued` → `verifications` → mutaciones de cierre → `DELETE
        // verification_leases` (`event_seq`) al final (RH-26 B2/B5).
        if verifications::has_open_canary(&mut tx, run_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        // Sin lease (o perteneciente a otro worker), el reaper o el recuperador ya tomó esta
        // verificación: el veredicto tardío no decide nada.
        if !verifications::lock_lease(&mut tx, run_id, worker_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        verifications::lock_verification_credentials(&mut tx, run_id).await?;
        verifications::insert(&mut tx, run_id, issue_id, passed, verdict).await?;
        let release = LeaseRelease::Take {
            run_id,
            worker_id,
            require_deleted: true,
        };
        if passed {
            self.passed_in_releasing(tx, issue_id, release).await
        } else {
            self.failed_in_releasing(tx, issue_id, release).await
        }
    }

    /// Corta una verificación viva por parada de emergencia (T-13b, ADR-0075 §5): consume el
    /// lease de verificación y devuelve el issue `verifying → queued` con
    /// `requeue_reason = platform_halted`, sin escribir veredicto, sin contar intento ni breaker
    /// y dejando `runs.progressed = NULL`. Si el lease ya no está, devuelve `VerificationLost`.
    pub async fn abort_verification_for_halt(
        &self,
        run_id: RunId,
        issue_id: IssueId,
    ) -> Result<IssueState, SchedulerError> {
        self.abort_verification_for_halt_inner(run_id, issue_id, None)
            .await
    }

    /// Como [`Self::abort_verification_for_halt`], verificando que el lease pertenezca a
    /// `worker_id` (RH-26 B2).
    pub async fn abort_verification_for_halt_for_worker(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: &WorkerId,
    ) -> Result<IssueState, SchedulerError> {
        self.abort_verification_for_halt_inner(run_id, issue_id, Some(worker_id.as_str()))
            .await
    }

    async fn abort_verification_for_halt_inner(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: Option<&str>,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        if !verifications::abort_for_halt(&mut tx, run_id, issue_id, worker_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        tx.commit().await?;
        Ok(IssueState::Queued)
    }

    /// Bloquea una verificación viva cuando el escaneo previo a publicar detecta secretos o
    /// `.home` en la raíz de la rama (T-14, ADR-0074 §5.2, H53).
    ///
    /// En una sola transacción (vía `block_verification_secret_detected` SECURITY DEFINER):
    /// consume el lease de verificación, guarda el veredicto en `verifications`, pasa el issue
    /// `verifying → blocked` con `block_reason = secret_detected`, fija `runs.progressed = false`
    /// y emite `repo.secret_detected` sin contenido del secreto. No dispara el breaker: la corrida
    /// ya cerró `finished` en `finish()` y el issue bloqueado no vuelve a despertar sin reapertura
    /// humana (mismo criterio que `complete_tool_job_save_failed`, T-09d).
    pub async fn block_verification_secret_detected(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verdict: &serde_json::Value,
        repo: &str,
        classes: &[String],
        total_findings: usize,
    ) -> Result<IssueState, SchedulerError> {
        self.block_verification_secret_detected_inner(
            run_id,
            issue_id,
            None,
            verdict,
            repo,
            classes,
            total_findings,
        )
        .await
    }

    /// Como [`Self::block_verification_secret_detected`], exigiendo que el lease pertenezca a
    /// `worker_id` (RH-26 B2).
    #[allow(clippy::too_many_arguments)]
    pub async fn block_verification_secret_detected_for_worker(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: &WorkerId,
        verdict: &serde_json::Value,
        repo: &str,
        classes: &[String],
        total_findings: usize,
    ) -> Result<IssueState, SchedulerError> {
        self.block_verification_secret_detected_inner(
            run_id,
            issue_id,
            Some(worker_id.as_str()),
            verdict,
            repo,
            classes,
            total_findings,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn block_verification_secret_detected_inner(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: Option<&str>,
        verdict: &serde_json::Value,
        repo: &str,
        classes: &[String],
        total_findings: usize,
    ) -> Result<IssueState, SchedulerError> {
        if !ak_domain::is_safe_project_field(repo) {
            return Err(SchedulerError::InvalidArgument {
                field: "repo",
                value: repo.to_owned(),
            });
        }
        if classes.is_empty()
            || classes.len() > 32
            || !classes.iter().all(|c| is_valid_repo_save_code(c))
        {
            return Err(SchedulerError::InvalidArgument {
                field: "classes",
                value: format!("{} clases", classes.len()),
            });
        }
        let total = i32::try_from(total_findings)
            .ok()
            .filter(|&n| n >= 1)
            .ok_or_else(|| SchedulerError::InvalidArgument {
                field: "total_findings",
                value: total_findings.to_string(),
            })?;
        let mut tx = self.pool.begin().await?;
        if !verifications::block_for_secret_detected(
            &mut tx, run_id, issue_id, worker_id, verdict, repo, classes, total,
        )
        .await?
        {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        tx.commit().await?;
        Ok(IssueState::Blocked)
    }

    /// Bloquea una verificación viva cuando la publicación (`git push`) falla de forma permanente,
    /// agota sus reintentos o el broker deniega la credencial (T-16b, ADR-0074 §5.3).
    ///
    /// En una sola transacción (vía `block_verification_push_failed` SECURITY DEFINER): consume el
    /// lease de verificación, guarda el veredicto en `verifications`, pasa el issue
    /// `verifying → blocked` con `block_reason = push_failed`, fija `runs.progressed = false` y
    /// emite `repo.push_failed` (repo, rama, commit, código, intentos; sin texto de git). No
    /// dispara el breaker.
    #[allow(clippy::too_many_arguments)]
    pub async fn block_verification_push_failed(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verdict: &serde_json::Value,
        repo: &str,
        commit: &str,
        reason: &str,
        attempts: u32,
        pr_number: Option<u64>,
    ) -> Result<IssueState, SchedulerError> {
        self.block_verification_push_failed_inner(
            run_id, issue_id, None, verdict, repo, commit, reason, attempts, pr_number,
        )
        .await
    }

    /// Como [`Self::block_verification_push_failed`], exigiendo que el lease pertenezca a
    /// `worker_id` (RH-26 B2).
    #[allow(clippy::too_many_arguments)]
    pub async fn block_verification_push_failed_for_worker(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: &WorkerId,
        verdict: &serde_json::Value,
        repo: &str,
        commit: &str,
        reason: &str,
        attempts: u32,
        pr_number: Option<u64>,
    ) -> Result<IssueState, SchedulerError> {
        self.block_verification_push_failed_inner(
            run_id,
            issue_id,
            Some(worker_id.as_str()),
            verdict,
            repo,
            commit,
            reason,
            attempts,
            pr_number,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn block_verification_push_failed_inner(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        worker_id: Option<&str>,
        verdict: &serde_json::Value,
        repo: &str,
        commit: &str,
        reason: &str,
        attempts: u32,
        pr_number: Option<u64>,
    ) -> Result<IssueState, SchedulerError> {
        if !ak_domain::is_safe_project_field(repo) {
            return Err(SchedulerError::InvalidArgument {
                field: "repo",
                value: repo.to_owned(),
            });
        }
        if !is_valid_sha1(commit) {
            return Err(SchedulerError::InvalidArgument {
                field: "commit",
                value: commit.to_owned(),
            });
        }
        if !is_valid_push_failed_code(reason) {
            return Err(SchedulerError::InvalidArgument {
                field: "reason",
                value: reason.to_owned(),
            });
        }
        let attempts_i32 =
            i32::try_from(attempts).map_err(|_| SchedulerError::InvalidArgument {
                field: "attempts",
                value: attempts.to_string(),
            })?;
        let pr_i64 = match pr_number {
            None => None,
            Some(0) => {
                return Err(SchedulerError::InvalidArgument {
                    field: "pr_number",
                    value: "0".to_owned(),
                });
            }
            Some(n) => Some(
                i64::try_from(n).map_err(|_| SchedulerError::InvalidArgument {
                    field: "pr_number",
                    value: n.to_string(),
                })?,
            ),
        };
        let mut tx = self.pool.begin().await?;
        if !verifications::block_for_push_failed(
            &mut tx,
            run_id,
            issue_id,
            worker_id,
            verdict,
            repo,
            commit,
            reason,
            attempts_i32,
            pr_i64,
        )
        .await?
        {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        tx.commit().await?;
        Ok(IssueState::Blocked)
    }

    async fn passed_in(
        &self,
        tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
    ) -> Result<IssueState, SchedulerError> {
        self.passed_in_releasing(tx, issue_id, LeaseRelease::None)
            .await
    }

    pub(crate) async fn passed_in_releasing(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
        lease_release: LeaseRelease<'_>,
    ) -> Result<IssueState, SchedulerError> {
        issues::get_for_update(&mut tx, issue_id).await?;
        let event = if issues::has_pending_work(&mut tx, issue_id).await? {
            IssueEvent::PendingEvents
        } else {
            IssueEvent::VerificationPassed
        };
        let state = issues::apply(&mut tx, issue_id, event).await?;
        let reentry = event == IssueEvent::PendingEvents && state == IssueState::Queued;
        let state = self
            .after_verification_releasing(tx, issue_id, state, lease_release)
            .await?;
        if reentry {
            self.metrics.pending_events_reentries_total.inc();
        }
        Ok(state)
    }

    /// Los verificadores rechazaron la corrida: cuenta un intento del issue. El tope
    /// (`issues.max_attempts`) lo impone `issues::apply`: al llegar, el issue pasa a `failed` y
    /// el job que esperaba detrás se cancela (un issue terminal no despierta a nadie).
    pub async fn verification_failed(
        &self,
        issue_id: IssueId,
    ) -> Result<IssueState, SchedulerError> {
        let tx = self.pool.begin().await?;
        self.failed_in(tx, issue_id).await
    }

    async fn failed_in(
        &self,
        tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
    ) -> Result<IssueState, SchedulerError> {
        self.failed_in_releasing(tx, issue_id, LeaseRelease::None)
            .await
    }

    pub(crate) async fn failed_in_releasing(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
        lease_release: LeaseRelease<'_>,
    ) -> Result<IssueState, SchedulerError> {
        let state = issues::apply(&mut tx, issue_id, IssueEvent::RecoverableFailure).await?;
        if state == IssueState::Failed {
            jobs::supersede_queued(&mut tx, issue_id, None).await?;
        }
        self.after_verification_releasing(tx, issue_id, state, lease_release)
            .await
    }

    /// Cierra el ciclo de la corrida verificada: fija su progreso con el estado en que quedó el
    /// issue y, si volvió a `queued`, evalúa el breaker del issue. Confirma `tx`.
    async fn after_verification(
        &self,
        tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
        state: IssueState,
    ) -> Result<IssueState, SchedulerError> {
        self.after_verification_releasing(tx, issue_id, state, LeaseRelease::None)
            .await
    }

    /// Como [`Self::after_verification`], consumiendo `verification_leases` al final de la
    /// transacción (orden global ADR-0014, RH-26 B5) antes de confirmar `tx`.
    async fn after_verification_releasing(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        issue_id: IssueId,
        state: IssueState,
        lease_release: LeaseRelease<'_>,
    ) -> Result<IssueState, SchedulerError> {
        let settled = runs::settle_progress(&mut tx, issue_id, state).await?;
        let mut trip = None;
        let mut final_state = state;
        if let Some(run) = &settled {
            let now = self.now(&mut tx).await?;
            trip = breaker::check_issue(&mut tx, issue_id, &self.config.breaker(&run.role), now)
                .await?;
            if trip.is_some() {
                final_state = IssueState::Paused;
            }
        }
        if let LeaseRelease::Take {
            run_id,
            worker_id,
            require_deleted,
        } = lease_release
        {
            let taken = match worker_id {
                Some(worker_id) => {
                    verifications::take_lease_for_worker(&mut tx, run_id, worker_id).await?
                }
                None => verifications::take_lease(&mut tx, run_id).await?,
            };
            if require_deleted && !taken {
                tx.rollback().await?;
                return Err(SchedulerError::VerificationLost { run_id });
            }
        }
        tx.commit().await?;
        if let Some(run) = settled {
            self.record_end(&run.role, run.progressed);
        }
        self.record_trips(trip.as_slice());
        Ok(final_state)
    }

    /// Toma el próximo job listo, lo arrienda a `worker` por `ttl` y abre su corrida.
    pub async fn checkout(&self, worker: &WorkerId) -> Result<Option<Lease>, SchedulerError> {
        Ok(match self.checkout_where(worker, None, None).await? {
            Checkout::Leased(lease) => Some(lease),
            Checkout::Empty | Checkout::DailyCapReached { .. } => None,
        })
    }

    /// Checkout entre `roles` que además respeta un tope de corridas por día UTC (todas las
    /// de la base). La cuenta y la apertura de la corrida van en la misma transacción bajo un
    /// advisory lock: N workers en paralelo nunca abren más de `max_runs_per_day`.
    pub async fn checkout_capped(
        &self,
        worker: &WorkerId,
        roles: &[String],
        max_runs_per_day: u32,
    ) -> Result<Checkout, SchedulerError> {
        self.checkout_where(worker, Some(roles), Some(max_runs_per_day))
            .await
    }

    /// Como [`Scheduler::checkout`], solo entre jobs de `roles` (los que el worker carga y no
    /// tiene en pausa). Con la lista vacía no toma nada.
    pub async fn checkout_for_roles(
        &self,
        worker: &WorkerId,
        roles: &[String],
    ) -> Result<Option<Lease>, SchedulerError> {
        Ok(
            match self.checkout_where(worker, Some(roles), None).await? {
                Checkout::Leased(lease) => Some(lease),
                Checkout::Empty | Checkout::DailyCapReached { .. } => None,
            },
        )
    }

    async fn checkout_where(
        &self,
        worker: &WorkerId,
        roles: Option<&[String]>,
        max_runs_per_day: Option<u32>,
    ) -> Result<Checkout, SchedulerError> {
        if roles.is_some_and(<[String]>::is_empty) {
            return Ok(Checkout::Empty);
        }
        let mut tx = self.pool.begin().await?;
        // Con failover, el tope `max_runs_per_hold` se cuenta bajo el mismo lock (L-073).
        if max_runs_per_day.is_some()
            || !self.config.bulkheads.is_unlimited()
            || !self.config.failover.is_empty()
        {
            // El lock va antes de leer el reloj y contar: la cuenta ve las corridas que
            // confirmó quien tuvo el lock antes (READ COMMITTED, snapshot por sentencia). Con
            // bulkheads, dos checkouts en paralelo no ven el mismo cupo libre.
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(CHECKOUT_CAP_LOCK)
                .execute(&mut *tx)
                .await?;
        }
        if let Some(max) = max_runs_per_day {
            let now = self.now(&mut tx).await?;
            let day_start: DateTime<Utc> = sqlx::query_scalar(
                "SELECT date_trunc('day', $1::timestamptz AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
            )
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
            let started = runs::count_started_since(&mut tx, day_start).await?;
            if started >= i64::from(max) {
                // Rollback explícito: soltar el advisory lock ya, no cuando el pool reuse la
                // conexión (un `Transaction` que se descarta deja el rollback pendiente).
                tx.rollback().await?;
                return Ok(Checkout::DailyCapReached { started, day_start });
            }
        }
        let now = self.now(&mut tx).await?;
        let filter = ReadyFilter {
            now,
            roles,
            aging_per_minute: self.config.aging_per_minute,
            bulkheads: &self.config.bulkheads,
        };
        let Some(job) = jobs::lock_next_ready(&mut tx, &filter).await? else {
            tx.rollback().await?;
            return Ok(Checkout::Empty);
        };
        let lease_until = now + self.delta(self.config.lease.ttl)?;
        let transition = jobs::lease(&mut tx, job.id, worker.as_str(), lease_until).await?;
        // La corrida ve todo lo asociado hasta ahora: lo que llegó con el job en cola (ventana
        // abierta) queda cubierto por este job y no provoca una reentrada al terminar.
        let issue = issues::get(&mut tx, job.issue_id)
            .await?
            .ok_or(StoreError::NotFound {
                entity: "issue",
                id: job.issue_id.as_uuid(),
            })?;
        issue_events::assign_pending(&mut tx, issue.id, job.id).await?;
        issues::consume_triggers(&mut tx, issue.id, issue.last_event_seq).await?;
        let run = runs::insert(
            &mut tx,
            &NewRun {
                tenant_id: job.tenant_id,
                job_id: job.id,
                issue_id: job.issue_id,
                role: job.role.clone(),
                worker_id: worker.as_str().to_string(),
                issue_state_at_start: transition.issue_before,
                started_at: now,
            },
        )
        .await?;
        // Salió por el hold de cuota: corre por la API y queda registrado (E4-S7). Se mira
        // siempre: la política vigente es la de la base, no la de este worker.
        let failover = self
            .record_failover(&mut tx, &job, &issue, run.id, now)
            .await?;
        tx.commit().await?;
        if let Some(record) = &failover {
            tracing::warn!(
                role = %record.role,
                issue_id = %record.issue_id,
                run_id = %record.run_id,
                profile = %record.profile,
                slot = record.slot,
                "failover a la API: incidente crítico con la cuota de la suscripción agotada"
            );
        }
        if !job.has_actionable_reason() {
            self.metrics.wakes_idle_total.inc();
        }
        Ok(Checkout::Leased(Lease {
            job_id: job.id,
            issue_id: job.issue_id,
            run_id: run.id,
            tenant_id: job.tenant_id,
            role: job.role,
            worker_id: worker.clone(),
            lease_until,
            attempts: transition.attempts,
        }))
    }

    /// La corrida arrancó (run `starting → running`).
    pub async fn start_run(&self, lease: &Lease) -> Result<(), SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        runs::apply(&mut conn, lease.run_id, RunEvent::Start).await?;
        Ok(())
    }

    /// Extiende el lease `ttl` desde ahora. Llamar cada `heartbeat_interval()`.
    pub async fn heartbeat(&self, lease: &Lease) -> Result<Heartbeat, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let until = self.now(&mut conn).await? + self.delta(self.config.lease.ttl)?;
        Ok(
            match jobs::extend_lease(&mut conn, lease.job_id, lease.worker_id.as_str(), until)
                .await?
            {
                Some(lease_until) => Heartbeat::Extended { lease_until },
                None => Heartbeat::Lost,
            },
        )
    }

    /// Cierra la corrida del lease. Falla con `LeaseLost` si el lease ya no es de este worker.
    pub async fn finish(
        &self,
        lease: &Lease,
        outcome: JobOutcome,
    ) -> Result<Finished, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let Some(job) =
            jobs::lock_leased(&mut tx, lease.job_id, Some(lease.worker_id.as_str())).await?
        else {
            return Err(SchedulerError::LeaseLost {
                job_id: lease.job_id,
            });
        };
        let (job_event, run_event, run_outcome) = match outcome {
            JobOutcome::Completed => (JobEvent::Complete, RunEvent::Finish, RunOutcome::Completed),
            JobOutcome::AwaitingApproval => (
                JobEvent::CompleteAwaitingApproval,
                RunEvent::Finish,
                RunOutcome::AwaitingApproval,
            ),
            JobOutcome::Failed => (JobEvent::Fail, RunEvent::Fail, RunOutcome::Failed),
            JobOutcome::AbortedBudget => (
                JobEvent::AbortBudget,
                RunEvent::AbortBudget,
                RunOutcome::AbortedBudget,
            ),
            JobOutcome::AwaitingTool => {
                tx.rollback().await?;
                return Err(SchedulerError::ToolRequestRequired { job_id: job.id });
            }
            JobOutcome::RepoSaveFailed => {
                tx.rollback().await?;
                return Err(SchedulerError::RepoSaveFailedDedicated { job_id: job.id });
            }
            JobOutcome::ContextError
            | JobOutcome::CredentialDenied
            | JobOutcome::ToolLimit
            | JobOutcome::ModelUnavailable => {
                let reason = if outcome == JobOutcome::ContextError {
                    BlockReason::ContextError
                } else if outcome == JobOutcome::ToolLimit {
                    BlockReason::ToolLimit
                } else if outcome == JobOutcome::ModelUnavailable {
                    BlockReason::ModelUnavailable
                } else {
                    BlockReason::CredentialDenied
                };
                let transition = jobs::release_unrecoverable(&mut tx, job.id, reason).await?;
                let finished = end_run(
                    &mut tx,
                    &job,
                    transition,
                    RunEvent::Fail,
                    RunOutcome::Failed,
                    now,
                )
                .await?;
                // También cuenta para el breaker del rol (fallos seguidos, ADR-0022).
                return self.close_with_breaker(tx, &job, finished, now).await;
            }
            JobOutcome::QuotaDeferred => {
                // Absorbe al job que esperaba detrás, como un lease vencido, pero sin intento.
                jobs::supersede_queued(&mut tx, job.issue_id, Some(job.id)).await?;
                let transition = jobs::release(&mut tx, job.id, JobEvent::Defer).await?;
                let finished = end_run(
                    &mut tx,
                    &job,
                    transition,
                    RunEvent::Fail,
                    RunOutcome::InfraFailure,
                    now,
                )
                .await?;
                tx.commit().await?;
                return Ok(finished);
            }
            JobOutcome::PlatformHalted => {
                // Mismo patrón que `QuotaDeferred` (T-13a, ADR-0075 §5): vuelve a `queued` sin
                // sumar intento ni breaker, con corrida `cancelled` (`driver_outcome = platform_halted`).
                jobs::supersede_queued(&mut tx, job.issue_id, Some(job.id)).await?;
                let transition = jobs::release(&mut tx, job.id, JobEvent::Defer).await?;
                let finished = end_run(
                    &mut tx,
                    &job,
                    transition,
                    RunEvent::Fail,
                    RunOutcome::Cancelled,
                    now,
                )
                .await?;
                tx.commit().await?;
                return Ok(finished);
            }
            JobOutcome::InfraFailure
            | JobOutcome::ProviderUnavailable { .. }
            | JobOutcome::RepoUnavailable { .. } => {
                let cause = match outcome {
                    JobOutcome::ProviderUnavailable { retry_after } => {
                        ExpiryCause::ProviderUnavailable { retry_after }
                    }
                    JobOutcome::RepoUnavailable { retry_after } => {
                        ExpiryCause::RepoUnavailable { retry_after }
                    }
                    _ => ExpiryCause::InfraFailure,
                };
                let finished = self.expire_locked(&mut tx, &job, now, cause).await?;
                if matches!(
                    cause,
                    ExpiryCause::ProviderUnavailable { .. } | ExpiryCause::RepoUnavailable { .. }
                ) {
                    // Falla del proveedor o del repositorio, no del agente: la acota el backoff y
                    // el bloqueo al agotar, no el breaker (ADR-0022, ADR-0030, ADR-0074 §3).
                    tx.commit().await?;
                    self.record_end(&job.role, finished.progressed);
                    return Ok(finished);
                }
                return self.close_with_breaker(tx, &job, finished, now).await;
            }
        };
        let finished = end_job(&mut tx, &job, job_event, run_event, run_outcome, now).await?;
        if finished.issue == IssueState::Verifying
            && let Some(run_id) = finished.run_id
        {
            // La verificación corre con el job ya cerrado: su propio lease, en la misma
            // transacción que la transición (E8-S7).
            let until = now + self.delta(self.config.lease.ttl)?;
            verifications::insert_lease(
                &mut tx,
                run_id,
                job.issue_id,
                lease.worker_id.as_str(),
                until,
            )
            .await?;
        }
        self.close_with_breaker(tx, &job, finished, now).await
    }

    /// Cierra la corrida cuando falló guardar la rama del issue al espejo (T-09b, ADR-0074 §4).
    /// En una sola transacción: libera el job sin reintento (`repo_save_failed`), cierra la
    /// corrida como fallida, bloquea el issue con `repo_save_failed`, emite el evento de
    /// auditoría `repo.save_failed` (sin salida de `git` ni texto del agente) y actualiza el
    /// breaker igual que `CredentialDenied`.
    pub async fn finish_repo_save_failed(
        &self,
        lease: &Lease,
        repo: &str,
        code: &str,
    ) -> Result<Finished, SchedulerError> {
        if !ak_domain::is_safe_project_field(repo) {
            return Err(SchedulerError::InvalidArgument {
                field: "repo",
                value: repo.to_owned(),
            });
        }
        if !is_valid_repo_save_code(code) {
            return Err(SchedulerError::InvalidArgument {
                field: "code",
                value: code.to_owned(),
            });
        }
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let Some(job) =
            jobs::lock_leased(&mut tx, lease.job_id, Some(lease.worker_id.as_str())).await?
        else {
            tx.rollback().await?;
            return Err(SchedulerError::LeaseLost {
                job_id: lease.job_id,
            });
        };
        let transition =
            jobs::release_unrecoverable(&mut tx, job.id, BlockReason::RepoSaveFailed).await?;
        let finished = end_run(
            &mut tx,
            &job,
            transition,
            RunEvent::Fail,
            RunOutcome::Failed,
            now,
        )
        .await?;
        let issue = issues::get(&mut tx, job.issue_id)
            .await?
            .ok_or(StoreError::NotFound {
                entity: "issue",
                id: job.issue_id.as_uuid(),
            })?;
        emit_internal(
            &mut tx,
            job.tenant_id,
            "repo.save_failed",
            Some(format!("repo.save_failed:{}", lease.run_id)),
            Some(issue.correlation_id),
            now,
            serde_json::json!({
                "issue_id": job.issue_id,
                "run_id": lease.run_id,
                "job_id": job.id,
                "role": job.role,
                "repo": repo,
                "reason": code,
            }),
            format!("internal:runs/{}", lease.run_id),
        )
        .await?;
        self.close_with_breaker(tx, &job, finished, now).await
    }

    /// Extiende el lease de la verificación de la corrida `ttl` desde ahora. Llamar cada
    /// `heartbeat_interval()` mientras corren los verificadores.
    pub async fn heartbeat_verification(&self, lease: &Lease) -> Result<Heartbeat, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let until = self.now(&mut conn).await? + self.delta(self.config.lease.ttl)?;
        Ok(
            match verifications::extend_lease(
                &mut conn,
                lease.run_id,
                lease.worker_id.as_str(),
                until,
            )
            .await?
            {
                Some(lease_until) => Heartbeat::Extended { lease_until },
                None => Heartbeat::Lost,
            },
        )
    }

    /// Cierra las verificaciones trabadas (E8-S7): issues en `verifying` cuyo lease de
    /// verificación venció hace más de `grace` (el worker murió o perdió la base). Registra un
    /// veredicto `verification_lost` y aplica `verification_failed` en la misma transacción
    /// (sin fila no hay transición): el issue vuelve a la cola contando un intento, o pasa a
    /// `failed` si los agotó. Devuelve los issues cerrados.
    pub async fn reap_stale_verifications(&self) -> Result<Vec<IssueId>, SchedulerError> {
        let mut reaped = Vec::new();
        for _ in 0..self.config.batch_size {
            let mut tx = self.pool.begin().await?;
            let now = self.now(&mut tx).await?;
            let cutoff = now - self.delta(self.config.lease.grace)?;
            let Some(stale) = verifications::lock_stale(&mut tx, cutoff, 1)
                .await?
                .into_iter()
                .next()
            else {
                tx.rollback().await?;
                break;
            };
            // RH-26 B2: revalida en sentencia separada bajo `issues FOR UPDATE` que no se haya
            // abierto un canary entre el snapshot de `lock_stale` y `ExecLockRows` (TM_Ok sin EPQ).
            if verifications::has_open_canary_for_issue(&mut tx, stale.issue_id).await? {
                tx.rollback().await?;
                continue;
            }
            let had_lease = stale.worker_id.is_some();
            if had_lease && !verifications::lock_lease(&mut tx, stale.run_id, None).await? {
                tx.rollback().await?;
                continue;
            }
            verifications::lock_verification_credentials(&mut tx, stale.run_id).await?;
            let verdict = serde_json::json!({
                "passed": false,
                "checks": [{
                    "name": "verification",
                    "kind": "verification",
                    "passed": false,
                    "reason": "verification_lost",
                    "evidence": {
                        "worker_id": stale.worker_id,
                        "lease_until": stale.lease_until,
                    },
                }],
            });
            verifications::insert(&mut tx, stale.run_id, stale.issue_id, false, &verdict).await?;
            let state = match self
                .failed_in_releasing(
                    tx,
                    stale.issue_id,
                    LeaseRelease::Take {
                        run_id: stale.run_id,
                        worker_id: None,
                        require_deleted: had_lease,
                    },
                )
                .await
            {
                Ok(state) => state,
                Err(SchedulerError::VerificationLost { .. }) => continue,
                Err(err) => return Err(err),
            };
            self.metrics.verifications_lost_total.inc();
            tracing::warn!(
                issue_id = %stale.issue_id,
                run_id = %stale.run_id,
                worker_id = ?stale.worker_id,
                issue_state = ?state,
                "verificación sin worker: cerrada como verification_lost"
            );
            reaped.push(stale.issue_id);
        }
        Ok(reaped)
    }

    /// Evalúa el breaker del issue (si quedó `queued`) y del rol con la corrida recién
    /// cerrada, confirma `tx` y registra métricas.
    async fn close_with_breaker(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
        job: &JobRecord,
        mut finished: Finished,
        now: DateTime<Utc>,
    ) -> Result<Finished, SchedulerError> {
        let trips = self
            .check_breakers(&mut tx, job, &mut finished, now)
            .await?;
        tx.commit().await?;
        self.record_end(&job.role, finished.progressed);
        self.record_trips(&trips);
        Ok(finished)
    }

    async fn check_breakers(
        &self,
        conn: &mut PgConnection,
        job: &JobRecord,
        finished: &mut Finished,
        now: DateTime<Utc>,
    ) -> Result<Vec<BreakerTrip>, SchedulerError> {
        let config = self.config.breaker(&job.role);
        let mut trips = Vec::new();
        if finished.issue == IssueState::Queued
            && let Some(trip) = breaker::check_issue(conn, job.issue_id, &config, now).await?
        {
            if let BreakerTrip::Issue { reason, .. } = &trip {
                finished.paused_by_breaker = Some(*reason);
            }
            finished.issue = IssueState::Paused;
            trips.push(trip);
        }
        if let Some(run_id) = finished.run_id {
            trips.extend(
                breaker::check_role(conn, job.tenant_id, &job.role, run_id, &config, now).await?,
            );
        }
        Ok(trips)
    }

    /// Cancelación humana de un job arrendado: job `cancelled`, issue `blocked` (ADR-0014).
    pub async fn cancel_by_human(&self, job_id: JobId) -> Result<Finished, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let Some(job) = jobs::lock_leased(&mut tx, job_id, None).await? else {
            return Err(SchedulerError::NotLeased { job_id });
        };
        let finished = end_job(
            &mut tx,
            &job,
            JobEvent::Cancel,
            RunEvent::Fail,
            RunOutcome::Cancelled,
            now,
        )
        .await?;
        tx.commit().await?;
        self.record_end(&job.role, finished.progressed);
        Ok(finished)
    }

    /// Reencola los leases vencidos hace más de `grace` (worker muerto). Con
    /// `attempts == max_attempts`, el job pasa a `failed`, el issue a `blocked` y se emite
    /// `job.failed` en el event log.
    pub async fn reap_expired(&self) -> Result<ReapReport, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let cutoff = now - self.delta(self.config.lease.grace)?;
        let mut report = ReapReport::default();
        let mut ends = Vec::new();
        let mut trips = Vec::new();
        for job in jobs::lock_expired(&mut tx, cutoff, self.config.batch_size).await? {
            let mut finished = self
                .expire_locked(&mut tx, &job, now, ExpiryCause::LeaseExpired)
                .await?;
            trips.extend(
                self.check_breakers(&mut tx, &job, &mut finished, now)
                    .await?,
            );
            match finished.job {
                JobState::Failed => report.failed.push(job.id),
                JobState::Queued | JobState::Leased | JobState::Completed | JobState::Cancelled => {
                    report.requeued.push(job.id)
                }
            }
            ends.push((job.role, finished.progressed));
        }
        tx.commit().await?;
        for (role, progressed) in ends {
            self.record_end(&role, progressed);
        }
        self.record_trips(&trips);
        Ok(report)
    }

    async fn expire_locked(
        &self,
        conn: &mut PgConnection,
        job: &JobRecord,
        now: DateTime<Utc>,
        cause: ExpiryCause,
    ) -> Result<Finished, SchedulerError> {
        // ADR-0014: `attempts` cuenta leases vencidos y el lease que vence con
        // `attempts == max_attempts` agota el job. Hay `max_attempts` reintentos además de la
        // primera corrida: con `max_attempts = 3`, cuatro corridas.
        let exhausted = job.attempts >= job.max_attempts;
        let event = if exhausted {
            JobEvent::ExhaustLease
        } else {
            // El job vuelve a la cola y absorbe al que esperaba detrás (con sus eventos): a lo
            // sumo un job en cola por issue.
            jobs::supersede_queued(conn, job.issue_id, Some(job.id)).await?;
            JobEvent::ExpireLease
        };
        let block = match cause {
            ExpiryCause::ProviderUnavailable { .. } if exhausted => {
                Some(BlockReason::ProviderUnavailable)
            }
            ExpiryCause::RepoUnavailable { .. } if exhausted => Some(BlockReason::RepoUnavailable),
            ExpiryCause::LeaseExpired
            | ExpiryCause::InfraFailure
            | ExpiryCause::ProviderUnavailable { .. }
            | ExpiryCause::RepoUnavailable { .. } => None,
        };
        let finished = end_job_with(
            conn,
            job,
            event,
            RunEvent::Fail,
            cause.run_outcome(),
            now,
            block,
        )
        .await?;
        if exhausted {
            emit_job_failed(conn, job, cause, now).await?;
        } else if let ExpiryCause::ProviderUnavailable { retry_after }
        | ExpiryCause::RepoUnavailable { retry_after } = cause
        {
            jobs::set_not_before(conn, job.id, now + self.delta(retry_after)?).await?;
        }
        Ok(finished)
    }

    fn record_trips(&self, trips: &[BreakerTrip]) {
        let n = u64::try_from(trips.len()).unwrap_or(u64::MAX);
        self.metrics.breaker_trips_total.inc_by(n);
    }

    fn record_end(&self, role: &str, progressed: Option<bool>) {
        if progressed == Some(false) {
            self.metrics
                .runs_without_progress
                .with_label_values(&[role])
                .inc();
        }
    }

    async fn now(&self, conn: &mut PgConnection) -> Result<DateTime<Utc>, SchedulerError> {
        match &self.clock {
            Clock::Database => Ok(sqlx::query_scalar("SELECT now()").fetch_one(conn).await?),
            Clock::Manual(clock) => Ok(clock.now()),
        }
    }

    fn delta(&self, duration: Duration) -> Result<TimeDelta, SchedulerError> {
        TimeDelta::from_std(duration).map_err(|_| SchedulerError::DurationOutOfRange(duration))
    }
}

/// Transición del job (y de su issue) más el cierre de la corrida activa, en la transacción
/// de quien llama.
async fn end_job(
    conn: &mut PgConnection,
    job: &JobRecord,
    job_event: JobEvent,
    run_event: RunEvent,
    outcome: RunOutcome,
    now: DateTime<Utc>,
) -> Result<Finished, SchedulerError> {
    end_job_with(conn, job, job_event, run_event, outcome, now, None).await
}

/// `end_job` con el motivo de bloqueo de un job agotado (`None`: el del evento).
async fn end_job_with(
    conn: &mut PgConnection,
    job: &JobRecord,
    job_event: JobEvent,
    run_event: RunEvent,
    outcome: RunOutcome,
    now: DateTime<Utc>,
    exhausted_reason: Option<BlockReason>,
) -> Result<Finished, SchedulerError> {
    let transition = match exhausted_reason {
        Some(reason) => jobs::release_unrecoverable(conn, job.id, reason).await?,
        None => jobs::release(conn, job.id, job_event).await?,
    };
    end_run(conn, job, transition, run_event, outcome, now).await
}

/// Cierra la corrida activa del job después de su transición.
async fn end_run(
    conn: &mut PgConnection,
    job: &JobRecord,
    transition: jobs::JobTransition,
    run_event: RunEvent,
    outcome: RunOutcome,
    now: DateTime<Utc>,
) -> Result<Finished, SchedulerError> {
    let (progressed, run_id) = match runs::active_for_job(conn, job.id).await? {
        Some(run) => {
            let end = RunEnd {
                outcome,
                ended_at: now,
                issue_state: transition.issue,
            };
            (
                runs::end(conn, run.id, run_event, end).await?.progressed,
                Some(run.id),
            )
        }
        None => (None, None),
    };
    Ok(Finished {
        job: transition.job,
        issue: transition.issue,
        progressed,
        run_id,
        paused_by_breaker: None,
    })
}

async fn emit_job_failed(
    conn: &mut PgConnection,
    job: &JobRecord,
    cause: ExpiryCause,
    now: DateTime<Utc>,
) -> Result<(), SchedulerError> {
    let issue = issues::get(conn, job.issue_id)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "issue",
            id: job.issue_id.as_uuid(),
        })?;
    emit_internal(
        conn,
        job.tenant_id,
        "job.failed",
        Some(format!("job.failed:{}", job.id)),
        Some(issue.correlation_id),
        now,
        serde_json::json!({
            "job_id": job.id,
            "issue_id": job.issue_id,
            "role": job.role,
            "attempts": job.attempts,
            "max_attempts": job.max_attempts,
            "reason": cause.as_str(),
        }),
        format!("internal:jobs/{}", job.id),
    )
    .await?;
    Ok(())
}

/// Agrega un evento interno al log. El dominio no genera ids: el del evento (y el
/// `correlation_id` si no viene) los da Postgres. Sin `dedupe_key`, una nueva por evento.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn emit_internal(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    kind: &str,
    dedupe_key: Option<String>,
    correlation_id: Option<CorrelationId>,
    now: DateTime<Utc>,
    payload: serde_json::Value,
    raw_ref: String,
) -> Result<AppendOutcome, SchedulerError> {
    let (id, correlation): (uuid::Uuid, uuid::Uuid) =
        sqlx::query_as("SELECT gen_random_uuid(), gen_random_uuid()")
            .fetch_one(&mut *conn)
            .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(dedupe_key.unwrap_or_else(|| format!("{kind}:{id}"))),
        correlation_id: correlation_id.unwrap_or(CorrelationId::from_uuid(correlation)),
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(raw_ref),
    };
    Ok(events::append(conn, &event).await?)
}

/// Código de error estable para `repo.save_failed` (`^[a-z][a-z0-9_]{0,39}$`).
pub(crate) fn is_valid_repo_save_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (1..=40).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Código de error estable para `repo.push_failed` (`^[a-z][a-z0-9_]{0,63}$`).
fn is_valid_push_failed_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn is_valid_sha1(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
