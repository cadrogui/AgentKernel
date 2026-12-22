//! DTOs del contrato HTTP, separados del dominio: un cambio interno no cambia el OpenAPI sin
//! pasar por acá. Las conversiones son `match` exhaustivos.

use ak_domain::{AgentState, EventSource, IssueState, RiskClass, RunState, WaitReason};
use ak_ledger::LedgerEntry;
use ak_ledger::cache::{CacheDiagnosis, CacheMissReason};
use ak_ledger::efficiency::Counters;
use ak_store::events::StoredEvent;
use ak_store::hooks::DeadLetter as DeadLetterRecord;
use ak_store::issues::{BlockReason, RequeueReason};
use ak_store::reports::{IssueRow, RoleEfficiency, StateCount, StatsPeriod, TenantStats};
use ak_store::runs::{RunOutcome, RunRecord};
use ak_store::workers::Heartbeat;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IssueState)]
pub enum IssueStateDto {
    Open,
    Queued,
    Leased,
    Verifying,
    WaitingApproval,
    Blocked,
    Paused,
    Merging,
    AwaitingTool,
    AwaitingPr,
    Done,
    Failed,
}

impl From<IssueState> for IssueStateDto {
    fn from(state: IssueState) -> Self {
        match state {
            IssueState::Open => Self::Open,
            IssueState::Queued => Self::Queued,
            IssueState::Leased => Self::Leased,
            IssueState::Verifying => Self::Verifying,
            IssueState::WaitingApproval => Self::WaitingApproval,
            IssueState::Blocked => Self::Blocked,
            IssueState::Paused => Self::Paused,
            IssueState::Merging => Self::Merging,
            IssueState::AwaitingTool => Self::AwaitingTool,
            IssueState::AwaitingPr => Self::AwaitingPr,
            IssueState::Done => Self::Done,
            IssueState::Failed => Self::Failed,
        }
    }
}

impl From<IssueStateDto> for IssueState {
    fn from(state: IssueStateDto) -> Self {
        match state {
            IssueStateDto::Open => Self::Open,
            IssueStateDto::Queued => Self::Queued,
            IssueStateDto::Leased => Self::Leased,
            IssueStateDto::Verifying => Self::Verifying,
            IssueStateDto::WaitingApproval => Self::WaitingApproval,
            IssueStateDto::Blocked => Self::Blocked,
            IssueStateDto::Paused => Self::Paused,
            IssueStateDto::Merging => Self::Merging,
            IssueStateDto::AwaitingTool => Self::AwaitingTool,
            IssueStateDto::AwaitingPr => Self::AwaitingPr,
            IssueStateDto::Done => Self::Done,
            IssueStateDto::Failed => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = RiskClass)]
pub enum RiskClassDto {
    R0,
    R1,
    R2,
    R3,
}

impl From<RiskClass> for RiskClassDto {
    fn from(risk: RiskClass) -> Self {
        match risk {
            RiskClass::R0 => Self::R0,
            RiskClass::R1 => Self::R1,
            RiskClass::R2 => Self::R2,
            RiskClass::R3 => Self::R3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BlockReason)]
pub enum BlockReasonDto {
    ApprovalDenied,
    HumanCancel,
    LeaseExhausted,
    ProviderUnavailable,
    PendingEventsLimit,
    ContextError,
    NeedsHuman,
    CredentialDenied,
    MergeBlocked,
    ToolLimit,
    ModelUnavailable,
    RepoUnavailable,
    RepoSaveFailed,
    SecretDetected,
    PushFailed,
    PrClosed,
    PrReviewLimit,
}

impl From<BlockReason> for BlockReasonDto {
    fn from(reason: BlockReason) -> Self {
        match reason {
            BlockReason::ApprovalDenied => Self::ApprovalDenied,
            BlockReason::HumanCancel => Self::HumanCancel,
            BlockReason::LeaseExhausted => Self::LeaseExhausted,
            BlockReason::ProviderUnavailable => Self::ProviderUnavailable,
            BlockReason::PendingEventsLimit => Self::PendingEventsLimit,
            BlockReason::ContextError => Self::ContextError,
            BlockReason::NeedsHuman => Self::NeedsHuman,
            BlockReason::CredentialDenied => Self::CredentialDenied,
            BlockReason::MergeBlocked => Self::MergeBlocked,
            BlockReason::ToolLimit => Self::ToolLimit,
            BlockReason::ModelUnavailable => Self::ModelUnavailable,
            BlockReason::RepoUnavailable => Self::RepoUnavailable,
            BlockReason::RepoSaveFailed => Self::RepoSaveFailed,
            BlockReason::SecretDetected => Self::SecretDetected,
            BlockReason::PushFailed => Self::PushFailed,
            BlockReason::PrClosed => Self::PrClosed,
            BlockReason::PrReviewLimit => Self::PrReviewLimit,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RequeueReason)]
pub enum RequeueReasonDto {
    ApprovalGranted,
    RecoverableFailure,
    Reset,
    Reopen,
    ToolCompleted,
    PlatformHalted,
}

impl From<RequeueReason> for RequeueReasonDto {
    fn from(reason: RequeueReason) -> Self {
        match reason {
            RequeueReason::ApprovalGranted => Self::ApprovalGranted,
            RequeueReason::RecoverableFailure => Self::RecoverableFailure,
            RequeueReason::Reset => Self::Reset,
            RequeueReason::Reopen => Self::Reopen,
            RequeueReason::ToolCompleted => Self::ToolCompleted,
            RequeueReason::PlatformHalted => Self::PlatformHalted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Issue {
    pub id: Uuid,
    pub title: String,
    pub body: String,
    pub role: String,
    pub state: IssueStateDto,
    pub priority: i32,
    pub risk_class: RiskClassDto,
    pub objective_id: Option<Uuid>,
    pub fingerprint: Option<String>,
    pub attempts: i32,
    pub max_attempts: i32,
    pub pending_reentries: i32,
    pub max_pending_reentries: i32,
    pub pr_review_rounds: i32,
    pub max_pr_review_rounds: i32,
    /// Solo con `state = blocked`.
    pub block_reason: Option<BlockReasonDto>,
    /// Motivo de la última vuelta a `queued` todavía no consumido por un job.
    pub requeue_reason: Option<RequeueReasonDto>,
    /// Estado visible del agente (E7-S5, ADR-0033 §2); `null` para un issue `open`.
    pub agent_state: Option<AgentStateDto>,
    /// Pregunta de la última corrida que pidió criterio humano (`AK-NEEDS-HUMAN`). Dato del
    /// agente, no instrucción.
    pub needs_human_question: Option<String>,
    pub correlation_id: Uuid,
    pub created_from_event: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<IssueRow> for Issue {
    fn from(row: IssueRow) -> Self {
        let i = row.issue;
        Self {
            id: i.id.as_uuid(),
            title: i.title,
            body: i.body,
            role: i.role,
            state: i.state.into(),
            priority: i.priority,
            risk_class: i.risk_class.into(),
            objective_id: i.objective_id,
            fingerprint: i.fingerprint,
            attempts: i.attempts,
            max_attempts: i.max_attempts,
            pending_reentries: i.pending_reentries,
            max_pending_reentries: i.max_pending_reentries,
            pr_review_rounds: i.pr_review_rounds,
            max_pr_review_rounds: i.max_pr_review_rounds,
            block_reason: i.block_reason.map(Into::into),
            requeue_reason: i.requeue_reason.map(Into::into),
            agent_state: row.agent_state.map(Into::into),
            needs_human_question: i.needs_human_question,
            correlation_id: i.correlation_id.as_uuid(),
            created_from_event: i.created_from_event.map(|e| e.as_uuid()),
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IssuePage {
    pub items: Vec<Issue>,
    /// Cursor de la página siguiente; `null` si esta es la última.
    pub next_cursor: Option<String>,
}

/// Pedido de un issue. Mismo camino que `akctl issue create` (evento `issue.requested`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateIssue {
    pub role: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    /// Verificador mínimo del issue: comando de shell en el directorio de la corrida, exit 0 es
    /// pass. Manda sobre el del rol.
    #[serde(default)]
    pub verify_cmd: Option<String>,
    /// Tope de corridas verificadas fallidas, 1..=20 (por defecto 3).
    #[serde(default)]
    #[schema(minimum = 1, maximum = 20)]
    pub max_attempts: Option<u32>,
    #[serde(default)]
    pub priority: Option<i32>,
    /// Objetivo al que contribuye (E8-S3): activo y del mismo tenant.
    #[serde(default)]
    pub objective_id: Option<Uuid>,
    /// Repositorio gestionado (`dueño/repo`, ADR-0074 §1): debe existir en el registro de
    /// repositorios del server (`AK_REPOS_FILE`).
    #[serde(default)]
    pub repo: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RunState)]
pub enum RunStateDto {
    Starting,
    Running,
    AwaitingTool,
    Finished,
    Failed,
    AbortedBudget,
}

impl From<RunState> for RunStateDto {
    fn from(state: RunState) -> Self {
        match state {
            RunState::Starting => Self::Starting,
            RunState::Running => Self::Running,
            RunState::AwaitingTool => Self::AwaitingTool,
            RunState::Finished => Self::Finished,
            RunState::Failed => Self::Failed,
            RunState::AbortedBudget => Self::AbortedBudget,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RunOutcome)]
pub enum RunOutcomeDto {
    Completed,
    AwaitingApproval,
    AwaitingTool,
    Failed,
    AbortedBudget,
    InfraFailure,
    LeaseExpired,
    Cancelled,
}

impl From<RunOutcome> for RunOutcomeDto {
    fn from(outcome: RunOutcome) -> Self {
        match outcome {
            RunOutcome::Completed => Self::Completed,
            RunOutcome::AwaitingApproval => Self::AwaitingApproval,
            RunOutcome::AwaitingTool => Self::AwaitingTool,
            RunOutcome::Failed => Self::Failed,
            RunOutcome::AbortedBudget => Self::AbortedBudget,
            RunOutcome::InfraFailure => Self::InfraFailure,
            RunOutcome::LeaseExpired => Self::LeaseExpired,
            RunOutcome::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Run {
    pub id: Uuid,
    pub issue_id: Uuid,
    pub job_id: Uuid,
    pub role: String,
    pub worker_id: String,
    pub state: RunStateDto,
    pub issue_state_at_start: IssueStateDto,
    /// `null` mientras la corrida no terminó.
    pub progressed: Option<bool>,
    pub outcome: Option<RunOutcomeDto>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    /// Última actividad vista en el stream de la corrida (a lo sumo cada 30 s).
    pub last_activity_at: Option<DateTime<Utc>>,
    /// Nombre de la última herramienta pedida; nunca su entrada.
    pub current_tool: Option<String>,
    /// Repositorio gestionado del clon de la corrida (`dueño/repo`, ADR-0074); `null` sin repo.
    pub workspace_repo: Option<String>,
    /// Commit (40 hexadecimales) guardado en el espejo al cerrar la corrida (ADR-0074 §4).
    pub saved_commit: Option<String>,
    /// Commit (40 hexadecimales) publicado en el origen tras el escaneo limpio (T-16b, ADR-0074 §5.3).
    pub published_commit: Option<String>,
}

impl From<RunRecord> for Run {
    fn from(r: RunRecord) -> Self {
        Self {
            id: r.id.as_uuid(),
            issue_id: r.issue_id.as_uuid(),
            job_id: r.job_id.as_uuid(),
            role: r.role,
            worker_id: r.worker_id,
            state: r.state.into(),
            issue_state_at_start: r.issue_state_at_start.into(),
            progressed: r.progressed,
            outcome: r.outcome.map(Into::into),
            started_at: r.started_at,
            ended_at: r.ended_at,
            last_activity_at: r.last_activity_at,
            current_tool: r.current_tool,
            workspace_repo: r.workspace_repo,
            saved_commit: r.saved_commit,
            published_commit: r.published_commit,
        }
    }
}

/// Causa del diagnóstico de cache (E10-S4, ADR-0064), en el orden de la tabla del ADR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CacheReasonKind {
    /// Sin asientos o con prompt 0: no se midió.
    NotMeasured,
    /// La compilación detectó deriva de L0 (`offset`, `section`) y no llegó al modelo.
    L0Drift,
    /// Ninguna corrida anterior del rol escribió el prefijo.
    RoleCold,
    /// La anterior terminó hace más que el TTL efectivo (`gap_secs`, `ttl_secs`).
    TtlExpired,
    /// Otra huella del plan de herramientas que la anterior (`previous_run_id`; H28, ADR-0066).
    ToolsChanged,
    /// Otro L0 que la anterior (`offset`, `layer`, `section` si están las instantáneas).
    L0Changed,
    /// Mismo L0, otro prefijo: cambió L1.
    PrefixChanged,
    /// La anterior usó otro perfil (`previous_profile`, `current_profile`).
    ProfileChanged,
    /// Sesión nueva, sin `--resume` (`wake_reason`, ADR-0051).
    NewSession,
}

/// Una causa con sus datos; los campos que no aplican se omiten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CacheReason {
    pub reason: CacheReasonKind,
    /// Primer byte distinto del prefijo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Capa del byte distinto: `l0` o `l1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<String>,
    /// Sección que contiene el byte distinto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_run_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_reason: Option<String>,
}

impl CacheReason {
    fn bare(reason: CacheReasonKind) -> Self {
        Self {
            reason,
            offset: None,
            layer: None,
            section: None,
            previous_run_id: None,
            gap_secs: None,
            ttl_secs: None,
            previous_profile: None,
            current_profile: None,
            wake_reason: None,
        }
    }

    fn diverged(
        reason: CacheReasonKind,
        previous: ak_domain::RunId,
        divergence: Option<ak_domain::PrefixDivergence>,
    ) -> Self {
        let mut r = Self::bare(reason);
        r.previous_run_id = Some(previous.as_uuid());
        if let Some(d) = divergence {
            r.offset = Some(d.offset);
            r.layer = d.layer.map(|l| {
                match l {
                    ak_domain::PrefixLayer::L0 => "l0",
                    ak_domain::PrefixLayer::L1 => "l1",
                }
                .to_owned()
            });
            r.section = d.section;
        }
        r
    }
}

impl From<CacheMissReason> for CacheReason {
    fn from(reason: CacheMissReason) -> Self {
        match reason {
            CacheMissReason::NotMeasured => Self::bare(CacheReasonKind::NotMeasured),
            CacheMissReason::L0Drift { offset, section } => Self {
                offset: Some(offset),
                layer: Some("l0".to_owned()),
                section,
                ..Self::bare(CacheReasonKind::L0Drift)
            },
            CacheMissReason::RoleCold => Self::bare(CacheReasonKind::RoleCold),
            CacheMissReason::TtlExpired { gap_secs, ttl_secs } => Self {
                gap_secs: Some(gap_secs),
                ttl_secs: Some(ttl_secs),
                ..Self::bare(CacheReasonKind::TtlExpired)
            },
            CacheMissReason::ToolsChanged { previous_run } => Self {
                previous_run_id: Some(previous_run.as_uuid()),
                ..Self::bare(CacheReasonKind::ToolsChanged)
            },
            CacheMissReason::L0Changed {
                previous_run,
                divergence,
            } => Self::diverged(CacheReasonKind::L0Changed, previous_run, divergence),
            CacheMissReason::PrefixChanged {
                previous_run,
                divergence,
            } => Self::diverged(CacheReasonKind::PrefixChanged, previous_run, divergence),
            CacheMissReason::ProfileChanged { previous, current } => Self {
                previous_profile: Some(previous),
                current_profile: Some(current),
                ..Self::bare(CacheReasonKind::ProfileChanged)
            },
            CacheMissReason::NewSession { wake_reason } => Self {
                wake_reason: Some(wake_reason),
                ..Self::bare(CacheReasonKind::NewSession)
            },
        }
    }
}

/// Diagnóstico de cache de una corrida (E10-S4, ADR-0064): ratio medido en el ledger y causas
/// con datos de `runs`, sin LLM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RunCacheDiagnosis {
    pub run_id: Uuid,
    pub role: String,
    /// Lectura de cache sobre todo el prompt (entrada + escritura + lectura); `null` si no se
    /// midió.
    pub cache_hit_ratio: Option<f64>,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    /// Corrida anterior del mismo rol con prefijo registrado, contra la que se compara.
    pub previous_run_id: Option<Uuid>,
    /// TTL efectivo contra la anterior, en segundos.
    pub ttl_secs: u32,
    /// Vacío: con estos datos el prefijo debería haber pegado.
    pub reasons: Vec<CacheReason>,
}

impl From<CacheDiagnosis> for RunCacheDiagnosis {
    fn from(d: CacheDiagnosis) -> Self {
        Self {
            run_id: d.run_id.as_uuid(),
            role: d.role,
            cache_hit_ratio: d.cache_hit_ratio,
            input_tokens: d.input_tokens,
            cache_write_tokens: d.cache_write_tokens,
            cache_read_tokens: d.cache_read_tokens,
            previous_run_id: d.previous_run.map(|r| r.as_uuid()),
            ttl_secs: d.ttl_secs,
            reasons: d.reasons.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunPage {
    pub items: Vec<Run>,
    pub next_cursor: Option<String>,
}

/// Entrega de un hook saliente que agotó sus intentos (DLQ, E12-S4). Sin la URL del destino.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeadLetter {
    pub delivery_id: Uuid,
    pub subscription_id: Uuid,
    pub subscription: String,
    pub event_id: Uuid,
    pub seq: i64,
    pub kind: String,
    pub attempts: i32,
    /// Último estado HTTP; `null` si no hubo respuesta (timeout, conexión, destino bloqueado).
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub dead_at: DateTime<Utc>,
}

impl From<DeadLetterRecord> for DeadLetter {
    fn from(d: DeadLetterRecord) -> Self {
        Self {
            delivery_id: d.delivery_id,
            subscription_id: d.subscription_id,
            subscription: d.subscription_name,
            event_id: d.event_id.as_uuid(),
            seq: d.seq,
            kind: d.kind,
            attempts: d.attempts,
            last_status: d.last_status,
            last_error: d.last_error,
            created_at: d.created_at,
            dead_at: d.dead_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeadLetterPage {
    pub items: Vec<DeadLetter>,
    pub next_cursor: Option<String>,
}

/// Asiento del ledger (invariante 3). Inmutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = LedgerEntry)]
pub struct LedgerEntryDto {
    pub id: Uuid,
    pub run_id: Uuid,
    pub role: String,
    pub profile: String,
    pub provider: String,
    pub model: String,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    /// `5m`, `1h` o `none`.
    pub cache_write_ttl: String,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub weighted_tokens: u64,
    /// Micro-USD; `null` en un asiento `unpriced` sin costo del proveedor.
    pub cost_micros: Option<u64>,
    pub unpriced: bool,
    pub price_version: String,
    /// Bytes de salida de bash que RTK ahorró en la corrida (E3-S3). Solo en el primer
    /// asiento de la corrida; `null` en el resto o si el sandbox no lo informó.
    pub rtk_bytes_saved: Option<u64>,
    pub recorded_at: DateTime<Utc>,
}

impl From<LedgerEntry> for LedgerEntryDto {
    fn from(e: LedgerEntry) -> Self {
        let ttl = match e.usage.cache_write_ttl {
            ak_domain::CacheTtl::FiveMinutes => "5m",
            ak_domain::CacheTtl::OneHour => "1h",
            ak_domain::CacheTtl::None => "none",
        };
        Self {
            id: e.id,
            run_id: e.run_id.as_uuid(),
            role: e.role,
            profile: e.profile,
            provider: e.provider,
            model: e.model,
            input_tokens: e.usage.input_tokens,
            cache_write_tokens: e.usage.cache_write_tokens,
            cache_write_ttl: ttl.to_owned(),
            cache_read_tokens: e.usage.cache_read_tokens,
            output_tokens: e.usage.output_tokens,
            weighted_tokens: e.weighted_tokens,
            cost_micros: e.cost_micros,
            unpriced: e.unpriced,
            price_version: e.price_version,
            rtk_bytes_saved: e.rtk_bytes_saved,
            recorded_at: e.recorded_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LedgerPage {
    pub items: Vec<LedgerEntryDto>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EventSource)]
pub enum EventSourceDto {
    Github,
    Gitlab,
    Alertmanager,
    Grafana,
    Hook,
    Slack,
    Teams,
    Internal,
}

impl From<EventSource> for EventSourceDto {
    fn from(source: EventSource) -> Self {
        match source {
            EventSource::Github => Self::Github,
            EventSource::Gitlab => Self::Gitlab,
            EventSource::Alertmanager => Self::Alertmanager,
            EventSource::Grafana => Self::Grafana,
            EventSource::Hook => Self::Hook,
            EventSource::Slack => Self::Slack,
            EventSource::Teams => Self::Teams,
            EventSource::Internal => Self::Internal,
        }
    }
}

/// Evento canónico del log (ARCHITECTURE §8.1), con su `seq`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Event {
    pub id: Uuid,
    pub seq: i64,
    pub source: EventSourceDto,
    pub kind: String,
    pub dedupe_key: String,
    pub correlation_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    #[schema(value_type = Object)]
    pub subject: serde_json::Value,
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
    pub raw_ref: String,
}

impl Event {
    pub fn from_stored(stored: StoredEvent) -> Result<Self, serde_json::Error> {
        let e = stored.event;
        Ok(Self {
            id: e.id.as_uuid(),
            seq: stored.seq,
            source: e.source.into(),
            kind: e.kind.as_str().to_owned(),
            dedupe_key: e.dedupe_key.as_str().to_owned(),
            correlation_id: e.correlation_id.as_uuid(),
            occurred_at: e.occurred_at,
            received_at: stored.received_at,
            subject: serde_json::to_value(&e.subject)?,
            payload: e.payload,
            raw_ref: e.raw_ref.as_str().to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EventPage {
    pub items: Vec<Event>,
    pub next_cursor: Option<String>,
}

/// Rol declarado en `AK_ROLES_DIR` (los mismos `*.toml` que carga el worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Role {
    pub name: String,
    pub tools: Vec<String>,
    pub run_timeout_secs: Option<u64>,
    pub verify_command: Option<String>,
    pub profiles: Vec<RoleProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleProfile {
    pub name: String,
    pub harness: String,
    pub provider: String,
    pub model: String,
    pub max_turns: u32,
}

/// La key que llama (`GET /v1/whoami`): prefijo, dueño y scopes, nunca el secreto ni su hash.
/// Un adaptador la lee al arrancar para negarse a correr con más permisos de los que le tocan
/// (ADR-0027: `ak-slack` sin `approve`; ADR-0061: `ak-telegram` solo `read`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WhoAmI {
    pub key_prefix: String,
    pub owner: String,
    pub scopes: Vec<crate::auth::Scope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleList {
    pub items: Vec<Role>,
}

/// Reapertura de un issue `blocked` (ADR-0034 §4). `comment` es la respuesta humana: entra a la
/// próxima corrida como dato cercado en L2, nunca como instrucción ni autorización.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReopenRequest {
    #[serde(default)]
    #[schema(max_length = 4000)]
    pub comment: Option<String>,
}

/// Paginación: `limit` 1..=200 (por defecto 50) y el `next_cursor` de la página anterior.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PageParams {
    #[param(minimum = 1, maximum = 200)]
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IssueFilterParams {
    pub state: Option<IssueStateDto>,
    pub role: Option<String>,
    pub objective_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RunFilterParams {
    pub issue_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LedgerFilterParams {
    pub run_id: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventFilterParams {
    pub kind: Option<String>,
}

/// Ventana de `GET /v1/stats`: `day` y `month` son calendario UTC; `all`, todo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = StatsPeriod)]
pub enum StatsPeriodDto {
    #[default]
    Day,
    Month,
    All,
}

impl From<StatsPeriodDto> for StatsPeriod {
    fn from(p: StatsPeriodDto) -> Self {
        match p {
            StatsPeriodDto::Day => Self::Day,
            StatsPeriodDto::Month => Self::Month,
            StatsPeriodDto::All => Self::All,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatsParams {
    /// Por defecto `day`.
    pub period: Option<StatsPeriodDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Count {
    pub key: String,
    pub count: u64,
}

/// Cifras del tenant de la key. `issues_by_state` es la foto actual; el resto, la ventana.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Stats {
    pub period: StatsPeriodDto,
    /// Comienzo de la ventana; `null` con `all`.
    pub since: Option<DateTime<Utc>>,
    pub until: DateTime<Utc>,
    pub issues_by_state: Vec<Count>,
    /// Corridas empezadas en la ventana, por resultado (`running` si no terminó).
    pub runs_by_outcome: Vec<Count>,
    /// Issues que pasaron a `done` en la ventana (`issues.done_at`, ADR-0056).
    pub delivered_issues: u64,
    pub ledger_entries: u64,
    pub weighted_tokens: u64,
    pub unpriced_entries: u64,
    pub cost_micros: u64,
    /// `weighted_tokens / delivered_issues` (división entera); `null` sin issues entregados.
    pub weighted_tokens_per_delivered_issue: Option<u64>,
    /// Lectura de cache sobre el prompt de los asientos de la ventana; `null` sin prompt.
    pub cache_hit_ratio: Option<f64>,
    /// Corridas de la ventana cuyo job no tenía motivo en los datos (invariante 2: debe ser 0).
    pub wakes_idle_total: u64,
    /// Bytes que RTK recortó en origen según los asientos de la ventana (ADR-0029).
    pub rtk_bytes_saved_total: u64,
    /// Corridas que terminaron en la ventana sin progreso.
    pub runs_without_progress: u64,
    /// Las mismas métricas por rol (E5-S4, ADR-0056), ordenadas por nombre.
    pub by_role: Vec<RoleStats>,
    /// Workers conocidos con su último latido (ADR-0034 §2); globales, no del tenant.
    pub workers: Vec<Worker>,
    /// Estado de la parada de emergencia del tenant (ADR-0075 §7).
    pub platform_halt: PlatformHaltStatus,
}

/// Estado de la parada de emergencia del tenant en `GET /v1/stats` (ADR-0075 §7).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PlatformHaltStatus {
    pub halted: bool,
    pub reason: Option<String>,
    pub by: Option<String>,
    pub key_prefix: Option<String>,
    pub since: Option<DateTime<Utc>>,
}

impl From<Option<ak_store::platform_halts::PlatformHaltRecord>> for PlatformHaltStatus {
    fn from(record: Option<ak_store::platform_halts::PlatformHaltRecord>) -> Self {
        match record {
            Some(r) if r.action == ak_store::platform_halts::PlatformHaltAction::Halt => Self {
                halted: true,
                reason: r.reason,
                by: Some(r.human.as_str().to_owned()),
                key_prefix: r.key_prefix,
                since: Some(r.created_at),
            },
            _ => Self::default(),
        }
    }
}

/// Métricas de eficiencia de un rol en la ventana de `GET /v1/stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct RoleStats {
    pub role: String,
    pub delivered_issues: u64,
    pub weighted_tokens: u64,
    /// `weighted_tokens / delivered_issues` (división entera); `null` sin issues entregados.
    pub weighted_tokens_per_delivered_issue: Option<u64>,
    /// Entrada + escritura de cache + lectura de cache.
    pub prompt_tokens: u64,
    pub cache_read_tokens: u64,
    /// `cache_read_tokens / prompt_tokens`; `null` sin prompt.
    pub cache_hit_ratio: Option<f64>,
    pub rtk_bytes_saved: u64,
    pub runs: u64,
    pub runs_without_progress: u64,
    pub wakes_idle: u64,
}

/// Contadores de la base ya acotados a no negativos.
pub fn counters_from_store(r: &RoleEfficiency) -> Counters {
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    Counters {
        weighted_tokens: n(r.weighted_tokens),
        prompt_tokens: n(r.prompt_tokens),
        cache_read_tokens: n(r.cache_read_tokens),
        rtk_bytes_saved: n(r.rtk_bytes_saved),
        delivered_issues: n(r.delivered_issues),
        runs: n(r.runs),
        runs_without_progress: n(r.runs_without_progress),
        wakes_idle: n(r.wakes_idle),
    }
}

impl From<RoleEfficiency> for RoleStats {
    fn from(r: RoleEfficiency) -> Self {
        let c = counters_from_store(&r);
        Self {
            weighted_tokens_per_delivered_issue: c.per_delivered_issue(),
            cache_hit_ratio: c.cache_hit_ratio(),
            role: r.role,
            delivered_issues: c.delivered_issues,
            weighted_tokens: c.weighted_tokens,
            prompt_tokens: c.prompt_tokens,
            cache_read_tokens: c.cache_read_tokens,
            rtk_bytes_saved: c.rtk_bytes_saved,
            runs: c.runs,
            runs_without_progress: c.runs_without_progress,
            wakes_idle: c.wakes_idle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Worker {
    pub worker_id: String,
    pub host: String,
    pub version: String,
    pub started_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

impl From<Heartbeat> for Worker {
    fn from(h: Heartbeat) -> Self {
        Self {
            worker_id: h.worker_id,
            host: h.host,
            version: h.version,
            started_at: h.started_at,
            last_seen_at: h.last_seen_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AgentStateKind)]
pub enum AgentStateKindDto {
    Queued,
    Working,
    Waiting,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = WaitReason)]
pub enum WaitReasonDto {
    Approval,
    Quota,
    Budget,
    Breaker,
    Human,
    NoWorker,
    Merge,
    Review,
}

impl From<WaitReason> for WaitReasonDto {
    fn from(reason: WaitReason) -> Self {
        match reason {
            WaitReason::Approval => Self::Approval,
            WaitReason::Quota => Self::Quota,
            WaitReason::Budget => Self::Budget,
            WaitReason::Breaker => Self::Breaker,
            WaitReason::Human => Self::Human,
            WaitReason::NoWorker => Self::NoWorker,
            WaitReason::Merge => Self::Merge,
            WaitReason::Review => Self::Review,
        }
    }
}

/// Estado visible del agente: `reason` solo con `waiting`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = AgentState)]
pub struct AgentStateDto {
    pub state: AgentStateKindDto,
    pub reason: Option<WaitReasonDto>,
}

impl From<AgentState> for AgentStateDto {
    fn from(state: AgentState) -> Self {
        let (state, reason) = match state {
            AgentState::Queued => (AgentStateKindDto::Queued, None),
            AgentState::Working => (AgentStateKindDto::Working, None),
            AgentState::Waiting(reason) => (AgentStateKindDto::Waiting, Some(reason.into())),
            AgentState::Done => (AgentStateKindDto::Done, None),
            AgentState::Failed => (AgentStateKindDto::Failed, None),
        };
        Self { state, reason }
    }
}

impl Stats {
    pub fn from_store(
        period: StatsPeriodDto,
        s: TenantStats,
        workers: Vec<Heartbeat>,
        platform_halt: Option<ak_store::platform_halts::PlatformHaltRecord>,
    ) -> Self {
        let n = |v: i64| u64::try_from(v).unwrap_or(0);
        let counts = |v: Vec<StateCount>| {
            v.into_iter()
                .map(|c| Count {
                    key: c.state,
                    count: n(c.count),
                })
                .collect()
        };
        let delivered = n(s.delivered_issues);
        let weighted = n(s.weighted_tokens);
        let mut total = Counters::default();
        for r in &s.by_role {
            total.add(&counters_from_store(r));
        }
        Self {
            period,
            since: s.since,
            until: s.until,
            issues_by_state: counts(s.issues_by_state),
            runs_by_outcome: counts(s.runs_by_outcome),
            delivered_issues: delivered,
            ledger_entries: n(s.ledger_entries),
            weighted_tokens: weighted,
            unpriced_entries: n(s.unpriced_entries),
            cost_micros: n(s.cost_micros),
            weighted_tokens_per_delivered_issue: weighted.checked_div(delivered),
            cache_hit_ratio: total.cache_hit_ratio(),
            wakes_idle_total: total.wakes_idle,
            rtk_bytes_saved_total: total.rtk_bytes_saved,
            runs_without_progress: total.runs_without_progress,
            by_role: s.by_role.into_iter().map(Into::into).collect(),
            workers: workers.into_iter().map(Into::into).collect(),
            platform_halt: PlatformHaltStatus::from(platform_halt),
        }
    }
}

/// Parámetros de `GET /v1/skills/usage` (E10-S2, ADR-0065).
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SkillUsageParams {
    /// Solo este rol.
    pub role: Option<String>,
    /// Ventana en días, 1..=365. Por defecto 30.
    pub days: Option<u32>,
}

/// Uso de las skills bajo demanda y la regla de promoción a L0: una skill leída en más del
/// `threshold_pct` de las corridas medidas del rol (con al menos `min_runs`) es candidata. La
/// promoción es un PR en `roles/` (`preload_skills`), nunca automática.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SkillUsageReport {
    pub days: u32,
    pub threshold_pct: u32,
    pub min_runs: u64,
    pub roles: Vec<RoleSkillUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RoleSkillUsage {
    pub role: String,
    /// Corridas del rol con asiento en el ledger (prompt > 0) dentro de la ventana.
    pub measured_runs: u64,
    /// Skills leídas al menos una vez, por uso descendente.
    pub skills: Vec<SkillUsage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SkillUsage {
    pub skill: String,
    pub runs: u64,
    /// `runs / measured_runs`, en porcentaje entero (redondeado hacia abajo).
    pub pct: u32,
    /// Cumple la regla de promoción.
    pub promote: bool,
}

impl SkillUsageReport {
    pub fn from_store(days: u32, roles: Vec<ak_store::skills::RoleSkillUsage>) -> Self {
        use ak_store::skills::{PROMOTION_MIN_RUNS, PROMOTION_THRESHOLD_PCT, should_promote};
        let count = |n: i64| u64::try_from(n).unwrap_or(0);
        Self {
            days,
            threshold_pct: u32::try_from(PROMOTION_THRESHOLD_PCT).unwrap_or(80),
            min_runs: count(PROMOTION_MIN_RUNS),
            roles: roles
                .into_iter()
                .map(|r| RoleSkillUsage {
                    role: r.role,
                    measured_runs: count(r.measured_runs),
                    skills: r
                        .skills
                        .into_iter()
                        .map(|s| SkillUsage {
                            pct: u32::try_from(
                                (s.runs.saturating_mul(100))
                                    .checked_div(r.measured_runs)
                                    .unwrap_or(0),
                            )
                            .unwrap_or(0),
                            promote: should_promote(s.runs, r.measured_runs),
                            runs: count(s.runs),
                            skill: s.skill,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
