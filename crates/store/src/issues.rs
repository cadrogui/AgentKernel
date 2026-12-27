//! Repositorio de issues. El estado solo cambia con `apply`, que valida con `ak-domain`.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueEvent,
    IssueId, IssueState, RawRef, RiskClass, RunId, StateMachine, Subject, TenantId,
};
use chrono::{DateTime, Utc};
use sqlx::{Connection, PgConnection, Row};
use uuid::Uuid;

use crate::{StoreError, codec, events};

/// Largo máximo (en bytes y caracteres) de una huella adicional (espejo de SQL).
pub const MAX_FINGERPRINT_LEN: usize = 256;
/// Tope duro de huellas adicionales por issue (espejo de `c_max_fingerprints` en SQL).
pub const MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE: usize = 8;

/// Por qué un issue está `blocked`. Existe si y solo si el estado es `blocked` (CHECK).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    ApprovalDenied,
    HumanCancel,
    LeaseExhausted,
    /// Se agotaron los intentos por fallas transitorias del proveedor (529, 5xx; ADR-0030).
    ProviderUnavailable,
    /// Se agotaron las reentradas por eventos pendientes (eco del propio agente o tormenta).
    PendingEventsLimit,
    /// No se pudo compilar el contexto de la corrida (E10-S1): reintentar no lo arregla.
    ContextError,
    /// La corrida pidió criterio humano con `AK-NEEDS-HUMAN` (ADR-0034 §4).
    NeedsHuman,
    /// El broker no entregó una credencial que el rol declara (E3-S2, ADR-0048): es
    /// configuración (catálogo, Cedar, proveedor); reintentar no lo arregla.
    CredentialDenied,
    /// El merge no se hizo (E8-S5, ADR-0052): el PDP lo negó o pidió aprobación R3, la forja
    /// lo rechazó, el PR se cerró sin merge o la confirmación no llegó. El detalle va en
    /// `merge_requests.reason` y en `merge.blocked`.
    MergeBlocked,
    /// El issue encadenó demasiadas herramientas largas seguidas (E3-S4, ADR-0057): tope de
    /// profundidad de `request_tool_job`.
    ToolLimit,
    /// El router de modelos no encontró ningún perfil del rol con un modelo elegible (con precio
    /// y sin retirar; E11-S2, ADR-0072): es configuración humana, reintentar no lo arregla.
    ModelUnavailable,
    /// Se agotaron los intentos al sincronizar o clonar el repositorio del issue (T-08,
    /// ADR-0074 §3, H37).
    RepoUnavailable,
    /// No se pudo guardar la rama del issue al espejo al cerrar una corrida (T-09b, ADR-0074 §4).
    RepoSaveFailed,
    /// El escaneo previo a publicar detectó secretos o `.home` en la raíz de la rama (T-14,
    /// ADR-0074 §5.2, H53). Solo lo fija la base (`block_verification_secret_detected`).
    SecretDetected,
    /// La publicación (`git push`) de la rama del issue falló de forma permanente, agotó
    /// reintentos o la credencial fue denegada (T-16b, ADR-0074 §5.3). Solo lo fija la base
    /// (`block_verification_push_failed`).
    PushFailed,
    /// El PR del issue se cerró sin mergear o fue mergeado por `self_actor` fuera de la
    /// plataforma (T-18c, ADR-0077 §4.2).
    PrClosed,
    /// Se alcanzó el tope `max_pr_review_rounds` de vueltas de revisión sobre el PR (T-18c,
    /// ADR-0077 §4.5).
    PrReviewLimit,
}

impl BlockReason {
    pub(crate) const fn as_db(self) -> &'static str {
        match self {
            Self::ApprovalDenied => "approval_denied",
            Self::HumanCancel => "human_cancel",
            Self::LeaseExhausted => "lease_exhausted",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::PendingEventsLimit => "pending_events_limit",
            Self::ContextError => "context_error",
            Self::NeedsHuman => "needs_human",
            Self::CredentialDenied => "credential_denied",
            Self::MergeBlocked => "merge_blocked",
            Self::ToolLimit => "tool_limit",
            Self::ModelUnavailable => "model_unavailable",
            Self::RepoUnavailable => "repo_unavailable",
            Self::RepoSaveFailed => "repo_save_failed",
            Self::SecretDetected => "secret_detected",
            Self::PushFailed => "push_failed",
            Self::PrClosed => "pr_closed",
            Self::PrReviewLimit => "pr_review_limit",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "approval_denied" => Self::ApprovalDenied,
            "human_cancel" => Self::HumanCancel,
            "lease_exhausted" => Self::LeaseExhausted,
            "provider_unavailable" => Self::ProviderUnavailable,
            "pending_events_limit" => Self::PendingEventsLimit,
            "context_error" => Self::ContextError,
            "needs_human" => Self::NeedsHuman,
            "credential_denied" => Self::CredentialDenied,
            "merge_blocked" => Self::MergeBlocked,
            "tool_limit" => Self::ToolLimit,
            "model_unavailable" => Self::ModelUnavailable,
            "repo_unavailable" => Self::RepoUnavailable,
            "repo_save_failed" => Self::RepoSaveFailed,
            "secret_detected" => Self::SecretDetected,
            "push_failed" => Self::PushFailed,
            "pr_closed" => Self::PrClosed,
            "pr_review_limit" => Self::PrReviewLimit,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "block_reason",
                    value: value.to_string(),
                });
            }
        })
    }

    /// Motivo que deja un evento del issue que lleva a `blocked` por `issues::apply`.
    const fn from_issue_event(event: IssueEvent) -> Option<Self> {
        match event {
            IssueEvent::ApprovalDenied => Some(Self::ApprovalDenied),
            IssueEvent::PendingEventsExhausted => Some(Self::PendingEventsLimit),
            IssueEvent::Block => Some(Self::HumanCancel),
            IssueEvent::MergeBlocked => Some(Self::MergeBlocked),
            IssueEvent::PrClosed => Some(Self::PrClosed),
            IssueEvent::PrReviewLimitExhausted => Some(Self::PrReviewLimit),
            IssueEvent::MergeRequested
            | IssueEvent::MergeConfirmed
            | IssueEvent::RequestTool
            | IssueEvent::ToolReturned
            | IssueEvent::PrPublished
            | IssueEvent::PrMerged
            | IssueEvent::PrReviewRequested
            | IssueEvent::MarkActionable
            | IssueEvent::Lease
            | IssueEvent::RunFinished
            | IssueEvent::ReleaseLease
            | IssueEvent::RequestApproval
            | IssueEvent::ApprovalGranted
            | IssueEvent::VerificationPassed
            | IssueEvent::RecoverableFailure
            | IssueEvent::AttemptsExhausted
            | IssueEvent::PendingEvents
            | IssueEvent::Pause
            | IssueEvent::Reset
            | IssueEvent::Reopen => None,
        }
    }
}

/// Por qué un issue está `paused` (E5-S2, E5-S3). Existe si y solo si el estado es `paused`
/// (CHECK) y no cambia mientras dura la pausa (`issues_guard`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseReason {
    /// Un presupuesto que alcanza al issue llegó a su umbral duro. Se reanuda solo cuando el
    /// SQL ve que ningún presupuesto sigue agotado (`resume_budget_paused`).
    BudgetHard,
    /// Breaker: N corridas seguidas sin que el issue cambie de estado. Reset humano.
    NoProgress,
    /// Breaker: N corridas seguidas que fallaron. Reset humano.
    ConsecutiveFailures,
    /// Pausa manual de un humano (E7-S4, `pause_issue`). Solo la levanta `resume_issue`.
    Manual,
}

impl PauseReason {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::BudgetHard => "budget_hard",
            Self::NoProgress => "no_progress",
            Self::ConsecutiveFailures => "consecutive_failures",
            Self::Manual => "manual",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "budget_hard" => Self::BudgetHard,
            "no_progress" => Self::NoProgress,
            "consecutive_failures" => Self::ConsecutiveFailures,
            "manual" => Self::Manual,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "pause_reason",
                    value: value.to_string(),
                });
            }
        })
    }
}

/// Por qué un issue volvió a `queued` sin evento nuevo (E2-S5). Se registra en la transición y
/// se consume al crear el job; sin motivo ni evento nuevo, un issue `queued` no despierta a nadie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequeueReason {
    ApprovalGranted,
    RecoverableFailure,
    Reset,
    Reopen,
    /// La herramienta larga que pidió la corrida anterior terminó (E3-S4, ADR-0057). Solo lo
    /// pone la base (`complete_tool_job` y los vencimientos).
    ToolCompleted,
    /// La verificación de la corrida anterior se cortó por parada de emergencia (T-13b,
    /// ADR-0075 §5). Solo lo pone la base (`abort_verification_for_halt`).
    PlatformHalted,
}

impl RequeueReason {
    pub(crate) const fn as_db(self) -> &'static str {
        match self {
            Self::ApprovalGranted => "approval_granted",
            Self::RecoverableFailure => "recoverable_failure",
            Self::Reset => "reset",
            Self::Reopen => "reopen",
            Self::ToolCompleted => "tool_completed",
            Self::PlatformHalted => "platform_halted",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "approval_granted" => Self::ApprovalGranted,
            "recoverable_failure" => Self::RecoverableFailure,
            "reset" => Self::Reset,
            "reopen" => Self::Reopen,
            "tool_completed" => Self::ToolCompleted,
            "platform_halted" => Self::PlatformHalted,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "requeue_reason",
                    value: value.to_string(),
                });
            }
        })
    }

    /// Motivo que deja el evento al entrar a `queued`, si deja alguno.
    const fn from_event(event: IssueEvent) -> Option<Self> {
        match event {
            IssueEvent::ApprovalGranted => Some(Self::ApprovalGranted),
            IssueEvent::RecoverableFailure => Some(Self::RecoverableFailure),
            IssueEvent::Reset => Some(Self::Reset),
            IssueEvent::Reopen => Some(Self::Reopen),
            IssueEvent::MergeRequested
            | IssueEvent::MergeConfirmed
            | IssueEvent::MergeBlocked
            | IssueEvent::RequestTool
            | IssueEvent::ToolReturned
            | IssueEvent::PrPublished
            | IssueEvent::PrMerged
            | IssueEvent::PrClosed
            | IssueEvent::PrReviewRequested
            | IssueEvent::PrReviewLimitExhausted
            | IssueEvent::MarkActionable
            | IssueEvent::Lease
            | IssueEvent::RunFinished
            | IssueEvent::ReleaseLease
            | IssueEvent::RequestApproval
            | IssueEvent::ApprovalDenied
            | IssueEvent::VerificationPassed
            | IssueEvent::AttemptsExhausted
            | IssueEvent::PendingEvents
            | IssueEvent::PendingEventsExhausted
            | IssueEvent::Pause
            | IssueEvent::Block => None,
        }
    }

    /// Cuenta como corrida verificada (`issues.attempts + 1`, ADR-0014).
    const fn counts_attempt(event: IssueEvent) -> bool {
        match event {
            IssueEvent::RecoverableFailure | IssueEvent::AttemptsExhausted => true,
            IssueEvent::MergeRequested
            | IssueEvent::MergeConfirmed
            | IssueEvent::MergeBlocked
            | IssueEvent::RequestTool
            | IssueEvent::ToolReturned
            | IssueEvent::PrPublished
            | IssueEvent::PrMerged
            | IssueEvent::PrClosed
            | IssueEvent::PrReviewRequested
            | IssueEvent::PrReviewLimitExhausted
            | IssueEvent::MarkActionable
            | IssueEvent::Lease
            | IssueEvent::RunFinished
            | IssueEvent::ReleaseLease
            | IssueEvent::RequestApproval
            | IssueEvent::ApprovalGranted
            | IssueEvent::ApprovalDenied
            | IssueEvent::VerificationPassed
            | IssueEvent::PendingEvents
            | IssueEvent::PendingEventsExhausted
            | IssueEvent::Pause
            | IssueEvent::Reset
            | IssueEvent::Reopen
            | IssueEvent::Block => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIssue {
    pub tenant_id: TenantId,
    pub objective_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub priority: i32,
    pub risk_class: RiskClass,
    pub fingerprint: Option<String>,
    pub role: String,
    pub correlation_id: CorrelationId,
    /// Evento que originó el issue; cuenta como evento nuevo para `issue_is_actionable`.
    pub created_from_event: Option<EventId>,
    /// Tope de corridas verificadas fallidas (por rol, lo decide quien crea el issue).
    pub max_attempts: u32,
    /// Tope de reentradas verifying → queued por eventos pendientes.
    pub max_pending_reentries: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRecord {
    pub id: IssueId,
    pub tenant_id: TenantId,
    pub objective_id: Option<Uuid>,
    pub title: String,
    pub body: String,
    pub state: IssueState,
    pub priority: i32,
    pub risk_class: RiskClass,
    pub fingerprint: Option<String>,
    pub role: String,
    pub attempts: i32,
    pub created_from_event: Option<EventId>,
    pub correlation_id: CorrelationId,
    /// `seq` del último evento asociado al issue.
    pub last_event_seq: i64,
    /// `seq` del último evento que ya generó un job.
    pub handled_seq: i64,
    pub requeue_reason: Option<RequeueReason>,
    pub max_attempts: i32,
    pub pending_reentries: i32,
    pub max_pending_reentries: i32,
    pub pr_review_rounds: i32,
    pub max_pr_review_rounds: i32,
    pub block_reason: Option<BlockReason>,
    pub pause_reason: Option<PauseReason>,
    /// Último reset humano del breaker: las corridas anteriores no cuentan para dispararlo.
    pub breaker_reset_at: Option<DateTime<Utc>>,
    /// Última pregunta de `AK-NEEDS-HUMAN` (ADR-0034 §4). Dato de terceros: va cercado.
    pub needs_human_question: Option<String>,
    /// Respuesta de la última reapertura humana con comentario.
    pub human_answer: Option<String>,
}

pub async fn create(conn: &mut PgConnection, issue: &NewIssue) -> Result<IssueRecord, StoreError> {
    insert(conn, issue, "")
        .await?
        .ok_or(StoreError::Invalid("el insert de issues no devolvió fila"))
}

/// Como [`create`], salvo que ya haya un issue activo con la misma huella (índice único
/// `issues_one_active_per_fingerprint` o `issue_active_fingerprints_pkey`): entonces no crea nada
/// y devuelve `None`. Con dos transacciones en paralelo (creando o vinculando), la segunda espera
/// a la primera y no duplica (E2-S1, T-17a).
pub async fn create_unless_fingerprint_active(
    conn: &mut PgConnection,
    issue: &NewIssue,
) -> Result<Option<IssueRecord>, StoreError> {
    const ON_CONFLICT: &str = "ON CONFLICT (tenant_id, fingerprint)
            WHERE fingerprint IS NOT NULL AND state NOT IN ('done', 'failed') DO NOTHING";
    if issue.fingerprint.is_none() {
        return insert(conn, issue, ON_CONFLICT).await;
    }
    // Savepoint (o tx si el llamador no abrió una): si la colisión viene del trigger sobre
    // `issue_active_fingerprints` (23505), deshace solo este INSERT para que la tx del router
    // siga sana y pueda sumarse al issue ganador.
    let mut tx = conn.begin().await?;
    match insert(&mut tx, issue, ON_CONFLICT).await {
        Ok(record) => {
            tx.commit().await?;
            Ok(record)
        }
        Err(StoreError::Db(err)) if is_active_fingerprint_conflict(&err) => {
            tx.rollback().await?;
            Ok(None)
        }
        Err(err) => {
            tx.rollback().await?;
            Err(err)
        }
    }
}

fn is_active_fingerprint_conflict(err: &sqlx::Error) -> bool {
    err.as_database_error().is_some_and(|db| {
        db.code().as_deref() == Some("23505")
            && matches!(
                db.constraint(),
                Some("issue_active_fingerprints_pkey" | "issues_one_active_per_fingerprint")
            )
    })
}

async fn insert(
    conn: &mut PgConnection,
    issue: &NewIssue,
    on_conflict: &str,
) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "INSERT INTO issues (tenant_id, objective_id, title, body, priority, risk_class,
            fingerprint, role, correlation_id, created_from_event, last_event_seq,
            max_attempts, max_pending_reentries)
         VALUES ($1, $2, $3, $4, $5, $6::risk_class, $7, $8, $9, $10,
            COALESCE((SELECT seq FROM events WHERE id = $10), 0), $11, $12)
         {on_conflict}
         RETURNING {COLUMNS}"
    ))
    .bind(issue.tenant_id.as_uuid())
    .bind(issue.objective_id)
    .bind(&issue.title)
    .bind(&issue.body)
    .bind(issue.priority)
    .bind(codec::risk_class(issue.risk_class))
    .bind(&issue.fingerprint)
    .bind(&issue.role)
    .bind(issue.correlation_id.as_uuid())
    .bind(issue.created_from_event.map(|id| id.as_uuid()))
    .bind(to_db(issue.max_attempts)?)
    .bind(to_db(issue.max_pending_reentries)?)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

pub async fn get(conn: &mut PgConnection, id: IssueId) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!("SELECT {COLUMNS} FROM issues WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// El issue con su fila bloqueada hasta el fin de la transacción.
pub async fn get_for_update(
    conn: &mut PgConnection,
    id: IssueId,
) -> Result<IssueRecord, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues WHERE id = $1 FOR UPDATE"
    ))
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "issue",
        id: id.as_uuid(),
    })?;
    decode(&row)
}

/// Aplica un evento del issue: bloquea la fila, valida con el dominio y persiste. Si la
/// transición es inválida devuelve el error del dominio y la fila no cambia.
///
/// Los topes del issue los impone acá el repositorio, para todo llamador:
/// - `RecoverableFailure` que llega a `max_attempts` se aplica como `AttemptsExhausted` (`failed`);
/// - `PendingEvents` con `pending_reentries == max_pending_reentries` se aplica como
///   `PendingEventsExhausted` (`blocked`, motivo `pending_events_limit`) y emite `issue.blocked`.
///
/// Además registra el motivo de reencolado, cuenta corridas verificadas fallidas en `attempts` y
/// reinicia `pending_reentries` al cerrar. `Reopen` no va por acá: es humano, ver [`reopen`].
/// Tampoco `ApprovalGranted`/`ApprovalDenied`: son de la saga (`approvals`, ADR-0047).
/// Tampoco `Pause` (lleva motivo: [`pause`]) ni `Reset` (es del presupuesto o de un humano:
/// [`resume_budget_paused`], [`reset_breaker`]).
pub async fn apply(
    conn: &mut PgConnection,
    id: IssueId,
    event: IssueEvent,
) -> Result<IssueState, StoreError> {
    match event {
        IssueEvent::Reopen => {
            return Err(StoreError::Invalid(
                "reabrir un issue es una acción humana: issues::reopen",
            ));
        }
        IssueEvent::Pause => {
            return Err(StoreError::Invalid("una pausa lleva motivo: issues::pause"));
        }
        IssueEvent::Reset => {
            return Err(StoreError::Invalid(
                "salir de paused es del presupuesto o de un humano: issues::resume_budget_paused o issues::reset_breaker",
            ));
        }
        IssueEvent::ApprovalGranted | IssueEvent::ApprovalDenied => {
            return Err(StoreError::Invalid(
                "salir de waiting_approval es de la saga: approvals::decide_with_key o approvals::expire",
            ));
        }
        IssueEvent::ToolReturned => {
            return Err(StoreError::Invalid(
                "salir de awaiting_tool es de la herramienta: tool_jobs::complete, expire o lose_for_worker",
            ));
        }
        IssueEvent::MarkActionable
        | IssueEvent::Lease
        | IssueEvent::RunFinished
        | IssueEvent::ReleaseLease
        | IssueEvent::RequestApproval
        | IssueEvent::VerificationPassed
        | IssueEvent::RecoverableFailure
        | IssueEvent::AttemptsExhausted
        | IssueEvent::PendingEvents
        | IssueEvent::PendingEventsExhausted
        | IssueEvent::Block
        | IssueEvent::MergeRequested
        | IssueEvent::MergeConfirmed
        | IssueEvent::MergeBlocked
        | IssueEvent::RequestTool
        | IssueEvent::PrPublished
        | IssueEvent::PrMerged
        | IssueEvent::PrClosed
        | IssueEvent::PrReviewRequested
        | IssueEvent::PrReviewLimitExhausted => {}
    }
    let issue = get_for_update(conn, id).await?;
    if issue.state == IssueState::AwaitingTool && event == IssueEvent::Block {
        return Err(StoreError::Invalid(
            "salir de awaiting_tool es de la herramienta: tool_jobs::complete_save_failed",
        ));
    }
    if issue.state == IssueState::Verifying && event == IssueEvent::ReleaseLease {
        return Err(StoreError::Invalid(
            "salir de verifying por parada es de verifications::abort_for_halt",
        ));
    }
    if issue.state == IssueState::Verifying && event == IssueEvent::Block {
        return Err(StoreError::Invalid(
            "bloquear desde verifying es de verifications::block_for_secret_detected",
        ));
    }
    if issue.state != IssueState::AwaitingPr
        && matches!(event, IssueEvent::PrMerged | IssueEvent::PrClosed)
    {
        return Err(StoreError::Invalid(
            "cerrar un issue por PR fuera de awaiting_pr es de settle_pr_closure_for_issue",
        ));
    }
    let event = enforce_caps(&issue, event);
    let next = issue.state.apply(event)?;
    let reentries = match event {
        IssueEvent::PendingEvents => issue.pending_reentries + 1,
        IssueEvent::VerificationPassed | IssueEvent::MergeConfirmed | IssueEvent::PrMerged => 0,
        IssueEvent::MergeRequested
        | IssueEvent::MergeBlocked
        | IssueEvent::RequestTool
        | IssueEvent::ToolReturned
        | IssueEvent::PrPublished
        | IssueEvent::PrClosed
        | IssueEvent::PrReviewRequested
        | IssueEvent::PrReviewLimitExhausted => issue.pending_reentries,
        IssueEvent::MarkActionable
        | IssueEvent::Lease
        | IssueEvent::RunFinished
        | IssueEvent::ReleaseLease
        | IssueEvent::RequestApproval
        | IssueEvent::ApprovalGranted
        | IssueEvent::ApprovalDenied
        | IssueEvent::RecoverableFailure
        | IssueEvent::AttemptsExhausted
        | IssueEvent::PendingEventsExhausted
        | IssueEvent::Pause
        | IssueEvent::Reset
        | IssueEvent::Reopen
        | IssueEvent::Block => issue.pending_reentries,
    };
    let pr_review_rounds = match event {
        IssueEvent::PrReviewRequested => issue.pr_review_rounds + 1,
        IssueEvent::VerificationPassed | IssueEvent::MergeConfirmed | IssueEvent::PrMerged => 0,
        IssueEvent::MergeRequested
        | IssueEvent::MergeBlocked
        | IssueEvent::RequestTool
        | IssueEvent::ToolReturned
        | IssueEvent::PrPublished
        | IssueEvent::PrClosed
        | IssueEvent::PrReviewLimitExhausted
        | IssueEvent::MarkActionable
        | IssueEvent::Lease
        | IssueEvent::RunFinished
        | IssueEvent::ReleaseLease
        | IssueEvent::RequestApproval
        | IssueEvent::ApprovalGranted
        | IssueEvent::ApprovalDenied
        | IssueEvent::RecoverableFailure
        | IssueEvent::AttemptsExhausted
        | IssueEvent::PendingEvents
        | IssueEvent::PendingEventsExhausted
        | IssueEvent::Pause
        | IssueEvent::Reset
        | IssueEvent::Reopen
        | IssueEvent::Block => issue.pr_review_rounds,
    };
    let block_reason = match next {
        IssueState::Blocked => BlockReason::from_issue_event(event),
        IssueState::Open
        | IssueState::Queued
        | IssueState::Leased
        | IssueState::Verifying
        | IssueState::WaitingApproval
        | IssueState::Paused
        | IssueState::Merging
        | IssueState::AwaitingTool
        | IssueState::AwaitingPr
        | IssueState::Done
        | IssueState::Failed => None,
    };
    sqlx::query(
        "UPDATE issues SET state = $2::issue_state,
            requeue_reason = COALESCE($3::requeue_reason, requeue_reason),
            attempts = attempts + $4, pending_reentries = $5,
            pr_review_rounds = $6,
            block_reason = $7::block_reason, updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(codec::issue_state(next))
    .bind(RequeueReason::from_event(event).map(RequeueReason::as_db))
    .bind(i32::from(RequeueReason::counts_attempt(event)))
    .bind(reentries)
    .bind(pr_review_rounds)
    .bind(block_reason.map(BlockReason::as_db))
    .execute(&mut *conn)
    .await?;
    if event == IssueEvent::PendingEventsExhausted {
        emit_blocked(conn, &issue, BlockReason::PendingEventsLimit).await?;
    }
    if event == IssueEvent::MergeBlocked {
        emit_blocked(conn, &issue, BlockReason::MergeBlocked).await?;
    }
    if event == IssueEvent::PrClosed {
        emit_blocked(conn, &issue, BlockReason::PrClosed).await?;
    }
    if event == IssueEvent::PrReviewLimitExhausted {
        emit_blocked(conn, &issue, BlockReason::PrReviewLimit).await?;
    }
    if next == IssueState::Done && issue.state != IssueState::Done {
        emit_done(conn, &issue).await?;
    }
    Ok(next)
}

/// `issue.done` (E8-S1): el issue se cerró porque pasó la verificación. Misma
/// transacción que la transición.
async fn emit_done(conn: &mut PgConnection, issue: &IssueRecord) -> Result<(), StoreError> {
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: issue.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new("issue.done"),
        dedupe_key: DedupeKey::new(format!("issue.done:{}", issue.id)),
        correlation_id: issue.correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: serde_json::json!({
            "issue_id": issue.id,
            "role": issue.role,
            "attempts": issue.attempts,
        }),
        raw_ref: RawRef::new(format!("internal:issues/{}", issue.id)),
    };
    events::append(conn, &event).await?;
    Ok(())
}

fn enforce_caps(issue: &IssueRecord, event: IssueEvent) -> IssueEvent {
    match event {
        IssueEvent::RecoverableFailure if issue.attempts + 1 >= issue.max_attempts => {
            IssueEvent::AttemptsExhausted
        }
        IssueEvent::PendingEvents if issue.pending_reentries >= issue.max_pending_reentries => {
            IssueEvent::PendingEventsExhausted
        }
        IssueEvent::PrReviewRequested if issue.pr_review_rounds >= issue.max_pr_review_rounds => {
            IssueEvent::PrReviewLimitExhausted
        }
        IssueEvent::MarkActionable
        | IssueEvent::Lease
        | IssueEvent::RunFinished
        | IssueEvent::ReleaseLease
        | IssueEvent::RequestApproval
        | IssueEvent::ApprovalGranted
        | IssueEvent::ApprovalDenied
        | IssueEvent::VerificationPassed
        | IssueEvent::RecoverableFailure
        | IssueEvent::AttemptsExhausted
        | IssueEvent::PendingEvents
        | IssueEvent::PendingEventsExhausted
        | IssueEvent::Pause
        | IssueEvent::Reset
        | IssueEvent::Reopen
        | IssueEvent::Block
        | IssueEvent::MergeRequested
        | IssueEvent::MergeConfirmed
        | IssueEvent::MergeBlocked
        | IssueEvent::RequestTool
        | IssueEvent::ToolReturned
        | IssueEvent::PrPublished
        | IssueEvent::PrMerged
        | IssueEvent::PrClosed
        | IssueEvent::PrReviewRequested
        | IssueEvent::PrReviewLimitExhausted => event,
    }
}

async fn emit_blocked(
    conn: &mut PgConnection,
    issue: &IssueRecord,
    reason: BlockReason,
) -> Result<(), StoreError> {
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: issue.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new("issue.blocked"),
        dedupe_key: DedupeKey::new(format!("issue.blocked:{}:{id}", issue.id)),
        correlation_id: issue.correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: serde_json::json!({
            "issue_id": issue.id,
            "role": issue.role,
            "reason": reason.as_db(),
            "pending_reentries": issue.pending_reentries,
            "attempts": issue.attempts,
        }),
        raw_ref: RawRef::new(format!("internal:issues/{}", issue.id)),
    };
    events::append(conn, &event).await?;
    Ok(())
}

/// Reapertura humana de un issue `blocked` (`blocked → queued`): reinicia `pending_reentries`,
/// deja el motivo `reopen` y registra `issue.reopened` con `human`. Va por la función SQL
/// `reopen_issue` (SECURITY DEFINER), que solo puede ejecutar el dueño (tests, operación manual):
/// la aplicación reabre únicamente con [`reopen_with_key`], probando la key (ADR-0024).
pub async fn reopen(
    conn: &mut PgConnection,
    id: IssueId,
    human: &HumanId,
) -> Result<IssueState, StoreError> {
    let issue = get_for_update(conn, id).await?;
    let next = issue.state.apply(IssueEvent::Reopen)?;
    let state: String = sqlx::query_scalar("SELECT reopen_issue($1, $2)::text")
        .bind(id.as_uuid())
        .bind(human.as_str())
        .fetch_one(&mut *conn)
        .await?;
    let stored = codec::parse_issue_state(&state)?;
    debug_assert_eq!(stored, next);
    Ok(stored)
}

/// `queued → paused` con motivo (presupuesto o breaker). Pausar es la dirección segura: la
/// aplicación puede hacerlo; salir de la pausa no (ver [`resume_budget_paused`] y
/// [`reset_breaker`]). No consume el motivo de reencolado ni los eventos pendientes: al
/// volver a `queued`, el issue sigue accionable por lo mismo que antes.
pub async fn pause(
    conn: &mut PgConnection,
    id: IssueId,
    reason: PauseReason,
) -> Result<IssueState, StoreError> {
    let issue = get_for_update(conn, id).await?;
    if issue.state == IssueState::AwaitingTool {
        return Err(StoreError::Invalid(
            "pausar desde awaiting_tool es de pause_issue (issues::pause_manual)",
        ));
    }
    let next = issue.state.apply(IssueEvent::Pause)?;
    sqlx::query(
        "UPDATE issues SET state = $2::issue_state, pause_reason = $3::issue_pause_reason,
            updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(codec::issue_state(next))
    .bind(reason.as_db())
    .execute(&mut *conn)
    .await?;
    Ok(next)
}

/// Reanuda un issue pausado por presupuesto si el SQL ve que ningún presupuesto que lo
/// alcanza sigue agotado (`resume_budget_paused_issue`, SECURITY DEFINER, con la hora de la
/// base). Devuelve si lo reanudó.
pub async fn resume_budget_paused(
    conn: &mut PgConnection,
    id: IssueId,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT resume_budget_paused_issue($1)")
        .bind(id.as_uuid())
        .fetch_one(conn)
        .await?)
}

/// Reset manual del breaker de un issue (`paused → queued`, motivo `reset`): solo con un
/// humano, por `reset_issue_breaker` (SECURITY DEFINER), que deja `breaker.reset` con el
/// actor. Las corridas anteriores dejan de contar para el breaker.
pub async fn reset_breaker(
    conn: &mut PgConnection,
    id: IssueId,
    human: &HumanId,
) -> Result<IssueState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT reset_issue_breaker($1, $2)::text")
        .bind(id.as_uuid())
        .bind(human.as_str())
        .fetch_one(conn)
        .await?;
    codec::parse_issue_state(&state)
}

/// Pausa manual de un issue en cola o esperando herramienta (`queued | awaiting_tool → paused`,
/// motivo `manual`; E7-S4, RH-21). Va por `pause_issue` (SECURITY DEFINER, solo
/// `agentkernel_operator`), que exige el tenant del issue (si no, `no_data_found`), cierra la
/// herramienta larga viva si estaba en `awaiting_tool` y deja `issue.paused` con el humano. `via`
/// es solo auditoría.
pub async fn pause_manual(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    id: IssueId,
    human: &HumanId,
    via: &serde_json::Value,
) -> Result<IssueState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT pause_issue($1, $2, $3, $4)::text")
        .bind(tenant_id.as_uuid())
        .bind(id.as_uuid())
        .bind(human.as_str())
        .bind(via)
        .fetch_one(conn)
        .await?;
    let stored = codec::parse_issue_state(&state)?;
    debug_assert_eq!(
        IssueState::Queued.apply(IssueEvent::Pause).ok(),
        Some(stored)
    );
    debug_assert_eq!(
        IssueState::AwaitingTool.apply(IssueEvent::Pause).ok(),
        Some(stored)
    );
    Ok(stored)
}

/// Cancelación manual de un issue esperando una herramienta larga (`awaiting_tool → blocked`,
/// motivo `human_cancel`; RH-21). Va por `cancel_issue` (SECURITY DEFINER, solo
/// `agentkernel_operator`), que exige el tenant del issue, cierra la herramienta viva como `lost`
/// (emite `tool.completed`), bloquea el issue sin reencolar y deja `issue.blocked` con el humano.
pub async fn cancel_awaiting_tool(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    id: IssueId,
    human: &HumanId,
    via: &serde_json::Value,
) -> Result<IssueState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT cancel_issue($1, $2, $3, $4)::text")
        .bind(tenant_id.as_uuid())
        .bind(id.as_uuid())
        .bind(human.as_str())
        .bind(via)
        .fetch_one(conn)
        .await?;
    let stored = codec::parse_issue_state(&state)?;
    debug_assert_eq!(
        IssueState::AwaitingTool.apply(IssueEvent::Block).ok(),
        Some(stored)
    );
    Ok(stored)
}

/// Reanuda un issue con pausa manual (`paused → queued`; `resume_issue`, solo
/// `agentkernel_operator`). Otra pausa (presupuesto, breaker) responde `check_violation`.
pub async fn resume_manual(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    id: IssueId,
    human: &HumanId,
    via: &serde_json::Value,
) -> Result<IssueState, StoreError> {
    let state: String = sqlx::query_scalar("SELECT resume_issue($1, $2, $3, $4)::text")
        .bind(tenant_id.as_uuid())
        .bind(id.as_uuid())
        .bind(human.as_str())
        .bind(via)
        .fetch_one(conn)
        .await?;
    let stored = codec::parse_issue_state(&state)?;
    debug_assert_eq!(
        IssueState::Paused.apply(IssueEvent::Reset).ok(),
        Some(stored)
    );
    Ok(stored)
}

/// Issues `queued` alcanzados por un presupuesto agotado a `now`, bloqueados (`SKIP LOCKED`).
pub async fn lock_queued_over_budget(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<IssueId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT i.id FROM issues i
         WHERE i.state = 'queued' AND issue_exhausted_budget(i.id, $1) IS NOT NULL
         ORDER BY i.priority DESC, i.created_at, i.id
         LIMIT $2
         FOR UPDATE SKIP LOCKED",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().map(IssueId::from_uuid).collect())
}

/// Issues pausados por presupuesto (candidatos a reanudarse).
pub async fn budget_paused(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM issues WHERE state = 'paused' AND pause_reason = 'budget_hard'
         ORDER BY updated_at, id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().map(IssueId::from_uuid).collect())
}

/// Presupuesto agotado que alcanza al issue a `now` (`issue_exhausted_budget`), si hay.
pub async fn exhausted_budget(
    conn: &mut PgConnection,
    id: IssueId,
    now: DateTime<Utc>,
) -> Result<Option<Uuid>, StoreError> {
    Ok(sqlx::query_scalar("SELECT issue_exhausted_budget($1, $2)")
        .bind(id.as_uuid())
        .bind(now)
        .fetch_one(conn)
        .await?)
}

/// Reapertura humana hecha con una API key (la única que puede la aplicación). La base recibe el
/// secreto de la key del request y lo verifica contra `secret_sha256`: sin el secreto no hay
/// reapertura (42501), aunque la app pueda leer id, prefijo y owner de cualquier key. El humano
/// que queda en `issue.reopened` es el `owner` de la key, junto con `key_id` y `key_prefix`.
pub async fn reopen_with_key(
    conn: &mut PgConnection,
    id: IssueId,
    prefix: &str,
    // El secreto viaja solo como parámetro ligado; quien llama lo guarda en un `Secret`.
    secret: &str,
    // Respuesta humana (ADR-0034 §4): entra a la próxima corrida como dato cercado en L2.
    comment: Option<&str>,
) -> Result<IssueState, StoreError> {
    let issue = get_for_update(conn, id).await?;
    let next = issue.state.apply(IssueEvent::Reopen)?;
    let state: String =
        sqlx::query_scalar("SELECT reopen_issue_with_key($1, $2, $3, $4::text)::text")
            .bind(id.as_uuid())
            .bind(prefix)
            .bind(secret)
            .bind(comment)
            .fetch_one(&mut *conn)
            .await?;
    let stored = codec::parse_issue_state(&state)?;
    debug_assert_eq!(stored, next);
    Ok(stored)
}

/// `issue_is_actionable` (E2-S5, ADR-0003) para un issue.
pub async fn is_actionable(conn: &mut PgConnection, id: IssueId) -> Result<bool, StoreError> {
    sqlx::query_scalar("SELECT issue_is_actionable(i) FROM issues i WHERE i.id = $1")
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "issue",
            id: id.as_uuid(),
        })
}

/// Bloquea hasta `limit` issues accionables, por prioridad y antigüedad.
pub async fn lock_actionable(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues i
         WHERE issue_is_actionable(i)
         ORDER BY i.priority DESC, i.created_at, i.id
         LIMIT $1
         FOR UPDATE SKIP LOCKED"
    ))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Issue creado a partir de ese evento (`created_from_event`), si existe.
pub async fn find_by_origin_event(
    conn: &mut PgConnection,
    event_id: EventId,
) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues WHERE created_from_event = $1"
    ))
    .bind(event_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Issue no terminal (ni `done` ni `failed`) con esa huella —propia en `issues.fingerprint` o
/// adicional en `issue_fingerprints`—, bloqueado; el más antiguo si hay varios. Es el destino de
/// `update_issue` y `annotate` del router (E2-S1, T-17a).
pub async fn find_active_by_fingerprint(
    conn: &mut PgConnection,
    tenant: TenantId,
    fingerprint: &str,
) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues
         WHERE id IN (
             SELECT id FROM issues
             WHERE tenant_id = $1 AND fingerprint = $2 AND state NOT IN ('done', 'failed')
             UNION
             SELECT f.issue_id FROM issue_fingerprints f
             WHERE f.tenant_id = $1 AND f.fingerprint = $2
         )
           AND tenant_id = $1
           AND state NOT IN ('done', 'failed')
         ORDER BY created_at, id
         LIMIT 1
         FOR UPDATE"
    ))
    .bind(tenant.as_uuid())
    .bind(fingerprint)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Huella adicional vinculada a un issue (`issue_fingerprints`, T-17a, ADR-0074 §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueFingerprintRecord {
    pub seq: i64,
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub issue_id: IssueId,
    pub fingerprint: String,
    pub linked_by: String,
    pub run_id: Option<RunId>,
    pub linked_at: DateTime<Utc>,
}

/// Resultado de [`link_fingerprint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkFingerprintOutcome {
    /// `true` si se registró la fila nueva y se emitió `issue.fingerprint_linked`;
    /// `false` si la huella ya pertenecía al mismo issue (adicional o `issues.fingerprint`).
    pub changed: bool,
    pub fingerprint_id: Option<Uuid>,
    pub linked_at: Option<DateTime<Utc>>,
}

/// Errores tipados de [`link_fingerprint`] (T-17a).
#[derive(Debug, thiserror::Error)]
pub enum LinkFingerprintError {
    #[error("la huella ya está activa en otro issue del tenant")]
    AlreadyActive,
    #[error("no hay un lease de verificación vivo para esa corrida y worker")]
    LeaseLost,
    #[error("el issue no está en verifying y no admite vincular huellas")]
    IssueNotVerifying,
    #[error(
        "el issue alcanzó el tope de {MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE} huellas adicionales"
    )]
    LimitExceeded,
    #[error("parámetro inválido al vincular huella: {0}")]
    InvalidInput(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Vincula una huella de PR (`github:pr:<repo>#<n>` o `gitlab:pr:<repo>#<n>`) al issue de la
/// corrida en verificación mediante `link_issue_fingerprint` (SECURITY DEFINER, idempotente).
/// Tenant e issue salen de `run_id`; la función exige lease de verificación vivo de `(run_id,
/// worker_id)`, issue en `verifying`, `runs.workspace_repo` igual a `<repo>` y `linked_by` con
/// forma de identificador (`^[a-z][a-z0-9_.:-]{0,63}$`).
///
/// Emite `issue.fingerprint_linked` cuando `changed = true`, tomando el contador `event_seq` vía
/// `append_event_core`. **Contrato de orden de locks:** debe ser la última operación con candados
/// de su transacción, o ejecutarse en una transacción propia; tomar otros candados después (otra
/// vinculación, crear un issue, cambiar el estado de otro issue) invierte "`event_seq` siempre
/// último" y puede interbloquearse con el router.
///
/// Envuelve la llamada en un savepoint (`conn.begin()`) para que un error tipado (p. ej.
/// `AlreadyActive`) no aborte la transacción del llamador.
pub async fn link_fingerprint(
    conn: &mut PgConnection,
    run_id: RunId,
    worker_id: &str,
    fingerprint: &str,
    linked_by: &str,
) -> Result<LinkFingerprintOutcome, LinkFingerprintError> {
    let mut tx = conn.begin().await.map_err(StoreError::from)?;
    let row = match sqlx::query(
        "SELECT changed, fingerprint_id, linked_at
         FROM link_issue_fingerprint($1, $2, $3, $4)",
    )
    .bind(run_id.as_uuid())
    .bind(worker_id)
    .bind(fingerprint)
    .bind(linked_by)
    .fetch_one(&mut *tx)
    .await
    {
        Ok(row) => {
            tx.commit().await.map_err(StoreError::from)?;
            row
        }
        Err(err) => {
            tx.rollback().await.map_err(StoreError::from)?;
            return Err(map_link_fingerprint_error(err));
        }
    };
    Ok(LinkFingerprintOutcome {
        changed: row.try_get("changed").map_err(StoreError::from)?,
        fingerprint_id: row.try_get("fingerprint_id").map_err(StoreError::from)?,
        linked_at: row.try_get("linked_at").map_err(StoreError::from)?,
    })
}

fn map_link_fingerprint_error(err: sqlx::Error) -> LinkFingerprintError {
    if let Some(db) = err.as_database_error() {
        match db.code().as_deref() {
            Some("23505") if db.constraint() == Some("issue_active_fingerprints_pkey") => {
                return LinkFingerprintError::AlreadyActive;
            }
            Some("P0002") => return LinkFingerprintError::LeaseLost,
            Some("55000") => return LinkFingerprintError::IssueNotVerifying,
            Some("54000") => return LinkFingerprintError::LimitExceeded,
            Some("22023") => return LinkFingerprintError::InvalidInput(db.message().to_owned()),
            _ => {}
        }
    }
    LinkFingerprintError::Store(StoreError::Db(err))
}

/// Huellas adicionales registradas para un issue, en orden de vinculación (`seq ASC`).
pub async fn list_fingerprints(
    conn: &mut PgConnection,
    issue_id: IssueId,
) -> Result<Vec<IssueFingerprintRecord>, StoreError> {
    let rows = sqlx::query(
        "SELECT seq, id, tenant_id, issue_id, fingerprint, linked_by, run_id, linked_at
         FROM issue_fingerprints
         WHERE issue_id = $1
         ORDER BY seq ASC",
    )
    .bind(issue_id.as_uuid())
    .fetch_all(conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(IssueFingerprintRecord {
            seq: row.try_get("seq")?,
            id: row.try_get("id")?,
            tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
            issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
            fingerprint: row.try_get("fingerprint")?,
            linked_by: row.try_get("linked_by")?,
            run_id: row
                .try_get::<Option<Uuid>, _>("run_id")?
                .map(RunId::from_uuid),
            linked_at: row.try_get("linked_at")?,
        });
    }
    Ok(out)
}

/// El issue `id` del tenant si sigue activo (ni `done` ni `failed`), bloqueado: destino de un
/// `update_issue` por id (un comentario humano, E7-S4).
pub async fn find_active_by_id(
    conn: &mut PgConnection,
    tenant: TenantId,
    id: IssueId,
) -> Result<Option<IssueRecord>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues
         WHERE id = $1 AND tenant_id = $2 AND state NOT IN ('done', 'failed')
         FOR UPDATE"
    ))
    .bind(id.as_uuid())
    .bind(tenant.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}

/// Issues `leased` con eventos sin job y sin job en cola: el scheduler les crea el job que
/// espera a que termine la corrida actual (E2-S2).
pub async fn lock_leased_with_pending(
    conn: &mut PgConnection,
    limit: i64,
) -> Result<Vec<IssueRecord>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM issues i
         WHERE i.state = 'leased'
           AND EXISTS (SELECT 1 FROM issue_events ie
                       WHERE ie.issue_id = i.id AND ie.job_id IS NULL AND ie.action <> 'annotate')
           AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.issue_id = i.id AND j.state = 'queued')
         ORDER BY i.priority DESC, i.created_at, i.id
         LIMIT $1
         FOR UPDATE SKIP LOCKED"
    ))
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Trabajo que llegó durante la corrida y que todavía nadie atendió: evento nuevo por contador,
/// evento asociado sin job, o un job en cola esperando detrás del arrendado (E2-S2).
pub async fn has_pending_work(conn: &mut PgConnection, id: IssueId) -> Result<bool, StoreError> {
    sqlx::query_scalar(
        "SELECT i.last_event_seq > i.handled_seq
            OR EXISTS (SELECT 1 FROM issue_events ie
                       WHERE ie.issue_id = i.id AND ie.job_id IS NULL AND ie.action <> 'annotate')
            OR EXISTS (SELECT 1 FROM jobs j WHERE j.issue_id = i.id AND j.state = 'queued')
         FROM issues i WHERE i.id = $1",
    )
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await?
    .ok_or(StoreError::NotFound {
        entity: "issue",
        id: id.as_uuid(),
    })
}

/// Asocia un evento al issue: si su `seq` es nuevo, el issue vuelve a ser accionable (E2-S5).
/// La llegada de un evento nunca reinicia `pending_reentries`: un eco tardío del propio agente
/// llega con el issue ya en `queued` y no se distingue de uno externo (re-QA). Solo lo reinician
/// cerrar (`VerificationPassed`) y la reapertura humana (`reopen`).
pub async fn attach_event(
    conn: &mut PgConnection,
    id: IssueId,
    seq: i64,
) -> Result<(), StoreError> {
    let updated = sqlx::query(
        "UPDATE issues SET last_event_seq = GREATEST(last_event_seq, $2), updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(seq)
    .execute(conn)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "issue",
            id: id.as_uuid(),
        });
    }
    Ok(())
}

/// El scheduler creó el job que cubre los eventos hasta `seq` y el motivo de reencolado:
/// ambos quedan consumidos.
pub async fn consume_triggers(
    conn: &mut PgConnection,
    id: IssueId,
    seq: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE issues SET handled_seq = GREATEST(handled_seq, $2), requeue_reason = NULL
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(seq)
    .execute(conn)
    .await?;
    Ok(())
}

/// Estado derivado de un evento del job (ADR-0014). `block_reason` solo con `blocked` y
/// `pause_reason` solo con `paused`.
pub(crate) async fn set_state(
    conn: &mut PgConnection,
    id: IssueId,
    state: IssueState,
    block_reason: Option<BlockReason>,
    pause_reason: Option<PauseReason>,
    question: Option<&str>,
) -> Result<(), StoreError> {
    // La pregunta solo se escribe con el bloqueo `needs_human` (lo exige `issues_needs_human_guard`).
    sqlx::query(
        "UPDATE issues SET state = $2::issue_state, block_reason = $3::block_reason,
            pause_reason = $4::issue_pause_reason,
            needs_human_question = CASE WHEN $3 = 'needs_human' THEN $5
                                        ELSE needs_human_question END,
            updated_at = now()
         WHERE id = $1",
    )
    .bind(id.as_uuid())
    .bind(codec::issue_state(state))
    .bind(block_reason.map(BlockReason::as_db))
    .bind(pause_reason.map(PauseReason::as_db))
    .bind(question)
    .execute(conn)
    .await?;
    Ok(())
}

/// Pedido de un issue desde un operador (`akctl issue create` o `POST /v1/issues`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub tenant_id: TenantId,
    pub role: String,
    pub title: String,
    pub body: String,
    /// Verificador mínimo del issue (manda sobre el del rol). Viaja en el evento de origen.
    pub verify_cmd: Option<String>,
    pub max_attempts: u32,
    pub max_pending_reentries: u32,
    pub priority: i32,
    /// Objetivo al que contribuye (E8-S3). La base exige que esté activo y sea del tenant.
    pub objective_id: Option<Uuid>,
    /// Repositorio gestionado (`dueño/repo`, ADR-0074 §1); va en `subject.repo` del evento de
    /// origen.
    pub repo: Option<String>,
    /// Canal de entrada (`akctl`, `api`): prefijo de `dedupe_key` y `raw_ref`.
    pub channel: &'static str,
    /// Quién lo pidió; queda en `payload.requested_by` del evento.
    pub requested_by: String,
    /// Ids generados en el borde (v7: ordenables por tiempo).
    pub event_id: EventId,
    pub correlation_id: CorrelationId,
}

/// Camino único para crear un issue a pedido de un operador: agrega el evento interno de origen
/// (`issue.requested`) y crea el issue. El issue nace `open` con un evento nuevo, así que es
/// accionable para el scheduler (ADR-0003). Llamarlo dentro de una transacción.
pub async fn request(
    conn: &mut PgConnection,
    request: &IssueRequest,
) -> Result<IssueRecord, StoreError> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let mut payload = serde_json::json!({
        "role": request.role,
        "title": request.title,
        "body": request.body,
        "priority": request.priority,
        "max_attempts": request.max_attempts,
        "requested_by": request.requested_by,
    });
    if let Some(cmd) = &request.verify_cmd {
        payload["verify_cmd"] = serde_json::Value::String(cmd.clone());
    }
    if let Some(objective) = request.objective_id {
        payload["objective_id"] = serde_json::Value::String(objective.to_string());
    }
    let channel = request.channel;
    let event_id = request.event_id;
    let event = CanonicalEvent {
        id: event_id,
        tenant_id: request.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new("issue.requested"),
        dedupe_key: DedupeKey::new(format!("{channel}:issue:{event_id}")),
        correlation_id: request.correlation_id,
        occurred_at: now,
        subject: Subject {
            repo: request.repo.clone(),
            ..Subject::default()
        },
        payload,
        raw_ref: RawRef::new(format!("internal:{channel}/{event_id}")),
    };
    let appended = events::append(conn, &event).await?;
    create(
        conn,
        &NewIssue {
            tenant_id: request.tenant_id,
            objective_id: request.objective_id,
            title: request.title.clone(),
            body: request.body.clone(),
            priority: request.priority,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: request.role.clone(),
            correlation_id: request.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: request.max_attempts,
            max_pending_reentries: request.max_pending_reentries,
        },
    )
    .await
}

fn to_db(value: u32) -> Result<i32, StoreError> {
    i32::try_from(value).map_err(|_| StoreError::Invalid("tope fuera de rango para integer"))
}

pub(crate) const COLUMNS: &str =
    "id, tenant_id, objective_id, title, body, state::text AS state, priority,
    risk_class::text AS risk_class, fingerprint, role, attempts, created_from_event,
    correlation_id, last_event_seq, handled_seq, requeue_reason::text AS requeue_reason,
    max_attempts, pending_reentries, max_pending_reentries, pr_review_rounds,
    max_pr_review_rounds, block_reason::text AS block_reason,
    pause_reason::text AS pause_reason, breaker_reset_at, needs_human_question, human_answer";

pub(crate) fn decode(row: &sqlx::postgres::PgRow) -> Result<IssueRecord, StoreError> {
    let state: String = row.try_get("state")?;
    let risk: String = row.try_get("risk_class")?;
    Ok(IssueRecord {
        id: IssueId::from_uuid(row.try_get("id")?),
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        objective_id: row.try_get("objective_id")?,
        title: row.try_get("title")?,
        body: row.try_get("body")?,
        state: codec::parse_issue_state(&state)?,
        priority: row.try_get("priority")?,
        risk_class: codec::parse_risk_class(&risk)?,
        fingerprint: row.try_get("fingerprint")?,
        role: row.try_get("role")?,
        attempts: row.try_get("attempts")?,
        created_from_event: row
            .try_get::<Option<Uuid>, _>("created_from_event")?
            .map(EventId::from_uuid),
        correlation_id: CorrelationId::from_uuid(row.try_get("correlation_id")?),
        last_event_seq: row.try_get("last_event_seq")?,
        handled_seq: row.try_get("handled_seq")?,
        requeue_reason: row
            .try_get::<Option<String>, _>("requeue_reason")?
            .as_deref()
            .map(RequeueReason::parse)
            .transpose()?,
        max_attempts: row.try_get("max_attempts")?,
        pending_reentries: row.try_get("pending_reentries")?,
        max_pending_reentries: row.try_get("max_pending_reentries")?,
        pr_review_rounds: row.try_get("pr_review_rounds")?,
        max_pr_review_rounds: row.try_get("max_pr_review_rounds")?,
        block_reason: row
            .try_get::<Option<String>, _>("block_reason")?
            .as_deref()
            .map(BlockReason::parse)
            .transpose()?,
        pause_reason: row
            .try_get::<Option<String>, _>("pause_reason")?
            .as_deref()
            .map(PauseReason::parse)
            .transpose()?,
        breaker_reset_at: row.try_get("breaker_reset_at")?,
        needs_human_question: row.try_get("needs_human_question")?,
        human_answer: row.try_get("human_answer")?,
    })
}
