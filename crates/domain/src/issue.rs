use serde::{Deserialize, Serialize};

use crate::ids::{IssueId, TenantId};
use crate::machine::{InvalidTransition, StateMachine, step};
use crate::risk::RiskClass;

/// Estado de negocio del issue (diagrama de `docs/ARCHITECTURE.md §6`, ADR-0014).
/// Terminales: `done` y `failed`. `blocked` y `paused` vuelven a `queued`. `merging` (E8-S5,
/// ADR-0052): verificado, espera el merge en la forja; solo un evento de la forja lo cierra.
/// `awaiting_pr` (T-18c, ADR-0077): verificado con PR abierto en un rol sin `[merge]`, espera
/// revisión o cierre del PR en la forja.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueState {
    Open,
    Queued,
    Leased,
    Verifying,
    WaitingApproval,
    Blocked,
    Paused,
    Merging,
    /// La corrida terminó delegando una herramienta larga (E3-S4, ADR-0057): nadie despierta
    /// hasta que la herramienta termina (`tool.completed`) o vence su plazo.
    AwaitingTool,
    /// Verificado con PR abierto en un rol sin `[merge]` (T-18c, ADR-0077): espera revisión
    /// humana o el cierre del PR en la forja.
    AwaitingPr,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueEvent {
    /// open → queued: hay trabajo accionable.
    MarkActionable,
    /// queued → leased: se arrendó un job del issue.
    Lease,
    /// leased → verifying: la corrida terminó (bien o mal; deciden los verificadores).
    RunFinished,
    /// leased | verifying → queued: el lease venció, el job se canceló o la verificación se
    /// cortó por parada de emergencia (ADR-0014, ampliación E0-S3, ADR-0075 §5).
    ReleaseLease,
    /// leased → waiting_approval: la corrida pidió una acción R3 y salió.
    RequestApproval,
    /// waiting_approval → queued.
    ApprovalGranted,
    /// waiting_approval → blocked: rechazo humano o timeout (`expired` equivale a rechazo).
    ApprovalDenied,
    /// verifying → done.
    VerificationPassed,
    /// verifying → queued.
    RecoverableFailure,
    /// verifying → failed.
    AttemptsExhausted,
    /// verifying | merging → queued: la corrida pasó verificación pero llegaron eventos nuevos
    /// durante ella (o mientras esperaba el merge); el issue no se cierra hasta atenderlos (E2-S5,
    /// defecto 6 de QA).
    PendingEvents,
    /// verifying | merging → blocked: se agotaron las reentradas por eventos pendientes (eco del propio
    /// agente o tormenta); hace falta un humano.
    PendingEventsExhausted,
    /// verifying → merging: verificado, y el rol mergea solo (E8-S5, ADR-0052). El merge lo
    /// decide código (PDP), nunca el agente.
    MergeRequested,
    /// merging → done: la forja confirmó el merge (`pr.closed` con `merged`, webhook firmado).
    MergeConfirmed,
    /// merging → blocked: el PDP negó el merge, la forja lo rechazó, el PR se cerró sin merge o
    /// la confirmación no llegó a tiempo.
    MergeBlocked,
    /// queued | leased | awaiting_tool → paused: breaker, presupuesto o pausa manual humana
    /// (RH-21). Desde `leased`, la corrida se abortó por presupuesto y el issue no vuelve a la
    /// cola hasta un `reset` (ADR-0014, E2-S3). Desde `awaiting_tool`, la pausa manual cierra la
    /// herramienta larga pendiente (`pause_issue`).
    Pause,
    /// paused → queued.
    Reset,
    /// blocked → queued: un humano reabre.
    Reopen,
    /// leased | verifying | awaiting_tool → blocked: cancelación humana, lease agotado, falla al
    /// guardar la rama del issue o secreto detectado antes de publicar (ADR-0014, E2-S3, ADR-0074
    /// §4 y §5.2–5.3); hace falta un humano para seguir.
    Block,
    /// leased → awaiting_tool: la corrida terminó delegando una herramienta larga al sandbox
    /// (E3-S4, ADR-0057).
    RequestTool,
    /// awaiting_tool → queued: la herramienta terminó (o venció): su resultado es el trabajo
    /// del próximo wake. Solo lo hace la base (`complete_tool_job`).
    ToolReturned,
    /// verifying → awaiting_pr: verificadores en verde y PR abierto/reutilizado en un rol sin
    /// `[merge]` (T-18c, ADR-0077 §4.1).
    PrPublished,
    /// awaiting_pr | leased | verifying | blocked → done: el PR fue mergeado por una persona
    /// (`pr.closed` con `merged = true` y `self_actor = false`; ADR-0077 §4.2).
    PrMerged,
    /// awaiting_pr | leased | verifying → blocked: el PR se cerró sin mergear o fue mergeado por
    /// `self_actor` fuera de la plataforma (`block_reason = pr_closed`; ADR-0077 §4.2).
    PrClosed,
    /// awaiting_pr → queued: llegó una revisión confiable o falla de CI sobre el PR
    /// (`pr_review_rounds + 1`; ADR-0077 §4.4–4.5).
    PrReviewRequested,
    /// awaiting_pr → blocked: se alcanzó el tope `max_pr_review_rounds` de vueltas de revisión
    /// (`block_reason = pr_review_limit`; ADR-0077 §4.5).
    PrReviewLimitExhausted,
}

impl StateMachine for IssueState {
    type Event = IssueEvent;

    const INITIAL: Self = Self::Open;

    fn apply(self, event: IssueEvent) -> Result<Self, InvalidTransition<Self, IssueEvent>> {
        use IssueState::{
            AwaitingPr, AwaitingTool, Blocked, Done, Failed, Leased, Merging, Open, Paused, Queued,
            Verifying, WaitingApproval,
        };
        let next = match event {
            IssueEvent::MarkActionable => match self {
                Open => Some(Queued),
                Queued | Leased | Verifying | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::Lease => match self {
                Queued => Some(Leased),
                Open | Leased | Verifying | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::RunFinished => match self {
                Leased => Some(Verifying),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::ReleaseLease => match self {
                Leased | Verifying => Some(Queued),
                Open | Queued | WaitingApproval | Blocked | Paused | Merging | AwaitingTool
                | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::RequestApproval => match self {
                Leased => Some(WaitingApproval),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::ApprovalGranted => match self {
                WaitingApproval => Some(Queued),
                Open | Queued | Leased | Verifying | Blocked | Paused | Merging | AwaitingTool
                | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::ApprovalDenied => match self {
                WaitingApproval => Some(Blocked),
                Open | Queued | Leased | Verifying | Blocked | Paused | Merging | AwaitingTool
                | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::VerificationPassed => match self {
                Verifying => Some(Done),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::RecoverableFailure => match self {
                Verifying => Some(Queued),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::PendingEvents => match self {
                Verifying | Merging => Some(Queued),
                AwaitingTool | AwaitingPr | Open | Queued | Leased | WaitingApproval | Blocked
                | Paused | Done | Failed => None,
            },
            IssueEvent::MergeRequested => match self {
                Verifying => Some(Merging),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::MergeConfirmed => match self {
                Merging => Some(Done),
                AwaitingTool | AwaitingPr | Open | Queued | Leased | Verifying
                | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::MergeBlocked => match self {
                Merging => Some(Blocked),
                AwaitingTool | AwaitingPr | Open | Queued | Leased | Verifying
                | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::AttemptsExhausted => match self {
                Verifying => Some(Failed),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::Pause => match self {
                Queued | Leased | AwaitingTool => Some(Paused),
                Open | Verifying | WaitingApproval | Blocked | Paused | Merging | AwaitingPr
                | Done | Failed => None,
            },
            IssueEvent::Reset => match self {
                Paused => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Blocked | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::Reopen => match self {
                Blocked => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::PendingEventsExhausted => match self {
                Verifying | Merging => Some(Blocked),
                AwaitingTool | AwaitingPr | Open | Queued | Leased | WaitingApproval | Blocked
                | Paused | Done | Failed => None,
            },
            IssueEvent::Block => match self {
                Leased | Verifying | AwaitingTool => Some(Blocked),
                Open | Queued | WaitingApproval | Blocked | Paused | Merging | AwaitingPr
                | Done | Failed => None,
            },
            IssueEvent::RequestTool => match self {
                Leased => Some(AwaitingTool),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::ToolReturned => match self {
                AwaitingTool => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Blocked | Paused
                | Merging | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::PrPublished => match self {
                Verifying => Some(AwaitingPr),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Merging
                | AwaitingTool | AwaitingPr | Done | Failed => None,
            },
            IssueEvent::PrMerged => match self {
                AwaitingPr | Leased | Verifying | Blocked => Some(Done),
                Open | Queued | WaitingApproval | Paused | Merging | AwaitingTool | Done
                | Failed => None,
            },
            IssueEvent::PrClosed => match self {
                AwaitingPr | Leased | Verifying => Some(Blocked),
                Open | Queued | WaitingApproval | Blocked | Paused | Merging | AwaitingTool
                | Done | Failed => None,
            },
            IssueEvent::PrReviewRequested => match self {
                AwaitingPr => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Blocked | Paused
                | Merging | AwaitingTool | Done | Failed => None,
            },
            IssueEvent::PrReviewLimitExhausted => match self {
                AwaitingPr => Some(Blocked),
                Open | Queued | Leased | Verifying | WaitingApproval | Blocked | Paused
                | Merging | AwaitingTool | Done | Failed => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Done | Self::Failed => true,
            Self::Open
            | Self::Queued
            | Self::Leased
            | Self::Verifying
            | Self::WaitingApproval
            | Self::Blocked
            | Self::Paused
            | Self::Merging
            | Self::AwaitingTool
            | Self::AwaitingPr => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    id: IssueId,
    tenant_id: TenantId,
    risk_class: RiskClass,
    state: IssueState,
}

impl Issue {
    pub const fn new(id: IssueId, tenant_id: TenantId, risk_class: RiskClass) -> Self {
        Self {
            id,
            tenant_id,
            risk_class,
            state: IssueState::INITIAL,
        }
    }

    pub const fn id(&self) -> IssueId {
        self.id
    }

    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    pub const fn risk_class(&self) -> RiskClass {
        self.risk_class
    }

    pub const fn state(&self) -> IssueState {
        self.state
    }

    /// Si la transición es inválida, el estado no cambia.
    pub fn apply(
        &mut self,
        event: IssueEvent,
    ) -> Result<IssueState, InvalidTransition<IssueState, IssueEvent>> {
        self.state = self.state.apply(event)?;
        Ok(self.state)
    }

    pub fn lease(&mut self) -> Result<IssueState, InvalidTransition<IssueState, IssueEvent>> {
        self.apply(IssueEvent::Lease)
    }
}
