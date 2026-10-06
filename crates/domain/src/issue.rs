use serde::{Deserialize, Serialize};

use crate::ids::{IssueId, TenantId};
use crate::machine::{InvalidTransition, StateMachine, step};
use crate::risk::RiskClass;

/// Estado de negocio del issue (diagrama de `docs/ARCHITECTURE.md §6`, ADR-0014).
/// Terminales: `done` y `failed`. `blocked` y `paused` vuelven a `queued`.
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
    /// leased → queued: el lease venció o el job se canceló (ADR-0014, ampliación E0-S3).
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
    /// verifying → queued: la corrida pasó verificación pero llegaron eventos nuevos durante
    /// ella; el issue no se cierra hasta atenderlos (E2-S5, defecto 6 de QA).
    PendingEvents,
    /// verifying → blocked: se agotaron las reentradas por eventos pendientes (eco del propio
    /// agente o tormenta); hace falta un humano.
    PendingEventsExhausted,
    /// queued | leased → paused: breaker o presupuesto. Desde `leased`, la corrida se abortó por
    /// presupuesto y el issue no vuelve a la cola hasta un `reset` (ADR-0014, E2-S3).
    Pause,
    /// paused → queued.
    Reset,
    /// blocked → queued: un humano reabre.
    Reopen,
    /// leased → blocked: cancelación humana o lease agotado; hace falta un humano para seguir
    /// (ADR-0014, E2-S3). Re-encolar despertaría a un agente sin trabajo nuevo.
    Block,
}

impl StateMachine for IssueState {
    type Event = IssueEvent;

    const INITIAL: Self = Self::Open;

    fn apply(self, event: IssueEvent) -> Result<Self, InvalidTransition<Self, IssueEvent>> {
        use IssueState::{
            Blocked, Done, Failed, Leased, Open, Paused, Queued, Verifying, WaitingApproval,
        };
        let next = match event {
            IssueEvent::MarkActionable => match self {
                Open => Some(Queued),
                Queued | Leased | Verifying | WaitingApproval | Blocked | Paused | Done
                | Failed => None,
            },
            IssueEvent::Lease => match self {
                Queued => Some(Leased),
                Open | Leased | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => {
                    None
                }
            },
            IssueEvent::RunFinished => match self {
                Leased => Some(Verifying),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => {
                    None
                }
            },
            IssueEvent::ReleaseLease => match self {
                Leased => Some(Queued),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => {
                    None
                }
            },
            IssueEvent::RequestApproval => match self {
                Leased => Some(WaitingApproval),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => {
                    None
                }
            },
            IssueEvent::ApprovalGranted => match self {
                WaitingApproval => Some(Queued),
                Open | Queued | Leased | Verifying | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::ApprovalDenied => match self {
                WaitingApproval => Some(Blocked),
                Open | Queued | Leased | Verifying | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::VerificationPassed => match self {
                Verifying => Some(Done),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::RecoverableFailure | IssueEvent::PendingEvents => match self {
                Verifying => Some(Queued),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::AttemptsExhausted => match self {
                Verifying => Some(Failed),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::Pause => match self {
                Queued | Leased => Some(Paused),
                Open | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::Reset => match self {
                Paused => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Blocked | Done | Failed => {
                    None
                }
            },
            IssueEvent::Reopen => match self {
                Blocked => Some(Queued),
                Open | Queued | Leased | Verifying | WaitingApproval | Paused | Done | Failed => {
                    None
                }
            },
            IssueEvent::PendingEventsExhausted => match self {
                Verifying => Some(Blocked),
                Open | Queued | Leased | WaitingApproval | Blocked | Paused | Done | Failed => None,
            },
            IssueEvent::Block => match self {
                Leased => Some(Blocked),
                Open | Queued | Verifying | WaitingApproval | Blocked | Paused | Done | Failed => {
                    None
                }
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
            | Self::Paused => false,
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
