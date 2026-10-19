use serde::{Deserialize, Serialize};

use crate::ids::{IssueId, JobId};
use crate::issue::IssueEvent;
use crate::machine::{InvalidTransition, StateMachine, step};

/// Ciclo técnico del lease (ADR-0014). Terminales: `completed`, `failed`, `cancelled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobEvent {
    /// queued → leased.
    Lease,
    /// leased → completed: la corrida terminó normalmente.
    Complete,
    /// leased → completed: la corrida terminó pidiendo una acción R3 (L-004: sale y espera en frío).
    CompleteAwaitingApproval,
    /// leased → completed: la corrida terminó delegando una herramienta larga (E3-S4, ADR-0057).
    CompleteAwaitingTool,
    /// leased → failed.
    Fail,
    /// leased → cancelled: cancelación humana. El issue pasa a `blocked`.
    Cancel,
    /// leased → queued con `attempts + 1`: lease vencido o falla de infraestructura.
    ExpireLease,
    /// leased → queued sin consumir intento: la cuota de la suscripción cortó la corrida, no
    /// el agente (E4-S6, ADR-0033 §1). Lo retiene el hold del rol, no el contador.
    Defer,
    /// leased → failed: el lease venció con `attempts == max_attempts`. El issue pasa a
    /// `blocked` sin pasar por verificadores (no hay artefacto que verificar).
    ExhaustLease,
    /// leased → cancelled: la corrida se abortó por presupuesto. El issue pasa a `paused`.
    AbortBudget,
    /// queued → cancelled: un job en cola absorbido por otro del mismo issue (E2-S2, p. ej. el
    /// job en espera cuando el arrendado vuelve a la cola). No cambia el issue.
    Supersede,
}

impl StateMachine for JobState {
    type Event = JobEvent;

    const INITIAL: Self = Self::Queued;

    fn apply(self, event: JobEvent) -> Result<Self, InvalidTransition<Self, JobEvent>> {
        use JobState::{Cancelled, Completed, Failed, Leased, Queued};
        let next = match event {
            JobEvent::Lease => match self {
                Queued => Some(Leased),
                Leased | Completed | Failed | Cancelled => None,
            },
            JobEvent::Supersede => match self {
                Queued => Some(Cancelled),
                Leased | Completed | Failed | Cancelled => None,
            },
            JobEvent::Complete
            | JobEvent::CompleteAwaitingApproval
            | JobEvent::CompleteAwaitingTool => match self {
                Leased => Some(Completed),
                Queued | Completed | Failed | Cancelled => None,
            },
            JobEvent::Fail | JobEvent::ExhaustLease => match self {
                Leased => Some(Failed),
                Queued | Completed | Failed | Cancelled => None,
            },
            JobEvent::Cancel | JobEvent::AbortBudget => match self {
                Leased => Some(Cancelled),
                Queued | Completed | Failed | Cancelled => None,
            },
            JobEvent::ExpireLease | JobEvent::Defer => match self {
                Leased => Some(Queued),
                Queued | Completed | Failed | Cancelled => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Completed | Self::Failed | Self::Cancelled => true,
            Self::Queued | Self::Leased => false,
        }
    }
}

impl JobEvent {
    /// Derivación del estado del issue a partir del evento del job (ADR-0014), sin estado
    /// compartido. `None`: el evento no cambia el issue (`Supersede`).
    pub const fn issue_event(self) -> Option<IssueEvent> {
        match self {
            Self::Lease => Some(IssueEvent::Lease),
            // Un job fallido también pasa por verificación: ahí se cuenta el intento y se
            // decide entre `queued` (falla recuperable) y `failed` (intentos agotados).
            Self::Complete | Self::Fail => Some(IssueEvent::RunFinished),
            Self::CompleteAwaitingApproval => Some(IssueEvent::RequestApproval),
            Self::CompleteAwaitingTool => Some(IssueEvent::RequestTool),
            Self::ExpireLease | Self::Defer => Some(IssueEvent::ReleaseLease),
            Self::Cancel | Self::ExhaustLease => Some(IssueEvent::Block),
            Self::AbortBudget => Some(IssueEvent::Pause),
            Self::Supersede => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    id: JobId,
    issue_id: IssueId,
    state: JobState,
    attempts: u32,
}

impl Job {
    pub const fn new(id: JobId, issue_id: IssueId) -> Self {
        Self {
            id,
            issue_id,
            state: JobState::INITIAL,
            attempts: 0,
        }
    }

    /// Rehidrata un job persistido (estado y leases vencidos tal como los guardó el store).
    pub const fn restore(id: JobId, issue_id: IssueId, state: JobState, attempts: u32) -> Self {
        Self {
            id,
            issue_id,
            state,
            attempts,
        }
    }

    pub const fn id(&self) -> JobId {
        self.id
    }

    pub const fn issue_id(&self) -> IssueId {
        self.issue_id
    }

    pub const fn state(&self) -> JobState {
        self.state
    }

    /// Leases vencidos. No confundir con `issues.attempts`, que cuenta corridas verificadas.
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// Si la transición es inválida, ni el estado ni `attempts` cambian.
    pub fn apply(
        &mut self,
        event: JobEvent,
    ) -> Result<JobState, InvalidTransition<JobState, JobEvent>> {
        self.state = self.state.apply(event)?;
        match event {
            JobEvent::ExpireLease => self.attempts = self.attempts.saturating_add(1),
            JobEvent::Lease
            | JobEvent::Complete
            | JobEvent::CompleteAwaitingApproval
            | JobEvent::CompleteAwaitingTool
            | JobEvent::Fail
            | JobEvent::Cancel
            | JobEvent::Defer
            | JobEvent::ExhaustLease
            | JobEvent::AbortBudget
            | JobEvent::Supersede => {}
        }
        Ok(self.state)
    }
}
