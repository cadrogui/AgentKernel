use serde::{Deserialize, Serialize};

use crate::ids::ProcedureId;
use crate::machine::{InvalidTransition, StateMachine, step};

/// Ciclo de vida de un procedimiento compilado (segundo diagrama de `docs/ARCHITECTURE.md §6`).
/// Terminal: `retired`. `promoted` no es terminal: puede desoptimizarse o retirarse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcedureState {
    Candidate,
    Shadow,
    Canary,
    Promoted,
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcedureEvent {
    /// candidate → shadow: build + audit + replay ok.
    AuditPassed,
    /// shadow → canary: paridad en N eventos.
    ParityReached,
    /// shadow → retired.
    ParityInsufficient,
    /// canary → promoted: verificadores ok en la ventana.
    VerifiersPassed,
    /// canary | promoted → candidate: falla o entropy halt.
    Deopt,
    /// promoted → retired.
    Replaced,
}

impl StateMachine for ProcedureState {
    type Event = ProcedureEvent;

    const INITIAL: Self = Self::Candidate;

    fn apply(self, event: ProcedureEvent) -> Result<Self, InvalidTransition<Self, ProcedureEvent>> {
        use ProcedureState::{Canary, Candidate, Promoted, Retired, Shadow};
        let next = match event {
            ProcedureEvent::AuditPassed => match self {
                Candidate => Some(Shadow),
                Shadow | Canary | Promoted | Retired => None,
            },
            ProcedureEvent::ParityReached => match self {
                Shadow => Some(Canary),
                Candidate | Canary | Promoted | Retired => None,
            },
            ProcedureEvent::ParityInsufficient => match self {
                Shadow => Some(Retired),
                Candidate | Canary | Promoted | Retired => None,
            },
            ProcedureEvent::VerifiersPassed => match self {
                Canary => Some(Promoted),
                Candidate | Shadow | Promoted | Retired => None,
            },
            ProcedureEvent::Deopt => match self {
                Canary | Promoted => Some(Candidate),
                Candidate | Shadow | Retired => None,
            },
            ProcedureEvent::Replaced => match self {
                Promoted => Some(Retired),
                Candidate | Shadow | Canary | Retired => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Retired => true,
            Self::Candidate | Self::Shadow | Self::Canary | Self::Promoted => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Procedure {
    id: ProcedureId,
    name: String,
    state: ProcedureState,
}

impl Procedure {
    pub fn new(id: ProcedureId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            state: ProcedureState::INITIAL,
        }
    }

    pub const fn id(&self) -> ProcedureId {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn state(&self) -> ProcedureState {
        self.state
    }

    pub fn apply(
        &mut self,
        event: ProcedureEvent,
    ) -> Result<ProcedureState, InvalidTransition<ProcedureState, ProcedureEvent>> {
        self.state = self.state.apply(event)?;
        Ok(self.state)
    }
}
