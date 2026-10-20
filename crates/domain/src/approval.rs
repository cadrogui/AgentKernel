use serde::{Deserialize, Serialize};

use crate::ids::{ApprovalId, RunId};
use crate::issue::IssueEvent;
use crate::machine::{InvalidTransition, StateMachine, step};

/// Hash del artefacto aprobado (plan, diff o comando normalizado). La aprobación vale solo
/// para este hash (invariante 6).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ArtifactHash(String);

impl ArtifactHash {
    pub fn new(hash: impl Into<String>) -> Self {
        Self(hash.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identidad de la persona que decide. Que `approve` exija un `HumanId` hace que un agente no
/// pueda autoaprobarse a nivel de tipos; la autenticación del canal la valida E6.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HumanId(String);

impl HumanId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Estado de una aprobación R3 (`docs/ARCHITECTURE.md §6`, riesgos R8 y R9).
/// Terminales: `rejected`, `expired`, `superseded`, `consumed`. `approved` no es terminal: si
/// cambia el hash del artefacto pasa a `superseded`, y al entregarse a una corrida pasa a
/// `consumed` (un solo uso, ADR-0062): solo esa corrida la puede usar.
/// `expired` es el resultado del timeout y equivale a un rechazo; se distingue de `rejected`
/// solo para auditar si decidió un humano o el reloj.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Requested,
    Approved,
    Rejected,
    Expired,
    Superseded,
    Consumed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalEvent {
    /// requested → approved.
    Approve,
    /// requested → rejected.
    Reject,
    /// requested → expired: timeout sin decisión, nunca aprobación tácita.
    Expire,
    /// requested | approved → superseded: cambió el hash del artefacto.
    Supersede,
    /// approved → consumed: el worker la entregó a una corrida (un solo uso, ADR-0062).
    Consume,
}

impl StateMachine for ApprovalState {
    type Event = ApprovalEvent;

    const INITIAL: Self = Self::Requested;

    fn apply(self, event: ApprovalEvent) -> Result<Self, InvalidTransition<Self, ApprovalEvent>> {
        use ApprovalState::{Approved, Consumed, Expired, Rejected, Requested, Superseded};
        let next = match event {
            ApprovalEvent::Approve => match self {
                Requested => Some(Approved),
                Approved | Rejected | Expired | Superseded | Consumed => None,
            },
            ApprovalEvent::Reject => match self {
                Requested => Some(Rejected),
                Approved | Rejected | Expired | Superseded | Consumed => None,
            },
            ApprovalEvent::Expire => match self {
                Requested => Some(Expired),
                Approved | Rejected | Expired | Superseded | Consumed => None,
            },
            ApprovalEvent::Supersede => match self {
                Requested | Approved => Some(Superseded),
                Rejected | Expired | Superseded | Consumed => None,
            },
            ApprovalEvent::Consume => match self {
                Approved => Some(Consumed),
                Requested | Rejected | Expired | Superseded | Consumed => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Rejected | Self::Expired | Self::Superseded | Self::Consumed => true,
            Self::Requested | Self::Approved => false,
        }
    }
}

impl ApprovalState {
    /// Evento que la decisión produce sobre el issue en `waiting_approval`. `rejected` y
    /// `expired` producen el mismo evento: el timeout rechaza.
    pub const fn issue_event(self) -> Option<IssueEvent> {
        match self {
            Self::Approved => Some(IssueEvent::ApprovalGranted),
            Self::Rejected | Self::Expired => Some(IssueEvent::ApprovalDenied),
            Self::Requested | Self::Superseded | Self::Consumed => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error(transparent)]
    InvalidTransition(#[from] InvalidTransition<ApprovalState, ApprovalEvent>),
    #[error(
        "la decisión es sobre el hash {}, pero la aprobación es para {}",
        decided.as_str(),
        requested.as_str()
    )]
    HashMismatch {
        requested: ArtifactHash,
        decided: ArtifactHash,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    id: ApprovalId,
    run_id: RunId,
    artifact_hash: ArtifactHash,
    state: ApprovalState,
    decided_by: Option<HumanId>,
}

impl Approval {
    pub const fn new(id: ApprovalId, run_id: RunId, artifact_hash: ArtifactHash) -> Self {
        Self {
            id,
            run_id,
            artifact_hash,
            state: ApprovalState::INITIAL,
            decided_by: None,
        }
    }

    pub const fn id(&self) -> ApprovalId {
        self.id
    }

    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    pub const fn artifact_hash(&self) -> &ArtifactHash {
        &self.artifact_hash
    }

    pub const fn state(&self) -> ApprovalState {
        self.state
    }

    pub const fn decided_by(&self) -> Option<&HumanId> {
        self.decided_by.as_ref()
    }

    /// La persona aprueba el artefacto que vio. Si su hash no coincide, no se aprueba nada.
    pub fn approve(
        &mut self,
        by: HumanId,
        decided_hash: &ArtifactHash,
    ) -> Result<ApprovalState, ApprovalError> {
        let next = self.state.apply(ApprovalEvent::Approve)?;
        if *decided_hash != self.artifact_hash {
            return Err(ApprovalError::HashMismatch {
                requested: self.artifact_hash.clone(),
                decided: decided_hash.clone(),
            });
        }
        self.state = next;
        self.decided_by = Some(by);
        Ok(self.state)
    }

    pub fn reject(&mut self, by: HumanId) -> Result<ApprovalState, ApprovalError> {
        self.state = self.state.apply(ApprovalEvent::Reject)?;
        self.decided_by = Some(by);
        Ok(self.state)
    }

    /// El scheduler la llama al vencer `expires_at`; el dominio no lee el reloj.
    pub fn expire(&mut self) -> Result<ApprovalState, ApprovalError> {
        self.state = self.state.apply(ApprovalEvent::Expire)?;
        Ok(self.state)
    }

    /// Compara con el hash actual del artefacto. Si cambió y la aprobación sigue viva
    /// (`requested` o `approved`), pasa a `superseded`. En un estado terminal no hace nada.
    pub fn evaluate(&mut self, current_hash: &ArtifactHash) -> ApprovalState {
        if *current_hash == self.artifact_hash {
            return self.state;
        }
        if let Ok(next) = self.state.apply(ApprovalEvent::Supersede) {
            self.state = next;
        }
        self.state
    }

    /// El worker la entrega a una corrida (pep.json y credencial R3): ya no vale para otra.
    pub fn consume(&mut self) -> Result<ApprovalState, ApprovalError> {
        self.state = self.state.apply(ApprovalEvent::Consume)?;
        Ok(self.state)
    }

    /// Única condición para emitir una credencial R3: consumida por la corrida que la pide
    /// (un solo uso, ADR-0062) y para este mismo hash. Aprobada sin entregar todavía no basta.
    pub fn authorizes(&self, hash: &ArtifactHash) -> bool {
        match self.state {
            ApprovalState::Consumed => *hash == self.artifact_hash,
            ApprovalState::Requested
            | ApprovalState::Approved
            | ApprovalState::Rejected
            | ApprovalState::Expired
            | ApprovalState::Superseded => false,
        }
    }
}
