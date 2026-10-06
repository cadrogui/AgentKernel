use serde::{Deserialize, Serialize};

/// Clase de riesgo de una acción (`docs/ARCHITECTURE.md §10`). El orden refleja la severidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskClass {
    R0,
    R1,
    R2,
    R3,
}

impl RiskClass {
    /// Invariante 6: solo R3 exige aprobación humana.
    pub const fn requires_human_approval(self) -> bool {
        match self {
            Self::R3 => true,
            Self::R0 | Self::R1 | Self::R2 => false,
        }
    }
}
