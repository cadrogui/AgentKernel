//! Experimentos A/B por rol (E13-S2, ADR-0073): asignación determinista de un issue a un brazo.
//!
//! Puro: sin reloj, sin azar y sin LLM. La misma `(experimento, issue)` cae siempre en el mismo
//! brazo, así todas las corridas de un issue usan la misma variante y el costo por issue
//! entregado se puede atribuir a un brazo.

use crate::IssueId;

/// Nombre obligatorio del brazo de referencia de todo experimento.
pub const CONTROL_ARM: &str = "control";

/// Tope de brazos por experimento (control incluido).
pub const MAX_ARMS: usize = 8;

/// Tope del peso de un brazo; la suma de pesos es a lo sumo `MAX_ARMS × MAX_WEIGHT`.
pub const MAX_WEIGHT: u32 = 1000;

/// Largo máximo del id de un experimento y del nombre de un brazo.
pub const MAX_NAME_LEN: usize = 48;

/// Un brazo con su peso relativo (> 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArmWeight {
    pub name: String,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExperimentError {
    #[error("nombre inválido {0:?}: [a-z0-9_-], 1..={MAX_NAME_LEN} caracteres, empieza con letra")]
    InvalidName(String),
    #[error("el experimento necesita el brazo {CONTROL_ARM:?} y al menos otro (máximo {MAX_ARMS})")]
    Arms,
    #[error("brazo repetido {0:?}")]
    DuplicateArm(String),
    #[error("peso del brazo {0:?} fuera de 1..={MAX_WEIGHT}")]
    Weight(String),
}

/// Valida un id de experimento o un nombre de brazo: van a la base y a los logs tal cual.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= MAX_NAME_LEN
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Brazos validados de un experimento, en el orden declarado (el orden decide la asignación).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arms {
    experiment: String,
    arms: Vec<ArmWeight>,
}

impl Arms {
    pub fn new(experiment: &str, arms: Vec<ArmWeight>) -> Result<Self, ExperimentError> {
        if !valid_name(experiment) {
            return Err(ExperimentError::InvalidName(experiment.to_owned()));
        }
        if arms.len() < 2 || arms.len() > MAX_ARMS || !arms.iter().any(|a| a.name == CONTROL_ARM) {
            return Err(ExperimentError::Arms);
        }
        for (i, arm) in arms.iter().enumerate() {
            if !valid_name(&arm.name) {
                return Err(ExperimentError::InvalidName(arm.name.clone()));
            }
            if arms[..i].iter().any(|a| a.name == arm.name) {
                return Err(ExperimentError::DuplicateArm(arm.name.clone()));
            }
            if arm.weight == 0 || arm.weight > MAX_WEIGHT {
                return Err(ExperimentError::Weight(arm.name.clone()));
            }
        }
        Ok(Self {
            experiment: experiment.to_owned(),
            arms,
        })
    }

    pub fn experiment(&self) -> &str {
        &self.experiment
    }

    pub fn arms(&self) -> &[ArmWeight] {
        &self.arms
    }

    /// Brazo del issue: `bucket(experimento, issue) mod Σpesos`, recorriendo los brazos en orden.
    pub fn assign(&self, issue: IssueId) -> &str {
        let total: u64 = self.arms.iter().map(|a| u64::from(a.weight)).sum();
        let mut point = bucket(&self.experiment, issue) % total;
        for arm in &self.arms {
            let w = u64::from(arm.weight);
            if point < w {
                return &arm.name;
            }
            point -= w;
        }
        unreachable!("point < total = Σ pesos")
    }
}

/// Hash estable de `(experimento, issue)`: FNV-1a de 64 bits sobre el id, un separador y los 16
/// bytes del uuid, con el finalizador de splitmix64 para repartir los bits bajos. No depende de
/// la plataforma ni de la versión de Rust (a diferencia de `DefaultHasher`); el test lo fija.
pub fn bucket(experiment: &str, issue: IssueId) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h = OFFSET;
    for byte in experiment
        .as_bytes()
        .iter()
        .chain(std::iter::once(&0u8))
        .chain(issue.as_uuid().as_bytes())
    {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(PRIME);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Hechos de un issue de la muestra de un experimento: los llena la función SQL
/// `experiment_issues` (`ak_store::experiments::issue_facts`) y los analiza
/// `ak_ledger::experiments::analyze`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueFacts {
    pub issue: IssueId,
    /// Brazos con que corrió (más de uno = mezclado).
    pub arms: Vec<String>,
    /// Corridas del issue sin este experimento.
    pub runs_outside: i64,
    /// Estado actual del issue (`issue_state` como texto).
    pub state: String,
    pub runs: i64,
    pub weighted_tokens: i64,
    pub prompt_tokens: i64,
    pub cache_read_tokens: i64,
    pub l0_hashes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn arms(spec: &[(&str, u32)]) -> Vec<ArmWeight> {
        spec.iter()
            .map(|(n, w)| ArmWeight {
                name: (*n).to_owned(),
                weight: *w,
            })
            .collect()
    }

    fn issue(n: u128) -> IssueId {
        IssueId::from_uuid(Uuid::from_u128(n))
    }

    #[test]
    fn bucket_is_pinned() {
        // Si este valor cambia, cambian los brazos de los issues en curso: es un experimento
        // nuevo (otro id), nunca un cambio silencioso. Valor verificado con una implementación
        // aparte en Python (FNV-1a + splitmix64 sobre los mismos bytes).
        assert_eq!(bucket("memory", issue(1)), bucket("memory", issue(1)));
        assert_eq!(bucket("memory", issue(1)), 0xd2c1_fb26_0d08_d059);
        assert_ne!(bucket("memory", issue(1)), bucket("memory2", issue(1)));
        assert_ne!(bucket("memory", issue(1)), bucket("memory", issue(2)));
    }

    #[test]
    fn assignment_is_deterministic_and_balanced() {
        let a = Arms::new("rtk", arms(&[("control", 1), ("on", 1)])).unwrap();
        let mut on = 0;
        for n in 0..10_000u128 {
            let arm = a.assign(issue(n * 7919 + 3));
            assert_eq!(arm, a.assign(issue(n * 7919 + 3)));
            if arm == "on" {
                on += 1;
            }
        }
        assert!(
            (4_700..=5_300).contains(&on),
            "reparto 50/50 desviado: {on}"
        );
    }

    #[test]
    fn weights_shift_the_split() {
        let a = Arms::new("ttl", arms(&[("control", 3), ("long", 1)])).unwrap();
        let long = (0..8_000u128)
            .filter(|n| a.assign(issue(*n)) == "long")
            .count();
        assert!((1_800..=2_200).contains(&long), "25% esperado: {long}");
    }

    #[test]
    fn invalid_definitions_are_rejected() {
        assert_eq!(
            Arms::new("x", arms(&[("on", 1), ("off", 1)])),
            Err(ExperimentError::Arms)
        );
        assert_eq!(
            Arms::new("x", arms(&[("control", 1)])),
            Err(ExperimentError::Arms)
        );
        assert_eq!(
            Arms::new("x", arms(&[("control", 1), ("control", 1)])),
            Err(ExperimentError::DuplicateArm("control".into()))
        );
        assert_eq!(
            Arms::new("x", arms(&[("control", 1), ("on", 0)])),
            Err(ExperimentError::Weight("on".into()))
        );
        assert_eq!(
            Arms::new("X y", arms(&[("control", 1), ("on", 1)])),
            Err(ExperimentError::InvalidName("X y".into()))
        );
        assert_eq!(
            Arms::new("x", arms(&[("control", 1), ("On", 1)])),
            Err(ExperimentError::InvalidName("On".into()))
        );
        assert!(!valid_name(&"a".repeat(MAX_NAME_LEN + 1)));
        assert!(valid_name("memory-on_2"));
    }
}
