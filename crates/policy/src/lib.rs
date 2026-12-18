#![forbid(unsafe_code)]
//! Clasificador de riesgo (E6-S1, `docs/ARCHITECTURE.md §10.1`): decide en código, antes de
//! ejecutar, si una acción es R0, R1, R2 o R3.
//!
//! Puro: sin IO, sin reloj y sin LLM. Quien llama lee `policies/risk.toml` y le pasa el texto
//! a [`RiskConfig::parse`]; el PEP (E6-S2/E3) registra `risk.unknown` cuando el resultado
//! viene con `unknown = true`. Lo que ninguna regla reconoce es R2, nunca R0.
//!
//! PDP (E6-S2, ADR-0038, módulo `pdp`): `policies/*.cedar` validadas contra el schema; decide
//! `allow` / `deny` / `approval_required`. Su IO: leer el directorio de políticas y resolver rutas con `realpath` (`tools`).

pub mod approval;
pub mod guards;
pub mod host_guard;
pub mod long_tools;
mod pdp;
pub mod pep;
pub mod repos;
mod rules;
mod shell;
mod terraform;
mod tools;

use ak_domain::RiskClass;
use serde::Deserialize;

pub use pdp::{
    MergeRequest, PolicyDecision, PolicyEngine, PolicyFiles, PolicyRequest, RISK_FILE, SCHEMA_FILE,
    ToolCaller, Verdict,
};
pub use shell::simple_commands;
pub use tools::{canonical_env, canonical_tool};

/// Por qué una acción tiene su clase. Los nombres son contrato (`risk_cases.toml`, eventos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RiskReason {
    /// Lectura: get, list, describe, plan, logs, SELECT.
    ReadOnly,
    /// Cambio reversible o versionado en el workspace o en no-prod: commit, PR, build.
    Reversible,
    /// Cambio en prod con rollback: apply, rollout, scale, merge a main.
    ProdChange,
    /// IAM: usuarios, roles, políticas, RBAC del cluster.
    Iam,
    /// Secretos: crear, rotar, borrar o leer en claro; KMS.
    Secrets,
    /// Destrucción de datos o de historia: tablas, buckets, volúmenes, PVC, `push --force`,
    /// borrar ramas o tags remotos, `terraform destroy` de recursos con estado.
    DataDestruction,
    /// Ninguna regla lo reconoce: R2 y revisión (`risk.unknown`).
    Unknown,
}

impl RiskReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Reversible => "reversible",
            Self::ProdChange => "prod_change",
            Self::Iam => "iam",
            Self::Secrets => "secrets",
            Self::DataDestruction => "data_destruction",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "read_only" => Self::ReadOnly,
            "reversible" => Self::Reversible,
            "prod_change" => Self::ProdChange,
            "iam" => Self::Iam,
            "secrets" => Self::Secrets,
            "data_destruction" => Self::DataDestruction,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub class: RiskClass,
    pub reason: RiskReason,
    /// Alguna parte de la acción no la reconoció ninguna regla: el PEP registra
    /// `risk.unknown` para revisión, aunque otra parte haya dado una clase mayor.
    pub unknown: bool,
    /// El comando simple o el recurso que decidió la clase (para el evento y la tarjeta).
    pub subject: String,
}

impl Classification {
    pub(crate) fn new(class: RiskClass, reason: RiskReason, subject: impl Into<String>) -> Self {
        Self {
            class,
            reason,
            unknown: reason == RiskReason::Unknown,
            subject: subject.into(),
        }
    }

    pub(crate) fn unknown(subject: impl Into<String>) -> Self {
        Self::new(RiskClass::R2, RiskReason::Unknown, subject)
    }

    /// La más severa de las dos; `unknown` se conserva si cualquiera lo tenía.
    pub(crate) fn max(self, other: Self) -> Self {
        let unknown = self.unknown || other.unknown;
        let mut worst = if other.class > self.class
            || (other.class == self.class && self.reason == RiskReason::Unknown)
        {
            other
        } else {
            self
        };
        worst.unknown = unknown;
        worst
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("risk.toml inválido: {0}")]
    InvalidConfig(String),
    #[error("política inválida: {0}")]
    InvalidPolicy(String),
    #[error("no se pudieron leer las políticas: {0}")]
    Io(String),
    #[error("entrada inválida: {0}")]
    InvalidInput(String),
}

/// `policies/risk.toml`: recursos con estado y prefijos sensibles de Terraform.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskConfig {
    pub terraform: TerraformConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerraformConfig {
    /// Tipos cuyo borrado o reemplazo destruye datos (R3 `data_destruction`).
    pub stateful_resources: Vec<String>,
    /// Prefijos de tipos de IAM: crear, cambiar o borrar es R3 `iam`.
    pub iam_prefixes: Vec<String>,
    /// Prefijos de tipos de secretos y KMS: R3 `secrets`.
    pub secret_prefixes: Vec<String>,
}

impl RiskConfig {
    pub fn parse(src: &str) -> Result<Self, PolicyError> {
        let config: Self =
            toml::from_str(src).map_err(|e| PolicyError::InvalidConfig(e.to_string()))?;
        if config.terraform.stateful_resources.is_empty() {
            return Err(PolicyError::InvalidConfig(
                "terraform.stateful_resources está vacío".to_owned(),
            ));
        }
        Ok(config)
    }
}

/// Clasificador (Specification: cada programa conocido tiene su regla; la clase de un comando
/// compuesto es la más severa de sus partes).
#[derive(Debug, Clone)]
pub struct Classifier {
    config: RiskConfig,
}

impl Classifier {
    pub fn new(config: RiskConfig) -> Self {
        Self { config }
    }

    /// Un comando de shell, tal como lo pediría el agente.
    pub fn classify_command(&self, command: &str) -> Classification {
        Self::classify_text(command)
    }

    /// Las reglas de comandos no dependen de `risk.toml`. Si alguna parte quedó desconocida,
    /// el texto completo se revisa con los patrones R3 (SQL por pipe o heredoc, código que
    /// otro comando ejecuta): ante la duda, hacia arriba.
    pub(crate) fn classify_text(command: &str) -> Classification {
        let result = simple_commands(command)
            .iter()
            .map(|words| rules::classify_simple(words))
            .reduce(Classification::max)
            .unwrap_or_else(|| Classification::unknown(command.trim()));
        if result.unknown
            && let Some(hit) = rules::r3_pattern(command, command.trim())
        {
            return result.max(hit);
        }
        result
    }

    /// Un `terraform plan` en JSON (`terraform show -json plan`).
    pub fn classify_terraform_plan(&self, plan: &serde_json::Value) -> Classification {
        terraform::classify_plan(&self.config.terraform, plan)
    }
}
