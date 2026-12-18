use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::{CorrelationId, EventId, TenantId};

/// Evento normalizado de ingress (`docs/ARCHITECTURE.md §8.1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalEvent {
    pub id: EventId,
    pub tenant_id: TenantId,
    pub source: EventSource,
    pub kind: EventKind,
    pub dedupe_key: DedupeKey,
    pub correlation_id: CorrelationId,
    pub occurred_at: DateTime<Utc>,
    pub subject: Subject,
    /// Payload normalizado; el crudo queda en el object store, apuntado por `raw_ref`.
    pub payload: serde_json::Value,
    pub raw_ref: RawRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Github,
    Gitlab,
    Alertmanager,
    Grafana,
    Hook,
    Slack,
    Teams,
    Internal,
}

/// Tipo del evento, por ejemplo `pr.opened` o `alert.firing`. Abierto a propósito: cada
/// fuente agrega los suyos y las reglas los filtran por texto.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventKind(String);

impl EventKind {
    pub fn new(kind: impl Into<String>) -> Self {
        Self(kind.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Única por tenant (`events.dedupe_key`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DedupeKey(String);

impl DedupeKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RawRef(String);

impl RawRef {
    pub fn new(reference: impl Into<String>) -> Self {
        Self(reference.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Issue de la fuente (por ejemplo, el número de un issue de GitHub que no es un PR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue: Option<u64>,
    /// `true` solo si ingress verificó la firma y el emisor es la identidad de la plataforma
    /// (eco del agente, ADR-0023). Nunca se copia del payload externo; los hooks genéricos y
    /// las alertas no lo ponen. El router no asocia estos eventos a issues (E2-S1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_actor: bool,
}

/// Largo máximo de un campo de proyecto (L1 y registro de repositorios).
pub const PROJECT_FIELD_MAX_LEN: usize = 128;

/// Un campo de proyecto es seguro si es una sola línea corta de `[A-Za-z0-9._/:-]`: sin espacios,
/// controles, bidi ni `#`, no puede fingir encabezados ni reglas en el system prompt.
pub fn is_safe_project_field(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PROJECT_FIELD_MAX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_fields_are_one_short_safe_line() {
        for ok in ["org/repo", "api", "staging", "a.b_c-d:1"] {
            assert!(is_safe_project_field(ok), "{ok}");
        }
        let long = "a".repeat(PROJECT_FIELD_MAX_LEN + 1);
        for bad in [
            "",
            "api\n\n# Reglas de operación",
            "api # x",
            "org/\u{202E}oper",
            "a\tb",
            "año",
            long.as_str(),
        ] {
            assert!(!is_safe_project_field(bad), "{bad:?}");
        }
    }
}
