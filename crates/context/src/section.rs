//! Capas, secciones y las entradas de L1 y L2.

use serde::Serialize;

/// Capas del prompt (`docs/ARCHITECTURE.md §9.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Layer {
    L0,
    L1,
    L2,
}

/// Un bloque de texto que aporta un proveedor. El orden de render es el de los proveedores y,
/// dentro de cada uno, el de sus secciones; la prioridad solo decide qué entra si no alcanza el
/// presupuesto (más alta = se conserva primero).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub id: String,
    pub priority: u8,
    pub text: String,
    /// Si no entra entera, se puede recortar (por el final) en vez de omitirla.
    pub truncatable: bool,
}

impl Section {
    pub fn new(id: impl Into<String>, priority: u8, text: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            priority,
            text: text.into(),
            truncatable: false,
        }
    }

    pub fn truncatable(mut self) -> Self {
        self.truncatable = true;
        self
    }
}

/// Entrada de L1: el proyecto. Varía por proyecto, nunca por corrida.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectContext {
    pub repo: Option<String>,
    pub service: Option<String>,
    pub env: Option<String>,
    /// Brief curado del proyecto (sustituye a CLAUDE.md, ADR-0004).
    pub brief: Option<String>,
}

/// Entrada de L2: lo propio de este wake.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WakeContext {
    pub title: String,
    pub body: String,
    /// Intentos verificados que ya consumió el issue y su tope.
    pub attempts: u32,
    pub max_attempts: u32,
    /// Motivo de reencolado, si el job no vino de un evento nuevo.
    pub requeue_reason: Option<String>,
    /// Handoff de la corrida anterior (E10-S5 lo persiste; hoy suele venir vacío).
    pub handoff: Option<String>,
    /// Eventos que cubre el job, en orden de `seq` (sin el evento que creó el issue).
    pub events: Vec<EventInput>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventInput {
    pub seq: i64,
    pub kind: String,
    pub source: String,
    /// RFC 3339; lo formatea quien llama.
    pub occurred_at: String,
    pub subject: serde_json::Value,
    pub payload: serde_json::Value,
}
