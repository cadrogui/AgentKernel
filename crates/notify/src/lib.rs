#![forbid(unsafe_code)]
//! Notificador común de los canales (E7-S5, ADR-0033 §2, ADR-0034 §1). Proceso del plano de
//! control: sin red, sin base y sin LLM (`just lint-arch`). Todo sale de plantillas sobre datos
//! estructurados del evento; los datos de terceros van saneados e inertes.
//!
//! - [`route()`]: tiempo real, digest, edición del mensaje de estado o nada.
//! - [`render`]: mensaje determinista de un evento ([`Message`], neutro respecto del canal).
//! - `efficiency.daily` (E5-S4): el digest diario de eficiencia, con plantilla propia y en
//!   tiempo real (es en sí el resumen del día).
//! - [`Digest`]: acumulador de la ventana, con el contador de fatiga por `(rol, clase)`.
//! - [`Channel`]: lo que implementa cada canal (`send`, `edit`). Slack (E7-S1/E7-S3) y
//!   Telegram (E7-S6) son casos de [`Notifier`].

mod channel;
mod digest;
mod efficiency;
mod notifier;
mod route;
mod sanitize;
mod template;

use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

pub use channel::{Channel, Delivery, Outgoing, Sent};
pub use digest::Digest;
pub use notifier::Notifier;
pub use route::{DEFAULT_REALTIME, Route, route};
pub use sanitize::{MAX_FIELD, ZWSP, sanitize, sanitize_capped};
pub use template::{MAX_BODY, Message, Tone, render};

/// Subconjunto del `Event` de la API v1 que necesitan los canales.
#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub seq: i64,
    pub kind: String,
    /// `internal`, `github`, `hook`... Vacío si la API no lo manda.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub payload: Value,
}

impl Event {
    /// El issue al que se refiere el evento (`payload.issue_id`), si lo hay.
    pub fn issue_id(&self) -> Option<Uuid> {
        self.payload["issue_id"].as_str()?.parse().ok()
    }

    /// La corrida a la que se refiere (`payload.run_id`), si la hay.
    pub fn run_id(&self) -> Option<Uuid> {
        self.payload["run_id"].as_str()?.parse().ok()
    }
}
