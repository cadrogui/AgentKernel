#![forbid(unsafe_code)]
//! Router por contenido (E2-S1) y agregación por ventanas (E2-S2), ADR-0020.
//!
//! Decide en código, sin LLM, qué hacer con cada evento del log: crear un issue, sumarlo a uno
//! existente, anotarlo, ignorarlo o registrar una acción directa. Las reglas son declarativas
//! (TOML) y se compilan a tipos al arrancar; una regla inválida impide arrancar.
//!
//! El router es un consumidor del bus (`ak_store::bus`): idempotente por `event_id`. La relación
//! evento ↔ issue queda en `issue_events`, con su ventana de coalescing; el scheduler crea el
//! job que cubre lo pendiente cuando cierra la ventana.

mod consumer;
mod router;
mod template;

pub use consumer::{
    DEFAULT_MAX_PENDING_REENTRIES, ROUTER_CONSUMER, RouterConsumer, RulesError, apply,
    issue_from_outcome,
};
pub use router::{
    ConfigError, Decision, IssueDraft, MAX_WINDOW_SECS, Router, URGENT_CLASS, is_own_actor,
};
