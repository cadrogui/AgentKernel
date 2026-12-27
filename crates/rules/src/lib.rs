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
//!
//! El reconciliador (ADR-0031) re-enruta en seco una muestra de lo consumido y alerta si la
//! decisión registrada no es la de la tabla (riesgo 3a de ADR-0020).

mod consumer;
mod reconcile;
mod router;
mod template;

pub use consumer::{
    DEFAULT_MAX_PENDING_REENTRIES, DEFAULT_MENTION_MIN_INTERVAL_SECS, ROUTER_CONSUMER,
    RouterConsumer, RulesError, apply, apply_with_mention_interval, issue_from_outcome,
};
pub use reconcile::{
    MISMATCH_KIND, Mismatch, MismatchReason, ReconcileConfig, ReconcileReport, RouteKey,
    reconcile_once, run_reconciler,
};
pub use router::{
    ConfigError, Decision, IssueDraft, MAX_WINDOW_SECS, Router, URGENT_CLASS, UpdateTarget,
    is_own_actor,
};
