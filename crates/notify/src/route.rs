//! Ruteo por prioridad (E7-S3, ADR-0033 §2, ADR-0034 §1).
//!
//! - Tiempo real: `agent.state_changed` hacia `waiting` (cualquier motivo), `done` o `failed`
//!   (la primera falla de su clave de fatiga), `run.stalled`, `run.concerns` y
//!   `run.agent_blocked` (estado declarado, E7-S7; también con clave de fatiga), `role.paused`, `role.resumed`,
//!   `worker.missing`, `worker.back`, `quota.failover` y `quota.failover_denied` (E4-S7) y
//!   los prefijos de tiempo real del canal (incidentes, aprobaciones, breakers).
//! - Tiempo real también si la plataforma lo pide con `payload.notify = "realtime"`, solo en
//!   eventos `internal` de `model.*` (retiro de modelos, E5-S5): un hook externo no se salta el
//!   digest.
//! - Tiempo real también el digest diario de eficiencia (`efficiency.daily` interno, E5-S4): es
//!   un resumen que sale una vez por día, no un aviso suelto.
//! - Edición: `run.checkpoint` edita el mensaje de estado de su corrida.
//! - Digest: `queued`, `working`, `quota.warning`, las fallas repetidas de una clave (como
//!   contador) y todo lo demás.
//! - Nada: `channel.*` (auditoría del propio mapeo de hilos).
//! - `approval.consumed` (la aprobación se entregó a su corrida, ADR-0062) va al digest aunque
//!   `approval.` sea de tiempo real: es contabilidad, el humano ya vio `approval.granted`.

use crate::Event;

/// Prefijos de tiempo real por defecto de un canal.
pub const DEFAULT_REALTIME: &[&str] = &["incident.", "approval.", "breaker."];

const REALTIME_KINDS: &[&str] = &[
    "run.stalled",
    "run.concerns",
    "run.agent_blocked",
    "role.paused",
    "role.resumed",
    "worker.missing",
    "worker.back",
    // E4-S7 (ADR-0059): un incidente crítico que corre por la API, o que no puede.
    "quota.failover",
    "quota.failover_denied",
    // T-12 (ADR-0075 §8): parada de emergencia y reanudación (solo con source = internal).
    "platform.halted",
    "platform.resumed",
    // T-18c (ADR-0077 §4.6): PR esperando revisión sin atención (solo con source = internal).
    "pr_watch.stale",
    // RH-17 (ADR-0052): espera de revisión de merge vencida (solo con source = internal).
    "merge.review_timeout",
];

/// Avisos de estado declarado con clave de fatiga (`payload.fatigue`, la pone la base).
const DECLARED_KINDS: &[&str] = &["run.concerns", "run.agent_blocked"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Realtime,
    Digest,
    /// Falla repetida de una clave de fatiga: va al digest como contador.
    Fatigued,
    /// Edita el mensaje de estado de la corrida.
    Edit,
    Skip,
}

pub fn route(event: &Event, realtime_prefixes: &[String]) -> Route {
    let kind = event.kind.as_str();
    if kind.starts_with("channel.") {
        return Route::Skip;
    }
    if kind == "agent.state_changed" {
        return match event.payload["to"].as_str() {
            Some("waiting" | "done") => Route::Realtime,
            Some("failed") if fatigue_repeats(event) > 0 => Route::Fatigued,
            Some("failed") => Route::Realtime,
            _ => Route::Digest,
        };
    }
    // Estado declarado (E7-S7): el primero de su clave en tiempo real, los repetidos al digest.
    if DECLARED_KINDS.contains(&kind) && fatigue_repeats(event) > 0 {
        return Route::Fatigued;
    }
    if kind == "run.checkpoint" {
        return Route::Edit;
    }
    if kind == "approval.consumed" {
        return Route::Digest;
    }
    if crate::efficiency::is_daily_digest(event) {
        return Route::Realtime;
    }
    if event.source == "internal"
        && kind.starts_with("model.")
        && event.payload["notify"].as_str() == Some("realtime")
    {
        return Route::Realtime;
    }
    if kind.starts_with("platform.") || kind.starts_with("pr_watch.") || kind.starts_with("merge.")
    {
        return if event.source == "internal" && REALTIME_KINDS.contains(&kind) {
            Route::Realtime
        } else {
            Route::Digest
        };
    }
    if REALTIME_KINDS.contains(&kind)
        || realtime_prefixes
            .iter()
            .any(|p| kind.starts_with(p.as_str()))
    {
        Route::Realtime
    } else {
        Route::Digest
    }
}

/// Fallas iguales anteriores de la misma clave (`payload.fatigue.repeats`, lo pone la base).
pub(crate) fn fatigue_repeats(event: &Event) -> u64 {
    event.payload["fatigue"]["repeats"].as_u64().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;

    fn event(kind: &str, payload: Value) -> Event {
        Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.to_owned(),
            source: "internal".to_owned(),
            payload,
        }
    }

    fn prefixes() -> Vec<String> {
        DEFAULT_REALTIME.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn incidents_approvals_breakers_and_liveness_are_realtime() {
        let p = prefixes();
        for kind in [
            "breaker.tripped",
            "incident.opened",
            "approval.requested",
            "run.stalled",
            "run.concerns",
            "run.agent_blocked",
            "role.paused",
            "role.resumed",
            "worker.missing",
            "worker.back",
            "quota.failover",
            "quota.failover_denied",
        ] {
            assert_eq!(
                route(&event(kind, json!({})), &p),
                Route::Realtime,
                "{kind}"
            );
        }
        for kind in [
            "issue.requested",
            "job.failed",
            "breakers",
            "quota.warning",
            "run.needs_human",
            "approval.consumed",
        ] {
            assert_eq!(route(&event(kind, json!({})), &p), Route::Digest, "{kind}");
        }
        assert_eq!(
            route(&event("channel.thread_bound", json!({})), &p),
            Route::Skip
        );
        assert_eq!(route(&event("run.checkpoint", json!({})), &p), Route::Edit);
    }

    #[test]
    fn agent_state_routes_by_target_state_and_fatigue() {
        let p = prefixes();
        let state = |to: &str, repeats: u64| {
            route(
                &event(
                    "agent.state_changed",
                    json!({ "to": to, "fatigue": { "repeats": repeats } }),
                ),
                &p,
            )
        };
        assert_eq!(state("queued", 0), Route::Digest);
        assert_eq!(state("working", 0), Route::Digest);
        assert_eq!(state("waiting", 0), Route::Realtime);
        assert_eq!(state("done", 0), Route::Realtime);
        assert_eq!(state("failed", 0), Route::Realtime);
        assert_eq!(state("failed", 1), Route::Fatigued);
        assert_eq!(state("raro", 0), Route::Digest);
    }

    /// E7-S7: el estado declarado sale en tiempo real la primera vez de su clave; los
    /// repetidos van al digest como contador, igual que una falla.
    #[test]
    fn declared_notices_route_by_fatigue() {
        let p = prefixes();
        for kind in ["run.concerns", "run.agent_blocked"] {
            let notice = |payload| route(&event(kind, payload), &p);
            assert_eq!(notice(json!({})), Route::Realtime, "{kind}");
            assert_eq!(
                notice(json!({ "fatigue": { "repeats": 0 } })),
                Route::Realtime,
                "{kind}"
            );
            assert_eq!(
                notice(json!({ "fatigue": { "repeats": 2 } })),
                Route::Fatigued,
                "{kind}"
            );
        }
        // La fatiga es solo de esos dos kinds: `cache.degraded` (E10-S4) sigue al digest con
        // su título aunque traiga un campo `fatigue`.
        let cache = event(
            "cache.degraded",
            json!({ "role": "dev", "fatigue": { "repeats": 3 } }),
        );
        assert_eq!(route(&cache, &p), Route::Digest);
    }

    #[test]
    fn the_emitter_can_ask_for_real_time() {
        let event = |source: &str, kind: &str, notify: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.into(),
            source: source.into(),
            payload: json!({"notify": notify, "model": "claude-haiku-4-5"}),
        };
        let p = prefixes();
        let model = "model.retirement_scheduled";
        assert_eq!(
            route(&event("internal", model, "realtime"), &p),
            Route::Realtime
        );
        assert_eq!(
            route(&event("internal", model, "digest"), &p),
            Route::Digest
        );
        assert!(
            crate::render(&event("internal", model, "realtime"))
                .body
                .contains("claude-haiku-4-5")
        );
        // Un hook externo o un kind ajeno no pueden saltarse el digest.
        assert_eq!(route(&event("hook", model, "realtime"), &p), Route::Digest);
        assert_eq!(route(&event("", model, "realtime"), &p), Route::Digest);
        assert_eq!(
            route(&event("internal", "job.failed", "realtime"), &p),
            Route::Digest
        );
    }

    #[test]
    fn the_daily_efficiency_digest_goes_out_once_as_its_own_message() {
        let p = prefixes();
        let digest = |source: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: "efficiency.daily".into(),
            source: source.into(),
            payload: json!({}),
        };
        assert_eq!(route(&digest("internal"), &p), Route::Realtime);
        assert_eq!(route(&digest("hook"), &p), Route::Digest);
    }

    #[test]
    fn platform_halt_events_are_realtime_only_when_internal() {
        let p = prefixes();
        let make = |source: &str, kind: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.into(),
            source: source.into(),
            payload: json!({ "human": "mikel", "reason": "emergencia", "notify": "realtime" }),
        };
        for kind in ["platform.halted", "platform.resumed"] {
            assert_eq!(
                route(&make("internal", kind), &p),
                Route::Realtime,
                "{kind}"
            );
            assert_eq!(route(&make("hook", kind), &p), Route::Digest, "{kind}");
            assert_eq!(route(&make("", kind), &p), Route::Digest, "{kind}");
        }
        assert_eq!(
            route(&make("internal", "platform.other"), &p),
            Route::Digest
        );
    }

    #[test]
    fn pr_watch_stale_is_realtime_only_when_internal() {
        let p = prefixes();
        let make = |source: &str, kind: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.into(),
            source: source.into(),
            payload: json!({ "repo": "acme/app", "pr": 7, "waiting_since": "2026-12-19T00:00:00Z" }),
        };
        assert_eq!(
            route(&make("internal", "pr_watch.stale"), &p),
            Route::Realtime
        );
        assert_eq!(route(&make("hook", "pr_watch.stale"), &p), Route::Digest);
        assert_eq!(route(&make("github", "pr_watch.stale"), &p), Route::Digest);
        assert_eq!(route(&make("", "pr_watch.stale"), &p), Route::Digest);
        assert_eq!(
            route(&make("internal", "pr_watch.waiting"), &p),
            Route::Digest
        );
        assert_eq!(
            route(&make("internal", "pr_watch.merged"), &p),
            Route::Digest
        );
    }

    #[test]
    fn merge_review_timeout_is_realtime_only_when_internal() {
        let p = prefixes();
        let make = |source: &str, kind: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.into(),
            source: source.into(),
            payload: json!({ "repo": "acme/app", "pr": 7, "reason": "review_timeout" }),
        };
        assert_eq!(
            route(&make("internal", "merge.review_timeout"), &p),
            Route::Realtime
        );
        assert_eq!(
            route(&make("hook", "merge.review_timeout"), &p),
            Route::Digest
        );
        assert_eq!(
            route(&make("github", "merge.review_timeout"), &p),
            Route::Digest
        );
        assert_eq!(
            route(&make("internal", "merge.awaiting_review"), &p),
            Route::Digest
        );
    }
}
