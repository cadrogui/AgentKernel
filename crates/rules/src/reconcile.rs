//! Reconciliador del router (deuda del riesgo 3a, ADR-0020 y ADR-0031).
//!
//! La aplicación es el router: con `consume_event('router', evento, '{"decision":"ignore"}')`
//! puede silenciar un evento. El reconciliador toma cada tanto una muestra de lo consumido por
//! el router, vuelve a enrutar cada evento en seco con la tabla determinista ([`Router::route`]
//! es una función pura) y compara la decisión y la regla con las registradas. Si coinciden,
//! verifica además el efecto en la base: la fila de `issue_events` (create, update, annotate
//! con issue), el `rules.unmatched` (unmatched) o el issue creado por un operador. Si algo no
//! cuadra, emite `router.decision_mismatch` con `emit_router_mismatch` (una vez por evento) y
//! sube `router_reconcile_mismatches_total`. No corrige nada: avisa.

use std::future::Future;
use std::time::Duration;

use ak_domain::EventId;
use ak_store::bus;
use ak_store::events::{self, StoredEvent};
use ak_store::{PgConnection, PgPool, StoreError};
use ak_telemetry::Metrics;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::consumer::{ROUTER_CONSUMER, RulesError};
use crate::router::{Decision, Router};

/// Kind de la alerta del reconciliador.
pub const MISMATCH_KIND: &str = "router.decision_mismatch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileConfig {
    /// Consumos por pasada, elegidos al azar.
    pub sample: i64,
    /// Solo consumos registrados en esta ventana hacia atrás.
    pub lookback: Duration,
    /// Entre pasadas.
    pub interval: Duration,
}

impl Default for ReconcileConfig {
    fn default() -> Self {
        Self {
            sample: 200,
            lookback: Duration::from_secs(24 * 3600),
            interval: Duration::from_secs(300),
        }
    }
}

/// Lo registrado o lo esperado para un evento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteKey {
    pub decision: Option<String>,
    pub rule: Option<String>,
}

/// Qué no cuadró.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchReason {
    /// La decisión o la regla registradas no son las de la tabla.
    Decision,
    /// La etiqueta coincide, pero falta su efecto en la base.
    EffectMissing,
}

impl MismatchReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::EffectMissing => "effect_missing",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub event_id: EventId,
    pub reason: MismatchReason,
    pub recorded: RouteKey,
    pub expected: RouteKey,
    /// La decisión registrada trae la huella de la tabla actual: no hay cambio de tabla que la
    /// explique.
    pub same_table: bool,
    /// `false` solo si ya había una alerta igual por este evento (no vuelve a contar). Un
    /// dedupe ocupado por otra alerta distinta no cuenta como alertado.
    pub alerted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub checked: usize,
    pub mismatches: Vec<Mismatch>,
}

/// Una pasada: muestra, ruta en seco, comparación de etiqueta y efecto, y alerta.
pub async fn reconcile_once(
    pool: &PgPool,
    router: &Router,
    config: &ReconcileConfig,
    metrics: &Metrics,
) -> Result<ReconcileReport, RulesError> {
    let mut conn = pool.acquire().await?;
    let since: DateTime<Utc> =
        sqlx::query_scalar("SELECT now() - make_interval(secs => $1::float8)")
            .bind(config.lookback.as_secs_f64())
            .fetch_one(&mut *conn)
            .await?;
    let sample = bus::sample_consumed(&mut conn, ROUTER_CONSUMER, since, config.sample).await?;
    let mut report = ReconcileReport::default();
    for consumption in sample {
        let Some(stored) = events::get(&mut conn, consumption.event_id).await? else {
            continue;
        };
        report.checked += 1;
        metrics.router_reconcile_checked_total.inc();
        let decision = router.route(&stored.event, stored.seq);
        let expected = RouteKey {
            decision: Some(decision.name().to_owned()),
            rule: decision.rule().map(str::to_owned),
        };
        let recorded = RouteKey {
            decision: text(&consumption.outcome, "decision"),
            rule: text(&consumption.outcome, "rule"),
        };
        let reason = if recorded != expected {
            MismatchReason::Decision
        } else if !effect_present(&mut conn, &stored, &decision, &consumption.outcome).await? {
            MismatchReason::EffectMissing
        } else {
            continue;
        };
        let same_table =
            text(&consumption.outcome, "table").as_deref() == Some(router.table_hash());
        let details = json!({
            "consumer": ROUTER_CONSUMER,
            "reason": reason.as_str(),
            "recorded": {"decision": recorded.decision, "rule": recorded.rule},
            "expected": {"decision": expected.decision, "rule": expected.rule},
            "same_table": same_table,
            "table": router.table_hash(),
        });
        let alerted = alert(&mut conn, stored.event.id, &details).await?;
        if alerted {
            metrics.router_reconcile_mismatches_total.inc();
            tracing::error!(
                event_id = %stored.event.id,
                seq = stored.seq,
                reason = reason.as_str(),
                recorded = ?recorded,
                expected = ?expected,
                same_table,
                "el consumo registrado por el router no es el de la tabla (riesgo 3a)"
            );
        }
        report.mismatches.push(Mismatch {
            event_id: stored.event.id,
            reason,
            recorded,
            expected,
            same_table,
            alerted,
        });
    }
    Ok(report)
}

/// Pasadas cada `config.interval` hasta `shutdown`. Un error se registra y la próxima pasada
/// reintenta.
pub async fn run_reconciler(
    pool: &PgPool,
    router: &Router,
    config: ReconcileConfig,
    metrics: &Metrics,
    shutdown: impl Future<Output = ()>,
) -> Result<(), StoreError> {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            () = tokio::time::sleep(config.interval) => {
                if let Err(err) = reconcile_once(pool, router, &config, metrics).await {
                    tracing::warn!(error = %err, "pasada del reconciliador del router fallida");
                }
            }
        }
    }
}

fn text(outcome: &Value, field: &str) -> Option<String> {
    outcome
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// El efecto que deja en la base la decisión de la tabla. `ignore` y `direct_action` no dejan
/// nada (su etiqueta ya se comparó con la tabla).
async fn effect_present(
    conn: &mut PgConnection,
    stored: &StoredEvent,
    decision: &Decision,
    outcome: &Value,
) -> Result<bool, RulesError> {
    let event_id = stored.event.id.as_uuid();
    let attached = || {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM issue_events WHERE event_id = $1)",
        )
        .bind(event_id)
    };
    let unmatched = || {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM events WHERE tenant_id = $1 AND dedupe_key = $2
                AND kind = 'rules.unmatched' AND source = 'internal')",
        )
        .bind(stored.event.tenant_id.as_uuid())
        .bind(format!("rules.unmatched:{}", stored.event.id))
    };
    Ok(match decision {
        // El issue nace con su evento (`issues::request`) o el router lo asocia.
        Decision::CreateIssue { .. } => {
            attached().fetch_one(&mut *conn).await?
                || sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT 1 FROM issues WHERE created_from_event = $1)",
                )
                .bind(event_id)
                .fetch_one(&mut *conn)
                .await?
        }
        // Sin issue destino, el router emite `rules.unmatched` (no_target_issue).
        Decision::UpdateIssue { .. } => {
            attached().fetch_one(&mut *conn).await? || unmatched().fetch_one(&mut *conn).await?
        }
        // Una anotación sin issue destino no deja fila (y no crea trabajo).
        Decision::Annotate { .. } => {
            outcome.get("issue_id").is_none_or(Value::is_null)
                || attached().fetch_one(&mut *conn).await?
        }
        Decision::Unmatched => {
            stored.event.kind.as_str().starts_with("rules.")
                || unmatched().fetch_one(&mut *conn).await?
        }
        Decision::Ignore { .. } | Decision::DirectAction { .. } => true,
    })
}

/// `emit_router_mismatch` (la base arma el evento; la app no puede escribir `router.*`). `true`
/// si la alerta es nueva, o si el dedupe estaba ocupado por una alerta distinta de esta (no la
/// emitió el reconciliador con este detalle): entonces se cuenta igual.
async fn alert(
    conn: &mut PgConnection,
    event_id: EventId,
    details: &Value,
) -> Result<bool, RulesError> {
    let inserted: bool = sqlx::query_scalar("SELECT emit_router_mismatch($1, $2)")
        .bind(event_id.as_uuid())
        .bind(details)
        .fetch_one(&mut *conn)
        .await?;
    if inserted {
        return Ok(true);
    }
    let existing: Option<(String, Value)> = sqlx::query_as(
        "SELECT e.kind, e.payload FROM events e JOIN events o ON o.tenant_id = e.tenant_id
         WHERE o.id = $1 AND e.dedupe_key = $2",
    )
    .bind(event_id.as_uuid())
    .bind(format!("{MISMATCH_KIND}:{event_id}"))
    .fetch_optional(&mut *conn)
    .await?;
    let same_alert = existing.is_some_and(|(kind, payload)| {
        kind == MISMATCH_KIND
            && ["reason", "recorded", "expected"]
                .iter()
                .all(|field| payload.get(field) == details.get(field))
    });
    Ok(!same_alert)
}
