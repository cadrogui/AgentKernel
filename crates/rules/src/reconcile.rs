//! Reconciliador del router (deuda del riesgo 3a, ADR-0020 y ADR-0031).
//!
//! La aplicación es el router: con `consume_event('router', evento, '{"decision":"ignore"}')`
//! puede silenciar un evento. El reconciliador toma cada tanto una muestra de lo consumido por
//! el router, vuelve a enrutar cada evento en seco con la tabla determinista ([`Router::route`]
//! es una función pura) y compara la decisión y la regla con las registradas. Si no coinciden,
//! emite `router.decision_mismatch` (una vez por evento) y sube
//! `router_reconcile_mismatches_total`. No corrige nada: avisa.

use std::future::Future;
use std::time::Duration;

use ak_domain::{CanonicalEvent, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject};
use ak_store::bus;
use ak_store::events::{self, AppendOutcome, StoredEvent};
use ak_store::{PgPool, StoreError};
use ak_telemetry::Metrics;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::consumer::{ROUTER_CONSUMER, RulesError};
use crate::router::Router;
use crate::template::source_name;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub event_id: EventId,
    pub recorded: RouteKey,
    pub expected: RouteKey,
    /// La decisión registrada trae la huella de la tabla actual: no hay cambio de tabla que la
    /// explique.
    pub same_table: bool,
    /// `false` si ya se había alertado por este evento (no vuelve a contar).
    pub alerted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub checked: usize,
    pub mismatches: Vec<Mismatch>,
}

/// Una pasada: muestra, ruta en seco, comparación y alerta.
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
    drop(conn);
    let mut report = ReconcileReport::default();
    for consumption in sample {
        let mut conn = pool.acquire().await?;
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
        if recorded == expected {
            continue;
        }
        let same_table =
            text(&consumption.outcome, "table").as_deref() == Some(router.table_hash());
        let alerted = alert(&mut conn, &stored, &recorded, &expected, same_table, router).await?;
        if alerted {
            metrics.router_reconcile_mismatches_total.inc();
            tracing::error!(
                event_id = %stored.event.id,
                seq = stored.seq,
                recorded = ?recorded,
                expected = ?expected,
                same_table,
                "el router registró una decisión que no es la de la tabla (riesgo 3a)"
            );
        }
        report.mismatches.push(Mismatch {
            event_id: stored.event.id,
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

/// `router.decision_mismatch`, deduplicado por evento. `true` si es la primera alerta.
async fn alert(
    conn: &mut ak_store::PgConnection,
    stored: &StoredEvent,
    recorded: &RouteKey,
    expected: &RouteKey,
    same_table: bool,
    router: &Router,
) -> Result<bool, RulesError> {
    let event = &stored.event;
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let alert = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: event.tenant_id,
        source: EventSource::Internal,
        kind: EventKind::new(MISMATCH_KIND),
        dedupe_key: DedupeKey::new(format!("{MISMATCH_KIND}:{}", event.id)),
        correlation_id: event.correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: json!({
            "consumer": ROUTER_CONSUMER,
            "event_id": event.id,
            "seq": stored.seq,
            "kind": event.kind.as_str(),
            "source": source_name(event.source),
            "recorded": {"decision": recorded.decision, "rule": recorded.rule},
            "expected": {"decision": expected.decision, "rule": expected.rule},
            "same_table": same_table,
            "table": router.table_hash(),
        }),
        raw_ref: RawRef::new(format!("internal:router-reconcile/{}", event.id)),
    };
    Ok(matches!(
        events::append(conn, &alert).await?,
        AppendOutcome::Inserted { .. }
    ))
}
