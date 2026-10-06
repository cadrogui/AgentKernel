#![forbid(unsafe_code)]
//! Deuda del riesgo 3a (ADR-0020, ADR-0031): auditoría `bus.consumed` y reconciliador que
//! re-enruta en seco lo consumido por el router. Todo como el usuario de la aplicación.

mod common;

use std::time::Duration;

use ak_rules::{MISMATCH_KIND, ReconcileConfig, RouteKey, reconcile_once};
use ak_store::issue_events::{self, Severity};
use ak_store::{PgPool, events};
use ak_telemetry::Metrics;
use common::*;

fn config() -> ReconcileConfig {
    ReconcileConfig {
        sample: 1000,
        lookback: Duration::from_secs(3600),
        interval: Duration::from_secs(60),
    }
}

async fn append(pool: &PgPool, e: &ak_domain::CanonicalEvent) -> ak_domain::EventId {
    let mut conn = pool.acquire().await.unwrap();
    events::append(&mut conn, e).await.unwrap().id()
}

/// Un consumo falso hecho por SQL como la app (`consume_event('router', ev,
/// '{"decision":"ignore"}')`) silencia una alerta crítica; el reconciliador lo detecta, emite
/// una sola alerta y sube la métrica. Los consumos reales no alertan.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forged_router_consumption_is_detected(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();

    let real = route(&app, &router, &alert("f-real", "warning")).await;
    assert_eq!(real["decision"], "create_issue");
    assert_eq!(real["table"], router.router().table_hash());

    let forged_event = append(&app, &alert("f-forged", "critical")).await;
    let claimed: bool = sqlx::query_scalar("SELECT consume_event('router', $1, $2)")
        .bind(forged_event.as_uuid())
        .bind(serde_json::json!({"decision": "ignore"}))
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(claimed, "la app puede consumir a mano (riesgo aceptado 3a)");
    // El router ya no lo ve: quedó silenciado.
    let mut conn = app.acquire().await.unwrap();
    assert!(
        ak_store::bus::unconsumed(&mut conn, "router", 100)
            .await
            .unwrap()
            .is_empty()
    );

    let metrics = Metrics::new().unwrap();
    let report = reconcile_once(&app, router.router(), &config(), &metrics)
        .await
        .unwrap();
    assert_eq!(report.checked, 2);
    assert_eq!(report.mismatches.len(), 1);
    let mismatch = &report.mismatches[0];
    assert_eq!(mismatch.event_id, forged_event);
    assert_eq!(
        mismatch.recorded,
        RouteKey {
            decision: Some("ignore".into()),
            rule: None
        }
    );
    assert_eq!(
        mismatch.expected,
        RouteKey {
            decision: Some("create_issue".into()),
            rule: Some("incident-critical".into())
        }
    );
    assert!(!mismatch.same_table);
    assert!(mismatch.alerted);
    assert_eq!(metrics.router_reconcile_mismatches_total.get(), 1);
    assert_eq!(metrics.router_reconcile_checked_total.get(), 2);

    let alerts: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1")
            .bind(MISMATCH_KIND)
            .fetch_all(&app)
            .await
            .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0]["event_id"], forged_event.to_string());
    assert_eq!(alerts[0]["recorded"]["decision"], "ignore");
    assert_eq!(alerts[0]["expected"]["rule"], "incident-critical");

    // Otra pasada: lo vuelve a ver, pero no alerta dos veces ni sube la métrica.
    let again = reconcile_once(&app, router.router(), &config(), &metrics)
        .await
        .unwrap();
    assert_eq!(again.mismatches.len(), 1);
    assert!(!again.mismatches[0].alerted);
    assert_eq!(metrics.router_reconcile_mismatches_total.get(), 1);

    // La alerta es un evento del bus: el router la ignora por regla, no la marca sin regla.
    let alert_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM events WHERE kind = $1")
        .bind(MISMATCH_KIND)
        .fetch_one(&app)
        .await
        .unwrap();
    let outcome =
        match ak_store::bus::deliver(&app, &router, ak_domain::EventId::from_uuid(alert_id))
            .await
            .unwrap()
        {
            ak_store::bus::Delivery::Processed(outcome) => outcome,
            other => panic!("{other:?}"),
        };
    assert_eq!(outcome["decision"], "ignore");
    assert_eq!(outcome["rule"], "router-reconcile");
}

/// Un consumo falso que copia la huella de la tabla actual también se detecta (y la alerta dice
/// que no hubo cambio de tabla que lo explique).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forged_consumption_with_the_current_table_hash_is_detected(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let forged_event = append(&app, &ci_failure(1)).await;
    sqlx::query("SELECT consume_event('router', $1, $2)")
        .bind(forged_event.as_uuid())
        .bind(serde_json::json!({
            "decision": "update_issue",
            "rule": "ci-failed-on-pr",
            "table": router.router().table_hash(),
        }))
        .execute(&app)
        .await
        .unwrap();
    let metrics = Metrics::new().unwrap();
    let report = reconcile_once(&app, router.router(), &config(), &metrics)
        .await
        .unwrap();
    assert_eq!(report.mismatches.len(), 1);
    assert!(report.mismatches[0].same_table);
    assert_eq!(
        report.mismatches[0].expected.rule.as_deref(),
        Some("check-run-failed")
    );
    assert_eq!(metrics.router_reconcile_mismatches_total.get(), 1);
}

/// Cada consumo deja `bus.consumed` con la decisión en el log, en la misma transacción. La
/// auditoría no se publica (sin outbox): no genera más consumos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn every_consumption_is_audited_without_feeding_the_bus(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let outcome = route(&app, &router, &alert("f1", "critical")).await;
    assert_eq!(outcome["decision"], "create_issue");
    let forged_event = append(&app, &alert("f2", "critical")).await;
    sqlx::query("SELECT consume_event('router', $1, '{\"decision\":\"ignore\"}')")
        .bind(forged_event.as_uuid())
        .execute(&app)
        .await
        .unwrap();

    let audits: Vec<(serde_json::Value, bool)> = sqlx::query_as(
        "SELECT e.payload, EXISTS (SELECT 1 FROM outbox o WHERE o.event_id = e.id)
         FROM events e WHERE e.kind = 'bus.consumed' ORDER BY e.seq",
    )
    .fetch_all(&app)
    .await
    .unwrap();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].0["consumer"], "router");
    assert_eq!(audits[0].0["decision"], "create_issue");
    assert_eq!(audits[0].0["rule"], "incident-critical");
    assert_eq!(audits[1].0["event_id"], forged_event.to_string());
    assert_eq!(audits[1].0["decision"], "ignore");
    assert!(audits.iter().all(|(_, published)| !published));

    // Nada nuevo para el router: la auditoría no está en el outbox.
    let mut conn = app.acquire().await.unwrap();
    assert!(
        ak_store::bus::unconsumed(&mut conn, "router", 100)
            .await
            .unwrap()
            .is_empty()
    );
    // Un consumo repetido no audita otra vez; consumir a mano una auditoría no audita.
    let audit_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM events WHERE kind = 'bus.consumed' LIMIT 1")
            .fetch_one(&app)
            .await
            .unwrap();
    for id in [forged_event.as_uuid(), audit_id] {
        sqlx::query("SELECT consume_event('router', $1, '{\"decision\":\"ignore\"}')")
            .bind(id)
            .execute(&app)
            .await
            .unwrap();
    }
    assert_eq!(
        count(
            &app,
            "SELECT count(*) FROM events WHERE kind = 'bus.consumed'"
        )
        .await,
        2
    );
}

/// El router guarda la severidad y la mención humana que declara la regla (E2-S4).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn router_records_severity_and_human_mention(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let critical = route(&app, &router, &alert("fc", "critical")).await;
    let warning = route(&app, &router, &alert("fw", "warning")).await;
    let pr = pr_issue(&app).await;
    let review = route(
        &app,
        &router,
        &event(
            ak_domain::EventSource::Github,
            "pr_review.submitted",
            pr_subject(),
            serde_json::json!({"author": "ana", "state": "changes_requested", "body": "no"}),
        ),
    )
    .await;
    assert_eq!(review["decision"], "update_issue");
    let comment = route(
        &app,
        &router,
        &event(
            ak_domain::EventSource::Github,
            "issue_comment.created",
            pr_subject(),
            serde_json::json!({"author": "ana", "body": "ok"}),
        ),
    )
    .await;
    assert_eq!(comment["decision"], "update_issue");

    let mut conn = app.acquire().await.unwrap();
    let rows = |outcome: &serde_json::Value| ak_rules::issue_from_outcome(outcome).unwrap();
    let critical_rows = issue_events::for_issue(&mut conn, rows(&critical))
        .await
        .unwrap();
    assert_eq!(critical_rows[0].severity, Severity::Critical);
    let warning_rows = issue_events::for_issue(&mut conn, rows(&warning))
        .await
        .unwrap();
    assert_eq!(warning_rows[0].severity, Severity::High);
    let pr_rows = issue_events::for_issue(&mut conn, pr).await.unwrap();
    let flags: Vec<(Severity, bool)> = pr_rows
        .iter()
        .map(|r| (r.severity, r.human_mention))
        .collect();
    assert_eq!(flags, [(Severity::Normal, true), (Severity::Normal, false)]);
}
