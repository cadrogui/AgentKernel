#![forbid(unsafe_code)]
//! Deuda del riesgo 3a (ADR-0020, ADR-0031): auditoría `bus.consumed` y reconciliador que
//! re-enruta en seco lo consumido por el router. Todo como el usuario de la aplicación.

mod common;

use std::time::Duration;

use ak_rules::{MISMATCH_KIND, MismatchReason, ReconcileConfig, RouteKey, reconcile_once};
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
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "body_empty": false,
                "state": "changes_requested",
                "body": "no"
            }),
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

fn unknown(kind: &str) -> ak_domain::CanonicalEvent {
    event(
        ak_domain::EventSource::Hook,
        kind,
        Default::default(),
        serde_json::json!({}),
    )
}

/// D1 (QA): un consumo falso que copia la decisión y la regla correctas (y la huella de la
/// tabla) sin aplicar el efecto se detecta porque falta su efecto en la base.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forged_consumption_with_the_right_label_but_no_effect_is_detected(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    // Control: un unmatched real deja su `rules.unmatched` y no alerta.
    let real = route(&app, &router, &unknown("nadie.lo.conoce")).await;
    assert_eq!(real["decision"], "unmatched");

    let forged_create = append(&app, &alert("f-copy", "critical")).await;
    sqlx::query("SELECT consume_event('router', $1, $2)")
        .bind(forged_create.as_uuid())
        .bind(serde_json::json!({
            "decision": "create_issue",
            "rule": "incident-critical",
            "table": router.router().table_hash(),
        }))
        .execute(&app)
        .await
        .unwrap();
    let forged_unmatched = append(&app, &unknown("otro.desconocido")).await;
    sqlx::query("SELECT consume_event('router', $1, '{\"decision\":\"unmatched\"}')")
        .bind(forged_unmatched.as_uuid())
        .execute(&app)
        .await
        .unwrap();

    let metrics = Metrics::new().unwrap();
    let report = reconcile_once(&app, router.router(), &config(), &metrics)
        .await
        .unwrap();
    assert_eq!(report.checked, 3);
    let mut found: Vec<_> = report
        .mismatches
        .iter()
        .map(|m| (m.event_id == forged_create, m.reason, m.same_table))
        .collect();
    found.sort_by_key(|(create, ..)| !create);
    assert_eq!(
        found,
        [
            (true, MismatchReason::EffectMissing, true),
            (false, MismatchReason::EffectMissing, false),
        ]
    );
    assert!(
        report
            .mismatches
            .iter()
            .any(|m| m.event_id == forged_unmatched)
    );
    assert_eq!(metrics.router_reconcile_mismatches_total.get(), 2);
}

/// D2 (QA): la app no escribe kinds ni dedupe reservados (`bus.*`, `router.*`, `agent.*`,
/// `credential.*`, `broker.*`): no fabrica una
/// auditoría ni ocupa de antemano el dedupe de una alerta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_append_reserved_kinds_or_dedupe_keys(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let victim = append(&app, &alert("f-v", "critical")).await;
    let mut conn = app.acquire().await.unwrap();
    for (kind, dedupe) in [
        ("bus.consumed", format!("x:{victim}")),
        ("router.decision_mismatch", format!("y:{victim}")),
        ("nada", format!("router.decision_mismatch:{victim}")),
        ("nada", format!("bus.consumed:router:{victim}")),
        // E7-S5 y E6-S4: todas las reservas juntas (L-390, una migración posterior no las pisa).
        ("agent.state_changed", format!("z:{victim}")),
        ("nada", format!("agent.state_changed:{victim}")),
        ("credential.issued", format!("c:{victim}")),
        ("nada", format!("credential.revoked:{victim}")),
        ("broker.denied", format!("b:{victim}")),
        ("nada", format!("broker.denied:{victim}")),
        // E6-S3: un agente no fabrica una decisión humana en el log.
        ("approval.granted", format!("a:{victim}")),
        ("nada", format!("approval.granted:{victim}")),
        // E3-S4: un agente no fabrica el resultado de su herramienta larga.
        ("tool.completed", format!("t:{victim}")),
        ("nada", format!("tool.completed:{victim}")),
        // E10-S5: la purga de memoria es humana; `memory.rejected` sí lo emite la app.
        ("memory.purged", format!("m:{victim}")),
        ("nada", format!("memory.purged:{victim}")),
        // T-11 (ADR-0075): la parada/reanudación de la plataforma es solo del operador.
        ("platform.halted", format!("p:{victim}")),
        ("nada", format!("platform.halted:{victim}")),
        ("platform.resumed", format!("pr:{victim}")),
        ("nada", format!("platform.resumed:{victim}")),
        // T-17a (ADR-0074 §5.4): solo `link_issue_fingerprint` emite `issue.fingerprint_linked`.
        ("issue.fingerprint_linked", format!("ifp:{victim}")),
        ("nada", format!("issue.fingerprint_linked:{victim}")),
    ] {
        let mut e = unknown(kind);
        e.source = ak_domain::EventSource::Internal;
        e.dedupe_key = ak_domain::DedupeKey::new(dedupe.clone());
        let err = events::append(&mut conn, &e).await.unwrap_err();
        assert!(
            err.to_string().contains("reservado"),
            "{kind} / {dedupe}: {err}"
        );
    }
    assert_eq!(
        count(
            &app,
            "SELECT count(*) FROM events
             WHERE kind LIKE 'bus.%' OR kind LIKE 'router.%' OR kind LIKE 'agent.%'
                OR kind LIKE 'credential.%' OR kind LIKE 'broker.%' OR kind LIKE 'approval.%'
                OR kind LIKE 'tool.%' OR kind = 'memory.purged' OR kind LIKE 'platform.%'
                OR kind = 'issue.fingerprint_linked'
                OR dedupe_key LIKE 'router.%' OR dedupe_key LIKE 'agent.%'
                OR dedupe_key LIKE 'credential.%' OR dedupe_key LIKE 'broker.%'
                OR dedupe_key LIKE 'approval.%' OR dedupe_key LIKE 'tool.%'
                OR dedupe_key LIKE 'platform.%'
                OR dedupe_key LIKE 'issue.fingerprint_linked%'"
        )
        .await,
        0
    );
}

/// Deja un issue `open` en `verifying` con una corrida terminada (`workspace_repo`) y un lease
/// de verificación vivo para `"w-1"`.
async fn enter_verifying(
    owner: &PgPool,
    issue_id: ak_domain::IssueId,
    workspace_repo: &str,
) -> ak_domain::RunId {
    let mut tx = owner.begin().await.unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue_id.as_uuid())
            .bind(state)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let job_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed'::job_state, 3) RETURNING id",
    )
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let run_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO runs (
             tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, started_at
         )
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased'::issue_state, now() - interval '10 seconds')
         RETURNING id",
    )
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .bind(job_id)
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE runs SET workspace_repo = $2 WHERE id = $1")
        .bind(run_id)
        .bind(workspace_repo)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE runs SET state = 'running'::run_state WHERE id = $1")
        .bind(run_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE runs
         SET state = 'finished'::run_state,
             outcome = 'completed',
             ended_at = now()
         WHERE id = $1",
    )
    .bind(run_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
         VALUES ($1, $2, $3, 'w-1', now() + interval '5 minutes')",
    )
    .bind(run_id)
    .bind(issue_id.as_uuid())
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    ak_domain::RunId::from_uuid(run_id)
}

/// T-17a: eventos enrutados por huella adicional (update y annotate sobre PR) más el evento de
/// auditoría `issue.fingerprint_linked` (ignorado) no marcan discrepancia en el reconciliador.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reconciler_accepts_events_routed_by_additional_fingerprint(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();

    let issue_id = issue_with_fingerprint(&app, "alert:orig-rec").await;
    let run_id = enter_verifying(&pool, issue_id, "acme/api").await;
    {
        let mut conn = app.acquire().await.unwrap();
        let linked = ak_store::issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#12",
            "publish_pr",
        )
        .await
        .unwrap();
        assert!(linked.changed);
        ak_store::issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "gitlab:pr:acme/api#12",
            "publish_pr",
        )
        .await
        .unwrap();
    }

    // Consumimos los `agent.state_changed` de la transición a `verifying` y los dos
    // `issue.fingerprint_linked` emitidos por la base: la tabla los ignora.
    let report = ak_store::bus::catch_up(&app, &router, 100).await.unwrap();
    assert_eq!(report.processed, 4);

    // Update por huella adicional (CI de GitHub), create fusionado por huella original (alerta)
    // y annotate por huella adicional (eco propio en el PR).
    let ci = route(&app, &router, &ci_failure(1)).await;
    assert_eq!(ci["decision"], "update_issue");
    assert_eq!(ak_rules::issue_from_outcome(&ci), Some(issue_id));

    let merged_alert = route(&app, &router, &alert("orig-rec", "warning")).await;
    assert_eq!(merged_alert["decision"], "create_issue");
    assert_eq!(merged_alert["merged"], true);
    assert_eq!(ak_rules::issue_from_outcome(&merged_alert), Some(issue_id));

    let own = route(&app, &router, &own_comment()).await;
    assert_eq!(own["decision"], "annotate");
    assert_eq!(ak_rules::issue_from_outcome(&own), Some(issue_id));

    let metrics = Metrics::new().unwrap();
    let rec = reconcile_once(&app, router.router(), &config(), &metrics)
        .await
        .unwrap();
    assert_eq!(rec.checked, 7);
    assert!(rec.mismatches.is_empty(), "{:?}", rec.mismatches);
    assert_eq!(metrics.router_reconcile_mismatches_total.get(), 0);
}

/// D3 (QA): si el dedupe de la alerta ya lo ocupó una alerta distinta (emitida por la app con
/// otro detalle), el reconciliador no da el evento por alertado: cuenta en la métrica.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn preexisting_foreign_alert_does_not_hide_the_mismatch(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let forged_event = append(&app, &alert("f-pre", "critical")).await;
    let inserted: bool = sqlx::query_scalar("SELECT emit_router_mismatch($1, $2)")
        .bind(forged_event.as_uuid())
        .bind(serde_json::json!({"reason": "nada que ver"}))
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(inserted);
    sqlx::query("SELECT consume_event('router', $1, '{\"decision\":\"ignore\"}')")
        .bind(forged_event.as_uuid())
        .execute(&app)
        .await
        .unwrap();
    let metrics = Metrics::new().unwrap();
    for pass in 1..=2 {
        let report = reconcile_once(&app, router.router(), &config(), &metrics)
            .await
            .unwrap();
        assert!(report.mismatches[0].alerted, "pasada {pass}");
        assert_eq!(metrics.router_reconcile_mismatches_total.get(), pass);
    }
}
