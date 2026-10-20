#![forbid(unsafe_code)]
//! El router contra lo que produce el ingress real (E1-S2, E12-S1): los snapshots de
//! `crates/ingress/fixtures/{github,gitlab}/snapshots/` y los webhooks crudos de `fixtures/github/`
//! normalizados con `ak_ingress::normalize_github`.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use ak_domain::{CanonicalEvent, CorrelationId, EventId, TenantId};
use ak_ingress::{EventContext, SelfIdentity, normalize_github};
use ak_rules::Decision;
use ak_scheduler::WorkerId;
use ak_store::{PgPool, issue_events, jobs};
use chrono::DateTime;
use common::*;
use uuid::Uuid;

fn ingress_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingress/fixtures/github")
}

/// Snapshots de GitHub y de GitLab (E12-S1): las dos forjas producen el mismo contrato.
fn snapshots() -> Vec<(String, CanonicalEvent)> {
    let mut out = Vec::new();
    for forge in ["github", "gitlab"] {
        let dir = ingress_fixtures().join("..").join(forge).join("snapshots");
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let value: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            if value.is_null() {
                continue; // ping: no es un evento del dominio
            }
            let name = format!("{forge}/{}", path.file_name().unwrap().to_string_lossy());
            out.push((name, serde_json::from_value(value).unwrap()));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Criterio 3 de E2-S1 con el set de fixtures de ingress: cada evento que produce el ingress
/// de GitHub tiene regla o exclusión explícita; los marcados como propios se anotan.
#[test]
fn every_ingress_snapshot_is_routed() {
    let router = consumer();
    let snaps = snapshots();
    assert!(snaps.len() >= 25, "faltan snapshots del ingress");
    for (name, event) in &snaps {
        let decision = router.router().route(event, 1);
        assert_ne!(decision, Decision::Unmatched, "{name}");
        if event.subject.self_actor {
            assert!(
                matches!(
                    decision,
                    Decision::Annotate {
                        own_actor: true,
                        ..
                    }
                ),
                "{name}: {decision:?}"
            );
        }
    }
}

fn identity() -> SelfIdentity {
    SelfIdentity::new(["agentkernel-bot".to_string()], vec![777_777])
}

/// Normaliza un webhook crudo de `fixtures/github/` como lo haría el ingress.
fn normalize(event_name: &str, body: &serde_json::Value) -> CanonicalEvent {
    let id = Uuid::new_v4();
    normalize_github(
        event_name,
        &format!("delivery-{id}"),
        &serde_json::to_vec(body).unwrap(),
        &identity(),
        &EventContext {
            id: EventId::from_uuid(id),
            tenant: TenantId::INTERNAL,
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            received_at: DateTime::from_timestamp(1_791_460_800, 0).unwrap(),
        },
    )
    .unwrap()
    .unwrap()
}

fn raw(name: &str) -> serde_json::Value {
    serde_json::from_str(
        &std::fs::read_to_string(ingress_fixtures().join(format!("{name}.json"))).unwrap(),
    )
    .unwrap()
}

/// E2-S2 con fixtures reales: dos `check_run.completed` fallidos y su `check_suite.completed`
/// (mismo `check_suite_id`) sobre el PR de un agente salen en un solo job con los tres
/// resúmenes.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn real_check_runs_and_suite_coalesce_into_one_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = issue_with_fingerprint(&app, "github:pr:acme/api#42").await;

    let first_run = raw("check_run.completed_failure");
    let mut second_run = first_run.clone();
    second_run["check_run"]["id"] = serde_json::json!(32_000_000_002_u64);
    second_run["check_run"]["name"] = serde_json::json!("lint (ubuntu-latest)");
    let suite = raw("check_suite.completed_failure");
    let events = [
        normalize("check_run", &first_run),
        normalize("check_run", &second_run),
        normalize("check_suite", &suite),
    ];
    for e in &events {
        let outcome = route(&app, &router, e).await;
        assert_eq!(outcome["decision"], "update_issue", "{outcome}");
        assert_eq!(ak_rules::issue_from_outcome(&outcome), Some(issue_id));
        scheduler.schedule_actionable().await.unwrap();
    }
    assert_eq!(
        count(&app, "SELECT count(*) FROM jobs").await,
        1,
        "un solo job para la suite"
    );
    clock.advance(Duration::from_secs(301));
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("la ventana de CI cerró");
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, lease.job_id)
        .await
        .unwrap();
    assert_eq!(covered.len(), 3);
    assert!(
        covered
            .iter()
            .all(|r| r.coalesce_key.as_deref() == Some("ci:suite:31000000001"))
    );
    let names: Vec<_> = covered
        .iter()
        .filter_map(|r| r.summary["fields"]["payload.name"].as_str())
        .collect();
    assert_eq!(names.len(), 2, "{covered:?}");
    let job = jobs::get(&mut conn, lease.job_id).await.unwrap().unwrap();
    assert_eq!(job.coalesce_key.as_deref(), Some("ci:suite:31000000001"));
}

/// E12-S2: una alerta tal como la deja el ingress de Alertmanager (sin `payload.summary`: el
/// resumen va en `payload.annotations`) crea su issue con las dos tablas de ruteo, con o sin
/// anotación `summary`. Antes la regla exigía `{payload.summary}` y no aplicaba nunca.
#[test]
fn real_alertmanager_alerts_create_issues() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for table in [
        root.join("fixtures/routing.toml"),
        root.join("../../policies/routing.toml"),
    ] {
        let router = ak_rules::Router::load(&table).unwrap();
        for (severity, annotations) in [
            ("critical", serde_json::json!({"summary": "5xx altos"})),
            ("warning", serde_json::json!({})),
        ] {
            let body = serde_json::json!({
                "version": "4", "status": "firing", "receiver": "ak", "groupKey": "g",
                "alerts": [{
                    "status": "firing",
                    "labels": {"alertname": "HighErrorRate", "service": "api", "severity": severity},
                    "annotations": annotations,
                    "startsAt": "2026-10-20T10:00:00Z",
                    "endsAt": "0001-01-01T00:00:00Z",
                    "generatorURL": "http://prom/graph?g0.expr=up&g0.tab=1",
                    "fingerprint": "abc",
                }],
            });
            let alerts = ak_ingress::normalize_alerts(&serde_json::to_vec(&body).unwrap()).unwrap();
            let ctx = EventContext {
                id: EventId::from_uuid(Uuid::new_v4()),
                tenant: TenantId::INTERNAL,
                correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
                received_at: DateTime::from_timestamp(1_791_460_800, 0).unwrap(),
            };
            let event = alerts[0].event(
                ak_domain::EventSource::Alertmanager,
                false,
                &ak_ingress::raw_ref(b"x"),
                &ctx,
            );
            let decision = router.route(&event, 1);
            assert!(
                matches!(decision, Decision::CreateIssue { .. }),
                "{} {severity}: {decision:?}",
                table.display()
            );
        }
    }
}
