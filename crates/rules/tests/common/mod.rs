//! Utilidades de los tests de integración del router (E2-S1) y del coalescing (E2-S2).
#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, RawRef,
    RiskClass, Subject, TenantId,
};
use ak_rules::{Router, RouterConsumer};
use ak_scheduler::{
    Clock, JobOutcome, Lease, LeaseConfig, ManualClock, Metrics, Scheduler, SchedulerConfig,
};
use ak_store::bus::{self, Delivery};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub const PR_FINGERPRINT: &str = "github:pr:acme/api#12";

pub async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

pub fn consumer() -> RouterConsumer {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/routing.toml");
    RouterConsumer::new(Arc::new(Router::load(&path).unwrap()))
}

/// Scheduler con el reloj manual en la hora de la base (las ventanas se miden desde
/// `events.received_at`, que pone la base).
pub async fn scheduler(pool: &PgPool) -> (Scheduler, ManualClock) {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);
    let config = SchedulerConfig::new(LeaseConfig {
        ttl: Duration::from_secs(3600),
        grace: Duration::from_secs(10),
    });
    let scheduler = Scheduler::new(pool.clone(), config, Metrics::new().unwrap())
        .with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

pub fn event(
    source: EventSource,
    kind: &str,
    subject: Subject,
    payload: serde_json::Value,
) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: TenantId::INTERNAL,
        source,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject,
        payload,
        raw_ref: RawRef::new("s3://raw"),
    }
}

pub fn pr_subject() -> Subject {
    Subject {
        repo: Some("acme/api".into()),
        pr: Some(12),
        ..Subject::default()
    }
}

/// Check fallido con la forma que produce ingress (`check_run.completed`, misma suite).
pub fn ci_failure(n: usize) -> CanonicalEvent {
    event(
        EventSource::Github,
        "check_run.completed",
        pr_subject(),
        serde_json::json!({
            "conclusion": "failure",
            "failed": true,
            "check_suite_id": 1,
            "head_sha": format!("sha{n}"),
            "name": format!("test-{n}"),
            "html_url": format!("https://ci/{n}"),
        }),
    )
}

/// Comentario del propio agente: ingress verificó el emisor y marcó `subject.self_actor`.
pub fn own_comment() -> CanonicalEvent {
    let mut subject = pr_subject();
    subject.self_actor = true;
    event(
        EventSource::Github,
        "issue_comment.created",
        subject,
        serde_json::json!({"author": "agentkernel-bot", "body": "listo", "url": "u"}),
    )
}

pub fn alert(fingerprint: &str, severity: &str) -> CanonicalEvent {
    event(
        EventSource::Alertmanager,
        "alert.firing",
        Subject {
            service: Some("api".into()),
            fingerprint: Some(fingerprint.into()),
            ..Subject::default()
        },
        serde_json::json!({"alertname": "Down", "severity": severity, "summary": "sin respuesta"}),
    )
}

/// Issue del PR que abrió un agente: su huella es la del PR. Vincular el PR con el issue al
/// abrirlo es de E1-S2/E7; acá se crea con la huella puesta.
pub async fn pr_issue(pool: &PgPool) -> IssueId {
    issue_with_fingerprint(pool, PR_FINGERPRINT).await
}

pub async fn issue_with_fingerprint(pool: &PgPool, fingerprint: &str) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: "Agregar endpoint".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: Some(fingerprint.into()),
            role: "dev".into(),
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            created_from_event: None,
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

/// Agrega el evento al log y lo entrega al router; devuelve lo que decidió.
pub async fn route(
    pool: &PgPool,
    consumer: &RouterConsumer,
    e: &CanonicalEvent,
) -> serde_json::Value {
    let appended = {
        let mut conn = pool.acquire().await.unwrap();
        events::append(&mut conn, e).await.unwrap()
    };
    match bus::deliver(pool, consumer, appended.id()).await.unwrap() {
        Delivery::Processed(outcome) => outcome,
        other => panic!("entrega inesperada: {other:?}"),
    }
}

pub async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// La corrida arranca y termina bien (issue a `verifying`).
pub async fn complete(scheduler: &Scheduler, lease: &Lease) {
    scheduler.start_run(lease).await.unwrap();
    scheduler
        .finish(lease, JobOutcome::Completed)
        .await
        .unwrap();
}
