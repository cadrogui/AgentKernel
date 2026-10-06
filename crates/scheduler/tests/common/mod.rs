//! Utilidades compartidas por los tests de integración del scheduler.
#![allow(dead_code)]

use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, RawRef,
    RiskClass, Subject, TenantId,
};
use ak_scheduler::{LeaseConfig, Metrics, Scheduler, SchedulerConfig};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events};
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub const ROLE: &str = "coder";

pub fn start() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_790_000_000, 0).unwrap()
}

/// Pool que inicia sesión como el usuario de la aplicación: prueba que sus permisos alcanzan.
pub async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

/// Scheduler con un registro de métricas propio (el de `ak-telemetry`).
pub fn scheduler(pool: PgPool, config: SchedulerConfig) -> Scheduler {
    Scheduler::new(pool, config, Metrics::new().unwrap())
}

pub fn config(ttl: Duration, grace: Duration, max_attempts: u32) -> SchedulerConfig {
    let mut config = SchedulerConfig::new(LeaseConfig { ttl, grace });
    config.default_max_attempts = max_attempts;
    config
}

pub fn event(tenant: TenantId, kind: &str) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Github,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: start(),
        subject: Subject::default(),
        payload: serde_json::json!({}),
        raw_ref: RawRef::new("s3://raw"),
    }
}

/// Issue `open` creado desde un evento nuevo (accionable).
pub async fn issue_from_event(pool: &PgPool, tenant: TenantId) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    let event = event(tenant, "check_suite.completed");
    let appended = events::append(&mut conn, &event).await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: "CI rojo".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

pub fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::new_v4())
}

pub async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(pool)
        .await
        .unwrap()
}
