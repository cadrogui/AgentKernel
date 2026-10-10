//! Políticas (E6-S2, ADR-0038): versión cargada al arrancar (`policy_versions`, append-only) y
//! decisiones del PDP como eventos `policy.decided`. El store no conoce Cedar: recibe lo ya
//! decidido.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::StoreError;
use crate::events::{self, AppendOutcome};

/// Registra la versión cargada y devuelve su id. `loaded_at` lo fija la base.
pub async fn record_version(
    conn: &mut PgConnection,
    git_sha: &str,
    digest: &str,
    policies: &[String],
) -> Result<Uuid, StoreError> {
    let id = sqlx::query_scalar(
        "INSERT INTO policy_versions (git_sha, digest, policies) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(git_sha)
    .bind(digest)
    .bind(policies)
    .fetch_one(conn)
    .await?;
    Ok(id)
}

/// Registra una decisión del PDP. `decision` es el payload que arma quien decidió (rol, entorno,
/// herramienta, riesgo, veredicto, políticas, `policy_digest`).
pub async fn record_decision(
    conn: &mut PgConnection,
    tenant: TenantId,
    correlation_id: CorrelationId,
    decision: serde_json::Value,
) -> Result<AppendOutcome, StoreError> {
    let (id, now): (Uuid, DateTime<Utc>) = sqlx::query_as("SELECT gen_random_uuid(), now()")
        .fetch_one(&mut *conn)
        .await?;
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new("policy.decided"),
        dedupe_key: DedupeKey::new(format!("policy.decided:{id}")),
        correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload: decision,
        raw_ref: RawRef::new(format!("internal:policy/{id}")),
    };
    events::append(conn, &event).await
}
