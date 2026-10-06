//! Event log append-only con idempotencia (E1-S1, ADR-0002).

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{StoreError, codec};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppendOutcome {
    Inserted {
        id: EventId,
        seq: i64,
    },
    /// Ya existía un evento con el mismo `(tenant_id, dedupe_key)`: se devuelve ese, sin error.
    Duplicate {
        id: EventId,
        seq: i64,
    },
}

impl AppendOutcome {
    pub const fn seq(self) -> i64 {
        match self {
            Self::Inserted { seq, .. } | Self::Duplicate { seq, .. } => seq,
        }
    }

    pub const fn id(self) -> EventId {
        match self {
            Self::Inserted { id, .. } | Self::Duplicate { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StoredEvent {
    pub seq: i64,
    pub received_at: DateTime<Utc>,
    pub event: CanonicalEvent,
}

/// Agrega el evento al log. Si se llama dentro de una transacción, el contador de `seq` queda
/// bloqueado hasta el commit: conviene que la transacción sea corta.
pub async fn append(
    conn: &mut PgConnection,
    event: &CanonicalEvent,
) -> Result<AppendOutcome, StoreError> {
    let subject = serde_json::to_value(&event.subject)?;
    let row = sqlx::query(
        "SELECT out_id, out_seq, out_inserted FROM append_event(
            $1, $2, $3::event_source, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(event.id.as_uuid())
    .bind(event.tenant_id.as_uuid())
    .bind(codec::event_source(event.source))
    .bind(event.kind.as_str())
    .bind(event.dedupe_key.as_str())
    .bind(event.correlation_id.as_uuid())
    .bind(event.occurred_at)
    .bind(subject)
    .bind(&event.payload)
    .bind(event.raw_ref.as_str())
    .fetch_one(conn)
    .await?;

    let id = EventId::from_uuid(row.try_get("out_id")?);
    let seq: i64 = row.try_get("out_seq")?;
    Ok(if row.try_get("out_inserted")? {
        AppendOutcome::Inserted { id, seq }
    } else {
        AppendOutcome::Duplicate { id, seq }
    })
}

/// Eventos con `seq > after_seq`, en orden. Solo devuelve eventos confirmados, y como el orden
/// de commit coincide con `seq`, leer desde el último `seq` visto nunca saltea uno.
pub async fn read_after(
    conn: &mut PgConnection,
    after_seq: i64,
    limit: i64,
) -> Result<Vec<StoredEvent>, StoreError> {
    let rows = sqlx::query(&format!(
        "{SELECT_EVENT} WHERE seq > $1 ORDER BY seq LIMIT $2"
    ))
    .bind(after_seq)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Eventos de un tenant con `correlation_id` y `seq` en `(after_seq, up_to_seq]`, en orden de
/// `seq`; si hay más de `limit`, los más recientes. Son los eventos que cubre un job (E10-S1, L2
/// del compilador de contexto).
pub async fn correlated_in_range(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    correlation_id: CorrelationId,
    after_seq: i64,
    up_to_seq: i64,
    limit: i64,
) -> Result<Vec<StoredEvent>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT * FROM ({SELECT_EVENT} WHERE tenant_id = $1 AND correlation_id = $2
            AND seq > $3 AND seq <= $4 ORDER BY seq DESC LIMIT $5) e ORDER BY seq"
    ))
    .bind(tenant_id.as_uuid())
    .bind(correlation_id.as_uuid())
    .bind(after_seq)
    .bind(up_to_seq)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

pub async fn get(conn: &mut PgConnection, id: EventId) -> Result<Option<StoredEvent>, StoreError> {
    let row = sqlx::query(&format!("{SELECT_EVENT} WHERE id = $1"))
        .bind(id.as_uuid())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

pub(crate) const SELECT_EVENT: &str =
    "SELECT id, tenant_id, seq, source::text AS source, kind, dedupe_key,
    correlation_id, occurred_at, received_at, subject, payload, raw_ref FROM events";

pub(crate) fn decode(row: &sqlx::postgres::PgRow) -> Result<StoredEvent, StoreError> {
    let source: String = row.try_get("source")?;
    let subject: Subject = serde_json::from_value(row.try_get("subject")?)?;
    Ok(StoredEvent {
        seq: row.try_get("seq")?,
        received_at: row.try_get("received_at")?,
        event: CanonicalEvent {
            id: EventId::from_uuid(row.try_get::<Uuid, _>("id")?),
            tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
            source: codec::parse_event_source(&source)?,
            kind: EventKind::new(row.try_get::<String, _>("kind")?),
            dedupe_key: DedupeKey::new(row.try_get::<String, _>("dedupe_key")?),
            correlation_id: CorrelationId::from_uuid(row.try_get("correlation_id")?),
            occurred_at: row.try_get("occurred_at")?,
            subject,
            payload: row.try_get("payload")?,
            raw_ref: RawRef::new(row.try_get::<String, _>("raw_ref")?),
        },
    })
}

/// Último evento de `source` con `subject.fingerprint = fingerprint` (E1-S3): ingress lo
/// compara con la alerta que llega para marcar repeticiones y escaladas. Usa el índice
/// parcial `events_subject_fingerprint`.
pub async fn latest_by_fingerprint(
    conn: &mut PgConnection,
    tenant: TenantId,
    source: EventSource,
    fingerprint: &str,
) -> Result<Option<StoredEvent>, StoreError> {
    let row = sqlx::query(&format!(
        "{SELECT_EVENT} WHERE tenant_id = $1 AND source = $2::event_source
            AND subject ? 'fingerprint' AND subject->>'fingerprint' = $3
         ORDER BY seq DESC LIMIT 1"
    ))
    .bind(tenant.as_uuid())
    .bind(codec::event_source(source))
    .bind(fingerprint)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode).transpose()
}
