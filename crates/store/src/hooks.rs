//! Hooks salientes (E12-S4, ADR-0032): suscripciones y cola de entregas.
//!
//! - Las suscripciones las crea y deshabilita un humano con el rol administrativo
//!   (`create_hook_subscription`, `disable_hook_subscription`); la app solo las lee.
//! - [`enqueue`] corre dentro de la transacción del consumidor del bus: una entrega por
//!   suscripción que coincide, idempotente por `(subscription_id, event_id)`.
//! - [`claim_heads`] arrienda la entrega pendiente de menor `seq` de cada suscripción (orden por
//!   suscripción) y [`mark_delivered`]/[`mark_failed`] cierran el intento.

use std::time::Duration;

use ak_domain::{EventId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;
use crate::events::StoredEvent;
use crate::reports::{Keyset, Page};

/// Familias de eventos que se pueden suscribir (CHECK `hook_kinds_valid`).
pub const FAMILIES: [&str; 4] = ["issue", "run", "approval", "objective"];

/// Largo máximo de `last_error` (CHECK de la tabla).
pub const MAX_ERROR_LEN: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSubscription {
    pub tenant_id: TenantId,
    pub name: String,
    pub url: String,
    pub kinds: Vec<String>,
    /// Humano que la registra.
    pub created_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub name: String,
    pub url: String,
    pub kinds: Vec<String>,
    pub from_seq: i64,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub disabled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Pending,
    Delivered,
    Dead,
}

impl DeliveryState {
    fn decode(raw: &str) -> Result<Self, StoreError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "delivered" => Ok(Self::Delivered),
            "dead" => Ok(Self::Dead),
            other => Err(StoreError::Corrupt {
                column: "hook_deliveries.state",
                value: other.to_owned(),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub event_id: EventId,
    pub seq: i64,
    pub state: DeliveryState,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
}

/// Entrega arrendada para un intento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    pub delivery_id: Uuid,
    pub subscription_id: Uuid,
    pub subscription_name: String,
    pub url: String,
    pub event_id: EventId,
    /// Intentos previos a este.
    pub attempts: i32,
}

/// Entrega en la DLQ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadLetter {
    pub delivery_id: Uuid,
    pub subscription_id: Uuid,
    pub subscription_name: String,
    pub event_id: EventId,
    pub seq: i64,
    pub kind: String,
    pub attempts: i32,
    pub last_status: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub dead_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Queda pendiente y vuelve a intentarse después del backoff.
    Retrying,
    /// Agotó los intentos (o la falla es permanente): está en la DLQ.
    Dead,
    /// Ya estaba cerrada (otro despachador la cerró): no cambió nada.
    AlreadyFinished,
}

/// Rol administrativo: registra la suscripción y deja `hook_subscription.created`.
pub async fn create_subscription(
    conn: &mut PgConnection,
    new: &NewSubscription,
) -> Result<Uuid, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT create_hook_subscription($1, $2, $3, $4, $5)")
            .bind(new.tenant_id.as_uuid())
            .bind(&new.name)
            .bind(&new.url)
            .bind(&new.kinds)
            .bind(&new.created_by)
            .fetch_one(conn)
            .await?,
    )
}

/// Rol administrativo: deshabilita la suscripción habilitada con ese nombre. `false` si no hay.
pub async fn disable_subscription(
    conn: &mut PgConnection,
    name: &str,
    by: &str,
) -> Result<bool, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT disable_hook_subscription($1, $2)")
            .bind(name)
            .bind(by)
            .fetch_one(conn)
            .await?,
    )
}

pub async fn subscription_by_name(
    conn: &mut PgConnection,
    name: &str,
) -> Result<Option<Subscription>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, name, url, kinds, from_seq, created_by, created_at, disabled_at
         FROM hook_subscriptions WHERE name = $1",
    )
    .bind(name)
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        Ok(Subscription {
            id: row.try_get("id")?,
            tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
            name: row.try_get("name")?,
            url: row.try_get("url")?,
            kinds: row.try_get("kinds")?,
            from_seq: row.try_get("from_seq")?,
            created_by: row.try_get("created_by")?,
            created_at: row.try_get("created_at")?,
            disabled_at: row.try_get("disabled_at")?,
        })
    })
    .transpose()
}

/// Nombres de las suscripciones habilitadas (para avisar al arrancar de las que no tienen
/// secreto configurado).
pub async fn enabled_names(conn: &mut PgConnection) -> Result<Vec<String>, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT name FROM hook_subscriptions WHERE disabled_at IS NULL ORDER BY name",
    )
    .fetch_all(conn)
    .await?)
}

/// Encola el evento para cada suscripción habilitada de su tenant cuyo patrón coincide y que
/// existía antes del evento. Idempotente: una segunda llamada no crea nada. Devuelve cuántas
/// entregas creó.
pub async fn enqueue(conn: &mut PgConnection, event: &StoredEvent) -> Result<u64, StoreError> {
    let result = sqlx::query(
        "INSERT INTO hook_deliveries (subscription_id, event_id, tenant_id, seq)
         SELECT s.id, $1, s.tenant_id, $3
         FROM hook_subscriptions s
         WHERE s.tenant_id = $2 AND s.disabled_at IS NULL AND s.from_seq < $3
           AND hook_kind_matches(s.kinds, $4)
         ORDER BY s.id
         ON CONFLICT (subscription_id, event_id) DO NOTHING",
    )
    .bind(event.event.id.as_uuid())
    .bind(event.event.tenant_id.as_uuid())
    .bind(event.seq)
    .bind(event.event.kind.as_str())
    .execute(conn)
    .await?;
    Ok(result.rows_affected())
}

/// Arrienda por `lease` la cabeza (entrega pendiente de menor `seq`) de cada suscripción
/// habilitada de `names`, si ya venció su backoff y no está arrendada. Una suscripción cuya
/// cabeza espera no entrega nada más: el orden por suscripción es lo primero.
pub async fn claim_heads(
    conn: &mut PgConnection,
    names: &[String],
    lease: Duration,
) -> Result<Vec<Claimed>, StoreError> {
    let rows = sqlx::query(
        "WITH heads AS (
             SELECT DISTINCT ON (d.subscription_id) d.id
             FROM hook_deliveries d
             JOIN hook_subscriptions s ON s.id = d.subscription_id
             WHERE d.state = 'pending' AND s.disabled_at IS NULL AND s.name = ANY($1)
             ORDER BY d.subscription_id, d.seq
         )
         UPDATE hook_deliveries d
         SET leased_until = now() + make_interval(secs => $2)
         FROM heads h, hook_subscriptions s
         WHERE d.id = h.id AND s.id = d.subscription_id AND d.state = 'pending'
           AND d.next_attempt_at <= now()
           AND (d.leased_until IS NULL OR d.leased_until <= now())
         RETURNING d.id, d.subscription_id, s.name, s.url, d.event_id, d.attempts",
    )
    .bind(names)
    .bind(lease.as_secs_f64())
    .fetch_all(conn)
    .await?;
    let mut claimed = rows
        .iter()
        .map(|row| {
            Ok(Claimed {
                delivery_id: row.try_get("id")?,
                subscription_id: row.try_get("subscription_id")?,
                subscription_name: row.try_get("name")?,
                url: row.try_get("url")?,
                event_id: EventId::from_uuid(row.try_get("event_id")?),
                attempts: row.try_get("attempts")?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    claimed.sort_by(|a, b| a.subscription_name.cmp(&b.subscription_name));
    Ok(claimed)
}

/// Cierra el intento como entregado. `false` si ya estaba cerrada.
pub async fn mark_delivered(
    conn: &mut PgConnection,
    delivery: Uuid,
    status: u16,
) -> Result<bool, StoreError> {
    let result = sqlx::query(
        "UPDATE hook_deliveries
         SET state = 'delivered', attempts = attempts + 1, last_status = $2, last_error = NULL,
             leased_until = NULL
         WHERE id = $1 AND state = 'pending'",
    )
    .bind(delivery)
    .bind(i32::from(status))
    .execute(conn)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Registra un intento fallido. Si con este se llega a `max_attempts` (o `permanent`), la entrega
/// va a la DLQ; si no, vuelve a estar disponible dentro de `retry_in`.
pub async fn mark_failed(
    conn: &mut PgConnection,
    delivery: Uuid,
    status: Option<u16>,
    error: &str,
    max_attempts: u32,
    permanent: bool,
    retry_in: Duration,
) -> Result<FailureOutcome, StoreError> {
    let error: String = error.chars().take(MAX_ERROR_LEN).collect();
    let state: Option<String> = sqlx::query_scalar(
        "UPDATE hook_deliveries
         SET attempts = attempts + 1,
             state = CASE WHEN $5 OR attempts + 1 >= $4 THEN 'dead' ELSE 'pending' END
                 ::hook_delivery_state,
             next_attempt_at = now() + make_interval(secs => $6),
             leased_until = NULL, last_status = $2, last_error = $3
         WHERE id = $1 AND state = 'pending'
         RETURNING state::text",
    )
    .bind(delivery)
    .bind(status.map(i32::from))
    .bind(error)
    .bind(i64::from(max_attempts))
    .bind(permanent)
    .bind(retry_in.as_secs_f64())
    .fetch_optional(conn)
    .await?;
    Ok(match state.as_deref() {
        None => FailureOutcome::AlreadyFinished,
        Some("dead") => FailureOutcome::Dead,
        Some(_) => FailureOutcome::Retrying,
    })
}

/// Entregas de una suscripción en orden de `seq` (inspección y tests).
pub async fn deliveries(
    conn: &mut PgConnection,
    subscription: Uuid,
) -> Result<Vec<Delivery>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, subscription_id, event_id, seq, state::text AS state, attempts, last_status,
            last_error
         FROM hook_deliveries WHERE subscription_id = $1 ORDER BY seq",
    )
    .bind(subscription)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(Delivery {
                id: row.try_get("id")?,
                subscription_id: row.try_get("subscription_id")?,
                event_id: EventId::from_uuid(row.try_get("event_id")?),
                seq: row.try_get("seq")?,
                state: DeliveryState::decode(row.try_get("state")?)?,
                attempts: row.try_get("attempts")?,
                last_status: row.try_get("last_status")?,
                last_error: row.try_get("last_error")?,
            })
        })
        .collect()
}

/// DLQ del tenant, de la más reciente a la más vieja.
pub async fn dead_letters(
    conn: &mut PgConnection,
    tenant: TenantId,
    after: Option<Keyset>,
    limit: i64,
) -> Result<Page<DeadLetter, Keyset>, StoreError> {
    let rows = sqlx::query(
        "SELECT d.id, d.subscription_id, s.name, d.event_id, d.seq, e.kind, d.attempts,
            d.last_status, d.last_error, d.created_at, d.finished_at
         FROM hook_deliveries d
         JOIN hook_subscriptions s ON s.id = d.subscription_id
         JOIN events e ON e.id = d.event_id
         WHERE d.tenant_id = $1 AND d.state = 'dead'
           AND ($2::timestamptz IS NULL OR (d.finished_at, d.id) < ($2, $3))
         ORDER BY d.finished_at DESC, d.id DESC
         LIMIT $4",
    )
    .bind(tenant.as_uuid())
    .bind(after.map(|k| k.at))
    .bind(after.map(|k| k.id))
    .bind(limit + 1)
    .fetch_all(conn)
    .await?;
    let items = rows
        .iter()
        .map(|row| {
            Ok(DeadLetter {
                delivery_id: row.try_get("id")?,
                subscription_id: row.try_get("subscription_id")?,
                subscription_name: row.try_get("name")?,
                event_id: EventId::from_uuid(row.try_get("event_id")?),
                seq: row.try_get("seq")?,
                kind: row.try_get("kind")?,
                attempts: row.try_get("attempts")?,
                last_status: row.try_get("last_status")?,
                last_error: row.try_get("last_error")?,
                created_at: row.try_get("created_at")?,
                dead_at: row.try_get("finished_at")?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(crate::reports::paginate(items, limit, |d| Keyset {
        at: d.dead_at,
        id: d.delivery_id,
    }))
}
