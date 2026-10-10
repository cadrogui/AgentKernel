//! Outbox transaccional y bus interno (E1-S5, ADR-0002, ADR-0020).
//!
//! - Toda fila de `events` nace con su fila de `outbox` en la misma transacción
//!   (`append_event`), así que ningún evento confirmado queda sin publicar.
//! - El relay ([`publish_pending`]) hace `NOTIFY` y marca `published_at` en una transacción: si
//!   muere antes del commit, no queda nada marcado ni notificado y lo publica el próximo arranque.
//! - Entrega al menos una vez: `NOTIFY` es solo un aviso. Un consumidor que no estaba escuchando
//!   recupera lo que le falta con [`catch_up`], que lee los eventos del outbox que todavía no
//!   consumió. Por eso todo consumidor es idempotente por `event_id` ([`deliver`]): en la misma
//!   transacción toma un advisory lock por (consumidor, evento), actúa y registra el consumo
//!   con su resultado (`consume_event`); una segunda entrega no hace nada.

use std::future::Future;
use std::time::Duration;

use ak_domain::EventId;
use sqlx::postgres::PgListener;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::StoreError;
use crate::events::{self, StoredEvent};

/// Canal de `LISTEN/NOTIFY` del bus interno.
pub const CHANNEL: &str = "ak_events";

/// Aviso de publicación: el evento ya está confirmado en el log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub event_id: EventId,
    pub seq: i64,
}

/// Relay: publica hasta `limit` eventos pendientes en orden de `seq` (1..=10000). Hace `NOTIFY`
/// y marca `published_at` en la transacción de quien llama; los avisos salen al confirmar.
pub async fn publish_pending(
    conn: &mut PgConnection,
    limit: i32,
) -> Result<Vec<Published>, StoreError> {
    let rows = sqlx::query("SELECT out_event_id, out_seq FROM publish_outbox($1)")
        .bind(limit)
        .fetch_all(conn)
        .await?;
    rows.iter()
        .map(|row| {
            Ok(Published {
                event_id: EventId::from_uuid(row.try_get("out_event_id")?),
                seq: row.try_get("out_seq")?,
            })
        })
        .collect()
}

/// Publica todo lo pendiente, en lotes de `batch`, cada lote en su transacción. Es lo que
/// corre el relay al arrancar (reintento de lo que quedó sin publicar).
pub async fn publish_all_pending(pool: &PgPool, batch: i32) -> Result<usize, StoreError> {
    let mut total = 0;
    loop {
        let mut tx = pool.begin().await?;
        let published = publish_pending(&mut tx, batch).await?;
        tx.commit().await?;
        total += published.len();
        if published.len() < usize::try_from(batch).unwrap_or(usize::MAX) {
            return Ok(total);
        }
    }
}

pub async fn unpublished_count(conn: &mut PgConnection) -> Result<i64, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM outbox WHERE published_at IS NULL")
            .fetch_one(conn)
            .await?,
    )
}

/// Serializa a las instancias de `consumer` sobre `event_id` hasta el fin de la transacción
/// (advisory lock) y dice si ya lo consumió alguna: entonces no hay que actuar. Va antes de
/// cualquier otro lock de la transacción.
pub async fn lock_and_check(
    conn: &mut PgConnection,
    consumer: &str,
    event_id: EventId,
) -> Result<bool, StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2::uuid::text))")
        .bind(consumer)
        .bind(event_id.as_uuid())
        .execute(&mut *conn)
        .await?;
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM event_consumptions WHERE consumer = $1 AND event_id = $2)",
    )
    .bind(consumer)
    .bind(event_id.as_uuid())
    .fetch_one(conn)
    .await?)
}

/// Registra el consumo con su resultado, en una sola llamada (`consume_event`, SECURITY
/// DEFINER): la aplicación no puede reclamar un evento sin decir qué hizo con él. `false` si ya
/// estaba consumido. El resultado no puede ser `null`.
pub async fn consume(
    conn: &mut PgConnection,
    consumer: &str,
    event_id: EventId,
    outcome: &serde_json::Value,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar("SELECT consume_event($1, $2, $3)")
        .bind(consumer)
        .bind(event_id.as_uuid())
        .bind(outcome)
        .fetch_one(conn)
        .await?)
}

/// Lo que registró `consumer` al consumir `event_id` (`None` si no lo consumió).
pub async fn outcome(
    conn: &mut PgConnection,
    consumer: &str,
    event_id: EventId,
) -> Result<Option<serde_json::Value>, StoreError> {
    let row: Option<Option<serde_json::Value>> = sqlx::query_scalar(
        "SELECT outcome FROM event_consumptions WHERE consumer = $1 AND event_id = $2",
    )
    .bind(consumer)
    .bind(event_id.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|o| o.unwrap_or(serde_json::Value::Null)))
}

/// Consumo registrado (lo que el reconciliador compara con una ruta en seco, ADR-0031).
#[derive(Debug, Clone, PartialEq)]
pub struct Consumption {
    pub event_id: EventId,
    pub outcome: serde_json::Value,
}

/// Muestra al azar de hasta `limit` consumos de `consumer` registrados desde `since`.
pub async fn sample_consumed(
    conn: &mut PgConnection,
    consumer: &str,
    since: chrono::DateTime<chrono::Utc>,
    limit: i64,
) -> Result<Vec<Consumption>, StoreError> {
    let rows = sqlx::query(
        "SELECT event_id, outcome FROM event_consumptions
         WHERE consumer = $1 AND consumed_at >= $2
         ORDER BY random()
         LIMIT $3",
    )
    .bind(consumer)
    .bind(since)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(Consumption {
                event_id: EventId::from_uuid(row.try_get("event_id")?),
                outcome: row
                    .try_get::<Option<serde_json::Value>, _>("outcome")?
                    .unwrap_or(serde_json::Value::Null),
            })
        })
        .collect()
}

/// Eventos del outbox que `consumer` todavía no consumió, en orden de `seq`. No exige que
/// estén publicados: el evento ya está confirmado y el aviso es solo para despertar antes.
pub async fn unconsumed(
    conn: &mut PgConnection,
    consumer: &str,
    limit: i64,
) -> Result<Vec<EventId>, StoreError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT o.event_id FROM outbox o
         WHERE NOT EXISTS (
             SELECT 1 FROM event_consumptions c
             WHERE c.consumer = $1 AND c.event_id = o.event_id
         )
         ORDER BY o.seq
         LIMIT $2",
    )
    .bind(consumer)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(ids.into_iter().map(EventId::from_uuid).collect())
}

/// Consumidor del bus. `handle` corre dentro de la transacción en la que se reclamó el evento:
/// sus escrituras y el reclamo se confirman juntos, o ninguno.
pub trait Consumer: Sync {
    type Error: From<StoreError> + From<sqlx::Error> + std::fmt::Display + Send;

    /// Nombre estable (`^[a-z][a-z0-9_.-]*$`): la idempotencia es por `(nombre, event_id)`.
    fn name(&self) -> &str;

    /// Actúa sobre el evento y devuelve qué hizo (queda en `event_consumptions.outcome`).
    fn handle<'a>(
        &'a self,
        conn: &'a mut PgConnection,
        event: &'a StoredEvent,
    ) -> impl Future<Output = Result<serde_json::Value, Self::Error>> + Send + 'a;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Delivery {
    /// Primera vez: el consumidor actuó y este es su resultado.
    Processed(serde_json::Value),
    /// Ya lo había consumido: no actuó.
    AlreadyProcessed,
    /// No existe el evento (aviso de otra base o de un evento que no se confirmó).
    Unknown,
}

/// Procesa `event` en la transacción de quien llama y registra el consumo con su resultado.
/// `None` si ya estaba consumido.
pub async fn process_in<C: Consumer>(
    conn: &mut PgConnection,
    consumer: &C,
    event: &StoredEvent,
) -> Result<Option<serde_json::Value>, C::Error> {
    if lock_and_check(conn, consumer.name(), event.event.id).await? {
        return Ok(None);
    }
    let outcome = consumer.handle(conn, event).await?;
    if !consume(conn, consumer.name(), event.event.id, &outcome).await? {
        // Alguien lo consumió sin el lock: lo hecho en esta transacción se descarta.
        return Err(StoreError::Invalid("evento consumido en paralelo sin lock").into());
    }
    Ok(Some(outcome))
}

/// Entrega un evento a un consumidor, idempotente por `event_id`: reclamo y efectos van en una
/// transacción. Si el consumidor falla, nada queda reclamado y una entrega posterior reintenta.
pub async fn deliver<C: Consumer>(
    pool: &PgPool,
    consumer: &C,
    event_id: EventId,
) -> Result<Delivery, C::Error> {
    let mut tx = pool.begin().await?;
    let Some(event) = events::get(&mut tx, event_id).await? else {
        return Ok(Delivery::Unknown);
    };
    let delivery = match process_in(&mut tx, consumer, &event).await? {
        Some(outcome) => Delivery::Processed(outcome),
        None => Delivery::AlreadyProcessed,
    };
    tx.commit().await?;
    Ok(delivery)
}

#[derive(Debug, Default, PartialEq)]
pub struct CatchUp {
    pub processed: usize,
    pub already_processed: usize,
    /// Eventos cuyo consumo falló; quedan sin consumir y se reintentan en la próxima pasada.
    pub failed: Vec<(EventId, String)>,
}

/// Procesa lo que `consumer` todavía no consumió, en lotes de `batch`, hasta que una pasada no
/// procese nada nuevo. Un evento que falla no frena a los demás.
pub async fn catch_up<C: Consumer>(
    pool: &PgPool,
    consumer: &C,
    batch: i64,
) -> Result<CatchUp, StoreError> {
    let mut report = CatchUp::default();
    loop {
        let pending = {
            let mut conn = pool.acquire().await?;
            unconsumed(&mut conn, consumer.name(), batch).await?
        };
        let mut progressed = false;
        for event_id in &pending {
            match deliver(pool, consumer, *event_id).await {
                Ok(Delivery::Processed(_)) => {
                    report.processed += 1;
                    progressed = true;
                }
                Ok(Delivery::AlreadyProcessed | Delivery::Unknown) => {
                    report.already_processed += 1;
                    progressed = true;
                }
                Err(err) => {
                    if !report.failed.iter().any(|(id, _)| id == event_id) {
                        report.failed.push((*event_id, err.to_string()));
                    }
                }
            }
        }
        let full = usize::try_from(batch).is_ok_and(|b| pending.len() >= b);
        if !progressed || !full {
            return Ok(report);
        }
    }
}

/// Suscripción al canal del bus (`LISTEN ak_events`).
pub struct Subscription {
    listener: PgListener,
}

impl Subscription {
    pub async fn connect(pool: &PgPool) -> Result<Self, StoreError> {
        let mut listener = PgListener::connect_with(pool).await?;
        listener.listen(CHANNEL).await?;
        Ok(Self { listener })
    }

    /// Próximo aviso. `Ok(None)`: se perdió la conexión (y con ella, quizá, avisos); la
    /// suscripción se reconecta sola en la próxima llamada, pero hay que hacer [`catch_up`].
    pub async fn try_recv(&mut self) -> Result<Option<Published>, StoreError> {
        let Some(notification) = self.listener.try_recv().await? else {
            return Ok(None);
        };
        parse_notification(notification.payload()).map(Some)
    }
}

fn parse_notification(payload: &str) -> Result<Published, StoreError> {
    let corrupt = || StoreError::Corrupt {
        column: "ak_events",
        value: payload.chars().take(200).collect(),
    };
    let value: serde_json::Value = serde_json::from_str(payload).map_err(|_| corrupt())?;
    let event_id = value
        .get("event_id")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<Uuid>().ok())
        .ok_or_else(corrupt)?;
    let seq = value
        .get("seq")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(corrupt)?;
    Ok(Published {
        event_id: EventId::from_uuid(event_id),
        seq,
    })
}

/// Relay del outbox: al arrancar publica todo lo pendiente (lo que dejó un relay caído) y
/// después una pasada cada `interval`, hasta `shutdown`.
pub async fn run_relay(
    pool: &PgPool,
    batch: i32,
    interval: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), StoreError> {
    tokio::pin!(shutdown);
    loop {
        publish_all_pending(pool, batch).await?;
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            () = tokio::time::sleep(interval) => {}
        }
    }
}

/// Loop de un consumidor: se suscribe, recupera lo que no consumió y procesa cada aviso. Al
/// perder la conexión vuelve a recuperar (los avisos de ese intervalo se perdieron). Además
/// recupera cada `catch_up_interval` aunque no lleguen avisos (red de seguridad).
pub async fn run_consumer<C: Consumer>(
    pool: &PgPool,
    consumer: &C,
    batch: i64,
    catch_up_interval: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), StoreError> {
    tokio::pin!(shutdown);
    let mut subscription = Subscription::connect(pool).await?;
    report_catch_up(consumer, catch_up(pool, consumer, batch).await?);
    loop {
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            () = tokio::time::sleep(catch_up_interval) => {
                report_catch_up(consumer, catch_up(pool, consumer, batch).await?);
            }
            received = subscription.try_recv() => match received? {
                Some(published) => {
                    if let Err(err) = deliver(pool, consumer, published.event_id).await {
                        tracing::warn!(
                            consumer = consumer.name(),
                            event_id = %published.event_id,
                            error = %err,
                            "consumo fallido; se reintenta en la próxima recuperación"
                        );
                    }
                }
                None => report_catch_up(consumer, catch_up(pool, consumer, batch).await?),
            },
        }
    }
}

fn report_catch_up<C: Consumer>(consumer: &C, report: CatchUp) {
    for (event_id, error) in &report.failed {
        tracing::warn!(
            consumer = consumer.name(),
            %event_id,
            %error,
            "consumo fallido; queda pendiente"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_notification_payload() {
        let id = Uuid::from_u128(7);
        let parsed = parse_notification(&format!(r#"{{"event_id":"{id}","seq":42}}"#)).unwrap();
        assert_eq!(
            parsed,
            Published {
                event_id: EventId::from_uuid(id),
                seq: 42
            }
        );
        assert!(parse_notification("basura").is_err());
        assert!(parse_notification(r#"{"event_id":"x","seq":1}"#).is_err());
    }
}
