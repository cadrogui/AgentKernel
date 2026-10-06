#![forbid(unsafe_code)]
//! Outbox transaccional y bus interno (E1-S5): entrega al menos una vez, consumidores
//! idempotentes por `event_id` y permisos mínimos de la aplicación.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::bus::{self, Consumer, Delivery};
use ak_store::events::{self, StoredEvent};
use ak_store::{PgConnection, PgPool, StoreError};
use chrono::DateTime;
use uuid::Uuid;

fn event(tenant: TenantId) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Github,
        kind: EventKind::new("check_suite.completed"),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload: serde_json::json!({}),
        raw_ref: RawRef::new("s3://raw"),
    }
}

async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

/// Consumidor de prueba: cuenta cuántas veces actuó sobre cada evento.
#[derive(Clone)]
struct Counting {
    name: &'static str,
    acts: Arc<Mutex<HashMap<EventId, u32>>>,
}

impl Counting {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            acts: Arc::default(),
        }
    }

    fn acts(&self) -> HashMap<EventId, u32> {
        self.acts.lock().unwrap().clone()
    }
}

impl Consumer for Counting {
    type Error = StoreError;

    fn name(&self) -> &str {
        self.name
    }

    async fn handle(
        &self,
        _conn: &mut PgConnection,
        event: &StoredEvent,
    ) -> Result<serde_json::Value, StoreError> {
        *self.acts.lock().unwrap().entry(event.event.id).or_default() += 1;
        Ok(serde_json::json!({"seq": event.seq}))
    }
}

async fn recv_within(
    subscription: &mut bus::Subscription,
    wait: Duration,
) -> Option<bus::Published> {
    tokio::time::timeout(wait, subscription.try_recv())
        .await
        .ok()
        .and_then(|r| r.unwrap())
}

/// La fila de outbox nace en la transacción del evento: si el evento no se confirma, tampoco
/// hay nada que publicar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn outbox_row_is_written_in_the_event_transaction(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let mut tx = app.begin().await.unwrap();
    let appended = events::append(&mut tx, &event(TenantId::INTERNAL))
        .await
        .unwrap();
    let mut other = app.acquire().await.unwrap();
    assert_eq!(bus::unpublished_count(&mut other).await.unwrap(), 0);
    tx.rollback().await.unwrap();
    assert_eq!(bus::unpublished_count(&mut other).await.unwrap(), 0);

    let mut conn = app.acquire().await.unwrap();
    let appended2 = events::append(&mut conn, &event(TenantId::INTERNAL))
        .await
        .unwrap();
    assert_ne!(appended.id(), appended2.id());
    let (seq, published): (i64, Option<DateTime<chrono::Utc>>) =
        sqlx::query_as("SELECT seq, published_at FROM outbox WHERE event_id = $1")
            .bind(appended2.id().as_uuid())
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!((seq, published), (appended2.seq(), None));
    // Un duplicado no agrega otra fila.
    let mut again = event(TenantId::INTERNAL);
    again.dedupe_key = DedupeKey::new("k");
    events::append(&mut conn, &again).await.unwrap();
    again.id = EventId::from_uuid(Uuid::new_v4());
    events::append(&mut conn, &again).await.unwrap();
    assert_eq!(bus::unpublished_count(&mut conn).await.unwrap(), 2);
}

/// Criterio 1 de E1-S5: un relay que muere entre el commit del evento y el NOTIFY. Al
/// reiniciar publica lo pendiente y el consumidor lo procesa una sola vez, aunque el aviso
/// llegue repetido.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn relay_restart_publishes_pending_and_consumer_acts_once(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let mut subscription = bus::Subscription::connect(&app).await.unwrap();
    let appended = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &event(TenantId::INTERNAL))
            .await
            .unwrap()
    };

    // El relay toma el evento y muere antes de confirmar: ni aviso ni marca.
    {
        let mut tx = app.begin().await.unwrap();
        let taken = bus::publish_pending(&mut tx, 100).await.unwrap();
        assert_eq!(taken.len(), 1);
        drop(tx);
    }
    assert_eq!(
        recv_within(&mut subscription, Duration::from_millis(300)).await,
        None
    );
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(bus::unpublished_count(&mut conn).await.unwrap(), 1);

    // Reinicio: publica lo pendiente.
    assert_eq!(bus::publish_all_pending(&app, 100).await.unwrap(), 1);
    assert_eq!(bus::unpublished_count(&mut conn).await.unwrap(), 0);
    let published = recv_within(&mut subscription, Duration::from_secs(5))
        .await
        .expect("el aviso llega después del reinicio");
    assert_eq!(published.event_id, appended.id());
    assert_eq!(published.seq, appended.seq());

    // Aviso, aviso repetido y recuperación: actúa una sola vez.
    let consumer = Counting::new("contador");
    let first = bus::deliver(&app, &consumer, published.event_id)
        .await
        .unwrap();
    assert_eq!(
        first,
        Delivery::Processed(serde_json::json!({"seq": appended.seq()}))
    );
    assert_eq!(
        bus::deliver(&app, &consumer, published.event_id)
            .await
            .unwrap(),
        Delivery::AlreadyProcessed
    );
    let caught = bus::catch_up(&app, &consumer, 100).await.unwrap();
    assert_eq!(caught.processed, 0);
    assert_eq!(consumer.acts().get(&appended.id()), Some(&1));
    assert_eq!(
        bus::outcome(&mut conn, "contador", appended.id())
            .await
            .unwrap(),
        Some(serde_json::json!({"seq": appended.seq()}))
    );
    // Publicar otra vez no hace nada: ya está publicado.
    assert_eq!(bus::publish_all_pending(&app, 100).await.unwrap(), 0);
}

/// Un consumidor que falla no deja el evento reclamado: la próxima entrega reintenta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_consumption_is_retried(pool: PgPool) {
    struct Flaky {
        fail: Mutex<bool>,
        acts: Mutex<u32>,
    }
    impl Consumer for Flaky {
        type Error = StoreError;
        fn name(&self) -> &str {
            "flaky"
        }
        async fn handle(
            &self,
            _conn: &mut PgConnection,
            _event: &StoredEvent,
        ) -> Result<serde_json::Value, StoreError> {
            let mut fail = self.fail.lock().unwrap();
            if *fail {
                *fail = false;
                return Err(StoreError::Invalid("falla simulada"));
            }
            *self.acts.lock().unwrap() += 1;
            Ok(serde_json::json!({}))
        }
    }
    let app = app_pool(&pool, 2).await;
    let appended = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &event(TenantId::INTERNAL))
            .await
            .unwrap()
    };
    let flaky = Flaky {
        fail: Mutex::new(true),
        acts: Mutex::new(0),
    };
    let report = bus::catch_up(&app, &flaky, 10).await.unwrap();
    assert_eq!(report.processed, 0);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, appended.id());
    let report = bus::catch_up(&app, &flaky, 10).await.unwrap();
    assert_eq!(report.processed, 1);
    assert_eq!(*flaky.acts.lock().unwrap(), 1);
}

/// Criterio 2 de E1-S5: 1.000 eventos escritos en paralelo mientras corre el relay; dos
/// consumidores, cada uno con dos instancias que compiten (avisos duplicados). Cada consumidor
/// recibe cada `event_id` al menos una vez y actúa exactamente una.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn thousand_events_each_consumer_acts_exactly_once(pool: PgPool) {
    const EVENTS: usize = 1_000;
    let app = app_pool(&pool, 30).await;
    let alpha = Counting::new("alpha");
    let beta = Counting::new("beta");
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    let mut loops = Vec::new();
    for consumer in [alpha.clone(), alpha.clone(), beta.clone(), beta.clone()] {
        let app = app.clone();
        let rx = stop_rx.clone();
        loops.push(tokio::spawn(async move {
            bus::run_consumer(
                &app,
                &consumer,
                200,
                Duration::from_millis(500),
                stopped(rx),
            )
            .await
            .unwrap();
        }));
    }
    let relay = {
        let app = app.clone();
        let rx = stop_rx.clone();
        tokio::spawn(async move {
            bus::run_relay(&app, 100, Duration::from_millis(20), stopped(rx))
                .await
                .unwrap();
        })
    };

    let writers: Vec<_> = (0..10)
        .map(|_| {
            let app = app.clone();
            tokio::spawn(async move {
                let mut ids = Vec::new();
                for _ in 0..EVENTS / 10 {
                    let mut conn = app.acquire().await.unwrap();
                    ids.push(
                        events::append(&mut conn, &event(TenantId::INTERNAL))
                            .await
                            .unwrap()
                            .id(),
                    );
                }
                ids
            })
        })
        .collect();
    let mut written = Vec::new();
    for w in writers {
        written.extend(w.await.unwrap());
    }
    assert_eq!(written.len(), EVENTS);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while alpha.acts().len() < EVENTS || beta.acts().len() < EVENTS {
        assert!(
            tokio::time::Instant::now() < deadline,
            "alpha {} / beta {} de {EVENTS}",
            alpha.acts().len(),
            beta.acts().len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop_tx.send(true).unwrap();
    for l in loops {
        l.await.unwrap();
    }
    relay.await.unwrap();

    // Entregas repetidas a propósito después de terminar: nadie actúa otra vez.
    for id in written.iter().take(100) {
        assert_eq!(
            bus::deliver(&app, &alpha, *id).await.unwrap(),
            Delivery::AlreadyProcessed
        );
    }
    for consumer in [&alpha, &beta] {
        let acts = consumer.acts();
        assert_eq!(acts.len(), EVENTS);
        for id in &written {
            assert_eq!(acts.get(id), Some(&1), "{} actuó != 1 vez", consumer.name);
        }
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM event_consumptions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 2 * i64::try_from(EVENTS).unwrap());
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(bus::unpublished_count(&mut conn).await.unwrap(), 0);
}

/// Permisos (L-045, L-067): conectada como la aplicación, no escribe el outbox salvo por
/// `publish_outbox`, y en `event_consumptions` solo reclama y escribe el resultado una vez.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_tamper_with_outbox_or_consumptions(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
    let appended = events::append(&mut conn, &event(TenantId::INTERNAL))
        .await
        .unwrap();
    let id = appended.id().as_uuid();
    let denied = [
        "INSERT INTO outbox (event_id, tenant_id, seq) VALUES ($1, $1, 999)",
        "UPDATE outbox SET published_at = now() WHERE event_id = $1",
        "DELETE FROM outbox WHERE event_id = $1",
        "INSERT INTO outbox (event_id, tenant_id, seq) VALUES ($1, $1, 1)
         ON CONFLICT (event_id) DO UPDATE SET published_at = NULL",
    ];
    for statement in denied {
        let err = sqlx::query(statement)
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
    let err = sqlx::query("TRUNCATE outbox")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    let err = sqlx::query("SELECT * FROM publish_outbox(0)")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("22023"), "{err}");

    // Consumir exige el resultado en la misma llamada; no hay INSERT ni UPDATE directos.
    for (statement, code) in [
        (
            "INSERT INTO event_consumptions (consumer, event_id) VALUES ('router', $1)",
            "42501",
        ),
        (
            "INSERT INTO event_consumptions (consumer, event_id, outcome)
             VALUES ('router', $1, '{}') ON CONFLICT DO NOTHING",
            "42501",
        ),
        ("SELECT consume_event('router', $1, NULL)", "22023"),
        ("SELECT consume_event('router', $1, 'null'::jsonb)", "22023"),
        ("SELECT consume_event('Mal Nombre', $1, '{}')", "23514"),
    ] {
        let err = sqlx::query(statement)
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{statement}: {err}");
    }
    let outcome = serde_json::json!({"a": 1});
    assert!(
        bus::consume(&mut conn, "router", appended.id(), &outcome)
            .await
            .unwrap()
    );
    assert!(
        !bus::consume(
            &mut conn,
            "router",
            appended.id(),
            &serde_json::json!({"b": 2})
        )
        .await
        .unwrap(),
        "un segundo consumo no reescribe el primero"
    );
    assert_eq!(
        bus::outcome(&mut conn, "router", appended.id())
            .await
            .unwrap(),
        Some(outcome)
    );
    for statement in [
        "UPDATE event_consumptions SET outcome = '{}' WHERE event_id = $1",
        "UPDATE event_consumptions SET consumer = 'otro' WHERE event_id = $1",
        "DELETE FROM event_consumptions WHERE event_id = $1",
    ] {
        let err = sqlx::query(statement)
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
    let err = sqlx::query("TRUNCATE event_consumptions")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

/// Ni el dueño deshace una publicación ni borra el outbox.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn owner_cannot_unpublish_or_delete_outbox_rows(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let appended = events::append(&mut conn, &event(TenantId::INTERNAL))
        .await
        .unwrap();
    bus::publish_pending(&mut conn, 10).await.unwrap();
    let id = appended.id().as_uuid();
    for (statement, code) in [
        (
            "UPDATE outbox SET published_at = NULL, publish_count = 0 WHERE event_id = $1",
            "23514",
        ),
        ("UPDATE outbox SET seq = 99 WHERE event_id = $1", "23514"),
        ("DELETE FROM outbox WHERE event_id = $1", "23001"),
    ] {
        let err = sqlx::query(statement)
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{statement}: {err}");
    }
}
