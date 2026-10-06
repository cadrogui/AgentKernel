#![forbid(unsafe_code)]
//! Criterios de E12-S4 (ADR-0032) con un receptor HTTP falso local: orden y firma tras una
//! caída, DLQ al agotar los intentos, sin duplicados ante reentrega del bus, guarda SSRF, sin
//! redirects, timeout, tope de respuesta y permisos mínimos.

mod common;

use std::time::Duration;

use ak_domain::{EventId, TenantId};
use ak_hooks::{HooksConfig, envelope, verify_signature};
use ak_store::PgPool;
use ak_store::bus::{self, Delivery};
use ak_store::hooks::{self, DeliveryState};
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

async fn deliveries(app: &PgPool, subscription: Uuid) -> Vec<hooks::Delivery> {
    let mut conn = app.acquire().await.unwrap();
    hooks::deliveries(&mut conn, subscription).await.unwrap()
}

fn body_of(hit: &Hit) -> Value {
    serde_json::from_slice(&hit.body).unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_receiver_that_comes_back_gets_the_pending_events_in_order_and_signed(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(503)).await;
    let sub = subscribe(
        &admin,
        tenant,
        "crm",
        &receiver.url("/hook"),
        &["issue.*", "run.finished"],
    )
    .await;
    let config = config(&["crm"]);

    let mut expected: Vec<EventId> = Vec::new();
    expected.push(emit(&app, tenant, "issue.created", json!({"title": "uno"})).await);
    emit(&app, tenant, "worker.daily_cap_reached", json!({})).await;
    expected.push(
        emit(
            &app,
            tenant,
            "run.finished",
            json!({"input_tokens": 10, "access_token": "abc"}),
        )
        .await,
    );
    emit(&app, tenant, "run.started", json!({})).await;
    expected.push(emit(&app, tenant, "issue.blocked", json!({"reason": "x"})).await);
    consume_all(&app).await;
    assert_eq!(deliveries(&app, sub).await.len(), 3);

    // Caído: cada pasada intenta solo la cabeza; las siguientes esperan.
    for _ in 0..3 {
        let pass = ak_hooks::dispatch_once(&app, &config).await.unwrap();
        assert_eq!((pass.claimed, pass.retrying), (1, 1));
    }
    let down = receiver.hits();
    assert_eq!(down.len(), 3);
    assert!(
        down.iter()
            .all(|h| header(h, "x-ak-event-id") == expected[0].to_string())
    );

    receiver.set_mode(Mode::Status(204));
    let pass = ak_hooks::drain(&app, &config).await.unwrap();
    assert_eq!(pass.delivered, 3);

    let back: Vec<Hit> = receiver.hits().into_iter().skip(3).collect();
    let order: Vec<String> = back
        .iter()
        .map(|h| header(h, "x-ak-event-id").to_owned())
        .collect();
    assert_eq!(
        order,
        expected.iter().map(ToString::to_string).collect::<Vec<_>>()
    );
    let mut last_seq = 0;
    for hit in &back {
        let timestamp = header(hit, "x-ak-timestamp");
        assert!(verify_signature(
            SECRET,
            timestamp,
            &hit.body,
            header(hit, "x-ak-signature")
        ));
        assert!(!verify_signature(
            b"otro",
            timestamp,
            &hit.body,
            header(hit, "x-ak-signature")
        ));
        let body = body_of(hit);
        assert_eq!(body["event_id"], header(hit, "x-ak-event-id"));
        assert_eq!(body["kind"], header(hit, "x-ak-event-kind"));
        assert_eq!(body["tenant_id"], tenant.as_uuid().to_string());
        assert!(body.get("raw_ref").is_none() && body.get("dedupe_key").is_none());
        let seq = body["seq"].as_i64().unwrap();
        assert!(seq > last_seq);
        last_seq = seq;
        assert_eq!(header(hit, "content-type"), "application/json");
        assert!(!String::from_utf8_lossy(&hit.body).contains(std::str::from_utf8(SECRET).unwrap()));
    }
    // Redacción del cuerpo saliente.
    let run = body_of(&back[1]);
    assert_eq!(run["payload"]["access_token"], "[REDACTED]");
    assert_eq!(run["payload"]["input_tokens"], 10);

    let states = deliveries(&app, sub).await;
    assert!(states.iter().all(|d| d.state == DeliveryState::Delivered));
    assert_eq!(states[0].attempts, 4);
    assert_eq!(states[1].attempts, 1);
    assert!(
        ak_hooks::dispatch_once(&app, &config)
            .await
            .unwrap()
            .claimed
            == 0
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn backoff_holds_the_head_until_it_is_due(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(500)).await;
    let sub = subscribe(
        &admin,
        tenant,
        "lento",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    let config = HooksConfig {
        backoff_base: Duration::from_secs(3600),
        backoff_max: Duration::from_secs(3600),
        ..config(&["lento"])
    };
    emit(&app, tenant, "issue.created", json!({})).await;
    emit(&app, tenant, "issue.updated", json!({})).await;
    consume_all(&app).await;

    assert_eq!(
        ak_hooks::dispatch_once(&app, &config)
            .await
            .unwrap()
            .retrying,
        1
    );
    assert_eq!(
        ak_hooks::dispatch_once(&app, &config)
            .await
            .unwrap()
            .claimed,
        0
    );
    assert_eq!(receiver.hits().len(), 1);
    let next: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "SELECT next_attempt_at FROM hook_deliveries WHERE subscription_id = $1 ORDER BY seq LIMIT 1",
    )
    .bind(sub)
    .fetch_one(&pool)
    .await
    .unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(next - now > chrono::Duration::minutes(59));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ten_failures_send_the_event_to_the_dead_letter_queue(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(500)).await;
    let sub = subscribe(
        &admin,
        tenant,
        "caido",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    let config = config(&["caido"]);
    let first = emit(&app, tenant, "issue.created", json!({})).await;
    let second = emit(&app, tenant, "issue.updated", json!({})).await;
    consume_all(&app).await;

    for attempt in 1..=10 {
        let pass = ak_hooks::dispatch_once(&app, &config).await.unwrap();
        assert_eq!(pass.claimed, 1);
        assert_eq!(pass.dead, usize::from(attempt == 10), "intento {attempt}");
    }
    assert_eq!(receiver.hits().len(), 10);
    let states = deliveries(&app, sub).await;
    assert_eq!(states[0].state, DeliveryState::Dead);
    assert_eq!(states[0].attempts, 10);
    assert_eq!(states[0].last_status, Some(500));
    assert_eq!(states[0].last_error.as_deref(), Some("HTTP 500"));

    let mut conn = app.acquire().await.unwrap();
    let dlq = hooks::dead_letters(&mut conn, tenant, None, 50)
        .await
        .unwrap();
    assert_eq!(dlq.items.len(), 1);
    assert_eq!(dlq.items[0].event_id, first);
    assert_eq!(dlq.items[0].subscription_name, "caido");
    assert_eq!(dlq.items[0].kind, "issue.created");
    let other = hooks::dead_letters(&mut conn, TenantId::from_uuid(Uuid::now_v7()), None, 50)
        .await
        .unwrap();
    assert!(other.items.is_empty());
    drop(conn);

    // La cola sigue: la próxima cabeza es el segundo evento.
    receiver.set_mode(Mode::Status(200));
    ak_hooks::dispatch_once(&app, &config).await.unwrap();
    let last = receiver.hits().pop().unwrap();
    assert_eq!(header(&last, "x-ak-event-id"), second.to_string());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn bus_redelivery_never_duplicates_a_delivery(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(200)).await;
    let sub = subscribe(
        &admin,
        tenant,
        "unico",
        &receiver.url("/hook"),
        &["issue.created"],
    )
    .await;
    let config = config(&["unico"]);
    let id = emit(&app, tenant, "issue.created", json!({})).await;

    let first = bus::deliver(&app, &ak_hooks::HooksConsumer, id)
        .await
        .unwrap();
    assert_eq!(first, Delivery::Processed(json!({"deliveries": 1})));
    assert_eq!(
        bus::deliver(&app, &ak_hooks::HooksConsumer, id)
            .await
            .unwrap(),
        Delivery::AlreadyProcessed
    );
    consume_all(&app).await;
    // Aunque el consumidor actúe dos veces (otro nombre, reproceso manual), la entrega es una.
    let event = stored(&app, id).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(hooks::enqueue(&mut conn, &event).await.unwrap(), 0);
    drop(conn);
    assert_eq!(deliveries(&app, sub).await.len(), 1);

    ak_hooks::drain(&app, &config).await.unwrap();
    ak_hooks::drain(&app, &config).await.unwrap();
    assert_eq!(receiver.hits().len(), 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_subscription_gets_neither_history_nor_other_tenants(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(200)).await;
    let before = emit(&app, tenant, "issue.created", json!({})).await;
    let sub = subscribe(
        &admin,
        tenant,
        "nueva",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    emit(
        &app,
        TenantId::from_uuid(Uuid::now_v7()),
        "issue.created",
        json!({}),
    )
    .await;
    let after = emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;
    let ids: Vec<EventId> = deliveries(&app, sub)
        .await
        .iter()
        .map(|d| d.event_id)
        .collect();
    assert_eq!(ids, vec![after]);
    assert_ne!(ids[0], before);

    // Deshabilitada no encola ni despacha.
    let mut conn = admin.acquire().await.unwrap();
    assert!(
        hooks::disable_subscription(&mut conn, "nueva", "ana")
            .await
            .unwrap()
    );
    assert!(
        !hooks::disable_subscription(&mut conn, "nueva", "ana")
            .await
            .unwrap()
    );
    drop(conn);
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;
    assert_eq!(deliveries(&app, sub).await.len(), 1);
    assert_eq!(
        ak_hooks::dispatch_once(&app, &config(&["nueva"]))
            .await
            .unwrap()
            .claimed,
        0
    );
    assert!(receiver.hits().is_empty());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ssrf_guard_blocks_internal_destinations_without_an_allowlist(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(200)).await;
    let port = receiver.addr.port();
    let urls = [
        ("loopback", receiver.url("/hook")),
        ("localhost", format!("http://localhost:{port}/hook")),
        (
            "metadata",
            "http://169.254.169.254/latest/meta-data/".to_owned(),
        ),
        ("mapped", format!("http://[::ffff:127.0.0.1]:{port}/hook")),
        ("privada", "http://10.255.255.1:9/hook".to_owned()),
    ];
    let mut subs = Vec::new();
    for (name, url) in &urls {
        subs.push(subscribe(&admin, tenant, name, url, &["issue.*"]).await);
    }
    let names: Vec<&str> = urls.iter().map(|(n, _)| *n).collect();
    let blocked = HooksConfig {
        allow_cidrs: Vec::new(),
        ..config(&names)
    };
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;

    let pass = ak_hooks::dispatch_once(&app, &blocked).await.unwrap();
    assert_eq!((pass.claimed, pass.dead), (urls.len(), urls.len()));
    assert!(
        receiver.hits().is_empty(),
        "la guarda no debía dejar salir nada"
    );
    for sub in subs {
        let d = &deliveries(&app, sub).await[0];
        assert_eq!(d.state, DeliveryState::Dead);
        assert_eq!(d.attempts, 1);
        assert!(
            d.last_error
                .as_deref()
                .unwrap()
                .starts_with("destino bloqueado"),
            "{:?}",
            d.last_error
        );
    }

    // https obligatorio salvo configuración explícita.
    let sub = subscribe(
        &admin,
        tenant,
        "plano",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;
    let strict = HooksConfig {
        allow_http: false,
        ..config(&["plano"])
    };
    ak_hooks::dispatch_once(&app, &strict).await.unwrap();
    let d = &deliveries(&app, sub).await[0];
    assert_eq!(d.state, DeliveryState::Dead);
    assert!(d.last_error.as_deref().unwrap().contains("esquema"));
    assert!(receiver.hits().is_empty());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn no_redirects_and_bounded_time_and_response(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Redirect).await;
    let sub = subscribe(
        &admin,
        tenant,
        "borde",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    let config = HooksConfig {
        timeout: Duration::from_millis(500),
        max_response_bytes: 1024,
        ..config(&["borde"])
    };
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;

    ak_hooks::dispatch_once(&app, &config).await.unwrap();
    assert_eq!(receiver.hits_on("/elsewhere"), 0, "no se siguen redirects");
    assert_eq!(deliveries(&app, sub).await[0].last_status, Some(302));

    receiver.set_mode(Mode::Slow(Duration::from_secs(5)));
    let started = std::time::Instant::now();
    ak_hooks::dispatch_once(&app, &config).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(3));
    let d = &deliveries(&app, sub).await[0];
    assert_eq!(d.state, DeliveryState::Pending);
    assert!(
        d.last_error.as_deref().unwrap().starts_with("timeout"),
        "{:?}",
        d.last_error
    );
    assert!(!d.last_error.as_deref().unwrap().contains("127.0.0.1"));

    receiver.set_mode(Mode::Big(32 * 1024 * 1024));
    let started = std::time::Instant::now();
    let pass = ak_hooks::dispatch_once(&app, &config).await.unwrap();
    assert_eq!(pass.delivered, 1);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_a_secret_nothing_is_sent_and_nothing_is_lost(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(200)).await;
    let sub = subscribe(
        &admin,
        tenant,
        "sin-secreto",
        &receiver.url("/hook"),
        &["issue.*"],
    )
    .await;
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;
    assert_eq!(
        ak_hooks::dispatch_once(&app, &config(&["otra"]))
            .await
            .unwrap()
            .claimed,
        0
    );
    assert_eq!(deliveries(&app, sub).await[0].state, DeliveryState::Pending);
    assert_eq!(
        ak_hooks::drain(&app, &config(&["sin-secreto"]))
            .await
            .unwrap()
            .delivered,
        1
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_app_only_reads_subscriptions_and_cannot_forge_deliveries(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let sub = subscribe(
        &admin,
        tenant,
        "auditada",
        "https://hooks.example.com/x",
        &["issue.*"],
    )
    .await;
    let ok_event = emit(&app, tenant, "issue.created", json!({})).await;
    let foreign = emit(&app, tenant, "api_key.created", json!({})).await;
    let other_tenant = emit(
        &app,
        TenantId::from_uuid(Uuid::now_v7()),
        "issue.created",
        json!({}),
    )
    .await;

    // Suscripciones: la app no crea, no cambia, no borra, no llama a las funciones.
    let mut conn = app.acquire().await.unwrap();
    let err = hooks::create_subscription(
        &mut conn,
        &hooks::NewSubscription {
            tenant_id: tenant,
            name: "agente".to_owned(),
            url: "https://evil.example.com/".to_owned(),
            kinds: vec!["issue.*".to_owned()],
            created_by: "ana".to_owned(),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    let err = hooks::disable_subscription(&mut conn, "auditada", "agente")
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    for sql in [
        "INSERT INTO hook_subscriptions (tenant_id, name, url, kinds, from_seq, created_by)
         VALUES (gen_random_uuid(), 'x', 'https://e.example.com/', '{issue.*}', 0, 'a')",
        "UPDATE hook_subscriptions SET url = 'https://evil.example.com/'",
        "DELETE FROM hook_subscriptions",
        "TRUNCATE hook_subscriptions CASCADE",
        "DELETE FROM hook_deliveries",
        "TRUNCATE hook_deliveries",
        "ALTER TABLE hook_deliveries DISABLE TRIGGER hook_deliveries_guard",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert!(
            matches!(sqlx_state(&err).as_deref(), Some("42501") | Some("42P01")),
            "{sql}: {err}"
        );
    }

    // Entregas: solo eventos que le corresponden a la suscripción, nacen pendientes.
    let insert = "INSERT INTO hook_deliveries (subscription_id, event_id, tenant_id, seq)
                  SELECT $1, e.id, e.tenant_id, e.seq FROM events e WHERE e.id = $2";
    for forged in [foreign, other_tenant] {
        let err = sqlx::query(insert)
            .bind(sub)
            .bind(forged.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlx_state(&err).as_deref(), Some("23514"), "{forged}");
    }
    let err = sqlx::query(
        "INSERT INTO hook_deliveries (subscription_id, event_id, tenant_id, seq)
         SELECT $1, e.id, e.tenant_id, e.seq - 1 FROM events e WHERE e.id = $2",
    )
    .bind(sub)
    .bind(ok_event.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlx_state(&err).as_deref(), Some("23514"));
    let err = sqlx::query(
        "INSERT INTO hook_deliveries (subscription_id, event_id, tenant_id, seq, state)
         SELECT $1, e.id, e.tenant_id, e.seq, 'delivered' FROM events e WHERE e.id = $2",
    )
    .bind(sub)
    .bind(ok_event.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlx_state(&err).as_deref(), Some("42501"));
    sqlx::query(insert)
        .bind(sub)
        .bind(ok_event.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap();
    let err = sqlx::query(&format!(
        "{insert} ON CONFLICT (subscription_id, event_id) DO UPDATE SET seq = 0"
    ))
    .bind(sub)
    .bind(ok_event.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlx_state(&err).as_deref(), Some("42501"));

    // Transiciones: los intentos suben de a uno y lo final no vuelve.
    for sql in [
        "UPDATE hook_deliveries SET attempts = 5",
        "UPDATE hook_deliveries SET state = 'dead'",
        "UPDATE hook_deliveries SET finished_at = now()",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlx_state(&err).as_deref(), Some("23514"), "{sql}");
    }
    sqlx::query("UPDATE hook_deliveries SET state = 'dead', attempts = attempts + 1")
        .execute(&mut *conn)
        .await
        .unwrap();
    let err = sqlx::query("UPDATE hook_deliveries SET state = 'pending'")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlx_state(&err).as_deref(), Some("23514"));
    let err = sqlx::query("UPDATE hook_deliveries SET event_id = $1")
        .bind(foreign.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlx_state(&err).as_deref(), Some("42501"));
    drop(conn);

    // El rol administrativo registra y deshabilita, y nada más.
    let mut conn = admin.acquire().await.unwrap();
    for sql in [
        "SELECT * FROM hook_subscriptions",
        "SELECT * FROM hook_deliveries",
        "UPDATE hook_deliveries SET state = 'pending'",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlx_state(&err).as_deref(), Some("42501"), "{sql}");
    }
    // CHECKs de la suscripción: URL con credenciales, kind fuera de las familias.
    for (url, kinds) in [
        ("https://user:pw@hooks.example.com/", vec!["issue.*"]),
        ("ftp://hooks.example.com/", vec!["issue.*"]),
        ("https://hooks.example.com/#x", vec!["issue.*"]),
        ("https://hooks.example.com/", vec!["api_key.*"]),
        ("https://hooks.example.com/", vec!["*"]),
    ] {
        let err = hooks::create_subscription(
            &mut conn,
            &hooks::NewSubscription {
                tenant_id: tenant,
                name: "mala".to_owned(),
                url: url.to_owned(),
                kinds: kinds.iter().map(|k| (*k).to_owned()).collect(),
                created_by: "ana".to_owned(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{url} {kinds:?}");
    }
    drop(conn);

    // Auditoría: el alta queda en el log, sin la URL.
    let payload: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'hook_subscription.created' AND tenant_id = $1",
    )
    .bind(tenant.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["name"], "auditada");
    assert!(!payload.to_string().contains("hooks.example.com"));
    // La app sigue pasando la guarda de arranque.
    ak_store::verify_app_privileges(&app).await.unwrap();
    ak_store::verify_admin_privileges(&admin).await.unwrap();
}

#[test]
fn signature_headers_are_lowercase_static_names() {
    for name in [
        envelope::HEADER_SIGNATURE,
        envelope::HEADER_TIMESTAMP,
        envelope::HEADER_EVENT_ID,
        envelope::HEADER_DELIVERY_ID,
        envelope::HEADER_EVENT_KIND,
    ] {
        assert_eq!(name, name.to_ascii_lowercase());
    }
}
