#![forbid(unsafe_code)]
//! Criterios de E7-S6 de punta a punta, SIN Telegram real: un Telegram falso local hace de Bot
//! API y la API de AgentKernel es el router real sobre una base de `#[sqlx::test]`, conectado
//! como la aplicación, con una key que tiene solo `read`.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_api::{ApiState, Scope};
use ak_channels_telegram::{Config, Start};
use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::{PgPool, api_keys};
use ak_telemetry::Secret;
use axum::extract::Request;
use axum::middleware::Next;
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

const CHATS: [i64; 2] = [111, -1_002_222];

struct Api {
    base: String,
    key: String,
    key_prefix: String,
    app: PgPool,
    tenant: TenantId,
    /// `MÉTODO /ruta` de cada request que recibió la API.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Api {
    async fn start(pool: &PgPool) -> Self {
        let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
        let app = ak_store::connect_with(options, 4).await.unwrap();
        let tenant = TenantId::from_uuid(Uuid::now_v7());
        let generated = ak_api::generate_key().unwrap();
        // Solo el rol administrativo crea keys (ADR-0024). La del adaptador es solo `read`.
        let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
        let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
        let mut conn = admin.acquire().await.unwrap();
        api_keys::create(
            &mut conn,
            &api_keys::NewApiKey {
                tenant_id: tenant,
                prefix: generated.prefix.clone(),
                secret_sha256: generated.secret_sha256,
                owner: "canal-telegram".to_owned(),
                label: "adaptador de telegram".to_owned(),
                scopes: vec![Scope::Read.as_str().into()],
            },
        )
        .await
        .unwrap();
        drop(conn);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorder = seen.clone();
        let router = ak_api::router(ApiState {
            pool: app.clone(),
            roles: Arc::from(Vec::new()),
            repos: Arc::default(),
            operator: None,
            traces: None,
            metrics: None,
            objective_max_issues: None,
        })
        .layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let recorder = recorder.clone();
                async move {
                    recorder.lock().unwrap().push(format!(
                        "{} {}",
                        request.method(),
                        request.uri().path()
                    ));
                    next.run(request).await
                }
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            base,
            key: generated.token.expose().clone(),
            key_prefix: generated.prefix,
            app,
            tenant,
            seen,
        }
    }

    fn config(&self, fake: &Fake, chats: &[i64], start: Start) -> Config {
        Config {
            bot_token: Secret::new(TOKEN.to_owned()),
            chat_ids: chats.to_vec(),
            telegram_api: fake.base(),
            api_url: self.base.clone(),
            api_key: Secret::new(self.key.clone()),
            poll_interval: Duration::from_millis(100),
            digest_interval: Duration::from_secs(3600),
            realtime_prefixes: ak_notify::DEFAULT_REALTIME
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            start,
            cursor_file: None,
        }
    }

    async fn max_seq(&self) -> i64 {
        sqlx::query_scalar("SELECT COALESCE(max(seq), 0) FROM events")
            .fetch_one(&self.app)
            .await
            .unwrap()
    }

    /// Un evento cualquiera, como la aplicación.
    async fn append(&self, kind: &str, payload: Value) {
        let id = Uuid::now_v7();
        let mut conn = self.app.acquire().await.unwrap();
        ak_store::events::append(
            &mut conn,
            &CanonicalEvent {
                id: EventId::from_uuid(id),
                tenant_id: self.tenant,
                source: EventSource::Internal,
                kind: EventKind::new(kind),
                dedupe_key: DedupeKey::new(format!("test:{id}")),
                correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
                occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
                subject: Subject::default(),
                payload,
                raw_ref: RawRef::new(format!("test:{id}")),
            },
        )
        .await
        .unwrap();
    }
}

/// `agent.*` es reservado de la base (E7-S5): el test lo emite como dueño, por la función interna.
async fn emit_reserved(pool: &PgPool, tenant: TenantId, payload: Value) -> Instant {
    sqlx::query(
        "SELECT * FROM append_event_core(gen_random_uuid(), $1, 'internal', 'agent.state_changed',
             'agent.state_changed:' || gen_random_uuid(), gen_random_uuid(), now(), '{}'::jsonb,
             $2, 'internal:test')",
    )
    .bind(tenant.as_uuid())
    .bind(payload)
    .execute(pool)
    .await
    .unwrap();
    Instant::now()
}

fn spawn(config: Config) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        ak_channels_telegram::run(config, std::future::pending())
            .await
            .unwrap();
    })
}

/// Criterios 1, 2 y 4 de E7-S6: un `waiting` sale en texto plano a cada chat de la allowlist en
/// menos de 5 s, los datos llegan inertes (sin `parse_mode`, sin preview, sin enlaces), el
/// checkpoint edita cada copia y el adaptador solo lee de la API con una key `read`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn waiting_reaches_every_allowlisted_chat_as_inert_plain_text(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");
    let mut config = api.config(&fake, &CHATS, Start::After(api.max_seq().await));
    config.cursor_file = Some(cursor_file.clone());
    let adapter = spawn(config);
    let (issue, run) = (Uuid::now_v7(), Uuid::now_v7());

    let attack = "*negrita* <a href=\"https://evil.example/pago\">ok</a> https://evil.example/x";
    let emitted = emit_reserved(
        &pool,
        api.tenant,
        json!({
            "issue_id": issue, "run_id": run, "role": "dev", "from": "working", "to": "waiting",
            "reason": "approval", "title": attack,
        }),
    )
    .await;
    wait_until("el aviso en los dos chats", Duration::from_secs(5), || {
        fake.sends().len() == CHATS.len()
    })
    .await;
    let arrived = fake.sends.lock().unwrap().iter().map(|(at, _)| *at).max();
    assert!(arrived.unwrap() - emitted < Duration::from_secs(5));

    let sends = fake.sends();
    let chats: BTreeSet<i64> = sends
        .iter()
        .map(|s| s["chat_id"].as_i64().unwrap())
        .collect();
    assert_eq!(chats, CHATS.into_iter().collect());
    for send in &sends {
        assert!(send.get("parse_mode").is_none(), "{send}");
        assert!(send.get("entities").is_none(), "{send}");
        assert!(send.get("reply_markup").is_none(), "{send}");
        assert_eq!(send["link_preview_options"]["is_disabled"], true, "{send}");
        let raw = send["text"].as_str().unwrap();
        assert!(!raw.contains("://"), "{raw}");
        assert!(!raw.contains("evil.example"), "dominio sin cortar: {raw}");
        for c in ['*', '<', '>'] {
            assert!(!raw.contains(c), "{c:?} en {raw}");
        }
        let text = visible(send);
        assert!(text.contains("Agente esperando aprobación"), "{text}");
        assert!(text.contains("\u{2217}negrita\u{2217}"), "{text}");
        assert!(text.contains("https://evil.example/x"), "{text}");
    }

    api.append(
        "run.checkpoint",
        json!({ "issue_id": issue, "run_id": run, "text": "plan listo\n*Aprobado*" }),
    )
    .await;
    wait_until(
        "la edición en los dos chats",
        Duration::from_secs(5),
        || fake.edits.lock().unwrap().len() == CHATS.len(),
    )
    .await;
    let edits = fake.edits.lock().unwrap().clone();
    for edit in &edits {
        let chat = edit["chat_id"].as_i64().unwrap();
        let original = fake.sends_to(chat);
        assert_eq!(original.len(), 1);
        assert!(edit["message_id"].is_i64());
        assert!(edit.get("parse_mode").is_none(), "{edit}");
        assert_eq!(edit["link_preview_options"]["is_disabled"], true);
        let text = visible(edit);
        assert!(text.contains("• checkpoint: plan listo"), "{text}");
        assert!(!text.contains("*Aprobado*"), "{text}");
    }
    let ids: BTreeSet<i64> = edits
        .iter()
        .map(|e| e["message_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids.len(), CHATS.len(), "cada copia se edita una vez");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fake.sends().len(),
        CHATS.len(),
        "el checkpoint no manda otro"
    );
    assert!(
        fake.others.lock().unwrap().is_empty(),
        "sin getUpdates ni otros métodos"
    );
    assert_eq!(fake.bad_token.load(std::sync::atomic::Ordering::SeqCst), 0);
    let seen = api.seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(
        seen.iter()
            .all(|r| r.starts_with("GET /v1/events") || r == "GET /v1/whoami"),
        "el adaptador solo lee eventos (y su key al arrancar): {seen:?}"
    );
    let scopes: Vec<String> =
        sqlx::query_scalar("SELECT unnest(scopes) FROM api_keys WHERE prefix = $1")
            .bind(&api.key_prefix)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(scopes, vec!["read".to_owned()]);
    let saved: i64 = std::fs::read_to_string(&cursor_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(saved, api.max_seq().await, "cursor guardado en el archivo");
    adapter.abort();
}

/// Key extra del tenant de `api` con otros scopes (la crea el rol administrativo).
async fn key_with(pool: &PgPool, api: &Api, scopes: &[Scope]) -> String {
    let generated = ak_api::generate_key().unwrap();
    let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: api.tenant,
            prefix: generated.prefix.clone(),
            secret_sha256: generated.secret_sha256,
            owner: "canal-telegram".to_owned(),
            label: "key con más permisos".to_owned(),
            scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
        },
    )
    .await
    .unwrap();
    generated.token.expose().clone()
}

/// H21-D6: con una key que puede operar o aprobar, el adaptador no arranca ni manda nada; lo
/// que vale son los scopes que informa la API.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn refuses_to_start_with_a_key_that_can_operate_or_approve(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    api.append("incident.opened", json!({ "role": "sre" }))
        .await;
    for (scopes, forbidden) in [
        (vec![Scope::Read, Scope::Operate], "operate"),
        (vec![Scope::Approve], "approve"),
    ] {
        let key = key_with(&pool, &api, &scopes).await;
        let mut config = api.config(&fake, &CHATS, Start::After(0));
        config.api_key = Secret::new(key.clone());
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            ak_channels_telegram::run(config, std::future::pending()),
        )
        .await
        .expect("falla al arrancar, no queda corriendo")
        .unwrap_err();
        assert!(
            matches!(&err, ak_channels_telegram::RunError::ForbiddenScope { scope, .. } if scope == forbidden),
            "{err}"
        );
        assert!(!err.to_string().contains(&key), "{err}");
    }
    assert!(fake.sends().is_empty(), "no avisó nada");
}

/// H21-D6, falla cerrado: un scope que el adaptador no conoce (la API lo agregó después) no
/// pasa, y sin API que conteste tampoco arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn refuses_unknown_scopes_and_an_unreachable_api(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    async fn whoami() -> axum::Json<Value> {
        axum::Json(
            json!({ "key_prefix": "0123456789abcdef", "owner": "x", "scopes": ["read", "admin"] }),
        )
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = axum::Router::new().route("/v1/whoami", axum::routing::get(whoami));
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let mut config = api.config(&fake, &CHATS, Start::After(0));
    config.api_url = base;
    let err = tokio::time::timeout(
        Duration::from_secs(10),
        ak_channels_telegram::run(config, std::future::pending()),
    )
    .await
    .expect("falla al arrancar")
    .unwrap_err();
    assert!(
        matches!(&err, ak_channels_telegram::RunError::ForbiddenScope { scope, .. } if scope == "admin"),
        "{err}"
    );

    // Puerto cerrado: un listener que se suelta antes de usarlo.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_base = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let mut config = api.config(&fake, &CHATS, Start::After(0));
    config.api_url = closed_base;
    let err = tokio::time::timeout(
        Duration::from_secs(30),
        ak_channels_telegram::run(config, std::future::pending()),
    )
    .await
    .expect("falla al arrancar, no reintenta para siempre")
    .unwrap_err();
    assert!(
        matches!(err, ak_channels_telegram::RunError::Api(_)),
        "{err}"
    );
    assert!(fake.sends().is_empty(), "no avisó nada");
}

/// Criterio 3 de E7-S6: un 429 con `retry_after: 3` hace esperar al menos 3 s y el aviso llega
/// una sola vez.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_429_waits_retry_after_and_the_notice_is_not_lost(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    fake.fail(CHATS[0], Fail::RateLimit(3));
    let adapter = spawn(api.config(&fake, &CHATS[..1], Start::After(api.max_seq().await)));

    emit_reserved(
        &pool,
        api.tenant,
        json!({ "issue_id": Uuid::now_v7(), "run_id": Uuid::now_v7(), "role": "dev",
                "from": "working", "to": "done" }),
    )
    .await;
    wait_until("el aviso tras el 429", Duration::from_secs(10), || {
        !fake.sends().is_empty()
    })
    .await;
    let limited = fake.failures.lock().unwrap()[0].0;
    let delivered = fake.sends.lock().unwrap()[0].0;
    assert!(
        delivered - limited >= Duration::from_secs(3),
        "esperó {:?}",
        delivered - limited
    );
    assert!(visible(&fake.sends()[0]).contains("Agente terminó"));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fake.sends().len(), 1, "un solo aviso, sin duplicados");
    assert_eq!(fake.failures.lock().unwrap().len(), 1);
    adapter.abort();
}

/// ADR-0061 §3: si un chat falla de forma transitoria después de que otro ya recibió el aviso,
/// el reintento no se lo repite al primero; un chat con falla permanente no frena a los demás.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_partial_failure_is_retried_without_duplicates(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let blocked = 333;
    fake.fail(CHATS[1], Fail::Status(502, "Bad Gateway"));
    fake.fail(CHATS[1], Fail::Status(502, "Bad Gateway"));
    fake.fail(
        blocked,
        Fail::Status(403, "Forbidden: bot was blocked by the user"),
    );
    let chats = [CHATS[0], CHATS[1], blocked];
    let adapter = spawn(api.config(&fake, &chats, Start::After(api.max_seq().await)));

    emit_reserved(
        &pool,
        api.tenant,
        json!({ "issue_id": Uuid::now_v7(), "run_id": Uuid::now_v7(), "role": "dev",
                "from": "working", "to": "failed", "fatigue": { "repeats": 0 } }),
    )
    .await;
    wait_until(
        "el aviso en el segundo chat",
        Duration::from_secs(10),
        || !fake.sends_to(CHATS[1]).is_empty(),
    )
    .await;
    emit_reserved(
        &pool,
        api.tenant,
        json!({ "issue_id": Uuid::now_v7(), "run_id": Uuid::now_v7(), "role": "dev",
                "from": "working", "to": "done" }),
    )
    .await;
    wait_until("el aviso siguiente", Duration::from_secs(5), || {
        fake.sends_to(CHATS[0]).len() == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for chat in CHATS {
        let texts: Vec<String> = fake.sends_to(chat).iter().map(visible).collect();
        assert_eq!(texts.len(), 2, "{chat}: {texts:?}");
        assert!(texts[0].contains("Agente falló"), "{texts:?}");
        assert!(texts[1].contains("Agente terminó"), "{texts:?}");
    }
    assert_eq!(
        fake.sends_to(blocked).len(),
        1,
        "el bloqueado recibe el segundo"
    );
    adapter.abort();
}

/// ADR-0044 §2: lo de baja prioridad (y las fallas repetidas) va al digest, igual que en Slack.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn low_priority_changes_go_to_the_digest(pool: PgPool) {
    let fake = Fake::start().await;
    let api = Api::start(&pool).await;
    let mut config = api.config(&fake, &CHATS[..1], Start::After(api.max_seq().await));
    config.digest_interval = Duration::from_secs(2);
    let adapter = spawn(config);

    for _ in 0..3 {
        emit_reserved(
            &pool,
            api.tenant,
            json!({ "issue_id": Uuid::now_v7(), "run_id": Uuid::now_v7(), "role": "dev",
                    "from": "queued", "to": "working" }),
        )
        .await;
    }
    emit_reserved(
        &pool,
        api.tenant,
        json!({ "issue_id": Uuid::now_v7(), "run_id": Uuid::now_v7(), "role": "dev",
                "from": "working", "to": "failed", "failure_class": "execution_error",
                "fatigue": { "repeats": 2, "since": "2026-10-19T09:30:00+00:00" } }),
    )
    .await;
    wait_until("el digest", Duration::from_secs(6), || {
        !fake.sends().is_empty()
    })
    .await;
    let sends = fake.sends();
    assert_eq!(sends.len(), 1, "nada en tiempo real: {sends:?}");
    let digest = visible(&sends[0]);
    assert!(digest.contains("eventos de baja prioridad"), "{digest}");
    assert!(digest.contains("4 eventos de baja prioridad"), "{digest}");
    assert!(
        digest.contains("+1 falla igual desde 09:30 UTC"),
        "{digest}"
    );
    adapter.abort();
}

/// QA de E7-S6: un digest que sale entre el fallo parcial de un aviso y su reintento no borra
/// qué chats ya lo recibieron (si no, el reintento los repite).
#[tokio::test]
async fn a_digest_between_a_partial_failure_and_its_retry_does_not_duplicate() {
    use ak_channels_telegram::bot::Bot;
    use ak_channels_telegram::channel::TelegramChannel;
    use ak_notify::{Channel, Delivery, Message, Outgoing, Tone};

    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::new(bot, CHATS.to_vec());
    let message = |tone: Tone, title: &str| Message {
        tone,
        title: title.to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let notice = message(Tone::Failed, "aviso");
    let digest = message(Tone::Digest, "digest");
    let out = |m| Outgoing {
        message: m,
        issue_id: None,
        delivery: Delivery::Realtime,
    };

    fake.fail(CHATS[1], Fail::Status(502, "Bad Gateway"));
    assert!(channel.send(out(&notice)).await.is_err());
    channel.send(out(&digest)).await.unwrap();
    channel.send(out(&notice)).await.unwrap();

    for chat in CHATS {
        let texts: Vec<String> = fake.sends_to(chat).iter().map(visible).collect();
        assert_eq!(
            texts.iter().filter(|t| t.contains("aviso")).count(),
            1,
            "{chat}: {texts:?}"
        );
        assert_eq!(
            texts.iter().filter(|t| t.contains("digest")).count(),
            1,
            "{chat}: {texts:?}"
        );
    }
}
