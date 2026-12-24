#![forbid(unsafe_code)]
//! Tests de resistencia de `ak-telegram` (T-24 / RH-12): 429 largo, techo de una hora, 429 corto,
//! chats independientes, máximo de intentos, apagado durante 429, tope por vuelta y `edit`/digest.
//! Todo contra el Telegram falso local y una API falsa mínima; nunca Telegram real.
//!
//! El tiempo simulado usa un reloj manual inyectado (`Clock`), porque el reloj pausado de Tokio
//! auto-avanza sobre el timeout HTTP de `reqwest` (10 s) mientras espera la respuesta del servidor
//! local falso.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use ak_channels_telegram::api::HTTP_TIMEOUT as API_HTTP_TIMEOUT;
use ak_channels_telegram::bot::{Bot, HTTP_TIMEOUT as BOT_HTTP_TIMEOUT, TelegramError};
use ak_channels_telegram::channel::{MAX_SEND_ATTEMPTS, MAX_SEND_ROUND, TelegramChannel};
use ak_channels_telegram::{Clock, Config, MAX_POLL_ROUND, Start};
use ak_notify::{Channel, Delivery, Message, Outgoing, Tone};
use ak_telemetry::Secret;
use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use common::*;
use serde_json::{Value, json};

const CHATS_2: [i64; 2] = [111, -1_002_222];
const CHATS_3: [i64; 3] = [111, 222, 333];

struct ManualClock {
    base: tokio::time::Instant,
    offset: Mutex<Duration>,
}

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            base: tokio::time::Instant::now(),
            offset: Mutex::new(Duration::ZERO),
        })
    }

    fn advance(&self, delta: Duration) {
        *self.offset.lock().unwrap() += delta;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> tokio::time::Instant {
        self.base + *self.offset.lock().unwrap()
    }
}

#[derive(Default)]
struct ApiState {
    events: Mutex<Vec<Value>>,
    cursors_seen: Mutex<Vec<Option<i64>>>,
    on_events: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

struct FakeApi {
    base: String,
    state: Arc<ApiState>,
}

impl FakeApi {
    async fn start() -> Self {
        let state = Arc::new(ApiState::default());

        async fn get_events(
            State(state): State<Arc<ApiState>>,
            Query(q): Query<Vec<(String, String)>>,
        ) -> Json<Value> {
            let hook = state.on_events.lock().unwrap().clone();
            if let Some(hook) = hook {
                hook();
            }
            let after = q
                .iter()
                .find(|(k, _)| k == "cursor")
                .and_then(|(_, v)| v.parse::<i64>().ok());
            state.cursors_seen.lock().unwrap().push(after);
            let after = after.unwrap_or(0);
            let items: Vec<Value> = state
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e["seq"].as_i64().unwrap_or(0) > after)
                .cloned()
                .collect();
            Json(json!({ "items": items, "next_cursor": null }))
        }

        async fn whoami() -> Json<Value> {
            Json(json!({ "key_prefix": "0123456789abcdef", "owner": "canal", "scopes": ["read"] }))
        }

        let app = Router::new()
            .route("/v1/events", get(get_events))
            .route("/v1/whoami", get(whoami))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, state }
    }

    fn push_done(&self, seq: i64, title: &str) {
        self.state.events.lock().unwrap().push(json!({
            "id": format!("00000000-0000-0000-0000-{seq:012}"),
            "seq": seq,
            "kind": "agent.state_changed",
            "source": "internal",
            "payload": {
                "issue_id": format!("00000000-0000-0000-0001-{seq:012}"),
                "run_id": format!("00000000-0000-0000-0002-{seq:012}"),
                "role": "dev",
                "from": "working",
                "to": "done",
                "title": title,
            },
        }));
    }

    fn push_waiting(&self, seq: i64, run_seq: i64, title: &str) {
        self.state.events.lock().unwrap().push(json!({
            "id": format!("00000000-0000-0000-0000-{seq:012}"),
            "seq": seq,
            "kind": "agent.state_changed",
            "source": "internal",
            "payload": {
                "issue_id": format!("00000000-0000-0000-0001-{run_seq:012}"),
                "run_id": format!("00000000-0000-0000-0002-{run_seq:012}"),
                "role": "dev",
                "from": "working",
                "to": "waiting",
                "reason": "approval",
                "title": title,
            },
        }));
    }

    fn push_checkpoint(&self, seq: i64, run_seq: i64, text: &str) {
        self.state.events.lock().unwrap().push(json!({
            "id": format!("00000000-0000-0000-0000-{seq:012}"),
            "seq": seq,
            "kind": "run.checkpoint",
            "source": "internal",
            "payload": {
                "issue_id": format!("00000000-0000-0000-0001-{run_seq:012}"),
                "run_id": format!("00000000-0000-0000-0002-{run_seq:012}"),
                "text": text,
            },
        }));
    }

    fn cursors_seen(&self) -> Vec<Option<i64>> {
        self.state.cursors_seen.lock().unwrap().clone()
    }

    fn set_on_events(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.state.on_events.lock().unwrap() = Some(Arc::new(hook));
    }

    fn config(&self, fake: &Fake, chats: &[i64]) -> Config {
        Config {
            bot_token: Secret::new(TOKEN.to_owned()),
            chat_ids: chats.to_vec(),
            telegram_api: fake.base(),
            api_url: self.base.clone(),
            api_key: Secret::new("ak_0123456789abcdef_falsa".to_owned()),
            poll_interval: Duration::from_millis(25),
            digest_interval: Duration::from_secs(3600),
            realtime_prefixes: ak_notify::DEFAULT_REALTIME
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            start: Start::After(0),
            cursor_file: None,
        }
    }
}

/// Test 1 (RH-12): un 429 con `retry_after = 400` no se reintenta en cada vuelta sino cuando
/// vence; durante los 400 s Telegram recibe un solo pedido y el cursor no avanza hasta entregar.
#[tokio::test]
async fn long_429_does_not_retry_until_not_before_expires() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    fake.fail(0, Fail::RateLimit(400));
    api.push_done(1, "aviso-429-largo");

    let mut cfg = api.config(&fake, &CHATS_2);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until(
        "primer intento que recibe 429",
        Duration::from_secs(5),
        || fake.send_requests() >= 1,
    )
    .await;

    // Avanzamos el reloj hasta 399 s dejando pasar varias vueltas de sondeo reales.
    let polls_before = api.cursors_seen().len();
    clock.advance(Duration::from_secs(200));
    wait_until(
        "vueltas de sondeo a los 200 s",
        Duration::from_secs(5),
        || api.cursors_seen().len() >= polls_before + 3,
    )
    .await;
    clock.advance(Duration::from_secs(199));
    let polls_mid = api.cursors_seen().len();
    wait_until(
        "vueltas de sondeo a los 399 s",
        Duration::from_secs(5),
        || api.cursors_seen().len() >= polls_mid + 3,
    )
    .await;

    assert_eq!(
        fake.send_requests(),
        1,
        "durante los 400 s Telegram debe recibir un solo pedido"
    );
    assert!(fake.sends().is_empty(), "todavía no se entregó");
    assert!(
        !cursor_file.exists(),
        "el cursor no debe avanzar antes de entregar"
    );

    // Pasamos los 400 s: llega el reintento y se entrega una vez por chat.
    clock.advance(Duration::from_secs(2));
    wait_until(
        "entrega tras vencer not_before",
        Duration::from_secs(5),
        || fake.sends().len() == CHATS_2.len(),
    )
    .await;

    for chat in CHATS_2 {
        assert_eq!(fake.sends_to(chat).len(), 1, "una vez en chat {chat}");
    }
    wait_until("cursor persistido", Duration::from_secs(5), || {
        cursor_file.exists()
    })
    .await;
    let saved: i64 = std::fs::read_to_string(&cursor_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(saved, 1);

    adapter.abort();
}

/// Test 2 (RH-12): un `retry_after` absurdo (10 días) se acota al techo de una hora; pasada la
/// hora se reintenta y se entrega.
#[tokio::test]
async fn absurd_retry_after_is_capped_at_one_hour() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;

    fake.fail(0, Fail::RateLimit(10 * 86_400));
    api.push_done(1, "aviso-429-absurdo");

    let cfg = api.config(&fake, &CHATS_2);
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until(
        "primer intento con 429 absurdo",
        Duration::from_secs(5),
        || fake.send_requests() >= 1,
    )
    .await;

    // A los 3599 s todavía no reintenta.
    clock.advance(Duration::from_secs(3599));
    let polls = api.cursors_seen().len();
    wait_until("sondeos antes de la hora", Duration::from_secs(5), || {
        api.cursors_seen().len() >= polls + 3
    })
    .await;
    assert_eq!(
        fake.send_requests(),
        1,
        "no debe reintentar antes de la hora"
    );
    assert!(fake.sends().is_empty());

    // Pasada la hora (3600 s), reintenta y entrega.
    clock.advance(Duration::from_secs(2));
    wait_until(
        "entrega pasada la hora de techo",
        Duration::from_secs(5),
        || fake.sends().len() == CHATS_2.len(),
    )
    .await;

    for chat in CHATS_2 {
        assert_eq!(fake.sends_to(chat).len(), 1);
    }
    adapter.abort();
}

/// Test 3 (RH-12, ajustado en ronda 2): al quitar la espera inline ante 429 para cerrar la cota
/// de 60 s por vuelta, incluso un 429 corto (`retry_after = 2`) vuelve enseguida sin dormir,
/// fija `not_before` (+2 s), evita llamadas mientras está vigente y entrega al vencer el plazo.
#[tokio::test]
async fn short_429_sets_not_before_immediately_without_inline_sleep() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, vec![CHATS_2[0]], clock.clone());
    let msg = Message {
        tone: Tone::Done,
        title: "corto".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let out = Outgoing {
        message: &msg,
        issue_id: None,
        delivery: Delivery::Realtime,
    };

    // Un 429 corto vuelve enseguida sin dormir y fija `not_before` (+2 s).
    fake.fail(CHATS_2[0], Fail::RateLimit(2));
    let t0 = StdInstant::now();
    let err = channel.send(out).await.unwrap_err();
    assert!(
        matches!(err, TelegramError::RateLimited { retry_after: 2 }),
        "{err}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "no debe dormir dentro de la llamada: {:?}",
        t0.elapsed()
    );
    assert_eq!(fake.send_requests(), 1);
    assert!(fake.sends().is_empty());

    // Mientras `not_before` está vigente, `send` vuelve enseguida sin llamar a Telegram.
    let err = channel.send(out).await.unwrap_err();
    assert!(matches!(err, TelegramError::RateLimited { .. }), "{err}");
    assert_eq!(
        fake.send_requests(),
        1,
        "no debe llamar a Telegram con not_before vigente"
    );

    // Pasados los 2 s en el reloj del canal, vuelve a llamar y entrega.
    clock.advance(Duration::from_secs(3));
    channel.send(out).await.unwrap();
    assert_eq!(fake.send_requests(), 2);
    assert_eq!(fake.sends().len(), 1);
}

/// Test 4 (RH-12): un chat que siempre responde 500 entre dos chats sanos no corta el envío a los
/// demás, se da por perdido tras `MAX_SEND_ATTEMPTS` (5) y el evento siguiente se entrega a los
/// sanos. (El log de error sin texto del aviso se verifica en `tests/logs.rs`, binario dedicado.)
#[tokio::test]
async fn persistent_500_on_one_chat_does_not_block_healthy_chats_or_next_events() {
    let fake = Fake::start().await;
    let api = FakeApi::start().await;

    fake.always_fail(CHATS_3[1], Fail::Status(500, "Internal Server Error"));
    api.push_done(1, "SECRETO-TEXTO-AVISO-UNO");
    api.push_done(2, "segundo-aviso-sano");

    let cfg = api.config(&fake, &CHATS_3);
    let adapter = tokio::spawn(ak_channels_telegram::run(cfg, std::future::pending()));

    // En el primer intento, ambos chats sanos (111 y 333) ya reciben el aviso 1.
    wait_until(
        "aviso 1 en ambos chats sanos en el primer intento",
        Duration::from_secs(5),
        || !fake.sends_to(CHATS_3[0]).is_empty() && !fake.sends_to(CHATS_3[2]).is_empty(),
    )
    .await;

    // Tras MAX_SEND_ATTEMPTS (5), el chat roto se da por perdido y el evento 2 llega a los sanos.
    wait_until(
        "aviso 2 entregado a los dos chats sanos",
        Duration::from_secs(5),
        || fake.sends_to(CHATS_3[0]).len() == 2 && fake.sends_to(CHATS_3[2]).len() == 2,
    )
    .await;

    for healthy in [CHATS_3[0], CHATS_3[2]] {
        let texts: Vec<String> = fake.sends_to(healthy).iter().map(visible).collect();
        assert_eq!(texts.len(), 2, "chat {healthy}: {texts:?}");
        assert!(texts[0].contains("SECRETO-TEXTO-AVISO-UNO"), "{texts:?}");
        assert!(texts[1].contains("segundo-aviso-sano"), "{texts:?}");
    }
    assert!(fake.sends_to(CHATS_3[1]).is_empty());

    let ev1_broken_tries = fake
        .failures
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, body)| {
            body["chat_id"] == CHATS_3[1] && visible(body).contains("SECRETO-TEXTO-AVISO-UNO")
        })
        .count();
    assert_eq!(
        ev1_broken_tries, MAX_SEND_ATTEMPTS as usize,
        "el chat roto debe intentarse exactamente MAX_SEND_ATTEMPTS veces para el aviso 1"
    );

    adapter.abort();
}

/// Test 5 (RH-12): si todos los chats fallan siempre, tras `MAX_SEND_ATTEMPTS` el evento se
/// descarta como error permanente, el cursor avanza y el evento siguiente se intenta.
#[tokio::test]
async fn all_chats_failing_discards_event_advances_cursor_and_tries_next() {
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    fake.always_fail(0, Fail::Status(500, "Internal Server Error"));
    api.push_done(1, "evento-uno-perdido");
    api.push_done(2, "evento-dos-intentado");

    let mut cfg = api.config(&fake, &CHATS_2);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run(cfg, std::future::pending()));

    wait_until(
        "cursor en 2 tras descartar ambos eventos",
        Duration::from_secs(5),
        || {
            std::fs::read_to_string(&cursor_file)
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                == Some(2)
        },
    )
    .await;

    let failures = fake.failures.lock().unwrap().clone();
    let ev1_tries = failures
        .iter()
        .filter(|(_, body)| visible(body).contains("evento-uno-perdido"))
        .count();
    let ev2_tries = failures
        .iter()
        .filter(|(_, body)| visible(body).contains("evento-dos-intentado"))
        .count();
    assert_eq!(
        ev1_tries,
        (MAX_SEND_ATTEMPTS as usize) * CHATS_2.len(),
        "evento 1 intentado exactamente MAX_SEND_ATTEMPTS veces por chat"
    );
    assert_eq!(
        ev2_tries,
        (MAX_SEND_ATTEMPTS as usize) * CHATS_2.len(),
        "evento 2 intentado tras avanzar el cursor"
    );
    assert!(fake.sends().is_empty());

    adapter.abort();
}

/// Test 6 (RH-12): con `not_before` vigente por un 429 largo, `run` termina enseguida al pedirse
/// el apagado (menos de 2 s reales).
#[tokio::test]
async fn shutdown_during_active_429_exits_immediately() {
    let fake = Fake::start().await;
    let api = FakeApi::start().await;

    fake.fail(0, Fail::RateLimit(400));
    api.push_done(1, "aviso-durante-apagado");

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let cfg = api.config(&fake, &CHATS_2);
    let adapter = tokio::spawn(async move {
        ak_channels_telegram::run(cfg, async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });

    wait_until("primer 429 recibido", Duration::from_secs(5), || {
        fake.send_requests() >= 1
    })
    .await;

    let requested = StdInstant::now();
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), adapter)
        .await
        .expect("run debe terminar en menos de 2 s reales")
        .unwrap();
    assert!(
        requested.elapsed() < Duration::from_secs(2),
        "tardó {:?}",
        requested.elapsed()
    );
}

/// Test 7 (RH-12): con muchos eventos y un Telegram falso lento, una vuelta corta a los ~30 s
/// simulados y la vuelta siguiente retoma desde el cursor, sin perder ni repetir avisos.
#[tokio::test]
async fn poll_round_stops_at_30s_and_resumes_from_cursor_without_loss_or_duplicates() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    // Cada sendMessage avanza 8 s simulados: tras 4 eventos (32 s >= 30 s) la vuelta corta.
    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(Duration::from_secs(8)));
    for seq in 1..=8 {
        api.push_done(seq, &format!("lento-{seq}"));
    }

    let mut cfg = api.config(&fake, &[CHATS_2[0]]);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until(
        "los 8 avisos entregados en dos vueltas",
        Duration::from_secs(5),
        || fake.sends().len() == 8,
    )
    .await;

    let texts: Vec<String> = fake.sends().iter().map(visible).collect();
    assert_eq!(texts.len(), 8);
    for seq in 1..=8 {
        assert_eq!(
            texts
                .iter()
                .filter(|t| t.contains(&format!("lento-{seq}")))
                .count(),
            1,
            "evento {seq} debe salir exactamente una vez: {texts:?}"
        );
    }

    // La primera vuelta cortó al pasar 30 s (cursor 4) y la siguiente retomó desde cursor 4.
    let cursors = api.cursors_seen();
    assert!(
        cursors.contains(&Some(4)),
        "debe haber cortado a mitad de página en el cursor 4 y retomado desde ahí: {cursors:?}"
    );

    wait_until("cursor final en 8", Duration::from_secs(5), || {
        std::fs::read_to_string(&cursor_file)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            == Some(8)
    })
    .await;

    adapter.abort();
}

/// Test 8 (RH-12): `edit` y el digest respetan `not_before`, y el digest recorre todos los chats
/// aunque uno falle.
#[tokio::test]
async fn edit_and_digest_respect_not_before_and_digest_continues_past_chat_failure() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, CHATS_2.to_vec(), clock.clone());

    let msg = |tone: Tone, title: &str| Message {
        tone,
        title: title.to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let out = |m| Outgoing {
        message: m,
        issue_id: None,
        delivery: Delivery::Realtime,
    };

    let initial = msg(Tone::Waiting, "esperando");
    let sent = channel.send(out(&initial)).await.unwrap().unwrap();
    assert_eq!(fake.sends().len(), 2);

    // Un 429 largo fija `not_before` (+400 s).
    let trigger = msg(Tone::Done, "dispara-429");
    fake.fail(CHATS_2[0], Fail::RateLimit(400));
    let err = channel.send(out(&trigger)).await.unwrap_err();
    assert!(matches!(
        err,
        TelegramError::RateLimited { retry_after: 400 }
    ));
    let reqs_before = fake.send_requests();

    // Con `not_before` vigente, `edit` devuelve RateLimited sin llamar a Telegram.
    let edited = msg(Tone::Waiting, "editado");
    let err = channel.edit(&sent, &edited).await.unwrap_err();
    assert!(matches!(err, TelegramError::RateLimited { .. }), "{err}");
    assert!(fake.edits.lock().unwrap().is_empty());

    // Con `not_before` vigente, el digest también devuelve RateLimited sin llamar a Telegram.
    let digest = msg(Tone::Digest, "resumen");
    let err = channel.send(out(&digest)).await.unwrap_err();
    assert!(matches!(err, TelegramError::RateLimited { .. }), "{err}");
    assert_eq!(fake.send_requests(), reqs_before);

    // Pasados los 400 s, `edit` vuelve a funcionar.
    clock.advance(Duration::from_secs(401));
    channel.edit(&sent, &edited).await.unwrap();
    assert_eq!(fake.edits.lock().unwrap().len(), 2);

    // El digest recorre todos los chats aunque el primero falle con 500.
    fake.fail(CHATS_2[0], Fail::Status(500, "Internal Server Error"));
    channel.send(out(&digest)).await.unwrap();
    assert_eq!(
        fake.sends_to(CHATS_2[1])
            .iter()
            .filter(|s| visible(s).contains("resumen"))
            .count(),
        1,
        "el segundo chat recibe el digest aunque el primero dé 500"
    );
}

/// Test 9 (T-24 ronda 2 / RH-12): con 20 chats lentos, un `send` de aviso corta al pasar el
/// presupuesto por envío, devuelve error transitorio sin avanzar el cursor y las vueltas
/// siguientes completan los 20 chats sin repetir los ya entregados ni sumar intentos a los no
/// probados (aunque lleve más de `MAX_SEND_ATTEMPTS` vueltas).
#[tokio::test]
async fn twenty_slow_chats_notice_splits_across_rounds_without_duplicates_or_extra_attempts() {
    let chats: Vec<i64> = (101..=120).collect();

    // Parte A: `TelegramChannel::send` directo corta antes de completar los 20 chats y completa
    // en varias llamadas (> MAX_SEND_ATTEMPTS = 5) sin duplicar ni perder ningún chat.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(Duration::from_secs(5)));
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, chats.clone(), clock.clone());
    let msg = Message {
        tone: Tone::Done,
        title: "veinte-lentos-directo".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let out = Outgoing {
        message: &msg,
        issue_id: None,
        delivery: Delivery::Realtime,
    };

    let first = channel.send(out).await;
    let err = first.expect_err("el primer send con 20 chats lentos debe cortar por presupuesto");
    assert!(
        err.is_transient(),
        "el corte por presupuesto es transitorio: {err}"
    );
    let after_first = fake.sends().len();
    assert!(
        after_first > 0 && after_first < chats.len(),
        "debe haber entregado algunos chats y cortado antes de 20: {after_first}"
    );

    let mut calls = 1u32;
    loop {
        calls += 1;
        assert!(calls <= 20, "demasiadas llamadas para 20 chats");
        match channel.send(out).await {
            Ok(Some(_)) => break,
            Ok(None) => panic!("aviso en tiempo real no puede devolver None"),
            Err(err) => assert!(
                err.is_transient(),
                "error inesperado en vuelta {calls}: {err}"
            ),
        }
    }
    assert!(
        calls > MAX_SEND_ATTEMPTS,
        "el reparto debe superar MAX_SEND_ATTEMPTS ({MAX_SEND_ATTEMPTS}) para probar que los no probados no suman intentos: {calls}"
    );
    assert_eq!(fake.sends().len(), chats.len());
    for &chat in &chats {
        assert_eq!(
            fake.sends_to(chat).len(),
            1,
            "chat {chat} exactamente una vez"
        );
    }

    // Parte B: de punta a punta con `run_with_clock`, el cursor no avanza hasta entregar los 20.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(Duration::from_secs(5)));
    api.push_done(1, "veinte-lentos-e2e");

    let mut cfg = api.config(&fake, &chats);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until(
        "los 20 chats reciben el aviso en varias vueltas",
        Duration::from_secs(5),
        || fake.sends().len() == chats.len(),
    )
    .await;
    wait_until("cursor en 1 al terminar", Duration::from_secs(5), || {
        std::fs::read_to_string(&cursor_file)
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            == Some(1)
    })
    .await;

    for &chat in &chats {
        assert_eq!(
            fake.sends_to(chat).len(),
            1,
            "chat {chat} exactamente una vez"
        );
    }
    let zero_polls = api.cursors_seen().iter().filter(|c| **c == Some(0)).count();
    assert!(
        zero_polls > MAX_SEND_ATTEMPTS as usize,
        "el cursor debe haberse quedado en 0 durante varias vueltas: {:?}",
        api.cursors_seen()
    );

    adapter.abort();
}

/// Test 10 (T-24 ronda 2 / RH-12): con 20 chats lentos, el digest corta al pasar el presupuesto
/// por envío y los chats que no entraron se pierden (no se reintenta); `edit` también corta y
/// devuelve `Deferred`.
#[tokio::test]
async fn twenty_slow_chats_digest_cuts_at_budget_without_retry_and_edit_defers() {
    let chats: Vec<i64> = (201..=220).collect();

    // Parte A: digest en `TelegramChannel::send` corta al pasar `MAX_SEND_ROUND` y no entrega los 20.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(Duration::from_secs(5)));
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, chats.clone(), clock.clone());

    let digest = Message {
        tone: Tone::Digest,
        title: "resumen-veinte-lentos".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let out = Outgoing {
        message: &digest,
        issue_id: None,
        delivery: Delivery::Realtime,
    };
    let _ = channel.send(out).await;
    let sent_count = fake.sends().len();
    assert!(
        sent_count > 0 && sent_count < chats.len(),
        "el digest debe cortar al pasar el presupuesto: entregó {sent_count} de {}",
        chats.len()
    );

    // Parte B: en `run_with_clock`, el digest disparado por tick corta y no se reintenta.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(Duration::from_secs(5)));
    // Evento de baja prioridad (`to: working`) que va al digest.
    api.state.events.lock().unwrap().push(json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "seq": 1,
        "kind": "agent.state_changed",
        "source": "internal",
        "payload": {
            "issue_id": "00000000-0000-0000-0001-000000000001",
            "run_id": "00000000-0000-0000-0002-000000000001",
            "role": "dev",
            "from": "queued",
            "to": "working",
        },
    }));

    let mut cfg = api.config(&fake, &chats);
    cfg.digest_interval = Duration::from_millis(80);
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until("el digest empezó a salir", Duration::from_secs(5), || {
        !fake.sends().is_empty()
    })
    .await;
    // Dejamos pasar varios ticks del digest y del sondeo: no debe reintentarse.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after_ticks = fake.sends().len();
    assert!(
        after_ticks > 0 && after_ticks < chats.len(),
        "el digest cortado no debe reintentarse: entregó {after_ticks} de {}",
        chats.len()
    );
    adapter.abort();

    // Parte C: `edit` con 20 chats lentos también corta al pasar el presupuesto y devuelve Deferred.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, chats.clone(), clock.clone());
    let initial = Message {
        tone: Tone::Waiting,
        title: "esperando".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let sent = channel
        .send(Outgoing {
            message: &initial,
            issue_id: None,
            delivery: Delivery::Realtime,
        })
        .await
        .unwrap()
        .unwrap();
    let hook_clock = clock.clone();
    fake.set_on_edit(move || hook_clock.advance(Duration::from_secs(5)));
    let edited = Message {
        tone: Tone::Waiting,
        title: "editado".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let err = channel.edit(&sent, &edited).await.unwrap_err();
    assert!(matches!(err, TelegramError::Deferred), "{err}");
    let edits_done = fake.edits.lock().unwrap().len();
    assert!(
        edits_done > 0 && edits_done < chats.len(),
        "edit debe cortar al pasar el presupuesto: editó {edits_done} de {}",
        chats.len()
    );
}

/// Test 11 (T-24 ronda 2 / RH-12): peor caso de una vuelta de sondeo menor que 60 s.
/// 1) Reproduce la cuenta exacta sobre las constantes (falla si alguien las cambia sin mantener
///    la cota < 60 s).
/// 2) Simula una vuelta completa con reloj manual donde cada pedido a Telegram agota
///    `BOT_HTTP_TIMEOUT` (10 s) y la lectura a la API agota `API_HTTP_TIMEOUT` (10 s), con 20
///    chats y varios eventos, y verifica que la vuelta vuelve en menos de 60 s simulados.
#[tokio::test]
async fn worst_case_poll_round_stays_under_60s() {
    let limit = Duration::from_secs(60);

    // Cuenta de constantes (misma fórmula que el comentario de `MAX_POLL_ROUND`):
    // - Peor caso si el último paso es un `send`/`edit`:
    //   MAX_POLL_ROUND (30 s) + MAX_SEND_ROUND (15 s) + BOT_HTTP_TIMEOUT (10 s) = 55 s < 60 s.
    let worst_with_send = MAX_POLL_ROUND + MAX_SEND_ROUND + BOT_HTTP_TIMEOUT;
    assert!(
        worst_with_send < limit,
        "MAX_POLL_ROUND ({MAX_POLL_ROUND:?}) + MAX_SEND_ROUND ({MAX_SEND_ROUND:?}) + BOT_HTTP_TIMEOUT ({BOT_HTTP_TIMEOUT:?}) = {worst_with_send:?} >= {limit:?}"
    );
    // - Peor caso si el último paso es `api.events_after` de la página siguiente:
    //   MAX_POLL_ROUND (30 s) + API_HTTP_TIMEOUT (10 s) = 40 s < 60 s.
    let worst_with_api = MAX_POLL_ROUND + API_HTTP_TIMEOUT;
    assert!(
        worst_with_api < limit,
        "MAX_POLL_ROUND ({MAX_POLL_ROUND:?}) + API_HTTP_TIMEOUT ({API_HTTP_TIMEOUT:?}) = {worst_with_api:?} >= {limit:?}"
    );
    // - Peor caso del digest en la otra rama del `select!`:
    //   MAX_SEND_ROUND (15 s) + BOT_HTTP_TIMEOUT (10 s) = 25 s < 60 s.
    let worst_digest = MAX_SEND_ROUND + BOT_HTTP_TIMEOUT;
    assert!(
        worst_digest < limit,
        "MAX_SEND_ROUND ({MAX_SEND_ROUND:?}) + BOT_HTTP_TIMEOUT ({BOT_HTTP_TIMEOUT:?}) = {worst_digest:?} >= {limit:?}"
    );

    // Simulación punta a punta con el falso y reloj manual: cada pedido a Telegram tarda
    // `BOT_HTTP_TIMEOUT` (10 s), con 20 chats y 5 eventos en la cola.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let chats: Vec<i64> = (301..=320).collect();

    // Cada pedido `events_after` avanza `API_HTTP_TIMEOUT` (10 s) y cada `sendMessage` avanza
    // `BOT_HTTP_TIMEOUT` (10 s), dentro de la propia vuelta de `poll_events`.
    let round_start = clock.now();
    let api_clock = clock.clone();
    api.set_on_events(move || api_clock.advance(API_HTTP_TIMEOUT));
    let hook_clock = clock.clone();
    fake.set_on_send(move || hook_clock.advance(BOT_HTTP_TIMEOUT));
    for seq in 1..=5 {
        api.push_done(seq, &format!("peor-caso-{seq}"));
    }

    let mut cfg = api.config(&fake, &chats);
    // Intervalo largo para observar exactamente la primera vuelta antes de que arranque la segunda.
    cfg.poll_interval = Duration::from_secs(60);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        async {
            let _ = rx.await;
        },
        clock.clone(),
    ));

    // En la primera vuelta: `send` empieza con `elapsed = 0` del envío; tras 2 pedidos (20 s >=
    // MAX_SEND_ROUND = 15 s) corta con `Deferred` y `poll_events` vuelve al `select!`.
    wait_until("primera vuelta terminada", Duration::from_secs(5), || {
        fake.send_requests() >= 2
    })
    .await;
    // Al pedir apagado, `run_with_clock` sale enseguida porque `poll_events` ya volvió al `select!`.
    tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), adapter)
        .await
        .expect("poll_events debió haber vuelto al select! en la primera vuelta")
        .unwrap()
        .unwrap();

    let simulated_round = clock.now().saturating_duration_since(round_start);
    assert!(
        simulated_round < limit,
        "la vuelta tardó {simulated_round:?} simulados (debe ser < {limit:?})"
    );
}

/// Test 12 (T-24 ronda 3 / RH-12): un 500 persistente al editar (`editMessageText`) en un chat
/// entre dos sanos no corta la edición a los demás ni traba los eventos siguientes: los dos sanos
/// quedan editados una sola vez, tras `MAX_SEND_ATTEMPTS` el chat roto se da por perdido, el
/// cursor avanza y un tercer evento se entrega a los sanos.
#[tokio::test]
async fn persistent_500_on_edit_in_one_chat_does_not_block_healthy_chats_or_next_events() {
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    fake.always_fail_edit(CHATS_3[1], Fail::Status(500, "Internal Server Error"));
    api.push_waiting(1, 1, "aviso-inicial-editable");
    api.push_checkpoint(2, 1, "checkpoint-con-chat-roto");
    api.push_done(3, "tercer-evento-tras-edicion");

    let mut cfg = api.config(&fake, &CHATS_3);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run(cfg, std::future::pending()));

    // Los dos chats sanos reciben la edición del checkpoint en el primer intento.
    wait_until(
        "edición entregada a ambos chats sanos",
        Duration::from_secs(5),
        || !fake.edits_to(CHATS_3[0]).is_empty() && !fake.edits_to(CHATS_3[2]).is_empty(),
    )
    .await;

    // Tras MAX_SEND_ATTEMPTS, el chat roto se da por perdido, el cursor avanza a 3 y el tercer
    // evento se entrega a los sanos.
    wait_until(
        "cursor en 3 tras dar por perdida la edición en el chat roto",
        Duration::from_secs(5),
        || {
            std::fs::read_to_string(&cursor_file)
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                == Some(3)
        },
    )
    .await;

    for healthy in [CHATS_3[0], CHATS_3[2]] {
        let edits = fake.edits_to(healthy);
        assert_eq!(
            edits.len(),
            1,
            "chat sano {healthy} debe editarse exactamente una vez: {edits:?}"
        );
        assert!(
            visible(&edits[0]).contains("checkpoint-con-chat-roto"),
            "{edits:?}"
        );

        let sends: Vec<String> = fake.sends_to(healthy).iter().map(visible).collect();
        assert_eq!(sends.len(), 2, "chat sano {healthy}: {sends:?}");
        assert!(sends[0].contains("aviso-inicial-editable"), "{sends:?}");
        assert!(sends[1].contains("tercer-evento-tras-edicion"), "{sends:?}");
    }

    assert!(
        fake.edits_to(CHATS_3[1]).is_empty(),
        "el chat roto no pudo editarse"
    );
    let broken_edit_tries = fake
        .edit_failures
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, body)| body["chat_id"] == CHATS_3[1])
        .count();
    assert_eq!(
        broken_edit_tries, MAX_SEND_ATTEMPTS as usize,
        "el chat roto debe intentarse exactamente MAX_SEND_ATTEMPTS veces al editar"
    );

    adapter.abort();
}

/// Test 13 (T-24 ronda 3 / RH-12): con 20 chats lentos al editar, el primer `edit` corta por
/// presupuesto (`Deferred`) y las vueltas siguientes completan los chats restantes sin volver a
/// editar los que ya quedaron ni dar ningún chat por perdido (aunque lleve más de
/// `MAX_SEND_ATTEMPTS` vueltas).
#[tokio::test]
async fn twenty_slow_chats_edit_splits_across_rounds_without_duplicates_or_extra_attempts() {
    let chats: Vec<i64> = (401..=420).collect();

    // Parte A: `TelegramChannel::edit` directo.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, chats.clone(), clock.clone());

    let initial = Message {
        tone: Tone::Waiting,
        title: "veinte-lentos-edit-inicial".to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let sent = channel
        .send(Outgoing {
            message: &initial,
            issue_id: None,
            delivery: Delivery::Realtime,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fake.sends().len(), chats.len());

    let hook_clock = clock.clone();
    fake.set_on_edit(move || hook_clock.advance(Duration::from_secs(5)));
    let edited = Message {
        tone: Tone::Waiting,
        title: "veinte-lentos-edit-actualizado".to_owned(),
        note: String::new(),
        body: String::new(),
    };

    let err = channel.edit(&sent, &edited).await.unwrap_err();
    assert!(matches!(err, TelegramError::Deferred), "{err}");
    let after_first = fake.edits.lock().unwrap().len();
    assert!(
        after_first > 0 && after_first < chats.len(),
        "debe haber editado algunos chats y cortado antes de 20: {after_first}"
    );

    let mut calls = 1u32;
    loop {
        calls += 1;
        assert!(calls <= 20, "demasiadas llamadas para editar 20 chats");
        match channel.edit(&sent, &edited).await {
            Ok(()) => break,
            Err(err) => assert!(
                matches!(err, TelegramError::Deferred),
                "error inesperado en vuelta {calls}: {err}"
            ),
        }
    }
    assert!(
        calls > MAX_SEND_ATTEMPTS,
        "el reparto debe superar MAX_SEND_ATTEMPTS ({MAX_SEND_ATTEMPTS}) para probar que los no probados no suman intentos: {calls}"
    );
    assert_eq!(fake.edits.lock().unwrap().len(), chats.len());
    for &chat in &chats {
        assert_eq!(
            fake.edits_to(chat).len(),
            1,
            "chat {chat} editado exactamente una vez"
        );
    }

    // Parte B: de punta a punta con `run_with_clock`, el cursor no avanza hasta editar los 20.
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let api = FakeApi::start().await;
    let dir = tempfile::tempdir().unwrap();
    let cursor_file = dir.path().join("cursor");

    let hook_clock = clock.clone();
    fake.set_on_edit(move || hook_clock.advance(Duration::from_secs(5)));
    api.push_waiting(1, 1, "veinte-lentos-edit-e2e");
    api.push_checkpoint(2, 1, "checkpoint-veinte-lentos");

    let mut cfg = api.config(&fake, &chats);
    cfg.cursor_file = Some(cursor_file.clone());
    let adapter = tokio::spawn(ak_channels_telegram::run_with_clock(
        cfg,
        std::future::pending(),
        clock.clone(),
    ));

    wait_until(
        "los 20 chats editados en varias vueltas",
        Duration::from_secs(5),
        || fake.edits.lock().unwrap().len() == chats.len(),
    )
    .await;
    wait_until(
        "cursor en 2 al terminar la edición",
        Duration::from_secs(5),
        || {
            std::fs::read_to_string(&cursor_file)
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                == Some(2)
        },
    )
    .await;

    for &chat in &chats {
        assert_eq!(
            fake.edits_to(chat).len(),
            1,
            "chat {chat} editado exactamente una vez en e2e"
        );
    }

    adapter.abort();
}

/// Test 14 (T-24 ronda 3 / RH-12): un 429 durante una edición a medias fija `not_before` sin
/// contar como intento fallido y, al vencer el plazo, la edición continúa solo con los chats que
/// faltan.
#[tokio::test]
async fn rate_limit_mid_edit_sets_not_before_and_resumes_remaining_chats() {
    let clock = ManualClock::new();
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::with_clock(bot, CHATS_3.to_vec(), clock.clone());

    let msg = |title: &str| Message {
        tone: Tone::Waiting,
        title: title.to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let initial = msg("inicial-429-edit");
    let sent = channel
        .send(Outgoing {
            message: &initial,
            issue_id: None,
            delivery: Delivery::Realtime,
        })
        .await
        .unwrap()
        .unwrap();

    // Chat 0 edita bien, chat 1 devuelve 429 (400 s), chat 2 todavía no se intenta.
    fake.fail_edit(CHATS_3[1], Fail::RateLimit(400));
    let edited = msg("editado-tras-429");
    let err = channel.edit(&sent, &edited).await.unwrap_err();
    assert!(
        matches!(err, TelegramError::RateLimited { retry_after: 400 }),
        "{err}"
    );
    assert_eq!(fake.edits_to(CHATS_3[0]).len(), 1);
    assert!(fake.edits_to(CHATS_3[1]).is_empty());
    assert!(fake.edits_to(CHATS_3[2]).is_empty());
    assert_eq!(fake.edit_requests(), 2);

    // Mientras `not_before` está vigente, `edit` devuelve RateLimited sin llamar a Telegram.
    clock.advance(Duration::from_secs(399));
    let err = channel.edit(&sent, &edited).await.unwrap_err();
    assert!(matches!(err, TelegramError::RateLimited { .. }), "{err}");
    assert_eq!(
        fake.edit_requests(),
        2,
        "no debe llamar a Telegram con not_before vigente"
    );

    // Al vencer `not_before`, continúa con chat 1 y chat 2 sin repetir chat 0.
    clock.advance(Duration::from_secs(2));
    channel.edit(&sent, &edited).await.unwrap();
    for chat in CHATS_3 {
        assert_eq!(
            fake.edits_to(chat).len(),
            1,
            "chat {chat} debe quedar editado exactamente una vez"
        );
    }
    assert_eq!(
        fake.edit_requests(),
        4,
        "solo 4 pedidos: chat 0 ok, chat 1 429, chat 1 ok, chat 2 ok"
    );
}

/// Test 15 (T-24 ronda 3 / RH-12): el estado pendiente de una edición y el de un envío son
/// independientes: un `send` mientras hay una edición a medias no pierde ni mezcla el estado, y
/// una edición mientras hay un `send` a medias tampoco. Si llega una edición distinta, la anterior
/// pendiente se descarta.
#[tokio::test]
async fn pending_edit_and_pending_send_do_not_interfere_with_each_other() {
    let fake = Fake::start().await;
    let bot = Bot::new(&fake.base(), Secret::new(TOKEN.to_owned())).unwrap();
    let mut channel = TelegramChannel::new(bot, CHATS_3.to_vec());

    let msg = |tone: Tone, title: &str| Message {
        tone,
        title: title.to_owned(),
        note: String::new(),
        body: String::new(),
    };
    let out = |m| Outgoing {
        message: m,
        issue_id: None,
        delivery: Delivery::Realtime,
    };

    // Mensaje base entregado a los 3 chats para poder editarlo.
    let base = msg(Tone::Waiting, "base-para-editar");
    let sent_base = channel.send(out(&base)).await.unwrap().unwrap();

    // Dirección 1: edición a medias (chat 1 falla con 500 una vez); en el medio entra un `send`
    // de otro aviso que también queda a medias (chat 2 falla con 500 una vez).
    fake.fail_edit(CHATS_3[1], Fail::Status(500, "Internal Server Error"));
    let edit_a = msg(Tone::Waiting, "edicion-a");
    let err = channel.edit(&sent_base, &edit_a).await.unwrap_err();
    assert!(err.is_transient(), "{err}");
    assert_eq!(fake.edits_to(CHATS_3[0]).len(), 1);
    assert!(fake.edits_to(CHATS_3[1]).is_empty());
    assert_eq!(fake.edits_to(CHATS_3[2]).len(), 1);

    // Mientras `edit_a` está pendiente, llega un `send` que queda a medias en chat 2.
    fake.fail(CHATS_3[2], Fail::Status(500, "Internal Server Error"));
    let notice_b = msg(Tone::Done, "aviso-b-en-el-medio");
    let err = channel.send(out(&notice_b)).await.unwrap_err();
    assert!(err.is_transient(), "{err}");

    // Reintento de `edit_a`: solo edita chat 1 (no repite chat 0 ni chat 2).
    channel.edit(&sent_base, &edit_a).await.unwrap();
    for chat in CHATS_3 {
        let count = fake
            .edits_to(chat)
            .iter()
            .filter(|e| visible(e).contains("edicion-a"))
            .count();
        assert_eq!(
            count, 1,
            "edicion-a debe llegar exactamente una vez al chat {chat}"
        );
    }

    // Reintento de `notice_b`: solo manda a chat 2 (no repite chat 0 ni chat 1).
    channel.send(out(&notice_b)).await.unwrap();
    for chat in CHATS_3 {
        let count = fake
            .sends_to(chat)
            .iter()
            .filter(|s| visible(s).contains("aviso-b-en-el-medio"))
            .count();
        assert_eq!(
            count, 1,
            "aviso-b debe llegar exactamente una vez al chat {chat}"
        );
    }

    // Si llega una edición distinta mientras otra estaba pendiente, la pendiente se descarta y la
    // nueva se aplica a todos los chats.
    fake.fail_edit(CHATS_3[1], Fail::Status(500, "Internal Server Error"));
    let edit_old = msg(Tone::Waiting, "edicion-descartada");
    assert!(channel.edit(&sent_base, &edit_old).await.is_err());

    let edit_new = msg(Tone::Waiting, "edicion-nueva-reemplaza");
    channel.edit(&sent_base, &edit_new).await.unwrap();
    for chat in CHATS_3 {
        let count = fake
            .edits_to(chat)
            .iter()
            .filter(|e| visible(e).contains("edicion-nueva-reemplaza"))
            .count();
        assert_eq!(
            count, 1,
            "edicion-nueva debe editar todos los chats ({chat})"
        );
    }
}
