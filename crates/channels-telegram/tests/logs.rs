#![forbid(unsafe_code)]
//! El token del bot va en la ruta de cada URL de la Bot API: ningún log puede llevarlo, ni con
//! errores de la API (429, 4xx, 5xx) ni con errores de conexión. Binario propio: el subscriber de
//! `tracing` es por hilo (L-100, L-121). La API de AgentKernel es un falso mínimo (eventos y `whoami`).

mod common;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_channels_telegram::{Config, Start};
use ak_telemetry::Secret;
use axum::extract::Query;
use axum::routing::get;
use axum::{Json, Router};
use common::*;
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// `GET /v1/events`: un `done` (tiempo real) en el `seq` 1.
async fn fake_ak() -> String {
    async fn events(Query(q): Query<Vec<(String, String)>>) -> Json<Value> {
        let after = q
            .iter()
            .find(|(k, _)| k == "cursor")
            .and_then(|(_, v)| v.parse::<i64>().ok())
            .unwrap_or(0);
        let items = if after < 1 {
            vec![json!({
                "id": "00000000-0000-0000-0000-000000000001", "seq": 1,
                "kind": "agent.state_changed", "source": "internal",
                "payload": { "role": "dev", "from": "working", "to": "done", "title": "TEXTO-CONFIDENCIAL-AVISO" },
            })]
        } else {
            Vec::new()
        };
        Json(json!({ "items": items, "next_cursor": null }))
    }
    // La key de solo lectura que el adaptador verifica al arrancar (H21-D6).
    async fn whoami() -> Json<Value> {
        Json(json!({ "key_prefix": "0123456789abcdef", "owner": "canal", "scopes": ["read"] }))
    }
    let app = Router::new()
        .route("/v1/events", get(events))
        .route("/v1/whoami", get(whoami));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

fn config(telegram: String, api: &str, chats: &[i64]) -> Config {
    Config {
        bot_token: Secret::new(TOKEN.to_owned()),
        chat_ids: chats.to_vec(),
        telegram_api: telegram,
        api_url: api.to_owned(),
        api_key: Secret::new("ak_0123456789abcdef_falsa".to_owned()),
        poll_interval: Duration::from_millis(100),
        digest_interval: Duration::from_secs(3600),
        realtime_prefixes: Vec::new(),
        start: Start::After(0),
        cursor_file: None,
    }
}

#[tokio::test]
async fn the_bot_token_never_reaches_the_logs() {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("trace"))
        .with_writer(captured.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = Fake::start().await;
    let api = fake_ak().await;
    // 500 (transitorio: no frena al chat 2) y luego 403 en el chat 1; el chat 2 recibe el aviso.
    fake.fail(1, Fail::Status(500, "Internal Server Error"));
    fake.fail(
        1,
        Fail::Status(403, "Forbidden: bot was blocked by the user"),
    );
    let working = tokio::spawn(ak_channels_telegram::run(
        config(fake.base(), &api, &[1, 2]),
        std::future::pending(),
    ));
    // Un adaptador aparte recibe un 429 largo (fija `not_before`, sin bloquear el otro).
    let fake_429 = Fake::start().await;
    fake_429.fail(1, Fail::RateLimit(100_000));
    let rate_limited = tokio::spawn(ak_channels_telegram::run(
        config(fake_429.base(), &api, &[1]),
        std::future::pending(),
    ));
    // Otro adaptador con un chat que siempre falla con 500 hasta agotarse (MAX_SEND_ATTEMPTS = 5):
    // el log de error debe nombrar el chat y la cantidad de intentos, sin texto del aviso ni URL.
    let fake_500 = Fake::start().await;
    fake_500.always_fail(222, Fail::Status(500, "Internal Server Error"));
    let exhausted = tokio::spawn(ak_channels_telegram::run(
        config(fake_500.base(), &api, &[111, 222, 333]),
        std::future::pending(),
    ));
    // Un Telegram que no responde: el error de conexión tampoco lleva la URL.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let unreachable = tokio::spawn(ak_channels_telegram::run(
        config(format!("http://127.0.0.1:{closed}"), &api, &[9]),
        std::future::pending(),
    ));

    wait_until(
        "la entrega al chat 2, el 429 y el chat agotado",
        Duration::from_secs(10),
        || {
            !fake.sends_to(2).is_empty()
                && fake.failures.lock().unwrap().len() >= 2
                && !fake_429.failures.lock().unwrap().is_empty()
                && fake_500.failures.lock().unwrap().len() >= 5
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    working.abort();
    rate_limited.abort();
    exhausted.abort();
    unreachable.abort();

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    for needle in [
        "telegram pidió esperar",
        "telegram: 500",
        "bot was blocked",
        "telegram inaccesible",
        "chat=222",
        "attempts=5",
    ] {
        assert!(
            logs.contains(needle),
            "falta {needle:?} en los logs:\n{logs}"
        );
    }
    assert!(
        !logs.contains("TEXTO-CONFIDENCIAL-AVISO"),
        "texto del aviso en los logs:\n{logs}"
    );
    assert!(!logs.contains(TOKEN_SECRET), "token en los logs:\n{logs}");
    assert!(
        !logs.contains("/bot424242"),
        "ruta con token en los logs:\n{logs}"
    );
}
