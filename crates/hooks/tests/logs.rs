#![forbid(unsafe_code)]
//! Ni el secreto de firma, ni la firma, ni la URL del destino (que puede llevar un token) llegan
//! a los logs ni a la DLQ. Binario propio: el subscriber de `tracing` es por hilo (L-100, L-121).

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use ak_domain::TenantId;
use ak_store::PgPool;
use ak_store::hooks;
use common::*;
use serde_json::json;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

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

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn secrets_signatures_and_urls_never_reach_the_logs(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::now_v7());
    let receiver = Receiver::start(Mode::Status(500)).await;
    let token_in_path = "tok-en-el-path-XYZ123";
    let sub = subscribe(
        &admin,
        tenant,
        "con-token",
        &receiver.url(&format!("/services/{token_in_path}")),
        &["issue.*"],
    )
    .await;
    // Un destino que no responde: el error de conexión tampoco lleva la URL.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    subscribe(
        &admin,
        tenant,
        "cerrado",
        &format!("http://127.0.0.1:{closed}/{token_in_path}"),
        &["issue.*"],
    )
    .await;
    emit(&app, tenant, "issue.created", json!({})).await;
    consume_all(&app).await;

    let logs = Captured::default();
    let subscriber = ak_telemetry::subscriber(EnvFilter::new("trace"), logs.clone(), None);
    let _guard = tracing::subscriber::set_default(subscriber);
    let config = config(&["con-token", "cerrado"]);
    ak_hooks::dispatch_once(&app, &config).await.unwrap();
    receiver.set_mode(Mode::Status(200));
    ak_hooks::dispatch_once(&app, &config).await.unwrap();

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("hook fallido"), "{text}");
    assert!(text.contains("hook entregado"), "{text}");
    let signature = header(&receiver.hits()[0], "x-ak-signature").to_owned();
    for leaked in [
        token_in_path,
        std::str::from_utf8(SECRET).unwrap(),
        signature.as_str(),
    ] {
        assert!(
            !text.contains(leaked),
            "{leaked:?} apareció en los logs:\n{text}"
        );
    }
    let mut conn = app.acquire().await.unwrap();
    let errors: Vec<Option<String>> = sqlx::query_scalar("SELECT last_error FROM hook_deliveries")
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    assert!(
        errors.iter().flatten().any(|e| e.starts_with("conexión")),
        "{errors:?}"
    );
    assert!(errors.iter().flatten().all(|e| !e.contains(token_in_path)));
    assert_eq!(
        hooks::deliveries(&mut conn, sub).await.unwrap()[0].attempts,
        2
    );
}
