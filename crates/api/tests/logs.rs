#![forbid(unsafe_code)]
//! Las API keys nunca llegan a los logs (invariante 5, ADR-0017). Va en su propio binario de
//! test: el subscriber de `tracing` es por hilo y el caché de interés de los callsites es global,
//! así que con otros tests en paralelo un evento puede no registrarse.

use std::io;
use std::sync::{Arc, Mutex};

use ak_api::{ApiState, Scope};
use ak_domain::TenantId;
use ak_store::{PgPool, api_keys};
use axum::body::Body;
use axum::http::Request;
use serde_json::json;
use tower::ServiceExt;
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
async fn api_keys_never_reach_the_logs(pool: PgPool) {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app = ak_store::connect_with(options, 2).await.unwrap();
    let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
    let generated = ak_api::generate_key().unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: TenantId::from_uuid(Uuid::now_v7()),
            prefix: generated.prefix,
            secret_sha256: generated.secret_sha256,
            owner: "ana".into(),
            label: String::new(),
            scopes: vec![Scope::Operate.as_str().to_owned()],
        },
    )
    .await
    .unwrap();
    let key = generated.token.expose().clone();
    let api_router = ak_api::router(ApiState {
        pool: app.clone(),
        roles: Arc::from(Vec::new()),
        repos: Arc::default(),
        traces: None,
        operator: None,
        metrics: None,
        objective_max_issues: None,
    });
    let logs = Captured::default();
    let subscriber = ak_telemetry::subscriber(EnvFilter::new("trace"), logs.clone(), None);
    let _guard = tracing::subscriber::set_default(subscriber);
    let router =
        ak_telemetry::with_observability(api_router, ak_telemetry::Metrics::new().unwrap());
    for (uri, body) in [
        ("/v1/issues", Some(json!({ "role": "dev", "title": "x" }))),
        ("/v1/issues", Some(json!({ "role": "" }))),
    ] {
        let request = Request::post(uri)
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .body(Body::from(body.unwrap().to_string()))
            .unwrap();
        router.clone().oneshot(request).await.unwrap();
    }
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("issue creado por la API"), "{text}");
    assert!(
        !text.contains(&key[20..]),
        "el secreto apareció en los logs"
    );
}
