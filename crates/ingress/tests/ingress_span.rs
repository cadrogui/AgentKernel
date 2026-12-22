#![forbid(unsafe_code)]
//! E0-S4/R10 sobre el ingress real. Binario de test propio: el subscriber es por hilo y los
//! tests en paralelo de otro binario dejan en caché callsites sin interés.

use std::path::Path;

use ak_ingress::{IngressConfig, IngressState, sign_hmac_sha256};
use ak_store::PgPool;
use ak_telemetry::{CORRELATION_HEADER, Metrics, with_observability};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

const GITHUB_SECRET: &str = "gh-webhook-secret";

async fn app(pool: &PgPool) -> Router {
    let config = IngressConfig::from_vars([
        (
            "AK_GITHUB_WEBHOOK_SECRET".to_string(),
            GITHUB_SECRET.to_string(),
        ),
        (
            "AK_GITHUB_SELF_LOGINS".to_string(),
            "agentkernel[bot]".to_string(),
        ),
        (
            "AK_GITHUB_ALLOWED_REPOS".to_string(),
            "acme/api".to_string(),
        ),
        (
            "AK_HOOK_SCHEMAS_DIR".to_string(),
            "/nonexistent".to_string(),
        ),
    ])
    .unwrap();
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app_pool = ak_store::connect_with(options, 2).await.unwrap();
    with_observability(
        Router::new().nest(
            "/hooks",
            ak_ingress::router(IngressState::new(app_pool, config)),
        ),
        Metrics::new().unwrap(),
    )
}

struct Reply {
    status: StatusCode,
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    Reply {
        status: response.status(),
    }
}

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(path),
    )
    .unwrap()
}

fn github(event: &str, delivery: &str, body: &[u8], secret: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/hooks/github")
        .header("x-github-event", event)
        .header("x-github-delivery", delivery);
    if let Some(secret) = secret {
        request = request.header(
            "x-hub-signature-256",
            sign_hmac_sha256(secret.as_bytes(), &[body]),
        );
    }
    request.body(Body::from(body.to_vec())).unwrap()
}

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// E0-S4/R10 sobre el ingress real: el log del evento registrado cuelga del span `ingress`,
/// hijo de `request`, con el `correlation_id` del header; el secreto no aparece.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ingress_span_carries_the_correlation_id(pool: PgPool) {
    let logs = Captured::default();
    let subscriber = ak_telemetry::subscriber(
        tracing_subscriber::EnvFilter::new("info"),
        logs.clone(),
        None,
    );
    let _guard = tracing::subscriber::set_default(subscriber);
    let app = app(&pool).await;
    let mut request = github(
        "pull_request",
        "d-span",
        &fixture("github/pull_request.opened.json"),
        Some(GITHUB_SECRET),
    );
    request
        .headers_mut()
        .insert(CORRELATION_HEADER, "corr-e1s2-42".parse().unwrap());
    assert_eq!(send(&app, request).await.status, StatusCode::ACCEPTED);

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!text.contains(GITHUB_SECRET), "secreto en los logs");
    let line: Value = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|l| l["message"] == "evento registrado")
        .unwrap_or_else(|| panic!("sin log del evento: {text}"));
    assert_eq!(line["span"]["name"], "ingress");
    assert_eq!(line["span"]["correlation_id"], "corr-e1s2-42");
    assert_eq!(line["span"]["kind"], "pr.opened");
    let chain: Vec<&str> = line["spans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(chain, ["request", "ingress"]);
}

/// T-19: un webhook de repo no permitido deja un log con el repo saneado y sin el cuerpo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn disallowed_repo_log_omits_body_and_sanitizes_repo(pool: PgPool) {
    let logs = Captured::default();
    let subscriber = ak_telemetry::subscriber(
        tracing_subscriber::EnvFilter::new("info"),
        logs.clone(),
        None,
    );
    let _guard = tracing::subscriber::set_default(subscriber);
    let app = app(&pool).await;
    let body = serde_json::to_vec(&serde_json::json!({
        "action": "opened",
        "repository": { "full_name": "evil/repo\nFAKE_LOG\u{202E}" },
        "secret_body_marker": "SENTINEL_BODY_MUST_NOT_APPEAR",
    }))
    .unwrap();
    let request = github(
        "pull_request",
        "d-disallowed-log",
        &body,
        Some(GITHUB_SECRET),
    );
    assert_eq!(send(&app, request).await.status, StatusCode::OK);

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        !text.contains("SENTINEL_BODY_MUST_NOT_APPEAR"),
        "el cuerpo apareció en los logs: {text}"
    );
    let line: Value = text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|l| l["reason"] == "repo_not_allowed")
        .unwrap_or_else(|| panic!("sin log de repo_not_allowed: {text}"));
    assert_eq!(line["repo"], "evil/repo?FAKE_LOG?");
    assert_eq!(line["span"]["name"], "ingress");
}
