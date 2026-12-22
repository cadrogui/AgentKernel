//! Criterios de E0-S4 sobre un webhook de prueba (R10): el pipeline real de
//! ingress → rules → scheduler llega en E1-S2; acá se fija el contrato de spans y logs.

use std::io;
use std::sync::{Arc, Mutex};

use ak_telemetry::{CORRELATION_HEADER, CorrelationId, Metrics, Secret, with_observability};
use axum::Router;
use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode};
use axum::routing::post;
use opentelemetry::Value;
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use serde_json::Value as Json;
use tower::ServiceExt;
use tracing::Instrument;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    fn lines(&self) -> Vec<Json> {
        self.text()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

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

struct Harness {
    logs: Captured,
    exporter: InMemorySpanExporter,
    provider: SdkTracerProvider,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Harness {
    /// Misma configuración que `ak_telemetry::init`, con writer y exportador en memoria.
    /// El guard es por hilo: los tests usan el runtime current_thread de `#[tokio::test]`.
    fn new() -> Self {
        let logs = Captured::default();
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let subscriber =
            ak_telemetry::subscriber(EnvFilter::new("info"), logs.clone(), Some(&provider));
        let _guard = tracing::subscriber::set_default(subscriber);
        Self {
            logs,
            exporter,
            provider,
            _guard,
        }
    }

    fn spans(&self) -> Vec<SpanData> {
        self.provider.force_flush().unwrap();
        self.exporter.get_finished_spans().unwrap()
    }
}

async fn test_webhook(Extension(id): Extension<CorrelationId>) -> StatusCode {
    async {
        tracing::info!("evento recibido");
        async {
            tracing::info!("reglas evaluadas");
            async { tracing::info!("job encolado") }
                .instrument(tracing::info_span!("scheduler", correlation_id = %id))
                .await;
        }
        .instrument(tracing::info_span!("rules", correlation_id = %id))
        .await;
    }
    .instrument(tracing::info_span!("ingress", correlation_id = %id))
    .await;
    StatusCode::ACCEPTED
}

fn app() -> Router {
    with_observability(
        Router::new().route("/webhooks/test", post(test_webhook)),
        Metrics::new().unwrap(),
    )
}

fn webhook(correlation: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/webhooks/test");
    if let Some(id) = correlation {
        request = request.header(CORRELATION_HEADER, id);
    }
    request.body(Body::empty()).unwrap()
}

fn attribute(span: &SpanData, key: &str) -> Option<String> {
    span.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| match &kv.value {
            Value::String(s) => s.as_str().to_owned(),
            other => other.to_string(),
        })
}

fn span<'a>(spans: &'a [SpanData], name: &str) -> &'a SpanData {
    spans
        .iter()
        .find(|s| s.name == name)
        .unwrap_or_else(|| panic!("falta el span {name}"))
}

#[tokio::test]
async fn webhook_trace_has_ingress_rules_scheduler_under_one_correlation_id() {
    let harness = Harness::new();
    let response = app()
        .oneshot(webhook(Some("gh-delivery-42")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers()[CORRELATION_HEADER], "gh-delivery-42");

    let spans = harness.spans();
    let request = span(&spans, "request");
    let ingress = span(&spans, "ingress");
    let rules = span(&spans, "rules");
    let scheduler = span(&spans, "scheduler");

    let trace_id = request.span_context.trace_id();
    for s in [request, ingress, rules, scheduler] {
        assert_eq!(
            s.span_context.trace_id(),
            trace_id,
            "{} en otra traza",
            s.name
        );
        assert_eq!(
            attribute(s, "correlation_id").as_deref(),
            Some("gh-delivery-42"),
            "{} sin correlation_id",
            s.name
        );
    }
    assert_eq!(ingress.parent_span_id, request.span_context.span_id());
    assert_eq!(rules.parent_span_id, ingress.span_context.span_id());
    assert_eq!(scheduler.parent_span_id, rules.span_context.span_id());

    let events = harness.logs.lines();
    assert_eq!(events.len(), 3, "{}", harness.logs.text());
    for event in &events {
        assert_eq!(event["span"]["correlation_id"], "gh-delivery-42", "{event}");
        let chain: Vec<&str> = event["spans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(chain[0], "request");
        assert!(
            event["spans"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["correlation_id"] == "gh-delivery-42")
        );
    }
    let last = events.last().unwrap();
    assert_eq!(last["message"], "job encolado");
    assert_eq!(last["span"]["name"], "scheduler");
}

#[tokio::test]
async fn missing_or_invalid_header_gets_a_generated_correlation_id() {
    let harness = Harness::new();
    for header in [None, Some("no válido con espacios")] {
        let response = app().oneshot(webhook(header)).await.unwrap();
        let returned = response.headers()[CORRELATION_HEADER].to_str().unwrap();
        assert_ne!(Some(returned), header);
        assert!(CorrelationId::parse(returned).is_some());

        let spans = harness.spans();
        assert_eq!(
            attribute(span(&spans, "scheduler"), "correlation_id").as_deref(),
            Some(returned)
        );
        harness.exporter.reset();
    }
}

#[tokio::test]
async fn secret_fields_never_reach_logs_or_traces() {
    const SECRET: &str = "ghs_SUPERSECRETO_123";
    let harness = Harness::new();
    let token = Secret::new(SECRET.to_owned());

    let broker = tracing::info_span!("broker", correlation_id = "c-1", credential = ?token);
    broker.in_scope(|| {
        tracing::info!(token = %token, debug_token = ?token, repo = "acme/api", "credencial emitida");
    });
    drop(broker);

    let logs = harness.logs.text();
    assert!(
        logs.contains("acme/api"),
        "el writer no capturó el evento: {logs}"
    );
    assert!(logs.contains("[REDACTED]"));
    assert!(!logs.contains(SECRET), "secreto en los logs: {logs}");

    let spans = harness.spans();
    let broker = span(&spans, "broker");
    assert_eq!(
        attribute(broker, "credential").as_deref(),
        Some("[REDACTED]")
    );
    assert!(
        !format!("{spans:?}").contains(SECRET),
        "secreto en la traza"
    );
}

#[tokio::test]
async fn metrics_endpoint_exposes_base_metrics_from_startup() {
    let response = app()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; version=0.0.4"
    );
    assert!(response.headers().contains_key(CORRELATION_HEADER));

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    for line in [
        "wakes_idle_total 0",
        "runs_without_progress{role=\"none\"} 0",
        "cache_hit_ratio{role=\"none\"} 0",
        "weighted_tokens_per_delivered_issue 0",
        "rtk_bytes_saved_total 0",
        "read_guard_blocks_total{role=\"none\"} 0",
        "approvals_pending_age_seconds 0",
        "crystallization_rate 0",
        "breaker_trips_total 0",
        "budget_exhausted_total 0",
        "pending_events_reentries_total 0",
        "jobs_queued{role=\"none\"} 0",
        "jobs_leased{role=\"none\"} 0",
        "router_reconcile_checked_total 0",
        "router_reconcile_mismatches_total 0",
        "ingress_rejected_total{reason=\"missing_repo\",source=\"github\"} 0",
        "ingress_rejected_total{reason=\"repo_not_allowed\",source=\"github\"} 0",
        "ingress_rejected_total{reason=\"missing_repo\",source=\"gitlab\"} 0",
        "ingress_rejected_total{reason=\"repo_not_allowed\",source=\"gitlab\"} 0",
    ] {
        assert!(
            body.lines().any(|l| l == line),
            "falta `{line}` en:\n{body}"
        );
    }
    assert!(body.contains("# TYPE wakes_idle_total counter"));
    assert!(body.contains("# TYPE cache_hit_ratio gauge"));
}
