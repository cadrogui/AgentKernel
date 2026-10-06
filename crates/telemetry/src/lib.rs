#![forbid(unsafe_code)]
//! Telemetría compartida de `ak-server` y `ak-worker` (E0-S4, ADR-0017): logs JSON,
//! trazas OTLP opcionales, `correlation_id` y métricas Prometheus.

mod correlation;
mod metrics;
mod secret;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::trace::SdkTracerProvider;
use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

pub use correlation::{CORRELATION_HEADER, CorrelationId, propagate_correlation_id};
pub use metrics::{Metrics, NO_ROLE, with_observability};
pub use secret::Secret;

const OTLP_ENDPOINT_VAR: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("RUST_LOG inválido: {0}")]
    Filter(#[from] tracing_subscriber::filter::FromEnvError),
    #[error("no se pudo crear el exportador OTLP: {0}")]
    Exporter(#[from] opentelemetry_otlp::ExporterBuildError),
    #[error("ya había un subscriber global de tracing: {0}")]
    Subscriber(#[from] tracing_subscriber::util::TryInitError),
    #[error("no se pudo registrar una métrica: {0}")]
    Metrics(#[from] prometheus::Error),
}

/// Mantiene vivo el exportador OTLP; al soltarlo vacía los spans pendientes.
#[must_use = "al soltar la guarda se apaga el exportador de trazas"]
pub struct TelemetryGuard {
    provider: Option<SdkTracerProvider>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take()
            && let Err(err) = provider.shutdown()
        {
            eprintln!("ak-telemetry: error al apagar el exportador OTLP: {err}");
        }
    }
}

/// Instala el subscriber global: JSON a stdout y, si `OTEL_EXPORTER_OTLP_ENDPOINT`
/// está definido y no vacío, exportación OTLP/HTTP de los spans.
pub fn init(service_name: &'static str) -> Result<TelemetryGuard, TelemetryError> {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env()?;
    let provider = match std::env::var(OTLP_ENDPOINT_VAR) {
        Ok(endpoint) if !endpoint.trim().is_empty() => Some(otlp_provider(service_name)?),
        _ => None,
    };
    subscriber(filter, std::io::stdout, provider.as_ref()).try_init()?;
    Ok(TelemetryGuard { provider })
}

/// Arma el subscriber que instala `init`. Público para que los tests usen exactamente
/// la misma configuración con otro writer y otro proveedor de trazas.
pub fn subscriber<W>(
    filter: EnvFilter,
    writer: W,
    provider: Option<&SdkTracerProvider>,
) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let json = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(true)
        .with_writer(writer);
    let otel = provider
        .map(|provider| tracing_opentelemetry::layer().with_tracer(provider.tracer("agentkernel")));
    tracing_subscriber::registry()
        .with(filter)
        .with(json)
        .with(otel)
}

fn otlp_provider(service_name: &'static str) -> Result<SdkTracerProvider, TelemetryError> {
    // El builder lee OTEL_EXPORTER_OTLP_ENDPOINT y agrega /v1/traces.
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .build()?;
    Ok(SdkTracerProvider::builder()
        .with_resource(Resource::builder().with_service_name(service_name).build())
        .with_batch_exporter(exporter)
        .build())
}
