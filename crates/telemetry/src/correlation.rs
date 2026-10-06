use std::fmt;

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use tracing::Instrument;

pub const CORRELATION_HEADER: &str = "x-correlation-id";

const MAX_LEN: usize = 128;

/// Id que sigue a un evento de punta a punta: header, spans, logs y, desde E1-S2, columnas.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CorrelationId(String);

impl CorrelationId {
    pub fn generate() -> Self {
        Self(uuid::Uuid::now_v7().to_string())
    }

    /// Acepta solo ids cortos y sin caracteres de control, para que un header ajeno no
    /// pueda inyectar contenido en logs ni trazas.
    pub fn parse(raw: &str) -> Option<Self> {
        let valid = !raw.is_empty()
            && raw.len() <= MAX_LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
        valid.then(|| Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Middleware de axum: toma `x-correlation-id` si es válido o genera uno, lo deja en las
/// extensiones del request, abre el span `request` y lo devuelve en la respuesta.
pub async fn propagate_correlation_id(mut request: Request, next: Next) -> Response {
    let id = request
        .headers()
        .get(CORRELATION_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(CorrelationId::parse)
        .unwrap_or_else(CorrelationId::generate);
    let span = tracing::info_span!(
        "request",
        correlation_id = %id,
        method = %request.method(),
        path = %request.uri().path(),
    );
    request.extensions_mut().insert(id.clone());
    let mut response = next.run(request).instrument(span).await;
    if let Ok(value) = HeaderValue::from_str(id.as_str()) {
        response.headers_mut().insert(CORRELATION_HEADER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_ids_from_other_systems() {
        for raw in ["abc-123", "github:delivery.42_x", &"a".repeat(MAX_LEN)] {
            assert_eq!(CorrelationId::parse(raw).unwrap().as_str(), raw);
        }
    }

    #[test]
    fn parse_rejects_empty_long_or_unsafe_ids() {
        for raw in [
            "",
            "con espacio",
            "a\"b",
            "{\"x\":1}",
            &"a".repeat(MAX_LEN + 1),
        ] {
            assert_eq!(CorrelationId::parse(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn generated_ids_are_valid_and_distinct() {
        let a = CorrelationId::generate();
        let b = CorrelationId::generate();
        assert_ne!(a, b);
        assert_eq!(CorrelationId::parse(a.as_str()), Some(a));
    }
}
