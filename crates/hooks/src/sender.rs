//! Un intento HTTP hacia un destino ya validado por la guarda SSRF.

use std::net::SocketAddr;

use reqwest::Url;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;

use crate::config::HooksConfig;
use crate::guard::{self, GuardError};

/// Resultado de un intento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attempt {
    /// Respuesta 2xx.
    Delivered(u16),
    /// Respuesta que no es 2xx (3xx incluido: no se siguen redirects).
    Rejected(u16),
    /// Sin respuesta: timeout, conexión rechazada, TLS... El texto no lleva la URL.
    Failed(String),
    /// Falla que no se arregla reintentando (destino bloqueado, URL inválida): va a la DLQ.
    Refused(GuardError),
}

/// Valida el destino, resuelve el host, verifica cada IP y fija la conexión a esas IPs (un DNS
/// que cambia entre la verificación y la conexión no esquiva la guarda).
pub async fn send(
    config: &HooksConfig,
    raw_url: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> Attempt {
    let url = match guard::check_url(raw_url, config.allow_http) {
        Ok(url) => url,
        Err(err) => return Attempt::Refused(err),
    };
    let addrs = match resolve(&url).await {
        Ok(addrs) => addrs,
        Err(err) => return Attempt::Failed(err),
    };
    if let Err(err) = guard::check_addrs(&addrs, &config.allow_cidrs) {
        return Attempt::Refused(err);
    }
    let mut builder = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .timeout(config.timeout)
        .connect_timeout(config.timeout)
        .user_agent("agentkernel-hooks/1");
    if guard::literal_ip(&url).is_none()
        && let Some(host) = url.host_str()
    {
        builder = builder.resolve_to_addrs(host, &addrs);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(err) => return Attempt::Failed(describe(err)),
    };
    let mut headers = headers;
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let response = match client.post(url).headers(headers).body(body).send().await {
        Ok(response) => response,
        Err(err) => return Attempt::Failed(describe(err)),
    };
    let status = response.status().as_u16();
    drain(response, config.max_response_bytes).await;
    if (200..300).contains(&status) {
        Attempt::Delivered(status)
    } else {
        Attempt::Rejected(status)
    }
}

async fn resolve(url: &Url) -> Result<Vec<SocketAddr>, String> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL sin puerto".to_owned())?;
    if let Some(ip) = guard::literal_ip(url) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let host = url.host_str().ok_or_else(|| "URL sin host".to_owned())?;
    tokio::net::lookup_host((host, port))
        .await
        .map(Iterator::collect)
        .map_err(|err| format!("dns: {}", err.kind()))
}

/// Lee la respuesta hasta `max` bytes y descarta el resto sin leerlo (se cierra la conexión).
async fn drain(mut response: reqwest::Response, max: usize) {
    let mut read = 0usize;
    while read < max {
        match response.chunk().await {
            Ok(Some(chunk)) => read += chunk.len(),
            Ok(None) | Err(_) => return,
        }
    }
}

/// Texto del error sin la URL (puede llevar un token en el path o la query), con su cadena de
/// causas.
fn describe(err: reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "conexión"
    } else {
        "http"
    };
    let err = err.without_url();
    let mut parts = vec![err.to_string()];
    let mut source = std::error::Error::source(&err);
    while let Some(inner) = source {
        parts.push(inner.to_string());
        source = inner.source();
    }
    format!("{kind}: {}", parts.join(": "))
}
