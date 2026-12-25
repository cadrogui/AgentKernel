//! Registro JSON acotado de metadatos por conexión (ADR-0076 §5).
//!
//! Emite una sola línea JSON por conexión al cerrarla y una línea de arranque (avisando si hay
//! `allow_cidrs` configuradas). Nunca registra rutas, cabeceras ni contenido del túnel.

use std::io::Write;
use std::net::SocketAddr;

use chrono::{SecondsFormat, Utc};
use ipnet::IpNet;
use serde::Serialize;

/// Longitud máxima del campo `host` en el registro (coincide con el máximo DNS).
pub const MAX_LOGGED_HOST_LEN: usize = 253;

/// Destino de líneas de registro JSON (stdout en producción; capturable en tests).
pub trait LogSink: Send + Sync + 'static {
    fn emit_line(&self, line: &str);
}

/// Emisor por defecto: escribe cada línea JSON en stdout.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdoutLogSink;

impl LogSink for StdoutLogSink {
    fn emit_line(&self, line: &str) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{line}");
    }
}

/// Evento de arranque del proxy.
#[derive(Debug, Clone, Serialize)]
pub struct StartupLog {
    pub ts: String,
    pub event: &'static str,
    pub listen: String,
    pub client_cidr: String,
    pub allowlist_count: usize,
    pub allow_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<&'static str>,
}

/// Evento de cierre de una conexión (una sola línea por conexión).
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionLog {
    pub ts: String,
    pub event: &'static str,
    pub src: String,
    pub host: String,
    pub port: u16,
    pub outcome: &'static str,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: u64,
    /// Cantidad de rechazos omitidos por el freno de registro antes de emitir esta línea.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<u64>,
}

/// Emite el registro de arranque. Si `allow_cidrs` no está vacía, incluye advertencia explícita.
pub fn emit_startup(
    sink: &dyn LogSink,
    listen: SocketAddr,
    client_cidr: IpNet,
    allowlist_count: usize,
    allow_cidrs: &[IpNet],
) {
    let entry = StartupLog {
        ts: now_rfc3339(),
        event: "startup",
        listen: listen.to_string(),
        client_cidr: client_cidr.to_string(),
        allowlist_count,
        allow_cidrs: allow_cidrs.iter().map(ToString::to_string).collect(),
        warning: if allow_cidrs.is_empty() {
            None
        } else {
            Some("allow_cidrs_active")
        },
    };
    if let Ok(line) = serde_json::to_string(&entry) {
        sink.emit_line(&line);
    }
}

/// Emite el registro de cierre de conexión con el nombre pedido acotado y saneado.
#[allow(clippy::too_many_arguments)]
pub fn emit_connection(
    sink: &dyn LogSink,
    src: SocketAddr,
    host: Option<&str>,
    port: Option<u16>,
    outcome: &'static str,
    bytes_tx: u64,
    bytes_rx: u64,
    duration_ms: u64,
) {
    emit_connection_with_suppressed(
        sink,
        src,
        host,
        port,
        outcome,
        bytes_tx,
        bytes_rx,
        duration_ms,
        None,
    );
}

/// Emite el registro de cierre de conexión incluyendo opcionalmente el conteo de eventos omitidos.
#[allow(clippy::too_many_arguments)]
pub fn emit_connection_with_suppressed(
    sink: &dyn LogSink,
    src: SocketAddr,
    host: Option<&str>,
    port: Option<u16>,
    outcome: &'static str,
    bytes_tx: u64,
    bytes_rx: u64,
    duration_ms: u64,
    suppressed: Option<u64>,
) {
    let entry = ConnectionLog {
        ts: now_rfc3339(),
        event: "connection",
        src: src.to_string(),
        host: host.map(sanitize_host).unwrap_or_default(),
        port: port.unwrap_or(0),
        outcome,
        bytes_tx,
        bytes_rx,
        duration_ms,
        suppressed: suppressed.filter(|&n| n > 0),
    };
    if let Ok(line) = serde_json::to_string(&entry) {
        sink.emit_line(&line);
    }
}

/// Sanea y acota el nombre pedido por el cliente antes de escribirlo al log:
/// deja pasar solo caracteres propios de un nombre de host o IP literal (`[A-Za-z0-9.:\-\[\]]`),
/// reemplaza el resto por `?` y trunca a 253 bytes.
pub fn sanitize_host(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOGGED_HOST_LEN));
    for ch in raw.chars() {
        if out.len() >= MAX_LOGGED_HOST_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '[' | ']') {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}
