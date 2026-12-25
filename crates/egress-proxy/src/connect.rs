//! Análisis y validación estricta de cabeceras `CONNECT` (ADR-0076 §5).

use crate::config::{Allowlist, validate_request_host};

/// Puerto único permitido por el proxy (HTTPS).
pub const ALLOWED_PORT: u16 = 443;

/// Pedido `CONNECT` ya validado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    /// Host normalizado a minúsculas ASCII y verificado en la lista.
    pub host: String,
    pub port: u16,
}

/// Motivo de rechazo de una cabecera `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRejection {
    pub outcome: &'static str,
    pub requested_host: Option<String>,
    pub requested_port: Option<u16>,
}

/// Parsea y valida el bloque de cabecera HTTP (sin incluir el delimitador `\r\n\r\n`).
///
/// Orden de validación según ADR-0076 §5:
/// 1. Sintaxis de la línea de pedido, tope de líneas, método `CONNECT`, versión HTTP/1.x.
/// 2. Puerto exacto `443`, host válido y presente en `allowlist`.
/// 3. Rechazo de `Content-Length` y `Transfer-Encoding`.
/// 4. Si viene `Host`, debe coincidir con el destino del `CONNECT`.
pub fn parse_connect_request(
    header_bytes: &[u8],
    max_lines: usize,
    allowlist: &Allowlist,
) -> Result<ConnectRequest, ConnectRejection> {
    let text = std::str::from_utf8(header_bytes).map_err(|_| ConnectRejection {
        outcome: "connect_malformed",
        requested_host: None,
        requested_port: None,
    })?;

    let lines: Vec<&str> = text.split("\r\n").collect();
    if lines.is_empty() || lines.len() > max_lines {
        return Err(ConnectRejection {
            outcome: "connect_too_many_lines",
            requested_host: None,
            requested_port: None,
        });
    }

    let request_line = lines[0];
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ConnectRejection {
            outcome: "connect_malformed",
            requested_host: None,
            requested_port: None,
        });
    };

    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ConnectRejection {
            outcome: "connect_malformed",
            requested_host: Some(extract_raw_host(target)),
            requested_port: extract_raw_port(target),
        });
    }

    if method != "CONNECT" {
        return Err(ConnectRejection {
            outcome: "denied_method",
            requested_host: Some(extract_raw_host(target)),
            requested_port: extract_raw_port(target),
        });
    }

    let (raw_host, raw_port) = split_authority(target).ok_or_else(|| ConnectRejection {
        outcome: "denied_host",
        requested_host: Some(extract_raw_host(target)),
        requested_port: None,
    })?;

    let port: u16 = if raw_port.bytes().all(|b| b.is_ascii_digit()) {
        raw_port.parse().map_err(|_| ConnectRejection {
            outcome: "denied_port",
            requested_host: Some(extract_raw_host(target)),
            requested_port: None,
        })?
    } else {
        return Err(ConnectRejection {
            outcome: "denied_port",
            requested_host: Some(extract_raw_host(target)),
            requested_port: None,
        });
    };

    if port != ALLOWED_PORT || raw_port != "443" {
        return Err(ConnectRejection {
            outcome: "denied_port",
            requested_host: Some(extract_raw_host(target)),
            requested_port: Some(port),
        });
    }

    let host = validate_request_host(raw_host).map_err(|_| ConnectRejection {
        outcome: "denied_host",
        requested_host: Some(extract_raw_host(target)),
        requested_port: Some(port),
    })?;

    if !allowlist.contains(&host) {
        return Err(ConnectRejection {
            outcome: "denied_host",
            requested_host: Some(host.clone()),
            requested_port: Some(port),
        });
    }

    let mut seen_host_header = false;
    for &line in &lines[1..] {
        if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
            return Err(ConnectRejection {
                outcome: "connect_malformed",
                requested_host: Some(host),
                requested_port: Some(port),
            });
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ConnectRejection {
                outcome: "connect_malformed",
                requested_host: Some(host),
                requested_port: Some(port),
            });
        };
        if name.is_empty() || !name.bytes().all(is_header_token_byte) {
            return Err(ConnectRejection {
                outcome: "connect_malformed",
                requested_host: Some(host),
                requested_port: Some(port),
            });
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ConnectRejection {
                outcome: "connect_malformed",
                requested_host: Some(host),
                requested_port: Some(port),
            });
        }

        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(ConnectRejection {
                outcome: "denied_header",
                requested_host: Some(host),
                requested_port: Some(port),
            });
        }

        if name.eq_ignore_ascii_case("host") {
            if seen_host_header {
                return Err(ConnectRejection {
                    outcome: "denied_host",
                    requested_host: Some(host),
                    requested_port: Some(port),
                });
            }
            seen_host_header = true;
            let trimmed = value.trim_matches([' ', '\t']);
            if !host_header_matches(trimmed, &host) {
                return Err(ConnectRejection {
                    outcome: "denied_host",
                    requested_host: Some(host),
                    requested_port: Some(port),
                });
            }
        }
    }

    Ok(ConnectRequest { host, port })
}

fn split_authority(target: &str) -> Option<(&str, &str)> {
    // IPv6 literal entre corchetes: `[::1]:443` -> host `[::1]`, port `443` (luego rechazado).
    if let Some(rest) = target.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &target[..=close + 1];
        let after = &rest[close + 1..];
        let port = after.strip_prefix(':')?;
        return Some((host, port));
    }
    let (host, port) = target.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host, port))
}

fn host_header_matches(header_value: &str, expected_host: &str) -> bool {
    let (raw_host, port_opt) = if let Some((h, p)) = split_authority(header_value) {
        (h, Some(p))
    } else {
        (header_value, None)
    };
    if let Some(p) = port_opt
        && p != "443"
    {
        return false;
    }
    match validate_request_host(raw_host) {
        Ok(normalized) => normalized == expected_host,
        Err(_) => false,
    }
}

/// Extrae únicamente el componente de host de `target` para el registro de rechazos,
/// eliminando esquema, credenciales (`userinfo@`), ruta, parámetros y fragmento.
/// Un destino en origin-form (`/ruta`) no contiene host y devuelve cadena vacía.
fn extract_raw_host(target: &str) -> String {
    if target.starts_with('/') {
        return String::new();
    }
    let rest = target
        .split_once("://")
        .map_or(target, |(_, after_scheme)| after_scheme);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after_at)| after_at);
    let host = split_authority(hostport).map_or(hostport, |(h, _)| h);
    host.to_owned()
}

fn extract_raw_port(target: &str) -> Option<u16> {
    if target.starts_with('/') {
        return None;
    }
    let (scheme, rest) = match target.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, target),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after_at)| after_at);
    if let Some((_, port)) = split_authority(hostport) {
        return port.parse().ok();
    }
    if let Some(scheme) = scheme {
        if scheme.eq_ignore_ascii_case("http") {
            return Some(80);
        }
        if scheme.eq_ignore_ascii_case("https") {
            return Some(443);
        }
    }
    None
}

fn is_header_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Busca el fin de cabeceras `\r\n\r\n` y devuelve el índice del primer byte del delimitador.
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
