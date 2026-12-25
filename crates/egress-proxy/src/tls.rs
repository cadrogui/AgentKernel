//! Lector puro del `ClientHello` de TLS sin terminar TLS (ADR-0076 §5).
//!
//! Opera solo sobre slices de bytes, reensamblando lecturas TCP y registros `TLSPlaintext`
//! consecutivos hasta completar el primer mensaje `ClientHello`. No entra en pánico con ninguna
//! entrada.

use crate::config::validate_request_host;

/// Tipo de contenido TLS para Handshake (RFC 8446 §5.1).
pub const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// Tipo de mensaje Handshake para `ClientHello` (RFC 8446 §4.1.2).
pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// Longitud máxima de un registro `TLSPlaintext` (RFC 8446 §5.1: 2^14 bytes).
pub const TLS_MAX_RECORD_LEN: usize = 16_384;
/// Rango permitido para `legacy_record_version` (SSL 3.0..TLS 1.2).
pub const TLS_MIN_RECORD_VERSION: u16 = 0x0300;
pub const TLS_MAX_RECORD_VERSION: u16 = 0x0303;
/// Rango permitido para `ClientHello.legacy_version` (TLS 1.0..TLS 1.2; excluye SSL 3.0).
pub const TLS_MIN_CLIENT_VERSION: u16 = 0x0301;
pub const TLS_MAX_CLIENT_VERSION: u16 = 0x0303;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Códigos de extensión ECH y borradores previos / ESNI prohibidos (ADR-0076 §5).
pub fn is_forbidden_ech_extension(ext_type: u16) -> bool {
    matches!(ext_type, 0xfe0d | 0xfd00 | 0xffce | 0xfe08..=0xfe0c)
}

/// Información extraída del primer `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Nombre de servidor (SNI) normalizado a minúsculas ASCII.
    pub sni: String,
    /// Protocolos ALPN ofrecidos, si la extensión estuvo presente.
    pub alpn: Vec<String>,
}

/// Error de validación o encuadre del `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TlsHelloError {
    #[error("tipo de registro TLS no permitido: 0x{0:02x}")]
    InvalidRecordType(u8),
    #[error("versión de registro TLS fuera de rango: 0x{0:04x}")]
    InvalidRecordVersion(u16),
    #[error("versión legacy_version del ClientHello fuera de rango (0x0301..=0x0303): 0x{0:04x}")]
    InvalidClientVersion(u16),
    #[error("longitud de registro TLS fuera de rango (1..=16384): {0}")]
    InvalidRecordLength(usize),
    #[error("el primer mensaje handshake no es ClientHello: 0x{0:02x}")]
    NotClientHello(u8),
    #[error("el ClientHello supera el tope permitido")]
    TooLarge,
    #[error("bytes sobrantes detrás del ClientHello en el último registro")]
    TrailingBytes,
    #[error("ClientHello malformado: {0}")]
    Malformed(&'static str),
    #[error("falta la extensión SNI (server_name)")]
    SniMissing,
    #[error("extensión SNI duplicada")]
    DuplicateSniExtension,
    #[error("extensión TLS duplicada: 0x{0:04x}")]
    DuplicateExtension(u16),
    #[error("la extensión SNI debe contener exactamente una entrada")]
    MultipleSniEntries,
    #[error("entrada SNI inválida: {0}")]
    InvalidSni(&'static str),
    #[error("extensión ECH/ESNI prohibida: 0x{0:04x}")]
    EchForbidden(u16),
    #[error("protocolo ALPN no permitido")]
    AlpnNotAllowed,
    #[error("ClientHello incompleto")]
    Incomplete,
}

/// Resultado incremental de alimentar bytes a [`ClientHelloReader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedStatus {
    /// Faltan bytes para completar el primer `ClientHello`.
    NeedMore,
    /// Primer `ClientHello` completado y validado; `consumed` es el fin exacto del último registro
    /// dentro del buffer acumulado.
    Complete {
        info: ClientHelloInfo,
        consumed: usize,
    },
}

/// Reensamblador incremental de registros TLS para el primer `ClientHello`.
#[derive(Debug, Clone)]
pub struct ClientHelloReader {
    max_handshake_bytes: usize,
    /// Bytes crudos acumulados tal cual llegaron del cliente.
    raw: Vec<u8>,
    /// Posición de análisis de registros dentro de `raw`.
    parse_pos: usize,
    /// Payload reensamblado de los registros Handshake consecutivos.
    handshake: Vec<u8>,
    /// Longitud total esperada del mensaje Handshake (`4 + uint24`), cuando ya se leyeron 4 bytes.
    expected_handshake_len: Option<usize>,
    /// Resultado final si ya terminó.
    done: bool,
}

impl ClientHelloReader {
    pub fn new(max_handshake_bytes: usize) -> Self {
        Self {
            max_handshake_bytes,
            raw: Vec::new(),
            parse_pos: 0,
            handshake: Vec::new(),
            expected_handshake_len: None,
            done: false,
        }
    }

    /// Devuelve todos los bytes crudos recibidos hasta ahora (para reenviarlos intactos al destino).
    pub fn into_raw_bytes(self) -> Vec<u8> {
        self.raw
    }

    /// Alimenta un fragmento arbitrario de bytes leídos del socket.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<FeedStatus, TlsHelloError> {
        if self.done {
            return Err(TlsHelloError::TrailingBytes);
        }
        // Tope defensivo sobre bytes crudos para evitar amplificación con registros de 1 byte.
        let max_raw = self
            .max_handshake_bytes
            .saturating_mul(6)
            .saturating_add(64);
        if self.raw.len().saturating_add(chunk.len()) > max_raw {
            return Err(TlsHelloError::TooLarge);
        }
        self.raw.extend_from_slice(chunk);

        loop {
            let available = self.raw.len().saturating_sub(self.parse_pos);
            if available < 5 {
                return Ok(FeedStatus::NeedMore);
            }
            let header = &self.raw[self.parse_pos..self.parse_pos + 5];
            let content_type = header[0];
            if content_type != TLS_CONTENT_TYPE_HANDSHAKE {
                return Err(TlsHelloError::InvalidRecordType(content_type));
            }
            let version = u16::from_be_bytes([header[1], header[2]]);
            if !(TLS_MIN_RECORD_VERSION..=TLS_MAX_RECORD_VERSION).contains(&version) {
                return Err(TlsHelloError::InvalidRecordVersion(version));
            }
            let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if record_len == 0 || record_len > TLS_MAX_RECORD_LEN {
                return Err(TlsHelloError::InvalidRecordLength(record_len));
            }
            if self.handshake.len().saturating_add(record_len) > self.max_handshake_bytes {
                return Err(TlsHelloError::TooLarge);
            }

            let record_total = 5 + record_len;
            if available < record_total {
                return Ok(FeedStatus::NeedMore);
            }

            let payload_start = self.parse_pos + 5;
            let payload_end = payload_start + record_len;
            self.handshake
                .extend_from_slice(&self.raw[payload_start..payload_end]);
            self.parse_pos = payload_end;

            if self.expected_handshake_len.is_none() && self.handshake.len() >= 4 {
                let hs_type = self.handshake[0];
                if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
                    return Err(TlsHelloError::NotClientHello(hs_type));
                }
                let ch_len = usize::from(self.handshake[1]) << 16
                    | usize::from(self.handshake[2]) << 8
                    | usize::from(self.handshake[3]);
                let total = 4usize.saturating_add(ch_len);
                if total > self.max_handshake_bytes {
                    return Err(TlsHelloError::TooLarge);
                }
                self.expected_handshake_len = Some(total);
            }

            if let Some(expected) = self.expected_handshake_len {
                if self.handshake.len() > expected {
                    return Err(TlsHelloError::TrailingBytes);
                }
                if self.handshake.len() == expected {
                    self.done = true;
                    let info = parse_client_hello_body(&self.handshake[4..])?;
                    return Ok(FeedStatus::Complete {
                        info,
                        consumed: self.parse_pos,
                    });
                }
            }
        }
    }
}

/// Parsea un `ClientHello` completo contenido en uno o más registros TLS, rechazando bytes
/// sobrantes al final.
pub fn parse_client_hello(
    bytes: &[u8],
    max_handshake_bytes: usize,
) -> Result<ClientHelloInfo, TlsHelloError> {
    let mut reader = ClientHelloReader::new(max_handshake_bytes);
    match reader.feed(bytes)? {
        FeedStatus::NeedMore => Err(TlsHelloError::Incomplete),
        FeedStatus::Complete { info, consumed } => {
            if consumed != bytes.len() {
                return Err(TlsHelloError::TrailingBytes);
            }
            Ok(info)
        }
    }
}

/// Cursor de solo lectura con verificación estricta de límites (sin pánicos).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self, err: &'static str) -> Result<u8, TlsHelloError> {
        let byte = *self
            .buf
            .get(self.pos)
            .ok_or(TlsHelloError::Malformed(err))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u16(&mut self, err: &'static str) -> Result<u16, TlsHelloError> {
        let slice = self.read_exact(2, err)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn read_exact(&mut self, len: usize, err: &'static str) -> Result<&'a [u8], TlsHelloError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(TlsHelloError::Malformed(err))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(TlsHelloError::Malformed(err))?;
        self.pos = end;
        Ok(slice)
    }
}

/// Analiza el cuerpo del mensaje `ClientHello` (después de los 4 bytes de cabecera Handshake).
fn parse_client_hello_body(body: &[u8]) -> Result<ClientHelloInfo, TlsHelloError> {
    let mut cur = Cursor::new(body);

    // legacy_version (2) + random (32)
    let legacy_version = cur.read_u16("falta legacy_version")?;
    if !(TLS_MIN_CLIENT_VERSION..=TLS_MAX_CLIENT_VERSION).contains(&legacy_version) {
        return Err(TlsHelloError::InvalidClientVersion(legacy_version));
    }
    let _random = cur.read_exact(32, "falta random")?;

    // legacy_session_id <0..32>
    let session_id_len = usize::from(cur.read_u8("falta longitud de session_id")?);
    if session_id_len > 32 {
        return Err(TlsHelloError::Malformed("session_id mayor a 32 bytes"));
    }
    let _session_id = cur.read_exact(session_id_len, "session_id truncado")?;

    // cipher_suites <2..2^16-2>, múltiplo de 2
    let cipher_suites_len = usize::from(cur.read_u16("falta longitud de cipher_suites")?);
    if cipher_suites_len < 2 || !cipher_suites_len.is_multiple_of(2) {
        return Err(TlsHelloError::Malformed(
            "longitud de cipher_suites inválida",
        ));
    }
    let _cipher_suites = cur.read_exact(cipher_suites_len, "cipher_suites truncado")?;

    // legacy_compression_methods <1..2^8-1>
    let comp_len = usize::from(cur.read_u8("falta longitud de compression_methods")?);
    if comp_len == 0 {
        return Err(TlsHelloError::Malformed("compression_methods vacío"));
    }
    let _comp = cur.read_exact(comp_len, "compression_methods truncado")?;

    // Sin bloque de extensiones => falta SNI.
    if cur.remaining() == 0 {
        return Err(TlsHelloError::SniMissing);
    }

    let extensions_len = usize::from(cur.read_u16("falta longitud de extensiones")?);
    if cur.remaining() != extensions_len {
        return Err(TlsHelloError::Malformed(
            "la longitud de extensiones no cierra exacta con el ClientHello",
        ));
    }

    let ext_bytes = cur.read_exact(extensions_len, "extensiones truncadas")?;
    let mut ext_cur = Cursor::new(ext_bytes);

    let mut sni: Option<String> = None;
    let mut alpn: Vec<String> = Vec::new();
    // Mapa de bits en pila (65536 bits = 8 KiB, O(1), cero asignaciones en heap) para rechazar
    // cualquier tipo de extensión repetido (RFC 5246 §7.4.1.4 y RFC 8446 §4.2).
    let mut seen_exts = [0u64; 1024];

    while ext_cur.remaining() > 0 {
        let ext_type = ext_cur.read_u16("cabecera de extensión truncada")?;
        let ext_len = usize::from(ext_cur.read_u16("longitud de extensión truncada")?);
        let ext_data = ext_cur.read_exact(ext_len, "datos de extensión truncados")?;

        if is_forbidden_ech_extension(ext_type) {
            return Err(TlsHelloError::EchForbidden(ext_type));
        }

        let word = usize::from(ext_type >> 6);
        let bit = 1u64 << (ext_type & 63);
        if (seen_exts[word] & bit) != 0 {
            if ext_type == EXT_SERVER_NAME {
                return Err(TlsHelloError::DuplicateSniExtension);
            }
            return Err(TlsHelloError::DuplicateExtension(ext_type));
        }
        seen_exts[word] |= bit;

        match ext_type {
            EXT_SERVER_NAME => {
                sni = Some(parse_sni_extension(ext_data)?);
            }
            EXT_ALPN => {
                alpn = parse_alpn_extension(ext_data)?;
            }
            // Extensiones desconocidas (GREASE, relleno, key_share, etc.) se ignoran siempre.
            _ => {}
        }
    }

    let sni = sni.ok_or(TlsHelloError::SniMissing)?;
    Ok(ClientHelloInfo { sni, alpn })
}

fn parse_sni_extension(data: &[u8]) -> Result<String, TlsHelloError> {
    let mut cur = Cursor::new(data);
    let list_len = usize::from(cur.read_u16("falta longitud de ServerNameList")?);
    if list_len == 0 || cur.remaining() != list_len {
        return Err(TlsHelloError::Malformed(
            "longitud de ServerNameList inconsistente",
        ));
    }

    let name_type = cur.read_u8("falta NameType en SNI")?;
    let name_len = usize::from(cur.read_u16("falta longitud de HostName en SNI")?);
    let name_bytes = cur.read_exact(name_len, "HostName en SNI truncado")?;

    if cur.remaining() != 0 {
        return Err(TlsHelloError::MultipleSniEntries);
    }
    if name_type != SNI_NAME_TYPE_HOST_NAME {
        return Err(TlsHelloError::InvalidSni("NameType distinto de host_name"));
    }
    let name_str =
        std::str::from_utf8(name_bytes).map_err(|_| TlsHelloError::InvalidSni("no es UTF-8"))?;
    validate_request_host(name_str).map_err(TlsHelloError::InvalidSni)
}

fn parse_alpn_extension(data: &[u8]) -> Result<Vec<String>, TlsHelloError> {
    let mut cur = Cursor::new(data);
    let list_len = usize::from(cur.read_u16("falta longitud de ProtocolNameList")?);
    if list_len == 0 || cur.remaining() != list_len {
        return Err(TlsHelloError::Malformed(
            "longitud de ProtocolNameList inconsistente",
        ));
    }

    let mut protocols = Vec::new();
    while cur.remaining() > 0 {
        let proto_len = usize::from(cur.read_u8("falta longitud de protocolo ALPN")?);
        if proto_len == 0 {
            return Err(TlsHelloError::Malformed("protocolo ALPN vacío"));
        }
        let proto = cur.read_exact(proto_len, "protocolo ALPN truncado")?;
        match proto {
            b"h2" => protocols.push("h2".to_owned()),
            b"http/1.1" => protocols.push("http/1.1".to_owned()),
            _ => return Err(TlsHelloError::AlpnNotAllowed),
        }
    }
    Ok(protocols)
}
