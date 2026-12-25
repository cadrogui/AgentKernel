//! Configuración del proxy de egress y carga de la lista de destinos permitidos (ADR-0076 §5).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;

/// Dirección IP y puerto de escucha (`ip:puerto`; mutuamente excluyente con `AK_EGRESS_LISTEN_PORT`).
pub const ENV_LISTEN_ADDR: &str = "AK_EGRESS_LISTEN_ADDR";
/// Puerto de escucha descubriendo la IP local dentro de `AK_EGRESS_CLIENT_CIDR`
/// (mutuamente excluyente con `AK_EGRESS_LISTEN_ADDR`).
pub const ENV_LISTEN_PORT: &str = "AK_EGRESS_LISTEN_PORT";
/// Subred CIDR desde la cual se aceptan clientes (sin valor por defecto; obligatoria).
pub const ENV_CLIENT_CIDR: &str = "AK_EGRESS_CLIENT_CIDR";
/// Ruta al archivo de nombres permitidos (sin valor por defecto; obligatoria).
pub const ENV_ALLOWLIST_FILE: &str = "AK_EGRESS_ALLOWLIST_FILE";
/// Lista opcional de CIDRs permitidos para la guarda anti-SSRF (vacía por defecto; solo pruebas).
pub const ENV_ALLOW_CIDRS: &str = "AK_EGRESS_ALLOW_CIDRS";

/// Topes iniciales definidos en ADR-0076 §5 (constantes en código, sin variables para aflojarlos).
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 64;
pub const DEFAULT_MAX_CONCURRENT_PER_IP: usize = 32;
pub const DEFAULT_CONNECT_MAX_BYTES: usize = 4 * 1024;
pub const DEFAULT_CONNECT_MAX_LINES: usize = 32;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_CLIENT_HELLO_MAX_BYTES: usize = 32 * 1024;
pub const DEFAULT_CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(900);
pub const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(4000);
pub const DEFAULT_MAX_TX_BYTES: u64 = 256 * 1024 * 1024;

/// Errores de configuración al arrancar el proxy.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("falta la variable obligatoria {0}")]
    MissingEnv(&'static str),
    #[error(
        "debe definirse exactamente una de {ENV_LISTEN_ADDR} o {ENV_LISTEN_PORT} (no se definió ninguna)"
    )]
    MissingListenEnv,
    #[error("no se pueden definir {ENV_LISTEN_ADDR} y {ENV_LISTEN_PORT} a la vez")]
    ConflictingListenEnv,
    #[error("valor inválido en {name}: {value:?}")]
    InvalidEnv { name: &'static str, value: String },
    #[error("no se encontró ninguna dirección IP local perteneciente a {cidr}")]
    NoLocalAddressInCidr { cidr: IpNet },
    #[error("no se pudo leer la lista de destinos ({path}): {source}")]
    AllowlistIo {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("lista de destinos inválida en línea {line}: {reason}")]
    AllowlistFormat { line: usize, reason: &'static str },
}

/// Topes operativos del proxy. En producción siempre usa [`ProxyLimits::default()`]; los tests
/// pueden construir valores chicos a mano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyLimits {
    pub max_concurrent_connections: usize,
    pub max_concurrent_per_ip: usize,
    pub connect_max_bytes: usize,
    pub connect_max_lines: usize,
    pub connect_timeout: Duration,
    pub upstream_timeout: Duration,
    pub client_hello_max_bytes: usize,
    pub client_hello_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub max_tx_bytes: u64,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            max_concurrent_per_ip: DEFAULT_MAX_CONCURRENT_PER_IP,
            connect_max_bytes: DEFAULT_CONNECT_MAX_BYTES,
            connect_max_lines: DEFAULT_CONNECT_MAX_LINES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            upstream_timeout: DEFAULT_UPSTREAM_TIMEOUT,
            client_hello_max_bytes: DEFAULT_CLIENT_HELLO_MAX_BYTES,
            client_hello_timeout: DEFAULT_CLIENT_HELLO_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_lifetime: DEFAULT_MAX_LIFETIME,
            max_tx_bytes: DEFAULT_MAX_TX_BYTES,
        }
    }
}

/// Lista exacta de nombres de host permitidos (ASCII minúsculas LDH, sin punto final ni IPs).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowlist {
    hosts: BTreeSet<String>,
}

impl Allowlist {
    /// Construye la lista desde un archivo en disco.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::AllowlistIo {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&content)
    }

    /// Parsea el contenido de la lista: un nombre exacto por línea; líneas vacías y comentarios
    /// `#` permitidos. Cualquier otra cosa falla indicando el número de línea (base 1).
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let mut hosts = BTreeSet::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line != trimmed {
                return Err(ConfigError::AllowlistFormat {
                    line: line_no,
                    reason: "la línea no puede tener espacios al inicio ni al final",
                });
            }
            validate_allowlist_host(line).map_err(|reason| ConfigError::AllowlistFormat {
                line: line_no,
                reason,
            })?;
            hosts.insert(line.to_owned());
        }
        Ok(Self { hosts })
    }

    /// Comprueba coincidencia exacta contra un host ya normalizado a ASCII minúsculas.
    pub fn contains(&self, host_lowercase: &str) -> bool {
        self.hosts.contains(host_lowercase)
    }

    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }
}

/// Configuración completa del proxy de egress.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub client_cidr: IpNet,
    pub allowlist: Allowlist,
    /// Redes permitidas para la guarda anti-SSRF (vacía por defecto; solo pruebas herméticas).
    pub allow_cidrs: Vec<IpNet>,
    pub limits: ProxyLimits,
}

impl ProxyConfig {
    /// Carga la configuración desde las variables de entorno del proceso.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(std::env::vars())
    }

    /// Carga la configuración desde un iterador de variables (útil en tests sin tocar el entorno).
    pub fn from_vars(
        vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ConfigError> {
        let vars: BTreeMap<String, String> = vars.into_iter().collect();

        let cidr_raw = required_var(&vars, ENV_CLIENT_CIDR)?;
        let client_cidr: IpNet = cidr_raw
            .trim()
            .parse()
            .map_err(|_| ConfigError::InvalidEnv {
                name: ENV_CLIENT_CIDR,
                value: cidr_raw.to_owned(),
            })?;

        let listen_addr_raw = optional_non_empty_var(&vars, ENV_LISTEN_ADDR);
        let listen_port_raw = optional_non_empty_var(&vars, ENV_LISTEN_PORT);
        let listen_addr = match (listen_addr_raw, listen_port_raw) {
            (Some(_), Some(_)) => return Err(ConfigError::ConflictingListenEnv),
            (None, None) => return Err(ConfigError::MissingListenEnv),
            (Some(raw), None) => {
                let addr: SocketAddr = raw.trim().parse().map_err(|_| ConfigError::InvalidEnv {
                    name: ENV_LISTEN_ADDR,
                    value: raw.to_owned(),
                })?;
                if addr.ip().is_unspecified() {
                    return Err(ConfigError::InvalidEnv {
                        name: ENV_LISTEN_ADDR,
                        value: raw.to_owned(),
                    });
                }
                addr
            }
            (None, Some(raw)) => {
                let port: u16 = raw.trim().parse().map_err(|_| ConfigError::InvalidEnv {
                    name: ENV_LISTEN_PORT,
                    value: raw.to_owned(),
                })?;
                if port == 0 {
                    return Err(ConfigError::InvalidEnv {
                        name: ENV_LISTEN_PORT,
                        value: raw.to_owned(),
                    });
                }
                let local_ip = discover_local_ip_in_cidr(client_cidr)?;
                SocketAddr::new(local_ip, port)
            }
        };

        let allowlist_path = PathBuf::from(required_var(&vars, ENV_ALLOWLIST_FILE)?.trim());
        let allowlist = Allowlist::from_file(&allowlist_path)?;

        let allow_cidrs = match vars.get(ENV_ALLOW_CIDRS) {
            Some(raw) => parse_cidrs(raw).ok_or_else(|| ConfigError::InvalidEnv {
                name: ENV_ALLOW_CIDRS,
                value: raw.clone(),
            })?,
            None => Vec::new(),
        };

        Ok(Self {
            listen_addr,
            client_cidr,
            allowlist,
            allow_cidrs,
            limits: ProxyLimits::default(),
        })
    }
}

fn optional_non_empty_var<'a>(
    vars: &'a BTreeMap<String, String>,
    name: &'static str,
) -> Option<&'a str> {
    vars.get(name)
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
}

/// Descubre la dirección IP local de la interfaz que pertenece a `cidr` consultando la tabla de
/// rutas del sistema mediante `UdpSocket::connect` (no envía ningún paquete por red ni usa `unsafe`).
pub fn discover_local_ip_in_cidr(cidr: IpNet) -> Result<IpAddr, ConfigError> {
    let (bind_addr, probe_ip) = match cidr {
        IpNet::V4(net) => {
            let probe = net.hosts().next().unwrap_or_else(|| net.addr());
            (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                IpAddr::V4(probe),
            )
        }
        IpNet::V6(net) => {
            let probe = net.hosts().next().unwrap_or_else(|| net.addr());
            (
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                IpAddr::V6(probe),
            )
        }
    };

    let socket =
        UdpSocket::bind(bind_addr).map_err(|_| ConfigError::NoLocalAddressInCidr { cidr })?;
    socket
        .connect(SocketAddr::new(probe_ip, 9))
        .map_err(|_| ConfigError::NoLocalAddressInCidr { cidr })?;
    let local_ip = socket
        .local_addr()
        .map_err(|_| ConfigError::NoLocalAddressInCidr { cidr })?
        .ip();
    if local_ip.is_unspecified() || !cidr.contains(&local_ip) {
        return Err(ConfigError::NoLocalAddressInCidr { cidr });
    }
    Ok(local_ip)
}

fn required_var<'a>(
    vars: &'a BTreeMap<String, String>,
    name: &'static str,
) -> Result<&'a str, ConfigError> {
    match vars.get(name) {
        Some(v) if !v.trim().is_empty() => Ok(v.as_str()),
        _ => Err(ConfigError::MissingEnv(name)),
    }
}

/// Parsea CIDRs separados por coma; una IP sola vale como `/32` o `/128`. Vacío: ninguno.
pub fn parse_cidrs(raw: &str) -> Option<Vec<IpNet>> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

/// Valida un nombre de host de la lista: ASCII minúsculas, etiquetas LDH (`[a-z0-9-]`), al menos
/// dos etiquetas, sin punto final ni inicial, sin IP literal.
pub fn validate_allowlist_host(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("longitud de nombre fuera de rango (1..=253)");
    }
    if host.ends_with('.') {
        return Err("no se admite punto final");
    }
    if host.starts_with('.') {
        return Err("no se admite punto inicial");
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err("no se admiten direcciones IP literales");
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("solo se admiten minúsculas ASCII");
    }
    validate_ldh_labels(host)
}

/// Valida un nombre de host en `CONNECT` o SNI (admite mayúsculas ASCII que luego se normalizan,
/// pero rechaza punto final, IPs literales y caracteres fuera de LDH).
pub fn validate_request_host(host: &str) -> Result<String, &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("longitud de nombre fuera de rango (1..=253)");
    }
    if host.ends_with('.') {
        return Err("no se admite punto final");
    }
    if host.starts_with('.') {
        return Err("no se admite punto inicial");
    }
    if host.starts_with('[') || host.ends_with(']') || host.parse::<IpAddr>().is_ok() {
        return Err("no se admiten direcciones IP literales");
    }
    let lowered = host.to_ascii_lowercase();
    validate_ldh_labels(&lowered)?;
    Ok(lowered)
}

fn validate_ldh_labels(lowered: &str) -> Result<(), &'static str> {
    let mut count = 0usize;
    let mut last_starts_with_letter = false;
    for label in lowered.split('.') {
        count += 1;
        if label.is_empty() || label.len() > 63 {
            return Err("etiqueta vacía o mayor a 63 bytes");
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err("una etiqueta no puede empezar ni terminar con guion");
        }
        if !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err("carácter no permitido en el nombre de host");
        }
        last_starts_with_letter = bytes[0].is_ascii_lowercase();
    }
    if count < 2 {
        return Err("el nombre debe tener al menos dos etiquetas");
    }
    if !last_starts_with_letter {
        return Err("la última etiqueta debe empezar con una letra ASCII");
    }
    Ok(())
}
