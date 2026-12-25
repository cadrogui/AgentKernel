#![forbid(unsafe_code)]
//! Proxy de egress endurecido para el sandbox de AgentKernel (ADR-0076 §5).
//!
//! Solo admite `CONNECT <host>:443` hacia nombres exactos de una lista en archivo, verifica todas
//! las direcciones resueltas con [`ak_net_guard`], reensambla y valida el primer `ClientHello` de
//! TLS sin terminar TLS antes de abrir conexión al destino, conecta a una dirección ya verificada
//! sin volver a resolver, aplica topes duros y registra una sola línea JSON de metadatos por
//! conexión.

pub mod config;
pub mod connect;
pub mod log;
pub mod proxy;
pub mod tls;

pub use config::{
    Allowlist, ConfigError, ENV_ALLOW_CIDRS, ENV_ALLOWLIST_FILE, ENV_CLIENT_CIDR, ENV_LISTEN_ADDR,
    ENV_LISTEN_PORT, ProxyConfig, ProxyLimits, discover_local_ip_in_cidr,
};
pub use log::{ConnectionLog, LogSink, StartupLog, StdoutLogSink, sanitize_host};
pub use proxy::{
    DEFAULT_MAX_DNS_CONCURRENCY, DnsBusyError, ProxyError, SystemConnector, UpstreamConnector,
    serve, serve_on,
};
pub use tls::{ClientHelloInfo, ClientHelloReader, FeedStatus, TlsHelloError, parse_client_hello};
