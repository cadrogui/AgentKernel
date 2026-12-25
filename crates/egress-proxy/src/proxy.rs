//! Bucle del servidor, gestión de conexiones y túnel bidireccional (ADR-0076 §5).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::config::ProxyConfig;
use crate::connect::{find_header_end, parse_connect_request};
use crate::log::{
    LogSink, StdoutLogSink, emit_connection, emit_connection_with_suppressed, emit_startup,
};
use crate::tls::{ClientHelloInfo, ClientHelloReader, FeedStatus, TlsHelloError};

const RESP_200: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
const RESP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Tope de resoluciones DNS simultáneas en [`SystemConnector`].
pub const DEFAULT_MAX_DNS_CONCURRENCY: usize = 16;

/// Intervalo mínimo entre líneas de registro para rechazos en la aceptación.
const REJECTION_LOG_INTERVAL: Duration = Duration::from_secs(1);
/// Tope de claves simultáneas en el freno de registro de rechazos.
const MAX_RATE_LIMITER_KEYS: usize = 256;

/// Error devuelto por el conector cuando no hay permisos disponibles para resolver DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsBusyError;

impl fmt::Display for DnsBusyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("resolvedor DNS ocupado (sin permisos disponibles)")
    }
}

impl std::error::Error for DnsBusyError {}

fn is_dns_busy(err: &io::Error) -> bool {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<DnsBusyError>())
        .is_some()
}

/// Error al arrancar o aceptar conexiones en el servidor del proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("la dirección de escucha no puede ser sin especificar ({0})")]
    UnspecifiedListenAddr(SocketAddr),
    #[error("no se pudo enlazar {addr}: {source}")]
    Bind { addr: SocketAddr, source: io::Error },
}

/// Rasgo inyectable para resolución de nombres y conexión TCP al destino.
///
/// En producción [`SystemConnector`] resuelve con el sistema y conecta a `addr` (puerto 443).
/// En tests permite inyectar direcciones/puertos locales en `127.0.0.1` y contar llamadas sin
/// DNS real.
pub trait UpstreamConnector: Send + Sync + 'static {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>>;

    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>>;
}

/// Implementación real de [`UpstreamConnector`] usando el resolvedor del sistema y `TcpStream`,
/// con semáforo acotado cuyo permiso viaja dentro de la tarea bloqueante.
#[derive(Debug, Clone)]
pub struct SystemConnector {
    dns_semaphore: Arc<Semaphore>,
}

impl Default for SystemConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemConnector {
    pub fn new() -> Self {
        Self::with_max_dns_concurrency(DEFAULT_MAX_DNS_CONCURRENCY)
    }

    pub fn with_max_dns_concurrency(max_concurrent_dns: usize) -> Self {
        Self {
            dns_semaphore: Arc::new(Semaphore::new(max_concurrent_dns)),
        }
    }

    /// Toma un permiso del semáforo DNS sin encolar y lo mueve dentro de `spawn_blocking`
    /// para que solo se libere cuando la operación bloqueante realmente termine.
    pub async fn run_dns_blocking<F>(&self, f: F) -> io::Result<Vec<SocketAddr>>
    where
        F: FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
    {
        let permit = Arc::clone(&self.dns_semaphore)
            .try_acquire_owned()
            .map_err(|_| io::Error::other(DnsBusyError))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|err| io::Error::other(format!("tarea de resolución cancelada: {err}")))?
    }
}

impl UpstreamConnector for SystemConnector {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        let host = host.to_owned();
        Box::pin(async move {
            self.run_dns_blocking(move || {
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|iter| iter.collect())
            })
            .await
        })
    }

    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        Box::pin(async move { TcpStream::connect(addr).await })
    }
}

/// Arranca el proxy en `config.listen_addr` con [`SystemConnector`] y salida JSON en stdout.
pub async fn serve(
    config: ProxyConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), ProxyError> {
    if config.listen_addr.ip().is_unspecified() {
        return Err(ProxyError::UnspecifiedListenAddr(config.listen_addr));
    }
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|source| ProxyError::Bind {
            addr: config.listen_addr,
            source,
        })?;
    serve_on(
        listener,
        config,
        Arc::new(SystemConnector::new()),
        Arc::new(StdoutLogSink),
        shutdown,
    )
    .await;
    Ok(())
}

/// Corre el proxy sobre un [`TcpListener`] ya enlazado, con conector y destino de logs inyectables.
pub async fn serve_on<C: UpstreamConnector, L: LogSink>(
    listener: TcpListener,
    config: ProxyConfig,
    connector: Arc<C>,
    log_sink: Arc<L>,
    shutdown: impl Future<Output = ()>,
) {
    let local_addr = listener.local_addr().unwrap_or(config.listen_addr);
    emit_startup(
        log_sink.as_ref(),
        local_addr,
        config.client_cidr,
        config.allowlist.len(),
        &config.allow_cidrs,
    );

    let config = Arc::new(config);
    let tracker = Arc::new(ConnectionTracker::new(
        config.limits.max_concurrent_connections,
        config.limits.max_concurrent_per_ip,
    ));
    let mut rejection_limiter = RejectionRateLimiter::new();

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };

                // Paso 1: comprobar origen y tomar permiso ANTES de crear la tarea.
                if !config.client_cidr.contains(&peer_addr.ip()) {
                    drop(stream);
                    if let Some(suppressed) =
                        rejection_limiter.record(peer_addr.ip(), "denied_client", Instant::now())
                    {
                        emit_connection_with_suppressed(
                            log_sink.as_ref(),
                            peer_addr,
                            None,
                            None,
                            "denied_client",
                            0,
                            0,
                            0,
                            Some(suppressed),
                        );
                    }
                    continue;
                }

                let permit = match tracker.try_acquire(peer_addr.ip()) {
                    Ok(permit) => permit,
                    Err(err) => {
                        drop(stream);
                        let outcome = match err {
                            PermitError::GlobalLimit => "limit_connections",
                            PermitError::PerIpLimit => "limit_per_ip",
                        };
                        if let Some(suppressed) =
                            rejection_limiter.record(peer_addr.ip(), outcome, Instant::now())
                        {
                            emit_connection_with_suppressed(
                                log_sink.as_ref(),
                                peer_addr,
                                None,
                                None,
                                outcome,
                                0,
                                0,
                                0,
                                Some(suppressed),
                            );
                        }
                        continue;
                    }
                };

                let config = Arc::clone(&config);
                let connector = Arc::clone(&connector);
                let log_sink = Arc::clone(&log_sink);
                tokio::spawn(async move {
                    handle_connection(stream, peer_addr, permit, config, connector, log_sink).await;
                });
            }
        }
    }
}

struct RejectionBucket {
    last_emitted: Instant,
    suppressed: u64,
}

struct RejectionRateLimiter {
    buckets: HashMap<(IpAddr, &'static str), RejectionBucket>,
}

impl RejectionRateLimiter {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    /// Devuelve `Some(suppressed)` si corresponde emitir una línea de log ahora, o `None` si el
    /// evento queda suprimido dentro del segundo en curso.
    fn record(&mut self, ip: IpAddr, outcome: &'static str, now: Instant) -> Option<u64> {
        let key = (ip, outcome);
        if let Some(bucket) = self.buckets.get_mut(&key) {
            if now.saturating_duration_since(bucket.last_emitted) >= REJECTION_LOG_INTERVAL {
                let suppressed = bucket.suppressed;
                bucket.last_emitted = now;
                bucket.suppressed = 0;
                return Some(suppressed);
            }
            bucket.suppressed = bucket.suppressed.saturating_add(1);
            return None;
        }
        if self.buckets.len() >= MAX_RATE_LIMITER_KEYS {
            self.buckets.retain(|_, b| {
                now.saturating_duration_since(b.last_emitted) < REJECTION_LOG_INTERVAL
            });
        }
        if self.buckets.len() < MAX_RATE_LIMITER_KEYS {
            self.buckets.insert(
                key,
                RejectionBucket {
                    last_emitted: now,
                    suppressed: 0,
                },
            );
        }
        Some(0)
    }
}

struct TrackerState {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct ConnectionTracker {
    max_total: usize,
    max_per_ip: usize,
    state: Mutex<TrackerState>,
}

enum PermitError {
    GlobalLimit,
    PerIpLimit,
}

struct ConnectionPermit {
    tracker: Arc<ConnectionTracker>,
    ip: IpAddr,
}

impl ConnectionTracker {
    fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            max_total,
            max_per_ip,
            state: Mutex::new(TrackerState {
                total: 0,
                per_ip: HashMap::new(),
            }),
        }
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Result<ConnectionPermit, PermitError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.total >= self.max_total {
            return Err(PermitError::GlobalLimit);
        }
        let ip_count = state.per_ip.get(&ip).copied().unwrap_or(0);
        if ip_count >= self.max_per_ip {
            return Err(PermitError::PerIpLimit);
        }
        state.total += 1;
        *state.per_ip.entry(ip).or_insert(0) += 1;
        Ok(ConnectionPermit {
            tracker: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = self.tracker.state.lock().unwrap_or_else(|e| e.into_inner());
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
    }
}

async fn handle_connection<C: UpstreamConnector, L: LogSink>(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    _permit: ConnectionPermit,
    config: Arc<ProxyConfig>,
    connector: Arc<C>,
    log_sink: Arc<L>,
) {
    let conn_start = Instant::now();
    let _ = client.set_nodelay(true);
    let reject_write_timeout = config.limits.connect_timeout;

    let emit = |host: Option<&str>,
                port: Option<u16>,
                outcome: &'static str,
                bytes_tx: u64,
                bytes_rx: u64| {
        let duration_ms = u64::try_from(conn_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        emit_connection(
            log_sink.as_ref(),
            peer_addr,
            host,
            port,
            outcome,
            bytes_tx,
            bytes_rx,
            duration_ms,
        );
    };

    // Paso 2: leer y validar cabecera CONNECT (con tope de bytes, líneas, tiempo y sin bytes adelantados).
    let header_bytes = match read_connect_header(
        &mut client,
        config.limits.connect_max_bytes,
        config.limits.connect_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(HeaderReadError::TooLarge) => {
            write_and_close(&mut client, RESP_403, reject_write_timeout).await;
            emit(None, None, "connect_too_large", 0, 0);
            return;
        }
        Err(HeaderReadError::EarlyBytes) => {
            write_and_close(&mut client, RESP_403, reject_write_timeout).await;
            emit(None, None, "denied_early_bytes", 0, 0);
            return;
        }
        Err(HeaderReadError::Timeout) => {
            emit(None, None, "connect_timeout", 0, 0);
            return;
        }
        Err(HeaderReadError::Malformed) => {
            emit(None, None, "connect_malformed", 0, 0);
            return;
        }
    };

    let req = match parse_connect_request(
        &header_bytes,
        config.limits.connect_max_lines,
        &config.allowlist,
    ) {
        Ok(req) => req,
        Err(rej) => {
            write_and_close(&mut client, RESP_403, reject_write_timeout).await;
            emit(
                rej.requested_host.as_deref(),
                rej.requested_port,
                rej.outcome,
                0,
                0,
            );
            return;
        }
    };

    // Comprobación no bloqueante adicional por si llegaron bytes adelantados en un segundo write TCP.
    let mut probe = [0u8; 1];
    if matches!(client.try_read(&mut probe), Ok(n) if n > 0) {
        write_and_close(&mut client, RESP_403, reject_write_timeout).await;
        emit(Some(&req.host), Some(req.port), "denied_early_bytes", 0, 0);
        return;
    }

    // Paso 3: resolver el nombre (sin conectar todavía).
    let dns_start = Instant::now();
    let addrs = match tokio::time::timeout(
        config.limits.upstream_timeout,
        connector.resolve(&req.host, req.port),
    )
    .await
    {
        Ok(Ok(addrs)) if !addrs.is_empty() => addrs,
        Ok(Err(err)) if is_dns_busy(&err) => {
            write_and_close(&mut client, RESP_502, reject_write_timeout).await;
            emit(Some(&req.host), Some(req.port), "dns_busy", 0, 0);
            return;
        }
        Ok(Ok(_)) | Ok(Err(_)) => {
            write_and_close(&mut client, RESP_502, reject_write_timeout).await;
            emit(Some(&req.host), Some(req.port), "dns_failed", 0, 0);
            return;
        }
        Err(_) => {
            write_and_close(&mut client, RESP_502, reject_write_timeout).await;
            emit(Some(&req.host), Some(req.port), "dns_timeout", 0, 0);
            return;
        }
    };
    let dns_elapsed = dns_start.elapsed();

    // Paso 4: pasar TODAS las direcciones por la guarda anti-SSRF.
    if ak_net_guard::check_addrs(&addrs, &config.allow_cidrs).is_err() {
        write_and_close(&mut client, RESP_403, reject_write_timeout).await;
        emit(Some(&req.host), Some(req.port), "denied_address", 0, 0);
        return;
    }

    // Comprobación final de bytes adelantados justo antes de emitir 200.
    if matches!(client.try_read(&mut probe), Ok(n) if n > 0) {
        write_and_close(&mut client, RESP_403, reject_write_timeout).await;
        emit(Some(&req.host), Some(req.port), "denied_early_bytes", 0, 0);
        return;
    }

    // Paso 5: responder 200 (con plazo corto) y leer + validar el ClientHello completo ANTES de
    // abrir conexión al destino.
    let send_200 = tokio::time::timeout(reject_write_timeout, async {
        client.write_all(RESP_200).await?;
        client.flush().await
    })
    .await;
    if !matches!(send_200, Ok(Ok(()))) {
        emit(Some(&req.host), Some(req.port), "client_write_failed", 0, 0);
        return;
    }

    let (hello_info, raw_hello_bytes) = match read_client_hello(
        &mut client,
        config.limits.client_hello_max_bytes,
        config.limits.client_hello_timeout,
    )
    .await
    {
        Ok(pair) => pair,
        Err(outcome) => {
            emit(Some(&req.host), Some(req.port), outcome, 0, 0);
            return;
        }
    };

    if !hello_info.sni.eq_ignore_ascii_case(&req.host) {
        emit(Some(&req.host), Some(req.port), "sni_mismatch", 0, 0);
        return;
    }

    // Paso 6: conectar a una de las direcciones YA verificadas (en orden, sin volver a resolver).
    let connect_budget = config.limits.upstream_timeout.saturating_sub(dns_elapsed);
    let connect_start = Instant::now();
    let mut upstream = match connect_verified(connector.as_ref(), &addrs, connect_budget).await {
        Ok(stream) => stream,
        Err(outcome) => {
            emit(Some(&req.host), Some(req.port), outcome, 0, 0);
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    // Reenviar los bytes del ClientHello tal cual llegaron (respetando el tope TX y el presupuesto
    // de conexión restante).
    let initial_tx = raw_hello_bytes.len() as u64;
    if initial_tx > config.limits.max_tx_bytes {
        emit(Some(&req.host), Some(req.port), "limit_tx", 0, 0);
        return;
    }
    let write_budget = connect_budget.saturating_sub(connect_start.elapsed());
    if write_budget.is_zero() {
        emit(Some(&req.host), Some(req.port), "upstream_timeout", 0, 0);
        return;
    }
    match tokio::time::timeout(write_budget, async {
        upstream.write_all(&raw_hello_bytes).await?;
        upstream.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            emit(
                Some(&req.host),
                Some(req.port),
                "upstream_write_failed",
                0,
                0,
            );
            return;
        }
        Err(_) => {
            emit(Some(&req.host), Some(req.port), "upstream_timeout", 0, 0);
            return;
        }
    }

    // Paso 7: copia bidireccional con inactividad, duración máxima y tope de bytes TX.
    let lifetime_deadline = conn_start + config.limits.max_lifetime;
    let relay = relay_bidirectional(
        client,
        upstream,
        initial_tx,
        config.limits.max_tx_bytes,
        config.limits.idle_timeout,
        lifetime_deadline,
    )
    .await;

    emit(
        Some(&req.host),
        Some(req.port),
        relay.outcome,
        relay.bytes_tx,
        relay.bytes_rx,
    );
}

enum HeaderReadError {
    TooLarge,
    EarlyBytes,
    Timeout,
    Malformed,
}

async fn read_connect_header(
    stream: &mut TcpStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, HeaderReadError> {
    let read_fut = async {
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| HeaderReadError::Malformed)?;
            if n == 0 {
                return Err(HeaderReadError::Malformed);
            }
            buf.extend_from_slice(&chunk[..n]);

            if let Some(end_idx) = find_header_end(&buf) {
                if end_idx + 4 > max_bytes {
                    return Err(HeaderReadError::TooLarge);
                }
                if buf.len() > end_idx + 4 {
                    return Err(HeaderReadError::EarlyBytes);
                }
                buf.truncate(end_idx);
                return Ok(buf);
            }

            if buf.len() >= max_bytes {
                return Err(HeaderReadError::TooLarge);
            }
        }
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(res) => res,
        Err(_) => Err(HeaderReadError::Timeout),
    }
}

async fn read_client_hello(
    stream: &mut TcpStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(ClientHelloInfo, Vec<u8>), &'static str> {
    let read_fut = async {
        let mut reader = ClientHelloReader::new(max_bytes);
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|_| "hello_malformed")?;
            if n == 0 {
                return Err("hello_malformed");
            }
            match reader.feed(&chunk[..n]) {
                Ok(FeedStatus::NeedMore) => continue,
                Ok(FeedStatus::Complete { info, .. }) => {
                    return Ok((info, reader.into_raw_bytes()));
                }
                Err(err) => return Err(tls_error_outcome(&err)),
            }
        }
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(res) => res,
        Err(_) => Err("hello_timeout"),
    }
}

fn tls_error_outcome(err: &TlsHelloError) -> &'static str {
    match err {
        TlsHelloError::SniMissing => "sni_missing",
        TlsHelloError::EchForbidden(_) => "ech_forbidden",
        TlsHelloError::AlpnNotAllowed => "alpn_denied",
        TlsHelloError::TooLarge => "hello_too_large",
        _ => "hello_malformed",
    }
}

async fn connect_verified<C: UpstreamConnector>(
    connector: &C,
    addrs: &[SocketAddr],
    budget: Duration,
) -> Result<TcpStream, &'static str> {
    if budget.is_zero() {
        return Err("upstream_timeout");
    }
    let deadline = Instant::now() + budget;
    let mut any_timeout = false;

    for (idx, &addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("upstream_timeout");
        }
        let remaining_addrs = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let per_addr = (remaining / remaining_addrs)
            .max(Duration::from_millis(1))
            .min(remaining);

        match tokio::time::timeout(per_addr, connector.connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => continue,
            Err(_) => {
                any_timeout = true;
            }
        }
    }

    if any_timeout {
        Err("upstream_timeout")
    } else {
        Err("upstream_connect_failed")
    }
}

struct RelayResult {
    outcome: &'static str,
    bytes_tx: u64,
    bytes_rx: u64,
}

async fn write_all_timed(
    writer: &mut tokio::net::tcp::WriteHalf<'_>,
    data: &[u8],
    idle_sleep: &mut Pin<&mut tokio::time::Sleep>,
    lifetime_sleep: &mut Pin<&mut tokio::time::Sleep>,
) -> Result<(), &'static str> {
    tokio::select! {
        biased;
        () = lifetime_sleep.as_mut() => Err("max_lifetime"),
        () = idle_sleep.as_mut() => Err("idle_timeout"),
        res = writer.write_all(data) => {
            match res {
                Ok(()) => Ok(()),
                Err(_) => Err("relay_error"),
            }
        }
    }
}

async fn shutdown_timed(
    writer: &mut tokio::net::tcp::WriteHalf<'_>,
    idle_sleep: &mut Pin<&mut tokio::time::Sleep>,
    lifetime_sleep: &mut Pin<&mut tokio::time::Sleep>,
) -> Result<(), &'static str> {
    tokio::select! {
        biased;
        () = lifetime_sleep.as_mut() => Err("max_lifetime"),
        () = idle_sleep.as_mut() => Err("idle_timeout"),
        _ = writer.shutdown() => Ok(()),
    }
}

async fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    initial_tx: u64,
    max_tx_bytes: u64,
    idle_timeout: Duration,
    lifetime_deadline: Instant,
) -> RelayResult {
    let (mut client_read, mut client_write) = client.split();
    let (mut upstream_read, mut upstream_write) = upstream.split();

    let mut c2u_buf = [0u8; 16 * 1024];
    let mut u2c_buf = [0u8; 16 * 1024];
    let mut bytes_tx = initial_tx;
    let mut bytes_rx = 0u64;
    let mut client_eof = false;
    let mut upstream_eof = false;

    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);
    let lifetime_sleep = tokio::time::sleep_until(lifetime_deadline);
    tokio::pin!(lifetime_sleep);

    let outcome = loop {
        if client_eof && upstream_eof {
            break "ok";
        }
        tokio::select! {
            () = &mut lifetime_sleep => {
                break "max_lifetime";
            }
            () = &mut idle_sleep => {
                break "idle_timeout";
            }
            res = client_read.read(&mut c2u_buf), if !client_eof => {
                match res {
                    Ok(0) => {
                        client_eof = true;
                        if let Err(code) = shutdown_timed(
                            &mut upstream_write,
                            &mut idle_sleep,
                            &mut lifetime_sleep,
                        ).await {
                            break code;
                        }
                    }
                    Ok(n) => {
                        let n_u64 = n as u64;
                        if bytes_tx.saturating_add(n_u64) > max_tx_bytes {
                            break "limit_tx";
                        }
                        if let Err(code) = write_all_timed(
                            &mut upstream_write,
                            &c2u_buf[..n],
                            &mut idle_sleep,
                            &mut lifetime_sleep,
                        ).await {
                            break code;
                        }
                        bytes_tx += n_u64;
                        idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                    }
                    Err(_) => {
                        break "relay_error";
                    }
                }
            }
            res = upstream_read.read(&mut u2c_buf), if !upstream_eof => {
                match res {
                    Ok(0) => {
                        upstream_eof = true;
                        if let Err(code) = shutdown_timed(
                            &mut client_write,
                            &mut idle_sleep,
                            &mut lifetime_sleep,
                        ).await {
                            break code;
                        }
                    }
                    Ok(n) => {
                        if let Err(code) = write_all_timed(
                            &mut client_write,
                            &u2c_buf[..n],
                            &mut idle_sleep,
                            &mut lifetime_sleep,
                        ).await {
                            break code;
                        }
                        bytes_rx += n as u64;
                        idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                    }
                    Err(_) => {
                        break "relay_error";
                    }
                }
            }
        }
    };

    RelayResult {
        outcome,
        bytes_tx,
        bytes_rx,
    }
}

async fn write_and_close(stream: &mut TcpStream, resp: &[u8], timeout: Duration) {
    let _ = tokio::time::timeout(timeout, async {
        let _ = stream.write_all(resp).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
}
