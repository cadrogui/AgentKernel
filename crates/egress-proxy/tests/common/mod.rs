//! Utilidades compartidas para los tests de `ak-egress-proxy`.
//! Todos los nombres de host usados son de ejemplo (`permitido.example`, etc.) y el tráfico nunca
//! sale de `127.0.0.1`.

#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ak_egress_proxy::{Allowlist, LogSink, ProxyConfig, ProxyLimits, UpstreamConnector, serve_on};
use ipnet::IpNet;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// Constructor manual de registros `ClientHello` de TLS para pruebas unitarias y punta a punta.
#[derive(Debug, Clone)]
pub struct ClientHelloBuilder {
    pub record_type: u8,
    pub record_version: u16,
    pub handshake_type: u8,
    pub client_version: u16,
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub include_extensions_block: bool,
}

impl Default for ClientHelloBuilder {
    fn default() -> Self {
        Self {
            record_type: 0x16,
            record_version: 0x0301,
            handshake_type: 0x01,
            client_version: 0x0303,
            session_id: vec![0xaa; 32],
            cipher_suites: vec![0x1301, 0x1302, 0xc02f],
            compression_methods: vec![0x00],
            extensions: Vec::new(),
            include_extensions_block: true,
        }
    }
}

impl ClientHelloBuilder {
    pub fn with_sni(mut self, host: &str) -> Self {
        self.extensions
            .push((0x0000, encode_sni_extension(&[host])));
        self
    }

    pub fn with_sni_entries(mut self, hosts: &[&str]) -> Self {
        self.extensions.push((0x0000, encode_sni_extension(hosts)));
        self
    }

    pub fn with_alpn(mut self, protos: &[&[u8]]) -> Self {
        self.extensions
            .push((0x0010, encode_alpn_extension(protos)));
        self
    }

    pub fn with_extension(mut self, ext_type: u16, data: Vec<u8>) -> Self {
        self.extensions.push((ext_type, data));
        self
    }

    pub fn without_extensions(mut self) -> Self {
        self.include_extensions_block = false;
        self.extensions.clear();
        self
    }

    /// Construye el mensaje Handshake (`4 + body`) sin cabecera de registro TLS.
    pub fn build_handshake(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.client_version.to_be_bytes());
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        let cs_len = (self.cipher_suites.len() * 2) as u16;
        body.extend_from_slice(&cs_len.to_be_bytes());
        for cs in &self.cipher_suites {
            body.extend_from_slice(&cs.to_be_bytes());
        }
        body.push(self.compression_methods.len() as u8);
        body.extend_from_slice(&self.compression_methods);

        if self.include_extensions_block {
            let mut ext_buf = Vec::new();
            for (ext_type, data) in &self.extensions {
                ext_buf.extend_from_slice(&ext_type.to_be_bytes());
                ext_buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
                ext_buf.extend_from_slice(data);
            }
            body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
            body.extend_from_slice(&ext_buf);
        }

        let len = body.len();
        let mut hs = Vec::with_capacity(4 + len);
        hs.push(self.handshake_type);
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    /// Empaqueta el mensaje Handshake en un solo registro TLS (o varios si supera `max_record`).
    pub fn build_records(&self, max_record: usize) -> Vec<u8> {
        let hs = self.build_handshake();
        wrap_in_tls_records(self.record_type, self.record_version, &hs, max_record)
    }

    pub fn build_single_record(&self) -> Vec<u8> {
        self.build_records(16_384)
    }
}

pub fn wrap_in_tls_records(
    record_type: u8,
    record_version: u16,
    payload: &[u8],
    chunk_size: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in payload.chunks(chunk_size.max(1)) {
        out.push(record_type);
        out.extend_from_slice(&record_version.to_be_bytes());
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

pub fn encode_sni_extension(hosts: &[&str]) -> Vec<u8> {
    let mut list = Vec::new();
    for host in hosts {
        list.push(0x00); // host_name
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
    }
    let mut out = Vec::with_capacity(2 + list.len());
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    out.extend_from_slice(&list);
    out
}

pub fn encode_alpn_extension(protos: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for proto in protos {
        list.push(proto.len() as u8);
        list.extend_from_slice(proto);
    }
    let mut out = Vec::with_capacity(2 + list.len());
    out.extend_from_slice(&(list.len() as u16).to_be_bytes());
    out.extend_from_slice(&list);
    out
}

/// Conector inyectable que resuelve desde un mapa local y cuenta resoluciones y conexiones.
pub struct MockConnector {
    routes: Mutex<HashMap<String, Vec<SocketAddr>>>,
    pub resolve_calls: AtomicUsize,
    pub connect_calls: AtomicUsize,
}

impl MockConnector {
    pub fn new(entries: impl IntoIterator<Item = (&'static str, Vec<SocketAddr>)>) -> Self {
        let map = entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        Self {
            routes: Mutex::new(map),
            resolve_calls: AtomicUsize::new(0),
            connect_calls: AtomicUsize::new(0),
        }
    }

    pub fn resolve_count(&self) -> usize {
        self.resolve_calls.load(Ordering::SeqCst)
    }

    pub fn connect_count(&self) -> usize {
        self.connect_calls.load(Ordering::SeqCst)
    }
}

impl UpstreamConnector for MockConnector {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        self.resolve_calls.fetch_add(1, Ordering::SeqCst);
        let result = self
            .routes
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "host desconocido"));
        Box::pin(async move { result })
    }

    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { TcpStream::connect(addr).await })
    }
}

/// Captura las líneas JSON emitidas por el proxy en memoria.
#[derive(Default)]
pub struct RecordingLogSink {
    lines: Mutex<Vec<String>>,
}

impl RecordingLogSink {
    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    pub fn json_lines(&self) -> Vec<Value> {
        self.lines()
            .into_iter()
            .map(|l| serde_json::from_str(&l).expect("línea de log debe ser JSON válido"))
            .collect()
    }

    pub fn connection_logs(&self) -> Vec<Value> {
        self.json_lines()
            .into_iter()
            .filter(|v| v["event"] == "connection")
            .collect()
    }

    /// Espera brevemente hasta que haya al menos `expected` eventos de conexión registrados.
    pub async fn wait_for_connections(&self, expected: usize) -> Vec<Value> {
        for _ in 0..200 {
            let logs = self.connection_logs();
            if logs.len() >= expected {
                return logs;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        self.connection_logs()
    }
}

impl LogSink for RecordingLogSink {
    fn emit_line(&self, line: &str) {
        self.lines.lock().unwrap().push(line.to_owned());
    }
}

/// Servidor TCP local de destino que cuenta conexiones y guarda lo recibido.
pub struct TestUpstream {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
    pub received: Arc<Mutex<Vec<Vec<u8>>>>,
    _shutdown: oneshot::Sender<()>,
}

impl TestUpstream {
    /// Inicia un servidor en `127.0.0.1:0`. Si `reply` es `Some`, lo envía tras leer al menos
    /// `reply_after_bytes` bytes (o en cuanto llega el primer paquete si es 0).
    pub async fn start(reply: Option<Vec<u8>>, hold_open: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = oneshot::channel::<()>();

        let conns_bg = Arc::clone(&connections);
        let recv_bg = Arc::clone(&received);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break };
                        conns_bg.fetch_add(1, Ordering::SeqCst);
                        let recv_conn = Arc::clone(&recv_bg);
                        let reply_conn = reply.clone();
                        tokio::spawn(async move {
                            let mut all = Vec::new();
                            let mut buf = [0u8; 4096];
                            let mut sent_reply = false;
                            loop {
                                match stream.read(&mut buf).await {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        all.extend_from_slice(&buf[..n]);
                                        if !sent_reply && let Some(ref data) = reply_conn {
                                            let _ = stream.write_all(data).await;
                                            let _ = stream.flush().await;
                                            sent_reply = true;
                                            if !hold_open {
                                                let _ = stream.shutdown().await;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            recv_conn.lock().unwrap().push(all);
                        });
                    }
                }
            }
        });

        Self {
            addr,
            connections,
            received,
            _shutdown: tx,
        }
    }

    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn all_received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().clone()
    }
}

/// Instancia del proxy en ejecución sobre `127.0.0.1:0` para pruebas punta a punta.
pub struct RunningProxy<C: UpstreamConnector = MockConnector> {
    pub addr: SocketAddr,
    pub connector: Arc<C>,
    pub logs: Arc<RecordingLogSink>,
    _shutdown: oneshot::Sender<()>,
}

impl<C: UpstreamConnector> RunningProxy<C> {
    pub async fn start(
        hosts: &[&str],
        client_cidr: &str,
        allow_cidrs: &[&str],
        limits: ProxyLimits,
        connector: Arc<C>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let allowlist = Allowlist::parse(&hosts.join("\n")).unwrap();
        let allow_cidrs: Vec<IpNet> = allow_cidrs.iter().map(|s| s.parse().unwrap()).collect();
        let config = ProxyConfig {
            listen_addr: addr,
            client_cidr: client_cidr.parse().unwrap(),
            allowlist,
            allow_cidrs,
            limits,
        };
        let logs = Arc::new(RecordingLogSink::default());
        let (tx, rx) = oneshot::channel::<()>();
        let connector_bg = Arc::clone(&connector);
        let logs_bg = Arc::clone(&logs);
        tokio::spawn(async move {
            serve_on(listener, config, connector_bg, logs_bg, async move {
                let _ = rx.await;
            })
            .await;
        });
        Self {
            addr,
            connector,
            logs,
            _shutdown: tx,
        }
    }
}

/// Lee una respuesta HTTP corta (primera línea + cabeceras hasta `\r\n\r\n` o EOF).
pub async fn read_http_response(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}
