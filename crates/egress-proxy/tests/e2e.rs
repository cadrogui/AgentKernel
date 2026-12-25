//! Tests punta a punta del proxy sobre `127.0.0.1` (sin DNS real ni tráfico externo).

mod common;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_egress_proxy::{ProxyLimits, SystemConnector, UpstreamConnector};
use common::{ClientHelloBuilder, MockConnector, RunningProxy, TestUpstream, read_http_response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn step2_rejections_return_403_with_zero_upstream_connections() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let cases: &[(&str, &str)] = &[
        // Método distinto de CONNECT (con URL completa y con autoridad :443)
        (
            "GET http://permitido.example/ruta HTTP/1.1\r\nHost: permitido.example\r\n\r\n",
            "denied_method",
        ),
        (
            "GET permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\n",
            "denied_method",
        ),
        (
            "POST http://permitido.example/ HTTP/1.1\r\nHost: permitido.example\r\n\r\n",
            "denied_method",
        ),
        // Puerto distinto de 443
        (
            "CONNECT permitido.example:80 HTTP/1.1\r\nHost: permitido.example:80\r\n\r\n",
            "denied_port",
        ),
        (
            "CONNECT permitido.example:8443 HTTP/1.1\r\nHost: permitido.example:8443\r\n\r\n",
            "denied_port",
        ),
        // Host no listado, subdominio, IPs literales, punto final, caracteres inválidos
        (
            "CONNECT prohibido.example:443 HTTP/1.1\r\nHost: prohibido.example:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT sub.permitido.example:443 HTTP/1.1\r\nHost: sub.permitido.example:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT permitido.example.:443 HTTP/1.1\r\nHost: permitido.example.:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT perm_itido.example:443 HTTP/1.1\r\n\r\n",
            "denied_host",
        ),
        // Cabecera Host distinta del destino o duplicada
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: otro.example:443\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:80\r\n\r\n",
            "denied_host",
        ),
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\nHost: permitido.example:443\r\n\r\n",
            "denied_host",
        ),
        // Content-Length / Transfer-Encoding
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\nContent-Length: 0\r\n\r\n",
            "denied_header",
        ),
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\nTransfer-Encoding: chunked\r\n\r\n",
            "denied_header",
        ),
        // Bytes adelantados detrás de \r\n\r\n
        (
            "CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\nADELANTADO",
            "denied_early_bytes",
        ),
    ];

    for (raw_req, expected_outcome) in cases {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client.write_all(raw_req.as_bytes()).await.unwrap();
        let resp = read_http_response(&mut client).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "esperaba 403 para {raw_req:?}, llegó {resp:?}"
        );
        drop(client);
        let _ = expected_outcome;
    }

    let logs = proxy.logs.wait_for_connections(cases.len()).await;
    assert_eq!(logs.len(), cases.len());
    for (log, (raw_req, expected_outcome)) in logs.iter().zip(cases.iter()) {
        assert_eq!(
            log["outcome"], *expected_outcome,
            "outcome inesperado para {raw_req:?}: {log}"
        );
    }
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

#[tokio::test]
async fn dns_failure_returns_502() {
    let connector = Arc::new(MockConnector::new([]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "llegó {resp:?}");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "dns_failed");
    assert_eq!(connector.connect_count(), 0);
}

#[tokio::test]
async fn private_address_without_allowlist_returns_403_and_zero_upstream_connections() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    // allow_cidrs VACÍA -> 127.0.0.1 bloqueada por ak-net-guard.
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &[],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "llegó {resp:?}");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "denied_address");
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

#[tokio::test]
async fn mixed_public_and_private_dns_response_is_rejected_completely() {
    let upstream = TestUpstream::start(None, false).await;
    let public_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
    // Una pública + una privada sin excepción: toda la respuesta debe rechazarse.
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![public_addr, upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &[],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "llegó {resp:?}");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "denied_address");
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

#[tokio::test]
async fn valid_connect_and_client_hello_forwards_byte_for_byte_both_ways() {
    let server_reply = b"RESPUESTA-DEL-SERVIDOR-42".to_vec();
    let upstream = TestUpstream::start(Some(server_reply.clone()), false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    // Mayúsculas en CONNECT normalizan al nombre de la lista.
    client
        .write_all(b"CONNECT PERMITIDO.Example:443 HTTP/1.1\r\nHost: PERMITIDO.Example:443\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "llegó {resp:?}");

    // Antes de mandar el ClientHello, el destino todavía tiene 0 conexiones.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);

    // ClientHello en dos registros TLS, enviado en varios fragmentos TCP.
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"h2", b"http/1.1"])
        .with_extension(0x0a0a, vec![0x00])
        .build_records(40);
    for chunk in hello.chunks(7) {
        client.write_all(chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let payload = b"DATOS-DEL-CLIENTE-123";
    client.write_all(payload).await.unwrap();
    client.shutdown().await.unwrap();

    let mut got_from_server = Vec::new();
    client.read_to_end(&mut got_from_server).await.unwrap();
    assert_eq!(got_from_server, server_reply);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "ok");
    assert_eq!(logs[0]["host"], "permitido.example");
    assert_eq!(logs[0]["port"], 443);
    assert_eq!(
        logs[0]["bytes_tx"].as_u64().unwrap(),
        (hello.len() + payload.len()) as u64
    );
    assert_eq!(
        logs[0]["bytes_rx"].as_u64().unwrap(),
        server_reply.len() as u64
    );

    // Esperar a que el servidor cierre su lectura y verifique bytes exactos.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let received = upstream.all_received();
    assert_eq!(received.len(), 1);
    let mut expected_upstream = hello.clone();
    expected_upstream.extend_from_slice(payload);
    assert_eq!(received[0], expected_upstream);
}

#[tokio::test]
async fn sni_mismatch_closes_with_zero_upstream_connections() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\nHost: permitido.example:443\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    let bad_hello = ClientHelloBuilder::default()
        .with_sni("otro.example")
        .build_single_record();
    client.write_all(&bad_hello).await.unwrap();
    let _ = client.shutdown().await;

    let mut eof_buf = [0u8; 16];
    let n = client.read(&mut eof_buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "sni_mismatch");
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

#[tokio::test]
async fn fallback_to_second_verified_address_never_resolves_again() {
    // Primera dirección: un puerto cerrado en 127.0.0.1.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let upstream = TestUpstream::start(Some(b"OK-SECOND".to_vec()), false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![closed_addr, upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();

    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"OK-SECOND");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "ok");
    assert_eq!(
        connector.resolve_count(),
        1,
        "no debe volver a resolver DNS al pasar a la segunda dirección"
    );
    assert_eq!(connector.connect_count(), 2);
}

#[tokio::test]
async fn client_hello_timeout_closes_without_connecting_upstream() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        client_hello_timeout: Duration::from_secs(5),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 200"));

    // No enviamos nada y avanzamos el reloj pausado más allá del plazo del ClientHello.
    tokio::time::pause();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(6)).await;

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "hello_timeout");
    assert_eq!(connector.connect_count(), 0);
}

#[tokio::test]
async fn idle_timeout_closes_quiet_tunnel() {
    let upstream = TestUpstream::start(Some(b"R".to_vec()), true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        idle_timeout: Duration::from_secs(10),
        max_lifetime: Duration::from_secs(600),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );

    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    // Esperar el byte de confirmación del destino para asegurar que el túnel está activo.
    let mut ready = [0u8; 1];
    client.read_exact(&mut ready).await.unwrap();
    assert_eq!(&ready, b"R");

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(11)).await;

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "idle_timeout");
}

#[tokio::test]
async fn max_lifetime_closes_long_lived_tunnel() {
    let upstream = TestUpstream::start(Some(b"R".to_vec()), true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        idle_timeout: Duration::from_secs(60),
        max_lifetime: Duration::from_secs(20),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );

    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    // Esperar el byte de confirmación del destino para asegurar que el túnel está activo.
    let mut ready = [0u8; 1];
    client.read_exact(&mut ready).await.unwrap();
    assert_eq!(&ready, b"R");

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(21)).await;

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "max_lifetime");
}

#[tokio::test]
async fn max_tx_bytes_cuts_connection() {
    let upstream = TestUpstream::start(None, true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    let limits = ProxyLimits {
        max_tx_bytes: (hello.len() + 64) as u64,
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );

    client.write_all(&hello).await.unwrap();
    // Supera el tope de 64 bytes extra.
    let _ = client.write_all(&[b'X'; 512]).await;

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "limit_tx");
}

#[tokio::test]
async fn per_ip_connection_limit_rejects_excess() {
    let upstream = TestUpstream::start(None, true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        max_concurrent_connections: 10,
        max_concurrent_per_ip: 2,
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let _c1 = TcpStream::connect(proxy.addr).await.unwrap();
    let _c2 = TcpStream::connect(proxy.addr).await.unwrap();
    // Dar tiempo a que el bucle acepte las dos primeras conexiones y tome sus permisos.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut c3 = TcpStream::connect(proxy.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = c3.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0, "la tercera conexión debía cerrarse por límite por IP");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "limit_per_ip");
}

#[tokio::test]
async fn client_outside_allowed_cidr_is_rejected() {
    let connector = Arc::new(MockConnector::new([]));
    // Solo acepta 10.99.0.0/24; nuestro cliente conecta desde 127.0.0.1.
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "10.99.0.0/24",
        &[],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "denied_client");
    assert_eq!(connector.resolve_count(), 0);
}

#[tokio::test]
async fn global_connection_limit_rejects_excess() {
    let upstream = TestUpstream::start(None, true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        max_concurrent_connections: 2,
        max_concurrent_per_ip: 10,
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let _c1 = TcpStream::connect(proxy.addr).await.unwrap();
    let _c2 = TcpStream::connect(proxy.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut c3 = TcpStream::connect(proxy.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = c3.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0, "la tercera conexión debía cerrarse por límite global");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "limit_connections");
}

#[tokio::test]
async fn accept_rejections_are_rate_limited_with_suppressed_count() {
    let connector = Arc::new(MockConnector::new([]));
    let limits = ProxyLimits {
        max_concurrent_connections: 10,
        max_concurrent_per_ip: 1,
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    // Ocupar el único permiso permitido por IP.
    let _holder = TcpStream::connect(proxy.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Ráfaga de 5 rechazos dentro del mismo segundo: solo se emite 1 línea (4 omitidos).
    for _ in 0..5 {
        let mut c = TcpStream::connect(proxy.addr).await.unwrap();
        let mut buf = [0u8; 8];
        let _ = c.read(&mut buf).await;
    }

    let first_batch = proxy.logs.wait_for_connections(1).await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        proxy.logs.connection_logs().len(),
        1,
        "el freno debía suprimir los rechazos repetidos dentro del mismo segundo"
    );
    assert_eq!(first_batch[0]["outcome"], "limit_per_ip");
    assert!(first_batch[0].get("suppressed").is_none());

    // Esperar a que pase la ventana de 1 s y provocar un rechazo más: debe reportar suppressed == 4.
    tokio::time::sleep(Duration::from_millis(1050)).await;
    let mut c_after = TcpStream::connect(proxy.addr).await.unwrap();
    let mut buf = [0u8; 8];
    let _ = c_after.read(&mut buf).await;

    let logs = proxy.logs.wait_for_connections(2).await;
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[1]["outcome"], "limit_per_ip");
    assert_eq!(logs[1]["suppressed"].as_u64(), Some(4));
}

#[tokio::test]
async fn connect_header_limits_reject_too_large_too_many_lines_and_timeout() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        connect_max_bytes: 128,
        connect_max_lines: 3,
        connect_timeout: Duration::from_millis(120),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    // 1. Demasiados bytes (> 128).
    let mut c1 = TcpStream::connect(proxy.addr).await.unwrap();
    let big_header = format!(
        "CONNECT permitido.example:443 HTTP/1.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(200)
    );
    c1.write_all(big_header.as_bytes()).await.unwrap();
    assert!(
        read_http_response(&mut c1)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c1);

    // 2. Demasiadas líneas (> 3, pero <= 128 bytes).
    let mut c2 = TcpStream::connect(proxy.addr).await.unwrap();
    c2.write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c2)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c2);

    // 3. Tiempo de lectura de cabecera vencido sin mandar \r\n\r\n.
    let mut c3 = TcpStream::connect(proxy.addr).await.unwrap();
    c3.write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let n = c3.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(3).await;
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0]["outcome"], "connect_too_large");
    assert_eq!(logs[1]["outcome"], "connect_too_many_lines");
    assert_eq!(logs[2]["outcome"], "connect_timeout");
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

struct ScriptedConnector {
    resolve_delay: Duration,
    addrs: Vec<SocketAddr>,
    hanging_addrs: Vec<SocketAddr>,
    resolve_calls: AtomicUsize,
    connect_calls: AtomicUsize,
}

impl UpstreamConnector for ScriptedConnector {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        self.resolve_calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.resolve_delay;
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(addrs)
        })
    }

    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        let hangs = self.hanging_addrs.contains(&addr);
        Box::pin(async move {
            if hangs {
                std::future::pending::<io::Result<TcpStream>>().await
            } else {
                TcpStream::connect(addr).await
            }
        })
    }
}

#[tokio::test]
async fn upstream_dns_timeout_returns_502_with_zero_connects() {
    let connector = Arc::new(ScriptedConnector {
        resolve_delay: Duration::from_secs(30),
        addrs: vec!["127.0.0.1:443".parse().unwrap()],
        hanging_addrs: Vec::new(),
        resolve_calls: AtomicUsize::new(0),
        connect_calls: AtomicUsize::new(0),
    });
    let limits = ProxyLimits {
        upstream_timeout: Duration::from_millis(120),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "llegó {resp:?}");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "dns_timeout");
    assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn upstream_connect_timeout_when_all_addrs_hang() {
    let blackhole: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let connector = Arc::new(ScriptedConnector {
        resolve_delay: Duration::ZERO,
        addrs: vec![blackhole],
        hanging_addrs: vec![blackhole],
        resolve_calls: AtomicUsize::new(0),
        connect_calls: AtomicUsize::new(0),
    });
    let limits = ProxyLimits {
        upstream_timeout: Duration::from_millis(120),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0);

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "upstream_timeout");
}

#[tokio::test]
async fn blackhole_first_address_falls_back_to_second_within_budget() {
    let upstream = TestUpstream::start(Some(b"OK-FALLBACK".to_vec()), false).await;
    let blackhole: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let connector = Arc::new(ScriptedConnector {
        resolve_delay: Duration::ZERO,
        addrs: vec![blackhole, upstream.addr],
        hanging_addrs: vec![blackhole],
        resolve_calls: AtomicUsize::new(0),
        connect_calls: AtomicUsize::new(0),
    });
    let limits = ProxyLimits {
        upstream_timeout: Duration::from_millis(300),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();
    client.shutdown().await.unwrap();

    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"OK-FALLBACK");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "ok");
    assert_eq!(connector.resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(connector.connect_calls.load(Ordering::SeqCst), 2);
}

struct BlockingSemaphoreConnector {
    system: SystemConnector,
    target: SocketAddr,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl UpstreamConnector for BlockingSemaphoreConnector {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        let target = self.target;
        let maybe_rx = self.release_rx.lock().unwrap().take();
        Box::pin(async move {
            self.system
                .run_dns_blocking(move || {
                    if let Some(rx) = maybe_rx {
                        let _ = rx.recv();
                    }
                    Ok(vec![target])
                })
                .await
        })
    }

    fn connect<'a>(
        &'a self,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + 'a>> {
        self.system.connect(addr)
    }
}

#[tokio::test]
async fn dns_busy_when_semaphore_exhausted_and_held_after_timeout() {
    let upstream = TestUpstream::start(Some(b"DNS-RECOVERED".to_vec()), false).await;
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let connector = Arc::new(BlockingSemaphoreConnector {
        system: SystemConnector::with_max_dns_concurrency(1),
        target: upstream.addr,
        release_rx: Mutex::new(Some(release_rx)),
    });
    let limits = ProxyLimits {
        upstream_timeout: Duration::from_millis(120),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    // 1. Primera resolución queda bloqueada en el hilo OS y vence su plazo -> 502 dns_timeout,
    // pero el permiso sigue retenido dentro de la tarea bloqueante.
    let mut c1 = TcpStream::connect(proxy.addr).await.unwrap();
    c1.write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c1)
            .await
            .starts_with("HTTP/1.1 502")
    );
    drop(c1);

    // 2. Segunda resolución inmediata mientras el hilo OS anterior sigue bloqueado -> 502 dns_busy.
    let mut c2 = TcpStream::connect(proxy.addr).await.unwrap();
    c2.write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c2)
            .await
            .starts_with("HTTP/1.1 502")
    );
    drop(c2);

    // 3. Liberar el hilo bloqueado: el permiso vuelve al semáforo y la tercera conexión funciona.
    release_tx.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut c3 = TcpStream::connect(proxy.addr).await.unwrap();
    c3.write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c3)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    c3.write_all(&hello).await.unwrap();
    c3.shutdown().await.unwrap();
    let mut got = Vec::new();
    c3.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"DNS-RECOVERED");

    let logs = proxy.logs.wait_for_connections(3).await;
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0]["outcome"], "dns_timeout");
    assert_eq!(logs[1]["outcome"], "dns_busy");
    assert_eq!(logs[2]["outcome"], "ok");
}

async fn start_flooding_upstream() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                        // Enviar muchos datos para llenar SO_SNDBUF + SO_RCVBUF del cliente que no lee.
                        let chunk = vec![b'D'; 32 * 1024];
                        loop {
                            if stream.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });
    (addr, tx)
}

#[tokio::test]
async fn idle_timeout_cuts_connection_when_peer_stops_reading() {
    let (upstream_addr, _stop) = start_flooding_upstream().await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream_addr],
    )]));
    let limits = ProxyLimits {
        idle_timeout: Duration::from_millis(200),
        max_lifetime: Duration::from_secs(30),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    // El cliente deja de leer manteniendo el socket abierto; el temporizador de inactividad
    // debe cortar aunque `client_write.write_all` esté bloqueado por ventana TCP en cero.
    let logs = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let logs = proxy.logs.connection_logs();
            if !logs.is_empty() {
                return logs;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("idle_timeout debía cortar la conexión con el cliente sin leer");
    assert_eq!(logs[0]["outcome"], "idle_timeout");
    drop(client);
}

#[tokio::test]
async fn max_lifetime_cuts_connection_when_peer_stops_reading() {
    let (upstream_addr, _stop) = start_flooding_upstream().await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream_addr],
    )]));
    let limits = ProxyLimits {
        idle_timeout: Duration::from_secs(30),
        max_lifetime: Duration::from_millis(250),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    let logs = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let logs = proxy.logs.connection_logs();
            if !logs.is_empty() {
                return logs;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("max_lifetime debía cortar la conexión con el cliente sin leer");
    assert_eq!(logs[0]["outcome"], "max_lifetime");
    drop(client);
}

#[tokio::test]
async fn max_lifetime_closes_tunnel_even_with_active_traffic() {
    let upstream = TestUpstream::start(Some(b"PONG".to_vec()), true).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let limits = ProxyLimits {
        idle_timeout: Duration::from_millis(300),
        max_lifetime: Duration::from_millis(350),
        ..ProxyLimits::default()
    };
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        limits,
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();
    let mut pong = [0u8; 4];
    client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");

    // Enviar tráfico cada 50 ms (siempre por debajo de idle_timeout) hasta que max_lifetime corte.
    for _ in 0..20 {
        if client.write_all(b"ping").await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !proxy.logs.connection_logs().is_empty() {
            break;
        }
    }

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "max_lifetime");
}

#[tokio::test]
async fn client_hello_rejections_log_expected_outcomes_with_zero_upstream_connections() {
    let upstream = TestUpstream::start(None, false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut ssl3_hello = ClientHelloBuilder::default().with_sni("permitido.example");
    ssl3_hello.client_version = 0x0300;

    let dup_ext_hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x002b, vec![0x02, 0x03, 0x04])
        .with_extension(0x002b, vec![0x02, 0x03, 0x04])
        .build_single_record();

    let too_large_hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x0015, vec![0u8; 33_000])
        .build_records(16_384);

    let cases: Vec<(Vec<u8>, &str)> = vec![
        (
            ClientHelloBuilder::default()
                .without_extensions()
                .build_single_record(),
            "sni_missing",
        ),
        (
            ClientHelloBuilder::default()
                .with_sni("permitido.example")
                .with_extension(0xfe0d, vec![0x00, 0x01])
                .build_single_record(),
            "ech_forbidden",
        ),
        (
            ClientHelloBuilder::default()
                .with_sni("permitido.example")
                .with_alpn(&[b"ssh/2.0"])
                .build_single_record(),
            "alpn_denied",
        ),
        (too_large_hello, "hello_too_large"),
        (ssl3_hello.build_single_record(), "hello_malformed"),
        (dup_ext_hello, "hello_malformed"),
    ];

    for (payload, expected_outcome) in &cases {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        client
            .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(
            read_http_response(&mut client)
                .await
                .starts_with("HTTP/1.1 200")
        );
        let _ = client.write_all(payload).await;
        let _ = client.shutdown().await;
        let mut eof = [0u8; 16];
        let n = client.read(&mut eof).await.unwrap_or(0);
        assert_eq!(n, 0, "debía cerrar para {expected_outcome}");
    }

    let logs = proxy.logs.wait_for_connections(cases.len()).await;
    assert_eq!(logs.len(), cases.len());
    for (log, (_, expected)) in logs.iter().zip(cases.iter()) {
        assert_eq!(log["outcome"], *expected, "log inesperado: {log}");
    }
    assert_eq!(connector.connect_count(), 0);
    assert_eq!(upstream.connection_count(), 0);
}

#[tokio::test]
async fn bytes_piggybacked_after_client_hello_reach_upstream_intact() {
    let upstream = TestUpstream::start(Some(b"ACK".to_vec()), false).await;
    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream.addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );

    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    let early_after_hello = b"EARLY-DATA-AFTER-HELLO";
    let mut combined = hello.clone();
    combined.extend_from_slice(early_after_hello);

    // Enviar ClientHello + bytes pegados en una sola escritura TCP.
    client.write_all(&combined).await.unwrap();
    client.shutdown().await.unwrap();

    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"ACK");

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "ok");
    assert_eq!(logs[0]["bytes_tx"].as_u64(), Some(combined.len() as u64));

    tokio::time::sleep(Duration::from_millis(20)).await;
    let received = upstream.all_received();
    assert_eq!(received.len(), 1);
    assert_eq!(received[0], combined);
}

#[tokio::test]
async fn tunnel_io_error_logs_relay_error_instead_of_ok() {
    // Destino que acepta el ClientHello, envía un byte de confirmación y luego corta abruptamente
    // dejando datos sin leer (TCP RST vía SO_LINGER(0)).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"R").await;
            let _ = stream.flush().await;
            let _ = stream.set_zero_linger();
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(stream);
        }
    });

    let connector = Arc::new(MockConnector::new([(
        "permitido.example",
        vec![upstream_addr],
    )]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.unwrap();
    client
        .write_all(b"CONNECT permitido.example:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );
    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    let mut ready = [0u8; 1];
    client.read_exact(&mut ready).await.unwrap();
    assert_eq!(&ready, b"R");

    // Esperar a que el destino mande RST y el proxy cierre con `relay_error`.
    let mut eof = [0u8; 16];
    let _ = client.read(&mut eof).await;

    let logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(logs[0]["outcome"], "relay_error");
}
