//! Tests punta a punta del proxy sobre `127.0.0.1` (sin DNS real ni tráfico externo).

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ak_egress_proxy::ProxyLimits;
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
