//! Tests del registro JSON de metadatos por conexión (ADR-0076 §5).

mod common;

use std::sync::Arc;

use ak_egress_proxy::{ProxyLimits, sanitize_host};
use common::{ClientHelloBuilder, MockConnector, RunningProxy, TestUpstream, read_http_response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn emits_one_json_line_per_connection_and_never_logs_tunnel_payload() {
    let sentinel_tx = b"CENTINELA_TUNEL_SECRETO_TX_987654321";
    let sentinel_rx = b"CENTINELA_TUNEL_SECRETO_RX_123456789";

    let upstream = TestUpstream::start(Some(sentinel_rx.to_vec()), true).await;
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
    assert!(
        read_http_response(&mut client)
            .await
            .starts_with("HTTP/1.1 200")
    );

    let hello = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    client.write_all(&hello).await.unwrap();

    // Esperar la respuesta del destino antes de enviar el cuerpo del túnel para asegurar
    // que el centinela atraviesa el bucle bidireccional (no pegado al ClientHello).
    let mut got = vec![0u8; sentinel_rx.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, sentinel_rx);

    client.write_all(sentinel_tx).await.unwrap();
    client.shutdown().await.unwrap();
    drop(client);

    let conn_logs = proxy.logs.wait_for_connections(1).await;
    assert_eq!(conn_logs.len(), 1);
    let entry = &conn_logs[0];
    assert!(entry["ts"].is_string());
    assert!(entry["src"].is_string());
    assert_eq!(entry["host"], "permitido.example");
    assert_eq!(entry["port"], 443);
    assert_eq!(entry["outcome"], "ok");
    assert_eq!(
        entry["bytes_tx"].as_u64().unwrap(),
        (hello.len() + sentinel_tx.len()) as u64
    );
    assert_eq!(
        entry["bytes_rx"].as_u64().unwrap(),
        sentinel_rx.len() as u64
    );
    assert!(entry["duration_ms"].is_u64());

    // Ninguna línea del registro puede contener el contenido del túnel.
    for raw_line in proxy.logs.lines() {
        assert!(
            !raw_line.contains("CENTINELA_TUNEL_SECRETO"),
            "el registro filtró contenido del túnel: {raw_line}"
        );
    }
}

#[tokio::test]
async fn rejected_request_never_logs_paths_or_headers_and_sanitizes_host() {
    let connector = Arc::new(MockConnector::new([]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &[],
        ProxyLimits::default(),
        Arc::clone(&connector),
    )
    .await;

    // 1. GET con URL completa, ruta, query y cabecera Authorization -> host esperado sin ruta.
    let mut c1 = TcpStream::connect(proxy.addr).await.unwrap();
    c1.write_all(
        b"GET http://permitido.example/ruta-secreta?token=xyz HTTP/1.1\r\nAuthorization: Bearer supersecreto\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(
        read_http_response(&mut c1)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c1);

    // 2. GET en origin-form con `:443` en la query -> sin host (cadena vacía).
    let mut c2 = TcpStream::connect(proxy.addr).await.unwrap();
    c2.write_all(b"GET /ruta-secreta?token=SECRETO:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c2)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c2);

    // 3. CONNECT con ruta y `:443` detrás -> solo host, sin ruta ni parámetros.
    let mut c3 = TcpStream::connect(proxy.addr).await.unwrap();
    c3.write_all(b"CONNECT permitido.example/ruta-secreta?token=SECRETO:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c3)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c3);

    // 4. CONNECT con ruta y sin puerto -> solo host.
    let mut c4 = TcpStream::connect(proxy.addr).await.unwrap();
    c4.write_all(b"CONNECT permitido.example/ruta-secreta?token=SECRETO HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c4)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c4);

    // 5. GET con credenciales (userinfo@) -> solo host, sin usuario ni clave.
    let mut c5 = TcpStream::connect(proxy.addr).await.unwrap();
    c5.write_all(b"GET http://usuario:CLAVE_SECRETA@permitido.example:80/ruta HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    assert!(
        read_http_response(&mut c5)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c5);

    // 6. Host con caracteres de control y longitud excesiva (> 253 bytes).
    let long_host = format!("malo\x1b[31m\x07\t{}.example", "a".repeat(300));
    let mut c6 = TcpStream::connect(proxy.addr).await.unwrap();
    let req = format!("CONNECT {long_host}:443 HTTP/1.1\r\n\r\n");
    c6.write_all(req.as_bytes()).await.unwrap();
    assert!(
        read_http_response(&mut c6)
            .await
            .starts_with("HTTP/1.1 403")
    );
    drop(c6);

    let conn_logs = proxy.logs.wait_for_connections(6).await;
    assert_eq!(conn_logs.len(), 6);

    assert_eq!(conn_logs[0]["host"], "permitido.example");
    assert_eq!(conn_logs[1]["host"], "");
    assert_eq!(conn_logs[2]["host"], "permitido.example");
    assert_eq!(conn_logs[3]["host"], "permitido.example");
    assert_eq!(conn_logs[4]["host"], "permitido.example");

    for raw_line in proxy.logs.lines() {
        for forbidden in [
            "ruta-secreta",
            "supersecreto",
            "SECRETO",
            "CLAVE_SECRETA",
            "usuario",
            "token=",
        ] {
            assert!(
                !raw_line.contains(forbidden),
                "el registro filtró {forbidden:?}: {raw_line}"
            );
        }
    }

    let logged_host = conn_logs[5]["host"].as_str().unwrap();
    assert!(logged_host.len() <= 253);
    assert!(
        logged_host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-' | '[' | ']' | '?')),
        "host sin sanear: {logged_host:?}"
    );
}

#[test]
fn sanitize_host_strips_controls_and_caps_length() {
    let s = sanitize_host("a\x00b\x1bc\td\neñ");
    assert_eq!(s, "a?b?c?d?e?");
    assert_eq!(
        sanitize_host("user@host.example/path?k=v#f"),
        "user?host.example?path?k?v?f"
    );
    assert_eq!(sanitize_host("[2001:db8::1]"), "[2001:db8::1]");
    let long = "x".repeat(400);
    assert_eq!(sanitize_host(&long).len(), 253);
}
