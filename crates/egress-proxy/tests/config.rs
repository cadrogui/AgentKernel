//! Tests de configuración, validación estricta del archivo de lista blanca y log de arranque.

mod common;

use std::sync::Arc;

use ak_egress_proxy::{
    Allowlist, ConfigError, ENV_ALLOW_CIDRS, ENV_ALLOWLIST_FILE, ENV_CLIENT_CIDR, ENV_LISTEN_ADDR,
    ProxyConfig, ProxyLimits,
};
use common::{MockConnector, RunningProxy};

fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn missing_required_env_vars_refuse_startup() {
    let dir = tempfile::tempdir().unwrap();
    let list_path = dir.path().join("allowlist");
    std::fs::write(&list_path, "permitido.example\n").unwrap();
    let list_str = list_path.to_str().unwrap();

    assert!(matches!(
        ProxyConfig::from_vars(vars(&[
            (ENV_CLIENT_CIDR, "127.0.0.0/8"),
            (ENV_ALLOWLIST_FILE, list_str),
        ])),
        Err(ConfigError::MissingEnv(ENV_LISTEN_ADDR))
    ));
    assert!(matches!(
        ProxyConfig::from_vars(vars(&[
            (ENV_LISTEN_ADDR, "127.0.0.1:3128"),
            (ENV_ALLOWLIST_FILE, list_str),
        ])),
        Err(ConfigError::MissingEnv(ENV_CLIENT_CIDR))
    ));
    assert!(matches!(
        ProxyConfig::from_vars(vars(&[
            (ENV_LISTEN_ADDR, "127.0.0.1:3128"),
            (ENV_CLIENT_CIDR, "127.0.0.0/8"),
        ])),
        Err(ConfigError::MissingEnv(ENV_ALLOWLIST_FILE))
    ));
}

#[test]
fn valid_allowlist_accepts_comments_blank_lines_and_exact_hosts() {
    let content =
        "\n# comentario\n  # comentario indentado\npermitido.example\nseg-2.otro.example\r\n\n";
    let list = Allowlist::parse(content).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list.contains("permitido.example"));
    assert!(list.contains("seg-2.otro.example"));
    assert!(!list.contains("otro.example"));
}

#[test]
fn invalid_allowlist_entries_fail_reporting_exact_line_number() {
    let cases = [
        ("mayúsculas", "Permitido.example"),
        ("punto final", "permitido.example."),
        ("punto inicial", ".permitido.example"),
        ("una sola etiqueta", "localhost"),
        ("IPv4 literal", "127.0.0.1"),
        ("IPv6 literal", "::1"),
        ("expresión regular", "^permitido\\.example$"),
        ("comodín", "*.permitido.example"),
        ("guion inicial", "-malo.example"),
        ("guion final", "malo-.example"),
        ("etiqueta vacía", "a..example"),
        ("espacios laterales", " permitido.example"),
        ("carácter inválido", "malo_host.example"),
        ("puerto incluido", "permitido.example:443"),
        ("TLD numérico", "host.123"),
    ];

    for (desc, bad_line) in cases {
        let content = format!("# cabecera\npermitido.example\n{bad_line}\n");
        let err = Allowlist::parse(&content).expect_err(&format!("debía rechazar: {desc}"));
        match err {
            ConfigError::AllowlistFormat { line, .. } => {
                assert_eq!(line, 3, "número de línea incorrecto para {desc}");
            }
            other => panic!("error inesperado para {desc}: {other:?}"),
        }
    }

    // Etiqueta mayor a 63 bytes.
    let long_label = format!("{}.example", "a".repeat(64));
    assert!(matches!(
        Allowlist::parse(&long_label),
        Err(ConfigError::AllowlistFormat { line: 1, .. })
    ));
}

#[test]
fn config_parses_optional_allow_cidrs_and_defaults_to_empty() {
    let dir = tempfile::tempdir().unwrap();
    let list_path = dir.path().join("allowlist");
    std::fs::write(&list_path, "permitido.example\n").unwrap();
    let list_str = list_path.to_str().unwrap();

    let cfg_default = ProxyConfig::from_vars(vars(&[
        (ENV_LISTEN_ADDR, "127.0.0.1:3128"),
        (ENV_CLIENT_CIDR, "127.0.0.0/8"),
        (ENV_ALLOWLIST_FILE, list_str),
    ]))
    .unwrap();
    assert!(cfg_default.allow_cidrs.is_empty());

    let cfg_with_allow = ProxyConfig::from_vars(vars(&[
        (ENV_LISTEN_ADDR, "127.0.0.1:3128"),
        (ENV_CLIENT_CIDR, "127.0.0.0/8"),
        (ENV_ALLOWLIST_FILE, list_str),
        (ENV_ALLOW_CIDRS, "127.0.0.1/32, 10.20.0.0/24"),
    ]))
    .unwrap();
    assert_eq!(cfg_with_allow.allow_cidrs.len(), 2);

    // CIDR inválido rechaza el arranque.
    assert!(matches!(
        ProxyConfig::from_vars(vars(&[
            (ENV_LISTEN_ADDR, "127.0.0.1:3128"),
            (ENV_CLIENT_CIDR, "127.0.0.0/8"),
            (ENV_ALLOWLIST_FILE, list_str),
            (ENV_ALLOW_CIDRS, "no-es-cidr"),
        ])),
        Err(ConfigError::InvalidEnv {
            name: ENV_ALLOW_CIDRS,
            ..
        })
    ));
}

#[tokio::test]
async fn startup_logs_configured_allow_cidrs_with_warning() {
    let connector = Arc::new(MockConnector::new([]));
    let proxy = RunningProxy::start(
        &["permitido.example"],
        "127.0.0.0/8",
        &["127.0.0.1/32"],
        ProxyLimits::default(),
        connector,
    )
    .await;

    // Dar tiempo al task de serve_on para emitir el evento de arranque.
    for _ in 0..50 {
        if !proxy.logs.lines().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    let startup_logs: Vec<_> = proxy
        .logs
        .json_lines()
        .into_iter()
        .filter(|v| v["event"] == "startup")
        .collect();
    assert_eq!(startup_logs.len(), 1);
    assert_eq!(startup_logs[0]["warning"], "allow_cidrs_active");
    assert_eq!(startup_logs[0]["allow_cidrs"][0], "127.0.0.1/32");
}
