#![forbid(unsafe_code)]
//! Binario `ak-egress-proxy`: proxy de egress propio para el sandbox (ADR-0076 §5).

use std::process::ExitCode;

use ak_egress_proxy::{ProxyConfig, serve};

#[tokio::main]
async fn main() -> ExitCode {
    let config = match ProxyConfig::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("ak-egress-proxy: error de configuración: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(err) = serve(config, shutdown_signal()).await {
        eprintln!("ak-egress-proxy: error del servidor: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
