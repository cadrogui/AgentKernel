#![forbid(unsafe_code)]
//! `ak-telegram`: avisos por Telegram, sin comandos ni aprobaciones (E7-S6, ADR-0033 §3).
//! Variables en el README.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let _telemetry = match ak_telemetry::init("ak-telegram") {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("ak-telegram: telemetría: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = match ak_channels_telegram::Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "configuración inválida");
            eprintln!("ak-telegram: {err}");
            return ExitCode::FAILURE;
        }
    };
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    match ak_channels_telegram::run(config, shutdown).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "el adaptador terminó con error");
            eprintln!("ak-telegram: {err}");
            ExitCode::FAILURE
        }
    }
}
