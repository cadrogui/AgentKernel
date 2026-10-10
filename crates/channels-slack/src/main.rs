#![forbid(unsafe_code)]
//! `ak-slack`: adaptador de Slack por Socket Mode (E7-S1, ADR-0027). Variables en el README.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let _telemetry = match ak_telemetry::init("ak-slack") {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("ak-slack: telemetría: {err}");
            return ExitCode::FAILURE;
        }
    };
    let config = match ak_channels_slack::Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "configuración inválida");
            eprintln!("ak-slack: {err}");
            return ExitCode::FAILURE;
        }
    };
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    match ak_channels_slack::run(config, shutdown).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "el adaptador terminó con error");
            eprintln!("ak-slack: {err}");
            ExitCode::FAILURE
        }
    }
}
