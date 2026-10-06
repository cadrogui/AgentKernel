#![forbid(unsafe_code)]
//! Binario del plano de ejecución. En E0-S2 solo verifica la base y espera la señal de
//! parada; el supervisor y los drivers llegan con sus historias.

use std::error::Error;
use std::process::ExitCode;

use ak_store::DbConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ak-worker: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let _telemetry = ak_telemetry::init("ak-worker")?;
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    ak_store::ping(&pool).await?;
    tracing::info!("ak-worker conectado a Postgres; sin trabajo que tomar todavía");
    tokio::signal::ctrl_c().await?;
    pool.close().await;
    Ok(())
}
