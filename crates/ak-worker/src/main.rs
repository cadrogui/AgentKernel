#![forbid(unsafe_code)]
//! Binario del plano de ejecución. `ak-worker` corre hasta Ctrl-C; `ak-worker --until-idle`
//! corre hasta que no quede trabajo que pueda tomar (demo y pruebas).
//!
//! Salvaguardas de gasto (ADR-0018): no arranca sin `AK_CLAUDE_BIN` explícito y no abre más
//! de `AK_MAX_RUNS_PER_DAY` corridas por día (por defecto 5).

use std::error::Error;
use std::process::ExitCode;

use ak_store::DbConfig;
use ak_worker::{Worker, WorkerConfig};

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
    let mode = std::env::args().nth(1);
    let until_idle = match mode.as_deref() {
        None => false,
        Some("--until-idle") => true,
        Some(other) => {
            return Err(
                format!("argumento desconocido {other:?}; uso: ak-worker [--until-idle]").into(),
            );
        }
    };
    // El worker nunca administra API keys (ADR-0024) ni opera como `agentkernel_operator`
    // (ADR-0075 §3): ni esas URLs en el entorno.
    ak_store::forbid_admin_url_in_env()?;
    ak_store::forbid_operator_url_in_env()?;
    // Sin binario explícito no se toca la base ni se lanza nada.
    let config = WorkerConfig::from_env()?;
    let _telemetry = ak_telemetry::init("ak-worker")?;
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    ak_store::ping(&pool).await?;
    tracing::info!(
        claude_bin = %config.claude_bin.display(),
        roles_dir = %config.roles_dir.display(),
        max_runs_per_day = config.max_runs_per_day,
        "ak-worker arrancando"
    );
    let metrics = ak_telemetry::Metrics::new()?;
    let mut worker = Worker::new(config, pool.clone(), metrics).await?;
    if until_idle {
        let runs = worker.run_until_idle().await?;
        tracing::info!(
            runs = runs.len(),
            "ak-worker sin trabajo que pueda tomar; termina"
        );
    } else {
        worker
            .run_forever(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
    }
    pool.close().await;
    Ok(())
}
