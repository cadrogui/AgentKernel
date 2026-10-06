#![forbid(unsafe_code)]
//! `akctl`: crear issues y ver el estado del sistema. Usuario de la aplicación
//! (`AK_APP_DATABASE_URL`); tenant `AK_TENANT_ID` (por defecto el interno). `issue create`
//! enruta el pedido con la tabla de `AK_ROUTING_FILE` (E2-S1).

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use ak_cli::{Command, create_issue, parse_args, render_text, status};
use ak_domain::TenantId;
use ak_rules::{Router, RouterConsumer};
use ak_store::DbConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("akctl: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = parse_args(&args)?;
    let tenant = match std::env::var("AK_TENANT_ID") {
        Ok(value) if !value.trim().is_empty() => {
            TenantId::from_uuid(value.trim().parse().map_err(|_| "AK_TENANT_ID inválido")?)
        }
        _ => TenantId::INTERNAL,
    };
    // La tabla se compila antes de tocar la base: una regla inválida no deja nada escrito.
    let router = match &command {
        Command::CreateIssue(_) => {
            let path = std::env::var("AK_ROUTING_FILE")
                .ok()
                .filter(|p| !p.trim().is_empty())
                .ok_or("falta AK_ROUTING_FILE (tabla de ruteo; ver README)")?;
            Some(RouterConsumer::new(Arc::new(Router::load(
                &PathBuf::from(path),
            )?)))
        }
        Command::Status { .. } => None,
    };
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    match command {
        Command::CreateIssue(request) => {
            let router = router.expect("compilada arriba");
            let issue = create_issue(&pool, tenant, &request, &router).await?;
            println!(
                "issue {} creado (rol {}, estado open, intentos máx. {})",
                issue.id, issue.role, issue.max_attempts
            );
        }
        Command::Status { json } => {
            let report = status(&pool).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", render_text(&report));
            }
        }
    }
    pool.close().await;
    Ok(())
}
