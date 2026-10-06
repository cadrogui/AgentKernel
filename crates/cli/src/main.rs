#![forbid(unsafe_code)]
//! `akctl`: crear issues y ver el estado del sistema. Usuario de la aplicación
//! (`AK_APP_DATABASE_URL`); tenant `AK_TENANT_ID` (por defecto el interno).

use std::error::Error;
use std::process::ExitCode;

use ak_cli::{Command, create_issue, create_key, parse_args, render_text, revoke_key, status};
use ak_domain::TenantId;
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
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    match command {
        Command::CreateIssue(request) => {
            let issue = create_issue(&pool, tenant, &request).await?;
            println!(
                "issue {} creado (rol {}, estado open, intentos máx. {})",
                issue.id, issue.role, issue.max_attempts
            );
        }
        Command::CreateKey(request) => {
            let key = create_key(&pool, tenant, &request).await?;
            println!(
                "key {} creada (prefijo {}). Guardala ahora: no se vuelve a mostrar.",
                key.id, key.prefix
            );
            println!("{}", key.token.expose());
        }
        Command::RevokeKey { prefix, by } => {
            if !revoke_key(&pool, &prefix, &by).await? {
                return Err(format!("no hay una key vigente con prefijo {prefix}").into());
            }
            println!("key {prefix} revocada");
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
