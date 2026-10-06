#![forbid(unsafe_code)]
//! `akctl`: crear issues y ver el estado del sistema. Usuario de la aplicación
//! (`AK_APP_DATABASE_URL`); tenant `AK_TENANT_ID` (por defecto el interno).

use std::error::Error;
use std::process::ExitCode;

use ak_cli::{
    Command, budget_report, create_issue, parse_args, render_budgets, render_text, reset_breaker,
    set_budget, status,
};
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
    if let Command::SetBudget(request) = &command {
        // Los límites los fija un operador humano, nunca la aplicación (E5-S2).
        let url = std::env::var("AK_OPERATOR_DATABASE_URL")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or(
                "akctl budget set necesita AK_OPERATOR_DATABASE_URL (rol agentkernel_operator)",
            )?;
        let pool = ak_store::connect(&DbConfig {
            url,
            max_connections: 1,
        })
        .await?;
        let id = set_budget(&pool, tenant, request).await?;
        println!("presupuesto {id} fijado por {}", request.actor);
        pool.close().await;
        return Ok(());
    }
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    match command {
        Command::SetBudget(_) => unreachable!("se atiende antes con la conexión de operador"),
        Command::Budgets { json } => {
            let budgets = budget_report(&pool, tenant).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&budgets)?);
            } else {
                print!("{}", render_budgets(&budgets));
            }
        }
        Command::ResetBreaker { target, actor } => {
            println!("{}", reset_breaker(&pool, tenant, &target, &actor).await?);
        }
        Command::CreateIssue(request) => {
            let issue = create_issue(&pool, tenant, &request).await?;
            println!(
                "issue {} creado (rol {}, estado open, intentos máx. {})",
                issue.id, issue.role, issue.max_attempts
            );
        }
        Command::Status { json } => {
            let report = status(&pool, tenant).await?;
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
