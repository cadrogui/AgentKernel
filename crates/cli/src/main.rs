#![forbid(unsafe_code)]
//! `akctl`: crear issues, objetivos y ver el estado del sistema. Usuario de la aplicación
//! (`AK_APP_DATABASE_URL`); definir y cerrar objetivos, conexión de operador humano
//! (`AK_OPERATOR_DATABASE_URL`, ADR-0026). Tenant `AK_TENANT_ID` (por defecto el interno).

use std::error::Error;
use std::process::ExitCode;

use ak_cli::{
    Command, add_key_result, close_objective, create_issue, create_key, create_objective,
    list_objectives, parse_args, recompute_objective, render_objective, render_text, revoke_key,
    show_objective, status,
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
    let pool = if command.needs_operator() {
        let url = std::env::var("AK_OPERATOR_DATABASE_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .ok_or(
                "definir y cerrar objetivos es una acción humana: falta AK_OPERATOR_DATABASE_URL \
                 (conexión de operador; la de la aplicación no tiene permiso)",
            )?;
        ak_store::connect(&DbConfig {
            url,
            max_connections: 2,
        })
        .await?
    } else {
        let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
        ak_store::verify_app_privileges(&pool).await?;
        pool
    };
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
        Command::CreateObjective(request) => {
            let id = create_objective(&pool, tenant, &request).await?;
            println!("objetivo {id} creado; agregá sus KR con `akctl objective kr add {id} ...`");
        }
        Command::AddKeyResult(request) => {
            let id = add_key_result(&pool, tenant, &request).await?;
            println!("KR {id} agregado al objetivo {}", request.objective_id);
        }
        Command::CloseObjective { id, by } => {
            if !close_objective(&pool, tenant, id, &by).await? {
                return Err(format!("el objetivo {id} ya no estaba activo").into());
            }
            println!("objetivo {id} cerrado por {by}");
        }
        Command::ListObjectives { json } => {
            let list = list_objectives(&pool, tenant).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("(sin objetivos)");
            } else {
                for o in &list {
                    print!("{}", render_objective(o));
                }
            }
        }
        Command::ShowObjective { id, json } => {
            let o = show_objective(&pool, tenant, id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&o)?);
            } else {
                print!("{}", render_objective(&o));
            }
        }
        Command::RecomputeObjective { id } => {
            let prometheus = std::env::var("AK_PROMETHEUS_URL").ok();
            let report = recompute_objective(&pool, tenant, id, prometheus.as_deref()).await?;
            println!(
                "objetivo {id}: {:?}, {} KR cambiados, {} con error{}{}",
                report.status,
                report.changed.len(),
                report.errors.len(),
                if report.done { ", cumplido" } else { "" },
                report
                    .stalled
                    .map(|c| format!(", estancado ({})", c.as_str()))
                    .unwrap_or_default()
            );
            for (kr, err) in &report.errors {
                println!("  KR {kr}: {err}");
            }
            let o = show_objective(&pool, tenant, id).await?;
            print!("{}", render_objective(&o));
        }
    }
    pool.close().await;
    Ok(())
}
