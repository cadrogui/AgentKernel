#![forbid(unsafe_code)]
//! `akctl`: ver `ak_cli` y ADR-0024. Lecturas y operaciones por la API (`AK_API_URL`,
//! `AK_API_KEY`); administración de keys con el rol administrativo (`AK_ADMIN_DATABASE_URL`,
//! tenant `AK_TENANT_ID`, por defecto el interno). Códigos de salida en `ak_cli::EXIT_*`.

use std::process::ExitCode;

use ak_cli::{
    ApiClient, CliError, Command, EXIT_OK, OPERATOR_URL_VAR, Transport, add_hook, budget_report,
    create_key, disable_hook, halt_platform_direct, parse_args, policy_check, render_budgets,
    render_platform_halt, render_platform_resume, reset_breaker, resume_platform_direct,
    revoke_key, run_api, set_budget, sync_credentials,
};
use ak_domain::TenantId;
use ak_hooks::HooksConfig;
use ak_store::DbConfig;

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("akctl: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

async fn run() -> Result<u8, CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let invocation = parse_args(&args)?;
    // Sin red ni base: el PEP del sandbox la llama antes de cada herramienta (E6-S2).
    if let Command::PolicyCheck(check) = &invocation.command {
        let (out, code) = policy_check(check, invocation.json, |name| std::env::var(name).ok())?;
        print!("{out}");
        return Ok(code);
    }
    match invocation.command.transport() {
        Transport::None | Transport::Api => {
            let api = ApiClient::from_env()?;
            print!(
                "{}",
                run_api(&api, &invocation.command, invocation.json).await?
            );
        }
        Transport::AdminDatabase => admin(invocation.command, invocation.json).await?,
        Transport::OperatorDatabase => operator(invocation.command, invocation.json).await?,
    }
    Ok(EXIT_OK)
}

fn tenant_from_env() -> Result<TenantId, CliError> {
    match std::env::var("AK_TENANT_ID") {
        Ok(value) if !value.trim().is_empty() => {
            Ok(TenantId::from_uuid(value.trim().parse().map_err(|_| {
                CliError::Config("AK_TENANT_ID inválido".to_owned())
            })?))
        }
        _ => Ok(TenantId::INTERNAL),
    }
}

/// Presupuestos y breaker: rol `agentkernel_operator`, nunca la conexión de la aplicación
/// (ADR-0022, L-077). La app no tiene permiso: con su URL, la base responde 42501.
async fn operator(command: Command, json: bool) -> Result<(), CliError> {
    let tenant = tenant_from_env()?;
    let url = std::env::var(OPERATOR_URL_VAR)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            CliError::Config(format!(
                "falta {OPERATOR_URL_VAR} (usuario del rol agentkernel_operator)"
            ))
        })?;
    let pool = ak_store::connect(&DbConfig {
        url,
        max_connections: 1,
    })
    .await?;
    let result = match command {
        Command::Budgets => budget_report(&pool, tenant).await.and_then(|b| {
            if json {
                println!("{}", serde_json::to_string_pretty(&b)?);
            } else {
                print!("{}", render_budgets(&b));
            }
            Ok(())
        }),
        Command::SetBudget(request) => set_budget(&pool, tenant, &request)
            .await
            .map(|id| println!("presupuesto {id} fijado por {}", request.actor)),
        Command::ResetBreaker { target, actor } => reset_breaker(&pool, tenant, &target, &actor)
            .await
            .map(|text| println!("{text}")),
        Command::PlatformHalt {
            reason,
            actor: Some(actor),
            ..
        } => halt_platform_direct(&pool, tenant, &actor, &reason)
            .await
            .and_then(|res| {
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", render_platform_halt(&res));
                }
                Ok(())
            }),
        Command::PlatformResume {
            reason,
            actor: Some(actor),
            ..
        } => resume_platform_direct(&pool, tenant, &actor, reason.as_deref())
            .await
            .and_then(|res| {
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    print!("{}", render_platform_resume(&res));
                }
                Ok(())
            }),
        other => Err(CliError::Usage(format!(
            "{other:?} no es un comando de operador"
        ))),
    };
    pool.close().await;
    result
}

async fn admin(command: Command, json: bool) -> Result<(), CliError> {
    let tenant = match std::env::var("AK_TENANT_ID") {
        Ok(value) if !value.trim().is_empty() => TenantId::from_uuid(
            value
                .trim()
                .parse()
                .map_err(|_| CliError::Config("AK_TENANT_ID inválido".to_owned()))?,
        ),
        _ => TenantId::INTERNAL,
    };
    let config = DbConfig::admin_from_env().map_err(|e| CliError::Config(e.to_string()))?;
    let pool = ak_store::connect(&config).await?;
    ak_store::verify_admin_privileges(&pool).await?;
    let result = match command {
        // La key completa sale en texto plano A PROPÓSITO, también con `--json`: es la única vez
        // que existe fuera del cliente y quien la pidió tiene que poder guardarla (ADR-0024).
        // Solo a stdout, nunca a stderr ni a logs.
        Command::CreateKey(request) => create_key(&pool, tenant, &request).await.map(|key| {
            eprintln!(
                "key {} creada (prefijo {}). Guardala ahora: no se vuelve a mostrar.",
                key.id, key.prefix
            );
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": key.id,
                        "prefix": key.prefix,
                        "token": key.token.expose(),
                    })
                );
            } else {
                println!("{}", key.token.expose());
            }
        }),
        Command::RevokeKey { prefix, by } => revoke_key(&pool, &prefix, &by)
            .await
            .map(|()| println!("key {prefix} revocada")),
        Command::AddHook(request) => {
            // La misma validación de destino que el despachador (ADR-0032).
            let vars = std::env::vars().filter(|(k, _)| {
                k == ak_hooks::config::ALLOW_HTTP || k == ak_hooks::config::ALLOW_CIDRS
            });
            match HooksConfig::from_vars(vars) {
                Err(err) => Err(CliError::Config(err.to_string())),
                Ok(hooks) => add_hook(
                    &pool,
                    tenant,
                    &request,
                    hooks.allow_http,
                    &hooks.allow_cidrs,
                )
                .await
                .and_then(|created| {
                    if json {
                        println!("{}", serde_json::to_string(&created)?);
                    } else {
                        println!(
                            "hook {} ({}) registrado; el secreto de firma va en {} de ak-server",
                            created.name, created.id, created.secret_var
                        );
                    }
                    Ok(())
                }),
            }
        }
        Command::DisableHook { name, by } => disable_hook(&pool, &name, &by)
            .await
            .map(|()| println!("hook {name} deshabilitado")),
        Command::SyncCredentials {
            file,
            by,
            allow_empty,
        } => match ak_cli::load_credential_catalog(&file) {
            Err(err) => Err(err),
            Ok(catalog) => sync_credentials(&pool, &catalog, &by, allow_empty)
                .await
                .and_then(|report| {
                    if json {
                        println!("{}", serde_json::to_string(&report)?);
                    } else {
                        println!(
                            "catálogo de credenciales: {} con cambios, {} sin cambios, {} quitadas",
                            report.changed.len(),
                            report.unchanged.len(),
                            report.removed.len()
                        );
                    }
                    Ok(())
                }),
        },
        other => Err(CliError::Usage(format!(
            "{other:?} no es un comando de administración"
        ))),
    };
    pool.close().await;
    result
}
