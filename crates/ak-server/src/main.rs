#![forbid(unsafe_code)]
//! Binario del plano de control: `migrate`, `openapi` (imprime el documento OpenAPI) y `serve`
//! con `/health` (E0-S2), `/metrics` (E0-S4), la API v1 (E9-S1, ADR-0021) y los webhooks de
//! ingress bajo `/hooks` (E1-S2..S4, ADR-0023).

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use ak_ingress::{IngressConfig, IngressState};
use ak_store::{DbConfig, PgPool};
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;

const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ak-server: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn Error>> {
    let command = std::env::args().nth(1);
    if !matches!(
        command.as_deref(),
        None | Some("serve") | Some("migrate") | Some("openapi")
    ) {
        return Err(format!(
            "subcomando desconocido {command:?}; uso: ak-server [serve | migrate | openapi]"
        )
        .into());
    }
    if command.as_deref() == Some("openapi") {
        print!("{}", ak_api::openapi_json());
        return Ok(());
    }
    let _telemetry = ak_telemetry::init("ak-server")?;

    if command.as_deref() == Some("migrate") {
        // Migrar exige al dueño de las tablas; servir, al usuario de la aplicación.
        let owner = ak_store::connect(&DbConfig::owner_from_env()?).await?;
        let applied = ak_store::migrate(&owner).await?;
        println!("ak-server migrate: {applied} migración(es) aplicada(s)");
        return Ok(());
    }
    // El server nunca administra API keys (ADR-0024): ni la URL del rol en el entorno.
    ak_store::forbid_admin_url_in_env()?;
    // Roles que expone GET /v1/roles: los mismos archivos que carga el worker.
    let roles = match std::env::var("AK_ROLES_DIR") {
        Ok(dir) if !dir.trim().is_empty() => ak_api::load_roles_dir(&PathBuf::from(dir))?,
        _ => Vec::new(),
    };
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    // Operador humano (E8-S3, ADR-0026): definir y cerrar objetivos. Opcional; sin ella esos
    // endpoints responden 503. Usuario LOGIN miembro de `agentkernel_operator` (ADR-0026).
    let operator = match std::env::var("AK_OPERATOR_DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Some(
            ak_store::connect(&DbConfig {
                url,
                max_connections: 2,
            })
            .await?,
        ),
        _ => None,
    };
    // Configuración inválida (secreto ambiguo, schema roto, GitHub sin identidad propia)
    // impide arrancar; una fuente sin secreto responde 401.
    let ingress = IngressConfig::from_env()?;
    tracing::info!(config = %ingress.summary(), "ingress configurado");

    let addr = std::env::var("AK_HTTP_ADDR").unwrap_or_else(|_| DEFAULT_HTTP_ADDR.to_string());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|err| format!("no se pudo escuchar en {addr}: {err}"))?;
    tracing::info!(%addr, "ak-server escuchando");
    let metrics = ak_telemetry::Metrics::new()?;
    axum::serve(
        listener,
        ak_telemetry::with_observability(app(pool, roles, ingress, operator), metrics),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}

fn app(
    pool: PgPool,
    roles: Vec<ak_api::dto::Role>,
    ingress: IngressConfig,
    operator: Option<PgPool>,
) -> Router {
    let api = ak_api::router(ak_api::ApiState {
        pool: pool.clone(),
        roles: Arc::from(roles),
        operator,
    });
    router(pool, ingress).merge(api)
}

fn router(pool: PgPool, ingress: IngressConfig) -> Router {
    let hooks = ak_ingress::router(IngressState::new(pool.clone(), ingress));
    Router::new()
        .route("/health", get(health))
        .with_state(pool)
        .nest("/hooks", hooks)
}

async fn health(State(pool): State<PgPool>) -> StatusCode {
    match ak_store::ping(&pool).await {
        Ok(()) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn empty_ingress() -> IngressConfig {
        IngressConfig::from_vars([(
            "AK_HOOK_SCHEMAS_DIR".to_string(),
            "/nonexistent".to_string(),
        )])
        .unwrap()
    }

    #[sqlx::test(migrations = false)]
    async fn hooks_without_configuration_answer_401_not_404(pool: PgPool) {
        for path in [
            "/hooks/github",
            "/hooks/generic/x",
            "/hooks/alertmanager",
            "/hooks/grafana",
        ] {
            let response = router(pool.clone(), empty_ingress())
                .oneshot(Request::post(path).body(Body::from("{}")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[sqlx::test(migrations = false)]
    async fn health_is_ok_with_database(pool: PgPool) {
        let response = router(pool, empty_ingress())
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test(migrations = false)]
    async fn health_is_unavailable_without_database(pool: PgPool) {
        pool.close().await;
        let response = router(pool, empty_ingress())
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
