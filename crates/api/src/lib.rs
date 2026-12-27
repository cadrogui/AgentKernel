#![forbid(unsafe_code)]
//! API HTTP v1 (E9-S1, ADR-0021): puerto primario del plano de control para UI, canales, CLI y
//! el adaptador de Teams. Plano de control: sin LLM ni prompts (invariante 1, `lint-arch`).
//!
//! `router` monta `/v1/*` (auth por API key con scopes) y `/openapi.json` (sin auth). El
//! documento OpenAPI sale de las anotaciones de `handlers` (`ApiDoc`); `docs/openapi.json` es su
//! copia versionada y un test falla si difieren.

pub mod approvals;
pub mod auth;
pub mod control;
pub mod dto;
pub mod error;
pub mod experiments;
pub mod handlers;
pub mod memory;
pub mod objectives;
pub mod pagination;
pub mod roles;
pub mod threads;
pub mod world;

use std::sync::Arc;

use ak_store::PgPool;
use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

pub use auth::{GeneratedKey, Scope, generate_key};
pub use roles::{RolesError, load_dir as load_roles_dir};

/// Estado compartido por los handlers.
#[derive(Clone)]
pub struct ApiState {
    pub pool: PgPool,
    /// Roles de `AK_ROLES_DIR`, leídos al arrancar.
    pub roles: Arc<[dto::Role]>,
    /// Registro de repositorios (`AK_REPOS_FILE`, ADR-0074 §1), leído al arrancar.
    pub repos: Arc<ak_policy::repos::RepoRegistry>,
    /// Object store de trazas (`AK_TRACES_DIR`, E3-S5). `None`: `GET /v1/runs/{id}/trace`
    /// responde 501.
    pub traces: Option<Arc<dyn ak_store::objects::ObjectStore>>,
    /// Conexión de operador humano (`AK_OPERATOR_DATABASE_URL`) para definir y cerrar
    /// objetivos (E8-S3, ADR-0026), pausar, reanudar y resetear el breaker (E7-S4, ADR-0060) y
    /// parar o reanudar la plataforma (ADR-0075): esas funciones no están concedidas a la
    /// aplicación. Sin ella, esos endpoints responden 503.
    pub operator: Option<PgPool>,
    /// Métricas Prometheus compartidas con `ak-server` (ADR-0075 §8: `platform_halted{tenant}`).
    pub metrics: Option<ak_telemetry::Metrics>,
    /// Cupo de issues activos por objetivo (`AK_PLANNING_MAX_ISSUES`, RH-22). `None` usa el
    /// valor por defecto de [`ak_domain::PlanningLimits`] (10).
    pub objective_max_issues: Option<u32>,
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "AgentKernel API",
        version = "1.0.0",
        description = "Plano de control de AgentKernel (E9-S1, ADR-0021). Auth: `Authorization: \
            Bearer ak_<prefix>_<secreto>` con scopes `read`, `operate`, `control`, `approve`. Sin key válida \
            responde 401; sin el scope, 403; recurso inexistente, 404. Paginación por cursor: \
            `limit` y `cursor` (el `next_cursor` de la página anterior)."
    ),
    paths(
        handlers::list_issues,
        handlers::create_issue,
        handlers::get_issue,
        handlers::reopen_issue,
        threads::get_thread,
        threads::bind_thread,
        threads::find_thread,
        control::pause_issue,
        control::cancel_issue,
        control::resume_issue,
        control::reset_issue_breaker,
        control::create_comment,
        control::pause_role,
        control::resume_role,
        control::reset_role_breaker,
        control::halt_platform,
        control::resume_platform,
        control::list_budgets,
        handlers::list_runs,
        handlers::get_run,
        handlers::get_run_cache,
        handlers::get_run_trace,
        handlers::get_tool_job_log,
        handlers::list_ledger,
        handlers::list_events,
        handlers::get_event,
        handlers::get_stats,
        handlers::get_skill_usage,
        handlers::list_dead_letters,
        handlers::list_roles,
        handlers::get_role,
        handlers::whoami,
        approvals::list_approvals,
        approvals::get_approval,
        approvals::approve,
        approvals::reject,
        objectives::list_objectives,
        objectives::create_objective,
        objectives::get_objective,
        objectives::add_key_result,
        objectives::close_objective,
        objectives::get_key_result,
        memory::list_memory,
        memory::purge_memory,
        world::get_neighborhood,
        world::get_last_healthy_deploy,
        world::list_service_incidents,
        experiments::list_experiments,
        experiments::get_experiment,
    ),
    modifiers(&BearerAuth),
    tags(
        (name = "issues", description = "Trabajo de los agentes y sus hilos en los canales"),
        (name = "runs", description = "Corridas"),
        (name = "ledger", description = "Asientos de uso (invariante 3)"),
        (name = "events", description = "Event log canónico"),
        (name = "stats", description = "Cifras del tenant (akctl status y stats)"),
        (name = "hooks", description = "Hooks salientes: DLQ (E12-S4)"),
        (name = "roles", description = "Roles declarados"),
        (name = "skills", description = "Uso de skills y candidatas a promoción (E10-S2)"),
        (name = "keys", description = "La key que llama (H21-D6)"),
        (name = "approvals", description = "Decisiones R3 (E6-S3)"),
        (name = "objectives", description = "Objetivos y key results (E8-S3)"),
        (name = "memory", description = "Memoria de los agentes por rol y proyecto (E10-S5)"),
        (name = "world", description = "Modelo del mundo: grafo proyectado del log (E12-S5)"),
        (name = "experiments", description = "Experimentos A/B por rol y su análisis (E13-S2)"),
        (name = "platform", description = "Parada de emergencia de la plataforma (ADR-0075)"),
    )
)]
pub struct ApiDoc;

struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        let mut http = Http::new(HttpAuthScheme::Bearer);
        http.bearer_format = Some("ak_<prefix>_<secreto>".to_owned());
        components.add_security_scheme("api_key", SecurityScheme::Http(http));
    }
}

/// El documento OpenAPI en JSON con formato estable (es lo que se versiona en
/// `docs/openapi.json`, con salto de línea final).
pub fn openapi_json() -> String {
    let mut json = ApiDoc::openapi()
        .to_pretty_json()
        .unwrap_or_else(|err| unreachable!("el OpenAPI siempre serializa: {err}"));
    json.push('\n');
    json
}

pub fn router(state: ApiState) -> Router {
    let v1 = Router::new()
        .route(
            "/issues",
            get(handlers::list_issues).post(handlers::create_issue),
        )
        .route("/issues/{id}", get(handlers::get_issue))
        .route("/issues/{id}/reopen", post(handlers::reopen_issue))
        .route(
            "/issues/{id}/threads/{channel}",
            get(threads::get_thread).put(threads::bind_thread),
        )
        .route("/issues/{id}/pause", post(control::pause_issue))
        .route("/issues/{id}/cancel", post(control::cancel_issue))
        .route("/issues/{id}/resume", post(control::resume_issue))
        .route(
            "/issues/{id}/breaker/reset",
            post(control::reset_issue_breaker),
        )
        .route("/issues/{id}/comments", post(control::create_comment))
        .route("/threads/{channel}", get(threads::find_thread))
        .route("/runs", get(handlers::list_runs))
        .route("/runs/{id}", get(handlers::get_run))
        .route("/runs/{id}/cache", get(handlers::get_run_cache))
        .route("/runs/{id}/trace", get(handlers::get_run_trace))
        .route("/tool-jobs/{id}/log", get(handlers::get_tool_job_log))
        .route("/ledger", get(handlers::list_ledger))
        .route("/events", get(handlers::list_events))
        .route("/events/{id}", get(handlers::get_event))
        .route("/stats", get(handlers::get_stats))
        .route("/skills/usage", get(handlers::get_skill_usage))
        .route("/whoami", get(handlers::whoami))
        .route("/hooks/dead-letters", get(handlers::list_dead_letters))
        .route("/roles", get(handlers::list_roles))
        .route("/roles/{name}", get(handlers::get_role))
        .route("/roles/{name}/pause", post(control::pause_role))
        .route("/roles/{name}/resume", post(control::resume_role))
        .route(
            "/roles/{name}/breaker/reset",
            post(control::reset_role_breaker),
        )
        .route("/platform/halt", post(control::halt_platform))
        .route("/platform/resume", post(control::resume_platform))
        .route("/budgets", get(control::list_budgets))
        .route("/approvals", get(approvals::list_approvals))
        .route("/approvals/{id}", get(approvals::get_approval))
        .route("/approvals/{id}/approve", post(approvals::approve))
        .route("/approvals/{id}/reject", post(approvals::reject))
        .route(
            "/objectives",
            get(objectives::list_objectives).post(objectives::create_objective),
        )
        .route("/objectives/{id}", get(objectives::get_objective))
        .route(
            "/objectives/{id}/key_results",
            post(objectives::add_key_result),
        )
        .route("/objectives/{id}/close", post(objectives::close_objective))
        .route("/key_results/{id}", get(objectives::get_key_result))
        .route("/memory", get(memory::list_memory))
        .route("/memory/purge", post(memory::purge_memory))
        .route("/world/neighborhood", get(world::get_neighborhood))
        .route(
            "/world/services/{name}/last-healthy-deploy",
            get(world::get_last_healthy_deploy),
        )
        .route(
            "/world/services/{name}/incidents",
            get(world::list_service_incidents),
        )
        .route("/experiments", get(experiments::list_experiments))
        .route("/experiments/{id}", get(experiments::get_experiment))
        .fallback(handlers::unknown_route)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ))
        .with_state(state.clone());
    // `nest` no cubre `/v1/` (barra final): sin esta ruta caía en el 404 del router de afuera
    // sin pasar por la auth (L-005). Misma auth y mismo 404 que una ruta inexistente de `/v1`.
    let v1_root = any(handlers::unknown_route)
        .layer(middleware::from_fn_with_state(state, auth::authenticate));
    Router::new()
        .route("/v1/", v1_root)
        .nest("/v1", v1)
        .route("/openapi.json", get(serve_openapi))
}

async fn serve_openapi() -> impl IntoResponse {
    ([(CONTENT_TYPE, "application/json")], openapi_json())
}
