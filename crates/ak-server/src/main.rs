#![forbid(unsafe_code)]
//! Binario del plano de control: `migrate`, `openapi` (imprime el documento OpenAPI) y `serve`
//! con `/health` (E0-S2), `/metrics` (E0-S4), la API v1 (E9-S1, ADR-0021), los webhooks de
//! ingress bajo `/hooks` (E1-S2..S4, ADR-0023) y, en segundo plano, el relay del outbox, el
//! router como consumidor del bus (E1-S5, E2-S1, ADR-0020) con su reconciliador (ADR-0031) y
//! los hooks salientes (E12-S4, ADR-0032), el chequeo semanal de retiro de modelos (E5-S5,
//! ADR-0036 §3), el digest diario de eficiencia (E5-S4, ADR-0056) y el consumidor del modelo del
//! mundo (E12-S5, ADR-0067). `world-rebuild` reconstruye esa proyección desde el log.

mod retirement;

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ak_hooks::{HooksConfig, HooksConsumer, HooksError};
use ak_ingress::{IngressConfig, IngressState};
use ak_rules::{ReconcileConfig, Router as RoutingTable, RouterConsumer};
use ak_store::bus;
use ak_store::objects::{FsObjectStore, ObjectStore};
use ak_store::{DbConfig, PgPool, StoreError};
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;

const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_ROUTING_FILE: &str = "policies/routing.toml";
const BUS_BATCH: i32 = 500;
const RELAY_INTERVAL: Duration = Duration::from_millis(500);
const ROUTER_CATCH_UP: Duration = Duration::from_secs(30);
const HOOKS_CATCH_UP: Duration = Duration::from_secs(30);
/// Señales de vida (E7-S5): `AK_RUN_STALL_SECS` (600), `AK_WORKER_STALE_SECS` (120) y la pasada
/// cada `AK_LIVENESS_INTERVAL_SECS` (15).
const DEFAULT_RUN_STALL: Duration = Duration::from_secs(600);
const DEFAULT_WORKER_STALE: Duration = Duration::from_secs(120);
const DEFAULT_LIVENESS_INTERVAL: Duration = Duration::from_secs(15);
/// Digest diario de eficiencia (E5-S4): cada `AK_EFFICIENCY_DIGEST_TICK_SECS` (900) mira si el
/// día UTC anterior ya tiene su `efficiency.daily`; `AK_EFFICIENCY_DIGEST=off` lo apaga.
const DEFAULT_DIGEST_TICK: Duration = Duration::from_secs(900);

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
        None | Some("serve") | Some("migrate") | Some("openapi") | Some("world-rebuild")
    ) {
        return Err(format!(
            "subcomando desconocido {command:?}; uso: ak-server [serve | migrate | openapi | world-rebuild]"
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
    if command.as_deref() == Some("world-rebuild") {
        // Reconstruye el modelo del mundo del tenant interno desde el log (ADR-0067): la
        // proyección es de la app, el log no se toca.
        let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
        ak_store::verify_app_privileges(&pool).await?;
        let rebuilt = ak_worldmodel::rebuild(&pool, ak_domain::TenantId::INTERNAL).await?;
        println!(
            "ak-server world-rebuild: {} evento(s), digest {}",
            rebuilt.events, rebuilt.digest
        );
        return Ok(());
    }
    // Una regla inválida o una tabla ausente impiden arrancar (E2-S1). Por defecto, la tabla de
    // producción `policies/routing.toml` (D4).
    let routing_file = std::env::var("AK_ROUTING_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ROUTING_FILE.to_owned());
    let routing = RouterConsumer::new(Arc::new(RoutingTable::load(&PathBuf::from(routing_file))?));
    // Roles que expone GET /v1/roles: los mismos archivos que carga el worker.
    let roles = match std::env::var("AK_ROLES_DIR") {
        Ok(dir) if !dir.trim().is_empty() => ak_api::load_roles_dir(&PathBuf::from(dir))?,
        _ => Vec::new(),
    };
    // Una política inválida impide arrancar (E6-S2, ADR-0038).
    let policies_dir = PathBuf::from(
        std::env::var("AK_POLICIES_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "policies".to_owned()),
    );
    let policy = ak_policy::PolicyEngine::load_dir(&policies_dir)?;
    // Registro de repositorios (ADR-0074 §1): mismo cargador que el worker.
    let repos_file = std::env::var("AK_REPOS_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from);
    let repos = ak_policy::repos::RepoRegistry::load(repos_file.as_deref(), &policies_dir)
        .map_err(|e| format!("AK_REPOS_FILE: {e}"))?;
    // Configuración inválida (secreto ambiguo, schema roto, GitHub o GitLab sin identidad propia
    // o sin lista de repos permitidos, o incoherencia de mayúsculas con el registro) impide
    // arrancar; una fuente sin secreto responde 401.
    let ingress = IngressConfig::from_env()?;
    ingress.check_repo_casing(repos.iter().map(|entry| entry.name.as_str()))?;
    tracing::info!(config = %ingress.summary(), "ingress configurado");
    // Trazas de corridas (E3-S5): el mismo directorio que AK_TRACES_DIR del worker.
    let traces: Option<Arc<dyn ObjectStore>> = match std::env::var("AK_TRACES_DIR") {
        Ok(dir) if !dir.trim().is_empty() => Some(Arc::new(FsObjectStore::open(dir)?)),
        _ => None,
    };
    let pool = ak_store::connect(&DbConfig::app_from_env()?).await?;
    ak_store::verify_app_privileges(&pool).await?;
    let git_sha = policies_git_sha(&policies_dir);
    let version = ak_store::policies::record_version(
        &mut *pool.acquire().await?,
        &git_sha,
        policy.digest(),
        &policy.policy_ids(),
    )
    .await?;
    tracing::info!(%version, %git_sha, digest = policy.digest(), "políticas cargadas");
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
    // Hooks salientes: un secreto ambiguo o un valor inválido impide arrancar.
    let hooks = HooksConfig::from_env()?;
    // Planificación por objetivo (E8-S4, ADR-0054): opcional; un tope inválido impide arrancar.
    // `AK_PLANNING_MAX_ISSUES` se valida y aplica en `POST /v1/issues` aunque `AK_PLANNING_ROLE`
    // no esté definida (RH-22).
    let (planning, objective_max_issues) =
        planning_config_from_lookup(|name| std::env::var(name).ok())?;
    let objective_max_issues = Some(objective_max_issues);
    tracing::info!(config = %hooks.summary(), "hooks salientes configurados");
    let reconcile = reconcile_config_from_env()?;
    let liveness = liveness_config_from_env()?;
    let retirement = retirement::RetirementConfig::from_env()?;
    let digest_tick = match std::env::var("AK_EFFICIENCY_DIGEST")
        .as_deref()
        .map(str::trim)
    {
        Ok("off") => None,
        Ok("on" | "") | Err(std::env::VarError::NotPresent) => Some(positive_secs(
            "AK_EFFICIENCY_DIGEST_TICK_SECS",
            DEFAULT_DIGEST_TICK,
        )?),
        Ok(other) => {
            return Err(
                format!("valor inválido en AK_EFFICIENCY_DIGEST: {other:?} (on|off)").into(),
            );
        }
        Err(err) => return Err(format!("AK_EFFICIENCY_DIGEST: {err}").into()),
    };
    let metrics = ak_telemetry::Metrics::new()?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut bus_tasks = spawn_bus(
        &pool, routing, hooks, planning, reconcile, &metrics, &stopped,
    );
    bus_tasks.push(spawn_liveness(&pool, liveness, &metrics, &stopped));
    match digest_tick {
        Some(tick) => bus_tasks.push(spawn_efficiency_digest(&pool, tick, &metrics, &stopped)),
        None => tracing::warn!("AK_EFFICIENCY_DIGEST=off: sin digest diario de eficiencia"),
    }
    match retirement {
        Some(config) => bus_tasks.push(tokio::spawn(retirement::run(
            pool.clone(),
            config,
            roles.clone(),
            stopped.clone(),
        ))),
        None => tracing::warn!("AK_RETIREMENT_CHECK=off: sin chequeo de retiro de modelos"),
    }

    let addr = std::env::var("AK_HTTP_ADDR").unwrap_or_else(|_| DEFAULT_HTTP_ADDR.to_string());
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|err| format!("no se pudo escuchar en {addr}: {err}"))?;
    tracing::info!(%addr, "ak-server escuchando");
    axum::serve(
        listener,
        ak_telemetry::with_observability(
            app(
                pool,
                roles,
                repos,
                ingress,
                traces,
                operator,
                metrics.clone(),
                objective_max_issues,
            ),
            metrics,
        ),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    let _ = stop.send(true);
    for task in bus_tasks {
        task.await??;
    }
    Ok(())
}

/// Comando `git` con entorno limpio y sin configuración global ni del sistema para leer el HEAD
/// del directorio de políticas (paridad con `ak-worker`, sin heredar secretos ni URLs del server).
fn policies_git_sha_command_with(
    bin: &std::path::Path,
    dir: &std::path::Path,
) -> std::process::Command {
    let mut cmd = std::process::Command::new(bin);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", "/dev/null");
    cmd.env("XDG_CONFIG_HOME", "/dev/null");
    cmd.env("XDG_CACHE_HOME", "/dev/null");
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "credential.helper=",
    ]);
    cmd.arg("-C").arg(dir).args(["rev-parse", "HEAD"]);
    cmd.stdin(std::process::Stdio::null());
    cmd
}

/// `AK_POLICIES_GIT_SHA` si viene (imagen sin `.git`); si no, el HEAD del repo que contiene las
/// políticas; si tampoco, `unknown` (el digest identifica igual lo cargado).
fn policies_git_sha(dir: &std::path::Path) -> String {
    if let Ok(sha) = std::env::var("AK_POLICIES_GIT_SHA")
        && !sha.trim().is_empty()
    {
        return sha.trim().to_owned();
    }
    policies_git_sha_command_with(std::path::Path::new("git"), dir)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|sha| sha.trim().to_owned())
        .filter(|sha| !sha.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

#[derive(Debug, Clone, Copy)]
struct LivenessConfig {
    interval: Duration,
    stall: Duration,
    stale: Duration,
}

fn positive_secs(name: &str, default: Duration) -> Result<Duration, Box<dyn Error>> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("valor inválido en {name}: {value:?}").into()),
        _ => Ok(default),
    }
}

/// Lee la configuración de planificación y el cupo `AK_PLANNING_MAX_ISSUES` (`1..=25`), validando
/// el cupo incluso cuando `AK_PLANNING_ROLE` no está definida (RH-22).
fn planning_config_from_lookup(
    get: impl Fn(&str) -> Option<String>,
) -> Result<(Option<ak_scheduler::PlanningConfig>, u32), String> {
    let max_issues = ak_scheduler::PlanningConfig::max_issues_from_lookup(&get)
        .map_err(|(name, value)| format!("valor inválido en {name}: {value:?}"))?;
    let planning = ak_scheduler::PlanningConfig::from_lookup(get)
        .map_err(|(name, value)| format!("valor inválido en {name}: {value:?}"))?;
    Ok((planning, max_issues))
}

fn liveness_config_from_env() -> Result<LivenessConfig, Box<dyn Error>> {
    Ok(LivenessConfig {
        interval: positive_secs("AK_LIVENESS_INTERVAL_SECS", DEFAULT_LIVENESS_INTERVAL)?,
        stall: positive_secs("AK_RUN_STALL_SECS", DEFAULT_RUN_STALL)?,
        stale: positive_secs("AK_WORKER_STALE_SECS", DEFAULT_WORKER_STALE)?,
    })
}

/// Loop de señales de vida del plano de control (E7-S5, ADR-0033 §2, ADR-0034 §2): corridas sin
/// actividad (`run.stalled`), ausencia de workers (`worker.missing` / `worker.back`) y
/// vencimiento de aprobaciones R3 (E6-S3). Todo SQL;
/// no despierta agentes. La próxima pasada se calcula desde ahora: nunca repite las perdidas
/// mientras el proceso estuvo caído (ADR-0034 §3).
fn spawn_liveness(
    pool: &PgPool,
    config: LivenessConfig,
    metrics: &ak_telemetry::Metrics,
    stopped: &tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<Result<(), StoreError>> {
    let scheduler = ak_scheduler::Scheduler::new(
        pool.clone(),
        ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
            ttl: Duration::from_secs(300),
            grace: Duration::from_secs(30),
        }),
        metrics.clone(),
    );
    let pool = pool.clone();
    let metrics = metrics.clone();
    let mut rx = stopped.clone();
    tokio::spawn(async move {
        loop {
            refresh_platform_halt_metrics(&pool, &metrics).await;
            match scheduler.detect_stalled(config.stall).await {
                Ok(stalled) if !stalled.is_empty() => {
                    tracing::warn!(runs = stalled.len(), "corridas sin actividad: run.stalled");
                }
                Ok(_) => {}
                Err(err) => tracing::error!(error = %err, "detección de corridas trabadas fallida"),
            }
            match scheduler.check_workers(config.stale).await {
                Ok(report) if !report.missing.is_empty() => {
                    tracing::warn!(
                        tenants = report.missing.len(),
                        "trabajo en cola sin workers: worker.missing"
                    );
                }
                Ok(report) if !report.back.is_empty() => {
                    tracing::info!(tenants = report.back.len(), "volvió un worker: worker.back");
                }
                Ok(_) => {}
                Err(err) => tracing::error!(error = %err, "latido de workers fallido"),
            }
            // Saga R3 (E6-S3, ADR-0047): lo que nadie decidió a tiempo vence; el timeout rechaza.
            match scheduler.expire_approvals().await {
                Ok(expired) if !expired.is_empty() => {
                    tracing::warn!(
                        approvals = expired.len(),
                        "aprobaciones R3 vencidas: rechazadas"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::error!(error = %err, "vencimiento de aprobaciones fallido"),
            }
            // Herramientas largas (E3-S4, ADR-0057): lo que ningún worker informó a tiempo se da
            // por perdido y despierta a su issue, aunque no quede ningún worker vivo.
            match scheduler.expire_tool_jobs().await {
                Ok(expired) if !expired.is_empty() => {
                    tracing::warn!(
                        tools = expired.len(),
                        "herramientas largas vencidas sin informe"
                    );
                }
                Ok(_) => {}
                Err(err) => tracing::error!(error = %err, "vencimiento de herramientas fallido"),
            }
            tokio::select! {
                _ = rx.wait_for(|stop| *stop) => return Ok(()),
                () = tokio::time::sleep(config.interval) => {}
            }
        }
    })
}

/// Actualiza el gauge `platform_halted{tenant}` (ADR-0075 §8) para los tenants con historial de
/// parada y garantiza la serie del tenant interno (0 si nunca se paró).
async fn refresh_platform_halt_metrics(pool: &PgPool, metrics: &ak_telemetry::Metrics) {
    let states = match pool.acquire().await {
        Ok(mut conn) => ak_store::platform_halts::current_states(&mut conn).await,
        Err(err) => Err(err.into()),
    };
    match states {
        Ok(states) => {
            let mut saw_internal = false;
            for (tenant, halted) in states {
                if tenant == ak_domain::TenantId::INTERNAL {
                    saw_internal = true;
                }
                metrics.set_platform_halted(&tenant.as_uuid().to_string(), halted);
            }
            if !saw_internal {
                metrics.set_platform_halted(
                    &ak_domain::TenantId::INTERNAL.as_uuid().to_string(),
                    false,
                );
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "no se pudo leer el estado de parada de emergencia");
        }
    }
}

/// Digest diario de eficiencia (E5-S4, ADR-0056): un `efficiency.daily` por tenant con
/// actividad en el día UTC anterior. Idempotente por día; solo SQL y una plantilla en el canal.
fn spawn_efficiency_digest(
    pool: &PgPool,
    tick: Duration,
    metrics: &ak_telemetry::Metrics,
    stopped: &tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<Result<(), StoreError>> {
    let scheduler = ak_scheduler::Scheduler::new(
        pool.clone(),
        ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
            ttl: Duration::from_secs(300),
            grace: Duration::from_secs(30),
        }),
        metrics.clone(),
    );
    let mut rx = stopped.clone();
    tokio::spawn(async move {
        loop {
            match scheduler.emit_efficiency_digest().await {
                Ok(report) if !report.emitted.is_empty() => tracing::info!(
                    day = ?report.day,
                    tenants = report.emitted.len(),
                    "digest diario de eficiencia emitido"
                ),
                Ok(_) => {}
                Err(err) => tracing::error!(error = %err, "digest diario de eficiencia fallido"),
            }
            tokio::select! {
                _ = rx.wait_for(|stop| *stop) => return Ok(()),
                () = tokio::time::sleep(tick) => {}
            }
        }
    })
}

/// `AK_RECONCILE_INTERVAL_SECS` (300), `AK_RECONCILE_SAMPLE` (200) y
/// `AK_RECONCILE_LOOKBACK_SECS` (86400): todos enteros positivos.
fn reconcile_config_from_env() -> Result<ReconcileConfig, Box<dyn Error>> {
    let defaults = ReconcileConfig::default();
    let positive = |name: &str, default: u64| -> Result<u64, Box<dyn Error>> {
        match std::env::var(name) {
            Ok(value) if !value.trim().is_empty() => value
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("valor inválido en {name}: {value:?}").into()),
            _ => Ok(default),
        }
    };
    Ok(ReconcileConfig {
        interval: Duration::from_secs(positive(
            "AK_RECONCILE_INTERVAL_SECS",
            defaults.interval.as_secs(),
        )?),
        sample: i64::try_from(positive(
            "AK_RECONCILE_SAMPLE",
            u64::try_from(defaults.sample)?,
        )?)?,
        lookback: Duration::from_secs(positive(
            "AK_RECONCILE_LOOKBACK_SECS",
            defaults.lookback.as_secs(),
        )?),
    })
}

/// Relay del outbox (al arrancar publica lo que quedó pendiente), el router de `AK_ROUTING_FILE`
/// (por defecto `policies/routing.toml`) escuchando `ak_events` (E1-S5) con su reconciliador
/// (ADR-0031), y los hooks salientes: el consumidor que encola las entregas y el despachador
/// (E12-S4). El worker corre las
/// mismas pasadas del relay y del router en cada vuelta; los consumidores son idempotentes, así
/// que pueden convivir. El reconciliador corre solo acá: es un lazo del plano de control, no
/// del worker.
fn spawn_bus(
    pool: &PgPool,
    router: RouterConsumer,
    hooks: HooksConfig,
    planning: Option<ak_scheduler::PlanningConfig>,
    reconcile: ReconcileConfig,
    metrics: &ak_telemetry::Metrics,
    stopped: &tokio::sync::watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<Result<(), StoreError>>> {
    let until_stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let mut tasks = Vec::new();
    let relay_pool = pool.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        bus::run_relay(&relay_pool, BUS_BATCH, RELAY_INTERVAL, until_stopped(rx)).await
    }));
    let reconciler = router.clone();
    let reconcile_pool = pool.clone();
    let reconcile_metrics = metrics.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        ak_rules::run_reconciler(
            &reconcile_pool,
            reconciler.router(),
            reconcile,
            &reconcile_metrics,
            until_stopped(rx),
        )
        .await
    }));
    let router_pool = pool.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        bus::run_consumer(
            &router_pool,
            &router,
            i64::from(BUS_BATCH),
            ROUTER_CATCH_UP,
            until_stopped(rx),
        )
        .await
    }));
    let consumer_pool = pool.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        bus::run_consumer(
            &consumer_pool,
            &HooksConsumer,
            i64::from(BUS_BATCH),
            HOOKS_CATCH_UP,
            until_stopped(rx),
        )
        .await
    }));
    let world_pool = pool.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        bus::run_consumer(
            &world_pool,
            &ak_worldmodel::WorldConsumer,
            i64::from(BUS_BATCH),
            HOOKS_CATCH_UP,
            until_stopped(rx),
        )
        .await
    }));
    if let Some(planning) = planning {
        let planner = ak_scheduler::PlannerConsumer::new(planning);
        let planner_pool = pool.clone();
        let rx = stopped.clone();
        tasks.push(tokio::spawn(async move {
            bus::run_consumer(
                &planner_pool,
                &planner,
                i64::from(BUS_BATCH),
                HOOKS_CATCH_UP,
                until_stopped(rx),
            )
            .await
        }));
    }
    let dispatcher_pool = pool.clone();
    let rx = stopped.clone();
    tasks.push(tokio::spawn(async move {
        ak_hooks::run_dispatcher(&dispatcher_pool, &hooks, until_stopped(rx))
            .await
            .map_err(|err| match err {
                HooksError::Store(err) => err,
                HooksError::Db(err) => StoreError::Db(err),
            })
    }));
    tasks
}

#[allow(clippy::too_many_arguments)]
fn app(
    pool: PgPool,
    roles: Vec<ak_api::dto::Role>,
    repos: ak_policy::repos::RepoRegistry,
    ingress: IngressConfig,
    traces: Option<Arc<dyn ObjectStore>>,
    operator: Option<PgPool>,
    metrics: ak_telemetry::Metrics,
    objective_max_issues: Option<u32>,
) -> Router {
    let api = ak_api::router(ak_api::ApiState {
        pool: pool.clone(),
        roles: Arc::from(roles),
        repos: Arc::new(repos),
        traces,
        operator,
        metrics: Some(metrics.clone()),
        objective_max_issues,
    });
    router(pool, ingress, Some(metrics)).merge(api)
}

fn router(pool: PgPool, ingress: IngressConfig, metrics: Option<ak_telemetry::Metrics>) -> Router {
    let state = match metrics {
        Some(metrics) => IngressState::with_metrics(pool.clone(), ingress, metrics),
        None => IngressState::new(pool.clone(), ingress),
    };
    let hooks = ak_ingress::router(state);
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
            "/hooks/gitlab",
            "/hooks/generic/x",
            "/hooks/alertmanager",
            "/hooks/grafana",
        ] {
            let response = router(pool.clone(), empty_ingress(), None)
                .oneshot(Request::post(path).body(Body::from("{}")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[sqlx::test(migrations = false)]
    async fn health_is_ok_with_database(pool: PgPool) {
        let response = router(pool, empty_ingress(), None)
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[sqlx::test(migrations = false)]
    async fn health_is_unavailable_without_database(pool: PgPool) {
        pool.close().await;
        let response = router(pool, empty_ingress(), None)
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn policies_git_sha_command_clears_parent_env_and_isolates_git_config() {
        use std::ffi::OsStr;
        use std::os::unix::fs::PermissionsExt;

        assert!(
            std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
            "cargo test siempre define CARGO_MANIFEST_DIR en el padre (L-056)"
        );
        let tmp = tempfile::tempdir().unwrap();
        let probe = tmp.path().join("fake-git.sh");
        std::fs::write(&probe, "#!/bin/sh\nenv\n").unwrap();
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cmd = super::policies_git_sha_command_with(&probe, tmp.path());
        let args: Vec<&OsStr> = cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                OsStr::new("-c"),
                OsStr::new("core.hooksPath=/dev/null"),
                OsStr::new("-c"),
                OsStr::new("core.fsmonitor=false"),
                OsStr::new("-c"),
                OsStr::new("credential.helper="),
                OsStr::new("-C"),
                tmp.path().as_os_str(),
                OsStr::new("rev-parse"),
                OsStr::new("HEAD"),
            ]
        );
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.lines().any(|l| l.starts_with("CARGO_MANIFEST_DIR=")),
            "el hijo heredó CARGO_MANIFEST_DIR del server:\n{stdout}"
        );
        for expected in [
            "HOME=/dev/null",
            "XDG_CONFIG_HOME=/dev/null",
            "XDG_CACHE_HOME=/dev/null",
            "GIT_CONFIG_NOSYSTEM=1",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_NO_REPLACE_OBJECTS=1",
            "GIT_TERMINAL_PROMPT=0",
        ] {
            assert!(
                stdout.lines().any(|l| l == expected),
                "falta {expected} en entorno del git de políticas:\n{stdout}"
            );
        }

        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let run_git = |git_args: &[&str]| -> String {
            let mut g = std::process::Command::new("git");
            g.env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                g.env("PATH", path);
            }
            g.env("HOME", "/dev/null")
                .env("XDG_CONFIG_HOME", "/dev/null")
                .env("XDG_CACHE_HOME", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_NO_REPLACE_OBJECTS", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "credential.helper=",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "user.name=ak-test",
                    "-c",
                    "user.email=ak-test@example.invalid",
                ])
                .args(git_args)
                .current_dir(&repo_dir)
                .stdin(std::process::Stdio::null());
            let o = g.output().expect("ejecutar git");
            assert!(
                o.status.success(),
                "git {git_args:?} falló: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            String::from_utf8_lossy(&o.stdout).trim().to_owned()
        };
        run_git(&["init", "--quiet"]);
        std::fs::write(repo_dir.join("policy.cedar"), "// test\n").unwrap();
        run_git(&["add", "policy.cedar"]);
        run_git(&["commit", "--quiet", "-m", "init"]);
        let expected_sha = run_git(&["rev-parse", "HEAD"]);

        let sha = super::policies_git_sha(&repo_dir);
        assert_eq!(sha, expected_sha);
    }

    #[test]
    fn planning_max_issues_is_validated_without_planning_role() {
        let lookup = |pairs: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |name: &str| {
                owned
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            }
        };

        // Sin AK_PLANNING_ROLE ni AK_PLANNING_MAX_ISSUES: planificación apagada, cupo default 10.
        let (planning, max_issues) = planning_config_from_lookup(lookup(&[])).unwrap();
        assert!(planning.is_none());
        assert_eq!(max_issues, 10);

        // Con AK_PLANNING_MAX_ISSUES válido y sin AK_PLANNING_ROLE: aplica el cupo configurado.
        for (raw, expected) in [("1", 1), ("3", 3), ("25", 25)] {
            let (planning, max_issues) =
                planning_config_from_lookup(lookup(&[("AK_PLANNING_MAX_ISSUES", raw)])).unwrap();
            assert!(planning.is_none());
            assert_eq!(max_issues, expected);
        }

        // Con AK_PLANNING_MAX_ISSUES inválido y sin AK_PLANNING_ROLE: falla cerrado.
        for bad in ["0", "-1", "abc", "26", "99999999999999999999"] {
            let err = planning_config_from_lookup(lookup(&[("AK_PLANNING_MAX_ISSUES", bad)]))
                .unwrap_err();
            assert!(
                err.contains("AK_PLANNING_MAX_ISSUES"),
                "error inesperado para {bad:?}: {err}"
            );
        }
    }
}
