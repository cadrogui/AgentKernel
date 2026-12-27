//! Herramientas largas en background (E3-S4, ADR-0057): el worker las corre DESPUÉS de la
//! corrida que las pidió, en un contenedor propio (`ak-tool-<id>`) con los privilegios de un
//! verificador: usuario `agent`, sin capacidades ni relay, sin el token de la CLI y sin las
//! credenciales del broker, que se revocaron al terminar la corrida. Ve el workspace de esa
//! corrida y un directorio propio (`<spool>/tool`, `/ak-tool`) donde deja el log recortado en
//! origen, el resumen de RTK y la base de `rtk recall`.
//!
//! Al terminar, el host lee esos archivos (escritos por un comando del agente: entrada hostil,
//! L-410) con `symlink_metadata` y lectura acotada, redacta, sube el log al object store y cierra
//! con `complete_tool_job`, que reencola el issue. Corre en una tarea de tokio por herramienta:
//! el loop del worker no la espera.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_domain::{RunId, TenantId, ToolJobId};
use ak_drivers::{
    CancelFlag, Invocation, Launcher, Mount, SandboxEnv, SandboxHandle, SandboxNetwork,
};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::Scheduler;
use ak_store::objects::ObjectStore;
use ak_store::runs::SandboxRef;
use ak_store::tool_jobs::{self, ToolJobRecord, ToolJobState, ToolOutcome};
use ak_store::{PgPool, runs};
use ak_supervisor::{CONTAINER_WORKDIR, DockerClient, Removal};
use chrono::Utc;
use uuid::Uuid;

use crate::config::{SandboxMode, ToolSettings};
use crate::repo_save;
use crate::spool::{self, GroupState, RunPaths};

/// Directorio de la herramienta dentro del spool de la corrida que la pidió.
pub const TOOL_DIR: &str = "tool";
/// Dónde lo ve el contenedor de la herramienta.
pub const CONTAINER_TOOL_DIR: &str = "/ak-tool";
/// Base de `rtk recall` de la herramienta. En el wake siguiente se monta en la ruta por defecto
/// de la imagen (`RTK_RECALL_DB` del `Dockerfile`), así el agente la consulta sin variables.
pub const RECALL_DB: &str = "recall.db";
pub const IMAGE_RECALL_DB: &str = "/home/agent/.cache/rtk/recall.db";
/// El script que corre la herramienta (POSIX sh, se pasa por `-c`; no vive en la imagen).
pub const WRAPPER: &str = include_str!("../../../infra/sandbox/ak-tool-run.sh");

const POLL: Duration = Duration::from_millis(100);
const MAX_SUMMARY_FILE_BYTES: u64 = 64 * 1024;
const MAX_SUMMARY_LINE_CHARS: usize = 500;
const COMPLETE_RETRIES: u32 = 5;
const LIVE_CHECK_RETRIES: u32 = 3;

#[derive(Clone)]
struct ToolCancels {
    halt: CancelFlag,
    external: CancelFlag,
    worker: CancelFlag,
}

/// Lo que necesita una herramienta para correr fuera del loop del worker.
#[derive(Clone)]
pub(crate) struct ToolContext {
    pub pool: PgPool,
    pub scheduler: Scheduler,
    pub launcher: Arc<dyn Launcher>,
    pub docker: DockerClient,
    pub store: Arc<dyn ObjectStore>,
    pub sandbox: SandboxMode,
    pub workspaces: PathBuf,
    pub worker_id: String,
    pub settings: ToolSettings,
    /// `PATH` del host (modo host); en docker es el de la imagen.
    pub host_path: Option<String>,
    /// Registro de repositorios y directorio de espejos para guardar la rama tras la herramienta
    /// (T-09d, ADR-0074 §4).
    pub repos: RepoRegistry,
    pub repos_dir: Option<PathBuf>,
    pub repo_git_timeout: Duration,
    /// Intervalo de sondeo de parada de emergencia para herramientas en curso (ADR-0075 §5).
    pub halt_poll_interval: Duration,
}

/// Herramientas de este worker en curso.
#[derive(Default)]
pub(crate) struct ToolRunner {
    running: HashMap<Uuid, (tokio::task::JoinHandle<()>, CancelFlag)>,
    /// Comando sin redactar (la base guarda el redactado) y redactor de la corrida que pidió
    /// cada herramienta (entorno del agente + credenciales, L-471): el comando pudo imprimir una
    /// credencial que el agente dejó en el workspace. Solo en memoria hasta que arranca.
    pending: HashMap<Uuid, (String, SandboxEnv)>,
}

impl ToolRunner {
    pub fn remember(&mut self, id: Uuid, command: String, redactor: SandboxEnv) {
        self.pending.insert(id, (command, redactor));
    }

    /// Cuántas siguen corriendo (las terminadas se olvidan).
    pub fn live(&mut self) -> usize {
        self.running.retain(|_, (task, _)| !task.is_finished());
        self.running.len()
    }

    /// Cancela todas las herramientas vivas y espera su cierre hasta un plazo acotado.
    pub async fn cancel_all_and_wait(&mut self, timeout: Duration) {
        let entries: Vec<_> = self.running.drain().collect();
        if entries.is_empty() {
            return;
        }
        for (_, (_, cancel)) in &entries {
            cancel.cancel();
        }
        let deadline = Instant::now() + timeout;
        for (id, (mut task, _)) in entries {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                if !task.is_finished() {
                    tracing::warn!(tool_job = %id, "herramienta larga no terminó dentro del plazo de cierre; se aborta la tarea");
                    task.abort();
                }
                continue;
            }
            if tokio::time::timeout(remaining, &mut task).await.is_err() {
                tracing::warn!(tool_job = %id, "herramienta larga no terminó dentro del plazo de cierre; se aborta la tarea");
                task.abort();
            }
        }
    }

    /// Arranca lo que esté en cola, hasta el tope de simultáneas. Devuelve cuántas arrancó.
    pub async fn start_queued(&mut self, ctx: &ToolContext) -> usize {
        let free = ctx.settings.max_concurrency.saturating_sub(self.live());
        if free == 0 {
            return 0;
        }
        let queued = match ctx.pool.acquire().await {
            Ok(mut conn) => tool_jobs::live_for_worker(&mut conn, &ctx.worker_id).await,
            Err(err) => Err(err.into()),
        };
        let queued = match queued {
            Ok(list) => list,
            Err(err) => {
                tracing::error!(error = %err, "herramientas: no se pudo leer la cola");
                return 0;
            }
        };
        // Si una herramienta en cola fue cerrada externamente (pausa/cancelación humana o
        // vencimiento), olvidamos su comando en memoria para no filtrar entradas huérfanas.
        let live_ids: std::collections::HashSet<Uuid> = queued.iter().map(|j| j.id).collect();
        self.pending.retain(|id, _| live_ids.contains(id));
        // Filtramos los tenants parados ANTES de tomar cupos (`free`) y ANTES de sacar de
        // `self.pending`: una herramienta retenida ni consume cupo de otros tenants ni pierde su
        // comando en memoria al reanudar (T-13b, ADR-0075 §5).
        let mut halted_tenants: HashMap<TenantId, bool> = HashMap::new();
        let mut candidates: Vec<ToolJobRecord> = Vec::new();
        for job in queued {
            if candidates.len() >= free {
                break;
            }
            if job.state != ToolJobState::Queued || self.running.contains_key(&job.id) {
                continue;
            }
            let halted = match halted_tenants.get(&job.tenant_id) {
                Some(&h) => h,
                None => {
                    let h = match ctx.pool.acquire().await {
                        Ok(mut conn) => {
                            ak_store::platform_halts::is_halted(&mut conn, job.tenant_id)
                                .await
                                .unwrap_or_else(|err| {
                                    tracing::error!(
                                        tenant_id = %job.tenant_id,
                                        error = %err,
                                        "herramientas: no se pudo consultar la parada de emergencia; se omite el arranque"
                                    );
                                    true
                                })
                        }
                        Err(err) => {
                            tracing::error!(
                                tenant_id = %job.tenant_id,
                                error = %err,
                                "herramientas: sin conexión para consultar la parada de emergencia; se omite el arranque"
                            );
                            true
                        }
                    };
                    halted_tenants.insert(job.tenant_id, h);
                    h
                }
            };
            if halted {
                continue;
            }
            candidates.push(job);
        }
        let mut started = 0;
        for mut job in candidates {
            // Sin el comando en memoria no hay qué correr (la base guarda el redactado): se
            // cierra como falla y el agente se entera en el próximo wake.
            let Some((command, redactor)) = self.pending.remove(&job.id) else {
                let outcome = ToolOutcome::without_result(
                    ToolJobState::Failed,
                    "el worker no tiene el comando de la herramienta (se reinició antes de lanzarla)",
                );
                let closed = match ctx.pool.acquire().await {
                    Ok(mut conn) => {
                        tool_jobs::complete(&mut conn, job.id, &ctx.worker_id, &outcome).await
                    }
                    Err(err) => Err(err.into()),
                };
                if let Err(err) = closed {
                    tracing::error!(tool_job = %job.id, error = %err, "herramienta sin comando: no se pudo cerrar");
                }
                continue;
            };
            let ok = match ctx.pool.acquire().await {
                Ok(mut conn) => tool_jobs::start(&mut conn, job.id, &ctx.worker_id).await,
                Err(err) => Err(err.into()),
            };
            match ok {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    tracing::error!(tool_job = %job.id, error = %err, "herramienta: no se pudo arrancar");
                    continue;
                }
            }
            job.command = command;
            tracing::info!(tool_job = %job.id, run_id = %job.run_id, name = %job.name, "herramienta larga en curso");
            let id = job.id;
            let ctx = ctx.clone();
            let halt = CancelFlag::new();
            let external = CancelFlag::new();
            let worker = halt.child();
            let cancels = ToolCancels {
                halt,
                external,
                worker: worker.clone(),
            };
            self.running
                .insert(id, (tokio::spawn(run(ctx, job, redactor, cancels)), worker));
            started += 1;
        }
        started
    }
}

/// Corre la herramienta, guarda la rama del issue si corresponde (T-09d, ADR-0074 §4) y la
/// cierra. Nunca entra en pánico hacia afuera: lo que falla queda como `failed` y, si ni eso se
/// puede informar, la base la vence (`expire_tool_jobs`).
async fn run(ctx: ToolContext, job: ToolJobRecord, redactor: SandboxEnv, cancels: ToolCancels) {
    let owner_run = match ctx.pool.acquire().await {
        Ok(mut conn) => runs::workspace_owner(&mut conn, job.run_id)
            .await
            .ok()
            .flatten(),
        Err(_) => None,
    }
    .unwrap_or(job.run_id);
    let handle_slot: Arc<Mutex<Option<SandboxHandle>>> = Arc::new(Mutex::new(None));
    let tool_watch = crate::AbortOnDrop(tokio::spawn(tool_watch_loop(
        ctx.pool.clone(),
        job.tenant_id,
        job.id,
        ctx.halt_poll_interval,
        cancels.halt.clone(),
        cancels.external.clone(),
    )));
    let exec_ctx = ctx.clone();
    let exec_job = job.clone();
    let exec_redactor = redactor.clone();
    let exec_handle = Arc::clone(&handle_slot);
    let exec_cancels = cancels.clone();
    let (executed, panicked) = match tokio::task::spawn_blocking(move || {
        execute(
            &exec_ctx,
            &exec_job,
            owner_run,
            &exec_redactor,
            &exec_handle,
            &exec_cancels,
        )
    })
    .await
    {
        Ok(executed) => (executed, false),
        Err(e) => (
            Executed::failed(format!("la herramienta entró en pánico: {e}")),
            true,
        ),
    };
    drop(tool_watch);
    let halted = cancels.halt.is_cancelled();
    // Antes de guardar la rama, confirmamos que el contenedor o grupo de procesos de la
    // herramienta murió (mismo criterio que en `run_job`): nadie puede seguir escribiendo el
    // directorio mientras se toma la foto.
    let sandbox_handle = handle_slot.lock().ok().and_then(|g| g.clone());
    let sandbox_to_check = match sandbox_handle {
        Some(handle) => Some(crate::sandbox_ref(&handle)),
        None if panicked && matches!(ctx.sandbox, SandboxMode::Docker(_)) => {
            Some(SandboxRef::Docker {
                container: ak_supervisor::tool_container_name(ToolJobId::from_uuid(job.id)),
            })
        }
        None => None,
    };
    let sandbox_still_alive = match sandbox_to_check {
        Some(sref) => ensure_tool_sandbox_dead(&ctx.docker, &sref).await == GroupState::StillAlive,
        None => false,
    };
    // Si el corte vino de `tool_watch_loop` al ver `is_live == Ok(false)` (pausa/cancelación
    // humana o vencimiento), descartamos siempre el resultado sin volver a consultar la DB ni
    // tocar el espejo bare (`save_run_branch`).
    if cancels.external.is_cancelled() {
        tracing::warn!(
            tool_job = %job.id,
            issue_id = %job.issue_id,
            "la herramienta fue cerrada externamente (pausa, cancelación o vencimiento); se descarta el resultado sin tocar el espejo"
        );
        return;
    }
    let mut outcome = executed.outcome;
    if let Some(log) = executed.log {
        let key = tool_jobs::log_key(job.tenant_id, job.id);
        let store = Arc::clone(&ctx.store);
        let put_key = key.clone();
        let bytes = redactor.redact(&String::from_utf8_lossy(&log)).into_bytes();
        match tokio::task::spawn_blocking(move || store.put(&put_key, &bytes)).await {
            Ok(Ok(())) => outcome.log_ref = Some(key.to_string()),
            Ok(Err(err)) => {
                tracing::error!(tool_job = %job.id, error = %err, "no se pudo guardar el log de la herramienta");
            }
            Err(err) => {
                tracing::error!(tool_job = %job.id, error = %err, "no se pudo guardar el log de la herramienta");
            }
        }
    }
    // Guardado de la rama del issue tras la herramienta larga (T-09d, ADR-0074 §4): solo si la
    // corrida dueña del directorio tiene `runs.workspace_repo` (nunca se infiere por `.git`).
    let workspace_repo = match lookup_workspace_repo(&ctx.pool, owner_run).await {
        Ok(repo) => repo,
        Err(err) => {
            tracing::error!(
                tool_job = %job.id,
                run_id = %job.run_id,
                owner_run = %owner_run,
                error = %err,
                "no se pudo consultar runs.workspace_repo tras la herramienta"
            );
            return;
        }
    };
    let mut save_failure: Option<(String, &'static str)> = None;
    if let Some(repo_name) = workspace_repo {
        if sandbox_still_alive {
            if halted {
                tracing::warn!(
                    tool_job = %job.id,
                    run_id = %job.run_id,
                    issue_id = %job.issue_id,
                    repo = %repo_name,
                    code = "sandbox_still_alive",
                    "herramienta cortada por parada: el sandbox no se confirmó muerto, se omite el guardado de la rama"
                );
            } else {
                tracing::error!(
                    tool_job = %job.id,
                    run_id = %job.run_id,
                    issue_id = %job.issue_id,
                    repo = %repo_name,
                    code = "sandbox_still_alive",
                    "el sandbox de la herramienta no se confirmó muerto: no se guarda la rama del issue"
                );
                save_failure = Some((repo_name, "sandbox_still_alive"));
            }
        } else if let (Some(entry), Some(repos_dir)) =
            (ctx.repos.get(&repo_name).cloned(), ctx.repos_dir.clone())
        {
            // Revalidación justo antes de avanzar `refs/heads/ak/issue-<id>` en el espejo bare:
            // falla cerrado ante error de DB o si la herramienta dejó de estar viva (pausa,
            // cancelación o vencimiento), para no contaminar la rama con una foto parcial.
            match confirm_live_before_save(&ctx.pool, job.id).await {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        tool_job = %job.id,
                        issue_id = %job.issue_id,
                        repo = %repo_name,
                        "la herramienta se cerró externamente antes de guardar la rama; se descarta el resultado sin tocar el espejo"
                    );
                    return;
                }
                Err(err) => {
                    tracing::error!(
                        tool_job = %job.id,
                        issue_id = %job.issue_id,
                        repo = %repo_name,
                        error = %err,
                        "no se pudo confirmar si la herramienta sigue viva antes de guardar la rama (falla cerrada); se omite el guardado sin contaminar el espejo"
                    );
                    return;
                }
            }
            let now = match ctx.scheduler.clock() {
                ak_scheduler::Clock::Manual(clock) => clock.now(),
                ak_scheduler::Clock::Database => Utc::now(),
            };
            let workdir = RunPaths::new(&ctx.workspaces, owner_run).workdir;
            let issue_id = job.issue_id;
            let run_id = job.run_id;
            let timeout = if halted {
                ctx.repo_git_timeout.min(crate::HALT_REPO_SAVE_CAP)
            } else {
                ctx.repo_git_timeout
            };
            let saved = tokio::task::spawn_blocking(move || {
                let req = repo_save::SaveRequest {
                    repos_dir: &repos_dir,
                    entry: &entry,
                    issue_id,
                    run_id,
                    workdir: &workdir,
                    now,
                    timeout,
                    max_snapshot_bytes: repo_save::MAX_SNAPSHOT_BYTES,
                };
                repo_save::save_run_branch(&req)
            })
            .await;
            match saved {
                Ok(Ok(saved)) => {
                    tracing::info!(
                        tool_job = %job.id,
                        run_id = %job.run_id,
                        issue_id = %job.issue_id,
                        repo = %repo_name,
                        commit = %saved.commit,
                        snapshot = saved.snapshot,
                        previous = ?saved.previous,
                        "rama del issue guardada en el espejo tras herramienta larga"
                    );
                    outcome.saved_commit = Some(saved.commit);
                }
                Ok(Err(err)) => {
                    let code = err.code();
                    let detail = redactor.redact(&err.to_string());
                    if halted {
                        // Mejor esfuerzo tras parada (ADR-0075 §5): nunca `complete_tool_job_save_failed`.
                        tracing::warn!(
                            tool_job = %job.id,
                            run_id = %job.run_id,
                            issue_id = %job.issue_id,
                            repo = %repo_name,
                            code,
                            error = %detail,
                            "herramienta cortada por parada: falló el guardado de rama de mejor esfuerzo, se omite"
                        );
                    } else {
                        tracing::error!(
                            tool_job = %job.id,
                            run_id = %job.run_id,
                            issue_id = %job.issue_id,
                            repo = %repo_name,
                            code,
                            error = %detail,
                            "no se pudo guardar la rama del issue tras herramienta larga"
                        );
                        save_failure = Some((repo_name, code));
                    }
                }
                Err(err) => {
                    if halted {
                        tracing::warn!(
                            tool_job = %job.id,
                            run_id = %job.run_id,
                            issue_id = %job.issue_id,
                            repo = %repo_name,
                            code = "save_panicked",
                            error = %err,
                            "herramienta cortada por parada: pánico en el guardado de rama de mejor esfuerzo, se omite"
                        );
                    } else {
                        tracing::error!(
                            tool_job = %job.id,
                            run_id = %job.run_id,
                            issue_id = %job.issue_id,
                            repo = %repo_name,
                            code = "save_panicked",
                            error = %err,
                            "la tarea de guardado de rama tras herramienta larga entró en pánico"
                        );
                        save_failure = Some((repo_name, "save_panicked"));
                    }
                }
            }
        } else if halted {
            tracing::warn!(
                tool_job = %job.id,
                run_id = %job.run_id,
                issue_id = %job.issue_id,
                repo = %repo_name,
                code = "repo_not_registered",
                "herramienta cortada por parada: repositorio ausente para guardado de mejor esfuerzo, se omite"
            );
        } else {
            tracing::error!(
                tool_job = %job.id,
                run_id = %job.run_id,
                issue_id = %job.issue_id,
                repo = %repo_name,
                code = "repo_not_registered",
                "el repositorio ya no está en el registro o falta AK_REPOS_DIR"
            );
            save_failure = Some((repo_name, "repo_not_registered"));
        }
    }
    for attempt in 0..COMPLETE_RETRIES {
        let closed = if let Some((repo_name, code)) = save_failure.as_ref() {
            ctx.scheduler
                .complete_tool_job_save_failed(job.id, &ctx.worker_id, &outcome, repo_name, code)
                .await
        } else {
            ctx.scheduler
                .complete_tool_job(job.id, &ctx.worker_id, &outcome)
                .await
        };
        match closed {
            Ok(true) => {
                tracing::info!(
                    tool_job = %job.id,
                    state = outcome.state.as_db(),
                    exit_code = ?outcome.exit_code,
                    saved_commit = ?outcome.saved_commit,
                    save_failed = save_failure.is_some(),
                    "herramienta larga terminada"
                );
                return;
            }
            Ok(false) => {
                tracing::warn!(tool_job = %job.id, "la herramienta ya estaba cerrada (vencida)");
                return;
            }
            Err(err) => {
                tracing::error!(tool_job = %job.id, attempt, error = %err, "no se pudo cerrar la herramienta");
                tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
            }
        }
    }
}

/// Vigila la parada de emergencia del tenant (`halt_cancel`) y si la herramienta larga sigue viva
/// en la base (`external_cancel`): si un humano pausa o cancela el issue (o la herramienta vence),
/// marca `external_cancel` y corta el proceso/contenedor sin esperar al timeout completo.
async fn tool_watch_loop(
    pool: PgPool,
    tenant_id: TenantId,
    tool_job_id: Uuid,
    interval: Duration,
    halt_cancel: CancelFlag,
    external_cancel: CancelFlag,
) {
    loop {
        match pool.acquire().await {
            Ok(mut conn) => {
                match ak_store::platform_halts::is_halted(&mut conn, tenant_id).await {
                    Ok(true) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            tool_job = %tool_job_id,
                            "parada de emergencia detectada: se corta la herramienta larga"
                        );
                        halt_cancel.cancel();
                        return;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::error!(
                            tenant_id = %tenant_id,
                            tool_job = %tool_job_id,
                            error = %err,
                            "error al consultar la parada de emergencia; se reintenta"
                        );
                    }
                }
                match tool_jobs::is_live(&mut conn, tool_job_id).await {
                    Ok(false) => {
                        tracing::warn!(
                            tool_job = %tool_job_id,
                            "herramienta cerrada externamente (pausa, cancelación o vencimiento): se corta el proceso"
                        );
                        external_cancel.cancel();
                        return;
                    }
                    Ok(true) => {}
                    Err(err) => {
                        tracing::error!(
                            tool_job = %tool_job_id,
                            error = %err,
                            "error al consultar si la herramienta sigue viva; se reintenta"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    tenant_id = %tenant_id,
                    tool_job = %tool_job_id,
                    error = %err,
                    "no se pudo obtener conexión para vigilar la herramienta larga; se reintenta"
                );
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// Revalida si la herramienta sigue viva justo antes de tocar el espejo bare (`save_run_branch`),
/// con reintentos acotados ante errores transitorios de DB. Falla cerrado (`Err`) si no se logra
/// confirmar, para nunca avanzar `refs/heads/ak/issue-<id>` con un árbol potencialmente cortado.
async fn confirm_live_before_save(
    pool: &PgPool,
    tool_job_id: Uuid,
) -> Result<bool, ak_store::StoreError> {
    let mut last_err = None;
    for attempt in 0..LIVE_CHECK_RETRIES {
        let res = match pool.acquire().await {
            Ok(mut conn) => tool_jobs::is_live(&mut conn, tool_job_id).await,
            Err(err) => Err(err.into()),
        };
        match res {
            Ok(live) => return Ok(live),
            Err(err) => {
                last_err = Some(err);
                if attempt + 1 < LIVE_CHECK_RETRIES {
                    tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
                }
            }
        }
    }
    Err(last_err.unwrap_or(ak_store::StoreError::Invalid(
        "no se pudo confirmar si la herramienta sigue viva",
    )))
}

async fn lookup_workspace_repo(
    pool: &PgPool,
    owner_run: RunId,
) -> Result<Option<String>, ak_store::StoreError> {
    let mut last_err = None;
    for attempt in 0..COMPLETE_RETRIES {
        let res = match pool.acquire().await {
            Ok(mut conn) => runs::workspace_repo(&mut conn, owner_run).await,
            Err(err) => Err(err.into()),
        };
        match res {
            Ok(repo) => return Ok(repo),
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(500 << attempt)).await;
            }
        }
    }
    Err(last_err.unwrap_or(ak_store::StoreError::Invalid(
        "no se pudo consultar workspace_repo",
    )))
}

async fn ensure_tool_sandbox_dead(docker: &DockerClient, sandbox: &SandboxRef) -> GroupState {
    match sandbox {
        SandboxRef::Host { pgid } => spool::ensure_group_dead(*pgid).await,
        SandboxRef::Docker { container } => {
            let docker = docker.clone();
            let name = container.clone();
            match tokio::task::spawn_blocking(move || docker.remove(&name)).await {
                Ok(Ok(Removal::Removed)) => GroupState::Killed,
                Ok(Ok(Removal::Absent)) => GroupState::NotRunning,
                Ok(Err(err)) => {
                    tracing::error!(container = %container, error = %err, "no se pudo eliminar el contenedor de la herramienta");
                    GroupState::StillAlive
                }
                Err(_) => GroupState::StillAlive,
            }
        }
    }
}

struct Executed {
    outcome: ToolOutcome,
    /// Log completo recortado en origen (sin redactar todavía).
    log: Option<Vec<u8>>,
}

impl Executed {
    fn failed(detail: String) -> Self {
        Self {
            outcome: ToolOutcome::without_result(ToolJobState::Failed, detail),
            log: None,
        }
    }
}

/// Arma la invocación de una herramienta larga: sin privilegios de corrida, sin token OAuth y
/// siempre sin red (`SandboxNetwork::Disabled`, ADR-0076 §4).
fn build_tool_invocation<'a>(
    job_id: Uuid,
    run_id: RunId,
    args: Vec<std::ffi::OsString>,
    env: &'a SandboxEnv,
    cwd: &'a Path,
    mounts: &'a [Mount],
) -> Invocation<'a> {
    Invocation {
        program: Path::new("/bin/sh"),
        args,
        env,
        cwd: Some(cwd),
        mounts,
        run_id: Some(run_id),
        verifier: false,
        tool_job: Some(ToolJobId::from_uuid(job_id)),
        oauth_token: None,
        api_key: None,
        network: SandboxNetwork::Disabled,
    }
}

/// Corre el contenedor (o el proceso, en modo host) con su tope y lee lo que dejó.
fn execute(
    ctx: &ToolContext,
    job: &ToolJobRecord,
    workdir: RunId,
    redactor: &SandboxEnv,
    handle_slot: &Mutex<Option<SandboxHandle>>,
    cancels: &ToolCancels,
) -> Executed {
    let run_paths = RunPaths::new(&ctx.workspaces, job.run_id);
    let owner_paths = RunPaths::new(&ctx.workspaces, workdir);
    let dir = run_paths.spool.join(TOOL_DIR);
    // Directorio nuevo: el agente nunca lo vio (no estaba montado en su corrida).
    if let Err(e) = std::fs::create_dir(&dir) {
        return Executed::failed(format!(
            "no se pudo crear el directorio de la herramienta: {e}"
        ));
    }
    // `agent` (otro uid en Linux) escribe ahí por el montaje.
    if let Err(e) =
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o777))
    {
        return Executed::failed(format!(
            "no se pudo preparar el directorio de la herramienta: {e}"
        ));
    }
    let timeout = Duration::from_secs(u64::try_from(job.timeout_secs).unwrap_or(1))
        .min(ctx.settings.max_timeout);
    let max = ctx.settings.max_log_bytes;
    let filter = job.rtk_filter.clone().unwrap_or_default();
    let (cwd, tool_dir, mounts, env) = match &ctx.sandbox {
        SandboxMode::Docker(_) => (
            PathBuf::from(CONTAINER_WORKDIR),
            CONTAINER_TOOL_DIR.to_owned(),
            vec![
                Mount {
                    host: owner_paths.workdir.clone(),
                    target: CONTAINER_WORKDIR.into(),
                    read_only: false,
                },
                Mount {
                    host: dir.clone(),
                    target: CONTAINER_TOOL_DIR.into(),
                    read_only: false,
                },
            ],
            SandboxEnv::new().with("RTK_RECALL_DB", format!("{CONTAINER_TOOL_DIR}/{RECALL_DB}")),
        ),
        SandboxMode::Host => {
            let mut env = SandboxEnv::new()
                .with("RTK_RECALL_DB", dir.join(RECALL_DB).display().to_string())
                .with("HOME", owner_paths.home.display().to_string());
            if let Some(path) = &ctx.host_path {
                env.set("PATH", path);
            }
            (
                owner_paths.workdir.clone(),
                dir.display().to_string(),
                Vec::new(),
                env,
            )
        }
    };
    let args = vec![
        "-c".into(),
        WRAPPER.into(),
        "ak-tool".into(),
        job.command.clone().into(),
        tool_dir.into(),
        max.to_string().into(),
        filter.into(),
    ];
    let invocation = build_tool_invocation(job.id, job.run_id, args, &env, &cwd, &mounts);
    let spawned = ctx.launcher.command(&invocation).and_then(|mut cmd| {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
    });
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => return Executed::failed(redactor.redact(&format!("no se pudo lanzar: {e}"))),
    };
    let handle = ctx.launcher.handle(&invocation, &child);
    if let Ok(mut slot) = handle_slot.lock() {
        *slot = Some(handle.clone());
    }
    let stderr = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = (&mut err).take(4096).read_to_end(&mut buf);
            // Lo demás se descarta sin cortar el pipe.
            let _ = std::io::copy(&mut err, &mut std::io::sink());
            buf
        })
    });
    enum ToolStop {
        Exited(std::process::ExitStatus),
        TimedOut,
        Halted,
        Cancelled,
    }
    let deadline = Instant::now() + timeout;
    let stop = loop {
        if cancels.halt.is_cancelled() {
            break ToolStop::Halted;
        }
        if cancels.external.is_cancelled() {
            break ToolStop::Cancelled;
        }
        if cancels.worker.is_cancelled() {
            break ToolStop::Cancelled;
        }
        match child.try_wait() {
            Ok(Some(status)) => break ToolStop::Exited(status),
            Ok(None) if Instant::now() >= deadline => break ToolStop::TimedOut,
            Ok(None) => std::thread::sleep(POLL),
            Err(e) => {
                ctx.launcher.kill(&handle);
                let _ = child.kill();
                let _ = child.wait();
                ctx.launcher.finish(&handle);
                return Executed::failed(format!("no se pudo esperar la herramienta: {e}"));
            }
        }
    };
    if !matches!(stop, ToolStop::Exited(_)) {
        ctx.launcher.kill(&handle);
        let _ = child.kill();
        let _ = child.wait();
    }
    // El contenedor ya no existe cuando se leen sus archivos: nadie los cambia entre el
    // `lstat` y el `open` (L-410).
    ctx.launcher.finish(&handle);
    let stderr_tail = stderr
        .and_then(|t| t.join().ok())
        .map(|b| redactor.redact(String::from_utf8_lossy(&b).trim()))
        .unwrap_or_default();
    let log = read_regular(&dir.join("full.log"), max + 1);
    let truncated = log.as_ref().is_some_and(|l| l.len() as u64 > max);
    // Recortado en origen, la última línea puede estar partida: se descarta, porque un secreto
    // partido ya no coincide con el redactor (L-062).
    let log = log.map(|mut l| {
        l.truncate(usize::try_from(max).unwrap_or(usize::MAX));
        if truncated {
            let keep = l.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            l.truncate(keep);
        }
        l
    });
    let summary_file = read_regular(&dir.join("summary.txt"), MAX_SUMMARY_FILE_BYTES);
    let recall_hint = read_regular(&dir.join("recall_hint"), 256)
        .map(|b| String::from_utf8_lossy(&b).into_owned());
    let (state, exit_code, detail) = match stop {
        ToolStop::Halted => (
            ToolJobState::Lost,
            None,
            Some("interrumpida por parada de emergencia".to_owned()),
        ),
        ToolStop::Cancelled => (
            ToolJobState::Lost,
            None,
            Some("interrumpida por cierre del worker".to_owned()),
        ),
        ToolStop::TimedOut => (
            ToolJobState::TimedOut,
            None,
            Some(format!("venció el plazo de {} s", timeout.as_secs())),
        ),
        ToolStop::Exited(status) => match (status.code(), &log) {
            // Docker no llegó a correr el script (imagen, montaje, nombre ocupado).
            (Some(125), None) | (None, None) => (
                ToolJobState::Failed,
                None,
                Some(if stderr_tail.is_empty() {
                    "no se pudo lanzar el contenedor de la herramienta".to_owned()
                } else {
                    format!(
                        "no se pudo lanzar el contenedor de la herramienta: {}",
                        truncate_chars(&stderr_tail, 300)
                    )
                }),
            ),
            (code, _) => (ToolJobState::Completed, code, None),
        },
    };
    // Sin resumen del sandbox (plazo vencido), la cola del log recortado.
    let raw_summary = summary_file.or_else(|| {
        log.as_ref()
            .map(|l| tail_lines(l, tool_jobs::MAX_SUMMARY_LINES))
    });
    let (summary, lines) = match raw_summary {
        Some(raw) => {
            let (text, lines) = summarize(&raw, redactor);
            (Some(text), Some(lines))
        }
        None => (None, None),
    };
    let recall_hash = recall_hint.and_then(|h| recall_hash(&h));
    let log_bytes = log
        .as_ref()
        .map(|l| i64::try_from(l.len()).unwrap_or(i64::MAX));
    Executed {
        outcome: ToolOutcome {
            state,
            exit_code: if state == ToolJobState::Completed {
                exit_code
            } else {
                None
            },
            summary,
            summary_lines: lines.map(|n| i32::try_from(n).unwrap_or(0)),
            log_ref: None,
            log_bytes,
            log_truncated: log.as_ref().map(|_| truncated),
            recall_hash,
            detail,
            saved_commit: None,
        },
        log,
    }
}

/// Lee hasta `max` bytes de un archivo regular sin seguir enlaces (lo escribió el agente). Un
/// enlace, un FIFO, un directorio o un archivo con más de un nombre se ignoran.
pub(crate) fn read_regular(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.nlink() != 1 {
        tracing::warn!(path = %path.display(), "archivo de la herramienta que no es regular: se ignora");
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// ¿Se puede montar la base de `rtk recall` de una herramienta en el wake siguiente? Solo un
/// archivo regular con un solo nombre: un enlace haría que docker montara cualquier archivo del
/// host (L-410).
pub(crate) fn recall_db_for(workspaces: &Path, run_id: RunId) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let path = RunPaths::new(workspaces, run_id)
        .spool
        .join(TOOL_DIR)
        .join(RECALL_DB);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    (meta.is_file() && meta.nlink() == 1).then_some(path)
}

fn tail_lines(bytes: &[u8], n: usize) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .join("\n")
        .into_bytes()
}

/// Resumen acotado y redactado. Se redacta antes de recortar (un recorte de línea partiría un
/// secreto y dejaría un prefijo que ya no coincide, como en `declared.rs`) y otra vez después
/// (quitar ANSI puede juntar un secreto que venía partido por escapes).
pub(crate) fn summarize(raw: &[u8], redactor: &SandboxEnv) -> (String, usize) {
    let (text, lines) = sanitize_summary(&redactor.redact(&String::from_utf8_lossy(raw)));
    (redactor.redact(&text), lines)
}

/// A lo sumo 50 líneas, 500 caracteres por línea y 8 KiB, sin controles (salvo tabulador): es
/// texto de un comando del agente que va a L2 cercado.
pub(crate) fn sanitize_summary(raw: &str) -> (String, usize) {
    let mut out = String::new();
    let mut count = 0;
    for line in raw.lines().take(tool_jobs::MAX_SUMMARY_LINES) {
        let clean: String = strip_ansi(line)
            .chars()
            .filter(|c| *c == '\t' || !c.is_control())
            .filter(|c| !matches!(c, '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
            .collect();
        let clean = truncate_chars(&clean, MAX_SUMMARY_LINE_CHARS);
        if out.len() + clean.len() + 1 > tool_jobs::MAX_SUMMARY_BYTES {
            break;
        }
        out.push_str(&clean);
        out.push('\n');
        count += 1;
    }
    (out, count)
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for d in chars.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => text[..i].to_owned(),
        None => text.to_owned(),
    }
}

/// El hash de la pista `rtk recall <hash>` (6..64 hex).
fn recall_hash(hint: &str) -> Option<String> {
    let hash = hint.trim().strip_prefix("rtk recall ")?.trim();
    ((6..=64).contains(&hash.len()) && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| hash.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ak_domain::TenantId;

    #[test]
    fn the_summary_is_bounded_and_clean() {
        let raw = (0..80)
            .map(|i| format!("\u{1b}[31mlínea {i}\u{1b}[0m\u{7}\u{202e}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (text, lines) = sanitize_summary(&raw);
        assert_eq!(lines, 50);
        assert!(text.starts_with("línea 0\n"));
        assert!(!text.contains('\u{1b}') && !text.contains('\u{7}') && !text.contains('\u{202e}'));
        let long = "x".repeat(10_000);
        let (text, lines) = sanitize_summary(&format!("{long}\n{long}"));
        assert_eq!(lines, 2);
        assert_eq!(text.len(), 2 * (MAX_SUMMARY_LINE_CHARS + 1));
        let many = (0..50)
            .map(|_| "y".repeat(400))
            .collect::<Vec<_>>()
            .join("\n");
        let (text, _) = sanitize_summary(&many);
        assert!(text.len() <= tool_jobs::MAX_SUMMARY_BYTES);
    }

    /// QA de E3-S4: un secreto que cruza el corte de 500 caracteres no deja su prefijo, y uno
    /// partido por escapes ANSI tampoco.
    #[test]
    fn the_summary_is_redacted_before_it_is_cut() {
        let secret = "s3cr3t-0123456789abcdef0123456789";
        let redactor = SandboxEnv::new().with("AK_TEST_TOKEN", secret);
        let straddling = format!("{}{secret}", "x".repeat(MAX_SUMMARY_LINE_CHARS - 10));
        let (text, _) = summarize(straddling.as_bytes(), &redactor);
        assert!(!text.contains(&secret[..10]), "{text}");
        let split = format!("token {}\u{1b}[0m{}", &secret[..12], &secret[12..]);
        let (text, _) = summarize(split.as_bytes(), &redactor);
        assert!(!text.contains(&secret[..12]), "{text}");
    }

    #[test]
    fn the_recall_hint_is_a_hash() {
        assert_eq!(
            recall_hash("rtk recall 0f49b8bbb463\n").as_deref(),
            Some("0f49b8bbb463")
        );
        assert_eq!(recall_hash("rtk recall 0f4"), None);
        assert_eq!(recall_hash("rtk recall ; rm"), None);
        assert_eq!(recall_hash("otra cosa"), None);
    }

    /// L-410: un enlace, un FIFO o un archivo con dos nombres que dejó el agente no se leen ni se
    /// montan.
    #[test]
    fn only_regular_files_are_read_or_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("full.log");
        std::fs::write(&regular, b"0123456789").unwrap();
        assert_eq!(read_regular(&regular, 4).as_deref(), Some(&b"0123"[..]));
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(read_regular(&link, 100).is_none());
        let hard = dir.path().join("hard");
        std::fs::hard_link(&regular, &hard).unwrap();
        assert!(read_regular(&hard, 100).is_none());
        let fifo = dir.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(read_regular(&fifo, 100).is_none());

        let run = RunId::from_uuid(Uuid::from_u128(3));
        let tool = RunPaths::new(dir.path(), run).spool.join(TOOL_DIR);
        std::fs::create_dir_all(&tool).unwrap();
        assert!(recall_db_for(dir.path(), run).is_none());
        std::os::unix::fs::symlink("/etc/passwd", tool.join(RECALL_DB)).unwrap();
        assert!(recall_db_for(dir.path(), run).is_none());
        std::fs::remove_file(tool.join(RECALL_DB)).unwrap();
        std::fs::write(tool.join(RECALL_DB), b"sqlite").unwrap();
        assert_eq!(recall_db_for(dir.path(), run), Some(tool.join(RECALL_DB)));
    }

    #[test]
    fn tenant_and_ids_build_the_log_key() {
        let key = tool_jobs::log_key(TenantId::INTERNAL, Uuid::from_u128(7));
        assert_eq!(
            key.as_str(),
            "traces/00000000-0000-0000-0000-000000000001/tools/00000000-0000-0000-0000-000000000007.log"
        );
    }

    #[test]
    fn long_tool_invocation_disables_network() {
        let job_id = Uuid::from_u128(11);
        let run_id = RunId::from_uuid(Uuid::from_u128(13));
        let env = SandboxEnv::new();
        let inv = build_tool_invocation(
            job_id,
            run_id,
            vec!["-c".into(), "make test".into()],
            &env,
            Path::new(CONTAINER_WORKDIR),
            &[],
        );
        assert_eq!(inv.network, SandboxNetwork::Disabled);
        assert_eq!(inv.tool_job, Some(ToolJobId::from_uuid(job_id)));
        assert!(!inv.verifier);
        assert!(inv.oauth_token.is_none());
        assert!(inv.api_key.is_none());
    }

    #[tokio::test]
    async fn confirm_live_before_save_fails_closed_on_db_error() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://ak:ak@127.0.0.1:1/ak")
            .unwrap();
        let res = confirm_live_before_save(&pool, Uuid::from_u128(42)).await;
        assert!(
            res.is_err(),
            "debe fallar cerrado ante error de DB: {res:?}"
        );
    }

    #[tokio::test]
    async fn external_cancel_flag_discards_without_touching_mirror_or_db() {
        use ak_domain::IssueId;

        let dir = tempfile::tempdir().unwrap();
        let workspaces = dir.path().join("ws");
        let repos_dir = dir.path().join("repos");
        let origin = dir.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} falló: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        run_git(&origin, &["init", "-q", "-b", "main"]);
        std::fs::write(origin.join("README.md"), "hola\n").unwrap();
        run_git(&origin, &["add", "."]);
        run_git(&origin, &["commit", "-q", "-m", "init"]);

        let toml = format!(
            "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
            origin.display()
        );
        let repos = RepoRegistry::parse(&toml).unwrap();
        let entry = repos.get("acme/demo").unwrap();
        let issue_id = IssueId::from_uuid(Uuid::from_u128(99));
        let run_id = RunId::from_uuid(Uuid::from_u128(100));
        let paths = RunPaths::new(&workspaces, run_id);
        crate::repo::prepare_run_workspace(
            &repos_dir,
            entry,
            issue_id,
            &paths.workdir,
            false,
            Duration::from_secs(30),
        )
        .unwrap();
        paths.create_spool_and_home().unwrap();
        let saved_before = repo_save::save_run_branch(&repo_save::SaveRequest {
            repos_dir: &repos_dir,
            entry,
            issue_id,
            run_id,
            workdir: &paths.workdir,
            now: Utc::now(),
            timeout: Duration::from_secs(30),
            max_snapshot_bytes: repo_save::MAX_SNAPSHOT_BYTES,
        })
        .unwrap();
        // Ensuciamos el workdir antes de llamar a `run()` con `external_cancel` ya activo.
        std::fs::write(paths.workdir.join("parcial.txt"), "sucio\n").unwrap();

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://ak:ak@127.0.0.1:1/ak")
            .unwrap();
        let scheduler = Scheduler::new(
            pool.clone(),
            ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
                ttl: Duration::from_secs(60),
                grace: Duration::from_secs(10),
            }),
            ak_scheduler::Metrics::new().unwrap(),
        );
        let ctx = ToolContext {
            pool,
            scheduler,
            launcher: Arc::new(ak_drivers::HostLauncher),
            docker: DockerClient::new("docker", &SandboxEnv::new()),
            store: Arc::new(
                ak_store::objects::FsObjectStore::open(dir.path().join("obj")).unwrap(),
            ),
            sandbox: SandboxMode::Host,
            workspaces,
            worker_id: "w-test".into(),
            settings: ToolSettings::default(),
            host_path: std::env::var("PATH").ok(),
            repos,
            repos_dir: Some(repos_dir.clone()),
            repo_git_timeout: Duration::from_secs(30),
            halt_poll_interval: Duration::from_secs(60),
        };
        let job = ToolJobRecord {
            id: Uuid::from_u128(101),
            tenant_id: TenantId::INTERNAL,
            issue_id,
            run_id,
            role: "dev".into(),
            job_ref: "lt-test".into(),
            name: "test".into(),
            command: "sleep 30".into(),
            artifact_hash: "a".repeat(64),
            rtk_filter: None,
            worker_id: "w-test".into(),
            spool_ref: "host:/ws".into(),
            timeout_secs: 60,
            state: ToolJobState::Running,
            requested_at: Utc::now(),
            started_at: Some(Utc::now()),
            ended_at: None,
            expires_at: Utc::now() + chrono::Duration::seconds(60),
            container: None,
            exit_code: None,
            summary: None,
            summary_lines: None,
            log_ref: None,
            log_bytes: None,
            log_truncated: None,
            recall_hash: None,
            detail: None,
            saved_commit: None,
        };
        let halt = CancelFlag::new();
        let external = CancelFlag::new();
        external.cancel();
        let worker = halt.child();

        run(
            ctx,
            job,
            SandboxEnv::new(),
            ToolCancels {
                halt,
                external,
                worker,
            },
        )
        .await;

        let mirror = repos_dir.join("acme").join("demo.git");
        let branch = format!("refs/heads/{}", crate::repo::issue_branch_name(issue_id));
        let tip_after = run_git(&mirror, &["--git-dir=.", "rev-parse", &branch]);
        assert_eq!(
            tip_after, saved_before.commit,
            "con external_cancel activo no debe avanzar la rama del espejo"
        );
    }
}
