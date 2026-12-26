//! Tests de `Worker::run_until_idle_with_timeout` (T-27, RH-14):
//! - al vencer el plazo, corta la corrida por su camino normal (`CancelFlag` + muerte confirmada
//!   del sandbox), cierra la corrida como `cancelled` / `infra_failure` y asienta el uso en el ledger;
//! - corta herramientas largas vivas sin marcarlas como parada de emergencia (C3a/C3b/M3);
//! - pasa por `confirm_sandboxes_dead` para matar y liberar sandboxes sin liberar (M4).

#![forbid(unsafe_code)]

mod common;

use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, SystemTime};

use ak_domain::IssueState;
use ak_drivers::SandboxEnv;
use ak_ledger::LedgerRepository;
use ak_scheduler::WorkerId;
use ak_scheduler::tools::{ToolFinish, ToolRequest};
use ak_store::tool_jobs::{self, ToolJobState};
use ak_store::{PgPool, issues, runs};
use ak_worker::RunPaths;
use rustix::process::{
    Pid, Signal, getpgid, kill_process, kill_process_group, test_kill_process,
    test_kill_process_group,
};

struct ProcessCleanupGuard {
    record_file: std::path::PathBuf,
    pgid: Option<i32>,
}

impl Drop for ProcessCleanupGuard {
    fn drop(&mut self) {
        let own_pgid = getpgid(None).ok();
        if let Some(pgid) = self.pgid
            && let Some(pid) = Pid::from_raw(pgid)
            && own_pgid != Some(pid)
        {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        if let Ok(text) = std::fs::read_to_string(&self.record_file)
            && let Ok(raw) = text.trim().parse::<i32>()
            && let Some(pid) = Pid::from_raw(raw)
        {
            if self.pgid.is_none()
                && let Ok(pgid) = getpgid(Some(pid))
                && own_pgid != Some(pgid)
            {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            let _ = kill_process(pid, Signal::KILL);
        }
    }
}

struct ChildGroupGuard {
    child: Option<std::process::Child>,
    pgid: i32,
}

impl Drop for ChildGroupGuard {
    fn drop(&mut self) {
        let own_pgid = getpgid(None).ok();
        if let Some(pid) = Pid::from_raw(self.pgid)
            && own_pgid != Some(pid)
        {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_until_idle_with_timeout_cancels_cleanly_kills_group_and_records_usage(pool: PgPool) {
    let app = common::app_pool(&pool).await;
    let setup = common::setup("hang", Some(60));
    let milestone = setup.record.path().join("grandchild_pid");
    let mut guard = ProcessCleanupGuard {
        record_file: milestone.clone(),
        pgid: None,
    };

    let issue_id = common::new_issue(&pool, "colgado", None, 2).await;
    let mut worker = common::worker(&pool, setup.config).await;

    // Plazo corto (2 s) frente a `run_timeout_secs = 60` y `sleep 60` del escenario `hang`:
    // solo el temporizador del plazo puede cortar la corrida con `driver_outcome = 'cancelled'`.
    let idle = worker
        .run_until_idle_with_timeout(Duration::from_secs(2))
        .await
        .unwrap();
    let returned_at = SystemTime::now();

    assert!(idle.timed_out, "debió vencer el plazo");
    assert!(
        idle.surviving_sandboxes.is_empty(),
        "no debieron quedar sandboxes vivos: {:?}",
        idle.surviving_sandboxes
    );
    assert_eq!(idle.runs.len(), 1, "debió cerrar la corrida cortada");

    // Hito del flujo: el falso llegó a arrancar y crear su nieto antes de ser cortado.
    let milestone_mtime = std::fs::metadata(&milestone)
        .expect("el escenario hang debió escribir grandchild_pid antes del corte")
        .modified()
        .expect("mtime de grandchild_pid");
    let elapsed_since_milestone = returned_at
        .duration_since(milestone_mtime)
        .unwrap_or_default();
    assert!(
        elapsed_since_milestone < Duration::from_secs(15),
        "el corte debió venir del plazo (2 s) y no del hang/timeout de 60 s; pasaron {elapsed_since_milestone:?} desde el hito"
    );

    let grandchild_raw: i32 = std::fs::read_to_string(&milestone)
        .expect("leer grandchild_pid")
        .trim()
        .parse()
        .expect("grandchild_pid numérico");
    let grandchild_pid = Pid::from_raw(grandchild_raw).expect("pid válido");

    // Corrida cerrada en la base con `driver_outcome = 'cancelled'`, `outcome = 'infra_failure'` y
    // sandbox liberado.
    let mut conn = app.acquire().await.unwrap();
    let issue_runs = runs::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(issue_runs.len(), 1);
    let run = &issue_runs[0];
    assert!(
        run.ended_at.is_some(),
        "la corrida debió quedar cerrada en runs"
    );

    let (state, outcome, driver_outcome, pgid, sandbox_released): (
        String,
        Option<String>,
        Option<String>,
        Option<i32>,
        bool,
    ) = sqlx::query_as(
        "SELECT state::text, outcome::text, driver_outcome::text, sandbox_pgid, sandbox_released_at IS NOT NULL \
         FROM runs WHERE id = $1",
    )
    .bind(run.id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    drop(conn);

    assert_eq!(state, "failed");
    assert_eq!(outcome.as_deref(), Some("infra_failure"));
    assert_eq!(
        driver_outcome.as_deref(),
        Some("cancelled"),
        "la corrida debió cortarse por cancelación del plazo, no por otro motivo"
    );
    let pgid = pgid.expect("la corrida en host debió registrar sandbox_pgid");
    guard.pgid = Some(pgid);
    assert!(sandbox_released, "sandbox_released debió quedar en true");

    // Ni el nieto ni el grupo de procesos siguen vivos al volver del método.
    assert_eq!(
        test_kill_process(grandchild_pid),
        Err(rustix::io::Errno::SRCH),
        "el nieto (pid {grandchild_raw}) sigue vivo tras run_until_idle_with_timeout"
    );
    let pgid_pid = Pid::from_raw(pgid).expect("pgid válido");
    assert_eq!(
        test_kill_process_group(pgid_pid),
        Err(rustix::io::Errno::SRCH),
        "el grupo de procesos (pgid {pgid}) sigue vivo tras run_until_idle_with_timeout"
    );

    // El uso emitido por `hang.jsonl` antes de colgarse quedó asentado en el ledger.
    let ledger = LedgerRepository::new(app.clone());
    let entries = ledger.entries_for_run(run.id).await.unwrap();
    assert!(
        !entries.is_empty(),
        "debió asentarse el uso de la corrida cortada en el ledger"
    );
    assert!(
        entries
            .iter()
            .any(|e| e.usage.input_tokens > 0 || e.usage.output_tokens > 0),
        "el asiento recuperado/medido debe incluir tokens > 0: {entries:?}"
    );
}

/// M3 / C3a / C3b: al vencer el plazo con una herramienta larga viva, `run_until_idle_with_timeout`
/// la corta y mata su proceso, la cierra como `lost` sin marcarla como parada de emergencia, y
/// saca el issue de `awaiting_tool`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_until_idle_with_timeout_cancels_long_tool_without_marking_emergency_halt(
    pool: PgPool,
) {
    let app = common::app_pool(&pool).await;
    let setup = common::setup("success", Some(60));
    let issue_id = common::new_issue(&pool, "herramienta larga colgada", None, 2).await;
    let mut worker = common::worker(&pool, setup.config.clone()).await;

    let scheduler = worker.scheduler().clone();
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("worker-e2e"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    let paths = RunPaths::new(setup.workspaces.path(), lease.run_id);
    paths.create().unwrap();
    {
        let mut conn = app.acquire().await.unwrap();
        runs::set_handoff(
            &mut conn,
            lease.run_id,
            &serde_json::json!({ "next_step": "esperar" }),
        )
        .await
        .unwrap();
    }

    let pid_file = setup.record.path().join("tool_pid");
    let _guard = ProcessCleanupGuard {
        record_file: pid_file.clone(),
        pgid: None,
    };
    let command = format!("echo $$ > '{}' && exec sleep 60", pid_file.display());
    let req = ToolRequest {
        job_ref: "lt-0123456789abcdef".into(),
        name: "suite".into(),
        command: command.clone(),
        artifact_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        rtk_filter: None,
        spool_ref: "host:/ws".into(),
        timeout: Duration::from_secs(60),
        grace: Duration::from_secs(60),
    };
    let ToolFinish::Requested { finished, tool_job } =
        scheduler.finish_awaiting_tool(&lease, &req).await.unwrap()
    else {
        panic!("se esperaba ToolFinish::Requested");
    };
    assert_eq!(finished.issue, IssueState::AwaitingTool);
    worker.remember_tool(tool_job, command, SandboxEnv::new());

    let idle = worker
        .run_until_idle_with_timeout(Duration::from_secs(2))
        .await
        .unwrap();
    let returned_at = SystemTime::now();

    assert!(idle.timed_out, "debió vencer el plazo");
    assert!(
        idle.surviving_sandboxes.is_empty(),
        "no debieron quedar sandboxes vivos: {:?}",
        idle.surviving_sandboxes
    );

    // Hito: la herramienta llegó a arrancar y escribir su PID antes del corte.
    let milestone_mtime = std::fs::metadata(&pid_file)
        .expect("la herramienta larga debió escribir su pid antes del corte")
        .modified()
        .expect("mtime de tool_pid");
    let elapsed_since_milestone = returned_at
        .duration_since(milestone_mtime)
        .unwrap_or_default();
    assert!(
        elapsed_since_milestone < Duration::from_secs(15),
        "la herramienta debió cortarse por el plazo (2 s) y no por su timeout de 60 s; pasaron {elapsed_since_milestone:?}"
    );
    let tool_raw: i32 = std::fs::read_to_string(&pid_file)
        .expect("leer tool_pid")
        .trim()
        .parse()
        .expect("tool_pid numérico");
    let tool_pid = Pid::from_raw(tool_raw).expect("pid válido");
    assert_eq!(
        test_kill_process(tool_pid),
        Err(rustix::io::Errno::SRCH),
        "el proceso de la herramienta larga (pid {tool_raw}) sigue vivo tras el corte"
    );

    let mut conn = app.acquire().await.unwrap();
    let job = tool_jobs::get(&mut conn, tool_job).await.unwrap().unwrap();
    assert_eq!(
        job.state,
        ToolJobState::Lost,
        "la tool_job debió cerrarse como lost: {job:?}"
    );
    let err_msg = job.detail.as_deref().unwrap_or("");
    assert!(
        !err_msg.contains("parada de emergencia"),
        "el corte por plazo no debe registrarse como parada de emergencia (C3a): {err_msg:?}"
    );
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_ne!(
        issue.state,
        IssueState::AwaitingTool,
        "el issue no debe quedar en awaiting_tool tras el corte (C3b)"
    );
}

/// M4 (`k2`): al vencer el plazo, `run_until_idle_with_timeout` pasa por `confirm_sandboxes_dead`
/// (vía `recover(true)`), mata cualquier grupo propio que haya quedado sin liberar en `runs` y
/// marca `sandbox_released_at`. El sandbox sin liberar se registra recién cuando la corrida `hang`
/// dejó su hito (después del `recover(false)` de `tick()`), de modo que solo `confirm_sandboxes_dead`
/// puede verlo y matarlo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_until_idle_with_timeout_confirms_and_kills_unreleased_sandbox(pool: PgPool) {
    let app = common::app_pool(&pool).await;
    let setup = common::setup("hang", Some(60));
    let milestone = setup.record.path().join("grandchild_pid");
    let _hang_guard = ProcessCleanupGuard {
        record_file: milestone.clone(),
        pgid: None,
    };

    // Sembramos un issue + corrida cerrada propia (mismo `spool_ref`), inicialmente con el sandbox
    // ya liberado para que el `recover(false)` del inicio de `tick()` no lo toque antes de tiempo.
    let orphan_issue_id = common::new_issue(&pool, "sandbox previo sin liberar", None, 2).await;
    let mut worker = common::worker(&pool, setup.config.clone()).await;

    let scheduler = worker.scheduler().clone();
    scheduler.schedule_actionable().await.unwrap();
    let orphan_lease = scheduler
        .checkout(&WorkerId::new("worker-e2e"))
        .await
        .unwrap()
        .expect("job para sandbox previo");
    scheduler.start_run(&orphan_lease).await.unwrap();
    scheduler
        .finish(&orphan_lease, ak_scheduler::JobOutcome::InfraFailure)
        .await
        .unwrap();
    {
        let mut tx = app.begin().await.unwrap();
        issues::pause(&mut tx, orphan_issue_id, issues::PauseReason::NoProgress)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    let mut orphan_child = Command::new("sleep")
        .arg("60")
        .process_group(0)
        .spawn()
        .expect("lanzar sleep 60 en grupo propio");
    let orphan_pgid = i32::try_from(orphan_child.id()).expect("pid cabe en i32");
    // Un hilo recolector evita que `orphan_child` quede zombi al recibir SIGKILL de
    // `confirm_sandboxes_dead`, permitiendo que `kill(-pgid, 0)` vea `ESRCH` de inmediato.
    let reaper = std::thread::spawn(move || {
        let _ = orphan_child.wait();
    });
    let _orphan_guard = ChildGroupGuard {
        child: None,
        pgid: orphan_pgid,
    };

    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .chars()
        .take(255)
        .collect::<String>();
    let spool_ref = format!(
        "{}:{}",
        host,
        std::fs::canonicalize(setup.workspaces.path())
            .unwrap_or_else(|_| setup.workspaces.path().to_path_buf())
            .display()
    );

    // Esperamos al hito de la corrida `hang` (ya pasó el `recover(false)` de `tick()`) antes de
    // marcar el sandbox sin liberar en `runs`: así solo `confirm_sandboxes_dead` tras el corte
    // puede matarlo y liberarlo.
    let injector_pool = app.clone();
    let injector_milestone = milestone.clone();
    let orphan_run_id = orphan_lease.run_id.as_uuid();
    let injector = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !injector_milestone.is_file() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            injector_milestone.is_file(),
            "el hito hang no apareció a tiempo"
        );
        let mut conn = injector_pool.acquire().await.unwrap();
        sqlx::query(
            "UPDATE runs \
             SET spool_ref = $2, sandbox = 'host', sandbox_pgid = $3, sandbox_released_at = NULL \
             WHERE id = $1",
        )
        .bind(orphan_run_id)
        .bind(&spool_ref)
        .bind(orphan_pgid)
        .execute(&mut *conn)
        .await
        .unwrap();
    });

    // Ahora creamos el issue que va a vencer por plazo.
    let _hang_issue_id = common::new_issue(&pool, "colgado para confirmar muerte", None, 2).await;

    let idle = worker
        .run_until_idle_with_timeout(Duration::from_secs(2))
        .await
        .unwrap();
    injector.await.unwrap();

    assert!(idle.timed_out, "debió vencer el plazo");
    assert!(
        idle.surviving_sandboxes.is_empty(),
        "no debieron quedar sandboxes vivos: {:?}",
        idle.surviving_sandboxes
    );

    let mut conn = app.acquire().await.unwrap();
    let released: bool =
        sqlx::query_scalar("SELECT sandbox_released_at IS NOT NULL FROM runs WHERE id = $1")
            .bind(orphan_run_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    drop(conn);

    assert!(
        released,
        "confirm_sandboxes_dead debió matar el sandbox previo y marcar sandbox_released_at"
    );
    let orphan_pid = Pid::from_raw(orphan_pgid).expect("pgid válido");
    assert_eq!(
        test_kill_process_group(orphan_pid),
        Err(rustix::io::Errno::SRCH),
        "el grupo huérfano (pgid {orphan_pgid}) siguió vivo: confirm_sandboxes_dead no lo mató"
    );
    let _ = reaper.join();
}
