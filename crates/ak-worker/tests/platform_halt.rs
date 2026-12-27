#![forbid(unsafe_code)]
//! T-13a (ADR-0075 §4, §5 y §11): con la parada de emergencia puesta, el worker corta las
//! corridas vivas mediante `halt_watch_loop` / `halt_cancel`, cierra limpio sin contar intento ni
//! breaker ni métricas históricas, guarda la rama de mejor esfuerzo (sin `finish_repo_save_failed`),
//! revalida antes de lanzar y mapea `platform_halted` del broker a `JobOutcome::PlatformHalted`.
//!
//! Siempre con el `claude` FALSO (`hang`, `success`, `cred_echo`) en modo host y disparando la
//! parada desde hitos del flujo (`grandchild_pid` o triggers de SQL), nunca con temporizadores
//! desde el inicio del test ni topes fijos de reloj.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::{
    ApprovalState, CorrelationId, EventId, HumanId, IssueId, IssueState, RunState, TenantId,
};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::{JobOutcome, PLATFORM_HALTED_OUTCOME};
use ak_store::approvals::{self, Decision};
use ak_store::objectives::{self, NewObjective};
use ak_store::runs::RunOutcome;
use ak_store::{PgPool, issues, model_routing, pauses, platform_halts, reports, runs};
use ak_worker::RunPaths;
use ak_worker::repo::issue_branch_name;
use common::{
    ROLE, app_pool, check_metered, count, decide_as_human, issue, load_credential_catalog,
    new_issue, new_issue_for, setup, worker, write_role_with_credentials,
};
use serde_json::json;
use uuid::Uuid;

const SECRET: &str = "ghs_t13a-SECRETO-de-prueba-0123456789";

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let out = cmd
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
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_origin_repo(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "repo inicial\n").unwrap();
    git_ok(dir, &["add", "README.md"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn registry_for(name: &str, origin: &Path, default_branch: &str) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"{default_branch}\"\n",
        origin.display()
    );
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, repo: &str) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea sobre repositorio".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some(repo.to_owned()),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue = issues::request(&mut tx, &request).await.unwrap();
    tx.commit().await.unwrap();
    issue.id
}

/// Espera al hito de arranque del escenario `hang` (`grandchild_pid` escrito y parseable).
async fn wait_for_hang_pid(record_dir: &Path) -> i32 {
    let pid_file = record_dir.join("grandchild_pid");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<i32>()
            && pid > 0
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "el falso en escenario hang nunca escribió grandchild_pid"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Verifica que el proceso del nieto esté muerto (sin huérfanos tras cortar el grupo).
async fn assert_process_dead(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !alive {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "el proceso nieto {pid} siguió vivo tras cortar la corrida"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn halt_now(pool: &PgPool, reason: &str) {
    let mut op = pool.acquire().await.unwrap();
    let out = platform_halts::halt(
        &mut op,
        TenantId::INTERNAL,
        &HumanId::new("ana"),
        reason,
        &json!({ "channel": "test" }),
    )
    .await
    .unwrap();
    assert!(out.changed, "la parada debía activarse");
}

async fn resume_now(pool: &PgPool) {
    let mut op = pool.acquire().await.unwrap();
    let out = platform_halts::resume(
        &mut op,
        TenantId::INTERNAL,
        &HumanId::new("ana"),
        Some("incidente resuelto"),
        &json!({ "channel": "test" }),
    )
    .await
    .unwrap();
    assert!(out.changed, "la reanudación debía aplicarse");
}

/// Instala un trigger de un solo disparo que activa la parada de emergencia en el punto exacto
/// del ciclo de vida de `run_job` que quiere probar el test (sin carreras ni temporizadores).
async fn install_oneshot_halt_trigger(pool: &PgPool, trigger_name: &str, ddl_target: &str) {
    let fn_name = format!("{trigger_name}_fn");
    let create_fn = format!(
        "CREATE FUNCTION {fn_name}() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
         BEGIN
             PERFORM public.halt_platform(
                 '{tenant}'::uuid, 'ana', 'parada en carrera', '{{\"channel\":\"test\"}}'::jsonb
             );
             RETURN NEW;
         END
         $$;",
        tenant = TenantId::INTERNAL.as_uuid(),
    );
    sqlx::query(&create_fn).execute(pool).await.unwrap();
    let create_trigger =
        format!("CREATE TRIGGER {trigger_name} {ddl_target} EXECUTE FUNCTION {fn_name}();");
    sqlx::query(&create_trigger).execute(pool).await.unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn halt_cuts_live_hang_run_cleanly_and_resumes_fresh_with_handoff(pool: PgPool) {
    let mut s = setup("hang", None);
    s.config.halt_poll_interval = Duration::from_millis(50);

    // Objetivo vinculado al issue para comprobar que la parada no incrementa `runs_without_progress`.
    let objective_id = {
        let mut op = pool.acquire().await.unwrap();
        objectives::create(
            &mut op,
            &NewObjective {
                tenant_id: TenantId::INTERNAL,
                title: "Estabilidad bajo parada".into(),
                description: String::new(),
                owner_role: ROLE.into(),
                deadline: None,
                stall_after_runs: 2,
                stall_after_days: 7,
                created_by: "ana".into(),
            },
        )
        .await
        .unwrap()
    };
    let issue_id = new_issue_for(&pool, "Corrida colgada", None, 3, Some(objective_id)).await;
    let day_start: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT now() - interval '5 minutes'")
            .fetch_one(&pool)
            .await
            .unwrap();

    let mut w = worker(&pool, s.config.clone()).await;

    // Esperamos al hito (`grandchild_pid`) y recién entonces activamos la parada en la base.
    let owner = pool.clone();
    let record_dir = s.record.path().to_path_buf();
    let trigger = tokio::spawn(async move {
        let pid = wait_for_hang_pid(&record_dir).await;
        halt_now(&owner, "emergencia en vivo").await;
        pid
    });

    let tick = w.tick().await.unwrap();
    let grandchild_pid = trigger.await.unwrap();

    // Sin procesos huérfanos: el grupo del falso quedó muerto.
    assert_process_dead(grandchild_pid).await;

    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let run_report = &tick.runs[0];
    assert_eq!(run_report.job_outcome, Some(JobOutcome::PlatformHalted));
    assert_eq!(run_report.outcome, PLATFORM_HALTED_OUTCOME);
    assert_eq!(run_report.issue_state, Some(IssueState::Queued));
    assert!(!run_report.lease_lost);
    assert!(!run_report.ledger_pending);
    assert!(run_report.ledger_entries >= 1);
    check_metered(&pool, s.workspaces.path(), run_report)
        .await
        .unwrap();

    // Corrida: `failed`, `outcome = cancelled`, `driver_outcome = platform_halted`, handoff envuelto.
    let mut conn = pool.acquire().await.unwrap();
    let run_row = runs::get(&mut conn, run_report.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run_row.state, RunState::Failed);
    assert_eq!(run_row.outcome, Some(RunOutcome::Cancelled));
    let driver_outcome: Option<String> =
        sqlx::query_scalar("SELECT driver_outcome FROM runs WHERE id = $1")
            .bind(run_report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(driver_outcome.as_deref(), Some(PLATFORM_HALTED_OUTCOME));
    let handoff: serde_json::Value = sqlx::query_scalar("SELECT handoff FROM runs WHERE id = $1")
        .bind(run_report.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    let handoff_text = handoff.to_string();
    assert!(
        handoff_text.contains("parada de emergencia"),
        "handoff debía mencionar la parada: {handoff_text}"
    );
    assert!(
        handoff_text.contains("revisar el estado del repositorio"),
        "handoff debía advertir revisar el repo: {handoff_text}"
    );

    // Job e issue en `queued` sin intentos consumidos ni breaker disparado.
    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(iss.attempts, 0);
    let job_rows: Vec<(String, i32)> =
        sqlx::query_as("SELECT state::text, attempts FROM jobs WHERE issue_id = $1")
            .bind(issue_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(job_rows, [("queued".to_owned(), 0)]);
    assert!(
        pauses::active(&mut conn, TenantId::INTERNAL, chrono::Utc::now())
            .await
            .unwrap()
            .is_empty()
    );

    // Exclusiones: tope diario, breaker, router de modelos, role_efficiency y estancamiento de objetivos.
    assert_eq!(
        runs::count_started_since(&mut conn, day_start)
            .await
            .unwrap(),
        0
    );
    assert!(
        runs::recent_for_issue(&mut conn, issue_id, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        runs::recent_for_role(&mut conn, TenantId::INTERNAL, ROLE, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        model_routing::failure_traces(&mut conn, issue_id, None)
            .await
            .unwrap()
            .is_empty()
    );
    let until: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT now() + interval '1 minute'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let eff = reports::role_efficiency(&mut conn, TenantId::INTERNAL, Some(day_start), until)
        .await
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].runs, 1);
    assert_eq!(eff[0].runs_without_progress, 0);
    let obj = objectives::get(&mut conn, TenantId::INTERNAL, objective_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        obj.runs_without_progress, 0,
        "la parada no debe contar para el estancamiento del objetivo"
    );

    // Mientras sigue parada, otro tick no despacha nada.
    let idle_tick = w.tick().await.unwrap();
    assert!(idle_tick.runs.is_empty());

    // Al reanudar, el issue corre `fresh` llevando el handoff en L2 y termina en `done`.
    resume_now(&pool).await;
    let mut cfg_resume = s.config.clone();
    cfg_resume.agent_env.set("FAKE_CLAUDE_SCENARIO", "success");
    let mut w2 = worker(&pool, cfg_resume).await;
    let resumed_tick = w2.tick().await.unwrap();
    assert_eq!(resumed_tick.runs.len(), 1, "{resumed_tick:?}");
    assert_eq!(
        resumed_tick.runs[0].job_outcome,
        Some(JobOutcome::Completed)
    );
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Done);

    let (wake_mode, wake_reason): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT wake_mode, wake_reason FROM runs WHERE id = $1")
            .bind(resumed_tick.runs[0].run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("fresh"));
    assert_eq!(wake_reason.as_deref(), Some("previous_failed"));

    let stdin = std::fs::read_to_string(s.record.path().join("stdin")).unwrap();
    assert!(
        stdin.contains("parada de emergencia"),
        "L2 del wake reanudado debía incluir el handoff de la parada:\n{stdin}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn halt_saves_repo_branch_best_effort(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let repos_dir = tempfile::tempdir().unwrap();

    let mut s = setup("hang", None);
    s.config.halt_poll_interval = Duration::from_millis(50);
    s.config.repos = registry_for("acme/app", origin.path(), "main");
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let issue_id = new_issue_with_repo(&pool, "Con repo al cortar", "acme/app").await;
    let mut w = worker(&pool, s.config.clone()).await;

    let owner = pool.clone();
    let record_dir = s.record.path().to_path_buf();
    let workspaces = s.workspaces.path().to_path_buf();
    let trigger = tokio::spawn(async move {
        let pid = wait_for_hang_pid(&record_dir).await;
        // Encontramos el directorio de la corrida viva y dejamos un cambio local sin commitear.
        let run_id: Uuid = sqlx::query_scalar("SELECT id FROM runs WHERE issue_id = $1")
            .bind(issue_id.as_uuid())
            .fetch_one(&owner)
            .await
            .unwrap();
        let workdir = RunPaths::new(&workspaces, ak_domain::RunId::from_uuid(run_id)).workdir;
        std::fs::write(workdir.join("parcial.txt"), "trabajo en curso\n").unwrap();
        halt_now(&owner, "guardar rama antes de cortar").await;
        pid
    });

    let tick = w.tick().await.unwrap();
    let pid = trigger.await.unwrap();
    assert_process_dead(pid).await;

    assert_eq!(tick.runs.len(), 1);
    let r = &tick.runs[0];
    assert_eq!(r.job_outcome, Some(JobOutcome::PlatformHalted));
    let commit = r
        .saved_commit
        .as_deref()
        .expect("debía guardar la rama en el espejo al cortar");
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);
    assert_eq!(issue(&pool, issue_id).await.attempts, 0);

    let mirror = repos_dir.path().join("acme/app.git");
    let branch = format!("refs/heads/{}", issue_branch_name(issue_id));
    assert_eq!(git_ok(&mirror, &["rev-parse", &branch]), commit);
    assert_eq!(
        git_ok(&mirror, &["show", &format!("{commit}:parcial.txt")]),
        "trabajo en curso"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn halt_repo_save_failure_warns_and_requeues_without_blocking(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let repos_dir = tempfile::tempdir().unwrap();

    let mut s = setup("hang", None);
    s.config.halt_poll_interval = Duration::from_millis(50);
    s.config.repos = registry_for("acme/app", origin.path(), "main");
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let issue_id = new_issue_with_repo(&pool, "Guardado roto al cortar", "acme/app").await;
    let mut w = worker(&pool, s.config.clone()).await;

    let owner = pool.clone();
    let record_dir = s.record.path().to_path_buf();
    let workspaces = s.workspaces.path().to_path_buf();
    let trigger = tokio::spawn(async move {
        let pid = wait_for_hang_pid(&record_dir).await;
        // Corrompemos `.git/HEAD` para forzar un error de `repo_save` durante el cierre con parada.
        let run_id: Uuid = sqlx::query_scalar("SELECT id FROM runs WHERE issue_id = $1")
            .bind(issue_id.as_uuid())
            .fetch_one(&owner)
            .await
            .unwrap();
        let workdir = RunPaths::new(&workspaces, ak_domain::RunId::from_uuid(run_id)).workdir;
        std::fs::write(workdir.join(".git/HEAD"), "basura-no-valida\n").unwrap();
        halt_now(&owner, "corte con git a medio escribir").await;
        pid
    });

    let tick = w.tick().await.unwrap();
    let pid = trigger.await.unwrap();
    assert_process_dead(pid).await;

    assert_eq!(tick.runs.len(), 1);
    let r = &tick.runs[0];
    assert_eq!(
        r.job_outcome,
        Some(JobOutcome::PlatformHalted),
        "nunca debe cerrar con RepoSaveFailed cuando la corrida fue cortada por parada"
    );
    assert!(r.saved_commit.is_none());
    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(iss.attempts, 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'repo.save_failed'"
        )
        .await,
        0
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn revalidation_before_setup_skips_launch_and_preserves_r3_approval(pool: PgPool) {
    let s = setup("success", None);
    let issue_id = new_issue(&pool, "Carrera antes de setup", None, 3).await;

    // Dejamos una aprobación R3 en estado `approved` sobre el issue (como tras una decisión humana).
    let approval_id = {
        let mut w_prep = worker(&pool, s.config.clone()).await;
        // Creamos el primer job y corrida mínima solo para poder registrar la aprobación R3, o
        // insertamos la aprobación vía `request_approval` + `decide_as_human` con un run previo.
        let _ = &mut w_prep;
        let app = app_pool(&pool).await;
        let scheduler = ak_scheduler::Scheduler::new(
            app.clone(),
            ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
                ttl: Duration::from_secs(60),
                grace: Duration::from_secs(10),
            }),
            ak_telemetry::Metrics::new().unwrap(),
        );
        scheduler.schedule_actionable().await.unwrap();
        let lease = scheduler
            .checkout(&ak_scheduler::WorkerId::new("prep"))
            .await
            .unwrap()
            .unwrap();
        scheduler.start_run(&lease).await.unwrap();
        {
            let mut conn = app.acquire().await.unwrap();
            runs::set_handoff(
                &mut conn,
                lease.run_id,
                &json!({ "summary": "acción R3 pendiente" }),
            )
            .await
            .unwrap();
        }
        let req = ak_scheduler::ApprovalRequest {
            env: "dev".into(),
            tool: "Bash".into(),
            input: json!({ "command": "terraform apply" }),
            subject: "terraform apply".into(),
            risk_reason: "terraform_apply".into(),
            artifact_hash: "a".repeat(64),
            confirm_text: None,
            summary: json!({ "preview": "terraform apply" }),
            timeout: Duration::from_secs(3600),
        };
        let (_, aid) = scheduler
            .finish_awaiting_approval(&lease, &req)
            .await
            .unwrap();
        decide_as_human(&pool, aid, Decision::Approve, &"a".repeat(64)).await;
        aid
    };
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);

    // El trigger dispara la parada justo tras `runs::set_spool_ref` (antes de la revalidación #1,
    // `assign_arm` y `approvals::claim_for_run`).
    install_oneshot_halt_trigger(
        &pool,
        "test_halt_before_setup",
        "AFTER UPDATE OF spool_ref ON runs FOR EACH ROW WHEN (NEW.spool_ref IS NOT NULL)",
    )
    .await;

    let mut w = worker(&pool, s.config.clone()).await;
    let tick = w.tick().await.unwrap();

    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(r.job_outcome, Some(JobOutcome::PlatformHalted));
    assert_eq!(r.outcome, PLATFORM_HALTED_OUTCOME);
    assert!(r.ledger_entries >= 1);
    assert!(!r.ledger_pending);
    let entries = ak_ledger::LedgerRepository::new(pool.clone())
        .entries_for_run(r.run_id)
        .await
        .unwrap();
    assert_eq!(entries.len(), r.ledger_entries);

    // El `claude` falso nunca se lanzó.
    assert!(
        !s.record.path().join("args").exists(),
        "no debía lanzar el falso ante la primera revalidación"
    );

    // La aprobación R3 NO se consumió: sigue `approved`.
    let mut conn = pool.acquire().await.unwrap();
    let appr = approvals::get(&mut conn, TenantId::INTERNAL, approval_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        appr.state,
        ApprovalState::Approved,
        "la primera revalidación debe correr antes de claim_for_run"
    );

    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(iss.attempts, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn revalidation_before_driver_revokes_credentials_and_discards_fresh_workdir(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let repos_dir = tempfile::tempdir().unwrap();

    let mut s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    s.config.repos = registry_for("acme/app", origin.path(), "main");
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());
    load_credential_catalog(&pool).await;

    let issue_id = new_issue_with_repo(&pool, "Carrera antes del driver", "acme/app").await;

    // El trigger dispara la parada tras `runs::set_workspace_repo` (después de emitir credenciales
    // y clonar el repo, justo antes de la segunda revalidación previa a `stack.run`).
    install_oneshot_halt_trigger(
        &pool,
        "test_halt_before_driver",
        "AFTER UPDATE OF workspace_repo ON runs FOR EACH ROW WHEN (NEW.workspace_repo IS NOT NULL)",
    )
    .await;

    let mut w = worker(&pool, s.config.clone()).await;
    let tick = w.tick().await.unwrap();

    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(r.job_outcome, Some(JobOutcome::PlatformHalted));
    assert_eq!(r.outcome, PLATFORM_HALTED_OUTCOME);
    assert!(r.ledger_entries >= 1);
    assert!(!r.ledger_pending);
    let entries = ak_ledger::LedgerRepository::new(pool.clone())
        .entries_for_run(r.run_id)
        .await
        .unwrap();
    assert_eq!(entries.len(), r.ledger_entries);

    // El `claude` falso nunca se lanzó.
    assert!(
        !s.record.path().join("args").exists(),
        "no debía lanzar el falso ante la segunda revalidación"
    );

    // La credencial se llegó a emitir y quedó revocada.
    let creds: Vec<(String, bool)> = sqlx::query_as(
        "SELECT name, revoked_at IS NOT NULL FROM credentials_issued WHERE run_id = $1",
    )
    .bind(r.run_id.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(creds, [("github-dev".to_owned(), true)]);

    // El directorio de trabajo creado para esta corrida `Fresh` se descartó.
    let paths = RunPaths::new(s.workspaces.path(), r.run_id);
    assert!(
        !paths.workdir.exists(),
        "el workdir de una corrida Fresh detenida antes de lanzar debía descartarse"
    );

    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(iss.attempts, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn broker_platform_halted_denial_defers_instead_of_credential_denied(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    load_credential_catalog(&pool).await;

    let issue_id = new_issue(&pool, "Denegación del broker por parada", None, 3).await;

    // El trigger dispara la parada al registrar el prefijo de contexto (`context_prefixes`),
    // justo después de la primera revalidación y justo antes de `issue_credentials`.
    install_oneshot_halt_trigger(
        &pool,
        "test_halt_before_broker",
        "AFTER INSERT ON context_prefixes FOR EACH ROW",
    )
    .await;

    let mut w = worker(&pool, s.config.clone()).await;
    let tick = w.tick().await.unwrap();

    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(
        r.job_outcome,
        Some(JobOutcome::PlatformHalted),
        "broker platform_halted nunca debe cerrar como CredentialDenied"
    );
    assert_eq!(r.outcome, PLATFORM_HALTED_OUTCOME);
    assert!(r.ledger_entries >= 1);
    assert!(!r.ledger_pending);
    let entries = ak_ledger::LedgerRepository::new(pool.clone())
        .entries_for_run(r.run_id)
        .await
        .unwrap();
    assert_eq!(entries.len(), r.ledger_entries);

    assert!(!s.record.path().join("args").exists());
    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(iss.attempts, 0);

    // El broker dejó constancia de la denegación con motivo `platform_halted`.
    let denied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events
         WHERE kind = 'broker.denied' AND payload->>'reason' = 'platform_halted'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(denied, 1);
}

/// T-13b (ADR-0075 §5 y §11): verificador `command` colgado cortado por la fila de parada en la
/// base disparada desde un hito (archivo que escribe el verificador antes de dormir). El issue
/// vuelve `verifying → queued` con `requeue_reason = platform_halted`, sin veredicto, sin memoria
/// del veredicto, sin contar intento ni breaker (`runs.progressed IS NULL`, `role_efficiency`
/// `runs_without_progress == 0`). Tras reanudar, el wake siguiente en modo host reanuda con
/// `--resume` (`WakeCause::PlatformHalted`) y termina `Done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hanging_verifier_is_cut_by_halt_and_next_wake_resumes_in_host_mode(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.halt_poll_interval = Duration::from_millis(50);
    // Rol con memoria activada para comprobar que NO se escribe memoria del veredicto al cortar.
    common::write_role(
        &s.roles,
        "name = \"dev\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [context]\n\
         memory = true\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    );

    // El verificador escribe un archivo hito y duerme hasta que llegue el corte (en el segundo
    // wake, cuando el archivo de pase exista, pasa de inmediato).
    let marker_dir = tempfile::tempdir().unwrap();
    let started_marker = marker_dir.path().join("verify_started");
    let allow_pass = marker_dir.path().join("allow_pass");
    let verify_cmd = format!(
        "if [ -f '{}' ]; then exit 0; fi; touch '{}'; sleep 60",
        allow_pass.display(),
        started_marker.display()
    );

    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: "Verificador colgado cortado por parada".into(),
        body: "Tarea con verificador colgado".into(),
        verify_cmd: Some(verify_cmd),
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/demo".into()),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = app_pool(&pool).await;
    let issue_id = {
        let mut tx = app.begin().await.unwrap();
        let iss = issues::request(&mut tx, &req).await.unwrap();
        tx.commit().await.unwrap();
        iss.id
    };

    let mut w = worker(&pool, s.config.clone()).await;
    let running = tokio::spawn(async move { w.tick().await });

    // Hito: el verificador arrancó y dejó su marcador.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !started_marker.exists() {
        assert!(Instant::now() < deadline, "el verificador no dejó su hito");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(
            &mut op,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            "parada durante verificación",
            &json!({}),
        )
        .await
        .unwrap();
    }

    let tick = running.await.unwrap().unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let first = &tick.runs[0];
    assert_eq!(first.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(first.issue_state, Some(IssueState::Queued));
    assert!(first.verdict.is_none(), "no debe emitir veredicto");
    assert!(!first.lease_lost);
    check_metered(&pool, s.workspaces.path(), first)
        .await
        .unwrap();

    let iss = issue(&pool, issue_id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(issues::RequeueReason::PlatformHalted)
    );
    assert_eq!(iss.attempts, 0);
    assert_eq!(iss.pause_reason, None);
    assert_eq!(count(&pool, "SELECT count(*) FROM verifications").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM verification_leases").await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM memory_entries WHERE title LIKE 'verificación en rojo:%'"
        )
        .await,
        0,
        "no debe escribir memoria del veredicto al cortar por parada"
    );

    let progressed: Option<bool> = sqlx::query_scalar("SELECT progressed FROM runs WHERE id = $1")
        .bind(first.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(progressed, None);

    {
        let mut conn = app.acquire().await.unwrap();
        let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
            .fetch_one(&pool)
            .await
            .unwrap();
        let eff = reports::role_efficiency(
            &mut conn,
            TenantId::INTERNAL,
            Some(now - chrono::TimeDelta::hours(1)),
            now + chrono::TimeDelta::hours(1),
        )
        .await
        .unwrap();
        let no_prog: i64 = eff.iter().map(|r| r.runs_without_progress).sum();
        assert_eq!(no_prog, 0, "runs.progressed NULL no cuenta en eficiencia");
    }

    // Reanudamos y habilitamos que el verificador pase: el wake siguiente en modo host
    // reanuda con `--resume` (`WakeCause::PlatformHalted`) y cierra `Done`.
    std::fs::write(&allow_pass, "ok").unwrap();
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::resume(
            &mut op,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            None,
            &json!({}),
        )
        .await
        .unwrap();
    }
    let mut w = worker(&pool, s.config.clone()).await;
    let resumed = w.run_until_idle().await.unwrap();
    assert_eq!(resumed.len(), 1, "{resumed:?}");
    let second = &resumed[0];
    assert_eq!(second.issue_state, Some(IssueState::Done));
    let (wake_mode, wake_reason): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT wake_mode, wake_reason FROM runs WHERE id = $1")
            .bind(second.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        wake_mode.as_deref(),
        Some("resume"),
        "tras verificación cortada, en host el wake siguiente debe reanudar con --resume"
    );
    assert_eq!(wake_reason.as_deref(), Some("warm_same_task"));
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Done);
}

/// T-13b (ADR-0075 §5 y §11): una planificación en `verifying` cortada por parada vuelve a
/// `queued` con `requeue_reason = platform_halted`, sin crear issues hijos ni escribir veredicto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn planning_verification_cut_by_halt_creates_no_child_issues(pool: PgPool) {
    let mut s = setup("plan", None);
    s.config.halt_poll_interval = Duration::from_millis(50);

    let marker_dir = tempfile::tempdir().unwrap();
    let started_marker = marker_dir.path().join("plan_verify_started");
    let plans_dir = tempfile::tempdir().unwrap();

    // Stream de salida con un plan válido que crearía un issue hijo si llegara a `record_planning`.
    let base =
        std::fs::read_to_string(common::drivers_fixtures().join("stream/success.jsonl")).unwrap();
    let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
    let last = lines.pop().unwrap();
    let mut result: serde_json::Value = serde_json::from_str(&last).unwrap();
    result["result"] = json!(
        r#"{"rationale":"plan de prueba","issues":[{"key":"a","title":"Hijo A","body":"Hacer A","role":"dev","priority":10,"risk_class":"R1","depends_on":[]}]}"#
    );
    lines.push(result.to_string());
    std::fs::write(plans_dir.path().join("1.jsonl"), lines.join("\n") + "\n").unwrap();

    std::fs::write(
        s.roles.path().join("planner.toml"),
        format!(
            "name = \"planner\"\n\
             tools = [\"Read\"]\n\
             [planning]\n\
             target_roles = [\"dev\"]\n\
             [[profiles]]\n\
             name = \"planner-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 10\n\
             [[verifiers]]\n\
             name = \"hold\"\n\
             kind = \"command\"\n\
             run = \"touch '{}' && sleep 60\"\n\
             timeout_secs = 120\n",
            started_marker.display()
        ),
    )
    .unwrap();
    s.config
        .agent_env
        .set("FAKE_PLAN_DIR", plans_dir.path().to_str().unwrap());
    s.config.allowed_env.push("FAKE_PLAN_DIR".into());
    s.config.planning = Some(ak_scheduler::PlanningConfig {
        role: "planner".into(),
        limits: ak_domain::PlanningLimits::new(3600, 5, 3).unwrap(),
    });

    // Creamos un objetivo (emite `objective.created`) para que `PlannerConsumer` abra el issue de
    // planificación en la primera vuelta.
    let obj_id = {
        let mut owner = pool.acquire().await.unwrap();
        let id = objectives::create(
            &mut owner,
            &NewObjective {
                tenant_id: TenantId::INTERNAL,
                title: "Objetivo con parada".into(),
                description: "No debe crear hijos si se corta la verificación".into(),
                owner_role: ROLE.into(),
                deadline: None,
                stall_after_runs: 5,
                stall_after_days: 7,
                created_by: "ana".into(),
            },
        )
        .await
        .unwrap();
        objectives::add_key_result(
            &mut owner,
            &objectives::NewKeyResult {
                objective_id: id,
                metric: "issues_done_pct".into(),
                comparator: ak_domain::Comparator::Ge,
                target: 100.0,
                source: ak_domain::MetricSource::Verifier,
                query: "issues_done_pct".into(),
                added_by: "ana".into(),
            },
        )
        .await
        .unwrap();
        id
    };

    let mut w = worker(&pool, s.config.clone()).await;
    let running = tokio::spawn(async move { w.tick().await });

    let deadline = Instant::now() + Duration::from_secs(30);
    while !started_marker.exists() {
        assert!(
            Instant::now() < deadline,
            "el verificador del planner no dejó su hito"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(
            &mut op,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            "parada en verificación de planner",
            &json!({}),
        )
        .await
        .unwrap();
    }

    let tick = running.await.unwrap().unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let plan_issue_id = tick.runs[0].issue_id;
    assert_eq!(tick.runs[0].issue_state, Some(IssueState::Queued));
    assert!(tick.runs[0].verdict.is_none());

    let plan_issue = issue(&pool, plan_issue_id).await;
    assert_eq!(plan_issue.state, IssueState::Queued);
    assert_eq!(
        plan_issue.requeue_reason,
        Some(issues::RequeueReason::PlatformHalted)
    );
    assert_eq!(plan_issue.attempts, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM planned_issues").await,
        0,
        "no debe crear issues hijos al cortar la verificación de planificación"
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM verifications").await, 0);
    // Solo existe el propio issue de planificación para ese objetivo, ningún hijo.
    let obj_issues: i64 = sqlx::query_scalar("SELECT count(*) FROM issues WHERE objective_id = $1")
        .bind(obj_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(obj_issues, 1);
}
