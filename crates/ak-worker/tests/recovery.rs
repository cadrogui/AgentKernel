//! Correcciones de QA sobre el esqueleto (ADR-0018): spool y recuperación del asiento (D1),
//! huérfanos tras un `kill -9` del worker (D2), pánico del driver (D4), tope diario con
//! workers en paralelo (D5), origen del `verify_cmd` (D6) y asiento de una corrida que no se
//! pudo preparar (D7). Siempre con el `claude` FALSO.

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueState, RawRef,
    RiskClass, RunId, Subject, TenantId,
};
use ak_drivers::{Profile, RunRequest, RunResult};
use ak_ledger::{LedgerEntry, LedgerRepository};
use ak_scheduler::JobOutcome;
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events};
use ak_worker::RunPaths;
use common::{ROLE, app_pool, count, drivers_fixtures, issue, new_issue, setup, worker};
use rustix::process::{Pid, test_kill_process, test_kill_process_group};
use uuid::Uuid;

fn sums(entries: &[LedgerEntry], model: &str) -> (u64, u64, u64, u64) {
    let main: Vec<_> = entries.iter().filter(|e| e.model == model).collect();
    (
        main.iter().map(|e| e.usage.input_tokens).sum(),
        main.iter().map(|e| e.usage.cache_write_tokens).sum(),
        main.iter().map(|e| e.usage.cache_read_tokens).sum(),
        main.iter().map(|e| e.usage.output_tokens).sum(),
    )
}

async fn entries(pool: &PgPool, run: RunId) -> Vec<LedgerEntry> {
    LedgerRepository::new(pool.clone())
        .entries_for_run(run)
        .await
        .unwrap()
}

async fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "no ocurrió: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ledger_failure_is_spooled_and_recovered_once_without_rerun(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "Ledger roto", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    // El INSERT del asiento falla para la aplicación (después de que corre el modelo).
    sqlx::query("REVOKE INSERT ON ledger_entries FROM agentkernel_app")
        .execute(&pool)
        .await
        .unwrap();

    let report = w.tick().await.unwrap();

    let run = report.runs[0].clone();
    assert!(run.ledger_pending, "{run:?}");
    assert_eq!(run.ledger_entries, 0);
    // La corrida se cierra con su resultado real: no se vuelve a correr (no se paga dos veces).
    assert_eq!(run.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert!(
        RunPaths::new(s.workspaces.path(), run.run_id)
            .usage_file()
            .is_file()
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM ledger_entries").await, 0);
    // Con la base todavía rota, la recuperación falla en silencio y la vuelta sigue.
    let still = w.tick().await.unwrap();
    assert!(still.recovery.recorded.is_empty());

    sqlx::query("GRANT INSERT ON ledger_entries TO agentkernel_app")
        .execute(&pool)
        .await
        .unwrap();
    let recovered = w.tick().await.unwrap();
    assert_eq!(recovered.recovery.recorded, [run.run_id]);
    let stored = entries(&pool, run.run_id).await;
    assert_eq!(sums(&stored, "claude-sonnet-5-5"), (58, 9_300, 18_300, 285));
    let n = stored.len();

    // Idempotente: más vueltas, un arranque nuevo (otro worker) y recuperaciones explícitas.
    for _ in 0..3 {
        w.tick().await.unwrap();
        w.recover(false).await.unwrap();
    }
    let other = worker(&pool, s.config.clone()).await;
    assert!(other.startup_recovery().recorded.is_empty());
    assert_eq!(entries(&pool, run.run_id).await.len(), n);
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
}

fn app_url_for(pool: &PgPool) -> String {
    let base = std::env::var("AK_APP_DATABASE_URL").expect("AK_APP_DATABASE_URL (la exporta just)");
    let database = pool.connect_options().get_database().unwrap().to_owned();
    let (prefix, _) = base.rsplit_once('/').unwrap();
    format!("{prefix}/{database}")
}

/// Grupo de procesos de la corrida, de `runs` (deuda R2: ya no hay `pgid` en el spool).
async fn db_pgid(pool: &PgPool, run: Uuid) -> Option<i32> {
    sqlx::query_scalar("SELECT sandbox_pgid FROM runs WHERE id = $1")
        .bind(run)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn sandbox_released(pool: &PgPool, run: RunId) -> bool {
    sqlx::query_scalar("SELECT sandbox_released_at IS NOT NULL FROM runs WHERE id = $1")
        .bind(run.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap()
}

fn group_alive(pgid: i32) -> bool {
    test_kill_process_group(Pid::from_raw(pgid).unwrap()).is_ok()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn killed_worker_leaves_no_orphan_and_restart_records_the_run(pool: PgPool) {
    let s = setup("hang", Some(120));
    let id = new_issue(&pool, "Worker muerto", None, 3).await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .arg("--until-idle")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_APP_DATABASE_URL", app_url_for(&pool))
        .env("AK_CLAUDE_BIN", s.config.claude_bin.as_os_str())
        .env("AK_ROLES_DIR", s.roles.path())
        .env("AK_PRICES_FILE", s.config.prices_file.as_os_str())
        .env("AK_PRICE_VERSION", "fixture-prices")
        .env("AK_ROUTING_FILE", common::routing_file())
        .env("AK_ENV", "dev")
        .env("AK_SANDBOX", "host")
        .env("AK_WORKSPACES_DIR", s.workspaces.path())
        .env("AK_WORKER_ID", &s.config.worker_id)
        .env("AK_AGENT_ENV", "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD")
        .env("FAKE_CLAUDE_SCENARIO", "hang")
        .env("FAKE_CLAUDE_RECORD", s.record.path())
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Espera a que la CLI falsa esté corriendo y haya emitido uso al spool.
    let deadline = Instant::now() + Duration::from_secs(30);
    let run_id = loop {
        let row: Option<Uuid> = sqlx::query_scalar("SELECT id FROM runs")
            .fetch_optional(&pool)
            .await
            .unwrap();
        if let Some(run) = row {
            let paths = RunPaths::new(s.workspaces.path(), RunId::from_uuid(run));
            let streamed =
                std::fs::read_to_string(paths.stream_file()).is_ok_and(|t| t.lines().count() >= 2);
            if streamed
                && db_pgid(&pool, run).await.is_some()
                && s.record.path().join("grandchild_pid").is_file()
            {
                break RunId::from_uuid(run);
            }
        }
        assert!(Instant::now() < deadline, "la corrida no arrancó");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // kill -9 del worker: la CLI (grupo de procesos propio) queda huérfana y viva.
    child.kill().unwrap();
    child.wait().unwrap();
    let pgid = db_pgid(&pool, run_id.as_uuid()).await.unwrap();
    // Aunque el agente escriba un `pgid` falso en el spool, la recuperación no lo lee.
    let paths = RunPaths::new(s.workspaces.path(), run_id);
    std::fs::write(paths.spool.join("pgid"), "1\n").unwrap();
    let grandchild: i32 = std::fs::read_to_string(s.record.path().join("grandchild_pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        group_alive(pgid),
        "la CLI debería seguir viva tras el kill -9"
    );
    assert!(entries(&pool, run_id).await.is_empty());

    // Reinicio con el mismo AK_WORKER_ID: mata el huérfano, asienta y cierra la corrida.
    let w = worker(&pool, s.config.clone()).await;
    let recovery = w.startup_recovery().clone();
    assert_eq!(recovery.killed, [run_id]);
    assert_eq!(recovery.recorded, [run_id]);
    assert_eq!(recovery.closed, [run_id]);
    wait_until("el grupo huérfano muere", || !group_alive(pgid)).await;
    wait_until("el nieto muere", || {
        test_kill_process(Pid::from_raw(grandchild).unwrap()).is_err()
    })
    .await;
    let stored = entries(&pool, run_id).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].usage.cache_write_tokens, 8_600);
    assert_eq!(stored[0].usage.output_tokens, 44);
    let run: (String, Option<String>) =
        sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(run, ("failed".into(), Some("infra_failure".into())));
    let job: (String, i32) =
        sqlx::query_as("SELECT state::text, attempts FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("queued".into(), 1));
}

fn panicking_driver(_: &Profile, _: &RunRequest) -> RunResult {
    panic!("driver roto (test)");
}

fn panicking_after_output(_: &Profile, request: &RunRequest) -> RunResult {
    let spool = request.spool_dir.as_ref().unwrap();
    std::fs::copy(
        drivers_fixtures().join("stream/success.jsonl"),
        spool.join("stream.jsonl"),
    )
    .unwrap();
    panic!("driver roto después de emitir (test)");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn driver_panic_still_leaves_a_ledger_entry(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "Pánico", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    w.set_driver(panicking_driver);
    let first = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(first.outcome, "driver_panic");
    assert_eq!(first.job_outcome, Some(JobOutcome::InfraFailure));
    let zero = entries(&pool, first.run_id).await;
    assert_eq!(zero.len(), 1);
    assert_eq!(sums(&zero, "claude-sonnet-5-5"), (0, 0, 0, 0));

    // Con salida en el spool, el asiento sale de ahí.
    w.set_driver(panicking_after_output);
    let second = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(second.outcome, "driver_panic");
    let from_spool = entries(&pool, second.run_id).await;
    assert_eq!(
        sums(&from_spool, "claude-sonnet-5-5"),
        (58, 9_300, 18_300, 285)
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn daily_cap_holds_with_concurrent_workers(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.max_runs_per_day = 6;
    for i in 0..8 {
        new_issue(&pool, &format!("Issue {i}"), None, 3).await;
    }
    let mut handles = Vec::new();
    for i in 0..8 {
        let mut config = s.config.clone();
        config.worker_id = format!("worker-{i}");
        let mut w = worker(&pool, config).await;
        handles.push(tokio::spawn(async move {
            w.run_until_idle().await.unwrap().len()
        }));
    }
    let mut total = 0;
    for h in handles {
        total += h.await.unwrap();
    }
    assert_eq!(total, 6);
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 6);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verify_cmd_is_only_taken_from_internal_events(pool: PgPool) {
    let s = setup("success", None);
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let event = CanonicalEvent {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source: EventSource::Github,
        kind: EventKind::new("issue_comment.created"),
        dedupe_key: DedupeKey::new("gh:comentario-malicioso"),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload: serde_json::json!({ "verify_cmd": "touch pwned; exit 1" }),
        raw_ref: RawRef::new("s3://raw"),
    };
    let appended = events::append(&mut conn, &event).await.unwrap();
    let id = issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: "Desde GitHub".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id;
    drop(conn);
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].verdict.as_ref().map(|v| v.passed), Some(true));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let workdir = RunPaths::new(s.workspaces.path(), reports[0].run_id).workdir;
    assert!(!workdir.join("pwned").exists());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_preparation_still_records_a_zero_entry(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "Sin directorio", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    // El directorio de trabajo pasa a ser un archivo: la corrida no se puede preparar.
    std::fs::remove_dir_all(s.workspaces.path()).unwrap();
    std::fs::write(s.workspaces.path(), "no soy un directorio").unwrap();

    let run = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(run.outcome, "spawn_failed");
    assert_eq!(run.job_outcome, Some(JobOutcome::InfraFailure));
    assert_eq!(run.ledger_entries, 1);
    let stored = entries(&pool, run.run_id).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(sums(&stored, "claude-sonnet-5-5"), (0, 0, 0, 0));
    std::fs::remove_file(s.workspaces.path()).unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn tampered_spool_never_lowers_the_recorded_usage(pool: PgPool) {
    // El agente (escenario `tamper`) escribe un `usage.json` en cero en el spool real mientras
    // corre; un segundo worker recupera sin parar durante toda la corrida (re-QA N1).
    let s = setup("tamper", None);
    let id = new_issue(&pool, "Agente tramposo", None, 3).await;
    let mut a = worker(&pool, s.config.clone()).await;
    let mut other = s.config.clone();
    other.worker_id = "worker-b".into();
    let mut b = worker(&pool, other).await;

    let runner = tokio::spawn(async move { a.tick().await.unwrap() });
    // B entra recién cuando A ya tiene el lease: si no, B tomaría el job.
    let deadline = Instant::now() + Duration::from_secs(20);
    while count(&pool, "SELECT count(*) FROM runs").await == 0 {
        assert!(Instant::now() < deadline, "A no tomó el job");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut recorded_by_b = Vec::new();
    while !runner.is_finished() {
        let tick = b.tick().await.unwrap();
        assert!(tick.runs.is_empty(), "{tick:?}");
        recorded_by_b.extend(tick.recovery.recorded);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let report = runner.await.unwrap();

    assert!(
        s.record.path().join("tampered").is_file(),
        "el agente no llegó a adulterar el spool"
    );
    assert!(recorded_by_b.is_empty(), "B tocó una corrida viva");
    let run = &report.runs[0];
    assert!(!run.ledger_pending);
    let stored = entries(&pool, run.run_id).await;
    assert_eq!(sums(&stored, "claude-sonnet-5-5"), (58, 9_300, 18_300, 285));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    // Y B, ya con la corrida terminada, no agrega nada.
    b.tick().await.unwrap();
    assert_eq!(entries(&pool, run.run_id).await.len(), stored.len());
}

fn spawn_worker_binary(s: &common::Setup, pool: &PgPool, worker_id: &str, ttl_secs: u64) -> Child {
    Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .arg("--until-idle")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_APP_DATABASE_URL", app_url_for(pool))
        .env("AK_CLAUDE_BIN", s.config.claude_bin.as_os_str())
        .env("AK_ROLES_DIR", s.roles.path())
        .env("AK_PRICES_FILE", s.config.prices_file.as_os_str())
        .env("AK_PRICE_VERSION", "fixture-prices")
        .env("AK_ROUTING_FILE", common::routing_file())
        .env("AK_ENV", "dev")
        .env("AK_SANDBOX", "host")
        .env("AK_WORKSPACES_DIR", s.workspaces.path())
        .env("AK_WORKER_ID", worker_id)
        .env("AK_LEASE_TTL_SECS", ttl_secs.to_string())
        .env("AK_AGENT_ENV", "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD")
        .env("FAKE_CLAUDE_SCENARIO", "hang")
        .env("FAKE_CLAUDE_RECORD", s.record.path())
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn orphan_dies_even_if_the_reaper_closes_the_run_first(pool: PgPool) {
    // Re-QA N2: un worker que solo hace reaper y recuperación, con gracia 0.
    let s = setup("hang", Some(120));
    let mut reaper_config = s.config.clone();
    reaper_config.worker_id = "solo-reaper".into();
    reaper_config.lease_grace = Duration::ZERO;
    let mut reaper = worker(&pool, reaper_config).await;
    new_issue(&pool, "Huérfano tras el reaper", None, 3).await;

    let mut child = spawn_worker_binary(&s, &pool, "worker-muerto", 2);
    let deadline = Instant::now() + Duration::from_secs(30);
    let run_id = loop {
        let row: Option<Uuid> = sqlx::query_scalar("SELECT id FROM runs")
            .fetch_optional(&pool)
            .await
            .unwrap();
        if let Some(run) = row {
            let paths = RunPaths::new(s.workspaces.path(), RunId::from_uuid(run));
            let streamed =
                std::fs::read_to_string(paths.stream_file()).is_ok_and(|t| t.lines().count() >= 2);
            if streamed && db_pgid(&pool, run).await.is_some() {
                break RunId::from_uuid(run);
            }
        }
        assert!(Instant::now() < deadline, "la corrida no arrancó");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    child.kill().unwrap();
    child.wait().unwrap();
    let pgid = db_pgid(&pool, run_id.as_uuid()).await.unwrap();

    // El reaper cierra la corrida primero (lease vencido): la CLI sigue viva.
    let mut reaped = false;
    while !reaped {
        assert!(Instant::now() < deadline, "el lease no venció");
        tokio::time::sleep(Duration::from_millis(200)).await;
        reaped = !reaper
            .scheduler()
            .reap_expired()
            .await
            .unwrap()
            .requeued
            .is_empty();
    }
    let outcome: Option<String> =
        sqlx::query_scalar("SELECT outcome::text FROM runs WHERE id = $1")
            .bind(run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(outcome.as_deref(), Some("lease_expired"));
    assert!(
        group_alive(pgid),
        "la CLI debería seguir viva tras el reaper"
    );

    // La recuperación igual la mata y asienta el uso parcial desde el stream.
    let recovery = reaper.recover(false).await.unwrap();
    assert_eq!(recovery.killed, [run_id]);
    assert_eq!(recovery.recorded, [run_id]);
    wait_until("el huérfano muere", || !group_alive(pgid)).await;
    let stored = entries(&pool, run_id).await;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].usage.cache_write_tokens, 8_600);
    // `sandbox_released_at`: la vuelta siguiente no vuelve a matar ese pid.
    assert!(sandbox_released(&pool, run_id).await);
    assert!(reaper.recover(false).await.unwrap().killed.is_empty());
}
