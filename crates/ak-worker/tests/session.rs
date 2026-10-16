//! Política resume vs handoff (E4-S4, ADR-0051) de punta a punta: `claude` FALSO (que guarda la
//! sesión en `$HOME/.claude/projects/<cwd>/` y solo reanuda si la encuentra), Postgres real y
//! reloj manual para simular los minutos u horas entre wakes. Ningún test invoca un modelo real.

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use ak_context::{HeuristicEstimator, TokenEstimator};
use ak_drivers::{HANDOFF_MAX_TOKENS, Handoff};
use ak_scheduler::{Clock, ManualClock, RoleCachePolicy, TtlPolicy};
use ak_store::PgPool;
use ak_worker::{RunPaths, RunReport, Worker};
use chrono::{DateTime, Utc};
use common::{ROLE, Setup, app_pool, new_issue, setup, worker};
use uuid::Uuid;

/// Sesión que guarda `stream/max_turns.jsonl` del falso.
const MAX_TURNS_SESSION: &str = "7d0c2a51-1b3e-4f60-8a9d-2c4b6e8f0a13";

#[derive(Debug, sqlx::FromRow)]
struct RunRow {
    wake_mode: Option<String>,
    wake_reason: Option<String>,
    workspace_run_id: Option<Uuid>,
    session_ref: Option<String>,
    context_tokens: Option<i64>,
    handoff: Option<serde_json::Value>,
    driver_outcome: Option<String>,
}

async fn run_row(pool: &PgPool, run: &RunReport) -> RunRow {
    sqlx::query_as(
        "SELECT wake_mode, wake_reason, workspace_run_id, session_ref, context_tokens, handoff,
                driver_outcome
         FROM runs WHERE id = $1",
    )
    .bind(run.run_id.as_uuid())
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Worker con el rol en TTL 5m (sin agrupación: `batch_min` 1) y reloj manual en la hora de la
/// base, para que los jobs que crea la base (hora real) ya estén listos (L-280).
async fn worker_5m(pool: &PgPool, s: &mut Setup) -> (Worker, ManualClock) {
    s.config.cache_by_role = BTreeMap::from([(
        ROLE.to_owned(),
        RoleCachePolicy {
            ttl_policy: TtlPolicy::FiveMinutes,
            batch_window: Duration::from_secs(60),
            batch_min: 1,
        },
    )]);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);
    let mut w = worker(pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));
    (w, clock)
}

/// Una vuelta que tiene que correr exactamente una corrida.
async fn one_run(w: &mut Worker) -> RunReport {
    let mut report = w.tick().await.unwrap();
    assert_eq!(report.runs.len(), 1, "{report:?}");
    report.runs.remove(0)
}

fn argv(s: &Setup) -> Vec<String> {
    std::fs::read_to_string(s.record.path().join("argv"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn l2(s: &Setup, run: &RunReport) -> String {
    std::fs::read_to_string(
        RunPaths::new(s.workspaces.path(), run.run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap()
}

fn first_turn_cache_read(s: &Setup, run: &RunReport) -> u64 {
    let stream = std::fs::read_to_string(
        RunPaths::new(s.workspaces.path(), run.run_id)
            .spool
            .join("stream.jsonl"),
    )
    .unwrap();
    stream
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["type"] == "assistant")
        .and_then(|v| v["message"]["usage"]["cache_read_input_tokens"].as_u64())
        .unwrap()
}

fn assert_handoff_schema_and_size(handoff: &serde_json::Value) {
    let parsed: Handoff = serde_json::from_value(handoff.clone()).expect("cumple el schema");
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(HeuristicEstimator.estimate(&json) <= HANDOFF_MAX_TOKENS);
}

/// Criterio 1: la misma tarea 3 minutos después con TTL 5m reanuda con `--resume` y el primer
/// turno lee del cache.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn same_task_three_minutes_later_resumes_the_session(pool: PgPool) {
    let mut s = setup("max_turns", None);
    new_issue(&pool, "Seguir el README", None, 3).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;

    let first = one_run(&mut w).await;
    let row = run_row(&pool, &first).await;
    assert_eq!(row.wake_mode.as_deref(), Some("fresh"));
    assert_eq!(row.wake_reason.as_deref(), Some("first_run"));
    assert_eq!(row.session_ref.as_deref(), Some(MAX_TURNS_SESSION));
    assert!(row.context_tokens.unwrap() > 0);
    assert_handoff_schema_and_size(row.handoff.as_ref().unwrap());
    assert!(!argv(&s).contains(&"--resume".to_owned()));

    clock.advance(Duration::from_secs(180));
    let second = one_run(&mut w).await;
    let row = run_row(&pool, &second).await;
    assert_eq!(row.wake_mode.as_deref(), Some("resume"));
    assert_eq!(row.wake_reason.as_deref(), Some("warm_same_task"));
    assert_eq!(row.workspace_run_id, Some(first.run_id.as_uuid()));
    let args = argv(&s);
    let at = args.iter().position(|a| a == "--resume").expect("--resume");
    assert_eq!(args[at + 1], MAX_TURNS_SESSION);
    assert!(first_turn_cache_read(&s, &second) > 0);
    assert_eq!(row.driver_outcome.as_deref(), Some("completed"));
    // Mismo directorio de trabajo; L2 sin el handoff (la sesión ya lo tiene).
    let cwd = std::fs::read_to_string(s.record.path().join("cwd")).unwrap();
    assert_eq!(
        std::path::Path::new(cwd.trim()).canonicalize().unwrap(),
        RunPaths::new(s.workspaces.path(), first.run_id)
            .workdir
            .canonicalize()
            .unwrap()
    );
    assert!(!l2(&s, &second).contains("~~~~ dato:handoff"));
    // El handoff de la corrida reanudada viene del transcript.
    let handoff: Handoff = serde_json::from_value(row.handoff.unwrap()).unwrap();
    assert_eq!(handoff.files_touched, ["/work/README.md"]);
    assert!(handoff.done[0].contains("Retomé la sesión"));
    let decisions = w
        .scheduler()
        .metrics()
        .session_decisions_total
        .with_label_values(&[ROLE, "resume", "warm_same_task"])
        .get();
    assert_eq!(decisions, 1);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

/// Criterio 2: 2 horas después, sesión nueva con el handoff de la corrida anterior en L2.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn two_hours_later_starts_fresh_with_the_handoff_in_l2(pool: PgPool) {
    let mut s = setup("max_turns", None);
    new_issue(&pool, "Seguir el README", None, 3).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;

    let first = one_run(&mut w).await;
    clock.advance(Duration::from_secs(2 * 3600));
    let second = one_run(&mut w).await;

    let row = run_row(&pool, &second).await;
    assert_eq!(row.wake_mode.as_deref(), Some("fresh"));
    assert_eq!(row.wake_reason.as_deref(), Some("cache_cold"));
    assert_eq!(row.workspace_run_id, None);
    assert!(!argv(&s).contains(&"--resume".to_owned()));
    let text = l2(&s, &second);
    assert!(text.contains("~~~~ dato:handoff"), "{text}");
    assert!(text.contains("tope de turnos"), "{text}");
    // Directorio nuevo: el de la primera corrida no se toca.
    assert_ne!(
        RunPaths::new(s.workspaces.path(), second.run_id).workdir,
        RunPaths::new(s.workspaces.path(), first.run_id).workdir
    );
    assert!(
        RunPaths::new(s.workspaces.path(), second.run_id)
            .workdir
            .is_dir()
    );
}

/// Sin el directorio de la sesión no se intenta `--resume` (la CLI no la encontraría).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_missing_workspace_starts_fresh(pool: PgPool) {
    let mut s = setup("max_turns", None);
    new_issue(&pool, "Seguir el README", None, 3).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;

    let first = one_run(&mut w).await;
    std::fs::remove_dir_all(RunPaths::new(s.workspaces.path(), first.run_id).workdir).unwrap();
    clock.advance(Duration::from_secs(60));
    let second = one_run(&mut w).await;

    let row = run_row(&pool, &second).await;
    assert_eq!(row.wake_reason.as_deref(), Some("workspace_missing"));
    assert!(!argv(&s).contains(&"--resume".to_owned()));
    assert!(l2(&s, &second).contains("~~~~ dato:handoff"));
}

/// Con `AK_RESUME_MAX_CONTEXT_TOKENS` por debajo del contexto acumulado, sesión nueva.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_large_context_starts_fresh(pool: PgPool) {
    let mut s = setup("max_turns", None);
    s.config.resume_max_context_tokens = 100;
    new_issue(&pool, "Seguir el README", None, 3).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;

    one_run(&mut w).await;
    clock.advance(Duration::from_secs(60));
    let second = one_run(&mut w).await;
    let row = run_row(&pool, &second).await;
    assert_eq!(row.wake_reason.as_deref(), Some("context_too_large"));
    assert!(!argv(&s).contains(&"--resume".to_owned()));
}

/// La decisión es de escritura única y el directorio que se reanuda es del mismo issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn session_columns_are_guarded(pool: PgPool) {
    let mut s = setup("max_turns", None);
    new_issue(&pool, "Uno", None, 3).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;
    let first = one_run(&mut w).await;
    new_issue(&pool, "Otro", None, 3).await;
    clock.advance(Duration::from_secs(60));
    let report = w.tick().await.unwrap();
    let other = report
        .runs
        .iter()
        .find(|r| r.issue_id != first.issue_id)
        .expect("corrida del otro issue");

    let app = app_pool(&pool).await;
    let check = |sql: &'static str, id: Uuid, arg: Option<Uuid>| {
        let app = app.clone();
        async move {
            let err = sqlx::query(sql)
                .bind(id)
                .bind(arg)
                .execute(&app)
                .await
                .expect_err(sql);
            assert_eq!(
                err.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("23514"),
                "{sql}: {err}"
            );
        }
    };
    // Cambiar una decisión ya registrada.
    check(
        "UPDATE runs SET wake_reason = 'cache_cold' WHERE id = $1 AND $2::uuid IS NULL",
        first.run_id.as_uuid(),
        None,
    )
    .await;
    check(
        "UPDATE runs SET session_ref = 'otra' WHERE id = $1 AND $2::uuid IS NULL",
        first.run_id.as_uuid(),
        None,
    )
    .await;
    // Una sesión que podría pasar por una opción de la CLI.
    check(
        "UPDATE runs SET session_ref = '--x' WHERE id = $1 AND $2::uuid IS NULL",
        other.run_id.as_uuid(),
        None,
    )
    .await;
    // Reanudar el directorio de otro issue (una corrida nueva sin decisión todavía).
    let fresh_run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
                           started_at)
         SELECT tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, now()
         FROM runs WHERE id = $1 RETURNING id",
    )
    .bind(other.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    check(
        "UPDATE runs SET wake_mode = 'resume', wake_reason = 'warm_same_task',
                         workspace_run_id = $2 WHERE id = $1",
        fresh_run,
        Some(first.run_id.as_uuid()),
    )
    .await;
    // Resume sin directorio, o fresh con el motivo de resume.
    check(
        "UPDATE runs SET wake_mode = 'resume', wake_reason = 'warm_same_task' WHERE id = $1
         AND $2::uuid IS NULL",
        fresh_run,
        None,
    )
    .await;
    check(
        "UPDATE runs SET wake_mode = 'fresh', wake_reason = 'warm_same_task' WHERE id = $1
         AND $2::uuid IS NULL",
        fresh_run,
        None,
    )
    .await;
}

/// Si la CLI no encuentra la sesión (`--resume` falla sin `result`), el wake siguiente no vuelve
/// a intentarlo: sesión nueva con handoff (sin tormenta de reintentos).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_failed_resume_is_not_retried(pool: PgPool) {
    let mut s = setup("max_turns", None);
    new_issue(&pool, "Seguir el README", None, 5).await;
    let (mut w, clock) = worker_5m(&pool, &mut s).await;

    let first = one_run(&mut w).await;
    std::fs::remove_dir_all(
        RunPaths::new(s.workspaces.path(), first.run_id)
            .home
            .join(".claude"),
    )
    .unwrap();
    clock.advance(Duration::from_secs(60));
    let second = one_run(&mut w).await;
    let row = run_row(&pool, &second).await;
    assert_eq!(row.wake_mode.as_deref(), Some("resume"));
    assert_eq!(row.driver_outcome.as_deref(), Some("missing_result"));

    clock.advance(Duration::from_secs(60));
    let third = one_run(&mut w).await;
    let row = run_row(&pool, &third).await;
    assert_eq!(row.wake_mode.as_deref(), Some("fresh"));
    assert_eq!(row.wake_reason.as_deref(), Some("previous_failed"));
    assert!(!argv(&s).contains(&"--resume".to_owned()));
}
