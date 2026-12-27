#![forbid(unsafe_code)]
//! E3-S4: herramientas largas en background (ADR-0057). El scheduler y las funciones de la base
//! corren como la aplicación; nadie despierta mientras la herramienta corre (invariante 2).

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueEvent, IssueId, IssueState};
use ak_scheduler::tools::{ToolFinish, ToolRequest};
use ak_scheduler::{
    BreakerConfig, Clock, JobOutcome, Lease, ManualClock, Scheduler, SchedulerError, WorkerId,
};
use ak_store::tool_jobs::{self, ToolJobState, ToolOutcome};
use ak_store::{PgPool, StoreError, issues, runs};
use common::{app_pool, config, issue_from_event, tenant};
use serde_json::{Value, json};
use uuid::Uuid;

const HASH: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const WORKER: &str = "w";

fn scheduler(app: &PgPool) -> Scheduler {
    let mut config = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    config.default_breaker = BreakerConfig::disabled();
    common::scheduler(app.clone(), config)
}

fn request(timeout: Duration, grace: Duration) -> ToolRequest {
    ToolRequest {
        job_ref: format!("lt-{}", &HASH[..16]),
        name: "cargo-test".into(),
        command: "cargo test --workspace".into(),
        artifact_hash: HASH.into(),
        rtk_filter: Some("cargo-test".into()),
        spool_ref: "host:/ws".into(),
        timeout,
        grace,
    }
}

async fn lease(s: &Scheduler) -> Lease {
    s.schedule_actionable().await.unwrap();
    let lease = s
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .expect("hay un job listo");
    s.start_run(&lease).await.unwrap();
    lease
}

/// Corrida que delega una herramienta: handoff del worker y cierre con la herramienta.
async fn delegate(
    s: &Scheduler,
    app: &PgPool,
    timeout: Duration,
    grace: Duration,
) -> (Lease, Uuid) {
    let lease = lease(s).await;
    let mut conn = app.acquire().await.unwrap();
    runs::set_handoff(
        &mut conn,
        lease.run_id,
        &json!({ "next_step": "esperar los tests" }),
    )
    .await
    .unwrap();
    drop(conn);
    match s
        .finish_awaiting_tool(&lease, &request(timeout, grace))
        .await
        .unwrap()
    {
        ToolFinish::Requested { finished, tool_job } => {
            assert_eq!(finished.issue, IssueState::AwaitingTool);
            (lease, tool_job)
        }
        ToolFinish::ChainLimit { .. } => panic!("tope inesperado"),
    }
}

fn completed(exit: i32) -> ToolOutcome {
    ToolOutcome {
        state: ToolJobState::Completed,
        exit_code: Some(exit),
        summary: Some("test result: FAILED. 9 passed; 1 failed".into()),
        summary_lines: Some(1),
        log_ref: None,
        log_bytes: Some(1234),
        log_truncated: Some(false),
        recall_hash: Some("0f49b8bbb463".into()),
        detail: None,
        saved_commit: None,
    }
}

async fn issue_state(app: &PgPool, id: IssueId) -> (IssueState, Option<String>, Option<String>) {
    let mut conn = app.acquire().await.unwrap();
    let state = issues::get(&mut conn, id).await.unwrap().unwrap().state;
    let (requeue, block): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT requeue_reason::text, block_reason::text FROM issues WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_one(app)
            .await
            .unwrap();
    (state, requeue, block)
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn tool(app: &PgPool, id: Uuid) -> tool_jobs::ToolJobRecord {
    let mut conn = app.acquire().await.unwrap();
    tool_jobs::get(&mut conn, id).await.unwrap().unwrap()
}

fn sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

/// Criterio 1 (lado de la base): la corrida termina `awaiting_tool` con handoff, el issue espera,
/// la herramienta queda registrada con su disparador y, mientras corre, nadie despierta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn delegating_closes_the_run_and_nobody_wakes_while_the_tool_runs(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let (lease, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;

    let (state, outcome): (String, String) =
        sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), outcome.as_str()),
        ("finished", "awaiting_tool")
    );
    assert_eq!(issue_state(&app, issue).await.0, IssueState::AwaitingTool);
    let t = tool(&app, id).await;
    assert_eq!(t.state, ToolJobState::Queued);
    assert_eq!(t.run_id, lease.run_id);
    assert_eq!(t.job_ref, "lt-cccccccccccccccc");
    let requested = events_of(&pool, "tool.requested").await;
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["run_id"], lease.run_id.as_uuid().to_string());
    assert_eq!(requested[0]["artifact_hash"], HASH);
    assert_eq!(requested[0]["depth"], 1);

    assert!(s.start_tool_job(id, WORKER).await.unwrap());
    assert!(
        !s.start_tool_job(id, WORKER).await.unwrap(),
        "arranca una sola vez"
    );
    let running = tool(&app, id).await;
    assert_eq!(running.state, ToolJobState::Running);
    assert_eq!(
        running.container.as_deref(),
        Some(format!("ak-tool-{id}").as_str())
    );
    // Invariante 2: sin resultado no hay trabajo.
    assert!(s.schedule_actionable().await.unwrap().is_empty());
    assert!(s.checkout(&WorkerId::new(WORKER)).await.unwrap().is_none());
}

/// El resultado despierta al agente una sola vez: issue a `queued` con `tool_completed`, un
/// `tool.completed` y un job. Repetir el cierre no hace nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_result_wakes_the_issue_exactly_once(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert!(s.start_tool_job(id, WORKER).await.unwrap());

    // Otro worker no cierra lo ajeno.
    let err = s
        .complete_tool_job(id, "otro", &completed(0))
        .await
        .unwrap_err();
    let SchedulerError::Store(err) = err else {
        panic!("{err:?}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));

    assert!(
        s.complete_tool_job(id, WORKER, &completed(101))
            .await
            .unwrap()
    );
    assert!(
        !s.complete_tool_job(id, WORKER, &completed(0))
            .await
            .unwrap()
    );
    let t = tool(&app, id).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(101)));
    assert!(t.ended_at.is_some());
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Queued, Some("tool_completed".into()), None)
    );
    let done = events_of(&pool, "tool.completed").await;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["status"], "completed");
    assert_eq!(done[0]["exit_code"], 101);
    assert_eq!(done[0]["tool_job_id"], id.to_string());
    assert_eq!(s.schedule_actionable().await.unwrap().len(), 1);
    assert!(s.schedule_actionable().await.unwrap().is_empty());
}

/// La aplicación no saca un issue de `awaiting_tool` ni toca `tool_jobs` por su cuenta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn only_the_tool_functions_leave_awaiting_tool(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    let mut conn = app.acquire().await.unwrap();
    assert!(matches!(
        issues::apply(&mut conn, issue, IssueEvent::ToolReturned).await,
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        issues::apply(&mut conn, issue, IssueEvent::Block).await,
        Err(StoreError::Invalid(_))
    ));
    for sql in [
        "UPDATE issues SET state = 'queued' WHERE id = $1",
        "UPDATE issues SET state = 'blocked', block_reason = 'repo_save_failed' WHERE id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(issue.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    for sql in [
        "UPDATE tool_jobs SET state = 'completed' WHERE id = $1",
        "DELETE FROM tool_jobs WHERE id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    // Un cierre sin herramienta registrada no existe.
    drop(conn);
    assert_eq!(issue_state(&app, issue).await.0, IssueState::AwaitingTool);
}

/// Tope de duración: sin informe del worker, al vencer `expires_at` la herramienta se da por
/// perdida y el issue despierta con ese hecho (nunca queda esperando para siempre).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_unreported_tool_expires_and_wakes_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let (_, id) = delegate(&s, &app, Duration::from_secs(1), Duration::ZERO).await;
    assert!(s.start_tool_job(id, WORKER).await.unwrap());
    assert!(s.expire_tool_jobs().await.unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(s.expire_tool_jobs().await.unwrap(), vec![id]);
    let t = tool(&app, id).await;
    assert_eq!(t.state, ToolJobState::Lost);
    assert_eq!(t.exit_code, None);
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Queued, Some("tool_completed".into()), None)
    );
    // El informe tardío del worker ya no cambia nada.
    assert!(
        !s.complete_tool_job(id, WORKER, &completed(0))
            .await
            .unwrap()
    );
    assert_eq!(
        events_of(&pool, "tool.completed").await[0]["status"],
        "lost"
    );
}

/// Al arrancar, el worker da por perdidas sus herramientas vivas (en cola o corriendo).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_restarted_worker_loses_its_live_tools(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert!(
        s.lose_worker_tool_jobs("otro", "reinicio")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        s.lose_worker_tool_jobs(WORKER, "reinicio").await.unwrap(),
        vec![id]
    );
    let t = tool(&app, id).await;
    assert_eq!(
        (t.state, t.detail.as_deref()),
        (ToolJobState::Lost, Some("reinicio"))
    );
    assert_eq!(issue_state(&app, issue).await.0, IssueState::Queued);
}

/// Tope de profundidad: más de 10 corridas seguidas que delegan herramientas bloquean el issue
/// (`tool_limit`) en lugar de encadenar wakes para siempre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn chaining_more_than_ten_tools_blocks_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    for depth in 1..=tool_jobs::MAX_CHAIN_DEPTH {
        let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
        assert_eq!(
            events_of(&pool, "tool.requested").await.last().unwrap()["depth"],
            depth
        );
        assert!(s.start_tool_job(id, WORKER).await.unwrap());
        assert!(
            s.complete_tool_job(id, WORKER, &completed(1))
                .await
                .unwrap()
        );
    }
    let lease = lease(&s).await;
    let mut conn = app.acquire().await.unwrap();
    runs::set_handoff(&mut conn, lease.run_id, &json!({ "next_step": "otra vez" }))
        .await
        .unwrap();
    drop(conn);
    let finish = s
        .finish_awaiting_tool(
            &lease,
            &request(Duration::from_secs(600), Duration::from_secs(60)),
        )
        .await
        .unwrap();
    let ToolFinish::ChainLimit { finished } = finish else {
        panic!("{finish:?}")
    };
    assert_eq!(finished.issue, IssueState::Blocked);
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Blocked, None, Some("tool_limit".into()))
    );
    assert_eq!(
        events_of(&pool, "tool.requested").await.len(),
        usize::try_from(tool_jobs::MAX_CHAIN_DEPTH).unwrap()
    );
}

/// `finish` sin herramienta no deja un issue esperando algo que nadie va a correr.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn finish_refuses_awaiting_tool_without_a_tool(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue = issue_from_event(&app, tenant()).await;
    let lease = lease(&s).await;
    assert!(matches!(
        s.finish(&lease, JobOutcome::AwaitingTool).await,
        Err(SchedulerError::ToolRequestRequired { .. })
    ));
    assert_eq!(issue_state(&app, issue).await.0, IssueState::Leased);
}

/// T-09d (ADR-0074 §4): `tool_jobs.saved_commit` es de escritura única y valida SHA-1 de 40 hex;
/// `complete_tool_job_save_failed` valida argumentos, cierra la herramienta con su resultado real
/// (`saved_commit = None`), bloquea el issue (`awaiting_tool -> blocked`, `repo_save_failed`) sin
/// reencolar y emite `tool.completed` y `repo.save_failed` en una sola transacción.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saved_commit_is_write_once_and_complete_save_failed_blocks_atomically(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue_ok = issue_from_event(&app, tenant()).await;
    let (_, id_ok) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert!(s.start_tool_job(id_ok, WORKER).await.unwrap());
    assert_eq!(tool(&app, id_ok).await.saved_commit, None);

    // SHA inválido rechazado por `complete_tool_job`.
    let mut bad_sha = completed(0);
    bad_sha.saved_commit = Some("NO-ES-UN-SHA".into());
    let err = s
        .complete_tool_job(id_ok, WORKER, &bad_sha)
        .await
        .unwrap_err();
    let SchedulerError::Store(err) = err else {
        panic!("{err:?}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));

    // Cierre feliz con `saved_commit` válido: queda fijado y el dueño tampoco puede mutarlo.
    let sha1 = "a".repeat(40);
    let sha2 = "b".repeat(40);
    let mut ok_outcome = completed(0);
    ok_outcome.saved_commit = Some(sha1.clone());
    assert!(
        s.complete_tool_job(id_ok, WORKER, &ok_outcome)
            .await
            .unwrap()
    );
    assert_eq!(
        tool(&app, id_ok).await.saved_commit.as_deref(),
        Some(sha1.as_str())
    );
    assert_eq!(issue_state(&app, issue_ok).await.0, IssueState::Queued);
    let mut_err = sqlx::query("UPDATE tool_jobs SET saved_commit = $2 WHERE id = $1")
        .bind(id_ok)
        .bind(&sha2)
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(
        mut_err
            .as_database_error()
            .and_then(|d| d.code())
            .as_deref(),
        Some("23514")
    );
    // Drenamos el wake de `issue_ok` para que el próximo `delegate` tome `issue_fail`.
    assert_eq!(s.schedule_actionable().await.unwrap().len(), 1);
    let ok_wake = s.checkout(&WorkerId::new(WORKER)).await.unwrap().unwrap();
    assert_eq!(ok_wake.issue_id, issue_ok);
    s.cancel_by_human(ok_wake.job_id).await.unwrap();

    // Camino de falla al guardar tras la herramienta:
    let issue_fail = issue_from_event(&app, tenant()).await;
    let (lease_fail, id_fail) =
        delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert_eq!(lease_fail.issue_id, issue_fail);
    assert!(s.start_tool_job(id_fail, WORKER).await.unwrap());

    // Argumentos inválidos se rechazan antes de tocar la base.
    assert!(matches!(
        s.complete_tool_job_save_failed(id_fail, WORKER, &completed(0), "acme/#bad", "git_failed")
            .await,
        Err(SchedulerError::InvalidArgument { field: "repo", .. })
    ));
    assert!(matches!(
        s.complete_tool_job_save_failed(id_fail, WORKER, &completed(0), "acme/demo", "Bad-Code")
            .await,
        Err(SchedulerError::InvalidArgument { field: "code", .. })
    ));
    assert_eq!(
        issue_state(&app, issue_fail).await.0,
        IssueState::AwaitingTool
    );

    // Otro worker no puede cerrarla.
    let err = s
        .complete_tool_job_save_failed(id_fail, "otro", &completed(0), "acme/demo", "git_failed")
        .await
        .unwrap_err();
    let SchedulerError::Store(err) = err else {
        panic!("{err:?}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));

    // Cierre atómico con resultado real de la herramienta + bloqueo del issue + eventos.
    assert!(
        s.complete_tool_job_save_failed(
            id_fail,
            WORKER,
            &completed(0),
            "acme/demo",
            "unsafe_git_layout"
        )
        .await
        .unwrap()
    );
    // Idempotente: repetir devuelve false.
    assert!(
        !s.complete_tool_job_save_failed(
            id_fail,
            WORKER,
            &completed(0),
            "acme/demo",
            "unsafe_git_layout"
        )
        .await
        .unwrap()
    );
    let t = tool(&app, id_fail).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert_eq!(t.saved_commit, None);
    assert_eq!(
        issue_state(&app, issue_fail).await,
        (IssueState::Blocked, None, Some("repo_save_failed".into()))
    );
    // Sin wake para el issue bloqueado.
    assert!(s.schedule_actionable().await.unwrap().is_empty());
    let failed_events = events_of(&pool, "repo.save_failed").await;
    assert_eq!(failed_events.len(), 1);
    let obj = failed_events[0].as_object().unwrap();
    assert_eq!(obj.len(), 6, "misma forma que en run_job: {obj:?}");
    assert_eq!(obj["issue_id"], json!(issue_fail));
    assert_eq!(obj["run_id"], json!(lease_fail.run_id));
    assert_eq!(obj["job_id"], json!(lease_fail.job_id));
    assert_eq!(obj["role"], json!(lease_fail.role));
    assert_eq!(obj["repo"], json!("acme/demo"));
    assert_eq!(obj["reason"], json!("unsafe_git_layout"));
}

/// RH-21: un humano puede pausar un issue en `awaiting_tool`: cierra la herramienta viva como
/// `lost`, impide que un resultado tardío sobrescriba o resucite el issue `paused`, y al reanudar
/// (`resume_issue`) el issue vuelve a `queued` con `requeue_reason = tool_completed` listo para
/// despertar limpiamente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pausing_in_awaiting_tool_closes_tool_ignores_late_result_and_resumes_cleanly(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let tenant_id = tenant();
    let issue = issue_from_event(&app, tenant_id).await;
    let (_, tool_id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert!(s.start_tool_job(tool_id, WORKER).await.unwrap());

    // La aplicación (`agentkernel_app`) no puede pausar: exige `agentkernel_operator`.
    let mut app_conn = app.acquire().await.unwrap();
    let denied = issues::pause_manual(
        &mut app_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({}),
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&denied).as_deref(), Some("42501"));
    drop(app_conn);

    // Operador humano pausa desde `awaiting_tool`.
    let mut op_conn = pool.acquire().await.unwrap();
    let paused = issues::pause_manual(
        &mut op_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({ "channel": "slack" }),
    )
    .await
    .unwrap();
    assert_eq!(paused, IssueState::Paused);
    let pause_reason: Option<String> =
        sqlx::query_scalar("SELECT pause_reason::text FROM issues WHERE id = $1")
            .bind(issue.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pause_reason.as_deref(), Some("manual"));
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Paused, Some("tool_completed".into()), None)
    );

    // La herramienta quedó cerrada como `lost` y se emitió `tool.completed` + `issue.paused`.
    let t = tool(&app, tool_id).await;
    assert_eq!(t.state, ToolJobState::Lost);
    assert_eq!(t.detail.as_deref(), Some("issue pausado por humano"));
    assert_eq!(events_of(&pool, "tool.completed").await.len(), 1);
    assert_eq!(events_of(&pool, "issue.paused").await.len(), 1);

    // Mientras está pausado no se agenda trabajo.
    assert!(s.schedule_actionable().await.unwrap().is_empty());

    // Un resultado tardío del worker (éxito o falla de guardado) no cambia nada ni resucita el issue.
    assert!(
        !s.complete_tool_job(tool_id, WORKER, &completed(0))
            .await
            .unwrap()
    );
    assert!(
        !s.complete_tool_job_save_failed(tool_id, WORKER, &completed(0), "acme/demo", "git_failed")
            .await
            .unwrap()
    );
    assert!(s.expire_tool_jobs().await.unwrap().is_empty());
    assert!(
        s.lose_worker_tool_jobs(WORKER, "reinicio")
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(issue_state(&app, issue).await.0, IssueState::Paused);
    assert_eq!(events_of(&pool, "tool.completed").await.len(), 1);

    // Al reanudar, vuelve a `queued` conservando `tool_completed` y el scheduler crea el wake.
    let resumed = issues::resume_manual(
        &mut op_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({ "channel": "slack" }),
    )
    .await
    .unwrap();
    assert_eq!(resumed, IssueState::Queued);
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Queued, Some("tool_completed".into()), None)
    );
    assert_eq!(s.schedule_actionable().await.unwrap().len(), 1);
}

/// RH-21: un humano puede cancelar un issue en `awaiting_tool`: cierra la herramienta viva como
/// `lost`, pasa el issue a `blocked` (`human_cancel`) sin reencolar, e ignora resultados tardíos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn cancelling_in_awaiting_tool_blocks_issue_closes_tool_and_ignores_late_result(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let tenant_id = tenant();
    let issue = issue_from_event(&app, tenant_id).await;

    // En `queued` (no `awaiting_tool`) `cancel_issue` devuelve `check_violation` (23514).
    let mut op_conn = pool.acquire().await.unwrap();
    let wrong_state = issues::cancel_awaiting_tool(
        &mut op_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({}),
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&wrong_state).as_deref(), Some("23514"));

    let (_, tool_id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    assert!(s.start_tool_job(tool_id, WORKER).await.unwrap());

    // La aplicación (`agentkernel_app`) no puede cancelar: exige `agentkernel_operator`.
    let mut app_conn = app.acquire().await.unwrap();
    let denied = issues::cancel_awaiting_tool(
        &mut app_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({}),
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&denied).as_deref(), Some("42501"));
    drop(app_conn);

    // Operador humano cancela desde `awaiting_tool`.
    let blocked = issues::cancel_awaiting_tool(
        &mut op_conn,
        tenant_id,
        issue,
        &HumanId::new("ana"),
        &json!({ "channel": "slack" }),
    )
    .await
    .unwrap();
    assert_eq!(blocked, IssueState::Blocked);
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Blocked, None, Some("human_cancel".into()))
    );

    let t = tool(&app, tool_id).await;
    assert_eq!(t.state, ToolJobState::Lost);
    assert_eq!(t.detail.as_deref(), Some("issue cancelado por humano"));
    assert_eq!(events_of(&pool, "tool.completed").await.len(), 1);
    let blocked_events = events_of(&pool, "issue.blocked").await;
    assert_eq!(blocked_events.len(), 1);
    assert_eq!(blocked_events[0]["reason"], "human_cancel");
    assert_eq!(blocked_events[0]["human"], "ana");

    // No se agenda trabajo ni un resultado tardío sobrescribe el bloqueo.
    assert!(s.schedule_actionable().await.unwrap().is_empty());
    assert!(
        !s.complete_tool_job(tool_id, WORKER, &completed(0))
            .await
            .unwrap()
    );
    assert!(
        !s.complete_tool_job_save_failed(tool_id, WORKER, &completed(0), "acme/demo", "git_failed")
            .await
            .unwrap()
    );
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Blocked, None, Some("human_cancel".into()))
    );
    assert_eq!(events_of(&pool, "tool.completed").await.len(), 1);
}

/// RH-21: el tope de herramientas largas cuenta por ventana de 24 h (no racha consecutiva):
/// intercalar una corrida sin herramienta larga NO reinicia el contador, y las corridas de hace
/// más de 24 h sí salen de la ventana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn window_cap_does_not_reset_on_interleaved_non_tool_run_and_ages_out_after_24h(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let now = chrono::Utc::now();
    let clock = ManualClock::new(now - chrono::Duration::hours(25));
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 30);
    cfg.default_breaker = BreakerConfig::disabled();
    let s = common::scheduler(app.clone(), cfg).with_clock(Clock::Manual(clock.clone()));
    let issue = issue_from_event(&app, tenant()).await;

    // 1) Hace 25 h (fuera de la ventana de 24 h): 3 herramientas largas.
    for _ in 0..3 {
        let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
        assert!(s.start_tool_job(id, WORKER).await.unwrap());
        assert!(
            s.complete_tool_job(id, WORKER, &completed(0))
                .await
                .unwrap()
        );
    }

    // 2) Avanzamos a `now`: las 3 corridas de hace 25 h salieron de la ventana.
    clock.advance(Duration::from_secs(25 * 3600));
    for expected in 1..=5 {
        let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
        assert_eq!(
            events_of(&pool, "tool.requested").await.last().unwrap()["depth"],
            expected
        );
        assert!(s.start_tool_job(id, WORKER).await.unwrap());
        assert!(
            s.complete_tool_job(id, WORKER, &completed(0))
                .await
                .unwrap()
        );
    }

    // 3) Intercalamos una corrida SIN herramienta larga (falla recuperable → vuelve a `queued`).
    let non_tool = lease(&s).await;
    s.finish(&non_tool, JobOutcome::Completed).await.unwrap();
    s.record_verification(
        non_tool.run_id,
        issue,
        false,
        &json!({ "passed": false, "checks": [{ "name": "test", "passed": false }] }),
    )
    .await
    .unwrap();
    assert_eq!(issue_state(&app, issue).await.0, IssueState::Queued);

    // 4) Las siguientes 5 herramientas largas siguen sumando 6..=10 (no se reinició a 1).
    for expected in 6..=tool_jobs::MAX_CHAIN_DEPTH {
        let (_, id) = delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
        assert_eq!(
            events_of(&pool, "tool.requested").await.last().unwrap()["depth"],
            expected
        );
        assert!(s.start_tool_job(id, WORKER).await.unwrap());
        assert!(
            s.complete_tool_job(id, WORKER, &completed(0))
                .await
                .unwrap()
        );
    }

    // 5) La 11.ª dentro de las últimas 24 h se bloquea con `tool_limit`.
    let over = lease(&s).await;
    let mut conn = app.acquire().await.unwrap();
    runs::set_handoff(&mut conn, over.run_id, &json!({ "next_step": "onceava" }))
        .await
        .unwrap();
    drop(conn);
    let finish = s
        .finish_awaiting_tool(
            &over,
            &request(Duration::from_secs(600), Duration::from_secs(60)),
        )
        .await
        .unwrap();
    assert!(matches!(finish, ToolFinish::ChainLimit { .. }));
    assert_eq!(
        issue_state(&app, issue).await,
        (IssueState::Blocked, None, Some("tool_limit".into()))
    );
}

/// RH-21 (B1 + N1): carreras paralelas entre `pause_issue` / `cancel_issue` y
/// `complete_tool_job` / `expire_tool_jobs` sobre el mismo issue nunca producen deadlock (`40P01`)
/// y siempre dejan estado consistente (`tool_jobs` terminal e `issues` acorde). Además verifica
/// N1: `issues::pause` directo rechaza `AwaitingTool` con `StoreError::Invalid`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_pause_or_cancel_with_complete_or_expire_never_deadlocks(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let tenant_id = tenant();

    // N1: `issues::pause` directo rechaza `AwaitingTool` para no dejar `tool_jobs` viva.
    let guard_issue = issue_from_event(&app, tenant_id).await;
    let (_, guard_tool) =
        delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
    {
        let mut op_conn = pool.acquire().await.unwrap();
        let err = issues::pause(&mut op_conn, guard_issue, issues::PauseReason::Manual)
            .await
            .unwrap_err();
        assert!(
            matches!(err, StoreError::Invalid(_)),
            "issues::pause debe rechazar AwaitingTool con StoreError::Invalid: {err:?}"
        );
    }
    assert_eq!(
        issue_state(&app, guard_issue).await.0,
        IssueState::AwaitingTool
    );
    assert_eq!(tool(&app, guard_tool).await.state, ToolJobState::Queued);
    // Cancelamos `guard_issue` para sacarlo de la cola antes de las carreras paralelas.
    {
        let mut op_conn = pool.acquire().await.unwrap();
        assert_eq!(
            issues::cancel_awaiting_tool(
                &mut op_conn,
                tenant_id,
                guard_issue,
                &HumanId::new("ana"),
                &json!({}),
            )
            .await
            .unwrap(),
            IssueState::Blocked
        );
    }

    // B1: 24 carreras paralelas cubriendo las 4 combinaciones (pause/cancel × complete/expire).
    for iter in 0..24 {
        let issue = issue_from_event(&app, tenant_id).await;
        let (leased, tool_id) =
            delegate(&s, &app, Duration::from_secs(600), Duration::from_secs(60)).await;
        assert_eq!(leased.issue_id, issue);
        assert!(s.start_tool_job(tool_id, WORKER).await.unwrap());

        let is_cancel = iter % 2 == 1;
        let is_expire = (iter / 2) % 2 == 1;
        if is_expire {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("ALTER TABLE tool_jobs DISABLE TRIGGER tool_jobs_guard")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE tool_jobs SET expires_at = now() - interval '1 second' WHERE id = $1",
            )
            .bind(tool_id)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query("ALTER TABLE tool_jobs ENABLE TRIGGER tool_jobs_guard")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let b1 = std::sync::Arc::clone(&barrier);
        let b2 = std::sync::Arc::clone(&barrier);
        let op_pool = pool.clone();
        let sched = s.clone();

        let human_fut = async move {
            let mut conn = op_pool.acquire().await.unwrap();
            b1.wait().await;
            if is_cancel {
                issues::cancel_awaiting_tool(
                    &mut conn,
                    tenant_id,
                    issue,
                    &HumanId::new("ana"),
                    &json!({ "iter": iter }),
                )
                .await
            } else {
                issues::pause_manual(
                    &mut conn,
                    tenant_id,
                    issue,
                    &HumanId::new("ana"),
                    &json!({ "iter": iter }),
                )
                .await
            }
        };

        let worker_fut = async move {
            b2.wait().await;
            if is_expire {
                sched
                    .expire_tool_jobs()
                    .await
                    .map(|ids| ids.contains(&tool_id))
            } else {
                sched
                    .complete_tool_job(tool_id, WORKER, &completed(0))
                    .await
            }
        };

        let (human_res, worker_res) = tokio::join!(human_fut, worker_fut);

        if let Err(ref err) = human_res {
            assert_ne!(
                sqlstate(err).as_deref(),
                Some("40P01"),
                "deadlock en operación humana (iter {iter}): {err:?}"
            );
        }
        let worker_won = match worker_res {
            Ok(won) => won,
            Err(SchedulerError::Store(ref err)) => {
                assert_ne!(
                    sqlstate(err).as_deref(),
                    Some("40P01"),
                    "deadlock en worker/expire (iter {iter}): {err:?}"
                );
                panic!("error inesperado en worker/expire (iter {iter}): {err:?}");
            }
            Err(err) => panic!("error inesperado en worker/expire (iter {iter}): {err:?}"),
        };

        let t = tool(&app, tool_id).await;
        assert!(
            t.state.is_terminal(),
            "tool_job quedó vivo tras carrera (iter {iter}): {t:?}"
        );
        let (st, requeue, block) = issue_state(&app, issue).await;
        if is_cancel {
            if worker_won {
                let err = human_res.unwrap_err();
                assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
                assert_eq!(st, IssueState::Queued);
                assert_eq!(requeue.as_deref(), Some("tool_completed"));
                assert_eq!(block, None);
                // Sacamos este issue de la cola para que la siguiente iteración delegue el suyo.
                let mut op_conn = pool.acquire().await.unwrap();
                issues::pause_manual(
                    &mut op_conn,
                    tenant_id,
                    issue,
                    &HumanId::new("ana"),
                    &json!({ "cleanup": iter }),
                )
                .await
                .unwrap();
            } else {
                assert_eq!(human_res.unwrap(), IssueState::Blocked);
                assert_eq!(st, IssueState::Blocked);
                assert_eq!(requeue, None);
                assert_eq!(block.as_deref(), Some("human_cancel"));
                assert_eq!(t.state, ToolJobState::Lost);
            }
        } else {
            // `pause_issue` acepta tanto `awaiting_tool` (si ganó primero) como `queued` (si
            // `complete`/`expire` cerró antes y reencoló). En ambos casos queda `paused`.
            assert_eq!(human_res.unwrap(), IssueState::Paused);
            assert_eq!(st, IssueState::Paused);
            assert_eq!(requeue.as_deref(), Some("tool_completed"));
            assert_eq!(block, None);
            if !worker_won {
                assert_eq!(t.state, ToolJobState::Lost);
            }
        }
    }
}
