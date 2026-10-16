#![forbid(unsafe_code)]
//! E7-S5: estado visible del agente, fatiga de avisos, corridas trabadas, latido de workers y
//! salida `needs_human`. Todo entra como la aplicación.

mod common;

use std::time::Duration;

use ak_domain::{AgentState, IssueId, IssueState, RiskClass, TenantId, WaitReason};
use ak_scheduler::{BreakerConfig, Clock, JobOutcome, Lease, ManualClock, Scheduler, WorkerId};
use ak_store::issues::{self, BlockReason, NewIssue};
use ak_store::{PgPool, events, reports, runs, workers};
use common::{ROLE, app_pool, config, event, start, tenant};
use serde_json::Value;

fn scheduler(app: &PgPool) -> Scheduler {
    let mut config = config(Duration::from_secs(60), Duration::from_secs(10), 10);
    config.default_breaker = BreakerConfig::disabled();
    common::scheduler(app.clone(), config)
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Issue accionable con `max_attempts` propio.
async fn issue(app: &PgPool, tenant: TenantId, max_attempts: u32) -> IssueId {
    let mut conn = app.acquire().await.unwrap();
    let e = event(tenant, "check_suite.completed");
    let appended = events::append(&mut conn, &e).await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: "CI rojo".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: e.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

async fn lease(scheduler: &Scheduler) -> Lease {
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("hay un job listo");
    scheduler.start_run(&lease).await.unwrap();
    lease
}

async fn agent_state(app: &PgPool, tenant: TenantId, id: IssueId) -> Option<AgentState> {
    let mut conn = app.acquire().await.unwrap();
    reports::issue_row(&mut conn, tenant, id)
        .await
        .unwrap()
        .unwrap()
        .agent_state
}

/// Criterio 1: `running → waiting_approval` deja un solo `agent.state_changed` con
/// `to = waiting` y `reason = approval`, en la misma transacción que la transición.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn awaiting_approval_emits_one_state_change_with_reason(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let id = issue(&app, tenant(), 3).await;
    let lease = lease(&scheduler).await;
    scheduler
        .finish(&lease, JobOutcome::AwaitingApproval)
        .await
        .unwrap();

    let changes = events_of(&pool, "agent.state_changed").await;
    let waiting: Vec<&Value> = changes.iter().filter(|c| c["to"] == "waiting").collect();
    assert_eq!(waiting.len(), 1, "{changes:?}");
    assert_eq!(waiting[0]["reason"], "approval");
    assert_eq!(waiting[0]["from"], "working");
    assert_eq!(waiting[0]["issue_id"], id.as_uuid().to_string());
    assert_eq!(waiting[0]["run_id"], lease.run_id.as_uuid().to_string());
    assert_eq!(waiting[0]["role"], ROLE);
    // open → queued → leased (working) → waiting_approval: tres cambios visibles.
    let path: Vec<&str> = changes.iter().map(|c| c["to"].as_str().unwrap()).collect();
    assert_eq!(path, ["queued", "working", "waiting"]);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 2: una transición revertida no deja `agent.state_changed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_rolled_back_transition_leaves_no_state_change(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let t = tenant();
    let id = issue(&app, t, 3).await;
    let mut tx = app.begin().await.unwrap();
    issues::apply(&mut tx, id, ak_domain::IssueEvent::MarkActionable)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(events_of(&pool, "agent.state_changed").await.is_empty());

    let mut tx = app.begin().await.unwrap();
    issues::apply(&mut tx, id, ak_domain::IssueEvent::MarkActionable)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(events_of(&pool, "agent.state_changed").await.len(), 1);
}

/// Criterio 3: una corrida sin actividad durante `AK_RUN_STALL_SECS` deja un solo `run.stalled`;
/// una con actividad reciente, ninguno.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_silent_run_is_reported_stalled_once(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let clock = ManualClock::new(start());
    let scheduler = scheduler(&app).with_clock(Clock::Manual(clock.clone()));
    let t = tenant();
    issue(&app, t, 3).await;
    issue(&app, t, 3).await;
    let quiet = lease(&scheduler).await;
    let busy = lease(&scheduler).await;
    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            runs::record_activity(&mut conn, busy.run_id, Some("Bash"))
                .await
                .unwrap()
        );
    }
    let stall = Duration::from_secs(600);
    assert!(scheduler.detect_stalled(stall).await.unwrap().is_empty());
    clock.advance(stall + Duration::from_secs(1));
    let stalled = scheduler.detect_stalled(stall).await.unwrap();
    assert_eq!(stalled.len(), 1);
    assert_eq!(stalled[0].id, quiet.run_id);
    assert!(scheduler.detect_stalled(stall).await.unwrap().is_empty());
    clock.advance(stall * 3);
    assert!(scheduler.detect_stalled(stall).await.unwrap().is_empty());
    let emitted = events_of(&pool, "run.stalled").await;
    assert_eq!(emitted.len(), 1);
    assert_eq!(emitted[0]["run_id"], quiet.run_id.as_uuid().to_string());
    assert_eq!(emitted[0]["stall_secs"], 600);
}

/// Criterio 6 (fatiga): seis fallas iguales del rol dan una de tiempo real (repeats 0) y cinco
/// repetidas; tras un éxito del rol, la siguiente falla vuelve a ser la primera. El estado vive
/// en la base (`notification_fatigue`), no en el adaptador.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repeated_failures_of_a_role_share_one_fatigue_key(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let t = tenant();
    let fail_once = || async {
        issue(&app, t, 1).await;
        let lease = lease(&scheduler).await;
        let mut conn = app.acquire().await.unwrap();
        runs::set_driver_outcome(&mut conn, lease.run_id, "execution_error")
            .await
            .unwrap();
        drop(conn);
        scheduler.finish(&lease, JobOutcome::Failed).await.unwrap();
        let state = scheduler.verification_failed(lease.issue_id).await.unwrap();
        assert_eq!(state, IssueState::Failed);
    };
    for _ in 0..6 {
        fail_once().await;
    }
    let failed: Vec<Value> = events_of(&pool, "agent.state_changed")
        .await
        .into_iter()
        .filter(|c| c["to"] == "failed")
        .collect();
    let repeats: Vec<i64> = failed
        .iter()
        .map(|c| c["fatigue"]["repeats"].as_i64().unwrap())
        .collect();
    assert_eq!(repeats, [0, 1, 2, 3, 4, 5]);
    assert!(
        failed
            .iter()
            .all(|c| c["failure_class"] == "execution_error")
    );
    let since = &failed[0]["fatigue"]["since"];
    assert!(failed.iter().all(|c| &c["fatigue"]["since"] == since));

    // Un éxito del rol libera la clave.
    issue(&app, t, 1).await;
    let ok = lease(&scheduler).await;
    scheduler.finish(&ok, JobOutcome::Completed).await.unwrap();
    assert_eq!(
        scheduler.verification_passed(ok.issue_id).await.unwrap(),
        IssueState::Done
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_fatigue")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(rows, 0);
    fail_once().await;
    let last = events_of(&pool, "agent.state_changed").await;
    let last = last.last().unwrap();
    assert_eq!(
        (last["to"].as_str(), last["fatigue"]["repeats"].as_i64()),
        (Some("failed"), Some(0))
    );
}

/// Criterio 7: trabajo en cola sin latidos → un solo `worker.missing`, lo encolado se ve
/// `waiting{no_worker}`, y al volver un latido sale `worker.back`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn queued_work_without_heartbeats_opens_one_missing_episode(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let t = tenant();
    let id = issue(&app, t, 3).await;
    scheduler.schedule_actionable().await.unwrap();
    let stale = Duration::from_secs(1);

    let report = scheduler.check_workers(stale).await.unwrap();
    assert_eq!(report.missing, [t]);
    assert!(
        scheduler
            .check_workers(stale)
            .await
            .unwrap()
            .missing
            .is_empty()
    );
    assert_eq!(events_of(&pool, "worker.missing").await.len(), 1);
    assert_eq!(
        agent_state(&app, t, id).await,
        Some(AgentState::Waiting(WaitReason::NoWorker))
    );

    {
        let mut conn = app.acquire().await.unwrap();
        workers::beat(&mut conn, "w-1", "host", "0.0.0", start())
            .await
            .unwrap();
    }
    let report = scheduler.check_workers(stale).await.unwrap();
    assert_eq!(report.back, [t]);
    assert!(
        scheduler
            .check_workers(stale)
            .await
            .unwrap()
            .back
            .is_empty()
    );
    assert_eq!(events_of(&pool, "worker.back").await.len(), 1);
    assert_eq!(agent_state(&app, t, id).await, Some(AgentState::Queued));

    // Un latido viejo cuenta como ausencia: se abre otro episodio.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(scheduler.check_workers(stale).await.unwrap().missing, [t]);
    assert_eq!(events_of(&pool, "worker.missing").await.len(), 2);
    let listed = {
        let mut conn = app.acquire().await.unwrap();
        workers::list(&mut conn, 10).await.unwrap()
    };
    assert_eq!(listed.len(), 1);
    assert!(listed[0].started_at <= listed[0].last_seen_at);
}

/// Criterios 8 y 9: `needs_human` bloquea el issue con la pregunta, avisa en tiempo real (por
/// `agent.state_changed`) y no toca aprobaciones; una segunda pregunta sin avance queda
/// `blocked` y no se reabre sola.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn needs_human_blocks_with_the_question_and_never_reopens_alone(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let t = tenant();
    let id = issue(&app, t, 3).await;
    let first = lease(&scheduler).await;
    {
        let mut conn = app.acquire().await.unwrap();
        runs::set_driver_outcome(&mut conn, first.run_id, ak_scheduler::NEEDS_HUMAN_OUTCOME)
            .await
            .unwrap();
    }
    let finished = scheduler
        .finish_needs_human(&first, "¿Borro la rama vieja?")
        .await
        .unwrap();
    assert_eq!(finished.issue, IssueState::Blocked);
    let record = {
        let mut conn = app.acquire().await.unwrap();
        issues::get(&mut conn, id).await.unwrap().unwrap()
    };
    assert_eq!(record.block_reason, Some(BlockReason::NeedsHuman));
    assert_eq!(
        record.needs_human_question.as_deref(),
        Some("¿Borro la rama vieja?")
    );
    let waiting = events_of(&pool, "agent.state_changed").await;
    let waiting = waiting.last().unwrap();
    assert_eq!(waiting["to"], "waiting");
    assert_eq!(waiting["reason"], "human");
    assert_eq!(waiting["block_reason"], "needs_human");
    assert_eq!(waiting["question"], "¿Borro la rama vieja?");
    let asked = events_of(&pool, "run.needs_human").await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["repeated"], false);
    assert_eq!(
        scheduler
            .metrics()
            .needs_human_total
            .with_label_values(&[ROLE])
            .get(),
        1
    );

    // El humano reabre (dueño de la base: la API lo hace con la key) y la corrida vuelve a
    // preguntar sin que el issue avance.
    {
        let mut conn = pool.acquire().await.unwrap();
        issues::reopen(&mut conn, id, &ak_domain::HumanId::new("mikel"))
            .await
            .unwrap();
    }
    let second = lease(&scheduler).await;
    {
        let mut conn = app.acquire().await.unwrap();
        runs::set_driver_outcome(&mut conn, second.run_id, ak_scheduler::NEEDS_HUMAN_OUTCOME)
            .await
            .unwrap();
    }
    scheduler
        .finish_needs_human(&second, "¿Y la otra rama?")
        .await
        .unwrap();
    let asked = events_of(&pool, "run.needs_human").await;
    assert_eq!(asked[1]["repeated"], true);
    // Bloqueado: ni el scheduler ni un evento nuevo lo reabren.
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    let record = {
        let mut conn = app.acquire().await.unwrap();
        issues::get(&mut conn, id).await.unwrap().unwrap()
    };
    assert_eq!(record.state, IssueState::Blocked);
    // Ninguna aprobación: ni eventos ni filas.
    let approvals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind LIKE 'approval.%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(approvals, 0);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// QA de E7-S5 tras integrar E4-S6: un job en cola retenido por un hold de cuota del rol
/// (`role_holds`) se ve como `waiting{quota}`, no como `queued`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn queued_work_held_by_a_quota_hold_is_waiting_for_quota(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app);
    let id = issue(&app, tenant, 3).await;
    scheduler.schedule_actionable().await.unwrap();
    assert_eq!(
        agent_state(&app, tenant, id).await,
        Some(AgentState::Queued)
    );
    {
        let mut conn = app.acquire().await.unwrap();
        ak_store::quota::insert_hold(
            &mut conn,
            &ak_store::quota::NewRoleHold {
                tenant_id: tenant,
                role: ROLE.into(),
                profile: "dev-subscription".into(),
                reason: ak_store::quota::HoldReason::Quota,
                min_priority: 4,
                until: chrono::Utc::now() + chrono::Duration::hours(1),
                backoff_step: None,
                run_id: None,
                details: serde_json::json!({}),
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        agent_state(&app, tenant, id).await,
        Some(AgentState::Waiting(WaitReason::Quota))
    );
}
