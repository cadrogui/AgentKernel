#![forbid(unsafe_code)]
//! E2-S5: cero wakes sin trabajo (ADR-0003). El soak real de 24 h queda para el entorno dev;
//! acá se simula el período con un reloj manual.

mod common;

use std::time::Duration;

use ak_domain::{CorrelationId, IssueState, RiskClass};
use ak_scheduler::{Clock, JobOutcome, ManualClock, Scheduler, WorkerId};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events, jobs, runs};
use common::{ROLE, app_pool, config, count, event, issue_from_event, start, tenant};
use uuid::Uuid;

fn scheduler(pool: PgPool) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(start());
    let scheduler = Scheduler::new(
        pool,
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    )
    .with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

async fn issue_without_event(pool: &PgPool) -> ak_domain::IssueId {
    let mut conn = pool.acquire().await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant(),
            objective_id: None,
            title: "issue abierto a mano".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R0,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            created_from_event: None,
        },
    )
    .await
    .unwrap()
    .id
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn open_issue_without_changes_gets_no_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = scheduler(app.clone());
    let issue_id = issue_without_event(&app).await;

    assert!(!scheduler.is_actionable(issue_id).await.unwrap());
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(count(&app, "jobs").await, 0);

    // Un evento nuevo asociado lo vuelve accionable, una sola vez.
    let mut conn = app.acquire().await.unwrap();
    let appended = events::append(&mut conn, &event(tenant(), "issue_comment.created"))
        .await
        .unwrap();
    issues::attach_event(&mut conn, issue_id, appended.seq())
        .await
        .unwrap();
    assert!(scheduler.is_actionable(issue_id).await.unwrap());
    let created = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(created.len(), 1);
    let job = jobs::get(&mut conn, created[0]).await.unwrap().unwrap();
    assert_eq!(job.trigger, Some(jobs::JobTrigger::Event));
    assert_eq!(job.trigger_seq, Some(appended.seq()));

    assert!(!scheduler.is_actionable(issue_id).await.unwrap());
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(count(&app, "jobs").await, 1);
}

/// 24 horas simuladas sin eventos, con el bucle completo del scheduler cada 30 s (planificar,
/// checkout y reaper): ninguna corrida nueva, ningún job y `wakes_idle_total == 0`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_day_without_events_creates_no_runs(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, clock) = scheduler(app.clone());
    // Estado previo realista: un issue abierto sin cambios y otro ya atendido y verificándose.
    issue_without_event(&app).await;
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    let worker = WorkerId::new("w");
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();

    let runs_before = count(&app, "runs").await;
    let jobs_before = count(&app, "jobs").await;
    let wakes_before = scheduler.metrics().snapshot().wakes_total;

    let tick = Duration::from_secs(30);
    for _ in 0..(24 * 60 * 60 / tick.as_secs()) {
        clock.advance(tick);
        assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
        assert!(scheduler.checkout(&worker).await.unwrap().is_none());
        assert_eq!(scheduler.reap_expired().await.unwrap(), Default::default());
    }

    assert_eq!(count(&app, "runs").await, runs_before);
    assert_eq!(count(&app, "jobs").await, jobs_before);
    let metrics = scheduler.metrics().snapshot();
    assert_eq!(metrics.wakes_total, wakes_before);
    assert_eq!(metrics.wakes_idle_total, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_ending_without_issue_change_counts_as_no_progress(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = scheduler(app.clone());
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    let worker = WorkerId::new("w");

    // Falla de infraestructura: el issue vuelve a `queued`, el mismo estado del arranque.
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    let finished = scheduler
        .finish(&lease, JobOutcome::InfraFailure)
        .await
        .unwrap();
    assert_eq!(
        (finished.issue, finished.progressed),
        (IssueState::Queued, Some(false))
    );
    let mut conn = app.acquire().await.unwrap();
    let run = runs::get(&mut conn, lease.run_id).await.unwrap().unwrap();
    assert_eq!(run.progressed, Some(false));
    assert_eq!(
        scheduler
            .metrics()
            .snapshot()
            .runs_without_progress
            .get(ROLE),
        Some(&1)
    );

    // Corrida que lleva el issue a verificación: hubo progreso, el contador no cambia.
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    let finished = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(finished.progressed, Some(true));
    assert_eq!(
        scheduler
            .metrics()
            .snapshot()
            .runs_without_progress
            .get(ROLE),
        Some(&1)
    );
}

/// Control negativo de la métrica: un job que entra sin motivo (fuera del scheduler) y se
/// arrienda cuenta como wake ocioso.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn job_without_trigger_counts_as_idle_wake(pool: PgPool) {
    let (scheduler, _clock) = scheduler(pool.clone());
    let issue_id = issue_without_event(&pool).await;
    let mut conn = pool.acquire().await.unwrap();
    issues::apply(&mut conn, issue_id, ak_domain::IssueEvent::MarkActionable)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
         SELECT tenant_id, id, role, 3 FROM issues WHERE id = $1",
    )
    .bind(issue_id.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap();

    scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .unwrap();
    let metrics = scheduler.metrics().snapshot();
    assert_eq!((metrics.wakes_total, metrics.wakes_idle_total), (1, 1));
}
