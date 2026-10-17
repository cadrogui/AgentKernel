#![forbid(unsafe_code)]
//! E2-S5: cero wakes sin trabajo (ADR-0003). El soak real de 24 h queda para el entorno dev;
//! acá se simula el período con un reloj manual.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use ak_domain::{CorrelationId, IssueEvent, IssueId, IssueState, RiskClass};
use ak_scheduler::{BreakerConfig, Clock, JobOutcome, ManualClock, Scheduler, WorkerId};
use ak_store::issues::{self, BlockReason, NewIssue, RequeueReason};
use ak_store::jobs::{self, JobTrigger, NewJob};
use ak_store::{PgPool, events, runs};
use common::{ROLE, app_pool, config, count, event, issue_from_event, start, tenant};
use uuid::Uuid;

fn manual(pool: PgPool) -> (Scheduler, ManualClock) {
    manual_with(pool, BreakerConfig::default())
}

/// Sin breaker: para probar los topes propios del issue (el breaker cortaría antes, E5-S3).
fn manual_with(pool: PgPool, breaker: BreakerConfig) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(start());
    let mut config = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    config.default_breaker = breaker;
    let scheduler = common::scheduler(pool, config).with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

async fn issue_without_event(pool: &PgPool) -> IssueId {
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
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

async fn attach_new_event(pool: &PgPool, issue_id: IssueId) -> i64 {
    let mut conn = pool.acquire().await.unwrap();
    let appended = events::append(&mut conn, &event(tenant(), "issue_comment.created"))
        .await
        .unwrap();
    issues::attach_event(&mut conn, issue_id, appended.seq())
        .await
        .unwrap();
    appended.seq()
}

/// Corre el único job listo de punta a punta y lo deja en verificación.
async fn run_to_verifying(scheduler: &Scheduler) {
    let worker = WorkerId::new("w");
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
}

/// `wakes_idle` de la función SQL `role_efficiency` (E5-S4): tiene que coincidir con la métrica
/// del scheduler, que cuenta lo mismo en el checkout. Suma todos los tenants (`tenant()` es
/// uno nuevo en cada llamada).
async fn sql_idle_wakes(pool: &PgPool) -> i64 {
    let mut conn = pool.acquire().await.unwrap();
    let until = start() + chrono::Duration::days(3650);
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT DISTINCT tenant_id FROM runs")
        .fetch_all(&mut *conn)
        .await
        .unwrap();
    let mut idle = 0;
    for t in tenants {
        let rows = ak_store::reports::role_efficiency(
            &mut conn,
            ak_domain::TenantId::from_uuid(t),
            None,
            until,
        )
        .await
        .unwrap();
        idle += rows.iter().map(|r| r.wakes_idle).sum::<i64>();
    }
    idle
}

async fn issue_state(pool: &PgPool, issue_id: IssueId) -> IssueState {
    let mut conn = pool.acquire().await.unwrap();
    issues::get(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap()
        .state
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn open_issue_without_changes_gets_no_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual(app.clone());
    let issue_id = issue_without_event(&app).await;

    assert!(!scheduler.is_actionable(issue_id).await.unwrap());
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(count(&app, "jobs").await, 0);

    // Un evento nuevo asociado lo vuelve accionable, una sola vez.
    let seq = attach_new_event(&app, issue_id).await;
    assert!(scheduler.is_actionable(issue_id).await.unwrap());
    let created = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(created.len(), 1);
    let mut conn = app.acquire().await.unwrap();
    let job = jobs::get(&mut conn, created[0]).await.unwrap().unwrap();
    assert_eq!(job.trigger, Some(JobTrigger::Event));
    assert_eq!(job.trigger_seq, Some(seq));
    assert!(job.has_actionable_reason());

    assert!(!scheduler.is_actionable(issue_id).await.unwrap());
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(count(&app, "jobs").await, 1);
}

/// 24 horas simuladas sin eventos, con el bucle completo del scheduler cada 30 s (planificar,
/// checkout y reaper): ninguna corrida nueva, ningún job y `wakes_idle_total == 0`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_day_without_events_creates_no_runs(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, clock) = manual(app.clone());
    // Estado previo realista: un issue abierto sin cambios y otro ya atendido y verificándose.
    issue_without_event(&app).await;
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    run_to_verifying(&scheduler).await;

    let runs_before = count(&app, "runs").await;
    let jobs_before = count(&app, "jobs").await;
    let worker = WorkerId::new("w");
    let tick = Duration::from_secs(30);
    for _ in 0..(24 * 60 * 60 / tick.as_secs()) {
        clock.advance(tick);
        assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
        assert!(scheduler.checkout(&worker).await.unwrap().is_none());
        assert_eq!(scheduler.reap_expired().await.unwrap(), Default::default());
    }

    assert_eq!(count(&app, "runs").await, runs_before);
    assert_eq!(count(&app, "jobs").await, jobs_before);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    assert_eq!(sql_idle_wakes(&app).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_ending_without_issue_change_counts_as_no_progress(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual(app.clone());
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    let worker = WorkerId::new("w");
    let no_progress = || {
        scheduler
            .metrics()
            .runs_without_progress
            .with_label_values(&[ROLE])
            .get()
    };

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
    assert_eq!(no_progress(), 1);

    // Corrida que lleva el issue a verificación: el progreso se decide al verificar (E5-S3).
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    let finished = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(
        (finished.issue, finished.progressed),
        (IssueState::Verifying, None)
    );
    assert_eq!(no_progress(), 1);
    // La verificación falla y el issue vuelve a `queued`: la corrida no avanzó.
    assert_eq!(
        scheduler.verification_failed(lease.issue_id).await.unwrap(),
        IssueState::Queued
    );
    let run = runs::get(&mut conn, lease.run_id).await.unwrap().unwrap();
    assert_eq!(run.progressed, Some(false));
    assert_eq!(no_progress(), 2);

    // La tercera pasa la verificación: hubo progreso, el contador no cambia.
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(
        scheduler.verification_passed(lease.issue_id).await.unwrap(),
        IssueState::Done
    );
    let run = runs::get(&mut conn, lease.run_id).await.unwrap().unwrap();
    assert_eq!(run.progressed, Some(true));
    assert_eq!(no_progress(), 2);

    // La métrica es la del registro de ak-telemetry: sale en `/metrics`.
    let scrape = scheduler.metrics().render().unwrap();
    assert!(
        scrape.contains(&format!("runs_without_progress{{role=\"{ROLE}\"}} 2")),
        "{scrape}"
    );
}

/// Defectos 2 y 5 de QA: la rama `queued` de `issue_is_actionable` despierta solo con motivo
/// registrado, y el bucle verifying → queued sin eventos nuevos tiene tope (`issues.attempts`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verification_failures_requeue_with_reason_until_the_issue_cap(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual(app.clone());
    let issue_id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let mut wakes = 1;
    run_to_verifying(&scheduler).await;
    // Lo que hizo QA: 50 vueltas sin eventos nuevos. Ahora se corta en el tope del rol (3).
    for _ in 0..50 {
        let state = scheduler.verification_failed(issue_id).await.unwrap();
        if state == IssueState::Failed {
            break;
        }
        assert_eq!(state, IssueState::Queued);
        assert!(scheduler.is_actionable(issue_id).await.unwrap());
        let created = scheduler.schedule_actionable().await.unwrap();
        assert_eq!(
            created.len(),
            1,
            "queued con motivo crea exactamente un job"
        );
        let mut conn = app.acquire().await.unwrap();
        let job = jobs::get(&mut conn, created[0]).await.unwrap().unwrap();
        assert_eq!(job.trigger, Some(JobTrigger::Requeued));
        assert_eq!(job.requeue_reason, Some(RequeueReason::RecoverableFailure));
        assert_eq!(job.trigger_seq, None);
        drop(conn);
        run_to_verifying(&scheduler).await;
        wakes += 1;
    }

    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!((issue.state, issue.attempts), (IssueState::Failed, 3));
    assert_eq!(
        wakes, 3,
        "corrida inicial + 2 reintentos; la tercera falla cierra"
    );
    assert_eq!(count(&app, "runs").await, 3);
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    assert_eq!(sql_idle_wakes(&app).await, 0, "reintentos con motivo");
}

/// Defecto 2 de QA: la métrica sube por un camino real. Alguien marca accionable con la API
/// pública un issue sin eventos nuevos (salteando `issue_is_actionable`) y crea el job: el insert
/// deriva el motivo del issue, no hay ninguno, y el lease cuenta como wake ocioso.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn job_without_a_reason_in_the_data_is_an_idle_wake(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual(app.clone());
    let issue_id = issue_without_event(&app).await;
    let mut conn = app.acquire().await.unwrap();
    issues::apply(&mut conn, issue_id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    let job = jobs::insert(
        &mut conn,
        &NewJob {
            tenant_id: issue.tenant_id,
            issue_id,
            role: ROLE.into(),
            priority: 0,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .expect("no hay job activo: el insert pasa");
    assert_eq!((job.trigger_seq, job.requeue_reason), (None, None));
    assert!(!job.has_actionable_reason());
    drop(conn);

    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.job_id, job.id);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 1);
    let scrape = scheduler.metrics().render().unwrap();
    assert!(scrape.contains("wakes_idle_total 1"), "{scrape}");
    assert_eq!(
        sql_idle_wakes(&app).await,
        1,
        "la vista SQL cuenta el mismo wake"
    );
}

/// Re-QA (a): eco del propio agente. Cada corrida comenta en su issue y el webhook vuelve como
/// evento durante el lease. Antes: bucle sin fin con attempts, idle y no-progress en 0. Ahora:
/// tras `max_pending_reentries` (3) reentradas el issue queda `blocked` con motivo, se emite
/// `issue.blocked` y `pending_events_reentries_total` cuenta las 3.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn self_echo_events_stop_at_the_reentry_cap(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual_with(app.clone(), BreakerConfig::disabled());
    let issue_id = issue_from_event(&app, tenant()).await;
    let worker = WorkerId::new("w");

    let mut runs = 0;
    let mut last = IssueState::Queued;
    for _ in 0..50 {
        if scheduler.schedule_actionable().await.unwrap().is_empty() {
            break;
        }
        let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
        scheduler.start_run(&lease).await.unwrap();
        attach_new_event(&app, issue_id).await; // eco del comentario del agente
        scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        runs += 1;
        last = scheduler.verification_passed(issue_id).await.unwrap();
        if last == IssueState::Blocked {
            break;
        }
    }

    assert_eq!(last, IssueState::Blocked);
    assert_eq!(runs, 4, "corrida inicial + 3 reentradas");
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(issue.block_reason, Some(BlockReason::PendingEventsLimit));
    let blocked: Vec<_> = events::read_after(&mut conn, 0, 1_000)
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.event.kind.as_str() == "issue.blocked")
        .collect();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].event.payload["reason"], "pending_events_limit");
    assert_eq!(blocked[0].event.correlation_id, issue.correlation_id);
    assert_eq!(scheduler.metrics().pending_events_reentries_total.get(), 3);
    let scrape = scheduler.metrics().render().unwrap();
    assert!(
        scrape.contains("pending_events_reentries_total 3"),
        "{scrape}"
    );
    drop(conn);
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(
        sql_idle_wakes(&app).await,
        i64::try_from(scheduler.metrics().wakes_idle_total.get()).unwrap(),
        "la vista SQL y la métrica cuentan lo mismo con reentradas"
    );
}

/// Re-QA (a), revisado en E2-S2: eco tardío. El eco de la corrida N llega con el issue ya en
/// `queued` (después de `schedule_actionable` y antes del checkout de N+1). Desde E2-S2 el lease
/// cubre todo lo asociado hasta ese momento (la corrida N+1 arranca después del eco y lo ve), así
/// que el eco no provoca otra reentrada: el bucle no arranca. El tope sigue cortando el eco que
/// llega DURANTE la corrida (test anterior).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn late_echo_before_the_lease_is_covered_by_that_run(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual_with(app.clone(), BreakerConfig::disabled());
    let issue_id = issue_from_event(&app, tenant()).await;
    let worker = WorkerId::new("w");

    let mut runs = 0;
    let mut last = IssueState::Queued;
    for _ in 0..50 {
        if scheduler.schedule_actionable().await.unwrap().is_empty() {
            break;
        }
        assert_eq!(issue_state(&app, issue_id).await, IssueState::Queued);
        attach_new_event(&app, issue_id).await; // eco tardío, antes del checkout
        let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
        scheduler.start_run(&lease).await.unwrap();
        scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        runs += 1;
        last = scheduler.verification_passed(issue_id).await.unwrap();
        if last != IssueState::Queued {
            break;
        }
    }

    assert_eq!((last, runs), (IssueState::Done, 1));
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(issue.pending_reentries, 0);
    assert_eq!(issue.handled_seq, issue.last_event_seq);
    drop(conn);
    assert_eq!(scheduler.metrics().pending_events_reentries_total.get(), 0);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    assert_eq!(sql_idle_wakes(&app).await, 0);
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
}

/// Defecto 6 de QA: un evento que llega durante el lease no se pierde si la corrida pasa la
/// verificación: el issue vuelve a `queued` y el scheduler crea un job para ese evento.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn event_arriving_during_a_run_is_not_lost_when_verification_passes(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual(app.clone());
    let issue_id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let worker = WorkerId::new("w");
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    let during = attach_new_event(&app, issue_id).await;
    assert!(
        scheduler.schedule_actionable().await.unwrap().is_empty(),
        "con el lease activo no hay segundo job"
    );
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();

    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Queued
    );
    let created = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(created.len(), 1);
    let mut conn = app.acquire().await.unwrap();
    let job = jobs::get(&mut conn, created[0]).await.unwrap().unwrap();
    assert_eq!(
        (job.trigger, job.trigger_seq),
        (Some(JobTrigger::Event), Some(during))
    );
    drop(conn);

    // Sin eventos pendientes, la verificación sí cierra el issue.
    run_to_verifying(&scheduler).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Done
    );
    assert_eq!(issue_state(&app, issue_id).await, IssueState::Done);
}

/// Defecto 4 de QA: varios schedulers en paralelo, sin advisory lock, sobre los mismos issues:
/// cada issue termina con exactamente un job activo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_schedulers_create_one_job_per_issue(pool: PgPool) {
    const ISSUES: usize = 300;
    const SCHEDULERS: usize = 8;
    let app = app_pool(&pool, SCHEDULERS as u32 + 2).await;
    let tenant = tenant();
    for _ in 0..ISSUES {
        issue_from_event(&app, tenant).await;
    }
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.batch_size = ISSUES as i64;

    let tasks: Vec<_> = (0..SCHEDULERS)
        .map(|_| {
            let scheduler = common::scheduler(app.clone(), cfg.clone());
            tokio::spawn(async move {
                let mut created = Vec::new();
                for _ in 0..5 {
                    created.extend(scheduler.schedule_actionable().await.unwrap());
                }
                created
            })
        })
        .collect();
    let mut created = Vec::new();
    for task in tasks {
        created.extend(task.await.unwrap());
    }
    assert_eq!(created.len(), ISSUES);

    let per_issue: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT issue_id, count(*) FROM jobs WHERE state IN ('queued', 'leased') GROUP BY 1",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let per_issue: HashMap<_, _> = per_issue.into_iter().collect();
    assert_eq!(per_issue.len(), ISSUES);
    assert!(per_issue.values().all(|&n| n == 1));
    let states: Vec<(String, i64)> =
        sqlx::query_as("SELECT state::text, count(*) FROM issues GROUP BY 1")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(states, [("queued".to_string(), ISSUES as i64)]);
}
