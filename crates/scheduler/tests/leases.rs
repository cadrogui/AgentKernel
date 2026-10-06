#![forbid(unsafe_code)]
//! E2-S3: cola de trabajo con leases, contra Postgres real (ADR-0016).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{IssueState, JobState};
use ak_scheduler::{
    Clock, Heartbeat, JobOutcome, ManualClock, Scheduler, SchedulerError, WorkerId,
};
use ak_store::runs::RunOutcome;
use ak_store::{PgPool, events, issues, jobs, runs};
use common::{app_pool, config, issue_from_event, start, tenant};

const TTL: Duration = Duration::from_secs(60);
const GRACE: Duration = Duration::from_secs(10);

fn manual_scheduler(pool: PgPool, max_attempts: u32) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(start());
    let scheduler = Scheduler::new(pool, config(TTL, GRACE, max_attempts))
        .with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

/// 20 workers compiten por 1.000 jobs: cada job se ejecuta exactamente una vez, sin deadlocks
/// (un deadlock de Postgres haría fallar un `unwrap`) y sin wakes ociosos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn twenty_workers_execute_each_of_a_thousand_jobs_exactly_once(pool: PgPool) {
    const WORKERS: usize = 20;
    const JOBS: usize = 1_000;

    let app = app_pool(&pool, WORKERS as u32 + 2).await;
    let mut cfg = config(TTL, GRACE, 3);
    cfg.batch_size = JOBS as i64;
    let scheduler = Scheduler::new(app.clone(), cfg);

    let tenant = tenant();
    for _ in 0..JOBS {
        issue_from_event(&app, tenant).await;
    }
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), JOBS);

    let executions: Arc<Mutex<HashMap<_, u32>>> = Arc::default();
    let done = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..WORKERS)
        .map(|n| {
            let scheduler = scheduler.clone();
            let executions = Arc::clone(&executions);
            let done = Arc::clone(&done);
            tokio::spawn(async move {
                let worker = WorkerId::new(format!("worker-{n}"));
                while done.load(Ordering::SeqCst) < JOBS {
                    let Some(lease) = scheduler.checkout(&worker).await.unwrap() else {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        continue;
                    };
                    *executions.lock().unwrap().entry(lease.job_id).or_insert(0) += 1;
                    scheduler.start_run(&lease).await.unwrap();
                    let finished = scheduler
                        .finish(&lease, JobOutcome::Completed)
                        .await
                        .unwrap();
                    assert_eq!(finished.job, JobState::Completed);
                    done.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(180), async {
        for worker in workers {
            worker.await.unwrap();
        }
    })
    .await
    .expect("los workers no terminaron: ¿deadlock o job perdido?");

    let executions = executions.lock().unwrap().clone();
    assert_eq!(executions.len(), JOBS);
    assert!(
        executions.values().all(|&n| n == 1),
        "algún job corrió dos veces"
    );

    let states: Vec<(String, i64)> =
        sqlx::query_as("SELECT state::text, count(*) FROM jobs GROUP BY 1")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(states, [("completed".to_string(), JOBS as i64)]);
    let ended: i64 = sqlx::query_scalar("SELECT count(*) FROM runs WHERE outcome = 'completed'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(ended, JOBS as i64);
    let verifying: i64 =
        sqlx::query_scalar("SELECT count(*) FROM issues WHERE state = 'verifying'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verifying, JOBS as i64);

    let metrics = scheduler.metrics().snapshot();
    assert_eq!(metrics.wakes_total, JOBS as u64);
    assert_eq!(metrics.wakes_idle_total, 0);
}

/// Un worker muere con el lease activo: pasado `ttl + grace`, el job vuelve a `queued` con
/// `attempts + 1` y lo toma otro worker. El muerto ya no puede latir ni cerrar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn expired_lease_is_requeued_and_taken_by_another_worker(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, clock) = manual_scheduler(app.clone(), 3);
    let issue_id = issue_from_event(&app, tenant()).await;
    let [job_id] = scheduler.schedule_actionable().await.unwrap()[..] else {
        panic!("se esperaba un job");
    };

    let dead = WorkerId::new("dead");
    let lease = scheduler.checkout(&dead).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();
    assert_eq!(lease.lease_until, start() + chrono::TimeDelta::seconds(60));

    clock.advance(TTL + Duration::from_secs(5));
    let report = scheduler.reap_expired().await.unwrap();
    assert!(
        report.requeued.is_empty(),
        "dentro de la gracia no se reencola"
    );

    clock.advance(GRACE);
    let report = scheduler.reap_expired().await.unwrap();
    assert_eq!(report.requeued, [job_id]);
    assert!(report.failed.is_empty());

    let mut conn = app.acquire().await.unwrap();
    let job = jobs::get(&mut conn, job_id).await.unwrap().unwrap();
    assert_eq!(
        (job.state, job.attempts, job.worker_id),
        (JobState::Queued, 1, None)
    );
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(issue.state, IssueState::Queued);
    let run = runs::get(&mut conn, lease.run_id).await.unwrap().unwrap();
    assert_eq!(run.outcome, Some(RunOutcome::LeaseExpired));

    assert_eq!(scheduler.heartbeat(&lease).await.unwrap(), Heartbeat::Lost);
    let err = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap_err();
    assert!(matches!(err, SchedulerError::LeaseLost { .. }), "{err}");

    let other = WorkerId::new("other");
    let second = scheduler.checkout(&other).await.unwrap().unwrap();
    assert_eq!((second.job_id, second.attempts), (job_id, 1));
    assert_ne!(second.run_id, lease.run_id);
    scheduler.start_run(&second).await.unwrap();
    let finished = scheduler
        .finish(&second, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(
        (finished.job, finished.issue),
        (JobState::Completed, IssueState::Verifying)
    );
}

/// Con `attempts == max_attempts`, el siguiente vencimiento falla el job, bloquea el issue sin
/// pasar por verificadores y emite `job.failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn exhausted_attempts_fail_the_job_and_emit_job_failed(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, clock) = manual_scheduler(app.clone(), 1);
    let issue_id = issue_from_event(&app, tenant()).await;
    let [job_id] = scheduler.schedule_actionable().await.unwrap()[..] else {
        panic!("se esperaba un job");
    };
    let worker = WorkerId::new("w");

    scheduler.checkout(&worker).await.unwrap().unwrap();
    clock.advance(TTL + GRACE + Duration::from_secs(1));
    assert_eq!(scheduler.reap_expired().await.unwrap().requeued, [job_id]);

    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    assert_eq!(lease.attempts, 1, "attempts == max_attempts");
    clock.advance(TTL + GRACE + Duration::from_secs(1));
    let report = scheduler.reap_expired().await.unwrap();
    assert_eq!(report.failed, [job_id]);
    assert!(report.requeued.is_empty());

    let mut conn = app.acquire().await.unwrap();
    let job = jobs::get(&mut conn, job_id).await.unwrap().unwrap();
    assert_eq!((job.state, job.attempts), (JobState::Failed, 1));
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(issue.state, IssueState::Blocked);

    let log = events::read_after(&mut conn, 0, 100).await.unwrap();
    let failed: Vec<_> = log
        .iter()
        .filter(|e| e.event.kind.as_str() == "job.failed")
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].event.dedupe_key.as_str(),
        format!("job.failed:{job_id}")
    );
    assert_eq!(failed[0].event.correlation_id, issue.correlation_id);
    assert_eq!(failed[0].event.payload["reason"], "lease_expired");

    // Bloqueado: el scheduler no lo vuelve a despertar.
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());
}

/// Heartbeat cada `ttl/3` durante 2 horas simuladas: el reaper corre justo antes de cada latido
/// y el lease nunca vence; ningún otro worker puede tomar el job. Control negativo: sin latidos,
/// el lease vence.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn heartbeat_every_third_of_ttl_keeps_a_two_hour_run_alive(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, clock) = manual_scheduler(app.clone(), 3);
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let worker = WorkerId::new("healthy");
    let intruder = WorkerId::new("intruder");
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler.start_run(&lease).await.unwrap();

    let interval = scheduler.config().lease.heartbeat_interval();
    assert_eq!(interval, Duration::from_secs(20));
    let beats = (2 * 60 * 60) / interval.as_secs();
    for _ in 0..beats {
        clock.advance(interval);
        let report = scheduler.reap_expired().await.unwrap();
        assert!(report.requeued.is_empty() && report.failed.is_empty());
        assert!(matches!(
            scheduler.heartbeat(&lease).await.unwrap(),
            Heartbeat::Extended { .. }
        ));
        assert!(scheduler.checkout(&intruder).await.unwrap().is_none());
    }
    let finished = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(finished.job, JobState::Completed);

    // Control negativo: otro job, sin latidos, vence pasado ttl + grace.
    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    let silent = scheduler.checkout(&worker).await.unwrap().unwrap();
    clock.advance(TTL + GRACE + Duration::from_secs(1));
    assert_eq!(
        scheduler.reap_expired().await.unwrap().requeued,
        [silent.job_id]
    );
}

/// Decisiones de ADR-0014 (E2-S3): qué le pasa al job y al issue según cómo termina la corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn outcomes_map_to_job_and_issue_states(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (scheduler, _clock) = manual_scheduler(app.clone(), 3);
    let worker = WorkerId::new("w");

    let cases = [
        (
            JobOutcome::Completed,
            JobState::Completed,
            IssueState::Verifying,
        ),
        (
            JobOutcome::AwaitingApproval,
            JobState::Completed,
            IssueState::WaitingApproval,
        ),
        (JobOutcome::Failed, JobState::Failed, IssueState::Verifying),
        (
            JobOutcome::AbortedBudget,
            JobState::Cancelled,
            IssueState::Paused,
        ),
        (
            JobOutcome::InfraFailure,
            JobState::Queued,
            IssueState::Queued,
        ),
    ];
    for (outcome, job_state, issue_state) in cases {
        issue_from_event(&app, tenant()).await;
        scheduler.schedule_actionable().await.unwrap();
        let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
        scheduler.start_run(&lease).await.unwrap();
        let finished = scheduler.finish(&lease, outcome).await.unwrap();
        assert_eq!(
            (finished.job, finished.issue),
            (job_state, issue_state),
            "{outcome:?}"
        );
        if outcome == JobOutcome::InfraFailure {
            // Igual que un lease vencido: reencolado con attempts + 1, sin verificadores.
            let again = scheduler.checkout(&worker).await.unwrap().unwrap();
            assert_eq!((again.job_id, again.attempts), (lease.job_id, 1));
            // Sin `start_run`, la corrida no puede terminar `finished`: el dominio lo rechaza y
            // la transacción entera se revierte (el job sigue arrendado al mismo worker).
            let err = scheduler
                .finish(&again, JobOutcome::Completed)
                .await
                .unwrap_err();
            assert!(matches!(err, SchedulerError::Store(_)), "{err}");
            assert!(matches!(
                scheduler.heartbeat(&again).await.unwrap(),
                Heartbeat::Extended { .. }
            ));
            scheduler.start_run(&again).await.unwrap();
            scheduler
                .finish(&again, JobOutcome::Completed)
                .await
                .unwrap();
        }
    }

    issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    let cancelled = scheduler.cancel_by_human(lease.job_id).await.unwrap();
    assert_eq!(
        (cancelled.job, cancelled.issue),
        (JobState::Cancelled, IssueState::Blocked)
    );
    let err = scheduler.cancel_by_human(lease.job_id).await.unwrap_err();
    assert!(matches!(err, SchedulerError::NotLeased { .. }), "{err}");

    // paused (presupuesto) y blocked (cancelación) no despiertan a nadie (invariante 2).
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());
}
