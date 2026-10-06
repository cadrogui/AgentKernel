#![forbid(unsafe_code)]
//! Repositorios de issues, jobs y runs: el dominio valida, el store persiste.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent,
    IssueState, JobEvent, JobState, RawRef, RiskClass, RunEvent, RunState, Subject, TenantId,
};
use ak_store::issues::{self, NewIssue, RequeueReason};
use ak_store::jobs::{self, JobTrigger, NewJob};
use ak_store::runs::{self, NewRun, RunEnd, RunOutcome};
use ak_store::{PgConnection, PgPool, StoreError, events};
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_790_000_000 + secs, 0).unwrap()
}

async fn new_issue(conn: &mut PgConnection, tenant: TenantId) -> issues::IssueRecord {
    let event = CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Github,
        kind: EventKind::new("check_suite.completed"),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: at(0),
        subject: Subject::default(),
        payload: serde_json::json!({}),
        raw_ref: RawRef::new("s3://raw"),
    };
    let appended = events::append(conn, &event).await.unwrap();
    issues::create(
        conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: "CI rojo".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: "coder".into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
        },
    )
    .await
    .unwrap()
}

fn new_job(issue: &issues::IssueRecord) -> NewJob {
    NewJob {
        tenant_id: issue.tenant_id,
        issue_id: issue.id,
        role: issue.role.clone(),
        priority: 0,
        max_attempts: 3,
        not_before: None,
        coalesce_key: None,
        trigger: JobTrigger::Event,
        trigger_seq: Some(issue.last_event_seq),
        requeue_reason: None,
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_created_from_event_is_actionable_until_handled(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    assert_eq!(issue.state, IssueState::Open);
    assert_eq!((issue.last_event_seq, issue.handled_seq), (1, 0));
    assert!(issues::is_actionable(&mut conn, issue.id).await.unwrap());

    issues::consume_triggers(&mut conn, issue.id, 1)
        .await
        .unwrap();
    assert!(!issues::is_actionable(&mut conn, issue.id).await.unwrap());

    issues::attach_event(&mut conn, issue.id, 5).await.unwrap();
    assert!(issues::is_actionable(&mut conn, issue.id).await.unwrap());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn invalid_issue_transition_is_rejected_and_not_persisted(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;

    let err = issues::apply(&mut conn, issue.id, IssueEvent::VerificationPassed)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::IssueTransition(_)), "{err}");
    let stored = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Open);

    let next = issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    assert_eq!(next, IssueState::Queued);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn job_transitions_drive_the_issue_atomically(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(&mut conn, &new_job(&issue))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, JobState::Queued);
    assert_eq!(job.handled_seq_before, 0);
    assert!(job.has_actionable_reason());
    // Un segundo job activo para el mismo issue lo descarta el índice único.
    assert!(
        jobs::insert(&mut conn, &new_job(&issue))
            .await
            .unwrap()
            .is_none()
    );

    let leased = jobs::lease(&mut conn, job.id, "w1", at(60)).await.unwrap();
    assert_eq!(
        (leased.job, leased.issue_before, leased.issue),
        (JobState::Leased, IssueState::Queued, IssueState::Leased)
    );

    // Un segundo lease del mismo job lo rechaza el dominio y no cambia nada.
    let err = jobs::lease(&mut conn, job.id, "w2", at(60))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::JobTransition(_)), "{err}");
    let untouched = jobs::get(&mut conn, job.id).await.unwrap().unwrap();
    assert_eq!(untouched.worker_id.as_deref(), Some("w1"));

    let expired = jobs::release(&mut conn, job.id, JobEvent::ExpireLease)
        .await
        .unwrap();
    assert_eq!((expired.job, expired.attempts), (JobState::Queued, 1));
    assert_eq!(expired.issue, IssueState::Queued);
    let stored = jobs::get(&mut conn, job.id).await.unwrap().unwrap();
    assert_eq!((stored.worker_id, stored.lease_until), (None, None));

    let err = jobs::release(&mut conn, job.id, JobEvent::Complete)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::JobTransition(_)), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn heartbeat_only_extends_the_owners_lease(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(&mut conn, &new_job(&issue))
        .await
        .unwrap()
        .unwrap();
    jobs::lease(&mut conn, job.id, "w1", at(60)).await.unwrap();

    let extended = jobs::extend_lease(&mut conn, job.id, "w1", at(120))
        .await
        .unwrap();
    assert_eq!(extended, Some(at(120)));
    let foreign = jobs::extend_lease(&mut conn, job.id, "w2", at(500))
        .await
        .unwrap();
    assert_eq!(foreign, None);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_end_records_outcome_and_progress(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(&mut conn, &new_job(&issue))
        .await
        .unwrap()
        .unwrap();
    let run = runs::insert(
        &mut conn,
        &NewRun {
            tenant_id: issue.tenant_id,
            job_id: job.id,
            issue_id: issue.id,
            role: "coder".into(),
            worker_id: "w1".into(),
            issue_state_at_start: IssueState::Queued,
            started_at: at(0),
        },
    )
    .await
    .unwrap();
    assert_eq!(run.state, RunState::Starting);

    let err = runs::apply(&mut conn, run.id, RunEvent::Fail)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    assert_eq!(
        runs::apply(&mut conn, run.id, RunEvent::Start)
            .await
            .unwrap(),
        RunState::Running
    );
    assert_eq!(
        runs::active_for_job(&mut conn, job.id)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(run.id)
    );

    let ended = runs::end(
        &mut conn,
        run.id,
        RunEvent::Fail,
        RunEnd {
            outcome: RunOutcome::InfraFailure,
            ended_at: at(30),
            issue_state: IssueState::Queued,
        },
    )
    .await
    .unwrap();
    assert_eq!(ended.state, RunState::Failed);
    assert_eq!(ended.outcome, Some(RunOutcome::InfraFailure));
    assert_eq!(ended.progressed, Some(false));
    assert_eq!(ended.ended_at, Some(at(30)));
    assert!(
        runs::active_for_job(&mut conn, job.id)
            .await
            .unwrap()
            .is_none()
    );

    let err = runs::apply(&mut conn, run.id, RunEvent::Start)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::RunTransition(_)), "{err}");
}

/// Defecto 4 de QA: el índice único es la barrera, no el advisory lock del scheduler. Veinte
/// transacciones concurrentes intentan crear un job activo para el mismo issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn only_one_active_job_per_issue_under_concurrency(pool: PgPool) {
    let issue = {
        let mut conn = pool.acquire().await.unwrap();
        new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await
    };
    let app = ak_store::connect_with(
        ak_store::app_options_for(&pool.connect_options()).unwrap(),
        20,
    )
    .await
    .unwrap();
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let app = app.clone();
            let job = new_job(&issue);
            tokio::spawn(async move {
                let mut tx = app.begin().await.unwrap();
                let inserted = jobs::insert(&mut tx, &job).await.unwrap();
                tx.commit().await.unwrap();
                inserted.is_some()
            })
        })
        .collect();
    let mut created = 0;
    for task in tasks {
        created += usize::from(task.await.unwrap());
    }
    assert_eq!(created, 1);
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE issue_id = $1 AND state IN ('queued', 'leased')",
    )
    .bind(issue.id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(active, 1);
}

/// Defecto 7 de QA: `leased` exige worker y vencimiento, y nada más los tiene.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lease_fields_check_rejects_inconsistent_rows(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    let job = jobs::insert(&mut conn, &new_job(&issue))
        .await
        .unwrap()
        .unwrap();
    for statement in [
        "UPDATE jobs SET state = 'leased' WHERE id = $1",
        "UPDATE jobs SET state = 'leased', worker_id = 'w' WHERE id = $1",
        "UPDATE jobs SET worker_id = 'w', lease_until = now() WHERE id = $1",
    ] {
        let err = sqlx::query(statement)
            .bind(job.id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("23514"), "{statement}: {err}");
    }
}

/// Defecto 2 de QA: volver a `queued` deja registrado el motivo; las fallas verificadas
/// cuentan en `issues.attempts`; crear el job consume el motivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn requeue_reason_and_attempts_are_recorded_by_transitions(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::consume_triggers(&mut conn, issue.id, issue.last_event_seq)
        .await
        .unwrap();
    for event in [
        IssueEvent::MarkActionable,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::RecoverableFailure,
    ] {
        issues::apply(&mut conn, issue.id, event).await.unwrap();
    }
    let stored = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
    assert_eq!(stored.attempts, 1);
    assert_eq!(
        stored.requeue_reason,
        Some(RequeueReason::RecoverableFailure)
    );
    assert!(issues::is_actionable(&mut conn, issue.id).await.unwrap());

    issues::consume_triggers(&mut conn, issue.id, stored.last_event_seq)
        .await
        .unwrap();
    let consumed = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(consumed.requeue_reason, None);
    assert!(
        !issues::is_actionable(&mut conn, issue.id).await.unwrap(),
        "queued sin motivo ni evento nuevo no es accionable"
    );
}
