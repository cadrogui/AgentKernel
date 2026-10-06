#![forbid(unsafe_code)]
//! Repositorios de issues, jobs y runs: el dominio valida, el store persiste.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent,
    IssueState, JobEvent, JobState, RawRef, RiskClass, RunEvent, RunState, Subject, TenantId,
};
use ak_store::issues::{self, NewIssue};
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
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_created_from_event_is_actionable_until_handled(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    assert_eq!(issue.state, IssueState::Open);
    assert_eq!((issue.last_event_seq, issue.handled_seq), (1, 0));
    assert!(issues::is_actionable(&mut conn, issue.id).await.unwrap());

    issues::mark_handled(&mut conn, issue.id, 1).await.unwrap();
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
    let job = jobs::insert(&mut conn, &new_job(&issue)).await.unwrap();
    let other = jobs::insert(&mut conn, &new_job(&issue)).await.unwrap();
    assert_eq!(job.state, JobState::Queued);

    let leased = jobs::lease(&mut conn, job.id, "w1", at(60)).await.unwrap();
    assert_eq!(
        (leased.job, leased.issue_before, leased.issue),
        (JobState::Leased, IssueState::Queued, IssueState::Leased)
    );

    // Un segundo lease sobre el mismo issue lo rechaza el dominio (issue ya `leased`).
    let err = jobs::lease(&mut conn, other.id, "w2", at(60))
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::IssueTransition(_)), "{err}");
    let untouched = jobs::get(&mut conn, other.id).await.unwrap().unwrap();
    assert_eq!(untouched.state, JobState::Queued);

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
    let job = jobs::insert(&mut conn, &new_job(&issue)).await.unwrap();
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
    let job = jobs::insert(&mut conn, &new_job(&issue)).await.unwrap();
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
