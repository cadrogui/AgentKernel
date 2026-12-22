#![forbid(unsafe_code)]
//! Repositorios de issues, jobs y runs: el dominio valida, el store persiste.

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueEvent,
    IssueState, JobEvent, JobState, RawRef, RiskClass, RunEvent, RunState, Subject, TenantId,
};
use ak_store::issues::BlockReason;
use ak_store::issues::{self, NewIssue, RequeueReason};
use ak_store::jobs::{self, NewJob};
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
            max_attempts: 3,
            max_pending_reentries: 3,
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

/// Re-QA (b): el tope de `issues.attempts` lo impone el repositorio. 50 vueltas de
/// `RecoverableFailure` por la API pública terminan en `failed` al llegar a `max_attempts`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repository_caps_attempts_for_any_caller(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let mut loops = 0;
    for _ in 0..50 {
        issues::apply(&mut conn, issue.id, IssueEvent::Lease)
            .await
            .unwrap();
        issues::apply(&mut conn, issue.id, IssueEvent::RunFinished)
            .await
            .unwrap();
        loops += 1;
        let state = issues::apply(&mut conn, issue.id, IssueEvent::RecoverableFailure)
            .await
            .unwrap();
        if state == IssueState::Failed {
            break;
        }
        assert_eq!(state, IssueState::Queued);
    }
    let stored = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(loops, 3);
    assert_eq!((stored.state, stored.attempts), (IssueState::Failed, 3));

    // Red de la base: ni un UPDATE directo pasa el tope.
    let err = sqlx::query("UPDATE issues SET attempts = max_attempts + 1 WHERE id = $1")
        .bind(issue.id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("23514"), "{err}");
}

/// Re-QA (a), capa del store: `PendingEvents` pasado el tope se aplica como
/// `PendingEventsExhausted`: `blocked` con motivo explícito y un evento `issue.blocked`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repository_caps_pending_event_reentries(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let mut states = Vec::new();
    for _ in 0..10 {
        issues::apply(&mut conn, issue.id, IssueEvent::Lease)
            .await
            .unwrap();
        issues::apply(&mut conn, issue.id, IssueEvent::RunFinished)
            .await
            .unwrap();
        let state = issues::apply(&mut conn, issue.id, IssueEvent::PendingEvents)
            .await
            .unwrap();
        states.push(state);
        if state == IssueState::Blocked {
            break;
        }
    }
    assert_eq!(
        states,
        [
            IssueState::Queued,
            IssueState::Queued,
            IssueState::Queued,
            IssueState::Blocked
        ]
    );
    let stored = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(stored.block_reason, Some(BlockReason::PendingEventsLimit));
    assert_eq!(stored.pending_reentries, 3);
    let blocked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'issue.blocked'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(blocked, 1);

    // Un humano reabre: el contador y el motivo se reinician.
    let err = issues::apply(&mut conn, issue.id, IssueEvent::Reopen)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    issues::reopen(&mut conn, issue.id, &HumanId::new("ana"))
        .await
        .unwrap();
    let reopened = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!(
        (reopened.pending_reentries, reopened.block_reason),
        (0, None)
    );
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

/// Re-QA (b): conectada como `agentkernel_app`, la aplicación no puede desactivar sus topes
/// ni sacar un issue de `blocked` sin pasar por la reapertura humana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_disable_its_own_caps(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    for event in [
        IssueEvent::MarkActionable,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::RecoverableFailure,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::PendingEvents,
    ] {
        issues::apply(&mut conn, issue.id, event).await.unwrap();
    }
    let before = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!((before.attempts, before.pending_reentries), (1, 1));

    let cases = [
        ("UPDATE issues SET max_attempts = 20 WHERE id = $1", "42501"),
        (
            "UPDATE issues SET max_pending_reentries = 20 WHERE id = $1",
            "42501",
        ),
        ("UPDATE issues SET title = 'otro' WHERE id = $1", "42501"),
        ("UPDATE issues SET attempts = 0 WHERE id = $1", "23514"),
        (
            "UPDATE issues SET pending_reentries = 0 WHERE id = $1",
            "23514",
        ),
        (
            "UPDATE issues SET last_event_seq = 0 WHERE id = $1",
            "23514",
        ),
        ("UPDATE issues SET state = 'done' WHERE id = $1", "23514"),
    ];
    for (statement, code) in cases {
        let err = sqlx::query(statement)
            .bind(issue.id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{statement}: {err}");
    }

    // Bloqueado por el tope de reentradas: ni un UPDATE ni `apply(Reopen)` lo reabren.
    for event in [
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::PendingEvents,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::PendingEvents,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::PendingEvents,
    ] {
        issues::apply(&mut conn, issue.id, event).await.unwrap();
    }
    assert_eq!(
        issues::get(&mut conn, issue.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Blocked
    );
    let err = sqlx::query(
        "UPDATE issues SET state = 'queued', block_reason = NULL, pending_reentries = 0
         WHERE id = $1",
    )
    .bind(issue.id.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    // La firma con un humano a elección es solo del dueño (ADR-0024): la app reabre probando
    // una key con `reopen_issue_with_key`.
    for statement in [
        "SELECT reopen_issue($1, '')",
        "SELECT reopen_issue($1, 'ana')",
    ] {
        let err = sqlx::query(statement)
            .bind(issue.id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    }

    let after = issues::get(&mut conn, issue.id).await.unwrap().unwrap();
    assert_eq!((after.max_attempts, after.max_pending_reentries), (3, 3));
    assert_eq!((after.attempts, after.pending_reentries), (1, 3));

    // La reapertura humana (aquí, la del dueño) sí pasa, y queda en el log.
    let mut owner = pool.acquire().await.unwrap();
    let err = sqlx::query("SELECT reopen_issue($1, '')")
        .bind(issue.id.as_uuid())
        .execute(&mut *owner)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("22023"), "{err}");
    issues::reopen(&mut owner, issue.id, &HumanId::new("ana"))
        .await
        .unwrap();
    let human: String =
        sqlx::query_scalar("SELECT payload->>'human' FROM events WHERE kind = 'issue.reopened'")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(human, "ana");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unreasonable_caps_are_rejected_at_creation(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
    for (max_attempts, max_pending_reentries) in [(21, 3), (3, 21), (0, 3)] {
        let err = issues::create(
            &mut conn,
            &NewIssue {
                tenant_id: TenantId::from_uuid(Uuid::new_v4()),
                objective_id: None,
                title: "x".into(),
                body: String::new(),
                priority: 0,
                risk_class: RiskClass::R0,
                fingerprint: None,
                role: "coder".into(),
                correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
                created_from_event: None,
                max_attempts,
                max_pending_reentries,
            },
        )
        .await
        .unwrap_err();
        let StoreError::Db(db) = &err else {
            panic!("{err}");
        };
        assert_eq!(sqlstate(db).as_deref(), Some("23514"), "{err}");
    }
}

/// La lista de aristas del trigger (`issue_state_edge_allowed`) coincide con `ak-domain`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn sql_issue_edges_match_the_domain(pool: PgPool) {
    use ak_domain::StateMachine;
    const STATES: [IssueState; 12] = [
        IssueState::Open,
        IssueState::Queued,
        IssueState::Leased,
        IssueState::Verifying,
        IssueState::WaitingApproval,
        IssueState::Blocked,
        IssueState::Paused,
        IssueState::Merging,
        IssueState::AwaitingTool,
        IssueState::AwaitingPr,
        IssueState::Done,
        IssueState::Failed,
    ];
    const EVENTS: [IssueEvent; 26] = [
        IssueEvent::MarkActionable,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::ReleaseLease,
        IssueEvent::RequestApproval,
        IssueEvent::ApprovalGranted,
        IssueEvent::ApprovalDenied,
        IssueEvent::VerificationPassed,
        IssueEvent::RecoverableFailure,
        IssueEvent::AttemptsExhausted,
        IssueEvent::PendingEvents,
        IssueEvent::PendingEventsExhausted,
        IssueEvent::Pause,
        IssueEvent::Reset,
        IssueEvent::Reopen,
        IssueEvent::Block,
        IssueEvent::MergeRequested,
        IssueEvent::MergeConfirmed,
        IssueEvent::MergeBlocked,
        IssueEvent::RequestTool,
        IssueEvent::ToolReturned,
        IssueEvent::PrPublished,
        IssueEvent::PrMerged,
        IssueEvent::PrClosed,
        IssueEvent::PrReviewRequested,
        IssueEvent::PrReviewLimitExhausted,
    ];
    let name = |s: IssueState| {
        serde_json::to_value(s)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    for from in STATES {
        for to in STATES {
            let domain = EVENTS.iter().any(|&e| from.apply(e) == Ok(to));
            let sql: bool = sqlx::query_scalar(
                "SELECT issue_state_edge_allowed($1::issue_state, $2::issue_state)",
            )
            .bind(name(from))
            .bind(name(to))
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(sql, domain, "{from:?} -> {to:?}");
        }
    }
}

/// Re-QA (c): `ledger_entries` enlazado a `runs`; la aplicación solo lee e inserta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_can_only_append_ledger_entries_for_real_runs(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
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

    let insert = "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, price_version)
         VALUES ($1, $2, 'coder', 'cli', 'anthropic', 'm', 10, 0, 'none', 0, 5, 20, 7, 'v1')";
    sqlx::query(insert)
        .bind(issue.tenant_id.as_uuid())
        .bind(run.id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap();

    let err = sqlx::query(insert)
        .bind(issue.tenant_id.as_uuid())
        .bind(Uuid::new_v4())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23503"), "{err}");

    for statement in [
        "UPDATE ledger_entries SET output_tokens = 0",
        "DELETE FROM ledger_entries",
        "TRUNCATE ledger_entries",
    ] {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM ledger_entries")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

/// Re-QA ronda 4: conectada como `agentkernel_app`, la aplicación no puede insertar un issue
/// con historia (clonar uno bloqueado como ya reencolado, o con intentos gastados).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_insert_an_issue_with_history(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
    let base = "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id";
    let cases = [
        ", state) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 'queued')",
        ", state) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 'leased')",
        ", state, block_reason) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', \
            gen_random_uuid(), 'blocked', 'human_cancel')",
        ", attempts) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 2)",
        ", pending_reentries) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 1)",
        ", last_event_seq, handled_seq) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', \
            gen_random_uuid(), 3, 3)",
        ", last_event_seq) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 9)",
        ", requeue_reason) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), \
            'reopen')",
        ", max_attempts) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 21)",
        ", max_pending_reentries) VALUES (gen_random_uuid(), 'x', 'R1', 'coder', \
            gen_random_uuid(), 21)",
    ];
    for tail in cases {
        let statement = format!("{base}{tail}");
        let err = sqlx::query(&statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "{statement}: {err}"
        );
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM issues")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(count, 0);

    // El camino normal sigue andando: nace `open` con el seq del evento de origen.
    let issue = new_issue(&mut conn, TenantId::from_uuid(Uuid::new_v4())).await;
    assert_eq!(
        (
            issue.state,
            issue.attempts,
            issue.last_event_seq,
            issue.handled_seq
        ),
        (IssueState::Open, 0, 1, 0)
    );
}
