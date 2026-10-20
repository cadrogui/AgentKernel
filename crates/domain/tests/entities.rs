use ak_domain::{
    Approval, ApprovalError, ApprovalEvent, ApprovalId, ApprovalState, ArtifactHash, CacheTtl,
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId,
    InvalidTransition, Issue, IssueEvent, IssueId, IssueState, Job, JobEvent, JobId, JobState,
    Procedure, ProcedureId, ProcedureState, RawRef, RiskClass, Run, RunId, RunState, Subject,
    TenantId, Usage,
};
use serde_json::json;
use uuid::Uuid;

fn uuid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

fn issue_in(state_path: &[IssueEvent]) -> Issue {
    let mut issue = Issue::new(
        IssueId::from_uuid(uuid(1)),
        TenantId::from_uuid(uuid(2)),
        RiskClass::R1,
    );
    for &event in state_path {
        issue.apply(event).unwrap();
    }
    issue
}

fn approval(hash: &str) -> Approval {
    Approval::new(
        ApprovalId::from_uuid(uuid(3)),
        RunId::from_uuid(uuid(4)),
        ArtifactHash::new(hash),
    )
}

#[test]
fn lease_on_done_issue_fails_and_keeps_state() {
    let mut issue = issue_in(&[
        IssueEvent::MarkActionable,
        IssueEvent::Lease,
        IssueEvent::RunFinished,
        IssueEvent::VerificationPassed,
    ]);
    assert_eq!(issue.state(), IssueState::Done);
    let before = issue.clone();

    let err = issue.lease().unwrap_err();

    assert_eq!(
        err,
        InvalidTransition {
            from: IssueState::Done,
            event: IssueEvent::Lease
        }
    );
    assert_eq!(issue, before);
}

#[test]
fn lease_on_queued_issue_succeeds() {
    let mut issue = issue_in(&[IssueEvent::MarkActionable]);
    assert_eq!(issue.lease(), Ok(IssueState::Leased));
}

#[test]
fn approval_superseded_when_hash_changes_while_requested() {
    let mut approval = approval("aaa");
    assert_eq!(
        approval.evaluate(&ArtifactHash::new("bbb")),
        ApprovalState::Superseded
    );
}

#[test]
fn approval_superseded_when_hash_changes_after_approved() {
    let mut approval = approval("aaa");
    approval
        .approve(HumanId::new("U123"), &ArtifactHash::new("aaa"))
        .unwrap();
    // Aprobada sin entregar a una corrida todavía no autoriza credenciales (ADR-0062).
    assert!(!approval.authorizes(&ArtifactHash::new("aaa")));

    assert_eq!(
        approval.evaluate(&ArtifactHash::new("bbb")),
        ApprovalState::Superseded
    );
    assert!(!approval.authorizes(&ArtifactHash::new("aaa")));
    assert!(!approval.authorizes(&ArtifactHash::new("bbb")));
}

#[test]
fn approval_is_single_use() {
    let mut approval = approval("aaa");
    approval
        .approve(HumanId::new("U123"), &ArtifactHash::new("aaa"))
        .unwrap();
    assert_eq!(approval.consume(), Ok(ApprovalState::Consumed));
    assert!(approval.authorizes(&ArtifactHash::new("aaa")));
    assert!(!approval.authorizes(&ArtifactHash::new("bbb")));
    // Terminal: ni se vuelve a entregar ni la reemplaza un hash nuevo.
    assert!(approval.consume().is_err());
    assert_eq!(
        approval.evaluate(&ArtifactHash::new("bbb")),
        ApprovalState::Consumed
    );
}

#[test]
fn approval_unchanged_when_hash_is_the_same() {
    let mut approval = approval("aaa");
    assert_eq!(
        approval.evaluate(&ArtifactHash::new("aaa")),
        ApprovalState::Requested
    );
}

#[test]
fn terminal_approval_ignores_hash_change() {
    let mut approval = approval("aaa");
    approval.expire().unwrap();
    assert_eq!(
        approval.evaluate(&ArtifactHash::new("bbb")),
        ApprovalState::Expired
    );
}

#[test]
fn approve_with_other_hash_is_rejected_and_keeps_state() {
    let mut approval = approval("aaa");
    let before = approval.clone();
    let err = approval
        .approve(HumanId::new("U123"), &ArtifactHash::new("bbb"))
        .unwrap_err();
    assert!(matches!(err, ApprovalError::HashMismatch { .. }));
    assert_eq!(approval, before);
}

#[test]
fn expired_approval_cannot_be_approved_later() {
    let mut approval = approval("aaa");
    approval.expire().unwrap();
    let err = approval
        .approve(HumanId::new("U123"), &ArtifactHash::new("aaa"))
        .unwrap_err();
    assert_eq!(
        err,
        ApprovalError::InvalidTransition(InvalidTransition {
            from: ApprovalState::Expired,
            event: ApprovalEvent::Approve
        })
    );
    assert_eq!(approval.decided_by(), None);
}

#[test]
fn timeout_is_a_rejection_for_the_issue() {
    assert_eq!(
        ApprovalState::Expired.issue_event(),
        ApprovalState::Rejected.issue_event()
    );
    assert_eq!(
        ApprovalState::Expired.issue_event(),
        Some(IssueEvent::ApprovalDenied)
    );
    assert_eq!(
        ApprovalState::Approved.issue_event(),
        Some(IssueEvent::ApprovalGranted)
    );
}

#[test]
fn approval_records_the_human() {
    let mut approval = approval("aaa");
    approval.reject(HumanId::new("U9")).unwrap();
    assert_eq!(approval.state(), ApprovalState::Rejected);
    assert_eq!(approval.decided_by(), Some(&HumanId::new("U9")));
}

#[test]
fn expired_lease_requeues_job_and_counts_attempt() {
    let mut job = Job::new(JobId::from_uuid(uuid(5)), IssueId::from_uuid(uuid(1)));
    job.apply(JobEvent::Lease).unwrap();
    assert_eq!(job.apply(JobEvent::ExpireLease), Ok(JobState::Queued));
    assert_eq!(job.attempts(), 1);

    assert!(job.apply(JobEvent::ExpireLease).is_err());
    assert_eq!(job.attempts(), 1);
}

#[test]
fn run_and_procedure_start_in_initial_state() {
    let run = Run::new(
        RunId::from_uuid(uuid(4)),
        JobId::from_uuid(uuid(5)),
        IssueId::from_uuid(uuid(1)),
    );
    assert_eq!(run.state(), RunState::Starting);
    let procedure = Procedure::new(ProcedureId::from_uuid(uuid(6)), "rollback-deploy");
    assert_eq!(procedure.state(), ProcedureState::Candidate);
}

#[test]
fn only_r3_requires_human_approval() {
    assert!(RiskClass::R3.requires_human_approval());
    assert!(!RiskClass::R2.requires_human_approval());
    assert!(RiskClass::R0 < RiskClass::R3);
}

// Serialización estable: estos strings son los que guarda Postgres y ven las APIs.

#[test]
fn states_serialize_as_snake_case() {
    let cases = [
        (
            serde_json::to_value(IssueState::WaitingApproval).unwrap(),
            "waiting_approval",
        ),
        (
            serde_json::to_value(JobState::Cancelled).unwrap(),
            "cancelled",
        ),
        (
            serde_json::to_value(RunState::AbortedBudget).unwrap(),
            "aborted_budget",
        ),
        (
            serde_json::to_value(RunState::AwaitingTool).unwrap(),
            "awaiting_tool",
        ),
        (
            serde_json::to_value(ApprovalState::Superseded).unwrap(),
            "superseded",
        ),
        (
            serde_json::to_value(ProcedureState::Promoted).unwrap(),
            "promoted",
        ),
        (serde_json::to_value(RiskClass::R3).unwrap(), "R3"),
        (serde_json::to_value(CacheTtl::FiveMinutes).unwrap(), "5m"),
        (serde_json::to_value(CacheTtl::OneHour).unwrap(), "1h"),
        (serde_json::to_value(CacheTtl::None).unwrap(), "none"),
        (
            serde_json::to_value(EventSource::Alertmanager).unwrap(),
            "alertmanager",
        ),
    ];
    for (got, want) in cases {
        assert_eq!(got, json!(want));
    }
}

#[test]
fn issue_serializes_with_stable_shape() {
    let issue = issue_in(&[IssueEvent::MarkActionable]);
    let value = serde_json::to_value(&issue).unwrap();
    assert_eq!(
        value,
        json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "tenant_id": "00000000-0000-0000-0000-000000000002",
            "risk_class": "R1",
            "state": "queued",
        })
    );
    let back: Issue = serde_json::from_value(value).unwrap();
    assert_eq!(back, issue);
}

#[test]
fn canonical_event_roundtrip() {
    let value = json!({
        "id": "00000000-0000-0000-0000-00000000000a",
        "tenant_id": "00000000-0000-0000-0000-000000000002",
        "source": "github",
        "kind": "pr.opened",
        "dedupe_key": "github:delivery:42",
        "correlation_id": "00000000-0000-0000-0000-00000000000b",
        "occurred_at": "2026-10-05T12:00:00Z",
        "subject": { "repo": "acme/api", "pr": 7 },
        "payload": { "title": "fix" },
        "raw_ref": "s3://raw/42.json",
    });
    let event: CanonicalEvent = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(event.id, EventId::from_uuid(uuid(10)));
    assert_eq!(event.correlation_id, CorrelationId::from_uuid(uuid(11)));
    assert_eq!(event.source, EventSource::Github);
    assert_eq!(event.kind, EventKind::new("pr.opened"));
    assert_eq!(event.dedupe_key, DedupeKey::new("github:delivery:42"));
    assert_eq!(event.raw_ref, RawRef::new("s3://raw/42.json"));
    assert_eq!(
        event.subject,
        Subject {
            repo: Some("acme/api".into()),
            pr: Some(7),
            ..Subject::default()
        }
    );
    assert_eq!(serde_json::to_value(&event).unwrap(), value);
}

#[test]
fn usage_roundtrip() {
    let usage = Usage {
        input_tokens: 1200,
        cache_write_tokens: 3000,
        cache_write_ttl: CacheTtl::OneHour,
        cache_read_tokens: 50_000,
        output_tokens: 400,
        provider_cost_micros: None,
    };
    let value = serde_json::to_value(usage).unwrap();
    assert_eq!(value["cache_write_ttl"], json!("1h"));
    assert_eq!(serde_json::from_value::<Usage>(value).unwrap(), usage);
}
