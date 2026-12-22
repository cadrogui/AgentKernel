#![forbid(unsafe_code)]
//! E1-S2: cada fixture de `fixtures/github/` produce el `CanonicalEvent` de su snapshot en
//! `fixtures/github/snapshots/`. Para regenerarlos tras un cambio intencional:
//! `AK_UPDATE_SNAPSHOTS=1 cargo test -p ak-ingress --test github_normalize` y revisar el diff.

use std::path::{Path, PathBuf};

use ak_domain::{CanonicalEvent, CorrelationId, EventId, TenantId};
use ak_ingress::{EventContext, GithubError, SelfIdentity, normalize_github};
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/github")
}

fn identity() -> SelfIdentity {
    SelfIdentity::new(
        [
            "agentkernel-bot".to_string(),
            "agentkernel[bot]".to_string(),
        ],
        vec![777_777],
    )
}

fn ctx() -> EventContext {
    EventContext {
        id: EventId::from_uuid(Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_0000_0001)),
        tenant: TenantId::INTERNAL,
        correlation_id: CorrelationId::from_uuid(Uuid::from_u128(
            0x0192_0000_0000_7000_8000_0000_0000_0002,
        )),
        received_at: DateTime::<Utc>::from_timestamp(1_791_460_800, 0).unwrap(),
    }
}

fn normalize(name: &str) -> Option<CanonicalEvent> {
    let body = std::fs::read(fixtures().join(format!("{name}.json"))).unwrap();
    let event_name = name.split('.').next().unwrap();
    normalize_github(
        event_name,
        &format!("delivery-{name}"),
        &body,
        &identity(),
        &ctx(),
    )
    .unwrap()
}

fn event(name: &str) -> CanonicalEvent {
    normalize(name).unwrap_or_else(|| panic!("{name} no produjo evento"))
}

#[test]
fn every_fixture_matches_its_snapshot() {
    let update = std::env::var_os("AK_UPDATE_SNAPSHOTS").is_some();
    let snapshots = fixtures().join("snapshots");
    let mut names: Vec<String> = std::fs::read_dir(fixtures())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| p.file_stem().unwrap().to_str().unwrap().to_string())
        .collect();
    names.sort();
    assert!(names.len() >= 10, "faltan fixtures: {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let actual = serde_json::to_value(normalize(name)).unwrap();
        let path = snapshots.join(format!("{name}.json"));
        if update {
            std::fs::create_dir_all(&snapshots).unwrap();
            let text = serde_json::to_string_pretty(&actual).unwrap() + "\n";
            std::fs::write(&path, text).unwrap();
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            missing.push(name.clone());
            continue;
        };
        let expected: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(actual, expected, "snapshot de {name} distinto");
    }
    assert!(
        missing.is_empty(),
        "sin snapshot (AK_UPDATE_SNAPSHOTS=1): {missing:?}"
    );
}

#[test]
fn subject_has_repo_and_pr() {
    for name in [
        "pull_request.opened",
        "pull_request_review.submitted",
        "issue_comment.created_on_pr",
        "check_suite.completed_failure",
        "check_run.completed_failure",
        "workflow_run.completed_failure",
    ] {
        let e = event(name);
        assert_eq!(e.subject.repo.as_deref(), Some("acme/api"), "{name}");
        assert_eq!(e.subject.pr, Some(42), "{name}");
    }
    let issue = event("issues.opened");
    assert_eq!(issue.subject.issue, Some(7));
    assert_eq!(issue.subject.pr, None);
    assert_eq!(
        event("push.by_agent").subject.repo.as_deref(),
        Some("acme/api")
    );
    assert_eq!(
        event("deployment_status.failure").subject.env.as_deref(),
        Some("production")
    );
}

#[test]
fn kinds() {
    for (name, kind) in [
        ("pull_request.opened", "pr.opened"),
        ("pull_request.closed_merged_by_human", "pr.closed"),
        ("pull_request_review.submitted", "pr_review.submitted"),
        ("issue_comment.created_on_pr", "pr_comment.created"),
        ("issues.opened", "issue.opened"),
        ("push.by_agent", "push"),
        ("check_suite.completed_failure", "check_suite.completed"),
        ("check_run.completed_failure", "check_run.completed"),
        ("workflow_run.completed_failure", "workflow_run.completed"),
        ("deployment_status.failure", "deployment_status.failure"),
        ("star.created", "star.created"),
    ] {
        assert_eq!(event(name).kind.as_str(), kind, "{name}");
    }
    assert!(normalize("ping").is_none());
}

#[test]
fn dedupe_key_is_the_delivery_and_raw_ref_the_body_hash() {
    let e = event("pull_request.opened");
    assert_eq!(
        e.dedupe_key.as_str(),
        "github:delivery:delivery-pull_request.opened"
    );
    assert!(e.raw_ref.as_str().starts_with("sha256:"));
    assert_eq!(e.id, ctx().id);
    assert_eq!(e.correlation_id, ctx().correlation_id);
}

#[test]
fn platform_actions_are_marked_self() {
    for name in [
        "pull_request.opened_by_agent",
        "issue_comment.created_by_agent",
        "push.by_agent",
    ] {
        assert!(event(name).subject.self_actor, "{name}");
    }
    for name in [
        "pull_request.opened",
        "pull_request.closed_merged_by_human",
        "pull_request_review.submitted",
        "issue_comment.created_on_pr",
        "issues.opened",
        "deployment_status.failure",
    ] {
        assert!(!event(name).subject.self_actor, "{name}");
    }
}

#[test]
fn ci_results_on_agent_work_are_external() {
    // El push fue del agente (sender), pero el CI rojo es justo lo que debe despertarlo.
    for name in [
        "check_suite.completed_failure",
        "check_run.completed_failure",
        "workflow_run.completed_failure",
    ] {
        let e = event(name);
        assert!(!e.subject.self_actor, "{name}");
        assert_eq!(e.payload["sender"], "agentkernel[bot]", "{name}");
    }
}

#[test]
fn self_identity_by_app_id_alone() {
    let body = std::fs::read(fixtures().join("issue_comment.created_by_agent.json")).unwrap();
    let only_app = SelfIdentity::new([], vec![777_777]);
    let e = normalize_github("issue_comment", "d-1", &body, &only_app, &ctx())
        .unwrap()
        .unwrap();
    assert!(e.subject.self_actor);
    let nobody = SelfIdentity::new(["otro-bot".to_string()], vec![1]);
    let e = normalize_github("issue_comment", "d-1", &body, &nobody, &ctx())
        .unwrap()
        .unwrap();
    assert!(!e.subject.self_actor);
}

#[test]
fn failed_checks_carry_urls_and_never_the_log() {
    let run = event("check_run.completed_failure");
    assert_eq!(run.payload["failed"], true);
    assert_eq!(run.payload["conclusion"], "failure");
    assert_eq!(run.payload["name"], "test (ubuntu-latest)");
    assert_eq!(
        run.payload["html_url"],
        "https://github.com/acme/api/actions/runs/33000000001/job/32000000001"
    );
    assert_eq!(run.payload["output_title"], "1 test falló");
    assert_eq!(run.payload["check_suite_id"], 31_000_000_001_u64);

    let suite = event("check_suite.completed_failure");
    assert_eq!(suite.payload["failed"], true);
    assert_eq!(
        suite.payload["checks_url"],
        "https://github.com/acme/api/commit/9c3f1a7e2b4d5c6e7f8091a2b3c4d5e6f7a8b9c0/checks"
    );

    let workflow = event("workflow_run.completed_failure");
    assert_eq!(workflow.payload["failed"], true);
    assert_eq!(
        workflow.payload["html_url"],
        "https://github.com/acme/api/actions/runs/33000000001"
    );

    for e in [run, suite, workflow] {
        let text = e.payload.to_string();
        for needle in [
            "LOG COMPLETO",
            "thread panicked",
            "logs_url",
            "/logs",
            "summary",
        ] {
            assert!(
                !text.contains(needle),
                "{} contiene {needle:?}: {text}",
                e.kind.as_str()
            );
        }
        assert!(
            text.len() < 1500,
            "{} payload de {} bytes",
            e.kind.as_str(),
            text.len()
        );
    }
}

#[test]
fn long_texts_are_truncated() {
    let e = event("issues.opened");
    assert_eq!(e.payload["body_truncated"], true);
    assert_eq!(e.payload["body"].as_str().unwrap().chars().count(), 2000);
    assert_eq!(e.payload["labels"], serde_json::json!(["bug"]));
    let push = event("push.by_agent");
    assert_eq!(
        push.payload["head_commit"]["message"],
        "test: cubrir reintento agotado"
    );
    assert_eq!(push.payload["commit_count"], 1);
    assert_eq!(
        push.occurred_at,
        DateTime::parse_from_rfc3339("2026-10-06T13:44:00Z").unwrap()
    );
}

#[test]
fn invalid_headers_or_body_are_errors() {
    let body = std::fs::read(fixtures().join("pull_request.opened.json")).unwrap();
    let id = identity();
    assert!(matches!(
        normalize_github("Pull-Request", "d", &body, &id, &ctx()),
        Err(GithubError::InvalidEventName(_))
    ));
    assert!(matches!(
        normalize_github("pull_request", "d 1", &body, &id, &ctx()),
        Err(GithubError::InvalidDelivery)
    ));
    assert!(matches!(
        normalize_github("pull_request", "d", b"{\"action\":\"opened\"}", &id, &ctx()),
        Err(GithubError::Malformed { .. })
    ));
    assert!(matches!(
        normalize_github("push", "d", b"no es json", &id, &ctx()),
        Err(GithubError::Malformed { .. })
    ));
}

#[test]
fn self_actor_is_never_copied_from_the_payload() {
    let mut body: Value = serde_json::from_slice(
        &std::fs::read(fixtures().join("pull_request.opened.json")).unwrap(),
    )
    .unwrap();
    body["actor"] = Value::from("self");
    body["self_actor"] = Value::from(true);
    body["pull_request"]["actor"] = Value::from("self");
    body["sender"]["self_actor"] = Value::from(true);
    let body = serde_json::to_vec(&body).unwrap();
    let e = normalize_github("pull_request", "d-forged", &body, &identity(), &ctx())
        .unwrap()
        .unwrap();
    assert!(!e.subject.self_actor);
    assert!(
        serde_json::to_value(&e.subject)
            .unwrap()
            .get("self_actor")
            .is_none()
    );
}

#[test]
fn ci_events_ignore_pull_requests_from_other_base_repos() {
    for (event_name, fixture_name, container) in [
        (
            "check_suite",
            "check_suite.completed_failure.json",
            "check_suite",
        ),
        ("check_run", "check_run.completed_failure.json", "check_run"),
        (
            "workflow_run",
            "workflow_run.completed_failure.json",
            "workflow_run",
        ),
    ] {
        let base: Value =
            serde_json::from_slice(&std::fs::read(fixtures().join(fixture_name)).unwrap()).unwrap();

        // PR cuyo `base.repo.id` pertenece a otro repositorio → se descarta.
        let mut other_base = base.clone();
        other_base[container]["pull_requests"][0]["base"]["repo"]["id"] =
            serde_json::json!(999_999_999_u64);
        let e = normalize_github(
            event_name,
            "d-other-base",
            &serde_json::to_vec(&other_base).unwrap(),
            &identity(),
            &ctx(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(e.subject.pr, None, "{event_name} con otro base.repo.id");
        assert_eq!(
            e.payload["pull_requests"],
            serde_json::json!([]),
            "{event_name}"
        );

        // Sin `base.repo.id` → no cuenta (falla cerrado).
        let mut missing_base = base.clone();
        missing_base[container]["pull_requests"][0]
            .as_object_mut()
            .unwrap()
            .remove("base");
        let e = normalize_github(
            event_name,
            "d-missing-base",
            &serde_json::to_vec(&missing_base).unwrap(),
            &identity(),
            &ctx(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(e.subject.pr, None, "{event_name} sin base");
        assert_eq!(
            e.payload["pull_requests"],
            serde_json::json!([]),
            "{event_name}"
        );

        // Lista mixta: el primero de otro repo y el segundo del mismo repo → conserva solo el segundo.
        let mut mixed = base.clone();
        let mut foreign = mixed[container]["pull_requests"][0].clone();
        foreign["number"] = serde_json::json!(77);
        foreign["base"]["repo"]["id"] = serde_json::json!(999_999_999_u64);
        let local = mixed[container]["pull_requests"][0].clone();
        mixed[container]["pull_requests"] = serde_json::json!([foreign, local]);
        let e = normalize_github(
            event_name,
            "d-mixed",
            &serde_json::to_vec(&mixed).unwrap(),
            &identity(),
            &ctx(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(e.subject.pr, Some(42), "{event_name} mixto");
        assert_eq!(
            e.payload["pull_requests"],
            serde_json::json!([42]),
            "{event_name}"
        );
    }
}
