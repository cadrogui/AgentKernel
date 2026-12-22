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
        "pull_request_review_comment.created",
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
        (
            "pull_request_review_comment.created",
            "pr_review_comment.created",
        ),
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
        "pull_request_review_comment.created",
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

fn fixture_json(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixtures().join(format!("{name}.json"))).unwrap())
        .unwrap()
}

fn normalize_value(event_name: &str, body: &Value) -> CanonicalEvent {
    normalize_github(
        event_name,
        "d-custom",
        &serde_json::to_vec(body).unwrap(),
        &identity(),
        &ctx(),
    )
    .unwrap()
    .unwrap()
}

#[test]
fn author_trust_covers_associations_bots_and_ignores_parent_association() {
    let cases = [
        (
            "pull_request_review",
            "pull_request_review.submitted",
            "review",
            "pull_request",
        ),
        (
            "issue_comment",
            "issue_comment.created_on_pr",
            "comment",
            "issue",
        ),
        (
            "pull_request_review_comment",
            "pull_request_review_comment.created",
            "comment",
            "pull_request",
        ),
    ];

    for (event_name, fixture_name, container, parent) in cases {
        let base = fixture_json(fixture_name);

        // Asociaciones de confianza con cuenta humana → author_trusted = true.
        for assoc in ["OWNER", "MEMBER", "COLLABORATOR"] {
            let mut body = base.clone();
            body[container]["user"]["type"] = serde_json::json!("User");
            body[container]["user"]["login"] = serde_json::json!("ana");
            body[container]["author_association"] = serde_json::json!(assoc);
            let e = normalize_value(event_name, &body);
            assert_eq!(
                e.payload["author_association"], assoc,
                "{event_name} {assoc}"
            );
            assert_eq!(e.payload["author_trusted"], true, "{event_name} {assoc}");
        }

        // Asociaciones externas o desconocidas → author_trusted = false, incluso si el PR/issue
        // padre tiene asociación OWNER.
        for assoc in [
            "NONE",
            "CONTRIBUTOR",
            "FIRST_TIME_CONTRIBUTOR",
            "DESCONOCIDA",
        ] {
            let mut body = base.clone();
            body[parent]["author_association"] = serde_json::json!("OWNER");
            body[container]["user"]["type"] = serde_json::json!("User");
            body[container]["user"]["login"] = serde_json::json!("externo");
            body[container]["author_association"] = serde_json::json!(assoc);
            let e = normalize_value(event_name, &body);
            assert_eq!(
                e.payload["author_association"], assoc,
                "{event_name} {assoc}"
            );
            assert_eq!(e.payload["author_trusted"], false, "{event_name} {assoc}");
        }

        // Asociación ausente → null y false (falla cerrado).
        let mut missing = base.clone();
        missing[parent]["author_association"] = serde_json::json!("OWNER");
        missing[container]
            .as_object_mut()
            .unwrap()
            .remove("author_association");
        let e = normalize_value(event_name, &missing);
        assert_eq!(
            e.payload["author_association"],
            Value::Null,
            "{event_name} ausente"
        );
        assert_eq!(e.payload["author_trusted"], false, "{event_name} ausente");

        // Bot por tipo de cuenta con asociación MEMBER → nunca confiable.
        let mut bot_type = base.clone();
        bot_type[container]["user"]["type"] = serde_json::json!("Bot");
        bot_type[container]["user"]["login"] = serde_json::json!("dependabot");
        bot_type[container]["author_association"] = serde_json::json!("MEMBER");
        let e = normalize_value(event_name, &bot_type);
        assert_eq!(
            e.payload["author_association"], "MEMBER",
            "{event_name} bot type"
        );
        assert_eq!(e.payload["author_trusted"], false, "{event_name} bot type");

        // Bot por sufijo [bot] aunque el tipo sea User y la asociación OWNER → nunca confiable.
        let mut bot_suffix = base.clone();
        bot_suffix[container]["user"]["type"] = serde_json::json!("User");
        bot_suffix[container]["user"]["login"] = serde_json::json!("ci-helper[bot]");
        bot_suffix[container]["author_association"] = serde_json::json!("OWNER");
        let e = normalize_value(event_name, &bot_suffix);
        assert_eq!(
            e.payload["author_trusted"], false,
            "{event_name} bot suffix"
        );
    }

    // Comentario sobre un issue (no PR): no emite author_trusted ni author_association.
    let mut on_issue = fixture_json("issue_comment.created_on_pr");
    on_issue["issue"]
        .as_object_mut()
        .unwrap()
        .remove("pull_request");
    let e = normalize_value("issue_comment", &on_issue);
    assert_eq!(e.kind.as_str(), "issue_comment.created");
    assert!(e.payload.get("author_trusted").is_none());
    assert!(e.payload.get("author_association").is_none());
}

#[test]
fn author_trusted_is_never_copied_from_webhook_body() {
    for (event_name, fixture_name, container) in [
        (
            "pull_request_review",
            "pull_request_review.submitted",
            "review",
        ),
        ("issue_comment", "issue_comment.created_on_pr", "comment"),
        (
            "pull_request_review_comment",
            "pull_request_review_comment.created",
            "comment",
        ),
    ] {
        let mut body = fixture_json(fixture_name);
        body["author_trusted"] = serde_json::json!(true);
        body[container]["author_trusted"] = serde_json::json!(true);
        body[container]["user"]["author_trusted"] = serde_json::json!(true);
        body[container]["author_association"] = serde_json::json!("NONE");
        let e = normalize_value(event_name, &body);
        assert_eq!(e.payload["author_trusted"], false, "{event_name}");
    }
}

#[test]
fn pull_request_review_emits_body_empty_flag() {
    let base = fixture_json("pull_request_review.submitted");

    let mut commented_with_body = base.clone();
    commented_with_body["review"]["state"] = serde_json::json!("commented");
    commented_with_body["review"]["body"] = serde_json::json!("Mirá el borde del timeout.");
    let e = normalize_value("pull_request_review", &commented_with_body);
    assert_eq!(e.payload["body_empty"], false);

    for empty in [
        Value::Null,
        serde_json::json!(""),
        serde_json::json!("  \n\t "),
    ] {
        let mut body = base.clone();
        body["review"]["state"] = serde_json::json!("commented");
        body["review"]["body"] = empty.clone();
        let e = normalize_value("pull_request_review", &body);
        assert_eq!(e.payload["body_empty"], true, "body={empty:?}");
    }
}

#[test]
fn pull_request_review_comment_normalizes_truncates_and_handles_other_actions() {
    let base = fixture_json("pull_request_review_comment.created");

    // Recorte de body (2000), diff_hunk (1000) y path (300) por caracteres, y fallback a original_line.
    let mut long = base.clone();
    long["comment"]["body"] = serde_json::json!("ñ".repeat(2500));
    long["comment"]["diff_hunk"] = serde_json::json!("á".repeat(1200));
    long["comment"]["path"] = serde_json::json!("a/".repeat(200));
    long["comment"]["line"] = Value::Null;
    long["comment"]["original_line"] = serde_json::json!(38);
    long["comment"]["in_reply_to_id"] = serde_json::json!(89_999_999);
    let e = normalize_value("pull_request_review_comment", &long);
    assert_eq!(e.kind.as_str(), "pr_review_comment.created");
    assert_eq!(e.subject.pr, Some(42));
    assert_eq!(e.payload["body"].as_str().unwrap().chars().count(), 2000);
    assert_eq!(e.payload["body_truncated"], true);
    assert_eq!(
        e.payload["diff_hunk"].as_str().unwrap().chars().count(),
        1000
    );
    assert_eq!(e.payload["diff_hunk_truncated"], true);
    assert_eq!(e.payload["path"].as_str().unwrap().chars().count(), 300);
    assert_eq!(e.payload["line"], 38);
    assert_eq!(e.payload["in_reply_to_id"], 89_999_999);

    // self_actor por performed_via_github_app aunque sender no sea propio.
    let mut by_app = base.clone();
    by_app["comment"]["performed_via_github_app"] = serde_json::json!({
        "id": 777_777,
        "slug": "agentkernel"
    });
    let e = normalize_value("pull_request_review_comment", &by_app);
    assert!(e.subject.self_actor);

    // Otras acciones: edited y deleted.
    for action in ["edited", "deleted"] {
        let mut other = base.clone();
        other["action"] = serde_json::json!(action);
        let e = normalize_value("pull_request_review_comment", &other);
        assert_eq!(e.kind.as_str(), format!("pr_review_comment.{action}"));
        assert_eq!(e.payload["action"], action);
    }
}

#[test]
fn author_trust_requires_explicit_human_user_account_type() {
    let cases = [
        (
            "pull_request_review",
            "pull_request_review.submitted",
            "review",
        ),
        ("issue_comment", "issue_comment.created_on_pr", "comment"),
        (
            "pull_request_review_comment",
            "pull_request_review_comment.created",
            "comment",
        ),
    ];

    for (event_name, fixture_name, container) in cases {
        let base = fixture_json(fixture_name);

        // Con asociación MEMBER pero sin `user.type` → no confiable (falla cerrado).
        let mut missing_type = base.clone();
        missing_type[container]["user"]
            .as_object_mut()
            .unwrap()
            .remove("type");
        missing_type[container]["user"]["login"] = serde_json::json!("ana");
        missing_type[container]["author_association"] = serde_json::json!("MEMBER");
        let e = normalize_value(event_name, &missing_type);
        assert_eq!(
            e.payload["author_trusted"], false,
            "{event_name} type ausente"
        );

        // Tipos no humanos o con otra capitalización → no confiables.
        for account_type in ["Organization", "Mannequin", "bot", "user"] {
            let mut body = base.clone();
            body[container]["user"]["type"] = serde_json::json!(account_type);
            body[container]["user"]["login"] = serde_json::json!("ana");
            body[container]["author_association"] = serde_json::json!("MEMBER");
            let e = normalize_value(event_name, &body);
            assert_eq!(
                e.payload["author_trusted"], false,
                "{event_name} type={account_type}"
            );
        }

        // `type = "User"` pero sufijo `[BOT]` en mayúsculas → no confiable.
        let mut upper_bot = base.clone();
        upper_bot[container]["user"]["type"] = serde_json::json!("User");
        upper_bot[container]["user"]["login"] = serde_json::json!("ci-helper[BOT]");
        upper_bot[container]["author_association"] = serde_json::json!("MEMBER");
        let e = normalize_value(event_name, &upper_bot);
        assert_eq!(
            e.payload["author_trusted"], false,
            "{event_name} sufijo [BOT]"
        );

        // `type = "User"` normal con asociación MEMBER → confiable.
        let mut human = base.clone();
        human[container]["user"]["type"] = serde_json::json!("User");
        human[container]["user"]["login"] = serde_json::json!("ana");
        human[container]["author_association"] = serde_json::json!("MEMBER");
        let e = normalize_value(event_name, &human);
        assert_eq!(e.payload["author_trusted"], true, "{event_name} User");
    }
}

#[test]
fn pull_request_review_normalizes_state_to_ascii_lowercase() {
    let base = fixture_json("pull_request_review.submitted");
    for (raw, expected) in [
        ("APPROVED", "approved"),
        ("CHANGES_REQUESTED", "changes_requested"),
        ("COMMENTED", "commented"),
    ] {
        let mut body = base.clone();
        body["review"]["state"] = serde_json::json!(raw);
        let e = normalize_value("pull_request_review", &body);
        assert_eq!(e.payload["state"], expected, "raw={raw}");
    }
}

#[test]
fn pull_request_review_comment_without_line_or_diff_hunk_normalizes() {
    let mut body = fixture_json("pull_request_review_comment.created");
    body["comment"]["line"] = Value::Null;
    body["comment"]["original_line"] = Value::Null;
    body["comment"]["diff_hunk"] = Value::Null;
    let e = normalize_value("pull_request_review_comment", &body);
    assert_eq!(e.kind.as_str(), "pr_review_comment.created");
    assert_eq!(e.subject.pr, Some(42));
    assert_eq!(e.payload["author_trusted"], true);
    assert_eq!(e.payload["path"], "src/payments/client.rs");
    assert_eq!(e.payload["line"], Value::Null);
    assert_eq!(e.payload["diff_hunk"], Value::Null);
    assert_eq!(e.payload["diff_hunk_truncated"], false);
}
