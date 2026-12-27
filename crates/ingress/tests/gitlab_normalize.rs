#![forbid(unsafe_code)]
//! E12-S1: cada fixture de `fixtures/gitlab/` produce el `CanonicalEvent` de su snapshot y el
//! mismo `kind` que su equivalente de GitHub (ADR-0071). Para regenerar los snapshots tras un
//! cambio intencional: `AK_UPDATE_SNAPSHOTS=1 cargo test -p ak-ingress --test gitlab_normalize`
//! y revisar el diff.

use std::path::{Path, PathBuf};

use ak_domain::{CanonicalEvent, CorrelationId, EventId, EventSource, TenantId};
use ak_ingress::{
    EventContext, GitlabError, GitlabIdentity, SelfIdentity, normalize_github, normalize_gitlab,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/gitlab")
}

fn identity() -> GitlabIdentity {
    GitlabIdentity::new(["project_15_bot_8f3a".to_string()], vec![4242])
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

/// Header `X-Gitlab-Event` de cada `object_kind` de los fixtures.
fn event_header(object_kind: &str) -> &'static str {
    match object_kind {
        "merge_request" => "Merge Request Hook",
        "note" => "Note Hook",
        "issue" => "Issue Hook",
        "push" => "Push Hook",
        "tag_push" => "Tag Push Hook",
        "pipeline" => "Pipeline Hook",
        "build" => "Job Hook",
        "deployment" => "Deployment Hook",
        "wiki_page" => "Wiki Page Hook",
        other => panic!("fixture sin header: {other}"),
    }
}

fn body(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(format!("{name}.json"))).unwrap()
}

fn normalize_body(name: &str, body: &[u8], identity: &GitlabIdentity) -> CanonicalEvent {
    let object_kind = name.split('.').next().unwrap();
    normalize_gitlab(
        event_header(object_kind),
        &format!("uuid-{}", name.replace('.', "-")),
        body,
        identity,
        &ctx(),
    )
    .unwrap()
}

fn event(name: &str) -> CanonicalEvent {
    normalize_body(name, &body(name), &identity())
}

fn github(name: &str) -> CanonicalEvent {
    let body = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/github")
            .join(format!("{name}.json")),
    )
    .unwrap();
    let identity = SelfIdentity::new(["agentkernel[bot]".to_string()], vec![777_777]);
    normalize_github(
        name.split('.').next().unwrap(),
        "d-gh",
        &body,
        &identity,
        &ctx(),
    )
    .unwrap()
    .unwrap()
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
    assert!(names.len() >= 15, "faltan fixtures: {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let actual = serde_json::to_value(event(name)).unwrap();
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

/// Criterio 1 de E12-S1: cada fixture de GitLab da el mismo `kind` que su equivalente de GitHub.
#[test]
fn kinds_match_their_github_equivalent() {
    for (gitlab, github_fixture) in [
        ("merge_request.opened", Some("pull_request.opened")),
        (
            "merge_request.opened_by_agent",
            Some("pull_request.opened_by_agent"),
        ),
        (
            "merge_request.merged_by_human",
            Some("pull_request.closed_merged_by_human"),
        ),
        (
            "merge_request.approval",
            Some("pull_request_review.submitted"),
        ),
        ("note.created_on_mr", Some("issue_comment.created_on_pr")),
        ("note.created_by_agent", Some("issue_comment.created_on_pr")),
        ("issue.opened", Some("issues.opened")),
        ("push.by_agent", Some("push.by_agent")),
        ("tag_push.created", Some("push.by_agent")),
        ("pipeline.failed", Some("check_suite.completed_failure")),
        (
            "pipeline.success_branch",
            Some("check_suite.completed_failure"),
        ),
        ("build.failed", Some("check_run.completed_failure")),
        ("deployment.failed", Some("deployment_status.failure")),
    ] {
        let gl = event(gitlab);
        assert_eq!(gl.source, EventSource::Gitlab, "{gitlab}");
        if let Some(gh) = github_fixture {
            assert_eq!(gl.kind, github(gh).kind, "{gitlab} vs {gh}");
        }
    }
    // Sin fixture de GitHub, el kind equivalente documentado en ADR-0071.
    for (name, kind) in [
        ("merge_request.updated_with_commits", "pr.synchronize"),
        ("note.created_on_issue", "issue_comment.created"),
        ("note.system_on_mr", "pr_comment.system"),
        ("pipeline.running", "check_suite.requested"),
        ("wiki_page.create", "wiki_page.create"),
    ] {
        assert_eq!(event(name).kind.as_str(), kind, "{name}");
    }
}

/// Los campos que leen las reglas y los consumidores (merge, verificadores, modelo del mundo)
/// tienen el mismo nombre y tipo que en GitHub.
#[test]
fn payload_fields_follow_the_github_contract() {
    let gl = event("pipeline.failed");
    let gh = github("check_suite.completed_failure");
    for field in [
        "action",
        "status",
        "conclusion",
        "failed",
        "head_sha",
        "head_branch",
        "pull_requests",
    ] {
        assert_eq!(gl.payload[field], gh.payload[field], "{field}");
    }
    assert_eq!(gl.payload["check_suite_id"], 2366);
    assert_eq!(gl.subject.pr, gh.subject.pr);
    assert_eq!(gl.subject.repo, gh.subject.repo);
    assert!(
        gl.payload["checks_url"]
            .as_str()
            .unwrap()
            .ends_with("/-/pipelines/2366")
    );
    // El pipeline sí trae sus jobs: solo los fallidos sin allow_failure, con URL.
    assert_eq!(gl.payload["failed_job_count"], 1);
    assert_eq!(
        gl.payload["failed_jobs"][0]["html_url"],
        "https://gitlab.example.com/acme/api/-/jobs/32000000001"
    );
    assert_eq!(gl.payload["failed_jobs"][0]["name"], "test (ubuntu-latest)");

    let merged = event("merge_request.merged_by_human");
    assert_eq!(merged.payload["merged"], true);
    assert_eq!(merged.payload["state"], "closed");
    assert_eq!(merged.payload["head_sha"], gh.payload["head_sha"]);
    assert_eq!(merged.subject.pr, Some(42));

    let push = event("push.by_agent");
    let gh_push = github("push.by_agent");
    for field in ["ref", "after", "created", "deleted"] {
        assert_eq!(push.payload[field], gh_push.payload[field], "{field}");
    }
    for field in ["id", "message"] {
        assert_eq!(
            push.payload["head_commit"][field], gh_push.payload["head_commit"][field],
            "{field}"
        );
    }
    assert_eq!(push.payload["commit_count"], 2);
    let tag = event("tag_push.created");
    assert_eq!(tag.payload["created"], true);

    let run = event("build.failed");
    let gh_run = github("check_run.completed_failure");
    for field in [
        "action",
        "status",
        "conclusion",
        "failed",
        "name",
        "head_sha",
    ] {
        assert_eq!(run.payload[field], gh_run.payload[field], "{field}");
    }
    assert_eq!(run.payload["check_suite_id"], 2366);

    let deploy = event("deployment.failed");
    assert_eq!(deploy.subject.env.as_deref(), Some("production"));
    assert_eq!(
        deploy.payload["sha"],
        "9c3f1a7e2b4d5c6e7f8091a2b3c4d5e6f7a8b9c0"
    );
    assert_eq!(deploy.payload["state"], "failure");

    let review = event("merge_request.approval");
    assert_eq!(review.payload["state"], "approved");
    assert_eq!(review.payload["author"], "mcarozzi");
}

#[test]
fn subject_and_dedupe() {
    for name in [
        "merge_request.opened",
        "note.created_on_mr",
        "pipeline.failed",
    ] {
        let e = event(name);
        assert_eq!(e.subject.repo.as_deref(), Some("acme/api"), "{name}");
        assert_eq!(e.subject.pr, Some(42), "{name}");
    }
    assert_eq!(event("note.created_on_issue").subject.issue, Some(7));
    assert_eq!(event("issue.opened").subject.issue, Some(7));
    // Pipeline de rama sin MR: sin PR, como un check_suite sin pull_requests.
    assert_eq!(event("pipeline.success_branch").subject.pr, None);
    let e = event("merge_request.opened");
    assert_eq!(
        e.dedupe_key.as_str(),
        "gitlab:delivery:merge_request:uuid-merge_request-opened"
    );
    assert!(e.raw_ref.as_str().starts_with("sha256:"));
    assert_eq!(e.payload["project_id"], 15);
    assert_eq!(
        e.occurred_at,
        DateTime::parse_from_rfc3339("2026-10-06T13:45:00Z").unwrap()
    );
}

#[test]
fn platform_actions_are_marked_self() {
    for name in [
        "merge_request.opened_by_agent",
        "merge_request.updated_with_commits",
        "note.created_by_agent",
        "push.by_agent",
    ] {
        assert!(event(name).subject.self_actor, "{name}");
    }
    for name in [
        "merge_request.opened",
        "merge_request.merged_by_human",
        "merge_request.approval",
        "note.created_on_mr",
        "issue.opened",
        "tag_push.created",
        "deployment.failed",
    ] {
        assert!(!event(name).subject.self_actor, "{name}");
    }
}

#[test]
fn ci_results_on_agent_work_are_external() {
    // El pipeline lo disparó el push del agente (`user`), pero un CI rojo debe despertarlo.
    for name in ["pipeline.failed", "build.failed"] {
        let e = event(name);
        assert!(!e.subject.self_actor, "{name}");
        assert_eq!(e.payload["sender"], "project_15_bot_8f3a", "{name}");
    }
}

#[test]
fn self_identity_by_id_or_username() {
    let body = body("note.created_by_agent");
    let by_id = GitlabIdentity::new([], vec![4242]);
    assert!(
        normalize_body("note.created_by_agent", &body, &by_id)
            .subject
            .self_actor
    );
    let by_name = GitlabIdentity::new(["Project_15_Bot_8F3A".to_string()], vec![]);
    assert!(
        normalize_body("note.created_by_agent", &body, &by_name)
            .subject
            .self_actor
    );
    let nobody = GitlabIdentity::new(["otro-bot".to_string()], vec![1]);
    assert!(
        !normalize_body("note.created_by_agent", &body, &nobody)
            .subject
            .self_actor
    );
}

#[test]
fn never_copies_logs_variables_or_long_texts() {
    let e = event("pipeline.failed");
    let text = e.payload.to_string();
    for needle in ["DEPLOY_TOKEN", "no-deberia-copiarse", "runner", "variables"] {
        assert!(!text.contains(needle), "{needle:?} en {text}");
    }
    assert!(text.len() < 1500, "payload de {} bytes", text.len());
    let issue = event("issue.opened");
    assert_eq!(issue.payload["body_truncated"], true);
    assert_eq!(
        issue.payload["body"].as_str().unwrap().chars().count(),
        2000
    );
    assert_eq!(issue.payload["labels"], json!(["bug"]));
    let push = event("push.by_agent");
    assert_eq!(
        push.payload["head_commit"]["message"],
        "test: cubrir reintento agotado"
    );
    let wiki = event("wiki_page.create");
    assert!(!wiki.payload.to_string().contains("contenido largo"));
}

#[test]
fn invalid_headers_or_body_are_errors() {
    let body = body("merge_request.opened");
    let id = identity();
    assert!(matches!(
        normalize_gitlab("Merge-Request\nHook", "d", &body, &id, &ctx()),
        Err(GitlabError::InvalidEventName(_))
    ));
    assert!(matches!(
        normalize_gitlab("Merge Request Hook", "d 1", &body, &id, &ctx()),
        Err(GitlabError::InvalidDelivery)
    ));
    assert!(matches!(
        normalize_gitlab(
            "Merge Request Hook",
            "d",
            br#"{"object_kind":"merge_request"}"#,
            &id,
            &ctx()
        ),
        Err(GitlabError::Malformed { .. })
    ));
    assert!(matches!(
        normalize_gitlab("Push Hook", "d", b"no es json", &id, &ctx()),
        Err(GitlabError::Malformed { .. })
    ));
    assert!(matches!(
        normalize_gitlab(
            "Push Hook",
            "d",
            br#"{"object_kind":"Push Hook"}"#,
            &id,
            &ctx()
        ),
        Err(GitlabError::InvalidObjectKind(_))
    ));
}

#[test]
fn self_actor_is_never_copied_from_the_payload() {
    let mut body: Value = serde_json::from_slice(&body("merge_request.opened")).unwrap();
    body["actor"] = Value::from("self");
    body["self_actor"] = Value::from(true);
    body["object_attributes"]["actor"] = Value::from("self");
    body["user"]["self_actor"] = Value::from(true);
    body["subject"] = json!({ "self_actor": true });
    let body = serde_json::to_vec(&body).unwrap();
    let e = normalize_body("merge_request.opened", &body, &identity());
    assert!(!e.subject.self_actor);
    assert!(
        serde_json::to_value(&e.subject)
            .unwrap()
            .get("self_actor")
            .is_none()
    );
}

#[test]
fn pipeline_ignores_merge_request_from_another_target_project() {
    let base: Value = serde_json::from_slice(&body("pipeline.failed")).unwrap();

    // Caso normal: `target_project_id` coincide con `project.id` (15).
    let normal = normalize_body(
        "pipeline.failed",
        &serde_json::to_vec(&base).unwrap(),
        &identity(),
    );
    assert_eq!(normal.subject.pr, Some(42));
    assert_eq!(normal.payload["pull_requests"], json!([42]));

    // Pipeline corrido en el proyecto origen (fork) cuyo MR apunta a otro proyecto destino.
    let mut other_target = base.clone();
    other_target["merge_request"]["target_project_id"] = json!(999);
    let e = normalize_body(
        "pipeline.failed",
        &serde_json::to_vec(&other_target).unwrap(),
        &identity(),
    );
    assert_eq!(e.subject.pr, None);
    assert_eq!(e.payload["pull_requests"], json!([]));

    // Sin `target_project_id` → no cuenta (falla cerrado).
    let mut missing_target = base;
    missing_target["merge_request"]
        .as_object_mut()
        .unwrap()
        .remove("target_project_id");
    let e = normalize_body(
        "pipeline.failed",
        &serde_json::to_vec(&missing_target).unwrap(),
        &identity(),
    );
    assert_eq!(e.subject.pr, None);
    assert_eq!(e.payload["pull_requests"], json!([]));
}

/// RH-27: un `object_kind` de GitLab sin normalizador específico (`release`, `feature_flag`, ...)
/// se normaliza de forma acotada sin error ni fuga de textos largos, preservando `source = gitlab`,
/// `subject.repo` y `self_actor`.
#[test]
fn unknown_object_kind_normalizes_safely_with_minimal_payload() {
    let release_body = serde_json::to_vec(&json!({
        "object_kind": "release",
        "project": {"id": 15, "path_with_namespace": "acme/api"},
        "user": {"id": 99, "username": "mcarozzi"},
        "object_attributes": {"action": "create", "description": "x".repeat(5000)},
    }))
    .unwrap();
    let release = normalize_gitlab(
        "Release Hook",
        "uuid-release-1",
        &release_body,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(release.source, EventSource::Gitlab);
    assert_eq!(release.kind.as_str(), "release.create");
    assert_eq!(release.subject.repo.as_deref(), Some("acme/api"));
    assert!(!release.subject.self_actor);
    assert_eq!(release.payload["action"], "create");
    assert_eq!(release.payload["project_id"], 15);
    assert_eq!(release.payload["sender"], "mcarozzi");
    assert!(release.payload.get("description").is_none());

    let flag_body = serde_json::to_vec(&json!({
        "object_kind": "feature_flag",
        "project": {"id": 15, "path_with_namespace": "acme/api"},
        "user": {"id": 4242, "username": "renamed-bot"},
    }))
    .unwrap();
    let flag = normalize_gitlab(
        "Feature Flag Hook",
        "uuid-flag-1",
        &flag_body,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(flag.source, EventSource::Gitlab);
    assert_eq!(flag.kind.as_str(), "feature_flag");
    assert!(flag.subject.self_actor, "identidad por id numérico (H33)");
    assert_eq!(flag.payload["action"], Value::Null);
}

/// RH-27 r2 (B3): webhooks reales de proyecto de GitLab que envían `event_name` sin
/// `object_kind` (`repository_update`, `user_add_to_team`, con o sin `project.id`) entran por
/// `generic()` con payload mínimo y reconocen `self_actor` vía `user_id`/`user_username`.
#[test]
fn event_name_without_object_kind_normalizes_through_generic() {
    // `repository_update` sin `object_kind` ni `project.id`, con `user_id` del bot.
    let repo_update_no_id = serde_json::to_vec(&json!({
        "event_name": "repository_update",
        "user_id": 4242,
        "user_name": "Bot",
        "user_email": "bot@example.com",
        "project": {
            "path_with_namespace": "acme/api",
            "web_url": "https://gitlab.example.com/acme/api"
        },
        "changes": [{"before": "0000", "after": "1111", "ref": "refs/heads/main"}]
    }))
    .unwrap();
    let e = normalize_gitlab(
        "System Hook",
        "uuid-repo-update-1",
        &repo_update_no_id,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(e.source, EventSource::Gitlab);
    assert_eq!(e.kind.as_str(), "repository_update");
    assert_eq!(e.subject.repo.as_deref(), Some("acme/api"));
    assert!(e.subject.self_actor, "fallback a user_id");
    assert_eq!(e.payload["action"], Value::Null);
    assert!(e.payload.get("project_id").is_none());
    assert!(e.payload.get("changes").is_none());

    // `repository_update` con `project.id` numérico y usuario humano.
    let repo_update_with_id = serde_json::to_vec(&json!({
        "event_name": "repository_update",
        "user_id": 99,
        "user_username": "mcarozzi",
        "project": {
            "id": 15,
            "path_with_namespace": "acme/api"
        }
    }))
    .unwrap();
    let e = normalize_gitlab(
        "System Hook",
        "uuid-repo-update-2",
        &repo_update_with_id,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(e.kind.as_str(), "repository_update");
    assert_eq!(e.subject.repo.as_deref(), Some("acme/api"));
    assert!(!e.subject.self_actor);
    assert_eq!(e.payload["project_id"], 15);
    assert_eq!(e.payload["sender"], "mcarozzi");

    // `user_add_to_team` sin `object_kind` ni `project.id`, con `user_username` humano.
    let team_no_id = serde_json::to_vec(&json!({
        "event_name": "user_add_to_team",
        "user_id": 99,
        "user_username": "mcarozzi",
        "user_email": "mcarozzi@example.com",
        "access_level": "Maintainer",
        "project": {
            "path_with_namespace": "acme/api"
        }
    }))
    .unwrap();
    let e = normalize_gitlab(
        "Member Hook",
        "uuid-team-1",
        &team_no_id,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(e.source, EventSource::Gitlab);
    assert_eq!(e.kind.as_str(), "user_add_to_team");
    assert_eq!(e.subject.repo.as_deref(), Some("acme/api"));
    assert!(!e.subject.self_actor);
    assert_eq!(e.payload["sender"], "mcarozzi");
    assert!(e.payload.get("project_id").is_none());
    assert!(e.payload.get("user_email").is_none());

    // `user_add_to_team` con `project.id` y `user_username` del bot.
    let team_with_id = serde_json::to_vec(&json!({
        "event_name": "user_add_to_team",
        "user_username": "project_15_bot_8f3a",
        "project": {
            "id": 15,
            "path_with_namespace": "acme/api"
        }
    }))
    .unwrap();
    let e = normalize_gitlab(
        "Member Hook",
        "uuid-team-2",
        &team_with_id,
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(e.kind.as_str(), "user_add_to_team");
    assert_eq!(e.subject.repo.as_deref(), Some("acme/api"));
    assert!(e.subject.self_actor, "fallback a user_username");
    assert_eq!(e.payload["project_id"], 15);
    assert_eq!(e.payload["sender"], "project_15_bot_8f3a");

    // `project.id` no numérico sigue fallando con Malformed.
    let mut bad_pipeline: Value = serde_json::from_slice(&body("pipeline.failed")).unwrap();
    bad_pipeline["project"]["id"] = json!("no-numerico");
    assert!(matches!(
        normalize_gitlab(
            "Pipeline Hook",
            "uuid-pipe-bad-id",
            &serde_json::to_vec(&bad_pipeline).unwrap(),
            &identity(),
            &ctx(),
        ),
        Err(GitlabError::Malformed { .. })
    ));

    // `pipeline` sin `project.id` falla cerrado al correlacionar `merge_request`.
    let mut no_id_pipeline: Value = serde_json::from_slice(&body("pipeline.failed")).unwrap();
    no_id_pipeline["project"]
        .as_object_mut()
        .unwrap()
        .remove("id");
    let e = normalize_gitlab(
        "Pipeline Hook",
        "uuid-pipe-no-id",
        &serde_json::to_vec(&no_id_pipeline).unwrap(),
        &identity(),
        &ctx(),
    )
    .unwrap();
    assert_eq!(e.subject.pr, None);
    assert_eq!(e.payload["pull_requests"], json!([]));
}
