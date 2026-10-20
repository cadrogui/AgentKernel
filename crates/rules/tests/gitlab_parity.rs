#![forbid(unsafe_code)]
//! Paridad GitLab ↔ GitHub (E12-S1, ADR-0071): un webhook crudo de GitLab pasa por
//! `normalize_gitlab` y por la misma tabla de ruteo que su equivalente de GitHub, y dispara el
//! mismo flujo (misma acción, rol, clase, severidad y agrupación), sobre la huella de su forja.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use ak_domain::{CanonicalEvent, CorrelationId, EventId, TenantId};
use ak_ingress::{EventContext, GitlabIdentity, SelfIdentity, normalize_github, normalize_gitlab};
use ak_rules::{Decision, Router, UpdateTarget};
use ak_scheduler::WorkerId;
use ak_store::{PgPool, issue_events};
use chrono::DateTime;
use common::*;
use uuid::Uuid;

fn fixtures(forge: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../ingress/fixtures")
        .join(forge)
}

fn ctx() -> EventContext {
    EventContext {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant: TenantId::INTERNAL,
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        received_at: DateTime::from_timestamp(1_791_460_800, 0).unwrap(),
    }
}

fn gitlab(name: &str, header: &str) -> CanonicalEvent {
    let body = std::fs::read(fixtures("gitlab").join(format!("{name}.json"))).unwrap();
    normalize_gitlab(
        header,
        &format!("uuid-{}", Uuid::new_v4()),
        &body,
        &GitlabIdentity::new(["project_15_bot_8f3a".to_string()], vec![4242]),
        &ctx(),
    )
    .unwrap()
}

fn github(name: &str) -> CanonicalEvent {
    let body = std::fs::read(fixtures("github").join(format!("{name}.json"))).unwrap();
    normalize_github(
        name.split('.').next().unwrap(),
        &format!("delivery-{}", Uuid::new_v4()),
        &body,
        &SelfIdentity::new(["agentkernel[bot]".to_string()], vec![777_777]),
        &ctx(),
    )
    .unwrap()
    .unwrap()
}

/// Lo que define el flujo de una decisión, sin la huella (cada forja la suya) ni el resumen.
#[derive(Debug, PartialEq)]
enum Flow {
    Update {
        role: String,
        class: String,
        severity: String,
        human_mention: bool,
        coalesced: bool,
        forge_fingerprint: Option<String>,
    },
    Annotate {
        own_actor: bool,
    },
    Ignore,
    Other(&'static str),
}

/// `github:pr:acme/api#42` y `gitlab:pr:acme/api#42` son la misma huella en forjas distintas.
fn without_forge(fingerprint: &str) -> String {
    fingerprint
        .strip_prefix("github:")
        .or_else(|| fingerprint.strip_prefix("gitlab:"))
        .unwrap_or(fingerprint)
        .to_string()
}

fn flow(decision: &Decision) -> Flow {
    match decision {
        Decision::UpdateIssue {
            target,
            role,
            class,
            coalesce_key,
            severity,
            human_mention,
            ..
        } => Flow::Update {
            role: role.clone(),
            class: class.clone(),
            severity: format!("{severity:?}"),
            human_mention: *human_mention,
            coalesced: coalesce_key.is_some(),
            forge_fingerprint: match target {
                UpdateTarget::Fingerprint(f) => Some(without_forge(f)),
                UpdateTarget::Issue(_) => None,
            },
        },
        Decision::Annotate { own_actor, .. } => Flow::Annotate {
            own_actor: *own_actor,
        },
        Decision::Ignore { .. } => Flow::Ignore,
        other => Flow::Other(other.name()),
    }
}

fn tables() -> Vec<Router> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    [
        root.join("fixtures/routing.toml"),
        root.join("../../policies/routing.toml"),
    ]
    .iter()
    .map(|p| Router::load(p).unwrap())
    .collect()
}

/// Criterio 2 de E12-S1 (parte pura): un pipeline fallido decide lo mismo que un
/// `check_suite.completed` fallido, en la tabla de referencia y en la de producción. Igual con
/// los demás pares que crean o anotan trabajo.
#[test]
fn gitlab_events_route_like_their_github_equivalent() {
    let pairs = [
        (
            gitlab("pipeline.failed", "Pipeline Hook"),
            github("check_suite.completed_failure"),
        ),
        (
            gitlab("note.created_on_mr", "Note Hook"),
            github("issue_comment.created_on_pr"),
        ),
        (
            gitlab("note.created_by_agent", "Note Hook"),
            github("issue_comment.created_by_agent"),
        ),
        (
            gitlab("merge_request.opened", "Merge Request Hook"),
            github("pull_request.opened"),
        ),
        (
            gitlab("merge_request.merged_by_human", "Merge Request Hook"),
            github("pull_request.closed_merged_by_human"),
        ),
        (
            gitlab("push.by_agent", "Push Hook"),
            github("push.by_agent"),
        ),
        (
            gitlab("issue.opened", "Issue Hook"),
            github("issues.opened"),
        ),
        (
            gitlab("deployment.failed", "Deployment Hook"),
            github("deployment_status.failure"),
        ),
    ];
    for router in tables() {
        for (gl, gh) in &pairs {
            let a = router.route(gl, 1);
            let b = router.route(gh, 1);
            assert_eq!(
                flow(&a),
                flow(&b),
                "{} ↔ {}",
                gl.kind.as_str(),
                gh.kind.as_str()
            );
        }
        let Decision::UpdateIssue { target, .. } = router.route(&pairs[0].0, 1) else {
            panic!("el pipeline fallido no actualiza el issue del MR");
        };
        assert_eq!(target.fingerprint(), Some("gitlab:pr:acme/api#42"));
        // Diferencia documentada (ADR-0071): el webhook de un job de GitLab no trae el MR, así
        // que no suma al issue; los jobs fallidos viajan en `failed_jobs` del pipeline.
        let job = gitlab("build.failed", "Job Hook");
        assert_eq!(job.kind.as_str(), "check_run.completed");
        assert_eq!(flow(&router.route(&job, 1)), Flow::Ignore);
    }
}

/// Un eco de GitLab (`self_actor`) se anota y nunca crea trabajo: `SELF_ACTOR_SOURCES` incluye
/// GitLab. Un pipeline (resultado de CI) del push del agente sí despierta.
#[test]
fn gitlab_echoes_are_annotated_but_ci_wakes() {
    for router in tables() {
        let echo = gitlab("note.created_by_agent", "Note Hook");
        assert!(echo.subject.self_actor);
        assert!(matches!(
            router.route(&echo, 1),
            Decision::Annotate {
                own_actor: true,
                ..
            }
        ));
        let ci = gitlab("pipeline.failed", "Pipeline Hook");
        assert!(!ci.subject.self_actor);
        assert!(matches!(router.route(&ci, 1), Decision::UpdateIssue { .. }));
    }
}

/// Criterio 2 de E12-S1 de punta a punta: el pipeline fallido sobre el MR del agente, por el bus
/// real, entra al issue del MR con su clase `ci` y sale en un job cuando cierra la ventana de CI,
/// igual que `real_check_runs_and_suite_coalesce_into_one_job` con GitHub.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_pipeline_runs_the_failed_check_suite_flow(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let gitlab_issue = issue_with_fingerprint(&app, "gitlab:pr:acme/api#42").await;
    let github_issue = issue_with_fingerprint(&app, "github:pr:acme/api#42").await;

    let pipeline = gitlab("pipeline.failed", "Pipeline Hook");
    let suite = github("check_suite.completed_failure");
    for (event, issue) in [(&pipeline, gitlab_issue), (&suite, github_issue)] {
        let outcome = route(&app, &router, event).await;
        assert_eq!(outcome["decision"], "update_issue", "{outcome}");
        assert_eq!(ak_rules::issue_from_outcome(&outcome), Some(issue));
    }
    scheduler.schedule_actionable().await.unwrap();
    assert_eq!(count(&app, "SELECT count(*) FROM jobs").await, 2);
    // La ventana de CI aplica igual a las dos: nada sale antes de cerrarla.
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    clock.advance(Duration::from_secs(301));
    let mut leased = Vec::new();
    while let Some(lease) = scheduler.checkout(&WorkerId::new("w")).await.unwrap() {
        leased.push(lease);
    }
    assert_eq!(leased.len(), 2);
    let mut conn = app.acquire().await.unwrap();
    for lease in &leased {
        let covered = issue_events::for_job(&mut conn, lease.job_id)
            .await
            .unwrap();
        assert_eq!(covered.len(), 1);
        let row = &covered[0];
        if lease.issue_id == gitlab_issue {
            assert_eq!(row.coalesce_key.as_deref(), Some("ci:pipeline:2366"));
            assert_eq!(
                row.summary["fields"]["payload.failed_jobs"][0]["name"],
                "test (ubuntu-latest)"
            );
            assert_eq!(row.summary["source"], "gitlab");
        } else {
            assert_eq!(lease.issue_id, github_issue);
            assert_eq!(row.coalesce_key.as_deref(), Some("ci:suite:31000000001"));
        }
        assert_eq!(
            row.summary["fields"]["payload.head_sha"],
            "9c3f1a7e2b4d5c6e7f8091a2b3c4d5e6f7a8b9c0"
        );
    }
}
