//! E8-S1 de punta a punta en modo host: verificadores declarados en el rol, veredicto en
//! `verifications`, transición del issue y `issue.done`. El CI es un GitHub FALSO local (axum);
//! el agente es el `claude` FALSO. Nunca un modelo ni un servicio real.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, IssueState,
    RawRef, RiskClass, Subject, TenantId,
};
use ak_store::{PgPool, events, issues, policies};
use ak_verifiers::FailReason;
use axum::extract::State;
use axum::routing::get;
use common::{ROLE, app_pool, count, issue, setup, worker, write_role};
use serde_json::json;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn role(verifiers: &str) -> String {
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         {verifiers}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    )
}

/// Issue abierto desde un `pr.opened` de GitHub con `head_sha` (lo que normaliza ingress).
async fn issue_from_pr(pool: &PgPool, max_attempts: u32) -> (IssueId, CorrelationId) {
    let app = app_pool(pool).await;
    let mut conn = app.acquire().await.unwrap();
    let event = CanonicalEvent {
        id: EventId::from_uuid(uuid::Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source: EventSource::Github,
        kind: EventKind::new("pr.opened"),
        dedupe_key: DedupeKey::new(uuid::Uuid::now_v7().to_string()),
        correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload: json!({ "number": 7, "head_sha": SHA }),
        raw_ref: RawRef::new("github:delivery/1"),
    };
    let appended = events::append(&mut conn, &event).await.unwrap();
    let id = issues::create(
        &mut conn,
        &issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: "Arreglar el PR 7".into(),
            body: "Que el CI quede en verde".into(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id;
    (id, event.correlation_id)
}

/// GitHub falso: CI rojo en la primera consulta y verde después.
async fn fake_github(calls: Arc<AtomicUsize>) -> String {
    async fn check_runs(
        State(calls): State<Arc<AtomicUsize>>,
        axum::extract::Path((owner, repo, sha)): axum::extract::Path<(String, String, String)>,
    ) -> axum::Json<serde_json::Value> {
        assert_eq!(
            (owner.as_str(), repo.as_str(), sha.as_str()),
            ("acme", "api", SHA)
        );
        let runs = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            json!([
                {"name": "build", "status": "completed", "conclusion": "success"},
                {"name": "unit-tests", "status": "completed", "conclusion": "failure"},
            ])
        } else {
            json!([{"name": "build", "status": "completed", "conclusion": "success"}])
        };
        axum::Json(json!({ "total_count": runs.as_array().unwrap().len(), "check_runs": runs }))
    }
    let app = axum::Router::new()
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(check_runs),
        )
        .with_state(calls);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn red_ci_requeues_with_the_failed_checks_and_green_closes_with_issue_done(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role(
            "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\ntimeout_secs = 5\n",
        ),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = s.config.clone();
    config.github_api_url = fake_github(Arc::clone(&calls)).await;
    let (id, _) = issue_from_pr(&pool, 3).await;
    let mut w = worker(&pool, config).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    let red = reports[0].verdict.as_ref().unwrap();
    assert_eq!(red.reasons(), vec![FailReason::CiFailed]);
    assert_eq!(
        red.checks[0].evidence["failed"],
        json!(["unit-tests (failure)"])
    );
    assert_eq!(reports[0].issue_state, Some(IssueState::Queued));
    assert!(reports[1].verdict.as_ref().unwrap().passed);
    assert_eq!(reports[1].issue_state, Some(IssueState::Done));
    let closed = issue(&pool, id).await;
    assert_eq!((closed.state, closed.attempts), (IssueState::Done, 1));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'issue.done'"
        )
        .await,
        1
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM verifications").await, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // El segundo wake vio el veredicto rojo en L2.
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), reports[1].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(l2.contains("- ci (github_checks): ci_failed"), "{l2}");
    assert!(l2.contains("unit-tests (failure)"), "{l2}");
}

/// Commit vacío determinista (fechas y autor fijos): su id se conoce antes de la corrida, así
/// que el rol puede fijarlo como base aunque el repo lo cree el "agente".
const BASE_COMMIT: &str = "GIT_AUTHOR_DATE='@1700000000 +0000' GIT_COMMITTER_DATE='@1700000000 +0000' git -c user.name=t -c user.email=t@t.invalid -c commit.gpgsign=false commit -q --allow-empty -m base";

fn base_commit_id() -> String {
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            &format!("git init -q -b main && {BASE_COMMIT} && git rev-parse HEAD"),
        ])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// El primer verificador arma el repo del "agente" (el falso no escribe archivos): base en
/// `main` y un cambio sin commit en `infra/prod/`.
fn diff_role(base: &str) -> String {
    role(&format!(
        "[[verifiers]]\n\
         name = \"fixture\"\n\
         kind = \"command\"\n\
         run = \"git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf\"\n\
         [[verifiers]]\n\
         name = \"diff\"\n\
         kind = \"diff\"\n\
         base = \"{base}\"\n\
         forbidden_paths = [\"infra/prod/\"]\n\
         max_changed_lines = 500\n"
    ))
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_diff_touching_a_forbidden_path_fails_with_forbidden_path(pool: PgPool) {
    let s = setup("success", None);
    let base = base_commit_id();
    write_role(&s.roles, &diff_role(&base));
    let id = common::new_issue(&pool, "Tocar prod", None, 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap().runs.remove(0);

    let verdict = report.verdict.as_ref().unwrap();
    assert!(verdict.checks[0].passed, "{verdict:?}");
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::ForbiddenPath],
        "{verdict:?}"
    );
    assert_eq!(
        verdict.checks[1].evidence["paths"],
        json!(["infra/prod/main.tf"])
    );
    assert_eq!(verdict.checks[1].evidence["base_sha"], base);
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
}

/// QA D1: una base simbólica se resuelve antes de la corrida; si el repo no existía (lo creó
/// el agente), ninguna rama suya vale como base y el diff falla cerrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_base_branch_created_by_the_agent_is_never_trusted(pool: PgPool) {
    let s = setup("success", None);
    write_role(&s.roles, &diff_role("main"));
    let id = common::new_issue(&pool, "Tocar prod", None, 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap().runs.remove(0);

    let verdict = report.verdict.as_ref().unwrap();
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::DiffUnavailable],
        "{verdict:?}"
    );
    assert_eq!(verdict.checks[1].evidence["error"], "base_unpinned");
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_unfulfilled_policy_obligation_blocks_done(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role("[[verifiers]]\nname = \"tests\"\nkind = \"command\"\nrun = \"true\"\n"),
    );
    let (id, correlation) = issue_from_pr(&pool, 1).await;
    {
        let app = app_pool(&pool).await;
        let mut conn = app.acquire().await.unwrap();
        policies::record_decision(
            &mut conn,
            TenantId::INTERNAL,
            correlation,
            json!({ "decision": "allow", "reason": "allowed", "verifiers": ["canary"], "policies": ["base/r2-prod-sre"] }),
        )
        .await
        .unwrap();
    }
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1);
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert_eq!(verdict.reasons(), vec![FailReason::UnfulfilledObligation]);
    assert_eq!(verdict.checks[0].name, "canary");
    assert_eq!(issue(&pool, id).await.state, IssueState::Failed);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_invalid_verifier_spec_keeps_the_worker_from_starting(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role("[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main;id\"\nmax_files = 1\n"),
    );
    let err = ak_worker::Worker::new(
        s.config.clone(),
        app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("un spec inválido no arranca");
    assert!(err.to_string().contains("base"), "{err}");
}
