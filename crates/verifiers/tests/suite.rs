//! Framework de verificadores en modo host (E8-S1, ADR-0042). El CI es un GitHub falso local
//! (axum): nunca la API real. Los tests con Docker están en `crates/ak-worker/tests/`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{FailureKind, HostLauncher, RunOutcome, SandboxEnv};
use ak_verifiers::{
    FailReason, GithubApi, SandboxExec, Suite, SuiteDeps, VerifierSpec, VerifyContext,
};
use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use uuid::Uuid;

const SECRET: &str = "sk-ant-oat01-secreto-de-prueba-e8s1";

fn sandbox(dir: &Path) -> SandboxExec {
    SandboxExec::new(
        Arc::new(HostLauncher),
        RunId::from_uuid(Uuid::from_u128(7)),
        dir.to_path_buf(),
        Vec::new(),
        SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", SECRET),
    )
}

fn deps(base_url: &str) -> SuiteDeps {
    SuiteDeps {
        default_timeout: Duration::from_secs(10),
        checks: Arc::new(GithubApi::new(base_url, Some("ghs_token".into())).unwrap()),
        ci_poll_interval: Duration::from_millis(50),
    }
}

fn command(name: &str, run: &str) -> VerifierSpec {
    VerifierSpec::command(name, run)
}

async fn verdict(specs: &[VerifierSpec], dir: &Path, sha: Option<&str>) -> ak_verifiers::Verdict {
    let exec = sandbox(dir);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_sha: sha,
    };
    Suite::from_specs(specs, &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await
}

#[tokio::test]
async fn commands_decide_by_exit_code_with_evidence_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hecho.txt"), "ok").unwrap();
    std::fs::write(dir.path().join("fuga.txt"), SECRET).unwrap();
    let v = verdict(
        &[
            command("tests", "test -f hecho.txt"),
            command("lint", "cat fuga.txt; echo 'error: 2 warnings' >&2; exit 3"),
        ],
        dir.path(),
        None,
    )
    .await;
    assert!(!v.passed);
    assert!(v.checks[0].passed);
    let lint = &v.checks[1];
    assert_eq!(lint.reason, Some(FailReason::ExitCode));
    assert_eq!(lint.evidence["exit_code"], 3);
    assert!(
        lint.evidence["stderr"]
            .as_str()
            .unwrap()
            .contains("2 warnings")
    );
    let json = v.to_json().to_string();
    assert!(!json.contains(SECRET), "{json}");
    assert!(
        v.failure_summary()
            .unwrap()
            .contains("lint (command): exit_code")
    );

    let green = verdict(&[command("tests", "true")], dir.path(), None).await;
    assert!(green.passed);
    assert!(green.failure_summary().is_none());
}

#[tokio::test]
async fn a_verifier_that_never_ends_is_cut_and_fails() {
    let dir = tempfile::tempdir().unwrap();
    let spec = VerifierSpec::Command {
        name: "cuelga".into(),
        run: "sleep 30 & sleep 30".into(),
        timeout_secs: Some(1),
    };
    let started = Instant::now();
    let v = verdict(&[spec], dir.path(), None).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(!v.passed);
    assert_eq!(v.checks[0].reason, Some(FailReason::Timeout));
}

#[tokio::test]
async fn failed_runs_never_run_verifiers_and_max_turns_needs_one() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_sha: None,
    };
    let suite = Suite::from_specs(
        &[command("marca", "touch corrio")],
        &deps("http://127.0.0.1:9"),
    );
    let failed = RunOutcome::Failed(FailureKind::Timeout { after_ms: 1 });
    let v = suite.run(&failed, &ctx).await;
    assert_eq!(v.reasons(), vec![FailReason::RunFailed]);
    assert!(!dir.path().join("corrio").exists());

    let empty = Suite::from_specs(&[], &deps("http://127.0.0.1:9"));
    assert!(empty.run(&RunOutcome::Completed, &ctx).await.passed);
    assert_eq!(
        empty.run(&RunOutcome::MaxTurns, &ctx).await.reasons(),
        vec![FailReason::Unverifiable]
    );
}

#[tokio::test]
async fn policy_obligations_must_be_covered() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_sha: None,
    };
    let specs = [command("tests", "true")];
    let suite = Suite::from_specs(&specs, &deps("http://127.0.0.1:9")).with_obligations(vec![
        "canary".into(),
        "tests".into(),
        "command".into(),
    ]);
    let v = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(!v.passed);
    assert_eq!(v.reasons(), vec![FailReason::UnfulfilledObligation]);
    assert_eq!(v.checks[0].name, "canary");
}

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(["-c", "user.name=ak", "-c", "user.email=ak@example.invalid"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[tokio::test]
async fn diff_policy_sees_untracked_files_and_forbidden_paths() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-q", "-b", "main"]);
    std::fs::write(repo.join("README.md"), "uno\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "base"]);
    std::fs::write(repo.join("README.md"), "uno\ndos\n").unwrap();
    std::fs::create_dir_all(repo.join("infra/prod")).unwrap();
    std::fs::write(repo.join("infra/prod/main.tf"), "a\nb\nc\n").unwrap();

    let spec = |forbidden: &[&str], max_lines| VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: forbidden.iter().map(|s| s.to_string()).collect(),
        max_files: None,
        max_changed_lines: max_lines,
        timeout_secs: None,
    };
    let v = verdict(&[spec(&["infra/prod/"], None)], repo, None).await;
    assert_eq!(v.reasons(), vec![FailReason::ForbiddenPath], "{v:?}");
    assert_eq!(
        v.checks[0].evidence["paths"],
        serde_json::json!(["infra/prod/main.tf"])
    );

    let v = verdict(&[spec(&["docs/"], Some(3))], repo, None).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_lines"], 4);

    let v = verdict(&[spec(&["docs/"], Some(4))], repo, None).await;
    assert!(v.passed, "{v:?}");

    // El índice real del agente no cambia: el verificador usa uno temporal.
    let status = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&status.stdout).contains("?? infra/"));

    // Sin repo (o base inexistente): falla cerrado.
    let empty = tempfile::tempdir().unwrap();
    let v = verdict(&[spec(&["x/"], None)], empty.path(), None).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

// --- GitHub falso ------------------------------------------------------------------------

#[derive(Clone)]
struct FakeGithub {
    calls: Arc<AtomicUsize>,
}

async fn check_runs(
    State(fake): State<FakeGithub>,
    UrlPath((owner, repo, sha)): UrlPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    let n = fake.calls.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer ghs_token")
    );
    let runs = match (owner.as_str(), repo.as_str()) {
        ("acme", "red") => serde_json::json!([
            {"name": "build", "status": "completed", "conclusion": "success"},
            {"name": "test", "status": "completed", "conclusion": "failure"},
            {"name": "lint", "status": "completed", "conclusion": "cancelled"},
        ]),
        // Verde a la tercera consulta.
        ("acme", "slow") if n >= 2 => serde_json::json!([
            {"name": "build", "status": "completed", "conclusion": "success"},
        ]),
        ("acme", "slow") | ("acme", "stuck") => serde_json::json!([
            {"name": "build", "status": "in_progress", "conclusion": null},
        ]),
        ("acme", "down") => {
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({})),
            );
        }
        _ => panic!("repo inesperado {owner}/{repo}"),
    };
    assert_eq!(sha.len(), 40);
    let total = runs.as_array().unwrap().len();
    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({ "total_count": total, "check_runs": runs })),
    )
}

async fn fake_github() -> String {
    let fake = FakeGithub {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let app = axum::Router::new()
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(check_runs),
        )
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[tokio::test]
async fn github_ci_red_green_pending_and_missing_ref() {
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ci = |repo: &str, timeout| VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: format!("acme/{repo}"),
        timeout_secs: Some(timeout),
    };
    let run = |spec: VerifierSpec, sha: Option<&'static str>| {
        let exec = exec.clone();
        let url = url.clone();
        async move {
            let ctx = VerifyContext {
                sandbox: &exec,
                head_sha: sha,
            };
            Suite::from_specs(&[spec], &deps(&url))
                .run(&RunOutcome::Completed, &ctx)
                .await
        }
    };

    let red = run(ci("red", 5), Some(SHA)).await;
    assert_eq!(red.reasons(), vec![FailReason::CiFailed]);
    assert_eq!(
        red.checks[0].evidence["failed"],
        serde_json::json!(["test (failure)", "lint (cancelled)"])
    );

    assert!(run(ci("slow", 5), Some(SHA)).await.passed);

    let stuck = run(ci("stuck", 1), Some(SHA)).await;
    assert_eq!(stuck.reasons(), vec![FailReason::Timeout]);
    assert_eq!(
        stuck.checks[0].evidence["pending"],
        serde_json::json!(["build"])
    );

    let down = run(ci("down", 1), Some(SHA)).await;
    assert_eq!(down.reasons(), vec![FailReason::CiUnavailable]);
    assert!(down.to_json().to_string().contains("502"));

    assert_eq!(
        run(ci("red", 1), None).await.reasons(),
        vec![FailReason::MissingRef]
    );
    assert_eq!(
        run(ci("red", 1), Some("../../etc")).await.reasons(),
        vec![FailReason::MissingRef]
    );
}
