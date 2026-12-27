//! `gitlab_checks` (E12-S1, ADR-0071): el mismo verificador de CI que `github_checks`, con el
//! puerto `ChecksSource` de GitLab. El CI es un GitLab falso local (axum): nunca la API real.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::RunId;
use ak_drivers::{HostLauncher, RunOutcome, SandboxEnv};
use ak_verifiers::{
    BasePins, FailReason, Forge, GithubApi, GitlabApi, HeadRef, HeadRefSource, SandboxExec, Suite,
    SuiteDeps, VerifierSpec, VerifyContext,
};
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use serde_json::{Value, json};
use uuid::Uuid;

const SHA: &str = "9c3f1a7e2b4d5c6e7f8091a2b3c4d5e6f7a8b9c0";
const TOKEN: &str = "glpat-solo-lectura-e12s1";

/// (ruta pedida, token recibido)
type Call = (String, Option<String>);

#[derive(Clone, Default)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
}

fn record(fake: &Fake, path: String, headers: &HeaderMap) {
    let token = headers
        .get("private-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    fake.calls.lock().unwrap().push((path, token));
}

async fn pipelines(
    State(fake): State<Fake>,
    UrlPath(project): UrlPath<String>,
    Query(query): Query<std::collections::BTreeMap<String, String>>,
    headers: HeaderMap,
) -> axum::Json<Value> {
    record(&fake, format!("pipelines:{project}"), &headers);
    assert_eq!(query.get("sha").map(String::as_str), Some(SHA));
    assert_eq!(query.get("order_by").map(String::as_str), Some("id"));
    axum::Json(match project.as_str() {
        "acme/nada" => json!([]),
        "acme/verde" => json!([{ "id": 2366, "sha": SHA, "status": "success" }]),
        "acme/corriendo" => json!([{ "id": 2366, "sha": SHA, "status": "running" }]),
        // QA E12-S1: el pipeline hijo (bridge, que `/jobs` no lista) falló.
        "acme/hijo-rojo" => json!([{ "id": 2366, "sha": SHA, "status": "failed" }]),
        _ => json!([{ "id": 2366, "sha": SHA, "status": "failed" }]),
    })
}

async fn jobs(
    State(fake): State<Fake>,
    UrlPath((project, pipeline)): UrlPath<(String, u64)>,
    headers: HeaderMap,
) -> (axum::http::StatusCode, axum::Json<Value>) {
    record(&fake, format!("jobs:{project}:{pipeline}"), &headers);
    assert_eq!(pipeline, 2366);
    let jobs = match project.as_str() {
        "acme/payments/api" => json!([
            { "name": "test", "status": "failed", "allow_failure": false },
            { "name": "lint", "status": "success", "allow_failure": false },
        ]),
        "acme/verde" => json!([
            { "name": "test", "status": "success", "allow_failure": false },
            { "name": "flaky", "status": "failed", "allow_failure": true },
            { "name": "deploy", "status": "manual", "allow_failure": true },
        ]),
        "acme/corriendo" => json!([
            { "name": "test", "status": "running", "allow_failure": false },
        ]),
        "acme/hijo-rojo" => json!([
            { "name": "test", "status": "success", "allow_failure": false },
            { "name": "lint", "status": "success", "allow_failure": false },
        ]),
        "acme/caido" => {
            return (axum::http::StatusCode::BAD_GATEWAY, axum::Json(json!({})));
        }
        other => panic!("proyecto inesperado {other}"),
    };
    (axum::http::StatusCode::OK, axum::Json(jobs))
}

async fn fake_gitlab() -> (String, Fake) {
    let fake = Fake::default();
    let app = axum::Router::new()
        .route("/api/v4/projects/{id}/pipelines", get(pipelines))
        .route("/api/v4/projects/{id}/pipelines/{pid}/jobs", get(jobs))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/api/v4"), fake)
}

fn deps(gitlab_url: &str) -> SuiteDeps {
    SuiteDeps {
        default_timeout: Duration::from_secs(10),
        // GitHub apunta a un puerto cerrado: si el verificador de GitLab lo usara, fallaría.
        checks: Arc::new(GithubApi::new("http://127.0.0.1:9", None).unwrap()),
        gitlab_checks: Arc::new(GitlabApi::new(gitlab_url, Some(TOKEN.into())).unwrap()),
        ci_poll_interval: Duration::from_millis(50),
        slo: None,
        credentials: None,
        deploys: None,
        canary_locks: None,
    }
}

fn sandbox(dir: &Path) -> SandboxExec {
    SandboxExec::new(
        Arc::new(HostLauncher),
        RunId::from_uuid(Uuid::from_u128(7)),
        dir.to_path_buf(),
        Vec::new(),
        SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        SandboxEnv::new(),
    )
}

/// Push del agente solo en GitLab: si el verificador pidiera el de GitHub, no hay commit.
struct GitlabPush;

impl HeadRefSource for GitlabPush {
    fn head_ref<'a>(
        &'a self,
        forge: Forge,
        _repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<HeadRef, String>> {
        Box::pin(async move {
            Ok(match forge {
                Forge::Gitlab => HeadRef::Pushed(SHA.to_owned()),
                Forge::Github => HeadRef::Missing,
            })
        })
    }

    fn pushed_commits<'a>(
        &'a self,
        _repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move { Ok(vec![SHA.to_owned()]) })
    }
}

fn spec(repo: &str, required: &[&str], timeout: u64) -> VerifierSpec {
    VerifierSpec::GitlabChecks {
        name: "ci".into(),
        repo: repo.into(),
        required_jobs: required.iter().map(|s| s.to_string()).collect(),
        timeout_secs: Some(timeout),
    }
}

#[tokio::test]
async fn gitlab_pipeline_jobs_decide_like_check_runs() {
    let (url, fake) = fake_gitlab().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &GitlabPush,
        base_pins: &BasePins::new(),
    };
    let run = |spec: VerifierSpec| {
        let url = url.clone();
        let ctx = &ctx;
        async move {
            Suite::from_specs(&[spec], &deps(&url))
                .run(&RunOutcome::Completed, ctx)
                .await
        }
    };

    let red = run(spec("acme/payments/api", &[], 5)).await;
    assert_eq!(red.reasons(), vec![FailReason::CiFailed], "{red:?}");
    assert_eq!(red.checks[0].kind, "gitlab_checks");
    assert_eq!(
        red.checks[0].evidence["failed"],
        json!(["test (failure)", "(pipeline) (failure)"])
    );
    assert_eq!(red.checks[0].evidence["sha"], SHA);

    // `allow_failure` y un job manual sin correr no bloquean; el requerido es por nombre.
    let green = run(spec("acme/verde", &["test"], 5)).await;
    assert!(green.passed, "{green:?}");
    assert_eq!(green.checks[0].evidence["repo"], "acme/verde");

    let missing = run(spec("acme/verde", &["e2e"], 1)).await;
    assert_eq!(missing.reasons(), vec![FailReason::Timeout]);
    assert_eq!(missing.checks[0].evidence["pending"], json!(["e2e (job)"]));

    let running = run(spec("acme/corriendo", &[], 1)).await;
    assert_eq!(running.reasons(), vec![FailReason::Timeout]);
    assert_eq!(
        running.checks[0].evidence["pending"],
        json!(["test", "(pipeline)"])
    );

    // QA E12-S1: todos los jobs verdes pero el pipeline rojo (un hijo falló): rojo, con o sin
    // requeridos.
    for required in [&[][..], &["test", "lint"][..]] {
        let child = run(spec("acme/hijo-rojo", required, 5)).await;
        assert_eq!(child.reasons(), vec![FailReason::CiFailed], "{child:?}");
        assert_eq!(
            child.checks[0].evidence["failed"],
            json!(["(pipeline) (failure)"])
        );
    }

    // Sin pipeline todavía: pendiente hasta el tope.
    let none = run(spec("acme/nada", &[], 1)).await;
    assert_eq!(none.reasons(), vec![FailReason::Timeout]);

    let down = run(spec("acme/caido", &[], 1)).await;
    assert_eq!(down.reasons(), vec![FailReason::CiUnavailable]);
    assert!(down.to_json().to_string().contains("502"));

    let calls = fake.calls.lock().unwrap().clone();
    assert!(
        calls
            .iter()
            .all(|(_, token)| token.as_deref() == Some(TOKEN)),
        "{calls:?}"
    );
    // Solo pipelines y jobs: nunca los commit statuses externos.
    assert!(
        calls
            .iter()
            .all(|(path, _)| path.starts_with("pipelines:") || path.starts_with("jobs:"))
    );
    assert!(
        calls
            .iter()
            .any(|(path, _)| path == "jobs:acme/payments/api:2366")
    );
    // El token nunca entra en la evidencia.
    for v in [red, green, missing, running, down] {
        assert!(!v.to_json().to_string().contains(TOKEN));
    }
}

/// E8-S8 con GitLab: un cambio R2 sin `required_jobs` no se verifica.
#[tokio::test]
async fn r2_needs_required_jobs() {
    let (url, _fake) = fake_gitlab().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &GitlabPush,
        base_pins: &BasePins::new(),
    };
    let v = Suite::from_specs(&[spec("acme/verde", &[], 5)], &deps(&url))
        .with_risk(ak_domain::RiskClass::R2)
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert_eq!(v.reasons(), vec![FailReason::Unverifiable]);
    let v = Suite::from_specs(&[spec("acme/verde", &["test"], 5)], &deps(&url))
        .with_risk(ak_domain::RiskClass::R2)
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert!(v.passed, "{v:?}");
}
