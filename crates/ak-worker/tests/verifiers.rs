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

/// Commit del `pr.opened` que abrió el issue: NO es el que se verifica (E8-S7).
const ORIGIN_SHA: &str = "ffffffffffffffffffffffffffffffffffffffff";

/// El webhook del push del agente (ingress verifica la firma y marca `self_actor`). Llega una y
/// otra vez mientras dura la prueba, como el push de cada corrida.
fn agent_pushes(app: PgPool) -> tokio::task::JoinHandle<()> {
    agent_pushes_of(app, SHA.to_owned())
}

fn agent_pushes_of(app: PgPool, after: String) -> tokio::task::JoinHandle<()> {
    forge_pushes(app, EventSource::Github, after)
}

/// Pushes del agente a una forja (E12-S1: GitLab entra por el mismo contrato).
fn forge_pushes(app: PgPool, source: EventSource, after: String) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let push = CanonicalEvent {
                id: EventId::from_uuid(uuid::Uuid::now_v7()),
                tenant_id: TenantId::INTERNAL,
                source,
                kind: EventKind::new("push"),
                dedupe_key: DedupeKey::new(uuid::Uuid::now_v7().to_string()),
                correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
                subject: Subject {
                    repo: Some("acme/api".into()),
                    self_actor: true,
                    ..Subject::default()
                },
                payload: json!({ "ref": "refs/heads/fix-7", "after": after, "deleted": false }),
                raw_ref: RawRef::new("github:delivery/push"),
            };
            if let Ok(mut conn) = app.acquire().await {
                let _ = events::append(&mut conn, &push).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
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
        payload: json!({ "number": 7, "head_sha": ORIGIN_SHA }),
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
    let pusher = agent_pushes(app_pool(&pool).await);

    let reports = w.run_until_idle().await.unwrap();
    pusher.abort();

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

/// El primer verificador arma el repo del "agente" (el falso no escribe archivos) en un
/// subdirectorio `sub` (desde T-18e los `diff` de raíz corren antes que los `command`): base en
/// `main` y un cambio sin commit en `infra/prod/`.
fn diff_role(base: &str) -> String {
    role(&format!(
        "[[verifiers]]\n\
         name = \"fixture\"\n\
         kind = \"command\"\n\
         run = \"mkdir -p sub && cd sub && git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf\"\n\
         [[verifiers]]\n\
         name = \"diff\"\n\
         kind = \"diff\"\n\
         dir = \"sub\"\n\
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

/// E8-S7: un worker que murió verificando dejaba el issue en `verifying` para siempre. La
/// próxima vuelta de cualquier worker cierra la verificación vencida (`verification_lost`), el
/// issue vuelve a la cola y esa misma vuelta lo corre y lo verifica.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_verification_abandoned_by_a_dead_worker_is_reaped_and_rerun(pool: PgPool) {
    use ak_scheduler::{
        Clock, JobOutcome, LeaseConfig, ManualClock, Scheduler, SchedulerConfig, WorkerId,
    };
    use std::time::Duration;

    let s = setup("success", None);
    let id = common::new_issue(&pool, "verificar", Some("true"), 3).await;
    // El worker muerto: cerró el job (issue en `verifying`) con un reloj de hace una hora y
    // nunca registró el veredicto.
    let app = app_pool(&pool).await;
    let past = chrono::Utc::now() - chrono::TimeDelta::hours(1);
    let dead = Scheduler::new(
        app.clone(),
        SchedulerConfig::new(LeaseConfig {
            ttl: Duration::from_secs(30),
            grace: Duration::from_secs(1),
        }),
        ak_telemetry::Metrics::new().unwrap(),
    )
    .with_clock(Clock::Manual(ManualClock::new(past)));
    dead.schedule_actionable().await.unwrap();
    let lease = dead
        .checkout(&WorkerId::new("muerto"))
        .await
        .unwrap()
        .unwrap();
    dead.start_run(&lease).await.unwrap();
    dead.finish(&lease, JobOutcome::Completed).await.unwrap();
    assert_eq!(issue(&pool, id).await.state, IssueState::Verifying);

    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].issue_state, Some(IssueState::Done));
    let closed = issue(&pool, id).await;
    assert_eq!((closed.state, closed.attempts), (IssueState::Done, 1));
    let lost: String = sqlx::query_scalar(
        "SELECT verdict -> 'checks' -> 0 ->> 'reason' FROM verifications WHERE run_id = $1",
    )
    .bind(lease.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lost, "verification_lost");
    // El JSON que arma el scheduler (que no conoce ak-verifiers) respeta el contrato del
    // veredicto.
    let verdict: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let parsed: ak_verifiers::Verdict = serde_json::from_value(verdict).unwrap();
    assert_eq!(parsed.reasons(), vec![FailReason::VerificationLost]);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM verification_leases").await,
        0
    );
}

// --- E8-S8 ---------------------------------------------------------------------------------

/// D4: un issue cuyo agente ejecutó algo R2 (decisión `allow` de la política con `risk = R2`)
/// no se verifica con un `github_checks` sin `required_checks`: falla sin consultar la forja.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_r2_change_needs_required_checks(pool: PgPool) {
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
    let (id, correlation) = issue_from_pr(&pool, 1).await;
    {
        let app = app_pool(&pool).await;
        let mut conn = app.acquire().await.unwrap();
        policies::record_decision(
            &mut conn,
            TenantId::INTERNAL,
            correlation,
            json!({ "decision": "allow", "reason": "allowed", "risk": "R2", "policies": ["allow-r2-nonprod"] }),
        )
        .await
        .unwrap();
    }
    let mut w = worker(&pool, config).await;
    let pusher = agent_pushes(app_pool(&pool).await);
    let reports = w.run_until_idle().await.unwrap();
    pusher.abort();

    let verdict = reports[0].verdict.as_ref().unwrap();
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::Unverifiable],
        "{verdict:?}"
    );
    assert_eq!(
        verdict.checks[0].evidence["error"],
        "required_checks_missing"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(issue(&pool, id).await.state, IssueState::Failed);
}

/// D4: un requerido atado a una app de la plataforma lo podría crear el agente: no arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_required_check_from_a_platform_app_keeps_the_worker_from_starting(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role(
            "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\n\
             required_checks = [{ name = \"test\", app_id = 42 }]\n",
        ),
    );
    let mut config = s.config.clone();
    config.github_self_app_ids = vec![7, 42];
    let err = ak_worker::Worker::new(
        config.clone(),
        app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("un requerido de una app propia no arranca");
    assert!(err.to_string().contains("AK_GITHUB_SELF_APP_IDS"), "{err}");
    config.github_self_app_ids = vec![7];
    worker(&pool, config).await;
}

/// Menor de E8-S8: si el latido pierde el lease de la verificación (el reaper la cerró), los
/// verificadores en curso se cortan en vez de seguir hasta su tope.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn losing_the_verification_lease_cuts_the_running_verifiers(pool: PgPool) {
    use std::time::{Duration, Instant};

    let s = setup("success", None);
    let id = common::new_issue(&pool, "verificar", Some("sleep 30"), 1).await;
    let mut config = s.config.clone();
    config.lease_ttl = Duration::from_secs(3);
    config.verify_timeout = Duration::from_secs(60);
    let mut w = worker(&pool, config).await;
    // El "reaper" de otro worker: borra el lease apenas existe.
    let owner = pool.clone();
    let reaper = tokio::spawn(async move {
        loop {
            let _ = sqlx::query("DELETE FROM verification_leases")
                .execute(&owner)
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let started = Instant::now();
    let reports = w.run_until_idle().await.unwrap();
    reaper.abort();

    assert!(
        started.elapsed() < Duration::from_secs(20),
        "el verificador siguió hasta su tope: {:?}",
        started.elapsed()
    );
    assert!(reports[0].lease_lost, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::VerificationLost],
        "{verdict:?}"
    );
    assert_ne!(issue(&pool, id).await.state, IssueState::Verifying);
}

/// D1 de punta a punta: el "agente" commitea un cambio en `infra/prod/`, lo empuja (webhook
/// firmado con ese `after`) y vuelve su HEAD a la base. El diff lo ve por el push.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_pushed_commit_hidden_from_head_fails_the_diff(pool: PgPool) {
    let s = setup("success", None);
    let base = base_commit_id();
    let publish = BASE_COMMIT.replace("--allow-empty -m base", "-m publicado");
    let build = format!(
        "git init -q -b main && {BASE_COMMIT} && mkdir -p infra/prod && echo x > infra/prod/main.tf \
         && git add infra && {publish}"
    );
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("{build} && git rev-parse HEAD")])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let published = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    write_role(
        &s.roles,
        &role(&format!(
            "[[verifiers]]\n\
             name = \"fixture\"\n\
             kind = \"command\"\n\
             run = \"mkdir -p sub && cd sub && {build} && git checkout -q --detach HEAD~1\"\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             dir = \"sub\"\n\
             base = \"{base}\"\n\
             repo = \"acme/api\"\n\
             forbidden_paths = [\"infra/prod/\"]\n"
        )),
    );
    let id = common::new_issue(&pool, "Tocar prod", None, 2).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let pusher = agent_pushes_of(app_pool(&pool).await, published.clone());
    let report = w.tick().await.unwrap().runs.remove(0);
    pusher.abort();

    let verdict = report.verdict.as_ref().unwrap();
    assert!(verdict.checks[0].passed, "{verdict:?}");
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::ForbiddenPath],
        "{verdict:?}"
    );
    assert_eq!(verdict.checks[1].evidence["head_sha"], base);
    assert_eq!(verdict.checks[1].evidence["pushed"], json!([published]));
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
}

/// GitLab falso: el último pipeline del commit y sus jobs (E12-S1). Cuenta las consultas.
async fn fake_gitlab(calls: Arc<AtomicUsize>) -> String {
    async fn pipelines(
        State(calls): State<Arc<AtomicUsize>>,
        axum::extract::Path(project): axum::extract::Path<String>,
    ) -> axum::Json<serde_json::Value> {
        assert_eq!(project, "acme/api");
        calls.fetch_add(1, Ordering::SeqCst);
        axum::Json(json!([{ "id": 2366, "sha": SHA, "status": "success" }]))
    }
    async fn jobs(
        axum::extract::Path((project, pipeline)): axum::extract::Path<(String, u64)>,
    ) -> axum::Json<serde_json::Value> {
        assert_eq!((project.as_str(), pipeline), ("acme/api", 2366));
        axum::Json(json!([{ "name": "test", "status": "success", "allow_failure": false }]))
    }
    let app = axum::Router::new()
        .route("/projects/{id}/pipelines", get(pipelines))
        .route("/projects/{id}/pipelines/{pid}/jobs", get(jobs))
        .with_state(calls);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

/// E12-S1 de punta a punta: `gitlab_checks` verifica el push del agente a GitLab (no el de
/// GitHub del repo con el mismo nombre) contra el pipeline del GitLab falso y cierra el issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_checks_verify_the_agent_push_to_gitlab(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role(
            "[[verifiers]]\nname = \"ci\"\nkind = \"gitlab_checks\"\nrepo = \"acme/api\"\n\
             required_jobs = [\"test\"]\ntimeout_secs = 2\n",
        ),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let mut config = s.config.clone();
    config.gitlab_api_url = fake_gitlab(Arc::clone(&calls)).await;

    // Solo un push a GitHub del mismo nombre: no hay commit que verificar en GitLab.
    let (first, _) = issue_from_pr(&pool, 1).await;
    let mut w = worker(&pool, config.clone()).await;
    let github = agent_pushes(app_pool(&pool).await);
    let reports = w.run_until_idle().await.unwrap();
    github.abort();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert_eq!(
        verdict.reasons(),
        vec![FailReason::MissingRef],
        "{verdict:?}"
    );
    assert_eq!(verdict.checks[0].kind, "gitlab_checks");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_ne!(issue(&pool, first).await.state, IssueState::Done);

    let (second, _) = issue_from_pr(&pool, 1).await;
    let gitlab = forge_pushes(app_pool(&pool).await, EventSource::Gitlab, SHA.to_owned());
    let reports = w.run_until_idle().await.unwrap();
    gitlab.abort();
    let last = reports.last().expect("corrió el segundo issue");
    let verdict = last.verdict.as_ref().unwrap();
    assert!(verdict.passed, "{verdict:?}");
    assert_eq!(verdict.checks[0].evidence["sha"], SHA);
    assert_eq!(issue(&pool, second).await.state, IssueState::Done);
    assert!(calls.load(Ordering::SeqCst) >= 1);
}

/// T-10a en modo host: un rol con `kind = "findings"` + `report` carga y verifica el entregable:
/// (a) con `hallazgos.json`, `AUDITORIA.md` y el archivo citado válidos, el issue pasa a `done`;
/// (b) con un `file` inexistente, falla con `invalid_findings`, reencola y el wake siguiente
/// recibe el veredicto en L2.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn findings_verifier_passes_valid_deliverable_and_requeues_invalid_with_l2_verdict(
    pool: PgPool,
) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role(
            "[[verifiers]]\nname = \"auditoria\"\nkind = \"findings\"\n\
             file = \"hallazgos.json\"\nreport = \"AUDITORIA.md\"\n",
        ),
    );

    // (a) Entregable válido -> issue `done`.
    let valid_dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(valid_dir.path().join("src")).unwrap();
    std::fs::write(valid_dir.path().join("src/lexer.c"), "int a;\nint b;\n").unwrap();
    std::fs::write(valid_dir.path().join("AUDITORIA.md"), "# Auditoría\n").unwrap();
    let valid_json = json!({
        "version": 1,
        "findings": [{
            "id": "H-001",
            "title": "Falta validar largo",
            "severity": "high",
            "category": "security",
            "file": "src/lexer.c",
            "line": 2,
            "evidence": "Se lee sin revisar límites.",
            "proposed_issue": {
                "title": "Validar largo en lexer",
                "body": "Agregar chequeo de límites en src/lexer.c.",
                "verify_cmd": "make test"
            }
        }]
    });
    std::fs::write(
        valid_dir.path().join("hallazgos.json"),
        serde_json::to_vec_pretty(&valid_json).unwrap(),
    )
    .unwrap();

    let mut config_ok = s.config.clone();
    config_ok.agent_env = config_ok
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", valid_dir.path().display().to_string());
    config_ok.allowed_env.push("FAKE_COPY_DIR".into());

    let (ok_issue, _) = issue_from_pr(&pool, 2).await;
    let mut w_ok = worker(&pool, config_ok).await;
    let reports = w_ok.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().unwrap();
    assert!(verdict.passed, "{verdict:?}");
    assert_eq!(verdict.checks[0].kind, "findings");
    assert_eq!(verdict.checks[0].evidence["findings"], 1);
    assert_eq!(issue(&pool, ok_issue).await.state, IssueState::Done);

    // (b) `file` inexistente -> `invalid_findings`, vuelve a la cola y el wake siguiente recibe
    // el veredicto en L2.
    let bad_dir = tempfile::tempdir().unwrap();
    std::fs::write(bad_dir.path().join("AUDITORIA.md"), "# Auditoría\n").unwrap();
    let bad_json = json!({
        "version": 1,
        "findings": [{
            "id": "H-404",
            "title": "Referencia rota",
            "severity": "medium",
            "category": "correctness",
            "file": "src/no_existe.c",
            "line": 10,
            "evidence": "Cita un archivo inexistente.",
            "proposed_issue": {
                "title": "Corregir ruta",
                "body": "Citar un archivo real."
            }
        }]
    });
    std::fs::write(
        bad_dir.path().join("hallazgos.json"),
        serde_json::to_vec_pretty(&bad_json).unwrap(),
    )
    .unwrap();

    let mut config_bad = s.config.clone();
    config_bad.agent_env = config_bad
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", bad_dir.path().display().to_string());
    config_bad.allowed_env.push("FAKE_COPY_DIR".into());

    let (bad_issue, _) = issue_from_pr(&pool, 2).await;
    let mut w_bad = worker(&pool, config_bad).await;
    let first_tick = w_bad.tick().await.unwrap();
    assert_eq!(first_tick.runs.len(), 1, "{first_tick:?}");
    let first_verdict = first_tick.runs[0].verdict.as_ref().unwrap();
    assert!(!first_verdict.passed);
    assert_eq!(first_verdict.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(issue(&pool, bad_issue).await.state, IssueState::Queued);

    // Segundo wake: L2 recibe el veredicto fallido del primero.
    let second_tick = w_bad.tick().await.unwrap();
    assert_eq!(second_tick.runs.len(), 1, "{second_tick:?}");
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), second_tick.runs[0].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(
        l2.contains("auditoria (findings): invalid_findings")
            && l2.contains("file_not_found")
            && l2.contains("H-404"),
        "L2 del segundo wake tiene que llevar el veredicto fallido: {l2}"
    );
}
