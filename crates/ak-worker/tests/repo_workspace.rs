//! Directorio de la corrida como clon del espejo (T-08, ADR-0074 §3) en modo host:
//! `claude` FALSO, repos de origen locales armados desde Rust y Postgres real.

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::{Clock, JobOutcome, ManualClock, RoleCachePolicy, TtlPolicy};
use ak_store::issues::BlockReason;
use ak_store::{PgPool, issues};
use ak_worker::RunPaths;
use ak_worker::repo::issue_branch_name;
use chrono::{DateTime, Utc};
use common::{ROLE, app_pool, issue, setup, worker, write_role};
use uuid::Uuid;

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let out = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "user.name=ak-test",
            "-c",
            "user.email=ak-test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_origin_repo(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "repo inicial\n").unwrap();
    git_ok(dir, &["add", "README.md"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn registry_for(name: &str, origin: &Path, default_branch: &str) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"{default_branch}\"\n",
        origin.display()
    );
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(
    pool: &PgPool,
    title: &str,
    verify_cmd: Option<&str>,
    max_attempts: u32,
    repo: Option<&str>,
) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea sobre repositorio".into(),
        verify_cmd: verify_cmd.map(str::to_owned),
        max_attempts,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: repo.map(str::to_owned),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue = issues::request(&mut tx, &request).await.unwrap();
    tx.commit().await.unwrap();
    issue.id
}

/// Test 5: issue con `subject.repo` registrado → el agente corre dentro del clon en
/// `ak/issue-<id>`, sin remotos, junto al contenido del repo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn registered_repo_clones_into_run_workdir_and_agent_runs_inside_it(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "agent_output.txt")
        .with("FAKE_EVAL_TEXT", "escrito por el agente\n");
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    let id = new_issue_with_repo(&pool, "Editar repo", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let paths = RunPaths::new(s.workspaces.path(), report.run_id);
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("README.md")).unwrap(),
        "repo inicial\n"
    );
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("agent_output.txt")).unwrap(),
        "escrito por el agente\n"
    );
    assert_eq!(
        git_ok(&paths.workdir, &["symbolic-ref", "HEAD"]),
        format!("refs/heads/{}", issue_branch_name(id))
    );
    assert_eq!(git_ok(&paths.workdir, &["rev-parse", "HEAD"]), main_sha);
    assert_eq!(git_ok(&paths.workdir, &["remote"]), "");
}

/// Test 6: rol con `[[verifiers]] kind = "diff"` y base simbólica `main`: `runs.base_pins` trae
/// el commit de `main` del origen y el veredicto no es `diff_unavailable` ni `base_unpinned`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn diff_verifier_pins_symbolic_default_branch_from_cloned_repo(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let mut s = setup("eval_write", None);
    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[verifiers]]\n\
             name = \"diff\"\n\
             kind = \"diff\"\n\
             base = \"main\"\n\
             max_files = 10\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_EVAL_PATH", "patch.txt")
        .with("FAKE_EVAL_TEXT", "cambio válido\n");
    s.config
        .allowed_env
        .extend(["FAKE_EVAL_PATH", "FAKE_EVAL_TEXT"].map(str::to_owned));

    let id = new_issue_with_repo(&pool, "Con diff", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let base_pins: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT base_pins FROM runs WHERE id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let pins = base_pins.expect("runs.base_pins debe quedar grabado");
    assert_eq!(pins["diff"]["pinned"], main_sha, "base_pins: {pins}");

    let verdict: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(verdict["passed"], true, "veredicto: {verdict}");
    let diff_check = verdict["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "diff")
        .expect("check diff");
    assert_eq!(diff_check["passed"], true, "{diff_check}");
    assert_ne!(diff_check["reason"], "diff_unavailable");
    assert_ne!(diff_check["reason"], "base_unpinned");
}

/// Test 7a: origen caído tras arrancar el worker → el agente no se lanza, el job vuelve con
/// `not_before` en el futuro, el breaker no cuenta y, al agotar los intentos, el issue queda
/// `blocked` con `repo_unavailable`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unavailable_origin_requeues_with_backoff_and_exhausts_into_repo_unavailable(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let down = tmp.path().join("origin-down");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(&pool, "Origen caído", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    // El origen desaparece después de que el worker arrancó.
    std::fs::rename(&origin, &down).unwrap();

    // `default_max_attempts` del scheduler en el worker es 3 → 4 corridas (intentos 0, 1, 2, 3).
    for attempt in 0..3 {
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs.len(), 1, "intento {attempt}: {tick:?}");
        let run = &tick.runs[0];
        let retry_after = match run.job_outcome {
            Some(JobOutcome::RepoUnavailable { retry_after }) => retry_after,
            other => panic!("esperaba RepoUnavailable en intento {attempt}, llegó {other:?}"),
        };
        assert!(retry_after >= Duration::from_secs(30), "{retry_after:?}");
        assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
        // El falso nunca se lanzó.
        assert!(
            std::fs::read_dir(s.record.path()).unwrap().next().is_none(),
            "el agente no debió lanzarse"
        );
        // Antes de vencer `not_before`, una vuelta nueva no corre nada.
        let idle = w.tick().await.unwrap();
        assert!(idle.runs.is_empty(), "respetó not_before: {idle:?}");

        clock.advance(retry_after + Duration::from_secs(1));
    }

    // Cuarta corrida: agota intentos y bloquea con `repo_unavailable`.
    let last = w.tick().await.unwrap();
    assert_eq!(last.runs.len(), 1, "{last:?}");
    assert!(matches!(
        last.runs[0].job_outcome,
        Some(JobOutcome::RepoUnavailable { .. })
    ));
    let blocked = issue(&pool, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (IssueState::Blocked, Some(BlockReason::RepoUnavailable))
    );
    assert!(std::fs::read_dir(s.record.path()).unwrap().next().is_none());
    let breaker_trips: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'breaker.tripped'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(breaker_trips, 0);
    let reason: String =
        sqlx::query_scalar("SELECT payload->>'reason' FROM events WHERE kind = 'job.failed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason, "repo_unavailable");
}

/// Test 7b: recuperación cuando el origen vuelve antes de agotar los intentos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unavailable_origin_recovers_when_origin_returns_before_exhaustion(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let down = tmp.path().join("origin-down");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(&pool, "Origen vuelve", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    std::fs::rename(&origin, &down).unwrap();
    let first = w.tick().await.unwrap();
    assert_eq!(first.runs.len(), 1);
    let retry_after = match first.runs[0].job_outcome {
        Some(JobOutcome::RepoUnavailable { retry_after }) => retry_after,
        other => panic!("esperaba RepoUnavailable, llegó {other:?}"),
    };
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    // El origen vuelve y vence el backoff.
    std::fs::rename(&down, &origin).unwrap();
    clock.advance(retry_after + Duration::from_secs(1));

    let second = w.tick().await.unwrap();
    assert_eq!(second.runs.len(), 1, "{second:?}");
    assert_eq!(second.runs[0].outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let paths = RunPaths::new(s.workspaces.path(), second.runs[0].run_id);
    assert_eq!(
        std::fs::read_to_string(paths.workdir.join("README.md")).unwrap(),
        "repo inicial\n"
    );
}

/// Test 8: `subject.repo` fuera del registro → directorio vacío como hoy y la corrida corre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unregistered_repo_runs_in_empty_workdir(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);

    let id = new_issue_with_repo(&pool, "Repo externo", None, 3, Some("acme/externo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].outcome, "completed");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let paths = RunPaths::new(s.workspaces.path(), reports[0].run_id);
    assert!(paths.workdir.is_dir());
    assert!(!paths.workdir.join(".git").exists());
}

/// Test 9: segundo wake que reanuda (`Resume`, modo host) no vuelve a clonar y conserva un
/// archivo sin commitear que dejó la primera corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn resuming_wake_reuses_workdir_without_recloning(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("max_turns", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.cache_by_role = BTreeMap::from([(
        ROLE.to_owned(),
        RoleCachePolicy {
            ttl_policy: TtlPolicy::FiveMinutes,
            batch_window: Duration::from_secs(60),
            batch_min: 1,
        },
    )]);
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);

    let id = new_issue_with_repo(
        &pool,
        "Reanudar con repo",
        Some("test -f uncommitted.txt"),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_clock(Clock::Manual(clock.clone()));

    let first_tick = w.tick().await.unwrap();
    assert_eq!(first_tick.runs.len(), 1);
    let first = &first_tick.runs[0];
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
    let first_paths = RunPaths::new(s.workspaces.path(), first.run_id);
    assert!(first_paths.workdir.join(".git").is_dir());
    // Simulamos un archivo sin commitear dejado por la primera corrida.
    let dirty = first_paths.workdir.join("uncommitted.txt");
    std::fs::write(&dirty, "borrador vivo\n").unwrap();

    // Quitamos el origen para probar además que `Resume` ni sincroniza ni clona.
    let down = tmp.path().join("origin-gone");
    std::fs::rename(&origin, &down).unwrap();

    // Segundo wake 2 minutos después (dentro del TTL de 5 min): reanuda en el mismo workdir.
    clock.advance(Duration::from_secs(120));
    let second_tick = w.tick().await.unwrap();
    assert_eq!(second_tick.runs.len(), 1, "{second_tick:?}");
    let second = &second_tick.runs[0];
    let (wake_mode, workspace_run_id): (Option<String>, Option<Uuid>) =
        sqlx::query_as("SELECT wake_mode, workspace_run_id FROM runs WHERE id = $1")
            .bind(second.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("resume"));
    assert_eq!(workspace_run_id, Some(first.run_id.as_uuid()));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert_eq!(std::fs::read_to_string(&dirty).unwrap(), "borrador vivo\n");
}
