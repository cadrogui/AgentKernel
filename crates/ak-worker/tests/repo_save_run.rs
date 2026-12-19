//! Guardado de la rama del issue al cierre de toda corrida (T-09b, ADR-0074 §4) en modo host:
//! `claude` FALSO, repos de origen locales armados desde Rust y Postgres real.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, TenantId};
use ak_drivers::{BudgetGate, BudgetScope};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::JobOutcome;
use ak_store::issues::BlockReason;
use ak_store::{PgPool, api_keys, issues, runs};
use ak_worker::RunPaths;
use ak_worker::repo::issue_branch_name;
use ak_worker::repo_save::{SNAPSHOT_AUTHOR_EMAIL, SNAPSHOT_AUTHOR_NAME, SNAPSHOT_MESSAGE_PREFIX};
use common::{ROLE, app_pool, issue, setup, worker, write_role, write_role_with_credentials};
use uuid::Uuid;

fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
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
        .stdin(Stdio::null());
    cmd
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, args).output().expect("ejecutar git");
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

fn assert_no_temp_dirs(repos_dir: &Path, owner: &str) {
    let owner_dir = repos_dir.join(owner);
    if !owner_dir.exists() {
        return;
    }
    for entry in std::fs::read_dir(&owner_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".save-"),
            "quedó un temporal en {}: {name}",
            owner_dir.display()
        );
    }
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

async fn create_operate_key(pool: &PgPool) -> (String, String) {
    let prefix = "0123456789abcdef".to_owned();
    let secret = "secreto-de-la-key-de-prueba".to_owned();
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(&secret)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: TenantId::INTERNAL,
            prefix: prefix.clone(),
            secret_sha256: sha,
            owner: "operador".to_owned(),
            label: "test".to_owned(),
            scopes: vec!["operate".to_owned()],
        },
    )
    .await
    .unwrap();
    (prefix, secret)
}

fn enable_touch_env(s: &mut common::Setup, path: &str, text: &str) {
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", path)
        .with("FAKE_TOUCH_TEXT", text);
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT"].map(str::to_owned));
}

struct AtNinetyNinePercent;

impl BudgetGate for AtNinetyNinePercent {
    fn remaining(&self, _: &BudgetScope) -> Option<u64> {
        Some(1_000_000 - 990_000)
    }
}

/// 1. Cambios sin commitear → `completed`: `runs.saved_commit` es la punta de `ak/issue-<id>` en
///    el espejo, es un commit de foto con la identidad fija y contiene el archivo;
///    `runs.workspace_repo` es el nombre del repo; la verificación corre después como siempre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn uncommitted_changes_create_snapshot_and_run_verification(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let verify_marker = tmp.path().join("verified.ok");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    enable_touch_env(&mut s, "uncommitted.txt", "trabajo sin commitear\n");

    let verify_cmd = format!(
        "test -f uncommitted.txt && printf ok > '{}'",
        verify_marker.display()
    );
    let id = new_issue_with_repo(
        &pool,
        "Foto al cerrar",
        Some(&verify_cmd),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert!(verify_marker.exists(), "la verificación debió correr");

    let saved = report
        .saved_commit
        .as_deref()
        .expect("saved_commit en RunReport");
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::saved_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved)
    );
    assert_eq!(
        runs::workspace_repo(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some("acme/demo")
    );

    let mirror = repos_dir.join("acme/demo.git");
    let branch = issue_branch_name(id);
    assert_eq!(
        git_ok(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]),
        saved
    );
    let meta = git_ok(
        &mirror,
        &["show", "-s", "--format=%an|%ae|%cn|%ce|%s", saved],
    );
    let expected_prefix = format!(
        "{SNAPSHOT_AUTHOR_NAME}|{SNAPSHOT_AUTHOR_EMAIL}|{SNAPSHOT_AUTHOR_NAME}|{SNAPSHOT_AUTHOR_EMAIL}|{SNAPSHOT_MESSAGE_PREFIX}{})",
        report.run_id
    );
    assert_eq!(meta, expected_prefix);
    assert_eq!(
        git_ok(&mirror, &["show", &format!("{saved}:uncommitted.txt")]),
        "trabajo sin commitear"
    );
    assert_no_temp_dirs(&repos_dir, "acme");
}

/// 2. El agente commitea → `saved_commit` es exactamente su `HEAD`, sin commit de foto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_commits_save_head_without_snapshot(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    enable_touch_env(&mut s, "committed.txt", "ya commiteado\n");
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_GIT_ACTION", "commit")
        .with("FAKE_GIT_COMMIT_MSG", "cambio del agente");
    s.config
        .allowed_env
        .extend(["FAKE_GIT_ACTION", "FAKE_GIT_COMMIT_MSG"].map(str::to_owned));

    let _id = new_issue_with_repo(&pool, "Commit del agente", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    let saved = report.saved_commit.as_deref().expect("saved_commit");

    let paths = RunPaths::new(s.workspaces.path(), report.run_id);
    let clone_head = git_ok(&paths.workdir, &["rev-parse", "HEAD"]);
    assert_eq!(
        saved, clone_head,
        "sin foto extra cuando el árbol está limpio"
    );

    let mirror = repos_dir.join("acme/demo.git");
    let subject = git_ok(&mirror, &["show", "-s", "--format=%an|%s", saved]);
    assert_eq!(subject, "Fake Agent|cambio del agente");
}

/// 3. Segundo wake `Fresh` (resume apagado) tras verificación fallida: el directorio nuevo
///    arranca en el `saved_commit` de la primera corrida y tiene su archivo; su propio
///    `saved_commit` desciende del anterior.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn fresh_second_wake_after_failed_verification_starts_from_saved_commit(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.resume_max_context_tokens = 0; // Fresh obligatorio en el segundo wake.
    enable_touch_env(&mut s, "step1.txt", "wake 1\n");

    let verify_cmd = "test -f step1.txt && test -f step2.txt";
    let _id = new_issue_with_repo(
        &pool,
        "Dos wakes fresh",
        Some(verify_cmd),
        3,
        Some("acme/demo"),
    )
    .await;

    let mut w1 = worker(&pool, s.config.clone()).await;
    let tick1 = w1.tick().await.unwrap();
    assert_eq!(tick1.runs.len(), 1);
    let r1 = &tick1.runs[0];
    assert_eq!(r1.issue_state, Some(IssueState::Queued));
    let saved1 = r1.saved_commit.as_deref().expect("saved_commit wake 1");

    // Segundo wake Fresh: escribe `step2.txt` y la verificación pasa solo si `step1.txt` vino
    // del clon de `ak/issue-<id>`.
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", "step2.txt")
        .with("FAKE_TOUCH_TEXT", "wake 2\n");
    let mut w2 = worker(&pool, s.config.clone()).await;
    let tick2 = w2.tick().await.unwrap();
    assert_eq!(tick2.runs.len(), 1);
    let r2 = &tick2.runs[0];
    assert_eq!(r2.issue_state, Some(IssueState::Done));
    let saved2 = r2.saved_commit.as_deref().expect("saved_commit wake 2");
    assert_ne!(saved1, saved2);

    let paths2 = RunPaths::new(s.workspaces.path(), r2.run_id);
    assert_eq!(
        git_ok(&paths2.workdir, &["rev-parse", "HEAD"]),
        saved1,
        "el clon del wake 2 debió arrancar en el saved_commit del wake 1"
    );
    assert_eq!(
        std::fs::read_to_string(paths2.workdir.join("step1.txt")).unwrap(),
        "wake 1\n"
    );
    let mirror = repos_dir.join("acme/demo.git");
    let status = git_cmd(&mirror, &["merge-base", "--is-ancestor", saved1, saved2])
        .status()
        .unwrap();
    assert!(status.success(), "saved2 debe descender de saved1");
}

/// 4. Segundo wake `Resume` (modo host): reutiliza el directorio, hereda `workspace_repo` y
///    vuelve a guardar; la rama del espejo avanza y conserva la punta anterior como ancestro.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn resume_second_wake_inherits_workspace_repo_and_advances_mirror(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.resume_max_context_tokens = 60_000;
    enable_touch_env(&mut s, "step1.txt", "wake 1\n");

    let verify_cmd = "test -f step1.txt && test -f step2.txt";
    let _id = new_issue_with_repo(
        &pool,
        "Dos wakes resume",
        Some(verify_cmd),
        3,
        Some("acme/demo"),
    )
    .await;

    let mut w1 = worker(&pool, s.config.clone()).await;
    let r1 = w1.tick().await.unwrap().runs.pop().unwrap();
    assert_eq!(r1.issue_state, Some(IssueState::Queued));
    let saved1 = r1.saved_commit.as_deref().expect("saved_commit wake 1");

    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", "step2.txt")
        .with("FAKE_TOUCH_TEXT", "wake 2\n");
    let mut w2 = worker(&pool, s.config.clone()).await;
    let r2 = w2.tick().await.unwrap().runs.pop().unwrap();
    assert_eq!(r2.issue_state, Some(IssueState::Done));
    let saved2 = r2.saved_commit.as_deref().expect("saved_commit wake 2");
    assert_ne!(saved1, saved2);

    // Confirmar que efectivamente fue `resume` y heredó `workspace_repo`.
    let (wake_mode, workspace_run_id): (Option<String>, Option<Uuid>) =
        sqlx::query_as("SELECT wake_mode, workspace_run_id FROM runs WHERE id = $1")
            .bind(r2.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("resume"));
    assert_eq!(workspace_run_id, Some(r1.run_id.as_uuid()));

    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::workspace_repo(&mut conn, r2.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some("acme/demo")
    );
    assert_eq!(
        runs::saved_commit(&mut conn, r2.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved2)
    );

    let mirror = repos_dir.join("acme/demo.git");
    let status = git_cmd(&mirror, &["merge-base", "--is-ancestor", saved1, saved2])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "saved2 debe conservar saved1 como ancestro"
    );
    assert_eq!(
        git_ok(&mirror, &["show", &format!("{saved2}:step2.txt")]),
        "wake 2"
    );
}

/// 5. Un caso por resultado con trabajo en el directorio: falla del agente (`corrupt`),
///    `max_turns`, `needs_human` (`ask_human`), corte por presupuesto (`budget_turns`) y
///    reintento del proveedor (`api_529`). En todos `saved_commit` queda escrito y el archivo
///    está en el espejo.
async fn assert_outcome_saves_branch(
    pool: PgPool,
    scenario: &str,
    needs_human_role: bool,
    use_budget_gate: bool,
    expected_outcome: &str,
) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup(scenario, None);
    if needs_human_role {
        write_role(
            &s.roles,
            &format!(
                "name = \"{ROLE}\"\n\
                 tools = [\"Bash\", \"Read\", \"Edit\"]\n\
                 [agent]\n\
                 allow_needs_human = true\n\
                 [[profiles]]\n\
                 name = \"dev-subscription\"\n\
                 harness = \"claude_code_cli\"\n\
                 provider = \"subscription\"\n\
                 model = \"claude-sonnet-5-5\"\n\
                 max_turns = 30\n"
            ),
        );
    }
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    let file_name = format!("work_{scenario}.txt");
    let file_body = format!("contenido de {scenario}\n");
    enable_touch_env(&mut s, &file_name, &file_body);

    let id = new_issue_with_repo(
        &pool,
        &format!("Escenario {scenario}"),
        None,
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;
    if use_budget_gate {
        w.set_budget_gate(Arc::new(AtNinetyNinePercent));
    }
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1, "escenario {scenario}: {tick:?}");
    let report = &tick.runs[0];
    assert!(
        report.outcome.contains(expected_outcome),
        "escenario {scenario}: outcome={}",
        report.outcome
    );
    let saved = report
        .saved_commit
        .as_deref()
        .unwrap_or_else(|| panic!("escenario {scenario}: esperaba saved_commit"));

    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::saved_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved),
        "escenario {scenario}"
    );

    let mirror = repos_dir.join("acme/demo.git");
    let branch = issue_branch_name(id);
    assert_eq!(
        git_ok(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]),
        saved,
        "escenario {scenario}"
    );
    assert_eq!(
        git_ok(&mirror, &["show", &format!("{saved}:{file_name}")]),
        file_body.trim_end(),
        "escenario {scenario}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saves_branch_on_agent_failure(pool: PgPool) {
    assert_outcome_saves_branch(pool, "corrupt", false, false, "corrupt_output").await;
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saves_branch_on_max_turns(pool: PgPool) {
    assert_outcome_saves_branch(pool, "max_turns", false, false, "max_turns").await;
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saves_branch_on_needs_human(pool: PgPool) {
    assert_outcome_saves_branch(pool, "ask_human", true, false, "needs_human").await;
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saves_branch_on_budget_abort(pool: PgPool) {
    assert_outcome_saves_branch(pool, "budget_turns", false, true, "aborted_budget").await;
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn saves_branch_on_provider_retry(pool: PgPool) {
    assert_outcome_saves_branch(pool, "api_529", false, false, "api_error").await;
}

/// 6. Historia sin relación con la base → issue `blocked` con `repo_save_failed`,
///    `RunReport::job_outcome == RepoSaveFailed`, evento `repo.save_failed` con
///    `reason = "unrelated_history"` y sin campos extra, `saved_commit` nulo, espejo sin
///    `ak/issue-<id>`, sin temporales, la verificación NO corrió, y `reopen_with_key` devuelve
///    el issue a la cola.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unrelated_history_blocks_with_repo_save_failed_skips_verify_and_can_reopen(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let verify_marker = tmp.path().join("verify_must_not_run");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_GIT_ACTION", "unrelated_history");
    s.config.allowed_env.push("FAKE_GIT_ACTION".to_owned());

    let verify_cmd = format!("printf ran > '{}'", verify_marker.display());
    let id = new_issue_with_repo(
        &pool,
        "Historia huérfana",
        Some(&verify_cmd),
        3,
        Some("acme/demo"),
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::RepoSaveFailed));
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert_eq!(report.saved_commit, None);
    assert!(
        !verify_marker.exists(),
        "la verificación no debe correr cuando falla el guardado"
    );

    let blocked = issue(&pool, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (IssueState::Blocked, Some(BlockReason::RepoSaveFailed))
    );

    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::saved_commit(&mut conn, report.run_id).await.unwrap(),
        None
    );

    let payloads: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'repo.save_failed'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(payloads.len(), 1);
    let obj = payloads[0].as_object().unwrap();
    assert_eq!(obj.len(), 6, "payload exacto de parte B: {obj:?}");
    assert_eq!(obj["issue_id"], serde_json::json!(id));
    assert_eq!(obj["run_id"], serde_json::json!(report.run_id));
    assert_eq!(obj["role"], serde_json::json!(ROLE));
    assert_eq!(obj["repo"], serde_json::json!("acme/demo"));
    assert_eq!(obj["reason"], serde_json::json!("unrelated_history"));
    assert!(obj.contains_key("job_id"));

    let mirror = repos_dir.join("acme/demo.git");
    let branch = issue_branch_name(id);
    let ref_check = git_cmd(
        &mirror,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ],
    )
    .status()
    .unwrap();
    assert!(!ref_check.success(), "el espejo no debe tener {branch}");
    assert_no_temp_dirs(&repos_dir, "acme");

    // Reabrir con `reopen_with_key` devuelve el issue a la cola.
    let (prefix, secret) = create_operate_key(&pool).await;
    let mut tx = app.begin().await.unwrap();
    issues::reopen_with_key(&mut tx, id, &prefix, &secret, Some("Reintentar limpio"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let reopened = issue(&pool, id).await;
    assert_eq!(reopened.state, IssueState::Queued);
    assert_eq!(reopened.block_reason, None);
}

/// 7. Una falla al guardar gana sobre un reintento del proveedor (`api_529` más historia sin
///    relación): `blocked`/`repo_save_failed`, no `ProviderUnavailable`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn save_failure_wins_over_provider_retry(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("api_529", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_GIT_ACTION", "unrelated_history");
    s.config.allowed_env.push("FAKE_GIT_ACTION".to_owned());

    let id = new_issue_with_repo(&pool, "529 + huérfana", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::RepoSaveFailed));
    assert_eq!(reports[0].issue_state, Some(IssueState::Blocked));
    assert_eq!(reports[0].saved_commit, None);
    let blocked = issue(&pool, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (IssueState::Blocked, Some(BlockReason::RepoSaveFailed))
    );
}

/// 8. Agente no lanzado (credencial denegada): no se intenta guardar, `saved_commit` nulo y el
///    resultado sigue siendo `CredentialDenied`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unlaunched_agent_does_not_attempt_save(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    // Rol que declara una credencial inexistente en el catálogo → `CredentialDenied` antes de
    // lanzar al agente.
    write_role_with_credentials(&s.roles, &["missing-cred"]);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());

    let id = new_issue_with_repo(&pool, "Credencial denegada", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::CredentialDenied));
    assert_eq!(reports[0].saved_commit, None);
    let blocked = issue(&pool, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (IssueState::Blocked, Some(BlockReason::CredentialDenied))
    );
    assert!(
        !repos_dir.join("acme/demo.git").exists(),
        "no debió tocar ni crear el espejo"
    );
}

/// 9. Lease perdido durante la corrida: no se guarda y el espejo no cambia.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_skips_save_and_leaves_mirror_untouched(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("hang", Some(30));
    s.config.lease_ttl = Duration::from_secs(3);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    enable_touch_env(&mut s, "lost_work.txt", "no debe guardarse\n");

    let id = new_issue_with_repo(&pool, "Lease perdido", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let thief = common::steal_lease_once_running(&pool, s.record.path(), id);
    let tick = w.tick().await.unwrap();
    thief.await.unwrap();

    assert_eq!(tick.runs.len(), 1);
    let run = &tick.runs[0];
    assert!(run.lease_lost, "{run:?}");
    assert_eq!(run.saved_commit, None);

    let mirror = repos_dir.join("acme/demo.git");
    let branch = issue_branch_name(id);
    let ref_check = git_cmd(
        &mirror,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ],
    )
    .status()
    .unwrap();
    assert!(
        !ref_check.success(),
        "el espejo no debe tener {branch} cuando se perdió el lease"
    );
    assert_no_temp_dirs(&repos_dir, "acme");
}

/// 10. T-09c (H40, modo host): el agente commitea con la identidad heredada del entorno →
///     `runs.saved_commit` es su `HEAD` (sin foto) y, leído del espejo, autor y committer
///     coinciden exactamente con `AgentKernel (<rol>)` y `<rol>@agents.agentkernel.local`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_commit_with_inherited_identity_uses_role_identity(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    enable_touch_env(&mut s, "role_commit.txt", "con identidad del rol\n");
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_GIT_ACTION", "commit")
        .with("FAKE_GIT_IDENTITY", "inherit")
        .with("FAKE_GIT_COMMIT_MSG", "cambio con identidad del rol");
    s.config.allowed_env.extend(
        [
            "FAKE_GIT_ACTION",
            "FAKE_GIT_IDENTITY",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let id = new_issue_with_repo(&pool, "Identidad del rol", None, 3, Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let saved = report.saved_commit.as_deref().expect("saved_commit");
    let paths = RunPaths::new(s.workspaces.path(), report.run_id);
    let clone_head = git_ok(&paths.workdir, &["rev-parse", "HEAD"]);
    assert_eq!(
        saved, clone_head,
        "sin foto extra cuando el árbol está limpio"
    );

    let mirror = repos_dir.join("acme/demo.git");
    let branch = issue_branch_name(id);
    assert_eq!(
        git_ok(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]),
        saved
    );
    let meta = git_ok(
        &mirror,
        &["show", "-s", "--format=%an|%ae|%cn|%ce|%s", saved],
    );
    assert_eq!(
        meta,
        format!(
            "AgentKernel ({ROLE})|{ROLE}@agents.agentkernel.local|AgentKernel ({ROLE})|{ROLE}@agents.agentkernel.local|cambio con identidad del rol"
        )
    );
}

/// 11. T-09c (H40, wake `Resume` en modo host): el commit de la corrida reanudada lleva la
///     misma identidad del rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn resume_wake_commit_carries_same_role_identity(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let mut s = setup("success", None);
    s.config.repos = registry_for("acme/demo", &origin, "main");
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.resume_max_context_tokens = 60_000;
    enable_touch_env(&mut s, "step1.txt", "wake 1\n");
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_GIT_ACTION", "commit")
        .with("FAKE_GIT_IDENTITY", "inherit")
        .with("FAKE_GIT_COMMIT_MSG", "primer commit");
    s.config.allowed_env.extend(
        [
            "FAKE_GIT_ACTION",
            "FAKE_GIT_IDENTITY",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let verify_cmd = "test -f step1.txt && test -f step2.txt";
    let _id = new_issue_with_repo(
        &pool,
        "Identidad en resume",
        Some(verify_cmd),
        3,
        Some("acme/demo"),
    )
    .await;

    let mut w1 = worker(&pool, s.config.clone()).await;
    let r1 = w1.tick().await.unwrap().runs.pop().unwrap();
    assert_eq!(r1.issue_state, Some(IssueState::Queued));
    let saved1 = r1.saved_commit.as_deref().expect("saved_commit wake 1");

    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", "step2.txt")
        .with("FAKE_TOUCH_TEXT", "wake 2\n")
        .with("FAKE_GIT_COMMIT_MSG", "commit reanudado");
    let mut w2 = worker(&pool, s.config.clone()).await;
    let r2 = w2.tick().await.unwrap().runs.pop().unwrap();
    assert_eq!(r2.issue_state, Some(IssueState::Done));
    let saved2 = r2.saved_commit.as_deref().expect("saved_commit wake 2");
    assert_ne!(saved1, saved2);

    let (wake_mode, workspace_run_id): (Option<String>, Option<Uuid>) =
        sqlx::query_as("SELECT wake_mode, workspace_run_id FROM runs WHERE id = $1")
            .bind(r2.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(wake_mode.as_deref(), Some("resume"));
    assert_eq!(workspace_run_id, Some(r1.run_id.as_uuid()));

    let owner_paths = RunPaths::new(s.workspaces.path(), r1.run_id);
    let clone_head = git_ok(&owner_paths.workdir, &["rev-parse", "HEAD"]);
    assert_eq!(
        saved2, clone_head,
        "sin foto extra tras el commit en resume"
    );

    let mirror = repos_dir.join("acme/demo.git");
    let meta = git_ok(
        &mirror,
        &["show", "-s", "--format=%an|%ae|%cn|%ce|%s", saved2],
    );
    assert_eq!(
        meta,
        format!(
            "AgentKernel ({ROLE})|{ROLE}@agents.agentkernel.local|AgentKernel ({ROLE})|{ROLE}@agents.agentkernel.local|commit reanudado"
        )
    );
}

/// 12. T-09c (H40): el nombre y el correo de la identidad git no entran al redactor; si
///     aparecen en el texto final del agente, quedan literales en la traza del spool y en
///     `runs.handoff`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn git_identity_text_is_not_redacted_in_spool_trace_or_handoff(pool: PgPool) {
    let s = setup("declared", None);
    let expected_name = format!("AgentKernel ({ROLE})");
    let expected_email = format!("{ROLE}@agents.agentkernel.local");
    let result_text = format!("Commit hecho por {expected_name} <{expected_email}>");
    std::fs::write(s.record.path().join("result_text"), &result_text).unwrap();

    let _id = new_issue_with_repo(&pool, "Identidad sin redactar", None, 3, None).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));

    let paths = RunPaths::new(s.workspaces.path(), report.run_id);
    let stream = std::fs::read_to_string(paths.stream_file()).unwrap();
    assert!(
        stream.contains(&expected_name) && stream.contains(&expected_email),
        "la identidad quedó redactada en la traza del spool: {stream}"
    );

    let handoff: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT handoff FROM runs WHERE id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let handoff_text = handoff.expect("runs.handoff").to_string();
    assert!(
        handoff_text.contains(&expected_name) && handoff_text.contains(&expected_email),
        "la identidad quedó redactada en runs.handoff: {handoff_text}"
    );
}
