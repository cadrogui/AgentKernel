#![forbid(unsafe_code)]
//! E3-S4: herramientas largas en background (ADR-0057). Modo host con el `claude` falso: no hay
//! PEP que pida la herramienta, así que el test la registra con `finish_awaiting_tool` como lo
//! hace el worker al revalidar el pedido. El camino entero por el PEP real está en
//! `sandbox_docker.rs` (`just test-sandbox`).

mod common;

use std::time::{Duration, Instant};

use ak_domain::IssueState;
use ak_drivers::SandboxEnv;
use ak_policy::long_tools::LongTools;
use ak_policy::pep::{PepConfig, PepRecord, decide_hook};
use ak_scheduler::tools::{ToolFinish, ToolRequest};
use ak_scheduler::{Lease, WorkerId};
use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
use ak_store::tool_jobs::{self, ToolJobState};
use ak_store::{PgPool, runs};
use ak_worker::{RunPaths, ToolSettings, Worker, long_tool_request_from};
use common::{Setup, issue, new_issue, setup, worker};
use uuid::Uuid;

const SECRET: &str = "s3cr3t-de-la-corrida-largo";

/// Una suite que imprime mucho, deja un secreto que el agente vio y falla con 101.
const SUITE: &str = "i=1\n\
while [ \"$i\" -le 300 ]; do echo \"test t$i ... ok\"; i=$((i+1)); done\n\
echo \"token=s3cr3t-de-la-corrida-largo\"\n\
echo \"test bad ... FAILED\"\n\
echo \"test result: FAILED. 300 passed; 1 failed\"\n\
exit 101\n";

fn request(command: &str, timeout: Duration) -> ToolRequest {
    ToolRequest {
        job_ref: "lt-0123456789abcdef".into(),
        name: "suite".into(),
        command: command.into(),
        artifact_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        rtk_filter: None,
        spool_ref: "host:/ws".into(),
        timeout,
        grace: Duration::from_secs(60),
    }
}

/// Lo que hace `run_job` cuando el PEP pide una herramienta: la corrida termina con handoff y la
/// herramienta queda registrada; el comando y el redactor, en memoria del worker.
async fn delegate(
    pool: &PgPool,
    w: &mut Worker,
    s: &Setup,
    command: &str,
    timeout: Duration,
) -> (Lease, Uuid) {
    let scheduler = w.scheduler().clone();
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("worker-e2e"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    let paths = RunPaths::new(s.workspaces.path(), lease.run_id);
    paths.create().unwrap();
    std::fs::write(paths.workdir.join("suite.sh"), SUITE).unwrap();
    {
        let app = common::app_pool(pool).await;
        let mut conn = app.acquire().await.unwrap();
        runs::set_handoff(
            &mut conn,
            lease.run_id,
            &serde_json::json!({ "next_step": "esperar" }),
        )
        .await
        .unwrap();
    }
    let ToolFinish::Requested { finished, tool_job } = scheduler
        .finish_awaiting_tool(&lease, &request(command, timeout))
        .await
        .unwrap()
    else {
        panic!("tope inesperado")
    };
    assert_eq!(finished.issue, IssueState::AwaitingTool);
    w.remember_tool(
        tool_job,
        command.into(),
        SandboxEnv::new().with("AK_TEST_SECRET", SECRET),
    );
    (lease, tool_job)
}

async fn tool(pool: &PgPool, id: Uuid) -> tool_jobs::ToolJobRecord {
    let mut conn = pool.acquire().await.unwrap();
    tool_jobs::get(&mut conn, id).await.unwrap().unwrap()
}

fn stored_log(s: &Setup, log_ref: &str) -> String {
    let store = FsObjectStore::open(s.config.traces_dir.clone()).unwrap();
    let bytes = store
        .get(&ObjectKey::parse(log_ref).unwrap())
        .unwrap()
        .expect("log en el object store");
    String::from_utf8(bytes).unwrap()
}

/// Criterio 2: el comando terminado despierta al agente con `tool.completed`, y el wake siguiente
/// recibe en L2 el handoff y el resumen (acotado, cercado, redactado), nunca el log completo.
/// Criterio 3: el log completo está en el object store (`log_ref`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_finished_tool_wakes_the_agent_with_the_summary_not_the_log(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "correr la suite", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (lease, tool_job) =
        delegate(&pool, &mut w, &s, "sh suite.sh", Duration::from_secs(60)).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "solo el wake del resultado: {reports:?}");
    assert_ne!(reports[0].run_id, lease.run_id);

    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(101)));
    let lines = t.summary_lines.unwrap();
    assert!((1..=50).contains(&lines), "{lines}");
    let summary = t.summary.clone().unwrap();
    assert!(summary.contains("test bad ... FAILED"), "{summary}");
    assert!(!summary.contains(SECRET), "{summary}");
    assert_eq!(t.log_truncated, Some(false));
    let log = stored_log(&s, t.log_ref.as_deref().unwrap());
    assert!(log.contains("test t1 ... ok") && log.contains("test t300 ... ok"));
    assert!(
        !log.contains(SECRET),
        "el log del object store va redactado"
    );

    let completed: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'tool.completed'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0]["exit_code"], 101);
    assert_eq!(completed[0]["issue_id"], id.as_uuid().to_string());

    let l2 = std::fs::read_to_string(
        RunPaths::new(s.workspaces.path(), reports[0].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(l2.contains("terminó la herramienta larga"), "{l2}");
    assert!(
        l2.contains("~~~~ dato:tool_result\nHerramienta larga lt-0123456789abcdef"),
        "{l2}"
    );
    assert!(l2.contains("código de salida 101"), "{l2}");
    assert!(l2.contains("test bad ... FAILED"), "{l2}");
    assert!(
        l2.contains(&format!("/v1/tool-jobs/{tool_job}/log")),
        "{l2}"
    );
    assert!(
        !l2.contains("test t1 ... ok"),
        "el log completo no entra: {l2}"
    );
    assert!(!l2.contains(SECRET), "{l2}");
    // El handoff de la corrida que la delegó también está.
    assert!(l2.contains("~~~~ dato:handoff"), "{l2}");
    assert_ne!(issue(&pool, id).await.state, IssueState::AwaitingTool);
}

/// Tope de duración: vencido el plazo, el proceso se mata y el agente despierta sabiendo que se
/// cortó (sin código de salida).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_tool_past_its_deadline_is_killed_and_reported(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "suite colgada", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_, tool_job) = delegate(
        &pool,
        &mut w,
        &s,
        "echo empieza; sleep 30",
        Duration::from_secs(1),
    )
    .await;
    let started = Instant::now();
    let reports = w.run_until_idle().await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(reports.len(), 1);
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::TimedOut, None));
    // Lo que alcanzó a escribir puede perderse con el proceso (búfer de `head`): no se exige.
    assert!(t.summary_lines.unwrap_or(0) <= 50);
    let l2 = std::fs::read_to_string(
        RunPaths::new(s.workspaces.path(), reports[0].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(l2.contains("se cortó al vencer su plazo de 1 s"), "{l2}");
}

/// Tope de tamaño: la salida se recorta en origen (en el sandbox) y el resumen no pasa de 50
/// líneas.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_output_is_cut_at_the_source(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.tools = ToolSettings {
        max_log_bytes: 4096,
        ..ToolSettings::default()
    };
    new_issue(&pool, "suite ruidosa", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let command = "i=0; while [ $i -lt 5000 ]; do echo \"línea $i del log\"; i=$((i+1)); done";
    let (_, tool_job) = delegate(&pool, &mut w, &s, command, Duration::from_secs(60)).await;
    w.run_until_idle().await.unwrap();
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert_eq!(t.log_truncated, Some(true));
    // QA: la línea partida por el recorte se descarta (un secreto partido no se redacta, L-062).
    let bytes = t.log_bytes.unwrap();
    assert!((4000..4096).contains(&bytes), "{bytes}");
    assert!(t.summary_lines.unwrap() <= 50);
    let log = stored_log(&s, t.log_ref.as_deref().unwrap());
    assert!(log.len() <= 4096 && log.ends_with(" del log\n"), "{log}");
}

fn pep_record(command: &str, tools: &LongTools) -> PepRecord {
    let config = PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: "internal".into(),
        policies_dir: format!("{}/../../policies", env!("CARGO_MANIFEST_DIR")),
        cwd: "/workspace".into(),
        log_file: "/dev/null".into(),
        approvals: Vec::new(),
        long_tools: tools.for_role("dev"),
        r3_credential: false,
    };
    let event = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "toolu_1",
    });
    decide_hook(&config, event.to_string().as_bytes()).record
}

/// L-422: el pedido que escribe el PEP (en un log que el agente puede tocar) se revalida en el
/// host: entrada, hash, PDP, la misma tabla y el `job_ref`.
#[test]
fn the_host_revalidates_the_request_of_the_pep() {
    let tools = LongTools::parse(
        "[[tool]]\nname = \"cargo-test\"\nroles = [\"dev\"]\ncommand = [\"cargo\", \"test\"]\n\
         timeout_secs = 5000\nrtk_filter = \"cargo-test\"\n",
    )
    .unwrap();
    let settings = ToolSettings {
        long_tools: tools.clone(),
        max_timeout: Duration::from_secs(3600),
        ..ToolSettings::default()
    };
    let engine = ak_policy::PolicyEngine::load_dir(std::path::Path::new(&format!(
        "{}/../../policies",
        env!("CARGO_MANIFEST_DIR")
    )))
    .unwrap();
    let check = |record: &PepRecord, settings: &ToolSettings| {
        long_tool_request_from(
            &engine, settings, record, "dev", "dev", "internal", "host:/ws",
        )
    };
    let record = pep_record("cargo test --workspace", &tools);
    let (request, command) = check(&record, &settings).unwrap();
    assert_eq!(command, "cargo test --workspace");
    assert_eq!(request.name, "cargo-test");
    assert_eq!(request.rtk_filter.as_deref(), Some("cargo-test"));
    assert_eq!(
        request.timeout,
        Duration::from_secs(3600),
        "acotado por AK_TOOL_MAX_SECS"
    );
    assert_eq!(Some(request.job_ref.as_str()), record.job_ref.as_deref());

    let mut no_input = record.clone();
    no_input.tool_input = None;
    assert_eq!(check(&no_input, &settings).unwrap_err(), "sin_entrada");
    let mut changed = record.clone();
    changed.tool_input = Some(serde_json::json!({ "command": "cargo test --otra-cosa" }));
    assert_eq!(check(&changed, &settings).unwrap_err(), "hash_distinto");
    let mut renamed = record.clone();
    renamed.long_tool = Some("otra".into());
    assert_eq!(check(&renamed, &settings).unwrap_err(), "otra_entrada");
    let mut job_ref = record.clone();
    job_ref.job_ref = Some("lt-ffffffffffffffff".into());
    assert_eq!(check(&job_ref, &settings).unwrap_err(), "job_ref_distinto");
    // Una línea forjada con un comando que la tabla no marca como largo.
    let mut forged = pep_record("git status", &tools);
    forged.long_tool = Some("cargo-test".into());
    forged.tool_input = Some(serde_json::json!({ "command": "git status" }));
    forged.artifact_hash = Some(ak_policy::pep::artifact_hash(
        "Bash",
        forged.tool_input.as_ref().unwrap(),
    ));
    assert_eq!(check(&forged, &settings).unwrap_err(), "no_es_larga");
    // Sin la tabla en el host, nada es largo aunque el log lo diga.
    assert_eq!(
        check(&record, &ToolSettings::default()).unwrap_err(),
        "no_es_larga"
    );
}

// ---------------------------------------------------------------------------
// T-09d (ADR-0074 §4): guardado de la rama del issue tras una herramienta larga
// ---------------------------------------------------------------------------

fn git_ok(dir: &std::path::Path, args: &[&str]) -> String {
    let mut cmd = std::process::Command::new("git");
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
        .stdin(std::process::Stdio::null())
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

fn init_origin_repo(dir: &std::path::Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "repo inicial\n").unwrap();
    git_ok(dir, &["add", "README.md"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, repo: Option<&str>) -> ak_domain::IssueId {
    let req = ak_store::issues::IssueRequest {
        tenant_id: ak_domain::TenantId::INTERNAL,
        role: common::ROLE.into(),
        title: title.into(),
        body: "Tarea sobre repositorio".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: repo.map(str::to_owned),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: ak_domain::EventId::from_uuid(Uuid::now_v7()),
        correlation_id: ak_domain::CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = common::app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let created = ak_store::issues::request(&mut tx, &req).await.unwrap();
    tx.commit().await.unwrap();
    created.id
}

/// Prepara un clon real del espejo para la corrida que delega la herramienta, guarda el estado
/// inicial (como `run_job` al cerrar `awaiting_tool`) y delega `command`.
async fn delegate_on_cloned_repo(
    pool: &PgPool,
    w: &mut Worker,
    s: &Setup,
    repo_name: &str,
    command: &str,
) -> (Lease, Uuid, String) {
    let scheduler = w.scheduler().clone();
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("worker-e2e"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    let paths = RunPaths::new(s.workspaces.path(), lease.run_id);
    let repos_dir = s.config.repos_dir.as_ref().expect("repos_dir");
    let entry = s.config.repos.get(repo_name).expect("repo registrado");
    ak_worker::repo::prepare_run_workspace(
        repos_dir,
        entry,
        lease.issue_id,
        &paths.workdir,
        false,
        Duration::from_secs(60),
    )
    .unwrap();
    paths.create_spool_and_home().unwrap();
    let initial_saved = ak_worker::repo_save::save_run_branch(&ak_worker::repo_save::SaveRequest {
        repos_dir,
        entry,
        issue_id: lease.issue_id,
        run_id: lease.run_id,
        workdir: &paths.workdir,
        now: chrono::Utc::now(),
        timeout: Duration::from_secs(60),
        max_snapshot_bytes: ak_worker::repo_save::MAX_SNAPSHOT_BYTES,
    })
    .unwrap();
    {
        let app = common::app_pool(pool).await;
        let mut conn = app.acquire().await.unwrap();
        runs::set_workspace_repo(&mut conn, lease.run_id, repo_name)
            .await
            .unwrap();
        runs::set_saved_commit(&mut conn, lease.run_id, &initial_saved.commit)
            .await
            .unwrap();
        runs::set_handoff(
            &mut conn,
            lease.run_id,
            &serde_json::json!({ "next_step": "esperar la herramienta" }),
        )
        .await
        .unwrap();
    }
    let ToolFinish::Requested { finished, tool_job } = scheduler
        .finish_awaiting_tool(&lease, &request(command, Duration::from_secs(60)))
        .await
        .unwrap()
    else {
        panic!("tope inesperado")
    };
    assert_eq!(finished.issue, IssueState::AwaitingTool);
    w.remember_tool(
        tool_job,
        command.into(),
        SandboxEnv::new().with("AK_TEST_SECRET", SECRET),
    );
    (lease, tool_job, initial_saved.commit)
}

/// T-09d (a): una herramienta larga que deja un archivo nuevo en un clon guarda un commit de foto
/// en el espejo, registra `tool_jobs.saved_commit` y el wake `tool_completed` siguiente ve el
/// archivo en su clon fresco.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_long_tool_on_a_cloned_repo_saves_its_files_for_the_next_wake(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let mut s = setup("success", None);
    let toml = format!(
        "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    s.config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let id = new_issue_with_repo(&pool, "generar artefacto", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_, tool_job, tip_before) = delegate_on_cloned_repo(
        &pool,
        &mut w,
        &s,
        "acme/demo",
        "echo generado-por-herramienta > artefacto.txt",
    )
    .await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "solo el wake tool_completed: {reports:?}");
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    let saved = t
        .saved_commit
        .clone()
        .expect("tool_jobs.saved_commit fijado");
    assert_ne!(saved, tip_before, "debe haber creado commit de foto");

    let mirror = repos_dir.path().join("acme").join("demo.git");
    let branch = format!("refs/heads/{}", ak_worker::repo::issue_branch_name(id));
    let tip_after = git_ok(&mirror, &["--git-dir=.", "rev-parse", &branch]);
    assert_eq!(tip_after, saved);
    let author = git_ok(
        &mirror,
        &["--git-dir=.", "show", "-s", "--format=%an <%ae>", &saved],
    );
    assert_eq!(
        author,
        format!(
            "{} <{}>",
            ak_worker::repo_save::SNAPSHOT_AUTHOR_NAME,
            ak_worker::repo_save::SNAPSHOT_AUTHOR_EMAIL
        )
    );
    let subject = git_ok(
        &mirror,
        &["--git-dir=.", "show", "-s", "--format=%s", &saved],
    );
    assert!(
        subject.starts_with(ak_worker::repo_save::SNAPSHOT_MESSAGE_PREFIX),
        "{subject}"
    );
    let blob = git_ok(
        &mirror,
        &["--git-dir=.", "show", &format!("{saved}:artefacto.txt")],
    );
    assert_eq!(blob, "generado-por-herramienta");

    // El wake siguiente (`tool_completed`) clonó desde el espejo y ve el archivo generado.
    let wake_workdir = RunPaths::new(s.workspaces.path(), reports[0].run_id).workdir;
    let wake_file = std::fs::read_to_string(wake_workdir.join("artefacto.txt"))
        .expect("el clon del wake siguiente debe tener artefacto.txt");
    assert_eq!(wake_file, "generado-por-herramienta\n");
}

/// T-09d (b): si la herramienta no modifica el árbol, no se crea ningún commit nuevo,
/// `tool_jobs.saved_commit` queda con el commit vigente de la rama y el issue se reencola normal.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_long_tool_without_changes_creates_no_extra_commit_and_wakes_normally(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let mut s = setup("success", None);
    let toml = format!(
        "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    s.config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let id = new_issue_with_repo(&pool, "solo lectura", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_, tool_job, tip_before) =
        delegate_on_cloned_repo(&pool, &mut w, &s, "acme/demo", "echo sin-cambios").await;

    let mirror = repos_dir.path().join("acme").join("demo.git");
    let branch = format!("refs/heads/{}", ak_worker::repo::issue_branch_name(id));
    let count_before = git_ok(&mirror, &["--git-dir=.", "rev-list", "--count", &branch]);

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert_eq!(t.saved_commit.as_deref(), Some(tip_before.as_str()));
    let tip_after = git_ok(&mirror, &["--git-dir=.", "rev-parse", &branch]);
    let count_after = git_ok(&mirror, &["--git-dir=.", "rev-list", "--count", &branch]);
    assert_eq!(tip_after, tip_before);
    assert_eq!(count_after, count_before);
}

/// T-09d (c): sin `runs.workspace_repo`, la plataforma nunca infiere un clon por la existencia de
/// `.git`: no guarda nada (`tool_jobs.saved_commit = None`) y todo sigue como hoy.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_long_tool_without_workspace_repo_skips_save_even_if_dot_git_exists(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "sin repo registrado", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (lease, tool_job) = delegate(
        &pool,
        &mut w,
        &s,
        "git init -q && echo x > a.txt",
        Duration::from_secs(60),
    )
    .await;
    let _ = lease;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert_eq!(t.saved_commit, None);
}

/// T-09d (d): si guardar falla tras la herramienta (`.git` manipulado con `alternates`), el issue
/// pasa de `awaiting_tool` a `blocked` con `repo_save_failed`, se emite `repo.save_failed`, no hay
/// wake `tool_completed`, el tool job queda cerrado con su resultado real y el espejo no cambia.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_failed_save_after_a_long_tool_blocks_the_issue_without_waking(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let mut s = setup("success", None);
    let toml = format!(
        "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    s.config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let id = new_issue_with_repo(&pool, "tool hostil", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (lease, tool_job, tip_before) = delegate_on_cloned_repo(
        &pool,
        &mut w,
        &s,
        "acme/demo",
        "mkdir -p .git/objects/info && echo /tmp > .git/objects/info/alternates && echo ok",
    )
    .await;

    let reports = w.run_until_idle().await.unwrap();
    assert!(
        reports.is_empty(),
        "no debe despertar con tool_completed cuando falla el guardado: {reports:?}"
    );
    let blocked = issue(&pool, id).await;
    assert_eq!(blocked.state, IssueState::Blocked);
    assert_eq!(
        blocked.block_reason,
        Some(ak_store::issues::BlockReason::RepoSaveFailed)
    );

    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert_eq!(t.saved_commit, None);

    let failed: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'repo.save_failed'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["issue_id"], serde_json::json!(id));
    assert_eq!(failed[0]["run_id"], serde_json::json!(lease.run_id));
    assert_eq!(failed[0]["job_id"], serde_json::json!(lease.job_id));
    assert_eq!(failed[0]["role"], serde_json::json!(lease.role));
    assert_eq!(failed[0]["repo"], serde_json::json!("acme/demo"));
    assert_eq!(failed[0]["reason"], serde_json::json!("unsafe_git_layout"));

    let mirror = repos_dir.path().join("acme").join("demo.git");
    let branch = format!("refs/heads/{}", ak_worker::repo::issue_branch_name(id));
    let tip_after = git_ok(&mirror, &["--git-dir=.", "rev-parse", &branch]);
    assert_eq!(
        tip_after, tip_before,
        "el espejo no debe cambiar ante falla"
    );
}

/// T-13b (ADR-0075 §5): con la parada puesta, `ToolRunner::start_queued` no arranca las
/// herramientas en cola del tenant parado y conserva su comando en `pending`; al reanudar,
/// arranca con su comando y completa (nunca falla con "el worker no tiene el comando").
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn queued_tool_does_not_start_while_halted_and_keeps_command_on_resume(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "herramienta retenida por parada", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_lease, tool_job) = delegate(
        &pool,
        &mut w,
        &s,
        "echo herramienta-ok",
        Duration::from_secs(60),
    )
    .await;

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada antes de arrancar tool",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.tools_live, 0, "no debe arrancar con el tenant parado");
    assert!(tick.runs.is_empty());
    let t = tool(&pool, tool_job).await;
    assert_eq!(t.state, ToolJobState::Queued);
    assert_eq!(issue(&pool, id).await.state, IssueState::AwaitingTool);

    // Reanudamos: el comando siguió en `ToolRunner::pending`, así que arranca y completa.
    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::resume(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            None,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let t = tool(&pool, tool_job).await;
    assert_eq!((t.state, t.exit_code), (ToolJobState::Completed, Some(0)));
    assert!(
        t.summary
            .as_deref()
            .unwrap_or("")
            .contains("herramienta-ok"),
        "debió correr con su comando original: {:?}",
        t.summary
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
}

/// T-13b (ADR-0075 §5): herramienta larga corriendo cortada por la fila de parada disparada desde
/// un hito. Cierra como `lost` con detalle de parada (nunca `timed_out`), el guardado de rama es
/// de mejor esfuerzo (incluso con `.git` manipulado nunca llama a `complete_tool_job_save_failed`),
/// y el issue pasa `awaiting_tool → queued` (`tool_completed`) retenido por el despacho, sin
/// intento ni breaker.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn running_tool_cut_by_halt_closes_as_lost_and_skips_save_failed(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let mut s = setup("success", None);
    s.config.halt_poll_interval = Duration::from_millis(50);
    let toml = format!(
        "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    s.config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let marker_dir = tempfile::tempdir().unwrap();
    let started_marker = marker_dir.path().join("tool_started");
    // Manipula `.git/objects/info/alternates` (que haría fallar `repo_save`), deja el hito y duerme.
    let cmd = format!(
        "mkdir -p .git/objects/info && echo /tmp > .git/objects/info/alternates && touch '{}' && sleep 60",
        started_marker.display()
    );

    let id = new_issue_with_repo(&pool, "tool corriendo cortada", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_lease, tool_job, tip_before) =
        delegate_on_cloned_repo(&pool, &mut w, &s, "acme/demo", &cmd).await;

    // Arrancamos la herramienta en segundo plano vía `tick`.
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.tools_live, 1);

    // Esperamos el hito de arranque real de la herramienta.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !started_marker.exists() {
        assert!(Instant::now() < deadline, "la herramienta no dejó su hito");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Disparamos la parada en la base.
    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada durante herramienta larga",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    // Esperamos a que la tarea en segundo plano de la herramienta termine y la cierre.
    let deadline = Instant::now() + Duration::from_secs(30);
    let t = loop {
        let t = tool(&pool, tool_job).await;
        if t.state.is_terminal() {
            break t;
        }
        assert!(
            Instant::now() < deadline,
            "la herramienta no se cortó tras la parada: {t:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(
        t.state,
        ToolJobState::Lost,
        "debe cerrar como lost, nunca timed_out: {t:?}"
    );
    assert!(
        t.detail
            .as_deref()
            .unwrap_or("")
            .contains("parada de emergencia"),
        "el detalle debe indicar la parada: {:?}",
        t.detail
    );
    assert_eq!(t.saved_commit, None);

    // Nunca llamó a `complete_tool_job_save_failed`: issue en `queued` (`tool_completed`), no
    // `blocked` (`repo_save_failed`), y sin evento `repo.save_failed`.
    let iss = issue(&pool, id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(ak_store::issues::RequeueReason::ToolCompleted)
    );
    assert_eq!(iss.attempts, 0);
    let save_failed_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'repo.save_failed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(save_failed_events, 0);

    // El espejo quedó intacto y el despacho sigue retenido mientras dura la parada.
    let mirror = repos_dir.path().join("acme").join("demo.git");
    let branch = format!("refs/heads/{}", ak_worker::repo::issue_branch_name(id));
    let tip_after = git_ok(&mirror, &["--git-dir=.", "rev-parse", &branch]);
    assert_eq!(tip_after, tip_before);
    let held_tick = w.tick().await.unwrap();
    assert!(held_tick.runs.is_empty());
}

/// T-13b (ADR-0075 §5): una parada más larga que el plazo de cola vence las herramientas en cola
/// como `lost` y devuelve el issue `awaiting_tool → queued` (`tool_completed`), donde queda
/// retenido por `job_dispatchable` sin intento ni breaker.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn long_halt_expires_queued_tool_as_lost_and_requeues_issue(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "tool vencida durante parada larga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_lease, tool_job) = delegate(
        &pool,
        &mut w,
        &s,
        "echo nunca-arranca",
        Duration::from_secs(60),
    )
    .await;

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada larga",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    // Simulamos una parada más larga que `timeout_secs + grace_secs + 3600 s` venciendo
    // `expires_at` en la base del test (`expire_tool_jobs` usa el reloj `now()` de Postgres y
    // `tool_jobs_guard` impide editar una fila en `queued` sin cambiar de estado).
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("ALTER TABLE tool_jobs DISABLE TRIGGER tool_jobs_guard")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE tool_jobs SET expires_at = now() - interval '1 second' WHERE id = $1")
            .bind(tool_job)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("ALTER TABLE tool_jobs ENABLE TRIGGER tool_jobs_guard")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let expired = w.scheduler().expire_tool_jobs().await.unwrap();
    assert_eq!(expired, vec![tool_job]);

    let t = tool(&pool, tool_job).await;
    assert_eq!(t.state, ToolJobState::Lost);
    let iss = issue(&pool, id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(ak_store::issues::RequeueReason::ToolCompleted)
    );
    assert_eq!(iss.attempts, 0);

    // Sigue retenido por el despacho mientras el tenant sigue parado.
    let tick = w.tick().await.unwrap();
    assert!(tick.runs.is_empty());
}

/// RH-21: pausar o cancelar un issue en `awaiting_tool` mientras la herramienta larga está
/// corriendo corta el proceso en el worker sin esperar el timeout, no resucita ni sobrescribe el
/// issue con un resultado tardío, y al reanudar tras una pausa el wake siguiente recibe el hecho
/// de la interrupción y completa limpiamente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn human_pause_and_cancel_kill_running_tool_and_never_resurrect_issue(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.halt_poll_interval = Duration::from_millis(50);

    // 1) Pausa humana mientras corre `sleep 30`, luego reanudación limpia.
    let paused_id = new_issue(&pool, "pausar herramienta larga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_lease, pause_tool) =
        delegate(&pool, &mut w, &s, "sleep 30", Duration::from_secs(60)).await;
    // Arranca la herramienta en segundo plano sin bloquear el loop.
    w.tick().await.unwrap();
    let start = Instant::now();
    while tool(&pool, pause_tool).await.state != ToolJobState::Running {
        assert!(start.elapsed() < Duration::from_secs(5), "no arrancó");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let mut op = pool.acquire().await.unwrap();
        let st = ak_store::issues::pause_manual(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            paused_id,
            &ak_domain::HumanId::new("ana"),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(st, IssueState::Paused);
    }
    // El worker detecta `is_live == false` y mata el proceso mucho antes de 30 s.
    let kill_start = Instant::now();
    let idle_reports = w.run_until_idle().await.unwrap();
    assert!(
        kill_start.elapsed() < Duration::from_secs(5),
        "el worker no cortó la herramienta tras pause_issue ({:?})",
        kill_start.elapsed()
    );
    assert!(idle_reports.is_empty());
    assert_eq!(tool(&pool, pause_tool).await.state, ToolJobState::Lost);
    assert_eq!(issue(&pool, paused_id).await.state, IssueState::Paused);

    // Al reanudar, el issue despierta limpiamente y termina `done`.
    {
        let mut op = pool.acquire().await.unwrap();
        let st = ak_store::issues::resume_manual(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            paused_id,
            &ak_domain::HumanId::new("ana"),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(st, IssueState::Queued);
    }
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "un wake tras reanudar: {reports:?}");
    assert_eq!(issue(&pool, paused_id).await.state, IssueState::Done);

    // 2) Cancelación humana mientras corre `sleep 30`: mata el proceso y deja el issue `blocked`.
    let cancelled_id = new_issue(&pool, "cancelar herramienta larga", None, 3).await;
    let (_lease, cancel_tool) =
        delegate(&pool, &mut w, &s, "sleep 30", Duration::from_secs(60)).await;
    w.tick().await.unwrap();
    let start = Instant::now();
    while tool(&pool, cancel_tool).await.state != ToolJobState::Running {
        assert!(start.elapsed() < Duration::from_secs(5), "no arrancó");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    {
        let mut op = pool.acquire().await.unwrap();
        let st = ak_store::issues::cancel_awaiting_tool(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            cancelled_id,
            &ak_domain::HumanId::new("ana"),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(st, IssueState::Blocked);
    }
    let kill_start = Instant::now();
    let idle_reports = w.run_until_idle().await.unwrap();
    assert!(
        kill_start.elapsed() < Duration::from_secs(5),
        "el worker no cortó la herramienta tras cancel_issue ({:?})",
        kill_start.elapsed()
    );
    assert!(idle_reports.is_empty());
    assert_eq!(tool(&pool, cancel_tool).await.state, ToolJobState::Lost);
    let cancelled = issue(&pool, cancelled_id).await;
    assert_eq!(cancelled.state, IssueState::Blocked);
    assert_eq!(
        cancelled.block_reason,
        Some(ak_store::issues::BlockReason::HumanCancel)
    );
}

/// RH-21 (B2): si una herramienta larga sobre un repo clonado deja cambios parciales y un humano
/// pausa el issue mientras corre, `external_cancel` descarta el resultado sin avanzar
/// `refs/heads/ak/issue-<id>` en el espejo bare y el wake tras reanudar ve el árbol limpio.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn external_pause_discards_dirty_tree_without_advancing_mirror(pool: PgPool) {
    let origin = tempfile::tempdir().unwrap();
    let repos_dir = tempfile::tempdir().unwrap();
    init_origin_repo(origin.path());
    let mut s = setup("success", None);
    s.config.halt_poll_interval = Duration::from_millis(50);
    let toml = format!(
        "[repos.\"acme/demo\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.path().display()
    );
    s.config.repos = ak_policy::repos::RepoRegistry::parse(&toml).unwrap();
    s.config.repos_dir = Some(repos_dir.path().to_path_buf());

    let marker_dir = tempfile::tempdir().unwrap();
    let dirty_marker = marker_dir.path().join("dirty_written");
    let cmd = format!(
        "echo sucio-parcial > sucio.txt && touch '{}' && sleep 30",
        dirty_marker.display()
    );

    let id = new_issue_with_repo(&pool, "tool pausada con arbol sucio", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let (_lease, tool_job, tip_before) =
        delegate_on_cloned_repo(&pool, &mut w, &s, "acme/demo", &cmd).await;

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.tools_live, 1);

    let deadline = Instant::now() + Duration::from_secs(15);
    while !dirty_marker.exists() {
        assert!(Instant::now() < deadline, "la herramienta no dejó su hito");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Pausa humana mientras la herramienta ya ensució el workdir y sigue viva.
    {
        let mut op = pool.acquire().await.unwrap();
        let st = ak_store::issues::pause_manual(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            id,
            &ak_domain::HumanId::new("ana"),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(st, IssueState::Paused);
    }

    let kill_start = Instant::now();
    let idle_reports = w.run_until_idle().await.unwrap();
    assert!(
        kill_start.elapsed() < Duration::from_secs(5),
        "el worker no cortó la herramienta tras pause_issue ({:?})",
        kill_start.elapsed()
    );
    assert!(idle_reports.is_empty());

    let t = tool(&pool, tool_job).await;
    assert_eq!(t.state, ToolJobState::Lost);
    assert_eq!(t.saved_commit, None);

    // El espejo bare NO avanzó la rama del issue con `sucio.txt`.
    let mirror = repos_dir.path().join("acme").join("demo.git");
    let branch = format!("refs/heads/{}", ak_worker::repo::issue_branch_name(id));
    let tip_after = git_ok(&mirror, &["--git-dir=.", "rev-parse", &branch]);
    assert_eq!(
        tip_after, tip_before,
        "el espejo no debe avanzar tras un corte externo"
    );

    // Al reanudar, el clon fresco del wake no contiene `sucio.txt`.
    {
        let mut op = pool.acquire().await.unwrap();
        let st = ak_store::issues::resume_manual(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            id,
            &ak_domain::HumanId::new("ana"),
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert_eq!(st, IssueState::Queued);
    }
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "un wake tras reanudar: {reports:?}");
    let wake_workdir = RunPaths::new(s.workspaces.path(), reports[0].run_id).workdir;
    assert!(
        !wake_workdir.join("sucio.txt").exists(),
        "el clon del wake siguiente no debe heredar sucio.txt"
    );
}
