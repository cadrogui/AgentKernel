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
