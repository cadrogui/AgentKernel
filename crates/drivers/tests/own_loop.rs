//! Arnés de loop propio (E11-S1, ADR-0069) contra una Messages API FALSA local, con el servidor
//! de herramientas en el host (`HostLauncher`) y el PEP con las políticas del repo. Ningún test
//! llama a la API real.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{
    CancelFlag, ExecutionStack, FailureKind, LedgerSink, LedgerStatus, Profile, RunOutcome,
    RunRequest, SandboxEnv, StackDeps, Unlimited, usage_from_stream,
};
use ak_ledger::{EntryDraft, PriceTable, PriceVersion};
use common::fake_anthropic::{FakeAnthropic, Reply};
use common::{base_env, fixtures, internal_tenant, own_loop_factory};
use serde_json::{Value, json};
use tempfile::TempDir;
use uuid::Uuid;

const KEY: &str = "sk-ant-api03-test-own-loop-key-0123456789";
const MODEL: &str = "claude-sonnet-5-5";

#[derive(Default)]
struct MemorySink(Mutex<Vec<EntryDraft>>);

impl LedgerSink for MemorySink {
    fn record(&self, _: RunId, drafts: &[EntryDraft]) -> LedgerStatus {
        self.0.lock().unwrap().extend_from_slice(drafts);
        LedgerStatus::Recorded {
            entries: drafts.len(),
        }
    }
}

fn policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

fn loop_profile(url: &str, max_turns: u32) -> Profile {
    let role = format!(
        "name = \"dev\"\ntools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n[[profiles]]\nname = \"dev-loop\"\nharness = \"own_loop\"\nprovider = \"anthropic_api\"\nmodel = \"{MODEL}\"\nmax_turns = {max_turns}\napi_key_credential = \"anthropic-api\"\n"
    );
    own_loop_factory(url)
        .load_role_str(&role, "dev.toml")
        .unwrap()
        .profiles
        .remove(0)
}

struct Run {
    request: RunRequest,
    workdir: TempDir,
    spool: TempDir,
}

fn run_request() -> Run {
    let workdir = tempfile::tempdir().unwrap();
    let spool = tempfile::tempdir().unwrap();
    std::fs::create_dir(spool.path().join("pep")).unwrap();
    let prompt = spool.path().join("l0_l1.txt");
    // Prefijo estable y largo: lo que el cache tiene que reusar entre turnos.
    std::fs::write(&prompt, "Sos el agente dev de AgentKernel.\n".repeat(200)).unwrap();
    let cwd = std::fs::canonicalize(workdir.path()).unwrap();
    let pep = ak_policy::pep::PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: internal_tenant().to_string(),
        policies_dir: policies_dir().display().to_string(),
        cwd: cwd.display().to_string(),
        log_file: spool
            .path()
            .join("pep/decisions.jsonl")
            .display()
            .to_string(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    };
    let request = RunRequest {
        run_id: RunId::from_uuid(Uuid::from_u128(0xE11)),
        cwd,
        system_prompt_file: prompt,
        append_system_prompt_file: None,
        settings_file: spool.path().join("settings.json"),
        mcp_config: None,
        tools: ["Bash", "Edit", "Read", "Write"].map(String::from).to_vec(),
        deferred_tools: Vec::new(),
        pep: Some(pep),
        rtk_hook: None,
        task: "Creá hola.txt con el texto hola y mostralo.".into(),
        resume_session: None,
        env: base_env().with("AK_TEST_SECRET", common::SECRET),
        timeout: Duration::from_secs(60),
        cancel: CancelFlag::new(),
        spool_dir: Some(spool.path().to_path_buf()),
        trace_limits: ak_drivers::TraceLimits::default(),
        mounts: Vec::new(),
        on_spawn: None,
        on_turn: None,
        on_checkpoint: None,
        checkpoint_interval: Duration::ZERO,
        credentials: SandboxEnv::new().with(ak_drivers::API_KEY_ENV, KEY),
        git_identity: None,
    };
    Run {
        request,
        workdir,
        spool,
    }
}

fn stack<'a>(profile: &'a Profile, sink: &Arc<MemorySink>) -> ExecutionStack<&'a Profile> {
    let src = std::fs::read_to_string(fixtures().join("prices.toml")).unwrap();
    let prices =
        Arc::new(PriceTable::parse(&src, PriceVersion::new("fixture-sha").unwrap()).unwrap());
    let deps = StackDeps {
        ledger: Arc::clone(sink) as Arc<dyn LedgerSink>,
        budget: Arc::new(Unlimited),
        prices,
        cache_hit_ratio: None,
        launcher: Arc::new(ak_drivers::HostLauncher),
    };
    ExecutionStack::new(
        profile,
        profile.ledger_context(internal_tenant(), RunId::from_uuid(Uuid::from_u128(0xE11))),
        None,
        &deps,
    )
}

fn tool_result_text(body: &Value) -> String {
    body["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["content"].as_str().unwrap_or_default().to_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn tools_run_in_the_sandbox_through_the_pep_and_the_second_turn_reads_the_cache() {
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool(
            "t1",
            "Write",
            json!({"file_path": "hola.txt", "content": "hola\n"}),
        ),
        1 => Reply::tool(
            "t2",
            "Bash",
            json!({"command": "cat hola.txt; printenv ANTHROPIC_API_KEY || echo sin-clave"}),
        ),
        _ => Reply::text("Listo.\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 10);
    let run = run_request();
    let sink = Arc::new(MemorySink::default());
    let metered = stack(&profile, &sink).run(&run.request);
    let result = metered.result().clone();
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    assert_eq!(
        std::fs::read_to_string(run.workdir.path().join("hola.txt")).unwrap(),
        "hola\n"
    );
    let seen = api.seen();
    assert_eq!(seen.bodies.len(), 3);
    assert!(seen.keys.iter().all(|k| k == KEY));
    // La clave es del header: la herramienta no la ve.
    let bash_out = tool_result_text(&seen.bodies[2]);
    assert!(
        bash_out.contains("hola") && bash_out.contains("sin-clave"),
        "{bash_out}"
    );
    assert!(!bash_out.contains(KEY));
    // Prompt nuestro: system con breakpoint, herramientas ordenadas, sin forzar herramienta.
    let first = &seen.bodies[0];
    assert_eq!(first["system"][0]["cache_control"]["ttl"], "1h");
    let names: Vec<&str> = first["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Bash", "Edit", "Read", "Write"]);
    assert!(first.get("tool_choice").is_none());
    assert_eq!(first["model"], MODEL);
    // Criterio 3: con breakpoints, el segundo turno lee del cache.
    assert_eq!(seen.usages[0]["cache_read_input_tokens"], 0);
    assert!(seen.usages[1]["cache_read_input_tokens"].as_u64().unwrap() > 0);
    // Criterio 2: el uso canónico está completo, turno por turno, y es el que se asienta.
    let turns = &result.usage.turns;
    assert_eq!(turns.len(), 3);
    for (turn, usage) in turns.iter().zip(&seen.usages) {
        assert_eq!(turn.counts.input, usage["input_tokens"].as_u64().unwrap());
        assert_eq!(
            turn.counts.cache_read,
            usage["cache_read_input_tokens"].as_u64().unwrap()
        );
        assert_eq!(
            turn.counts.cache_write(),
            usage["cache_creation_input_tokens"].as_u64().unwrap()
        );
        assert_eq!(
            turn.counts.cache_write_1h,
            usage["cache_creation"]["ephemeral_1h_input_tokens"]
                .as_u64()
                .unwrap()
        );
        assert_eq!(turn.counts.output, usage["output_tokens"].as_u64().unwrap());
        assert_eq!(turn.model, MODEL);
    }
    assert_eq!(result.usage.matches_reported(), Some(true));
    let drafts = sink.0.lock().unwrap();
    assert!(!drafts.is_empty());
    assert!(
        drafts
            .iter()
            .all(|d| d.provider == "anthropic_api" && d.profile == "dev-loop" && d.model == MODEL)
    );
    // Estado declarado y handoff salen del mismo parser que la CLI.
    assert_eq!(
        result.declared.status.as_ref().map(|s| s.status.as_str()),
        Some("done")
    );
    assert!(result.handoff.is_some());
    assert_eq!(result.session_id, None);
    // La traza sintética reconstruye el mismo uso (recuperación desde el spool).
    let stream = std::fs::read_to_string(run.spool.path().join("stream.jsonl")).unwrap();
    assert!(!stream.contains(KEY));
    assert_eq!(
        usage_from_stream(&stream, &run.request.redactor()).turns,
        result.usage.turns
    );
    // Cada herramienta dejó su decisión del PEP en el log que lee el worker.
    let log = std::fs::read_to_string(run.spool.path().join("pep/decisions.jsonl")).unwrap();
    let decisions: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(decisions.len(), 2);
    assert!(decisions.iter().all(|d| d["decision"] == "allow"));
    assert_eq!(decisions[0]["tool_use_id"], "t1");
}

#[test]
fn a_denied_tool_is_not_executed_and_the_run_continues() {
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool("t1", "Read", json!({"file_path": "/proc/self/environ"})),
        _ => Reply::text("No pude leerlo.\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 10);
    let run = run_request();
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert_eq!(result.outcome, RunOutcome::Completed);
    let seen = api.seen();
    let last = seen.bodies[1]["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(last["content"][0]["is_error"], true);
    assert!(
        last["content"][0]["content"]
            .as_str()
            .unwrap()
            .contains("PEP")
    );
    let log = std::fs::read_to_string(run.spool.path().join("pep/decisions.jsonl")).unwrap();
    assert!(log.contains("\"decision\":\"deny\""), "{log}");
}

#[test]
fn without_pep_or_key_nothing_runs() {
    let api = FakeAnthropic::start(KEY, |_, _| Reply::text("hola"));
    let profile = loop_profile(&api.url, 10);
    let sink = Arc::new(MemorySink::default());
    let mut run = run_request();
    run.request.pep = None;
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Spawn { .. })
        ),
        "{result:?}"
    );
    let mut run = run_request();
    run.request.credentials = SandboxEnv::new();
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(matches!(
        result.outcome,
        RunOutcome::Failed(FailureKind::NotLoggedIn { .. })
    ));
    assert!(api.seen().bodies.is_empty());
}

#[test]
fn provider_errors_map_to_the_port_and_529_retries_in_a_new_wake() {
    for (reply, check) in [
        (
            Reply::Status {
                status: 529,
                kind: "overloaded_error".into(),
            },
            "overloaded",
        ),
        (
            Reply::StreamError {
                kind: "overloaded_error".into(),
            },
            "overloaded",
        ),
        (
            Reply::Status {
                status: 500,
                kind: "api_error".into(),
            },
            "server_error",
        ),
    ] {
        let api = FakeAnthropic::start(KEY, move |_, _| reply.clone());
        let profile = loop_profile(&api.url, 10);
        let run = run_request();
        let sink = Arc::new(MemorySink::default());
        let result = stack(&profile, &sink).run(&run.request).into_result();
        assert!(
            matches!(&result.outcome, RunOutcome::Failed(FailureKind::Api { code, .. }) if code == check),
            "{result:?}"
        );
        assert!(
            result.retry.is_some(),
            "{check}: el reintento es un wake nuevo"
        );
        assert_eq!(
            api.seen().bodies.len(),
            1,
            "nunca reintenta dentro de la corrida"
        );
    }
    let api = FakeAnthropic::start(KEY, |_, _| Reply::Status {
        status: 429,
        kind: "rate_limit_error".into(),
    });
    let profile = loop_profile(&api.url, 10);
    let run = run_request();
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert!(matches!(
        result.outcome,
        RunOutcome::Failed(FailureKind::RateLimited { .. })
    ));
    // Una clave equivocada es falta de login, no un reintento.
    let api = FakeAnthropic::start("otra-clave-distinta-0123", |_, _| Reply::text("x"));
    let profile = loop_profile(&api.url, 10);
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert!(matches!(
        result.outcome,
        RunOutcome::Failed(FailureKind::NotLoggedIn { .. })
    ));
}

#[test]
fn max_turns_and_timeout_end_the_run_with_its_usage() {
    let api = FakeAnthropic::start(KEY, |n, _| {
        Reply::tool(&format!("t{n}"), "Bash", json!({"command": "true"}))
    });
    let profile = loop_profile(&api.url, 2);
    let run = run_request();
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert_eq!(result.outcome, RunOutcome::MaxTurns);
    assert_eq!(result.usage.turns.len(), 2);

    // Una herramienta colgada no estira la corrida más allá de su tope.
    let api = FakeAnthropic::start(KEY, |_, _| {
        Reply::tool("t", "Bash", json!({"command": "sleep 60"}))
    });
    let profile = loop_profile(&api.url, 5);
    let mut run = run_request();
    run.request.timeout = Duration::from_secs(3);
    let started = Instant::now();
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Timeout { .. })
        ),
        "{result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(result.usage.turns.len(), 1);

    // Una API que no contesta, tampoco.
    let api = FakeAnthropic::start(KEY, |_, _| Reply::Hang(Duration::from_secs(60)));
    let profile = loop_profile(&api.url, 5);
    let started = Instant::now();
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Timeout { .. })
        ),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[test]
fn cancel_stops_a_running_tool() {
    let api = FakeAnthropic::start(KEY, |_, _| {
        Reply::tool("t", "Bash", json!({"command": "touch started; sleep 60"}))
    });
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let cancel = run.request.cancel.clone();
    // Se cancela desde un hito del flujo (la herramienta ya está corriendo), no con un
    // temporizador desde el inicio del test (L-630, L-724).
    let marker = run.workdir.path().join("started");
    std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(30);
        while !marker.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        cancel.cancel();
    });
    let started = Instant::now();
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Cancelled { .. })
        ),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(15));
}

#[test]
fn deferred_tools_travel_with_defer_loading_and_the_search_tool() {
    let api = FakeAnthropic::start(KEY, |_, _| Reply::text("ok\nAK-STATUS: done"));
    let profile = loop_profile(&api.url, 3);
    let mut run = run_request();
    run.request.deferred_tools = vec!["Edit".into(), "Write".into()];
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert_eq!(result.outcome, RunOutcome::Completed);
    let seen = api.seen();
    let tools = seen.bodies[0]["tools"].as_array().unwrap().clone();
    let deferred: Vec<&str> = tools
        .iter()
        .filter(|t| t["defer_loading"] == true)
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(deferred, ["Edit", "Write"]);
    assert_eq!(tools.last().unwrap()["type"], ak_drivers::TOOL_SEARCH_TYPE);
}

#[test]
fn background_processes_do_not_outlive_the_run_in_host_mode() {
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool(
            "t1",
            "Bash",
            json!({"command": "sleep 300 > /dev/null 2>&1 & echo $! > bg.pid"}),
        ),
        _ => Reply::text("ok\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert_eq!(result.outcome, RunOutcome::Completed);
    let pid = std::fs::read_to_string(run.workdir.path().join("bg.pid")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alive = std::process::Command::new("kill")
            .args(["-0", pid.trim()])
            .status()
            .unwrap()
            .success();
        if !alive {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "el proceso en segundo plano {pid} sigue vivo"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

// --- QA de E11-S1 ---

#[test]
fn odd_tool_calls_in_one_message_never_skip_the_pep() {
    // Un solo mensaje con varias llamadas: nombres alternativos, herramientas no declaradas,
    // entradas raras y una válida. Solo las declaradas pasan por el PEP; ninguna se ejecuta
    // sin decisión registrada.
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::Message {
            content: vec![
                json!({"type": "tool_use", "id": "a", "name": "bash", "input": {"command": "touch lower"}}),
                json!({"type": "tool_use", "id": "b", "name": "Bash ", "input": {"command": "touch spaced"}}),
                json!({"type": "tool_use", "id": "c", "name": "Glob", "input": {"pattern": "*"}}),
                json!({"type": "tool_use", "id": "d", "name": "tool_search_tool_regex", "input": {"query": "x"}}),
                json!({"type": "tool_use", "id": "e", "name": "Bash", "input": "touch string-input"}),
                json!({"type": "tool_use", "id": "f", "name": "Bash", "input": {"command": ["touch", "array"]}}),
                json!({"type": "tool_use", "id": "g", "name": "Bash", "input": {"command": "env > env.txt; touch ok"}}),
            ],
            stop_reason: "tool_use".into(),
        },
        _ => Reply::text("ok\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    let w = run.workdir.path();
    for never in ["lower", "spaced", "string-input", "array"] {
        assert!(!w.join(never).exists(), "{never} se ejecutó");
    }
    assert!(w.join("ok").exists());
    let env = std::fs::read_to_string(w.join("env.txt")).unwrap();
    assert!(!env.contains(KEY), "la clave llegó al sandbox");
    let seen = api.seen();
    let results = seen.bodies[1]["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["content"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(results.len(), 7, "una respuesta por llamada, en un mensaje");
    let ids: Vec<&str> = results
        .iter()
        .map(|r| r["tool_use_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["a", "b", "c", "d", "e", "f", "g"]);
    assert!(results[..6].iter().all(|r| r["is_error"] == true));
    assert!(!seen.bodies[1].to_string().contains(KEY));
    // Solo las declaradas (e, f, g) llegaron al PEP; e y f se rechazan antes del servidor.
    let log = std::fs::read_to_string(run.spool.path().join("pep/decisions.jsonl")).unwrap();
    let decided: Vec<String> = log
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["tool_use_id"]
                .as_str()
                .unwrap_or("?")
                .to_owned()
        })
        .collect();
    assert_eq!(decided, ["e", "f", "g"]);
}

#[test]
fn file_tools_refuse_devices_fifos_and_symlinks_and_cap_long_lines() {
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool(
            "t0",
            "Bash",
            json!({"command": "mkfifo fifo; ln -s .. up; head -c 300000 /dev/zero | tr '\\0' a > long.txt"}),
        ),
        1 => Reply::Message {
            content: vec![
                json!({"type": "tool_use", "id": "r1", "name": "Read", "input": {"file_path": "fifo"}}),
                json!({"type": "tool_use", "id": "r2", "name": "Read", "input": {"file_path": "up/x"}}),
                json!({"type": "tool_use", "id": "r3", "name": "Read", "input": {"file_path": "long.txt"}}),
                json!({"type": "tool_use", "id": "r4", "name": "Write", "input": {"file_path": "fifo", "content": "x"}}),
            ],
            stop_reason: "tool_use".into(),
        },
        _ => Reply::text("ok\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let started = Instant::now();
    let result = stack(&profile, &Arc::new(MemorySink::default()))
        .run(&run.request)
        .into_result();
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
    let seen = api.seen();
    let results = seen.bodies[2]["messages"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()["content"]
        .as_array()
        .unwrap()
        .clone();
    let text = |i: usize| results[i]["content"].as_str().unwrap().to_owned();
    assert!(text(0).contains("no es un archivo regular"), "{}", text(0));
    assert!(text(1).contains("enlace"), "{}", text(1));
    assert!(text(2).contains("recortada"), "{}", text(2));
    assert!(text(2).len() < 40 * 1024, "{}", text(2).len());
    assert!(text(3).contains("no es un archivo regular"), "{}", text(3));
}

#[test]
fn a_call_cut_after_message_start_is_still_metered() {
    // Error dentro del stream: la entrada que ya informó `message_start` se cobró.
    let api = FakeAnthropic::start(KEY, |_, _| Reply::StreamError {
        kind: "overloaded_error".into(),
    });
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(matches!(
        result.outcome,
        RunOutcome::Failed(FailureKind::Api { .. })
    ));
    assert_eq!(result.usage.turns.len(), 1, "{:?}", result.usage);
    assert_eq!(result.usage.turns[0].counts.input, 1);
    assert!(!sink.0.lock().unwrap().is_empty(), "sin asiento");

    // La corrida vence con la respuesta a medio camino.
    let api = FakeAnthropic::start(KEY, |_, _| Reply::StartThenHang(Duration::from_secs(60)));
    let profile = loop_profile(&api.url, 5);
    let mut run = run_request();
    run.request.timeout = Duration::from_secs(3);
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Timeout { .. })
        ),
        "{result:?}"
    );
    assert_eq!(result.usage.turns.len(), 1, "{:?}", result.usage);
    assert_eq!(result.usage.turns[0].counts.input, 7);
    assert_eq!(result.usage.turns[0].counts.cache_write(), 3);
    let stream = std::fs::read_to_string(run.spool.path().join("stream.jsonl")).unwrap();
    assert_eq!(
        usage_from_stream(&stream, &run.request.redactor()).turns,
        result.usage.turns,
        "la recuperación desde el spool ve el mismo uso"
    );

    // Cancelada con la respuesta a medio camino.
    let api = FakeAnthropic::start(KEY, |_, _| Reply::StartThenHang(Duration::from_secs(60)));
    let profile = loop_profile(&api.url, 5);
    let run = run_request();
    let cancel = run.request.cancel.clone();
    let api_seen = Arc::new(api);
    let watcher = Arc::clone(&api_seen);
    std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(30);
        while watcher.seen().bodies.is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(500));
        cancel.cancel();
    });
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Cancelled { .. })
        ),
        "{result:?}"
    );
    assert_eq!(result.usage.turns.len(), 1, "{:?}", result.usage);
}

#[test]
fn bash_tool_sees_git_identity_and_output_is_not_redacted() {
    let api = FakeAnthropic::start(KEY, |n, _| match n {
        0 => Reply::tool(
            "t1",
            "Bash",
            json!({
                "command": "printf '%s|%s|%s|%s\\n' \"$GIT_AUTHOR_NAME\" \"$GIT_AUTHOR_EMAIL\" \"$GIT_COMMITTER_NAME\" \"$GIT_COMMITTER_EMAIL\""
            }),
        ),
        _ => Reply::text("Listo.\nAK-STATUS: done"),
    });
    let profile = loop_profile(&api.url, 5);
    let mut run = run_request();
    run.request.git_identity = ak_drivers::GitIdentity::for_role("dev");
    let sink = Arc::new(MemorySink::default());
    let result = stack(&profile, &sink).run(&run.request).into_result();
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");

    let expected = "AgentKernel (dev)|dev@agents.agentkernel.local|AgentKernel (dev)|dev@agents.agentkernel.local";
    let seen = api.seen();
    assert_eq!(seen.bodies.len(), 2);
    let bash_out = tool_result_text(&seen.bodies[1]);
    assert!(
        bash_out.contains(expected),
        "Bash no vio la identidad exacta: {bash_out:?}"
    );
    let stream = std::fs::read_to_string(run.spool.path().join("stream.jsonl")).unwrap();
    assert!(
        stream.contains(expected),
        "la identidad quedó redactada en la traza: {stream}"
    );
}
