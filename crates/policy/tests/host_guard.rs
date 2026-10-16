#![forbid(unsafe_code)]
//! Guarda del host (H0): los casos de `fixtures/host_guard_cases.toml` pasan por la función y
//! por el hook real (`.claude/hooks/host-guard.sh` + `ak-host-guard`) como JSON por stdin.
//! Los comandos son texto: nada de esto los ejecuta (L-078).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use ak_policy::host_guard::{HostVerdict, check_command};
use serde::Deserialize;

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    command: String,
    expect: String,
    note: String,
}

fn cases() -> Vec<Case> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/host_guard_cases.toml");
    let text = std::fs::read_to_string(path).unwrap();
    toml::from_str::<Cases>(&text).unwrap().case
}

fn hook_script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.claude/hooks/host-guard.sh")
}

fn run_hook(bin: &str, event: &[u8]) -> Output {
    let mut child = Command::new("bash")
        .arg(hook_script())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_HOST_GUARD_BIN", bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(event).unwrap();
    child.wait_with_output().unwrap()
}

fn bash_event(command: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "caso de prueba"},
    }))
    .unwrap()
}

#[test]
fn every_case_gets_its_verdict_from_the_function() {
    let cases = cases();
    assert!(cases.len() >= 30, "catálogo de casos incompleto");
    let mut wrong = Vec::new();
    for case in &cases {
        let verdict = check_command(&case.command);
        let ok = match case.expect.as_str() {
            "deny" => matches!(verdict, HostVerdict::Deny(_)),
            "allow" => verdict == HostVerdict::Allow,
            other => panic!("expect inválido: {other}"),
        };
        if !ok {
            wrong.push(format!("{} -> {verdict:?}", case.note));
        }
    }
    assert!(
        wrong.is_empty(),
        "casos mal decididos:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn the_hook_blocks_with_exit_2_and_lets_allowed_commands_through() {
    let bin = env!("CARGO_BIN_EXE_ak-host-guard");
    for case in cases() {
        let out = run_hook(bin, &bash_event(&case.command));
        let code = out.status.code();
        let stderr = String::from_utf8_lossy(&out.stderr);
        match case.expect.as_str() {
            "deny" => {
                assert_eq!(code, Some(2), "{}: {stderr}", case.note);
                assert!(stderr.contains("AgentKernel host-guard"), "{}", case.note);
            }
            _ => assert_eq!(code, Some(0), "{}: {stderr}", case.note),
        }
    }
}

#[test]
fn without_the_compiled_classifier_the_hook_fails_closed_with_a_clear_message() {
    let out = run_hook("/no/existe/ak-host-guard", &bash_event("git status"));
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("just host-guard-build"), "{stderr}");
}

/// QA H0: `Monitor` también corre un comando de shell; sin `command` (WebSocket) no hay shell.
#[test]
fn monitor_commands_get_the_same_verdict_as_bash() {
    let bin = env!("CARGO_BIN_EXE_ak-host-guard");
    for case in cases() {
        let event = serde_json::to_vec(&serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Monitor",
            "tool_input": {"command": case.command, "description": "caso", "timeout_ms": 1000},
        }))
        .unwrap();
        let expected = if case.expect == "deny" { 2 } else { 0 };
        assert_eq!(
            run_hook(bin, &event).status.code(),
            Some(expected),
            "{}",
            case.note
        );
    }
    let ws = br#"{"tool_name":"Monitor","tool_input":{"ws":{"url":"wss://x.invalid"},"timeout_ms":1000}}"#;
    assert_eq!(run_hook(bin, ws).status.code(), Some(0));
}

#[test]
fn unreadable_events_block_and_other_tools_pass() {
    let bin = env!("CARGO_BIN_EXE_ak-host-guard");
    assert_eq!(run_hook(bin, b"no es json").status.code(), Some(2));
    assert_eq!(
        run_hook(bin, br#"{"tool_name":"Bash","tool_input":{}}"#)
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_hook(
            bin,
            br#"{"tool_name":"Read","tool_input":{"file_path":"/tmp/x"}}"#
        )
        .status
        .code(),
        Some(0)
    );
}
