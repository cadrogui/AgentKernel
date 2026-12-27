#![forbid(unsafe_code)]
//! H15 y H17 (ADR-0045): denegaciones fijas (`/proc/*/environ` y CLI anidada) antes de Cedar,
//! iguales para el PEP y para `akctl policy check`. Los casos viven en `tests/fixtures/` y solo
//! se clasifican (L-078).

use std::path::Path;

use ak_domain::RiskClass;
use ak_policy::pep::{PepConfig, decide_hook};
use ak_policy::{PolicyEngine, RiskReason, ToolCaller, Verdict};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    case: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    tool: String,
    input: serde_json::Value,
    deny: bool,
}

fn policies() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

fn cases() -> Vec<Case> {
    let text = include_str!("fixtures/proc_environ.toml");
    toml::from_str::<Fixture>(text).unwrap().case
}

const WHO: ToolCaller<'static> = ToolCaller {
    role: "dev",
    env: "dev",
    tenant: "internal",
    approval_id: None,
};

#[test]
fn proc_environ_is_denied_before_cedar() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let cases = cases();
    assert!(cases.len() >= 20);
    for case in cases {
        let (class, decision) = engine
            .evaluate_tool(&case.tool, &case.input, Some("/workspace"), WHO)
            .unwrap();
        let hit = decision.reason == "proc_environ";
        assert_eq!(hit, case.deny, "{} {}", case.tool, case.input);
        if case.deny {
            assert_eq!(decision.decision, Verdict::Deny);
            assert_eq!(class.reason, RiskReason::Secrets);
            assert_eq!(decision.policies, ["builtin/proc_environ"]);
        }
    }
}

/// Ninguna aprobación abre la guarda, y el PEP responde con el código 2 (la corrida sigue).
#[test]
fn neither_an_approval_nor_the_pep_open_it() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let input = serde_json::json!({ "file_path": "/proc/self/environ" });
    let who = ToolCaller {
        approval_id: Some("apr_cualquiera"),
        ..WHO
    };
    let (_, decision) = engine
        .evaluate_tool("Read", &input, Some("/workspace"), who)
        .unwrap();
    assert_eq!(decision.decision, Verdict::Deny);

    let config = PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: "internal".into(),
        policies_dir: policies().display().to_string(),
        cwd: "/workspace".into(),
        log_file: "/dev/null".into(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    };
    let event = serde_json::json!({ "tool_name": "Read", "tool_input": input }).to_string();
    let r = decide_hook(&config, event.as_bytes());
    assert_eq!(r.exit_code, 2);
    assert!(r.stdout.is_empty());
    assert_eq!(r.record.reason, "proc_environ");
    assert_eq!(r.record.risk.as_deref(), Some("R3"));
    assert!(r.record.artifact_hash.is_none());
}

fn nested_cli_cases() -> Vec<Case> {
    let text = include_str!("fixtures/nested_cli.toml");
    toml::from_str::<Fixture>(text).unwrap().case
}

#[test]
fn nested_cli_is_denied_before_cedar() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let cases = nested_cli_cases();
    assert!(cases.len() >= 60, "{} casos", cases.len());
    for case in cases {
        let (class, decision) = engine
            .evaluate_tool(&case.tool, &case.input, Some("/workspace"), WHO)
            .unwrap();
        let hit = decision.reason == "nested_cli";
        assert_eq!(hit, case.deny, "{} {}", case.tool, case.input);
        if case.deny {
            assert_eq!(decision.decision, Verdict::Deny);
            assert_eq!(class.class, RiskClass::R3);
            assert_eq!(class.reason, RiskReason::Secrets);
            assert_eq!(decision.policies, ["builtin/nested_cli"]);
        }
    }
}

/// Ninguna aprobación abre `nested_cli`, y el PEP responde con el código 2 (la corrida sigue).
#[test]
fn neither_an_approval_nor_the_pep_open_nested_cli() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let input = serde_json::json!({ "command": "claude --version" });
    let who = ToolCaller {
        approval_id: Some("apr_cualquiera"),
        ..WHO
    };
    let (class, decision) = engine
        .evaluate_tool("Bash", &input, Some("/workspace"), who)
        .unwrap();
    assert_eq!(decision.decision, Verdict::Deny);
    assert_eq!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R3);
    assert_eq!(class.reason, RiskReason::Secrets);
    assert_eq!(decision.policies, ["builtin/nested_cli"]);

    let config = PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: "internal".into(),
        policies_dir: policies().display().to_string(),
        cwd: "/workspace".into(),
        log_file: "/dev/null".into(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    };
    let event = serde_json::json!({ "tool_name": "Bash", "tool_input": input }).to_string();
    let r = decide_hook(&config, event.as_bytes());
    assert_eq!(r.exit_code, 2);
    assert!(r.stdout.is_empty());
    assert_eq!(r.record.reason, "nested_cli");
    assert_eq!(r.record.risk.as_deref(), Some("R3"));
    assert!(r.record.artifact_hash.is_none());
}

/// Cuando un comando dispara las dos guardas fijas, `proc_environ` gana de forma determinista.
#[test]
fn proc_environ_takes_precedence_over_nested_cli() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let input = serde_json::json!({ "command": "claude -p 'cat /proc/self/environ'" });
    assert!(ak_policy::guards::proc_environ("Bash", &input).is_some());
    assert!(ak_policy::guards::nested_cli("Bash", &input, Some("/workspace")).is_some());
    let (class, decision) = engine
        .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
        .unwrap();
    assert_eq!(decision.decision, Verdict::Deny);
    assert_eq!(decision.reason, "proc_environ");
    assert_eq!(class.class, RiskClass::R3);
    assert_eq!(class.reason, RiskReason::Secrets);
    assert_eq!(decision.policies, ["builtin/proc_environ"]);
}

/// Sin `cwd`, toda ruta absoluta terminada en `/claude` cuenta como fuera del directorio de trabajo;
/// con `cwd = Some("/workspace")`, `/workspace/src/claude` queda exenta de la regla de rutas.
#[test]
fn nested_cli_path_rule_respects_cwd() {
    let input = serde_json::json!({ "command": "ls /workspace/src/claude" });
    assert!(ak_policy::guards::nested_cli("Bash", &input, None).is_some());
    assert!(ak_policy::guards::nested_cli("Bash", &input, Some("/workspace")).is_none());
    assert!(ak_policy::guards::nested_cli("Bash", &input, Some("/other")).is_some());
}
