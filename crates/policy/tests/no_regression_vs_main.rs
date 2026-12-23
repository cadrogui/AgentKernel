#![forbid(unsafe_code)]
//! T-22 ronda 3: ningún comando puede salir en esta rama con una clase de riesgo menor que en
//! `main` (`5d2e9d8`). Los casos viven en `tests/fixtures/no_regression_vs_main.toml` y solo se
//! clasifican como texto (L-078).

use std::path::Path;

use ak_domain::RiskClass;
use ak_policy::{PolicyEngine, ToolCaller};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    case: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    command: String,
    main_class: String,
    #[serde(default)]
    accepted_lower: Option<String>,
}

const WHO: ToolCaller<'static> = ToolCaller {
    role: "dev",
    env: "dev",
    tenant: "internal",
    approval_id: None,
};

fn parse_class(s: &str) -> RiskClass {
    match s {
        "R0" => RiskClass::R0,
        "R1" => RiskClass::R1,
        "R2" => RiskClass::R2,
        "R3" => RiskClass::R3,
        other => panic!("clase desconocida en fixture: {other}"),
    }
}

#[test]
fn no_command_classifies_below_main() {
    let policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let engine = PolicyEngine::load_dir(&policies).unwrap();
    let fixture: Fixture =
        toml::from_str(include_str!("fixtures/no_regression_vs_main.toml")).unwrap();
    assert!(
        fixture.case.len() >= 80,
        "se esperan al menos 80 casos, hay {}",
        fixture.case.len()
    );
    let mut regressions = Vec::new();
    for case in &fixture.case {
        let main_class = parse_class(&case.main_class);
        let input = serde_json::json!({ "command": case.command });
        let (eval_class, _) = engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap();
        let raw_class = engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap();
        let accepted = case
            .accepted_lower
            .as_deref()
            .is_some_and(|reason| !reason.trim().is_empty());
        if eval_class.class < main_class && !accepted {
            regressions.push(format!(
                "evaluate_tool bajó {:?} -> {:?}: {}",
                main_class, eval_class.class, case.command
            ));
        }
        if raw_class.class < main_class && !accepted {
            regressions.push(format!(
                "classify_tool bajó {:?} -> {:?}: {}",
                main_class, raw_class.class, case.command
            ));
        }
    }
    assert!(
        regressions.is_empty(),
        "regresiones respecto a main:\n{}",
        regressions.join("\n")
    );
}
