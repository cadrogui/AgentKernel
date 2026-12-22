#![forbid(unsafe_code)]
//! R2 (T-22 ronda 2, C6): pruebas de costo de `nested_cli` y del clasificador (`sed_effects`,
//! `quoted_strings` y presupuesto acumulado de bytes). Vive en su propio binario para no compartir
//! proceso con tests pesados (regla de tests de tiempo de `CLAUDE.md`). Las entradas grandes se
//! construyen en memoria y solo se clasifican como texto (L-078).

use std::path::Path;
use std::time::{Duration, Instant};

use ak_domain::RiskClass;
use ak_policy::pep::DEADLINE;
use ak_policy::{PolicyEngine, RiskReason, ToolCaller, Verdict};

/// Tope derivado del plazo real del PEP (`DEADLINE / 5` = 1 s con `DEADLINE = 5 s`).
const MAX_EVAL_DURATION: Duration = Duration::from_millis(DEADLINE.as_secs() * 1000 / 5);
const MAX_ATTEMPTS: usize = 10;

const WHO: ToolCaller<'static> = ToolCaller {
    role: "dev",
    env: "dev",
    tenant: "internal",
    approval_id: None,
};

fn policies() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

/// Calienta una vez y toma el mínimo de hasta `MAX_ATTEMPTS` mediciones, cortando en la primera
/// por debajo de `MAX_EVAL_DURATION`.
fn measure_bounded<T>(mut f: impl FnMut() -> T) -> (T, Duration) {
    let _ = f();
    let mut best = Duration::MAX;
    let mut last = None;
    for _ in 0..MAX_ATTEMPTS {
        let start = Instant::now();
        let out = f();
        let elapsed = start.elapsed();
        if elapsed < best {
            best = elapsed;
        }
        last = Some(out);
        if best <= MAX_EVAL_DURATION {
            break;
        }
    }
    (last.expect("al menos una medición"), best)
}

#[test]
fn sed_repeated_e_script_stays_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let script = "e;".repeat(50_000);
    let command = format!("sed '{script}' README.md");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "sed 50k e; tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(class.class, RiskClass::R2);
    assert_eq!(class.reason, RiskReason::Unknown);
    assert_ne!(decision.reason, "nested_cli");
}

#[test]
fn deeply_nested_python_quoted_payload_fails_closed_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let tail = "a".repeat(300_000);
    let mut command = format!(r#"python3 -c 'exec("{tail}")'"#);
    for _ in 0..5 {
        let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
        command = format!(r#"bash -c "{escaped}""#);
    }
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "payload anidado 6 niveles tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(decision.decision, Verdict::Deny);
    assert_eq!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R3);
    assert_eq!(class.reason, RiskReason::Secrets);
    assert_eq!(decision.policies, ["builtin/nested_cli"]);
}

/// H1 (T-22 ronda 3): `\"` repetido 250.000 veces (~500 KB) no puede volverse cuadrático ni en
/// la guarda `nested_cli` ni en el clasificador (`quoted_strings`).
#[test]
fn repeated_escaped_quotes_stay_linear_for_guard_and_classifier() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let payload = r#"\""#.repeat(250_000);
    let command = format!("python3 -c '{payload}'");
    let input = serde_json::json!({ "command": command });

    let (guard_hit, guard_elapsed) =
        measure_bounded(|| ak_policy::guards::nested_cli("Bash", &input, Some("/workspace")));
    assert!(
        guard_elapsed <= MAX_EVAL_DURATION,
        "nested_cli sobre 250k \\\" tardó {:?} (tope {:?})",
        guard_elapsed,
        MAX_EVAL_DURATION
    );
    assert!(guard_hit.is_none());

    let (class, class_elapsed) = measure_bounded(|| {
        engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap()
    });
    assert!(
        class_elapsed <= MAX_EVAL_DURATION,
        "clasificador sobre 250k \\\" tardó {:?} (tope {:?})",
        class_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(class.class, RiskClass::R2);
    assert_eq!(class.reason, RiskReason::Unknown);
}

/// H7 (T-22 ronda 3): un `python3 -c` legítimo que escribe 200 KB de prosa normal (con apóstrofos,
/// comillas invertidas y las palabras `system` y `link`) no agota el presupuesto ni se niega.
#[test]
fn large_legitimate_python_write_text_is_not_denied_and_stays_fast() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let paragraph =
        "It's a normal note about the `system` design and a `link` to docs; don't panic.\n";
    let body = paragraph.repeat(200_000 / paragraph.len() + 1);
    let command = format!(
        "python3 -c 'from pathlib import Path; Path(\"notes.md\").write_text(\"\"\"{body}\"\"\")'"
    );
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "python3 -c write_text 200 KB tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}
