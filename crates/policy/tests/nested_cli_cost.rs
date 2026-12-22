#![forbid(unsafe_code)]
//! R2 (T-22 ronda 2, C6): pruebas de costo de `nested_cli` y del clasificador (`sed_effects`,
//! `quoted_strings` y presupuesto acumulado de bytes). Vive en su propio binario para no compartir
//! proceso con tests pesados (regla de tests de tiempo de `CLAUDE.md`). Las entradas grandes se
//! construyen en memoria y solo se clasifican como texto (L-078).

use std::path::Path;
use std::time::{Duration, Instant};

use ak_domain::RiskClass;
use ak_policy::{PolicyEngine, RiskReason, ToolCaller, Verdict};

/// Tope holgado por debajo de `DEADLINE = 5 s` de `ak-pep`.
const MAX_EVAL_DURATION: Duration = Duration::from_millis(500);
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
    let mut command = format!(r#"python3 -c 'print("{tail}")'"#);
    for _ in 0..5 {
        command = format!(r#"python3 -c "'`{command}`'" "#);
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
