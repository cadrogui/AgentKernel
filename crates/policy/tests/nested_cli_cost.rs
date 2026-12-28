#![forbid(unsafe_code)]
//! R2 (T-22 ronda 2, C6): pruebas de costo de `nested_cli` y del clasificador (`sed_effects`,
//! `quoted_strings` y presupuesto acumulado de bytes). Vive en su propio binario para no compartir
//! proceso con tests pesados (regla de tests de tiempo de `CLAUDE.md`). Las entradas grandes se
//! construyen en memoria y solo se clasifican como texto (L-078).

use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use ak_domain::RiskClass;
use ak_policy::pep::DEADLINE;
use ak_policy::{PolicyEngine, RiskReason, ToolCaller, Verdict};

/// Serializa las mediciones de tiempo dentro del proceso para que los tests de costo en paralelo
/// no compitan por CPU entre sí (el armado de entradas queda fuera del candado).
static TIMING_LOCK: Mutex<()> = Mutex::new(());

fn lock_timing() -> MutexGuard<'static, ()> {
    TIMING_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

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
/// por debajo de `limit`.
fn measure_bounded_limit<T>(limit: Duration, mut f: impl FnMut() -> T) -> (T, Duration) {
    let _guard = lock_timing();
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
        if best <= limit {
            break;
        }
    }
    drop(_guard);
    println!("  measured: {best:?} (limit: {limit:?})");
    (last.expect("al menos una medición"), best)
}

/// Calienta una vez y toma el mínimo de hasta `MAX_ATTEMPTS` mediciones, cortando en la primera
/// por debajo de `MAX_EVAL_DURATION`.
fn measure_bounded<T>(f: impl FnMut() -> T) -> (T, Duration) {
    measure_bounded_limit(MAX_EVAL_DURATION, f)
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

/// R7.1 (T-22b ronda 2): 80.000 asignaciones iniciales no pueden volver cuadrático a
/// `collect_env_assignments`.
#[test]
fn many_env_assignments_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(600_000);
    for i in 0..80_000 {
        use std::fmt::Write;
        let _ = write!(command, "A{i}=1 ");
    }
    command.push_str("true");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "80k asignaciones tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R0);
}

/// R7.2 (T-22b ronda 2): 45.000 `GIT_CONFIG_KEY_0=x;` repetidos no pueden volver cuadrático a
/// `exec_env_values`.
#[test]
fn many_git_config_keys_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let command = "GIT_CONFIG_KEY_0=x; ".repeat(45_000);
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "45k GIT_CONFIG_KEY_0 tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R0);
}

/// R7.3a (T-22b ronda 2): 110.000 `--pre=a` en `rg` no pueden clonar el comando entero en cada
/// iteración.
#[test]
fn many_rg_pre_flags_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let flags = "--pre=a ".repeat(110_000);
    let command = format!("rg {flags}x");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "110k rg --pre=a tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// R7.3b (T-22b ronda 2): `env -S ''` repetido 110.000 veces no puede clonar el comando entero en
/// cada iteración.
#[test]
fn many_env_split_flags_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let flags = "-S '' ".repeat(110_000);
    let command = format!("env {flags}true");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "110k env -S '' tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// R7.3c (T-22b ronda 2): `ENV=1` repetido 110.000 veces no puede clonar el comando entero en cada
/// iteración.
#[test]
fn many_exec_env_vars_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let assigns = "ENV=1 ".repeat(110_000);
    let command = format!("{assigns}true");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "110k ENV=1 tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// D1a (T-22b ronda 3): 180.000 `-ea` en `rg` no pueden volverse cuadráticos al comprobar
/// índices que no son rutas en `nested_cli`.
#[test]
fn many_rg_short_e_flags_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let flags = "-ea ".repeat(180_000);
    let command = format!("rg {flags}x");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "180k rg -ea tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R0);
}

/// D1b (T-22b ronda 3): 50.000 `A=1;` seguidos de 15.000 `--config-env=core.sshCommand=X` no
/// pueden volverse cuadráticos ni en el clasificador ni en `nested_cli`.
#[test]
fn many_assigns_with_many_git_config_env_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let assigns = "A=1; ".repeat(50_000);
    let flags = "--config-env=core.sshCommand=X ".repeat(15_000);
    let command = format!("{assigns}git {flags}status");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "50k A=1 + 15k git --config-env tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// B1 (T-22b ronda 4): 80.000 asignaciones distintas a la misma variable `A=0..A=79999` seguidas
/// de `git --config-env=core.sshCommand=X status` no pueden volverse cuadráticas al deduplicar.
#[test]
fn many_distinct_assigns_same_var_with_git_config_env_stay_linear() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(650_000);
    for i in 0..80_000 {
        use std::fmt::Write;
        let _ = write!(command, "A={i} ");
    }
    command.push_str("git --config-env=core.sshCommand=X status");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "80k A=i + git --config-env tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// B2 (T-22b ronda 4): 35.000 `GIT_CONFIG_VALUE_0` con valores distintos no pueden volverse
/// cuadráticos al deduplicar en `exec_env_values`.
#[test]
fn many_distinct_git_config_values_stay_linear() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(900_000);
    command.push_str("GIT_CONFIG_KEY_0=core.sshCommand ");
    for i in 0..35_000 {
        use std::fmt::Write;
        let _ = write!(command, "GIT_CONFIG_VALUE_0={i} ");
    }
    command.push_str("git fetch");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "35k GIT_CONFIG_VALUE_0 distintos tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// B1 (T-22b ronda 5): 60.000 asignaciones distintas seguidas de 20.000 comandos `git` separados
/// con `--config-env` no pueden reconstruir el índice por cada comando `git`.
#[test]
fn many_separate_git_config_env_commands_stay_linear() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(1_050_000);
    for i in 0..60_000 {
        use std::fmt::Write;
        let _ = write!(command, "A={i} ");
    }
    command.push_str("; ");
    for _ in 0..20_000 {
        command.push_str("git --config-env=a.cmd=X s;");
    }
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "60k A=i + 20k git --config-env separados tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// B2 (T-22b ronda 5): 50.000 asignaciones distintas a `A` seguidas de 15.000 comandos `git`
/// separados que referencian la misma variable `A` en `--config-env` deben cachear el resultado
/// por variable.
#[test]
fn many_separate_git_config_env_same_var_stay_linear() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(850_000);
    for i in 0..50_000 {
        use std::fmt::Write;
        let _ = write!(command, "A={i} ");
    }
    command.push_str("; ");
    for _ in 0..15_000 {
        command.push_str("git --config-env=a.cmd=A s;");
    }
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "50k A=i + 15k git --config-env=a.cmd=A tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// B3 (T-22b ronda 5): 18 capas de `env -S` con comillas escapadas en la guarda del host no
/// pueden disparar una recursión exponencial; al agotar el tope de profundidad falla cerrado.
#[test]
fn host_guard_deeply_nested_env_split_fails_closed_within_budget() {
    let mut command = "echo ok".to_owned();
    for _ in 0..18 {
        let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
        command = format!(r#"env -S "{escaped}""#);
    }

    let (verdict, elapsed) = measure_bounded(|| ak_policy::host_guard::check_command(&command));
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "host_guard sobre 18 capas de env -S tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert!(
        matches!(verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
        "se esperaba bloqueo al agotar el tope de profundidad, resultó {verdict:?}"
    );
}

/// C3.2 (T-22c-1): una variable de 450 KiB con un espacio adentro consultada por 18.000 comandos
/// `git --config-env=a.cmd=A s;` no puede copiar el `subject` de 450 KiB en cada consulta.
#[test]
fn large_var_cached_without_subject_for_many_git_config_env_commands() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let mut command = String::with_capacity(950_000);
    command.push_str("A='x ");
    for _ in 0..450_000 {
        command.push('a');
    }
    command.push_str("'; ");
    for _ in 0..18_000 {
        command.push_str("git --config-env=a.cmd=A s;");
    }
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "A (450 KiB) + 18k git --config-env tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// C1 (T-22c-1): miles de opciones largas abreviadas en un mismo comando no pueden multiplicar
/// las lecturas (como máximo dos pasadas por comando simple).
#[test]
fn many_abbreviated_long_options_stay_linear_and_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let flags = "--uns x ".repeat(25_000);
    let command = format!("env {flags}true");
    let input = serde_json::json!({ "command": command });

    let ((class, decision), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "25k env --uns x tardó {:?} (tope {:?})",
        elapsed,
        MAX_EVAL_DURATION
    );
    assert_ne!(decision.reason, "nested_cli");
    assert_eq!(class.class, RiskClass::R2);
}

/// Familias exponenciales de hallazgo A (T-22c-1 ronda 2): combinan dos lecturas (`--abbr` y/o
/// `env -S`/`--s=`) con reentrada por `rtk` o `eval`.
const EXPONENTIAL_FAMILIES: &[(&str, &str)] = &[
    ("env --uns rtk rtk", "env --uns rtk rtk "),
    ("sudo --us rtk rtk", "sudo --us rtk rtk "),
    ("xargs --arg rtk rtk", "xargs --arg rtk rtk "),
    ("env --uns eval eval", "env --uns eval eval "),
    ("env --uns rtk --s=rtk rtk", "env --uns rtk --s=rtk rtk "),
    ("env -S rtk", "env -S rtk "),
    ("nice --adj rtk rtk", "nice --adj rtk rtk "),
    ("stdbuf --out rtk rtk", "stdbuf --out rtk rtk "),
];

fn assert_exponential_family_bounded(engine: &PolicyEngine, label: &str, command: &str) {
    let input = serde_json::json!({ "command": command });

    let (class, class_elapsed) = measure_bounded(|| {
        engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap()
    });
    assert!(
        class_elapsed <= MAX_EVAL_DURATION,
        "{label} (classify_command, {} bytes) tardó {:?} (tope {:?})",
        command.len(),
        class_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(
        class.class,
        RiskClass::R3,
        "{label} debe fallar cerrado a R3"
    );
    assert_eq!(
        class.reason,
        RiskReason::Unknown,
        "{label} debe fallar cerrado con motivo unknown"
    );

    let ((eval_class, decision), eval_elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        eval_elapsed <= MAX_EVAL_DURATION,
        "{label} (evaluate_tool, {} bytes) tardó {:?} (tope {:?})",
        command.len(),
        eval_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(
        eval_class.class,
        RiskClass::R3,
        "{label} (evaluate_tool) debe fallar cerrado a R3"
    );
    assert_ne!(
        decision.decision,
        Verdict::Allow,
        "{label} (evaluate_tool) no puede permitirse al agotarse el presupuesto"
    );

    let (host_verdict, host_elapsed) =
        measure_bounded(|| ak_policy::host_guard::check_command(command));
    assert!(
        host_elapsed <= MAX_EVAL_DURATION,
        "{label} (host_guard, {} bytes) tardó {:?} (tope {:?})",
        command.len(),
        host_elapsed,
        MAX_EVAL_DURATION
    );
    assert!(
        matches!(host_verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
        "{label} (host_guard) debe bloquear al agotarse el presupuesto, resultó {host_verdict:?}"
    );
}

/// Hallazgo A (T-22c-1 ronda 2): 64 repeticiones de cada familia exponencial deben fallar cerrado
/// (R3 `unknown` / bloqueo en host) dentro del tope en clasificador, `evaluate_tool` y `host_guard`.
#[test]
fn exponential_dual_reading_families_64_reps_fail_closed_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    for &(name, unit) in EXPONENTIAL_FAMILIES {
        let command = format!("{}ls", unit.repeat(64));
        assert_exponential_family_bounded(&engine, &format!("{name} x64"), &command);
    }
}

/// Hallazgo A (T-22c-1 ronda 2): ~64 KiB de cada familia exponencial deben fallar cerrado dentro
/// del tope en clasificador, `evaluate_tool` y `host_guard`.
#[test]
fn exponential_dual_reading_families_64kib_fail_closed_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    for &(name, unit) in EXPONENTIAL_FAMILIES {
        let reps = (65_536 / unit.len()).max(64);
        let command = format!("{}ls", unit.repeat(reps));
        assert_exponential_family_bounded(&engine, &format!("{name} ~64KiB"), &command);
    }
}

/// Hallazgo A (T-22c-1 ronda 2): cadenas de 100.000 `rtk `, `eval ` y `rtk proxy ` no deben
/// desbordar la pila ni superar el tope; al alcanzar el tope de profundidad/presupuesto fallan
/// cerrado.
#[test]
fn deep_rtk_and_eval_chains_100k_do_not_overflow_stack_and_fail_closed() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    for (name, unit) in [
        ("rtk x100k", "rtk "),
        ("eval x100k", "eval "),
        ("rtk proxy x100k", "rtk proxy "),
    ] {
        let command = format!("{}ls", unit.repeat(100_000));
        assert_exponential_family_bounded(&engine, name, &command);
    }
}

/// Hallazgo A (T-22c-1 ronda 2): control lineal de ~1 MiB (`rtk git status --short --branch; `
/// repetido) debe clasificar exactamente igual que antes (`R0 read_only`, permitido) sin agotar
/// el presupuesto.
#[test]
fn linear_1mib_rtk_git_status_control_keeps_class_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let unit = "rtk git status --short --branch; ";
    let reps = 1_048_576 / unit.len();
    let command = unit.repeat(reps);
    let input = serde_json::json!({ "command": command });

    let (class, class_elapsed) = measure_bounded(|| {
        engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap()
    });
    assert!(
        class_elapsed <= MAX_EVAL_DURATION,
        "control lineal 1 MiB (classify_command) tardó {:?} (tope {:?})",
        class_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(class.class, RiskClass::R0);
    assert_eq!(class.reason, RiskReason::ReadOnly);

    let ((eval_class, decision), eval_elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        eval_elapsed <= MAX_EVAL_DURATION,
        "control lineal 1 MiB (evaluate_tool) tardó {:?} (tope {:?})",
        eval_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(eval_class.class, RiskClass::R0);
    assert_eq!(eval_class.reason, RiskReason::ReadOnly);
    assert_ne!(decision.reason, "nested_cli");

    let (host_verdict, host_elapsed) =
        measure_bounded(|| ak_policy::host_guard::check_command(&command));
    assert!(
        host_elapsed <= MAX_EVAL_DURATION,
        "control lineal 1 MiB (host_guard) tardó {:?} (tope {:?})",
        host_elapsed,
        MAX_EVAL_DURATION
    );
    assert_eq!(host_verdict, ak_policy::host_guard::HostVerdict::Allow);
}

/// Hallazgo 2 (T-22c-1 ronda 2): miles de comandos simples que cada uno tiene un árbol pequeño
/// (`env --u rtk rtk` × 8 + `:;` y `sudo --us rtk rtk` × 8 + `ls;`) a ~1 MiB deben compartir un
/// único `ClassifyCtx` y terminar dentro del tope en `host_guard`, `classify_command` y
/// `evaluate_tool`.
#[test]
fn host_guard_shared_ctx_many_small_trees_1mib_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let cases = [
        (
            "(env --u rtk rtk x8 :;) ~1MiB",
            format!("{}:;", "env --u rtk rtk ".repeat(8)),
        ),
        (
            "(sudo --us rtk rtk x8 ls;) ~1MiB",
            format!("{}ls;", "sudo --us rtk rtk ".repeat(8)),
        ),
    ];
    for (label, unit) in cases {
        let reps = 1_048_576 / unit.len();
        let command = unit.repeat(reps);
        let input = serde_json::json!({ "command": command });

        let (class, class_elapsed) = measure_bounded(|| {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(
            class_elapsed <= MAX_EVAL_DURATION,
            "{label} (classify_command, {} B) tardó {:?} (tope {:?})",
            command.len(),
            class_elapsed,
            MAX_EVAL_DURATION
        );
        assert_eq!(class.class, RiskClass::R2, "{label} (classify_command)");

        let ((eval_class, decision), eval_elapsed) = measure_bounded(|| {
            engine
                .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
                .unwrap()
        });
        assert!(
            eval_elapsed <= MAX_EVAL_DURATION,
            "{label} (evaluate_tool, {} B) tardó {:?} (tope {:?})",
            command.len(),
            eval_elapsed,
            MAX_EVAL_DURATION
        );
        assert_eq!(eval_class.class, RiskClass::R2, "{label} (evaluate_tool)");
        assert_eq!(decision.decision, Verdict::Allow, "{label} (evaluate_tool)");

        let (host_verdict, host_elapsed) =
            measure_bounded(|| ak_policy::host_guard::check_command(&command));
        assert!(
            host_elapsed <= MAX_EVAL_DURATION,
            "{label} (host_guard, {} B) tardó {:?} (tope {:?})",
            command.len(),
            host_elapsed,
            MAX_EVAL_DURATION
        );
        assert_eq!(
            host_verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "{label} (host_guard)"
        );
    }
}

/// Hallazgo 2 (T-22c-1 ronda 2): `env --uns rtk rtk` × 20 + `rm -rf target` debe bloquearse en la
/// guarda del host (no puede pasar por `routine_cleanup`).
#[test]
fn host_guard_blocks_wrapped_rtk_rm_rf_target() {
    let command = format!("{}rm -rf target", "env --uns rtk rtk ".repeat(20));
    let verdict = ak_policy::host_guard::check_command(&command);
    assert!(
        matches!(verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
        "se esperaba bloqueo en host_guard, resultó {verdict:?}"
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_linear_matches_main(
    engine: &PolicyEngine,
    label: &str,
    command: &str,
    limit: Duration,
    expected_class: RiskClass,
    expected_reason: RiskReason,
    expected_decision: Verdict,
    expected_host: ak_policy::host_guard::HostVerdict,
) {
    let input = serde_json::json!({ "command": command });

    let (class, class_elapsed) = measure_bounded_limit(limit, || {
        engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap()
    });
    assert!(
        class_elapsed <= limit,
        "{label} (classify_command, {} B) tardó {:?} (tope {:?})",
        command.len(),
        class_elapsed,
        limit
    );
    assert_eq!(
        (class.class, class.reason),
        (expected_class, expected_reason),
        "{label} (classify_command, {} B)",
        command.len()
    );

    let ((eval_class, decision), eval_elapsed) = measure_bounded_limit(limit, || {
        engine
            .evaluate_tool("Bash", &input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        eval_elapsed <= limit,
        "{label} (evaluate_tool, {} B) tardó {:?} (tope {:?})",
        command.len(),
        eval_elapsed,
        limit
    );
    assert_eq!(
        (eval_class.class, eval_class.reason, decision.decision),
        (expected_class, expected_reason, expected_decision),
        "{label} (evaluate_tool, {} B)",
        command.len()
    );

    let (host_verdict, host_elapsed) =
        measure_bounded_limit(limit, || ak_policy::host_guard::check_command(command));
    assert!(
        host_elapsed <= limit,
        "{label} (host_guard, {} B) tardó {:?} (tope {:?})",
        command.len(),
        host_elapsed,
        limit
    );
    assert_eq!(
        host_verdict,
        expected_host,
        "{label} (host_guard, {} B)",
        command.len()
    );
}

fn build_dict_pairs(target_bytes: usize) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(target_bytes + 32);
    let mut i = 0usize;
    while out.len() < target_bytes {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"k{i:04}\":\"v{i:04}\"");
        i += 1;
    }
    out
}

const LINEAR_SIZES: &[(&str, usize)] = &[
    ("10KiB", 10 * 1024),
    ("100KiB", 100 * 1024),
    ("1MiB", 1024 * 1024),
];

fn linear_limit(target: usize) -> Duration {
    // En compilación de depuración sin optimizar (`cargo test`), 524.288 comandos de 2 bytes
    // (`:;`, `x|x`, `bash -c` × 3) toman ~2 s por el costo propio de `simple_commands` en
    // `shell.rs` (idéntico a `main`), por debajo de `DEADLINE` (5 s); 10 KiB y 100 KiB quedan
    // bajo `MAX_EVAL_DURATION` (1 s).
    if target >= 1024 * 1024 {
        DEADLINE
    } else {
        MAX_EVAL_DURATION
    }
}

/// Hallazgo 3 (T-22c-1 ronda 2): comandos lineales más cortos (`:;`, `ls\n`, `a=1\n`, `echo ok;`,
/// `cd a && ls\n`, `rtk ls;`) sueltos y dentro de `bash -c "..."` a ~10 KiB, ~100 KiB y ~1 MiB
/// nunca agotan el presupuesto y conservan la misma clase y decisión que `main`.
#[test]
fn linear_short_commands_and_bash_c_never_exhaust_budget_at_10k_100k_1m() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let simple_units = [
        (":;", ":;", RiskClass::R2, RiskReason::Unknown),
        ("ls\\n", "ls\n", RiskClass::R0, RiskReason::ReadOnly),
        ("a=1\\n", "a=1\n", RiskClass::R0, RiskReason::ReadOnly),
        (
            "echo ok; ",
            "echo ok; ",
            RiskClass::R0,
            RiskReason::ReadOnly,
        ),
        (
            "cd a && ls\\n",
            "cd a && ls\n",
            RiskClass::R0,
            RiskReason::ReadOnly,
        ),
        ("rtk ls; ", "rtk ls; ", RiskClass::R0, RiskReason::ReadOnly),
    ];

    for &(size_label, target) in LINEAR_SIZES {
        let limit = linear_limit(target);
        for &(name, unit, exp_class, exp_reason) in &simple_units {
            let body = unit.repeat((target / unit.len()).max(1));
            assert_linear_matches_main(
                &engine,
                &format!("{name} {size_label}"),
                &body,
                limit,
                exp_class,
                exp_reason,
                Verdict::Allow,
                HostVerdict::Allow,
            );
            let bash1 = format!("bash -c \"{body}\"");
            assert_linear_matches_main(
                &engine,
                &format!("bash -c ({name}) {size_label}"),
                &bash1,
                limit,
                exp_class,
                exp_reason,
                Verdict::Allow,
                HostVerdict::Allow,
            );
        }
    }
}

/// Hallazgo 3 (T-22c-1 ronda 2): 3 niveles de `bash -c` anidados envolviendo comandos cortos a
/// ~10 KiB, ~100 KiB y ~1 MiB nunca agotan el presupuesto ni disparan `nested_cli`.
#[test]
fn linear_nested_bash_c_3_levels_never_exhaust_budget_at_10k_100k_1m() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    for &(size_label, target) in LINEAR_SIZES {
        let limit = linear_limit(target);
        for &(name, unit, exp_class, exp_reason) in &[
            (":;", ":;", RiskClass::R2, RiskReason::Unknown),
            ("ls\\n", "ls\n", RiskClass::R0, RiskReason::ReadOnly),
            ("a=1\\n", "a=1\n", RiskClass::R0, RiskReason::ReadOnly),
        ] {
            let body = unit.repeat((target / unit.len()).max(1));
            let bash3 = format!("bash -c 'bash -c \"bash -c \\\"{body}\\\"\"'");
            assert_linear_matches_main(
                &engine,
                &format!("bash -c x3 ({name}) {size_label}"),
                &bash3,
                limit,
                exp_class,
                exp_reason,
                Verdict::Allow,
                HostVerdict::Allow,
            );
        }
    }
}

/// Hallazgo 3 (T-22c-1 ronda 2): `python3 -c` / `node -e` con miles de pares cortos, here-docs a
/// `python3 -` y `cat > f`, miles de asignaciones delante de `cargo build` y pipelines `x|x|...`
/// a ~10 KiB, ~100 KiB y ~1 MiB nunca agotan el presupuesto y conservan la clase de `main`.
#[test]
fn linear_interpreters_heredocs_assigns_and_pipes_never_exhaust_budget() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    for &(size_label, target) in LINEAR_SIZES {
        let limit = linear_limit(target);

        let pairs = build_dict_pairs(target);
        assert_linear_matches_main(
            &engine,
            &format!("python3 -c dict {size_label}"),
            &format!("python3 -c 'd={{{pairs}}}'"),
            limit,
            RiskClass::R2,
            RiskReason::Unknown,
            Verdict::Allow,
            HostVerdict::Allow,
        );
        assert_linear_matches_main(
            &engine,
            &format!("node -e dict {size_label}"),
            &format!("node -e 'const d={{{pairs}}}'"),
            limit,
            RiskClass::R2,
            RiskReason::Unknown,
            Verdict::Allow,
            HostVerdict::Allow,
        );

        let hd_line = "x=1\n";
        let hd_body = hd_line.repeat((target / hd_line.len()).max(1));
        assert_linear_matches_main(
            &engine,
            &format!("heredoc python3 - {size_label}"),
            &format!("python3 - <<'EOF'\n{hd_body}EOF"),
            limit,
            RiskClass::R2,
            RiskReason::Unknown,
            Verdict::Allow,
            HostVerdict::Allow,
        );
        assert_linear_matches_main(
            &engine,
            &format!("heredoc cat > f {size_label}"),
            &format!("cat > f <<'EOF'\n{hd_body}EOF"),
            limit,
            RiskClass::R2,
            RiskReason::Unknown,
            Verdict::Allow,
            HostVerdict::Allow,
        );

        let mut assigns = String::with_capacity(target + 32);
        let mut i = 0usize;
        while assigns.len() < target {
            use std::fmt::Write;
            let _ = write!(assigns, "A{i}=1 ");
            i += 1;
        }
        assigns.push_str("cargo build");
        assert_linear_matches_main(
            &engine,
            &format!("assigns + cargo build {size_label}"),
            &assigns,
            limit,
            RiskClass::R1,
            RiskReason::Reversible,
            Verdict::Allow,
            HostVerdict::Allow,
        );

        let pipe_reps = (target / 2).max(2);
        let mut pipes = String::with_capacity(pipe_reps * 2);
        for j in 0..pipe_reps {
            if j > 0 {
                pipes.push('|');
            }
            pipes.push('x');
        }
        assert_linear_matches_main(
            &engine,
            &format!("x|x|... {size_label}"),
            &pipes,
            limit,
            RiskClass::R2,
            RiskReason::Unknown,
            Verdict::Allow,
            HostVerdict::Allow,
        );
    }
}

/// T-22c-2a: pruebas de costo del lexer nuevo en `classify_command`, `evaluate_tool` y
/// `host_guard::check_command` (hasta 100 KiB bajo `DEADLINE / 5`, 1 MiB bajo `DEADLINE`).
#[test]
fn t22c2a_lexer_cost_and_depth_limits_stay_linear() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    // 1. `$(` anidado 100.000 veces: nunca desborda la pila y falla cerrado en los tres motores.
    let deep_sub = format!("{}echo hi{}", "$(".repeat(100_000), ")".repeat(100_000));
    let deep_input = serde_json::json!({ "command": deep_sub });
    let (class, class_elapsed) = measure_bounded_limit(DEADLINE, || {
        engine
            .classify_tool("Bash", &deep_input, Some("/workspace"))
            .unwrap()
    });
    assert!(
        class_elapsed <= DEADLINE,
        "100k nested $( classify tardó {class_elapsed:?}"
    );
    assert_eq!(
        (class.class, class.reason),
        (RiskClass::R3, RiskReason::Unknown)
    );
    let ((eval_class, decision), eval_elapsed) = measure_bounded_limit(DEADLINE, || {
        engine
            .evaluate_tool("Bash", &deep_input, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        eval_elapsed <= DEADLINE,
        "100k nested $( evaluate tardó {eval_elapsed:?}"
    );
    assert_eq!(
        (eval_class.class, eval_class.reason, decision.decision),
        (RiskClass::R3, RiskReason::Secrets, Verdict::Deny)
    );
    let (host_verdict, host_elapsed) =
        measure_bounded_limit(DEADLINE, || ak_policy::host_guard::check_command(&deep_sub));
    assert!(
        host_elapsed <= DEADLINE,
        "100k nested $( host_guard tardó {host_elapsed:?}"
    );
    assert!(matches!(host_verdict, HostVerdict::Deny(_)));

    // 2. Comillas invertidas repetidas (100 KiB bajo DEADLINE/5). En host_guard, RH-16 B2 bloquea
    //    sustituciones de comando en posición de `argv[0]` (`` `a` ``).
    let backticks = "`a` ".repeat(25_000);
    let inp_bt = serde_json::json!({ "command": &backticks });
    let ((bt_class, bt_dec), bt_elapsed) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        engine
            .evaluate_tool("Bash", &inp_bt, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        bt_elapsed <= MAX_EVAL_DURATION,
        "backticks 100KiB (evaluate_tool) tardó {bt_elapsed:?}"
    );
    assert_eq!(
        (bt_class.class, bt_class.reason, bt_dec.decision),
        (RiskClass::R2, RiskReason::Unknown, Verdict::Allow)
    );
    let (bt_host, bt_host_elapsed) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        ak_policy::host_guard::check_command(&backticks)
    });
    assert!(
        bt_host_elapsed <= MAX_EVAL_DURATION,
        "backticks 100KiB (host_guard) tardó {bt_host_elapsed:?}"
    );
    assert!(matches!(bt_host, HostVerdict::Deny(_)));

    // 3. Here-doc de 1 MiB.
    let hd_1m = format!("cat <<'EOF'\n{}EOF\n", "echo ok\n".repeat(131_072));
    assert_linear_matches_main(
        &engine,
        "heredoc 1MiB",
        &hd_1m,
        DEADLINE,
        RiskClass::R2,
        RiskReason::Unknown,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // 4. 1 MiB de comentarios.
    let comments_1m = "# comentario largo de prueba 0123456789\n".repeat(26_214);
    assert_linear_matches_main(
        &engine,
        "comments 1MiB",
        &comments_1m,
        DEADLINE,
        RiskClass::R2,
        RiskReason::Unknown,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // 5. Una comilla sin cerrar de 1 MiB.
    let mut unclosed_1m = String::with_capacity(1024 * 1024 + 16);
    unclosed_1m.push_str("echo '");
    for _ in 0..(1024 * 1024) {
        unclosed_1m.push('a');
    }
    assert_linear_matches_main(
        &engine,
        "unclosed quote 1MiB",
        &unclosed_1m,
        DEADLINE,
        RiskClass::R0,
        RiskReason::ReadOnly,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // 6. Miles de redirecciones (100 KiB bajo DEADLINE/5).
    let redirects_100k = format!("ls {}", ">/dev/null ".repeat(10_000));
    assert_linear_matches_main(
        &engine,
        "10k redirects 100KiB",
        &redirects_100k,
        MAX_EVAL_DURATION,
        RiskClass::R0,
        RiskReason::ReadOnly,
        Verdict::Allow,
        HostVerdict::Allow,
    );
}

/// T-22c-2a ronda 1 (punto 8): las cinco filas de costo de here-docs (cola lineal + sustituciones
/// sin duplicación + presupuesto propio del lexer sin falsos positivos en entradas lineales).
#[test]
fn t22c2a_r1_heredoc_queue_and_nesting_cost() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    // Fila 1: `<<a;` repetido 60 000 veces en una línea (240 KB).
    let hd_60k = "<<a;".repeat(60_000);
    assert_linear_matches_main(
        &engine,
        "<<a; x60k (240KB)",
        &hd_60k,
        MAX_EVAL_DURATION,
        RiskClass::R2,
        RiskReason::Unknown,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // Fila 2: `<<a;` repetido 240 000 veces en una línea (960 KB; ~1 MiB → tope DEADLINE).
    let hd_240k = "<<a;".repeat(240_000);
    assert_linear_matches_main(
        &engine,
        "<<a; x240k (960KB)",
        &hd_240k,
        DEADLINE,
        RiskClass::R2,
        RiskReason::Unknown,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // Fila 3: `cat <<a; ` repetido 60 000 veces (540 KB; >100 KiB → tope DEADLINE).
    let cat_hd_60k = "cat <<a; ".repeat(60_000);
    assert_linear_matches_main(
        &engine,
        "cat <<a; x60k (540KB)",
        &cat_hd_60k,
        DEADLINE,
        RiskClass::R2,
        RiskReason::Unknown,
        Verdict::Allow,
        HostVerdict::Allow,
    );

    // Constructor de here-docs sin comillas anidados (igual que `t22c2a-cost-probe.py`).
    let build_nested = |levels: usize, payload_len: usize| -> String {
        let mut text = String::from("echo ");
        for k in 0..levels {
            text.push_str(&format!("$(cat <<E{k}\n"));
        }
        text.push_str("$(echo ");
        text.extend(std::iter::repeat_n('a', payload_len));
        text.push_str(")\n");
        for k in (0..levels).rev() {
            text.push_str(&format!("E{k}\n)\n"));
        }
        text
    };

    // Fila 4: 12 here-docs sin comillas anidados con carga de 100 KB. En host_guard, RH-16 B2
    // bloquea `$(...)` en posición de comando en las líneas del here-doc sin comillas.
    let nested_12_100k = build_nested(12, 100_000);
    let inp_12 = serde_json::json!({ "command": &nested_12_100k });
    let ((c12, d12), dt12) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        engine
            .evaluate_tool("Bash", &inp_12, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        dt12 <= MAX_EVAL_DURATION,
        "12 nested heredocs 100KB tardó {dt12:?}"
    );
    assert_eq!(
        (c12.class, c12.reason, d12.decision),
        (RiskClass::R2, RiskReason::Unknown, Verdict::Allow)
    );
    let (h12, hdt12) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        ak_policy::host_guard::check_command(&nested_12_100k)
    });
    assert!(
        hdt12 <= MAX_EVAL_DURATION,
        "12 nested heredocs 100KB (host_guard) tardó {hdt12:?}"
    );
    assert!(matches!(h12, HostVerdict::Deny(_)));

    // Fila 5: 8 here-docs sin comillas anidados con carga de 1 KB -> debe seguir en R2 (no R3).
    let nested_8_1k = build_nested(8, 1_000);
    let inp_8 = serde_json::json!({ "command": &nested_8_1k });
    let ((c8, d8), dt8) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        engine
            .evaluate_tool("Bash", &inp_8, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        dt8 <= MAX_EVAL_DURATION,
        "8 nested heredocs 1KB tardó {dt8:?}"
    );
    assert_eq!(
        (c8.class, c8.reason, d8.decision),
        (RiskClass::R2, RiskReason::Unknown, Verdict::Allow)
    );
    let (h8, hdt8) = measure_bounded_limit(MAX_EVAL_DURATION, || {
        ak_policy::host_guard::check_command(&nested_8_1k)
    });
    assert!(
        hdt8 <= MAX_EVAL_DURATION,
        "8 nested heredocs 1KB (host_guard) tardó {hdt8:?}"
    );
    assert!(matches!(h8, HostVerdict::Deny(_)));
}

/// T-22c-2a ronda 4 (3d): los peores casos del lexer heredado (`"$((` anidado y repetido, miles
/// de `$(`, 1 MiB de comillas invertidas) nunca desbordan la pila ni se vuelven cuadráticos en
/// ninguno de los tres motores.
#[test]
fn t22c2a_r4_legacy_lexer_worst_cases_stay_bounded() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    let assert_bounded = |label: &str, cmd: &str, limit: Duration| {
        let input = serde_json::json!({ "command": cmd });
        let (cls_res, elapsed_cls) = measure_bounded_limit(limit, || {
            engine.classify_tool("Bash", &input, Some("/workspace"))
        });
        assert!(cls_res.is_ok(), "{label}: classify_tool falló: {cls_res:?}");
        assert!(
            elapsed_cls <= limit,
            "{label} (classify_tool, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_cls,
            limit
        );

        let (res, elapsed_eval) = measure_bounded_limit(limit, || {
            engine.evaluate_tool("Bash", &input, Some("/workspace"), WHO)
        });
        assert!(res.is_ok(), "{label}: evaluate_tool falló: {res:?}");
        assert!(
            elapsed_eval <= limit,
            "{label} (evaluate_tool, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_eval,
            limit
        );

        let (_, elapsed_host) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(cmd));
        assert!(
            elapsed_host <= limit,
            "{label} (host_guard, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_host,
            limit
        );
    };

    // 1. `"$((` anidado (64 niveles + relleno) y repetido (10 000 veces).
    let nested_arith = format!(
        "echo {}{}{}",
        "\"$((".repeat(64),
        "a".repeat(64 * 1024),
        "))\"".repeat(64)
    );
    assert_bounded(
        "nested \"$(( 64 levels + 64KiB",
        &nested_arith,
        MAX_EVAL_DURATION,
    );

    let repeated_arith = "\"$((".repeat(10_000);
    assert_bounded("repeated \"$(( 10k", &repeated_arith, MAX_EVAL_DURATION);

    // 2. Miles de `$(` sin cerrar (10 000) y cerrados (10 000).
    let unclosed_subs = "$(".repeat(10_000);
    assert_bounded("10k unclosed $(", &unclosed_subs, MAX_EVAL_DURATION);

    let closed_subs = "$(a) ".repeat(10_000);
    assert_bounded("10k closed $(a)", &closed_subs, MAX_EVAL_DURATION);

    // 3. 1 MiB de comillas invertidas (pares y una abierta de 1 MiB).
    let backticks_1m = "`".repeat(1024 * 1024);
    assert_bounded("1MiB backticks", &backticks_1m, DEADLINE);

    let unclosed_bt_1m = format!("`{}", "a".repeat(1024 * 1024 - 1));
    assert_bounded("1MiB unclosed backtick", &unclosed_bt_1m, DEADLINE);
}

/// T-22c-2b-1 (Tests 5): costo de la tercera lectura con entrada por tubería y here-strings.
#[test]
fn t22c2b1_piped_stdin_cost_and_cap_stay_bounded() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit = Duration::from_secs(2);
    // Decisión vetable del coordinador (T-22c-2b-2b r2): 97 % del tiempo en `host_guard` son sus
    // tres lecturas y su requisito real es `host_guard::DEADLINE` (5 s); la linealidad se controla abajo.
    let host_limit = ak_policy::host_guard::DEADLINE;

    let check_case =
        |label: &str, cmd: &str, expect_fail_closed: bool| -> (Duration, Duration, Duration) {
            let input = serde_json::json!({ "command": cmd });

            let (class, elapsed_cls) = measure_bounded_limit(limit, || {
                engine
                    .classify_tool("Bash", &input, Some("/workspace"))
                    .unwrap()
            });
            assert!(
                elapsed_cls <= limit,
                "{label} (classify, {} B) tardó {:?} (tope {:?})",
                cmd.len(),
                elapsed_cls,
                limit
            );

            let (guard, elapsed_guard) = measure_bounded_limit(limit, || {
                ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
            });
            assert!(
                elapsed_guard <= limit,
                "{label} (nested_cli, {} B) tardó {:?} (tope {:?})",
                cmd.len(),
                elapsed_guard,
                limit
            );

            let (host, elapsed_host) =
                measure_bounded_limit(host_limit, || ak_policy::host_guard::check_command(cmd));
            assert!(
                elapsed_host <= host_limit,
                "{label} (host_guard, {} B) tardó {:?} (tope {:?})",
                cmd.len(),
                elapsed_host,
                host_limit
            );

            if expect_fail_closed {
                assert_eq!(class.class, RiskClass::R3, "{label} debe fallar cerrado R3");
                assert!(guard.is_some(), "{label} debe fallar cerrado en nested_cli");
                assert!(
                    matches!(host, ak_policy::host_guard::HostVerdict::Deny(_)),
                    "{label} debe fallar cerrado en host_guard"
                );
            }
            (elapsed_cls, elapsed_guard, elapsed_host)
        };

    // 1. `echo x | ` repetido hasta ~1 MiB (caso más lento de los tres motores) + control de
    //    linealidad contra un cuarto del tamaño: `t(N) <= 6 * t(N/4) + 100 ms`.
    let n_reps = (1024 * 1024 - 16) / 9;
    let mut echo_pipe = "echo x | ".repeat(n_reps);
    echo_pipe.push_str("cat");
    let (cls_n, guard_n, host_n) = check_case("echo x | repeated ~1MiB", &echo_pipe, false);

    let mut echo_pipe_quarter = "echo x | ".repeat(n_reps / 4);
    echo_pipe_quarter.push_str("cat");
    let (cls_q, guard_q, host_q) =
        check_case("echo x | repeated ~256KiB", &echo_pipe_quarter, false);

    let slack = Duration::from_millis(100);
    assert!(
        cls_n <= cls_q.saturating_mul(6).saturating_add(slack),
        "regresión superlineal en classify: t(N)={cls_n:?} > 6*t(N/4)+100ms ({:?})",
        cls_q.saturating_mul(6).saturating_add(slack)
    );
    assert!(
        guard_n <= guard_q.saturating_mul(6).saturating_add(slack),
        "regresión superlineal en nested_cli: t(N)={guard_n:?} > 6*t(N/4)+100ms ({:?})",
        guard_q.saturating_mul(6).saturating_add(slack)
    );
    assert!(
        host_n <= host_q.saturating_mul(6).saturating_add(slack),
        "regresión superlineal en host_guard: t(N)={host_n:?} > 6*t(N/4)+100ms ({:?})",
        host_q.saturating_mul(6).saturating_add(slack)
    );

    // 2. Tubería de 10 000 etapas `tee` detrás de un grupo de 1000 `echo`: ronda 7 descarta los
    //    sintéticos al superar el tope y termina como `main` dentro del límite de tiempo.
    let mut group_tee = String::from("{ ");
    for i in 0..1000 {
        group_tee.push_str(&format!("echo e{i}; "));
    }
    group_tee.push('}');
    for _ in 0..10_000 {
        group_tee.push_str(" | tee");
    }
    group_tee.push_str(" | sh");
    let _ = check_case("group 1000 echo | 10000 tee | sh", &group_tee, false);

    // 3. `printf` con 10 000 argumentos seguido de `| sh`.
    let mut big_printf = String::from("printf '%s'");
    for _ in 0..10_000 {
        big_printf.push_str(" x");
    }
    big_printf.push_str(" | sh");
    let _ = check_case("printf 10000 args | sh", &big_printf, false);

    // 4. ~1 MiB de `sh <<< 'x'` separados por `;`.
    let unit = "sh <<< 'x'; ";
    let sh_here = unit.repeat((1024 * 1024 - 16) / unit.len());
    let _ = check_case("sh <<< 'x'; repeated ~1MiB", &sh_here, false);
}

/// T-22c-2b-1 ronda 2 (D1 y D2): sin comportamiento cuadrático en `with_piped_stdin_in_place` y
/// cota de elementos sintéticos cortos (`max(largo, 16)`).
#[test]
fn t22c2b1_r2_dedup_linear_and_short_synthetic_cap() {
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit = Duration::from_secs(2);

    let check_case = |label: &str, cmd: &str, expect_fail_closed: bool| {
        let input = serde_json::json!({ "command": cmd });

        let (class, elapsed_cls) = measure_bounded_limit(limit, || {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(
            elapsed_cls <= limit,
            "{label} (classify, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_cls,
            limit
        );

        let (guard, elapsed_guard) = measure_bounded_limit(limit, || {
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
        });
        assert!(
            elapsed_guard <= limit,
            "{label} (nested_cli, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_guard,
            limit
        );

        let (host, elapsed_host) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(cmd));
        assert!(
            elapsed_host <= limit,
            "{label} (host_guard, {} B) tardó {:?} (tope {:?})",
            cmd.len(),
            elapsed_host,
            limit
        );

        if expect_fail_closed {
            assert_eq!(class.class, RiskClass::R3, "{label} debe fallar cerrado R3");
            assert!(guard.is_some(), "{label} debe fallar cerrado en nested_cli");
            assert!(
                matches!(host, ak_policy::host_guard::HostVerdict::Deny(_)),
                "{label} debe fallar cerrado en host_guard"
            );
        }
    };

    // D1.1: `cat` con 20 000 `<<<` cortos | tee x6 (149 KB). Ronda 7: desbordar sintéticos deja
    // la tubería como en `main` (R1 / allow / Allow), no falla cerrado.
    let mut cat20k = String::from("cat ");
    for i in 0..20_000 {
        let _ = write!(cat20k, "<<<{i}");
    }
    for _ in 0..6 {
        cat20k.push_str(" | tee");
    }
    check_case("D1: cat 20k <<< | tee x6", &cat20k, false);

    // D1.2: `cat` con 80 000 `<<<` cortos | tee x6 (629 KB). Ronda 7: como en `main` (R1 / allow / Allow).
    let mut cat80k = String::from("cat ");
    for i in 0..80_000 {
        let _ = write!(cat80k, "<<<{i}");
    }
    for _ in 0..6 {
        cat80k.push_str(" | tee");
    }
    check_case("D1: cat 80k <<< | tee x6", &cat80k, false);

    // D1.3: `cat` con 40 000 `<<<` | `cat` con los mismos 40 000 `<<<` (618 KB).
    let mut hs40k = String::new();
    for i in 0..40_000 {
        let _ = write!(hs40k, "<<<{i}");
    }
    let cat40k_dup = format!("cat {hs40k} | cat {hs40k}");
    check_case("D1: cat 40k <<< | cat same 40k <<<", &cat40k_dup, false);

    // Ronda 3 (#3): `cat` con 20 000 `<<<` cortos | `true<<<z` + 80 000 `>a`, y variante con 4 `<<<`.
    let mut hs20k = String::new();
    for i in 0..20_000 {
        let _ = write!(hs20k, "<<<{i}");
    }
    let redir80k = ">a".repeat(80_000);
    let cat20k_1hs_80k = format!("cat {hs20k} | true<<<z{redir80k}");
    check_case(
        "R3 #3: cat 20k <<< | true<<<z + 80k >a",
        &cat20k_1hs_80k,
        false,
    );
    let cat20k_4hs_80k = format!("cat {hs20k} | true<<<w<<<x<<<y<<<z{redir80k}");
    check_case(
        "R3 #3: cat 20k <<< | true 4x<<< + 80k >a",
        &cat20k_4hs_80k,
        false,
    );

    // D2: `echo a` seguido de 500 000 etapas `|x` (~1 MiB). Con el tope de cantidad
    // `input_bytes / 2 + 256` puede cortar o no; si no corta, termina en como mucho el doble que
    // la misma entrada sin productor (`true|x...`, equivalente a `main`).
    let mut half_m_pipes = String::with_capacity(1_000_010);
    half_m_pipes.push_str("echo a");
    let mut half_m_base = String::with_capacity(1_000_010);
    half_m_base.push_str("true  ");
    for _ in 0..500_000 {
        half_m_pipes.push_str("|x");
        half_m_base.push_str("|x");
    }
    let input = serde_json::json!({ "command": half_m_pipes });
    let base_input = serde_json::json!({ "command": half_m_base });

    let min_of_two = |mut f: Box<dyn FnMut()>| -> Duration {
        let _guard = lock_timing();
        f();
        let mut best = Duration::MAX;
        for _ in 0..2 {
            let start = Instant::now();
            f();
            let dt = start.elapsed();
            if dt < best {
                best = dt;
            }
        }
        best
    };

    let t_cls_base = min_of_two(Box::new(|| {
        let _ = engine
            .classify_tool("Bash", &base_input, Some("/workspace"))
            .unwrap();
    }));
    let t_cls_prod = min_of_two(Box::new(|| {
        let _ = engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap();
    }));
    println!("  D2 classify: base={t_cls_base:?}, prod={t_cls_prod:?}");
    assert!(
        t_cls_prod <= t_cls_base.saturating_mul(2),
        "D2 classify tardó {t_cls_prod:?} (> 2x base {t_cls_base:?})"
    );

    let t_grd_base = min_of_two(Box::new(|| {
        let _ = ak_policy::guards::nested_cli("Bash", &base_input, Some("/workspace"));
    }));
    let t_grd_prod = min_of_two(Box::new(|| {
        let _ = ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"));
    }));
    println!("  D2 nested_cli: base={t_grd_base:?}, prod={t_grd_prod:?}");
    assert!(
        t_grd_prod <= t_grd_base.saturating_mul(2),
        "D2 nested_cli tardó {t_grd_prod:?} (> 2x base {t_grd_base:?})"
    );

    let t_hg_base = min_of_two(Box::new(|| {
        let _ = ak_policy::host_guard::check_command(&half_m_base);
    }));
    let t_hg_prod = min_of_two(Box::new(|| {
        let _ = ak_policy::host_guard::check_command(&half_m_pipes);
    }));
    println!("  D2 host_guard: base={t_hg_base:?}, prod={t_hg_prod:?}");
    assert!(
        t_hg_prod <= t_hg_base.saturating_mul(2),
        "D2 host_guard tardó {t_hg_prod:?} (> 2x base {t_hg_base:?})"
    );

    // Ronda 4 / Ronda 7: grupo de 8 `echo` seguido de 8000 etapas descarta sintéticos rápido y
    // queda como en `main` (R1 / allow / Allow).
    let mut group8_8k = String::from("{ ");
    for i in 0..8 {
        let _ = write!(group8_8k, "echo e{i}; ");
    }
    group8_8k.push('}');
    for _ in 0..8_000 {
        group8_8k.push_str(" | tee");
    }
    check_case("R4: group 8 echo | 8000 tee", &group8_8k, false);

    // Ronda 4: `printf '%s\n'` con 10 000 argumentos seguido de `| sh` y de `| sort | uniq | head`
    // por debajo de 2 s en depuración.
    let mut printf_10k_sh = String::from("printf '%s\\n'");
    for _ in 0..10_000 {
        printf_10k_sh.push_str(" x");
    }
    let printf_10k_pipe = format!("{printf_10k_sh} | sort | uniq | head");
    printf_10k_sh.push_str(" | sh");
    check_case("R4: printf '%s\\n' 10k args | sh", &printf_10k_sh, false);
    check_case(
        "R4: printf '%s\\n' 10k args | sort | uniq | head",
        &printf_10k_pipe,
        false,
    );

    // Ronda 4: tuberías corrientes con cuerpo de 5 KB en 5 etapas no deben fallar cerrado.
    let body_5k = "x".repeat(5 * 1024);
    let heredoc_5k = format!("cat <<EOF | a | b | c | d | e\n{body_5k}\nEOF");
    let echo_5k = format!("echo '{body_5k}' | a | b | c | d | e");
    for (label, cmd) in [
        ("R4: cat <<EOF 5KB | 5 etapas", heredoc_5k.as_str()),
        ("R4: echo 5KB | 5 etapas", echo_5k.as_str()),
    ] {
        let inp = serde_json::json!({ "command": cmd });
        let class = engine
            .classify_tool("Bash", &inp, Some("/workspace"))
            .unwrap();
        assert_eq!(class.class, RiskClass::R2, "{label} debe quedar en R2");
        assert!(
            ak_policy::guards::nested_cli("Bash", &inp, Some("/workspace")).is_none(),
            "{label} debe ser allow en nested_cli"
        );
        assert!(
            matches!(
                ak_policy::host_guard::check_command(cmd),
                ak_policy::host_guard::HostVerdict::Allow
            ),
            "{label} debe ser Allow en host_guard"
        );
    }
}

/// T-22c-2b-1 ronda 2 (D3): la tercera lectura en entradas grandes de 1 MiB con un productor
/// delante (`echo x | true; `) tarda como mucho el doble que la misma entrada sin productor, en
/// los tres motores (cota de proporción, sin optimización extra).
#[test]
fn t22c2b1_r2_third_reading_ratio_at_most_2x_on_1mib_nested() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let inner = ":;".repeat(500_000);
    let base = format!("bash -c 'bash -c \"bash -c \\\"{inner}\\\"\"'");
    let with_prod = format!("echo x | true; {base}");
    let base_input = serde_json::json!({ "command": base });
    let prod_input = serde_json::json!({ "command": with_prod });

    fn min_of_seven(mut f: impl FnMut()) -> Duration {
        let _guard = lock_timing();
        f();
        let mut best = Duration::MAX;
        for _ in 0..7 {
            let start = Instant::now();
            f();
            let dt = start.elapsed();
            if dt < best {
                best = dt;
            }
        }
        best
    }

    let t_cls_base = min_of_seven(|| {
        let _ = engine
            .classify_tool("Bash", &base_input, Some("/workspace"))
            .unwrap();
    });
    let t_cls_prod = min_of_seven(|| {
        let _ = engine
            .classify_tool("Bash", &prod_input, Some("/workspace"))
            .unwrap();
    });
    println!("  D3 classify: base={t_cls_base:?}, prod={t_cls_prod:?}");
    assert!(
        t_cls_prod <= t_cls_base.saturating_mul(2),
        "D3 classify: con productor ({t_cls_prod:?}) supera 2x sin productor ({t_cls_base:?})"
    );

    let t_grd_base = min_of_seven(|| {
        let _ = ak_policy::guards::nested_cli("Bash", &base_input, Some("/workspace"));
    });
    let t_grd_prod = min_of_seven(|| {
        let _ = ak_policy::guards::nested_cli("Bash", &prod_input, Some("/workspace"));
    });
    println!("  D3 nested_cli: base={t_grd_base:?}, prod={t_grd_prod:?}");
    assert!(
        t_grd_prod <= t_grd_base.saturating_mul(2),
        "D3 nested_cli: con productor ({t_grd_prod:?}) supera 2x sin productor ({t_grd_base:?})"
    );

    let t_hg_base = min_of_seven(|| {
        let _ = ak_policy::host_guard::check_command(&base);
    });
    let t_hg_prod = min_of_seven(|| {
        let _ = ak_policy::host_guard::check_command(&with_prod);
    });
    println!("  D3 host_guard: base={t_hg_base:?}, prod={t_hg_prod:?}");
    assert!(
        t_hg_prod <= t_hg_base.saturating_mul(2),
        "D3 host_guard: con productor ({t_hg_prod:?}) supera 2x sin productor ({t_hg_base:?})"
    );
}

#[test]
fn t22c2b1_r5_printf_cap_first_pass_escalates() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let pad = " ".repeat(1000);
    let cmd = format!("printf '{pad}git push %s\\n' --mirror a b c d e f g h i | sh");
    let input = serde_json::json!({ "command": cmd });

    let class = engine
        .classify_tool("Bash", &input, Some("/workspace"))
        .unwrap();
    assert_eq!(class.class, RiskClass::R3);
    assert_eq!(class.reason, RiskReason::DataDestruction);
    assert!(matches!(
        ak_policy::host_guard::check_command(&cmd),
        ak_policy::host_guard::HostVerdict::Deny(_)
    ));
}

#[test]
fn t22c2b1_r5_synthetic_eval_budget_bounds_cost_and_keeps_controls() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let q11 = format!(
        "echo '{}'",
        ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k']
            .map(|c| format!("\"{c}\""))
            .join(" ")
    );
    let stages_60k = format!("{q11}{}", "|sh".repeat(60_000));
    let stages_290k = format!("{q11}{}", "|sh".repeat(290_000));
    let mut cat_80k = String::from("cat ");
    for i in 0..80_000 {
        cat_80k.push_str(&format!("<<<x{i}"));
    }
    cat_80k.push_str("|sh|sh|sh");

    let limit_2s = Duration::from_secs(2);
    for (label, cmd, hg_limit) in [
        ("60k etapas |sh", stages_60k.as_str(), limit_2s),
        ("290k etapas |sh", stages_290k.as_str(), DEADLINE),
        (
            "cat 80k <<< distintos |sh|sh|sh",
            cat_80k.as_str(),
            DEADLINE,
        ),
    ] {
        let input = serde_json::json!({ "command": cmd });
        let (class, elapsed_cls) = measure_bounded_limit(limit_2s, || {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(
            elapsed_cls <= limit_2s,
            "r5 {label} classify tardó {elapsed_cls:?} (tope {limit_2s:?})"
        );
        assert_eq!(
            class.class,
            RiskClass::R3,
            "r5 {label} classify debe fallar cerrado (R3)"
        );

        let (_guard, elapsed_guard) = measure_bounded_limit(limit_2s, || {
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
        });
        assert!(
            elapsed_guard <= limit_2s,
            "r5 {label} nested_cli tardó {elapsed_guard:?} (tope {limit_2s:?})"
        );

        let (hg, elapsed_hg) =
            measure_bounded_limit(hg_limit, || ak_policy::host_guard::check_command(cmd));
        assert!(
            elapsed_hg <= hg_limit,
            "r5 {label} host_guard tardó {elapsed_hg:?} (tope {hg_limit:?})"
        );
        assert!(
            matches!(hg, ak_policy::host_guard::HostVerdict::Deny(_)),
            "r5 {label} host_guard debe fallar cerrado (Deny)"
        );
    }

    // Seis controles "no se agotan": mantienen su resultado sin agotar presupuesto.
    let lines_5k = vec!["echo x | sh"; 5_000].join("\n");
    let lines_3k = vec!["echo x|sh"; 3_000].join("\n");
    let printf_10k = format!(
        "printf '%s\\n' {} | sh",
        (0..10_000)
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let tee_300 = (0..300)
        .map(|i| format!("echo \"paso {i}\" | tee -a log.txt"))
        .collect::<Vec<_>>()
        .join("\n");
    let py_50k = format!(
        "python3 - <<'EOF'\n{}\nEOF",
        (0..2_000)
            .map(|i| format!("x{i} = \"valor numero {i}\""))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let cat_200 = format!("cat <<EOF | sh\n{}\nEOF", vec!["echo hola"; 200].join("\n"));

    for (label, cmd, expected_class) in [
        ("5000 lineas echo x | sh", lines_5k.as_str(), RiskClass::R2),
        ("3000 lineas echo x|sh", lines_3k.as_str(), RiskClass::R2),
        ("printf 10000 args | sh", printf_10k.as_str(), RiskClass::R2),
        ("300 lineas echo | tee", tee_300.as_str(), RiskClass::R1),
        ("heredoc python 50 KB", py_50k.as_str(), RiskClass::R2),
        ("cat <<EOF | sh 200 lineas", cat_200.as_str(), RiskClass::R2),
    ] {
        let input = serde_json::json!({ "command": cmd });
        let class = engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap();
        assert_eq!(
            class.class, expected_class,
            "r5 control {label}: classify agotó presupuesto ({class:?})"
        );
        assert!(
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace")).is_none(),
            "r5 control {label}: nested_cli no debe negar"
        );
        assert_eq!(
            ak_policy::host_guard::check_command(cmd),
            ak_policy::host_guard::HostVerdict::Allow,
            "r5 control {label}: host_guard no debe bloquear"
        );
    }
}

/// T-22c-2b-1 ronda 6 (punto 2): el tope de redirecciones heredadas (`64 * input_bytes + 1 MiB`)
/// corta antes de clonar en `nested_with_redirects`, `nested_cli_text_with_redirects` y
/// `cloud_tool_in_text`, manteniendo los controles y fallando cerrado rápido en los tres motores.
#[test]
fn t22c2b1_r6_inherited_redirects_cap_bounds_cost_and_keeps_controls() {
    use ak_policy::host_guard::HostVerdict;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit_2s = Duration::from_secs(2);

    let body_50k = ":;".repeat(50_000);
    let body_20k = ":;".repeat(20_000);
    let body_200k = ":;".repeat(200_000);
    let data_20k = "a".repeat(20_000);
    let data_10k = "a".repeat(10_000);
    let data_100k = "a".repeat(100_000);

    let cases = [
        (
            "eval 50k :; <<< 20KB",
            format!("eval '{body_50k}' <<< '{data_20k}'"),
        ),
        (
            "echo 20KB | eval 50k :;",
            format!("echo '{data_20k}' | eval '{body_50k}'"),
        ),
        (
            "eval 20k :; <<< 10KB",
            format!("eval '{body_20k}' <<< '{data_10k}'"),
        ),
        (
            "echo 10KB | eval 20k :;",
            format!("echo '{data_10k}' | eval '{body_20k}'"),
        ),
        (
            "eval 200k :; <<< 100KB",
            format!("eval '{body_200k}' <<< '{data_100k}'"),
        ),
        (
            "echo 100KB | eval 200k :;",
            format!("echo '{data_100k}' | eval '{body_200k}'"),
        ),
    ];

    for (label, cmd) in &cases {
        let input = serde_json::json!({ "command": cmd });

        let (class, elapsed_cls) = measure_bounded_limit(limit_2s, || {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(
            elapsed_cls <= limit_2s,
            "r6 {label} classify tardó {elapsed_cls:?} (tope {limit_2s:?})"
        );
        assert_eq!(
            (class.class, class.reason),
            (RiskClass::R3, RiskReason::Unknown),
            "r6 {label} classify debe fallar cerrado (R3 unknown)"
        );

        let (guard, elapsed_guard) = measure_bounded_limit(limit_2s, || {
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
        });
        assert!(
            elapsed_guard <= limit_2s,
            "r6 {label} nested_cli tardó {elapsed_guard:?} (tope {limit_2s:?})"
        );
        assert!(
            guard.is_some(),
            "r6 {label} nested_cli debe fallar cerrado (deny)"
        );

        let (hg, elapsed_hg) =
            measure_bounded_limit(limit_2s, || ak_policy::host_guard::check_command(cmd));
        assert!(
            elapsed_hg <= limit_2s,
            "r6 {label} host_guard tardó {elapsed_hg:?} (tope {limit_2s:?})"
        );
        assert!(
            matches!(hg, HostVerdict::Deny(_)),
            "r6 {label} host_guard debe fallar cerrado (Deny)"
        );
    }

    // Controles de la sección 2.
    let script_500 = "echo ok; ".repeat(500);
    let ctrl_rtk = format!("rtk bash -c '{script_500}' > log.txt 2>&1");
    let script_300 = "echo ok; ".repeat(300);
    let ctrl_bash = format!("bash -c '{script_300}' <<< 'un dato corto'");
    let ctrl_eval = "eval \"echo 'kubectl delete ns prod' | sh\"";
    let ctrl_sudo = "sudo -s <<< 'kubectl delete ns prod'";

    let rtk_input = serde_json::json!({ "command": ctrl_rtk });
    let rtk_cls = engine
        .classify_tool("Bash", &rtk_input, Some("/workspace"))
        .unwrap();
    assert_eq!(rtk_cls.class, RiskClass::R1);
    assert!(ak_policy::guards::nested_cli("Bash", &rtk_input, Some("/workspace")).is_none());
    assert_eq!(
        ak_policy::host_guard::check_command(&ctrl_rtk),
        HostVerdict::Allow
    );

    let bash_input = serde_json::json!({ "command": ctrl_bash });
    let bash_cls = engine
        .classify_tool("Bash", &bash_input, Some("/workspace"))
        .unwrap();
    assert_eq!(bash_cls.class, RiskClass::R2);
    assert!(ak_policy::guards::nested_cli("Bash", &bash_input, Some("/workspace")).is_none());
    assert_eq!(
        ak_policy::host_guard::check_command(&ctrl_bash),
        HostVerdict::Allow
    );

    for (label, cmd) in [("eval", ctrl_eval), ("sudo -s", ctrl_sudo)] {
        let input = serde_json::json!({ "command": cmd });
        let cls = engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap();
        assert_eq!(cls.class, RiskClass::R3, "control {label} debe dar R3");
        assert!(
            matches!(
                ak_policy::host_guard::check_command(cmd),
                HostVerdict::Deny(_)
            ),
            "control {label} debe bloquear en host_guard"
        );
    }
}

/// T-22c-2b-1 ronda 7 (sección 1): al desbordar los topes de sintéticos se descarta solo la
/// tubería en curso (nunca trunca) y un tope de trabajo 4× acota el resto del texto.
#[test]
fn t22c2b1_r7_synthetic_overflow_matches_main_and_work_cap() {
    use ak_policy::host_guard::HostVerdict;
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit_1s = Duration::from_secs(1);

    let group_internal_pipes = |n: usize| -> String {
        let mut s = String::from("{ ");
        for i in 0..n {
            let _ = write!(s, "echo \"l{i}\" | tr a-z A-Z; ");
        }
        s.push_str("} | sort");
        s
    };

    // 1. Grupos con 10, 25, 40, 100 y 1000 tuberías internas hacia `sort`: R0 · allow · Allow.
    for n in [10usize, 25, 40, 100, 1000] {
        let cmd = group_internal_pipes(n);
        let input = serde_json::json!({ "command": cmd });
        let (class, dt_cls) = measure_bounded_limit(limit_1s, || {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(dt_cls <= limit_1s, "grupo x{n} classify tardó {dt_cls:?}");
        assert_eq!(class.class, RiskClass::R0, "grupo x{n} debe dar R0");
        let (guard, dt_grd) = measure_bounded_limit(limit_1s, || {
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
        });
        assert!(dt_grd <= limit_1s, "grupo x{n} nested_cli tardó {dt_grd:?}");
        assert!(guard.is_none(), "grupo x{n} nested_cli debe permitir");
        let (hg, dt_hg) =
            measure_bounded_limit(limit_1s, || ak_policy::host_guard::check_command(&cmd));
        assert!(dt_hg <= limit_1s, "grupo x{n} host_guard tardó {dt_hg:?}");
        assert_eq!(
            hg,
            HostVerdict::Allow,
            "grupo x{n} host_guard debe permitir"
        );
    }

    // 2. Grupo x40 + tubería destructiva / nested_cli en ambos órdenes: la otra tubería conserva
    //    sus sintéticos.
    let g40 = group_internal_pipes(40);
    for (label, cmd) in [
        (
            "g40; kubectl|sh",
            format!("{g40}; echo 'kubectl delete ns prod' | sh"),
        ),
        (
            "kubectl|sh; g40",
            format!("echo 'kubectl delete ns prod' | sh; {g40}"),
        ),
    ] {
        let input = serde_json::json!({ "command": cmd });
        let class = engine
            .classify_tool("Bash", &input, Some("/workspace"))
            .unwrap();
        assert_eq!(class.class, RiskClass::R3, "{label} debe dar R3");
        assert!(
            matches!(
                ak_policy::host_guard::check_command(&cmd),
                HostVerdict::Deny(_)
            ),
            "{label} debe bloquear en host_guard"
        );
    }
    for (label, cmd) in [
        (
            "g40; claude|sh",
            format!("{g40}; echo 'claude -p hola' | sh"),
        ),
        (
            "claude|sh; g40",
            format!("echo 'claude -p hola' | sh; {g40}"),
        ),
    ] {
        let input = serde_json::json!({ "command": cmd });
        assert!(
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace")).is_some(),
            "{label} debe negar en nested_cli"
        );
    }

    // 3. `cat` con 2000, 20 000 y 80 000 `<<<` cortos | tee x6: R1 · allow · Allow en < 1 s.
    for n in [2_000usize, 20_000, 80_000] {
        let mut cmd = String::from("cat ");
        for i in 0..n {
            let _ = write!(cmd, "<<<{i}");
        }
        for _ in 0..6 {
            cmd.push_str(" | tee");
        }
        let input = serde_json::json!({ "command": cmd });
        let (class, dt_cls) = measure_bounded_limit(limit_1s, || {
            engine
                .classify_tool("Bash", &input, Some("/workspace"))
                .unwrap()
        });
        assert!(
            dt_cls <= limit_1s,
            "cat {n} <<< | tee x6 classify: {dt_cls:?}"
        );
        assert_eq!(
            class.class,
            RiskClass::R1,
            "cat {n} <<< | tee x6 debe dar R1"
        );
        let (guard, dt_grd) = measure_bounded_limit(limit_1s, || {
            ak_policy::guards::nested_cli("Bash", &input, Some("/workspace"))
        });
        assert!(
            dt_grd <= limit_1s,
            "cat {n} <<< | tee x6 nested_cli: {dt_grd:?}"
        );
        assert!(
            guard.is_none(),
            "cat {n} <<< | tee x6 nested_cli debe permitir"
        );
        let (hg, dt_hg) =
            measure_bounded_limit(limit_1s, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt_hg <= limit_1s,
            "cat {n} <<< | tee x6 host_guard: {dt_hg:?}"
        );
        assert_eq!(
            hg,
            HostVerdict::Allow,
            "cat {n} <<< | tee x6 host_guard debe permitir"
        );
    }

    // 4. Grupo de 1000 `echo` distintos seguido de 10 000 etapas `| x`: R2 · allow · Allow.
    //    Las dos comparaciones de razón de tiempos (`<= 2x`) corren en su propio binario
    //    `nested_cli_cost_ratio.rs` (convención de tests de tiempo en `CLAUDE.md`, T-22c-2b-2b r5 C4).
    let mut g1000_prod = String::from("{ ");
    let mut g1000_base = String::from("{ ");
    for i in 0..1_000 {
        let _ = write!(g1000_prod, "echo e{i}; ");
        let _ = write!(g1000_base, "true e{i}; ");
    }
    g1000_prod.push('}');
    g1000_base.push('}');
    for _ in 0..10_000 {
        g1000_prod.push_str(" | x");
        g1000_base.push_str(" | x");
    }
    let prod_inp = serde_json::json!({ "command": g1000_prod });
    let base_inp = serde_json::json!({ "command": g1000_base });
    let prod_cls = engine
        .classify_tool("Bash", &prod_inp, Some("/workspace"))
        .unwrap();
    let base_cls = engine
        .classify_tool("Bash", &base_inp, Some("/workspace"))
        .unwrap();
    assert_eq!(prod_cls.class, base_cls.class);
    assert!(ak_policy::guards::nested_cli("Bash", &prod_inp, Some("/workspace")).is_none());
    assert_eq!(
        ak_policy::host_guard::check_command(&g1000_prod),
        HostVerdict::Allow
    );

    // 5. Control T-22c-2b-2b: diez grupos `group_internal_pipes(200)` ya son lineales con el grafo
    //    exacto (no desbordan ni agotan trabajo), así que `echo 'kubectl delete ns prod' | sh` al
    //    final ahora sí sube a R3 / Deny en < 1 s.
    let g200 = group_internal_pipes(200);
    let ten_linear = format!(
        "{}; echo 'kubectl delete ns prod' | sh",
        [g200.as_str(); 10].join("; ")
    );
    let ten_linear_inp = serde_json::json!({ "command": ten_linear });
    let (class_lin, dt_cls_lin) = measure_bounded_limit(limit_1s, || {
        engine
            .classify_tool("Bash", &ten_linear_inp, Some("/workspace"))
            .unwrap()
    });
    assert!(
        dt_cls_lin <= limit_1s,
        "10x grupo 200 lineal classify tardó {dt_cls_lin:?}"
    );
    assert_eq!(
        class_lin.class,
        RiskClass::R3,
        "10x grupo 200 lineal ya no agota trabajo y detecta R3 al final"
    );
    let (hg_lin, dt_hg_lin) = measure_bounded_limit(limit_1s, || {
        ak_policy::host_guard::check_command(&ten_linear)
    });
    assert!(
        dt_hg_lin <= limit_1s,
        "10x grupo 200 lineal host_guard tardó {dt_hg_lin:?}"
    );
    assert!(matches!(hg_lin, HostVerdict::Deny(_)));

    // 5b. Límite documentado del tope de trabajo (4×) con disparador real de desborde:
    //     diez tuberías `{ echo l0; …×200 } | t …×200` seguidas de `echo 'kubectl delete ns prod' | sh`
    //     agotan el tope de trabajo y dan R2 · allow · Allow en < 1 s.
    let mut ov200 = String::from("{ ");
    for i in 0..200 {
        let _ = write!(ov200, "echo \"l{i}\"; ");
    }
    ov200.push('}');
    for _ in 0..200 {
        ov200.push_str(" | t");
    }
    let ten_groups = format!(
        "{}; echo 'kubectl delete ns prod' | sh",
        [ov200.as_str(); 10].join("; ")
    );
    let ten_inp = serde_json::json!({ "command": ten_groups });
    let (class, dt_cls) = measure_bounded_limit(limit_1s, || {
        engine
            .classify_tool("Bash", &ten_inp, Some("/workspace"))
            .unwrap()
    });
    assert!(
        dt_cls <= limit_1s,
        "10x overflow 200 classify tardó {dt_cls:?}"
    );
    assert_eq!(
        class.class,
        RiskClass::R2,
        "10x overflow 200 debe quedar en R2 (tope de trabajo)"
    );
    let (guard, dt_grd) = measure_bounded_limit(limit_1s, || {
        ak_policy::guards::nested_cli("Bash", &ten_inp, Some("/workspace"))
    });
    assert!(
        dt_grd <= limit_1s,
        "10x overflow 200 nested_cli tardó {dt_grd:?}"
    );
    assert!(guard.is_none());
    let (hg, dt_hg) = measure_bounded_limit(limit_1s, || {
        ak_policy::host_guard::check_command(&ten_groups)
    });
    assert!(
        dt_hg <= limit_1s,
        "10x overflow 200 host_guard tardó {dt_hg:?}"
    );
    assert_eq!(hg, HostVerdict::Allow);
}

/// T-22c-2b-1 ronda 7 (sección 2): `inherited_redirects_exceed_cap` suma el largo de `Redirect.fd`
/// y acumula por lectura en `ClassifyCtx`, `ScanCtx` y `HostBudget`.
#[test]
fn t22c2b1_r7_inherited_redirects_fd_len_and_cumulative_cap() {
    use ak_policy::host_guard::HostVerdict;
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit_1s = Duration::from_secs(1);

    // 1. Descriptor con nombre de 10 KB × `eval` de 20 000 comandos: falla cerrado en < 1 s.
    let long_fd = format!(
        "eval '{}' {{{}}}>x",
        ":;".repeat(20_000),
        "a".repeat(10_000)
    );
    let long_fd_inp = serde_json::json!({ "command": long_fd });
    let (class, dt_cls) = measure_bounded_limit(limit_1s, || {
        engine
            .classify_tool("Bash", &long_fd_inp, Some("/workspace"))
            .unwrap()
    });
    assert!(dt_cls <= limit_1s, "fd 10KB classify tardó {dt_cls:?}");
    assert_eq!(
        (class.class, class.reason),
        (RiskClass::R3, RiskReason::Unknown)
    );
    let (guard, dt_grd) = measure_bounded_limit(limit_1s, || {
        ak_policy::guards::nested_cli("Bash", &long_fd_inp, Some("/workspace"))
    });
    assert!(dt_grd <= limit_1s, "fd 10KB nested_cli tardó {dt_grd:?}");
    assert!(guard.is_some());
    let (hg, dt_hg) =
        measure_bounded_limit(limit_1s, || ak_policy::host_guard::check_command(&long_fd));
    assert!(dt_hg <= limit_1s, "fd 10KB host_guard tardó {dt_hg:?}");
    assert!(matches!(hg, HostVerdict::Deny(_)));

    // 2. Acumulado entre varios `eval` en una misma lectura: cada uno queda debajo de
    //    `64 * input_bytes + 1 MiB`, pero la suma lo supera y falla cerrado antes de clonar.
    //    10 veces `eval '<3000 :;>' <<< '<1 KB>'`:
    //    input_bytes ≈ 70 000 => cap ≈ 5.53 MB.
    //    Cada eval: 3000 * 1032 ≈ 3.10 MB (< cap).
    //    El 2.º eval suma 6.20 MB (> cap) y corta antes de clonar.
    let single_eval = format!("eval '{}' <<< '{}'", ":;".repeat(3_000), "a".repeat(1_000));
    let multi_eval = [single_eval.as_str(); 10].join("; ");
    let multi_inp = serde_json::json!({ "command": multi_eval });
    let (class, dt_cls) = measure_bounded_limit(limit_1s, || {
        engine
            .classify_tool("Bash", &multi_inp, Some("/workspace"))
            .unwrap()
    });
    assert!(dt_cls <= limit_1s, "multi eval classify tardó {dt_cls:?}");
    assert_eq!(
        (class.class, class.reason),
        (RiskClass::R3, RiskReason::Unknown)
    );
    let (guard, dt_grd) = measure_bounded_limit(limit_1s, || {
        ak_policy::guards::nested_cli("Bash", &multi_inp, Some("/workspace"))
    });
    assert!(dt_grd <= limit_1s, "multi eval nested_cli tardó {dt_grd:?}");
    assert!(guard.is_some());
    let (hg, dt_hg) = measure_bounded_limit(limit_1s, || {
        ak_policy::host_guard::check_command(&multi_eval)
    });
    assert!(dt_hg <= limit_1s, "multi eval host_guard tardó {dt_hg:?}");
    assert!(matches!(hg, HostVerdict::Deny(_)));

    // 3. Controles nuevos de la sección 2.
    let ctrl_eval_abc = "eval 'a; b; c' 2>&1 > salida.log";
    let abc_inp = serde_json::json!({ "command": ctrl_eval_abc });
    let abc_cls = engine
        .classify_tool("Bash", &abc_inp, Some("/workspace"))
        .unwrap();
    assert_eq!(abc_cls.class, RiskClass::R2);
    assert!(ak_policy::guards::nested_cli("Bash", &abc_inp, Some("/workspace")).is_none());
    assert_eq!(
        ak_policy::host_guard::check_command(ctrl_eval_abc),
        HostVerdict::Allow
    );

    let mut evals_200 = String::new();
    for i in 0..200 {
        if i > 0 {
            evals_200.push_str("; ");
        }
        let _ = write!(evals_200, "eval \"echo paso{i}\" > log 2>&1");
    }
    let e200_inp = serde_json::json!({ "command": evals_200 });
    let e200_cls = engine
        .classify_tool("Bash", &e200_inp, Some("/workspace"))
        .unwrap();
    assert_eq!(e200_cls.class, RiskClass::R2);
    assert!(ak_policy::guards::nested_cli("Bash", &e200_inp, Some("/workspace")).is_none());
    assert_eq!(
        ak_policy::host_guard::check_command(&evals_200),
        HostVerdict::Allow
    );
}

/// T-22c-2b-1 ronda 8 (sección 1): el tope de trabajo `4×` de sintéticos se acumula durante toda
/// la lectura y `cloud_tool_in_text` cobra `HOST_CALL_COST + text.len()` al presupuesto del host.
/// Incluye el control de script corriente por here-doc (`bash <<'EOF'` con 2000 líneas con tubería).
#[test]
fn t22c2b1_r8_cumulative_synthetic_work_and_host_cloud_budget() {
    use ak_policy::host_guard::HostVerdict;
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit = Duration::from_secs(2);

    // Familias de la tabla de la sección 1 (tamaño reducido para que el test en depuración sea
    // rápido, manteniendo el patrón que en ronda 7 disparaba el trabajo repetido por subllamada).
    let alnum = "0123456789abcdefghijklmnopqrstuvwxyzABCDE";
    let mut p = String::from("cat");
    for ch in alnum.chars() {
        let _ = write!(p, "<<<{ch}");
    }
    p.push_str(&"|z".repeat(16));
    let t = [p.as_str(); 4].join(";");

    let pb = format!("cat<<<{}{}", "a".repeat(1_000), "|z".repeat(78));
    let tb = [pb.as_str(); 4].join(";");

    let make_case = |pad: usize, n: usize, body: &str, quoted: bool| -> String {
        let here = if quoted {
            format!("\"'{body}'\"")
        } else {
            format!("'{body}'")
        };
        format!(
            "echo a|b;true {};eval '{}' <<< {}",
            "p".repeat(pad),
            "sh;".repeat(n),
            here
        )
    };

    let cases = [
        ("T x 4000", make_case(48_000, 4_000, &t, false)),
        ("T x 8000", make_case(96_000, 8_000, &t, false)),
        ("TB x 1000", make_case(50_000, 1_000, &tb, false)),
        ("'T' x 4000", make_case(120_000, 4_000, &t, true)),
    ];

    for (label, cmd) in cases {
        let inp = serde_json::json!({ "command": cmd });
        let (_, dt_cls) = measure_bounded_limit(limit, || {
            engine
                .classify_tool("Bash", &inp, Some("/workspace"))
                .unwrap()
        });
        assert!(dt_cls <= limit, "{label} classify tardó {dt_cls:?}");

        let (_, dt_grd) = measure_bounded_limit(limit, || {
            ak_policy::guards::nested_cli("Bash", &inp, Some("/workspace"))
        });
        assert!(dt_grd <= limit, "{label} nested_cli tardó {dt_grd:?}");

        let (_, dt_hg) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(dt_hg <= limit, "{label} host_guard tardó {dt_hg:?}");
    }

    // Control: script corriente por here-doc (`bash <<'EOF'` con 2000 líneas `echo paso N | tee -a log.txt`)
    // debe dar lo de `main` (R2 · allow · guarda Allow) dentro del tope.
    let mut heredoc_script = String::from("bash <<'EOF'\n");
    for i in 0..2_000 {
        let _ = writeln!(heredoc_script, "echo paso {i} | tee -a log.txt");
    }
    heredoc_script.push_str("EOF");
    let hd_inp = serde_json::json!({ "command": heredoc_script });
    let ((hd_class, hd_dec), dt_eval) = measure_bounded_limit(limit, || {
        engine
            .evaluate_tool("Bash", &hd_inp, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        dt_eval <= limit,
        "control heredoc 2000 evaluate_tool tardó {dt_eval:?}"
    );
    assert_eq!(hd_class.class, RiskClass::R2);
    assert_eq!(hd_dec.decision, Verdict::Allow);

    let (hd_hg, dt_hg) = measure_bounded_limit(limit, || {
        ak_policy::host_guard::check_command(&heredoc_script)
    });
    assert!(
        dt_hg <= limit,
        "control heredoc 2000 host_guard tardó {dt_hg:?}"
    );
    assert_eq!(hd_hg, HostVerdict::Allow);
}

/// T-22c-2b-1 ronda 9: el presupuesto de recorrido de redirecciones en la tercera lectura
/// (`256 * input_bytes + 4 MiB`) acota las familias `comandos × redirecciones sintéticas` en los
/// tres motores y al agotarse descarta la tercera lectura (resultado igual al de `main`, nunca R3
/// ni bloqueo por este presupuesto), manteniendo sin cambios los tres controles.
#[test]
fn t22c2b1_r9_redirect_scan_budget_bounds_and_discards_reading3() {
    use ak_policy::host_guard::HostVerdict;
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit = Duration::from_secs(2);

    let heres = |n: usize| -> String {
        let mut s = String::from("cat");
        for i in 0..n {
            let _ = write!(s, " <<<{i}");
        }
        s
    };
    let find_exec = |n: usize| -> String { format!("find{}", " -exec a +".repeat(n)) };

    // Familias de la tabla de la ronda 9 (tamaño suficiente para explotar en ronda 8 y cortar
    // rápido en ronda 9 devolviendo exactamente lo de `main`: R2 · allow · guarda Allow).
    let cases = [
        (
            "1a printf 130KB | rtk proxy x6 find 13000 -exec",
            format!(
                "printf '{}%s' 1 2 3 4 | {}{}",
                "x".repeat(130_000),
                "rtk proxy ".repeat(6),
                find_exec(13_000)
            ),
        ),
        (
            "1b cat 15000 <<< | find 10000 -exec",
            format!("{} | {}", heres(15_000), find_exec(10_000)),
        ),
        (
            "2 cat 12000 <<< | (docker run sudo)x22 psql; true 60KB",
            format!(
                "{} | {}psql; true {}",
                heres(12_000),
                "docker run sudo ".repeat(22),
                "p".repeat(60_000)
            ),
        ),
        (
            "2 env: cat 12000 <<< | (env --u rtk rtk)x20 psql; true 60KB",
            format!(
                "{} | {}psql; true {}",
                heres(12_000),
                "env --u rtk rtk ".repeat(20),
                "p".repeat(60_000)
            ),
        ),
    ];

    for (label, cmd) in cases {
        let inp = serde_json::json!({ "command": cmd });
        let ((class, dec), dt_eval) = measure_bounded_limit(limit, || {
            engine
                .evaluate_tool("Bash", &inp, Some("/workspace"), WHO)
                .unwrap()
        });
        assert!(dt_eval <= limit, "{label} evaluate_tool tardó {dt_eval:?}");
        assert_eq!(class.class, RiskClass::R2, "{label} clase esperada R2");
        assert_eq!(
            dec.decision,
            Verdict::Allow,
            "{label} decisión esperada Allow"
        );

        let (grd, dt_grd) = measure_bounded_limit(limit, || {
            ak_policy::guards::nested_cli("Bash", &inp, Some("/workspace"))
        });
        assert!(dt_grd <= limit, "{label} nested_cli tardó {dt_grd:?}");
        assert!(grd.is_none(), "{label} nested_cli no debe negar");

        let (hg, dt_hg) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(dt_hg <= limit, "{label} host_guard tardó {dt_hg:?}");
        assert_eq!(hg, HostVerdict::Allow, "{label} host_guard esperado Allow");
    }

    // Los tres controles de `t22c2b1-carbon-r8.py` dan exactamente lo de `main`.
    let ctrl1 = format!("{} | find . -name x -exec grep -l y {{}} +", heres(300));
    let mut ctrl2 = String::from("cat <<'EOF' | docker run -i img psql\n");
    for i in 0..200 {
        let _ = writeln!(ctrl2, "SELECT {i};");
    }
    ctrl2.push_str("EOF");
    let mut ctrl3 = String::new();
    for i in 0..300 {
        if i > 0 {
            ctrl3.push('\n');
        }
        let _ = write!(ctrl3, "echo paso{i} | find . -name a{i} -exec cat {{}} +");
    }

    for (label, cmd, expected_class) in [
        (
            "control 1: cat 300 <<< | find -exec grep",
            ctrl1,
            RiskClass::R0,
        ),
        (
            "control 2: cat <<EOF | docker run -i img psql (200)",
            ctrl2,
            RiskClass::R2,
        ),
        (
            "control 3: 300 lineas echo | find -exec cat",
            ctrl3,
            RiskClass::R0,
        ),
    ] {
        let inp = serde_json::json!({ "command": cmd });
        let ((class, dec), dt_eval) = measure_bounded_limit(limit, || {
            engine
                .evaluate_tool("Bash", &inp, Some("/workspace"), WHO)
                .unwrap()
        });
        assert!(dt_eval <= limit, "{label} evaluate_tool tardó {dt_eval:?}");
        assert_eq!(class.class, expected_class, "{label} clase");
        assert_eq!(dec.decision, Verdict::Allow, "{label} decisión");

        let (grd, dt_grd) = measure_bounded_limit(limit, || {
            ak_policy::guards::nested_cli("Bash", &inp, Some("/workspace"))
        });
        assert!(dt_grd <= limit, "{label} nested_cli tardó {dt_grd:?}");
        assert!(grd.is_none(), "{label} nested_cli");

        let (hg, dt_hg) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(dt_hg <= limit, "{label} host_guard tardó {dt_hg:?}");
        assert_eq!(hg, HostVerdict::Allow, "{label} host_guard");
    }
}

/// T-22c-2b-2a: la emisión de la estructura de tuberías y grupos (`groups`, `pipe_stages`,
/// `(group, stage)`) en `LexMode::New` se mantiene lineal sobre 100 000 `:;`, 20 000 grupos
/// seguidos (`{ :; }`), 20 000 subshells anidadas y `(` anidado hasta superar `MAX_DEPTH`.
#[test]
fn lexer_pipeline_graph_100k_cmds_and_20k_groups_within_budget() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    // 1. 100 000 comandos `:;`
    let cmds_100k = ":;".repeat(100_000);
    let inp_100k = serde_json::json!({ "command": cmds_100k });
    let ((class, dec), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &inp_100k, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "100k :; tardó {elapsed:?} (tope {MAX_EVAL_DURATION:?})"
    );
    assert_eq!(class.class, RiskClass::R2);
    assert_eq!(dec.decision, Verdict::Allow);

    // 2. 20 000 grupos `{ :; }` seguidos
    let groups_20k = "{ :; }; ".repeat(20_000);
    let inp_groups = serde_json::json!({ "command": groups_20k });
    let ((class, dec), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &inp_groups, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "20k {{ :; }} tardó {elapsed:?} (tope {MAX_EVAL_DURATION:?})"
    );
    assert_eq!(class.class, RiskClass::R2);
    assert_eq!(dec.decision, Verdict::Allow);

    // 3. 20 000 grupos `(` anidados con espacio (sin disparar `((`)
    let nested_20k = format!("{}: {}", "( ".repeat(20_000), ") ".repeat(20_000));
    let inp_nested = serde_json::json!({ "command": nested_20k });
    let ((class, dec), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &inp_nested, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "20k ( anidados tardó {elapsed:?} (tope {MAX_EVAL_DURATION:?})"
    );
    assert_eq!(class.class, RiskClass::R2);
    assert_eq!(dec.decision, Verdict::Allow);

    // 4. `(` anidado pegado hasta superar `MAX_DEPTH` (= 32): falla cerrado dentro del tope.
    let deep_parens = format!("{}:{}", "(".repeat(40), ")".repeat(40));
    let inp_deep = serde_json::json!({ "command": deep_parens });
    let ((class, dec), elapsed) = measure_bounded(|| {
        engine
            .evaluate_tool("Bash", &inp_deep, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed <= MAX_EVAL_DURATION,
        "40 ( pegados tardó {elapsed:?} (tope {MAX_EVAL_DURATION:?})"
    );
    assert_eq!(class.class, RiskClass::R3);
    assert_ne!(dec.decision, Verdict::Allow);
}

/// T-22c-2b-2a ronda 2 (H4 y H1): `$(` + `{ ` × N + `( { ` + `)` × N + `)` a ~1 MiB y 100 000
/// `if ` / `{ ` sin cerrar deben seguir siendo lineales (sin recorridos cuadráticos en `)`).
#[test]
fn lexer_unclosed_weak_frames_and_many_rparens_stay_linear_at_1m() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let limit_1m = linear_limit(1024 * 1024);

    // ~1 MiB: 3 + 340_000*2 + 4 + 340_000 + 1 = 1_020_008 B.
    let n = 340_000;
    let quad_probe = format!("$( {}( {{ {})", "{ ".repeat(n), ")".repeat(n));
    let inp_quad = serde_json::json!({ "command": quad_probe });
    let (_, elapsed_eval) = measure_bounded_limit(limit_1m, || {
        engine
            .evaluate_tool("Bash", &inp_quad, Some("/workspace"), WHO)
            .unwrap()
    });
    assert!(
        elapsed_eval <= limit_1m,
        "H4 $( {{^N ( {{ )^N (evaluate_tool, {} B) tardó {elapsed_eval:?} (tope {limit_1m:?})",
        quad_probe.len()
    );
    let (_, elapsed_hg) = measure_bounded_limit(limit_1m, || {
        ak_policy::host_guard::check_command(&quad_probe)
    });
    assert!(
        elapsed_hg <= limit_1m,
        "H4 $( {{^N ( {{ )^N (host_guard, {} B) tardó {elapsed_hg:?} (tope {limit_1m:?})",
        quad_probe.len()
    );

    for (label, unit) in [("100k if sin cerrar", "if "), ("100k { sin cerrar", "{ ")] {
        let cmd = unit.repeat(100_000);
        let inp = serde_json::json!({ "command": cmd });
        let (_, elapsed) = measure_bounded_limit(MAX_EVAL_DURATION, || {
            engine
                .evaluate_tool("Bash", &inp, Some("/workspace"), WHO)
                .unwrap()
        });
        assert!(
            elapsed <= MAX_EVAL_DURATION,
            "{label} ({} B) tardó {elapsed:?} (tope {MAX_EVAL_DURATION:?})",
            cmd.len()
        );
    }
}

/// T-22c-2b-2a ronda 3 (R1) y ronda 4 (Q1): las doce formas de prefijos repetidos a ~680 KiB
/// (incluidos `time`, `coproc`, `for x do`, `function f`, `time -p ... echo if ...` y las formas
/// repetidas con `function f {`, `function f if`, `function f while`, `function f for x do` y
/// `{ ... function f { ...`) deben mantenerse lineales dentro de `linear_limit(cmd.len())`
/// (= `MAX_EVAL_DURATION`, 1 s) tanto en `evaluate_tool` como en `host_guard`.
#[test]
fn lexer_multitoken_cmd_pos_prefixes_stay_linear_at_680k() {
    let engine = PolicyEngine::load_dir(&policies()).unwrap();
    let cases: [(&str, String); 12] = [
        ("{ x 340k", "{ ".repeat(340_000)),
        ("if x 226k", "if ".repeat(226_000)),
        ("time + { x 340k", format!("time {}", "{ ".repeat(340_000))),
        (
            "coproc + { x 340k",
            format!("coproc {}", "{ ".repeat(340_000)),
        ),
        (
            "for x do + if x 226k",
            format!("for x do {}", "if ".repeat(226_000)),
        ),
        (
            "function f + if x 226k",
            format!("function f {}", "if ".repeat(226_000)),
        ),
        (
            "time + -p x 113k + echo + if x 113k",
            format!(
                "time {}echo {}",
                "-p ".repeat(113_000),
                "if ".repeat(113_000)
            ),
        ),
        ("(function f {) x 52k", "function f { ".repeat(52_000)),
        ("(function f if) x 48.5k", "function f if ".repeat(48_500)),
        (
            "(function f while) x 42.5k",
            "function f while ".repeat(42_500),
        ),
        (
            "(function f for x do) x 34k",
            "function f for x do ".repeat(34_000),
        ),
        (
            "{ x 170k + (function f {) x 26k",
            format!("{}{}", "{ ".repeat(170_000), "function f { ".repeat(26_000)),
        ),
    ];

    for (label, cmd) in cases {
        let limit = linear_limit(cmd.len());
        let inp = serde_json::json!({ "command": cmd });
        let (_, elapsed_eval) = measure_bounded_limit(limit, || {
            engine
                .evaluate_tool("Bash", &inp, Some("/workspace"), WHO)
                .unwrap()
        });
        assert!(
            elapsed_eval <= limit,
            "R1 {label} (evaluate_tool, {} B) tardó {elapsed_eval:?} (tope {limit:?})",
            cmd.len()
        );
        let (_, elapsed_hg) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            elapsed_hg <= limit,
            "R1 {label} (host_guard, {} B) tardó {elapsed_hg:?} (tope {limit:?})",
            cmd.len()
        );
    }
}

/// T-22c-2b-2b: costo lineal con el grafo exacto en anidamiento profundo de subshells,
/// grupos secuenciales, grupo con 100 000 tuberías internas y tope de propagación en `eval`.
#[test]
fn t22c2b2b_exact_graph_cost_nesting_groups_and_prop_cap() {
    use std::fmt::Write;
    let engine = PolicyEngine::load_dir(&policies()).unwrap();

    // 1. 20 000 `( ` anidados alrededor de `echo a` hacia `| sh`.
    let nested_20k = format!("{}echo a{} | sh", "( ".repeat(20_000), " )".repeat(20_000));
    // 2. 100 000 `{ :; }` seguidos.
    let seq_100k = "{ :; }; ".repeat(100_000);
    // 3. Un grupo con 100 000 tuberías internas hacia `| sort`.
    let mut group_100k = String::with_capacity(700_016);
    group_100k.push_str("{ ");
    for _ in 0..100_000 {
        group_100k.push_str(": | :; ");
    }
    group_100k.push_str("} | sort");
    // 4. `eval 'sh;…×2000' <<< '( ( …×300 cat <<<0..<<<400 ) ) | z'` acotado por el tope de
    //    propagación + suma de `count_cap` al trabajo.
    let mut inner_cat = String::from("cat ");
    for i in 0..400 {
        let _ = write!(inner_cat, "<<<{i}");
    }
    let eval_prop = format!(
        "eval '{}' <<< '{}{}{} | z'",
        "sh;".repeat(2_000),
        "( ".repeat(300),
        inner_cat,
        " )".repeat(300),
    );

    let limit_2s = Duration::from_secs(2);
    let cases: &[(&str, &str, Duration)] = &[
        ("20k nested ( echo a ) | sh", &nested_20k, limit_2s),
        ("100k { :; };", &seq_100k, DEADLINE),
        ("group 100k internal pipes | sort", &group_100k, DEADLINE),
        (
            "eval 2000 sh <<< 300 nested cat 400 <<< | z",
            &eval_prop,
            limit_2s,
        ),
    ];

    for (label, cmd, hg_limit) in cases {
        let hg_limit = *hg_limit;
        let inp = serde_json::json!({ "command": cmd });
        let (_, dt_cls) = measure_bounded_limit(limit_2s, || {
            engine
                .classify_tool("Bash", &inp, Some("/workspace"))
                .unwrap()
        });
        assert!(
            dt_cls <= limit_2s,
            "T-22c-2b-2b {label} (classify, {} B) tardó {dt_cls:?} (tope {limit_2s:?})",
            cmd.len()
        );
        let (_, dt_grd) = measure_bounded_limit(limit_2s, || {
            ak_policy::guards::nested_cli("Bash", &inp, Some("/workspace"))
        });
        assert!(
            dt_grd <= limit_2s,
            "T-22c-2b-2b {label} (nested_cli, {} B) tardó {dt_grd:?} (tope {limit_2s:?})",
            cmd.len()
        );
        let (_, dt_hg) =
            measure_bounded_limit(hg_limit, || ak_policy::host_guard::check_command(cmd));
        assert!(
            dt_hg <= hg_limit,
            "T-22c-2b-2b {label} (host_guard, {} B) tardó {dt_hg:?} (tope {hg_limit:?})",
            cmd.len()
        );
    }
}

/// RH-16 r2 (B3): `ln -s -t d /0 … /N && rm -rf b0 … bN` (~257 KiB con N=20 000) debe mantenerse
/// lineal (`HashSet` + prefijos por `'/'` + cobro a `HostBudget`), muy por debajo de `DEADLINE`.
#[test]
fn rh16_b3_symlink_recursive_rm_stays_linear_at_257kib() {
    use std::fmt::Write;
    const N: usize = 20_000;
    let mut cmd = String::with_capacity(270_000);
    cmd.push_str("ln -s -t d");
    for i in 0..N {
        let _ = write!(cmd, " /{i}");
    }
    cmd.push_str(" && rm -rf");
    for i in 0..N {
        let _ = write!(cmd, " b{i}");
    }
    assert!(
        cmd.len() >= 250_000,
        "entrada demasiado chica: {} B",
        cmd.len()
    );

    let limit = if cfg!(debug_assertions) {
        MAX_EVAL_DURATION
    } else {
        Duration::from_millis(500)
    };
    let (verdict, elapsed) =
        measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
    assert!(
        elapsed <= limit,
        "RH-16 B3 ({} B) tardó {elapsed:?} (tope {limit:?})",
        cmd.len()
    );
    assert_eq!(
        verdict,
        ak_policy::host_guard::HostVerdict::Allow,
        "el comando benigno de 257 KiB debe seguir en Allow"
    );
}

/// RH-16 r3 (B3): `glob_match` sobre 257 KiB (`ln -s / a…a && rm -rf *a…ab ; ''`) debe terminar
/// en < 500 ms en `--release` (sin vencer `DEADLINE`), un patrón cuadrático multi-`*` sin sufijo
/// debe fallar cerrado dentro del presupuesto, y 500 enlaces × 500 globs disjuntos (5,3 KiB) no
/// deben agotar falsamente `HostBudget` (Allow).
#[test]
fn rh16_r3_b3_glob_match_257kib_and_500x500_disjoint_globs() {
    use std::fmt::Write;
    let limit = if cfg!(debug_assertions) {
        MAX_EVAL_DURATION
    } else {
        Duration::from_millis(500)
    };

    // 1. Payload exacto de Carbon a ~257 KiB: `ln -s / a…a && rm -rf *a…ab ; ''`
    let half = 128 * 1024;
    let aaa = "a".repeat(half);
    let cmd_257k = format!("ln -s / {aaa} && rm -rf *{aaa}b ; ''");
    assert!(cmd_257k.len() >= 256 * 1024);
    let (verdict_257k, dt_257k) =
        measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd_257k));
    assert!(
        dt_257k <= limit,
        "RH-16 r3 B3 257 KiB glob ({} B) tardó {dt_257k:?} (tope {limit:?})",
        cmd_257k.len()
    );
    assert_eq!(
        verdict_257k,
        ak_policy::host_guard::HostVerdict::Allow,
        "el patrón *a…ab no coincide con a…a"
    );

    // 2. Patrón cuadrático real sin sufijo literal (`*<32 KiB a>b*` contra `<128 KiB a>`):
    //    el retroceso supera `HostBudget` y falla cerrado (`Deny`), siempre en < 500 ms.
    let pat_a = "a".repeat(32 * 1024);
    let cmd_quad = format!("ln -s / {aaa} && rm -rf *{pat_a}b* ; ''");
    let (verdict_quad, dt_quad) =
        measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd_quad));
    assert!(
        dt_quad <= limit,
        "RH-16 r3 B3 quad glob ({} B) tardó {dt_quad:?} (tope {limit:?})",
        cmd_quad.len()
    );
    assert!(
        matches!(verdict_quad, ak_policy::host_guard::HostVerdict::Deny(_)),
        "el patrón cuadrático que excede HostBudget debe fallar cerrado en Deny"
    );

    // 3. 500 enlaces × 500 globs disjuntos (~5,3 KiB): no debe dar FP por agotamiento de HostBudget.
    let mut cmd_500 = String::with_capacity(6_000);
    cmd_500.push_str("ln -s -t d");
    for i in 0..500 {
        let _ = write!(cmd_500, " /{i}");
    }
    cmd_500.push_str(" && rm -rf");
    for i in 0..500 {
        let _ = write!(cmd_500, " z{i}*");
    }
    let (verdict_500, dt_500) =
        measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd_500));
    assert!(
        dt_500 <= limit,
        "RH-16 r3 B3 500x500 ({} B) tardó {dt_500:?} (tope {limit:?})",
        cmd_500.len()
    );
    assert_eq!(
        verdict_500,
        ak_policy::host_guard::HostVerdict::Allow,
        "500 enlaces × 500 globs disjuntos benignos deben quedar en Allow"
    );
}

/// RH-16 r4 (B3): `cd <aaa…> && ln -s -t sub /0 … /N && rm -rf other` a 250 KiB y 491 KiB no puede
/// provocar `O(|cwd| · N · log N)` en `BTreeSet` ni vencer `DEADLINE`: `insert_norm` cobra
/// `norm.len()` en `HostBudget` y falla cerrado en `Deny` en pocos milisegundos.
#[test]
fn rh16_r4_b3_long_cwd_many_symlinks_250kib_and_491kib_stay_bounded() {
    use std::fmt::Write;
    let limit = if cfg!(debug_assertions) {
        MAX_EVAL_DURATION
    } else {
        Duration::from_millis(500)
    };

    for (label, cwd_len, n_links) in [
        ("250 KiB", 138 * 1024usize, 18_000usize),
        ("491 KiB", 256 * 1024usize, 36_000usize),
    ] {
        let mut cmd = String::with_capacity(cwd_len + n_links * 8 + 64);
        cmd.push_str("cd ");
        for _ in 0..cwd_len {
            cmd.push('a');
        }
        cmd.push_str(" && ln -s -t sub");
        for i in 0..n_links {
            let _ = write!(cmd, " /{i}");
        }
        cmd.push_str(" && rm -rf other");

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r4 B3 {label} ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert!(
            matches!(verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
            "RH-16 r4 B3 {label} que agota HostBudget debe fallar cerrado en Deny"
        );
    }
}

/// RH-16 r5 (B3): los 3 lazos que vencían `DEADLINE` entre 180 KiB y 275 KiB deben terminar en
/// pocos milisegundos (< 500 ms en `--release`):
/// 1) `is_dangerous_symlink_target`: `ln -s / z && cd <aaa…> && ln -s -t sub a … a` (~250 KiB)
/// 2) `check_rm_on_links`: `cd <aaa…> && ln -s / x && rm -rf b … b` (~250 KiB)
/// 3) `match_char_class`: `ln -s / x && rm -rf [[:[:…z]` (~275 KiB)
#[test]
fn rh16_r5_b3_symlink_target_rm_and_char_class_stay_bounded() {
    let limit = if cfg!(debug_assertions) {
        MAX_EVAL_DURATION
    } else {
        Duration::from_millis(500)
    };

    // 1. `is_dangerous_symlink_target` con cwd largo y miles de destinos relativos benignos (~250 KiB).
    {
        let cwd_len = 138 * 1024usize;
        let n_targets = 56_000usize;
        let mut cmd = String::with_capacity(cwd_len + n_targets * 2 + 64);
        cmd.push_str("ln -s / z && cd ");
        for _ in 0..cwd_len {
            cmd.push('a');
        }
        cmd.push_str(" && ln -s -t sub");
        for _ in 0..n_targets {
            cmd.push_str(" a");
        }
        assert!(cmd.len() >= 240_000, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r5 B3 is_dangerous_symlink_target ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert!(
            matches!(verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
            "RH-16 r5 B3 is_dangerous_symlink_target que agota HostBudget debe fallar cerrado en Deny"
        );
    }

    // 2. `check_rm_on_links` con cwd largo y miles de rutas benignas (~250 KiB).
    {
        let cwd_len = 138 * 1024usize;
        let n_paths = 56_000usize;
        let mut cmd = String::with_capacity(cwd_len + n_paths * 2 + 64);
        cmd.push_str("cd ");
        for _ in 0..cwd_len {
            cmd.push('a');
        }
        cmd.push_str(" && ln -s / x && rm -rf");
        for _ in 0..n_paths {
            cmd.push_str(" b");
        }
        assert!(cmd.len() >= 240_000, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r5 B3 check_rm_on_links ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert!(
            matches!(verdict, ak_policy::host_guard::HostVerdict::Deny(_)),
            "RH-16 r5 B3 check_rm_on_links que agota HostBudget debe fallar cerrado en Deny"
        );
    }

    // 3. `match_char_class` con `[[:[:…z]` (~275 KiB) sin `:]`: debe quedar O(|clase|) y Allow.
    {
        let reps = 140_000usize; // 280 KiB de `[:`
        let mut cmd = String::with_capacity(reps * 2 + 32);
        cmd.push_str("ln -s / x && rm -rf [");
        for _ in 0..reps {
            cmd.push_str("[:");
        }
        cmd.push_str("z]");
        assert!(cmd.len() >= 275_000, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r5 B3 match_char_class ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r5 B3 [[:[:…z] benigno debe quedar en Allow en O(|clase|)"
        );
    }
}

/// RH-16 r6 B3: las dos causas raíz cuadráticas de r5 deben terminar en < 200 ms en `--release`:
/// 1) `match_char_class` con `[` cerrado + `[:` sin cierre bajo retroceso de `*` (`*[[:a]<zzz…>*`,
///    187 KiB+);
/// 2) `pushd . × 64 && ( : ) × 1k` tras `cd` largo (38,8 KiB+) con `Rc<Vec<_>>` O(1) en clones;
/// 3) `ln -s a b × 8k` tras `cd` largo (180 KiB+) sin clonar `SymlinkCwd`.
#[test]
fn rh16_r6_b3_char_class_cache_and_cow_symlink_cwd_stay_sub_200ms() {
    let limit = if cfg!(debug_assertions) {
        MAX_EVAL_DURATION
    } else {
        Duration::from_millis(200)
    };

    // 1. `*[[:a]<zzz…>*` a 187 KiB+ (~192 KiB total).
    {
        let link_name = "b".repeat(16_000);
        let zzz = "z".repeat(176_000);
        let cmd = format!("ln -s / {link_name} && rm -rf '*[[:a]{zzz}*'");
        assert!(cmd.len() >= 187 * 1024, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r6 B3 *[[:a]<zzz…>* ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r6 B3 *[[:a]<zzz…>* benigno debe quedar en Allow"
        );
    }

    // 2. `cd a/a/… (15k segmentos) && pushd . × 64 && ( : ) × 1k` (38,8 KiB+).
    {
        let mut cwd = String::with_capacity(30_000);
        for i in 0..15_000 {
            if i > 0 {
                cwd.push('/');
            }
            cwd.push('a');
        }
        let mut cmd = String::with_capacity(42_000);
        cmd.push_str("cd ");
        cmd.push_str(&cwd);
        for _ in 0..64 {
            cmd.push_str(" && pushd .");
        }
        for _ in 0..1_000 {
            cmd.push_str(" && ( : )");
        }
        assert!(cmd.len() >= 39_500, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r6 B3 pushd + subshells ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r6 B3 pushd + subshells benigno debe quedar en Allow"
        );
    }

    // 3. `cd a/a/… (40k segmentos) && ln -s a b × 8k` (180 KiB+).
    {
        let mut cwd = String::with_capacity(80_000);
        for i in 0..40_000 {
            if i > 0 {
                cwd.push('/');
            }
            cwd.push('a');
        }
        let mut cmd = String::with_capacity(200_000);
        cmd.push_str("cd ");
        cmd.push_str(&cwd);
        for _ in 0..8_100 {
            cmd.push_str(" && ln -s a b");
        }
        assert!(cmd.len() >= 180 * 1024, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r6 B3 cd largo + ln -s a b × 8k ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r6 B3 cd largo + ln -s a b benigno debe quedar en Allow"
        );
    }
}

/// RH-16 r7 B3: `glob_literal_suffix` precalculado por patrón (sin `rfind` cuadrático en cada
/// `'/'` ni por enlace) y `links_contains_strict_prefix` acotado por `max_dangerous_link_len`.
#[test]
fn rh16_r7_b3_glob_literal_suffix_and_strict_prefix_stay_bounded() {
    let limit = if cfg!(debug_assertions) {
        Duration::from_secs(2)
    } else {
        Duration::from_millis(200)
    };

    // 1. `ln -s / x && rm -rf '*z/a/a/…'` (~166 KiB): antes vencía `DEADLINE` (5 s) en `--release`.
    {
        let mut cmd = String::with_capacity(170_100);
        cmd.push_str("ln -s / x && rm -rf '*z");
        for _ in 0..85_000 {
            cmd.push_str("/a");
        }
        cmd.push('\'');
        assert!(cmd.len() >= 166 * 1024, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r7 B3 *z/a/a/… ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r7 B3 *z/a/a/… benigno debe quedar en Allow"
        );
    }

    // 2. Muchos enlaces + sufijo literal largo (`rm -rf '*<170k z>'`): antes tardaba > 2,4 s.
    {
        let mut cmd = String::with_capacity(260_000);
        cmd.push_str("ln -s");
        for i in 0..4_000 {
            cmd.push_str(&format!(" /{i:x}"));
        }
        cmd.push_str(" d && rm -rf '*");
        for _ in 0..170_000 {
            cmd.push('z');
        }
        cmd.push('\'');

        let (_, dt) = measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r7 B3 4k links + *<170k z> ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
    }

    // 3. `links_contains_strict_prefix` con ruta de 235 KiB acotada por `max_dangerous_link_len`.
    {
        let mut cmd = String::with_capacity(241_000);
        cmd.push_str("ln -s / x && rm -rf a");
        for _ in 0..120_000 {
            cmd.push_str("/a");
        }
        assert!(cmd.len() >= 230 * 1024, "entrada chica: {} B", cmd.len());

        let (verdict, dt) =
            measure_bounded_limit(limit, || ak_policy::host_guard::check_command(&cmd));
        assert!(
            dt <= limit,
            "RH-16 r7 B3 strict_prefix 235 KiB ({} B) tardó {dt:?} (tope {limit:?})",
            cmd.len()
        );
        assert_eq!(
            verdict,
            ak_policy::host_guard::HostVerdict::Allow,
            "RH-16 r7 B3 strict_prefix benigno debe quedar en Allow"
        );
    }
}
