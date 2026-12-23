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
    println!("  measured: {best:?} (limit: {MAX_EVAL_DURATION:?})");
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
