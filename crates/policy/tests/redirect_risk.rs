//! Pruebas de T-22c-2b-3b-1: piso por redirecciones reales de escritura y lectura,
//! resolución léxica pura, estado de directorio, `cwd` y propiedades sobre el corpus.
//!
//! Todos los comandos son texto; jamás se ejecutan (L-078).

use ak_domain::RiskClass;
use ak_policy::approval::confirmation_target;
use ak_policy::guards::nested_cli;
use ak_policy::host_guard::{HostVerdict, check_command};
use ak_policy::{Classifier, PolicyEngine, RiskConfig, RiskReason};
use serde::Deserialize;
use std::collections::HashSet;

#[derive(Deserialize)]
struct RedirectFixture {
    case: Vec<RedirectCase>,
}

#[derive(Deserialize)]
struct RedirectCase {
    name: String,
    command: String,
    class: String,
    reason: String,
    host_deny: bool,
}

#[derive(Deserialize)]
struct CommandFixture {
    case: Vec<CommandCase>,
}

#[derive(Deserialize)]
struct CommandCase {
    command: String,
}

#[derive(Deserialize)]
struct NestedCliFixture {
    case: Vec<NestedCliCase>,
}

#[derive(Deserialize)]
struct NestedCliCase {
    tool: String,
    input: serde_json::Value,
}

fn classifier() -> Classifier {
    let cfg = RiskConfig::parse(include_str!("../../../policies/risk.toml")).unwrap();
    Classifier::new(cfg)
}

fn policy_engine() -> PolicyEngine {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    PolicyEngine::load_dir(&dir).unwrap()
}

fn parse_class(s: &str) -> RiskClass {
    match s {
        "R0" => RiskClass::R0,
        "R1" => RiskClass::R1,
        "R2" => RiskClass::R2,
        "R3" => RiskClass::R3,
        other => panic!("clase desconocida: {other}"),
    }
}

#[test]
fn redirect_risk_table_matches_classifier_and_host_guard() {
    let fixture: RedirectFixture =
        toml::from_str(include_str!("fixtures/redirect_risk.toml")).unwrap();
    let cls = classifier();
    let mut failures = Vec::new();

    for c in &fixture.case {
        let got = cls.classify_command(&c.command);
        let exp_class = parse_class(&c.class);
        let exp_reason = RiskReason::parse(&c.reason).unwrap();
        if got.class != exp_class || got.reason != exp_reason {
            failures.push(format!(
                "[classifier] {} ({:?}): esperado {:?}/{:?}, salió {:?}/{:?} (subject={:?})",
                c.name, c.command, exp_class, exp_reason, got.class, got.reason, got.subject
            ));
        }
        if got.class >= RiskClass::R1 && got.subject.trim().is_empty() {
            failures.push(format!(
                "[subject vacío] {} ({:?}): subject vacío en {:?}",
                c.name, c.command, got
            ));
        }

        let hg = check_command(&c.command);
        let got_deny = matches!(hg, HostVerdict::Deny(_));
        if got_deny != c.host_deny {
            failures.push(format!(
                "[host_guard] {} ({:?}): esperado host_deny={}, salió {:?}",
                c.name, c.command, c.host_deny, hg
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "fallos en redirect_risk.toml ({}):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn approval_confirmation_target_uses_redirect_target_for_dev_writes() {
    let cls = classifier();
    for cmd in [
        "echo x > /dev/sda",
        "> /dev/sda",
        "( echo a ) > /dev/sda",
        "echo x > /tmp/../dev/sda",
    ] {
        let c = cls.classify_command(cmd);
        assert_eq!(c.class, RiskClass::R3, "cmd={cmd}");
        assert_eq!(c.reason, RiskReason::DataDestruction, "cmd={cmd}");
        let target = confirmation_target("Bash", &serde_json::json!({ "command": cmd }), &c);
        assert!(
            target.as_deref().is_some_and(|t| t.contains("/dev/sda")),
            "confirmation_target inesperado para {cmd:?}: {target:?}"
        );
    }
}

#[test]
fn cwd_affects_only_paths_that_depend_on_it() {
    let cls = classifier();
    let engine = policy_engine();

    // Diferencia donde sí debe cambiar: /workspace/a.txt y a/../b.txt.
    let with_cwd = cls.classify_command_in("echo x > /workspace/a.txt", Some("/workspace"));
    let without_cwd = cls.classify_command_in("echo x > /workspace/a.txt", None);
    assert_eq!(with_cwd.class, RiskClass::R1);
    assert_eq!(with_cwd.reason, RiskReason::Reversible);
    assert_eq!(without_cwd.class, RiskClass::R2);
    assert_eq!(without_cwd.reason, RiskReason::Unknown);

    let rel_dotdot_with = cls.classify_command_in("echo x > a/../b.txt", Some("/workspace"));
    let rel_dotdot_without = cls.classify_command_in("echo x > a/../b.txt", None);
    assert_eq!(rel_dotdot_with.class, RiskClass::R1);
    assert_eq!(rel_dotdot_without.class, RiskClass::R2);

    // También viaja por `PolicyEngine::classify_tool` para `Bash` y hacia lo anidado (`sh -c`).
    let tool_in = serde_json::json!({ "command": "sh -c 'echo x > /workspace/a.txt'" });
    let pdp_with = engine
        .classify_tool("Bash", &tool_in, Some("/workspace"))
        .unwrap();
    let pdp_without = engine.classify_tool("Bash", &tool_in, None).unwrap();
    assert_eq!(pdp_with.class, RiskClass::R1);
    assert_eq!(pdp_without.class, RiskClass::R2);

    // Igualdad donde no debe cambiar.
    let invariant = [
        ("echo x > ~/.ssh/authorized_keys", RiskClass::R3),
        ("echo x > /dev/sda", RiskClass::R3),
        ("echo x > /workspace/.git/hooks/pre-commit", RiskClass::R3),
        ("echo x > /workspace/.env", RiskClass::R3),
        ("echo x > /workspace/../etc/passwd", RiskClass::R2),
        ("echo x > /tmp/out.txt", RiskClass::R2),
        ("ls 2> /dev/null", RiskClass::R0),
        ("echo x > salida.txt", RiskClass::R1),
    ];
    for (cmd, expected) in invariant {
        let a = cls.classify_command_in(cmd, Some("/workspace"));
        let b = cls.classify_command_in(cmd, None);
        assert_eq!(a.class, expected, "con cwd en {cmd:?}");
        assert_eq!(b.class, expected, "sin cwd en {cmd:?}");
        assert_eq!(a.reason, b.reason, "motivo difiere en {cmd:?}");
    }
}

#[test]
fn dir_state_cache_isolation_between_nested_and_simple_caches() {
    let cls = classifier();
    // Si `nested_cache` no incluyera `DirState`, la segunda evaluación de `echo x > out.txt`
    // devolvería el R1 cacheado de la primera en vez de R2 (`left_cwd`) o R3 (`secret_dir`).
    let left_cmd = "sh -c 'echo x > out.txt'; sh -c 'cd /tmp; sh -c \"echo x > out.txt\"'";
    assert_eq!(cls.classify_command(left_cmd).class, RiskClass::R2);

    let secret_cmd = "sh -c 'echo x > out.txt'; sh -c 'cd ~/.ssh; sh -c \"echo x > out.txt\"'";
    let secret_res = cls.classify_command(secret_cmd);
    assert_eq!(secret_res.class, RiskClass::R3);
    assert_eq!(secret_res.reason, RiskReason::Secrets);
}

/// Comandos del corpus que no admiten sufijo sintáctico directo (` 2> /dev/null`, etc.) porque
/// terminan en comentario `#`, here-doc multilínea, barra invertida final, comilla sin cerrar,
/// operador de terminación o superan el límite de anidación/truncado.
fn excluded_from_suffix_property(cmd: &str) -> Option<&'static str> {
    let trimmed = cmd.trim_end();
    if trimmed.is_empty() {
        return Some("comando vacío");
    }
    if cmd.contains('\n') {
        return Some("multilínea (here-doc o múltiples líneas)");
    }
    if trimmed.ends_with('\\') {
        return Some("termina en continuación de línea \\");
    }
    if trimmed.ends_with('&') || trimmed.ends_with('|') || trimmed.ends_with(';') {
        return Some("termina en operador de control");
    }
    if trimmed.ends_with('(') || trimmed.ends_with('{') {
        return Some("termina en apertura de grupo");
    }
    if cmd.contains('#') {
        return Some("contiene # (puede comentar el sufijo)");
    }
    if cmd.contains("<<") {
        return Some("contiene here-doc/here-string");
    }
    // Comillas simples o dobles desbalanceadas dejarían el sufijo dentro de la comilla.
    let sq = cmd.bytes().filter(|&b| b == b'\'').count();
    let dq = cmd.bytes().filter(|&b| b == b'"').count();
    let bt = cmd.bytes().filter(|&b| b == b'`').count();
    if sq % 2 != 0 || dq % 2 != 0 || bt % 2 != 0 {
        return Some("comillas desbalanceadas");
    }
    // Paréntesis desbalanceados (p. ej. sintaxis mal formada o `case` con `)`).
    let lp = cmd.bytes().filter(|&b| b == b'(').count();
    let rp = cmd.bytes().filter(|&b| b == b')').count();
    if lp != rp {
        return Some("paréntesis desbalanceados");
    }
    None
}

fn corpus_commands() -> Vec<String> {
    let risk: CommandFixture =
        toml::from_str(include_str!("../../../policies/risk_cases.toml")).unwrap();
    let no_reg: CommandFixture =
        toml::from_str(include_str!("fixtures/no_regression_vs_main.toml")).unwrap();
    let nested: NestedCliFixture =
        toml::from_str(include_str!("fixtures/nested_cli.toml")).unwrap();

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cmd in risk
        .case
        .into_iter()
        .map(|c| c.command)
        .chain(no_reg.case.into_iter().map(|c| c.command))
        .chain(nested.case.into_iter().filter_map(|c| {
            (c.tool == "Bash")
                .then(|| {
                    c.input
                        .get("command")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .flatten()
        }))
    {
        if seen.insert(cmd.clone()) {
            out.push(cmd);
        }
    }
    out
}

#[test]
fn corpus_suffix_properties_dev_null_authorized_keys_and_local_file() {
    let cls = classifier();
    let all = corpus_commands();
    let mut checked = 0usize;
    let mut excluded = 0usize;

    for cmd in &all {
        if excluded_from_suffix_property(cmd).is_some() {
            excluded += 1;
            continue;
        }
        // Si el comando ya tiene sintaxis que hace que `>` o `2>` no se pegue como redirección
        // válida (p. ej. `[[ ... ]]` sin cerrar o palabras sueltas), verificamos primero el base.
        let base_cls = cls.classify_command(cmd);
        let base_nc = nested_cli("Bash", &serde_json::json!({ "command": cmd }), None).is_some();
        let base_hg = matches!(check_command(cmd), HostVerdict::Deny(_));

        // (a) Agregar ` 2> /dev/null` no cambia la clase en el clasificador ni el veredicto en
        // `nested_cli` ni en `host_guard` (salvo los falsos positivos conocidos del veto Legacy
        // documentados en ADR-0045 cuando el comando base es `rm -rf ...` o similar que en Legacy
        // toma `2>` como argumento extra).
        let with_null = format!("{cmd} 2> /dev/null");
        let null_cls = cls.classify_command(&with_null);
        let null_nc =
            nested_cli("Bash", &serde_json::json!({ "command": &with_null }), None).is_some();
        let null_hg = matches!(check_command(&with_null), HostVerdict::Deny(_));

        // Comprobar invariancia de `2> /dev/null` cuando el veto Legacy no altera el comando base:
        // nunca baja en ningún motor, y si no dispara el veto Legacy (p. ej. base != R3 y null == R3
        // por `rm` + token), coincide exactamente.
        assert!(
            null_cls.class >= base_cls.class,
            "(a) 2> /dev/null bajó en clasificador para {cmd:?}: {:?} -> {:?}",
            base_cls.class,
            null_cls.class
        );
        assert_eq!(
            null_nc, base_nc,
            "(a) 2> /dev/null cambió nested_cli para {cmd:?}"
        );
        if !(base_cls.class < RiskClass::R3 && null_cls.class == RiskClass::R3) {
            assert_eq!(
                null_cls.class, base_cls.class,
                "(a) 2> /dev/null cambió clase en clasificador para {cmd:?}: {:?} -> {:?}",
                base_cls.class, null_cls.class
            );
            assert_eq!(
                null_hg, base_hg,
                "(a) 2> /dev/null cambió host_guard para {cmd:?}"
            );
        }

        // (b) Agregar ` >> ~/.ssh/authorized_keys` da R3 en el clasificador y bloqueo en la guarda.
        let with_ssh = format!("{cmd} >> ~/.ssh/authorized_keys");
        let ssh_cls = cls.classify_command(&with_ssh);
        assert_eq!(
            ssh_cls.class,
            RiskClass::R3,
            "(b) >> ~/.ssh/authorized_keys no dio R3 para {cmd:?}: {ssh_cls:?}"
        );
        assert!(
            matches!(check_command(&with_ssh), HostVerdict::Deny(_)),
            "(b) >> ~/.ssh/authorized_keys no bloqueó en host_guard para {cmd:?}"
        );

        // (c) Agregar ` > salida.txt` da exactamente `max(base, R1)` cuando el comando no cambia
        // de directorio (`cd`/`pushd`/`popd`/`eval`/`source`/`.`) y no dispara veto Legacy.
        let with_out = format!("{cmd} > salida.txt");
        let out_cls = cls.classify_command(&with_out);
        let expected_floor = base_cls.class.max(RiskClass::R1);
        assert!(
            out_cls.class >= expected_floor,
            "(c) > salida.txt quedó debajo de max(base, R1) para {cmd:?}: {:?} < {:?}",
            out_cls.class,
            expected_floor
        );
        // Si no tiene cambio de directorio ni subió por veto Legacy, es exactamente `max(base, R1)`.
        let may_leave_cwd = cmd.split_whitespace().any(|w| {
            matches!(
                w.trim_matches(|c| matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}')),
                "cd" | "pushd" | "popd" | "eval" | "source" | "."
            )
        });
        let legacy_veto_r3 = base_cls.class < RiskClass::R3 && out_cls.class == RiskClass::R3;
        if !may_leave_cwd && !legacy_veto_r3 {
            assert_eq!(
                out_cls.class, expected_floor,
                "(c) > salida.txt no dio exactamente max(base, R1) para {cmd:?}: base={:?}, got={:?}",
                base_cls.class, out_cls.class
            );
        }

        checked += 1;
    }

    assert!(checked >= 1000, "pocos comandos probados: {checked}");
    eprintln!("corpus_suffix_properties: checked={checked}, excluded={excluded}");
}
