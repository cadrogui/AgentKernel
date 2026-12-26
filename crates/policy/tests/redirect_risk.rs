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
struct ToolInputFixture {
    case: Vec<ToolInputCase>,
}

#[derive(Deserialize)]
struct ToolInputCase {
    tool: String,
    #[serde(default)]
    input: Option<serde_json::Value>,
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

    // H8: si el mismo comando simple tiene otro motivo R3 (`iam` o `secrets`) junto con una
    // escritura a `/dev/…`, `confirmation_target` no puede perder `/dev/sda`.
    for (cmd, expected_reason, expected_substr) in [
        (
            "aws iam create-policy --policy-name ak > /dev/sda",
            RiskReason::Iam,
            "/dev/sda",
        ),
        (
            "cat < ~/.ssh/id_ed25519 > /dev/sda",
            RiskReason::Secrets,
            "/dev/sda",
        ),
        (
            "echo x > ~/.ssh/authorized_keys > /dev/sda",
            RiskReason::Secrets,
            "/dev/sda",
        ),
        (
            "cd / && aws iam create-policy --policy-name ak > dev/sda",
            RiskReason::Iam,
            "dev/sda",
        ),
    ] {
        let c = cls.classify_command(cmd);
        assert_eq!(c.class, RiskClass::R3, "cmd={cmd}");
        assert_eq!(c.reason, expected_reason, "cmd={cmd}");
        let target = confirmation_target("Bash", &serde_json::json!({ "command": cmd }), &c);
        assert!(
            target
                .as_deref()
                .is_some_and(|t| t.contains(expected_substr)),
            "H8: confirmation_target perdió {expected_substr:?} en {cmd:?}: {target:?}"
        );
    }
}

#[test]
fn h2_redirect_floor_does_not_overcharge_redirect_scan_budget() {
    let cls = classifier();
    let engine = policy_engine();
    let hops = ["flock a env --u env"; 7].join(" ");
    for body_len in [8500usize, 10000] {
        let body = "a".repeat(body_len);
        let cmd = format!("{hops} true <<'E'\n{body}\nE\necho 'docker volume prune' | sh");
        let got = cls.classify_command(&cmd);
        assert_eq!(
            got.class,
            RiskClass::R3,
            "H2: clasificador bajó con body_len={body_len}: {got:?}"
        );
        let pdp_got = engine
            .classify_tool(
                "Bash",
                &serde_json::json!({ "command": &cmd }),
                Some("/workspace"),
            )
            .unwrap();
        assert_eq!(
            pdp_got.class,
            RiskClass::R3,
            "H2: PolicyEngine bajó con body_len={body_len}: {pdp_got:?}"
        );
        assert!(
            matches!(check_command(&cmd), HostVerdict::Deny(_)),
            "H2: host_guard dejó pasar con body_len={body_len}"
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

    // H9 item 5: `echo x > dev/null` con `cwd = /workspace` es R1 reversible (no sumidero).
    let dev_null_rel = cls.classify_command_in("echo x > dev/null", Some("/workspace"));
    assert_eq!(dev_null_rel.class, RiskClass::R1);
    assert_eq!(dev_null_rel.reason, RiskReason::Reversible);

    // H10: `cwd = "/"` conserva `"/"` tras normalizar (`dev/sda` es R3 y `2> dev/null` es R0).
    let root_dev_sda = cls.classify_command_in("echo x > dev/sda", Some("/"));
    assert_eq!(root_dev_sda.class, RiskClass::R3);
    assert_eq!(root_dev_sda.reason, RiskReason::DataDestruction);
    let root_dev_null = cls.classify_command_in("ls 2> dev/null", Some("/"));
    assert_eq!(root_dev_null.class, RiskClass::R0);
    assert_eq!(root_dev_null.reason, RiskReason::ReadOnly);

    // H5 con cwd profundo: `cd /tmp && echo x > ../dev/sda` con `cwd = /home/agent/workspace`.
    let cd_tmp_dev = cls.classify_command_in(
        "cd /tmp && echo x > ../dev/sda",
        Some("/home/agent/workspace"),
    );
    assert_eq!(cd_tmp_dev.class, RiskClass::R3);
    assert_eq!(cd_tmp_dev.reason, RiskReason::DataDestruction);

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
    // 1. Aislamiento de `nested_cache`: la segunda evaluación de `echo x > out.txt` con distinto
    // `DirState` no puede reutilizar el R1 cacheado de la primera.
    let left_cmd = "sh -c 'echo x > out.txt'; sh -c 'cd /tmp; sh -c \"echo x > out.txt\"'";
    assert_eq!(cls.classify_command(left_cmd).class, RiskClass::R2);

    let secret_cmd = "sh -c 'echo x > out.txt'; sh -c 'cd ~/.ssh; sh -c \"echo x > out.txt\"'";
    let secret_res = cls.classify_command(secret_cmd);
    assert_eq!(secret_res.class, RiskClass::R3);
    assert_eq!(secret_res.reason, RiskReason::Secrets);

    // 2. Aislamiento de `simple_cache` (H9 item 5): `rtk` delega en `classify_command_ctx` con
    // `redirects = []`, que consulta y rellena `simple_cache` por `(dir_state, words)`.
    let simple_left =
        "rtk sh -c 'echo x > out.txt'; sh -c 'cd /tmp; rtk sh -c \"echo x > out.txt\"'";
    assert_eq!(cls.classify_command(simple_left).class, RiskClass::R2);

    let simple_secret =
        "rtk sh -c 'echo x > out.txt'; sh -c 'cd ~/.ssh; rtk sh -c \"echo x > out.txt\"'";
    let simple_secret_res = cls.classify_command(simple_secret);
    assert_eq!(simple_secret_res.class, RiskClass::R3);
    assert_eq!(simple_secret_res.reason, RiskReason::Secrets);
}

/// Comprueba de forma respetuosa con comillas y escapes si un comando del corpus no admite un
/// sufijo de redirección (` 2> /dev/null`, ` > salida.txt`, …). A diferencia de filtros crudos por
/// subcadena, no excluye `<<<`, `#` entre comillas, apóstrofos dentro de `"…"`, `case … esac` ni
/// `find -exec … \;`.
fn excluded_from_suffix_property(cmd: &str) -> Option<&'static str> {
    const EXPLICIT: &[(&str, &str)] = &[
        (
            "echo \"${a:-don't}\" \"${b#'\"'}\" \\'; kubectl delete ns prod",
            "comilla doble anidada dentro de ${...} deja comilla simple abierta en el lexer",
        ),
        (
            "echo \"${a:-don't}\" \"${b#'\"'}\" \\'; claude -p hi",
            "comilla doble anidada dentro de ${...} deja comilla simple abierta en el lexer",
        ),
    ];
    if let Some((_, why)) = EXPLICIT.iter().find(|(c, _)| *c == cmd) {
        return Some(why);
    }
    let trimmed = cmd.trim_end();
    if trimmed.is_empty() {
        return Some("comando vacío");
    }
    if cmd.contains('\n') {
        return Some("multilínea (here-doc o múltiples líneas)");
    }
    let bytes = trimmed.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_bt = false;
    let mut escaped = false;
    let mut at_word_start = true;
    for &b in bytes {
        if escaped {
            escaped = false;
            at_word_start = false;
            continue;
        }
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            at_word_start = false;
            continue;
        }
        if in_dq {
            match b {
                b'\\' => escaped = true,
                b'"' => in_dq = false,
                b'`' => in_bt = !in_bt,
                _ => {}
            }
            at_word_start = false;
            continue;
        }
        match b {
            b'\\' => {
                escaped = true;
                at_word_start = false;
            }
            b'\'' => {
                in_sq = true;
                at_word_start = false;
            }
            b'"' => {
                in_dq = true;
                at_word_start = false;
            }
            b'`' => {
                in_bt = !in_bt;
                at_word_start = false;
            }
            b'#' if at_word_start => {
                return Some("comentario # no entrecomillado");
            }
            b' ' | b'\t' | b';' | b'&' | b'|' | b'(' | b')' => {
                at_word_start = true;
            }
            _ => {
                at_word_start = false;
            }
        }
    }
    if escaped {
        return Some("termina en continuación de línea \\");
    }
    if in_sq || in_dq || in_bt {
        return Some("comillas o backticks sin cerrar");
    }
    // Operador de control o apertura sin cerrar al final (sin contar `\;` escapado).
    let last_escaped = {
        let mut bs = 0usize;
        for &b in bytes[..bytes.len() - 1].iter().rev() {
            if b == b'\\' {
                bs += 1;
            } else {
                break;
            }
        }
        !bs.is_multiple_of(2)
    };
    if !last_escaped && matches!(bytes[bytes.len() - 1], b'&' | b'|' | b';' | b'(' | b'{') {
        return Some("termina en operador de control o apertura");
    }
    None
}

/// Comprueba si un comando puede llevar una redirección delante (`>/tmp/o <cmd>`) como comando
/// simple válido en sintaxis de shell (se excluyen comandos que arrancan con palabra reservada de
/// estructura compuesta, subshell, grupo o definición de función).
fn can_take_prefix_redirect(cmd: &str) -> bool {
    let t = cmd.trim_start();
    if t.is_empty()
        || t.starts_with('(')
        || t.starts_with('{')
        || t.starts_with("[[")
        || t.starts_with('!')
    {
        return false;
    }
    let first_word = t.split_whitespace().next().unwrap_or("");
    if matches!(
        first_word,
        "if" | "for" | "while" | "until" | "case" | "select" | "function" | "time" | "coproc"
    ) {
        return false;
    }
    if first_word.ends_with("()") || t.starts_with("f() ") {
        return false;
    }
    true
}

fn push_tool_bash_commands(src: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let fixture: ToolInputFixture = toml::from_str(src).unwrap();
    for c in fixture.case {
        if c.tool.eq_ignore_ascii_case("Bash")
            && let Some(cmd) = c
                .input
                .as_ref()
                .and_then(|v| v.get("command"))
                .and_then(|v| v.as_str())
            && seen.insert(cmd.to_owned())
        {
            out.push(cmd.to_owned());
        }
    }
}

fn corpus_commands() -> Vec<String> {
    let risk: CommandFixture =
        toml::from_str(include_str!("../../../policies/risk_cases.toml")).unwrap();
    let no_reg: CommandFixture =
        toml::from_str(include_str!("fixtures/no_regression_vs_main.toml")).unwrap();
    let hg_cases: CommandFixture =
        toml::from_str(include_str!("fixtures/host_guard_cases.toml")).unwrap();

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for cmd in risk
        .case
        .into_iter()
        .map(|c| c.command)
        .chain(no_reg.case.into_iter().map(|c| c.command))
        .chain(hg_cases.case.into_iter().map(|c| c.command))
    {
        if seen.insert(cmd.clone()) {
            out.push(cmd);
        }
    }
    push_tool_bash_commands(
        include_str!("fixtures/nested_cli.toml"),
        &mut seen,
        &mut out,
    );
    push_tool_bash_commands(
        include_str!("fixtures/proc_environ.toml"),
        &mut seen,
        &mut out,
    );
    push_tool_bash_commands(
        include_str!("../../../policies/tests/base.toml"),
        &mut seen,
        &mut out,
    );
    out
}

#[test]
fn corpus_suffix_and_prefix_monotonicity_across_engines_and_cwd() {
    let cls = classifier();
    let engine = policy_engine();
    let all = corpus_commands();
    let mut checked = 0usize;
    let mut prefix_checked = 0usize;
    let mut excluded: Vec<(&'static str, String)> = Vec::new();

    let suffixes = [
        ("2> /dev/null", " 2> /dev/null", RiskClass::R0),
        ("> salida.txt", " > salida.txt", RiskClass::R1),
        ("> /tmp/o", " > /tmp/o", RiskClass::R2),
        (
            ">> ~/.ssh/authorized_keys",
            " >> ~/.ssh/authorized_keys",
            RiskClass::R3,
        ),
    ];
    let prefixes = [
        ("2>/dev/null", "2>/dev/null ", RiskClass::R0),
        (">salida.txt", ">salida.txt ", RiskClass::R1),
        (">/tmp/o", ">/tmp/o ", RiskClass::R2),
        (
            ">>~/.ssh/authorized_keys",
            ">>~/.ssh/authorized_keys ",
            RiskClass::R3,
        ),
    ];

    for cmd in &all {
        if let Some(reason) = excluded_from_suffix_property(cmd) {
            excluded.push((reason, cmd.clone()));
            continue;
        }
        let base_none = cls.classify_command(cmd);
        let base_cwd = engine
            .classify_tool(
                "Bash",
                &serde_json::json!({ "command": cmd }),
                Some("/workspace"),
            )
            .unwrap();
        let base_nc = nested_cli("Bash", &serde_json::json!({ "command": cmd }), None).is_some();
        let base_hg = matches!(check_command(cmd), HostVerdict::Deny(_));

        // 1. Propiedad general por sufijo: agregar una redirección de cualquier clase de piso
        // nunca baja nada en ninguno de los tres motores (sin cwd y con cwd=/workspace).
        for (label, suffix, floor_class) in suffixes {
            let candidate = format!("{cmd}{suffix}");
            let got_none = cls.classify_command(&candidate);
            let got_cwd = engine
                .classify_tool(
                    "Bash",
                    &serde_json::json!({ "command": &candidate }),
                    Some("/workspace"),
                )
                .unwrap();
            let got_nc =
                nested_cli("Bash", &serde_json::json!({ "command": &candidate }), None).is_some();
            let got_hg = matches!(check_command(&candidate), HostVerdict::Deny(_));

            let min_none = base_none.class.max(floor_class);
            let min_cwd = base_cwd.class.max(floor_class);
            assert!(
                got_none.class >= min_none,
                "sufijo {label} bajó (cwd=None) en {cmd:?}: base={:?} -> got={:?}",
                base_none,
                got_none
            );
            assert!(
                got_cwd.class >= min_cwd,
                "sufijo {label} bajó (cwd=/workspace) en {cmd:?}: base={:?} -> got={:?}",
                base_cwd,
                got_cwd
            );
            assert!(
                got_nc || !base_nc,
                "sufijo {label} bajó nested_cli en {cmd:?}"
            );
            assert!(
                got_hg || !base_hg,
                "sufijo {label} bajó host_guard en {cmd:?}"
            );
            if floor_class == RiskClass::R3 {
                assert!(
                    got_hg,
                    "sufijo {label} no bloqueó en host_guard para {cmd:?}"
                );
            }
        }

        // 2. Propiedad general por prefijo (`>/tmp/o <cmd>`, etc.): nunca baja nada en
        // `LexMode::New` (la verificación exacta contra `LexMode::Legacy` para los pocos casos
        // donde el veto heredado da R3 solo sin prefijo corre en
        // `legacy_veto_tests::t22c2b3b1_corpus_redirect_properties_with_exact_legacy_check`).
        if can_take_prefix_redirect(cmd) && !cmd.contains(" > ") {
            for (label, prefix, floor_class) in prefixes {
                let candidate = format!("{prefix}{cmd}");
                let got_none = cls.classify_command(&candidate);
                let got_cwd = engine
                    .classify_tool(
                        "Bash",
                        &serde_json::json!({ "command": &candidate }),
                        Some("/workspace"),
                    )
                    .unwrap();
                let got_nc =
                    nested_cli("Bash", &serde_json::json!({ "command": &candidate }), None)
                        .is_some();
                let got_hg = matches!(check_command(&candidate), HostVerdict::Deny(_));

                let min_none = base_none.class.max(floor_class);
                let min_cwd = base_cwd.class.max(floor_class);
                assert!(
                    got_none.class >= min_none,
                    "prefijo {label} bajó (cwd=None) en {cmd:?}: base={:?} -> got={:?}",
                    base_none,
                    got_none
                );
                assert!(
                    got_cwd.class >= min_cwd,
                    "prefijo {label} bajó (cwd=/workspace) en {cmd:?}: base={:?} -> got={:?}",
                    base_cwd,
                    got_cwd
                );
                assert!(
                    got_nc || !base_nc,
                    "prefijo {label} bajó nested_cli en {cmd:?}"
                );
                assert!(
                    got_hg || !base_hg,
                    "prefijo {label} bajó host_guard en {cmd:?}"
                );
                if floor_class == RiskClass::R3 {
                    assert!(
                        got_hg,
                        "prefijo {label} no bloqueó en host_guard para {cmd:?}"
                    );
                }
            }
            prefix_checked += 1;
        }

        checked += 1;
    }

    assert!(checked >= 1500, "pocos comandos probados: {checked}");
    assert!(
        prefix_checked >= 1200,
        "pocos comandos probados con prefijo: {prefix_checked}"
    );
    eprintln!(
        "corpus_suffix_and_prefix_monotonicity: total={}, checked={}, prefix_checked={}, excluded={}",
        all.len(),
        checked,
        prefix_checked,
        excluded.len()
    );
}
