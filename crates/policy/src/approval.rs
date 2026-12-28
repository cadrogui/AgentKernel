//! Datos deterministas del pedido de aprobación (E6-S3, E7-S2, ADR-0047): qué recurso tiene que
//! tipear el humano para aprobar una destrucción de datos. Puro: sin IO ni reloj.

use crate::{Classification, RiskReason, rules, shell};

/// Largo máximo del texto de confirmación (la base acota a 300 caracteres).
pub const MAX_CONFIRM_CHARS: usize = 300;

fn destruction_targets(command: &str, mode: shell::LexMode) -> Option<Vec<String>> {
    let parsed = shell::parse_with_mode(command, mode);
    if parsed.truncated {
        return None;
    }
    let mut dir_ctx = rules::ClassifyCtx::new_with_mode(command.len(), mode);
    let norms: Vec<rules::EnvSplitReadings> = parsed
        .commands
        .iter()
        .map(|cmd| rules::normalize_env_split_readings(&cmd.words, true, mode))
        .collect();
    let level_dir_state = rules::dir_state_for_commands(&parsed.commands, &norms, &mut dir_ctx);
    let mut ctx = rules::ClassifyCtx::new_with_mode(command.len(), mode);
    let mut rf_ctx = rules::ClassifyCtx::new_with_mode(command.len(), mode);
    Some(ctx.with_dir_state(level_dir_state, |ctx| {
        rf_ctx.with_dir_state(level_dir_state, |rf_ctx| {
            let mut targets = Vec::new();
            for cmd in &parsed.commands {
                let c = rules::classify_command_ctx_with_assigns(
                    &cmd.words,
                    &cmd.words_assign_kind,
                    &cmd.words_quoted,
                    &cmd.redirects,
                    ctx,
                );
                if c.reason == RiskReason::DataDestruction {
                    targets
                        .push(resource_of_command(&c.subject).unwrap_or_else(|| c.subject.clone()));
                }
                for rf_target in rules::redirect_destruction_targets_for_cmd(cmd, rf_ctx) {
                    if !targets.iter().any(|t| t == &rf_target) {
                        targets.push(rf_target);
                    }
                }
            }
            targets
        })
    }))
}

/// El texto que hay que tipear para aprobar, solo si la acción destruye datos: el recurso
/// (`-target` de terraform, `<tipo>/<nombre>` de `kubectl delete`, un `s3://...`, la ruta de una
/// herramienta de archivo) o, si no se puede identificar, el comando normalizado completo.
///
/// En un comando compuesto cuenta toda parte que destruya datos, aunque la clasificación del
/// conjunto haya quedado con otro motivo R3 (QA de E6-S3: `aws iam … && kubectl delete
/// namespace prod` es `iam` por ser la primera parte, y la destrucción no puede saltarse la
/// confirmación tipeada). En `Bash`, une las partes de la lectura heredada (en su orden) con las
/// de la lectura nueva que no estén contenidas en ninguna de las heredadas.
pub fn confirmation_target(
    tool: &str,
    input: &serde_json::Value,
    class: &Classification,
) -> Option<String> {
    let parts: Vec<String> = match (tool, input.get("command")) {
        ("Bash", Some(serde_json::Value::String(command))) => {
            let new_parts = destruction_targets(command, shell::LexMode::New)?;
            if shell::is_legacy_equivalent(command) {
                new_parts
            } else if let Some(mut legacy_parts) =
                destruction_targets(command, shell::LexMode::Legacy)
            {
                for part in new_parts {
                    if !legacy_parts.iter().any(|leg| leg.contains(part.as_str())) {
                        legacy_parts.push(part);
                    }
                }
                legacy_parts
            } else {
                new_parts
            }
        }
        _ => Vec::new(),
    };
    if class.reason != RiskReason::DataDestruction && parts.is_empty() {
        return None;
    }
    let target = match tool {
        "Bash" if !parts.is_empty() => Some(parts.join(" ")),
        "Bash" => resource_of_command(&class.subject),
        _ => input
            .get("file_path")
            .or_else(|| input.get("path"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    };
    let text = target
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| class.subject.clone());
    let text = text.trim();
    (!text.is_empty()).then(|| text.chars().take(MAX_CONFIRM_CHARS).collect())
}

fn unquote(word: &str) -> &str {
    word.trim_matches(|c| c == '\'' || c == '"')
}

fn resource_of_command(command: &str) -> Option<String> {
    let words: Vec<&str> = command.split_whitespace().map(unquote).collect();
    // terraform destroy/apply -destroy -target=<recurso> o -target <recurso>.
    let targets: Vec<&str> = words
        .iter()
        .enumerate()
        .filter_map(|(i, w)| {
            let flag = w.trim_start_matches('-');
            if let Some(value) = flag.strip_prefix("target=") {
                Some(value)
            } else if flag == "target" && w.starts_with('-') {
                words.get(i + 1).copied()
            } else {
                None
            }
        })
        .filter(|t| !t.is_empty())
        .collect();
    if !targets.is_empty() {
        return Some(targets.join(" "));
    }
    // kubectl delete <tipo> <nombre> → <tipo>/<nombre>.
    if let Some(pos) = words.iter().position(|w| *w == "delete")
        && words.first().is_some_and(|w| w.ends_with("kubectl"))
    {
        let rest: Vec<&str> = words[pos + 1..]
            .iter()
            .copied()
            .filter(|w| !w.starts_with('-'))
            .collect();
        return match rest.as_slice() {
            [kind, name, ..] if !kind.contains('/') => Some(format!("{kind}/{name}")),
            [one, ..] => Some((*one).to_owned()),
            [] => None,
        };
    }
    // Un recurso con esquema explícito (s3://bucket, gs://...).
    words
        .iter()
        .find(|w| w.contains("://"))
        .map(|w| (*w).to_owned())
}

#[cfg(test)]
mod tests {
    use ak_domain::RiskClass;
    use serde_json::json;

    use super::*;

    fn class(reason: RiskReason, subject: &str) -> Classification {
        Classification::new(RiskClass::R3, reason, subject)
    }

    // Solo texto: nada de esto se ejecuta (L-078).
    #[test]
    fn data_destruction_asks_for_the_resource() {
        let cases = [
            (
                "terraform destroy -target=aws_db_instance.orders -auto-approve",
                "aws_db_instance.orders",
            ),
            (
                "terraform destroy -target aws_s3_bucket.logs",
                "aws_s3_bucket.logs",
            ),
            ("kubectl delete namespace prod", "namespace/prod"),
            ("kubectl delete pvc/data-0 -n db", "pvc/data-0"),
            ("aws s3 rb s3://ak-backups --force", "s3://ak-backups"),
            (
                "terraform destroy -auto-approve",
                "terraform destroy -auto-approve",
            ),
        ];
        for (command, expected) in cases {
            let c = class(RiskReason::DataDestruction, command);
            assert_eq!(
                confirmation_target("Bash", &json!({ "command": command }), &c).as_deref(),
                Some(expected),
                "{command}"
            );
        }
    }

    /// QA de E6-S3: la destrucción escondida detrás de otra parte R3 también pide el recurso.
    #[test]
    fn qa_a_destruction_inside_a_compound_command_asks_for_the_resource() {
        let iam = "aws iam create-policy --policy-name ak";
        let destroy = "kubectl delete namespace prod";
        for command in [format!("{iam} && {destroy}"), format!("{destroy} ; {iam}")] {
            let c = crate::Classifier::classify_text(&command);
            assert_eq!(
                confirmation_target("Bash", &json!({ "command": command }), &c).as_deref(),
                Some("namespace/prod"),
                "{command}"
            );
        }
        let c = crate::Classifier::classify_text(iam);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": iam }), &c),
            None
        );
    }

    #[test]
    fn other_reasons_need_no_typed_confirmation() {
        let c = class(RiskReason::Iam, "aws iam create-policy --policy-name x");
        assert_eq!(confirmation_target("Bash", &json!({}), &c), None);
        let w = class(RiskReason::DataDestruction, "/workspace/db.sqlite");
        assert_eq!(
            confirmation_target("Write", &json!({ "file_path": "/workspace/db.sqlite" }), &w)
                .as_deref(),
            Some("/workspace/db.sqlite")
        );
        let long = "x".repeat(400);
        let l = class(RiskReason::DataDestruction, &long);
        assert_eq!(
            confirmation_target("Bash", &json!({}), &l).unwrap().len(),
            MAX_CONFIRM_CHARS
        );
    }

    #[test]
    fn truncated_lexer_returns_no_typed_confirmation() {
        let deep = format!(
            "{}kubectl delete namespace prod{}",
            "$(".repeat(shell::MAX_DEPTH + 1),
            ")".repeat(shell::MAX_DEPTH + 1)
        );
        let c = crate::Classifier::classify_text(&deep);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": deep }), &c),
            None
        );
    }

    /// T-22c-2a ronda 5: `confirmation_target` une las partes destructivas de la lectura heredada
    /// (en su orden) con las nuevas que no estén contenidas en ninguna de las heredadas.
    #[test]
    fn r5_confirmation_target_merges_legacy_and_new_readings() {
        let two_ns = "kubectl delete ns staging && echo \"${a:-don't}\" \"${b#'\"'}\" \\'; kubectl delete ns prod";
        let c = crate::Classifier::classify_text(two_ns);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": two_ns }), &c).as_deref(),
            Some("ns/staging ns/prod"),
            "{two_ns}"
        );

        let iam_and_ns = "aws iam create-policy --policy-name x --policy-document file://p.json && echo \"${a:-don't}\" \"${b#'\"'}\" \\'; kubectl delete namespace prod";
        let c = crate::Classifier::classify_text(iam_and_ns);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": iam_and_ns }), &c).as_deref(),
            Some("namespace/prod"),
            "{iam_and_ns}"
        );

        // `rm -rf /var/data > /dev/null 2>&1` es DataDestruction en las dos lecturas; el texto
        // coincide exactamente con el de la lectura heredada (en `main`, `&` parte antes de `1`)
        // sin repetir `rm -rf /var/data`.
        let redirected = "rm -rf /var/data > /dev/null 2>&1";
        let legacy_only = destruction_targets(redirected, shell::LexMode::Legacy)
            .unwrap()
            .join(" ");
        assert_eq!(legacy_only, "rm -rf /var/data > /dev/null 2>");
        let c = crate::Classifier::classify_text(redirected);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": redirected }), &c).as_deref(),
            Some(legacy_only.as_str()),
            "{redirected}"
        );

        let for_only_new = "for x do kubectl delete ns prod; done";
        let c = crate::Classifier::classify_text(for_only_new);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": for_only_new }), &c).as_deref(),
            Some("ns/prod"),
            "{for_only_new}"
        );
    }

    /// T-22c-2b-3b-2 D4: `redirect_destruction_targets_for_cmd` usa un presupuesto separado para
    /// no agotar `ClassifyCtx` y perder un objetivo posterior en `LexMode::New`.
    #[test]
    fn d4_redirect_destruction_targets_uses_separate_budget() {
        let evals = "eval ".repeat(10);
        let payload = "a".repeat(4000);
        let command = format!(
            "aws iam create-policy --policy-name ak; {evals}'echo {payload}'; for x do kubectl delete ns prod; done"
        );
        let c = crate::Classifier::classify_text(&command);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": command }), &c).as_deref(),
            Some("ns/prod"),
            "no debe perder ns/prod por agotar presupuesto en redirect_destruction_targets_for_cmd"
        );
    }

    /// T-22c-2b-3b-2 E3: `dir_state_for_commands` usa su propio `ClassifyCtx` para que la
    /// segunda pasada por `can_reach_root` (`cd /`) sobre un `eval` > 64 KiB no agote el
    /// presupuesto de `classify_command_ctx` ni pierda el objetivo posterior.
    #[test]
    fn e3_dir_state_for_commands_uses_separate_budget() {
        let evals = "eval ".repeat(5);
        let payload = "a".repeat(70_000);
        let command = format!(
            "aws iam create-policy --policy-name ak; {evals}'echo {payload}'; cd /; for x do kubectl delete ns prod; done"
        );
        let c = crate::Classifier::classify_text(&command);
        assert_eq!(
            confirmation_target("Bash", &json!({ "command": command }), &c).as_deref(),
            Some("ns/prod"),
            "E3: no debe perder ns/prod por agotar presupuesto en dir_state_for_commands"
        );
    }
}
