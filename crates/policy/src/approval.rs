//! Datos deterministas del pedido de aprobación (E6-S3, E7-S2, ADR-0047): qué recurso tiene que
//! tipear el humano para aprobar una destrucción de datos. Puro: sin IO ni reloj.

use crate::{Classification, RiskReason, rules, shell};

/// Largo máximo del texto de confirmación (la base acota a 300 caracteres).
pub const MAX_CONFIRM_CHARS: usize = 300;

/// El texto que hay que tipear para aprobar, solo si la acción destruye datos: el recurso
/// (`-target` de terraform, `<tipo>/<nombre>` de `kubectl delete`, un `s3://...`, la ruta de una
/// herramienta de archivo) o, si no se puede identificar, el comando normalizado completo.
///
/// En un comando compuesto cuenta toda parte que destruya datos, aunque la clasificación del
/// conjunto haya quedado con otro motivo R3 (QA de E6-S3: `aws iam … && kubectl delete
/// namespace prod` es `iam` por ser la primera parte, y la destrucción no puede saltarse la
/// confirmación tipeada).
pub fn confirmation_target(
    tool: &str,
    input: &serde_json::Value,
    class: &Classification,
) -> Option<String> {
    let destroyed: Vec<Classification> = match (tool, input.get("command")) {
        ("Bash", Some(serde_json::Value::String(command))) => {
            // A.4: si la clase final salió del veto heredado, el texto a tipear sale de los
            // comandos de la lectura heredada.
            let (_, mode) = crate::Classifier::classify_text_with_origin(command);
            let mut ctx = rules::ClassifyCtx::new_with_mode(command.len(), mode);
            let parsed = shell::parse_with_mode(command, mode);
            if parsed.truncated {
                return None;
            }
            parsed
                .commands
                .iter()
                .map(|cmd| rules::classify_command_ctx(&cmd.words, &cmd.redirects, &mut ctx))
                .filter(|c| c.reason == RiskReason::DataDestruction)
                .collect()
        }
        _ => Vec::new(),
    };
    if class.reason != RiskReason::DataDestruction && destroyed.is_empty() {
        return None;
    }
    let target = match tool {
        "Bash" if !destroyed.is_empty() => {
            let parts: Vec<String> = destroyed
                .iter()
                .map(|c| resource_of_command(&c.subject).unwrap_or_else(|| c.subject.clone()))
                .collect();
            Some(parts.join(" "))
        }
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
}
