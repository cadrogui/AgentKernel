//! Clasificación R3 por contenido real del PR (RH-17, ADR-0052).
//!
//! Evalúa tanto las rutas tocadas (incluidas las anteriores de renombrados) como las líneas
//! cambiadas del diff unificado de la forja. Falla cerrado a R3 si no se pudo listar la
//! totalidad de archivos o leer el diff completo dentro del tope. Nunca expone rutas ni
//! fragmentos del diff en el resultado (solo códigos estáticos para auditoría).

use ak_domain::RiskClass;

use crate::{RiskReason, TerraformConfig};

/// Resultado de clasificar el contenido real de un PR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrContentRisk {
    pub class: RiskClass,
    pub reason: RiskReason,
    /// Código estático seguro para auditoría (sin rutas ni texto del diff).
    pub detail: &'static str,
}

impl PrContentRisk {
    const fn new(class: RiskClass, reason: RiskReason, detail: &'static str) -> Self {
        Self {
            class,
            reason,
            detail,
        }
    }
}

/// Clasifica el riesgo del contenido real de un PR a partir de la lista de archivos y del diff
/// unificado entregados por la forja. Falla cerrado a `R3` cuando falta cualquiera de los dos.
pub(crate) fn classify_pr_content(
    terraform: &TerraformConfig,
    files: Option<&[String]>,
    diff: Option<&str>,
) -> PrContentRisk {
    let Some(files) = files else {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_files_truncated");
    };
    let Some(diff) = diff else {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_diff_unavailable");
    };
    if !files.is_empty() && diff.trim().is_empty() {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_diff_empty");
    }

    // 1. Rutas sensibles (secretos, CI/workflows, hooks, llaves, etc.) usando el mismo
    //    clasificador de escritura que el PEP.
    for path in files {
        let c = crate::tools::classify_write("Write", Some(path), Some("/work/repo"));
        if c.class == RiskClass::R3 {
            return PrContentRisk::new(RiskClass::R3, c.reason, "pr_sensitive_path");
        }
    }

    // 2. Contenido del diff unificado (líneas agregadas y eliminadas).
    for line in diff.lines() {
        let (is_added, content) = if let Some(rest) = line.strip_prefix('+') {
            if line.starts_with("+++") {
                continue;
            }
            (true, rest)
        } else if let Some(rest) = line.strip_prefix('-') {
            if line.starts_with("---") {
                continue;
            }
            (false, rest)
        } else {
            continue;
        };

        if let Some(hit) = classify_diff_line(terraform, is_added, content) {
            return hit;
        }
    }

    PrContentRisk::new(RiskClass::R1, RiskReason::Reversible, "pr_content_clean")
}

fn classify_diff_line(
    terraform: &TerraformConfig,
    is_added: bool,
    content: &str,
) -> Option<PrContentRisk> {
    if has_private_key_header(content) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_private_key",
        ));
    }
    if has_secret_token(content) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_secret_token",
        ));
    }
    if let Some((is_resource, tf_type)) = extract_terraform_block_type(content) {
        let lower = tf_type.to_ascii_lowercase();
        if terraform
            .iam_prefixes
            .iter()
            .any(|p| lower.starts_with(p.as_str()))
        {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Iam,
                "pr_diff_terraform_iam",
            ));
        }
        if terraform
            .secret_prefixes
            .iter()
            .any(|p| lower.starts_with(p.as_str()))
        {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_diff_terraform_secret",
            ));
        }
        if !is_added && is_resource && terraform.stateful_resources.iter().any(|s| s == &lower) {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::DataDestruction,
                "pr_diff_terraform_stateful_delete",
            ));
        }
    }
    if let Some(kind) = extract_k8s_kind(content) {
        match kind {
            "ClusterRole" | "ClusterRoleBinding" | "Role" | "RoleBinding" => {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Iam,
                    "pr_diff_k8s_rbac",
                ));
            }
            "Secret" => {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Secrets,
                    "pr_diff_k8s_secret",
                ));
            }
            _ => {}
        }
    }
    if is_added && has_destructive_sql(content) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::DataDestruction,
            "pr_diff_destructive_sql",
        ));
    }
    None
}

fn has_private_key_header(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    (upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----"))
        || upper.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
}

fn has_secret_token(line: &str) -> bool {
    const PREFIXES: &[(&str, usize)] = &[
        ("ghp_", 12),
        ("gho_", 12),
        ("ghu_", 12),
        ("ghs_", 12),
        ("ghr_", 12),
        ("github_pat_", 16),
        ("sk-ant-", 16),
        ("sk-proj-", 16),
        ("xoxb-", 12),
        ("xoxp-", 12),
        ("xapp-", 12),
    ];
    for &(prefix, min_tail) in PREFIXES {
        let mut rest = line;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let tail_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if tail_len >= min_tail {
                return true;
            }
            rest = after;
        }
    }
    // AWS access key ID: AKIA + 16 caracteres [0-9A-Z] con frontera no alfanumérica.
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA" {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let body_ok = bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
            let after_ok = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
            if before_ok && body_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Extrae `(es_resource, tipo)` de una línea HCL tipo `resource "aws_iam_role" "x" {` o
/// `data "aws_secretsmanager_secret" "x" {`.
fn extract_terraform_block_type(line: &str) -> Option<(bool, &str)> {
    let trimmed = line.trim_start();
    let (is_resource, rest) = if let Some(r) = trimmed.strip_prefix("resource") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("data") {
        (false, r)
    } else {
        return None;
    };
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = rest.trim_start();
    let after_open = rest.strip_prefix('"')?;
    let end = after_open.find('"')?;
    let tf_type = &after_open[..end];
    if tf_type.is_empty() {
        return None;
    }
    Some((is_resource, tf_type))
}

/// Extrae el valor de `kind: <Kind>` en un manifiesto YAML de Kubernetes.
fn extract_k8s_kind(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("kind:")?;
    let value = rest.split('#').next()?.trim().trim_matches(['"', '\'']);
    (!value.is_empty()).then_some(value)
}

/// Detecta sentencias SQL destructivas (`DROP TABLE`, `DROP DATABASE`, `DROP SCHEMA`,
/// `TRUNCATE TABLE`) ignorando comentarios `--`.
fn has_destructive_sql(line: &str) -> bool {
    let code = line.split("--").next().unwrap_or(line);
    let tokens: Vec<String> = code
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    tokens.windows(2).any(|w| {
        matches!(
            (w[0].as_str(), w[1].as_str()),
            ("DROP", "TABLE" | "DATABASE" | "SCHEMA") | ("TRUNCATE", "TABLE")
        )
    })
}
