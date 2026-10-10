//! Riesgo de las herramientas de archivo de Claude Code por su ruta (QA de E6-S2, D1/D2).
//! Ante la duda, hacia arriba: lo que no se puede probar dentro del workspace es R2 y las rutas
//! de credenciales son R3 `secrets`, para leer y para escribir.

use ak_domain::RiskClass;

use crate::{Classification, RiskReason};

/// Nombre canónico de las tools conocidas, sin distinguir mayúsculas (D4).
pub fn canonical_tool(tool: &str) -> String {
    const KNOWN: [&str; 9] = [
        "Bash",
        "Read",
        "Glob",
        "Grep",
        "LS",
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
    ];
    let tool = tool.trim();
    KNOWN
        .iter()
        .find(|k| k.eq_ignore_ascii_case(tool))
        .map_or_else(|| tool.to_owned(), |k| (*k).to_owned())
}

/// Entorno normalizado contra una lista cerrada; lo desconocido es `prod` (D3).
pub fn canonical_env(env: &str) -> &'static str {
    match env.trim().to_ascii_lowercase().as_str() {
        "dev" => "dev",
        "staging" => "staging",
        _ => "prod",
    }
}

/// Ruta resuelta lexicamente contra `cwd`, si queda dentro de él y la parte relativa al cwd
/// (la ruta completa si está fuera). Sin `cwd`, una ruta absoluta o con `~` está fuera.
fn resolve(path: &str, cwd: Option<&str>) -> (String, bool, String) {
    let path = path.trim();
    if path.starts_with('~') {
        let lower = path.to_ascii_lowercase();
        return (lower.clone(), false, lower);
    }
    let cwd = cwd
        .map(|c| c.trim_end_matches('/'))
        .filter(|c| c.starts_with('/'));
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", cwd.unwrap_or(""))
    };
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped = false;
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => escaped |= parts.pop().is_none(),
            p => parts.push(p),
        }
    }
    let full = format!("/{}", parts.join("/"));
    let inside = !escaped
        && match cwd {
            Some(c) => full == c || full.starts_with(&format!("{c}/")),
            None => !path.starts_with('/') && !path.split('/').any(|p| p == ".."),
        };
    let rel = match cwd {
        Some(c) if inside => full[c.len()..].to_owned(),
        _ => full.clone(),
    };
    (full.to_ascii_lowercase(), inside, rel.to_ascii_lowercase())
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|p| !p.is_empty()).collect()
}

fn is_secret_path(path: &str) -> bool {
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    const DIRS: [&str; 6] = [".ssh", ".aws", ".kube", ".gnupg", ".azure", ".docker"];
    const NAMES: [&str; 8] = [
        ".env",
        ".netrc",
        ".pgpass",
        ".git-credentials",
        "credentials",
        "shadow",
        "gshadow",
        "sudoers",
    ];
    const EXTS: [&str; 6] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];
    parts
        .iter()
        .any(|p| DIRS.contains(p) || p.starts_with("gcloud"))
        || NAMES.contains(&name)
        || name.starts_with(".env.")
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
        || EXTS.iter().any(|e| name.ends_with(e))
}

fn is_ci_or_hook(path: &str) -> bool {
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    parts
        .windows(2)
        .any(|w| matches!(w, [".github", "workflows"] | [".git", "hooks"]))
        || parts.contains(&".githooks")
        || parts.contains(&".circleci")
        || name == ".gitlab-ci.yml"
        || name == "jenkinsfile"
}

fn is_sensitive_for_write(path: &str) -> bool {
    const DIRS: [&str; 5] = [".git", ".github", ".claude", "policies", ".config"];
    const RC: [&str; 9] = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".inputrc",
    ];
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    parts.first() == Some(&"etc") || parts.iter().any(|p| DIRS.contains(p)) || RC.contains(&name)
}

const CREDENTIAL_PATTERNS: [&str; 9] = [
    "akia",
    "asia",
    "private key",
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
];

/// Lectura (`Read`, `Glob`, `Grep`, `LS`). `targets` son las rutas o patrones que se van a mirar.
pub fn classify_read(
    targets: &[&str],
    grep_pattern: Option<&str>,
    cwd: Option<&str>,
) -> Classification {
    let mut outside = false;
    for target in targets {
        let (path, inside, rel) = resolve(target, cwd);
        if is_secret_path(if inside { &rel } else { &path })
            || is_secret_path(&target.to_ascii_lowercase())
        {
            return Classification::new(RiskClass::R3, RiskReason::Secrets, *target);
        }
        outside |= !inside;
    }
    if let Some(pattern) = grep_pattern {
        let pattern = pattern.to_ascii_lowercase();
        if outside && CREDENTIAL_PATTERNS.iter().any(|c| pattern.contains(c)) {
            return Classification::new(RiskClass::R3, RiskReason::Secrets, pattern);
        }
    }
    Classification::new(RiskClass::R0, RiskReason::ReadOnly, targets.join(" "))
}

/// Escritura (`Edit`, `MultiEdit`, `Write`, `NotebookEdit`) en `path`.
pub fn classify_write(tool: &str, path: Option<&str>, cwd: Option<&str>) -> Classification {
    let Some(raw) = path.filter(|p| !p.trim().is_empty()) else {
        return Classification::unknown(tool);
    };
    let (path, inside, rel) = resolve(raw, cwd);
    if is_secret_path(&rel) || is_secret_path(&path) && !inside || is_ci_or_hook(&rel) {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    if !inside || is_sensitive_for_write(&rel) {
        return Classification::unknown(raw);
    }
    Classification::new(RiskClass::R1, RiskReason::Reversible, raw)
}
