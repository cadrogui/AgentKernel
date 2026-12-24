//! Merge autónomo (E8-S5, ADR-0052): `[merge]` del rol y rutas `human_review` de
//! `policies/merge.toml`. Specification: el merge se habilita solo si el veredicto pasó, el
//! commit verificado por `github_checks` es la cabeza de un PR abierto y el PDP lo permite; lo
//! que acá se calcula (qué repo, qué commit, si el PR toca rutas marcadas) sale del veredicto y
//! de la forja, nunca del workspace del agente.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::spec::{SpecError, is_catalog_name, is_repo};
use crate::{Verdict, VerifierSpec};

/// Método de merge de la forja.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    Merge,
    Squash,
    Rebase,
}

impl MergeMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Squash => "squash",
            Self::Rebase => "rebase",
        }
    }
}

/// `[merge]` de un rol: el rol mergea solo cuando todo está en verde.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeSpec {
    /// Credencial del catálogo con la que el worker mergea (la emite el broker).
    pub credential: String,
    pub method: MergeMethod,
    /// Repo del único verificador `github_checks` del rol.
    pub repo: String,
    /// Nombre de ese verificador.
    pub checks: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMerge {
    credential: String,
    #[serde(default = "default_method")]
    method: MergeMethod,
}

fn default_method() -> MergeMethod {
    MergeMethod::Squash
}

#[derive(Deserialize)]
struct RoleFile {
    #[serde(default)]
    merge: Option<RawMerge>,
}

/// Lee `[merge]` del rol. Exige exactamente un verificador `github_checks` (el CI de la forja
/// es lo mínimo para mergear y da el repo), una credencial con nombre de catálogo y que no se
/// combine `method = "rebase"` con un verificador `diff` (que mide un merge o un squash).
pub fn parse_role_merge(
    src: &str,
    origin: &str,
    verifiers: &[VerifierSpec],
) -> Result<Option<MergeSpec>, SpecError> {
    let invalid = |message: String| SpecError {
        origin: origin.to_owned(),
        message,
    };
    let file: RoleFile = toml::from_str(src).map_err(|e| invalid(e.to_string()))?;
    let Some(raw) = file.merge else {
        return Ok(None);
    };
    if !is_catalog_name(&raw.credential) {
        return Err(invalid(format!(
            "[merge] credential {:?}: nombre del catálogo [a-z0-9][a-z0-9_-]*",
            raw.credential
        )));
    }
    if raw.method == MergeMethod::Rebase
        && verifiers
            .iter()
            .any(|v| matches!(v, VerifierSpec::Diff { .. }))
    {
        return Err(invalid(
            "[merge] method = \"rebase\" es incompatible con verificadores kind = \"diff\": \
             el verificador diff mide un merge o un squash, no un rebase"
                .into(),
        ));
    }
    let checks: Vec<(&str, &str)> = verifiers
        .iter()
        .filter_map(|v| match v {
            VerifierSpec::GithubChecks { name, repo, .. } => Some((name.as_str(), repo.as_str())),
            // E12-S1 (ADR-0071): el merge autónomo en GitLab todavía no existe; un rol que
            // mergea sigue necesitando el CI de GitHub.
            VerifierSpec::GitlabChecks { .. }
            | VerifierSpec::Command { .. }
            | VerifierSpec::Diff { .. }
            | VerifierSpec::Canary { .. }
            | VerifierSpec::Findings { .. } => None,
        })
        .collect();
    let [(checks, repo)] = checks.as_slice() else {
        return Err(invalid(format!(
            "[merge] exige exactamente un verificador github_checks (hay {})",
            checks.len()
        )));
    };
    if !is_repo(repo) {
        return Err(invalid(format!("[merge] repo inválido {repo:?}")));
    }
    Ok(Some(MergeSpec {
        credential: raw.credential,
        method: raw.method,
        repo: (*repo).to_owned(),
        checks: (*checks).to_owned(),
    }))
}

pub fn load_role_merge(
    path: &Path,
    verifiers: &[VerifierSpec],
) -> Result<Option<MergeSpec>, SpecError> {
    let origin = path.display().to_string();
    let src = std::fs::read_to_string(path).map_err(|e| SpecError {
        origin: origin.clone(),
        message: e.to_string(),
    })?;
    parse_role_merge(&src, &origin, verifiers)
}

/// Repo y commit que mergear: los del verificador `github_checks` del rol en un veredicto en
/// verde (`evidence.repo`, `evidence.sha`). `None` si el veredicto no los tiene: sin CI
/// verificado no se mergea.
pub fn merge_target(spec: &MergeSpec, verdict: &Verdict) -> Option<(String, String)> {
    if !verdict.passed {
        return None;
    }
    let check = verdict
        .checks
        .iter()
        .find(|c| c.name == spec.checks && c.kind == "github_checks" && c.passed)?;
    let repo = check.evidence.get("repo")?.as_str()?;
    let sha = check.evidence.get("sha")?.as_str()?;
    let sha_ok = matches!(sha.len(), 40 | 64)
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (repo == spec.repo && sha_ok).then(|| (repo.to_owned(), sha.to_owned()))
}

/// Archivo de rutas `human_review` (`policies/merge.toml`).
pub const MERGE_RULES_FILE: &str = "merge.toml";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeRules {
    default: Vec<String>,
    repos: BTreeMap<String, Vec<String>>,
    /// sha256 del archivo: va en cada decisión de merge (el digest del PDP no lo incluye).
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[serde(default)]
    default: Option<RawPaths>,
    #[serde(default)]
    repo: Vec<RawRepo>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPaths {
    human_review: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepo {
    name: String,
    human_review: Vec<String>,
}

impl MergeRules {
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawRules = toml::from_str(text).map_err(|e| e.to_string())?;
        let check = |p: &String| -> Result<(), String> {
            if p.is_empty() || p.len() > 300 || p.starts_with('/') || p.contains("..") {
                return Err(format!("patrón inválido {p:?}"));
            }
            Ok(())
        };
        let default = raw.default.map(|d| d.human_review).unwrap_or_default();
        default.iter().try_for_each(check)?;
        let mut repos = BTreeMap::new();
        for r in raw.repo {
            if !is_repo(&r.name) {
                return Err(format!("repo inválido {:?}", r.name));
            }
            r.human_review.iter().try_for_each(check)?;
            if repos.insert(r.name.clone(), r.human_review).is_some() {
                return Err(format!("repo repetido {:?}", r.name));
            }
        }
        use sha2::Digest as _;
        Ok(Self {
            default,
            repos,
            digest: hex::encode(sha2::Sha256::digest(text.as_bytes())),
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Lee `<dir>/merge.toml`. Obligatorio si algún rol mergea: sin él no habría rutas
    /// marcadas y la revisión humana quedaría apagada en silencio (falla cerrado).
    pub fn load_dir(dir: &Path) -> Result<Self, String> {
        let path = dir.join(MERGE_RULES_FILE);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Patrones de `merge.toml` que tocan los archivos del PR (vacío: nada exige revisión).
    /// Se devuelven los patrones (texto revisado por humanos) y no las rutas: los nombres de
    /// archivo los elige el agente y no deben llegar a la base ni a los eventos (L-364, L-471).
    pub fn review_patterns(&self, repo: &str, files: &[String]) -> Vec<&str> {
        self.default
            .iter()
            .chain(self.repos.get(repo).into_iter().flatten())
            .filter(|p| files.iter().any(|f| glob_match(p, f)))
            .map(String::as_str)
            .collect()
    }

    /// Cuántos archivos del PR tocan algún patrón.
    pub fn review_count(&self, repo: &str, files: &[String]) -> usize {
        let patterns: Vec<&String> = self
            .default
            .iter()
            .chain(self.repos.get(repo).into_iter().flatten())
            .collect();
        files
            .iter()
            .filter(|f| patterns.iter().any(|p| glob_match(p, f)))
            .count()
    }
}

/// `**` = cero o más segmentos; `*` = cualquier texto dentro de un segmento.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat, &segs)
}

fn match_segments(pat: &[&str], segs: &[&str]) -> bool {
    match pat.split_first() {
        None => segs.is_empty(),
        Some((&"**", rest)) => (0..=segs.len()).any(|i| match_segments(rest, &segs[i..])),
        Some((p, rest)) => match segs.split_first() {
            Some((s, tail)) => {
                match_segment(p.as_bytes(), s.as_bytes()) && match_segments(rest, tail)
            }
            None => false,
        },
    }
}

fn match_segment(p: &[u8], s: &[u8]) -> bool {
    match p.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| match_segment(rest, &s[i..])),
        Some((c, rest)) => s
            .split_first()
            .is_some_and(|(d, tail)| c == d && match_segment(rest, tail)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("infra/**", "infra/prod/main.tf"));
        assert!(glob_match("infra/**", "infra"));
        assert!(!glob_match("infra/**", "infrastructure/x"));
        assert!(glob_match("**/*.pem", "a/b/key.pem"));
        assert!(glob_match("**/*.pem", "key.pem"));
        assert!(glob_match("**/.env*", "svc/.env.local"));
        assert!(glob_match("CODEOWNERS", "CODEOWNERS"));
        assert!(!glob_match("CODEOWNERS", "docs/CODEOWNERS"));
        assert!(glob_match(".github/**", ".github/workflows/ci.yml"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
    }
}
