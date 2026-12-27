//! Set fijo de casos (`evals/issues/`): un caso por archivo `<id>.toml` más `_set.toml`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EvalError;

/// Archivo que describe el set (no es un caso).
pub const SET_FILE: &str = "_set.toml";

const MAX_ATTEMPTS: u32 = 5;
const MAX_TIMEOUT_SECS: u64 = 3600;

/// De dónde sale un dato de evals y con qué licencia se usa. Obligatorio en el set y en cada
/// caso: sin procedencia y licencia claras el harness no carga el caso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub source: String,
    pub author: String,
    pub license: String,
    #[serde(default)]
    pub created: Option<String>,
}

/// Respuesta del `claude` FALSO para el caso (solo perfiles `claude = "fake"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FakeAnswer {
    pub scenario: String,
    /// `eval_write`: archivo del directorio de trabajo que escribe el falso.
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub id: String,
    pub role: String,
    /// Repositorio gestionado (`dueño/repo`, ADR-0074 §1), propagado a `IssueRequest.repo`
    /// (`subject.repo` en el evento `issue.requested`). Opcional para compatibilidad con sets
    /// sintéticos sin repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub title: String,
    pub body: String,
    /// Verificador del caso: decide si el issue se entrega (nunca un LLM).
    pub verify_cmd: String,
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    pub provenance: Provenance,
    #[serde(default)]
    pub fake: Option<FakeAnswer>,
}

fn default_attempts() -> u32 {
    2
}

fn default_timeout() -> u64 {
    600
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetMeta {
    pub name: String,
    pub version: u32,
    pub description: String,
    pub provenance: Provenance,
}

/// Set cargado y validado. `sha256` es la huella de todos sus archivos: dos reportes son
/// comparables solo con la misma huella.
#[derive(Debug, Clone)]
pub struct CaseSet {
    pub dir: PathBuf,
    pub meta: SetMeta,
    pub cases: Vec<Case>,
    pub sha256: String,
}

impl CaseSet {
    pub fn load(dir: &Path) -> Result<Self, EvalError> {
        Self::validate_all(dir).map_err(|mut errors| errors.remove(0))
    }

    /// Valida un directorio de set completo sin detenerse en el primer error: devuelve el set
    /// cargado si todos los archivos pasan, o la lista completa de errores encontrados.
    pub fn validate_all(dir: &Path) -> Result<Self, Vec<EvalError>> {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => return Err(vec![EvalError::io(dir, &e)]),
        };
        let mut files = Vec::new();
        let mut errors = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let path = entry.path();
                    if path.extension().and_then(|e| e.to_str()) == Some("toml") {
                        files.push(path);
                    }
                }
                Err(e) => errors.push(EvalError::io(dir, &e)),
            }
        }
        files.sort();
        let mut hasher = Sha256::new();
        let mut meta = None;
        let mut cases = Vec::new();
        for path in &files {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    errors.push(EvalError::io(path, &e));
                    continue;
                }
            };
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            hasher.update(name.as_bytes());
            hasher.update([0]);
            hasher.update(text.as_bytes());
            hasher.update([0]);
            if name == SET_FILE {
                match toml::from_str::<SetMeta>(&text) {
                    Ok(parsed) => {
                        if let Err(e) = check_provenance(path, &parsed.provenance) {
                            errors.push(e);
                        } else {
                            meta = Some(parsed);
                        }
                    }
                    Err(e) => errors.push(EvalError::parse(path, e)),
                }
            } else {
                match parse_case(path, &text) {
                    Ok(case) => cases.push(case),
                    Err(e) => errors.push(e),
                }
            }
        }
        if meta.is_none()
            && !files
                .iter()
                .any(|p| p.file_name().and_then(|n| n.to_str()) == Some(SET_FILE))
        {
            errors.push(EvalError::Invalid(format!(
                "{}: falta {SET_FILE}",
                dir.display()
            )));
        }
        if cases.is_empty() && errors.is_empty() {
            errors.push(EvalError::Invalid(format!(
                "{}: el set no tiene casos",
                dir.display()
            )));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            meta: meta.expect("verificado arriba"),
            cases,
            sha256: hex::encode(hasher.finalize()),
        })
    }
}

/// Parsea y valida un caso; `path` da el id esperado (el nombre del archivo).
pub fn parse_case(path: &Path, text: &str) -> Result<Case, EvalError> {
    let case: Case = toml::from_str(text).map_err(|e| EvalError::parse(path, e))?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let bad = |what: &str| EvalError::Invalid(format!("{}: {what}", path.display()));
    if !is_slug(&case.id) || case.id != stem {
        return Err(bad("`id` debe ser el nombre del archivo ([a-z0-9-])"));
    }
    if !is_slug(&case.role) {
        return Err(bad("`role` inválido"));
    }
    if let Some(repo) = &case.repo
        && !is_valid_repo(repo)
    {
        return Err(bad(
            "`repo` inválido (debe ser `dueño/repo` seguro, sin espacios ni traversal)",
        ));
    }
    if case.title.trim().is_empty() || case.body.trim().is_empty() {
        return Err(bad("`title` y `body` no pueden estar vacíos"));
    }
    if case.verify_cmd.trim().is_empty() {
        return Err(bad(
            "`verify_cmd` es obligatorio: sin verificador no hay entrega",
        ));
    }
    if !(1..=MAX_ATTEMPTS).contains(&case.max_attempts) {
        return Err(bad("`max_attempts` fuera de 1..=5"));
    }
    if !(1..=MAX_TIMEOUT_SECS).contains(&case.timeout_secs) {
        return Err(bad("`timeout_secs` fuera de 1..=3600"));
    }
    check_provenance(path, &case.provenance)?;
    if let Some(fake) = &case.fake {
        check_fake(path, fake)?;
    }
    Ok(case)
}

fn check_provenance(path: &Path, p: &Provenance) -> Result<(), EvalError> {
    for (field, value) in [
        ("source", &p.source),
        ("author", &p.author),
        ("license", &p.license),
    ] {
        if value.trim().is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}: `provenance.{field}` es obligatorio (procedencia y licencia claras)",
                path.display()
            )));
        }
    }
    Ok(())
}

fn check_fake(path: &Path, fake: &FakeAnswer) -> Result<(), EvalError> {
    let bad = |what: &str| EvalError::Invalid(format!("{}: [fake] {what}", path.display()));
    if fake.scenario.is_empty()
        || !fake
            .scenario
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(bad("`scenario` inválido"));
    }
    if fake.scenario == "eval_write" {
        let target = fake.path.as_deref().unwrap_or_default();
        if !is_relative_file(target) {
            return Err(bad(
                "`path` debe ser relativo, sin `..` ni caracteres raros",
            ));
        }
        if fake.text.is_none() {
            return Err(bad("`eval_write` exige `text`"));
        }
    }
    Ok(())
}

/// Valida un nombre de repositorio `dueño/repo` con la misma regla que `repos.toml`
/// (`ak_policy::repos`) y `ak_domain::is_safe_project_field`, rechazando además `..`.
pub fn is_valid_repo(name: &str) -> bool {
    if name.len() > ak_policy::repos::MAX_NAME_BYTES || !ak_domain::is_safe_project_field(name) {
        return false;
    }
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    !repo.contains('/') && valid_repo_part(owner) && valid_repo_part(repo)
}

fn valid_repo_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['-', '.'])
        && !part.contains("..")
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_relative_file(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('/')
        && s.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
id = "caso"
role = "dev"
title = "t"
body = "b"
verify_cmd = "test -f x"

[provenance]
source = "sintético"
author = "yo"
license = "CC0-1.0"

[fake]
scenario = "eval_write"
path = "dir/x"
text = "hola"
"#;

    fn parse(text: &str) -> Result<Case, EvalError> {
        parse_case(Path::new("evals/issues/caso.toml"), text)
    }

    #[test]
    fn a_valid_case_loads_with_defaults() {
        let case = parse(VALID).unwrap();
        assert_eq!(case.max_attempts, 2);
        assert_eq!(case.timeout_secs, 600);
        assert_eq!(case.fake.unwrap().path.as_deref(), Some("dir/x"));
    }

    #[test]
    fn a_case_without_license_or_source_is_rejected() {
        for line in ["license = \"CC0-1.0\"", "source = \"sintético\""] {
            let field = line.split(' ').next().unwrap();
            let text = VALID.replace(line, &format!("{field} = \"  \""));
            assert_ne!(text, VALID);
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.contains(&format!("provenance.{field}")), "{err}");
        }
        let text = VALID.replace("license = \"CC0-1.0\"\n", "");
        assert_ne!(text, VALID);
        assert!(parse(&text).is_err());
    }

    #[test]
    fn the_id_must_match_the_file_name() {
        let text = VALID.replace("id = \"caso\"", "id = \"otro\"");
        assert_ne!(text, VALID);
        assert!(parse(&text).unwrap_err().to_string().contains("`id`"));
    }

    #[test]
    fn a_case_without_verifier_is_rejected() {
        let text = VALID.replace("verify_cmd = \"test -f x\"", "verify_cmd = \" \"");
        assert_ne!(text, VALID);
        assert!(parse(&text).unwrap_err().to_string().contains("verify_cmd"));
    }

    #[test]
    fn the_fake_never_writes_outside_the_workdir() {
        for target in ["/etc/x", "../x", "a/../x", "a//x", "a b", "./x", ""] {
            let text = VALID.replace("path = \"dir/x\"", &format!("path = {target:?}"));
            assert_ne!(text, VALID);
            assert!(parse(&text).is_err(), "{target}");
        }
    }

    #[test]
    fn the_repo_set_loads() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals/issues");
        let set = CaseSet::load(&dir).unwrap();
        assert!(set.cases.len() >= 3);
        assert_eq!(set.sha256.len(), 64);
        assert!(!set.meta.provenance.license.is_empty());
    }

    #[test]
    fn a_case_with_valid_repo_loads_and_invalid_repo_is_rejected() {
        let with_repo = VALID.replace(
            "role = \"dev\"",
            "role = \"dev\"\nrepo = \"limceron-lang/limceron\"",
        );
        let case = parse(&with_repo).unwrap();
        assert_eq!(case.repo.as_deref(), Some("limceron-lang/limceron"));

        let without_repo = parse(VALID).unwrap();
        assert_eq!(without_repo.repo, None);

        let too_long = format!("org/{}", "a".repeat(ak_policy::repos::MAX_NAME_BYTES));
        for bad in [
            "",
            "   ",
            "solo-repo",
            "org/repo con espacio",
            "../evil",
            "org/..",
            "org/a..b",
            "./repo",
            "/etc/passwd",
            "org/sub/repo",
            "-org/repo",
            "org/.hidden",
            "org/repo\n# inyeccion",
            too_long.as_str(),
        ] {
            let text = VALID.replace("role = \"dev\"", &format!("role = \"dev\"\nrepo = {bad:?}"));
            let err = parse(&text).unwrap_err().to_string();
            assert!(err.contains("`repo`"), "{bad:?}: {err}");
        }
    }
}
