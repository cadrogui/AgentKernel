//! `[[verifiers]]` de un rol (`roles/*.toml`, revisado por humanos). Se valida al cargar: un
//! spec inválido impide arrancar al worker.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;

/// Tope de verificadores por rol (acota tiempo de verificación y tamaño del veredicto).
pub const MAX_VERIFIERS: usize = 20;
const MAX_FORBIDDEN_PATHS: usize = 50;
const MAX_REQUIRED_CHECKS: usize = 50;
const MAX_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerifierSpec {
    /// Comando de shell en el sandbox (tests, lint, `terraform plan`, `kubectl --dry-run`):
    /// exit 0 es `pass`.
    Command {
        name: String,
        run: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Política de diff contra `base` (rutas prohibidas, tamaño máximo). `git` corre en el
    /// sandbox; el veredicto se calcula en el worker sobre la salida.
    Diff {
        name: String,
        /// Raíz del repositorio dentro del directorio de la corrida.
        #[serde(default = "dot")]
        dir: String,
        base: String,
        #[serde(default)]
        forbidden_paths: Vec<String>,
        #[serde(default)]
        max_files: Option<u64>,
        #[serde(default)]
        max_changed_lines: Option<u64>,
        /// Tope de bytes cambiados (E8-S8): bytes de las líneas agregadas y borradas, más los
        /// blobs de los binarios y lo que tengan los repos anidados nuevos. Un archivo de 3 MB en
        /// una sola línea cuenta 1 en `max_changed_lines` pero 3 MB acá.
        #[serde(default)]
        max_changed_bytes: Option<u64>,
        /// `owner/repo` de la forja al que empuja la corrida desde este directorio. El diff
        /// también compara la base contra el `after` de cada push propio de la corrida (E8-S8);
        /// sin `repo`, contra los de cualquier repo (un commit que no esté en este repo local
        /// hace fallar cerrado).
        #[serde(default)]
        repo: Option<String>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Estado de los checks de GitHub del commit que empujó el agente durante la corrida
    /// (evento `push` firmado de su propia identidad, ADR-0042).
    GithubChecks {
        name: String,
        /// `owner/repo`.
        repo: String,
        /// Checks que tienen que terminar en `success`, cada uno atado al `app.id` de la app de
        /// GitHub que lo publica (E8-S8: un token con `checks:write` puede crear un check con
        /// cualquier nombre, no con la app de otro). Sin lista, hace falta al menos un `success`
        /// (todo `skipped` o `neutral` no es verde); un issue R2 exige la lista.
        #[serde(default)]
        required_checks: Vec<RequiredCheck>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
}

/// Check requerido de `github_checks`: nombre y app que lo publica.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredCheck {
    pub name: String,
    pub app_id: u64,
}

fn dot() -> String {
    ".".to_owned()
}

impl VerifierSpec {
    pub fn name(&self) -> &str {
        match self {
            Self::Command { name, .. }
            | Self::Diff { name, .. }
            | Self::GithubChecks { name, .. } => name,
        }
    }

    pub fn timeout_secs(&self) -> Option<u64> {
        match self {
            Self::Command { timeout_secs, .. }
            | Self::Diff { timeout_secs, .. }
            | Self::GithubChecks { timeout_secs, .. } => *timeout_secs,
        }
    }

    /// Comando de un tercero de confianza (el `verify_command` del rol o el `verify_cmd` de un
    /// evento interno, ADR-0018) como verificador.
    pub fn command(name: &str, run: &str) -> Self {
        Self::Command {
            name: name.to_owned(),
            run: run.to_owned(),
            timeout_secs: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{origin}: verificadores inválidos: {message}")]
pub struct SpecError {
    pub origin: String,
    pub message: String,
}

#[derive(Deserialize)]
struct RoleFile {
    #[serde(default)]
    verifiers: Vec<VerifierSpec>,
}

pub fn load_role_file(path: &Path) -> Result<Vec<VerifierSpec>, SpecError> {
    let origin = path.display().to_string();
    let src = std::fs::read_to_string(path).map_err(|e| SpecError {
        origin: origin.clone(),
        message: e.to_string(),
    })?;
    parse_role(&src, &origin)
}

pub fn parse_role(src: &str, origin: &str) -> Result<Vec<VerifierSpec>, SpecError> {
    let invalid = |message: String| SpecError {
        origin: origin.to_owned(),
        message,
    };
    let file: RoleFile = toml::from_str(src).map_err(|e| invalid(e.to_string()))?;
    if file.verifiers.len() > MAX_VERIFIERS {
        return Err(invalid(format!("más de {MAX_VERIFIERS} verificadores")));
    }
    let mut names = BTreeSet::new();
    for spec in &file.verifiers {
        let name = spec.name();
        if !is_name(name) {
            return Err(invalid(format!(
                "nombre {name:?}: solo [a-z0-9_-], hasta 40, empieza con letra o dígito"
            )));
        }
        if !names.insert(name.to_owned()) {
            return Err(invalid(format!("nombre repetido {name:?}")));
        }
        if let Some(t) = spec.timeout_secs()
            && !(1..=MAX_TIMEOUT_SECS).contains(&t)
        {
            return Err(invalid(format!(
                "{name}: timeout_secs entre 1 y {MAX_TIMEOUT_SECS}"
            )));
        }
        match spec {
            VerifierSpec::Command { run, .. } => {
                if run.trim().is_empty() {
                    return Err(invalid(format!("{name}: run vacío")));
                }
            }
            VerifierSpec::Diff {
                dir,
                base,
                forbidden_paths,
                max_files,
                max_changed_lines,
                max_changed_bytes,
                repo,
                ..
            } => {
                if !is_relative_dir(dir) {
                    return Err(invalid(format!(
                        "{name}: dir {dir:?} tiene que ser relativo, sin `..` y con [A-Za-z0-9._/-]"
                    )));
                }
                if !is_git_ref(base) {
                    return Err(invalid(format!(
                        "{name}: base {base:?} no es una referencia válida"
                    )));
                }
                if forbidden_paths.len() > MAX_FORBIDDEN_PATHS
                    || !forbidden_paths.iter().all(|p| is_forbidden_path(p))
                {
                    return Err(invalid(format!(
                        "{name}: forbidden_paths son rutas literales relativas a la raíz del repo \
                         (sin globs `*?[`, `\\`, `..` ni caracteres de control; hasta {MAX_FORBIDDEN_PATHS})"
                    )));
                }
                if forbidden_paths.is_empty()
                    && max_files.is_none()
                    && max_changed_lines.is_none()
                    && max_changed_bytes.is_none()
                {
                    return Err(invalid(format!("{name}: el diff no declara ninguna regla")));
                }
                if let Some(repo) = repo
                    && !is_repo(repo)
                {
                    return Err(invalid(format!("{name}: repo {repo:?} no es owner/nombre")));
                }
            }
            VerifierSpec::GithubChecks {
                repo,
                required_checks,
                ..
            } => {
                if !is_repo(repo) {
                    return Err(invalid(format!("{name}: repo {repo:?} no es owner/nombre")));
                }
                if required_checks.len() > MAX_REQUIRED_CHECKS
                    || required_checks.iter().any(|c| {
                        c.name.trim().is_empty()
                            || c.name.len() > 200
                            || c.name.chars().any(char::is_control)
                            || c.app_id == 0
                    })
                {
                    return Err(invalid(format!(
                        "{name}: required_checks son {{ name, app_id }} (nombre del check y id de \
                         la app que lo publica; hasta {MAX_REQUIRED_CHECKS})"
                    )));
                }
            }
        }
    }
    Ok(file.verifiers)
}

fn is_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn safe_chars(s: &str, extra: &[u8]) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b) || extra.contains(&b))
}

/// Va entre comillas simples en un script: solo caracteres que no necesitan escape.
pub(crate) fn is_relative_dir(dir: &str) -> bool {
    !dir.is_empty()
        && dir.len() <= 200
        && !dir.starts_with('/')
        && !dir.starts_with('-')
        && !dir.split('/').any(|part| part == "..")
        && safe_chars(dir, &[])
}

/// Las reglas comparan rutas literales (`path_matches`): un glob nunca coincidiría y dejaría la
/// regla sin efecto, así que se rechaza al cargar. Por lo mismo, una ruta que git nunca escribe
/// así (`a//b`, `a/./b`, espacios al borde) tampoco coincidiría nunca (QA de E8-S7).
pub(crate) fn is_forbidden_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches("./");
    let body = trimmed.strip_suffix('/').unwrap_or(trimmed);
    !body.is_empty()
        && path.len() <= 200
        && path.trim() == path
        && !path.starts_with('/')
        && !path.chars().any(|c| c.is_control() || "*?[\\".contains(c))
        && body
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub(crate) fn is_git_ref(base: &str) -> bool {
    !base.is_empty()
        && base.len() <= 200
        && !base.starts_with('-')
        && !base.contains("..")
        && safe_chars(base, b"@^~")
}

pub(crate) fn is_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = r#"
name = "dev"
tools = ["Bash"]

[[verifiers]]
name = "tests"
kind = "command"
run = "cargo test"
timeout_secs = 600

[[verifiers]]
name = "diff"
kind = "diff"
base = "origin/main"
forbidden_paths = ["infra/prod/"]
max_changed_lines = 2000

[[verifiers]]
name = "ci"
kind = "github_checks"
repo = "acme/api"

[[profiles]]
name = "p"
"#;

    #[test]
    fn parses_the_three_kinds_and_ignores_the_rest_of_the_role() {
        let specs = parse_role(ROLE, "dev.toml").unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(
            specs[1],
            VerifierSpec::Diff {
                name: "diff".into(),
                dir: ".".into(),
                base: "origin/main".into(),
                forbidden_paths: vec!["infra/prod/".into()],
                max_files: None,
                max_changed_lines: Some(2000),
                max_changed_bytes: None,
                repo: None,
                timeout_secs: None,
            }
        );
        assert!(parse_role("name = \"x\"\n", "x").unwrap().is_empty());
    }

    /// E8-S8: requeridos atados a la app; un diff puede declarar solo el tope de bytes.
    #[test]
    fn required_checks_carry_the_app_and_bytes_alone_is_a_rule() {
        let src = "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\n\
                   required_checks = [{ name = \"test\", app_id = 15368 }]\n\
                   [[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\n\
                   max_changed_bytes = 100000\nrepo = \"acme/api\"\n";
        let specs = parse_role(src, "r").unwrap();
        assert!(matches!(
            &specs[0],
            VerifierSpec::GithubChecks { required_checks, .. }
                if required_checks == &[RequiredCheck { name: "test".into(), app_id: 15368 }]
        ));
        assert!(matches!(
            &specs[1],
            VerifierSpec::Diff { max_changed_bytes: Some(100000), repo: Some(r), .. } if r == "acme/api"
        ));
    }

    /// E8-S7: un glob en `forbidden_paths` nunca coincide con `path_matches` (compara rutas
    /// literales) y la regla quedaba sin efecto en silencio.
    #[test]
    fn forbidden_paths_reject_globs_and_odd_paths() {
        let spec = |path: &str| {
            format!(
                "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nforbidden_paths = [{}]",
                toml::Value::String(path.to_owned())
            )
        };
        for bad in [
            "infra/*",
            "infra/prod/*.tf",
            "infra/pro?",
            "infra/[a-z]rod",
            "infra\\prod",
            "infra/../secrets",
            "./",
            "infra//prod",
            "infra/./prod",
            "infra/prod//",
            "infra/prod/ ",
            " infra/prod",
            "/",
            "a\nb",
            "/etc",
            "",
        ] {
            assert!(parse_role(&spec(bad), "r").is_err(), "{bad:?}");
        }
        for good in [
            "infra/prod/",
            "infra/prod",
            "./infra/prod/",
            ".github/workflows/",
        ] {
            assert!(parse_role(&spec(good), "r").is_ok(), "{good:?}");
        }
    }

    #[test]
    fn rejects_invalid_specs() {
        for bad in [
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \" \"",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\nextra = 1",
            "[[verifiers]]\nname = \"a\"\nkind = \"shell\"\nrun = \"x\"",
            "[[verifiers]]\nname = \"A b\"\nkind = \"command\"\nrun = \"x\"",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\ntimeout_secs = 0",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\n[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"y\"",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"a..b\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main;id\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"--output=x\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\ndir = \"../x\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\ndir = \"a'b\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nforbidden_paths = [\"/etc\"]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"acme\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"acme/../x\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [\" \"]",
            // E8-S8: un requerido sin la app que lo publica no se acepta.
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [\"test\"]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \"test\" }]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \"test\", app_id = 0 }]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \" \", app_id = 1 }]",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nmax_files = 1\nrepo = \"acme\"",
        ] {
            assert!(parse_role(bad, "r").is_err(), "{bad}");
        }
    }
}
