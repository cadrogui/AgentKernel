//! Registro de repositorios (ADR-0074 §1): qué repositorios gestiona la plataforma, desde qué
//! origen se clonan, cuál es su rama por defecto y con qué credencial (opcional) se publican.
//!
//! [`RepoRegistry::parse`] es puro (sin E/S ni red). [`RepoRegistry::load`] es el cargador único
//! compartido por `ak-server` y `ak-worker`: lee `AK_REPOS_FILE` (por defecto
//! `<policies_dir>/repos.toml`) y verifica en disco que cada origen local exista y sea directorio
//! (sin red para URLs).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

/// Nombre por defecto del archivo del registro dentro de `AK_POLICIES_DIR`.
pub const DEFAULT_FILE_NAME: &str = "repos.toml";

/// Tope de repositorios admitidos en un registro.
pub const MAX_REPOS: usize = 64;
/// Tope de largo en bytes del nombre `dueño/repo`.
pub const MAX_NAME_BYTES: usize = 100;
/// Tope de largo en bytes de `default_branch`.
pub const MAX_BRANCH_BYTES: usize = 200;

/// Origen desde el que la plataforma sincroniza el espejo del repositorio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoOrigin {
    /// Ruta local absoluta en el host (sin componentes `..` ni bytes de control).
    Local(PathBuf),
    /// URL `https://host/ruta` sin credenciales embebidas, query ni fragmento.
    Https(String),
}

/// Entrada validada del registro de repositorios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoEntry {
    pub name: String,
    pub origin: RepoOrigin,
    pub default_branch: String,
    /// Credencial del catálogo para publicar desde el host; `None` = nunca se publica.
    pub publish_credential: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReposFile {
    #[serde(default)]
    repos: BTreeMap<String, RawRepoEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepoEntry {
    origin: String,
    default_branch: String,
    #[serde(default)]
    publish_credential: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReposError {
    #[error("repos.toml ilegible: {0}")]
    Parse(String),
    #[error("repos.toml: {0}")]
    Invalid(String),
    #[error("{0}")]
    Load(String),
}

/// Registro validado de repositorios. Vacío por defecto.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoRegistry {
    repos: BTreeMap<String, RepoEntry>,
}

impl RepoRegistry {
    pub fn parse(text: &str) -> Result<Self, ReposError> {
        let file: ReposFile = toml::from_str(text).map_err(|e| ReposError::Parse(e.to_string()))?;
        if file.repos.len() > MAX_REPOS {
            return Err(ReposError::Invalid(format!(
                "sección repos: más de {MAX_REPOS} repositorios"
            )));
        }
        let mut repos = BTreeMap::new();
        for (name, raw) in file.repos {
            if !is_valid_repo_name(&name) {
                return Err(ReposError::Invalid(format!(
                    "entrada {name:?}: nombre inválido (debe ser dueño/repo, ≤ {MAX_NAME_BYTES} bytes)"
                )));
            }
            let origin = parse_origin(&raw.origin).ok_or_else(|| {
                ReposError::Invalid(format!(
                    "{name}: campo origin inválido (debe ser ruta absoluta sin `..` ni controles, o https://host/ruta sin credenciales, query ni fragmento)"
                ))
            })?;
            if !valid_default_branch(&raw.default_branch) {
                return Err(ReposError::Invalid(format!(
                    "{name}: campo default_branch inválido {:?}",
                    raw.default_branch
                )));
            }
            if let Some(cred) = &raw.publish_credential
                && !valid_credential_name(cred)
            {
                return Err(ReposError::Invalid(format!(
                    "{name}: campo publish_credential inválido {cred:?}"
                )));
            }
            repos.insert(
                name.clone(),
                RepoEntry {
                    name,
                    origin,
                    default_branch: raw.default_branch,
                    publish_credential: raw.publish_credential,
                },
            );
        }
        Ok(Self { repos })
    }

    /// Carga el registro desde `explicit` (`AK_REPOS_FILE`) o, si es `None`, desde
    /// `<policies_dir>/repos.toml`. Sin ruta explícita y sin archivo por defecto devuelve un
    /// registro vacío; una ruta explícita ausente, un archivo inválido o un `origin` local que no
    /// existe o no es directorio devuelve error.
    pub fn load(explicit: Option<&Path>, policies_dir: &Path) -> Result<Self, ReposError> {
        let is_explicit = explicit.is_some();
        let path = explicit
            .map(Path::to_path_buf)
            .unwrap_or_else(|| policies_dir.join(DEFAULT_FILE_NAME));
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !is_explicit => {
                return Ok(Self::default());
            }
            Err(e) => return Err(ReposError::Load(format!("{}: {e}", path.display()))),
        };
        let registry =
            Self::parse(&text).map_err(|e| ReposError::Load(format!("{}: {e}", path.display())))?;
        for entry in registry.iter() {
            if let RepoOrigin::Local(local) = &entry.origin
                && !local.is_dir()
            {
                return Err(ReposError::Load(format!(
                    "{}: {}: origin local {} no existe o no es un directorio",
                    path.display(),
                    entry.name,
                    local.display()
                )));
            }
        }
        Ok(registry)
    }

    pub fn get(&self, name: &str) -> Option<&RepoEntry> {
        self.repos.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RepoEntry> {
        self.repos.values()
    }
}

/// Valida un nombre de repositorio `dueño/repo` (regla única compartida entre `repos.toml` y
/// los casos de evals).
pub fn is_valid_repo_name(name: &str) -> bool {
    if name.len() > MAX_NAME_BYTES || !ak_domain::is_safe_project_field(name) {
        return false;
    }
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    !repo.contains('/') && valid_name_part(owner) && valid_name_part(repo)
}

fn valid_name_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['-', '.'])
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_origin(origin: &str) -> Option<RepoOrigin> {
    if origin.starts_with('/') {
        if origin.chars().any(char::is_control) {
            return None;
        }
        let path = Path::new(origin);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return None;
        }
        return Some(RepoOrigin::Local(path.to_path_buf()));
    }

    if let Some(rest) = origin.strip_prefix("https://") {
        if origin.chars().any(|c| c.is_control() || c.is_whitespace())
            || rest.contains('?')
            || rest.contains('#')
        {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        if !valid_https_authority(authority)
            || path.is_empty()
            || path.contains('\\')
            || !path.bytes().any(|b| b != b'/')
        {
            return None;
        }
        return Some(RepoOrigin::Https(origin.to_owned()));
    }

    None
}

fn valid_https_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty() || !addr.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return false;
        }
        return match tail {
            "" => true,
            t => t.strip_prefix(':').is_some_and(valid_port),
        };
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with(['-', '.'])
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    port.is_none_or(valid_port)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

fn valid_default_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= MAX_BRANCH_BYTES
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}

/// Misma regla que `credential_catalog.name` y los roles (`^[a-z0-9][a-z0-9_-]{0,62}$`).
fn valid_credential_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_https_and_local_origins() {
        let reg = RepoRegistry::parse(
            r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
publish_credential = "limceron-push"

[repos."org/local-repo"]
origin = "/srv/repos/local-repo.git"
default_branch = "release/v1.0"
"#,
        )
        .unwrap();

        let remote = reg.get("limceron-lang/limceron").unwrap();
        assert_eq!(remote.name, "limceron-lang/limceron");
        assert_eq!(
            remote.origin,
            RepoOrigin::Https("https://github.com/limceron-lang/limceron.git".to_owned())
        );
        assert_eq!(remote.default_branch, "main");
        assert_eq!(remote.publish_credential.as_deref(), Some("limceron-push"));

        let local = reg.get("org/local-repo").unwrap();
        assert_eq!(
            local.origin,
            RepoOrigin::Local(PathBuf::from("/srv/repos/local-repo.git"))
        );
        assert_eq!(local.default_branch, "release/v1.0");
        assert_eq!(local.publish_credential, None);

        assert_eq!(reg.iter().count(), 2);
        assert!(reg.get("org/otro").is_none());
    }

    #[test]
    fn empty_file_and_default_produce_empty_registry() {
        assert_eq!(RepoRegistry::parse("").unwrap(), RepoRegistry::default());
        assert_eq!(
            RepoRegistry::parse("[repos]\n").unwrap(),
            RepoRegistry::default()
        );
        assert_eq!(RepoRegistry::default().iter().count(), 0);
    }

    #[test]
    fn rejects_invalid_repo_names() {
        let too_long = format!("org/{}", "a".repeat(MAX_NAME_BYTES));
        for bad in [
            "",
            "sin-barra",
            "a/b/c",
            "/repo",
            "org/",
            "-org/repo",
            ".org/repo",
            "org/-repo",
            "org/.repo",
            "org/re po",
            "org/re:po",
            "org/re\u{202E}po",
            "org/año",
            too_long.as_str(),
        ] {
            let key = toml::Value::String(bad.to_owned());
            let text = format!(
                "[repos.{key}]\norigin = \"https://github.com/o/r.git\"\ndefault_branch = \"main\"\n"
            );
            let err = RepoRegistry::parse(&text).unwrap_err();
            assert!(
                matches!(err, ReposError::Invalid(ref msg) if msg.contains("nombre")),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn rejects_invalid_origins() {
        for bad in [
            "",
            "relative/path",
            "/srv/../etc/passwd",
            "/srv/repo\nmalo",
            "/srv/repo\u{0000}",
            "http://github.com/o/r.git",
            "ssh://git@github.com/o/r.git",
            "git@github.com:o/r.git",
            "file:///srv/repo.git",
            "ext::sh -c id",
            "--upload-pack=sh",
            "https://user@github.com/o/r.git",
            "https://user:pass@github.com/o/r.git",
            "https://github.com/o/r.git?token=1",
            "https://github.com/o/r.git#frag",
            "https://github.com",
            "https://github.com/",
            "https:///o/r.git",
            "https://-bad.host/o/r.git",
            "https://github.com:0/o/r.git",
            "https://github.com/o/r.git con espacio",
        ] {
            let value = toml::Value::String(bad.to_owned());
            let text =
                format!("[repos.\"org/repo\"]\norigin = {value}\ndefault_branch = \"main\"\n");
            let err = RepoRegistry::parse(&text).unwrap_err();
            assert!(
                matches!(err, ReposError::Invalid(ref msg) if msg.contains("org/repo") && msg.contains("origin")),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn invalid_origin_error_never_leaks_value_or_credentials() {
        let bad = "https://usuario-secreto:clave-secreta-123@github.com/o/r.git";
        let text = format!("[repos.\"org/repo\"]\norigin = {bad:?}\ndefault_branch = \"main\"\n");
        let err = RepoRegistry::parse(&text).unwrap_err();
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(display.contains("org/repo") && display.contains("origin"));
        for leaked in [bad, "usuario-secreto", "clave-secreta-123"] {
            assert!(
                !display.contains(leaked),
                "Display filtró {leaked}: {display}"
            );
            assert!(!debug.contains(leaked), "Debug filtró {leaked}: {debug}");
        }
    }

    #[test]
    fn rejects_invalid_default_branches() {
        let too_long = "a".repeat(MAX_BRANCH_BYTES + 1);
        for bad in [
            "",
            "-main",
            "/main",
            "main/",
            "main.",
            "main.lock",
            "a..b",
            "a//b",
            "main branch",
            "main~1",
            "main^2",
            "main:x",
            too_long.as_str(),
        ] {
            let text = format!(
                "[repos.\"org/repo\"]\norigin = \"https://github.com/o/r.git\"\ndefault_branch = {bad:?}\n"
            );
            let err = RepoRegistry::parse(&text).unwrap_err();
            assert!(
                matches!(err, ReposError::Invalid(ref msg) if msg.contains("org/repo") && msg.contains("default_branch")),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn rejects_invalid_publish_credentials() {
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "Mayuscula",
            "-guion",
            "_guion_bajo",
            "con espacio",
            "con.punto",
            "con/barra",
            too_long.as_str(),
        ] {
            let text = format!(
                "[repos.\"org/repo\"]\norigin = \"https://github.com/o/r.git\"\ndefault_branch = \"main\"\npublish_credential = {bad:?}\n"
            );
            let err = RepoRegistry::parse(&text).unwrap_err();
            assert!(
                matches!(err, ReposError::Invalid(ref msg) if msg.contains("org/repo") && msg.contains("publish_credential")),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn rejects_unknown_fields_at_root_and_in_entries() {
        let root = "extra = 1\n[repos.\"org/repo\"]\norigin = \"https://github.com/o/r.git\"\ndefault_branch = \"main\"\n";
        assert!(matches!(
            RepoRegistry::parse(root).unwrap_err(),
            ReposError::Parse(_)
        ));

        let entry = "[repos.\"org/repo\"]\norigin = \"https://github.com/o/r.git\"\ndefault_branch = \"main\"\nextra = 1\n";
        assert!(matches!(
            RepoRegistry::parse(entry).unwrap_err(),
            ReposError::Parse(_)
        ));
    }

    #[test]
    fn enforces_max_repos_limit() {
        let build = |n: usize| -> String {
            (0..n)
                .map(|i| {
                    format!(
                        "[repos.\"org/repo-{i}\"]\norigin = \"https://github.com/org/repo-{i}.git\"\ndefault_branch = \"main\"\n"
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            RepoRegistry::parse(&build(MAX_REPOS))
                .unwrap()
                .iter()
                .count(),
            MAX_REPOS
        );
        let err = RepoRegistry::parse(&build(MAX_REPOS + 1)).unwrap_err();
        assert!(matches!(err, ReposError::Invalid(ref msg) if msg.contains("64")));
    }

    #[test]
    fn the_policies_example_parses() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policies/repos.toml.example"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let reg = RepoRegistry::parse(&text).unwrap();
        assert!(reg.get("limceron-lang/limceron").is_some());
    }

    #[test]
    fn load_handles_default_explicit_and_local_origins() {
        let dir = tempfile::tempdir().unwrap();
        let policies_dir = dir.path().join("policies");
        std::fs::create_dir_all(&policies_dir).unwrap();
        let local_repo = dir.path().join("local-repo");
        std::fs::create_dir_all(&local_repo).unwrap();
        let regular_file = dir.path().join("not-a-dir");
        std::fs::write(&regular_file, "x").unwrap();

        // Sin ruta explícita y sin archivo por defecto -> registro vacío.
        assert_eq!(
            RepoRegistry::load(None, &policies_dir).unwrap(),
            RepoRegistry::default()
        );

        // Ruta explícita ausente -> error.
        let missing = dir.path().join("no-existe.toml");
        assert!(matches!(
            RepoRegistry::load(Some(&missing), &policies_dir).unwrap_err(),
            ReposError::Load(_)
        ));

        // Archivo por defecto válido -> cargado sin ruta explícita.
        let default_file = policies_dir.join(DEFAULT_FILE_NAME);
        std::fs::write(
            &default_file,
            format!(
                "[repos.\"org/local\"]\norigin = {:?}\ndefault_branch = \"main\"\n",
                local_repo.to_str().unwrap()
            ),
        )
        .unwrap();
        let loaded = RepoRegistry::load(None, &policies_dir).unwrap();
        assert!(loaded.get("org/local").is_some());

        // Archivo explícito con origin local que no es directorio -> error nombrando el repo.
        let bad_local = dir.path().join("bad-local.toml");
        std::fs::write(
            &bad_local,
            format!(
                "[repos.\"org/archivo\"]\norigin = {:?}\ndefault_branch = \"main\"\n",
                regular_file.to_str().unwrap()
            ),
        )
        .unwrap();
        let err = RepoRegistry::load(Some(&bad_local), &policies_dir).unwrap_err();
        assert!(
            matches!(err, ReposError::Load(ref msg) if msg.contains("org/archivo")),
            "{err}"
        );

        // Archivo por defecto inválido -> error.
        std::fs::write(&default_file, "clave_invalida = 1\n").unwrap();
        assert!(matches!(
            RepoRegistry::load(None, &policies_dir).unwrap_err(),
            ReposError::Load(_)
        ));
    }
}
