//! Configuración de ingress desde el entorno. Los secretos se aceptan en la variable o en un
//! archivo (`<VAR>_FILE`, por ejemplo un secreto montado), nunca en los dos, y viven en
//! `Secret` desde que se leen.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use ak_domain::TenantId;
use ak_telemetry::Secret;

use crate::hooks::SchemaRegistry;

pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
pub const DEFAULT_HOOK_SCHEMAS_DIR: &str = "policies/hooks";
/// Tope de repositorios permitidos por forja (igual que `ak_policy::repos::MAX_REPOS`).
pub const MAX_ALLOWED_REPOS: usize = 64;
/// Tope de largo en bytes de `dueño/repo` en GitHub (igual que `ak_policy::repos::MAX_NAME_BYTES`).
pub const MAX_GITHUB_REPO_NAME_BYTES: usize = 100;
const MAX_GITLAB_PATH_SEGMENTS: usize = 20;

const GITHUB_SECRET: &str = "AK_GITHUB_WEBHOOK_SECRET";
const GITHUB_SELF_LOGINS: &str = "AK_GITHUB_SELF_LOGINS";
const GITHUB_SELF_APP_IDS: &str = "AK_GITHUB_SELF_APP_IDS";
const GITHUB_ALLOWED_REPOS: &str = "AK_GITHUB_ALLOWED_REPOS";
const GITLAB_TOKEN: &str = "AK_GITLAB_WEBHOOK_TOKEN";
const GITLAB_SELF_USERNAMES: &str = "AK_GITLAB_SELF_USERNAMES";
const GITLAB_SELF_USER_IDS: &str = "AK_GITLAB_SELF_USER_IDS";
const GITLAB_ALLOWED_REPOS: &str = "AK_GITLAB_ALLOWED_REPOS";
const HOOK_SECRET_PREFIX: &str = "AK_HOOK_SECRET_";
const HOOK_SCHEMAS_DIR: &str = "AK_HOOK_SCHEMAS_DIR";
const ALERTMANAGER_TOKEN: &str = "AK_ALERTMANAGER_TOKEN";
const GRAFANA_TOKEN: &str = "AK_GRAFANA_TOKEN";
const MAX_BODY_BYTES: &str = "AK_INGRESS_MAX_BODY_BYTES";
const TENANT: &str = "AK_TENANT_ID";
const FILE_SUFFIX: &str = "_FILE";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} y {0}_FILE están definidas a la vez; usar solo una")]
    BothValueAndFile(String),
    #[error("{0} está vacía")]
    Empty(String),
    #[error("no se pudo leer el archivo de {var} ({path}): {source}")]
    File {
        var: String,
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("valor inválido en {name}: {value:?}")]
    Invalid { name: String, value: String },
    #[error(
        "{GITHUB_SECRET} está definido pero falta la identidad propia ({GITHUB_SELF_LOGINS} o \
         {GITHUB_SELF_APP_IDS}): sin ella los ecos del agente despertarían agentes (ADR-0023)"
    )]
    MissingSelfIdentity,
    #[error(
        "{GITLAB_TOKEN} está definido pero falta la identidad propia ({GITLAB_SELF_USERNAMES} o \
         {GITLAB_SELF_USER_IDS}): sin ella los ecos del agente despertarían agentes (ADR-0071)"
    )]
    MissingGitlabSelfIdentity,
    #[error(
        "{GITHUB_SECRET} está definido pero falta la lista de repos permitidos \
         ({GITHUB_ALLOWED_REPOS}): sin ella el server no arranca (ADR-0023)"
    )]
    MissingGithubAllowedRepos,
    #[error(
        "{GITLAB_TOKEN} está definido pero falta la lista de repos permitidos \
         ({GITLAB_ALLOWED_REPOS}): sin ella el server no arranca (ADR-0071)"
    )]
    MissingGitlabAllowedRepos,
    #[error("{list_var} está definida pero falta {secret_var}")]
    AllowedReposWithoutSecret {
        list_var: &'static str,
        secret_var: &'static str,
    },
    #[error("repositorio inválido en {var}: {repo:?}")]
    InvalidAllowedRepo { var: String, repo: String },
    #[error("repositorio duplicado en {var}: {duplicate:?} coincide con {first:?}")]
    DuplicateAllowedRepo {
        var: String,
        first: String,
        duplicate: String,
    },
    #[error("{var} supera el tope de {max} repositorios")]
    TooManyAllowedRepos { var: String, max: usize },
    #[error(
        "{var} lista {allowed:?}, que solo difiere por mayúsculas de {registered:?} en el \
         registro de repos (AK_REPOS_FILE)"
    )]
    RepoCasingMismatch {
        var: &'static str,
        allowed: String,
        registered: String,
    },
    #[error("schema de hook inválido en {path}: {message}")]
    Schema { path: PathBuf, message: String },
}

/// Identidad de la plataforma en GitHub: su usuario (o `<app>[bot]`) y sus apps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfIdentity {
    logins: Vec<String>,
    app_ids: Vec<u64>,
}

impl SelfIdentity {
    pub fn new(logins: impl IntoIterator<Item = String>, app_ids: Vec<u64>) -> Self {
        Self {
            logins: logins
                .into_iter()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .collect(),
            app_ids,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.logins.is_empty() && self.app_ids.is_empty()
    }

    /// Los logins de GitHub no distinguen mayúsculas.
    pub fn is_login(&self, login: &str) -> bool {
        let login = login.to_ascii_lowercase();
        self.logins.contains(&login)
    }

    pub fn is_app(&self, app_id: u64) -> bool {
        self.app_ids.contains(&app_id)
    }
}

/// Identidad de la plataforma en GitLab: usuarios (los bots de tokens de proyecto o grupo son
/// usuarios) por id, que no cambia, o por `username`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitlabIdentity {
    usernames: Vec<String>,
    user_ids: Vec<u64>,
}

impl GitlabIdentity {
    pub fn new(usernames: impl IntoIterator<Item = String>, user_ids: Vec<u64>) -> Self {
        Self {
            usernames: usernames
                .into_iter()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .collect(),
            user_ids,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.usernames.is_empty() && self.user_ids.is_empty()
    }

    /// Los `username` de GitLab no distinguen mayúsculas.
    pub fn is_user(&self, id: Option<u64>, username: Option<&str>) -> bool {
        id.is_some_and(|id| self.user_ids.contains(&id))
            || username.is_some_and(|u| self.usernames.contains(&u.to_ascii_lowercase()))
    }
}

/// Lista explícita de repositorios permitidos para una forja (T-19, ADR-0023, ADR-0071).
///
/// La búsqueda no distingue mayúsculas ASCII, pero devuelve siempre la grafía declarada en la
/// lista para escribir `subject.repo` de forma canónica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedRepos {
    canonical_by_lower: BTreeMap<String, String>,
}

impl AllowedRepos {
    pub fn parse_github(raw: &str) -> Result<Self, ConfigError> {
        Self::parse(GITHUB_ALLOWED_REPOS, raw, false)
    }

    pub fn parse_gitlab(raw: &str) -> Result<Self, ConfigError> {
        Self::parse(GITLAB_ALLOWED_REPOS, raw, true)
    }

    fn parse(var: &'static str, raw: &str, allow_subgroups: bool) -> Result<Self, ConfigError> {
        let mut canonical_by_lower: BTreeMap<String, String> = BTreeMap::new();
        for item in raw.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            if !valid_repo_name(item, allow_subgroups) {
                return Err(ConfigError::InvalidAllowedRepo {
                    var: var.to_string(),
                    repo: item.to_string(),
                });
            }
            let lower = item.to_ascii_lowercase();
            if let Some(existing) = canonical_by_lower.get(&lower) {
                return Err(ConfigError::DuplicateAllowedRepo {
                    var: var.to_string(),
                    first: existing.clone(),
                    duplicate: item.to_string(),
                });
            }
            if canonical_by_lower.len() >= MAX_ALLOWED_REPOS {
                return Err(ConfigError::TooManyAllowedRepos {
                    var: var.to_string(),
                    max: MAX_ALLOWED_REPOS,
                });
            }
            canonical_by_lower.insert(lower, item.to_string());
        }
        if canonical_by_lower.is_empty() {
            return Err(if allow_subgroups {
                ConfigError::MissingGitlabAllowedRepos
            } else {
                ConfigError::MissingGithubAllowedRepos
            });
        }
        Ok(Self { canonical_by_lower })
    }

    /// Devuelve la grafía canónica de la lista si `repo` está permitido (sin distinguir mayúsculas).
    pub fn canonical(&self, repo: &str) -> Option<&str> {
        self.canonical_by_lower
            .get(&repo.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.canonical_by_lower.len()
    }

    pub fn is_empty(&self) -> bool {
        self.canonical_by_lower.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.canonical_by_lower.values().map(String::as_str)
    }
}

pub struct GitlabConfig {
    /// Token secreto del webhook (`X-Gitlab-Token`): GitLab no firma, manda el token tal cual.
    pub token: Secret<String>,
    pub self_identity: GitlabIdentity,
    pub allowed_repos: AllowedRepos,
}

pub struct GithubConfig {
    pub secret: Secret<Vec<u8>>,
    pub self_identity: SelfIdentity,
    pub allowed_repos: AllowedRepos,
}

pub struct HooksConfig {
    /// Secreto por fuente (`/hooks/generic/{source}`).
    pub secrets: HashMap<String, Secret<Vec<u8>>>,
    pub schemas: SchemaRegistry,
}

pub struct IngressConfig {
    pub tenant: TenantId,
    pub max_body_bytes: usize,
    pub github: Option<GithubConfig>,
    pub gitlab: Option<GitlabConfig>,
    pub hooks: HooksConfig,
    pub alertmanager_token: Option<Secret<String>>,
    pub grafana_token: Option<Secret<String>>,
}

impl IngressConfig {
    /// Lee la configuración del entorno del proceso.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(std::env::vars())
    }

    /// Igual que [`Self::from_env`], con las variables explícitas (tests, sin `set_var`).
    pub fn from_vars(
        vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ConfigError> {
        let vars: BTreeMap<String, String> = vars.into_iter().collect();

        let tenant = match vars.get(TENANT).map(|v| v.trim()) {
            Some(value) if !value.is_empty() => {
                TenantId::from_uuid(value.parse().map_err(|_| invalid(TENANT, value))?)
            }
            _ => TenantId::INTERNAL,
        };
        let max_body_bytes = match vars.get(MAX_BODY_BYTES) {
            None => DEFAULT_MAX_BODY_BYTES,
            Some(value) => match value.trim().parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => return Err(invalid(MAX_BODY_BYTES, value)),
            },
        };

        let github = match secret(&vars, GITHUB_SECRET)? {
            None => {
                if vars
                    .get(GITHUB_ALLOWED_REPOS)
                    .is_some_and(|v| !v.trim().is_empty())
                {
                    return Err(ConfigError::AllowedReposWithoutSecret {
                        list_var: GITHUB_ALLOWED_REPOS,
                        secret_var: GITHUB_SECRET,
                    });
                }
                None
            }
            Some(secret) => {
                let logins = vars
                    .get(GITHUB_SELF_LOGINS)
                    .map(|v| v.split(',').map(str::to_string).collect::<Vec<_>>())
                    .unwrap_or_default();
                let app_ids = id_list(&vars, GITHUB_SELF_APP_IDS)?;
                let self_identity = SelfIdentity::new(logins, app_ids);
                if self_identity.is_empty() {
                    return Err(ConfigError::MissingSelfIdentity);
                }
                let raw_allowed = vars
                    .get(GITHUB_ALLOWED_REPOS)
                    .ok_or(ConfigError::MissingGithubAllowedRepos)?;
                let allowed_repos = AllowedRepos::parse_github(raw_allowed)?;
                Some(GithubConfig {
                    secret: Secret::new(secret.expose().as_bytes().to_vec()),
                    self_identity,
                    allowed_repos,
                })
            }
        };

        let gitlab = match secret(&vars, GITLAB_TOKEN)? {
            None => {
                if vars
                    .get(GITLAB_ALLOWED_REPOS)
                    .is_some_and(|v| !v.trim().is_empty())
                {
                    return Err(ConfigError::AllowedReposWithoutSecret {
                        list_var: GITLAB_ALLOWED_REPOS,
                        secret_var: GITLAB_TOKEN,
                    });
                }
                None
            }
            Some(token) => {
                let usernames = vars
                    .get(GITLAB_SELF_USERNAMES)
                    .map(|v| v.split(',').map(str::to_string).collect::<Vec<_>>())
                    .unwrap_or_default();
                let user_ids = id_list(&vars, GITLAB_SELF_USER_IDS)?;
                let self_identity = GitlabIdentity::new(usernames, user_ids);
                if self_identity.is_empty() {
                    return Err(ConfigError::MissingGitlabSelfIdentity);
                }
                let raw_allowed = vars
                    .get(GITLAB_ALLOWED_REPOS)
                    .ok_or(ConfigError::MissingGitlabAllowedRepos)?;
                let allowed_repos = AllowedRepos::parse_gitlab(raw_allowed)?;
                Some(GitlabConfig {
                    token,
                    self_identity,
                    allowed_repos,
                })
            }
        };

        let mut hook_secrets = HashMap::new();
        for name in vars.keys() {
            let Some(rest) = name.strip_prefix(HOOK_SECRET_PREFIX) else {
                continue;
            };
            // `AK_HOOK_SECRET_<FUENTE>_FILE` se resuelve con su variable base.
            let base = rest.strip_suffix(FILE_SUFFIX).unwrap_or(rest);
            let source = base.to_ascii_lowercase().replace('_', "-");
            if !crate::hooks::valid_source(&source) {
                return Err(invalid(name, &source));
            }
            if hook_secrets.contains_key(&source) {
                continue;
            }
            let var = format!("{HOOK_SECRET_PREFIX}{base}");
            if let Some(value) = secret(&vars, &var)? {
                hook_secrets.insert(source, Secret::new(value.expose().as_bytes().to_vec()));
            }
        }

        let schemas_dir = vars
            .get(HOOK_SCHEMAS_DIR)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_HOOK_SCHEMAS_DIR));
        let schemas = SchemaRegistry::load_dir(&schemas_dir)?;

        Ok(Self {
            tenant,
            max_body_bytes,
            github,
            gitlab,
            hooks: HooksConfig {
                secrets: hook_secrets,
                schemas,
            },
            alertmanager_token: secret(&vars, ALERTMANAGER_TOKEN)?,
            grafana_token: secret(&vars, GRAFANA_TOKEN)?,
        })
    }

    /// Verifica coherencia de mayúsculas entre las listas permitidas y el registro de repos
    /// (`AK_REPOS_FILE`). Si un nombre coincide salvo por mayúsculas, devuelve error nombrando
    /// ambos.
    pub fn check_repo_casing<'a>(
        &self,
        registered: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), ConfigError> {
        let registered: Vec<&'a str> = registered.into_iter().collect();
        for (var, allowed_repos) in [
            (
                GITHUB_ALLOWED_REPOS,
                self.github.as_ref().map(|g| &g.allowed_repos),
            ),
            (
                GITLAB_ALLOWED_REPOS,
                self.gitlab.as_ref().map(|g| &g.allowed_repos),
            ),
        ] {
            let Some(allowed_repos) = allowed_repos else {
                continue;
            };
            for allowed in allowed_repos.iter() {
                if let Some(reg) = registered
                    .iter()
                    .find(|r| **r != allowed && r.eq_ignore_ascii_case(allowed))
                {
                    return Err(ConfigError::RepoCasingMismatch {
                        var,
                        allowed: allowed.to_string(),
                        registered: (*reg).to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Resumen sin secretos para el log de arranque.
    pub fn summary(&self) -> String {
        let mut sources: Vec<&str> = self.hooks.secrets.keys().map(String::as_str).collect();
        sources.sort_unstable();
        format!(
            "github={} github_allowed_repos={} gitlab={} gitlab_allowed_repos={} hooks=[{}] hook_kinds={} alertmanager={} grafana={} max_body_bytes={}",
            self.github.is_some(),
            self.github.as_ref().map_or(0, |g| g.allowed_repos.len()),
            self.gitlab.is_some(),
            self.gitlab.as_ref().map_or(0, |g| g.allowed_repos.len()),
            sources.join(","),
            self.hooks.schemas.len(),
            self.alertmanager_token.is_some(),
            self.grafana_token.is_some(),
            self.max_body_bytes,
        )
    }
}

/// Misma validación de formato que `ak_policy::repos` (`dueño/repo` en GitHub; en GitLab admite
/// subgrupos `grupo/[subgrupos/]proyecto`). Rechaza comodines (`*`), espacios, controles y
/// segmentos que empiecen con `-` o `.`.
fn valid_repo_name(name: &str, allow_subgroups: bool) -> bool {
    if !ak_domain::is_safe_project_field(name) {
        return false;
    }
    if !allow_subgroups && name.len() > MAX_GITHUB_REPO_NAME_BYTES {
        return false;
    }
    let parts: Vec<&str> = name.split('/').collect();
    let valid_len = if allow_subgroups {
        (2..=MAX_GITLAB_PATH_SEGMENTS).contains(&parts.len())
    } else {
        parts.len() == 2
    };
    valid_len && parts.iter().all(|part| valid_name_part(part))
}

fn valid_name_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['-', '.'])
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Lista de ids numéricos separados por coma (`AK_GITHUB_SELF_APP_IDS`, `AK_GITLAB_SELF_USER_IDS`).
fn id_list(vars: &BTreeMap<String, String>, var: &str) -> Result<Vec<u64>, ConfigError> {
    match vars.get(var) {
        None => Ok(Vec::new()),
        Some(value) => value
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.parse::<u64>().map_err(|_| invalid(var, value)))
            .collect(),
    }
}

fn invalid(name: &str, value: &str) -> ConfigError {
    ConfigError::Invalid {
        name: name.to_string(),
        value: value.to_string(),
    }
}

/// Lee `var` o el archivo de `var_FILE`. Recorta el salto de línea final de los archivos.
fn secret(
    vars: &BTreeMap<String, String>,
    var: &str,
) -> Result<Option<Secret<String>>, ConfigError> {
    let file_var = format!("{var}{FILE_SUFFIX}");
    let value = match (vars.get(var), vars.get(&file_var)) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => return Err(ConfigError::BothValueAndFile(var.to_string())),
        (Some(value), None) => value.clone(),
        (None, Some(path)) => read_secret_file(var, Path::new(path))?,
    };
    let value = value.trim_end_matches(['\n', '\r']).to_string();
    if value.is_empty() {
        return Err(ConfigError::Empty(var.to_string()));
    }
    Ok(Some(Secret::new(value)))
}

fn read_secret_file(var: &str, path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::File {
        var: var.to_string(),
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        // Sin directorio de schemas real: un tempdir vacío por defecto.
        if !pairs.iter().any(|(k, _)| *k == HOOK_SCHEMAS_DIR) {
            all.push((
                HOOK_SCHEMAS_DIR.into(),
                std::env::temp_dir()
                    .join("ak-no-schemas")
                    .display()
                    .to_string(),
            ));
        }
        all
    }

    #[test]
    fn empty_environment_configures_nothing() {
        let config = IngressConfig::from_vars(vars(&[])).unwrap();
        assert!(config.github.is_none());
        assert!(config.gitlab.is_none());
        assert!(config.hooks.secrets.is_empty());
        assert!(config.alertmanager_token.is_none());
        assert_eq!(config.tenant, TenantId::INTERNAL);
        assert_eq!(config.max_body_bytes, DEFAULT_MAX_BODY_BYTES);
    }

    #[test]
    fn github_requires_self_identity() {
        let err = IngressConfig::from_vars(vars(&[(GITHUB_SECRET, "s")]))
            .err()
            .unwrap();
        assert!(matches!(err, ConfigError::MissingSelfIdentity));
        let config = IngressConfig::from_vars(vars(&[
            (GITHUB_SECRET, "s"),
            (GITHUB_SELF_LOGINS, " AgentKernel-Bot , agentkernel[bot]"),
            (GITHUB_SELF_APP_IDS, "123,456"),
            (GITHUB_ALLOWED_REPOS, " Acme/API "),
        ]))
        .unwrap();
        let github = config.github.unwrap();
        let identity = github.self_identity;
        assert!(identity.is_login("agentkernel-bot"));
        assert!(identity.is_login("AgentKernel[bot]"));
        assert!(!identity.is_login("octocat"));
        assert!(identity.is_app(456));
        assert_eq!(github.allowed_repos.canonical("acme/api"), Some("Acme/API"));
    }

    #[test]
    fn gitlab_requires_self_identity_and_accepts_a_file() {
        let err = IngressConfig::from_vars(vars(&[(GITLAB_TOKEN, "s")]))
            .err()
            .unwrap();
        assert!(matches!(err, ConfigError::MissingGitlabSelfIdentity));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gitlab");
        std::fs::write(&path, "tok-archivo\n").unwrap();
        let file_var = format!("{GITLAB_TOKEN}_FILE");
        let config = IngressConfig::from_vars(vars(&[
            (file_var.as_str(), path.to_str().unwrap()),
            (GITLAB_SELF_USERNAMES, " Project_15_Bot_abc "),
            (GITLAB_SELF_USER_IDS, "4242"),
            (GITLAB_ALLOWED_REPOS, " acme/platform/api "),
        ]))
        .unwrap();
        assert!(config.summary().contains("gitlab=true"));
        let gitlab = config.gitlab.unwrap();
        assert_eq!(gitlab.token.expose(), "tok-archivo");
        assert!(
            gitlab
                .self_identity
                .is_user(None, Some("project_15_bot_ABC"))
        );
        assert!(gitlab.self_identity.is_user(Some(4242), None));
        assert!(!gitlab.self_identity.is_user(Some(1), Some("root")));
        assert_eq!(
            gitlab.allowed_repos.canonical("ACME/PLATFORM/API"),
            Some("acme/platform/api")
        );
        let err =
            IngressConfig::from_vars(vars(&[(GITLAB_TOKEN, "s"), (GITLAB_SELF_USER_IDS, "x")]))
                .err()
                .unwrap();
        assert!(matches!(err, ConfigError::Invalid { .. }));
        let err = IngressConfig::from_vars(vars(&[
            (GITLAB_TOKEN, "s"),
            (file_var.as_str(), path.to_str().unwrap()),
        ]))
        .err()
        .unwrap();
        assert!(matches!(err, ConfigError::BothValueAndFile(_)));
    }

    #[test]
    fn github_and_gitlab_require_allowed_repos() {
        for raw in [None, Some(""), Some("   "), Some(" , , ")] {
            let mut gh_vars = vec![(GITHUB_SECRET, "s"), (GITHUB_SELF_LOGINS, "bot")];
            if let Some(raw) = raw {
                gh_vars.push((GITHUB_ALLOWED_REPOS, raw));
            }
            let err = IngressConfig::from_vars(vars(&gh_vars)).err().unwrap();
            assert!(
                matches!(err, ConfigError::MissingGithubAllowedRepos),
                "github {raw:?}: {err}"
            );

            let mut gl_vars = vec![(GITLAB_TOKEN, "t"), (GITLAB_SELF_USER_IDS, "42")];
            if let Some(raw) = raw {
                gl_vars.push((GITLAB_ALLOWED_REPOS, raw));
            }
            let err = IngressConfig::from_vars(vars(&gl_vars)).err().unwrap();
            assert!(
                matches!(err, ConfigError::MissingGitlabAllowedRepos),
                "gitlab {raw:?}: {err}"
            );
        }
    }

    #[test]
    fn allowed_repos_without_secret_is_rejected_unless_empty() {
        let err = IngressConfig::from_vars(vars(&[(GITHUB_ALLOWED_REPOS, "acme/api")]))
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ConfigError::AllowedReposWithoutSecret {
                list_var: GITHUB_ALLOWED_REPOS,
                secret_var: GITHUB_SECRET
            }
        ));
        let err = IngressConfig::from_vars(vars(&[(GITLAB_ALLOWED_REPOS, "acme/api")]))
            .err()
            .unwrap();
        assert!(matches!(
            err,
            ConfigError::AllowedReposWithoutSecret {
                list_var: GITLAB_ALLOWED_REPOS,
                secret_var: GITLAB_TOKEN
            }
        ));
        // Una variable vacía sin secreto equivale a forja desactivada.
        let cfg = IngressConfig::from_vars(vars(&[
            (GITHUB_ALLOWED_REPOS, "  "),
            (GITLAB_ALLOWED_REPOS, ""),
        ]))
        .unwrap();
        assert!(cfg.github.is_none());
        assert!(cfg.gitlab.is_none());
    }

    #[test]
    fn allowed_repos_rejects_invalid_wildcards_duplicates_and_limit() {
        let too_long = format!("org/{}", "a".repeat(MAX_GITHUB_REPO_NAME_BYTES));
        for bad in [
            "acme/*",
            "*/api",
            "*",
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
            let err = AllowedRepos::parse_github(bad).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidAllowedRepo { .. }),
                "github {bad:?}: {err}"
            );
        }

        // GitLab admite subgrupos, pero rechaza comodines y segmentos inválidos.
        let gl = AllowedRepos::parse_gitlab(" acme/platform/sub/api , other/repo ").unwrap();
        assert_eq!(gl.len(), 2);
        assert_eq!(
            gl.canonical("ACME/Platform/Sub/API"),
            Some("acme/platform/sub/api")
        );
        for bad in [
            "acme/*",
            "acme/*/api",
            "acme//api",
            "acme/.hidden/api",
            "acme/-bad/api",
            "sin-barra",
        ] {
            let err = AllowedRepos::parse_gitlab(bad).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidAllowedRepo { .. }),
                "gitlab {bad:?}: {err}"
            );
        }

        // Duplicados exactos o solo por mayúsculas.
        assert!(matches!(
            AllowedRepos::parse_github("acme/api, acme/api").unwrap_err(),
            ConfigError::DuplicateAllowedRepo { .. }
        ));
        assert!(matches!(
            AllowedRepos::parse_github("acme/api, Acme/API").unwrap_err(),
            ConfigError::DuplicateAllowedRepo { .. }
        ));
        assert!(matches!(
            AllowedRepos::parse_gitlab("acme/sub/api, ACME/SUB/API").unwrap_err(),
            ConfigError::DuplicateAllowedRepo { .. }
        ));

        // Tope de 64 entradas.
        let exact: Vec<String> = (0..MAX_ALLOWED_REPOS)
            .map(|i| format!("org/repo-{i}"))
            .collect();
        assert_eq!(
            AllowedRepos::parse_github(&exact.join(",")).unwrap().len(),
            MAX_ALLOWED_REPOS
        );
        let mut over = exact;
        over.push("org/repo-extra".to_string());
        assert!(matches!(
            AllowedRepos::parse_github(&over.join(",")).unwrap_err(),
            ConfigError::TooManyAllowedRepos {
                max: MAX_ALLOWED_REPOS,
                ..
            }
        ));
        assert!(matches!(
            AllowedRepos::parse_gitlab(&over.join(",")).unwrap_err(),
            ConfigError::TooManyAllowedRepos {
                max: MAX_ALLOWED_REPOS,
                ..
            }
        ));
    }

    #[test]
    fn check_repo_casing_rejects_mismatch_naming_both() {
        let cfg = IngressConfig::from_vars(vars(&[
            (GITHUB_SECRET, "s"),
            (GITHUB_SELF_LOGINS, "bot"),
            (GITHUB_ALLOWED_REPOS, "Acme/API"),
            (GITLAB_TOKEN, "t"),
            (GITLAB_SELF_USER_IDS, "1"),
            (GITLAB_ALLOWED_REPOS, "org/Service"),
        ]))
        .unwrap();

        cfg.check_repo_casing(["Acme/API", "org/Service", "other/repo"])
            .unwrap();

        let err = cfg.check_repo_casing(["acme/api"]).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::RepoCasingMismatch { .. }));
        assert!(
            msg.contains("Acme/API") && msg.contains("acme/api"),
            "{msg}"
        );

        let err = cfg
            .check_repo_casing(["Acme/API", "org/service"])
            .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, ConfigError::RepoCasingMismatch { .. }));
        assert!(
            msg.contains("org/Service") && msg.contains("org/service"),
            "{msg}"
        );
    }

    #[test]
    fn secrets_from_file_and_hook_sources() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deploy");
        std::fs::write(&path, "desde-archivo\n").unwrap();
        let config = IngressConfig::from_vars(vars(&[
            ("AK_HOOK_SECRET_DEPLOY_BOT_FILE", path.to_str().unwrap()),
            ("AK_HOOK_SECRET_BILLING", "b"),
            (ALERTMANAGER_TOKEN, "am"),
        ]))
        .unwrap();
        assert_eq!(
            config.hooks.secrets["deploy-bot"].expose(),
            b"desde-archivo"
        );
        assert_eq!(config.hooks.secrets["billing"].expose(), b"b");
        assert!(!config.summary().contains("desde-archivo"));
        assert_eq!(config.alertmanager_token.unwrap().expose(), "am");
    }

    #[test]
    fn rejects_ambiguous_or_empty_secrets() {
        let err = IngressConfig::from_vars(vars(&[
            (ALERTMANAGER_TOKEN, "a"),
            ("AK_ALERTMANAGER_TOKEN_FILE", "/x"),
        ]))
        .err()
        .unwrap();
        assert!(matches!(err, ConfigError::BothValueAndFile(_)));
        let err = IngressConfig::from_vars(vars(&[(GRAFANA_TOKEN, "")]))
            .err()
            .unwrap();
        assert!(matches!(err, ConfigError::Empty(_)));
        let err = IngressConfig::from_vars(vars(&[(MAX_BODY_BYTES, "0")]))
            .err()
            .unwrap();
        assert!(matches!(err, ConfigError::Invalid { .. }));
    }

    #[test]
    fn errors_never_print_secret_values() {
        let err = IngressConfig::from_vars(vars(&[(GITHUB_SECRET, "super-secreto")]))
            .err()
            .unwrap();
        assert!(!err.to_string().contains("super-secreto"));
    }
}
