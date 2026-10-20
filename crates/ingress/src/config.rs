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

const GITHUB_SECRET: &str = "AK_GITHUB_WEBHOOK_SECRET";
const GITHUB_SELF_LOGINS: &str = "AK_GITHUB_SELF_LOGINS";
const GITHUB_SELF_APP_IDS: &str = "AK_GITHUB_SELF_APP_IDS";
const GITLAB_TOKEN: &str = "AK_GITLAB_WEBHOOK_TOKEN";
const GITLAB_SELF_USERNAMES: &str = "AK_GITLAB_SELF_USERNAMES";
const GITLAB_SELF_USER_IDS: &str = "AK_GITLAB_SELF_USER_IDS";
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

pub struct GitlabConfig {
    /// Token secreto del webhook (`X-Gitlab-Token`): GitLab no firma, manda el token tal cual.
    pub token: Secret<String>,
    pub self_identity: GitlabIdentity,
}

pub struct GithubConfig {
    pub secret: Secret<Vec<u8>>,
    pub self_identity: SelfIdentity,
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
            None => None,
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
                Some(GithubConfig {
                    secret: Secret::new(secret.expose().as_bytes().to_vec()),
                    self_identity,
                })
            }
        };

        let gitlab = match secret(&vars, GITLAB_TOKEN)? {
            None => None,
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
                Some(GitlabConfig {
                    token,
                    self_identity,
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

    /// Resumen sin secretos para el log de arranque.
    pub fn summary(&self) -> String {
        let mut sources: Vec<&str> = self.hooks.secrets.keys().map(String::as_str).collect();
        sources.sort_unstable();
        format!(
            "github={} gitlab={} hooks=[{}] hook_kinds={} alertmanager={} grafana={} max_body_bytes={}",
            self.github.is_some(),
            self.gitlab.is_some(),
            sources.join(","),
            self.hooks.schemas.len(),
            self.alertmanager_token.is_some(),
            self.grafana_token.is_some(),
            self.max_body_bytes,
        )
    }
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
        ]))
        .unwrap();
        let identity = config.github.unwrap().self_identity;
        assert!(identity.is_login("agentkernel-bot"));
        assert!(identity.is_login("AgentKernel[bot]"));
        assert!(!identity.is_login("octocat"));
        assert!(identity.is_app(456));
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
