//! Configuración del despachador por variables de entorno (ADR-0032). Los secretos de firma van
//! en `AK_OUTHOOK_SECRET_<NOMBRE>` o en el archivo de `<VAR>_FILE`, nunca en las dos.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use ak_telemetry::Secret;
pub use ipnet::IpNet;

pub const SECRET_PREFIX: &str = "AK_OUTHOOK_SECRET_";
const FILE_SUFFIX: &str = "_FILE";
pub const ALLOW_CIDRS: &str = "AK_HOOKS_ALLOW_CIDRS";
pub const ALLOW_HTTP: &str = "AK_HOOKS_ALLOW_HTTP";
pub const MAX_ATTEMPTS: &str = "AK_HOOKS_MAX_ATTEMPTS";
pub const BACKOFF_BASE_MS: &str = "AK_HOOKS_BACKOFF_BASE_MS";
pub const BACKOFF_MAX_MS: &str = "AK_HOOKS_BACKOFF_MAX_MS";
pub const TIMEOUT_MS: &str = "AK_HOOKS_TIMEOUT_MS";
pub const MAX_RESPONSE_BYTES: &str = "AK_HOOKS_MAX_RESPONSE_BYTES";
pub const INTERVAL_MS: &str = "AK_HOOKS_INTERVAL_MS";

pub const DEFAULT_MAX_ATTEMPTS: u32 = 10;
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_secs(5);
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(3600);
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("valor inválido en {name}: {value:?}")]
    Invalid { name: String, value: String },
    #[error("{0} y {0}_FILE están definidas a la vez; usar solo una")]
    BothValueAndFile(String),
    #[error("{0} está vacía")]
    Empty(String),
    #[error("no se pudo leer {var}_FILE ({path}): {source}")]
    File {
        var: String,
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Configuración del despachador. Sin `Debug`: lleva secretos.
#[derive(Clone)]
pub struct HooksConfig {
    /// Secreto de firma por nombre de suscripción.
    pub secrets: HashMap<String, Secret<Vec<u8>>>,
    /// Destinos permitidos aunque la guarda SSRF los bloquee (red privada, loopback...).
    pub allow_cidrs: Vec<IpNet>,
    /// `http://` además de `https://` (dev y tests).
    pub allow_http: bool,
    pub max_attempts: u32,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// Tope de conexión y de la petición completa.
    pub timeout: Duration,
    /// Lo que se lee de la respuesta; el resto se descarta sin leer.
    pub max_response_bytes: usize,
    /// Espera entre pasadas sin progreso.
    pub interval: Duration,
}

impl Default for HooksConfig {
    fn default() -> Self {
        Self {
            secrets: HashMap::new(),
            allow_cidrs: Vec::new(),
            allow_http: false,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
            timeout: DEFAULT_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            interval: DEFAULT_INTERVAL,
        }
    }
}

impl HooksConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(std::env::vars())
    }

    pub fn from_vars(
        vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, ConfigError> {
        let vars: BTreeMap<String, String> = vars.into_iter().collect();
        let mut config = Self::default();

        for name in vars.keys() {
            let Some(rest) = name.strip_prefix(SECRET_PREFIX) else {
                continue;
            };
            let base = rest.strip_suffix(FILE_SUFFIX).unwrap_or(rest);
            let subscription = base.to_ascii_lowercase().replace('_', "-");
            if !valid_name(&subscription) {
                return Err(invalid(name, &subscription));
            }
            if config.secrets.contains_key(&subscription) {
                continue;
            }
            if let Some(value) = secret(&vars, &format!("{SECRET_PREFIX}{base}"))? {
                config.secrets.insert(
                    subscription,
                    Secret::new(value.expose().as_bytes().to_vec()),
                );
            }
        }

        if let Some(raw) = vars.get(ALLOW_CIDRS) {
            config.allow_cidrs = parse_cidrs(raw).ok_or_else(|| invalid(ALLOW_CIDRS, raw))?;
        }
        if let Some(raw) = vars.get(ALLOW_HTTP) {
            config.allow_http = match raw.trim() {
                "true" | "1" => true,
                "false" | "0" | "" => false,
                _ => return Err(invalid(ALLOW_HTTP, raw)),
            };
        }
        config.max_attempts = number(&vars, MAX_ATTEMPTS, 1..=100)?.unwrap_or(config.max_attempts);
        if let Some(ms) = number(&vars, BACKOFF_BASE_MS, 0..=86_400_000)? {
            config.backoff_base = Duration::from_millis(u64::from(ms));
        }
        if let Some(ms) = number(&vars, BACKOFF_MAX_MS, 0..=86_400_000)? {
            config.backoff_max = Duration::from_millis(u64::from(ms));
        }
        if let Some(ms) = number(&vars, TIMEOUT_MS, 100..=60_000)? {
            config.timeout = Duration::from_millis(u64::from(ms));
        }
        if let Some(bytes) = number(&vars, MAX_RESPONSE_BYTES, 0..=10 * 1024 * 1024)? {
            config.max_response_bytes = bytes as usize;
        }
        if let Some(ms) = number(&vars, INTERVAL_MS, 10..=600_000)? {
            config.interval = Duration::from_millis(u64::from(ms));
        }
        Ok(config)
    }

    /// Espera antes del intento `attempt + 1`, tras `attempt` fallidos (1, 2, ...):
    /// `base·2^(attempt-1)`, con tope en `backoff_max`.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let exponent = attempt.saturating_sub(1).min(31);
        self.backoff_base
            .checked_mul(1u32 << exponent)
            .unwrap_or(self.backoff_max)
            .min(self.backoff_max)
    }

    /// Resumen sin secretos para el log de arranque.
    pub fn summary(&self) -> String {
        let mut names: Vec<&str> = self.secrets.keys().map(String::as_str).collect();
        names.sort_unstable();
        format!(
            "secrets=[{}] allow_cidrs={} allow_http={} max_attempts={} backoff_base_ms={} \
             backoff_max_ms={} timeout_ms={} max_response_bytes={}",
            names.join(","),
            self.allow_cidrs.len(),
            self.allow_http,
            self.max_attempts,
            self.backoff_base.as_millis(),
            self.backoff_max.as_millis(),
            self.timeout.as_millis(),
            self.max_response_bytes,
        )
    }
}

/// Nombre de suscripción válido (mismo CHECK que `hook_subscriptions.name`).
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z'))
        && name.len() <= 63
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-'))
}

/// Patrón de kind suscribible (mismo CHECK que `hook_kinds_valid`): exacto o `prefijo.*`, solo
/// de las familias `issue`, `run`, `approval` y `objective`.
pub fn valid_kind_pattern(pattern: &str) -> bool {
    let mut parts = pattern.split('.');
    let Some(family) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    let segment = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    };
    ak_store::hooks::FAMILIES.contains(&family)
        && !rest.is_empty()
        && rest[..rest.len() - 1].iter().all(|s| segment(s))
        && (rest[rest.len() - 1] == "*" || segment(rest[rest.len() - 1]))
}

/// Variable del secreto de una suscripción (`deploy-bot` → `AK_OUTHOOK_SECRET_DEPLOY_BOT`).
pub fn secret_var(name: &str) -> String {
    format!(
        "{SECRET_PREFIX}{}",
        name.to_ascii_uppercase().replace('-', "_")
    )
}

/// CIDRs separados por coma; una IP sola vale como /32 o /128. Vacío: ninguno.
pub fn parse_cidrs(raw: &str) -> Option<Vec<IpNet>> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<IpNet>()
                .ok()
                .or_else(|| s.parse::<std::net::IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

fn number(
    vars: &BTreeMap<String, String>,
    name: &str,
    range: std::ops::RangeInclusive<u32>,
) -> Result<Option<u32>, ConfigError> {
    vars.get(name)
        .map(|raw| {
            raw.trim()
                .parse::<u32>()
                .ok()
                .filter(|n| range.contains(n))
                .ok_or_else(|| invalid(name, raw))
        })
        .transpose()
}

fn invalid(name: &str, value: &str) -> ConfigError {
    ConfigError::Invalid {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

fn secret(
    vars: &BTreeMap<String, String>,
    var: &str,
) -> Result<Option<Secret<String>>, ConfigError> {
    let file_var = format!("{var}{FILE_SUFFIX}");
    let value = match (vars.get(var), vars.get(&file_var)) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => return Err(ConfigError::BothValueAndFile(var.to_owned())),
        (Some(value), None) => value.clone(),
        (None, Some(path)) => {
            std::fs::read_to_string(path).map_err(|source| ConfigError::File {
                var: var.to_owned(),
                path: PathBuf::from(path),
                source,
            })?
        }
    };
    let value = value.trim_end_matches(['\n', '\r']).to_owned();
    if value.is_empty() {
        return Err(ConfigError::Empty(var.to_owned()));
    }
    Ok(Some(Secret::new(value)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn defaults_without_variables() {
        let config = HooksConfig::from_vars(vars(&[])).unwrap();
        assert!(config.secrets.is_empty());
        assert!(config.allow_cidrs.is_empty());
        assert!(!config.allow_http);
        assert_eq!(config.max_attempts, 10);
        assert_eq!(config.timeout, DEFAULT_TIMEOUT);
    }

    #[test]
    fn secrets_from_value_or_file_never_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        std::fs::write(&path, "de-archivo\n").unwrap();
        let config = HooksConfig::from_vars(vars(&[
            ("AK_OUTHOOK_SECRET_DEPLOY_BOT", "s3cr3t"),
            ("AK_OUTHOOK_SECRET_CRM_FILE", path.to_str().unwrap()),
        ]))
        .unwrap();
        assert_eq!(config.secrets["deploy-bot"].expose(), b"s3cr3t");
        assert_eq!(config.secrets["crm"].expose(), b"de-archivo");
        assert!(!config.summary().contains("s3cr3t"));
        assert!(matches!(
            HooksConfig::from_vars(vars(&[
                ("AK_OUTHOOK_SECRET_X", "a"),
                ("AK_OUTHOOK_SECRET_X_FILE", "/x"),
            ])),
            Err(ConfigError::BothValueAndFile(_))
        ));
        assert!(matches!(
            HooksConfig::from_vars(vars(&[("AK_OUTHOOK_SECRET_X", "")])),
            Err(ConfigError::Empty(_))
        ));
        assert_eq!(secret_var("deploy-bot"), "AK_OUTHOOK_SECRET_DEPLOY_BOT");
    }

    #[test]
    fn rejects_invalid_values() {
        for (name, value) in [
            (ALLOW_CIDRS, "10.0.0.0/33"),
            (ALLOW_CIDRS, "localhost"),
            (ALLOW_HTTP, "quizás"),
            (MAX_ATTEMPTS, "0"),
            (MAX_ATTEMPTS, "diez"),
            (TIMEOUT_MS, "10"),
            ("AK_OUTHOOK_SECRET_9X", "s"),
        ] {
            assert!(
                HooksConfig::from_vars(vars(&[(name, value)])).is_err(),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn parses_allowlist_with_plain_addresses() {
        let config =
            HooksConfig::from_vars(vars(&[(ALLOW_CIDRS, "127.0.0.1, 10.1.0.0/16,::1")])).unwrap();
        assert_eq!(config.allow_cidrs.len(), 3);
        assert_eq!(config.allow_cidrs[0].to_string(), "127.0.0.1/32");
    }

    #[test]
    fn kind_patterns_follow_the_table_check() {
        for ok in [
            "issue.*",
            "run.finished",
            "approval.request.*",
            "objective.met",
        ] {
            assert!(valid_kind_pattern(ok), "{ok}");
        }
        for bad in [
            "*",
            "issue",
            "issue.",
            "api_key.*",
            "issue.*.x",
            "Issue.*",
            "run..x",
            "",
        ] {
            assert!(!valid_kind_pattern(bad), "{bad}");
        }
        assert!(valid_name("deploy-bot") && !valid_name("Deploy") && !valid_name("9x"));
    }

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let config = HooksConfig {
            backoff_base: Duration::from_secs(5),
            backoff_max: Duration::from_secs(60),
            ..HooksConfig::default()
        };
        let waits: Vec<u64> = (1..=6).map(|n| config.backoff(n).as_secs()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 60, 60]);
        assert_eq!(config.backoff(1000).as_secs(), 60);
    }
}
