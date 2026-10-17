//! Configuración del adaptador desde el entorno. Los tokens viajan como `Secret` desde que se
//! leen (invariante 5); si falta uno, el adaptador no arranca. No hay ninguna URL pública que
//! configurar: Socket Mode abre la conexión desde adentro.

use std::path::PathBuf;
use std::time::Duration;

use ak_telemetry::Secret;

use crate::approvers::{Approvers, ApproversError};
use crate::socket::Backoff;

pub const DEFAULT_SLACK_API: &str = "https://slack.com/api";
pub const DEFAULT_APPROVERS_FILE: &str = "policies/approvers.toml";
pub const DEFAULT_POLL: Duration = Duration::from_secs(1);
pub const DEFAULT_DIGEST: Duration = Duration::from_secs(3600);
/// Prefijos de `kind` que salen en tiempo real (E7-S3): incidentes, aprobaciones y breakers.
pub const DEFAULT_REALTIME: &[&str] = ak_notify::DEFAULT_REALTIME;

/// Dónde empieza a leer el log de eventos cuando no hay cursor guardado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Desde el último evento existente: lo anterior al arranque no se notifica.
    Tail,
    /// Desde el evento siguiente a ese `seq`.
    After(i64),
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Token de la app (`xapp-…`, scope `connections:write`): solo abre Socket Mode.
    pub app_token: Secret<String>,
    /// Token del bot (`xoxb-…`): publica mensajes.
    pub bot_token: Secret<String>,
    /// Canal (`C…`) donde salen las notificaciones que no van a un hilo.
    pub channel: String,
    pub slack_api: String,
    /// Base de la API de AgentKernel (`ak-server`), p. ej. `http://127.0.0.1:8080`.
    pub api_url: String,
    /// Key de la API con scopes `read` y `operate` (nunca `approve`; ADR-0027).
    pub api_key: Secret<String>,
    pub approvers: Approvers,
    pub poll_interval: Duration,
    pub digest_interval: Duration,
    pub realtime_prefixes: Vec<String>,
    pub start: Start,
    /// Archivo donde se guarda el último `seq` procesado; sin él, cada arranque empieza en `start`.
    pub cursor_file: Option<PathBuf>,
    pub backoff: Backoff,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "falta la variable de entorno {name} ({what}): el adaptador de Slack no arranca sin ella"
    )]
    Missing {
        name: &'static str,
        what: &'static str,
    },
    #[error("{name} inválida: {reason}")]
    Invalid { name: &'static str, reason: String },
    #[error(transparent)]
    Approvers(#[from] ApproversError),
}

fn required(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    what: &'static str,
) -> Result<String, ConfigError> {
    match lookup(name) {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_owned()),
        _ => Err(ConfigError::Missing { name, what }),
    }
}

fn token(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    what: &'static str,
    prefix: &str,
) -> Result<Secret<String>, ConfigError> {
    let value = required(lookup, name, what)?;
    if !value.starts_with(prefix) {
        // Nunca se imprime el valor: podría ser el otro token puesto en la variable equivocada.
        return Err(ConfigError::Invalid {
            name,
            reason: format!("tiene que empezar con {prefix}"),
        });
    }
    Ok(Secret::new(value))
}

fn number(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    range: std::ops::RangeInclusive<u64>,
) -> Result<Option<u64>, ConfigError> {
    let Some(raw) = lookup(name).filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    match raw.trim().parse::<u64>() {
        Ok(n) if range.contains(&n) => Ok(Some(n)),
        _ => Err(ConfigError::Invalid {
            name,
            reason: format!("entero entre {} y {}", range.start(), range.end()),
        }),
    }
}

/// `https://…`, o `http://` solo hacia loopback (dev y tests).
fn base_url(name: &'static str, value: &str) -> Result<String, ConfigError> {
    let value = value.trim_end_matches('/');
    let loopback = ["http://127.0.0.1", "http://localhost", "http://[::1]"]
        .iter()
        .any(|p| {
            value == *p
                || value.starts_with(&format!("{p}:"))
                || value.starts_with(&format!("{p}/"))
        });
    if value.starts_with("https://") || loopback {
        Ok(value.to_owned())
    } else {
        Err(ConfigError::Invalid {
            name,
            reason: "https://, o http:// solo hacia 127.0.0.1/localhost".to_owned(),
        })
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let app_token = token(
            &lookup,
            "AK_SLACK_APP_TOKEN",
            "token de la app de Slack, xapp-…",
            "xapp-",
        )?;
        let bot_token = token(
            &lookup,
            "AK_SLACK_BOT_TOKEN",
            "token del bot de Slack, xoxb-…",
            "xoxb-",
        )?;
        let api_key = token(
            &lookup,
            "AK_API_KEY",
            "key de la API de AgentKernel con scopes read y operate",
            "ak_",
        )?;
        let channel = required(&lookup, "AK_SLACK_CHANNEL", "id del canal de Slack, C…")?;
        if !channel
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(ConfigError::Invalid {
                name: "AK_SLACK_CHANNEL",
                reason: "es el id del canal (C…), no su nombre".to_owned(),
            });
        }
        let api_url = base_url(
            "AK_API_URL",
            &required(
                &lookup,
                "AK_API_URL",
                "URL de ak-server, p. ej. http://127.0.0.1:8080",
            )?,
        )?;
        let slack_api = base_url(
            "AK_SLACK_API_URL",
            &lookup("AK_SLACK_API_URL").unwrap_or_else(|| DEFAULT_SLACK_API.to_owned()),
        )?;
        let approvers_path = PathBuf::from(
            lookup("AK_SLACK_APPROVERS_FILE").unwrap_or_else(|| DEFAULT_APPROVERS_FILE.to_owned()),
        );
        let mut approvers = match Approvers::load(&approvers_path)? {
            Some(approvers) => approvers,
            None => {
                tracing::warn!(
                    path = %approvers_path.display(),
                    "no existe la lista de aprobadores: nadie puede aprobar desde Slack"
                );
                Approvers::default()
            }
        };
        // La key `approve` personal de cada aprobador (ADR-0047), nunca la del adaptador.
        approvers.resolve_keys(&lookup)?;
        // El tope de 4 s deja margen para el criterio de E7-S3 (breaker en menos de 5 s).
        let poll_interval = number(&lookup, "AK_SLACK_POLL_MS", 100..=4000)?
            .map_or(DEFAULT_POLL, Duration::from_millis);
        let digest_interval = number(&lookup, "AK_SLACK_DIGEST_SECS", 60..=7 * 86_400)?
            .map_or(DEFAULT_DIGEST, Duration::from_secs);
        let cursor_file = lookup("AK_SLACK_CURSOR_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        Ok(Self {
            app_token,
            bot_token,
            channel,
            slack_api,
            api_url,
            api_key,
            approvers,
            poll_interval,
            digest_interval,
            realtime_prefixes: DEFAULT_REALTIME.iter().map(|p| (*p).to_owned()).collect(),
            start: Start::Tail,
            cursor_file,
            backoff: Backoff::default(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    const FULL: &[(&str, &str)] = &[
        ("AK_SLACK_APP_TOKEN", "xapp-1-secreto-app"),
        ("AK_SLACK_BOT_TOKEN", "xoxb-secreto-bot"),
        ("AK_API_KEY", "ak_0123456789abcdef_secreto"),
        ("AK_SLACK_CHANNEL", "C0123"),
        ("AK_API_URL", "http://127.0.0.1:8090"),
        ("AK_SLACK_APPROVERS_FILE", "/no/existe/approvers.toml"),
    ];

    fn without(name: &str) -> Vec<(&'static str, &'static str)> {
        FULL.iter().copied().filter(|(k, _)| *k != name).collect()
    }

    #[test]
    fn missing_tokens_stop_the_adapter_with_a_clear_error() {
        for name in ["AK_SLACK_APP_TOKEN", "AK_SLACK_BOT_TOKEN", "AK_API_KEY"] {
            let err = Config::from_lookup(env(&without(name))).unwrap_err();
            let text = err.to_string();
            assert!(
                matches!(err, ConfigError::Missing { name: n, .. } if n == name),
                "{text}"
            );
            assert!(text.contains(name) && text.contains("no arranca"), "{text}");
        }
    }

    #[test]
    fn swapped_tokens_are_rejected_without_echoing_them() {
        let mut pairs = without("AK_SLACK_APP_TOKEN");
        pairs.push(("AK_SLACK_APP_TOKEN", "xoxb-secreto-bot"));
        let text = Config::from_lookup(env(&pairs)).unwrap_err().to_string();
        assert!(text.contains("xapp-"), "{text}");
        assert!(!text.contains("secreto"), "{text}");
    }

    #[test]
    fn debug_never_shows_tokens_and_defaults_apply() {
        let config = Config::from_lookup(env(FULL)).unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("secreto"), "{debug}");
        assert_eq!(config.poll_interval, DEFAULT_POLL);
        assert_eq!(config.digest_interval, DEFAULT_DIGEST);
        assert_eq!(config.slack_api, DEFAULT_SLACK_API);
        assert!(config.approvers.is_empty());
        assert_eq!(config.start, Start::Tail);
    }

    #[test]
    fn plain_http_only_to_loopback_and_channel_is_an_id() {
        let mut pairs = without("AK_API_URL");
        pairs.push(("AK_API_URL", "http://ak.example.com"));
        assert!(Config::from_lookup(env(&pairs)).is_err());
        let mut pairs = without("AK_SLACK_CHANNEL");
        pairs.push(("AK_SLACK_CHANNEL", "#general"));
        assert!(Config::from_lookup(env(&pairs)).is_err());
        let mut pairs = FULL.to_vec();
        pairs.push(("AK_SLACK_POLL_MS", "9000"));
        assert!(Config::from_lookup(env(&pairs)).is_err());
    }
}
