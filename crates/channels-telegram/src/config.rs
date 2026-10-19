//! Configuración desde el entorno (ADR-0033 §3, ADR-0061). El token del bot y la key de la API
//! viajan como `Secret` desde que se leen (invariante 5) y ningún error repite su valor. Los
//! chats de `AK_TELEGRAM_CHAT_IDS` son el único destino posible.

use std::path::PathBuf;
use std::time::Duration;

use ak_telemetry::Secret;

pub const DEFAULT_TELEGRAM_API: &str = "https://api.telegram.org";
pub const DEFAULT_POLL: Duration = Duration::from_secs(1);
pub const DEFAULT_DIGEST: Duration = Duration::from_secs(3600);
/// Tope de chats de la allowlist: es una lista de teléfonos de humanos, no un broadcast.
pub const MAX_CHATS: usize = 20;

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
    /// Token del bot de @BotFather (`<id>:<secreto>`). Va en la ruta de cada llamada a la Bot
    /// API, así que ninguna URL de Telegram se registra.
    pub bot_token: Secret<String>,
    /// Allowlist de chats: el único destino de los avisos.
    pub chat_ids: Vec<i64>,
    pub telegram_api: String,
    /// Base de la API de AgentKernel (`ak-server`), p. ej. `http://127.0.0.1:8080`.
    pub api_url: String,
    /// Key de la API con scope `read` solamente (ADR-0033 §3).
    pub api_key: Secret<String>,
    pub poll_interval: Duration,
    pub digest_interval: Duration,
    pub realtime_prefixes: Vec<String>,
    pub start: Start,
    /// Archivo donde se guarda el último `seq` procesado; sin él, cada arranque empieza en `start`.
    pub cursor_file: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(
        "falta la variable de entorno {name} ({what}): el adaptador de Telegram no arranca sin ella"
    )]
    Missing {
        name: &'static str,
        what: &'static str,
    },
    #[error("{name} inválida: {reason}")]
    Invalid { name: &'static str, reason: String },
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

fn invalid(name: &'static str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        name,
        reason: reason.to_owned(),
    }
}

/// `<id numérico>:<secreto>` con el alfabeto de la Bot API. Nunca se imprime el valor.
fn bot_token(value: String) -> Result<Secret<String>, ConfigError> {
    let name = "AK_TELEGRAM_BOT_TOKEN";
    let shape = value.split_once(':').is_some_and(|(id, secret)| {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && secret.len() >= 20
            && secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    if shape {
        Ok(Secret::new(value))
    } else {
        Err(invalid(
            name,
            "tiene que tener la forma <id>:<secreto> que entrega @BotFather",
        ))
    }
}

/// Ids numéricos separados por comas (los grupos son negativos). Un `@usuario` no vale: el
/// destino tiene que ser un chat fijo, no un nombre que otro puede tomar.
fn chat_ids(raw: &str) -> Result<Vec<i64>, ConfigError> {
    let name = "AK_TELEGRAM_CHAT_IDS";
    let mut ids = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.parse::<i64>() {
            Ok(id) if id != 0 => {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            _ => {
                return Err(invalid(
                    name,
                    "lista de ids numéricos de chat separados por comas (sin @usuario)",
                ));
            }
        }
    }
    if ids.is_empty() {
        return Err(invalid(name, "la lista está vacía"));
    }
    if ids.len() > MAX_CHATS {
        return Err(invalid(name, &format!("a lo sumo {MAX_CHATS} chats")));
    }
    Ok(ids)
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
        Err(invalid(
            name,
            "https://, o http:// solo hacia 127.0.0.1/localhost",
        ))
    }
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let bot_token = bot_token(required(
            &lookup,
            "AK_TELEGRAM_BOT_TOKEN",
            "token del bot de @BotFather",
        )?)?;
        let chat_ids = chat_ids(&required(
            &lookup,
            "AK_TELEGRAM_CHAT_IDS",
            "ids de los chats que reciben avisos",
        )?)?;
        let api_key = required(
            &lookup,
            "AK_API_KEY",
            "key de la API de AgentKernel con scope read",
        )?;
        if !api_key.starts_with("ak_") {
            return Err(invalid("AK_API_KEY", "tiene que empezar con ak_"));
        }
        let api_key = Secret::new(api_key);
        let api_url = base_url(
            "AK_API_URL",
            &required(
                &lookup,
                "AK_API_URL",
                "URL de ak-server, p. ej. http://127.0.0.1:8080",
            )?,
        )?;
        let telegram_api = base_url(
            "AK_TELEGRAM_API_URL",
            &lookup("AK_TELEGRAM_API_URL")
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TELEGRAM_API.to_owned()),
        )?;
        // El tope de 4 s deja margen para el criterio de E7-S6 (aviso en menos de 5 s).
        let poll_interval = number(&lookup, "AK_TELEGRAM_POLL_MS", 100..=4000)?
            .map_or(DEFAULT_POLL, Duration::from_millis);
        let digest_interval = number(&lookup, "AK_TELEGRAM_DIGEST_SECS", 60..=7 * 86_400)?
            .map_or(DEFAULT_DIGEST, Duration::from_secs);
        let cursor_file = lookup("AK_TELEGRAM_CURSOR_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from);
        Ok(Self {
            bot_token,
            chat_ids,
            telegram_api,
            api_url,
            api_key,
            poll_interval,
            digest_interval,
            realtime_prefixes: ak_notify::DEFAULT_REALTIME
                .iter()
                .map(|p| (*p).to_owned())
                .collect(),
            start: Start::Tail,
            cursor_file,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const TOKEN: &str = "123456:AAsecretoSecretoSecreto-_xyz";

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    const FULL: &[(&str, &str)] = &[
        ("AK_TELEGRAM_BOT_TOKEN", TOKEN),
        ("AK_TELEGRAM_CHAT_IDS", "111, -1002222,111"),
        ("AK_API_KEY", "ak_0123456789abcdef_secreto"),
        ("AK_API_URL", "http://127.0.0.1:8090"),
    ];

    fn with<'a>(name: &'a str, value: &'a str) -> Vec<(&'a str, &'a str)> {
        let mut pairs: Vec<_> = FULL.iter().copied().filter(|(k, _)| *k != name).collect();
        pairs.push((name, value));
        pairs
    }

    #[test]
    fn missing_variables_stop_the_adapter_with_a_clear_error() {
        for name in [
            "AK_TELEGRAM_BOT_TOKEN",
            "AK_TELEGRAM_CHAT_IDS",
            "AK_API_KEY",
            "AK_API_URL",
        ] {
            let pairs: Vec<_> = FULL.iter().copied().filter(|(k, _)| *k != name).collect();
            let err = Config::from_lookup(env(&pairs)).unwrap_err();
            let text = err.to_string();
            assert!(
                matches!(err, ConfigError::Missing { name: n, .. } if n == name),
                "{text}"
            );
            assert!(text.contains(name) && text.contains("no arranca"), "{text}");
        }
    }

    #[test]
    fn defaults_apply_chats_are_deduplicated_and_debug_hides_secrets() {
        let config = Config::from_lookup(env(FULL)).unwrap();
        assert_eq!(config.chat_ids, vec![111, -1002222]);
        assert_eq!(config.telegram_api, DEFAULT_TELEGRAM_API);
        assert_eq!(config.poll_interval, DEFAULT_POLL);
        assert_eq!(config.digest_interval, DEFAULT_DIGEST);
        assert_eq!(config.start, Start::Tail);
        let debug = format!("{config:?}");
        assert!(
            !debug.contains("secreto") && !debug.contains("Secreto"),
            "{debug}"
        );
    }

    #[test]
    fn a_malformed_token_is_rejected_without_echoing_it() {
        for bad in [
            "xoxb-secretoSecretoSecreto",
            "abc:secretoSecretoSecretoSecreto",
            "123:corto",
            "123:secreto con espacios secreto",
        ] {
            let text = Config::from_lookup(env(&with("AK_TELEGRAM_BOT_TOKEN", bad)))
                .unwrap_err()
                .to_string();
            assert!(text.contains("AK_TELEGRAM_BOT_TOKEN"), "{text}");
            let tail = bad.split_once(':').map_or(bad, |(_, t)| t);
            assert!(!text.contains(tail), "{text}");
        }
    }

    #[test]
    fn chats_are_numeric_ids_only() {
        for bad in ["@mikel", "", " , ", "12a", "0", "1,2,@x"] {
            assert!(
                Config::from_lookup(env(&with("AK_TELEGRAM_CHAT_IDS", bad))).is_err(),
                "{bad:?}"
            );
        }
        let many = (1..=21)
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(Config::from_lookup(env(&with("AK_TELEGRAM_CHAT_IDS", &many))).is_err());
    }

    #[test]
    fn plain_http_only_to_loopback_and_poll_is_bounded() {
        for (name, value) in [
            ("AK_API_URL", "http://ak.example.com"),
            ("AK_TELEGRAM_API_URL", "http://api.telegram.org"),
            ("AK_TELEGRAM_POLL_MS", "9000"),
            ("AK_TELEGRAM_DIGEST_SECS", "10"),
            ("AK_API_KEY", "secreto-sin-prefijo"),
        ] {
            let err = Config::from_lookup(env(&with(name, value))).unwrap_err();
            assert!(err.to_string().contains(name), "{err}");
            assert!(!err.to_string().contains("secreto"), "{err}");
        }
        let config =
            Config::from_lookup(env(&with("AK_TELEGRAM_API_URL", "http://127.0.0.1:9/"))).unwrap();
        assert_eq!(config.telegram_api, "http://127.0.0.1:9");
    }
}
