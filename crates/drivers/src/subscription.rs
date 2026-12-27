//! Proveedor "suscripción" (E4-S5): la CLI con el login de claude.ai del usuario.
//! Solo uso interno: la fábrica lo rechaza fuera del tenant interno (E4-S1).

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::capabilities::Capabilities;
use crate::claude_cli::{ClaudeCodeCli, limit_reset_epoch};
use crate::env::SandboxEnv;
use crate::kinds::ProviderKind;
use crate::launcher::{API_KEY_RELAY_ENV, OAUTH_RELAY_ENV, OAuthToken};
use crate::port::{
    FailureKind, HealthError, Notification, PauseReason, ProviderAdapter, RoleDirective, RunOutcome,
};

/// Variable de entorno desde la que el operador entrega el token de la suscripción (`AK_AGENT_ENV`).
/// El arnés la extrae antes de `prepare_env` para enviarla por descriptor (FD 3, ADR-0078) y
/// `BLOCKED_NAMES` impide que llegue al entorno del proceso lanzado.
pub const OAUTH_TOKEN_ENV: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// Lista blanca por defecto del entorno de la CLI con suscripción. Todo lo demás se quita
/// antes de lanzar el proceso; el operador puede sumar nombres con
/// `FactoryConfig::allowed_env` (p. ej. credenciales de herramientas que emite el broker).
pub const DEFAULT_ALLOWED_ENV: [&str; 14] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TZ",
    "NO_COLOR",
    "RTK_DB_PATH",
    "RTK_TEE_DIR",
];

/// Prefijos que cambian de proveedor, de credencial o de endpoint (y harían facturar por
/// token o mandar el tráfico a otro lado). Se bloquean aunque estén en la lista blanca.
const BLOCKED_PREFIXES: [&str; 3] = ["ANTHROPIC_", "CLAUDE_CODE_USE_", "AWS_"];
/// Nombres sueltos con el mismo efecto que no caen en los prefijos, más las variables de entrega
/// del token OAuth y los descriptores de credenciales (ADR-0078 §2): nunca llegan al entorno del
/// proceso lanzado por ningún camino.
const BLOCKED_NAMES: [&str; 8] = [
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    OAUTH_TOKEN_ENV,
    "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
    OAUTH_RELAY_ENV,
    API_KEY_RELAY_ENV,
];

pub(crate) fn is_blocked(name: &str) -> bool {
    BLOCKED_PREFIXES.iter().any(|p| name.starts_with(p)) || BLOCKED_NAMES.contains(&name)
}

/// Métodos de login que son la suscripción: el login interactivo (`claude.ai`) y el token de
/// `claude setup-token` en `CLAUDE_CODE_OAUTH_TOKEN` (`oauth_token`, verificado por QA con
/// `auth status --json` real).
const SUBSCRIPTION_AUTH_METHODS: [&str; 2] = ["claude.ai", "oauth_token"];

/// Salida de `claude auth status --json` (2.1.285). Solo los campos que se usan: el resto
/// (email, organización) no se lee para que no termine en logs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthStatus {
    logged_in: bool,
    #[serde(default)]
    auth_method: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SubscriptionAdapter {
    probe: ClaudeCodeCli,
    probe_env: SandboxEnv,
    allowed_env: BTreeSet<String>,
}

impl SubscriptionAdapter {
    /// `probe_env` es el entorno con el que se consulta el login (necesita al menos `HOME`
    /// y `PATH`, donde la CLI guarda y busca sus credenciales).
    /// `extra_allowed_env` se suma a [`DEFAULT_ALLOWED_ENV`]; los prefijos bloqueados no se
    /// pueden habilitar.
    pub fn new(claude: ClaudeCodeCli, probe_env: SandboxEnv, extra_allowed_env: &[String]) -> Self {
        let allowed_env = DEFAULT_ALLOWED_ENV
            .iter()
            .map(|s| (*s).to_owned())
            .chain(extra_allowed_env.iter().cloned())
            .collect();
        Self {
            probe: claude,
            probe_env,
            allowed_env,
        }
    }
}

impl ProviderAdapter for SubscriptionAdapter {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Subscription
    }

    /// La suscripción no expone controles de cache ni herramientas de contexto de la API.
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    fn prepare_env(&self, env: &mut SandboxEnv) {
        env.retain(|name| self.allowed_env.contains(name) && !is_blocked(name));
    }

    /// En la suscripción, un 429 sin más señales es la cuota del plan agotada.
    fn refine_outcome(&self, outcome: RunOutcome) -> RunOutcome {
        match outcome {
            RunOutcome::Failed(FailureKind::RateLimited { message }) => {
                RunOutcome::Failed(FailureKind::UsageLimit {
                    resets_at: limit_reset_epoch(&message),
                    limit_type: None,
                    message,
                })
            }
            other => other,
        }
    }

    /// Tarifa plana: el costo marginal de una corrida es cero. Los tokens ponderados se
    /// miden igual.
    fn provider_cost_micros(&self) -> Option<u64> {
        Some(0)
    }

    fn directive_for(&self, role: &str, outcome: &RunOutcome) -> Option<RoleDirective> {
        let RunOutcome::Failed(FailureKind::UsageLimit {
            resets_at,
            limit_type,
            ..
        }) = outcome
        else {
            return None;
        };
        let window = limit_type.as_deref().unwrap_or("desconocida");
        let when = match resets_at {
            Some(ts) => format!("se reanuda al reiniciarse la ventana (epoch {ts})"),
            None => "sin hora de reinicio informada; reanudar a mano".to_owned(),
        };
        Some(RoleDirective::Pause {
            role: role.to_owned(),
            reason: PauseReason::SubscriptionQuota,
            resets_at: *resets_at,
            notification: Notification {
                kind: "role.paused.subscription_quota",
                text: format!(
                    "Rol {role} en pausa: límite de la suscripción agotado (ventana {window}); {when}."
                ),
            },
        })
    }

    fn health_check(&self, profile: &str) -> Result<(), HealthError> {
        let mut env = self.probe_env.clone();
        // Extraer el token antes de `prepare_env` (ADR-0078 §6): `BLOCKED_NAMES` y la lista blanca
        // lo descartan del entorno; el redactor de errores sigue usando `&self.probe_env` completo.
        let oauth_token = env.remove(OAUTH_TOKEN_ENV).map(OAuthToken::new);
        self.prepare_env(&mut env);
        let (exit_ok, stdout) = self
            .probe
            .auth_status(&env, oauth_token, &self.probe_env)
            .map_err(|message| HealthError::Probe {
                profile: profile.to_owned(),
                message,
            })?;
        let status: AuthStatus = match serde_json::from_str(stdout.trim()) {
            Ok(s) => s,
            // Sin JSON legible: si además salió con error, se asume sin login.
            Err(_) if !exit_ok => {
                return Err(HealthError::NotLoggedIn {
                    profile: profile.to_owned(),
                });
            }
            Err(e) => {
                return Err(HealthError::Probe {
                    profile: profile.to_owned(),
                    message: format!(
                        "salida de `claude auth status` ilegible: {}",
                        self.probe_env.redact(&e.to_string())
                    ),
                });
            }
        };
        if !status.logged_in || !exit_ok {
            return Err(HealthError::NotLoggedIn {
                profile: profile.to_owned(),
            });
        }
        match status.auth_method.as_deref() {
            Some(method) if SUBSCRIPTION_AUTH_METHODS.contains(&method) => Ok(()),
            other => Err(HealthError::NotSubscription {
                profile: profile.to_owned(),
                auth_method: self.probe_env.redact(other.unwrap_or("desconocido")),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SWITCHERS: [&str; 24] = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_API_HOST",
        "ANTHROPIC_UNIX_SOCKET",
        "ANTHROPIC_BEDROCK_BASE_URL",
        "ANTHROPIC_FOUNDRY_API_KEY",
        "ANTHROPIC_CUSTOM_HEADERS",
        "AWS_BEARER_TOKEN_BEDROCK",
        "CLAUDE_CODE_USE_BEDROCK",
        "CLAUDE_CODE_USE_VERTEX",
        "CLAUDE_CODE_USE_FOUNDRY",
        "CLAUDE_CODE_USE_ANTHROPIC_AWS",
        "CLAUDE_CODE_USE_GOOGLE_CLOUD",
        "CLAUDE_CODE_USE_GATEWAY",
        "CLAUDE_CODE_USE_MANTLE",
        "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR",
        "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
        "AK_RELAY_API_KEY",
    ];

    fn adapter(extra: &[&str]) -> SubscriptionAdapter {
        let extra: Vec<String> = extra.iter().map(|s| (*s).to_owned()).collect();
        SubscriptionAdapter::new(ClaudeCodeCli::new("claude"), SandboxEnv::new(), &extra)
    }

    #[test]
    fn every_provider_switch_is_removed_even_if_whitelisted() {
        let a = adapter(&SWITCHERS);
        for var in SWITCHERS {
            let mut env = SandboxEnv::new()
                .with("PATH", "/usr/bin")
                .with(var, "valor-de-prueba");
            a.prepare_env(&mut env);
            assert_eq!(env.get(var), None, "{var} llegó a la CLI");
            assert_eq!(env.get("PATH"), Some("/usr/bin"));
        }
    }

    /// ADR-0059: aunque el worker se equivoque, una credencial del broker con un nombre que
    /// cambia de proveedor nunca llega a una corrida por suscripción.
    #[test]
    fn provider_switches_from_the_broker_are_never_admitted() {
        let a = adapter(&[]);
        for var in SWITCHERS {
            assert!(!a.admits_credential(var), "{var}");
        }
        assert!(a.admits_credential("GH_TOKEN"));
    }

    #[test]
    fn unknown_variables_are_dropped_and_extra_allowed_pass() {
        let a = adapter(&["GH_TOKEN"]);
        let mut env = SandboxEnv::new()
            .with("HOME", "/home/agent")
            .with("GH_TOKEN", "ghs_x")
            .with("DATABASE_URL", "postgres://secreto")
            .with("NODE_OPTIONS", "--require /tmp/x.js");
        a.prepare_env(&mut env);
        let keys: Vec<&str> = env.keys().collect();
        assert_eq!(keys, ["GH_TOKEN", "HOME"]);
    }

    #[test]
    fn bare_429_becomes_quota_only_here() {
        let out = adapter(&[]).refine_outcome(RunOutcome::Failed(FailureKind::RateLimited {
            message: "Claude AI usage limit reached|1791306000".into(),
        }));
        assert_eq!(
            out,
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: Some(1_791_306_000),
                limit_type: None,
                message: "Claude AI usage limit reached|1791306000".into(),
            })
        );
    }
}
