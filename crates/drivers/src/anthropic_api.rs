//! Proveedor "API de Anthropic" con la CLI (E4-S7, ADR-0059): el perfil del failover crítico.
//! La clave la emite el broker por corrida y llega como `ANTHROPIC_API_KEY` en
//! `RunRequest::credentials`; nunca va en el entorno del worker, en argumentos ni en logs
//! (invariante 5). El costo se valoriza con la tabla de precios (invariante 3).

use std::collections::BTreeSet;

use crate::capabilities::Capabilities;
use crate::env::SandboxEnv;
use crate::kinds::ProviderKind;
use crate::port::{HealthError, ProviderAdapter, RoleDirective, RunOutcome};
use crate::subscription::{DEFAULT_ALLOWED_ENV, is_blocked};

/// Variable con la que la CLI factura por token a la API oficial.
pub const API_KEY_ENV: &str = "ANTHROPIC_API_KEY";

/// Kind del catálogo de credenciales que puede llegar como [`API_KEY_ENV`].
pub const API_KEY_CREDENTIAL_KIND: &str = "anthropic_api_key";

/// El login de la suscripción no entra en una corrida por la API: si estuviera, la CLI podría
/// preferirlo y la corrida no sería la que se asienta.
const SUBSCRIPTION_LOGIN: [&str; 2] =
    ["CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_OAUTH_REFRESH_TOKEN"];

#[derive(Debug, Clone)]
pub struct AnthropicApiAdapter {
    allowed_env: BTreeSet<String>,
}

impl AnthropicApiAdapter {
    /// `extra_allowed_env` se suma a la lista blanca de la suscripción; los prefijos que cambian
    /// de proveedor y el login de la suscripción nunca pasan.
    pub fn new(extra_allowed_env: &[String]) -> Self {
        let allowed_env = DEFAULT_ALLOWED_ENV
            .iter()
            .map(|s| (*s).to_owned())
            .chain(extra_allowed_env.iter().cloned())
            .collect();
        Self { allowed_env }
    }
}

impl ProviderAdapter for AnthropicApiAdapter {
    fn kind(&self) -> ProviderKind {
        ProviderKind::AnthropicApi
    }

    /// La API acepta breakpoints con TTL de 1 h y la búsqueda de herramientas. Con la CLI no se
    /// usan: el arnés informa `NONE` y la intersección queda vacía (los decide la CLI); el loop
    /// propio sí los usa (E11-S1, ADR-0069).
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            cache_ttl_1h: true,
            tool_search: true,
            prompt_cache_breakpoints: true,
            ..Capabilities::NONE
        }
    }

    fn prepare_env(&self, env: &mut SandboxEnv) {
        env.retain(|name| {
            self.allowed_env.contains(name)
                && !is_blocked(name)
                && !SUBSCRIPTION_LOGIN.contains(&name)
        });
    }

    /// De lo que trae el broker, solo la clave de la API entre los nombres que cambian de
    /// proveedor (la suscripción no admite ninguno).
    fn admits_credential(&self, name: &str) -> bool {
        name == API_KEY_ENV || (!is_blocked(name) && !SUBSCRIPTION_LOGIN.contains(&name))
    }

    /// Pago por token: lo valoriza la tabla de precios con el modelo de cada asiento.
    fn provider_cost_micros(&self) -> Option<u64> {
        None
    }

    /// Un 429 de la API es un límite de tasa, no la cuota de un plan: no pausa el rol.
    fn directive_for(&self, _role: &str, _outcome: &RunOutcome) -> Option<RoleDirective> {
        None
    }

    /// La clave existe solo durante la corrida (la emite el broker): al arrancar no hay nada
    /// que probar sin gastar, y nunca se llama a la red.
    fn health_check(&self, _profile: &str) -> Result<(), HealthError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::port::FailureKind;

    #[test]
    fn subscription_login_and_provider_switches_never_reach_an_api_run() {
        let a = AnthropicApiAdapter::new(&[
            "CLAUDE_CODE_OAUTH_TOKEN".into(),
            "CLAUDE_CODE_OAUTH_REFRESH_TOKEN".into(),
            "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR".into(),
            "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR".into(),
            "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR".into(),
            "AK_RELAY_OAUTH_TOKEN".into(),
            "AK_RELAY_API_KEY".into(),
            "GH_TOKEN".into(),
        ]);
        let mut env = SandboxEnv::new()
            .with("PATH", "/usr/bin")
            .with("GH_TOKEN", "ghs_x")
            .with("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat-x")
            .with("CLAUDE_CODE_OAUTH_REFRESH_TOKEN", "refresh-x")
            .with("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3")
            .with("CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR", "3")
            .with("CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR", "3")
            .with("CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR", "3")
            .with("AK_RELAY_OAUTH_TOKEN", "relay-x")
            .with("AK_RELAY_API_KEY", "relay-api-x")
            .with("ANTHROPIC_BASE_URL", "http://otro")
            .with("CLAUDE_CODE_USE_BEDROCK", "1");
        a.prepare_env(&mut env);
        let keys: Vec<&str> = env.keys().collect();
        assert_eq!(keys, ["GH_TOKEN", "PATH"]);
        assert!(a.admits_credential(API_KEY_ENV));
        assert!(a.admits_credential("GH_TOKEN"));
        for blocked in [
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
            "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
            "CLAUDE_CODE_GATEWAY_TOKEN_FILE_DESCRIPTOR",
            "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
            "AK_RELAY_OAUTH_TOKEN",
            "AK_RELAY_API_KEY",
        ] {
            assert!(!a.admits_credential(blocked), "{blocked}");
        }
    }

    #[test]
    fn a_429_stays_a_rate_limit_and_is_priced_by_the_table() {
        let a = AnthropicApiAdapter::new(&[]);
        let outcome = RunOutcome::Failed(FailureKind::RateLimited {
            message: "429".into(),
        });
        assert_eq!(a.refine_outcome(outcome.clone()), outcome);
        assert_eq!(a.directive_for("dev", &outcome), None);
        assert_eq!(a.provider_cost_micros(), None);
        assert!(a.health_check("dev-api").is_ok());
    }
}
