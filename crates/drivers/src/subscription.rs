//! Proveedor "suscripción" (E4-S5): la CLI con el login de claude.ai del usuario.
//! Solo uso interno: la fábrica lo rechaza fuera del tenant interno (E4-S1).

use serde::Deserialize;

use crate::capabilities::Capabilities;
use crate::claude_cli::ClaudeCodeCli;
use crate::env::SandboxEnv;
use crate::kinds::ProviderKind;
use crate::port::{
    FailureKind, HealthError, Notification, PauseReason, ProviderAdapter, RoleDirective, RunOutcome,
};

/// Variables que harían que la CLI use otra credencial u otro proveedor en vez del login de
/// la suscripción (y facture por token).
const NON_SUBSCRIPTION_VARS: [&str; 6] = [
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
];

const SUBSCRIPTION_AUTH_METHOD: &str = "claude.ai";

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
}

impl SubscriptionAdapter {
    /// `probe_env` es el entorno con el que se consulta el login (necesita al menos `HOME`
    /// y `PATH`, donde la CLI guarda y busca sus credenciales).
    pub fn new(claude: ClaudeCodeCli, probe_env: SandboxEnv) -> Self {
        Self {
            probe: claude,
            probe_env,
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
        for var in NON_SUBSCRIPTION_VARS {
            env.remove(var);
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
        self.prepare_env(&mut env);
        let (exit_ok, stdout) =
            self.probe
                .auth_status(&env)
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
                    message: format!("salida de `claude auth status` ilegible: {e}"),
                });
            }
        };
        if !status.logged_in || !exit_ok {
            return Err(HealthError::NotLoggedIn {
                profile: profile.to_owned(),
            });
        }
        match status.auth_method.as_deref() {
            Some(SUBSCRIPTION_AUTH_METHOD) => Ok(()),
            other => Err(HealthError::NotSubscription {
                profile: profile.to_owned(),
                auth_method: other.unwrap_or("desconocido").to_owned(),
            }),
        }
    }
}
