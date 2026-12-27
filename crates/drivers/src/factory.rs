//! Fábrica de perfiles (E4-S1): construye `Profile` (arnés × proveedor) desde
//! `roles/*.toml` y rechaza en el arranque las combinaciones inválidas.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ak_domain::{RunId, TenantId};
use serde::Deserialize;

use crate::anthropic_api::AnthropicApiAdapter;
use crate::capabilities::Capabilities;
use crate::claude_cli::ClaudeCodeCli;
use crate::env::SandboxEnv;
use crate::kinds::{HarnessKind, ProviderKind};
use crate::launcher::Launcher;
use crate::own_loop::{OwnLoop, OwnLoopConfig};
use crate::port::{ExecutionPort, Harness, HealthError, ProviderAdapter, RunRequest, RunResult};
use crate::subscription::SubscriptionAdapter;
use crate::usage::LedgerContext;

/// Perfil declarado en un rol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSpec {
    pub name: String,
    pub role: String,
    pub harness: HarnessKind,
    pub provider: ProviderKind,
    pub model: String,
    pub max_turns: u32,
    /// Herramientas mínimas del rol (`--tools` y `--allowedTools`).
    pub tools: Vec<String>,
    /// Credencial del catálogo con la clave de la API (`kind = "anthropic_api_key"`). Obligatoria
    /// con `provider = "anthropic_api"` y prohibida con los demás (E4-S7, ADR-0059).
    pub api_key_credential: Option<String>,
}

impl ProfileSpec {
    /// Perfil API del failover (ADR-0059): la CLI facturando por token. Solo corre por failover:
    /// nunca es el principal ni el `fallback_profile`. El loop propio con la API es otra cosa: lo
    /// habilita un humano (ADR-0069) y puede ser principal.
    pub fn is_failover_api(&self) -> bool {
        self.harness == HarnessKind::ClaudeCodeCli && self.provider == ProviderKind::AnthropicApi
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FactoryError {
    #[error("no se pudo leer {path}: {message}")]
    Read { path: String, message: String },
    #[error("{origin}: rol inválido: {message}")]
    Parse { origin: String, message: String },
    #[error("{origin}: perfil {profile:?}: combinación inválida {harness} + {provider}: {reason}")]
    InvalidCombination {
        origin: String,
        profile: String,
        harness: HarnessKind,
        provider: ProviderKind,
        reason: &'static str,
    },
    #[error(
        "{origin}: perfil {profile:?}: el proveedor subscription es solo para el tenant interno (tenant {tenant})"
    )]
    SubscriptionOutsideInternalTenant {
        origin: String,
        profile: String,
        tenant: TenantId,
    },
    #[error("{origin}: perfil {profile:?}: {what} todavía no está implementado")]
    NotImplemented {
        origin: String,
        profile: String,
        what: String,
    },
    #[error(
        "{origin}: perfil {profile:?}: el arnés own_loop está apagado; lo habilita un humano con `[own_loop] enabled = true` en policies/own_loop.toml (ADR-0069)"
    )]
    OwnLoopDisabled { origin: String, profile: String },
    #[error("{origin}: perfil {profile:?}: {message}")]
    InvalidProfile {
        origin: String,
        profile: String,
        message: String,
    },
}

/// Configuración del worker que necesita la fábrica.
#[derive(Debug, Clone)]
pub struct FactoryConfig {
    /// Tenant para el que se cargan los roles.
    pub tenant: TenantId,
    /// Único tenant autorizado a usar la suscripción.
    pub internal_tenant: TenantId,
    /// Binario `claude` (fijado en `infra/versions.toml`), como lo ve el sandbox.
    pub claude_bin: PathBuf,
    /// Dónde corren la CLI y sus sondas: host o contenedor por corrida (ADR-0019).
    pub launcher: Arc<dyn Launcher>,
    /// Entorno para verificar el login de la CLI (HOME, PATH).
    pub probe_env: SandboxEnv,
    /// Variables que se suman a la lista blanca del entorno de la CLI con suscripción
    /// (`subscription::DEFAULT_ALLOWED_ENV`). Los prefijos `ANTHROPIC_`, `CLAUDE_CODE_USE_` y
    /// `AWS_` se bloquean igual.
    pub allowed_env: Vec<String>,
    /// Loop propio (E11-S1, ADR-0069): apagado salvo `[own_loop] enabled = true` en el archivo
    /// protegido; con él apagado, un perfil `own_loop` no carga.
    pub own_loop: OwnLoopConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleFile {
    name: String,
    tools: Vec<String>,
    /// Tope de tiempo de cada corrida del rol, en segundos (el worker usa su valor por
    /// defecto si falta).
    #[serde(default)]
    run_timeout_secs: Option<u64>,
    /// Verificador mínimo del rol (provisional hasta E8): comando de shell que corre en el
    /// directorio de la corrida; exit 0 es pass. El del issue manda sobre este.
    #[serde(default)]
    verify_command: Option<String>,
    /// Umbrales del circuit breaker del rol (E5-S3). Si falta, los del scheduler.
    #[serde(default)]
    breaker: Option<RoleBreaker>,
    /// Perfil para el wake siguiente a una falla transitoria del proveedor (ADR-0030).
    #[serde(default)]
    fallback_profile: Option<String>,
    /// Tope de líneas por `Read` sin `offset`/`limit` (E3-S6, ADR-0046). `0` apaga la guarda.
    #[serde(default)]
    max_read_lines: Option<u32>,
    /// Credenciales del catálogo que la corrida pide al broker (E3-S2, ADR-0048). Cedar decide
    /// si el rol las recibe; una denegada bloquea el issue sin lanzar la corrida.
    #[serde(default)]
    credentials: Vec<String>,
    /// `[context]` (charter y presupuestos por capa): lo lee y valida `ak-context` (E10-S1).
    #[serde(default, rename = "context")]
    _context: Option<toml::Table>,
    /// `[[verifiers]]` (E8-S1, ADR-0042): los lee y valida `ak-verifiers`.
    #[serde(default, rename = "verifiers")]
    _verifiers: Option<Vec<toml::Table>>,
    /// `[merge]` (E8-S5, ADR-0052): lo lee y valida `ak-verifiers`.
    #[serde(default, rename = "merge")]
    _merge: Option<toml::Table>,
    /// `[agent]`: opciones del comportamiento del agente (E7-S5).
    #[serde(default)]
    agent: RoleAgent,
    /// `[planning]` (RH-22, H22): lista `target_roles` del rol planner.
    #[serde(default)]
    planning: RolePlanning,
    profiles: Vec<ProfileEntry>,
}

/// `[planning]` de un rol planner (RH-22, H22): roles destino a los que puede asignar
/// issues un plan. Un rol planner activo sin `target_roles` falla cerrado.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePlanning {
    #[serde(default)]
    pub target_roles: Vec<String>,
}

/// `[agent]` de un rol. `allow_needs_human` (ADR-0034 §4, apagado por defecto hasta que H12 lo
/// ratifique): la corrida puede terminar con `AK-NEEDS-HUMAN: <pregunta>` y bloquear el issue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleAgent {
    #[serde(default)]
    pub allow_needs_human: bool,
}

/// `[breaker]` de un rol (E5-S3, ADR-0022). Cada campo que falta usa el valor por defecto
/// del scheduler; `0` desactiva ese disparador. Este crate solo lo lee: el breaker vive en
/// `ak-scheduler` (plano de control).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBreaker {
    /// Corridas seguidas de un issue sin cambio de estado que lo pausan (`no_progress`).
    pub no_progress_runs: Option<u32>,
    /// Corridas seguidas de un issue que fallan (`consecutive_failures`).
    pub consecutive_failures: Option<u32>,
    /// Corridas seguidas del rol que fallan: pausan el rol.
    pub role_consecutive_failures: Option<u32>,
    /// Una corrida con más de `factor × p95` tokens ponderados pausa el rol (`token_spike`).
    pub token_spike_factor: Option<u32>,
    /// Corridas del rol para el p95 móvil.
    pub p95_window: Option<u32>,
    /// Mínimo de corridas previas para evaluar el pico.
    pub p95_min_samples: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileEntry {
    name: String,
    harness: HarnessKind,
    provider: ProviderKind,
    model: String,
    max_turns: u32,
    #[serde(default)]
    api_key_credential: Option<String>,
}

/// Rol cargado con sus perfiles listos para correr.
#[derive(Debug)]
pub struct Role {
    pub name: String,
    pub run_timeout: Option<Duration>,
    pub verify_command: Option<String>,
    pub breaker: RoleBreaker,
    /// Perfil declarado para reintentar en otro wake (ADR-0030). Siempre es uno de `profiles`.
    pub fallback_profile: Option<String>,
    pub agent: RoleAgent,
    /// `[planning]` del rol (RH-22, H22): roles destino permitidos si este rol es el planner.
    pub planning: RolePlanning,
    /// Tope de la guarda de `Read` del sandbox; `0` la apaga (E3-S6, ADR-0046).
    pub max_read_lines: u32,
    /// Nombres del catálogo de credenciales que la corrida pide al broker (E3-S2, ADR-0048).
    pub credentials: Vec<String>,
    pub profiles: Vec<Profile>,
}

/// Tope de credenciales que un rol puede declarar (topes duros en código, CLAUDE.md §3).
pub const MAX_ROLE_CREDENTIALS: usize = 8;

/// Nombre válido del catálogo (`[a-z0-9][a-z0-9_-]{0,62}`, como `credential_catalog.name`).
fn valid_credential_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// `max_read_lines` de un rol que no lo declara (ADR-0034 §5).
pub const DEFAULT_MAX_READ_LINES: u32 = 400;

impl Role {
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.spec.name == name)
    }

    /// Perfil del failover crítico (E4-S7): el primero con la CLI y el proveedor
    /// `anthropic_api`. Un perfil del loop propio no es de failover (ADR-0069).
    pub fn api_profile(&self) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.spec.is_failover_api())
    }

    /// Verificación al arrancar: falla con el primer perfil que no está sano.
    pub fn health_check(&self) -> Result<(), HealthError> {
        self.profiles.iter().try_for_each(Profile::health_check)
    }
}

/// Perfil construido: arnés × proveedor (Bridge). Implementa el puerto de ejecución.
pub struct Profile {
    spec: ProfileSpec,
    harness: Box<dyn Harness>,
    provider: Box<dyn ProviderAdapter>,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile").field("spec", &self.spec).finish()
    }
}

impl Profile {
    pub fn spec(&self) -> &ProfileSpec {
        &self.spec
    }

    pub fn health_check(&self) -> Result<(), HealthError> {
        self.provider.health_check(&self.spec.name)
    }

    /// Contexto para convertir el uso de una corrida de este perfil en asientos.
    pub fn ledger_context(&self, tenant_id: TenantId, run_id: RunId) -> LedgerContext {
        LedgerContext {
            tenant_id,
            run_id,
            role: self.spec.role.clone(),
            profile: self.spec.name.clone(),
            provider: self.spec.provider.as_str().to_owned(),
            default_model: self.spec.model.clone(),
            provider_cost_micros: self.provider.provider_cost_micros(),
        }
    }
}

impl ExecutionPort for Profile {
    fn capabilities(&self) -> Capabilities {
        self.harness
            .capabilities()
            .intersect(self.provider.capabilities())
    }

    fn run(&self, request: &RunRequest) -> RunResult {
        self.harness
            .run(&self.spec, self.provider.as_ref(), request)
    }
}

pub struct ProfileFactory {
    config: FactoryConfig,
}

impl ProfileFactory {
    pub fn new(config: FactoryConfig) -> Self {
        Self { config }
    }

    pub fn load_role_file(&self, path: &Path) -> Result<Role, FactoryError> {
        let origin = path.display().to_string();
        let src = std::fs::read_to_string(path).map_err(|e| FactoryError::Read {
            path: origin.clone(),
            message: e.to_string(),
        })?;
        self.load_role_str(&src, &origin)
    }

    /// Carga un rol completo; el primer perfil inválido hace fallar todo el rol.
    pub fn load_role_str(&self, src: &str, origin: &str) -> Result<Role, FactoryError> {
        let file: RoleFile = toml::from_str(src).map_err(|e| FactoryError::Parse {
            origin: origin.to_owned(),
            message: e.to_string(),
        })?;
        if file.profiles.is_empty() {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!("el rol {:?} no declara perfiles", file.name),
            });
        }
        if file.run_timeout_secs == Some(0) {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!("el rol {:?} declara run_timeout_secs = 0", file.name),
            });
        }
        let verify_command = file.verify_command.filter(|cmd| !cmd.trim().is_empty());
        if file.credentials.len() > MAX_ROLE_CREDENTIALS {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!(
                    "el rol {:?} declara {} credenciales; el tope es {MAX_ROLE_CREDENTIALS}",
                    file.name,
                    file.credentials.len()
                ),
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        for name in &file.credentials {
            if !valid_credential_name(name) || !seen.insert(name.as_str()) {
                return Err(FactoryError::Parse {
                    origin: origin.to_owned(),
                    message: format!(
                        "el rol {:?} declara la credencial {name:?} inválida o repetida",
                        file.name
                    ),
                });
            }
        }
        if let Some(fallback) = &file.fallback_profile
            && file.profiles.first().is_some_and(|p| &p.name == fallback)
        {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!(
                    "el rol {:?} declara fallback_profile = {fallback:?}, que es su perfil principal; sin fallback el reintento ya usa el mismo perfil",
                    file.name
                ),
            });
        }
        if let Some(fallback) = &file.fallback_profile
            && !file.profiles.iter().any(|p| &p.name == fallback)
        {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!(
                    "el rol {:?} declara fallback_profile = {fallback:?}, que no es uno de sus perfiles",
                    file.name
                ),
            });
        }
        // QA E4-S7: la API factura por token y solo corre por failover (ADR-0059): nunca es el
        // perfil por defecto ni el de reintento.
        let failover_api = |p: &ProfileEntry| {
            p.harness == HarnessKind::ClaudeCodeCli && p.provider == ProviderKind::AnthropicApi
        };
        let is_api = |name: &str| {
            file.profiles
                .iter()
                .any(|p| p.name == name && failover_api(p))
        };
        if file.profiles.first().is_some_and(failover_api)
            || file.fallback_profile.as_deref().is_some_and(is_api)
        {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!(
                    "el rol {:?} usa un perfil anthropic_api como principal o fallback_profile; la API solo corre por failover (ADR-0059)",
                    file.name
                ),
            });
        }
        if let Some(name) = file
            .profiles
            .iter()
            .filter_map(|p| p.api_key_credential.as_ref())
            .find(|name| file.credentials.contains(name))
        {
            return Err(FactoryError::Parse {
                origin: origin.to_owned(),
                message: format!(
                    "el rol {:?} declara {name:?} en credentials y como api_key_credential",
                    file.name
                ),
            });
        }
        let self_name = file.name.trim();
        let mut target_roles = Vec::with_capacity(file.planning.target_roles.len());
        let mut seen_targets = std::collections::BTreeSet::new();
        for raw in &file.planning.target_roles {
            if raw.trim().is_empty() {
                return Err(FactoryError::Parse {
                    origin: origin.to_owned(),
                    message: format!(
                        "el rol {:?} declara un rol vacío en [planning].target_roles",
                        file.name
                    ),
                });
            }
            if !crate::port::is_valid_role_slug(raw) {
                return Err(FactoryError::Parse {
                    origin: origin.to_owned(),
                    message: format!(
                        "el rol {:?} declara el rol inválido {raw:?} en [planning].target_roles \
                         (debe cumplir ^[a-z0-9][a-z0-9_-]{{0,62}}$)",
                        file.name
                    ),
                });
            }
            if raw == self_name {
                return Err(FactoryError::Parse {
                    origin: origin.to_owned(),
                    message: format!(
                        "el rol {:?} no puede incluirse a sí mismo en [planning].target_roles",
                        file.name
                    ),
                });
            }
            if !seen_targets.insert(raw.clone()) {
                return Err(FactoryError::Parse {
                    origin: origin.to_owned(),
                    message: format!(
                        "el rol {:?} repite {raw:?} en [planning].target_roles",
                        file.name
                    ),
                });
            }
            target_roles.push(raw.clone());
        }
        let planning = RolePlanning { target_roles };
        let profiles = file
            .profiles
            .into_iter()
            .map(|p| {
                let spec = ProfileSpec {
                    name: p.name,
                    role: file.name.clone(),
                    harness: p.harness,
                    provider: p.provider,
                    model: p.model,
                    max_turns: p.max_turns,
                    tools: file.tools.clone(),
                    api_key_credential: p.api_key_credential,
                };
                self.build(spec, origin)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Role {
            name: file.name,
            run_timeout: file.run_timeout_secs.map(Duration::from_secs),
            verify_command,
            breaker: file.breaker.unwrap_or_default(),
            fallback_profile: file.fallback_profile,
            agent: file.agent,
            planning,
            max_read_lines: file.max_read_lines.unwrap_or(DEFAULT_MAX_READ_LINES),
            credentials: file.credentials,
            profiles,
        })
    }

    pub fn build(&self, spec: ProfileSpec, origin: &str) -> Result<Profile, FactoryError> {
        validate_combination(&spec, origin)?;
        if spec.provider == ProviderKind::Subscription
            && self.config.tenant != self.config.internal_tenant
        {
            return Err(FactoryError::SubscriptionOutsideInternalTenant {
                origin: origin.to_owned(),
                profile: spec.name,
                tenant: self.config.tenant,
            });
        }
        if spec.max_turns == 0 {
            return Err(FactoryError::InvalidProfile {
                origin: origin.to_owned(),
                profile: spec.name,
                message: "max_turns debe ser > 0".to_owned(),
            });
        }
        if spec.model.trim().is_empty() {
            return Err(FactoryError::InvalidProfile {
                origin: origin.to_owned(),
                profile: spec.name,
                message: "falta el modelo".to_owned(),
            });
        }
        let invalid = |message: String| FactoryError::InvalidProfile {
            origin: origin.to_owned(),
            profile: spec.name.clone(),
            message,
        };
        match (spec.provider, &spec.api_key_credential) {
            (ProviderKind::AnthropicApi, Some(name)) if !valid_credential_name(name) => {
                return Err(invalid(format!("api_key_credential {name:?} inválida")));
            }
            (ProviderKind::AnthropicApi, None) => {
                return Err(invalid(
                    "el proveedor anthropic_api exige api_key_credential (credencial del broker)"
                        .to_owned(),
                ));
            }
            (ProviderKind::AnthropicApi, Some(_))
            | (
                ProviderKind::Subscription
                | ProviderKind::Bedrock
                | ProviderKind::Vertex
                | ProviderKind::Foundry
                | ProviderKind::OpenaiCompat
                | ProviderKind::Local,
                None,
            ) => {}
            (
                ProviderKind::Subscription
                | ProviderKind::Bedrock
                | ProviderKind::Vertex
                | ProviderKind::Foundry
                | ProviderKind::OpenaiCompat
                | ProviderKind::Local,
                Some(_),
            ) => {
                return Err(invalid(
                    "api_key_credential solo va con provider = \"anthropic_api\"".to_owned(),
                ));
            }
        }
        let not_implemented = |what: String| FactoryError::NotImplemented {
            origin: origin.to_owned(),
            profile: spec.name.clone(),
            what,
        };
        let claude = ClaudeCodeCli::with_launcher(
            self.config.claude_bin.clone(),
            Arc::clone(&self.config.launcher),
        );
        let harness: Box<dyn Harness> = match spec.harness {
            HarnessKind::ClaudeCodeCli => Box::new(claude.clone()),
            HarnessKind::OwnLoop => {
                if !self.config.own_loop.enabled {
                    return Err(FactoryError::OwnLoopDisabled {
                        origin: origin.to_owned(),
                        profile: spec.name,
                    });
                }
                if spec.provider != ProviderKind::AnthropicApi {
                    return Err(not_implemented(format!(
                        "el loop propio con el proveedor {} (E11-S1 solo trae anthropic_api)",
                        spec.provider
                    )));
                }
                Box::new(OwnLoop::new(
                    Arc::clone(&self.config.launcher),
                    self.config.own_loop.clone(),
                ))
            }
        };
        let provider: Box<dyn ProviderAdapter> = match spec.provider {
            ProviderKind::Subscription => Box::new(SubscriptionAdapter::new(
                claude,
                self.config.probe_env.clone(),
                &self.config.allowed_env,
            )),
            ProviderKind::AnthropicApi => {
                Box::new(AnthropicApiAdapter::new(&self.config.allowed_env))
            }
            ProviderKind::Bedrock
            | ProviderKind::Vertex
            | ProviderKind::Foundry
            | ProviderKind::OpenaiCompat
            | ProviderKind::Local => {
                return Err(not_implemented(format!("el proveedor {}", spec.provider)));
            }
        };
        Ok(Profile {
            spec,
            harness,
            provider,
        })
    }
}

/// Matriz arnés × proveedor (`docs/ARCHITECTURE.md §8.3`). Exhaustiva a propósito: un
/// arnés o proveedor nuevo no compila hasta decidir sus combinaciones.
fn validate_combination(spec: &ProfileSpec, origin: &str) -> Result<(), FactoryError> {
    let invalid = |reason: &'static str| FactoryError::InvalidCombination {
        origin: origin.to_owned(),
        profile: spec.name.clone(),
        harness: spec.harness,
        provider: spec.provider,
        reason,
    };
    match (spec.harness, spec.provider) {
        (HarnessKind::OwnLoop, ProviderKind::Subscription) => Err(invalid(
            "la suscripción solo se usa a través de la CLI de Claude Code",
        )),
        (HarnessKind::ClaudeCodeCli, ProviderKind::OpenaiCompat | ProviderKind::Local) => Err(
            invalid("la CLI de Claude Code solo habla con proveedores de modelos Claude"),
        ),
        (
            HarnessKind::ClaudeCodeCli,
            ProviderKind::Subscription
            | ProviderKind::AnthropicApi
            | ProviderKind::Bedrock
            | ProviderKind::Vertex
            | ProviderKind::Foundry,
        )
        | (
            HarnessKind::OwnLoop,
            ProviderKind::AnthropicApi
            | ProviderKind::Bedrock
            | ProviderKind::Vertex
            | ProviderKind::Foundry
            | ProviderKind::OpenaiCompat
            | ProviderKind::Local,
        ) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostLauncher;

    fn test_factory() -> ProfileFactory {
        ProfileFactory::new(FactoryConfig {
            tenant: TenantId::INTERNAL,
            internal_tenant: TenantId::INTERNAL,
            claude_bin: PathBuf::from("claude"),
            launcher: Arc::new(HostLauncher),
            probe_env: SandboxEnv::new(),
            allowed_env: Vec::new(),
            own_loop: OwnLoopConfig::default(),
        })
    }

    fn role_toml(extra: &str) -> String {
        format!(
            "name = \"planner\"\n\
             tools = [\"Read\"]\n\
             {extra}\n\
             [[profiles]]\n\
             name = \"p\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 5\n"
        )
    }

    #[test]
    fn planning_target_roles_parses_and_rejects_invalid_entries() {
        let factory = test_factory();
        let ok = factory
            .load_role_str(
                &role_toml("[planning]\ntarget_roles = [\"dev\", \"sre\"]"),
                "planner.toml",
            )
            .unwrap();
        assert_eq!(ok.planning.target_roles, vec!["dev", "sre"]);

        let default = factory
            .load_role_str(&role_toml(""), "planner.toml")
            .unwrap();
        assert!(default.planning.target_roles.is_empty());

        let long_slug = format!("[planning]\ntarget_roles = [\"{}\"]", "a".repeat(64));
        for bad in [
            "[planning]\ntarget_roles = [\"planner\"]",
            "[planning]\ntarget_roles = [\"dev\", \"dev\"]",
            "[planning]\ntarget_roles = [\"  \"]",
            "[planning]\ntarget_roles = [\"dev sre\"]",
            "[planning]\ntarget_roles = [\"dev,sre\"]",
            "[planning]\ntarget_roles = [\"dev\\nsre\"]",
            "[planning]\ntarget_roles = [\"dev\\u0007\"]",
            "[planning]\ntarget_roles = [\" dev \"]",
            "[planning]\ntarget_roles = [\"Dev\"]",
            "[planning]\ntarget_roles = [\"-dev\"]",
            "[planning]\ntarget_roles = [\"_dev\"]",
            long_slug.as_str(),
            "[planning]\nunknown_key = true",
        ] {
            assert!(
                factory
                    .load_role_str(&role_toml(bad), "planner.toml")
                    .is_err(),
                "debe rechazar: {bad}"
            );
        }

        // Compara contra `file.name.trim()`: aunque el nombre tenga espacios alrededor,
        // auto-referenciarse en `target_roles` se rechaza.
        let padded_name = role_toml("[planning]\ntarget_roles = [\"planner\"]").replacen(
            "name = \"planner\"",
            "name = \" planner \"",
            1,
        );
        assert!(
            factory.load_role_str(&padded_name, "planner.toml").is_err(),
            "debe rechazar auto-referencia cuando file.name tiene espacios"
        );
    }
}
