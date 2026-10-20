//! Tools diferidas (E10-S3, ADR-0066): qué definiciones de herramientas viajan de inicio en el
//! prefijo y cuáles se habilitan bajo demanda.
//!
//! El rol declara en `tools` todas las herramientas disponibles y, en `[context.tools]`, cuáles
//! se cargan de inicio (`loaded`, hasta [`MAX_LOADED_TOOLS`]) y el subconjunto fijo para los
//! perfiles sin búsqueda de herramientas (`subset`, por defecto `loaded`). El plan depende solo
//! del rol y de una capacidad del perfil ([`ToolSearch`], Capability check): para un rol y un
//! perfil, la lista visible es siempre la misma y el cache del prefijo no se rompe. Un rol sin
//! `[context.tools]` es el Null Object: todo se carga de inicio, como antes.
//!
//! Habilitar no es autorizar: toda herramienta del plan, cargada o diferida, pasa por el PEP
//! (matcher `*`, ADR-0045) cuando se usa. Lo excluido no se declara ni se permite.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Tope de definiciones cargadas de inicio cuando el perfil tiene búsqueda de herramientas.
pub const MAX_LOADED_TOOLS: usize = 5;

/// Estimación plana de tokens de una definición de herramienta (nombre, descripción y schema).
/// No está medida contra el tokenizador: la verdad es el `input_tokens` del ledger (ADR-0066).
pub const TOOL_DEFINITION_TOKENS_ESTIMATE: u32 = 600;

/// Tope por defecto de tokens de definiciones que viajan de inicio
/// (`[context.tools].max_definition_tokens`). Alcanza para las 6 herramientas de los roles base.
pub const DEFAULT_MAX_TOOL_DEFINITION_TOKENS: u32 = 4_000;

/// Tope duro del valor que puede declarar un rol.
pub const MAX_TOOL_DEFINITION_TOKENS_CEILING: u32 = 15_000;

/// Capacidad del perfil que decide el plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSearch {
    /// El perfil difiere definiciones (`defer_loading` + búsqueda de herramientas).
    Supported,
    /// Sin búsqueda: solo existe el subconjunto fijo del rol.
    Unsupported,
}

impl ToolSearch {
    pub fn from_capability(tool_search: bool) -> Self {
        if tool_search {
            Self::Supported
        } else {
            Self::Unsupported
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPlanMode {
    /// Rol sin `[context.tools]`: todas cargadas de inicio.
    AllLoaded,
    /// Con búsqueda: `loaded` de inicio, el resto diferidas.
    Deferred,
    /// Sin búsqueda: solo el subconjunto fijo; el resto no existe en la corrida.
    FixedSubset,
}

/// `[context.tools]` validada contra `tools` del rol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSelection {
    pub loaded: Vec<String>,
    pub subset: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ToolsTable {
    #[serde(default)]
    loaded: Option<Vec<String>>,
    #[serde(default)]
    subset: Option<Vec<String>>,
    #[serde(default)]
    max_definition_tokens: Option<u32>,
}

/// Plan de herramientas de una corrida: qué se carga, qué se difiere y cuánto se ahorra.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolPlan {
    pub mode: ToolPlanMode,
    /// Definiciones que viajan de inicio (ordenadas).
    pub loaded: Vec<String>,
    /// Habilitadas bajo demanda por la búsqueda de herramientas (solo en `Deferred`).
    pub deferred: Vec<String>,
    /// Ni se declaran ni se permiten (solo en `FixedSubset`).
    pub excluded: Vec<String>,
    /// Tokens estimados de las definiciones cargadas.
    pub loaded_tokens: u32,
    /// Tokens estimados si viajaran todas las del rol.
    pub available_tokens: u32,
    /// `available_tokens - loaded_tokens`: la diferencia que se registra.
    pub saved_tokens: u32,
    /// SHA-256 de la lista visible (modo, cargadas y diferidas): cambia solo si cambia el rol o la
    /// capacidad del perfil. Sirve para el diagnóstico de cache.
    pub fingerprint: String,
}

impl ToolPlan {
    /// Herramientas que la corrida habilita (cargadas y diferidas), ordenadas. Lo que no está acá
    /// no se puede usar; lo que está pasa igual por el PEP.
    pub fn enabled(&self) -> Vec<String> {
        let mut all: Vec<String> = self.loaded.iter().chain(&self.deferred).cloned().collect();
        all.sort();
        all
    }

    pub fn report_json(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("el plan siempre serializa")
    }
}

pub(crate) fn definition_tokens(tools: &[String]) -> u32 {
    u32::try_from(tools.len())
        .unwrap_or(u32::MAX)
        .saturating_mul(TOOL_DEFINITION_TOKENS_ESTIMATE)
}

/// Nombre que puede ir en `--tools`/`--allowedTools` (lista separada por comas): sin comas,
/// espacios ni controles, y sin `-` inicial (la lista ordenada empezaría por él y la CLI lo
/// leería como otra opción).
fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 128
        && !name
            .chars()
            .any(|c| c == ',' || c.is_whitespace() || c.is_control())
}

fn normalized(mut list: Vec<String>) -> Vec<String> {
    list.sort();
    list.dedup();
    list
}

/// Valida `tools` y `[context.tools]` y devuelve la selección (si hay tabla) y el tope.
pub(crate) fn validate(
    role: &str,
    tools: &[String],
    table: Option<ToolsTable>,
) -> Result<(Option<ToolSelection>, u32), String> {
    if let Some(bad) = tools.iter().find(|t| !valid_tool_name(t)) {
        return Err(format!(
            "rol {role:?}: nombre de herramienta inválido {bad:?} (sin comas, espacios, controles ni `-` inicial)"
        ));
    }
    let table = table.unwrap_or_default();
    let max = table
        .max_definition_tokens
        .unwrap_or(DEFAULT_MAX_TOOL_DEFINITION_TOKENS);
    if max == 0 || max > MAX_TOOL_DEFINITION_TOKENS_CEILING {
        return Err(format!(
            "rol {role:?}: [context.tools].max_definition_tokens tiene que estar entre 1 y {MAX_TOOL_DEFINITION_TOKENS_CEILING}"
        ));
    }
    let selection = match (table.loaded, table.subset) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(format!("rol {role:?}: [context.tools].subset sin loaded"));
        }
        (Some(loaded), subset) => {
            let loaded = normalized(loaded);
            if loaded.len() > MAX_LOADED_TOOLS {
                return Err(format!(
                    "rol {role:?}: [context.tools].loaded declara {} herramientas; el tope es {MAX_LOADED_TOOLS}",
                    loaded.len()
                ));
            }
            let subset = normalized(subset.unwrap_or_else(|| loaded.clone()));
            let unknown = loaded.iter().chain(&subset).find(|t| !tools.contains(t));
            if let Some(t) = unknown {
                return Err(format!(
                    "rol {role:?}: [context.tools] nombra {t:?}, que no está en tools"
                ));
            }
            if let Some(t) = loaded.iter().find(|t| !subset.contains(t)) {
                return Err(format!(
                    "rol {role:?}: {t:?} está en [context.tools].loaded y no en subset"
                ));
            }
            Some(ToolSelection { loaded, subset })
        }
    };
    let worst = selection.as_ref().map_or(tools, |s| s.subset.as_slice());
    let worst_tokens = definition_tokens(worst);
    if worst_tokens > max {
        return Err(format!(
            "rol {role:?}: las definiciones de herramientas que viajan de inicio suman ~{worst_tokens} tokens y el tope es {max}; declarar [context.tools] loaded/subset o subir max_definition_tokens"
        ));
    }
    Ok((selection, max))
}

/// Plan para un rol ya validado (`tools` ordenadas y sin repetidos).
pub(crate) fn plan(
    tools: &[String],
    selection: Option<&ToolSelection>,
    search: ToolSearch,
) -> ToolPlan {
    let (mode, loaded, deferred, excluded) = match (selection, search) {
        (None, _) => (ToolPlanMode::AllLoaded, tools.to_vec(), vec![], vec![]),
        (Some(s), ToolSearch::Supported) => (
            ToolPlanMode::Deferred,
            s.loaded.clone(),
            tools
                .iter()
                .filter(|t| !s.loaded.contains(t))
                .cloned()
                .collect(),
            vec![],
        ),
        (Some(s), ToolSearch::Unsupported) => (
            ToolPlanMode::FixedSubset,
            s.subset.clone(),
            vec![],
            tools
                .iter()
                .filter(|t| !s.subset.contains(t))
                .cloned()
                .collect(),
        ),
    };
    let loaded_tokens = definition_tokens(&loaded);
    let available_tokens = definition_tokens(tools);
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_vec(&(mode, &loaded, &deferred)).expect("serializa"));
    ToolPlan {
        mode,
        loaded,
        deferred,
        excluded,
        loaded_tokens,
        available_tokens,
        saved_tokens: available_tokens.saturating_sub(loaded_tokens),
        fingerprint: hex::encode(hasher.finalize()),
    }
}
