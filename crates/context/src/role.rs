//! Lo que el compilador lee de un rol (`roles/*.toml`): nombre, herramientas y la tabla
//! `[context]` (charter y presupuestos por capa). El resto del archivo (perfiles, verificador)
//! es de `ak-drivers` y se ignora acá.

use std::path::Path;

use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

use crate::ContextError;
use crate::skills::{self, MAX_SKILLS_PER_ROLE, SKILL_INDEX_MAX_TOKENS, SKILLS_DIR, Skill};
use crate::tools::{self, ToolPlan, ToolSearch, ToolSelection, ToolsTable};

/// Tope de L0 + L1 en tokens estimados (E10-S1: "los roles por defecto compilan L0+L1 en ≤ 15k").
/// Un rol que declare presupuestos por encima no carga.
pub const PREFIX_CEILING_TOKENS: u32 = 15_000;

/// Presupuestos de tokens por capa (estimados con el [`crate::TokenEstimator`] del compilador).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerBudgets {
    #[serde(default = "LayerBudgets::default_l0")]
    pub l0: u32,
    #[serde(default = "LayerBudgets::default_l1")]
    pub l1: u32,
    #[serde(default = "LayerBudgets::default_l2")]
    pub l2: u32,
}

impl LayerBudgets {
    const fn default_l0() -> u32 {
        4_000
    }
    const fn default_l1() -> u32 {
        11_000
    }
    const fn default_l2() -> u32 {
        24_000
    }
}

impl Default for LayerBudgets {
    fn default() -> Self {
        Self {
            l0: Self::default_l0(),
            l1: Self::default_l1(),
            l2: Self::default_l2(),
        }
    }
}

/// Datos de un rol que ve el compilador. Es la ÚNICA entrada de L0 (invariante 4): no tiene
/// nada del proyecto, del issue ni de la corrida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleContext {
    pub name: String,
    pub tools: Vec<String>,
    /// Charter del rol. Sin charter, L0 lleva solo identidad, herramientas y reglas.
    pub charter: Option<String>,
    pub budgets: LayerBudgets,
    /// `[agent] allow_needs_human` (ADR-0034 §4): suma a L0 la regla del marcador
    /// `AK-NEEDS-HUMAN`. Es del rol, así que L0 sigue idéntica para todos sus agentes.
    pub allow_needs_human: bool,
    /// Skills del rol (E10-S2, ADR-0065), ordenadas por nombre: el índice va en L0 y el cuerpo
    /// solo de las `preload`. Es del rol, así que L0 sigue idéntica para todos sus agentes.
    pub skills: Vec<Skill>,
    /// `[context.tools]` (E10-S3, ADR-0066): cargadas de inicio y subconjunto fijo. `None` es el
    /// Null Object: todas las herramientas se cargan de inicio.
    pub tool_selection: Option<ToolSelection>,
    /// Tope de tokens estimados de las definiciones que viajan de inicio.
    pub max_tool_definition_tokens: u32,
    /// `[context] cache_hit_threshold_pct` (E10-S4, ADR-0064): umbral de `cache_hit_ratio` del
    /// rol, en porcentaje entero. Bajo él durante 3 corridas se emite `cache.degraded`. No entra
    /// en L0 (ningún proveedor lo lee). `None`: sin alerta.
    pub cache_hit_threshold_pct: Option<u8>,
    /// `[context] world` (E12-S5, ADR-0067): el wake cita el modelo del mundo en L2 y L0 suma la
    /// regla de `AK-WORLD-ASSERT` (es del rol: L0 sigue idéntica para todos sus agentes). Apagado
    /// por defecto: cuesta tokens y se mide como experimento.
    pub world: bool,
    /// `[context] incident` (E12-S2, ADR-0070): si el issue nació de una alerta, el wake lleva el
    /// paquete de incidente en L2 (`dato:incidente`). No toca L0. Apagado por defecto.
    pub incident: bool,
    /// `[context] memory` (E10-S5, ADR-0037 §5): instantánea de solo lectura en el sandbox,
    /// puntero en L2 y la regla del outbox en L0 (es del rol: L0 sigue idéntica para todos sus
    /// agentes). Apagada por defecto hasta medirla (E13-S2).
    pub memory: bool,
}

#[derive(Deserialize)]
struct RoleFile {
    name: String,
    tools: Vec<String>,
    #[serde(default)]
    context: ContextTable,
    #[serde(default)]
    agent: AgentTable,
}

/// `[agent]`: la valida en detalle `ak-drivers`; acá solo importa lo que cambia L0.
#[derive(Default, Deserialize)]
struct AgentTable {
    #[serde(default)]
    allow_needs_human: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextTable {
    #[serde(default)]
    charter: Option<String>,
    #[serde(default)]
    budgets: Option<LayerBudgets>,
    /// Set fijo de skills del rol (E10-S2): `skills/<nombre>/SKILL.md` al lado del rol.
    #[serde(default)]
    skills: Vec<String>,
    /// Skills promovidas: su cuerpo entra en L0 (cambio por PR en `roles/`).
    #[serde(default)]
    preload_skills: Vec<String>,
    #[serde(default)]
    tools: Option<ToolsTable>,
    #[serde(default)]
    cache_hit_threshold_pct: Option<u8>,
    #[serde(default)]
    world: bool,
    #[serde(default)]
    incident: bool,
    #[serde(default)]
    memory: bool,
}

impl RoleContext {
    pub fn load_file(path: &Path) -> Result<Self, ContextError> {
        let origin = path.display().to_string();
        let src = std::fs::read_to_string(path).map_err(|e| ContextError::Role {
            origin: origin.clone(),
            message: e.to_string(),
        })?;
        let skills_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(SKILLS_DIR);
        Self::parse_with_skills(&src, &origin, Some(&skills_dir))
    }

    /// Rol sin directorio de skills: si declara alguna, no carga.
    pub fn parse(src: &str, origin: &str) -> Result<Self, ContextError> {
        Self::parse_with_skills(src, origin, None)
    }

    /// Rol cuyas skills están en `skills_dir/<nombre>/SKILL.md`.
    pub fn parse_with_skills(
        src: &str,
        origin: &str,
        skills_dir: Option<&Path>,
    ) -> Result<Self, ContextError> {
        let invalid = |message: String| ContextError::Role {
            origin: origin.to_owned(),
            message,
        };
        let file: RoleFile = toml::from_str(src).map_err(|e| invalid(e.to_string()))?;
        let budgets = file.context.budgets.unwrap_or_default();
        if budgets.l0 == 0 || budgets.l1 == 0 || budgets.l2 == 0 {
            return Err(invalid(format!(
                "rol {:?}: los presupuestos de [context.budgets] tienen que ser > 0",
                file.name
            )));
        }
        if budgets.l0.saturating_add(budgets.l1) > PREFIX_CEILING_TOKENS {
            return Err(invalid(format!(
                "rol {:?}: l0 + l1 = {} supera el tope del prefijo ({PREFIX_CEILING_TOKENS})",
                file.name,
                budgets.l0.saturating_add(budgets.l1)
            )));
        }
        if let Some(pct) = file.context.cache_hit_threshold_pct
            && pct > 100
        {
            return Err(invalid(format!(
                "rol {:?}: [context] cache_hit_threshold_pct = {pct} tiene que estar entre 0 y 100",
                file.name
            )));
        }
        // El hash de L0 no depende del orden de las tools ni de la forma Unicode del charter.
        let charter = file
            .context
            .charter
            .clone()
            .map(|c| c.trim().nfc().collect::<String>())
            .filter(|c| !c.is_empty());
        let mut tools = file.tools;
        tools.sort();
        tools.dedup();
        let skills = load_skills(&file.name, &file.context, &tools, skills_dir).map_err(invalid)?;
        let (tool_selection, max_tool_definition_tokens) =
            tools::validate(&file.name, &tools, file.context.tools).map_err(invalid)?;
        // Sin búsqueda de herramientas solo existe `subset` (E10-S3): si `Read` queda afuera, los
        // cuerpos bajo demanda no se pueden leer.
        if let Some(selection) = &tool_selection
            && skills.iter().any(|s| !s.preload)
            && !selection.subset.iter().any(|t| t == "Read")
        {
            return Err(invalid(format!(
                "rol {:?}: las skills bajo demanda se leen con `Read`, que no está en [context.tools].subset",
                file.name
            )));
        }
        Ok(Self {
            name: file.name,
            tools,
            charter,
            budgets,
            allow_needs_human: file.agent.allow_needs_human,
            skills,
            tool_selection,
            max_tool_definition_tokens,
            cache_hit_threshold_pct: file.context.cache_hit_threshold_pct,
            world: file.context.world,
            incident: file.context.incident,
            memory: file.context.memory,
        })
    }

    /// Plan de herramientas para un perfil (E10-S3). Depende solo del rol y de la capacidad: la
    /// lista visible es estable por rol y perfil.
    pub fn tool_plan(&self, search: ToolSearch) -> ToolPlan {
        tools::plan(&self.tools, self.tool_selection.as_ref(), search)
    }
}

/// Set de skills del rol: sin repetidos, dentro del tope, `preload_skills` ⊆ `skills`, `Read`
/// entre las herramientas si alguna se carga bajo demanda y el índice ≤ 1k tokens.
fn load_skills(
    role: &str,
    context: &ContextTable,
    tools: &[String],
    dir: Option<&Path>,
) -> Result<Vec<Skill>, String> {
    if context.skills.is_empty() {
        return match context.preload_skills.first() {
            Some(name) => Err(format!(
                "rol {role:?}: preload_skills nombra {name:?}, que no está en skills"
            )),
            None => Ok(Vec::new()),
        };
    }
    let Some(dir) = dir else {
        return Err(format!(
            "rol {role:?}: declara skills pero no hay directorio de skills (cargar con load_file)"
        ));
    };
    let mut names = context.skills.clone();
    names.sort();
    if let Some(w) = names.windows(2).find(|w| w[0] == w[1]) {
        return Err(format!("rol {role:?}: la skill {:?} está repetida", w[0]));
    }
    if names.len() > MAX_SKILLS_PER_ROLE {
        return Err(format!(
            "rol {role:?}: {} skills superan el tope de {MAX_SKILLS_PER_ROLE}",
            names.len()
        ));
    }
    if let Some(name) = context.preload_skills.iter().find(|p| !names.contains(p)) {
        return Err(format!(
            "rol {role:?}: preload_skills nombra {name:?}, que no está en skills"
        ));
    }
    let skills = names
        .iter()
        .map(|name| skills::load(dir, name, context.preload_skills.contains(name)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("rol {role:?}: {e}"))?;
    if skills.iter().any(|s| !s.preload) && !tools.iter().any(|t| t == "Read") {
        return Err(format!(
            "rol {role:?}: las skills bajo demanda se leen con `Read`, que no está en tools"
        ));
    }
    let tokens = skills::index_tokens(&skills);
    if tokens > SKILL_INDEX_MAX_TOKENS {
        return Err(format!(
            "rol {role:?}: el índice de skills estima {tokens} tokens (tope {SKILL_INDEX_MAX_TOKENS})"
        ));
    }
    Ok(skills)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "name = \"dev\"\ntools = [\"Bash\", \"Read\"]\n\
                        [[profiles]]\nname = \"p\"\nharness = \"claude_code_cli\"\n";

    #[test]
    fn defaults_without_context_table() {
        let role = RoleContext::parse(BASE, "t").unwrap();
        assert_eq!(role.budgets, LayerBudgets::default());
        assert!(role.budgets.l0 + role.budgets.l1 <= PREFIX_CEILING_TOKENS);
        assert_eq!(role.charter, None);
        assert_eq!(role.tools, ["Bash", "Read"]);
        let shuffled = BASE.replace("[\"Bash\", \"Read\"]", "[\"Read\", \"Bash\", \"Read\"]");
        assert_eq!(
            RoleContext::parse(&shuffled, "t").unwrap().tools,
            ["Bash", "Read"]
        );
    }

    #[test]
    fn reads_charter_and_budgets() {
        let src = "name = \"dev\"\ntools = []\n[context]\ncharter = \"  Hacé X.  \"\n\
                   [context.budgets]\nl0 = 1000\nl2 = 500\n";
        let role = RoleContext::parse(src, "t").unwrap();
        assert_eq!(role.charter.as_deref(), Some("Hacé X."));
        // NFD (e + tilde combinante) y NFC dan el mismo charter.
        let nfd = src.replace("é", "e\u{301}");
        assert_eq!(RoleContext::parse(&nfd, "t").unwrap().charter, role.charter);
        assert_eq!(role.budgets.l0, 1000);
        assert_eq!(role.budgets.l1, LayerBudgets::default().l1);
        assert_eq!(role.budgets.l2, 500);
    }

    #[test]
    fn rejects_prefix_over_ceiling_zero_budgets_and_unknown_keys() {
        let over = "name = \"dev\"\ntools = []\n[context.budgets]\nl0 = 8000\nl1 = 8000\n";
        assert!(RoleContext::parse(over, "t").is_err());
        let zero = "name = \"dev\"\ntools = []\n[context.budgets]\nl2 = 0\n";
        assert!(RoleContext::parse(zero, "t").is_err());
        let unknown = "name = \"dev\"\ntools = []\n[context]\nmemoria = \"x\"\n";
        assert!(RoleContext::parse(unknown, "t").is_err());
    }

    #[test]
    fn cache_threshold_is_an_optional_percentage() {
        assert_eq!(
            RoleContext::parse(BASE, "t")
                .unwrap()
                .cache_hit_threshold_pct,
            None
        );
        let src = format!("{BASE}[context]\ncache_hit_threshold_pct = 60\n");
        let role = RoleContext::parse(&src, "t").unwrap();
        assert_eq!(role.cache_hit_threshold_pct, Some(60));
        let over = format!("{BASE}[context]\ncache_hit_threshold_pct = 101\n");
        assert!(RoleContext::parse(&over, "t").is_err());
        let float = format!("{BASE}[context]\ncache_hit_threshold_pct = 0.6\n");
        assert!(RoleContext::parse(&float, "t").is_err());
    }
}
