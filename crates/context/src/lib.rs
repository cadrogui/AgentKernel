#![forbid(unsafe_code)]
//! Compilador de contexto por capas (E10-S1, ADR-0025; `docs/ARCHITECTURE.md §9.1`).
//!
//! - **L0** (rol): identidad, reglas, herramientas y charter. Su única entrada es
//!   [`RoleContext`]: idéntica byte a byte para todos los agentes del rol (invariante 4). Se
//!   compila una vez al cargar el rol ([`ContextCompiler::pin_l0`]) y cada compilación se
//!   verifica contra ese hash ([`L0Hash`], que el worker registra en `runs.l0_hash`).
//! - **L1** (proyecto): identidad y brief del proyecto.
//! - **L2** (wake): tarea, intento, handoff y eventos que cubre el job.
//!
//! Cada capa tiene presupuesto (`[context.budgets]` del rol); las secciones compiten por él según
//! su prioridad declarada y lo que no entra se recorta u omite y queda en el reporte.
//!
//! Este crate arma texto y calcula hashes. No construye llamadas al modelo ni las ejecuta, y no
//! depende de `ak-drivers` (lo verifica `scripts/lint-arch.sh`).

mod compiler;
mod memory;
mod providers;
mod render;
mod role;
mod section;
mod skills;
mod tokens;
mod tools;

pub use compiler::{
    CompiledLayer, CompiledPrompt, ContextCompiler, ContextCompilerBuilder, L0Hash, PinnedL0,
    PrefixSnapshot, SEPARATOR, SectionReport, SectionStatus, TRUNCATION_MARK,
};
pub use memory::{ENTRIES_DIR, INDEX_FILE, MemoryItem, MemorySnapshot, is_safe_id};
pub use providers::MemoryPointer;
pub use providers::{
    CoveredEvents, IncidentPackage, IssueTask, L0Provider, L1Provider, L2Provider, PreviousHandoff,
    ProjectBrief, ProjectIdentity, RoleCharter, RoleIdentity, RoleSkills, RoleTools,
    SkillsDirectory, WorldFacts,
};
pub use render::{BreakpointPolicy, NoBreakpoints, PrefixBreakpoints, PromptBlock, RenderedPrompt};
pub use role::{LayerBudgets, PREFIX_CEILING_TOKENS, RoleContext};
pub use section::{
    EventInput, HumanExchange, Layer, PROJECT_FIELD_MAX_LEN, ProjectContext, RejectedField,
    Section, WakeContext, is_safe_project_field, neutralize,
};
pub use skills::{
    MAX_SKILLS_PER_ROLE, SKILL_BODY_MAX_BYTES, SKILL_BODY_MAX_LINES, SKILL_DESCRIPTION_MAX_BYTES,
    SKILL_FENCE_LABEL, SKILL_FILE, SKILL_INDEX_MAX_TOKENS, SKILL_NAME_MAX_LEN, SKILLS_DIR, Skill,
    index_text as skill_index_text, is_valid_skill_name,
};
pub use tokens::{HeuristicEstimator, TokenEstimator};
pub use tools::{
    DEFAULT_MAX_TOOL_DEFINITION_TOKENS, MAX_LOADED_TOOLS, MAX_TOOL_DEFINITION_TOKENS_CEILING,
    TOOL_DEFINITION_TOKENS_ESTIMATE, ToolPlan, ToolPlanMode, ToolSearch, ToolSelection,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextError {
    #[error("{origin}: rol inválido para el compilador de contexto: {message}")]
    Role { origin: String, message: String },
    #[error(
        "L0 del rol {role} cambió: esperado {expected}, compilado {actual}; primer byte distinto en {offset} (sección {}) (invariante 4)",
        section.as_deref().unwrap_or("desconocida")
    )]
    L0Drift {
        role: String,
        expected: String,
        actual: String,
        /// Primer byte distinto entre la L0 fijada y la recompilada (E10-S4).
        offset: u32,
        /// Sección de la L0 recompilada que contiene ese byte.
        section: Option<String>,
    },
    #[error(
        "presupuesto de {layer:?} insuficiente: la sección obligatoria `{section}` necesita {needed} tokens y la capa tiene {budget} (subir [context.budgets])"
    )]
    BudgetTooSmall {
        layer: Layer,
        section: String,
        needed: u32,
        budget: u32,
    },
}
