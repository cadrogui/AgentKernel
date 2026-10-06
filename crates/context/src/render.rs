//! Render por proveedor (Strategy): el mismo prompt compilado con o sin breakpoints de cache.
//! El render no cambia texto ni orden; solo dice dónde va cada marca. Traducir la marca al
//! formato de la API (p. ej. `cache_control`) es del driver, no de este crate.

use ak_domain::CacheTtl;

use crate::compiler::{CompiledPrompt, SEPARATOR};
use crate::section::Layer;

/// Dónde marcar breakpoints de cache: TTL al final de la capa, o `None`.
pub trait BreakpointPolicy {
    fn breakpoint(&self, layer: Layer) -> Option<CacheTtl>;
}

/// Proveedores o arneses sin control de breakpoints (la CLI de Claude Code, OpenAI-compatible):
/// prefijo estable plano, sin marcas.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBreakpoints;

impl BreakpointPolicy for NoBreakpoints {
    fn breakpoint(&self, _layer: Layer) -> Option<CacheTtl> {
        None
    }
}

/// Breakpoint al final de L0 y de L1 con el TTL dado (ADR-0005); L2 sin cache.
#[derive(Debug, Clone, Copy)]
pub struct PrefixBreakpoints(pub CacheTtl);

impl BreakpointPolicy for PrefixBreakpoints {
    fn breakpoint(&self, layer: Layer) -> Option<CacheTtl> {
        match layer {
            Layer::L0 | Layer::L1 => Some(self.0),
            Layer::L2 => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptBlock {
    pub layer: Layer,
    pub text: String,
    /// Breakpoint de cache al final del bloque.
    pub cache: Option<CacheTtl>,
}

/// Bloques en orden L0, L1, L2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPrompt {
    pub blocks: Vec<PromptBlock>,
}

impl CompiledPrompt {
    pub fn render(&self, policy: &dyn BreakpointPolicy) -> RenderedPrompt {
        RenderedPrompt {
            blocks: self
                .layers()
                .into_iter()
                .map(|layer| PromptBlock {
                    layer: layer.layer,
                    text: layer.text.clone(),
                    cache: policy.breakpoint(layer.layer),
                })
                .collect(),
        }
    }
}

impl RenderedPrompt {
    fn text_of(&self, layer: Layer) -> &str {
        self.blocks
            .iter()
            .find(|b| b.layer == layer)
            .map_or("", |b| b.text.as_str())
    }

    /// System prompt: L0, separador, L1. Empieza con los bytes exactos de L0 (prefijo estable).
    pub fn system_prompt(&self) -> String {
        format!(
            "{}{SEPARATOR}{}\n",
            self.text_of(Layer::L0),
            self.text_of(Layer::L1)
        )
    }

    /// Mensaje del wake: L2.
    pub fn wake_message(&self) -> String {
        format!("{}\n", self.text_of(Layer::L2))
    }

    pub fn cache_marks(&self) -> usize {
        self.blocks.iter().filter(|b| b.cache.is_some()).count()
    }
}
