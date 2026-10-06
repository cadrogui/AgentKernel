use ak_domain::CacheTtl;

/// Matriz de capacidades de un perfil (ADR-0006). El perfil expone la intersección de lo
/// que soportan el arnés y el proveedor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Capabilities {
    pub cache_ttl_1h: bool,
    pub tool_search: bool,
    pub context_editing: bool,
    pub memory_tool: bool,
    pub logprobs: bool,
    /// La plataforma decide dónde van los breakpoints de cache. Con la CLI no: los pone ella.
    pub prompt_cache_breakpoints: bool,
}

impl Capabilities {
    pub const NONE: Self = Self {
        cache_ttl_1h: false,
        tool_search: false,
        context_editing: false,
        memory_tool: false,
        logprobs: false,
        prompt_cache_breakpoints: false,
    };

    pub fn intersect(self, other: Self) -> Self {
        Self {
            cache_ttl_1h: self.cache_ttl_1h && other.cache_ttl_1h,
            tool_search: self.tool_search && other.tool_search,
            context_editing: self.context_editing && other.context_editing,
            memory_tool: self.memory_tool && other.memory_tool,
            logprobs: self.logprobs && other.logprobs,
            prompt_cache_breakpoints: self.prompt_cache_breakpoints
                && other.prompt_cache_breakpoints,
        }
    }

    /// Estrategia de breakpoints para el compilador de contexto. Si el perfil no los
    /// controla, devuelve el Null Object: el compilador pregunta igual y no marca nada.
    pub fn cache_breakpoints(&self) -> &'static dyn CacheBreakpoints {
        match (self.prompt_cache_breakpoints, self.cache_ttl_1h) {
            (false, _) => &NoBreakpoints,
            (true, true) => &OneHourPrefix,
            (true, false) => &FiveMinutePrefix,
        }
    }
}

/// Capas del prompt (`docs/ARCHITECTURE.md §9.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PromptLayer {
    L0,
    L1,
    L2,
}

pub trait CacheBreakpoints: Send + Sync {
    /// TTL del breakpoint al final de la capa, o `None` si no se marca.
    fn breakpoint(&self, layer: PromptLayer) -> Option<CacheTtl>;
}

struct OneHourPrefix;
struct FiveMinutePrefix;
struct NoBreakpoints;

impl CacheBreakpoints for OneHourPrefix {
    fn breakpoint(&self, layer: PromptLayer) -> Option<CacheTtl> {
        match layer {
            PromptLayer::L0 | PromptLayer::L1 => Some(CacheTtl::OneHour),
            PromptLayer::L2 => None,
        }
    }
}

impl CacheBreakpoints for FiveMinutePrefix {
    fn breakpoint(&self, layer: PromptLayer) -> Option<CacheTtl> {
        match layer {
            PromptLayer::L0 | PromptLayer::L1 => Some(CacheTtl::FiveMinutes),
            PromptLayer::L2 => None,
        }
    }
}

impl CacheBreakpoints for NoBreakpoints {
    fn breakpoint(&self, _layer: PromptLayer) -> Option<CacheTtl> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAYERS: [PromptLayer; 3] = [PromptLayer::L0, PromptLayer::L1, PromptLayer::L2];

    #[test]
    fn without_breakpoint_control_nothing_is_marked() {
        let caps = Capabilities {
            cache_ttl_1h: true,
            ..Capabilities::NONE
        };
        for layer in LAYERS {
            assert_eq!(caps.cache_breakpoints().breakpoint(layer), None);
        }
    }

    #[test]
    fn without_1h_ttl_prefix_uses_5m() {
        let caps = Capabilities {
            prompt_cache_breakpoints: true,
            ..Capabilities::NONE
        };
        let bp = caps.cache_breakpoints();
        assert_eq!(bp.breakpoint(PromptLayer::L0), Some(CacheTtl::FiveMinutes));
        assert_eq!(bp.breakpoint(PromptLayer::L2), None);
    }

    #[test]
    fn with_1h_ttl_prefix_uses_1h() {
        let caps = Capabilities {
            prompt_cache_breakpoints: true,
            cache_ttl_1h: true,
            ..Capabilities::NONE
        };
        assert_eq!(
            caps.cache_breakpoints().breakpoint(PromptLayer::L1),
            Some(CacheTtl::OneHour)
        );
    }

    #[test]
    fn intersection_is_and() {
        let all = Capabilities {
            cache_ttl_1h: true,
            tool_search: true,
            context_editing: true,
            memory_tool: true,
            logprobs: true,
            prompt_cache_breakpoints: true,
        };
        assert_eq!(all.intersect(Capabilities::NONE), Capabilities::NONE);
        assert_eq!(all.intersect(all), all);
    }
}
