use std::fmt;

use serde::Deserialize;

/// Arnés: quién conduce el loop del agente (`docs/ARCHITECTURE.md §8.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    ClaudeCodeCli,
    OwnLoop,
}

/// Proveedor: quién sirve el modelo y cómo se paga.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Subscription,
    AnthropicApi,
    Bedrock,
    Vertex,
    Foundry,
    OpenaiCompat,
    Local,
}

impl HarnessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCodeCli => "claude_code_cli",
            Self::OwnLoop => "own_loop",
        }
    }
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Subscription => "subscription",
            Self::AnthropicApi => "anthropic_api",
            Self::Bedrock => "bedrock",
            Self::Vertex => "vertex",
            Self::Foundry => "foundry",
            Self::OpenaiCompat => "openai_compat",
            Self::Local => "local",
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
