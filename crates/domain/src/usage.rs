use serde::{Deserialize, Serialize};

/// Uso canónico de una llamada a un modelo (`docs/ARCHITECTURE.md §8.2`). El cálculo de
/// tokens ponderados vive en `ledger`, que conoce la tabla de precios versionada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_write_ttl: CacheTtl,
    pub cache_read_tokens: u64,
    pub output_tokens: u64,
    pub provider_cost_micros: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CacheTtl {
    #[serde(rename = "5m")]
    FiveMinutes,
    #[serde(rename = "1h")]
    OneHour,
    #[serde(rename = "none")]
    None,
}
