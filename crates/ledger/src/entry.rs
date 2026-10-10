use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::prices::{PriceTable, PriceVersion};
use crate::weighted::{cost_micros, weighted_tokens, weighted_with_ratio};

/// Asiento antes de valorizar: qué corrida, con qué perfil y cuánto usó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryDraft {
    pub tenant_id: TenantId,
    pub run_id: RunId,
    pub role: String,
    pub profile: String,
    pub provider: String,
    pub model: String,
    pub usage: Usage,
    /// Bytes de salida de bash que RTK ahorró en la corrida (E3-S3). Solo en el primer
    /// asiento de la corrida; `None` en el resto o si el sandbox no lo informó.
    pub rtk_bytes_saved: Option<u64>,
}

/// Asiento valorizado con una versión concreta de la tabla (Value Object). Solo se construye
/// con [`price`], así `weighted_tokens`, `cost_micros` y `price_version` siempre son coherentes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedEntry {
    draft: EntryDraft,
    weighted_tokens: u64,
    cost_micros: Option<u64>,
    unpriced: bool,
    price_version: PriceVersion,
}

impl PricedEntry {
    pub fn draft(&self) -> &EntryDraft {
        &self.draft
    }

    pub fn weighted_tokens(&self) -> u64 {
        self.weighted_tokens
    }

    /// `None` si el modelo no tiene precio y el proveedor no informó costo.
    pub fn cost_micros(&self) -> Option<u64> {
        self.cost_micros
    }

    /// El modelo no está en la tabla: asiento de respaldo (ver [`price`]).
    pub fn unpriced(&self) -> bool {
        self.unpriced
    }

    pub fn price_version(&self) -> &PriceVersion {
        &self.price_version
    }
}

/// Valoriza un asiento. Nunca falla: un borrador descartado sería una llamada sin asiento
/// (invariante 3).
///
/// - Si el proveedor informó un costo propio (`provider_cost_micros`, p. ej. 0 en la
///   suscripción), ese manda; si no, se usa la tabla.
/// - Si el modelo no está en la tabla, el asiento queda marcado `unpriced`: tokens crudos
///   completos, `weighted_tokens` con el `r_out` máximo de la tabla (conservador),
///   `cost_micros` en `None` salvo costo del proveedor, y la `price_version` vigente.
/// - Escritura de cache con TTL `none` (uso inconsistente) se pondera y cobra como 5m.
pub fn price(table: &PriceTable, mut draft: EntryDraft) -> PricedEntry {
    if draft.usage.cache_write_ttl == CacheTtl::None && draft.usage.cache_write_tokens > 0 {
        draft.usage.cache_write_ttl = CacheTtl::FiveMinutes;
    }
    let provider_cost = draft.usage.provider_cost_micros;
    let (weighted_tokens, table_cost, unpriced) = match table.model(&draft.model) {
        Ok(model_price) => (
            weighted_tokens(&draft.usage, model_price),
            Some(cost_micros(&draft.usage, model_price)),
            false,
        ),
        Err(_) => (
            weighted_with_ratio(&draft.usage, table.max_r_out()),
            None,
            true,
        ),
    };
    PricedEntry {
        draft,
        weighted_tokens,
        cost_micros: provider_cost.or(table_cost),
        unpriced,
        price_version: table.version().clone(),
    }
}

/// Asiento persistido. Inmutable: el repositorio no expone UPDATE ni DELETE y la base los
/// rechaza con un trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub run_id: RunId,
    pub role: String,
    pub profile: String,
    pub provider: String,
    pub model: String,
    pub usage: Usage,
    pub weighted_tokens: u64,
    /// `None` en un asiento `unpriced` sin costo del proveedor.
    pub cost_micros: Option<u64>,
    pub unpriced: bool,
    pub price_version: String,
    pub rtk_bytes_saved: Option<u64>,
    pub recorded_at: DateTime<Utc>,
}
