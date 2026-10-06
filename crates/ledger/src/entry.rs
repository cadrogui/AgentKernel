use ak_domain::{RunId, TenantId, Usage};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::LedgerError;
use crate::prices::{PriceTable, PriceVersion};
use crate::weighted::{cost_micros, weighted_tokens};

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
}

/// Asiento valorizado con una versión concreta de la tabla (Value Object). Solo se construye
/// con [`price`], así `weighted_tokens`, `cost_micros` y `price_version` siempre son coherentes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedEntry {
    draft: EntryDraft,
    weighted_tokens: u64,
    cost_micros: u64,
    price_version: PriceVersion,
}

impl PricedEntry {
    pub fn draft(&self) -> &EntryDraft {
        &self.draft
    }

    pub fn weighted_tokens(&self) -> u64 {
        self.weighted_tokens
    }

    pub fn cost_micros(&self) -> u64 {
        self.cost_micros
    }

    pub fn price_version(&self) -> &PriceVersion {
        &self.price_version
    }
}

/// Valoriza un asiento. Si el proveedor informó un costo propio (`provider_cost_micros`,
/// p. ej. 0 en la suscripción), ese manda; si no, se usa la tabla. Los tokens ponderados se
/// calculan siempre con la tabla: son la métrica canónica aunque el costo sea cero.
pub fn price(table: &PriceTable, draft: EntryDraft) -> Result<PricedEntry, LedgerError> {
    let model_price = table.model(&draft.model)?;
    let weighted_tokens = weighted_tokens(&draft.usage, model_price)?;
    let cost_micros = match draft.usage.provider_cost_micros {
        Some(cost) => cost,
        None => cost_micros(&draft.usage, model_price)?,
    };
    Ok(PricedEntry {
        draft,
        weighted_tokens,
        cost_micros,
        price_version: table.version().clone(),
    })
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
    pub cost_micros: u64,
    pub price_version: String,
    pub recorded_at: DateTime<Utc>,
}
