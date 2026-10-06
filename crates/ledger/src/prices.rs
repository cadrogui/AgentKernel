use std::collections::BTreeMap;

use serde::Deserialize;

use crate::LedgerError;

/// Versión de la tabla de precios: el `git_sha` de `policies/prices.toml` con el que se
/// cargó. Se congela en cada asiento (ADR-0010).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PriceVersion(String);

impl PriceVersion {
    pub fn new(version: impl Into<String>) -> Result<Self, LedgerError> {
        let version = version.into();
        if version.trim().is_empty() {
            return Err(LedgerError::InvalidPriceTable(
                "price_version vacía".to_owned(),
            ));
        }
        Ok(Self(version))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Precios de un modelo en micro-USD por millón de tokens (USD/MTok × 10⁶), enteros para
/// que el costo no dependa de redondeos de coma flotante.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPrice {
    pub input: u64,
    pub cache_write_5m: u64,
    pub cache_write_1h: u64,
    pub cache_read: u64,
    pub output: u64,
    r_out: Ratio,
}

/// `r_out = precio_output / precio_input`, como fracción exacta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ratio {
    pub(crate) num: u64,
    pub(crate) den: u64,
}

impl ModelPrice {
    pub(crate) fn r_out(&self) -> Ratio {
        self.r_out
    }

    pub fn r_out_f64(&self) -> f64 {
        self.r_out.num as f64 / self.r_out.den as f64
    }
}

/// Tabla de precios versionada (`policies/prices.toml`, invariante 7).
#[derive(Debug, Clone)]
pub struct PriceTable {
    version: PriceVersion,
    models: BTreeMap<String, ModelPrice>,
    max_r_out: Ratio,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    /// Fuente y fecha de los precios; solo documentación.
    #[serde(default, rename = "meta")]
    _meta: Option<toml::Table>,
    models: BTreeMap<String, RawModel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModel {
    input: f64,
    cache_write_5m: f64,
    cache_write_1h: f64,
    cache_read: f64,
    output: f64,
    /// Obligatorio cuando `input = 0` (proveedor local): sin precio no hay cociente.
    r_out: Option<f64>,
}

impl PriceTable {
    /// Parsea la tabla. Los precios del TOML están en USD por millón de tokens.
    pub fn parse(source: &str, version: PriceVersion) -> Result<Self, LedgerError> {
        let raw: RawTable =
            toml::from_str(source).map_err(|e| LedgerError::InvalidPriceTable(e.to_string()))?;
        let mut models = BTreeMap::new();
        for (name, m) in raw.models {
            let field = |label: &str, v: f64| usd_per_mtok_to_micros(&name, label, v);
            let input = field("input", m.input)?;
            let output = field("output", m.output)?;
            let r_out = match m.r_out {
                Some(r) => {
                    let centi = to_scaled(&name, "r_out", r, 100)?;
                    if centi == 0 {
                        return Err(invalid(&name, "r_out debe ser > 0"));
                    }
                    Ratio {
                        num: centi,
                        den: 100,
                    }
                }
                None if input == 0 => {
                    return Err(invalid(&name, "input = 0 exige r_out explícito"));
                }
                None => Ratio {
                    num: output,
                    den: input,
                },
            };
            let price = ModelPrice {
                input,
                cache_write_5m: field("cache_write_5m", m.cache_write_5m)?,
                cache_write_1h: field("cache_write_1h", m.cache_write_1h)?,
                cache_read: field("cache_read", m.cache_read)?,
                output,
                r_out,
            };
            models.insert(name, price);
        }
        if models.is_empty() {
            return Err(LedgerError::InvalidPriceTable(
                "la tabla no tiene modelos".to_owned(),
            ));
        }
        let max_r_out = models
            .values()
            .map(|m| m.r_out)
            .max_by(|a, b| {
                (u128::from(a.num) * u128::from(b.den))
                    .cmp(&(u128::from(b.num) * u128::from(a.den)))
            })
            .expect("tabla no vacía");
        Ok(Self {
            version,
            models,
            max_r_out,
        })
    }

    pub fn version(&self) -> &PriceVersion {
        &self.version
    }

    pub fn model(&self, model: &str) -> Result<&ModelPrice, LedgerError> {
        self.models
            .get(model)
            .ok_or_else(|| LedgerError::UnknownModel(model.to_owned()))
    }

    /// `r_out` conservador para modelos sin precio: el máximo de la tabla, así un modelo
    /// desconocido nunca pondera menos de lo que ponderaría el más caro en output.
    pub(crate) fn max_r_out(&self) -> Ratio {
        self.max_r_out
    }

    pub fn max_r_out_f64(&self) -> f64 {
        self.max_r_out.num as f64 / self.max_r_out.den as f64
    }

    pub fn models(&self) -> impl Iterator<Item = &str> {
        self.models.keys().map(String::as_str)
    }
}

fn invalid(model: &str, msg: &str) -> LedgerError {
    LedgerError::InvalidPriceTable(format!("modelo {model:?}: {msg}"))
}

fn usd_per_mtok_to_micros(model: &str, field: &str, v: f64) -> Result<u64, LedgerError> {
    to_scaled(model, field, v, 1_000_000)
}

fn to_scaled(model: &str, field: &str, v: f64, scale: u64) -> Result<u64, LedgerError> {
    if !v.is_finite() || v < 0.0 {
        return Err(invalid(model, &format!("{field} inválido: {v}")));
    }
    let scaled = (v * scale as f64).round();
    if scaled > u64::MAX as f64 / 2.0 {
        return Err(invalid(model, &format!("{field} fuera de rango: {v}")));
    }
    Ok(scaled as u64)
}
