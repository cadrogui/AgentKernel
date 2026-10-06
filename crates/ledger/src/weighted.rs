use ak_domain::{CacheTtl, Usage};

use crate::prices::{ModelPrice, Ratio};

/// Separa la escritura de cache por TTL. Escritura con TTL `none` es un uso inconsistente;
/// en vez de descartar el asiento (invariante 3) se cuenta como 5m.
pub(crate) fn cache_writes(usage: &Usage) -> (u128, u128) {
    let w = u128::from(usage.cache_write_tokens);
    match usage.cache_write_ttl {
        CacheTtl::FiveMinutes | CacheTtl::None => (w, 0),
        CacheTtl::OneHour => (0, w),
    }
}

fn saturate(v: u128) -> u64 {
    u64::try_from(v).unwrap_or(u64::MAX)
}

pub(crate) fn weighted_with_ratio(usage: &Usage, r: Ratio) -> u64 {
    let (cw5, cw1h) = cache_writes(usage);
    let (num, den) = (u128::from(r.num), u128::from(r.den));
    let base_centi = 100 * u128::from(usage.input_tokens)
        + 125 * cw5
        + 200 * cw1h
        + 10 * u128::from(usage.cache_read_tokens);
    let numerator = base_centi * den + 100 * u128::from(usage.output_tokens) * num;
    let divisor = 100 * den;
    saturate((numerator + divisor / 2) / divisor)
}

/// `weighted = input + 1.25·cw_5m + 2.0·cw_1h + 0.1·cache_read + r_out·output`, redondeado
/// al entero más cercano (mitades hacia arriba). Aritmética entera: se trabaja en centésimas
/// de token y `r_out` es una fracción exacta.
pub fn weighted_tokens(usage: &Usage, price: &ModelPrice) -> u64 {
    weighted_with_ratio(usage, price.r_out())
}

/// Costo en micro-USD según la tabla. `tokens × USD/MTok` ya está en micro-USD; como los
/// precios se guardan ×10⁶, se divide una sola vez al final.
pub fn cost_micros(usage: &Usage, price: &ModelPrice) -> u64 {
    let (cw5, cw1h) = cache_writes(usage);
    let scaled = u128::from(usage.input_tokens) * u128::from(price.input)
        + cw5 * u128::from(price.cache_write_5m)
        + cw1h * u128::from(price.cache_write_1h)
        + u128::from(usage.cache_read_tokens) * u128::from(price.cache_read)
        + u128::from(usage.output_tokens) * u128::from(price.output);
    saturate((scaled + 500_000) / 1_000_000)
}
