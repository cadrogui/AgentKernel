//! Estimación de tokens sin llamar a ningún modelo ni a ninguna API (ADR-0025).
//!
//! Heurística: `ceil(bytes ASCII / 3) + caracteres no ASCII`. Cada carácter no ASCII cuenta
//! como un token entero (tildes, eñes, emojis, CJK) y el texto ASCII se cuenta a 3 bytes por
//! token. Las cifras de referencia de los tokenizadores BPE actuales (Claude, `cl100k`/`o200k`)
//! son ~3,5–4,5 caracteres por token en prosa en inglés o español y ~3–3,5 en código y JSON.
//!
//! Margen de error esperado (no medido todavía contra el tokenizador de Claude):
//! - prosa: sobreestima entre ~15% y ~50%;
//! - código y JSON: entre ~0% y ~15% de más;
//! - texto adversarial (hex o base64 aleatorio, ~2–2,5 caracteres por token): puede
//!   **subestimar** hasta ~35%.
//!
//! Sobreestimar es lo seguro: los presupuestos son topes. La verdad es el `input_tokens` del
//! ledger; la calibración contra el uso real queda para E10-S4 y E13. `count_tokens` de
//! Anthropic y `tiktoken-rs` entran como otras implementaciones de [`TokenEstimator`].

/// Estrategia de conteo. Tiene que ser determinista y subaditiva sobre concatenaciones
/// (`est(a + b) ≤ est(a) + est(b)`): el compilador suma secciones y garantiza el tope de la capa
/// con esa suma.
pub trait TokenEstimator: Send + Sync {
    fn estimate(&self, text: &str) -> u32;
}

/// La heurística por defecto (ver el módulo).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeuristicEstimator;

impl HeuristicEstimator {
    /// Bytes ASCII por token.
    pub const ASCII_BYTES_PER_TOKEN: u64 = 3;
}

impl TokenEstimator for HeuristicEstimator {
    fn estimate(&self, text: &str) -> u32 {
        let mut ascii: u64 = 0;
        let mut other: u64 = 0;
        for c in text.chars() {
            if c.is_ascii() {
                ascii += 1;
            } else {
                other += 1;
            }
        }
        let tokens = ascii.div_ceil(Self::ASCII_BYTES_PER_TOKEN) + other;
        u32::try_from(tokens).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn counts_ascii_by_three_and_non_ascii_by_one() {
        let est = HeuristicEstimator;
        assert_eq!(est.estimate(""), 0);
        assert_eq!(est.estimate("abc"), 1);
        assert_eq!(est.estimate("abcd"), 2);
        assert_eq!(est.estimate("año"), 1 + 1);
        assert_eq!(est.estimate("ñññ"), 3);
    }

    #[test]
    fn overestimates_reference_prose() {
        // ~4 caracteres por token en prosa: la heurística tiene que quedar arriba.
        let prose = "The quick brown fox jumps over the lazy dog. ".repeat(20);
        let reference = u32::try_from(prose.len() / 4).unwrap();
        assert!(HeuristicEstimator.estimate(&prose) >= reference);
    }

    proptest! {
        #[test]
        fn is_subadditive(a in ".{0,200}", b in ".{0,200}") {
            let est = HeuristicEstimator;
            let joined = format!("{a}{b}");
            prop_assert!(est.estimate(&joined) <= est.estimate(&a) + est.estimate(&b));
        }
    }
}
