//! Diff de prefijos (E10-S4, ADR-0064): dónde está el primer byte distinto entre dos prefijos y
//! qué sección lo contiene. Puro: los textos y los rangos los dan el compilador o la base.

use serde::{Deserialize, Serialize};

/// Capa del prefijo (el system prompt lleva L0 y L1; L2 va aparte y no se cachea).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrefixLayer {
    L0,
    L1,
}

/// Rango de bytes `[start, end)` de una sección dentro del prefijo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixSpan {
    pub layer: PrefixLayer,
    pub section: String,
    pub start: u32,
    pub end: u32,
}

/// Primer byte distinto entre dos prefijos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixDivergence {
    pub offset: u32,
    /// Capa y sección responsables; `None` si el offset no cae en ninguna sección conocida.
    pub layer: Option<PrefixLayer>,
    pub section: Option<String>,
}

/// Offset del primer byte distinto entre `old` y `new` (o el largo del más corto si uno es
/// prefijo del otro) y la sección que lo contiene: la de `new` cuyo rango termina después del
/// offset (un separador se atribuye a la sección siguiente) o, si `new` ya terminó, la de `old`.
/// `None` si son iguales.
pub fn first_divergence(
    old: &[u8],
    old_spans: &[PrefixSpan],
    new: &[u8],
    new_spans: &[PrefixSpan],
) -> Option<PrefixDivergence> {
    let offset = match old.iter().zip(new).position(|(a, b)| a != b) {
        Some(i) => i,
        None if old.len() == new.len() => return None,
        None => old.len().min(new.len()),
    };
    let offset = u32::try_from(offset).unwrap_or(u32::MAX);
    let containing = |spans: &[PrefixSpan]| spans.iter().find(|s| s.end > offset).cloned();
    let span = containing(new_spans).or_else(|| containing(old_spans));
    Some(PrefixDivergence {
        offset,
        layer: span.as_ref().map(|s| s.layer),
        section: span.map(|s| s.section),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(layer: PrefixLayer, section: &str, start: u32, end: u32) -> PrefixSpan {
        PrefixSpan {
            layer,
            section: section.to_owned(),
            start,
            end,
        }
    }

    fn spans() -> Vec<PrefixSpan> {
        // "AAAA\n\nBBBB\n\nCCCC"
        vec![
            span(PrefixLayer::L0, "identity", 0, 4),
            span(PrefixLayer::L0, "charter", 6, 10),
            span(PrefixLayer::L1, "project", 12, 16),
        ]
    }

    #[test]
    fn equal_prefixes_have_no_divergence() {
        let text = b"AAAA\n\nBBBB\n\nCCCC";
        assert_eq!(first_divergence(text, &spans(), text, &spans()), None);
    }

    #[test]
    fn reports_offset_and_section_of_the_first_different_byte() {
        let old = b"AAAA\n\nBBBB\n\nCCCC";
        let new = b"AAAA\n\nBBXB\n\nCCCC";
        let d = first_divergence(old, &spans(), new, &spans()).unwrap();
        assert_eq!(d.offset, 8);
        assert_eq!(d.layer, Some(PrefixLayer::L0));
        assert_eq!(d.section.as_deref(), Some("charter"));
        let new = b"AAAA\n\nBBBB\n\nCCCX";
        let d = first_divergence(old, &spans(), new, &spans()).unwrap();
        assert_eq!((d.offset, d.layer), (15, Some(PrefixLayer::L1)));
        assert_eq!(d.section.as_deref(), Some("project"));
    }

    #[test]
    fn a_separator_belongs_to_the_next_section() {
        let old = b"AAAA\n\nBBBB";
        let new = b"AAAA\nXBBBB";
        let d = first_divergence(old, &spans(), new, &spans()).unwrap();
        assert_eq!(d.offset, 5);
        assert_eq!(d.section.as_deref(), Some("charter"));
    }

    #[test]
    fn a_prefix_of_the_other_diverges_at_the_shorter_length() {
        let old = b"AAAA\n\nBBBB\n\nCCCC";
        let new = b"AAAA\n\nBBBB";
        let new_spans = &spans()[..2];
        let d = first_divergence(old, &spans(), new, new_spans).unwrap();
        assert_eq!(d.offset, 10);
        assert_eq!(d.section.as_deref(), Some("project"));
        // Sin rangos conocidos: offset sin sección.
        let d = first_divergence(old, &[], new, &[]).unwrap();
        assert_eq!((d.offset, d.layer, d.section), (10, None, None));
    }
}
