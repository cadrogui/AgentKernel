//! Saneado de datos de terceros (D1 de QA de E7-S1): un dato no puede abrir una línea propia,
//! volverse formato ni enlace en ningún canal.

/// Tope de caracteres de un campo mostrado.
pub const MAX_FIELD: usize = 200;

pub const ZWSP: char = '\u{200B}';

/// Sanea un dato del evento para mostrarlo: los saltos de línea y demás caracteres de control
/// pasan a espacios (un dato no puede abrir una línea propia y forjar, p. ej., "Aprobado por…"),
/// el marcado (`*_~`, backtick y `<>`) se reemplaza por equivalentes visuales inertes, y las
/// URLs, `mailto:` y dominios sueltos se cortan para que ningún canal los enlace.
pub fn sanitize(text: &str) -> String {
    sanitize_capped(text, MAX_FIELD)
}

/// [`sanitize`] con otro tope de caracteres.
pub fn sanitize_capped(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max * 4));
    for c in text.chars().take(max) {
        let c = match c {
            c if c.is_control() => ' ',
            '\u{2028}'
            | '\u{2029}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => ' ',
            '*' => '\u{2217}',
            '_' => '\u{02CD}',
            '~' => '\u{223C}',
            '`' => '\u{02CB}',
            '<' => '\u{2039}',
            '>' => '\u{203A}',
            other => other,
        };
        out.push(c);
    }
    defang(&out)
}

/// Corta todo lo que un cliente enlaza solo, sin distinguir mayúsculas: `esquema://`, `mailto:`
/// y los dominios sueltos (`evil.example`, `WWW.X.COM`, `a@b.io`), metiendo un espacio de ancho
/// cero después de cada `:` de esquema y de cada `.` seguido de letra o dígito.
fn defang(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        out.push(c);
        let next = chars.get(i + 1).copied();
        let scheme_colon = c == ':'
            && (next == Some('/')
                || chars[..i]
                    .iter()
                    .rev()
                    .take(6)
                    .rev()
                    .collect::<String>()
                    .eq_ignore_ascii_case("mailto"));
        let domain_dot = c == '.' && next.is_some_and(char::is_alphanumeric);
        if scheme_colon || domain_dot {
            out.push(ZWSP);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R1 de QA: el corte de enlaces no distingue mayúsculas y cubre `mailto:` y dominios sueltos.
    #[test]
    fn links_are_cut_regardless_of_case_scheme_or_bare_domain() {
        for raw in [
            "HTTPS://Evil.Example/x",
            "hXXp://a.b",
            "MailTo:ceo@corp.io",
            "WWW.EVIL.COM",
            "evil.example",
            "ver Docs.Corp.Net/pago ya",
            "ftp://10.0.0.1/a",
        ] {
            let out = sanitize(raw);
            assert!(!out.contains("://"), "{raw} → {out:?}");
            assert!(!out.to_lowercase().contains("mailto:c"), "{raw} → {out:?}");
            let chars: Vec<char> = out.chars().collect();
            for (i, c) in chars.iter().enumerate() {
                if *c == '.' {
                    assert!(
                        !chars.get(i + 1).is_some_and(|n| n.is_alphanumeric()),
                        "{raw} → {out:?}: dominio sin cortar"
                    );
                }
            }
            assert_eq!(out.replace(ZWSP, ""), raw);
        }
        assert_eq!(sanitize("fin. Otra"), "fin. Otra");
    }

    #[test]
    fn control_characters_and_markup_become_inert() {
        let out = sanitize("a\nb\r*c* _d_ ~e~ `f` <g> \u{2028}h");
        for c in ['\n', '\r', '*', '_', '~', '`', '<', '>', '\u{2028}'] {
            assert!(!out.contains(c), "{c:?} en {out:?}");
        }
        assert_eq!(sanitize(&"x".repeat(500)).chars().count(), MAX_FIELD);
    }
}
