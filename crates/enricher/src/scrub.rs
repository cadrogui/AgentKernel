//! Limpieza de texto de terceros antes de recortarlo (L-710): credenciales con forma conocida,
//! usuario y contraseña en URLs y pares `clave=valor` sensibles. Es una red de seguridad, no
//! una garantía: el redactor de la corrida va después con los valores exactos del entorno.

const MASK: &str = "***";

/// Prefijos de tokens conocidos (GitHub, GitLab, Slack, Anthropic/OpenAI, AWS, Google, Vault,
/// npm, JWT).
const TOKEN_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "glrt-",
    "gldt-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "xoxe-",
    "xoxe.",
    "xapp-",
    "sk-",
    "AKIA",
    "ASIA",
    "AIza",
    "hvs.",
    "npm_",
    "eyJ",
];

/// API key propia de AgentKernel: `ak_<16 hex>_<64 hex>` (ADR-0021).
fn is_ak_api_key(word: &str) -> bool {
    let Some(rest) = word.strip_prefix("ak_") else {
        return false;
    };
    let Some((prefix, secret)) = rest.split_once('_') else {
        return false;
    };
    let is_hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    is_hex(prefix, 16) && is_hex(secret, 64)
}

/// Claves cuyo valor se tapa en `clave=valor` o `clave: valor` (sin distinguir mayúsculas).
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "authorization",
    "bearer",
];

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Aplica las tres limpiezas.
pub fn scrub(text: &str) -> String {
    let text = scrub_url_userinfo(text);
    let text = scrub_tokens(&text);
    scrub_key_values(&text)
}

fn scrub_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (head, tail) = rest.split_at(at + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        match authority.rfind('@') {
            Some(i) => {
                out.push_str(MASK);
                out.push_str(&authority[i..]);
            }
            None => out.push_str(authority),
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// Reemplaza cualquier `ak_<16 hex>_<64 hex>` embebido dentro de una palabra (p. ej.
/// `foo.ak_<16hex>_<64hex>.bar`) cuando no coincidió como palabra entera.
fn scrub_embedded_ak_keys(word: &str) -> Option<String> {
    const AK_KEY_LEN: usize = 3 + 16 + 1 + 64;
    if word.len() < AK_KEY_LEN || !word.contains("ak_") {
        return None;
    }
    let bytes = word.as_bytes();
    let mut out = String::with_capacity(word.len());
    let mut copied = 0;
    let mut i = 0;
    let mut replaced = false;
    while i + AK_KEY_LEN <= bytes.len() {
        let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let right_ok =
            i + AK_KEY_LEN == bytes.len() || !bytes[i + AK_KEY_LEN].is_ascii_alphanumeric();
        if left_ok && right_ok && is_ak_api_key(&word[i..i + AK_KEY_LEN]) {
            out.push_str(&word[copied..i]);
            out.push_str(MASK);
            i += AK_KEY_LEN;
            copied = i;
            replaced = true;
        } else {
            i += 1;
        }
    }
    if !replaced {
        return None;
    }
    out.push_str(&word[copied..]);
    Some(out)
}

fn scrub_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if word.is_empty() {
            return;
        }
        let trimmed_start = word
            .find(|c: char| !matches!(c, '.' | '-'))
            .unwrap_or(word.len());
        let trimmed_end = word
            .rfind(|c: char| !matches!(c, '.' | '-'))
            .map_or(trimmed_start, |i| i + 1);
        let lead = &word[..trimmed_start];
        let core = &word[trimmed_start..trimmed_end];
        let trail = &word[trimmed_end..];
        let secret = is_ak_api_key(core)
            || TOKEN_PREFIXES
                .iter()
                .any(|p| core.starts_with(p) && core.len() >= p.len() + 12);
        if secret {
            out.push_str(lead);
            out.push_str(MASK);
            out.push_str(trail);
        } else if let Some(scrubbed) = scrub_embedded_ak_keys(word) {
            out.push_str(&scrubbed);
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for c in text.chars() {
        if is_token_char(c) {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

fn scrub_key_values(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let lower = lower.as_bytes();
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        let key = SENSITIVE_KEYS.iter().find(|k| {
            lower[i..].starts_with(k.as_bytes())
                && (i == 0 || !is_token_char(char::from(bytes[i - 1])))
                && !bytes
                    .get(i + k.len())
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        });
        let Some(key) = key else {
            i += 1;
            continue;
        };
        // Después de la clave: comillas, espacios y un separador (`=`, `:` o, para `bearer`,
        // un espacio) antes del valor.
        let mut j = i + key.len();
        while j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
            j += 1;
        }
        let spaces = j;
        while j < bytes.len() && bytes[j] == b' ' {
            j += 1;
        }
        let separated = if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
            j += 1;
            true
        } else {
            *key == "bearer" && j > spaces
        };
        if !separated {
            i += key.len();
            continue;
        }
        while j < bytes.len() && matches!(bytes[j], b' ' | b'"' | b'\'') {
            j += 1;
        }
        // `Authorization: Bearer x`: el valor es lo que sigue a `Bearer`.
        if lower[j..].starts_with(b"bearer ") || lower[j..].starts_with(b"basic ") {
            j += lower[j..].iter().position(|b| *b == b' ').unwrap_or(0) + 1;
        }
        let start = j;
        while j < bytes.len() && !matches!(bytes[j], b' ' | b'"' | b'\'' | b'&' | b',' | b';') {
            j += 1;
        }
        if j > start && text.is_char_boundary(start) && text.is_char_boundary(j) {
            out.push_str(&text[copied..start]);
            out.push_str(MASK);
            copied = j;
        }
        i = j.max(i + 1);
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::scrub;

    #[test]
    fn known_secrets_are_masked() {
        let cases = [
            (
                "clone https://bot:ghs_abcdefghijklmnop@github.com/a/b",
                "clone https://***@github.com/a/b",
            ),
            ("token ghp_0123456789abcdefXYZ usado", "token *** usado"),
            ("key AKIAABCDEFGHIJKLMNOP leak", "key *** leak"),
            (
                "db password=hunter2hunter2 port=5432",
                "db password=*** port=5432",
            ),
            (
                "Authorization: Bearer abc.def.ghi",
                "Authorization: Bearer ***",
            ),
            ("{\"api_key\": \"zzz\"}", "{\"api_key\": \"***\"}"),
            ("token=ñandú x", "token=*** x"),
            ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "jwt ***"),
            ("slack xapp-1-A0123456789-abcdef012345", "slack ***"),
            ("vault hvs.CAESIFakeVaultToken012345", "vault ***"),
            (
                "ak ak_0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef end",
                "ak *** end",
            ),
            (
                "ak_0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.",
                "***.",
            ),
            (
                "pref.ak_0123456789abcdef_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.suf",
                "pref.***.suf",
            ),
            ("slack xoxe.xoxb-1-abcdef0123456789 ok", "slack *** ok"),
            ("slack xoxe.xoxp-1-abcdef0123456789.", "slack ***."),
        ];
        for (input, want) in cases {
            assert_eq!(scrub(input), want, "{input}");
        }
    }

    #[test]
    fn ordinary_text_is_untouched() {
        for text in [
            "ERROR timeout after 3000ms talking to db-1",
            "tokens: 12 used",
            "sk-1 short",
            "https://grafana.example.com/d/abc?x=1",
            "año: niño",
            "señal password",
            "contraseña ñ=1",
            "",
        ] {
            assert_eq!(scrub(text), text, "{text}");
        }
    }
}
