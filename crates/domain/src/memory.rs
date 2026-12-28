//! Memoria de los agentes (E10-S5, ADR-0037, ADR-0068): lo que aprendió un rol en un proyecto
//! (checkpoints, estado declarado, veredictos, handoffs, preguntas a humanos y notas), escrito
//! sin LLM a partir de señales estructuradas.
//!
//! Este módulo es puro: tipos, vencimientos, topes, el formato de las notas del outbox y el
//! escáner de secretos. Lo usa el worker antes de guardar y la base vuelve a acotar.

use serde::{Deserialize, Serialize};

/// Caracteres de un título (`memory_entries.title`).
pub const TITLE_MAX_CHARS: usize = 120;
/// Caracteres de un cuerpo (`memory_entries.body`).
pub const BODY_MAX_CHARS: usize = 2_000;
/// Notas del agente que se ingresan por corrida; el resto se descarta y se cuenta.
pub const MAX_NOTES_PER_RUN: usize = 5;
/// Bytes de un archivo del outbox: lo que pasa de esto se descarta sin leerlo.
pub const NOTE_MAX_BYTES: u64 = 12 * 1024;
/// Archivos del outbox que se miran por corrida (los demás se cuentan como descartes).
pub const OUTBOX_MAX_FILES: usize = 64;
/// Entradas de una instantánea, las más recientes.
pub const SNAPSHOT_MAX_ENTRIES: usize = 200;
/// Tokens estimados del puntero de L2.
pub const POINTER_MAX_TOKENS: u32 = 300;
/// Títulos del puntero (las más recientes).
pub const POINTER_RECENT_TITLES: usize = 5;
/// Vencimiento por defecto, en días.
pub const DEFAULT_TTL_DAYS: i64 = 90;
/// Vencimiento de `handoff` y `progress`, en días.
pub const SHORT_TTL_DAYS: i64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    /// Último checkpoint de la corrida.
    Progress,
    /// `AK-STATUS: done_with_concerns` con motivo.
    Concern,
    /// `AK-STATUS: blocked` (o `needs_context` sin criterio humano) con motivo.
    Blocker,
    /// Veredicto en rojo: checks y motivo, nunca la salida cruda.
    Verdict,
    /// Handoff de la corrida.
    Handoff,
    /// Pregunta `AK-NEEDS-HUMAN` y su respuesta.
    Qa,
    /// Notas del agente (outbox).
    Decision,
    Bugfix,
    Note,
}

impl MemoryKind {
    pub const ALL: [Self; 9] = [
        Self::Progress,
        Self::Concern,
        Self::Blocker,
        Self::Verdict,
        Self::Handoff,
        Self::Qa,
        Self::Decision,
        Self::Bugfix,
        Self::Note,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Progress => "progress",
            Self::Concern => "concern",
            Self::Blocker => "blocker",
            Self::Verdict => "verdict",
            Self::Handoff => "handoff",
            Self::Qa => "qa",
            Self::Decision => "decision",
            Self::Bugfix => "bugfix",
            Self::Note => "note",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == raw)
    }

    /// Lo único que el agente puede declarar en una nota del outbox.
    pub fn is_note(self) -> bool {
        match self {
            Self::Decision | Self::Bugfix | Self::Note => true,
            Self::Progress
            | Self::Concern
            | Self::Blocker
            | Self::Verdict
            | Self::Handoff
            | Self::Qa => false,
        }
    }

    /// Días de vigencia (ADR-0037 §2).
    pub fn ttl_days(self) -> i64 {
        match self {
            Self::Progress | Self::Handoff => SHORT_TTL_DAYS,
            Self::Concern
            | Self::Blocker
            | Self::Verdict
            | Self::Qa
            | Self::Decision
            | Self::Bugfix
            | Self::Note => DEFAULT_TTL_DAYS,
        }
    }
}

/// Quién escribió el contenido. `agent` es la menos confiable: puede resumir algo de un tercero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoryProvenance {
    #[serde(rename = "agent")]
    Agent,
    #[serde(rename = "platform")]
    Platform,
    #[serde(rename = "agent+human")]
    AgentHuman,
}

impl MemoryProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Platform => "platform",
            Self::AgentHuman => "agent+human",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        [Self::Agent, Self::Platform, Self::AgentHuman]
            .into_iter()
            .find(|p| p.as_str() == raw)
    }
}

/// Una entrada lista para guardar: título y cuerpo ya saneados y dentro de los topes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryDraft {
    pub kind: MemoryKind,
    pub provenance: MemoryProvenance,
    pub title: String,
    pub body: String,
}

impl MemoryDraft {
    /// Entrada derivada por la plataforma: el texto se sanea y se recorta a los topes (no es
    /// del agente decidir el largo). `None` si el título queda vacío.
    pub fn clipped(
        kind: MemoryKind,
        provenance: MemoryProvenance,
        title: &str,
        body: &str,
    ) -> Option<Self> {
        let title: String = single_line(title).chars().take(TITLE_MAX_CHARS).collect();
        let title = title.trim().to_owned();
        if title.is_empty() {
            return None;
        }
        let body: String = sanitize(body).chars().take(BODY_MAX_CHARS).collect();
        Some(Self {
            kind,
            provenance,
            title,
            body: body.trim().to_owned(),
        })
    }

    /// Regla del escáner que dispara el título o el cuerpo, si alguna.
    pub fn secret(&self) -> Option<SecretRule> {
        find_secret(&self.title).or_else(|| find_secret(&self.body))
    }
}

/// Por qué se descartó una nota del outbox. Nunca lleva su contenido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteRejection {
    /// Más de [`MAX_NOTES_PER_RUN`] notas válidas, o más archivos que [`OUTBOX_MAX_FILES`].
    OverLimit,
    /// No es un archivo regular (enlace, directorio...) o no se pudo leer.
    NotAFile,
    TooLarge,
    NotUtf8,
    /// Sin frontmatter `---` con `kind` y `title`, o con claves desconocidas o repetidas.
    Format,
    /// `kind` que no es `decision`, `bugfix` ni `note`.
    Kind,
    TitleTooLong,
    BodyTooLong,
    /// Título vacío.
    Empty,
    /// El escáner de secretos encontró algo: se rechaza entera, sin versión "limpia".
    Secret,
}

impl NoteRejection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OverLimit => "over_limit",
            Self::NotAFile => "not_a_file",
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::Format => "format",
            Self::Kind => "kind",
            Self::TitleTooLong => "title_too_long",
            Self::BodyTooLong => "body_too_long",
            Self::Empty => "empty",
            Self::Secret => "secret",
        }
    }
}

/// Lee una nota del outbox:
///
/// ```text
/// ---
/// kind: decision
/// title: <hasta 120 caracteres>
/// ---
/// <cuerpo, hasta 2.000 caracteres>
/// ```
///
/// A diferencia de [`MemoryDraft::clipped`], lo que pasa los topes se rechaza (no se recorta).
/// El escáner de secretos lo aplica quien llama, después de redactar el entorno.
pub fn parse_note(text: &str) -> Result<MemoryDraft, NoteRejection> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))
        .ok_or(NoteRejection::Format)?;
    let mut kind = None;
    let mut title = None;
    let mut body_start = None;
    let mut offset = 0;
    for line in rest.split_inclusive('\n') {
        offset += line.len();
        let line = line.trim_end_matches(['\n', '\r']);
        if line == "---" {
            body_start = Some(offset);
            break;
        }
        let (key, value) = line.split_once(':').ok_or(NoteRejection::Format)?;
        let value = value.trim();
        let slot = match key.trim() {
            "kind" => &mut kind,
            "title" => &mut title,
            _ => return Err(NoteRejection::Format),
        };
        if slot.replace(value).is_some() {
            return Err(NoteRejection::Format);
        }
    }
    let body_start = body_start.ok_or(NoteRejection::Format)?;
    let (Some(kind), Some(title)) = (kind, title) else {
        return Err(NoteRejection::Format);
    };
    let kind = MemoryKind::parse(kind)
        .filter(|k| k.is_note())
        .ok_or(NoteRejection::Kind)?;
    let title = single_line(title).trim().to_owned();
    if title.is_empty() {
        return Err(NoteRejection::Empty);
    }
    if title.chars().count() > TITLE_MAX_CHARS {
        return Err(NoteRejection::TitleTooLong);
    }
    let body = sanitize(&rest[body_start..]).trim().to_owned();
    if body.chars().count() > BODY_MAX_CHARS {
        return Err(NoteRejection::BodyTooLong);
    }
    Ok(MemoryDraft {
        kind,
        provenance: MemoryProvenance::Agent,
        title,
        body,
    })
}

/// Controles (salvo salto de línea y tabulador) y marcas invisibles, fuera.
fn sanitize(text: &str) -> String {
    text.chars()
        .filter(|c| !is_invisible(*c))
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn single_line(text: &str) -> String {
    text.chars()
        .filter(|c| !is_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Marcas invisibles o de dirección que esconden o reordenan texto (bidi, ancho cero, rellenos
/// de Hangul, selectores de variación, etiquetas Unicode...). Misma lista que los títulos del
/// modelo del mundo (L-840); la usa también la cerca de L2 (`ak_context::Section::fenced`).
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Regla del escáner de secretos que encontró algo (subconjunto de las de gitleaks que corre
/// `sandbox-verify`, sin regex: prefijos conocidos más alfabeto y largo mínimo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretRule {
    AwsAccessKey,
    GithubToken,
    GitlabToken,
    SlackToken,
    SlackWebhook,
    ApiKeySk,
    StripeKey,
    GoogleApiKey,
    PrivateKey,
    Jwt,
    AgentKernelKey,
    UrlCredentials,
    GenericAssignment,
    /// Un valor secreto del entorno de la corrida (credencial del broker o variable con nombre de
    /// secreto) apareció literal.
    EnvironmentValue,
}

impl SecretRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "aws_access_key",
            Self::GithubToken => "github_token",
            Self::GitlabToken => "gitlab_token",
            Self::SlackToken => "slack_token",
            Self::SlackWebhook => "slack_webhook",
            Self::ApiKeySk => "api_key_sk",
            Self::StripeKey => "stripe_key",
            Self::GoogleApiKey => "google_api_key",
            Self::PrivateKey => "private_key",
            Self::Jwt => "jwt",
            Self::AgentKernelKey => "agentkernel_key",
            Self::UrlCredentials => "url_credentials",
            Self::GenericAssignment => "generic_assignment",
            Self::EnvironmentValue => "environment_value",
        }
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn is_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn run_len(bytes: &[u8], from: usize, class: fn(u8) -> bool) -> usize {
    bytes[from..].iter().take_while(|b| class(**b)).count()
}

/// Prefijo literal, alfabeto y largo mínimo del resto. El prefijo tiene que empezar en un borde
/// (no precedido por letra o dígito): `disk-...` no es `sk-`.
struct PrefixRule {
    rule: SecretRule,
    prefixes: &'static [&'static str],
    class: fn(u8) -> bool,
    min: usize,
}

const PREFIX_RULES: &[PrefixRule] = &[
    PrefixRule {
        rule: SecretRule::AwsAccessKey,
        prefixes: &["AKIA", "ASIA", "AGPA", "AIDA", "AROA"],
        class: is_upper_alnum,
        min: 16,
    },
    PrefixRule {
        rule: SecretRule::GithubToken,
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        class: is_alnum,
        min: 30,
    },
    PrefixRule {
        rule: SecretRule::GithubToken,
        prefixes: &["github_pat_"],
        class: is_token_char,
        min: 22,
    },
    PrefixRule {
        rule: SecretRule::GitlabToken,
        prefixes: &["glpat-", "glptt-", "gldt-"],
        class: is_token_char,
        min: 20,
    },
    PrefixRule {
        rule: SecretRule::SlackToken,
        prefixes: &[
            "xoxb-", "xoxp-", "xoxa-", "xoxo-", "xoxs-", "xoxr-", "xapp-",
        ],
        class: is_token_char,
        min: 10,
    },
    PrefixRule {
        rule: SecretRule::SlackWebhook,
        prefixes: &["hooks.slack.com/services/"],
        class: |b| is_alnum(b) || b == b'/',
        min: 8,
    },
    PrefixRule {
        rule: SecretRule::ApiKeySk,
        prefixes: &["sk-"],
        class: is_token_char,
        min: 20,
    },
    PrefixRule {
        rule: SecretRule::StripeKey,
        prefixes: &["sk_live_", "rk_live_", "sk_test_", "rk_test_"],
        class: is_alnum,
        min: 16,
    },
    PrefixRule {
        rule: SecretRule::GoogleApiKey,
        prefixes: &["AIza"],
        class: is_token_char,
        min: 35,
    },
];

/// Longitud máxima del esquema URL (RFC 3986) al buscar credenciales embebidas `esquema://u:p@`.
/// Acota el retroceso a O(1) para que `find_secret` sea estrictamente O(N) incluso en líneas de 2 MiB.
const MAX_URL_SCHEME_LEN: usize = 32;

/// Estado lineal compartido durante un pase de [`find_secret`] para evitar re-escaneos `O(N^2)`
/// sobre tramos repetidos (p. ej. `"-eyJ".repeat(...)`, `"-eyJ"...eyJ...` o `"&secret=abc"...`).
#[derive(Default)]
struct ScanCache {
    /// Fin del último tramo contiguo `is_b64url` ya medido (1.er segmento JWT).
    b64_end: usize,
    /// Caché del 2.º segmento JWT asociado a `jwt_seg2_at` (todos los `-eyJ` del 1.er segmento
    /// comparten el mismo `second_at`).
    jwt_seg2_at: usize,
    jwt_seg2_end: usize,
    /// Fin del último tramo contiguo de valor (`password=`/`secret=`) ya inspeccionado.
    val_end: usize,
    val_has_digit: bool,
    val_has_alpha: bool,
}

fn has_run_at_least(bytes: &[u8], start: usize, min: usize, pred: fn(u8) -> bool) -> bool {
    if bytes.len().saturating_sub(start) < min {
        return false;
    }
    bytes[start..start + min].iter().all(|&b| pred(b))
}

fn is_val_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';')
}

/// Primera regla que dispara el texto, si alguna. Determinista, sin estado y estrictamente O(N).
pub fn find_secret(text: &str) -> Option<SecretRule> {
    let bytes = text.as_bytes();
    let mut cache = ScanCache::default();
    for start in 0..bytes.len() {
        let rest = &bytes[start..];
        if bytes[start] == b':' && rest.starts_with(b"://") && url_credentials_at(bytes, start) {
            return Some(SecretRule::UrlCredentials);
        }
        let at_boundary = start == 0 || !is_alnum(bytes[start - 1]);
        if at_boundary {
            if matches!(bytes[start], b'A' | b'g' | b'x' | b'h' | b's' | b'r') {
                for rule in PREFIX_RULES {
                    for prefix in rule.prefixes {
                        if rest.starts_with(prefix.as_bytes())
                            && has_run_at_least(bytes, start + prefix.len(), rule.min, rule.class)
                        {
                            return Some(rule.rule);
                        }
                    }
                }
            }
            if let Some(rule) = structured_at(bytes, start, &mut cache) {
                return Some(rule);
            }
        }
    }
    if text.contains("-----BEGIN") && text.contains("PRIVATE KEY") {
        return Some(SecretRule::PrivateKey);
    }
    None
}

/// Comprueba `esquema://usuario:clave@` anclado en `://` (`colon_idx`), retrocediendo como mucho
/// [`MAX_URL_SCHEME_LEN`] bytes para validar el esquema RFC 3986. Estrictamente O(1) amortizado.
fn url_credentials_at(bytes: &[u8], colon_idx: usize) -> bool {
    if colon_idx == 0 {
        return false;
    }
    let min_start = colon_idx.saturating_sub(MAX_URL_SCHEME_LEN);
    let mut scheme_start = colon_idx;
    while scheme_start > min_start
        && (bytes[scheme_start - 1].is_ascii_alphanumeric()
            || matches!(bytes[scheme_start - 1], b'+' | b'-' | b'.'))
    {
        scheme_start -= 1;
    }
    if scheme_start == colon_idx || !bytes[scheme_start].is_ascii_alphabetic() {
        return false;
    }
    if scheme_start > 0 && is_alnum(bytes[scheme_start - 1]) {
        return false;
    }
    let userinfo_at = colon_idx + 3;
    let userinfo = run_len(bytes, userinfo_at, |b| {
        !b.is_ascii_whitespace() && !matches!(b, b'/' | b'@' | b'?' | b'#')
    });
    let userinfo_bytes = &bytes[userinfo_at..userinfo_at + userinfo];
    bytes.get(userinfo_at + userinfo) == Some(&b'@')
        && userinfo_bytes
            .iter()
            .position(|b| *b == b':')
            .is_some_and(|colon| colon > 0 && userinfo_bytes.len() - colon > 3)
}

fn structured_at(bytes: &[u8], start: usize, cache: &mut ScanCache) -> Option<SecretRule> {
    let rest = &bytes[start..];
    // JWT: tres segmentos base64url, los dos primeros empiezan con `eyJ` (`{"`).
    // Usa `cache.b64_end` para no re-escanear el mismo tramo `is_b64url` en `"-eyJ".repeat(...)`.
    if rest.starts_with(b"eyJ") {
        let first_end = if start < cache.b64_end {
            cache.b64_end
        } else {
            let end = start + run_len(bytes, start, is_b64url);
            cache.b64_end = end;
            end
        };
        let first = first_end - start;
        let second_at = first_end + 1;
        if first >= 10
            && bytes.get(first_end) == Some(&b'.')
            && bytes
                .get(second_at..)
                .is_some_and(|s| s.starts_with(b"eyJ"))
        {
            let second_end = if second_at == cache.jwt_seg2_at {
                cache.jwt_seg2_end
            } else {
                let end = second_at + run_len(bytes, second_at, is_b64url);
                cache.jwt_seg2_at = second_at;
                cache.jwt_seg2_end = end;
                end
            };
            let second = second_end - second_at;
            let third_at = second_end + 1;
            if second >= 10
                && bytes.get(second_end) == Some(&b'.')
                && has_run_at_least(bytes, third_at, 10, is_b64url)
            {
                return Some(SecretRule::Jwt);
            }
        }
    }
    // Keys de la propia API: `ak_<hex>_<hex de 32+>`.
    if rest.starts_with(b"ak_") {
        let prefix = run_len(bytes, start + 3, is_hex);
        let secret_at = start + 3 + prefix + 1;
        if prefix >= 8
            && bytes.get(start + 3 + prefix) == Some(&b'_')
            && has_run_at_least(bytes, secret_at, 32, is_hex)
        {
            return Some(SecretRule::AgentKernelKey);
        }
    }
    // `password = <valor>`: el valor tiene 12+ caracteres sin espacios, con letras y dígitos.
    // Usa `cache.val_end`, filtro rápido por los 2 primeros bytes y buffer en stack `[u8; 16]`
    // (cero alocaciones) para O(N) en pocos milisegundos sobre 2 MiB.
    if rest.len() < 6 {
        return None;
    }
    match (
        bytes[start].to_ascii_lowercase(),
        bytes[start + 1].to_ascii_lowercase(),
    ) {
        (b'p', b'a') | (b's', b'e') | (b'a', b'p' | b'c' | b'u') | (b'c', b'l') => {}
        _ => return None,
    }
    let n = rest.len().min(16);
    let mut lower = [0u8; 16];
    for idx in 0..n {
        lower[idx] = rest[idx].to_ascii_lowercase();
    }
    let lower = &lower[..n];
    for key in [
        &b"password"[..],
        b"passwd",
        b"secret",
        b"api_key",
        b"apikey",
        b"access_token",
        b"auth_token",
        b"client_secret",
    ] {
        if lower.starts_with(key) {
            let mut i = start + key.len();
            while i < bytes.len() && matches!(bytes[i], b' ' | b'"' | b'\'') {
                i += 1;
            }
            if i < bytes.len() && matches!(bytes[i], b'=' | b':') {
                i += 1;
                while i < bytes.len() && matches!(bytes[i], b' ' | b'"' | b'\'') {
                    i += 1;
                }
                let (val_end, has_digit, has_alpha) = if i < cache.val_end {
                    if !cache.val_has_digit || !cache.val_has_alpha {
                        // Ningún sufijo de un tramo sin dígitos/letras puede tenerlos.
                        return None;
                    }
                    let slice = &bytes[i..cache.val_end];
                    (
                        cache.val_end,
                        slice.iter().any(u8::is_ascii_digit),
                        slice.iter().any(u8::is_ascii_alphabetic),
                    )
                } else {
                    let len = run_len(bytes, i, is_val_char);
                    let end = i + len;
                    let slice = &bytes[i..end];
                    let d = slice.iter().any(u8::is_ascii_digit);
                    let a = slice.iter().any(u8::is_ascii_alphabetic);
                    cache.val_end = end;
                    cache.val_has_digit = d;
                    cache.val_has_alpha = a;
                    (end, d, a)
                };
                if val_end - i >= 12 && has_digit && has_alpha {
                    return Some(SecretRule::GenericAssignment);
                }
            }
        }
    }
    None
}

fn is_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(prefix: &str, n: usize) -> String {
        format!("{prefix}{}", &"Q7X9".repeat(n / 4 + 1)[..n])
    }

    #[test]
    fn note_round_trip_and_limits() {
        let note = "---\nkind: decision\ntitle: Usar el pool de 10\n---\nPorque la base aguanta.\n";
        let draft = parse_note(note).unwrap();
        assert_eq!(draft.kind, MemoryKind::Decision);
        assert_eq!(draft.provenance, MemoryProvenance::Agent);
        assert_eq!(draft.title, "Usar el pool de 10");
        assert_eq!(draft.body, "Porque la base aguanta.");

        let crlf = "---\r\nkind: note\r\ntitle: t\r\n---\r\nb";
        assert_eq!(parse_note(crlf).unwrap().kind, MemoryKind::Note);
        let no_body = "---\nkind: bugfix\ntitle: t\n---\n";
        assert_eq!(parse_note(no_body).unwrap().body, "");

        assert_eq!(parse_note("sin frontmatter"), Err(NoteRejection::Format));
        assert_eq!(
            parse_note("---\nkind: note\ntitle: t\n"),
            Err(NoteRejection::Format)
        );
        assert_eq!(
            parse_note("---\nkind: note\ntitle: t\nextra: x\n---\n"),
            Err(NoteRejection::Format)
        );
        assert_eq!(
            parse_note("---\nkind: note\nkind: note\ntitle: t\n---\n"),
            Err(NoteRejection::Format)
        );
        assert_eq!(
            parse_note("---\nkind: progress\ntitle: t\n---\n"),
            Err(NoteRejection::Kind)
        );
        assert_eq!(
            parse_note("---\nkind: verdict\ntitle: t\n---\n"),
            Err(NoteRejection::Kind)
        );
        assert_eq!(
            parse_note("---\nkind: note\ntitle:   \n---\n"),
            Err(NoteRejection::Empty)
        );
        let long_title = format!("---\nkind: note\ntitle: {}\n---\n", "x".repeat(121));
        assert_eq!(parse_note(&long_title), Err(NoteRejection::TitleTooLong));
        let ok_title = format!("---\nkind: note\ntitle: {}\n---\n", "é".repeat(120));
        assert!(parse_note(&ok_title).is_ok());
        let long_body = format!("---\nkind: note\ntitle: t\n---\n{}", "y".repeat(2001));
        assert_eq!(parse_note(&long_body), Err(NoteRejection::BodyTooLong));
    }

    #[test]
    fn note_text_is_sanitized() {
        let note = "---\nkind: note\ntitle: a\u{202E}b\u{7}c\n---\nx\u{1b}[31my\n\tz";
        let draft = parse_note(note).unwrap();
        assert_eq!(draft.title, "ab c");
        assert_eq!(draft.body, "x [31my\n\tz");
        // Invisibles (QA E10-S5): guion blando, selector de variación, ancho cero, etiquetas.
        let hidden = "---\nkind: note\ntitle: a\u{AD}b\u{FE0F}c\u{200B}d\u{E0100}e\u{E0049}\n---\nf\u{3164}g\u{2061}h";
        let draft = parse_note(hidden).unwrap();
        assert_eq!(draft.title, "abcde");
        assert_eq!(draft.body, "fgh");
    }

    #[test]
    fn clipped_cuts_to_the_limits() {
        let draft = MemoryDraft::clipped(
            MemoryKind::Handoff,
            MemoryProvenance::Agent,
            &format!("{}\nsegunda", "t".repeat(200)),
            &"b".repeat(5000),
        )
        .unwrap();
        assert_eq!(draft.title.chars().count(), TITLE_MAX_CHARS);
        assert_eq!(draft.body.chars().count(), BODY_MAX_CHARS);
        assert!(
            MemoryDraft::clipped(MemoryKind::Note, MemoryProvenance::Agent, " \n ", "b").is_none()
        );
    }

    #[test]
    fn ttl_by_kind() {
        assert_eq!(MemoryKind::Progress.ttl_days(), 14);
        assert_eq!(MemoryKind::Handoff.ttl_days(), 14);
        for kind in MemoryKind::ALL {
            assert!(kind.ttl_days() == 14 || kind.ttl_days() == 90);
            assert_eq!(MemoryKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(
            MemoryProvenance::parse("agent+human"),
            Some(MemoryProvenance::AgentHuman)
        );
    }

    #[test]
    fn scanner_finds_known_token_shapes() {
        let cases = [
            (token("AKIA", 16), SecretRule::AwsAccessKey),
            (token("ghp_", 36), SecretRule::GithubToken),
            (token("github_pat_", 30), SecretRule::GithubToken),
            (token("glpat-", 20), SecretRule::GitlabToken),
            (token("xoxb-", 24), SecretRule::SlackToken),
            (token("sk-ant-api03-", 40), SecretRule::ApiKeySk),
            (token("sk_live_", 24), SecretRule::StripeKey),
            (token("AIza", 35), SecretRule::GoogleApiKey),
            (
                format!("ak_{}_{}", "0123abcd", "f".repeat(64)),
                SecretRule::AgentKernelKey,
            ),
            (
                format!(
                    "{}.{}.{}",
                    token("eyJ", 20),
                    token("eyJ", 20),
                    token("", 20)
                ),
                SecretRule::Jwt,
            ),
            (
                "https://deploy:hunter2x@git.example.com/r.git".to_owned(),
                SecretRule::UrlCredentials,
            ),
            (
                "password = Sup3rSecretValue99".to_owned(),
                SecretRule::GenericAssignment,
            ),
            (
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc".to_owned(),
                SecretRule::PrivateKey,
            ),
        ];
        for (text, rule) in cases {
            let embedded = format!("se usó {text} para el deploy");
            assert_eq!(find_secret(&embedded), Some(rule), "{embedded}");
        }
    }

    #[test]
    fn scanner_ignores_ordinary_text() {
        for text in [
            "El test de disk-usage-reporter-v2 falla en CI",
            "task-1234567890abcdefghijklmn",
            "password: corta",
            "secret = solo-letras-sin-digitos",
            "https://github.com/org/repo/pull/12",
            "AKIA en minúsculas: akia0123456789abcdef",
            "ak_short_abc",
            "eyJ solo",
            "",
        ] {
            assert_eq!(find_secret(text), None, "{text}");
        }
    }

    #[test]
    fn draft_secret_checks_title_and_body() {
        let draft = MemoryDraft::clipped(
            MemoryKind::Note,
            MemoryProvenance::Agent,
            "título",
            &token("ghp_", 36),
        )
        .unwrap();
        assert_eq!(draft.secret(), Some(SecretRule::GithubToken));
    }

    #[test]
    fn find_secret_is_linear_on_two_megabyte_adversarial_lines() {
        let cases: &[(&str, String)] = &[
            ("a+_2m", "a+".repeat(1_000_000)),
            ("-eyJ_2m", "-eyJ".repeat(500_000)),
            (
                "-eyJ_seg2_1.7m",
                format!("{}.eyJ{}", "-eyJ".repeat(120_000), "a".repeat(1_200_000)),
            ),
            (
                "-eyJ_seg3_1.4m",
                format!(
                    "{}.eyJ{}.short",
                    "-eyJ".repeat(100_000),
                    "a".repeat(1_000_000)
                ),
            ),
            ("&secret=abc_2m", "&secret=abc".repeat(180_000)),
            ("://_2m", "://".repeat(500_000)),
            ("a_2m", "a".repeat(2_000_000)),
        ];
        for (name, input) in cases {
            let start = std::time::Instant::now();
            assert_eq!(find_secret(input), None, "{name}");
            let elapsed = start.elapsed();
            #[cfg(not(debug_assertions))]
            assert!(
                elapsed < std::time::Duration::from_millis(50),
                "{name}: find_secret tardó {elapsed:?} en 2 MiB (--release exige < 50 ms)"
            );
            #[cfg(debug_assertions)]
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "{name}: find_secret tardó {elapsed:?} en 2 MiB (posible regresión O(N^2))"
            );
        }
    }
}
