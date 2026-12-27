#![forbid(unsafe_code)]
//! Ingress (E1-S2, E1-S3, E1-S4, E12-S1; ADR-0023, ADR-0071): verifica firmas, normaliza webhooks a
//! `CanonicalEvent` y los agrega al event log. Su alcance termina en el `append`: qué hacer
//! con cada evento lo deciden el outbox y el router (E1-S5, E2-S1).
//!
//! Plano de control: sin LLM (invariante 1).

mod alerts;
mod config;
mod github;
mod gitlab;
mod hooks;
mod http;
mod signature;

use ak_domain::{CorrelationId, EventId, RawRef, TenantId};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

pub use alerts::{
    AlertError, AlertSnapshot, AlertStatus, ParsedAlert, Severity, escalated, normalize_alerts,
    stable_fingerprint,
};
pub use config::{
    AllowedRepos, ConfigError, DEFAULT_HOOK_SCHEMAS_DIR, DEFAULT_MAX_BODY_BYTES, GithubConfig,
    GitlabConfig, GitlabIdentity, HooksConfig, IngressConfig, MAX_ALLOWED_REPOS,
    MAX_GITHUB_REPO_NAME_BYTES, SelfIdentity,
};
pub use github::{GithubError, normalize as normalize_github};
pub use gitlab::{GitlabError, normalize as normalize_gitlab};
pub use hooks::{
    HOOK_NONCE_HEADER, HOOK_SIGNATURE_HEADER, HOOK_TIMESTAMP_HEADER, REPLAY_WINDOW_SECS,
    SchemaRegistry,
};
pub use http::{IngressState, router};
pub use signature::{sign_hmac_sha256, token_matches, verify_hmac_sha256};

/// Kinds reservados a la plataforma o a la API autenticada (RH-20): el ingress nunca puede
/// emitirlos ni registrar un schema de hook genérico para ellos.
pub const RESERVED_KINDS: &[&str] = &["comment.human"];

/// ¿El `kind` está reservado fuera del ingress?
pub fn is_reserved_kind(kind: &str) -> bool {
    RESERVED_KINDS.contains(&kind)
}

/// Lo que el evento toma del borde y no del payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventContext {
    pub id: EventId,
    pub tenant: TenantId,
    pub correlation_id: CorrelationId,
    pub received_at: DateTime<Utc>,
}

/// Puntero al payload crudo: su SHA-256. El object store todavía no existe; cuando exista,
/// guardará el cuerpo bajo esta misma clave de contenido.
pub fn raw_ref(body: &[u8]) -> RawRef {
    RawRef::new(format!("sha256:{}", hex::encode(Sha256::digest(body))))
}

/// Recorta a `max` caracteres (no bytes) y avisa si recortó. El payload normalizado nunca
/// lleva textos largos: logs y cuerpos completos se piden a la fuente si hacen falta.
pub(crate) fn truncate(text: &str, max: usize) -> (String, bool) {
    match text.char_indices().nth(max) {
        None => (text.to_string(), false),
        Some((cut, _)) => (text[..cut].to_string(), true),
    }
}

/// Identificadores que vienen en headers (delivery, nonce): cortos y sin caracteres que
/// puedan inyectar contenido en logs o claves.
pub(crate) fn safe_token(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_counts_chars_not_bytes() {
        assert_eq!(truncate("ñandú", 10), ("ñandú".into(), false));
        assert_eq!(truncate("ñandú", 3), ("ñan".into(), true));
        assert_eq!(truncate("", 0), (String::new(), false));
    }

    #[test]
    fn raw_ref_is_content_addressed() {
        assert_eq!(
            raw_ref(b"").as_str(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn safe_token_rules() {
        assert!(safe_token("72d3162e-cc78-11e3-81ab-4c9367dc0958", 1, 128));
        assert!(!safe_token("", 1, 128));
        assert!(!safe_token("a b", 1, 128));
        assert!(!safe_token("a\nb", 1, 128));
        assert!(!safe_token(&"a".repeat(129), 1, 128));
    }
}
