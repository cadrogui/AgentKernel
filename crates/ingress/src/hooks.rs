//! Hooks genéricos firmados (E1-S4, Idempotent Receiver + Schema Registry).
//!
//! Contrato del emisor, por fuente (`/hooks/generic/{source}`, secreto propio):
//! - `X-AK-Timestamp`: segundos Unix; se acepta dentro de ±[`REPLAY_WINDOW_SECS`].
//! - `X-AK-Nonce`: 8 a 128 caracteres `[A-Za-z0-9._:-]`, único por fuente para siempre.
//! - `X-AK-Signature`: `sha256=<hex>` del HMAC-SHA256 de `"{timestamp}.{nonce}." + cuerpo`.
//! - Cuerpo: `{"kind", "payload", "occurred_at"?, "subject"?: {repo?, service?, env?}}`;
//!   `payload` se valida con el JSON Schema de su `kind`.

use std::collections::BTreeMap;
use std::path::Path;

use ak_domain::{CanonicalEvent, DedupeKey, EventKind, EventSource, Subject};
use ak_telemetry::Secret;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::ConfigError;
use crate::{EventContext, raw_ref, safe_token, signature, truncate};

pub const HOOK_SIGNATURE_HEADER: &str = "x-ak-signature";
pub const HOOK_TIMESTAMP_HEADER: &str = "x-ak-timestamp";
pub const HOOK_NONCE_HEADER: &str = "x-ak-nonce";
pub const REPLAY_WINDOW_SECS: i64 = 300;

pub(crate) const REJECTED_KIND: &str = "hook.rejected";
const SCHEMA_SUFFIX: &str = ".schema.json";
const MAX_SCHEMA_ERRORS: usize = 10;
const MAX_ERROR_CHARS: usize = 300;

/// Nombre de una fuente: es parte de la ruta y de la `dedupe_key`.
pub(crate) fn valid_source(source: &str) -> bool {
    (1..=64).contains(&source.len())
        && source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `kind` de un hook: minúsculas, dígitos y `._-`. El prefijo `hook.` es de la plataforma
/// (`hook.rejected`): un emisor no puede fabricar registros de auditoría. Tampoco se admiten
/// [`crate::RESERVED_KINDS`] (p. ej. `comment.human`, reservado a la API autenticada).
fn valid_kind(kind: &str) -> bool {
    let mut bytes = kind.bytes();
    (1..=64).contains(&kind.len())
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && !kind.starts_with("hook.")
        && !crate::is_reserved_kind(kind)
}

/// JSON Schema por `kind`, compilados al arrancar: un schema inválido impide arrancar.
pub struct SchemaRegistry {
    validators: BTreeMap<String, jsonschema::Validator>,
}

impl SchemaRegistry {
    pub fn empty() -> Self {
        Self {
            validators: BTreeMap::new(),
        }
    }

    /// Carga `<dir>/<kind>.schema.json`. Un directorio que no existe deja el registro vacío
    /// (todo hook responde 422 hasta que se agreguen schemas por PR, invariante 7).
    pub fn load_dir(dir: &Path) -> Result<Self, ConfigError> {
        let mut registry = Self::empty();
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(registry),
            Err(err) => {
                return Err(ConfigError::Schema {
                    path: dir.to_path_buf(),
                    message: err.to_string(),
                });
            }
        };
        for entry in entries {
            let path = entry
                .map_err(|err| ConfigError::Schema {
                    path: dir.to_path_buf(),
                    message: err.to_string(),
                })?
                .path();
            let Some(kind) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_suffix(SCHEMA_SUFFIX))
            else {
                continue;
            };
            let schema_error = |message: String| ConfigError::Schema {
                path: path.clone(),
                message,
            };
            let text = std::fs::read_to_string(&path).map_err(|e| schema_error(e.to_string()))?;
            let schema: Value =
                serde_json::from_str(&text).map_err(|e| schema_error(e.to_string()))?;
            registry.insert(kind, &schema).map_err(schema_error)?;
        }
        Ok(registry)
    }

    pub fn insert(&mut self, kind: &str, schema: &Value) -> Result<(), String> {
        if !valid_kind(kind) {
            return Err(format!("kind inválido: {kind:?}"));
        }
        let validator = jsonschema::validator_for(schema).map_err(|e| e.to_string())?;
        self.validators.insert(kind.to_string(), validator);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    fn validate(&self, kind: &str, payload: &Value) -> Result<(), HookError> {
        let Some(validator) = self.validators.get(kind) else {
            return Err(HookError::UnknownKind(kind.to_string()));
        };
        let errors: Vec<String> = validator
            .iter_errors(payload)
            .take(MAX_SCHEMA_ERRORS)
            .map(|e| truncate(&format!("{}: {e}", e.instance_path()), MAX_ERROR_CHARS).0)
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(HookError::Schema {
                kind: kind.to_string(),
                errors,
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Authenticated {
    pub source: String,
    pub timestamp: i64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HookError {
    /// No se pudo autenticar: 401 y nada en el log (cualquiera podría llenarlo).
    #[error("no autenticado: {0}")]
    Unauthenticated(&'static str),
    #[error("timestamp fuera de la ventana de {REPLAY_WINDOW_SECS} s")]
    Stale,
    #[error("hook mal formado: {0}")]
    Malformed(String),
    #[error("kind sin schema registrado: {0}")]
    UnknownKind(String),
    #[error("el payload no cumple el schema de {kind}")]
    Schema { kind: String, errors: Vec<String> },
}

impl HookError {
    fn reason(&self) -> &'static str {
        match self {
            Self::Unauthenticated(_) => "unauthenticated",
            Self::Stale => "stale",
            Self::Malformed(_) => "malformed",
            Self::UnknownKind(_) => "unknown_kind",
            Self::Schema { .. } => "schema",
        }
    }
}

/// Fuente con secreto, firma válida sobre timestamp + nonce + cuerpo. La frescura se
/// comprueba aparte ([`check_fresh`]) para poder auditar el rechazo de un emisor auténtico.
pub(crate) fn authenticate(
    secrets: &std::collections::HashMap<String, Secret<Vec<u8>>>,
    source: &str,
    signature_header: Option<&str>,
    timestamp: Option<&str>,
    nonce: Option<&str>,
    body: &[u8],
) -> Result<Authenticated, HookError> {
    let secret = secrets
        .get(source)
        .ok_or(HookError::Unauthenticated("fuente sin secreto configurado"))?;
    let signature_header =
        signature_header.ok_or(HookError::Unauthenticated("falta X-AK-Signature"))?;
    let timestamp = timestamp.ok_or(HookError::Unauthenticated("falta X-AK-Timestamp"))?;
    let nonce = nonce.ok_or(HookError::Unauthenticated("falta X-AK-Nonce"))?;
    let parsed: i64 = timestamp
        .parse()
        .map_err(|_| HookError::Unauthenticated("X-AK-Timestamp inválido"))?;
    if !safe_token(nonce, 8, 128) {
        return Err(HookError::Unauthenticated("X-AK-Nonce inválido"));
    }
    if !signature::verify_hmac_sha256(
        secret,
        &[timestamp.as_bytes(), b".", nonce.as_bytes(), b".", body],
        signature_header,
    ) {
        return Err(HookError::Unauthenticated("firma inválida"));
    }
    Ok(Authenticated {
        source: source.to_string(),
        timestamp: parsed,
        nonce: nonce.to_string(),
    })
}

pub(crate) fn check_fresh(auth: &Authenticated, now: DateTime<Utc>) -> Result<(), HookError> {
    if (now.timestamp() - auth.timestamp).abs() > REPLAY_WINDOW_SECS {
        return Err(HookError::Stale);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    kind: String,
    payload: Value,
    occurred_at: Option<DateTime<Utc>>,
    #[serde(default)]
    subject: HookSubject,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HookSubject {
    repo: Option<String>,
    service: Option<String>,
    env: Option<String>,
}

/// Valida el cuerpo de un hook ya autenticado y fresco y arma su evento.
pub(crate) fn accept(
    auth: &Authenticated,
    body: &[u8],
    schemas: &SchemaRegistry,
    ctx: &EventContext,
) -> Result<CanonicalEvent, HookError> {
    let envelope: Envelope = serde_json::from_slice(body)
        .map_err(|e| HookError::Malformed(truncate(&e.to_string(), MAX_ERROR_CHARS).0))?;
    if !valid_kind(&envelope.kind) {
        return Err(HookError::Malformed(format!(
            "kind inválido: {:?}",
            truncate(&envelope.kind, 64).0
        )));
    }
    schemas.validate(&envelope.kind, &envelope.payload)?;
    Ok(CanonicalEvent {
        id: ctx.id,
        tenant_id: ctx.tenant,
        source: EventSource::Hook,
        kind: EventKind::new(envelope.kind),
        dedupe_key: nonce_key(auth),
        correlation_id: ctx.correlation_id,
        occurred_at: envelope.occurred_at.unwrap_or(ctx.received_at),
        subject: Subject {
            repo: envelope.subject.repo,
            service: envelope.subject.service,
            env: envelope.subject.env,
            ..Subject::default()
        },
        payload: json!({ "hook": auth.source, "data": envelope.payload }),
        raw_ref: raw_ref(body),
    })
}

/// `hook.rejected` de auditoría para un emisor auténtico. Su `dedupe_key` también usa el
/// nonce: repetir un hook rechazado (por ejemplo, un replay viejo) no agrega filas.
pub(crate) fn rejected_event(
    auth: &Authenticated,
    error: &HookError,
    body: &[u8],
    ctx: &EventContext,
) -> CanonicalEvent {
    let mut payload = json!({
        "hook": auth.source,
        "reason": error.reason(),
        "timestamp": auth.timestamp,
        "nonce": auth.nonce,
    });
    match error {
        HookError::Malformed(message) => payload["error"] = json!(message),
        HookError::UnknownKind(kind) => payload["kind"] = json!(kind),
        HookError::Schema { kind, errors } => {
            payload["kind"] = json!(kind);
            payload["errors"] = json!(errors);
        }
        HookError::Unauthenticated(_) | HookError::Stale => {}
    }
    CanonicalEvent {
        id: ctx.id,
        tenant_id: ctx.tenant,
        source: EventSource::Hook,
        kind: EventKind::new(REJECTED_KIND),
        dedupe_key: DedupeKey::new(format!("{}:rejected", nonce_key(auth).as_str())),
        correlation_id: ctx.correlation_id,
        occurred_at: ctx.received_at,
        subject: Subject::default(),
        payload,
        raw_ref: raw_ref(body),
    }
}

fn nonce_key(auth: &Authenticated) -> DedupeKey {
    DedupeKey::new(format!("hook:{}:nonce:{}", auth.source, auth.nonce))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::sign_hmac_sha256;

    fn secrets() -> HashMap<String, Secret<Vec<u8>>> {
        HashMap::from([("deploy-bot".to_string(), Secret::new(b"s3cr3t".to_vec()))])
    }

    fn sign(ts: &str, nonce: &str, body: &[u8]) -> String {
        sign_hmac_sha256(
            b"s3cr3t",
            &[ts.as_bytes(), b".", nonce.as_bytes(), b".", body],
        )
    }

    #[test]
    fn kinds_and_sources() {
        assert!(valid_kind("deploy.finished"));
        assert!(valid_kind("backup_ok-2"));
        assert!(!valid_kind("hook.rejected"));
        assert!(!valid_kind("comment.human"));
        assert!(!valid_kind("Deploy"));
        assert!(!valid_kind(".x"));
        assert!(!valid_kind(""));
        assert!(valid_source("deploy-bot"));
        assert!(!valid_source("deploy_bot"));
        assert!(!valid_source("../x"));
    }

    #[test]
    fn reserved_kind_comment_human_cannot_register_schema_or_be_accepted() {
        let mut registry = SchemaRegistry::empty();
        let err = registry
            .insert("comment.human", &json!({"type": "object"}))
            .unwrap_err();
        assert!(err.contains("comment.human"), "{err}");

        let auth = Authenticated {
            source: "deploy-bot".to_string(),
            timestamp: 100,
            nonce: "nonce-0001".to_string(),
        };
        let ctx = EventContext {
            id: ak_domain::EventId::from_uuid(uuid::Uuid::nil()),
            tenant: ak_domain::TenantId::INTERNAL,
            correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::nil()),
            received_at: Utc::now(),
        };
        let body = br#"{"kind":"comment.human","payload":{"text":"hola"}}"#;
        let err = accept(&auth, body, &registry, &ctx).unwrap_err();
        assert!(matches!(err, HookError::Malformed(_)), "{err:?}");
    }

    #[test]
    fn signature_covers_timestamp_nonce_and_body() {
        let body = br#"{"kind":"x","payload":{}}"#;
        let sig = sign("100", "nonce-0001", body);
        let ok = authenticate(
            &secrets(),
            "deploy-bot",
            Some(&sig),
            Some("100"),
            Some("nonce-0001"),
            body,
        );
        assert_eq!(ok.unwrap().timestamp, 100);
        for (ts, nonce, body) in [
            ("101", "nonce-0001", &body[..]),
            ("100", "nonce-0002", &body[..]),
            ("100", "nonce-0001", &b"{}"[..]),
        ] {
            let err = authenticate(
                &secrets(),
                "deploy-bot",
                Some(&sig),
                Some(ts),
                Some(nonce),
                body,
            );
            assert_eq!(err, Err(HookError::Unauthenticated("firma inválida")));
        }
    }

    #[test]
    fn missing_headers_and_unknown_source_are_unauthenticated() {
        let body = b"{}";
        let sig = sign("1", "nonce-0001", body);
        let cases = [
            ("otra", Some(sig.as_str()), Some("1"), Some("nonce-0001")),
            ("deploy-bot", None, Some("1"), Some("nonce-0001")),
            ("deploy-bot", Some(sig.as_str()), None, Some("nonce-0001")),
            ("deploy-bot", Some(sig.as_str()), Some("1"), None),
            (
                "deploy-bot",
                Some(sig.as_str()),
                Some("uno"),
                Some("nonce-0001"),
            ),
            ("deploy-bot", Some(sig.as_str()), Some("1"), Some("corto")),
        ];
        for (source, s, ts, nonce) in cases {
            let err = authenticate(&secrets(), source, s, ts, nonce, body).unwrap_err();
            assert!(
                matches!(err, HookError::Unauthenticated(_)),
                "{source} {s:?} {ts:?} {nonce:?}"
            );
        }
    }

    #[test]
    fn freshness_window_is_symmetric() {
        let now = DateTime::<Utc>::from_timestamp(10_000, 0).unwrap();
        let auth = |timestamp| Authenticated {
            source: "s".into(),
            timestamp,
            nonce: "n".into(),
        };
        assert!(check_fresh(&auth(10_000 - 300), now).is_ok());
        assert!(check_fresh(&auth(10_000 + 300), now).is_ok());
        assert_eq!(check_fresh(&auth(10_000 - 600), now), Err(HookError::Stale));
        assert_eq!(check_fresh(&auth(10_000 + 301), now), Err(HookError::Stale));
    }
}
