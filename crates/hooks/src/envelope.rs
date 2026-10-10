//! Cuerpo saliente y firma (ADR-0032).
//!
//! La firma es `sha256=<hex>` = HMAC-SHA256(secreto, `<timestamp>.<cuerpo>`), el mismo formato
//! `sha256=` que verifica el ingress; el timestamp entra en la firma para que el receptor pueda
//! rechazar repeticiones viejas.

use ak_store::events::StoredEvent;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const HEADER_SIGNATURE: &str = "x-ak-signature";
pub const HEADER_TIMESTAMP: &str = "x-ak-timestamp";
pub const HEADER_EVENT_ID: &str = "x-ak-event-id";
pub const HEADER_DELIVERY_ID: &str = "x-ak-delivery-id";
pub const HEADER_EVENT_KIND: &str = "x-ak-event-kind";

const SIGNATURE_PREFIX: &str = "sha256=";
const REDACTED: &str = "[REDACTED]";

/// Cuerpo JSON del evento: sin `raw_ref` ni `dedupe_key`, con `subject` y `payload` redactados.
/// Es el mismo en cada reintento (la firma cambia con el timestamp).
pub fn body(stored: &StoredEvent) -> Vec<u8> {
    let event = &stored.event;
    let subject = serde_json::to_value(&event.subject).unwrap_or(Value::Null);
    let value = json!({
        "event_id": event.id.as_uuid(),
        "seq": stored.seq,
        "tenant_id": event.tenant_id.as_uuid(),
        "kind": event.kind.as_str(),
        "source": event.source,
        "occurred_at": event.occurred_at,
        "correlation_id": event.correlation_id.as_uuid(),
        "subject": redact(subject),
        "payload": redact(event.payload.clone()),
    });
    serde_json::to_vec(&value).unwrap_or_else(|err| unreachable!("un Value serializa: {err}"))
}

/// Redacción recursiva de claves y valores con forma de secreto. Defensa en profundidad: los
/// eventos de las familias suscribibles no deberían llevar secretos.
pub fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, v)| {
                    if sensitive_key(&key) {
                        (key, Value::String(REDACTED.to_owned()))
                    } else {
                        (key, redact(v))
                    }
                })
                .collect::<Map<_, _>>(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        Value::String(s) if sensitive_value(&s) => Value::String(REDACTED.to_owned()),
        other => other,
    }
}

fn sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.contains("api_key") || lower.contains("private_key") {
        return true;
    }
    lower.split(['_', '-', '.']).any(|segment| {
        matches!(
            segment,
            "secret"
                | "secrets"
                | "token"
                | "password"
                | "passwd"
                | "authorization"
                | "credential"
                | "credentials"
                | "cookie"
                | "apikey"
        )
    })
}

/// `Bearer …` o una API key de la plataforma (`ak_<16 hex>_<secreto>`).
fn sensitive_value(s: &str) -> bool {
    if s.trim_start()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
    {
        return true;
    }
    s.split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .any(|word| {
            word.strip_prefix("ak_")
                .and_then(|rest| rest.split_once('_'))
                .is_some_and(|(prefix, secret)| {
                    prefix.len() == 16
                        && prefix.bytes().all(|b| b.is_ascii_hexdigit())
                        && !secret.is_empty()
                })
        })
}

/// Firma `<timestamp>.<cuerpo>`.
pub fn sign(secret: &[u8], timestamp: &str, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC acepta claves de cualquier largo");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    format!(
        "{SIGNATURE_PREFIX}{}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// Tolerancia recomendada contra repeticiones (ADR-0032).
pub const DEFAULT_TOLERANCE: std::time::Duration = std::time::Duration::from_secs(300);

/// Verificación completa para receptores: el timestamp (segundos unix) está a lo sumo a
/// `tolerance` de `now` (en cualquier sentido) y la firma es válida.
pub fn verify_signature_at(
    secret: &[u8],
    timestamp: &str,
    body: &[u8],
    header: &str,
    now: i64,
    tolerance: std::time::Duration,
) -> bool {
    let Ok(ts) = timestamp.trim().parse::<i64>() else {
        return false;
    };
    let tolerance = i64::try_from(tolerance.as_secs()).unwrap_or(i64::MAX);
    now.checked_sub(ts).is_some_and(|d| d.abs() <= tolerance)
        && verify_signature(secret, timestamp, body, header)
}

/// Verificación de la firma sola, en tiempo constante. Un receptor usa [`verify_signature_at`]
/// para rechazar además timestamps viejos.
pub fn verify_signature(secret: &[u8], timestamp: &str, body: &[u8], header: &str) -> bool {
    let Some(hex_digest) = header.trim().strip_prefix(SIGNATURE_PREFIX) else {
        return false;
    };
    let Ok(expected) = hex::decode(hex_digest) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_keys_and_values_recursively() {
        let value = json!({
            "title": "ok",
            "input_tokens": 120,
            "access_token": "abc",
            "nested": {"Authorization": "x", "list": [{"client_secret": 1}, "Bearer abc.def"]},
            "note": "usar ak_0123456789abcdef_s3cr3t para entrar",
            "api_key_id": "k",
            "key_prefix": "0123456789abcdef",
        });
        let out = redact(value);
        assert_eq!(out["title"], "ok");
        assert_eq!(out["input_tokens"], 120);
        assert_eq!(out["access_token"], REDACTED);
        assert_eq!(out["nested"]["Authorization"], REDACTED);
        assert_eq!(out["nested"]["list"][0]["client_secret"], REDACTED);
        assert_eq!(out["nested"]["list"][1], REDACTED);
        assert_eq!(out["note"], REDACTED);
        assert_eq!(out["api_key_id"], REDACTED);
        assert_eq!(out["key_prefix"], "0123456789abcdef");
    }

    #[test]
    fn verify_at_rejects_stale_or_future_timestamps() {
        let sig = sign(b"k", "1700000000", b"{}");
        let ok = |now| verify_signature_at(b"k", "1700000000", b"{}", &sig, now, DEFAULT_TOLERANCE);
        assert!(ok(1_700_000_000));
        assert!(ok(1_700_000_300));
        assert!(ok(1_699_999_700));
        assert!(!ok(1_700_000_301));
        assert!(!ok(1_699_999_699));
        assert!(!verify_signature_at(
            b"k",
            "x",
            b"{}",
            &sig,
            1_700_000_000,
            DEFAULT_TOLERANCE
        ));
    }

    #[test]
    fn signature_round_trip() {
        let sig = sign(b"k", "1700000000", b"{}");
        assert!(verify_signature(b"k", "1700000000", b"{}", &sig));
        assert!(!verify_signature(b"otro", "1700000000", b"{}", &sig));
        assert!(!verify_signature(b"k", "1700000001", b"{}", &sig));
        assert!(!verify_signature(b"k", "1700000000", b"{ }", &sig));
        assert!(!verify_signature(b"k", "1700000000", b"{}", &sig[7..]));
        assert!(!verify_signature(b"k", "1700000000", b"{}", "sha256=zz"));
    }
}
