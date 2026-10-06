//! Firmas de webhooks. Toda comparación de material secreto es en tiempo constante.

use ak_telemetry::Secret;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const PREFIX: &str = "sha256=";

/// Verifica un header `sha256=<hex>` contra el HMAC-SHA256 de `parts` concatenadas.
/// `verify_slice` compara en tiempo constante; un header mal formado es simplemente inválido.
pub fn verify_hmac_sha256(secret: &Secret<Vec<u8>>, parts: &[&[u8]], header: &str) -> bool {
    let Some(hex_digest) = header.trim().strip_prefix(PREFIX) else {
        return false;
    };
    let Ok(expected) = hex::decode(hex_digest) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.expose()) else {
        return false;
    };
    for part in parts {
        mac.update(part);
    }
    mac.verify_slice(&expected).is_ok()
}

/// Firma `parts` con el formato de los headers que verifica [`verify_hmac_sha256`]. La usan
/// los tests y quien quiera emitir hooks hacia la plataforma.
pub fn sign_hmac_sha256(secret: &[u8], parts: &[&[u8]]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC acepta claves de cualquier largo");
    for part in parts {
        mac.update(part);
    }
    format!("{PREFIX}{}", hex::encode(mac.finalize().into_bytes()))
}

/// Compara un token bearer. Se comparan los SHA-256 para no filtrar el largo del secreto.
pub fn token_matches(expected: &Secret<String>, provided: &str) -> bool {
    let a = Sha256::digest(expected.expose().as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    a.ct_eq(&b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(value: &str) -> Secret<Vec<u8>> {
        Secret::new(value.as_bytes().to_vec())
    }

    #[test]
    fn matches_github_documented_example() {
        // Ejemplo de la documentación de GitHub ("Validating webhook deliveries").
        let header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(verify_hmac_sha256(
            &secret("It's a Secret to Everybody"),
            &[b"Hello, World!"],
            header
        ));
    }

    #[test]
    fn rejects_wrong_secret_body_or_format() {
        let key = secret("k");
        let good = sign_hmac_sha256(b"k", &[b"body"]);
        assert!(verify_hmac_sha256(&key, &[b"body"], &good));
        assert!(verify_hmac_sha256(&key, &[b"bo", b"dy"], &good));
        assert!(!verify_hmac_sha256(&secret("otro"), &[b"body"], &good));
        assert!(!verify_hmac_sha256(&key, &[b"body!"], &good));
        for bad in [
            "",
            "sha256=",
            "sha256=zz",
            "sha1=abcd",
            &good[PREFIX.len()..],
            &good[..good.len() - 2],
        ] {
            assert!(!verify_hmac_sha256(&key, &[b"body"], bad), "{bad:?}");
        }
    }

    #[test]
    fn token_comparison() {
        let token = Secret::new("t0k3n".to_string());
        assert!(token_matches(&token, "t0k3n"));
        assert!(!token_matches(&token, "t0k3n "));
        assert!(!token_matches(&token, ""));
    }
}
