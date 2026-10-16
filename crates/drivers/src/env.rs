use std::collections::BTreeMap;
use std::fmt;

/// Largo mínimo de un valor que [`SandboxEnv::redact`] reemplaza: uno más corto taparía
/// palabras comunes de la traza.
pub const MIN_REDACTED_LEN: usize = 8;

/// `true` si [`SandboxEnv::redact`] puede tapar `secret` en todo texto de la corrida: al menos
/// [`MIN_REDACTED_LEN`] bytes y nada que JSON escape (comillas, barra invertida, controles),
/// porque en `stream.jsonl` ese secreto no aparecería literal y la redacción no lo vería.
/// Un secreto que no cumple no se entrega al agente (invariante 5, QA de E3-S2).
pub fn redactable(secret: &str) -> bool {
    secret.len() >= MIN_REDACTED_LEN
        && !secret
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_control())
}

/// Entorno completo del proceso del agente. El arnés limpia el entorno heredado y pone solo
/// esto, así ningún secreto del worker (p. ej. `DATABASE_URL`) llega al agente.
///
/// Es el único canal de credenciales (invariante 5): `Debug` muestra solo las claves.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SandboxEnv(BTreeMap<String, String>);

impl SandboxEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.0.insert(key.into(), value.into());
        self
    }

    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set(key, value);
        self
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.0.remove(key)
    }

    /// Deja solo las variables cuyo nombre cumple `keep`.
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.0.retain(|k, _| keep(k));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Pares nombre-valor. Solo para armar el entorno del proceso; nunca para loguear.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Reemplaza en `text` cualquier valor del entorno de 8 o más caracteres. Se aplica a
    /// todo texto del proceso que se guarde (stderr, mensajes de error, ids). Los valores se
    /// reemplazan de más largo a más corto: si uno es prefijo de otro, reemplazar primero el
    /// corto dejaría a la vista la cola del largo.
    pub fn redact(&self, text: &str) -> String {
        let mut values: Vec<&str> = self
            .0
            .values()
            .map(String::as_str)
            .filter(|v| v.len() >= MIN_REDACTED_LEN)
            .collect();
        values.sort_by_key(|v| std::cmp::Reverse(v.len()));
        values
            .into_iter()
            .fold(text.to_owned(), |out, v| out.replace(v, "***"))
    }
}

impl fmt::Debug for SandboxEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redactable_matches_what_redact_can_hide() {
        assert!(redactable("ghs_0123456789abcdef"));
        assert!(redactable("wJalrXUtnFEMI/K7MDENG+bPxRfiCY=="));
        for bad in [
            "abc1234",
            "ghs_ab\"cdefgh12",
            "ghs_ab\\cdefgh12",
            "ghs_ab\ncdefgh12",
        ] {
            assert!(!redactable(bad), "{bad:?}");
        }
        let short = SandboxEnv::new().with("T", "abc1234");
        assert_eq!(short.redact("t=abc1234"), "t=abc1234");
    }

    #[test]
    fn debug_never_shows_values() {
        let env = SandboxEnv::new().with("GITHUB_TOKEN", "ghs_supersecretvalue");
        let shown = format!("{env:?}");
        assert!(shown.contains("GITHUB_TOKEN"));
        assert!(!shown.contains("supersecret"));
    }

    #[test]
    fn redact_handles_values_that_prefix_others() {
        // "AAA_PREFIX" ordena antes que "SECRET" y su valor es prefijo del secreto.
        let env = SandboxEnv::new()
            .with("AAA_PREFIX", "sk-test-SECRET")
            .with("SECRET", "sk-test-SECRETVALUE-0123456789");
        let out = env.redact("token=sk-test-SECRETVALUE-0123456789 y sk-test-SECRET");
        assert_eq!(out, "token=*** y ***");
    }

    #[test]
    fn redact_hides_long_values() {
        let env = SandboxEnv::new()
            .with("TOKEN", "abcdefgh12345")
            .with("SHORT", "x");
        assert_eq!(
            env.redact("falló con abcdefgh12345 y x"),
            "falló con *** y x"
        );
    }
}
