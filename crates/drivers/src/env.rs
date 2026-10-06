use std::collections::BTreeMap;
use std::fmt;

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
            .filter(|v| v.len() >= 8)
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
