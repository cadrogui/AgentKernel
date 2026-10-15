//! Catálogo de credenciales (`policies/credentials.toml`, revisado por humano). El agente pide
//! por nombre; tipo, proveedor, clase de riesgo, TTL y scope salen de acá, nunca del pedido.

use std::collections::BTreeMap;
use std::path::Path;

use ak_domain::RiskClass;
use ak_policy::RiskReason;
use serde::Deserialize;

use crate::BrokerError;

pub const CATALOG_FILE: &str = "credentials.toml";

/// TTL máximo que acepta la tabla (`credentials_issued_ttl`).
pub const MAX_TTL_SECS: u32 = 3600;

#[derive(Debug, Clone, PartialEq)]
pub struct CredentialSpec {
    pub name: String,
    pub kind: String,
    pub provider: String,
    pub risk: RiskClass,
    pub reason: RiskReason,
    pub ttl_secs: u32,
    /// Variable de entorno con la que E3-S2 la inyecta en el sandbox.
    pub env_var: String,
    pub scope: serde_json::Value,
}

impl CredentialSpec {
    /// Nombre de la herramienta que evalúa el PDP (`resource.tool`).
    pub fn tool(&self) -> String {
        format!("credential:{}", self.name)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Catalog {
    specs: BTreeMap<String, CredentialSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    credential: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    kind: String,
    provider: String,
    risk: RiskClass,
    reason: String,
    ttl_secs: u32,
    env_var: String,
    scope: serde_json::Value,
}

fn is_slug(s: &str, max: usize, extra: &[char]) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || extra.contains(&c))
}

impl Catalog {
    pub fn load_dir(dir: &Path) -> Result<Self, BrokerError> {
        let path = dir.join(CATALOG_FILE);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| BrokerError::Catalog(format!("{}: {e}", path.display())))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, BrokerError> {
        let invalid = |msg: String| BrokerError::Catalog(msg);
        let file: File =
            toml::from_str(text).map_err(|e| invalid(e.to_string().replace('\n', " ")))?;
        let mut specs = BTreeMap::new();
        for e in file.credential {
            if !is_slug(&e.name, 63, &['-']) || e.name.starts_with(['-', '_']) {
                return Err(invalid(format!("nombre inválido {:?}", e.name)));
            }
            if !is_slug(&e.kind, 64, &[]) || !is_slug(&e.provider, 64, &[]) {
                return Err(invalid(format!("{}: kind o provider inválidos", e.name)));
            }
            let reason = RiskReason::parse(&e.reason)
                .ok_or_else(|| invalid(format!("{}: motivo {:?} desconocido", e.name, e.reason)))?;
            if e.ttl_secs < 60 || e.ttl_secs > MAX_TTL_SECS {
                return Err(invalid(format!("{}: ttl_secs fuera de 60..=3600", e.name)));
            }
            let env_ok = e.env_var.starts_with(|c: char| c.is_ascii_uppercase())
                && e.env_var
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if !env_ok {
                return Err(invalid(format!("{}: env_var inválida", e.name)));
            }
            if !e.scope.is_object() {
                return Err(invalid(format!("{}: scope debe ser una tabla", e.name)));
            }
            let spec = CredentialSpec {
                name: e.name.clone(),
                kind: e.kind,
                provider: e.provider,
                risk: e.risk,
                reason,
                ttl_secs: e.ttl_secs,
                env_var: e.env_var,
                scope: e.scope,
            };
            if specs.insert(e.name.clone(), spec).is_some() {
                return Err(invalid(format!("{}: nombre repetido", e.name)));
            }
        }
        Ok(Self { specs })
    }

    pub fn get(&self, name: &str) -> Option<&CredentialSpec> {
        self.specs.get(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.specs.keys().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
[[credential]]
name = "github-dev"
kind = "github_installation_token"
provider = "static"
risk = "R1"
reason = "reversible"
ttl_secs = 1800
env_var = "GH_TOKEN"
scope = { repositories = ["acme/api"] }
"#;

    #[test]
    fn parses_and_rejects_invalid_entries() {
        let catalog = Catalog::parse(OK).unwrap();
        let spec = catalog.get("github-dev").unwrap();
        assert_eq!(spec.tool(), "credential:github-dev");
        assert_eq!(spec.risk, RiskClass::R1);

        for (from, to) in [
            ("ttl_secs = 1800", "ttl_secs = 7200"),
            ("name = \"github-dev\"", "name = \"GitHub\""),
            ("reason = \"reversible\"", "reason = \"porque si\""),
            ("env_var = \"GH_TOKEN\"", "env_var = \"gh-token\""),
            ("scope = { repositories = [\"acme/api\"] }", "scope = 3"),
            ("ttl_secs = 1800", "ttl_secs = 1800\nsecret = \"x\""),
        ] {
            assert!(Catalog::parse(&OK.replace(from, to)).is_err(), "{to}");
        }
        assert!(Catalog::parse(&format!("{OK}{OK}")).is_err(), "repetido");
    }

    #[test]
    fn repo_catalog_is_valid() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
        let catalog = Catalog::load_dir(&dir).unwrap();
        assert!(catalog.names().count() > 0);
    }
}
