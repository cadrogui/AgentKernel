//! Catálogo de credenciales. La fuente revisada por humano es `policies/credentials.toml`; la
//! copia que manda es `credential_catalog` en la base, que solo escribe el rol administrativo
//! (`akctl credentials sync`, QA D1). El broker lee cada entrada de la base al emitir. El agente
//! pide por nombre; tipo, proveedor, clase de riesgo, TTL y scope nunca salen del pedido.

use std::collections::BTreeMap;
use std::path::Path;

use ak_domain::RiskClass;
use ak_policy::RiskReason;
use ak_store::credentials::CatalogEntry;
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

pub(crate) fn risk_level(risk: RiskClass) -> i16 {
    match risk {
        RiskClass::R0 => 0,
        RiskClass::R1 => 1,
        RiskClass::R2 => 2,
        RiskClass::R3 => 3,
    }
}

fn risk_class(level: i16) -> Option<RiskClass> {
    match level {
        0 => Some(RiskClass::R0),
        1 => Some(RiskClass::R1),
        2 => Some(RiskClass::R2),
        3 => Some(RiskClass::R3),
        _ => None,
    }
}

impl CredentialSpec {
    /// Nombre de la herramienta que evalúa el PDP (`resource.tool`).
    pub fn tool(&self) -> String {
        format!("credential:{}", self.name)
    }

    /// Valida una entrada (del archivo o de la base) con las mismas reglas que la tabla.
    pub fn validate(e: CatalogEntry) -> Result<Self, BrokerError> {
        let invalid = |msg: String| BrokerError::Catalog(msg);
        if !is_slug(&e.name, 63, &['-']) || e.name.starts_with(['-', '_']) {
            return Err(invalid(format!("nombre inválido {:?}", e.name)));
        }
        if !is_slug(&e.kind, 64, &[]) || !is_slug(&e.provider, 64, &[]) {
            return Err(invalid(format!("{}: kind o provider inválidos", e.name)));
        }
        let risk = risk_class(e.risk)
            .ok_or_else(|| invalid(format!("{}: riesgo fuera de R0..R3", e.name)))?;
        let reason = RiskReason::parse(&e.reason)
            .ok_or_else(|| invalid(format!("{}: motivo {:?} desconocido", e.name, e.reason)))?;
        let ttl_secs = u32::try_from(e.ttl_secs)
            .ok()
            .filter(|t| (60..=MAX_TTL_SECS).contains(t))
            .ok_or_else(|| invalid(format!("{}: ttl_secs fuera de 60..=3600", e.name)))?;
        let env_ok = e.env_var.len() <= 128
            && e.env_var.starts_with(|c: char| c.is_ascii_uppercase())
            && e.env_var
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !env_ok {
            return Err(invalid(format!("{}: env_var inválida", e.name)));
        }
        if !e.scope.is_object() {
            return Err(invalid(format!("{}: scope debe ser una tabla", e.name)));
        }
        Ok(Self {
            name: e.name,
            kind: e.kind,
            provider: e.provider,
            risk,
            reason,
            ttl_secs,
            env_var: e.env_var,
            scope: e.scope,
        })
    }

    /// Fila para `credential_catalog` (`akctl credentials sync`).
    pub fn to_entry(&self) -> CatalogEntry {
        CatalogEntry {
            name: self.name.clone(),
            kind: self.kind.clone(),
            provider: self.provider.clone(),
            risk: risk_level(self.risk),
            reason: self.reason.as_str().to_owned(),
            ttl_secs: i32::try_from(self.ttl_secs).unwrap_or(i32::MAX),
            env_var: self.env_var.clone(),
            scope: self.scope.clone(),
        }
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
        let file: File = toml::from_str(text)
            .map_err(|e| BrokerError::Catalog(e.to_string().replace('\n', " ")))?;
        let mut specs = BTreeMap::new();
        for e in file.credential {
            let spec = CredentialSpec::validate(CatalogEntry {
                name: e.name,
                kind: e.kind,
                provider: e.provider,
                risk: risk_level(e.risk),
                reason: e.reason,
                ttl_secs: i32::try_from(e.ttl_secs).unwrap_or(i32::MAX),
                env_var: e.env_var,
                scope: e.scope,
            })?;
            let name = spec.name.clone();
            if specs.insert(name.clone(), spec).is_some() {
                return Err(BrokerError::Catalog(format!("{name}: nombre repetido")));
            }
        }
        Ok(Self { specs })
    }

    pub fn specs(&self) -> impl Iterator<Item = &CredentialSpec> {
        self.specs.values()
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
