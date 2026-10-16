//! Adaptadores de proveedores de credenciales (Factory por tipo, ADR-0043).
//!
//! Un proveedor solo recibe un [`Grant`], que nadie fuera de este crate puede construir: el
//! único camino a un secreto es [`crate::Broker::issue`], después del PDP y del registro en
//! `credentials_issued` (object-capability).
//!
//! Implementados: [`StaticProvider`] (desarrollo, archivo o entorno). Documentados para cuando
//! haya un rol que los use: GitHub App (token de instalación con `repositories` y
//! `permissions` del scope), AWS STS (`AssumeRole` con session policy del scope y
//! `DurationSeconds` hasta `expires_at`), Kubernetes `TokenRequest` y Vault (lease con TTL,
//! revocado en `revoke`).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use ak_domain::RunId;
use ak_telemetry::Secret;
use chrono::{DateTime, Utc};
use uuid::Uuid;

pub type ProviderFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, ProviderError>> + Send + 'a>>;

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("el proveedor no tiene la credencial {0}")]
    Missing(String),
    #[error("el proveedor falló: {0}")]
    Failed(String),
}

/// Capacidad de emitir UNA credencial: ya pasó el PDP y está registrada. Sin constructor
/// público.
#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub(crate) id: Uuid,
    pub(crate) run_id: RunId,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) scope: serde_json::Value,
    pub(crate) expires_at: DateTime<Utc>,
}

impl Grant {
    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn run_id(&self) -> RunId {
        self.run_id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// Alcance que dicta el catálogo revisado, no el agente.
    pub fn scope(&self) -> &serde_json::Value {
        &self.scope
    }
    /// El proveedor no puede emitir nada que viva más que esto.
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
}

pub trait CredentialProvider: Send + Sync {
    /// Nombre en el catálogo (`provider = "..."`).
    fn id(&self) -> &str;

    /// Si puede usarse con `AK_ENV = prod`. El estático no.
    fn allowed_in_prod(&self) -> bool;

    /// Emite el secreto para el grant, con vencimiento ≤ `grant.expires_at()`.
    fn mint<'a>(&'a self, grant: &'a Grant) -> ProviderFuture<'a, Secret<String>>;

    /// Invalida lo emitido para el grant (idempotente). Un proveedor sin revocación propia
    /// (estático) no hace nada: la vida la acota el TTL del proveedor real.
    fn revoke<'a>(&'a self, grant: &'a Grant) -> ProviderFuture<'a, ()>;
}

/// Prefijo de las variables que lee [`StaticProvider::from_vars`]: `AK_CRED_GITHUB_DEV` para
/// la credencial `github-dev`.
pub const STATIC_ENV_PREFIX: &str = "AK_CRED_";

/// Solo desarrollo: secretos fijos de un directorio (un archivo por nombre) o del entorno. No
/// vencen ni se revocan en origen; por eso no se acepta en prod.
#[derive(Default)]
pub struct StaticProvider {
    secrets: BTreeMap<String, Secret<String>>,
}

fn env_key(name: &str) -> String {
    format!(
        "{STATIC_ENV_PREFIX}{}",
        name.to_ascii_uppercase().replace('-', "_")
    )
}

impl StaticProvider {
    /// Toma las variables `AK_CRED_*` de `vars` (el llamador pasa `std::env::vars()`).
    pub fn from_vars(names: &[&str], vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let wanted: BTreeMap<String, &str> = names.iter().map(|n| (env_key(n), *n)).collect();
        let secrets = vars
            .into_iter()
            .filter_map(|(k, v)| {
                let name = wanted.get(&k)?;
                (!v.is_empty()).then(|| ((*name).to_owned(), Secret::new(v)))
            })
            .collect();
        Self { secrets }
    }

    /// Un archivo por credencial: `<dir>/<nombre>`, sin el salto de línea final.
    pub fn from_dir(names: &[&str], dir: &Path) -> Result<Self, ProviderError> {
        let mut secrets = BTreeMap::new();
        for name in names {
            let path = dir.join(name);
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    let value = text.trim_end_matches(['\n', '\r']).to_owned();
                    if !value.is_empty() {
                        secrets.insert((*name).to_owned(), Secret::new(value));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(ProviderError::Failed(format!("{}: {e}", path.display()))),
            }
        }
        Ok(Self { secrets })
    }

    pub fn len(&self) -> usize {
        self.secrets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }
}

impl CredentialProvider for StaticProvider {
    fn id(&self) -> &str {
        "static"
    }

    fn allowed_in_prod(&self) -> bool {
        false
    }

    fn mint<'a>(&'a self, grant: &'a Grant) -> ProviderFuture<'a, Secret<String>> {
        Box::pin(async move {
            self.secrets
                .get(grant.name())
                .cloned()
                .ok_or_else(|| ProviderError::Missing(grant.name().to_owned()))
        })
    }

    fn revoke<'a>(&'a self, _grant: &'a Grant) -> ProviderFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(name: &str) -> Grant {
        Grant {
            id: Uuid::nil(),
            run_id: RunId::from_uuid(Uuid::nil()),
            name: name.to_owned(),
            kind: "static_token".to_owned(),
            scope: serde_json::json!({}),
            expires_at: DateTime::<Utc>::MIN_UTC,
        }
    }

    #[tokio::test]
    async fn static_from_vars_and_dir() {
        let vars = [
            ("AK_CRED_GITHUB_DEV".to_owned(), "ghs_valor".to_owned()),
            ("AK_CRED_OTRA".to_owned(), "no pedida".to_owned()),
        ];
        let p = StaticProvider::from_vars(&["github-dev", "aws-ro"], vars);
        assert_eq!(p.len(), 1);
        let secret = p.mint(&grant("github-dev")).await.unwrap();
        assert_eq!(secret.expose(), "ghs_valor");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert!(matches!(
            p.mint(&grant("aws-ro")).await,
            Err(ProviderError::Missing(_))
        ));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("aws-ro"), "AKIAEJEMPLO\n").unwrap();
        let p = StaticProvider::from_dir(&["aws-ro", "github-dev"], dir.path()).unwrap();
        assert_eq!(
            p.mint(&grant("aws-ro")).await.unwrap().expose(),
            "AKIAEJEMPLO"
        );
        assert!(!p.allowed_in_prod());
    }
}
