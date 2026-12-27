//! API keys y scopes (ADR-0021). La key es `ak_<prefix>_<secreto>`: el prefijo (16 hex) es
//! público y sirve para buscarla; del secreto (64 hex, 32 bytes aleatorios) solo se guarda el
//! SHA-256. Fuera de este módulo la key completa solo viaja como `Secret`.

use std::collections::BTreeSet;

use ak_domain::{HumanId, TenantId};
use ak_store::PgPool;
use ak_telemetry::Secret;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;

const TOKEN_PREFIX: &str = "ak_";
const PREFIX_BYTES: usize = 8;
const SECRET_BYTES: usize = 32;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Read,
    Operate,
    Approve,
    /// Pausar, reanudar y resetear el breaker de roles e issues (RH-20, H23). Separado de
    /// `operate` para que la key del adaptador de Slack (`read,operate`) no pueda pausar ni
    /// resetear.
    Control,
}

impl Scope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Operate => "operate",
            Self::Approve => "approve",
            Self::Control => "control",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "operate" => Some(Self::Operate),
            "approve" => Some(Self::Approve),
            "control" => Some(Self::Control),
            _ => None,
        }
    }
}

/// Key nueva: lo que se guarda (`prefix`, `secret_sha256`) y lo que se muestra una sola vez.
pub struct GeneratedKey {
    pub prefix: String,
    pub secret_sha256: String,
    pub token: Secret<String>,
}

pub fn generate_key() -> Result<GeneratedKey, getrandom::Error> {
    let mut prefix = [0u8; PREFIX_BYTES];
    let mut secret = [0u8; SECRET_BYTES];
    getrandom::fill(&mut prefix)?;
    getrandom::fill(&mut secret)?;
    let prefix = hex::encode(prefix);
    let secret = hex::encode(secret);
    Ok(GeneratedKey {
        secret_sha256: sha256_hex(&secret),
        token: Secret::new(format!("{TOKEN_PREFIX}{prefix}_{secret}")),
        prefix,
    })
}

fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Separa `ak_<prefix>_<secreto>`; `None` si no tiene la forma.
fn split_token(token: &str) -> Option<(&str, &str)> {
    let rest = token.strip_prefix(TOKEN_PREFIX)?;
    let (prefix, secret) = rest.split_once('_')?;
    let hex_of = |s: &str, bytes: usize| {
        s.len() == bytes * 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    (hex_of(prefix, PREFIX_BYTES) && hex_of(secret, SECRET_BYTES)).then_some((prefix, secret))
}

/// Quién llama: la key autenticada, su tenant, su humano dueño y sus scopes.
#[derive(Debug, Clone)]
pub struct Principal {
    pub key_id: Uuid,
    pub prefix: String,
    /// Secreto de la key de este request. Solo se usa para que la base verifique la autoría de
    /// una acción humana (`reopen_issue_with_key`; E6-S3 hará lo mismo al aprobar): la app puede
    /// leer `api_keys`, así que un id o un hash no prueban nada (ADR-0024).
    pub proof: Secret<String>,
    pub tenant: TenantId,
    pub owner: HumanId,
    pub scopes: BTreeSet<Scope>,
}

impl Principal {
    /// `operate`, `approve` y `control` implican `read`; entre ellos no hay implicación
    /// (ADR-0021, RH-20).
    pub fn has(&self, scope: Scope) -> bool {
        match scope {
            Scope::Read => !self.scopes.is_empty(),
            Scope::Operate | Scope::Approve | Scope::Control => self.scopes.contains(&scope),
        }
    }

    fn require(self, scope: Scope) -> Result<Self, ApiError> {
        if self.has(scope) {
            Ok(self)
        } else {
            Err(ApiError::Forbidden(scope.as_str()))
        }
    }
}

/// Middleware de `/v1`: sin key válida responde 401 antes de cualquier ruteo, así una ruta o un
/// recurso inexistente nunca devuelve 404 sin autenticar (L-005).
pub async fn authenticate(
    State(state): State<crate::ApiState>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut values = request.headers().get_all(AUTHORIZATION).iter();
    let token = match (values.next(), values.next()) {
        (None, _) => return ApiError::MissingCredentials.into_response(),
        // Dos headers: no se elige uno (un proxy y el cliente podrían no coincidir en cuál vale).
        (Some(_), Some(_)) => return ApiError::InvalidCredentials.into_response(),
        (Some(value), None) => match value.to_str().ok().and_then(bearer_token) {
            Some(token) => Secret::new(token.to_owned()),
            None => return ApiError::InvalidCredentials.into_response(),
        },
    };
    match resolve(&state.pool, &token).await {
        Ok(principal) => {
            tracing::debug!(key_id = %principal.key_id, "api key autenticada");
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(err) => err.into_response(),
    }
}

/// Credencial de `Bearer <token>`. El esquema no distingue mayúsculas (RFC 7235 §2.1).
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, token) = value.trim().split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

async fn resolve(pool: &PgPool, token: &Secret<String>) -> Result<Principal, ApiError> {
    let (prefix, secret) = split_token(token.expose()).ok_or(ApiError::InvalidCredentials)?;
    let mut conn = pool.acquire().await?;
    let key = ak_store::api_keys::find_by_prefix(&mut conn, prefix)
        .await?
        .ok_or(ApiError::InvalidCredentials)?;
    let matches: bool = sha256_hex(secret)
        .as_bytes()
        .ct_eq(key.secret_sha256.as_bytes())
        .into();
    if !matches || key.revoked_at.is_some() {
        return Err(ApiError::InvalidCredentials);
    }
    let scopes = key
        .scopes
        .iter()
        .map(|s| Scope::parse(s).ok_or_else(|| ApiError::internal(format!("scope {s:?}"))))
        .collect::<Result<_, _>>()?;
    Ok(Principal {
        key_id: key.id,
        prefix: key.prefix,
        proof: Secret::new(secret.to_owned()),
        tenant: key.tenant_id,
        owner: HumanId::new(key.owner),
        scopes,
    })
}

fn principal(parts: &Parts) -> Result<Principal, ApiError> {
    parts
        .extensions
        .get::<Principal>()
        .cloned()
        .ok_or(ApiError::MissingCredentials)
}

macro_rules! scope_extractor {
    ($name:ident, $scope:expr, $doc:literal) => {
        #[doc = $doc]
        pub struct $name(pub Principal);

        impl<S: Send + Sync> FromRequestParts<S> for $name {
            type Rejection = ApiError;

            async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
                principal(parts)?.require($scope).map(Self)
            }
        }
    };
}

scope_extractor!(
    CanRead,
    Scope::Read,
    "Extractor: key con scope `read` (o uno que lo implica)."
);
scope_extractor!(
    CanOperate,
    Scope::Operate,
    "Extractor: key con scope `operate`."
);
scope_extractor!(
    CanApprove,
    Scope::Approve,
    "Extractor: key con scope `approve`."
);
scope_extractor!(
    CanControl,
    Scope::Control,
    "Extractor: key con scope `control`."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_roundtrips_and_hides_the_secret() {
        let key = generate_key().unwrap();
        let (prefix, secret) = split_token(key.token.expose()).unwrap();
        assert_eq!(prefix, key.prefix);
        assert_eq!(sha256_hex(secret), key.secret_sha256);
        assert!(!format!("{:?} {}", key.token, key.token).contains(secret));
        assert_ne!(generate_key().unwrap().prefix, key.prefix);
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        let good = format!("ak_{}_{}", "a".repeat(16), "b".repeat(64));
        assert!(split_token(&good).is_some());
        for bad in [
            "",
            "ak_",
            &good.replace("ak_", "xx_"),
            &format!("ak_{}_{}", "a".repeat(15), "b".repeat(64)),
            &format!("ak_{}_{}", "A".repeat(16), "b".repeat(64)),
            &format!("ak_{}_{}x", "a".repeat(16), "b".repeat(64)),
        ] {
            assert!(split_token(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bearer_scheme_is_case_insensitive() {
        for value in [
            "Bearer t",
            "bearer t",
            "BEARER t",
            "BeArEr   t ",
            " Bearer t",
        ] {
            assert_eq!(bearer_token(value), Some("t"), "{value:?}");
        }
        for value in ["Basic t", "Bearer", "Bearer ", "Bearert", "Token t", ""] {
            assert_eq!(bearer_token(value), None, "{value:?}");
        }
    }

    #[test]
    fn operate_and_approve_imply_read_but_not_each_other() {
        let with = |scopes: &[Scope]| Principal {
            key_id: Uuid::nil(),
            prefix: "0".repeat(16),
            proof: Secret::new(String::new()),
            tenant: TenantId::INTERNAL,
            owner: HumanId::new("ana"),
            scopes: scopes.iter().copied().collect(),
        };
        let read = with(&[Scope::Read]);
        assert!(
            read.has(Scope::Read)
                && !read.has(Scope::Operate)
                && !read.has(Scope::Approve)
                && !read.has(Scope::Control)
        );
        let operate = with(&[Scope::Operate]);
        assert!(
            operate.has(Scope::Read)
                && !operate.has(Scope::Approve)
                && !operate.has(Scope::Control)
        );
        let approve = with(&[Scope::Approve]);
        assert!(
            approve.has(Scope::Read)
                && !approve.has(Scope::Operate)
                && !approve.has(Scope::Control)
        );
        let control = with(&[Scope::Control]);
        assert!(
            control.has(Scope::Read)
                && control.has(Scope::Control)
                && !control.has(Scope::Operate)
                && !control.has(Scope::Approve)
        );
    }
}
