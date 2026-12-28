#![forbid(unsafe_code)]
//! Broker de credenciales (E6-S4, ADR-0008, ADR-0043). Plano de control: sin LLM.
//!
//! Flujo de [`Broker::issue`]: la corrida (rol y tenant) sale de la base; el catálogo
//! (`credential_catalog`, escrito solo por el rol administrativo) da tipo, proveedor, riesgo,
//! TTL y scope; el PDP (Cedar) decide con `resource.tool = "credential:<nombre>"`; la base
//! registra la emisión (`issue_credential`, que vuelve a tomar riesgo, scope y TTL del catálogo
//! y exige corrida activa, política cargada y, para R3, aprobación vigente) y recién entonces el
//! proveedor produce el secreto con lo registrado, que solo viaja en [`Secret`]. Cualquier rechazo deja
//! `broker.denied`. Al terminar la corrida la base revoca los registros (trigger) y
//! [`Broker::revoke_run`] revoca en el proveedor.
//!
//! La inyección en el sandbox es de E3-S2: usa [`IssuedCredential::env_var`] y
//! [`IssuedCredential::secret`].

mod catalog;
mod provider;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ak_domain::{RiskClass, RunId};
use ak_policy::{PolicyEngine, PolicyRequest, Verdict};
use ak_store::credentials::{self, NewCredential, RevokeReason};
use ak_store::{PgPool, StoreError};
pub use ak_telemetry::Secret;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use catalog::risk_level;
pub use catalog::{
    CATALOG_FILE, Catalog, CredentialSpec, ENV_VAR_DENIED_NAMES, ENV_VAR_DENIED_PREFIXES,
    ENV_VAR_DENIED_SUBSTRINGS, MAX_TTL_SECS, env_var_allowed,
};

/// Emisiones por corrida, incluidas las revocadas (D12-2, ADR-0048; topes duros en código). La
/// base aplica el mismo número en `issue_credential` (SQLSTATE 54000) y el broker lo informa
/// como `run_cap_exceeded`.
pub const MAX_ISSUES_PER_RUN: i64 = 16;
/// Emisiones por pedido de merge (E8-S5, ADR-0052); la base aplica el mismo número en
/// `issue_merge_credential`.
pub const MAX_ISSUES_PER_MERGE: i64 = 6;
/// Emisiones por verificación (E8-S2, ADR-0058); la base aplica el mismo número en
/// `issue_verification_credential`.
pub const MAX_ISSUES_PER_VERIFICATION: i64 = 4;
/// Emisiones de publicación por verificación (T-16a, ADR-0074 §5.3); la base aplica el mismo
/// número en `issue_publish_credential`. Cubre reintentos acotados de `push` (T-16b) y la
/// apertura/actualización de PR (T-17b) dentro de una misma verificación.
pub const MAX_ISSUES_PER_PUBLISH: i64 = 6;

/// A qué se ata una credencial emitida después de la corrida.
#[derive(Debug, Clone, Copy)]
enum Binding {
    Merge(Uuid),
    Verification,
    Publish,
}

impl Binding {
    fn details(self, workspace_repo: Option<&str>) -> serde_json::Value {
        match self {
            Self::Merge(id) => serde_json::json!({ "merge_request_id": id }),
            Self::Verification => serde_json::json!({ "verification": true }),
            Self::Publish => match workspace_repo {
                Some(repo) => serde_json::json!({ "publish": true, "repo": repo }),
                None => serde_json::json!({ "publish": true }),
            },
        }
    }

    const fn cap_reason(self) -> &'static str {
        match self {
            Self::Merge(_) => "merge_cap_exceeded",
            Self::Verification => "verification_cap_exceeded",
            Self::Publish => "publish_cap_exceeded",
        }
    }
}
pub use provider::{
    CredentialProvider, Grant, ProviderError, ProviderFuture, STATIC_ENV_PREFIX, StaticProvider,
};

#[derive(Debug, thiserror::Error)]
pub enum BrokerError {
    /// Rechazo con un código (`unknown_credential`, `approval_required`, `no_permit`…); quedó
    /// `broker.denied` salvo que la corrida no exista.
    #[error("credencial denegada: {reason}")]
    Denied { reason: String },
    #[error("catálogo de credenciales inválido: {0}")]
    Catalog(String),
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Pedido de una corrida. Solo el nombre: el alcance no lo elige el agente.
#[derive(Debug, Clone)]
pub struct IssueRequest<'a> {
    pub run_id: RunId,
    pub name: &'a str,
    /// Vida máxima de la corrida (la fija el supervisor); la credencial vence antes.
    pub run_max: Duration,
    /// Aprobación R3 que la corrida reclamó (E6-S3, ADR-0062). Solo se usa si la credencial es
    /// R3; la base exige que esté consumida por esta corrida y que el hash sea el aprobado.
    pub approval: Option<ApprovalRef<'a>>,
}

/// La aprobación que reclamó la corrida y el hash del artefacto que vio el humano: el mismo
/// par que el worker escribe en `pep.json`.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalRef<'a> {
    pub id: Uuid,
    pub artifact_hash: &'a str,
}

/// Credencial lista para inyectar. `Debug` no muestra el secreto.
#[derive(Debug, Clone)]
pub struct IssuedCredential {
    id: Uuid,
    name: String,
    kind: String,
    env_var: String,
    expires_at: DateTime<Utc>,
    secret: Secret<String>,
}

impl IssuedCredential {
    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn kind(&self) -> &str {
        &self.kind
    }
    /// Variable de entorno del sandbox (E3-S2).
    pub fn env_var(&self) -> &str {
        &self.env_var
    }
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
    /// Nunca a un log, evento, prompt ni tabla (invariante 5).
    pub fn secret(&self) -> &Secret<String> {
        &self.secret
    }
}

pub struct Broker {
    pool: PgPool,
    engine: Arc<PolicyEngine>,
    providers: BTreeMap<String, Arc<dyn CredentialProvider>>,
    env: String,
    /// Mapa `repo -> credencial` de publicación (`repos.toml`): [`Broker::issue`] rechaza cualquier
    /// nombre presente en los valores del mapa para que nunca entre al sandbox, y
    /// [`Broker::issue_for_publish`] solo emite la credencial declarada para `runs.workspace_repo`.
    publish_credentials: BTreeMap<String, String>,
}

const SQLSTATE_INSUFFICIENT_PRIVILEGE: &str = "42501";
/// `program_limit_exceeded`: el tope de emisiones por corrida de `issue_credential`.
const SQLSTATE_LIMIT_EXCEEDED: &str = "54000";
/// `object_not_in_prerequisite_state`: parada de emergencia activa (ADR-0075 §4).
const SQLSTATE_PLATFORM_HALTED: &str = "55000";

fn sqlstate_is(err: &StoreError, code: &str) -> bool {
    matches!(err, StoreError::Db(e)
        if e.as_database_error().and_then(|d| d.code()).as_deref() == Some(code))
}

fn is_privilege_error(err: &StoreError) -> bool {
    sqlstate_is(err, SQLSTATE_INSUFFICIENT_PRIVILEGE)
}

impl Broker {
    /// `env` es el de la plataforma (`AK_ENV`), no el del pedido.
    /// El catálogo no se pasa: se lee de la base en cada emisión.
    pub fn new(pool: PgPool, engine: Arc<PolicyEngine>, env: &str) -> Self {
        Self {
            pool,
            engine,
            providers: BTreeMap::new(),
            env: ak_policy::canonical_env(env).to_owned(),
            publish_credentials: BTreeMap::new(),
        }
    }

    /// Registra el mapa `repo -> credencial de publicación` del registro (`repos.toml`).
    ///
    /// El conjunto de nombres reservados que [`Broker::issue`] rechaza con
    /// `publish_credential_not_for_run` se deriva de los valores de este mapa, y
    /// [`Broker::issue_for_publish`] exige que la credencial pedida coincida con la declarada para
    /// el `runs.workspace_repo` de la corrida.
    pub fn with_publish_credentials<I, R, C>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = (R, C)>,
        R: Into<String>,
        C: Into<String>,
    {
        self.publish_credentials
            .extend(entries.into_iter().map(|(r, c)| (r.into(), c.into())));
        self
    }

    /// PDP con el que decide (el mismo que registró `policy_versions`).
    pub fn engine(&self) -> &Arc<PolicyEngine> {
        &self.engine
    }

    pub fn env(&self) -> &str {
        &self.env
    }

    pub fn with_provider(mut self, provider: Arc<dyn CredentialProvider>) -> Self {
        self.providers.insert(provider.id().to_owned(), provider);
        self
    }

    async fn deny(
        &self,
        run_id: RunId,
        name: &str,
        reason: &str,
        details: serde_json::Value,
    ) -> BrokerError {
        let mut conn = match self.pool.acquire().await {
            Ok(c) => c,
            Err(e) => return BrokerError::Store(e.into()),
        };
        let name: String = name.chars().take(64).collect();
        if let Err(e) = credentials::deny(&mut conn, run_id, &name, reason, &details).await {
            return BrokerError::Store(e);
        }
        tracing::warn!(run_id = %run_id.as_uuid(), credential = %name, reason, "broker.denied");
        BrokerError::Denied {
            reason: reason.to_owned(),
        }
    }

    /// El motivo R3 de la credencial en el catálogo (`None` si no es R3): una R3 exige una
    /// aprobación reclamada por la corrida con ese mismo motivo (ADR-0062). Un nombre
    /// desconocido o inválido da `None`: [`Broker::issue`] lo niega y lo audita.
    pub async fn r3_reason(&self, name: &str) -> Result<Option<&'static str>, BrokerError> {
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        let entry = credentials::catalog_get(&mut conn, name).await?;
        Ok(entry
            .and_then(|e| CredentialSpec::validate(e).ok())
            .filter(|spec| spec.risk == RiskClass::R3)
            .map(|spec| spec.reason.as_str()))
    }

    pub async fn issue(&self, req: &IssueRequest<'_>) -> Result<IssuedCredential, BrokerError> {
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        let Some(run) = credentials::run_context(&mut conn, req.run_id).await? else {
            return Err(BrokerError::Denied {
                reason: "unknown_run".to_owned(),
            });
        };
        let entry = credentials::catalog_get(&mut conn, req.name).await?;
        drop(conn);
        let empty = serde_json::json!({});
        if !run.active {
            return Err(self
                .deny(req.run_id, req.name, "run_not_active", empty)
                .await);
        }
        if self.publish_credentials.values().any(|c| c == req.name) {
            return Err(self
                .deny(
                    req.run_id,
                    req.name,
                    "publish_credential_not_for_run",
                    empty,
                )
                .await);
        }
        // RH-17 (criterio 5): `github-merge` está reservada exclusivamente a `Binding::Merge`;
        // nunca se emite para corridas del agente aunque `credentials.cedar` la otorgue al rol.
        if req.name == "github-merge" {
            return Err(self
                .deny(req.run_id, req.name, "merge_credential_not_for_run", empty)
                .await);
        }
        let Some(entry) = entry else {
            return Err(self
                .deny(req.run_id, req.name, "unknown_credential", empty)
                .await);
        };
        let spec = match CredentialSpec::validate(entry) {
            Ok(spec) => spec,
            Err(err) => {
                tracing::error!(credential = %req.name, error = %err, "catálogo inválido en la base");
                return Err(self
                    .deny(req.run_id, req.name, "catalog_invalid", empty)
                    .await);
            }
        };
        let Some(provider) = self.providers.get(&spec.provider) else {
            return Err(self
                .deny(req.run_id, req.name, "provider_unavailable", empty)
                .await);
        };
        if self.env == "prod" && !provider.allowed_in_prod() {
            return Err(self
                .deny(req.run_id, req.name, "provider_not_allowed_in_prod", empty)
                .await);
        }

        // La aprobación solo cuenta para una R3 (la base rechaza el par en otra clase).
        let grant = req.approval.filter(|_| spec.risk == RiskClass::R3);
        let approval = grant.map(|a| a.id.to_string());
        let tool = spec.tool();
        let tenant = run.tenant_id.as_uuid().to_string();
        let decision = self.engine.decide(&PolicyRequest {
            role: &run.role,
            env: &self.env,
            tenant: &tenant,
            tool: &tool,
            risk: spec.risk,
            reason: spec.reason,
            approval_id: approval.as_deref(),
        });
        let details = serde_json::json!({
            "role": run.role,
            "env": self.env,
            "risk": risk_level(spec.risk),
            "decision": decision.decision.as_str(),
            "policies": decision.policies,
            "policy_digest": self.engine.digest(),
            "approval_id": grant.map(|a| a.id),
        });
        if decision.decision != Verdict::Allow {
            return Err(self
                .deny(req.run_id, req.name, &decision.reason, details)
                .await);
        }

        let run_max_secs = i32::try_from(req.run_max.as_secs()).unwrap_or(i32::MAX);
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        let issued = credentials::issue(
            &mut conn,
            &NewCredential {
                run_id: req.run_id,
                name: &spec.name,
                policy_digest: self.engine.digest(),
                policies: &decision.policies,
                run_max_secs,
                approval_id: grant.map(|a| a.id),
                approval_hash: grant.map(|a| a.artifact_hash),
            },
        )
        .await;
        drop(conn);
        let issued = match issued {
            Ok(issued) => issued,
            Err(err) if sqlstate_is(&err, SQLSTATE_PLATFORM_HALTED) => {
                return Err(self
                    .deny(req.run_id, req.name, "platform_halted", details)
                    .await);
            }
            Err(err) if sqlstate_is(&err, SQLSTATE_LIMIT_EXCEEDED) => {
                return Err(self
                    .deny(req.run_id, req.name, "run_cap_exceeded", details)
                    .await);
            }
            Err(err) if is_privilege_error(&err) => {
                let reason = if spec.risk == RiskClass::R3 {
                    "approval_invalid"
                } else {
                    "issue_rejected"
                };
                return Err(self.deny(req.run_id, req.name, reason, details).await);
            }
            Err(err) => return Err(err.into()),
        };

        // El catálogo pudo cambiar entre la decisión del PDP y el registro: si el riesgo o el
        // proveedor ya no son los evaluados, se revoca y se niega (la próxima vez decide de nuevo).
        if issued.risk != risk_level(spec.risk) || issued.provider != spec.provider {
            let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
            credentials::revoke(&mut conn, issued.id, RevokeReason::CatalogChanged).await?;
            drop(conn);
            return Err(self
                .deny(req.run_id, req.name, "catalog_changed", details)
                .await);
        }

        let grant = Grant {
            id: issued.id,
            run_id: req.run_id,
            name: spec.name.clone(),
            kind: issued.kind.clone(),
            scope: issued.scope.clone(),
            expires_at: issued.expires_at,
        };
        match provider.mint(&grant).await {
            Ok(secret) => Ok(IssuedCredential {
                id: issued.id,
                name: spec.name.clone(),
                kind: issued.kind,
                env_var: issued.env_var,
                expires_at: issued.expires_at,
                secret,
            }),
            Err(err) => {
                let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
                credentials::revoke(&mut conn, issued.id, RevokeReason::ProviderError).await?;
                Err(err.into())
            }
        }
    }

    /// Credencial del merge de un pedido (E8-S5, ADR-0052). La corrida verificada ya terminó:
    /// el rol y el tenant salen de ella, el PDP decide igual que en [`Broker::issue`] (Cedar,
    /// `credentials.cedar`) y la base ata el registro al pedido vivo (`issue_merge_credential`:
    /// nunca R3, vida ≤ 10 min). Quien la usa la revoca con [`Broker::revoke_merge`].
    pub async fn issue_for_merge(
        &self,
        merge_request_id: Uuid,
        run_id: RunId,
        name: &str,
    ) -> Result<IssuedCredential, BrokerError> {
        self.issue_after_run(run_id, name, Binding::Merge(merge_request_id))
            .await
    }

    /// Credencial de un verificador (E8-S2, ADR-0058: el `kubectl` del canary). La corrida ya
    /// terminó y su verificación está en curso: el PDP decide igual que en [`Broker::issue`] y la
    /// base la ata al lease de verificación vivo (`issue_verification_credential`: nunca R3,
    /// vida ≤ 60 min, tope [`MAX_ISSUES_PER_VERIFICATION`]). Se revoca con
    /// [`Broker::revoke_verifier`] y, si no, al cerrarse la verificación.
    pub async fn issue_for_verification(
        &self,
        run_id: RunId,
        name: &str,
    ) -> Result<IssuedCredential, BrokerError> {
        self.issue_after_run(run_id, name, Binding::Verification)
            .await
    }

    /// Credencial de publicación (T-16a, ADR-0074 §5.3, ADR-0075 §4). La corrida ya terminó y su
    /// verificación está en curso: el PDP decide igual que en [`Broker::issue`] y la base la ata
    /// al lease de verificación vivo (`issue_publish_credential`: `runs.workspace_repo` no nulo,
    /// issue en `verifying`, nunca R3, vida ≤ 10 min, tope [`MAX_ISSUES_PER_PUBLISH`], rechazada
    /// con `platform_halted` si la plataforma está parada). Quien la usa la revoca con
    /// [`Broker::revoke_publish`] y, si no, al cerrarse la verificación se revoca en la base.
    pub async fn issue_for_publish(
        &self,
        run_id: RunId,
        name: &str,
    ) -> Result<IssuedCredential, BrokerError> {
        self.issue_after_run(run_id, name, Binding::Publish).await
    }

    async fn issue_after_run(
        &self,
        run_id: RunId,
        name: &str,
        binding: Binding,
    ) -> Result<IssuedCredential, BrokerError> {
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        let Some(run) = credentials::run_context(&mut conn, run_id).await? else {
            return Err(BrokerError::Denied {
                reason: "unknown_run".to_owned(),
            });
        };
        let entry = credentials::catalog_get(&mut conn, name).await?;
        drop(conn);
        let empty = binding.details(run.workspace_repo.as_deref());
        match binding {
            Binding::Publish => {
                if name == "github-merge" {
                    return Err(self
                        .deny(run_id, name, "merge_credential_not_for_publish", empty)
                        .await);
                }
                let Some(repo) = run.workspace_repo.as_deref() else {
                    return Err(self
                        .deny(run_id, name, "run_without_workspace_repo", empty)
                        .await);
                };
                match self.publish_credentials.get(repo) {
                    None => {
                        return Err(self
                            .deny(run_id, name, "repo_without_publish_credential", empty)
                            .await);
                    }
                    Some(expected) if expected != name => {
                        return Err(self
                            .deny(run_id, name, "publish_credential_mismatch", empty)
                            .await);
                    }
                    Some(_) => {}
                }
            }
            Binding::Verification => {
                if self.publish_credentials.values().any(|c| c == name) {
                    return Err(self
                        .deny(run_id, name, "publish_credential_not_for_run", empty)
                        .await);
                }
                // RH-17 (criterio 5): `github-merge` nunca se emite para verificadores (p. ej. canary).
                if name == "github-merge" {
                    return Err(self
                        .deny(run_id, name, "merge_credential_not_for_verification", empty)
                        .await);
                }
            }
            Binding::Merge(_) => {
                if self.publish_credentials.values().any(|c| c == name) {
                    return Err(self
                        .deny(run_id, name, "publish_credential_not_for_run", empty)
                        .await);
                }
            }
        }
        let Some(entry) = entry else {
            return Err(self.deny(run_id, name, "unknown_credential", empty).await);
        };
        let spec = match CredentialSpec::validate(entry) {
            Ok(spec) => spec,
            Err(err) => {
                tracing::error!(credential = %name, error = %err, "catálogo inválido en la base");
                return Err(self.deny(run_id, name, "catalog_invalid", empty).await);
            }
        };
        let Some(provider) = self.providers.get(&spec.provider) else {
            return Err(self.deny(run_id, name, "provider_unavailable", empty).await);
        };
        if self.env == "prod" && !provider.allowed_in_prod() {
            return Err(self
                .deny(run_id, name, "provider_not_allowed_in_prod", empty)
                .await);
        }
        let tool = spec.tool();
        let tenant = run.tenant_id.as_uuid().to_string();
        let decision = self.engine.decide(&PolicyRequest {
            role: &run.role,
            env: &self.env,
            tenant: &tenant,
            tool: &tool,
            risk: spec.risk,
            reason: spec.reason,
            approval_id: None,
        });
        let mut details = serde_json::json!({
            "role": run.role,
            "env": self.env,
            "risk": risk_level(spec.risk),
            "decision": decision.decision.as_str(),
            "policies": decision.policies,
            "policy_digest": self.engine.digest(),
        });
        if let (Some(map), serde_json::Value::Object(extra)) = (details.as_object_mut(), empty) {
            map.extend(extra);
        }
        if decision.decision != Verdict::Allow {
            return Err(self.deny(run_id, name, &decision.reason, details).await);
        }
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        let issued = match binding {
            Binding::Merge(merge_request_id) => {
                credentials::issue_merge(
                    &mut conn,
                    merge_request_id,
                    &spec.name,
                    self.engine.digest(),
                    &decision.policies,
                )
                .await
            }
            Binding::Verification => {
                credentials::issue_verification(
                    &mut conn,
                    run_id,
                    &spec.name,
                    self.engine.digest(),
                    &decision.policies,
                )
                .await
            }
            Binding::Publish => {
                credentials::issue_publish(
                    &mut conn,
                    run_id,
                    &spec.name,
                    self.engine.digest(),
                    &decision.policies,
                )
                .await
            }
        };
        drop(conn);
        let issued = match issued {
            Ok(issued) => issued,
            Err(err) if sqlstate_is(&err, SQLSTATE_PLATFORM_HALTED) => {
                return Err(self.deny(run_id, name, "platform_halted", details).await);
            }
            Err(err) if sqlstate_is(&err, SQLSTATE_LIMIT_EXCEEDED) => {
                return Err(self.deny(run_id, name, binding.cap_reason(), details).await);
            }
            Err(err) if is_privilege_error(&err) => {
                return Err(self.deny(run_id, name, "issue_rejected", details).await);
            }
            Err(err) => return Err(err.into()),
        };
        if issued.risk != risk_level(spec.risk) || issued.provider != spec.provider {
            let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
            credentials::revoke(&mut conn, issued.id, RevokeReason::CatalogChanged).await?;
            drop(conn);
            return Err(self.deny(run_id, name, "catalog_changed", details).await);
        }
        let grant = Grant {
            id: issued.id,
            run_id,
            name: spec.name.clone(),
            kind: issued.kind.clone(),
            scope: issued.scope.clone(),
            expires_at: issued.expires_at,
        };
        match provider.mint(&grant).await {
            Ok(secret) => Ok(IssuedCredential {
                id: issued.id,
                name: spec.name.clone(),
                kind: issued.kind,
                env_var: issued.env_var,
                expires_at: issued.expires_at,
                secret,
            }),
            Err(err) => {
                let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
                credentials::revoke(&mut conn, issued.id, RevokeReason::ProviderError).await?;
                Err(err.into())
            }
        }
    }

    /// Revoca la credencial de un merge ya usada: el registro (`merge_done`) y en el proveedor.
    pub async fn revoke_merge(&self, credential: &IssuedCredential) -> Result<(), BrokerError> {
        self.revoke_one(credential, RevokeReason::MergeDone).await
    }

    /// Revoca la credencial de un verificador apenas terminó de usarla (`verification_done`),
    /// en la base y en el proveedor; también una emitida para fijar la base del canary con
    /// [`Broker::issue`] antes de la corrida (E8-S2).
    pub async fn revoke_verifier(&self, credential: &IssuedCredential) -> Result<(), BrokerError> {
        self.revoke_one(credential, RevokeReason::VerificationDone)
            .await
    }

    /// Revoca la credencial de publicación apenas terminó de usarse (`publish_done`), en la base y
    /// en el proveedor (T-16a, ADR-0074 §5.3).
    pub async fn revoke_publish(&self, credential: &IssuedCredential) -> Result<(), BrokerError> {
        self.revoke_one(credential, RevokeReason::PublishDone).await
    }

    async fn revoke_one(
        &self,
        credential: &IssuedCredential,
        reason: RevokeReason,
    ) -> Result<(), BrokerError> {
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        credentials::revoke(&mut conn, credential.id, reason).await?;
        let record = credentials::get(&mut conn, credential.id).await?;
        drop(conn);
        let Some(record) = record else {
            return Ok(());
        };
        let Some(provider) = self.providers.get(&record.provider) else {
            return Ok(());
        };
        let grant = Grant {
            id: record.id,
            run_id: record.run_id,
            name: record.name,
            kind: record.kind,
            scope: record.scope,
            expires_at: record.expires_at,
        };
        provider.revoke(&grant).await.map_err(Into::into)
    }

    /// Al terminar la corrida: revoca los registros vigentes (si el trigger de `runs` no lo
    /// hizo ya) y pide a cada proveedor que invalide lo emitido. Devuelve cuántas credenciales
    /// pasó por el proveedor.
    pub async fn revoke_run(&self, run_id: RunId) -> Result<usize, BrokerError> {
        let mut conn = self.pool.acquire().await.map_err(StoreError::from)?;
        credentials::revoke_run(&mut conn, run_id, RevokeReason::RunEnded).await?;
        let records = credentials::for_run(&mut conn, run_id).await?;
        drop(conn);
        let mut revoked = 0;
        let mut first_error = None;
        for record in records {
            let Some(provider) = self.providers.get(&record.provider) else {
                continue;
            };
            let grant = Grant {
                id: record.id,
                run_id: record.run_id,
                name: record.name,
                kind: record.kind,
                scope: record.scope,
                expires_at: record.expires_at,
            };
            match provider.revoke(&grant).await {
                Ok(()) => revoked += 1,
                Err(e) => {
                    tracing::warn!(credential = %grant.id, error = %e, "revocación en el proveedor");
                    first_error.get_or_insert(e);
                }
            }
        }
        match first_error {
            Some(e) => Err(e.into()),
            None => Ok(revoked),
        }
    }
}
