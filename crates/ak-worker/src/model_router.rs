//! Router de modelos en el worker (E11-S2, ADR-0072): carga y valida la tabla, junta los hechos
//! en SQL y deja la decisión a `ak_domain::model_routing::decide` (pura, sin LLM).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use ak_domain::RunId;
use ak_domain::model_routing::{
    Ineligibility, ModelRoutingTable, NoEligibleProfile, ProfileOption, RouteCandidate,
    RouteDecision, RouteInputs, SuccessStats, Tier, consecutive_failures, decide, model_covers,
};
use ak_drivers::Role;
use ak_ledger::PriceTable;
use ak_store::issues::IssueRecord;
use ak_store::model_routing as store;
use ak_store::{StoreError, events};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use crate::WorkerError;

/// Tabla cargada y roles enrutados (validados al arrancar).
#[derive(Debug)]
pub struct ModelRouter {
    table: ModelRoutingTable,
    /// Primeros 16 hex del sha256 del archivo.
    digest: String,
    routed: BTreeSet<String>,
}

/// Resultado de enrutar una corrida: la decisión o, sin perfil elegible, el motivo.
pub enum Routed {
    Chosen(RouteDecision),
    Unavailable(NoEligibleProfile),
    /// Los perfiles del rol de esta corrida (p. ej. los de un brazo de un experimento, E13-S2)
    /// no resuelven los tres tiers de la tabla.
    Unresolved(String),
}

/// Resultado de validar el perfil del plan de reintento (`handoff.retry.profile`) contra
/// retiros y tabla de precios (RH-28, ADR-0072).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryProfileCheck {
    Eligible,
    Ineligible { model: String, why: Ineligibility },
}

fn profile_options(role: &Role) -> Vec<ProfileOption> {
    role.profiles
        .iter()
        .map(|p| ProfileOption {
            name: p.spec().name.clone(),
            model: p.spec().model.clone(),
            failover_api: p.spec().is_failover_api(),
        })
        .collect()
}

impl ModelRouter {
    /// Falla si la tabla es inválida, si un modelo de `[tiers]` no tiene precio o si un rol
    /// enrutado no resuelve sus tres tiers a perfiles (ADR-0072 §3).
    pub fn load(
        path: &Path,
        roles: &BTreeMap<String, Arc<Role>>,
        prices: &PriceTable,
    ) -> Result<Self, WorkerError> {
        let err = |message: String| WorkerError::ModelRouting {
            path: path.display().to_string(),
            message,
        };
        let src = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
        let table: ModelRoutingTable = toml::from_str(&src).map_err(|e| err(e.to_string()))?;
        table.validate().map_err(|e| err(e.to_string()))?;
        for tier in Tier::ALL {
            let model = table.tiers.get(tier);
            if prices.model(model).is_err() {
                return Err(err(format!(
                    "tiers.{}: el modelo {model:?} no tiene precio en la tabla de precios",
                    tier.as_str()
                )));
            }
        }
        let mut routed = BTreeSet::new();
        for name in table.roles.keys() {
            let Some(role) = roles.get(name) else {
                tracing::warn!(role = %name, "router de modelos: la tabla lista un rol que este worker no carga");
                continue;
            };
            let resolved = table
                .resolve_profiles(name, &profile_options(role))
                .map_err(|e| err(e.to_string()))?;
            tracing::info!(role = %name, small = %resolved[0], medium = %resolved[1], large = %resolved[2], "router de modelos: perfiles por tier");
            routed.insert(name.clone());
        }
        let digest = hex::encode(Sha256::digest(src.as_bytes()))[..16].to_owned();
        Ok(Self {
            table,
            digest,
            routed,
        })
    }

    /// Si el rol se enruta, sus perfiles tienen que resolver los tres tiers (sirve para las
    /// variantes de los brazos de un experimento, que no se validan en [`Self::load`]).
    pub fn check_role(&self, role: &Role) -> Result<(), String> {
        if !self.routes(&role.name) {
            return Ok(());
        }
        self.table
            .resolve_profiles(&role.name, &profile_options(role))
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Solo los roles listados y cargados se enrutan.
    pub fn routes(&self, role: &str) -> bool {
        self.routed.contains(role)
    }

    /// Decide el perfil de la corrida con los hechos de la base. Los tiers se resuelven con los
    /// perfiles de `role`, el de ESTA corrida (puede ser el de un brazo de un experimento, que
    /// pisa `profiles`), no con el rol cargado al arrancar.
    pub async fn route(
        &self,
        conn: &mut PgConnection,
        role: &Role,
        issue: &IssueRecord,
        run_id: RunId,
        prices: &PriceTable,
        now: DateTime<Utc>,
    ) -> Result<Routed, WorkerError> {
        let profiles = match self
            .table
            .resolve_profiles(&role.name, &profile_options(role))
        {
            Ok(profiles) => profiles,
            Err(e) => return Ok(Routed::Unresolved(e.to_string())),
        };
        let origin_kind = match issue.created_from_event {
            Some(id) => events::get(conn, id)
                .await?
                .map(|stored| stored.event.kind.as_str().to_owned()),
            None => None,
        };
        let task = self.table.task_for(&role.name, origin_kind.as_deref());
        let base_tier = self.table.base_tier(&role.name, task);
        let failures = consecutive_failures(
            store::failure_traces(conn, issue.id, issue.breaker_reset_at).await?,
        );
        let remaining_budget = ak_ledger::budgets::remaining_for_run(conn, run_id, now)
            .await
            .map_err(|e| StoreError::Corrupt {
                column: "budgets",
                value: e.to_string(),
            })?;
        let retired = store::retired_models(conn, now.date_naive()).await?;
        let limits = &self.table.router;
        let mut candidates = Vec::with_capacity(3);
        for name in &profiles {
            let model = role
                .profile(name)
                .map(|p| p.spec().model.clone())
                .unwrap_or_default();
            let (samples, successes) = store::profile_success(
                conn,
                issue.tenant_id,
                &role.name,
                name,
                limits.success_window,
            )
            .await?;
            candidates.push(RouteCandidate {
                profile: name.clone(),
                ineligible: ineligibility(&model, prices, &retired),
                model,
                success: Some(SuccessStats { samples, successes }),
                estimate_weighted: store::profile_estimate(conn, issue.tenant_id, &role.name, name)
                    .await?,
            });
        }
        let inputs = RouteInputs {
            limits,
            task,
            base_tier,
            risk_floor: self.table.risk_floor(issue.risk_class),
            failures,
            remaining_budget,
            candidates: [&candidates[0], &candidates[1], &candidates[2]],
        };
        Ok(match decide(&inputs) {
            Ok(decision) => Routed::Chosen(decision),
            Err(none) => Routed::Unavailable(none),
        })
    }

    /// `runs.profile` de una corrida enrutada (ADR-0072 §6).
    pub fn record(&self, d: &RouteDecision) -> Value {
        json!({
            "name": d.profile,
            "model": d.model,
            "reason": d.reason.as_str(),
            "router": {
                "task": d.task.as_str(),
                "tier": d.tier.as_str(),
                "base_tier": d.base_tier.as_str(),
                "failures": d.failures,
                "table": self.digest,
            },
        })
    }

    /// `runs.profile` de una corrida cuyos perfiles no resuelven los tiers de la tabla.
    pub fn record_unresolved(&self, fallback: &str, message: &str) -> Value {
        json!({
            "name": fallback,
            "reason": "model_unavailable",
            "router": {"unresolved": message, "table": self.digest},
        })
    }

    /// Comprueba que el perfil pedido por el plan de reintento (`handoff.retry.profile`) no use
    /// un modelo retirado ni sin precio (RH-28, ADR-0072).
    pub async fn check_retry_profile(
        &self,
        conn: &mut PgConnection,
        role: &Role,
        profile: &str,
        prices: &PriceTable,
        now: DateTime<Utc>,
    ) -> Result<RetryProfileCheck, WorkerError> {
        let model = role
            .profile(profile)
            .map(|p| p.spec().model.clone())
            .unwrap_or_default();
        let retired = store::retired_models(conn, now.date_naive()).await?;
        Ok(match ineligibility(&model, prices, &retired) {
            None => RetryProfileCheck::Eligible,
            Some(why) => RetryProfileCheck::Ineligible { model, why },
        })
    }

    /// `runs.profile` de una corrida cuyo perfil del plan de reintento no es elegible (retirado
    /// o sin precio, RH-28).
    pub fn record_retry_unavailable(
        &self,
        profile: &str,
        model: &str,
        why: Ineligibility,
    ) -> Value {
        json!({
            "name": profile,
            "model": model,
            "reason": "model_unavailable",
            "router": {
                "retry_profile": profile,
                "why": why.as_str(),
                "table": self.digest,
            },
        })
    }

    /// `runs.profile` de una corrida que no se lanza por falta de perfil elegible.
    pub fn record_unavailable(&self, fallback: &str, none: &NoEligibleProfile) -> Value {
        let tried: Vec<Value> = none
            .tried
            .iter()
            .map(|(tier, profile, why)| {
                json!({"tier": tier.as_str(), "profile": profile, "why": why.as_str()})
            })
            .collect();
        json!({
            "name": fallback,
            "reason": "model_unavailable",
            "router": {"tried": tried, "table": self.digest},
        })
    }
}

fn ineligibility(
    model: &str,
    prices: &PriceTable,
    retired: &BTreeSet<String>,
) -> Option<Ineligibility> {
    if retired
        .iter()
        .any(|r| model_covers(r, model) || model_covers(model, r))
    {
        Some(Ineligibility::Retired)
    } else if prices.model(model).is_err() {
        Some(Ineligibility::Unpriced)
    } else {
        None
    }
}
