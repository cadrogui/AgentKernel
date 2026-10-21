//! Experimentos A/B por rol (E13-S2, ADR-0073): lectura de lo que registró el worker y el
//! análisis de `ak_ledger::experiments` (sin LLM). Decidir activar un brazo es un PR humano en
//! `roles/`; acá solo se lee.

use ak_ledger::experiments::{
    self, Analysis, ArmStats, Comparison, Decision, Interval, MIN_ISSUES_CEILING, MIN_ISSUES_FLOOR,
    Params, Verdict,
};
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::ApiState;
use crate::auth::CanRead;
use crate::error::{ApiError, ErrorBody};

/// Un experimento con corridas registradas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentSummary {
    pub experiment: String,
    pub role: String,
    pub arms: Vec<String>,
    pub runs: i64,
    pub first_run: DateTime<Utc>,
    pub last_run: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentList {
    pub items: Vec<ExperimentSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, ToSchema)]
#[schema(as = ExperimentInterval)]
pub struct IntervalDto {
    pub low: f64,
    pub high: f64,
}

impl From<Interval> for IntervalDto {
    fn from(i: Interval) -> Self {
        Self {
            low: i.low,
            high: i.high,
        }
    }
}

/// Cifras de un brazo sobre sus issues cerrados (`done`, `blocked`, `failed`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentArm {
    pub arm: String,
    pub settled_issues: u64,
    /// Issues todavía abiertos: no cuentan (su costo no está completo).
    pub pending_issues: u64,
    pub delivered_issues: u64,
    pub success_rate: Option<f64>,
    /// Wilson del 95%.
    pub success_interval: Option<IntervalDto>,
    pub weighted_tokens: u64,
    pub weighted_tokens_per_delivered_issue: Option<u64>,
    pub cache_hit_ratio: Option<f64>,
    pub runs: u64,
    /// `l0_hash` con que corrió el brazo: distinto del de `control` = parte el cache del rol.
    pub l0_hashes: Vec<String>,
}

impl From<ArmStats> for ExperimentArm {
    fn from(a: ArmStats) -> Self {
        Self {
            arm: a.arm,
            settled_issues: a.settled_issues,
            pending_issues: a.pending_issues,
            delivered_issues: a.delivered_issues,
            success_rate: a.success_rate,
            success_interval: a.success_interval.map(Into::into),
            weighted_tokens: a.weighted_tokens,
            weighted_tokens_per_delivered_issue: a.weighted_tokens_per_delivered_issue,
            cache_hit_ratio: a.cache_hit_ratio,
            runs: a.runs,
            l0_hashes: a.l0_hashes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentVerdict {
    InsufficientSample,
    Better,
    Worse,
    NoDifference,
}

impl From<Verdict> for ExperimentVerdict {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::InsufficientSample => Self::InsufficientSample,
            Verdict::Better => Self::Better,
            Verdict::Worse => Self::Worse,
            Verdict::NoDifference => Self::NoDifference,
        }
    }
}

/// Un brazo contra `control`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentComparison {
    pub arm: String,
    pub verdict: ExperimentVerdict,
    /// Éxito del brazo menos el de control (Newcombe, 95%).
    pub success_diff: Option<IntervalDto>,
    /// Tokens por issue entregado del brazo / los de control (bootstrap, 95%).
    pub cost_ratio: Option<IntervalDto>,
}

impl From<Comparison> for ExperimentComparison {
    fn from(c: Comparison) -> Self {
        Self {
            arm: c.arm,
            verdict: c.verdict.into(),
            success_diff: c.success_diff.map(Into::into),
            cost_ratio: c.cost_ratio.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentAction {
    /// Ningún brazo mejora con confianza: la palanca queda apagada.
    KeepControl,
    /// Activar el brazo `arm` por PR en `roles/`.
    Enable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentDecision {
    pub action: ExperimentAction,
    pub arm: Option<String>,
}

impl From<Decision> for ExperimentDecision {
    fn from(d: Decision) -> Self {
        match d {
            Decision::KeepControl => Self {
                action: ExperimentAction::KeepControl,
                arm: None,
            },
            Decision::Enable { arm } => Self {
                action: ExperimentAction::Enable,
                arm: Some(arm),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct ExperimentAnalysis {
    pub experiment: String,
    pub since: Option<DateTime<Utc>>,
    pub until: DateTime<Utc>,
    pub min_issues_per_arm: u32,
    pub success_margin: f64,
    pub cost_margin: f64,
    pub arms: Vec<ExperimentArm>,
    /// Issues que corrieron con más de un brazo o también fuera del experimento.
    pub excluded_mixed_issues: u64,
    pub comparisons: Vec<ExperimentComparison>,
    pub decision: ExperimentDecision,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AnalysisParams {
    /// Solo issues cuya primera corrida del experimento empezó desde esta fecha.
    pub since: Option<DateTime<Utc>>,
    /// Issues cerrados por brazo antes de comparar (10..=10000, por defecto 100).
    pub min_issues: Option<u32>,
}

#[utoipa::path(
    get, path = "/v1/experiments", tag = "experiments",
    responses(
        (status = 200, body = ExperimentList),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_experiments(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
) -> Result<Json<ExperimentList>, ApiError> {
    let mut conn = state.pool.acquire().await?;
    let items = ak_store::experiments::list(&mut conn, who.tenant)
        .await?
        .into_iter()
        .map(|s| ExperimentSummary {
            experiment: s.experiment,
            role: s.role,
            arms: s.arms,
            runs: s.runs,
            first_run: s.first_run,
            last_run: s.last_run,
        })
        .collect();
    Ok(Json(ExperimentList { items }))
}

#[utoipa::path(
    get, path = "/v1/experiments/{id}", tag = "experiments",
    params(("id" = String, Path, description = "Id del experimento"), AnalysisParams),
    responses(
        (status = 200, body = ExperimentAnalysis),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_experiment(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    params: Result<Query<AnalysisParams>, QueryRejection>,
) -> Result<Json<ExperimentAnalysis>, ApiError> {
    let params = params
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    if !ak_domain::experiment::valid_name(&id) {
        return Err(ApiError::BadRequest(
            "id de experimento inválido: [a-z0-9_-], empieza con letra".to_owned(),
        ));
    }
    let mut p = Params::default();
    if let Some(n) = params.min_issues {
        if !(MIN_ISSUES_FLOOR..=MIN_ISSUES_CEILING).contains(&n) {
            return Err(ApiError::BadRequest(format!(
                "min_issues tiene que estar entre {MIN_ISSUES_FLOOR} y {MIN_ISSUES_CEILING}"
            )));
        }
        p.min_issues_per_arm = n;
    }
    let until = Utc::now();
    let mut conn = state.pool.acquire().await?;
    let facts =
        ak_store::experiments::issue_facts(&mut conn, who.tenant, &id, params.since, until).await?;
    if facts.is_empty() {
        return Err(ApiError::NotFound(format!(
            "el experimento {id} con issues en la ventana"
        )));
    }
    let Analysis {
        experiment,
        params: p,
        arms,
        excluded_mixed_issues,
        comparisons,
        decision,
    } = experiments::analyze(&id, &facts, p);
    Ok(Json(ExperimentAnalysis {
        experiment,
        since: params.since,
        until,
        min_issues_per_arm: p.min_issues_per_arm,
        success_margin: p.success_margin,
        cost_margin: p.cost_margin,
        arms: arms.into_iter().map(Into::into).collect(),
        excluded_mixed_issues,
        comparisons: comparisons.into_iter().map(Into::into).collect(),
        decision: decision.into(),
    }))
}
