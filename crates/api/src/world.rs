//! Modelo del mundo (E12-S5, ADR-0067): consultas de solo lectura sobre la proyección que
//! mantiene el consumidor `worldmodel`. Todo hecho viene con su procedencia (`event_id`, `seq`,
//! `via`): `via = world.asserted` es lo que afirmó un agente; el resto lo observó la plataforma.

use ak_domain::world::{NodeKind, NodeRef, Rel};
use ak_store::worldmodel::{self, Edge, Node, Provenance};
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::ApiState;
use crate::auth::CanRead;
use crate::error::{ApiError, ErrorBody};

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 100;
/// El mismo tope que el CHECK de `world_nodes.key`.
const MAX_KEY_LEN: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = WorldNodeKind)]
pub enum NodeKindDto {
    Service,
    Repo,
    Env,
    Deploy,
    Incident,
    Decision,
    Procedure,
}

impl From<NodeKindDto> for NodeKind {
    fn from(kind: NodeKindDto) -> Self {
        match kind {
            NodeKindDto::Service => Self::Service,
            NodeKindDto::Repo => Self::Repo,
            NodeKindDto::Env => Self::Env,
            NodeKindDto::Deploy => Self::Deploy,
            NodeKindDto::Incident => Self::Incident,
            NodeKindDto::Decision => Self::Decision,
            NodeKindDto::Procedure => Self::Procedure,
        }
    }
}

impl From<NodeKind> for NodeKindDto {
    fn from(kind: NodeKind) -> Self {
        match kind {
            NodeKind::Service => Self::Service,
            NodeKind::Repo => Self::Repo,
            NodeKind::Env => Self::Env,
            NodeKind::Deploy => Self::Deploy,
            NodeKind::Incident => Self::Incident,
            NodeKind::Decision => Self::Decision,
            NodeKind::Procedure => Self::Procedure,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = WorldRel)]
pub enum RelDto {
    Of,
    In,
    RunsIn,
    Affects,
    DeploysTo,
    DependsOn,
    BuiltFrom,
    About,
    AppliesTo,
}

impl From<Rel> for RelDto {
    fn from(rel: Rel) -> Self {
        match rel {
            Rel::Of => Self::Of,
            Rel::In => Self::In,
            Rel::RunsIn => Self::RunsIn,
            Rel::Affects => Self::Affects,
            Rel::DeploysTo => Self::DeploysTo,
            Rel::DependsOn => Self::DependsOn,
            Rel::BuiltFrom => Self::BuiltFrom,
            Rel::About => Self::About,
            Rel::AppliesTo => Self::AppliesTo,
        }
    }
}

/// De qué evento del log sale un hecho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = WorldProvenance)]
pub struct ProvenanceDto {
    pub event_id: Uuid,
    pub seq: i64,
    pub occurred_at: DateTime<Utc>,
    /// Kind del evento: `world.asserted` = lo afirmó un agente; otro = lo observó la plataforma.
    pub via: String,
}

impl From<Provenance> for ProvenanceDto {
    fn from(p: Provenance) -> Self {
        Self {
            event_id: p.event_id.as_uuid(),
            seq: p.seq,
            occurred_at: p.occurred_at,
            via: p.via,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WorldNodeRef {
    pub kind: NodeKindDto,
    pub key: String,
}

impl From<NodeRef> for WorldNodeRef {
    fn from(n: NodeRef) -> Self {
        Self {
            kind: n.kind.into(),
            key: n.key,
        }
    }
}

/// Un nodo del grafo. `attrs` depende del tipo (p. ej. un deploy: `service`, `env`, `outcome`,
/// revisiones, `run_id`); nunca lleva texto libre de terceros.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WorldNode {
    pub kind: NodeKindDto,
    pub key: String,
    #[schema(value_type = Object)]
    pub attrs: serde_json::Value,
    pub provenance: ProvenanceDto,
}

impl From<Node> for WorldNode {
    fn from(n: Node) -> Self {
        Self {
            kind: n.node.kind.into(),
            key: n.node.key,
            attrs: n.attrs,
            provenance: n.provenance.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct WorldEdge {
    pub from: WorldNodeRef,
    pub rel: RelDto,
    pub to: WorldNodeRef,
    pub provenance: ProvenanceDto,
}

impl From<Edge> for WorldEdge {
    fn from(e: Edge) -> Self {
        Self {
            from: e.from.into(),
            rel: e.rel.into(),
            to: e.to.into(),
            provenance: e.provenance.into(),
        }
    }
}

/// Un nodo y sus aristas (salientes y entrantes), de la más nueva a la más vieja.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Neighborhood {
    pub node: WorldNode,
    pub edges: Vec<WorldEdge>,
    /// Hay más aristas que `limit`.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct WorldNodeList {
    pub items: Vec<WorldNode>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct NeighborhoodParams {
    pub kind: NodeKindDto,
    /// Clave del nodo (p. ej. `acme/api`, `prod`, `alertmanager:<fingerprint>`).
    pub key: String,
    /// Máximo de aristas (1..=100, por defecto 50).
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Firing,
    Resolved,
}

#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct IncidentParams {
    /// Sin filtro: abiertos y resueltos.
    pub state: Option<IncidentState>,
    /// Máximo de incidentes (1..=100, por defecto 50).
    pub limit: Option<i64>,
}

fn limit(value: Option<i64>) -> Result<i64, ApiError> {
    match value {
        None => Ok(DEFAULT_LIMIT),
        Some(n) if (1..=MAX_LIMIT).contains(&n) => Ok(n),
        Some(_) => Err(ApiError::BadRequest(format!(
            "limit tiene que estar entre 1 y {MAX_LIMIT}"
        ))),
    }
}

fn key(value: &str) -> Result<&str, ApiError> {
    if value.is_empty() || value.len() > MAX_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "la clave tiene que tener entre 1 y {MAX_KEY_LEN} bytes"
        )));
    }
    Ok(value)
}

#[utoipa::path(
    get, path = "/v1/world/neighborhood", tag = "world",
    params(NeighborhoodParams),
    responses(
        (status = 200, body = Neighborhood),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_neighborhood(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    params: Result<Query<NeighborhoodParams>, QueryRejection>,
) -> Result<Json<Neighborhood>, ApiError> {
    let params = params
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = limit(params.limit)?;
    let node = NodeRef::new(params.kind.into(), key(&params.key)?);
    let mut conn = state.pool.acquire().await?;
    let found = worldmodel::get_node(&mut conn, who.tenant, &node)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!("el nodo {} {}", node.kind.as_str(), node.key))
        })?;
    let mut edges = worldmodel::edges_of(&mut conn, who.tenant, &node, &[], limit + 1).await?;
    let truncated = edges.len() > usize::try_from(limit).unwrap_or(usize::MAX);
    edges.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(Json(Neighborhood {
        node: found.into(),
        edges: edges.into_iter().map(Into::into).collect(),
        truncated,
    }))
}

#[utoipa::path(
    get, path = "/v1/world/services/{name}/last-healthy-deploy", tag = "world",
    params(("name" = String, Path, description = "Servicio (nombre del deployment)")),
    responses(
        (status = 200, body = WorldNode),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_last_healthy_deploy(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<WorldNode>, ApiError> {
    let name = key(&name)?;
    let mut conn = state.pool.acquire().await?;
    worldmodel::last_healthy_deploy(&mut conn, who.tenant, name)
        .await?
        .map(|n| Json(n.into()))
        .ok_or_else(|| ApiError::NotFound(format!("un deploy sano del servicio {name}")))
}

#[utoipa::path(
    get, path = "/v1/world/services/{name}/incidents", tag = "world",
    params(("name" = String, Path, description = "Servicio"), IncidentParams),
    responses(
        (status = 200, body = WorldNodeList),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_service_incidents(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(name): Path<String>,
    params: Result<Query<IncidentParams>, QueryRejection>,
) -> Result<Json<WorldNodeList>, ApiError> {
    let params = params
        .map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let limit = limit(params.limit)?;
    let name = key(&name)?;
    let state_filter = params.state.map(|s| match s {
        IncidentState::Firing => "firing",
        IncidentState::Resolved => "resolved",
    });
    let mut conn = state.pool.acquire().await?;
    let items = worldmodel::of_service(
        &mut conn,
        who.tenant,
        NodeKind::Incident,
        name,
        state_filter,
        limit,
    )
    .await?;
    Ok(Json(WorldNodeList {
        items: items.into_iter().map(Into::into).collect(),
    }))
}
