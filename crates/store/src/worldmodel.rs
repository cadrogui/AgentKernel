//! Modelo del mundo (E12-S5, ADR-0067): tablas `world_nodes` y `world_edges`, una proyección del
//! log que escribe solo el consumidor `worldmodel` (`ak-worldmodel`). Todo lo que se guarda sale
//! del evento: el resultado no depende del orden de entrega y se puede reconstruir desde cero.
//!
//! - Un nodo guarda los atributos del evento de mayor `seq` que lo nombró.
//! - Una arista guarda la primera evidencia (menor `seq`).

use ak_domain::world::{EdgeWrite, NodeKind, NodeRef, NodeWrite, Rel};
use ak_domain::{EventId, TenantId};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgConnection, Row};

use crate::StoreError;

/// De qué evento sale un hecho.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Provenance {
    pub event_id: EventId,
    pub seq: i64,
    pub occurred_at: DateTime<Utc>,
    /// Kind del evento (`deploy.healthy`, `world.asserted`...): dice si el hecho lo observó la
    /// plataforma o lo afirmó un agente.
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Node {
    #[serde(flatten)]
    pub node: NodeRef,
    pub attrs: serde_json::Value,
    #[serde(flatten)]
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Edge {
    pub from: NodeRef,
    pub rel: Rel,
    pub to: NodeRef,
    #[serde(flatten)]
    pub provenance: Provenance,
}

/// Alcance de un tope por cantidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope<'a> {
    /// Todos los nodos del tipo en el tenant.
    Tenant,
    /// Los nodos del tipo con `attrs.service` igual (o sin servicio, con `None`).
    Service(Option<&'a str>),
    /// Los nodos del tipo con `attrs.role` igual.
    Role(&'a str),
}

/// Serializa a quien escribe la proyección de un tenant (consumidor y reconstrucción) hasta el
/// fin de la transacción.
pub async fn lock_tenant(conn: &mut PgConnection, tenant: TenantId) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('worldmodel'), hashtext($1::uuid::text))")
        .bind(tenant.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

pub async fn node_exists(
    conn: &mut PgConnection,
    tenant: TenantId,
    node: &NodeRef,
) -> Result<bool, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM world_nodes
         WHERE tenant_id = $1 AND kind = $2::world_node_kind AND key = $3)",
    )
    .bind(tenant.as_uuid())
    .bind(node.kind.as_str())
    .bind(&node.key)
    .fetch_one(conn)
    .await?)
}

pub async fn count_kind(
    conn: &mut PgConnection,
    tenant: TenantId,
    kind: NodeKind,
) -> Result<i64, StoreError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM world_nodes WHERE tenant_id = $1 AND kind = $2::world_node_kind",
    )
    .bind(tenant.as_uuid())
    .bind(kind.as_str())
    .fetch_one(conn)
    .await?)
}

/// Crea el nodo o, si el evento es posterior al guardado, reemplaza sus atributos y procedencia.
pub async fn upsert_node(
    conn: &mut PgConnection,
    tenant: TenantId,
    write: &NodeWrite,
    from: &Provenance,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO world_nodes (tenant_id, kind, key, attrs, event_id, seq, occurred_at, via)
         VALUES ($1, $2::world_node_kind, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant_id, kind, key) DO UPDATE SET
             attrs = EXCLUDED.attrs, event_id = EXCLUDED.event_id, seq = EXCLUDED.seq,
             occurred_at = EXCLUDED.occurred_at, via = EXCLUDED.via
         WHERE world_nodes.seq < EXCLUDED.seq",
    )
    .bind(tenant.as_uuid())
    .bind(write.node.kind.as_str())
    .bind(&write.node.key)
    .bind(serde_json::Value::Object(write.attrs.clone()))
    .bind(from.event_id.as_uuid())
    .bind(from.seq)
    .bind(from.occurred_at)
    .bind(&from.via)
    .execute(conn)
    .await?;
    Ok(())
}

/// Crea la arista o, si este evento es anterior a su evidencia, la reemplaza por este.
pub async fn upsert_edge(
    conn: &mut PgConnection,
    tenant: TenantId,
    write: &EdgeWrite,
    from: &Provenance,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO world_edges (tenant_id, from_kind, from_key, rel, to_kind, to_key,
                                  event_id, seq, occurred_at, via)
         VALUES ($1, $2::world_node_kind, $3, $4::world_rel, $5::world_node_kind, $6,
                 $7, $8, $9, $10)
         ON CONFLICT (tenant_id, from_kind, from_key, rel, to_kind, to_key) DO UPDATE SET
             event_id = EXCLUDED.event_id, seq = EXCLUDED.seq,
             occurred_at = EXCLUDED.occurred_at, via = EXCLUDED.via
         WHERE world_edges.seq > EXCLUDED.seq",
    )
    .bind(tenant.as_uuid())
    .bind(write.from.kind.as_str())
    .bind(&write.from.key)
    .bind(write.rel.as_str())
    .bind(write.to.kind.as_str())
    .bind(&write.to.key)
    .bind(from.event_id.as_uuid())
    .bind(from.seq)
    .bind(from.occurred_at)
    .bind(&from.via)
    .execute(conn)
    .await?;
    Ok(())
}

/// Deja solo los `keep` nodos más nuevos (por `seq`) del tipo en el alcance y borra los demás
/// con sus aristas. Devuelve cuántos nodos borró.
pub async fn prune(
    conn: &mut PgConnection,
    tenant: TenantId,
    kind: NodeKind,
    scope: Scope<'_>,
    keep: i64,
) -> Result<u64, StoreError> {
    let keep = keep.max(0);
    let doomed: Vec<String> = match scope {
        Scope::Tenant => {
            sqlx::query_scalar(
                "SELECT key FROM world_nodes
                 WHERE tenant_id = $1 AND kind = $2::world_node_kind
                 ORDER BY seq DESC, key DESC
                 OFFSET $3",
            )
            .bind(tenant.as_uuid())
            .bind(kind.as_str())
            .bind(keep)
            .fetch_all(&mut *conn)
            .await?
        }
        Scope::Service(service) => {
            sqlx::query_scalar(
                "SELECT key FROM world_nodes
                 WHERE tenant_id = $1 AND kind = $2::world_node_kind
                   AND attrs->>'service' IS NOT DISTINCT FROM $3
                 ORDER BY seq DESC, key DESC
                 OFFSET $4",
            )
            .bind(tenant.as_uuid())
            .bind(kind.as_str())
            .bind(service)
            .bind(keep)
            .fetch_all(&mut *conn)
            .await?
        }
        Scope::Role(role) => {
            sqlx::query_scalar(
                "SELECT key FROM world_nodes
                 WHERE tenant_id = $1 AND kind = $2::world_node_kind
                   AND attrs->>'role' = $3
                 ORDER BY seq DESC, key DESC
                 OFFSET $4",
            )
            .bind(tenant.as_uuid())
            .bind(kind.as_str())
            .bind(role)
            .bind(keep)
            .fetch_all(&mut *conn)
            .await?
        }
    };
    if doomed.is_empty() {
        return Ok(0);
    }
    sqlx::query(
        "DELETE FROM world_edges WHERE tenant_id = $1 AND (
             (from_kind = $2::world_node_kind AND from_key = ANY($3))
             OR (to_kind = $2::world_node_kind AND to_key = ANY($3)))",
    )
    .bind(tenant.as_uuid())
    .bind(kind.as_str())
    .bind(&doomed)
    .execute(&mut *conn)
    .await?;
    let deleted = sqlx::query(
        "DELETE FROM world_nodes
         WHERE tenant_id = $1 AND kind = $2::world_node_kind AND key = ANY($3)",
    )
    .bind(tenant.as_uuid())
    .bind(kind.as_str())
    .bind(&doomed)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(deleted)
}

/// Borra la proyección del tenant (para reconstruirla). Lo llama solo la reconstrucción, con el
/// lock del tenant tomado.
pub async fn reset(conn: &mut PgConnection, tenant: TenantId) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM world_edges WHERE tenant_id = $1")
        .bind(tenant.as_uuid())
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM world_nodes WHERE tenant_id = $1")
        .bind(tenant.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

const NODE_COLUMNS: &str = "kind::text AS kind, key, attrs, event_id, seq, occurred_at, via";
const EDGE_COLUMNS: &str = "from_kind::text AS from_kind, from_key, rel::text AS rel, \
     to_kind::text AS to_kind, to_key, event_id, seq, occurred_at, via";

fn parse_kind(value: &str) -> Result<NodeKind, StoreError> {
    NodeKind::parse(value).ok_or_else(|| StoreError::Corrupt {
        column: "world_node_kind",
        value: value.to_owned(),
    })
}

fn provenance(row: &sqlx::postgres::PgRow) -> Result<Provenance, StoreError> {
    Ok(Provenance {
        event_id: EventId::from_uuid(row.try_get("event_id")?),
        seq: row.try_get("seq")?,
        occurred_at: row.try_get("occurred_at")?,
        via: row.try_get("via")?,
    })
}

fn decode_node(row: &sqlx::postgres::PgRow) -> Result<Node, StoreError> {
    Ok(Node {
        node: NodeRef::new(
            parse_kind(row.try_get("kind")?)?,
            row.try_get::<String, _>("key")?,
        ),
        attrs: row.try_get("attrs")?,
        provenance: provenance(row)?,
    })
}

fn decode_edge(row: &sqlx::postgres::PgRow) -> Result<Edge, StoreError> {
    let rel: String = row.try_get("rel")?;
    Ok(Edge {
        from: NodeRef::new(
            parse_kind(row.try_get("from_kind")?)?,
            row.try_get::<String, _>("from_key")?,
        ),
        rel: Rel::parse(&rel).ok_or(StoreError::Corrupt {
            column: "world_rel",
            value: rel.clone(),
        })?,
        to: NodeRef::new(
            parse_kind(row.try_get("to_kind")?)?,
            row.try_get::<String, _>("to_key")?,
        ),
        provenance: provenance(row)?,
    })
}

/// Toda la proyección del tenant, en orden canónico (para el digest).
pub async fn dump(
    conn: &mut PgConnection,
    tenant: TenantId,
) -> Result<(Vec<Node>, Vec<Edge>), StoreError> {
    let nodes = sqlx::query(&format!(
        "SELECT {NODE_COLUMNS} FROM world_nodes WHERE tenant_id = $1"
    ))
    .bind(tenant.as_uuid())
    .fetch_all(&mut *conn)
    .await?;
    let mut nodes = nodes
        .iter()
        .map(decode_node)
        .collect::<Result<Vec<_>, _>>()?;
    nodes.sort_by(|a, b| a.node.cmp(&b.node));
    let edges = sqlx::query(&format!(
        "SELECT {EDGE_COLUMNS} FROM world_edges WHERE tenant_id = $1"
    ))
    .bind(tenant.as_uuid())
    .fetch_all(conn)
    .await?;
    let mut edges = edges
        .iter()
        .map(decode_edge)
        .collect::<Result<Vec<_>, _>>()?;
    edges.sort_by(|a, b| (&a.from, a.rel, &a.to).cmp(&(&b.from, b.rel, &b.to)));
    Ok((nodes, edges))
}

pub async fn get_node(
    conn: &mut PgConnection,
    tenant: TenantId,
    node: &NodeRef,
) -> Result<Option<Node>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {NODE_COLUMNS} FROM world_nodes
         WHERE tenant_id = $1 AND kind = $2::world_node_kind AND key = $3"
    ))
    .bind(tenant.as_uuid())
    .bind(node.kind.as_str())
    .bind(&node.key)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_node).transpose()
}

/// Aristas que salen o llegan al nodo, salvo las de `except`, de la más nueva a la más vieja,
/// hasta `limit`.
pub async fn edges_of(
    conn: &mut PgConnection,
    tenant: TenantId,
    node: &NodeRef,
    except: &[Rel],
    limit: i64,
) -> Result<Vec<Edge>, StoreError> {
    let except: Vec<&str> = except.iter().map(|r| r.as_str()).collect();
    let rows = sqlx::query(&format!(
        "SELECT {EDGE_COLUMNS} FROM world_edges
         WHERE tenant_id = $1 AND (
             (from_kind = $2::world_node_kind AND from_key = $3)
             OR (to_kind = $2::world_node_kind AND to_key = $3))
           AND rel::text <> ALL($5)
         ORDER BY seq DESC, rel, from_key, to_key
         LIMIT $4"
    ))
    .bind(tenant.as_uuid())
    .bind(node.kind.as_str())
    .bind(&node.key)
    .bind(limit)
    .bind(&except)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_edge).collect()
}

/// Último deploy sano del servicio, por orden del log (índice `world_nodes_healthy_deploys`).
pub async fn last_healthy_deploy(
    conn: &mut PgConnection,
    tenant: TenantId,
    service: &str,
) -> Result<Option<Node>, StoreError> {
    let row = sqlx::query(&format!(
        "SELECT {NODE_COLUMNS} FROM world_nodes
         WHERE tenant_id = $1 AND kind = 'deploy' AND attrs->>'outcome' = 'healthy'
           AND attrs->>'service' = $2
         ORDER BY seq DESC
         LIMIT 1"
    ))
    .bind(tenant.as_uuid())
    .bind(service)
    .fetch_optional(conn)
    .await?;
    row.as_ref().map(decode_node).transpose()
}

/// Nodos de `kind` del servicio (deploys o incidentes), del más nuevo al más viejo. Con
/// `state`, solo los que tienen `attrs.state` igual.
pub async fn of_service(
    conn: &mut PgConnection,
    tenant: TenantId,
    kind: NodeKind,
    service: &str,
    state: Option<&str>,
    limit: i64,
) -> Result<Vec<Node>, StoreError> {
    let rows = sqlx::query(&format!(
        "SELECT {NODE_COLUMNS} FROM world_nodes
         WHERE tenant_id = $1 AND kind = $2::world_node_kind AND attrs->>'service' = $3
           AND ($4::text IS NULL OR attrs->>'state' = $4)
         ORDER BY seq DESC
         LIMIT $5"
    ))
    .bind(tenant.as_uuid())
    .bind(kind.as_str())
    .bind(service)
    .bind(state)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode_node).collect()
}

/// Eventos de `kinds` del tenant con `seq > after_seq`, en orden del log (para reconstruir).
pub async fn events_after(
    conn: &mut PgConnection,
    tenant: TenantId,
    kinds: &[&str],
    after_seq: i64,
    limit: i64,
) -> Result<Vec<crate::events::StoredEvent>, StoreError> {
    let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
    let rows = sqlx::query(&format!(
        "{} WHERE tenant_id = $1 AND kind = ANY($2) AND seq > $3 ORDER BY seq LIMIT $4",
        crate::events::SELECT_EVENT
    ))
    .bind(tenant.as_uuid())
    .bind(&kinds)
    .bind(after_seq)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    rows.iter().map(crate::events::decode).collect()
}
