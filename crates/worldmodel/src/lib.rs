#![forbid(unsafe_code)]
//! Modelo del mundo v1 (E12-S5, ADR-0067; patrón CQRS read model). Plano de control: sin LLM.
//!
//! - [`projection`]: de un evento a escrituras del grafo, puro y determinista.
//! - [`WorldConsumer`]: consumidor `worldmodel` del bus; aplica la proyección en la transacción
//!   del reclamo (idempotente por `event_id`).
//! - [`rebuild`]: borra la proyección del tenant y la vuelve a armar desde el log; [`digest`] la
//!   resume en un hash que coincide con el de la proyección incremental.
//! - [`facts`]: el schema de `world.assert` (hechos que afirma un agente).
//! - [`cite`]: el extracto acotado que el compilador de contexto pone en L2 (`dato:mundo`).

pub mod facts;
pub mod projection;

use ak_domain::world::{NodeKind, NodeRef, Rel};
use ak_domain::{EventSource, TenantId};
use ak_store::bus::Consumer;
use ak_store::events::StoredEvent;
use ak_store::worldmodel::{self as repo, Edge, Node, Provenance, Scope};
use ak_store::{PgConnection, PgPool, StoreError};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub use projection::{
    PROJECTED_KINDS, Projection, canonical_repo_key, forge_name, project, scoped_repo_key,
    split_repo_key,
};

/// Nombre del consumidor en `event_consumptions`.
pub const CONSUMER: &str = "worldmodel";
/// Tope de una clave de nodo (igual que el CHECK de la base).
pub const MAX_KEY_LEN: usize = 200;

/// Clave de nodo: una palabra ASCII corta (`acme/api`, `prod`, `alertmanager:f1`), sin espacios
/// ni controles. Las claves vienen de terceros (subject de ingress, payload, agentes).
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@')
        })
}

#[derive(Debug, thiserror::Error)]
pub enum WorldError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
}

const IDENTITY: [NodeKind; 3] = [NodeKind::Service, NodeKind::Repo, NodeKind::Env];

/// Aplica un evento a la proyección de su tenant (toma el lock del tenant). Devuelve qué hizo;
/// un evento que no aporta deja `{"skipped": motivo}`, nunca un error (un error se reintentaría
/// para siempre).
pub async fn apply(conn: &mut PgConnection, stored: &StoredEvent) -> Result<Value, StoreError> {
    let (nodes, edges, prunes) = match project(&stored.event) {
        Projection::Write {
            nodes,
            edges,
            prunes,
        } => (nodes, edges, prunes),
        Projection::Skip(reason) => return Ok(json!({ "skipped": reason })),
    };
    let tenant = stored.event.tenant_id;
    repo::lock_tenant(conn, tenant).await?;
    let cap = projection::identity_cap(stored.event.kind.as_str());
    for write in nodes.iter().filter(|n| IDENTITY.contains(&n.node.kind)) {
        if !repo::node_exists(conn, tenant, &write.node).await?
            && repo::count_kind(conn, tenant, write.node.kind).await? >= cap
        {
            return Ok(json!({ "skipped": "identity_cap" }));
        }
    }
    let from = Provenance {
        event_id: stored.event.id,
        seq: stored.seq,
        occurred_at: stored.event.occurred_at,
        via: stored.event.kind.as_str().to_owned(),
    };
    for write in &nodes {
        repo::upsert_node(conn, tenant, write, &from).await?;
    }
    for write in &edges {
        repo::upsert_edge(conn, tenant, write, &from).await?;
    }
    let mut pruned = 0;
    for prune in &prunes {
        let scope = match &prune.scope {
            projection::PruneScope::Tenant => Scope::Tenant,
            projection::PruneScope::Service(service) => Scope::Service(service.as_deref()),
            projection::PruneScope::Role(role) => Scope::Role(role.as_str()),
        };
        pruned += repo::prune(conn, tenant, prune.kind, scope, prune.keep).await?;
    }
    Ok(json!({ "nodes": nodes.len(), "edges": edges.len(), "pruned": pruned }))
}

/// Consumidor del bus que mantiene la proyección.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorldConsumer;

impl Consumer for WorldConsumer {
    type Error = WorldError;

    fn name(&self) -> &str {
        CONSUMER
    }

    async fn handle(
        &self,
        conn: &mut PgConnection,
        event: &StoredEvent,
    ) -> Result<Value, WorldError> {
        Ok(apply(conn, event).await?)
    }
}

/// Lo que hizo una reconstrucción.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebuilt {
    pub events: usize,
    pub digest: String,
}

const REBUILD_BATCH: i64 = 500;

/// Borra la proyección del tenant y la vuelve a armar desde el log, en una transacción con el
/// lock del tenant: el consumidor espera y, al seguir, sus eventos ya aplicados no cambian nada
/// (la proyección es idempotente).
pub async fn rebuild(pool: &PgPool, tenant: TenantId) -> Result<Rebuilt, StoreError> {
    let mut tx = pool.begin().await?;
    repo::lock_tenant(&mut tx, tenant).await?;
    repo::reset(&mut tx, tenant).await?;
    let mut after = 0;
    let mut events = 0;
    loop {
        let batch =
            repo::events_after(&mut tx, tenant, PROJECTED_KINDS, after, REBUILD_BATCH).await?;
        let Some(last) = batch.last() else { break };
        after = last.seq;
        for stored in &batch {
            apply(&mut tx, stored).await?;
            events += 1;
        }
    }
    let digest = digest(&mut tx, tenant).await?;
    tx.commit().await?;
    Ok(Rebuilt { events, digest })
}

/// Hash de la proyección del tenant: SHA-256 de cada nodo y arista en orden canónico, con las
/// claves de los objetos ordenadas.
pub async fn digest(conn: &mut PgConnection, tenant: TenantId) -> Result<String, StoreError> {
    let (nodes, edges) = repo::dump(conn, tenant).await?;
    let mut hasher = Sha256::new();
    for node in &nodes {
        hasher.update(canonical(&serde_json::to_value(node)?).as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"--\n");
    for edge in &edges {
        hasher.update(canonical(&serde_json::to_value(edge)?).as_bytes());
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

/// JSON con las claves ordenadas, sin depender de cómo `serde_json` guarde los objetos.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let fields: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", Value::String(k.clone()), canonical(&map[k])))
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(canonical).collect();
            format!("[{}]", items.join(","))
        }
        other => other.to_string(),
    }
}

/// Desde dónde cita el contexto: el `subject` del evento que originó el issue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Anchor {
    pub service: Option<String>,
    pub repo: Option<String>,
}

/// Topes del extracto de L2.
pub const MAX_CITED_DEPLOYS: i64 = 3;
pub const MAX_CITED_INCIDENTS: i64 = 5;
pub const MAX_CITED_EDGES: i64 = 10;
pub const MAX_CITATION_CHARS: usize = 2400;
/// Deploys, incidentes y decisiones más viejos que esto no se citan (siguen en el grafo y en la
/// API; la retención del almacenamiento es por cantidad).
pub const CITE_RETENTION_DAYS: i64 = 30;

fn ev(p: &Provenance) -> String {
    format!(
        "{} · ev:{}",
        p.occurred_at.format("%Y-%m-%dT%H:%MZ"),
        p.event_id
    )
}

fn attr<'a>(node: &'a Node, name: &str) -> &'a str {
    node.attrs.get(name).and_then(Value::as_str).unwrap_or("?")
}

fn deploy_line(node: &Node) -> String {
    let revision = node
        .attrs
        .get("deployed_revision")
        .and_then(Value::as_u64)
        .map_or_else(|| "?".to_owned(), |r| r.to_string());
    let cause = node
        .attrs
        .get("cause")
        .and_then(Value::as_str)
        .map(|c| format!(" ({c})"))
        .unwrap_or_default();
    format!(
        "{} rev {revision} en {}{cause} · {}",
        attr(node, "outcome"),
        attr(node, "env"),
        ev(&node.provenance)
    )
}

fn edge_line(edge: &Edge) -> String {
    let who = if edge.provenance.via == facts::ASSERTED_KIND {
        "afirmado por un agente"
    } else {
        "observado"
    };
    format!(
        "{} {} {} {} {} · {who} · {}",
        edge.from.kind.as_str(),
        edge.from.key,
        edge.rel.as_str(),
        edge.to.kind.as_str(),
        edge.to.key,
        ev(&edge.provenance)
    )
}

/// Extracto del grafo para L2, acotado a [`MAX_CITATION_CHARS`]: del servicio, último deploy
/// sano, deploys recientes, incidentes abiertos, relaciones y decisiones; del repo, sus
/// relaciones. Cada línea cita su evento (`ev:<id>`). `None` si no hay nada que citar.
pub async fn cite(
    conn: &mut PgConnection,
    tenant: TenantId,
    anchor: &Anchor,
    now: DateTime<Utc>,
) -> Result<Option<String>, StoreError> {
    let since = now - chrono::Duration::days(CITE_RETENTION_DAYS);
    let fresh = |p: &Provenance| p.occurred_at >= since;
    let mut lines = Vec::new();
    if let Some(service) = anchor.service.as_deref().filter(|s| valid_key(s)) {
        let node = NodeRef::new(NodeKind::Service, service);
        if repo::get_node(conn, tenant, &node).await?.is_some() {
            lines.push(format!("Servicio {service}:"));
            match repo::last_healthy_deploy(conn, tenant, service).await? {
                Some(d) => lines.push(format!("- último deploy sano: {}", deploy_line(&d))),
                None => lines.push("- último deploy sano: ninguno registrado".to_owned()),
            }
            for d in repo::of_service(
                conn,
                tenant,
                NodeKind::Deploy,
                service,
                None,
                MAX_CITED_DEPLOYS,
            )
            .await?
            .iter()
            .filter(|d| fresh(&d.provenance))
            {
                lines.push(format!("- deploy: {}", deploy_line(d)));
            }
            for i in repo::of_service(
                conn,
                tenant,
                NodeKind::Incident,
                service,
                Some("firing"),
                MAX_CITED_INCIDENTS,
            )
            .await?
            .iter()
            .filter(|i| fresh(&i.provenance))
            {
                lines.push(format!(
                    "- incidente abierto: {} {} {} · {}",
                    i.node.key,
                    attr(i, "alertname"),
                    attr(i, "severity"),
                    ev(&i.provenance)
                ));
            }
            // Deploys e incidentes ya se citaron arriba, con sus topes.
            let except = [Rel::Of, Rel::Affects];
            for edge in repo::edges_of(conn, tenant, &node, &except, MAX_CITED_EDGES).await? {
                match (edge.rel, edge.from.kind) {
                    (Rel::About, NodeKind::Decision) => {
                        let Some(d) = repo::get_node(conn, tenant, &edge.from).await? else {
                            continue;
                        };
                        if fresh(&d.provenance) {
                            let key = d
                                .attrs
                                .get("key")
                                .and_then(Value::as_str)
                                .or_else(|| projection::split_role_key(&d.node.key).map(|(_, k)| k))
                                .unwrap_or(d.node.key.as_str());
                            lines.push(format!(
                                "- decisión {key}: {} · rol {} · {}",
                                attr(&d, "title"),
                                attr(&d, "role"),
                                ev(&d.provenance)
                            ));
                        }
                    }
                    _ => lines.push(format!("- {}", edge_line(&edge))),
                }
            }
        }
    }
    if let Some(raw_repo) = anchor.repo.as_deref()
        && let Some((source, bare_repo)) = projection::split_repo_key(raw_repo)
        && let Some(canonical) = projection::scoped_repo_key(source, bare_repo)
    {
        let mut cited_name = canonical.as_str();
        let node = NodeRef::new(NodeKind::Repo, &canonical);
        let mut edges = repo::edges_of(conn, tenant, &node, &[], MAX_CITED_EDGES).await?;
        // Compatibilidad hacia atrás (RH-27): si la proyección todavía no se reconstruyó y un
        // repo de GitHub quedó sin prefijo (`org/app`), lo cita solo para GitHub (nunca GitLab).
        if edges.is_empty() && source == EventSource::Github {
            let legacy = NodeRef::new(NodeKind::Repo, bare_repo);
            let legacy_edges = repo::edges_of(conn, tenant, &legacy, &[], MAX_CITED_EDGES).await?;
            if !legacy_edges.is_empty() {
                cited_name = bare_repo;
                edges = legacy_edges;
            }
        }
        if !edges.is_empty() {
            lines.push(format!("Repo {cited_name}:"));
            lines.extend(edges.iter().map(|e| format!("- {}", edge_line(e))));
        }
    }
    if lines.is_empty() {
        return Ok(None);
    }
    let mut text = String::new();
    for line in lines {
        if text.chars().count() + line.chars().count() + 1 > MAX_CITATION_CHARS {
            text.push_str("- (recortado)\n");
            break;
        }
        text.push_str(&line);
        text.push('\n');
    }
    Ok(Some(text.trim_end().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_short_ascii_words() {
        for ok in ["api", "acme/api", "alertmanager:f1", "a.b_c-d@2"] {
            assert!(valid_key(ok), "{ok}");
        }
        let long = "a".repeat(MAX_KEY_LEN + 1);
        for bad in [
            "",
            "a b",
            "api\n",
            "año",
            "a\u{202E}b",
            "x~y",
            long.as_str(),
        ] {
            assert!(!valid_key(bad), "{bad:?}");
        }
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let a = json!({"b": 1, "a": {"y": [1, {"d": 2, "c": 3}], "x": null}});
        assert_eq!(
            canonical(&a),
            r#"{"a":{"x":null,"y":[1,{"c":3,"d":2}]},"b":1}"#
        );
    }
}
