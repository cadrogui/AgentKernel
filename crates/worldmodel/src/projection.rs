//! De un evento a escrituras del grafo (puro). Cada `kind` proyectado tiene su función; lo que
//! no cumple el contrato se salta siempre igual (mismo motivo), así la reconstrucción coincide
//! con la proyección incremental. Nunca se guarda texto libre de terceros (resúmenes, cuerpos):
//! solo claves validadas y valores de un conjunto cerrado; el detalle queda en el evento, que se
//! cita por `event_id` (ADR-0037 §1).

use ak_domain::world::{EdgeWrite, NodeKind, NodeRef, NodeWrite, Rel};
use ak_domain::{CanonicalEvent, EventSource};
use serde_json::{Map, Value, json};

use crate::facts::{self, Fact};
use crate::valid_key;

/// Kinds que proyecta el modelo del mundo (la reconstrucción relee solo estos).
pub const PROJECTED_KINDS: &[&str] = &[
    "deploy.healthy",
    "deploy.rolled_back",
    "deploy.rollback_failed",
    "alert.firing",
    "alert.repeated",
    "alert.resolved",
    "push",
    "pr.closed",
    "deployment_status.success",
    "deployment_status.failure",
    "deployment_status.error",
    facts::ASSERTED_KIND,
];

/// Alcance de un tope por cantidad en la proyección.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PruneScope {
    /// Por tenant (todos los nodos del tipo).
    Tenant,
    /// Por servicio (`None` = nodos sin servicio).
    Service(Option<String>),
    /// Por rol que afirmó el hecho (`attrs.role`).
    Role(String),
}

/// Tope por cantidad que se aplica después de escribir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prune {
    pub kind: NodeKind,
    pub scope: PruneScope,
    pub keep: i64,
}

/// Lo que un evento hace en el grafo.
#[derive(Debug, Clone, PartialEq)]
pub enum Projection {
    Write {
        nodes: Vec<NodeWrite>,
        edges: Vec<EdgeWrite>,
        prunes: Vec<Prune>,
    },
    /// No aporta al grafo, con el motivo (queda en `event_consumptions.outcome`).
    Skip(&'static str),
}

/// Deploys que se guardan por servicio (los más nuevos por orden del log).
pub const MAX_DEPLOYS_PER_SERVICE: i64 = 200;
/// Incidentes que se guardan por servicio.
pub const MAX_INCIDENTS_PER_SERVICE: i64 = 200;
/// Decisiones afirmadas que se guardan por rol (las más nuevas por orden del log; RH-24).
pub const MAX_DECISIONS_PER_ROLE: i64 = 200;
/// Procedimientos afirmados que se guardan por rol (los más nuevos por orden del log; RH-24).
pub const MAX_PROCEDURES_PER_ROLE: i64 = 100;
/// Nodos de identidad (servicio, repo, entorno) por tipo y tenant: un evento que crearía uno más
/// se salta entero (`identity_cap`).
pub const MAX_IDENTITY_NODES: i64 = 2000;
/// Parte del tope de identidad que un hecho afirmado no puede ocupar: un agente (o una inyección
/// que lo convenza) no llena el tope con servicios inventados y deja fuera del grafo, para
/// siempre, a los que observa la plataforma (QA de E12-S5).
pub const RESERVED_OBSERVED_IDENTITY: i64 = 500;

/// Clave compuesta `<rol>:<clave>` para aislar decisiones y procedimientos por rol (RH-24).
/// El rol no puede contener `:` para que el prefijo sea unívoco y reversible con
/// [`split_role_key`], y el resultado respeta [`crate::MAX_KEY_LEN`].
pub fn scoped_role_key(role: &str, key: &str) -> Option<String> {
    if !valid_key(role) || role.contains(':') || !valid_key(key) {
        return None;
    }
    let scoped = format!("{role}:{key}");
    valid_key(&scoped).then_some(scoped)
}

/// Separa `<rol>:<clave>` en `(rol, clave)`.
pub fn split_role_key(scoped: &str) -> Option<(&str, &str)> {
    let (role, key) = scoped.split_once(':')?;
    (!role.is_empty() && !key.is_empty()).then_some((role, key))
}

/// Tope de identidad para un evento de `kind`.
pub fn identity_cap(kind: &str) -> i64 {
    if kind == facts::ASSERTED_KIND {
        MAX_IDENTITY_NODES - RESERVED_OBSERVED_IDENTITY
    } else {
        MAX_IDENTITY_NODES
    }
}

pub fn project(event: &CanonicalEvent) -> Projection {
    let kind = event.kind.as_str();
    match kind {
        "deploy.healthy" | "deploy.rolled_back" | "deploy.rollback_failed" => deploy(event, kind),
        "alert.firing" | "alert.repeated" | "alert.resolved" => alert(event, kind),
        "push" | "pr.closed" => repo_activity(event, kind),
        "deployment_status.success" | "deployment_status.failure" | "deployment_status.error" => {
            deployment_status(event)
        }
        facts::ASSERTED_KIND => asserted(event),
        _ => Projection::Skip("not_projected"),
    }
}

fn node(kind: NodeKind, key: &str, attrs: Map<String, Value>) -> NodeWrite {
    NodeWrite {
        node: NodeRef::new(kind, key),
        attrs,
    }
}

fn identity(kind: NodeKind, key: &str) -> NodeWrite {
    node(kind, key, Map::new())
}

fn edge(from: &NodeRef, rel: Rel, to: &NodeRef) -> EdgeWrite {
    EdgeWrite {
        from: from.clone(),
        rel,
        to: to.clone(),
    }
}

fn str_field<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
    payload.get(name).and_then(Value::as_str)
}

/// Valor de un campo que es una clave válida, o `null`.
fn key_or_null(value: Option<&str>) -> Value {
    value
        .filter(|v| valid_key(v))
        .map_or(Value::Null, |v| json!(v))
}

fn uuid_or_null(value: Option<&str>) -> Value {
    value
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .map_or(Value::Null, |u| json!(u.to_string()))
}

fn deploy(event: &CanonicalEvent, kind: &str) -> Projection {
    // Solo la plataforma registra deploys (`Scheduler::record_deploy`): un hook externo con el
    // mismo kind no escribe el grafo (L-680).
    if event.source != EventSource::Internal {
        return Projection::Skip("untrusted_source");
    }
    let p = &event.payload;
    let (Some(service), Some(env)) = (str_field(p, "deployment"), str_field(p, "namespace")) else {
        return Projection::Skip("missing_fields");
    };
    let Some(run_id) = str_field(p, "run_id").and_then(|r| r.parse::<uuid::Uuid>().ok()) else {
        return Projection::Skip("missing_fields");
    };
    let verifier = str_field(p, "verifier").unwrap_or("canary");
    let deploy_key = format!("{run_id}:{verifier}");
    if !valid_key(service) || !valid_key(env) || !valid_key(&deploy_key) {
        return Projection::Skip("invalid_key");
    }
    let outcome = kind.trim_start_matches("deploy.");
    let revision = |name: &str| {
        p.get(name)
            .and_then(Value::as_u64)
            .map_or(Value::Null, |r| json!(r))
    };
    let cause = p
        .get("cause")
        .and_then(|c| c.get("cause"))
        .and_then(Value::as_str);
    let mut attrs = Map::new();
    attrs.insert("service".into(), json!(service));
    attrs.insert("env".into(), json!(env));
    attrs.insert("outcome".into(), json!(outcome));
    attrs.insert("platform".into(), key_or_null(str_field(p, "platform")));
    attrs.insert("pinned_revision".into(), revision("pinned_revision"));
    attrs.insert("deployed_revision".into(), revision("deployed_revision"));
    attrs.insert("cause".into(), key_or_null(cause));
    attrs.insert("run_id".into(), json!(run_id.to_string()));
    attrs.insert("issue_id".into(), uuid_or_null(str_field(p, "issue_id")));
    attrs.insert("role".into(), key_or_null(str_field(p, "role")));
    let s = identity(NodeKind::Service, service);
    let e = identity(NodeKind::Env, env);
    let d = node(NodeKind::Deploy, &deploy_key, attrs);
    Projection::Write {
        edges: vec![
            edge(&d.node, Rel::Of, &s.node),
            edge(&d.node, Rel::In, &e.node),
            edge(&s.node, Rel::RunsIn, &e.node),
        ],
        nodes: vec![s, e, d],
        prunes: vec![Prune {
            kind: NodeKind::Deploy,
            scope: PruneScope::Service(Some(service.to_owned())),
            keep: MAX_DEPLOYS_PER_SERVICE,
        }],
    }
}

const SEVERITIES: &[&str] = &["info", "warning", "error", "critical"];

fn alert(event: &CanonicalEvent, kind: &str) -> Projection {
    let source = match event.source {
        EventSource::Alertmanager => "alertmanager",
        EventSource::Grafana => "grafana",
        EventSource::Github
        | EventSource::Gitlab
        | EventSource::Hook
        | EventSource::Slack
        | EventSource::Teams
        | EventSource::Internal => return Projection::Skip("untrusted_source"),
    };
    let Some(fingerprint) = event.subject.fingerprint.as_deref() else {
        return Projection::Skip("missing_fields");
    };
    let incident_key = format!("{source}:{fingerprint}");
    if !valid_key(&incident_key) {
        return Projection::Skip("invalid_key");
    }
    let service = event.subject.service.as_deref();
    if service.is_some_and(|s| !valid_key(s)) {
        return Projection::Skip("invalid_key");
    }
    let state = if kind == "alert.resolved" {
        "resolved"
    } else {
        "firing"
    };
    let p = &event.payload;
    let severity = str_field(p, "severity").filter(|s| SEVERITIES.contains(s));
    let mut attrs = Map::new();
    attrs.insert("service".into(), service.map_or(Value::Null, |s| json!(s)));
    attrs.insert("state".into(), json!(state));
    attrs.insert("source".into(), json!(source));
    attrs.insert("alertname".into(), key_or_null(str_field(p, "alertname")));
    attrs.insert(
        "severity".into(),
        severity.map_or(Value::Null, |s| json!(s)),
    );
    let incident = node(NodeKind::Incident, &incident_key, attrs);
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    if let Some(service) = service {
        let s = identity(NodeKind::Service, service);
        edges.push(edge(&incident.node, Rel::Affects, &s.node));
        nodes.push(s);
    }
    nodes.push(incident);
    Projection::Write {
        nodes,
        edges,
        prunes: vec![Prune {
            kind: NodeKind::Incident,
            scope: PruneScope::Service(service.map(str::to_owned)),
            keep: MAX_INCIDENTS_PER_SERVICE,
        }],
    }
}

/// Repo de un evento de una forja con ingress verificado (firma de GitHub, token de GitLab;
/// ADR-0071: mismo contrato normalizado). Un mismo nombre en las dos forjas es el mismo nodo.
fn forge_repo(event: &CanonicalEvent) -> Result<&str, &'static str> {
    match event.source {
        EventSource::Github | EventSource::Gitlab => {}
        EventSource::Alertmanager
        | EventSource::Grafana
        | EventSource::Hook
        | EventSource::Slack
        | EventSource::Teams
        | EventSource::Internal => return Err("untrusted_source"),
    }
    let repo = event.subject.repo.as_deref().ok_or("missing_fields")?;
    if valid_key(repo) {
        Ok(repo)
    } else {
        Err("invalid_key")
    }
}

fn repo_activity(event: &CanonicalEvent, kind: &str) -> Projection {
    let repo = match forge_repo(event) {
        Ok(repo) => repo,
        Err(reason) => return Projection::Skip(reason),
    };
    if kind == "pr.closed" && event.payload.get("merged").and_then(Value::as_bool) != Some(true) {
        return Projection::Skip("not_merged");
    }
    Projection::Write {
        nodes: vec![identity(NodeKind::Repo, repo)],
        edges: Vec::new(),
        prunes: Vec::new(),
    }
}

fn deployment_status(event: &CanonicalEvent) -> Projection {
    let repo = match forge_repo(event) {
        Ok(repo) => repo,
        Err(reason) => return Projection::Skip(reason),
    };
    let Some(env) = event.subject.env.as_deref() else {
        return Projection::Skip("missing_fields");
    };
    if !valid_key(env) {
        return Projection::Skip("invalid_key");
    }
    let r = identity(NodeKind::Repo, repo);
    let e = identity(NodeKind::Env, env);
    Projection::Write {
        edges: vec![edge(&r.node, Rel::DeploysTo, &e.node)],
        nodes: vec![r, e],
        prunes: Vec::new(),
    }
}

fn asserted(event: &CanonicalEvent) -> Projection {
    // Lo emite solo el worker tras validar el hecho; se valida de nuevo con el mismo schema.
    if event.source != EventSource::Internal {
        return Projection::Skip("untrusted_source");
    }
    let p = &event.payload;
    let Some(fact) = p.get("fact").and_then(|f| facts::validate(f).ok()) else {
        return Projection::Skip("invalid_fact");
    };
    let run_id = uuid_or_null(str_field(p, "run_id"));
    match fact {
        Fact::DependsOn { service, on } => {
            let a = identity(NodeKind::Service, &service);
            let b = identity(NodeKind::Service, &on);
            Projection::Write {
                edges: vec![edge(&a.node, Rel::DependsOn, &b.node)],
                nodes: vec![a, b],
                prunes: Vec::new(),
            }
        }
        Fact::BuiltFrom { service, repo } => {
            let s = identity(NodeKind::Service, &service);
            let r = identity(NodeKind::Repo, &repo);
            Projection::Write {
                edges: vec![edge(&s.node, Rel::BuiltFrom, &r.node)],
                nodes: vec![s, r],
                prunes: Vec::new(),
            }
        }
        Fact::RunsIn { service, env } => {
            let s = identity(NodeKind::Service, &service);
            let e = identity(NodeKind::Env, &env);
            Projection::Write {
                edges: vec![edge(&s.node, Rel::RunsIn, &e.node)],
                nodes: vec![s, e],
                prunes: Vec::new(),
            }
        }
        Fact::Decision { key, title, about } => {
            let Some(role) = str_field(p, "role") else {
                return Projection::Skip("missing_fields");
            };
            let Some(scoped_key) = scoped_role_key(role, &key) else {
                return Projection::Skip("invalid_key");
            };
            let mut attrs = Map::new();
            attrs.insert("key".into(), json!(key));
            attrs.insert("title".into(), json!(title));
            attrs.insert("role".into(), json!(role));
            attrs.insert("run_id".into(), run_id);
            let d = node(NodeKind::Decision, &scoped_key, attrs);
            let target = identity(about.kind.into(), &about.key);
            Projection::Write {
                edges: vec![edge(&d.node, Rel::About, &target.node)],
                nodes: vec![target, d],
                prunes: vec![Prune {
                    kind: NodeKind::Decision,
                    scope: PruneScope::Role(role.to_owned()),
                    keep: MAX_DECISIONS_PER_ROLE,
                }],
            }
        }
        Fact::Procedure { key, service } => {
            let Some(role) = str_field(p, "role") else {
                return Projection::Skip("missing_fields");
            };
            let Some(scoped_key) = scoped_role_key(role, &key) else {
                return Projection::Skip("invalid_key");
            };
            let mut attrs = Map::new();
            attrs.insert("key".into(), json!(key));
            attrs.insert("role".into(), json!(role));
            attrs.insert("run_id".into(), run_id);
            let pr = node(NodeKind::Procedure, &scoped_key, attrs);
            let s = identity(NodeKind::Service, &service);
            Projection::Write {
                edges: vec![edge(&pr.node, Rel::AppliesTo, &s.node)],
                nodes: vec![s, pr],
                prunes: vec![Prune {
                    kind: NodeKind::Procedure,
                    scope: PruneScope::Role(role.to_owned()),
                    keep: MAX_PROCEDURES_PER_ROLE,
                }],
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ak_domain::{CorrelationId, DedupeKey, EventId, EventKind, RawRef, Subject, TenantId};
    use chrono::DateTime;
    use uuid::Uuid;

    use super::*;

    fn event(source: EventSource, kind: &str, payload: Value) -> CanonicalEvent {
        CanonicalEvent {
            id: EventId::from_uuid(Uuid::from_u128(1)),
            tenant_id: TenantId::INTERNAL,
            source,
            kind: EventKind::new(kind),
            dedupe_key: DedupeKey::new("d"),
            correlation_id: CorrelationId::from_uuid(Uuid::from_u128(2)),
            occurred_at: DateTime::from_timestamp(1_791_460_800, 0).unwrap(),
            subject: Subject {
                repo: Some("acme/api".into()),
                env: Some("production".into()),
                ..Subject::default()
            },
            payload,
            raw_ref: RawRef::new("sha256:0"),
        }
    }

    /// E12-S1 (ADR-0071): GitLab entra por el mismo contrato que GitHub y proyecta igual.
    #[test]
    fn gitlab_events_project_like_github() {
        for (kind, payload) in [
            ("push", json!({"ref": "refs/heads/main"})),
            ("pr.closed", json!({"merged": true})),
            ("deployment_status.failure", json!({"state": "failure"})),
        ] {
            let gitlab = project(&event(EventSource::Gitlab, kind, payload.clone()));
            let github = project(&event(EventSource::Github, kind, payload.clone()));
            assert!(matches!(gitlab, Projection::Write { .. }), "{kind}");
            assert_eq!(gitlab, github, "{kind}");
            assert_eq!(
                project(&event(EventSource::Hook, kind, payload)),
                Projection::Skip("untrusted_source"),
                "{kind}"
            );
        }
        assert_eq!(
            project(&event(
                EventSource::Gitlab,
                "pr.closed",
                json!({"merged": false})
            )),
            Projection::Skip("not_merged")
        );
    }

    #[test]
    fn scoped_role_keys_are_unambiguous_and_bounded() {
        assert_eq!(
            scoped_role_key("sre", "pool-size").as_deref(),
            Some("sre:pool-size")
        );
        assert_eq!(
            scoped_role_key("sre", "api:pool-size").as_deref(),
            Some("sre:api:pool-size")
        );
        assert_eq!(
            split_role_key("sre:api:pool-size"),
            Some(("sre", "api:pool-size"))
        );
        assert_eq!(scoped_role_key("sre:a", "b"), None);
        assert_eq!(scoped_role_key("", "k"), None);
        assert_eq!(scoped_role_key("sre", ""), None);
        let too_long = "k".repeat(crate::MAX_KEY_LEN - 2);
        assert_eq!(scoped_role_key("sre", &too_long), None);
    }

    #[test]
    fn decision_and_procedure_require_a_valid_role_without_colon() {
        let decision = json!({
            "fact": "decision", "key": "pool-size", "title": "Pool de 20",
            "about": {"kind": "service", "key": "api"}
        });
        let procedure = json!({"fact": "procedure", "key": "restart", "service": "api"});
        for fact in [&decision, &procedure] {
            assert_eq!(
                project(&event(
                    EventSource::Internal,
                    facts::ASSERTED_KIND,
                    json!({"fact": fact})
                )),
                Projection::Skip("missing_fields")
            );
            assert_eq!(
                project(&event(
                    EventSource::Internal,
                    facts::ASSERTED_KIND,
                    json!({"role": "sre:nested", "fact": fact})
                )),
                Projection::Skip("invalid_key")
            );
        }
    }
}
