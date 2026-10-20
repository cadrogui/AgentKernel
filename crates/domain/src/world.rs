//! Tipos del modelo del mundo (E12-S5, ADR-0067): nodos y aristas tipados. La proyección vive en
//! `ak-worldmodel`; acá solo lo que comparten la proyección, la base y la API.

use serde::{Deserialize, Serialize};

/// Tipo de nodo (`world_node_kind` en Postgres).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Service,
    Repo,
    Env,
    Deploy,
    Incident,
    Decision,
    Procedure,
}

impl NodeKind {
    pub const ALL: [Self; 7] = [
        Self::Service,
        Self::Repo,
        Self::Env,
        Self::Deploy,
        Self::Incident,
        Self::Decision,
        Self::Procedure,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Repo => "repo",
            Self::Env => "env",
            Self::Deploy => "deploy",
            Self::Incident => "incident",
            Self::Decision => "decision",
            Self::Procedure => "procedure",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == value)
    }
}

/// Tipo de arista (`world_rel` en Postgres). Cada una admite un solo par de tipos de nodo
/// ([`Rel::allows`]), salvo `about`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rel {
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

impl Rel {
    pub const ALL: [Self; 9] = [
        Self::Of,
        Self::In,
        Self::RunsIn,
        Self::Affects,
        Self::DeploysTo,
        Self::DependsOn,
        Self::BuiltFrom,
        Self::About,
        Self::AppliesTo,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Of => "of",
            Self::In => "in",
            Self::RunsIn => "runs_in",
            Self::Affects => "affects",
            Self::DeploysTo => "deploys_to",
            Self::DependsOn => "depends_on",
            Self::BuiltFrom => "built_from",
            Self::About => "about",
            Self::AppliesTo => "applies_to",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == value)
    }

    /// Si la arista puede unir esos dos tipos de nodo.
    pub const fn allows(self, from: NodeKind, to: NodeKind) -> bool {
        use NodeKind as K;
        match self {
            Self::Of => matches!((from, to), (K::Deploy, K::Service)),
            Self::In => matches!((from, to), (K::Deploy, K::Env)),
            Self::RunsIn => matches!((from, to), (K::Service, K::Env)),
            Self::Affects => matches!((from, to), (K::Incident, K::Service)),
            Self::DeploysTo => matches!((from, to), (K::Repo, K::Env)),
            Self::DependsOn => matches!((from, to), (K::Service, K::Service)),
            Self::BuiltFrom => matches!((from, to), (K::Service, K::Repo)),
            Self::About => {
                matches!(from, K::Decision) && matches!(to, K::Service | K::Repo | K::Env)
            }
            Self::AppliesTo => matches!((from, to), (K::Procedure, K::Service)),
        }
    }
}

/// Un nodo por tipo y clave (única por tenant).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NodeRef {
    pub kind: NodeKind,
    pub key: String,
}

impl NodeRef {
    pub fn new(kind: NodeKind, key: impl Into<String>) -> Self {
        Self {
            kind,
            key: key.into(),
        }
    }
}

/// Escritura de un nodo: sus atributos reemplazan a los guardados si el evento es posterior.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeWrite {
    pub node: NodeRef,
    pub attrs: serde_json::Map<String, serde_json::Value>,
}

/// Escritura de una arista: queda la primera evidencia (menor `seq`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EdgeWrite {
    pub from: NodeRef,
    pub rel: Rel,
    pub to: NodeRef,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for kind in NodeKind::ALL {
            assert_eq!(NodeKind::parse(kind.as_str()), Some(kind));
        }
        for rel in Rel::ALL {
            assert_eq!(Rel::parse(rel.as_str()), Some(rel));
        }
        assert_eq!(NodeKind::parse("cluster"), None);
    }

    #[test]
    fn every_rel_admits_its_pair_only() {
        assert!(Rel::Of.allows(NodeKind::Deploy, NodeKind::Service));
        assert!(!Rel::Of.allows(NodeKind::Service, NodeKind::Deploy));
        assert!(Rel::About.allows(NodeKind::Decision, NodeKind::Repo));
        assert!(!Rel::About.allows(NodeKind::Decision, NodeKind::Deploy));
        assert!(!Rel::DependsOn.allows(NodeKind::Service, NodeKind::Repo));
    }
}
