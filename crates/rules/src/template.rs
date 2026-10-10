//! Rutas y plantillas sobre el evento canónico: `kind`, `source`, `subject.<campo>` y
//! `payload.<a>.<b>`. Se validan al compilar las reglas; al enrutar, un valor que falta hace que
//! la regla no aplique (nunca se inventa un valor).

use ak_domain::{CanonicalEvent, EventSource};
use serde_json::Value;

const SUBJECT_FIELDS: [&str; 5] = ["repo", "pr", "service", "env", "fingerprint"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Path {
    Kind,
    Source,
    Subject(&'static str),
    Payload(Vec<String>),
}

impl Path {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut parts = text.split('.');
        let root = parts.next().unwrap_or_default();
        let rest: Vec<&str> = parts.collect();
        if rest.iter().any(|p| p.is_empty()) {
            return Err(format!("ruta inválida {text:?}"));
        }
        match (root, rest.as_slice()) {
            ("kind", []) => Ok(Self::Kind),
            ("source", []) => Ok(Self::Source),
            ("subject", [field]) => SUBJECT_FIELDS
                .iter()
                .find(|f| *f == field)
                .map(|f| Self::Subject(f))
                .ok_or_else(|| format!("campo de subject desconocido en {text:?}")),
            ("payload", path) => Ok(Self::Payload(
                path.iter().map(|p| (*p).to_owned()).collect(),
            )),
            _ => Err(format!(
                "ruta inválida {text:?}: se espera kind, source, subject.<campo> o payload.<ruta>"
            )),
        }
    }

    /// Valor JSON en el evento, si existe y no es `null`.
    pub(crate) fn value(&self, event: &CanonicalEvent) -> Option<Value> {
        let value = match self {
            Self::Kind => Value::String(event.kind.as_str().to_owned()),
            Self::Source => Value::String(source_name(event.source).to_owned()),
            Self::Subject(field) => {
                let subject = serde_json::to_value(&event.subject).ok()?;
                subject.get(*field)?.clone()
            }
            Self::Payload(path) => {
                let mut current = &event.payload;
                for key in path {
                    current = current.get(key)?;
                }
                current.clone()
            }
        };
        (!value.is_null()).then_some(value)
    }

    /// Valor escalar como texto (strings tal cual, números y booleanos formateados).
    pub(crate) fn scalar(&self, event: &CanonicalEvent) -> Option<String> {
        match self.value(event)? {
            Value::String(s) => Some(s),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Null | Value::Array(_) | Value::Object(_) => None,
        }
    }
}

pub(crate) const fn source_name(source: EventSource) -> &'static str {
    match source {
        EventSource::Github => "github",
        EventSource::Gitlab => "gitlab",
        EventSource::Alertmanager => "alertmanager",
        EventSource::Grafana => "grafana",
        EventSource::Hook => "hook",
        EventSource::Slack => "slack",
        EventSource::Teams => "teams",
        EventSource::Internal => "internal",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Field(Path),
}

/// Texto con campos `{ruta}`. Sin escapes: las reglas no necesitan llaves literales.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Template(Vec<Segment>);

impl Template {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut segments = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find(['{', '}']) {
            if rest[open..].starts_with('}') {
                return Err(format!("'}}' sin abrir en {text:?}"));
            }
            if open > 0 {
                segments.push(Segment::Literal(rest[..open].to_owned()));
            }
            let after = &rest[open + 1..];
            let close = after
                .find('}')
                .ok_or_else(|| format!("'{{' sin cerrar en {text:?}"))?;
            segments.push(Segment::Field(Path::parse(&after[..close])?));
            rest = &after[close + 1..];
        }
        if !rest.is_empty() {
            segments.push(Segment::Literal(rest.to_owned()));
        }
        Ok(Self(segments))
    }

    /// `None` si falta algún campo o no es escalar.
    pub(crate) fn render(&self, event: &CanonicalEvent) -> Option<String> {
        let mut out = String::new();
        for segment in &self.0 {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Field(path) => out.push_str(&path.scalar(event)?),
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ak_domain::{CorrelationId, DedupeKey, EventId, EventKind, RawRef, Subject, TenantId};
    use chrono::DateTime;
    use uuid::Uuid;

    fn event() -> CanonicalEvent {
        CanonicalEvent {
            id: EventId::from_uuid(Uuid::nil()),
            tenant_id: TenantId::INTERNAL,
            source: EventSource::Github,
            kind: EventKind::new("check_suite.completed"),
            dedupe_key: DedupeKey::new("d"),
            correlation_id: CorrelationId::from_uuid(Uuid::nil()),
            occurred_at: DateTime::from_timestamp(0, 0).unwrap(),
            subject: Subject {
                repo: Some("acme/api".into()),
                pr: Some(12),
                ..Subject::default()
            },
            payload: serde_json::json!({"conclusion": "failure", "n": 3, "list": [1]}),
            raw_ref: RawRef::new("r"),
        }
    }

    #[test]
    fn renders_fields_and_rejects_missing_or_non_scalar() {
        let e = event();
        let t = Template::parse("pr:{subject.repo}#{subject.pr} {payload.conclusion}/{payload.n}")
            .unwrap();
        assert_eq!(t.render(&e).as_deref(), Some("pr:acme/api#12 failure/3"));
        assert_eq!(Template::parse("{subject.env}").unwrap().render(&e), None);
        assert_eq!(Template::parse("{payload.list}").unwrap().render(&e), None);
        assert_eq!(
            Template::parse("{source}:{kind}")
                .unwrap()
                .render(&e)
                .as_deref(),
            Some("github:check_suite.completed")
        );
    }

    #[test]
    fn invalid_templates_fail_to_parse() {
        for bad in [
            "{nope}",
            "{subject.owner}",
            "{payload.}",
            "{payload",
            "x}",
            "{kind.x}",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }
}
