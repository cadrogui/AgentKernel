//! Alertmanager (webhook v4) y Grafana (contact point webhook, mismo formato) → eventos
//! `alert.firing`, `alert.repeated` y `alert.resolved` (E1-S3).
//!
//! `subject.fingerprint` es estable: SHA-256 de las etiquetas sin `severity`. El fingerprint
//! de Alertmanager incluye todas las etiquetas, así que cambia cuando sube la severidad;
//! el nuestro no, y por eso permite marcar `escalated`. El de la fuente queda en
//! `payload.upstream_fingerprint`.

use std::collections::BTreeMap;

use ak_domain::{CanonicalEvent, DedupeKey, EventKind, EventSource, RawRef, Subject};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{EventContext, truncate};

const SEVERITY_LABEL: &str = "severity";
const MAX_LABEL_CHARS: usize = 200;
const MAX_ANNOTATION_CHARS: usize = 1000;
const MAX_ANNOTATIONS: usize = 20;

#[derive(Debug, thiserror::Error)]
pub enum AlertError {
    #[error("notificación mal formada: {0}")]
    Malformed(#[from] serde_json::Error),
    #[error("la notificación no trae alertas")]
    Empty,
    #[error("estado de alerta desconocido: {0:?}")]
    UnknownStatus(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

impl Severity {
    /// Normaliza la etiqueta `severity`; sin etiqueta o desconocida es `Info`.
    pub fn from_label(label: Option<&str>) -> Self {
        match label.map(str::to_ascii_lowercase).as_deref() {
            Some("critical" | "crit" | "page" | "p1" | "emergency" | "fatal" | "disaster") => {
                Self::Critical
            }
            Some("error" | "major" | "high" | "p2") => Self::Error,
            Some("warning" | "warn" | "minor" | "medium" | "p3") => Self::Warning,
            _ => Self::Info,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertStatus {
    Firing,
    Resolved,
}

impl AlertStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Resolved => "resolved",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "firing" => Some(Self::Firing),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Notification {
    group_key: Option<String>,
    receiver: Option<String>,
    alerts: Vec<RawAlert>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawAlert {
    status: String,
    labels: BTreeMap<String, String>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
    starts_at: DateTime<Utc>,
    ends_at: Option<DateTime<Utc>>,
    #[serde(rename = "generatorURL")]
    generator_url: Option<String>,
    fingerprint: Option<String>,
    #[serde(rename = "dashboardURL")]
    dashboard_url: Option<String>,
}

/// Una alerta de la notificación, ya normalizada; todavía sin decidir si es repetición.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedAlert {
    pub status: AlertStatus,
    pub fingerprint: String,
    pub severity: Severity,
    pub starts_at: DateTime<Utc>,
    pub ends_at: Option<DateTime<Utc>>,
    service: Option<String>,
    env: Option<String>,
    payload: Value,
}

/// Lo que importa del último evento de la misma alerta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertSnapshot {
    pub status: AlertStatus,
    pub severity: Severity,
}

impl AlertSnapshot {
    pub fn from_payload(payload: &Value) -> Option<Self> {
        Some(Self {
            status: AlertStatus::parse(payload.get("status")?.as_str()?)?,
            severity: Severity::parse(payload.get("severity")?.as_str()?)?,
        })
    }
}

/// SHA-256 de las etiquetas ordenadas, sin `severity`, en 16 caracteres hex.
pub fn stable_fingerprint(labels: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (key, value) in labels.iter().filter(|(k, _)| k.as_str() != SEVERITY_LABEL) {
        hasher.update(key.as_bytes());
        hasher.update([0]);
        hasher.update(value.as_bytes());
        hasher.update([0]);
    }
    hex::encode(&hasher.finalize()[..8])
}

/// Escalada: la alerta está disparando con más severidad que la última vez que se la vio
/// disparando (el último evento de su fingerprint).
pub fn escalated(previous: Option<&AlertSnapshot>, alert: &ParsedAlert) -> bool {
    alert.status == AlertStatus::Firing
        && previous.is_some_and(|p| p.status == AlertStatus::Firing && alert.severity > p.severity)
}

/// Parsea una notificación. Las alertas `firing` van primero: así una que sube de severidad
/// se compara con la anterior todavía disparando y no con un `resolved` del mismo lote.
pub fn normalize_alerts(body: &[u8]) -> Result<Vec<ParsedAlert>, AlertError> {
    let notification: Notification = serde_json::from_slice(body)?;
    if notification.alerts.is_empty() {
        return Err(AlertError::Empty);
    }
    let mut alerts = notification
        .alerts
        .into_iter()
        .map(|raw| parse_alert(raw, &notification.group_key, &notification.receiver))
        .collect::<Result<Vec<_>, _>>()?;
    alerts.sort_by_key(|a| a.status == AlertStatus::Resolved);
    Ok(alerts)
}

fn parse_alert(
    raw: RawAlert,
    group_key: &Option<String>,
    receiver: &Option<String>,
) -> Result<ParsedAlert, AlertError> {
    let status = AlertStatus::parse(&raw.status)
        .ok_or_else(|| AlertError::UnknownStatus(raw.status.clone()))?;
    let severity_label = raw.labels.get(SEVERITY_LABEL).cloned();
    let severity = Severity::from_label(severity_label.as_deref());
    let fingerprint = stable_fingerprint(&raw.labels);
    let label = |keys: &[&str]| keys.iter().find_map(|k| raw.labels.get(*k).cloned());
    let service = label(&["service", "app", "job"]);
    let env = label(&["env", "environment"]);
    // Alertmanager manda `endsAt` en el año 1 (o en el futuro) mientras la alerta dispara.
    let ends_at = match status {
        AlertStatus::Resolved => raw.ends_at.filter(|t| t.timestamp() > 0),
        AlertStatus::Firing => None,
    };
    let labels: BTreeMap<&String, String> = raw
        .labels
        .iter()
        .map(|(k, v)| (k, truncate(v, MAX_LABEL_CHARS).0))
        .collect();
    let annotations: BTreeMap<&String, String> = raw
        .annotations
        .iter()
        .take(MAX_ANNOTATIONS)
        .map(|(k, v)| (k, truncate(v, MAX_ANNOTATION_CHARS).0))
        .collect();
    let payload = json!({
        "status": status.as_str(),
        "severity": severity.as_str(),
        "severity_label": severity_label,
        "alertname": raw.labels.get("alertname"),
        "labels": labels,
        "annotations": annotations,
        "starts_at": raw.starts_at,
        "ends_at": ends_at,
        "generator_url": raw.generator_url,
        "dashboard_url": raw.dashboard_url,
        "upstream_fingerprint": raw.fingerprint,
        "group_key": group_key,
        "receiver": receiver,
    });
    Ok(ParsedAlert {
        status,
        fingerprint,
        severity,
        starts_at: raw.starts_at,
        ends_at,
        service,
        env,
        payload,
    })
}

impl ParsedAlert {
    pub fn snapshot(&self) -> AlertSnapshot {
        AlertSnapshot {
            status: self.status,
            severity: self.severity,
        }
    }

    /// `dedupe_key = fingerprint + severidad + estado + startsAt`. La severidad entra porque
    /// el fingerprint no la incluye y dos reglas (warning y critical) pueden empezar juntas.
    fn base_key(&self, source: EventSource) -> String {
        format!(
            "{}:alert:{}:{}:{}:{}",
            source_tag(source),
            self.fingerprint,
            self.severity.as_str(),
            self.status.as_str(),
            self.starts_at.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        )
    }

    /// `alert.firing` o `alert.resolved`.
    pub fn event(
        &self,
        source: EventSource,
        escalated: bool,
        raw_ref: &RawRef,
        ctx: &EventContext,
    ) -> CanonicalEvent {
        let kind = match self.status {
            AlertStatus::Firing => "alert.firing",
            AlertStatus::Resolved => "alert.resolved",
        };
        let occurred_at = match self.status {
            AlertStatus::Firing => self.starts_at,
            AlertStatus::Resolved => self.ends_at.unwrap_or(ctx.received_at),
        };
        self.build(
            source,
            kind,
            self.base_key(source),
            escalated,
            occurred_at,
            raw_ref,
            ctx,
        )
    }

    /// La misma alerta `firing` reenviada por `repeat_interval`. Los reintentos de una misma
    /// notificación dentro del mismo minuto colapsan en uno.
    pub fn repeated_event(
        &self,
        source: EventSource,
        raw_ref: &RawRef,
        ctx: &EventContext,
    ) -> CanonicalEvent {
        let key = format!(
            "{}:repeat:{}",
            self.base_key(source),
            ctx.received_at.timestamp().div_euclid(60)
        );
        self.build(
            source,
            "alert.repeated",
            key,
            false,
            ctx.received_at,
            raw_ref,
            ctx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        &self,
        source: EventSource,
        kind: &str,
        dedupe_key: String,
        escalated: bool,
        occurred_at: DateTime<Utc>,
        raw_ref: &RawRef,
        ctx: &EventContext,
    ) -> CanonicalEvent {
        let mut payload = self.payload.clone();
        payload["escalated"] = Value::Bool(escalated);
        CanonicalEvent {
            id: ctx.id,
            tenant_id: ctx.tenant,
            source,
            kind: EventKind::new(kind),
            dedupe_key: DedupeKey::new(dedupe_key),
            correlation_id: ctx.correlation_id,
            occurred_at,
            subject: Subject {
                service: self.service.clone(),
                env: self.env.clone(),
                fingerprint: Some(self.fingerprint.clone()),
                ..Subject::default()
            },
            payload,
            raw_ref: raw_ref.clone(),
        }
    }
}

fn source_tag(source: EventSource) -> &'static str {
    match source {
        EventSource::Grafana => "grafana",
        _ => "alertmanager",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn fingerprint_ignores_severity_and_order() {
        let warning = labels(&[
            ("alertname", "HighLatency"),
            ("service", "api"),
            ("severity", "warning"),
        ]);
        let critical = labels(&[
            ("severity", "critical"),
            ("service", "api"),
            ("alertname", "HighLatency"),
        ]);
        let other = labels(&[("alertname", "HighLatency"), ("service", "web")]);
        assert_eq!(stable_fingerprint(&warning), stable_fingerprint(&critical));
        assert_ne!(stable_fingerprint(&warning), stable_fingerprint(&other));
        assert_eq!(stable_fingerprint(&warning).len(), 16);
        // Sin ambigüedad entre clave y valor.
        assert_ne!(
            stable_fingerprint(&labels(&[("ab", "c")])),
            stable_fingerprint(&labels(&[("a", "bc")]))
        );
    }

    #[test]
    fn severity_normalization_and_order() {
        assert_eq!(Severity::from_label(Some("CRITICAL")), Severity::Critical);
        assert_eq!(Severity::from_label(Some("page")), Severity::Critical);
        assert_eq!(Severity::from_label(Some("warn")), Severity::Warning);
        assert_eq!(Severity::from_label(Some("high")), Severity::Error);
        assert_eq!(Severity::from_label(None), Severity::Info);
        assert!(Severity::Critical > Severity::Warning);
    }

    fn alert(status: &str, severity: &str) -> ParsedAlert {
        let body = json!({
            "version": "4", "status": status, "groupKey": "{}:{}", "receiver": "ak",
            "alerts": [{
                "status": status,
                "labels": {"alertname": "X", "severity": severity},
                "startsAt": "2026-10-06T10:00:00Z",
                "endsAt": "0001-01-01T00:00:00Z"
            }]
        });
        normalize_alerts(&serde_json::to_vec(&body).unwrap())
            .unwrap()
            .remove(0)
    }

    #[test]
    fn escalation_only_from_a_lower_firing_severity() {
        let critical = alert("firing", "critical");
        let firing = |s| AlertSnapshot {
            status: AlertStatus::Firing,
            severity: s,
        };
        assert!(escalated(Some(&firing(Severity::Warning)), &critical));
        assert!(!escalated(Some(&firing(Severity::Critical)), &critical));
        assert!(!escalated(None, &critical));
        let resolved = AlertSnapshot {
            status: AlertStatus::Resolved,
            severity: Severity::Warning,
        };
        assert!(!escalated(Some(&resolved), &critical));
        assert!(!escalated(
            Some(&firing(Severity::Warning)),
            &alert("resolved", "critical")
        ));
    }

    #[test]
    fn snapshot_roundtrips_through_the_payload() {
        let a = alert("firing", "warning");
        assert_eq!(AlertSnapshot::from_payload(&a.payload), Some(a.snapshot()));
        assert_eq!(a.ends_at, None);
    }

    #[test]
    fn rejects_empty_and_unknown_status() {
        let empty = br#"{"version":"4","status":"firing","alerts":[]}"#;
        assert!(matches!(normalize_alerts(empty), Err(AlertError::Empty)));
        let odd =
            br#"{"alerts":[{"status":"pending","labels":{},"startsAt":"2026-10-06T10:00:00Z"}]}"#;
        assert!(matches!(
            normalize_alerts(odd),
            Err(AlertError::UnknownStatus(_))
        ));
        assert!(matches!(
            normalize_alerts(b"no"),
            Err(AlertError::Malformed(_))
        ));
    }
}
