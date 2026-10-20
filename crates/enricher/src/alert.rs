//! La alerta de origen: lo que ingress (E1-S3) dejó en el evento `alert.firing`.

use std::collections::BTreeMap;

use ak_domain::EventSource;
use ak_store::events::StoredEvent;
use ak_worldmodel::valid_key;
use chrono::{DateTime, Utc};
use serde_json::Value;

/// Tope de la expresión PromQL que se toma del `generatorURL`.
pub const MAX_EXPR_CHARS: usize = 1000;

/// Alerta que originó el issue. Los textos vienen de terceros y todavía no se limpiaron.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertInfo {
    pub source: &'static str,
    pub name: Option<String>,
    pub severity: Option<String>,
    pub fingerprint: Option<String>,
    /// Solo si pasa `valid_key` (va a plantillas de consultas y al modelo del mundo).
    pub service: Option<String>,
    pub env: Option<String>,
    pub repo: Option<String>,
    pub since: DateTime<Utc>,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
    pub generator_url: Option<String>,
}

/// La alerta de un `alert.firing` de Alertmanager o Grafana; `None` para cualquier otro evento.
pub fn from_event(stored: &StoredEvent) -> Option<AlertInfo> {
    let event = &stored.event;
    if event.kind.as_str() != "alert.firing" {
        return None;
    }
    let source = match event.source {
        EventSource::Alertmanager => "alertmanager",
        EventSource::Grafana => "grafana",
        EventSource::Github
        | EventSource::Gitlab
        | EventSource::Hook
        | EventSource::Slack
        | EventSource::Teams
        | EventSource::Internal => return None,
    };
    let p = &event.payload;
    let text = |field: &str| p.get(field).and_then(Value::as_str).map(str::to_owned);
    let map = |field: &str| -> BTreeMap<String, String> {
        p.get(field)
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let key = |v: &Option<String>| v.clone().filter(|s| valid_key(s));
    let since = p
        .get("starts_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map_or(event.occurred_at, |t| t.with_timezone(&Utc));
    Some(AlertInfo {
        source,
        name: text("alertname"),
        severity: text("severity"),
        fingerprint: key(&event.subject.fingerprint),
        service: key(&event.subject.service),
        env: key(&event.subject.env),
        repo: key(&event.subject.repo),
        since,
        labels: map("labels"),
        annotations: map("annotations"),
        generator_url: text("generator_url"),
    })
}

impl AlertInfo {
    /// Puntero al runbook de las anotaciones, si hay.
    pub fn runbook(&self) -> Option<&str> {
        ["runbook_url", "runbook", "runbook_link"]
            .iter()
            .find_map(|k| self.annotations.get(*k))
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
    }

    /// Expresión PromQL de la alerta: `g0.expr` del `generatorURL` de Prometheus.
    pub fn expr(&self) -> Option<String> {
        generator_expr(self.generator_url.as_deref()?)
    }
}

/// `g0.expr` de la query de un `generatorURL` (`/graph?g0.expr=...&g0.tab=1`), decodificado.
pub fn generator_expr(url: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let query = query.split('#').next().unwrap_or(query);
    let raw = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("g0.expr="))?;
    let expr = percent_decode(raw)?;
    let expr = expr.trim();
    (!expr.is_empty()
        && expr.chars().count() <= MAX_EXPR_CHARS
        && !expr.chars().any(char::is_control))
    .then(|| expr.to_owned())
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = raw.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::generator_expr;

    #[test]
    fn expr_comes_from_the_generator_url() {
        let url = "http://prom:9090/graph?g0.expr=rate%28http_errors_total%7Bjob%3D%22api%22%7D%5B5m%5D%29+%3E+0.1&g0.tab=1";
        assert_eq!(
            generator_expr(url).as_deref(),
            Some("rate(http_errors_total{job=\"api\"}[5m]) > 0.1")
        );
    }

    #[test]
    fn bad_generator_urls_give_nothing() {
        let long = format!("http://p/graph?g0.expr={}", "a".repeat(1001));
        for url in [
            "http://grafana/alerting/list",
            "http://p/graph?g0.tab=1",
            "http://p/graph?g0.expr=",
            "http://p/graph?g0.expr=%ZZ",
            "http://p/graph?g0.expr=a%0Ab",
            "http://p/graph?g0.expr=%FF",
            long.as_str(),
        ] {
            assert_eq!(generator_expr(url), None, "{url}");
        }
    }
}
