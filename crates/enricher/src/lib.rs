#![forbid(unsafe_code)]
//! Enriquecimiento de incidentes (E12-S2, ADR-0070; patrón Content Enricher). Plano de control:
//! sin LLM. Cuando un issue nace de una alerta, [`build`] junta en código un [`IncidentPackage`]
//! acotado (≤ [`MAX_PACKAGE_TOKENS`]) y con procedencia: deploys y cambios desde el último deploy
//! sano (modelo del mundo y log), incidentes relacionados, puntero al runbook, resumen de la
//! métrica de la alerta (Prometheus) y errores de log deduplicados (Loki). El worker lo guarda por
//! issue y lo pone en L2 cercado.

pub mod alert;
pub mod logs;
pub mod scrub;

use std::time::{Duration, Instant};

use ak_context::{HeuristicEstimator, TokenEstimator, neutralize};
use ak_domain::world::{NodeKind, NodeRef, Rel};
use ak_domain::{EventId, IssueId, TenantId};
use ak_scheduler::objectives::Prometheus;
use ak_store::events::StoredEvent;
use ak_store::worldmodel::{self as world, Node};
use ak_store::{PgPool, StoreError, incidents};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use alert::AlertInfo;
pub use logs::{LogGroup, Loki};

/// Tope del paquete renderizado (criterio 1).
pub const MAX_PACKAGE_TOKENS: u32 = 4000;
/// Plazo por defecto de las llamadas externas, juntas, y techo configurable (criterio 1: < 10 s).
pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(8000);
pub const MAX_DEADLINE: Duration = Duration::from_millis(9500);
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_millis(4000);
/// Consulta de logs por defecto; `{service}` se reemplaza por el servicio (una clave válida).
pub const DEFAULT_LOKI_QUERY: &str =
    r#"{service="{service}"} |~ "(?i)(error|exception|panic|fatal)""#;

pub const MAX_LABELS: usize = 12;
pub const MAX_TEXT_CHARS: usize = 300;
pub const MAX_DEPLOYS: i64 = 5;
pub const MAX_COMMITS: usize = 10;
pub const MAX_RELATED: i64 = 5;
pub const MAX_PREVIOUS_ISSUES: i64 = 5;
pub const MAX_RUNBOOKS: usize = 3;
pub const MAX_SERIES: usize = 5;
pub const MAX_SERIES_LABELS: usize = 6;
pub const MAX_REPOS: usize = 2;
/// Puntos de una consulta de rango y ventana máxima.
pub const MAX_POINTS: i64 = 30;
pub const MAX_WINDOW_SECS: i64 = 3 * 3600;
pub const LOOKBACK_SECS: i64 = 30 * 60;
/// Sin deploy sano registrado, los cambios se buscan desde 24 h antes de la alerta.
pub const COMMITS_FALLBACK_SECS: i64 = 24 * 3600;
pub const RELATED_RETENTION_DAYS: i64 = 30;
/// Versión del formato guardado en `incident_packages.package`.
pub const PACKAGE_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum EnrichError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("cliente HTTP: {0}")]
    Http(String),
    #[error("configuración: {0}")]
    Config(String),
}

/// Fuentes externas y plazos.
#[derive(Debug, Clone)]
pub struct EnrichConfig {
    pub prometheus: Option<Prometheus>,
    pub loki: Option<Loki>,
    pub loki_query: String,
    pub deadline: Duration,
}

impl EnrichConfig {
    /// Sin fuentes externas: el paquete sale solo del log y del modelo del mundo.
    pub fn offline() -> Self {
        Self {
            prometheus: None,
            loki: None,
            loki_query: DEFAULT_LOKI_QUERY.to_owned(),
            deadline: DEFAULT_DEADLINE,
        }
    }

    pub fn new(
        prometheus_url: Option<&str>,
        loki_url: Option<&str>,
        loki_query: Option<String>,
        call_timeout: Duration,
        deadline: Duration,
    ) -> Result<Self, EnrichError> {
        if deadline.is_zero() || deadline > MAX_DEADLINE {
            return Err(EnrichError::Config(format!(
                "plazo de enriquecimiento fuera de rango (1..={} ms)",
                MAX_DEADLINE.as_millis()
            )));
        }
        if call_timeout.is_zero() || call_timeout > deadline {
            return Err(EnrichError::Config(
                "el timeout por llamada tiene que ser > 0 y ≤ el plazo total".into(),
            ));
        }
        let loki_query = loki_query.unwrap_or_else(|| DEFAULT_LOKI_QUERY.to_owned());
        if !loki_query.contains("{service}") {
            return Err(EnrichError::Config(
                "la consulta de logs tiene que usar {service}".into(),
            ));
        }
        let prometheus = prometheus_url
            .filter(|u| !u.trim().is_empty())
            .map(|u| Prometheus::with_timeout(u, call_timeout))
            .transpose()
            .map_err(|e| EnrichError::Http(e.to_string()))?;
        let loki = loki_url
            .filter(|u| !u.trim().is_empty())
            .map(|u| Loki::new(u, call_timeout))
            .transpose()
            .map_err(|e| EnrichError::Http(e.without_url().to_string()))?;
        Ok(Self {
            prometheus,
            loki,
            loki_query,
            deadline,
        })
    }
}

/// Estado de una fuente externa en el paquete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Ok,
    NotConfigured,
    NoExpression,
    NoService,
    Timeout,
    Error,
}

impl SourceStatus {
    const fn text(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotConfigured => "no configurado",
            Self::NoExpression => "la alerta no trae expresión PromQL",
            Self::NoService => "la alerta no nombra un servicio válido",
            Self::Timeout => "timeout",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertPart {
    pub event_id: EventId,
    pub source: String,
    pub name: Option<String>,
    pub severity: Option<String>,
    pub fingerprint: Option<String>,
    pub service: Option<String>,
    pub env: Option<String>,
    pub since: DateTime<Utc>,
    pub labels: Vec<(String, String)>,
    pub summary: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunbookRef {
    pub target: String,
    /// `anotación` o `ev:<id>` del procedimiento en el modelo del mundo.
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployLine {
    pub key: String,
    pub outcome: String,
    pub env: Option<String>,
    pub revision: Option<u64>,
    pub at: DateTime<Utc>,
    pub event_id: EventId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommitLine {
    pub repo: String,
    pub head: Option<String>,
    pub message: Option<String>,
    pub commits: Option<u64>,
    pub git_ref: Option<String>,
    pub forced: bool,
    pub at: DateTime<Utc>,
    pub event_id: EventId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RelatedIncident {
    pub key: String,
    pub alertname: Option<String>,
    pub severity: Option<String>,
    pub state: Option<String>,
    pub at: DateTime<Utc>,
    pub event_id: EventId,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreviousIssue {
    pub id: IssueId,
    pub state: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeriesSummary {
    pub labels: Vec<(String, String)>,
    pub first: f64,
    pub min: f64,
    pub max: f64,
    pub last: f64,
    pub points: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricsPart {
    pub status: SourceStatus,
    pub query: Option<String>,
    pub start: i64,
    pub end: i64,
    pub step: i64,
    pub series: Vec<SeriesSummary>,
    /// Series que no entraron (tope o recorte por tamaño).
    pub dropped: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogsPart {
    pub status: SourceStatus,
    pub query: Option<String>,
    pub lines: u32,
    pub groups: Vec<LogGroup>,
    pub dropped: u32,
}

/// El paquete (ARCHITECTURE §8.5). Determinista: mismo log, misma proyección y mismas
/// respuestas externas dan el mismo paquete.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentPackage {
    pub version: u32,
    pub alert: AlertPart,
    pub runbook_refs: Vec<RunbookRef>,
    pub last_healthy: Option<DeployLine>,
    pub recent_deploys: Vec<DeployLine>,
    pub commits_since: DateTime<Utc>,
    pub commits_since_last_healthy: Vec<CommitLine>,
    pub related_incidents: Vec<RelatedIncident>,
    pub previous_issues: Vec<PreviousIssue>,
    pub metrics_snapshot: MetricsPart,
    pub log_errors_deduped: LogsPart,
    /// Elementos quitados para entrar en [`MAX_PACKAGE_TOKENS`].
    pub trimmed: u32,
}

/// Un paquete recién armado.
#[derive(Debug, Clone, PartialEq)]
pub struct Built {
    pub package: IncidentPackage,
    pub text: String,
    pub tokens: u32,
    pub build_ms: u32,
}

/// Lo mínimo del issue que hace falta.
#[derive(Debug, Clone, Copy)]
pub struct IssueRef<'a> {
    pub id: IssueId,
    pub tenant: TenantId,
    pub fingerprint: Option<&'a str>,
}

/// Redacta, limpia y después recorta un texto de terceros (L-710, RH-20). `redact` va antes de
/// `scrub::scrub` para que un secreto estático compuesto (`password=...`, URL con userinfo) se
/// tape entero antes de que el heurístico mute partes.
fn clean(text: &str, redact: &(dyn Fn(&str) -> String + Sync), max: usize) -> String {
    let text = scrub::scrub(&redact(text));
    let one_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > max {
        let mut cut: String = one_line.chars().take(max.saturating_sub(1)).collect();
        cut.push('…');
        cut
    } else {
        one_line
    }
}

/// Redacta y limpia una clave o atributo corto ya acotado (p. ej. `valid_key`) antes de guardarlo
/// en el paquete o mostrarlo en L2 (RH-20).
fn clean_key(text: &str, redact: &(dyn Fn(&str) -> String + Sync)) -> String {
    let text = scrub::scrub(&redact(text));
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn attr(node: &Node, name: &str) -> Option<String> {
    node.attrs
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn deploy_line(node: &Node, redact: &(dyn Fn(&str) -> String + Sync)) -> DeployLine {
    DeployLine {
        key: clean_key(&node.node.key, redact),
        outcome: attr(node, "outcome")
            .map(|o| clean_key(&o, redact))
            .unwrap_or_else(|| "?".into()),
        env: attr(node, "env").map(|e| clean_key(&e, redact)),
        revision: node.attrs.get("deployed_revision").and_then(Value::as_u64),
        at: node.provenance.occurred_at,
        event_id: node.provenance.event_id,
    }
}

/// Arma el paquete del issue que nació de `origin`. `None` si `origin` no es una alerta
/// (`alert.firing` de Alertmanager o Grafana). Nunca abre una transacción: las lecturas van por
/// el pool y las llamadas externas, en paralelo, con el plazo de `config`.
pub async fn build(
    pool: &PgPool,
    issue: IssueRef<'_>,
    origin: &StoredEvent,
    now: DateTime<Utc>,
    config: &EnrichConfig,
    redact: &(dyn Fn(&str) -> String + Sync),
) -> Result<Option<Built>, EnrichError> {
    let started = Instant::now();
    let Some(info) = alert::from_event(origin) else {
        return Ok(None);
    };
    let (start, end, step) = window(info.since, now);

    let external = async {
        let metrics = metrics_part(config, &info, start, end, step, redact);
        let logs = logs_part(config, &info, start, end, redact);
        tokio::join!(
            tokio::time::timeout(config.deadline, metrics),
            tokio::time::timeout(config.deadline, logs)
        )
    };
    let local = local_part(pool, issue, &info, now, redact);
    let ((metrics, logs), local) = tokio::join!(external, local);
    let (runbook_refs, last_healthy, recent_deploys, commits_since, commits, related, previous) =
        local?;
    let metrics = metrics.unwrap_or_else(|_| MetricsPart {
        status: SourceStatus::Timeout,
        query: info
            .expr()
            .map(|q| clean(&q, redact, alert::MAX_EXPR_CHARS)),
        start,
        end,
        step,
        series: Vec::new(),
        dropped: 0,
    });
    let logs = logs.unwrap_or_else(|_| LogsPart {
        status: SourceStatus::Timeout,
        query: None,
        lines: 0,
        groups: Vec::new(),
        dropped: 0,
    });

    let mut runbooks = Vec::new();
    if let Some(r) = info.runbook() {
        runbooks.push(RunbookRef {
            target: clean(r, redact, MAX_TEXT_CHARS),
            from: "anotación".into(),
        });
    }
    runbooks.extend(runbook_refs);
    runbooks.truncate(MAX_RUNBOOKS);

    let mut labels: Vec<(String, String)> = info
        .labels
        .iter()
        .take(MAX_LABELS)
        .map(|(k, v)| (clean(k, redact, 60), clean(v, redact, 120)))
        .collect();
    labels.sort();
    let package = IncidentPackage {
        version: PACKAGE_VERSION,
        alert: AlertPart {
            event_id: origin.event.id,
            source: info.source.to_owned(),
            name: info.name.as_deref().map(|n| clean(n, redact, 120)),
            severity: info.severity.as_deref().map(|s| clean(s, redact, 20)),
            fingerprint: info.fingerprint.as_deref().map(|f| clean_key(f, redact)),
            service: info.service.as_deref().map(|s| clean_key(s, redact)),
            env: info.env.as_deref().map(|e| clean_key(e, redact)),
            since: info.since,
            labels,
            summary: info
                .annotations
                .get("summary")
                .map(|s| clean(s, redact, MAX_TEXT_CHARS)),
            description: info
                .annotations
                .get("description")
                .map(|s| clean(s, redact, MAX_TEXT_CHARS)),
        },
        runbook_refs: runbooks,
        last_healthy,
        recent_deploys,
        commits_since,
        commits_since_last_healthy: commits,
        related_incidents: related,
        previous_issues: previous,
        metrics_snapshot: metrics,
        log_errors_deduped: logs,
        trimmed: 0,
    };
    let (package, text, tokens) = fit(package);
    let build_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
    Ok(Some(Built {
        package,
        text,
        tokens,
        build_ms,
    }))
}

/// Ventana de las consultas de rango: desde [`LOOKBACK_SECS`] antes de la alerta hasta ahora,
/// de [`MAX_WINDOW_SECS`] como mucho y con ≤ [`MAX_POINTS`] puntos.
pub fn window(since: DateTime<Utc>, now: DateTime<Utc>) -> (i64, i64, i64) {
    let end = now.timestamp();
    let start = (since.timestamp() - LOOKBACK_SECS)
        .max(end - MAX_WINDOW_SECS)
        .min(end - LOOKBACK_SECS);
    let step = ((end - start) / MAX_POINTS).max(15);
    (start, end, step)
}

type Local = (
    Vec<RunbookRef>,
    Option<DeployLine>,
    Vec<DeployLine>,
    DateTime<Utc>,
    Vec<CommitLine>,
    Vec<RelatedIncident>,
    Vec<PreviousIssue>,
);

async fn local_part(
    pool: &PgPool,
    issue: IssueRef<'_>,
    info: &AlertInfo,
    now: DateTime<Utc>,
    redact: &(dyn Fn(&str) -> String + Sync),
) -> Result<Local, EnrichError> {
    let tenant = issue.tenant;
    let mut conn = pool.acquire().await.map_err(StoreError::from)?;
    let mut runbooks = Vec::new();
    let mut last_healthy = None;
    let mut deploys = Vec::new();
    let mut related = Vec::new();
    let mut repos: Vec<String> = info
        .repo
        .as_deref()
        .and_then(ak_worldmodel::canonical_repo_key)
        .into_iter()
        .collect();
    let retention = now - chrono::Duration::days(RELATED_RETENTION_DAYS);
    if let Some(service) = info.service.as_deref() {
        last_healthy = world::last_healthy_deploy(&mut conn, tenant, service)
            .await?
            .map(|d| deploy_line(&d, redact));
        deploys = world::of_service(
            &mut conn,
            tenant,
            NodeKind::Deploy,
            service,
            None,
            MAX_DEPLOYS,
        )
        .await?
        .iter()
        .map(|d| deploy_line(d, redact))
        .collect();
        let own = info
            .fingerprint
            .as_deref()
            .map(|fp| format!("{}:{fp}", info.source));
        related = world::of_service(
            &mut conn,
            tenant,
            NodeKind::Incident,
            service,
            None,
            MAX_RELATED + 1,
        )
        .await?
        .into_iter()
        .filter(|i| Some(&i.node.key) != own.as_ref() && i.provenance.occurred_at >= retention)
        .take(usize::try_from(MAX_RELATED).unwrap_or(0))
        .map(|i| RelatedIncident {
            key: clean_key(&i.node.key, redact),
            alertname: attr(&i, "alertname").map(|v| clean(&v, redact, 120)),
            severity: attr(&i, "severity").map(|v| clean(&v, redact, 20)),
            state: attr(&i, "state").map(|v| clean_key(&v, redact)),
            at: i.provenance.occurred_at,
            event_id: i.provenance.event_id,
        })
        .collect();
        let node = NodeRef::new(NodeKind::Service, service);
        for edge in world::edges_of(&mut conn, tenant, &node, &[Rel::Of, Rel::Affects], 50).await? {
            match (edge.rel, edge.from.kind, edge.to.kind) {
                (Rel::BuiltFrom, NodeKind::Service, NodeKind::Repo) => {
                    if let Some(repo_key) = ak_worldmodel::canonical_repo_key(&edge.to.key)
                        && !repos.contains(&repo_key)
                    {
                        repos.push(repo_key);
                    }
                }
                (Rel::AppliesTo, NodeKind::Procedure, _) => {
                    let target = match ak_worldmodel::projection::split_role_key(&edge.from.key) {
                        Some((role, key)) => format!("procedimiento {key} (rol {role})"),
                        None => format!("procedimiento {}", edge.from.key),
                    };
                    runbooks.push(RunbookRef {
                        target: clean(&target, redact, MAX_TEXT_CHARS),
                        from: format!("ev:{}", edge.provenance.event_id),
                    });
                }
                _ => {}
            }
        }
    }
    repos.truncate(MAX_REPOS);
    let commits_since = last_healthy
        .as_ref()
        .map(|d| d.at)
        .unwrap_or(info.since - chrono::Duration::seconds(COMMITS_FALLBACK_SECS));
    let mut commits = Vec::new();
    for repo_key in &repos {
        let Some((source, repo)) = ak_worldmodel::split_repo_key(repo_key) else {
            continue;
        };
        let limit = i64::try_from(MAX_COMMITS).unwrap_or(10);
        for push in
            incidents::pushes_for_repo(&mut conn, tenant, source, repo, commits_since, now, limit)
                .await?
        {
            commits.push(commit_line(repo_key, &push, redact));
        }
    }
    commits.sort_by(|a, b| b.at.cmp(&a.at).then(a.event_id.cmp(&b.event_id)));
    commits.truncate(MAX_COMMITS);
    let previous = match issue.fingerprint {
        Some(fp) => {
            incidents::previous_by_fingerprint(&mut conn, tenant, fp, issue.id, MAX_PREVIOUS_ISSUES)
                .await?
                .into_iter()
                .map(|p| PreviousIssue {
                    id: p.id,
                    state: p.state,
                    created_at: p.created_at,
                })
                .collect()
        }
        None => Vec::new(),
    };
    Ok((
        runbooks,
        last_healthy,
        deploys,
        commits_since,
        commits,
        related,
        previous,
    ))
}

fn commit_line(
    repo: &str,
    push: &StoredEvent,
    redact: &(dyn Fn(&str) -> String + Sync),
) -> CommitLine {
    let p = &push.event.payload;
    let head = p.get("head_commit");
    let head_id = head
        .and_then(|h| h.get("id"))
        .and_then(Value::as_str)
        .filter(|id| id.len() >= 7 && id.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|id| id.chars().take(12).collect());
    CommitLine {
        repo: clean_key(repo, redact),
        head: head_id,
        message: head
            .and_then(|h| h.get("message"))
            .and_then(Value::as_str)
            .map(|m| clean(m, redact, 120)),
        commits: p.get("commit_count").and_then(Value::as_u64),
        git_ref: p
            .get("ref")
            .and_then(Value::as_str)
            .map(|r| clean(r, redact, 80)),
        forced: p.get("forced").and_then(Value::as_bool).unwrap_or(false),
        at: push.event.occurred_at,
        event_id: push.event.id,
    }
}

async fn metrics_part(
    config: &EnrichConfig,
    info: &AlertInfo,
    start: i64,
    end: i64,
    step: i64,
    redact: &(dyn Fn(&str) -> String + Sync),
) -> MetricsPart {
    let mut part = MetricsPart {
        status: SourceStatus::NotConfigured,
        query: None,
        start,
        end,
        step,
        series: Vec::new(),
        dropped: 0,
    };
    let Some(prometheus) = &config.prometheus else {
        return part;
    };
    let Some(expr) = info.expr() else {
        part.status = SourceStatus::NoExpression;
        return part;
    };
    part.query = Some(clean(&expr, redact, alert::MAX_EXPR_CHARS));
    match prometheus.query_range(&expr, start, end, step).await {
        Ok(series) => {
            part.status = SourceStatus::Ok;
            part.dropped = u32::try_from(series.len().saturating_sub(MAX_SERIES)).unwrap_or(0);
            part.series = series
                .into_iter()
                .filter(|s| !s.points.is_empty())
                .take(MAX_SERIES)
                .map(|s| {
                    let values: Vec<f64> = s.points.iter().map(|(_, v)| *v).collect();
                    SeriesSummary {
                        labels: s
                            .labels
                            .into_iter()
                            .take(MAX_SERIES_LABELS)
                            .map(|(k, v)| (clean(&k, redact, 60), clean(&v, redact, 80)))
                            .collect(),
                        first: values[0],
                        min: values.iter().copied().fold(f64::INFINITY, f64::min),
                        max: values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                        last: values[values.len() - 1],
                        points: u32::try_from(values.len()).unwrap_or(u32::MAX),
                    }
                })
                .collect();
        }
        Err(err) => {
            part.status = if err.to_string().contains("timeout") {
                SourceStatus::Timeout
            } else {
                SourceStatus::Error
            };
        }
    }
    part
}

async fn logs_part(
    config: &EnrichConfig,
    info: &AlertInfo,
    start: i64,
    end: i64,
    redact: &(dyn Fn(&str) -> String + Sync),
) -> LogsPart {
    let mut part = LogsPart {
        status: SourceStatus::NotConfigured,
        query: None,
        lines: 0,
        groups: Vec::new(),
        dropped: 0,
    };
    let Some(loki) = &config.loki else {
        return part;
    };
    let Some(service) = info.service.as_deref() else {
        part.status = SourceStatus::NoService;
        return part;
    };
    // `valid_key` no admite comillas ni barras invertidas: el valor no rompe el selector.
    let query = config.loki_query.replace("{service}", service);
    part.query = Some(clean(&query, redact, alert::MAX_EXPR_CHARS));
    match loki.query_range(&query, start, end).await {
        Ok(lines) => {
            part.status = SourceStatus::Ok;
            part.lines = u32::try_from(lines.len()).unwrap_or(u32::MAX);
            let normalized = lines
                .iter()
                .map(|l| logs::normalize(&scrub::scrub(&redact(l))));
            let (groups, dropped) = logs::dedupe(normalized);
            part.groups = groups;
            part.dropped = dropped;
        }
        Err(err) => {
            part.status = if err.0 == "timeout" {
                SourceStatus::Timeout
            } else {
                SourceStatus::Error
            };
        }
    }
    part
}

/// Recorta el paquete hasta que su texto entra en [`MAX_PACKAGE_TOKENS`]: primero logs (hasta
/// 10), series (hasta 1), commits (hasta 3) e incidentes (hasta 2); después lo que quede, en el
/// mismo orden. Devuelve el paquete recortado, su texto y sus tokens.
pub fn fit(mut package: IncidentPackage) -> (IncidentPackage, String, u32) {
    let estimator = HeuristicEstimator;
    loop {
        let text = render(&package);
        let tokens = estimator.estimate(&text);
        if tokens <= MAX_PACKAGE_TOKENS || !trim_one(&mut package) {
            return (package, text, tokens);
        }
        package.trimmed += 1;
    }
}

fn trim_one(p: &mut IncidentPackage) -> bool {
    let logs = &mut p.log_errors_deduped.groups;
    let series = &mut p.metrics_snapshot.series;
    let commits = &mut p.commits_since_last_healthy;
    let related = &mut p.related_incidents;
    if logs.len() > 10 {
        logs.pop();
        p.log_errors_deduped.dropped += 1;
    } else if series.len() > 1 {
        series.pop();
        p.metrics_snapshot.dropped += 1;
    } else if commits.len() > 3 {
        commits.pop();
    } else if related.len() > 2 {
        related.pop();
    } else if !logs.is_empty() {
        logs.pop();
        p.log_errors_deduped.dropped += 1;
    } else if !series.is_empty() {
        series.pop();
        p.metrics_snapshot.dropped += 1;
    } else if !commits.is_empty() {
        commits.pop();
    } else if !related.is_empty() {
        related.pop();
    } else if !p.previous_issues.is_empty() {
        p.previous_issues.pop();
    } else if p.recent_deploys.len() > 1 {
        p.recent_deploys.pop();
    } else if !p.alert.labels.is_empty() {
        p.alert.labels.pop();
    } else {
        return false;
    }
    true
}

fn at(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%MZ").to_string()
}

fn unix(t: i64) -> String {
    DateTime::from_timestamp(t, 0).map_or_else(|| t.to_string(), at)
}

fn num(v: f64) -> String {
    let text = format!("{v:.4}");
    let text = text.trim_end_matches('0').trim_end_matches('.');
    if text.is_empty() || text == "-" {
        "0".to_owned()
    } else {
        text.to_owned()
    }
}

/// Texto del paquete para L2. Los textos de terceros ya llegan limpios y recortados; acá se
/// neutralizan los caracteres invisibles (lo hace también la cerca, y es idempotente).
pub fn render(p: &IncidentPackage) -> String {
    let n = |s: &str| neutralize(s);
    let opt = |s: &Option<String>| s.as_deref().map_or_else(|| "?".to_owned(), neutralize);
    let a = &p.alert;
    let mut out = Vec::new();
    out.push(format!(
        "Alerta {} ({}) · servicio {} · entorno {} · desde {} · huella {} · {} · ev:{}",
        opt(&a.name),
        opt(&a.severity),
        opt(&a.service),
        opt(&a.env),
        at(a.since),
        opt(&a.fingerprint),
        a.source,
        a.event_id
    ));
    if let Some(s) = &a.summary {
        out.push(format!("resumen: {}", n(s)));
    }
    if let Some(d) = &a.description {
        out.push(format!("descripción: {}", n(d)));
    }
    if !a.labels.is_empty() {
        let labels: Vec<String> = a
            .labels
            .iter()
            .map(|(k, v)| format!("{}={}", n(k), n(v)))
            .collect();
        out.push(format!("etiquetas: {}", labels.join(", ")));
    }
    out.push(String::new());
    if p.runbook_refs.is_empty() {
        out.push("Runbook: ninguno registrado".into());
    } else {
        for r in &p.runbook_refs {
            out.push(format!("Runbook: {} ({})", n(&r.target), r.from));
        }
    }
    out.push(String::new());
    out.push("Deploys (modelo del mundo):".into());
    let deploy = |d: &DeployLine| {
        format!(
            "{} rev {} en {} · {} · ev:{}",
            d.outcome,
            d.revision.map_or_else(|| "?".into(), |r| r.to_string()),
            opt(&d.env),
            at(d.at),
            d.event_id
        )
    };
    match &p.last_healthy {
        Some(d) => out.push(format!("- último sano: {}", deploy(d))),
        None => out.push("- último sano: ninguno registrado".into()),
    }
    for d in &p.recent_deploys {
        out.push(format!("- {}", deploy(d)));
    }
    out.push(String::new());
    out.push(format!(
        "Cambios desde {} ({}):",
        at(p.commits_since),
        if p.last_healthy.is_some() {
            "último deploy sano"
        } else {
            "24 h antes de la alerta"
        }
    ));
    if p.commits_since_last_healthy.is_empty() {
        out.push("- ninguno registrado".into());
    }
    for c in &p.commits_since_last_healthy {
        out.push(format!(
            "- {} {} \"{}\" ({} commits{}, {}) · {} · ev:{}",
            c.repo,
            c.head.as_deref().unwrap_or("?"),
            opt(&c.message),
            c.commits.map_or_else(|| "?".into(), |x| x.to_string()),
            if c.forced { ", forzado" } else { "" },
            opt(&c.git_ref),
            at(c.at),
            c.event_id
        ));
    }
    out.push(String::new());
    out.push("Incidentes relacionados:".into());
    if p.related_incidents.is_empty() && p.previous_issues.is_empty() {
        out.push("- ninguno registrado".into());
    }
    for r in &p.related_incidents {
        out.push(format!(
            "- {} {} {} {} · {} · ev:{}",
            r.key,
            opt(&r.alertname),
            opt(&r.severity),
            opt(&r.state),
            at(r.at),
            r.event_id
        ));
    }
    for i in &p.previous_issues {
        out.push(format!(
            "- issue anterior con la misma huella {} ({}) · {}",
            i.id,
            i.state,
            at(i.created_at)
        ));
    }
    out.push(String::new());
    let m = &p.metrics_snapshot;
    match m.status {
        SourceStatus::Ok => {
            out.push(format!(
                "Métricas (prometheus, `{}`, {} a {}, paso {} s):",
                opt(&m.query).replace('`', "'"),
                unix(m.start),
                unix(m.end),
                m.step
            ));
            if m.series.is_empty() {
                out.push("- sin datos en la ventana".into());
            }
            for s in &m.series {
                let labels: Vec<String> = s
                    .labels
                    .iter()
                    .map(|(k, v)| format!("{}=\"{}\"", n(k), n(v)))
                    .collect();
                out.push(format!(
                    "- {{{}}} primero {} · mín {} · máx {} · último {} ({} puntos)",
                    labels.join(","),
                    num(s.first),
                    num(s.min),
                    num(s.max),
                    num(s.last),
                    s.points
                ));
            }
            if m.dropped > 0 {
                out.push(format!("- ({} series más no entraron)", m.dropped));
            }
        }
        other => out.push(format!("Métricas: omitidas ({})", other.text())),
    }
    out.push(String::new());
    let l = &p.log_errors_deduped;
    match l.status {
        SourceStatus::Ok => {
            out.push(format!(
                "Errores de log (loki, `{}`): {} líneas en {} grupos",
                opt(&l.query).replace('`', "'"),
                l.lines,
                l.groups.len() + l.dropped as usize
            ));
            if l.groups.is_empty() {
                out.push("- ninguna línea en la ventana".into());
            }
            for g in &l.groups {
                out.push(format!("- ×{} {}", g.count, n(&g.line)));
            }
            if l.dropped > 0 {
                out.push(format!("- ({} grupos más no entraron)", l.dropped));
            }
        }
        other => out.push(format!("Errores de log: omitidos ({})", other.text())),
    }
    if p.trimmed > 0 {
        out.push(format!(
            "(paquete recortado: {} elementos menos para entrar en {} tokens)",
            p.trimmed, MAX_PACKAGE_TOKENS
        ));
    }
    out.join("\n")
}

/// Deserializa un paquete guardado (`incident_packages.package`).
pub fn from_stored(value: &Value) -> Option<IncidentPackage> {
    serde_json::from_value(value.clone())
        .ok()
        .filter(|p: &IncidentPackage| p.version == PACKAGE_VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn huge() -> IncidentPackage {
        let id = EventId::from_uuid(uuid::Uuid::nil());
        let t = DateTime::from_timestamp(1_760_000_000, 0).unwrap();
        // Cada carácter no ASCII cuenta como un token: 50 grupos de 200 ya pasan el tope.
        let line = "ñ".repeat(200);
        IncidentPackage {
            version: PACKAGE_VERSION,
            alert: AlertPart {
                event_id: id,
                source: "alertmanager".into(),
                name: Some("X".into()),
                severity: Some("critical".into()),
                fingerprint: Some("fp".into()),
                service: Some("api".into()),
                env: None,
                since: t,
                labels: vec![("a".into(), "b".into())],
                summary: None,
                description: None,
            },
            runbook_refs: Vec::new(),
            last_healthy: None,
            recent_deploys: Vec::new(),
            commits_since: t,
            commits_since_last_healthy: (0..10)
                .map(|_| CommitLine {
                    repo: "acme/api".into(),
                    head: None,
                    message: Some("é".repeat(120)),
                    commits: Some(1),
                    git_ref: None,
                    forced: false,
                    at: t,
                    event_id: id,
                })
                .collect(),
            related_incidents: Vec::new(),
            previous_issues: Vec::new(),
            metrics_snapshot: MetricsPart {
                status: SourceStatus::NotConfigured,
                query: None,
                start: 0,
                end: 0,
                step: 15,
                series: Vec::new(),
                dropped: 0,
            },
            log_errors_deduped: LogsPart {
                status: SourceStatus::Ok,
                query: Some("q".into()),
                lines: 500,
                groups: (0..50)
                    .map(|i| LogGroup {
                        count: 10,
                        line: format!("{i}{line}"),
                    })
                    .collect(),
                dropped: 0,
            },
            trimmed: 0,
        }
    }

    #[test]
    fn oversized_packages_are_trimmed_to_the_cap_logs_first() {
        let before = huge();
        assert!(HeuristicEstimator.estimate(&render(&before)) > MAX_PACKAGE_TOKENS);
        let (package, text, tokens) = fit(before);
        assert!(tokens <= MAX_PACKAGE_TOKENS, "{tokens}");
        assert_eq!(tokens, HeuristicEstimator.estimate(&text));
        assert!(package.trimmed > 0);
        assert!(package.log_errors_deduped.groups.len() < 50);
        assert_eq!(
            package.commits_since_last_healthy.len(),
            10,
            "los logs se recortan antes"
        );
        assert!(text.contains("paquete recortado"));
        assert!(text.contains("grupos más no entraron"));
    }

    #[test]
    fn window_is_bounded() {
        let now = DateTime::from_timestamp(1_760_000_000, 0).unwrap();
        let (start, end, step) = window(now - chrono::Duration::hours(10), now);
        assert_eq!((end - start, step), (MAX_WINDOW_SECS, 360));
        let (start, end, step) = window(now + chrono::Duration::hours(1), now);
        assert_eq!((end - start, step), (LOOKBACK_SECS, 60));
        let (start, _, _) = window(now - chrono::Duration::minutes(5), now);
        assert_eq!(now.timestamp() - start, 35 * 60);
    }

    #[test]
    fn config_rejects_out_of_range_deadlines() {
        let ms = Duration::from_millis;
        assert!(EnrichConfig::new(None, None, None, ms(100), ms(9600)).is_err());
        assert!(EnrichConfig::new(None, None, None, ms(5000), ms(4000)).is_err());
        assert!(
            EnrichConfig::new(None, None, Some("{job=\"x\"}".into()), ms(100), ms(200)).is_err()
        );
        assert!(EnrichConfig::new(None, None, None, ms(100), ms(200)).is_ok());
    }

    #[test]
    fn redact_runs_before_scrub_for_composite_static_secrets() {
        const DSN: &str = "postgres://admin:supersecret@db.internal:5432/prod";
        const KV: &str = "password=s3cr3t-static-value";
        let redact = |text: &str| text.replace(DSN, "[REDACTED]").replace(KV, "[REDACTED]");
        assert_eq!(
            clean(&format!("conn {DSN} failed"), &redact, 200),
            "conn [REDACTED] failed",
            "si scrub corriera antes, mutaría la URL e impediría redactar el host/db completo"
        );
        assert_eq!(
            clean(&format!("cfg {KV} ok"), &redact, 200),
            "cfg [REDACTED] ok",
            "si scrub corriera antes, mutaría password=*** e impediría redactar el secreto estático entero"
        );
    }
}
