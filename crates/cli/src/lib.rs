#![forbid(unsafe_code)]
//! `akctl`: CLI mínima de operador (esqueleto vertical, ADR-0018). Se conecta como el usuario
//! de la aplicación (`AK_APP_DATABASE_URL`). También administra las API keys de la API HTTP
//! (E9-S1, ADR-0021): la key completa se muestra una sola vez, al crearla.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ak_api::Scope;
use ak_api::objectives::{KeyResult, Objective};
use ak_domain::{Comparator, CorrelationId, EventId, MetricSource, TenantId, VerifierMetric};
use ak_ledger::{LedgerError, LedgerRepository};
use ak_scheduler::objectives::{MetricSources, ObjectiveTracker, RecomputeReport};
use ak_store::issues::IssueRecord;
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use ak_store::{PgPool, StoreError, api_keys, issues, reports};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const DEFAULT_MAX_PENDING_REENTRIES: u32 = 3;
const RECENT: i64 = 10;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no se pudo generar la key: {0}")]
    Random(String),
    #[error(transparent)]
    Objectives(#[from] ak_scheduler::objectives::ObjectiveError),
    #[error("no existe el objetivo {0} en este tenant")]
    ObjectiveNotFound(Uuid),
}

pub const USAGE: &str = "uso:
  akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>]
                     [--max-attempts <n>] [--priority <n>] [--objective <id>]
  akctl status [--json]
  akctl objective create --title <título> --owner-role <rol> --by <humano> [--description <texto>]
                         [--deadline <RFC 3339>] [--stall-after-runs <n>] [--stall-after-days <n>]
  akctl objective kr add <objetivo> --metric <nombre> --op <comparador> --target <número>
                         --source verifier|prometheus|forge --query <consulta> --by <humano>
                         (comparador: <, <=, >, >= o ==)
  akctl objective close <objetivo> --by <humano>
  akctl objective list [--json]
  akctl objective show <objetivo> [--json]
  akctl objective recompute <objetivo>
  akctl key create --owner <humano> --scopes <read,operate,approve> [--label <texto>]
  akctl key revoke <prefijo> --by <humano>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub role: String,
    pub title: String,
    pub body: String,
    /// Verificador mínimo del issue (manda sobre el del rol). Viaja en el evento de origen.
    pub verify_cmd: Option<String>,
    pub max_attempts: u32,
    pub priority: i32,
    /// Objetivo al que contribuye el issue (E8-S3).
    pub objective_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectiveRequest {
    pub title: String,
    pub description: String,
    pub owner_role: String,
    pub deadline: Option<DateTime<Utc>>,
    pub stall_after_runs: u32,
    pub stall_after_days: u32,
    /// Humano que lo define.
    pub by: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeyResultRequest {
    pub objective_id: Uuid,
    pub metric: String,
    pub comparator: Comparator,
    pub target: f64,
    pub source: MetricSource,
    pub query: String,
    pub by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRequest {
    /// Humano dueño de la key: su identidad queda en lo que la key haga (p. ej. reabrir).
    pub owner: String,
    pub scopes: Vec<Scope>,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    CreateIssue(IssueRequest),
    Status { json: bool },
    CreateKey(KeyRequest),
    RevokeKey { prefix: String, by: String },
    CreateObjective(ObjectiveRequest),
    AddKeyResult(KeyResultRequest),
    CloseObjective { id: Uuid, by: String },
    ListObjectives { json: bool },
    ShowObjective { id: Uuid, json: bool },
    RecomputeObjective { id: Uuid },
}

impl Command {
    /// Definir y cerrar objetivos es humano: va por la conexión de operador
    /// (`AK_OPERATOR_DATABASE_URL`), no por la de la aplicación (ADR-0026).
    pub const fn needs_operator(&self) -> bool {
        match self {
            Self::CreateObjective(_) | Self::AddKeyResult(_) | Self::CloseObjective { .. } => true,
            Self::CreateIssue(_)
            | Self::Status { .. }
            | Self::CreateKey(_)
            | Self::RevokeKey { .. }
            | Self::ListObjectives { .. }
            | Self::ShowObjective { .. }
            | Self::RecomputeObjective { .. } => false,
        }
    }
}

/// Pares `--flag valor`; falla con una flag fuera de `allowed` o sin valor.
fn flags<'a>(
    args: &'a [String],
    allowed: &[&str],
    usage: &dyn Fn(&str) -> CliError,
) -> Result<BTreeMap<&'a str, &'a str>, CliError> {
    let mut out = BTreeMap::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err(usage(&format!("opción desconocida {flag}")));
        }
        let value = rest
            .next()
            .ok_or_else(|| usage(&format!("falta el valor de {flag}")))?;
        out.insert(flag.as_str(), value.as_str());
    }
    Ok(out)
}

fn parse_objective(args: &[String], usage: &dyn Fn(&str) -> CliError) -> Result<Command, CliError> {
    let id = |raw: Option<&String>| {
        raw.and_then(|r| r.parse::<Uuid>().ok())
            .ok_or_else(|| usage("falta el id del objetivo (uuid)"))
    };
    let json_flag = |rest: &[String]| match rest {
        [] => Ok(false),
        [flag] if flag == "--json" => Ok(true),
        _ => Err(usage("argumentos inválidos")),
    };
    let required = |map: &BTreeMap<&str, &str>, name: &str| {
        map.get(name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| usage(&format!("falta {name}")))
    };
    let number = |map: &BTreeMap<&str, &str>, name: &str, default: u32| match map.get(name) {
        None => Ok(default),
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| usage(&format!("{name} debe ser un entero positivo"))),
    };
    let rest = |from: usize| args.get(from..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("create") => {
            let map = flags(
                rest(1),
                &[
                    "--title",
                    "--owner-role",
                    "--by",
                    "--description",
                    "--deadline",
                    "--stall-after-runs",
                    "--stall-after-days",
                ],
                usage,
            )?;
            let deadline = map
                .get("--deadline")
                .map(|d| {
                    DateTime::parse_from_rfc3339(d)
                        .map(|d| d.with_timezone(&Utc))
                        .map_err(|_| usage("--deadline va en RFC 3339 (2026-12-31T00:00:00Z)"))
                })
                .transpose()?;
            Ok(Command::CreateObjective(ObjectiveRequest {
                title: required(&map, "--title")?,
                description: map.get("--description").copied().unwrap_or("").to_owned(),
                owner_role: required(&map, "--owner-role")?,
                deadline,
                stall_after_runs: number(&map, "--stall-after-runs", 5)?,
                stall_after_days: number(&map, "--stall-after-days", 7)?,
                by: required(&map, "--by")?,
            }))
        }
        Some("kr") if args.get(1).map(String::as_str) == Some("add") => {
            let objective_id = id(args.get(2))?;
            let map = flags(
                rest(3),
                &[
                    "--metric", "--op", "--target", "--source", "--query", "--by",
                ],
                usage,
            )?;
            let comparator = Comparator::parse(&required(&map, "--op")?)
                .ok_or_else(|| usage("--op acepta <, <=, >, >= y =="))?;
            let target = required(&map, "--target")?
                .parse::<f64>()
                .ok()
                .filter(|t| t.is_finite())
                .ok_or_else(|| usage("--target debe ser un número finito"))?;
            let source = MetricSource::parse(&required(&map, "--source")?)
                .ok_or_else(|| usage("--source acepta verifier, prometheus y forge"))?;
            let query = required(&map, "--query")?;
            if source == MetricSource::Verifier && VerifierMetric::parse(&query).is_none() {
                return Err(usage(
                    "con --source verifier, --query es issues_done o issues_done_pct",
                ));
            }
            Ok(Command::AddKeyResult(KeyResultRequest {
                objective_id,
                metric: required(&map, "--metric")?,
                comparator,
                target,
                source,
                query,
                by: required(&map, "--by")?,
            }))
        }
        Some("close") => {
            let objective = id(args.get(1))?;
            let map = flags(rest(2), &["--by"], usage)?;
            Ok(Command::CloseObjective {
                id: objective,
                by: required(&map, "--by")?,
            })
        }
        Some("list") => Ok(Command::ListObjectives {
            json: json_flag(rest(1))?,
        }),
        Some("show") => Ok(Command::ShowObjective {
            id: id(args.get(1))?,
            json: json_flag(rest(2))?,
        }),
        Some("recompute") => match rest(1) {
            [raw] => Ok(Command::RecomputeObjective { id: id(Some(raw))? }),
            _ => Err(usage("uso: akctl objective recompute <objetivo>")),
        },
        _ => Err(usage("subcomando de objective desconocido")),
    }
}

/// Parser a mano: pocos subcomandos no justifican una dependencia.
pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let usage = |msg: &str| CliError::Usage(format!("{msg}\n{USAGE}"));
    match args.first().map(String::as_str) {
        Some("objective") => parse_objective(&args[1..], &usage),

        Some("key") if args.get(1).map(String::as_str) == Some("create") => {
            let mut owner = None;
            let mut scopes = None;
            let mut label = String::new();
            let mut rest = args[2..].iter();
            while let Some(flag) = rest.next() {
                let value = rest
                    .next()
                    .ok_or_else(|| usage(&format!("falta el valor de {flag}")))?
                    .clone();
                match flag.as_str() {
                    "--owner" => owner = Some(value),
                    "--scopes" => {
                        let parsed = value
                            .split(',')
                            .map(|s| Scope::parse(s.trim()))
                            .collect::<Option<Vec<_>>>()
                            .ok_or_else(|| usage("--scopes acepta read, operate y approve"))?;
                        scopes = Some(parsed);
                    }
                    "--label" => label = value,
                    other => return Err(usage(&format!("opción desconocida {other}"))),
                }
            }
            Ok(Command::CreateKey(KeyRequest {
                owner: owner
                    .filter(|o| !o.trim().is_empty())
                    .ok_or_else(|| usage("falta --owner"))?,
                scopes: scopes
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| usage("falta --scopes"))?,
                label,
            }))
        }
        Some("key") if args.get(1).map(String::as_str) == Some("revoke") => match &args[2..] {
            [prefix, flag, by] if flag == "--by" && !by.trim().is_empty() => {
                Ok(Command::RevokeKey {
                    prefix: prefix.clone(),
                    by: by.clone(),
                })
            }
            _ => Err(usage("uso: akctl key revoke <prefijo> --by <humano>")),
        },
        Some("status") => match &args[1..] {
            [] => Ok(Command::Status { json: false }),
            [flag] if flag == "--json" => Ok(Command::Status { json: true }),
            _ => Err(usage("argumentos de status inválidos")),
        },
        Some("issue") if args.get(1).map(String::as_str) == Some("create") => {
            let mut role = None;
            let mut title = None;
            let mut body = None;
            let mut verify_cmd = None;
            let mut max_attempts = DEFAULT_MAX_ATTEMPTS;
            let mut priority = 0;
            let mut objective_id = None;
            let mut rest = args[2..].iter();
            while let Some(flag) = rest.next() {
                let value = rest
                    .next()
                    .ok_or_else(|| usage(&format!("falta el valor de {flag}")))?
                    .clone();
                match flag.as_str() {
                    "--role" => role = Some(value),
                    "--title" => title = Some(value),
                    "--body" => body = Some(value),
                    "--verify-cmd" => verify_cmd = Some(value),
                    "--max-attempts" => {
                        max_attempts = value
                            .parse()
                            .map_err(|_| usage("--max-attempts debe ser un entero de 1 a 20"))?;
                    }
                    "--priority" => {
                        priority = value
                            .parse()
                            .map_err(|_| usage("--priority debe ser un entero"))?;
                    }
                    "--objective" => {
                        objective_id = Some(
                            value
                                .parse::<Uuid>()
                                .map_err(|_| usage("--objective debe ser un uuid"))?,
                        );
                    }
                    other => return Err(usage(&format!("opción desconocida {other}"))),
                }
            }
            let required = |v: Option<String>, name: &str| {
                v.filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| usage(&format!("falta {name}")))
            };
            Ok(Command::CreateIssue(IssueRequest {
                role: required(role, "--role")?,
                title: required(title, "--title")?,
                body: body.unwrap_or_default(),
                verify_cmd: verify_cmd.filter(|c| !c.trim().is_empty()),
                max_attempts,
                priority,
                objective_id,
            }))
        }
        _ => Err(usage("subcomando desconocido")),
    }
}

/// Crea el issue por el camino compartido con la API (`issues::request`): evento de origen
/// `issue.requested` e issue `open` en una transacción, accionable para el scheduler (ADR-0003).
pub async fn create_issue(
    pool: &PgPool,
    tenant: TenantId,
    request: &IssueRequest,
) -> Result<IssueRecord, CliError> {
    let mut tx = pool.begin().await?;
    let issue = issues::request(
        &mut tx,
        &issues::IssueRequest {
            tenant_id: tenant,
            role: request.role.clone(),
            title: request.title.clone(),
            body: request.body.clone(),
            verify_cmd: request.verify_cmd.clone(),
            max_attempts: request.max_attempts,
            max_pending_reentries: DEFAULT_MAX_PENDING_REENTRIES,
            priority: request.priority,
            objective_id: request.objective_id,
            channel: "akctl",
            requested_by: "akctl".to_owned(),
            event_id: EventId::from_uuid(Uuid::now_v7()),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        },
    )
    .await?;
    tx.commit().await?;
    Ok(issue)
}

/// Key creada: el prefijo (público, para revocar) y la key completa, que no se vuelve a mostrar.
pub struct CreatedKey {
    pub id: Uuid,
    pub prefix: String,
    pub token: ak_telemetry::Secret<String>,
}

pub async fn create_key(
    pool: &PgPool,
    tenant: TenantId,
    request: &KeyRequest,
) -> Result<CreatedKey, CliError> {
    let generated = ak_api::generate_key().map_err(|e| CliError::Random(e.to_string()))?;
    let mut conn = pool.acquire().await?;
    let id = api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: tenant,
            prefix: generated.prefix.clone(),
            secret_sha256: generated.secret_sha256,
            owner: request.owner.trim().to_owned(),
            label: request.label.clone(),
            scopes: request
                .scopes
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
        },
    )
    .await?;
    Ok(CreatedKey {
        id,
        prefix: generated.prefix,
        token: generated.token,
    })
}

/// `false` si no había una key vigente con ese prefijo.
pub async fn revoke_key(pool: &PgPool, prefix: &str, by: &str) -> Result<bool, CliError> {
    let mut conn = pool.acquire().await?;
    Ok(api_keys::revoke(&mut conn, prefix, by).await?)
}

/// Operador: define el objetivo (sin KR; se agregan con `objective kr add`).
pub async fn create_objective(
    operator: &PgPool,
    tenant: TenantId,
    request: &ObjectiveRequest,
) -> Result<Uuid, CliError> {
    let mut conn = operator.acquire().await?;
    Ok(objectives::create(
        &mut conn,
        &NewObjective {
            tenant_id: tenant,
            title: request.title.clone(),
            description: request.description.clone(),
            owner_role: request.owner_role.clone(),
            deadline: request.deadline,
            stall_after_runs: request.stall_after_runs,
            stall_after_days: request.stall_after_days,
            created_by: request.by.clone(),
        },
    )
    .await?)
}

/// Operador: agrega un KR a un objetivo activo del tenant.
pub async fn add_key_result(
    operator: &PgPool,
    tenant: TenantId,
    request: &KeyResultRequest,
) -> Result<Uuid, CliError> {
    let mut conn = operator.acquire().await?;
    if objectives::get(&mut conn, tenant, request.objective_id)
        .await?
        .is_none()
    {
        return Err(CliError::ObjectiveNotFound(request.objective_id));
    }
    Ok(objectives::add_key_result(
        &mut conn,
        &NewKeyResult {
            objective_id: request.objective_id,
            metric: request.metric.clone(),
            comparator: request.comparator,
            target: request.target,
            source: request.source,
            query: request.query.clone(),
            added_by: request.by.clone(),
        },
    )
    .await?)
}

/// Operador: cierre humano. `false` si el objetivo ya no estaba activo.
pub async fn close_objective(
    operator: &PgPool,
    tenant: TenantId,
    id: Uuid,
    by: &str,
) -> Result<bool, CliError> {
    let mut conn = operator.acquire().await?;
    if objectives::get(&mut conn, tenant, id).await?.is_none() {
        return Err(CliError::ObjectiveNotFound(id));
    }
    Ok(objectives::close(&mut conn, id, by).await?)
}

pub async fn show_objective(
    pool: &PgPool,
    tenant: TenantId,
    id: Uuid,
) -> Result<Objective, CliError> {
    let mut conn = pool.acquire().await?;
    let o = objectives::get(&mut conn, tenant, id)
        .await?
        .ok_or(CliError::ObjectiveNotFound(id))?;
    let krs = objectives::key_results(&mut conn, id).await?;
    Ok(Objective::from_records(
        o,
        krs.into_iter().map(KeyResult::from).collect(),
    ))
}

/// Los objetivos del tenant, del más nuevo al más viejo (hasta 200).
pub async fn list_objectives(pool: &PgPool, tenant: TenantId) -> Result<Vec<Objective>, CliError> {
    let mut conn = pool.acquire().await?;
    let page = objectives::page(&mut conn, tenant, None, None, 200).await?;
    let mut out = Vec::with_capacity(page.items.len());
    for o in page.items {
        let krs = objectives::key_results(&mut conn, o.id).await?;
        out.push(Objective::from_records(
            o,
            krs.into_iter().map(KeyResult::from).collect(),
        ));
    }
    Ok(out)
}

/// Recomputación manual (la misma que corre el worker cada hora): no cuenta como corrida.
pub async fn recompute_objective(
    pool: &PgPool,
    tenant: TenantId,
    id: Uuid,
    prometheus_url: Option<&str>,
) -> Result<RecomputeReport, CliError> {
    let mut conn = pool.acquire().await?;
    if objectives::get(&mut conn, tenant, id).await?.is_none() {
        return Err(CliError::ObjectiveNotFound(id));
    }
    drop(conn);
    let tracker = ObjectiveTracker::new(pool.clone(), MetricSources::from_url(prometheus_url)?);
    Ok(tracker
        .recompute(id, ak_domain::RecomputeTrigger::Periodic)
        .await?)
}

pub fn render_objective(o: &Objective) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}  {:?}  rol {}  «{}»",
        o.id, o.status, o.owner_role, o.title
    );
    let stalled = o
        .stalled_at
        .map(|t| format!(", estancado desde {t}"))
        .unwrap_or_default();
    let _ = writeln!(
        out,
        "  corridas sin progreso {}/{}{stalled}",
        o.runs_without_progress, o.stall_after_runs
    );
    for k in &o.key_results {
        let current = k
            .current
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_owned());
        let comparator = Comparator::from(k.comparator).as_str();
        let error = k
            .last_error
            .as_deref()
            .map(|e| format!("  error: {e}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  KR {} {comparator} {}  actual {current}  {}  [{}]{error}",
            k.metric,
            k.target,
            if k.met { "cumplido" } else { "pendiente" },
            MetricSource::from(k.source).as_str()
        );
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub issues_by_state: Vec<StateCountView>,
    pub issues: Vec<IssueView>,
    pub runs: Vec<RunView>,
    pub ledger: LedgerView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateCountView {
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IssueView {
    pub id: Uuid,
    pub title: String,
    pub role: String,
    pub state: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub block_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunView {
    pub id: Uuid,
    pub issue_id: Uuid,
    pub role: String,
    pub state: String,
    pub outcome: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub ledger_entries: usize,
    pub weighted_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerView {
    pub entries: u64,
    pub weighted_tokens: u64,
    pub unpriced_entries: u64,
    pub cost_micros: u64,
}

pub async fn status(pool: &PgPool) -> Result<StatusReport, CliError> {
    let mut conn = pool.acquire().await?;
    let ledger = LedgerRepository::new(pool.clone());
    let issues_by_state = reports::issue_counts(&mut conn)
        .await?
        .into_iter()
        .map(|c| StateCountView {
            state: c.state,
            count: c.count,
        })
        .collect();
    let issues = reports::recent_issues(&mut conn, RECENT)
        .await?
        .into_iter()
        .map(|i| IssueView {
            id: i.id.as_uuid(),
            title: i.title,
            role: i.role,
            state: i.state,
            attempts: i.attempts,
            max_attempts: i.max_attempts,
            block_reason: i.block_reason,
        })
        .collect();
    let mut runs = Vec::new();
    for r in reports::recent_runs(&mut conn, RECENT).await? {
        let entries = ledger.entries_for_run(r.id).await?;
        runs.push(RunView {
            id: r.id.as_uuid(),
            issue_id: r.issue_id.as_uuid(),
            role: r.role,
            state: r.state,
            outcome: r.outcome,
            started_at: r.started_at,
            ended_at: r.ended_at,
            ledger_entries: entries.len(),
            weighted_tokens: entries.iter().map(|e| e.weighted_tokens).sum(),
        });
    }
    let totals = ledger.totals().await?;
    Ok(StatusReport {
        issues_by_state,
        issues,
        runs,
        ledger: LedgerView {
            entries: totals.entries,
            weighted_tokens: totals.weighted_tokens,
            unpriced_entries: totals.unpriced_entries,
            cost_micros: totals.cost_micros,
        },
    })
}

pub fn render_text(report: &StatusReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Issues por estado:");
    if report.issues_by_state.is_empty() {
        let _ = writeln!(out, "  (ninguno)");
    }
    for c in &report.issues_by_state {
        let _ = writeln!(out, "  {:<17} {}", c.state, c.count);
    }
    let _ = writeln!(out, "\nÚltimos issues:");
    for i in &report.issues {
        let blocked = i
            .block_reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {}  {:<10} {:<9} intentos {}/{}  {}{blocked}",
            short(i.id),
            i.state,
            i.role,
            i.attempts,
            i.max_attempts,
            i.title
        );
    }
    let _ = writeln!(out, "\nÚltimas corridas:");
    if report.runs.is_empty() {
        let _ = writeln!(out, "  (ninguna)");
    }
    for r in &report.runs {
        let _ = writeln!(
            out,
            "  {}  issue {}  {:<9} {:<9} {:<14} asientos {}  ponderados {}",
            short(r.id),
            short(r.issue_id),
            r.role,
            r.state,
            r.outcome.as_deref().unwrap_or("-"),
            r.ledger_entries,
            r.weighted_tokens
        );
    }
    let l = &report.ledger;
    let _ = writeln!(
        out,
        "\nLedger: {} asientos, {} tokens ponderados, {} unpriced, costo {} µUSD",
        l.entries, l.weighted_tokens, l.unpriced_entries, l.cost_micros
    );
    out
}

fn short(id: Uuid) -> String {
    id.to_string()[..8].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_issue_create_with_verify_cmd() {
        let cmd = parse_args(&args(&[
            "issue",
            "create",
            "--role",
            "dev",
            "--title",
            "Arreglar",
            "--body",
            "Detalle",
            "--verify-cmd",
            "test -f x",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::CreateIssue(IssueRequest {
                role: "dev".into(),
                title: "Arreglar".into(),
                body: "Detalle".into(),
                verify_cmd: Some("test -f x".into()),
                max_attempts: DEFAULT_MAX_ATTEMPTS,
                priority: 0,
                objective_id: None,
            })
        );
    }

    #[test]
    fn parses_objective_subcommands() {
        let id = "0190b4c2-7c4e-7000-8000-000000000001";
        let uuid: Uuid = id.parse().unwrap();
        assert_eq!(
            parse_args(&args(&[
                "objective",
                "create",
                "--title",
                "API rápida",
                "--owner-role",
                "dev",
                "--by",
                "ana",
                "--stall-after-runs",
                "3",
            ]))
            .unwrap(),
            Command::CreateObjective(ObjectiveRequest {
                title: "API rápida".into(),
                description: String::new(),
                owner_role: "dev".into(),
                deadline: None,
                stall_after_runs: 3,
                stall_after_days: 7,
                by: "ana".into(),
            })
        );
        let cmd = parse_args(&args(&[
            "objective",
            "kr",
            "add",
            id,
            "--metric",
            "p95_latency_ms",
            "--op",
            "<",
            "--target",
            "300",
            "--source",
            "prometheus",
            "--query",
            "histogram_quantile(0.95, x)",
            "--by",
            "ana",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::AddKeyResult(KeyResultRequest {
                objective_id: uuid,
                metric: "p95_latency_ms".into(),
                comparator: Comparator::Lt,
                target: 300.0,
                source: MetricSource::Prometheus,
                query: "histogram_quantile(0.95, x)".into(),
                by: "ana".into(),
            })
        );
        assert!(cmd.needs_operator());
        assert_eq!(
            parse_args(&args(&["objective", "close", id, "--by", "ana"])).unwrap(),
            Command::CloseObjective {
                id: uuid,
                by: "ana".into()
            }
        );
        let show = parse_args(&args(&["objective", "show", id, "--json"])).unwrap();
        assert_eq!(
            show,
            Command::ShowObjective {
                id: uuid,
                json: true
            }
        );
        assert!(!show.needs_operator());
        assert_eq!(
            parse_args(&args(&["objective", "recompute", id])).unwrap(),
            Command::RecomputeObjective { id: uuid }
        );
        assert_eq!(
            parse_args(&args(&[
                "issue",
                "create",
                "--role",
                "dev",
                "--title",
                "t",
                "--objective",
                id
            ]))
            .unwrap(),
            Command::CreateIssue(IssueRequest {
                role: "dev".into(),
                title: "t".into(),
                body: String::new(),
                verify_cmd: None,
                max_attempts: DEFAULT_MAX_ATTEMPTS,
                priority: 0,
                objective_id: Some(uuid),
            })
        );
        let kr =
            |op: &'static str, target: &'static str, source: &'static str, query: &'static str| {
                vec![
                    "objective",
                    "kr",
                    "add",
                    id,
                    "--metric",
                    "m",
                    "--op",
                    op,
                    "--target",
                    target,
                    "--source",
                    source,
                    "--query",
                    query,
                    "--by",
                    "ana",
                ]
            };
        let bad: Vec<Vec<&str>> = vec![
            vec!["objective", "close", id],
            vec!["objective", "show", "no-uuid"],
            vec!["objective", "create", "--title", "t", "--owner-role", "dev"],
            vec![
                "objective",
                "create",
                "--title",
                "t",
                "--owner-role",
                "dev",
                "--by",
                "a",
                "--deadline",
                "mañana",
            ],
            kr("=>", "1", "forge", "q"),
            kr("<", "inf", "forge", "q"),
            kr("<", "1", "verifier", "otra"),
            kr("<", "1", "jira", "q"),
        ];
        for b in &bad {
            assert!(parse_args(&args(b)).is_err(), "{b:?}");
        }
        assert!(parse_args(&args(&kr("<", "1", "verifier", "issues_done"))).is_ok());
    }

    #[test]
    fn parses_key_create_and_revoke() {
        assert_eq!(
            parse_args(&args(&[
                "key",
                "create",
                "--owner",
                "ana",
                "--scopes",
                "read,operate",
                "--label",
                "ui",
            ]))
            .unwrap(),
            Command::CreateKey(KeyRequest {
                owner: "ana".into(),
                scopes: vec![Scope::Read, Scope::Operate],
                label: "ui".into(),
            })
        );
        assert_eq!(
            parse_args(&args(&["key", "revoke", "0123456789abcdef", "--by", "ana"])).unwrap(),
            Command::RevokeKey {
                prefix: "0123456789abcdef".into(),
                by: "ana".into(),
            }
        );
    }

    #[test]
    fn rejects_missing_role_and_unknown_flags() {
        assert!(parse_args(&args(&["issue", "create", "--title", "x"])).is_err());
        assert!(parse_args(&args(&["issue", "create", "--role", "d", "--bogus", "1"])).is_err());
        assert!(parse_args(&args(&["status", "--yaml"])).is_err());
        assert!(parse_args(&args(&["key", "create", "--owner", "ana"])).is_err());
        assert!(
            parse_args(&args(&[
                "key", "create", "--owner", "ana", "--scopes", "root"
            ]))
            .is_err()
        );
        assert!(parse_args(&args(&["key", "revoke", "abc"])).is_err());
        assert_eq!(
            parse_args(&args(&["status", "--json"])).unwrap(),
            Command::Status { json: true }
        );
    }
}
