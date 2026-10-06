#![forbid(unsafe_code)]
//! `akctl`: CLI mínima de operador (esqueleto vertical, ADR-0018). Se conecta como el usuario
//! de la aplicación (`AK_APP_DATABASE_URL`). La API HTTP (E9-S1) la reemplaza como frontera.

use std::fmt::Write as _;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_ledger::{LedgerError, LedgerRepository};
use ak_rules::{RouterConsumer, RulesError, issue_from_outcome};
use ak_store::issues::IssueRecord;
use ak_store::{PgPool, StoreError, bus, events, issues, reports};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
const RECENT: i64 = 10;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    #[error(transparent)]
    Rules(#[from] RulesError),
    #[error("la tabla de ruteo no creó un issue para el pedido (decisión {0})")]
    NotRouted(String),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub const USAGE: &str = "uso:
  akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>]
                     [--max-attempts <n>] [--priority <n>]
  akctl status [--json]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub role: String,
    pub title: String,
    pub body: String,
    /// Verificador mínimo del issue (manda sobre el del rol). Viaja en el evento de origen.
    pub verify_cmd: Option<String>,
    pub max_attempts: u32,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    CreateIssue(IssueRequest),
    Status { json: bool },
}

/// Parser a mano: dos subcomandos no justifican una dependencia.
pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let usage = |msg: &str| CliError::Usage(format!("{msg}\n{USAGE}"));
    match args.first().map(String::as_str) {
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
            }))
        }
        _ => Err(usage("subcomando desconocido")),
    }
}

/// Agrega el evento de origen (`issue.requested`) y lo enruta en la misma transacción: el
/// issue lo crea el router (regla `create_issue` para `issue.requested` interno, E2-S1), igual
/// que para cualquier otro evento. El reclamo del consumidor `router` queda en esa transacción,
/// así que el router del worker no lo vuelve a procesar. Si la tabla no crea un issue, no queda
/// nada escrito. El issue nace `open` con un evento nuevo: es accionable (ADR-0003).
pub async fn create_issue(
    pool: &PgPool,
    tenant: TenantId,
    request: &IssueRequest,
    router: &RouterConsumer,
) -> Result<IssueRecord, CliError> {
    let mut tx = pool.begin().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await?;
    let event_id = Uuid::now_v7();
    let correlation_id = CorrelationId::from_uuid(Uuid::now_v7());
    let mut payload = serde_json::json!({
        "role": request.role,
        "title": request.title,
        "body": request.body,
        "priority": request.priority,
        "max_attempts": request.max_attempts,
        "requested_by": "akctl",
    });
    if let Some(cmd) = &request.verify_cmd {
        payload["verify_cmd"] = serde_json::Value::String(cmd.clone());
    }
    let event = CanonicalEvent {
        id: EventId::from_uuid(event_id),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new("issue.requested"),
        dedupe_key: DedupeKey::new(format!("akctl:issue:{event_id}")),
        correlation_id,
        occurred_at: now,
        subject: Subject::default(),
        payload,
        raw_ref: RawRef::new(format!("internal:akctl/{event_id}")),
    };
    let appended = events::append(&mut tx, &event).await?;
    let stored = events::get(&mut tx, appended.id())
        .await?
        .ok_or(StoreError::NotFound {
            entity: "event",
            id: event_id,
        })?;
    let outcome = bus::process_in(&mut tx, router, &stored)
        .await?
        .unwrap_or_default();
    let created = (outcome["decision"] == "create_issue")
        .then(|| issue_from_outcome(&outcome))
        .flatten();
    let Some(issue_id) = created else {
        let decision = outcome["decision"].as_str().unwrap_or("ninguna").to_owned();
        tx.rollback().await?;
        return Err(CliError::NotRouted(decision));
    };
    let issue = issues::get(&mut tx, issue_id)
        .await?
        .ok_or(StoreError::NotFound {
            entity: "issue",
            id: issue_id.as_uuid(),
        })?;
    tx.commit().await?;
    Ok(issue)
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
            })
        );
    }

    #[test]
    fn rejects_missing_role_and_unknown_flags() {
        assert!(parse_args(&args(&["issue", "create", "--title", "x"])).is_err());
        assert!(parse_args(&args(&["issue", "create", "--role", "d", "--bogus", "1"])).is_err());
        assert!(parse_args(&args(&["status", "--yaml"])).is_err());
        assert_eq!(
            parse_args(&args(&["status", "--json"])).unwrap(),
            Command::Status { json: true }
        );
    }
}
