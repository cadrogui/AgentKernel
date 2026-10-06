#![forbid(unsafe_code)]
//! `akctl`: CLI mínima de operador (esqueleto vertical, ADR-0018). Se conecta como el usuario
//! de la aplicación (`AK_APP_DATABASE_URL`). También administra las API keys de la API HTTP
//! (E9-S1, ADR-0021): la key completa se muestra una sola vez, al crearla.

use std::fmt::Write as _;

use ak_api::Scope;
use ak_domain::{CorrelationId, EventId, HumanId, IssueId, IssueState, TenantId};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec, BudgetStatus};
use ak_ledger::{LedgerError, LedgerRepository};
use ak_store::issues::IssueRecord;
use ak_store::{PgPool, StoreError, api_keys, issues, pauses, reports};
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
}

pub const USAGE: &str = "uso:
  akctl issue create --role <rol> --title <título> --body <cuerpo> [--verify-cmd <cmd>]
                     [--max-attempts <n>] [--priority <n>]
  akctl status [--json]
  akctl key create --owner <humano> --scopes <read,operate,approve> [--label <texto>]
  akctl key revoke <prefijo> --by <humano>
  akctl budget [--json]
  akctl budget set --scope <tenant|objective:<uuid>|role:<rol>|procedure:<nombre>>
                   --period <day|month> --limit <tokens ponderados> --actor <humano>
                   [--cost-limit <µUSD>] [--soft <pct>] [--hard <pct>]
                   (conexión de operador: AK_OPERATOR_DATABASE_URL)
  akctl breaker reset (--issue <id> | --role <rol>) --actor <humano>
                   (conexión de operador: AK_OPERATOR_DATABASE_URL)";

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
pub struct KeyRequest {
    /// Humano dueño de la key: su identidad queda en lo que la key haga (p. ej. reabrir).
    pub owner: String,
    pub scopes: Vec<Scope>,
    pub label: String,
}

/// `akctl budget set`: lo fija un operador humano (`set_budget`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetRequest {
    pub scope: BudgetScope,
    /// Vacío para `tenant` (se completa con el tenant de la sesión).
    pub scope_id: String,
    pub period: BudgetPeriod,
    pub limit_weighted: u64,
    pub limit_cost_micros: Option<u64>,
    pub soft_pct: u8,
    pub hard_pct: u8,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerTarget {
    Issue(Uuid),
    Role(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    CreateIssue(IssueRequest),
    Status {
        json: bool,
    },
    CreateKey(KeyRequest),
    RevokeKey {
        prefix: String,
        by: String,
    },
    Budgets {
        json: bool,
    },
    SetBudget(BudgetRequest),
    ResetBreaker {
        target: BreakerTarget,
        actor: String,
    },
}

/// Pares `--opción valor` de `args`, en orden; falla con una opción sin valor.
fn flags(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        let value = rest
            .next()
            .ok_or_else(|| format!("falta el valor de {flag}"))?
            .clone();
        out.push((flag.clone(), value));
    }
    Ok(out)
}

fn parse_scope(value: &str) -> Result<(BudgetScope, String), String> {
    let (kind, id) = value.split_once(':').unwrap_or((value, ""));
    let scope = match kind {
        "tenant" => BudgetScope::Tenant,
        "objective" => BudgetScope::Objective,
        "role" => BudgetScope::Role,
        "procedure" => BudgetScope::Procedure,
        _ => return Err(format!("alcance desconocido {kind:?}")),
    };
    match scope {
        BudgetScope::Tenant if !id.is_empty() => {
            Err("--scope tenant no lleva id (es el tenant de la sesión)".to_owned())
        }
        BudgetScope::Objective if id.parse::<Uuid>().is_err() => {
            Err("--scope objective:<uuid> exige un uuid".to_owned())
        }
        BudgetScope::Role | BudgetScope::Procedure if id.trim().is_empty() => {
            Err(format!("--scope {kind}:<nombre> exige un nombre"))
        }
        BudgetScope::Tenant
        | BudgetScope::Objective
        | BudgetScope::Role
        | BudgetScope::Procedure => Ok((scope, id.to_owned())),
    }
}

fn parse_budget_set(args: &[String]) -> Result<BudgetRequest, String> {
    let mut scope = None;
    let mut period = None;
    let mut limit = None;
    let mut cost = None;
    let mut soft = 80u8;
    let mut hard = 100u8;
    let mut actor = None;
    let pct = |v: &str, name: &str| {
        v.parse::<u8>()
            .ok()
            .filter(|p| (1..=100).contains(p))
            .ok_or_else(|| format!("{name} debe ser un entero de 1 a 100"))
    };
    for (flag, value) in flags(args)? {
        match flag.as_str() {
            "--scope" => scope = Some(parse_scope(&value)?),
            "--period" => {
                period = Some(match value.as_str() {
                    "day" => BudgetPeriod::Day,
                    "month" => BudgetPeriod::Month,
                    _ => return Err("--period debe ser day o month".to_owned()),
                });
            }
            "--limit" => {
                limit = Some(
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or("--limit debe ser un entero positivo")?,
                );
            }
            "--cost-limit" => {
                cost = Some(
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or("--cost-limit debe ser un entero positivo")?,
                );
            }
            "--soft" => soft = pct(&value, "--soft")?,
            "--hard" => hard = pct(&value, "--hard")?,
            "--actor" => actor = Some(value),
            other => return Err(format!("opción desconocida {other}")),
        }
    }
    if soft > hard {
        return Err("--soft no puede superar a --hard".to_owned());
    }
    let (scope, scope_id) = scope.ok_or("falta --scope")?;
    Ok(BudgetRequest {
        scope,
        scope_id,
        period: period.ok_or("falta --period")?,
        limit_weighted: limit.ok_or("falta --limit")?,
        limit_cost_micros: cost,
        soft_pct: soft,
        hard_pct: hard,
        actor: actor
            .filter(|a| !a.trim().is_empty())
            .ok_or("falta --actor (identidad del humano)")?,
    })
}

fn parse_breaker_reset(args: &[String]) -> Result<Command, String> {
    let mut target = None;
    let mut actor = None;
    for (flag, value) in flags(args)? {
        let next = match flag.as_str() {
            "--issue" => Some(BreakerTarget::Issue(
                value.parse().map_err(|_| "--issue exige un uuid")?,
            )),
            "--role" if !value.trim().is_empty() => Some(BreakerTarget::Role(value)),
            "--actor" => {
                actor = Some(value);
                None
            }
            other => return Err(format!("opción inválida {other}")),
        };
        if next.is_some() {
            if target.is_some() {
                return Err("usar --issue o --role, no ambos".to_owned());
            }
            target = next;
        }
    }
    Ok(Command::ResetBreaker {
        target: target.ok_or("falta --issue o --role")?,
        actor: actor
            .filter(|a| !a.trim().is_empty())
            .ok_or("falta --actor (identidad del humano)")?,
    })
}

/// Parser a mano: cuatro subcomandos no justifican una dependencia.
pub fn parse_args(args: &[String]) -> Result<Command, CliError> {
    let usage = |msg: &str| CliError::Usage(format!("{msg}\n{USAGE}"));
    match args.first().map(String::as_str) {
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
        Some("budget") => match &args[1..] {
            [] => Ok(Command::Budgets { json: false }),
            [flag] if flag == "--json" => Ok(Command::Budgets { json: true }),
            [sub, rest @ ..] if sub == "set" => parse_budget_set(rest)
                .map(Command::SetBudget)
                .map_err(|m| usage(&m)),
            _ => Err(usage("argumentos de budget inválidos")),
        },
        Some("breaker") if args.get(1).map(String::as_str) == Some("reset") => {
            parse_breaker_reset(&args[2..]).map_err(|m| usage(&m))
        }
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

/// Crea o reemplaza un presupuesto. `pool` debe entrar como operador
/// (`AK_OPERATOR_DATABASE_URL`, miembro de `agentkernel_operator`): la aplicación no puede.
pub async fn set_budget(
    pool: &PgPool,
    tenant: TenantId,
    request: &BudgetRequest,
) -> Result<Uuid, CliError> {
    let scope_id = match request.scope {
        BudgetScope::Tenant => tenant.as_uuid().to_string(),
        BudgetScope::Objective | BudgetScope::Role | BudgetScope::Procedure => {
            request.scope_id.clone()
        }
    };
    let spec = BudgetSpec {
        tenant_id: tenant,
        scope: request.scope,
        scope_id,
        period: request.period,
        limit_weighted: request.limit_weighted,
        limit_cost_micros: request.limit_cost_micros,
        soft_pct: request.soft_pct,
        hard_pct: request.hard_pct,
    };
    let mut conn = pool.acquire().await?;
    Ok(budgets::set(&mut conn, &spec, &HumanId::new(request.actor.clone())).await?)
}

/// Presupuestos del tenant con consumo y remanente del período en curso (`akctl budget`).
pub async fn budget_report(pool: &PgPool, tenant: TenantId) -> Result<Vec<BudgetView>, CliError> {
    let mut conn = pool.acquire().await?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    Ok(budgets::statuses(&mut conn, Some(tenant), now)
        .await?
        .iter()
        .map(BudgetView::from)
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BudgetView {
    pub id: Uuid,
    pub scope: String,
    pub scope_id: String,
    pub period: String,
    pub period_start: DateTime<Utc>,
    pub limit_weighted: u64,
    pub spent_weighted: u64,
    pub remaining_weighted: u64,
    pub limit_cost_micros: Option<u64>,
    pub spent_cost_micros: u64,
    pub soft_pct: u8,
    pub hard_pct: u8,
    pub level: String,
    pub updated_by: String,
}

impl From<&BudgetStatus> for BudgetView {
    fn from(b: &BudgetStatus) -> Self {
        Self {
            id: b.id,
            scope: b.scope.as_str().to_owned(),
            scope_id: b.scope_id.clone(),
            period: b.period.as_str().to_owned(),
            period_start: b.period_start,
            limit_weighted: b.limit_weighted,
            spent_weighted: b.spent_weighted,
            remaining_weighted: b.remaining_weighted(),
            limit_cost_micros: b.limit_cost_micros,
            spent_cost_micros: b.spent_cost_micros,
            soft_pct: b.soft_pct,
            hard_pct: b.hard_pct,
            level: b.level.as_str().to_owned(),
            updated_by: b.updated_by.clone(),
        }
    }
}

pub fn render_budgets(budgets: &[BudgetView]) -> String {
    let mut out = String::new();
    if budgets.is_empty() {
        let _ = writeln!(out, "Sin presupuestos (akctl budget set ...).");
        return out;
    }
    let _ = writeln!(out, "Presupuestos (período en curso, UTC):");
    for b in budgets {
        let scope = if b.scope == "tenant" {
            "tenant".to_owned()
        } else {
            format!("{}:{}", b.scope, b.scope_id)
        };
        let _ = writeln!(
            out,
            "  {scope:<24} {:<5} consumo {}/{} ponderados, remanente {}  [{}; aviso {}%, corte {}%]",
            b.period,
            b.spent_weighted,
            b.limit_weighted,
            b.remaining_weighted,
            b.level,
            b.soft_pct,
            b.hard_pct
        );
    }
    out
}

/// Reset manual del breaker con la identidad del humano (`breaker.reset` en el log).
/// Devuelve un texto para el operador.
pub async fn reset_breaker(
    pool: &PgPool,
    tenant: TenantId,
    target: &BreakerTarget,
    actor: &str,
) -> Result<String, CliError> {
    let human = HumanId::new(actor.to_owned());
    let mut conn = pool.acquire().await?;
    Ok(match target {
        BreakerTarget::Issue(id) => {
            let state = issues::reset_breaker(&mut conn, IssueId::from_uuid(*id), &human).await?;
            debug_assert_eq!(state, IssueState::Queued);
            format!("issue {id}: breaker reseteado por {actor}; vuelve a queued")
        }
        BreakerTarget::Role(role) => {
            let cleared = pauses::reset_breaker(&mut conn, tenant, role, &human).await?;
            format!("rol {role}: {cleared} pausa(s) del breaker levantadas por {actor}")
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusReport {
    pub issues_by_state: Vec<StateCountView>,
    pub issues: Vec<IssueView>,
    pub runs: Vec<RunView>,
    pub ledger: LedgerView,
    pub paused_roles: Vec<PausedRoleView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PausedRoleView {
    pub role: String,
    pub reason: String,
    pub resets_at: Option<DateTime<Utc>>,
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
    pub pause_reason: Option<String>,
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

pub async fn status(pool: &PgPool, tenant: TenantId) -> Result<StatusReport, CliError> {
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
            pause_reason: i.pause_reason,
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
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await?;
    let paused_roles = pauses::active(&mut conn, tenant, now)
        .await?
        .into_iter()
        .map(|p| PausedRoleView {
            role: p.role,
            reason: p.reason.as_db().to_owned(),
            resets_at: p.resets_at,
        })
        .collect();
    Ok(StatusReport {
        paused_roles,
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
            .or(i.pause_reason.as_deref())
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
    if !report.paused_roles.is_empty() {
        let _ = writeln!(out, "\nRoles en pausa:");
        for p in &report.paused_roles {
            let until = p
                .resets_at
                .map(|t| format!("hasta {t}"))
                .unwrap_or_else(|| "hasta reset humano".to_owned());
            let _ = writeln!(out, "  {:<9} {:<20} {until}", p.role, p.reason);
        }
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
    fn parses_budget_commands() {
        assert_eq!(
            parse_args(&args(&["budget", "--json"])).unwrap(),
            Command::Budgets { json: true }
        );
        let cmd = parse_args(&args(&[
            "budget", "set", "--scope", "role:dev", "--period", "day", "--limit", "500000",
            "--soft", "70", "--actor", "mikel",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::SetBudget(BudgetRequest {
                scope: BudgetScope::Role,
                scope_id: "dev".into(),
                period: BudgetPeriod::Day,
                limit_weighted: 500_000,
                limit_cost_micros: None,
                soft_pct: 70,
                hard_pct: 100,
                actor: "mikel".into(),
            })
        );
        // Sin humano no hay presupuesto ni reset.
        assert!(
            parse_args(&args(&[
                "budget", "set", "--scope", "tenant", "--period", "day", "--limit", "1"
            ]))
            .is_err()
        );
        assert!(
            parse_args(&args(&[
                "budget",
                "set",
                "--scope",
                "objective:x",
                "--period",
                "day",
                "--limit",
                "1",
                "--actor",
                "m"
            ]))
            .is_err()
        );
        assert!(parse_args(&args(&["breaker", "reset", "--role", "dev"])).is_err());
        assert_eq!(
            parse_args(&args(&[
                "breaker", "reset", "--role", "dev", "--actor", "mikel"
            ]))
            .unwrap(),
            Command::ResetBreaker {
                target: BreakerTarget::Role("dev".into()),
                actor: "mikel".into(),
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
