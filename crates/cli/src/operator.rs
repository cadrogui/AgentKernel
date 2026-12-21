//! Presupuestos y breaker (E5-S2, E5-S3, ADR-0022): van directo a la base con el rol de
//! operador (`AK_OPERATOR_DATABASE_URL`, miembro de `agentkernel_operator`). Fijar límites y
//! resetear el breaker es poder humano: la aplicación (y por ella la API) no lo tiene.

use std::fmt::Write as _;

use ak_api::control::{PlatformHaltResponse, PlatformResumeResponse};
use ak_domain::{HumanId, IssueId, IssueState, TenantId};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec, BudgetStatus};
use ak_store::{PgPool, issues, pauses, platform_halts};
use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::CliError;

pub const OPERATOR_URL_VAR: &str = "AK_OPERATOR_DATABASE_URL";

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

/// Pares `--opción valor` en orden; falla con una opción sin valor.
fn pairs(args: &[String]) -> Result<Vec<(String, String)>, String> {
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

pub(crate) fn parse_budget_set(args: &[String]) -> Result<BudgetRequest, String> {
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
    let positive = |v: &str, name: &str| {
        v.parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("{name} debe ser un entero positivo"))
    };
    for (flag, value) in pairs(args)? {
        match flag.as_str() {
            "--scope" => scope = Some(parse_scope(&value)?),
            "--period" => {
                period = Some(match value.as_str() {
                    "day" => BudgetPeriod::Day,
                    "month" => BudgetPeriod::Month,
                    _ => return Err("--period debe ser day o month".to_owned()),
                });
            }
            "--limit" => limit = Some(positive(&value, "--limit")?),
            "--cost-limit" => cost = Some(positive(&value, "--cost-limit")?),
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

pub(crate) fn parse_breaker_reset(args: &[String]) -> Result<(BreakerTarget, String), String> {
    let mut target = None;
    let mut actor = None;
    for (flag, value) in pairs(args)? {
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
    Ok((
        target.ok_or("falta --issue o --role")?,
        actor
            .filter(|a| !a.trim().is_empty())
            .ok_or("falta --actor (identidad del humano)")?,
    ))
}

/// `--role <rol>` o `--issue <id>` (uno solo): destino de `pause`/`resume` (E7-S4). El humano es
/// el dueño de la key, así que no hay `--actor`.
pub(crate) fn parse_target(args: &[String]) -> Result<BreakerTarget, String> {
    let mut target = None;
    for (flag, value) in pairs(args)? {
        let next = match flag.as_str() {
            "--issue" => BreakerTarget::Issue(value.parse().map_err(|_| "--issue exige un uuid")?),
            "--role"
                if (1..=64).contains(&value.len())
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) =>
            {
                BreakerTarget::Role(value)
            }
            "--role" => return Err("--role: 1 a 64 caracteres de [A-Za-z0-9_.-]".to_owned()),
            other => return Err(format!("opción inválida {other}")),
        };
        if target.replace(next).is_some() {
            return Err("usar --issue o --role, no ambos".to_owned());
        }
    }
    target.ok_or_else(|| "falta --issue o --role".to_owned())
}

/// Crea o reemplaza un presupuesto con `set_budget` (solo `agentkernel_operator`).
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
    budgets::set(&mut conn, &spec, &HumanId::new(request.actor.clone()))
        .await
        .map_err(|e| CliError::Ledger(e.to_string()))
}

/// Presupuestos del tenant con consumo y remanente del período en curso (`akctl budget`).
pub async fn budget_report(pool: &PgPool, tenant: TenantId) -> Result<Vec<BudgetView>, CliError> {
    let mut conn = pool.acquire().await?;
    Ok(budgets::operator_report(&mut conn, tenant)
        .await
        .map_err(|e| CliError::Ledger(e.to_string()))?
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

/// Parada de emergencia directa a Postgres (`--direct --actor`, ADR-0075 §9) cuando `ak-server`
/// está caído. Usa `halt_platform` con `via = {"channel": "direct_db"}`.
pub async fn halt_platform_direct(
    pool: &PgPool,
    tenant: TenantId,
    actor: &str,
    reason: &str,
) -> Result<PlatformHaltResponse, CliError> {
    let human = HumanId::new(actor.to_owned());
    let via = serde_json::json!({ "channel": "direct_db" });
    let mut conn = pool.acquire().await?;
    let outcome = platform_halts::halt(&mut conn, tenant, &human, reason, &via).await?;
    let (active_reason, by, key_prefix) = if outcome.changed {
        (reason.to_owned(), actor.to_owned(), None)
    } else {
        match platform_halts::latest(&mut conn, tenant).await? {
            Some(last) => (
                last.reason.unwrap_or_else(|| reason.to_owned()),
                last.human.as_str().to_owned(),
                last.key_prefix,
            ),
            None => (reason.to_owned(), actor.to_owned(), None),
        }
    };
    Ok(PlatformHaltResponse {
        halted: true,
        changed: outcome.changed,
        halt_id: outcome.halt_id,
        seq: outcome.seq,
        reason: active_reason,
        by,
        key_prefix,
        at: outcome.halted_at,
    })
}

/// Reanudación directa a Postgres (`--direct --actor`, ADR-0075 §9) cuando `ak-server` está
/// caído. Usa `resume_platform` con `via = {"channel": "direct_db"}`.
pub async fn resume_platform_direct(
    pool: &PgPool,
    tenant: TenantId,
    actor: &str,
    reason: Option<&str>,
) -> Result<PlatformResumeResponse, CliError> {
    let human = HumanId::new(actor.to_owned());
    let via = serde_json::json!({ "channel": "direct_db" });
    let mut conn = pool.acquire().await?;
    let outcome = platform_halts::resume(&mut conn, tenant, &human, reason, &via).await?;
    let (resumed_reason, by, key_prefix) = if outcome.changed {
        (reason.map(str::to_owned), Some(actor.to_owned()), None)
    } else if outcome.halt_id.is_some() {
        match platform_halts::latest(&mut conn, tenant).await? {
            Some(last) => (
                last.reason,
                Some(last.human.as_str().to_owned()),
                last.key_prefix,
            ),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    Ok(PlatformResumeResponse {
        halted: false,
        changed: outcome.changed,
        halt_id: outcome.halt_id,
        seq: outcome.seq,
        reason: resumed_reason,
        by,
        key_prefix,
        at: outcome.resumed_at,
    })
}
