//! Presupuestos jerárquicos (E5-S2, ADR-0022): techo de tokens ponderados (y opcionalmente
//! de costo) por tenant, objetivo, rol o procedimiento, por día o por mes UTC.
//!
//! El consumo y el nivel los calcula el SQL (`budget_spent`, `budget_level`) sobre el ledger;
//! este módulo solo los lee. La aplicación no puede escribir `budgets`: los límites los fija
//! un operador humano con `set_budget` (rol `agentkernel_operator`).

use ak_domain::{HumanId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::LedgerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BudgetScope {
    Tenant,
    Objective,
    Role,
    /// El ledger todavía no atribuye uso a procedimientos (gateway, E11): consume 0.
    Procedure,
}

impl BudgetScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Objective => "objective",
            Self::Role => "role",
            Self::Procedure => "procedure",
        }
    }

    pub fn parse(value: &str) -> Result<Self, LedgerError> {
        Ok(match value {
            "tenant" => Self::Tenant,
            "objective" => Self::Objective,
            "role" => Self::Role,
            "procedure" => Self::Procedure,
            _ => return Err(LedgerError::OutOfRange("budget_scope")),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetPeriod {
    Day,
    Month,
}

impl BudgetPeriod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Month => "month",
        }
    }

    pub fn parse(value: &str) -> Result<Self, LedgerError> {
        Ok(match value {
            "day" => Self::Day,
            "month" => Self::Month,
            _ => return Err(LedgerError::OutOfRange("budget_period")),
        })
    }
}

/// Nivel del consumo frente a los umbrales del período en curso.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BudgetLevel {
    Ok,
    /// Cruzó `soft_pct`: aviso único por período.
    Soft,
    /// Llegó a `hard_pct`: el scheduler no despacha ese alcance.
    Hard,
}

impl BudgetLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Soft => "soft",
            Self::Hard => "hard",
        }
    }

    fn parse(value: &str) -> Result<Self, LedgerError> {
        Ok(match value {
            "ok" => Self::Ok,
            "soft" => Self::Soft,
            "hard" => Self::Hard,
            _ => return Err(LedgerError::OutOfRange("budget_level")),
        })
    }
}

/// Lo que fija un operador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetSpec {
    pub tenant_id: TenantId,
    pub scope: BudgetScope,
    /// Tenant: su uuid; objetivo: su uuid; rol o procedimiento: su nombre.
    pub scope_id: String,
    pub period: BudgetPeriod,
    pub limit_weighted: u64,
    pub limit_cost_micros: Option<u64>,
    pub soft_pct: u8,
    pub hard_pct: u8,
}

/// Presupuesto con su consumo en el período en curso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetStatus {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub scope: BudgetScope,
    pub scope_id: String,
    pub period: BudgetPeriod,
    pub period_start: DateTime<Utc>,
    pub limit_weighted: u64,
    pub limit_cost_micros: Option<u64>,
    pub soft_pct: u8,
    pub hard_pct: u8,
    pub spent_weighted: u64,
    pub spent_cost_micros: u64,
    pub level: BudgetLevel,
    pub updated_by: String,
}

impl BudgetStatus {
    /// Tokens ponderados que quedan hasta el umbral duro (0 si ya se llegó).
    pub fn remaining_weighted(&self) -> u64 {
        let hard = self.limit_weighted.saturating_mul(u64::from(self.hard_pct)) / 100;
        hard.saturating_sub(self.spent_weighted)
    }
}

/// Todos los presupuestos de `tenant` (o de todos los tenants) con su consumo a `now`,
/// ordenados por alcance.
pub async fn statuses(
    conn: &mut PgConnection,
    tenant: Option<TenantId>,
    now: DateTime<Utc>,
) -> Result<Vec<BudgetStatus>, LedgerError> {
    let rows = sqlx::query(&format!(
        "{SELECT_STATUS} WHERE $2::uuid IS NULL OR b.tenant_id = $2
         ORDER BY b.tenant_id, b.scope_kind, b.scope_id, b.period"
    ))
    .bind(now)
    .bind(tenant.map(|t| t.as_uuid()))
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Reporte del tenant para el operador (`akctl budget`), por `budget_report` (SECURITY DEFINER,
/// solo lectura): el rol `agentkernel_operator` no tiene SELECT sobre el ledger.
pub async fn operator_report(
    conn: &mut PgConnection,
    tenant: TenantId,
) -> Result<Vec<BudgetStatus>, LedgerError> {
    let rows = sqlx::query(
        "SELECT id, tenant_id, scope_kind, scope_id, period, period_start, limit_weighted,
            limit_cost_micros, soft_pct, hard_pct, updated_by, spent_weighted, spent_cost, level
         FROM budget_report($1)",
    )
    .bind(tenant.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

/// Tokens ponderados que le quedan a la corrida antes del umbral duro: el mínimo entre los
/// presupuestos que alcanzan a su issue (tenant, objetivo, rol; gana el más restrictivo).
/// `None` si ninguno la alcanza. Lo consulta la guarda por turno del driver (E4-S3).
pub async fn remaining_for_run(
    conn: &mut PgConnection,
    run_id: ak_domain::RunId,
    now: DateTime<Utc>,
) -> Result<Option<u64>, LedgerError> {
    let remaining: Option<i64> = sqlx::query_scalar(
        "SELECT min(GREATEST(b.limit_weighted * b.hard_pct / 100 - s.weighted, 0))::bigint
         FROM runs r
         JOIN issues i ON i.id = r.issue_id
         JOIN budgets b ON b.tenant_id = i.tenant_id
         CROSS JOIN LATERAL budget_spent(b, $2) s
         WHERE r.id = $1
           AND (b.scope_kind = 'tenant'
                OR (b.scope_kind = 'role' AND b.scope_id = i.role)
                OR (b.scope_kind = 'objective' AND b.scope_id = i.objective_id::text))",
    )
    .bind(run_id.as_uuid())
    .bind(now)
    .fetch_one(conn)
    .await?;
    remaining
        .map(|r| u64::try_from(r).map_err(|_| LedgerError::OutOfRange("remaining")))
        .transpose()
}

/// Presupuestos que cruzaron al menos el umbral blando a `now`.
pub async fn over_soft(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
) -> Result<Vec<BudgetStatus>, LedgerError> {
    let rows = sqlx::query(&format!(
        "{SELECT_STATUS} WHERE budget_level(b, $1) <> 'ok'
         ORDER BY b.tenant_id, b.scope_kind, b.scope_id, b.period"
    ))
    .bind(now)
    .fetch_all(conn)
    .await?;
    rows.iter().map(decode).collect()
}

pub async fn status(
    conn: &mut PgConnection,
    id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<BudgetStatus>, LedgerError> {
    let row = sqlx::query(&format!("{SELECT_STATUS} WHERE b.id = $2"))
        .bind(now)
        .bind(id)
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(decode).transpose()
}

/// Crea o reemplaza un presupuesto con `set_budget` (auditado con `budget.set`). Exige una
/// conexión con el rol `agentkernel_operator` (o el dueño): la aplicación no puede.
pub async fn set(
    conn: &mut PgConnection,
    spec: &BudgetSpec,
    human: &HumanId,
) -> Result<Uuid, LedgerError> {
    let to_i64 = |v: u64, f: &'static str| i64::try_from(v).map_err(|_| LedgerError::OutOfRange(f));
    Ok(sqlx::query_scalar(
        "SELECT set_budget($1, $2::budget_scope, $3, $4::budget_period, $5, $6,
            $7::smallint, $8::smallint, $9)",
    )
    .bind(spec.tenant_id.as_uuid())
    .bind(spec.scope.as_str())
    .bind(&spec.scope_id)
    .bind(spec.period.as_str())
    .bind(to_i64(spec.limit_weighted, "limit_weighted")?)
    .bind(
        spec.limit_cost_micros
            .map(|c| to_i64(c, "limit_cost_micros"))
            .transpose()?,
    )
    .bind(i16::from(spec.soft_pct))
    .bind(i16::from(spec.hard_pct))
    .bind(human.as_str())
    .fetch_one(conn)
    .await?)
}

const SELECT_STATUS: &str =
    "SELECT b.id, b.tenant_id, b.scope_kind::text AS scope_kind, b.scope_id,
        b.period::text AS period, budget_period_start(b.period, $1) AS period_start,
        b.limit_weighted, b.limit_cost_micros, b.soft_pct, b.hard_pct, b.updated_by,
        s.weighted AS spent_weighted, s.cost AS spent_cost, budget_level(b, $1) AS level
    FROM budgets b, LATERAL budget_spent(b, $1) s";

fn decode(row: &PgRow) -> Result<BudgetStatus, LedgerError> {
    let u64_of = |v: i64, f: &'static str| u64::try_from(v).map_err(|_| LedgerError::OutOfRange(f));
    let u8_of = |v: i16, f: &'static str| u8::try_from(v).map_err(|_| LedgerError::OutOfRange(f));
    Ok(BudgetStatus {
        id: row.try_get("id")?,
        tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
        scope: BudgetScope::parse(row.try_get::<&str, _>("scope_kind")?)?,
        scope_id: row.try_get("scope_id")?,
        period: BudgetPeriod::parse(row.try_get::<&str, _>("period")?)?,
        period_start: row.try_get("period_start")?,
        limit_weighted: u64_of(row.try_get("limit_weighted")?, "limit_weighted")?,
        limit_cost_micros: row
            .try_get::<Option<i64>, _>("limit_cost_micros")?
            .map(|c| u64_of(c, "limit_cost_micros"))
            .transpose()?,
        soft_pct: u8_of(row.try_get("soft_pct")?, "soft_pct")?,
        hard_pct: u8_of(row.try_get("hard_pct")?, "hard_pct")?,
        spent_weighted: u64_of(row.try_get("spent_weighted")?, "spent_weighted")?,
        spent_cost_micros: u64_of(row.try_get("spent_cost")?, "spent_cost")?,
        level: BudgetLevel::parse(row.try_get::<&str, _>("level")?)?,
        updated_by: row.try_get("updated_by")?,
    })
}
