//! Failover a la API para trabajo crítico (E4-S7, ADR-0035 §4, ADR-0059). La decisión es SQL
//! (`quota_failover_denial`, dentro de `job_dispatchable`); acá se publica la política, se
//! registra cada corrida que salió por la API y se leen los críticos retenidos.

use ak_domain::{FailoverDenial, IssueId, JobId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::StoreError;

/// Política publicada de un rol. `api_profile = None`: el rol no tiene perfil API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleFailoverPolicy {
    pub role: String,
    pub api_profile: Option<String>,
    pub max_runs_per_hold: u8,
}

pub async fn policies(conn: &mut PgConnection) -> Result<Vec<RoleFailoverPolicy>, StoreError> {
    let rows = sqlx::query(
        "SELECT role, api_profile, max_runs_per_hold FROM role_failover_policies ORDER BY role",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            let max: i16 = row.try_get("max_runs_per_hold")?;
            Ok(RoleFailoverPolicy {
                role: row.try_get("role")?,
                api_profile: row.try_get("api_profile")?,
                max_runs_per_hold: u8::try_from(max).map_err(|_| StoreError::Corrupt {
                    column: "max_runs_per_hold",
                    value: max.to_string(),
                })?,
            })
        })
        .collect()
}

/// Reemplaza todas las políticas (vacío = failover apagado). Quien llama arma la transacción y
/// serializa con un advisory lock.
pub async fn replace_policies(
    conn: &mut PgConnection,
    policies: &[RoleFailoverPolicy],
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM role_failover_policies")
        .execute(&mut *conn)
        .await?;
    for p in policies {
        sqlx::query(
            "INSERT INTO role_failover_policies (role, api_profile, max_runs_per_hold)
             VALUES ($1, $2, $3)",
        )
        .bind(&p.role)
        .bind(&p.api_profile)
        .bind(i16::from(p.max_runs_per_hold))
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Lo que decide el SQL para un job ya arrendado: si salió por el hold (failover) y con qué.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverGrant {
    pub hold_id: Uuid,
    pub profile: String,
    pub estimate_weighted: u64,
    pub estimate_cost_micros: Option<u64>,
}

/// `Some` si el job está retenido por el hold de cuota y sale igual por la API en `now`.
pub async fn grant_for_job(
    conn: &mut PgConnection,
    job_id: JobId,
    now: DateTime<Utc>,
) -> Result<Option<FailoverGrant>, StoreError> {
    let row = sqlx::query(
        "SELECT h.id AS hold_id, p.api_profile, e.weighted, e.cost_micros
         FROM jobs j
         JOIN role_failover_policies p ON p.role = j.role
         CROSS JOIN LATERAL (
             SELECT h.id FROM role_holds h
             WHERE h.tenant_id = j.tenant_id AND h.role = j.role
             ORDER BY h.seq DESC LIMIT 1
         ) h
         CROSS JOIN LATERAL role_failover_estimate(j.tenant_id, j.role, p.api_profile) e
         WHERE j.id = $1
           AND role_held(j.tenant_id, j.role, job_severity(j), $2)
           AND quota_failover_denial(j, $2) IS NULL",
    )
    .bind(job_id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let to_u64 = |v: i64, column: &'static str| {
        u64::try_from(v).map_err(|_| StoreError::Corrupt {
            column,
            value: v.to_string(),
        })
    };
    Ok(Some(FailoverGrant {
        hold_id: row.try_get("hold_id")?,
        profile: row.try_get("api_profile")?,
        estimate_weighted: to_u64(row.try_get("weighted")?, "estimate_weighted")?,
        estimate_cost_micros: row
            .try_get::<Option<i64>, _>("cost_micros")?
            .map(|c| to_u64(c, "estimate_cost_micros"))
            .transpose()?,
    }))
}

/// Corrida que salió por la API (fila de `quota_failovers`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverRecord {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub role: String,
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub hold_id: Uuid,
    pub stretch_seq: i64,
    pub slot: i16,
    pub profile: String,
    pub estimate_weighted: u64,
    pub estimate_cost_micros: Option<u64>,
}

/// Registra la corrida y marca `runs.profile` con el motivo, en la transacción del checkout. El
/// trigger revalida el hold, la política y el tope del tramo.
pub async fn record(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    job_id: JobId,
    issue_id: IssueId,
    run_id: RunId,
    grant: &FailoverGrant,
) -> Result<FailoverRecord, StoreError> {
    let to_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let row = sqlx::query(
        "INSERT INTO quota_failovers (tenant_id, role, job_id, issue_id, run_id, hold_id,
             stretch_seq, slot, profile, estimate_weighted, estimate_cost_micros)
         VALUES ($1, $2, $3, $4, $5, $6, 0, 1, $7, $8, $9)
         RETURNING id, stretch_seq, slot",
    )
    .bind(tenant_id.as_uuid())
    .bind(role)
    .bind(job_id.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(run_id.as_uuid())
    .bind(grant.hold_id)
    .bind(&grant.profile)
    .bind(to_i64(grant.estimate_weighted))
    .bind(grant.estimate_cost_micros.map(to_i64))
    .fetch_one(&mut *conn)
    .await?;
    let stretch_seq: i64 = row.try_get("stretch_seq")?;
    sqlx::query(
        "UPDATE runs SET profile = jsonb_build_object('name', $2::text,
             'reason', 'quota_failover', 'hold_id', $3::uuid, 'hold_seq', $4::bigint)
         WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .bind(&grant.profile)
    .bind(grant.hold_id)
    .bind(stretch_seq)
    .execute(&mut *conn)
    .await?;
    Ok(FailoverRecord {
        id: row.try_get("id")?,
        tenant_id,
        role: role.to_owned(),
        job_id,
        issue_id,
        run_id,
        hold_id: grant.hold_id,
        stretch_seq,
        slot: row.try_get("slot")?,
        profile: grant.profile.clone(),
        estimate_weighted: grant.estimate_weighted,
        estimate_cost_micros: grant.estimate_cost_micros,
    })
}

/// Perfil API que el checkout le asignó a la corrida, si salió por failover.
pub async fn profile_for_run(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Option<String>, StoreError> {
    Ok(
        sqlx::query_scalar("SELECT profile FROM quota_failovers WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .fetch_optional(conn)
            .await?,
    )
}

/// Job crítico en cola retenido por un hold `exhausted` que no sale por la API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCritical {
    pub job_id: JobId,
    pub issue_id: IssueId,
    pub tenant_id: TenantId,
    pub role: String,
    pub hold_id: Uuid,
    pub stretch_seq: i64,
    pub denial: FailoverDenial,
}

/// Críticos en cola retenidos por el hold con un motivo que se avisa (solo roles con política,
/// es decir, con el failover encendido). Hasta `limit` filas.
pub async fn held_criticals(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<HeldCritical>, StoreError> {
    let rows = sqlx::query(
        "SELECT j.id, j.issue_id, j.tenant_id, j.role, h.id AS hold_id,
             role_hold_stretch_seq(j.tenant_id, j.role) AS stretch_seq,
             quota_failover_denial(j, $1) AS denial
         FROM jobs j
         JOIN role_failover_policies p ON p.role = j.role
         CROSS JOIN LATERAL (
             SELECT h.id FROM role_holds h
             WHERE h.tenant_id = j.tenant_id AND h.role = j.role
             ORDER BY h.seq DESC LIMIT 1
         ) h
         WHERE j.state = 'queued' AND job_severity(j) >= 3
           AND NOT platform_is_halted(j.tenant_id)
           AND role_held(j.tenant_id, j.role, job_severity(j), $1)
         ORDER BY j.created_at, j.id
         LIMIT $2",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(text) = row.try_get::<Option<String>, _>("denial")? else {
            continue;
        };
        let denial = FailoverDenial::parse(&text).ok_or_else(|| StoreError::Corrupt {
            column: "quota_failover_denial",
            value: text.clone(),
        })?;
        let Some(stretch_seq) = row.try_get::<Option<i64>, _>("stretch_seq")? else {
            continue;
        };
        if !denial.notifies() {
            continue;
        }
        out.push(HeldCritical {
            job_id: JobId::from_uuid(row.try_get("id")?),
            issue_id: IssueId::from_uuid(row.try_get("issue_id")?),
            tenant_id: TenantId::from_uuid(row.try_get("tenant_id")?),
            role: row.try_get("role")?,
            hold_id: row.try_get("hold_id")?,
            stretch_seq,
            denial,
        });
    }
    Ok(out)
}
