//! Agrupación por TTL de rol (E2-S6, ADR-0041): política de TTL del cache de prompts por rol y
//! EWMA de la separación entre wakes. La decisión de retener un job la toma el SQL
//! (`job_batch_released`, dentro de `job_dispatchable`); acá solo se publica la política y se
//! consulta.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::time::Duration;

use ak_domain::JobId;
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;

/// Política de TTL de un rol: fija o `auto` (separación media < 60 min → 1 h).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlPolicy {
    FiveMinutes,
    OneHour,
    Auto,
}

impl TtlPolicy {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::FiveMinutes => "5m",
            Self::OneHour => "1h",
            Self::Auto => "auto",
        }
    }
}

impl FromStr for TtlPolicy {
    type Err = StoreError;

    fn from_str(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "5m" => Self::FiveMinutes,
            "1h" => Self::OneHour,
            "auto" => Self::Auto,
            _ => {
                return Err(StoreError::Corrupt {
                    column: "ttl_policy",
                    value: value.to_owned(),
                });
            }
        })
    }
}

/// TTL efectivo del cache de un rol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheTtl {
    FiveMinutes,
    OneHour,
}

impl CacheTtl {
    pub const fn as_duration(self) -> Duration {
        match self {
            Self::FiveMinutes => Duration::from_secs(300),
            Self::OneHour => Duration::from_secs(3600),
        }
    }
}

/// Política de un rol: TTL y ráfaga. Un rol frío retiene sus jobs no urgentes hasta
/// `batch_window` desde que están listos o hasta tener `batch_min` jobs listos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleCachePolicy {
    pub ttl_policy: TtlPolicy,
    /// Hasta 1 h (CHECK en la base).
    pub batch_window: Duration,
    /// 1..=1000.
    pub batch_min: u32,
}

/// Políticas vigentes en la base, por rol.
pub async fn policies(
    conn: &mut PgConnection,
) -> Result<BTreeMap<String, RoleCachePolicy>, StoreError> {
    let rows = sqlx::query(
        "SELECT role, ttl_policy, batch_window_secs, batch_min FROM role_cache_policies",
    )
    .fetch_all(conn)
    .await?;
    let mut out = BTreeMap::new();
    for row in rows {
        let ttl: String = row.try_get("ttl_policy")?;
        let window: i32 = row.try_get("batch_window_secs")?;
        let min: i32 = row.try_get("batch_min")?;
        let corrupt = |column: &'static str, value: i32| StoreError::Corrupt {
            column,
            value: value.to_string(),
        };
        out.insert(
            row.try_get("role")?,
            RoleCachePolicy {
                ttl_policy: ttl.parse()?,
                batch_window: Duration::from_secs(
                    u64::try_from(window).map_err(|_| corrupt("batch_window_secs", window))?,
                ),
                batch_min: u32::try_from(min).map_err(|_| corrupt("batch_min", min))?,
            },
        );
    }
    Ok(out)
}

/// Reemplaza todas las políticas por `policies` (rol → política). Un rol que no está deja de
/// agruparse.
pub async fn replace_policies<'a>(
    conn: &mut PgConnection,
    policies: impl IntoIterator<Item = (&'a str, &'a RoleCachePolicy)>,
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM role_cache_policies")
        .execute(&mut *conn)
        .await?;
    for (role, policy) in policies {
        let window = i32::try_from(policy.batch_window.as_secs())
            .map_err(|_| StoreError::Invalid("batch_window fuera de rango"))?;
        let min = i32::try_from(policy.batch_min)
            .map_err(|_| StoreError::Invalid("batch_min fuera de rango"))?;
        sqlx::query(
            "INSERT INTO role_cache_policies (role, ttl_policy, batch_window_secs, batch_min)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(role)
        .bind(policy.ttl_policy.as_db())
        .bind(window)
        .bind(min)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// TTL efectivo del rol según su política y la EWMA de sus wakes.
pub async fn ttl(conn: &mut PgConnection, role: &str) -> Result<CacheTtl, StoreError> {
    let secs: i32 = sqlx::query_scalar("SELECT role_cache_ttl_secs($1)")
        .bind(role)
        .fetch_one(conn)
        .await?;
    match secs {
        300 => Ok(CacheTtl::FiveMinutes),
        3600 => Ok(CacheTtl::OneHour),
        other => Err(StoreError::Corrupt {
            column: "role_cache_ttl_secs",
            value: other.to_string(),
        }),
    }
}

/// Wakes del rol y separación media (EWMA), si ya hay una.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WakeStats {
    pub wakes: i64,
    pub last_wake_at: DateTime<Utc>,
    pub ewma_gap: Option<Duration>,
}

pub async fn wake_stats(
    conn: &mut PgConnection,
    role: &str,
) -> Result<Option<WakeStats>, StoreError> {
    let row = sqlx::query(
        "SELECT wakes, last_wake_at, ewma_gap_secs FROM role_wake_stats WHERE role = $1",
    )
    .bind(role)
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        let gap: Option<f64> = row.try_get("ewma_gap_secs")?;
        Ok(WakeStats {
            wakes: row.try_get("wakes")?,
            last_wake_at: row.try_get("last_wake_at")?,
            ewma_gap: gap.and_then(|secs| Duration::try_from_secs_f64(secs).ok()),
        })
    })
    .transpose()
}

/// ¿El job ya no espera la ráfaga (rol sin política, urgente, caliente, ventana cumplida o
/// `batch_min` alcanzado)?
pub async fn batch_released(
    conn: &mut PgConnection,
    job_id: JobId,
    now: DateTime<Utc>,
) -> Result<bool, StoreError> {
    sqlx::query_scalar::<_, Option<bool>>(
        "SELECT job_batch_released(j, $2) FROM jobs j WHERE j.id = $1",
    )
    .bind(job_id.as_uuid())
    .bind(now)
    .fetch_optional(conn)
    .await?
    .flatten()
    .ok_or(StoreError::NotFound {
        entity: "job",
        id: job_id.as_uuid(),
    })
}
