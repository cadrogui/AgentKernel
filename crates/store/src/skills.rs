//! Skills cargadas bajo demanda (E10-S2, ADR-0065): registro por corrida y uso por rol para la
//! regla de promoción a L0.

use ak_domain::{RunId, TenantId};
use sqlx::{PgConnection, Row};

use crate::StoreError;

/// Ventana máxima de la consulta de uso, en días.
pub const MAX_USAGE_DAYS: u32 = 365;
/// Regla de promoción (BACKLOG E10-S2): usada en más del 80% de las corridas medidas del rol.
pub const PROMOTION_THRESHOLD_PCT: i64 = 80;
/// Piso de corridas medidas para proponer una promoción (1 de 1 no es una tendencia).
pub const PROMOTION_MIN_RUNS: i64 = 10;

/// ¿La skill cumple la regla de promoción? `runs / measured > 80%` y `measured ≥ 10`.
pub const fn should_promote(runs: i64, measured: i64) -> bool {
    measured >= PROMOTION_MIN_RUNS && runs * 100 > PROMOTION_THRESHOLD_PCT * measured
}

/// Registra las skills que leyó la corrida (idempotente: una fila por skill y corrida). Tenant
/// y rol los pone la base desde `runs`.
pub async fn record_loads(
    conn: &mut PgConnection,
    run_id: RunId,
    skills: &[String],
) -> Result<(), StoreError> {
    for skill in skills {
        sqlx::query(
            "INSERT INTO run_skill_loads (run_id, skill) VALUES ($1, $2) \
             ON CONFLICT (run_id, skill) DO NOTHING",
        )
        .bind(run_id.as_uuid())
        .bind(skill)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

/// Skills que leyó una corrida, ordenadas.
pub async fn loads_for_run(
    conn: &mut PgConnection,
    run_id: RunId,
) -> Result<Vec<String>, StoreError> {
    let rows = sqlx::query("SELECT skill FROM run_skill_loads WHERE run_id = $1 ORDER BY skill")
        .bind(run_id.as_uuid())
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows.iter().map(|r| r.get("skill")).collect())
}

/// Uso de una skill en un rol dentro de la ventana.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillUsage {
    pub skill: String,
    /// Corridas medidas del rol que la leyeron.
    pub runs: i64,
}

/// Uso de las skills de un rol: el denominador son sus corridas **medidas** (con asiento en el
/// ledger y prompt > 0; "no medido" no es "cero", L-482) dentro de la ventana.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSkillUsage {
    pub role: String,
    pub measured_runs: i64,
    pub skills: Vec<SkillUsage>,
}

/// Uso por rol en los últimos `days` días según el reloj de la base (`ledger_entries.recorded_at`).
/// Con `role`, solo ese rol. Roles ordenados por nombre; skills por uso descendente y nombre.
pub async fn usage(
    conn: &mut PgConnection,
    tenant: TenantId,
    role: Option<&str>,
    days: u32,
) -> Result<Vec<RoleSkillUsage>, StoreError> {
    let days = i32::try_from(days.clamp(1, MAX_USAGE_DAYS)).unwrap_or(30);
    let rows = sqlx::query(
        "WITH measured AS ( \
             SELECT l.role, l.run_id \
             FROM ledger_entries l \
             WHERE l.tenant_id = $1 \
               AND l.recorded_at >= now() - make_interval(days => $2) \
               AND ($3::text IS NULL OR l.role = $3) \
             GROUP BY l.role, l.run_id \
             HAVING sum(l.input_tokens + l.cache_write_tokens + l.cache_read_tokens) > 0 \
         ), totals AS ( \
             SELECT role, count(*) AS measured_runs FROM measured GROUP BY role \
         ) \
         SELECT t.role, t.measured_runs, s.skill, count(s.skill) AS runs \
         FROM totals t \
         LEFT JOIN measured m ON m.role = t.role \
         LEFT JOIN run_skill_loads s ON s.run_id = m.run_id AND s.tenant_id = $1 \
         GROUP BY t.role, t.measured_runs, s.skill \
         ORDER BY t.role, runs DESC, s.skill",
    )
    .bind(tenant.as_uuid())
    .bind(days)
    .bind(role)
    .fetch_all(&mut *conn)
    .await?;
    let mut out: Vec<RoleSkillUsage> = Vec::new();
    for row in rows {
        let role: String = row.get("role");
        if out.last().is_none_or(|r| r.role != role) {
            out.push(RoleSkillUsage {
                role: role.clone(),
                measured_runs: row.get("measured_runs"),
                skills: Vec::new(),
            });
        }
        if let Some(skill) = row.get::<Option<String>, _>("skill") {
            let current = out.last_mut().expect("recién agregado");
            current.skills.push(SkillUsage {
                skill,
                runs: row.get("runs"),
            });
        }
    }
    Ok(out)
}
