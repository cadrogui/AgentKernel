//! Datos del router de modelos (E11-S2, ADR-0072): la decisión es pura
//! (`ak_domain::model_routing`) y estas consultas le dan los hechos. Solo lecturas.

use std::collections::BTreeSet;

use ak_domain::{IssueId, RunId, TenantId};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::Value;
use sqlx::{PgConnection, Row};

use crate::StoreError;

/// Tope de corridas del issue que se miran para contar fallos seguidos.
pub const FAILURE_LOOKBACK: i64 = 50;

/// Corridas terminadas del issue desde `since` (último reset del breaker), de la más nueva a la
/// más vieja: `Some(progressed)` si pasó por verificación (`completed`/`failed`), `None` si no
/// dice nada del modelo (falla del proveedor con plan de reintento, cuota, infraestructura,
/// lease, presupuesto, aprobación o herramienta larga). Las corridas que el router no lanzó
/// (`model_unavailable`) no se miran: su `progressed` sale del bloqueo, no del modelo.
pub async fn failure_traces(
    conn: &mut PgConnection,
    issue_id: IssueId,
    since: Option<DateTime<Utc>>,
) -> Result<Vec<Option<bool>>, StoreError> {
    let rows = sqlx::query(
        "SELECT CASE
                WHEN handoff->'retry' IS NOT NULL AND jsonb_typeof(handoff->'retry') <> 'null'
                    THEN NULL
                WHEN outcome IN ('completed', 'failed') THEN progressed
                ELSE NULL
            END AS trace
         FROM runs
         WHERE issue_id = $1 AND ended_at IS NOT NULL
           AND ($2::timestamptz IS NULL OR started_at > $2)
           AND driver_outcome IS DISTINCT FROM 'usage_limit'
           AND driver_outcome IS DISTINCT FROM 'platform_halted'
           AND driver_outcome IS DISTINCT FROM 'pr_settled'
           AND profile->>'reason' IS DISTINCT FROM 'model_unavailable'
         ORDER BY started_at DESC, id DESC
         LIMIT $3",
    )
    .bind(issue_id.as_uuid())
    .bind(since)
    .bind(FAILURE_LOOKBACK)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| r.try_get("trace").map_err(StoreError::from))
        .collect()
}

/// Historial del perfil en el rol: de las últimas `window` corridas que pasaron por
/// verificación, cuántas hay y cuántas progresaron (sin las que el router no lanzó).
pub async fn profile_success(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    profile: &str,
    window: u32,
) -> Result<(u32, u32), StoreError> {
    let row = sqlx::query(
        "SELECT count(*) AS samples, count(*) FILTER (WHERE progressed) AS successes
         FROM (
             SELECT progressed FROM runs
             WHERE tenant_id = $1 AND role = $2 AND profile->>'name' = $3
               AND ended_at IS NOT NULL AND progressed IS NOT NULL
               AND outcome IN ('completed', 'failed')
               AND driver_outcome IS DISTINCT FROM 'usage_limit'
               AND driver_outcome IS DISTINCT FROM 'platform_halted'
               AND driver_outcome IS DISTINCT FROM 'pr_settled'
               AND profile->>'reason' IS DISTINCT FROM 'model_unavailable'
             ORDER BY ended_at DESC, id DESC
             LIMIT $4
         ) recent",
    )
    .bind(tenant_id.as_uuid())
    .bind(role)
    .bind(profile)
    .bind(i64::from(window))
    .fetch_one(conn)
    .await?;
    let samples: i64 = row.try_get("samples")?;
    let successes: i64 = row.try_get("successes")?;
    Ok((
        u32::try_from(samples).unwrap_or(u32::MAX),
        u32::try_from(successes).unwrap_or(u32::MAX),
    ))
}

/// Tokens ponderados estimados de una corrida del perfil: la misma EWMA del failover
/// (`role_failover_estimate`, con el perfil o, sin historia del perfil, con el rol).
pub async fn profile_estimate(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    profile: &str,
) -> Result<Option<u64>, StoreError> {
    let weighted: Option<i64> =
        sqlx::query_scalar("SELECT weighted FROM role_failover_estimate($1, $2, $3)")
            .bind(tenant_id.as_uuid())
            .bind(role)
            .bind(profile)
            .fetch_one(conn)
            .await?;
    Ok(weighted.and_then(|w| u64::try_from(w).ok()))
}

/// Modelos retirados a `today`: `model` y `source_model` de los `model.retirement_scheduled`
/// internos (ADR-0036 §3). Por modelo cuenta solo el aviso más nuevo (una postergación emite
/// otro con la fecha nueva y la vieja deja de valer), y ese aviso tiene que tener fecha firme
/// con `retires_on` ≤ hoy: "not sooner than" (`tentative`) de un modelo que la fuente no da
/// por `Retired` es un piso, no un retiro (así figura Haiku 4.5, activo, en la fuente real).
/// Un evento de otra fuente no cuenta.
pub async fn retired_models(
    conn: &mut PgConnection,
    today: NaiveDate,
) -> Result<BTreeSet<String>, StoreError> {
    let models: Vec<String> = sqlx::query_scalar(
        "WITH latest AS (
             SELECT DISTINCT ON (e.payload->>'model')
                    e.payload->>'model' AS model, e.payload->>'source_model' AS source_model,
                    e.payload->>'retires_on' AS retires_on,
                    COALESCE(e.payload->'tentative' = 'true'::jsonb, false)
                        AND lower(COALESCE(e.payload->>'state', '')) <> 'retired' AS tentative
             FROM events e
             WHERE e.kind = 'model.retirement_scheduled' AND e.source = 'internal'
               AND e.payload->>'model' IS NOT NULL
             ORDER BY e.payload->>'model', e.seq DESC
         )
         SELECT DISTINCT m.model
         FROM latest l
         CROSS JOIN LATERAL (VALUES (l.model), (l.source_model)) m(model)
         WHERE m.model IS NOT NULL AND NOT l.tentative
           AND CASE WHEN l.retires_on ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
                    THEN l.retires_on::date <= $1
                    ELSE false END",
    )
    .bind(today)
    .fetch_all(conn)
    .await?;
    Ok(models.into_iter().collect())
}

/// Registra el perfil elegido por el router con su motivo (`runs.profile`, ADR-0072 §6). Los
/// lectores existentes solo miran `name`.
pub async fn set_routed_profile(
    conn: &mut PgConnection,
    run_id: RunId,
    profile: &Value,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE runs SET profile = $2 WHERE id = $1")
        .bind(run_id.as_uuid())
        .bind(profile)
        .execute(conn)
        .await?;
    Ok(())
}
