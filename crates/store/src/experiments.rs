//! Experimentos A/B por rol (E13-S2, ADR-0073): el brazo de cada corrida y los hechos por issue
//! para el análisis (migración 20261021080000). La decisión vive en `ak_ledger::experiments`.

use ak_domain::experiment::IssueFacts;
use ak_domain::{IssueId, RunId, TenantId};
use chrono::{DateTime, Utc};
use sqlx::{PgConnection, Row};

use crate::StoreError;

/// Registra el experimento y el brazo de la corrida (escritura única, trigger).
pub async fn set_arm(
    conn: &mut PgConnection,
    run: RunId,
    experiment: &str,
    arm: &str,
) -> Result<(), StoreError> {
    let updated = sqlx::query("UPDATE runs SET experiment = $2, experiment_arm = $3 WHERE id = $1")
        .bind(run.as_uuid())
        .bind(experiment)
        .bind(arm)
        .execute(conn)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(StoreError::NotFound {
            entity: "run",
            id: run.as_uuid(),
        });
    }
    Ok(())
}

/// Experimento y brazo registrados de una corrida.
pub async fn arm_of(
    conn: &mut PgConnection,
    run: RunId,
) -> Result<Option<(String, String)>, StoreError> {
    let row = sqlx::query(
        "SELECT experiment, experiment_arm FROM runs WHERE id = $1 AND experiment IS NOT NULL",
    )
    .bind(run.as_uuid())
    .fetch_optional(conn)
    .await?;
    row.map(|r| Ok((r.try_get("experiment")?, r.try_get("experiment_arm")?)))
        .transpose()
}

/// Issues cuya primera corrida del experimento empezó en `[since, until)`.
pub async fn issue_facts(
    conn: &mut PgConnection,
    tenant: TenantId,
    experiment: &str,
    since: Option<DateTime<Utc>>,
    until: DateTime<Utc>,
) -> Result<Vec<IssueFacts>, StoreError> {
    let rows = sqlx::query(
        "SELECT issue_id, arms, runs_outside, state, runs, weighted_tokens, prompt_tokens,
            cache_read_tokens, l0_hashes
         FROM experiment_issues($1, $2, $3, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(experiment)
    .bind(since)
    .bind(until)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(IssueFacts {
                issue: IssueId::from_uuid(row.try_get("issue_id")?),
                arms: row.try_get("arms")?,
                runs_outside: row.try_get("runs_outside")?,
                state: row.try_get("state")?,
                runs: row.try_get("runs")?,
                weighted_tokens: row.try_get("weighted_tokens")?,
                prompt_tokens: row.try_get("prompt_tokens")?,
                cache_read_tokens: row.try_get("cache_read_tokens")?,
                l0_hashes: row.try_get("l0_hashes")?,
            })
        })
        .collect()
}

/// Un experimento con corridas en el tenant (función `experiment_list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExperimentSummary {
    pub experiment: String,
    pub role: String,
    pub arms: Vec<String>,
    pub runs: i64,
    pub first_run: DateTime<Utc>,
    pub last_run: DateTime<Utc>,
}

pub async fn list(
    conn: &mut PgConnection,
    tenant: TenantId,
) -> Result<Vec<ExperimentSummary>, StoreError> {
    let rows = sqlx::query(
        "SELECT experiment, role, arms, runs, first_run, last_run FROM experiment_list($1)",
    )
    .bind(tenant.as_uuid())
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(ExperimentSummary {
                experiment: row.try_get("experiment")?,
                role: row.try_get("role")?,
                arms: row.try_get("arms")?,
                runs: row.try_get("runs")?,
                first_run: row.try_get("first_run")?,
                last_run: row.try_get("last_run")?,
            })
        })
        .collect()
}
