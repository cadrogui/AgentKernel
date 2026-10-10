//! Circuit breaker (E5-S3, ADR-0022): corta el gasto de un issue o de un rol que gira sin
//! avanzar. Decide con los datos de `runs` y del ledger, nunca con el modelo.
//!
//! - Issue: N corridas seguidas sin cambio de estado (`no_progress`) o N fallidas
//!   (`consecutive_failures`) → `queued → paused`. Reset humano (`reset_issue_breaker`).
//! - Rol: una corrida con tokens ponderados > `factor × p95` móvil del rol (`token_spike`) o
//!   N corridas fallidas seguidas del rol → pausa del rol en `role_pauses`. Reset humano.
//!
//! Solo cuentan las corridas que empezaron después del último reset humano.

use ak_domain::{IssueId, IssueState, RunId, TenantId};
use ak_store::issues::{self, PauseReason};
use ak_store::pauses::{self, NewRolePause, RolePauseReason};
use ak_store::{PgConnection, runs};
use chrono::{DateTime, Utc};

use crate::{SchedulerError, emit_internal};

/// Umbrales del breaker de un rol (`[breaker]` de `roles/*.toml`). `None` desactiva ese
/// disparador.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Corridas seguidas de un issue que terminan con el issue en el estado del arranque.
    pub issue_no_progress_runs: Option<u32>,
    /// Corridas seguidas de un issue que fallan (agente, infraestructura o lease vencido).
    pub issue_consecutive_failures: Option<u32>,
    /// Corridas seguidas del rol, de cualquier issue, que fallan.
    pub role_consecutive_failures: Option<u32>,
    /// Una corrida con más de `factor × p95` tokens ponderados pausa el rol.
    pub token_spike_factor: Option<u32>,
    /// Corridas del rol (con asiento) sobre las que se calcula el p95 móvil.
    pub p95_window: u32,
    /// Sin esta cantidad de corridas previas no se evalúa el pico.
    pub p95_min_samples: u32,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            issue_no_progress_runs: Some(3),
            issue_consecutive_failures: Some(3),
            role_consecutive_failures: Some(5),
            token_spike_factor: Some(3),
            p95_window: 50,
            p95_min_samples: 10,
        }
    }
}

impl BreakerConfig {
    /// Sin ningún disparador (tests de otros topes).
    pub const fn disabled() -> Self {
        Self {
            issue_no_progress_runs: None,
            issue_consecutive_failures: None,
            role_consecutive_failures: None,
            token_spike_factor: None,
            p95_window: 50,
            p95_min_samples: 10,
        }
    }
}

/// Un disparo del breaker, para métricas y para quien llama.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerTrip {
    Issue {
        issue_id: IssueId,
        reason: PauseReason,
    },
    Role {
        tenant_id: TenantId,
        role: String,
        reason: RolePauseReason,
    },
}

fn threshold(value: Option<u32>) -> Option<usize> {
    value
        .filter(|&n| n > 0)
        .and_then(|n| usize::try_from(n).ok())
}

/// Evalúa el breaker del issue (que debe estar bloqueado por la transacción de quien llama).
/// Solo actúa si el issue quedó `queued`: un issue terminado, bloqueado o en verificación no
/// gasta.
pub(crate) async fn check_issue(
    conn: &mut PgConnection,
    issue_id: IssueId,
    config: &BreakerConfig,
    now: DateTime<Utc>,
) -> Result<Option<BreakerTrip>, SchedulerError> {
    let no_progress = threshold(config.issue_no_progress_runs);
    let failures = threshold(config.issue_consecutive_failures);
    let Some(depth) = no_progress.max(failures) else {
        return Ok(None);
    };
    let issue = issues::get_for_update(conn, issue_id).await?;
    if issue.state != IssueState::Queued {
        return Ok(None);
    }
    let traces = runs::recent_for_issue(
        conn,
        issue_id,
        issue.breaker_reset_at,
        i64::try_from(depth).unwrap_or(i64::MAX),
    )
    .await?;
    let last = |n: usize| (traces.len() >= n).then(|| &traces[..n]);
    let reason = if let Some(window) = no_progress.and_then(last)
        && window.iter().all(|t| t.progressed == Some(false))
    {
        PauseReason::NoProgress
    } else if let Some(window) = failures.and_then(last)
        && window.iter().all(runs::RunTrace::failed)
    {
        PauseReason::ConsecutiveFailures
    } else {
        return Ok(None);
    };
    issues::pause(conn, issue_id, reason).await?;
    emit_internal(
        conn,
        issue.tenant_id,
        "breaker.tripped",
        None,
        Some(issue.correlation_id),
        now,
        serde_json::json!({
            "scope": "issue",
            "issue_id": issue_id,
            "role": issue.role,
            "reason": reason.as_db(),
            "runs": traces.len(),
        }),
        format!("internal:issues/{issue_id}"),
    )
    .await?;
    tracing::warn!(issue_id = %issue_id, reason = reason.as_db(), "breaker: issue en pausa");
    Ok(Some(BreakerTrip::Issue { issue_id, reason }))
}

/// Evalúa el breaker del rol con la corrida `run_id` ya terminada (y asentada).
pub(crate) async fn check_role(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    run_id: RunId,
    config: &BreakerConfig,
    now: DateTime<Utc>,
) -> Result<Vec<BreakerTrip>, SchedulerError> {
    let mut trips = Vec::new();
    let since = pauses::breaker_reset_at(conn, tenant_id, role).await?;
    if let Some(factor) = threshold(config.token_spike_factor)
        && let Some(spike) = runs::token_spike(
            conn,
            run_id,
            since,
            i64::from(config.p95_window),
            i64::from(config.p95_min_samples),
            i64::try_from(factor).unwrap_or(i64::MAX),
        )
        .await?
    {
        let details = serde_json::json!({
            "run_weighted": spike.run_weighted,
            "p95": spike.p95,
            "samples": spike.samples,
            "factor": factor,
        });
        if pause_role(
            conn,
            tenant_id,
            role,
            run_id,
            RolePauseReason::TokenSpike,
            details,
            now,
        )
        .await?
        {
            trips.push(BreakerTrip::Role {
                tenant_id,
                role: role.to_owned(),
                reason: RolePauseReason::TokenSpike,
            });
        }
    }
    if let Some(n) = threshold(config.role_consecutive_failures) {
        let traces = runs::recent_for_role(
            conn,
            tenant_id,
            role,
            since,
            i64::try_from(n).unwrap_or(i64::MAX),
        )
        .await?;
        if traces.len() >= n
            && traces.iter().all(runs::RunTrace::failed)
            && pause_role(
                conn,
                tenant_id,
                role,
                run_id,
                RolePauseReason::ConsecutiveFailures,
                serde_json::json!({ "runs": n }),
                now,
            )
            .await?
        {
            trips.push(BreakerTrip::Role {
                tenant_id,
                role: role.to_owned(),
                reason: RolePauseReason::ConsecutiveFailures,
            });
        }
    }
    Ok(trips)
}

async fn pause_role(
    conn: &mut PgConnection,
    tenant_id: TenantId,
    role: &str,
    run_id: RunId,
    reason: RolePauseReason,
    details: serde_json::Value,
    now: DateTime<Utc>,
) -> Result<bool, SchedulerError> {
    let inserted = pauses::insert(
        conn,
        &NewRolePause {
            tenant_id,
            role: role.to_owned(),
            reason,
            resets_at: None,
            run_id: Some(run_id),
            details: details.clone(),
        },
    )
    .await?;
    let Some(pause) = inserted else {
        return Ok(false);
    };
    emit_internal(
        conn,
        tenant_id,
        "breaker.tripped",
        Some(format!("breaker.tripped:role:{}", pause.id)),
        None,
        now,
        serde_json::json!({
            "scope": "role",
            "role": role,
            "reason": reason.as_db(),
            "run_id": run_id,
            "details": details,
        }),
        format!("internal:roles/{role}"),
    )
    .await?;
    tracing::warn!(role, reason = reason.as_db(), "breaker: rol en pausa");
    Ok(true)
}
