//! Cuota de la suscripción después de cada corrida (E4-S6, ADR-0033 §1, ADR-0034 §3,
//! ADR-0035 §1). Persiste las observaciones, aplica el `QuotaGate` puro y escribe el resultado
//! como holds de los roles del perfil. El checkout los respeta en SQL (`job_dispatchable`).

use ak_domain::{
    CorrelationId, QuotaSample, QuotaState, QuotaStatus, RunId, TenantId, Utilization, run_deltas,
    usage_limit_until,
};
use ak_store::quota::{self, HoldReason, NewRoleHold, RoleHold};
use chrono::{DateTime, Utc};

use crate::{Scheduler, SchedulerError, emit_internal};

/// El proveedor cortó la corrida por cuota (`FailureKind::UsageLimit`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageLimitSignal {
    pub resets_at: Option<DateTime<Utc>>,
    pub limit_type: Option<String>,
    /// Texto del aviso para el canal (sin datos sensibles).
    pub notification: Option<String>,
}

/// Lo que dejó una corrida sobre la cuota de su perfil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaRun {
    pub tenant_id: TenantId,
    pub role: String,
    /// Clave de la cuenta (`provider_quota.profile`): hoy, el proveedor del perfil. La
    /// rotación entre varias cuentas está fuera de alcance (E4-S6).
    pub profile: String,
    pub run_id: RunId,
    pub correlation_id: Option<CorrelationId>,
    /// Todas las `rate_limit_event` de la corrida, en orden.
    pub samples: Vec<QuotaSample>,
    pub usage_limit: Option<UsageLimitSignal>,
    /// Roles que usan la misma cuenta (incluye `role`): un hold por cada uno.
    pub roles: Vec<String>,
}

/// Rechazos seguidos sin `resets_at` tras los que se emite `quota.escalated` (QA D4).
pub const ESCALATE_AFTER_REJECTIONS: i16 = 5;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct QuotaReport {
    pub holds: Vec<RoleHold>,
    pub warnings: usize,
    pub resumed: Vec<String>,
}

impl Scheduler {
    /// Persiste la cuota de la corrida y ajusta los holds en una transacción. Sin muestras ni
    /// rechazo no hace nada (perfil sin `rate_limit_event`).
    pub async fn record_quota(&self, run: &QuotaRun) -> Result<QuotaReport, SchedulerError> {
        let mut report = QuotaReport::default();
        if run.samples.is_empty() && run.usage_limit.is_none() {
            return Ok(report);
        }
        let mut tx = self.pool.begin().await?;
        // Dos corridas del mismo perfil que terminan a la vez no duplican holds ni avisos.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('quota:' || $1::text || ':' || $2))")
            .bind(run.tenant_id.as_uuid())
            .bind(&run.profile)
            .execute(&mut *tx)
            .await?;
        let now = self.now(&mut tx).await?;
        let deltas = run_deltas(&run.samples);
        for (i, sample) in run.samples.iter().enumerate() {
            let last_of_type = !run.samples[i + 1..]
                .iter()
                .any(|s| s.limit_type == sample.limit_type);
            if !last_of_type {
                continue;
            }
            let delta = deltas
                .iter()
                .find(|(t, _)| *t == sample.limit_type)
                .map(|(_, d)| *d);
            quota::record(
                &mut tx,
                run.tenant_id,
                &run.profile,
                &run.role,
                run.run_id,
                sample,
                delta,
            )
            .await?;
        }

        if let Some(limit) = &run.usage_limit {
            self.hold_after_usage_limit(&mut tx, run, limit, now, &mut report)
                .await?;
        } else {
            self.apply_gate(&mut tx, run, now, &mut report).await?;
        }
        tx.commit().await?;
        Ok(report)
    }

    async fn hold_after_usage_limit(
        &self,
        conn: &mut sqlx::PgConnection,
        run: &QuotaRun,
        limit: &UsageLimitSignal,
        now: DateTime<Utc>,
        report: &mut QuotaReport,
    ) -> Result<(), SchedulerError> {
        // Sin `resets_at`, backoff que crece mientras el rechazo se repita sin reinicio.
        let step = match (
            limit.resets_at,
            quota::latest_hold(conn, run.tenant_id, &run.role).await?,
        ) {
            (None, Some(prev)) if prev.reason == HoldReason::UsageLimit => {
                prev.backoff_step.map_or(1, |s| s.saturating_add(1)).min(16)
            }
            _ => 1,
        };
        let jitter = i64::try_from(run.run_id.as_uuid().as_u128() % 121).unwrap_or(0);
        let until = usage_limit_until(
            now,
            limit.resets_at,
            u32::try_from(step).unwrap_or(1),
            jitter,
        );
        if limit.resets_at.is_none() && step == ESCALATE_AFTER_REJECTIONS {
            // QA D4: un rechazo sin reinicio que no cede necesita a un humano (una sola vez).
            emit_internal(
                conn,
                run.tenant_id,
                "quota.escalated",
                Some(format!("quota.escalated:{}:{}:{}", run.profile, run.role, run.run_id)),
                run.correlation_id,
                now,
                serde_json::json!({
                    "profile": run.profile,
                    "role": run.role,
                    "rejections": step,
                    "notification": {
                        "kind": "quota.escalated",
                        "text": format!(
                            "La suscripción rechazó {step} corridas seguidas sin hora de reinicio; revisar la cuenta."
                        ),
                    },
                }),
                format!("internal:quota/{}", run.profile),
            )
            .await?;
        }
        for role in &run.roles {
            // Un hold `usage_limit` vigente no se acorta (guarda de la base, QA D1).
            let until = match quota::latest_hold(conn, run.tenant_id, role).await? {
                Some(prev) if prev.reason == HoldReason::UsageLimit && prev.until > now => {
                    until.max(prev.until)
                }
                _ => until,
            };
            let hold = quota::insert_hold(
                conn,
                &NewRoleHold {
                    tenant_id: run.tenant_id,
                    role: role.clone(),
                    profile: run.profile.clone(),
                    reason: HoldReason::UsageLimit,
                    min_priority: ak_domain::HOLD_NOTHING_PASSES,
                    until,
                    backoff_step: limit.resets_at.is_none().then_some(step),
                    run_id: Some(run.run_id),
                    details: serde_json::json!({
                        "provider_resets_at": limit.resets_at,
                        "limit_type": limit.limit_type,
                    }),
                },
            )
            .await?;
            emit_internal(
                conn,
                run.tenant_id,
                "role.paused",
                Some(format!("role.paused:{role}:{}", hold.id)),
                run.correlation_id,
                now,
                serde_json::json!({
                    "role": role,
                    "reason": "subscription_quota",
                    "until": hold.until,
                    "resets_at": limit.resets_at,
                    "limit_type": limit.limit_type,
                    "run_id": run.run_id,
                    "notification": {
                        "kind": "role.paused.subscription_quota",
                        "text": limit.notification.clone().unwrap_or_else(|| format!(
                            "Rol {role} en pausa: límite de la suscripción agotado; se reanuda solo."
                        )),
                    },
                }),
                format!("internal:roles/{role}"),
            )
            .await?;
            tracing::warn!(role = %role, until = %hold.until, "rol en hold: cuota de la suscripción agotada");
            report.holds.push(hold);
        }
        Ok(())
    }

    async fn apply_gate(
        &self,
        conn: &mut sqlx::PgConnection,
        run: &QuotaRun,
        now: DateTime<Utc>,
        report: &mut QuotaReport,
    ) -> Result<(), SchedulerError> {
        let gate = self.config.quota;
        let stored = quota::observations(conn, run.tenant_id, &run.profile).await?;
        let observations: Vec<_> = stored.iter().map(|q| q.observation.clone()).collect();

        for q in &stored {
            let seen_now = run
                .samples
                .iter()
                .any(|s| s.limit_type == q.observation.limit_type);
            if !seen_now || gate.state(Some(&q.observation), now) != QuotaState::ApproachingLimit {
                continue;
            }
            let obs = &q.observation;
            let over_reserve = ak_domain::QuotaWindow::from_limit_type(&obs.limit_type)
                .zip(obs.utilization)
                .is_some_and(|(w, u)| u.get() >= gate.thresholds(w).reserve);
            let threshold = if over_reserve { "reserve" } else { "warn" };
            let window = obs
                .resets_at
                .map_or_else(|| "sin_reinicio".to_owned(), |r| r.timestamp().to_string());
            let appended = emit_internal(
                conn,
                run.tenant_id,
                "quota.warning",
                Some(format!(
                    "quota.warning:{}:{}:{}:{threshold}:{window}",
                    run.tenant_id, run.profile, obs.limit_type
                )),
                None,
                now,
                serde_json::json!({
                    "profile": run.profile,
                    "limit_type": obs.limit_type,
                    "state": QuotaState::ApproachingLimit.as_str(),
                    "threshold": threshold,
                    "status": obs.status.as_str(),
                    "utilization": obs.utilization.map(Utilization::get),
                    "resets_at": obs.resets_at,
                    // ADR-0035 §1: la estimación es local, nunca dato del proveedor.
                    "cost_estimate": {
                        "by_role": q.cost_ewma,
                        "estimated": true,
                    },
                }),
                format!("internal:quota/{}", run.profile),
            )
            .await?;
            if matches!(appended, ak_store::events::AppendOutcome::Inserted { .. }) {
                report.warnings += 1;
            }
        }

        let allowed_seen = run
            .samples
            .iter()
            .any(|s| s.status != QuotaStatus::Rejected);
        for role in &run.roles {
            let costs = stored
                .iter()
                .filter_map(|q| {
                    q.cost_ewma
                        .get(role)
                        .map(|c| (q.observation.limit_type.clone(), *c))
                })
                .collect();
            let spec = gate.hold(&observations, now, &costs);
            let latest = quota::latest_hold(conn, run.tenant_id, role).await?;
            match spec {
                Some(spec) => {
                    let same = latest.as_ref().is_some_and(|h| {
                        (h.min_priority == spec.min_priority && h.until == spec.until
                            || h.reason == HoldReason::UsageLimit)
                            && h.until > now
                    });
                    if same {
                        continue;
                    }
                    let hold = quota::insert_hold(
                        conn,
                        &NewRoleHold {
                            tenant_id: run.tenant_id,
                            role: role.clone(),
                            profile: run.profile.clone(),
                            reason: HoldReason::Quota,
                            min_priority: spec.min_priority,
                            until: spec.until,
                            backoff_step: None,
                            run_id: Some(run.run_id),
                            details: serde_json::json!({ "costs_estimated": costs }),
                        },
                    )
                    .await?;
                    report.holds.push(hold);
                }
                None => {
                    let Some(prev) = latest.filter(|h| h.min_priority > 0) else {
                        continue;
                    };
                    // Un rechazo real solo lo levanta la sonda, después de vencer: una corrida
                    // vieja que termina tarde no lo acorta.
                    // Solo un hold ya vencido, con una observación `allowed` posterior (QA D1).
                    if !allowed_seen || prev.until > now {
                        continue;
                    }
                    quota::insert_hold(
                        conn,
                        &NewRoleHold {
                            tenant_id: run.tenant_id,
                            role: role.clone(),
                            profile: run.profile.clone(),
                            reason: HoldReason::Release,
                            min_priority: 0,
                            until: now,
                            backoff_step: None,
                            run_id: Some(run.run_id),
                            details: serde_json::json!({ "released": prev.id }),
                        },
                    )
                    .await?;
                    emit_internal(
                        conn,
                        run.tenant_id,
                        "role.resumed",
                        Some(format!("role.resumed:{}", prev.id)),
                        run.correlation_id,
                        now,
                        serde_json::json!({
                            "role": role,
                            "reason": prev.reason.as_db(),
                            "held_until": prev.until,
                            "run_id": run.run_id,
                            "notification": {
                                "kind": "role.resumed",
                                "text": format!("Rol {role} reanudado: la cuota de la suscripción volvió a estar disponible."),
                            },
                        }),
                        format!("internal:roles/{role}"),
                    )
                    .await?;
                    tracing::info!(role = %role, "rol reanudado: la cuota volvió");
                    report.resumed.push(role.clone());
                }
            }
        }
        Ok(())
    }
}
