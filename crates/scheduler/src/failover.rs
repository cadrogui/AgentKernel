//! Failover a la API para trabajo crítico (E4-S7, ADR-0035 §4, ADR-0059), apagado por defecto.
//! El SQL decide (`quota_failover_denial` dentro de `job_dispatchable`); acá se publica la
//! política, se registra en el checkout cada corrida que sale por la API y se avisa de los
//! críticos que esperan el hold aunque el failover esté encendido.

use ak_domain::{FailoverDenial, RunId};
use ak_store::failover::{self, FailoverRecord};
use ak_store::issues::IssueRecord;
use ak_store::jobs::JobRecord;
use chrono::{DateTime, Utc};
use sqlx::PgConnection;

use crate::{Scheduler, SchedulerError, emit_internal};

/// Serializa `publish_failover_policies` entre workers que arrancan a la vez.
const FAILOVER_POLICY_LOCK: i64 = 0x616b_5f66_6f76_0001;

/// Críticos retenidos que revisa cada pasada de [`Scheduler::audit_failover`].
const AUDIT_BATCH: i64 = 100;

impl Scheduler {
    /// Reemplaza las políticas de la base por las de la configuración. Vacía = apagado: una
    /// configuración que se va no deja filas vivas (L-522).
    pub async fn publish_failover_policies(&self) -> Result<(), SchedulerError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(FAILOVER_POLICY_LOCK)
            .execute(&mut *tx)
            .await?;
        let current = failover::policies(&mut tx).await?;
        if current != self.config.failover {
            tracing::info!(
                ?current,
                configured = ?self.config.failover,
                "políticas de failover a la API reemplazadas"
            );
        }
        failover::replace_policies(&mut tx, &self.config.failover).await?;
        tx.commit().await?;
        Ok(())
    }

    /// En la transacción del checkout: si el job salió por el hold de cuota, registra la corrida
    /// (el trigger revalida el tope del tramo), marca `runs.profile` y emite `quota.failover`.
    pub(crate) async fn record_failover(
        &self,
        conn: &mut PgConnection,
        job: &JobRecord,
        issue: &IssueRecord,
        run_id: RunId,
        now: DateTime<Utc>,
    ) -> Result<Option<FailoverRecord>, SchedulerError> {
        let Some(grant) = failover::grant_for_job(conn, job.id, now).await? else {
            return Ok(None);
        };
        let record = failover::record(
            conn,
            job.tenant_id,
            &job.role,
            job.id,
            job.issue_id,
            run_id,
            &grant,
        )
        .await?;
        emit_internal(
            conn,
            job.tenant_id,
            "quota.failover",
            Some(format!("quota.failover:{run_id}")),
            Some(issue.correlation_id),
            now,
            serde_json::json!({
                "role": job.role,
                "issue_id": job.issue_id,
                "run_id": run_id,
                "profile": record.profile,
                "hold_id": record.hold_id,
                "slot": record.slot,
                "reason": "quota_failover",
                // ADR-0035 §1: la estimación es local, nunca dato del proveedor.
                "cost_estimate": {
                    "weighted_tokens": record.estimate_weighted,
                    "cost_micros": record.estimate_cost_micros,
                    "estimated": true,
                },
                "notification": {
                    "kind": "quota.failover",
                    "text": format!(
                        "Incidente crítico del rol {} por la API (perfil {}): la cuota de la suscripción está agotada. Corrida {} de este hold; el ledger asienta el costo real.",
                        job.role, record.profile, record.slot
                    ),
                },
            }),
            format!("internal:roles/{}", job.role),
        )
        .await?;
        Ok(Some(record))
    }

    /// Avisa una vez por (job, tramo, motivo) de cada crítico que espera el hold con el
    /// failover encendido (sin perfil API, sin presupuesto, tope alcanzado...). Devuelve
    /// cuántos avisos nuevos emitió.
    pub async fn audit_failover(&self) -> Result<usize, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let held = failover::held_criticals(&mut tx, now, AUDIT_BATCH).await?;
        let mut emitted = 0;
        for h in held {
            let appended = emit_internal(
                &mut tx,
                h.tenant_id,
                "quota.failover_denied",
                Some(format!(
                    "quota.failover_denied:{}:{}:{}",
                    h.job_id,
                    h.stretch_seq,
                    h.denial.as_str()
                )),
                None,
                now,
                serde_json::json!({
                    "role": h.role,
                    "issue_id": h.issue_id,
                    "job_id": h.job_id,
                    "hold_id": h.hold_id,
                    "reason": h.denial.as_str(),
                    "notification": {
                        "kind": "quota.failover_denied",
                        "text": FailoverDenial::explanation(h.denial, &h.role),
                    },
                }),
                format!("internal:roles/{}", h.role),
            )
            .await?;
            if matches!(appended, ak_store::events::AppendOutcome::Inserted { .. }) {
                tracing::warn!(role = %h.role, issue_id = %h.issue_id, reason = h.denial.as_str(), "incidente crítico sin failover a la API");
                emitted += 1;
            }
        }
        tx.commit().await?;
        Ok(emitted)
    }
}
