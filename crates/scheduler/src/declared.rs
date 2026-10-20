//! Lo que declara el agente (E7-S7, ADR-0033 §4, ADR-0036 §1, ADR-0053): checkpoints y estado
//! final. Son dato de terceros ya redactado y acotado por el driver: se guardan y se avisan,
//! pero no deciden nada. La única decisión que cambia es saltear el verificador cuando el propio
//! agente se declara `blocked`, y esa la toma el worker con el token validado, no con el texto.

use ak_domain::IssueId;
use ak_store::{checkpoints, issues, runs};

use crate::{Lease, Scheduler, SchedulerError, emit_internal};

/// `runs.driver_outcome` de una corrida que terminó con `AK-STATUS: blocked` (o `needs_context`
/// sin `allow_needs_human`): no pasa por los verificadores, cuenta un intento y para el breaker.
pub const AGENT_BLOCKED_OUTCOME: &str = "agent_blocked";

/// Aviso que dispara un estado declarado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredNotice {
    /// `done_with_concerns`: el motivo sale en tiempo real aunque el verificador apruebe.
    Concerns,
    /// `blocked`: la corrida terminó sin verificar y el issue vuelve a la cola (o se agota).
    AgentBlocked,
}

impl DeclaredNotice {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Concerns => "run.concerns",
            Self::AgentBlocked => "run.agent_blocked",
        }
    }
}

impl Scheduler {
    /// Guarda el checkpoint `seq` de la corrida del lease y emite `run.checkpoint` en la misma
    /// transacción: no hay fila sin evento ni evento sin fila. Los canales editan con él el
    /// mensaje de estado de la corrida.
    pub async fn record_checkpoint(
        &self,
        lease: &Lease,
        seq: u32,
        text: &str,
    ) -> Result<(), SchedulerError> {
        let seq = i16::try_from(seq).unwrap_or(i16::MAX);
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let row = checkpoints::insert(&mut tx, lease.run_id, seq, text).await?;
        let correlation = correlation_of(&mut tx, row.issue_id).await?;
        emit_internal(
            &mut tx,
            row.tenant_id,
            "run.checkpoint",
            Some(format!("run.checkpoint:{}:{seq}", lease.run_id)),
            correlation,
            now,
            serde_json::json!({
                "issue_id": row.issue_id,
                "run_id": lease.run_id,
                "role": lease.role,
                "seq": seq,
                "text": text,
            }),
            format!("internal:runs/{}", lease.run_id),
        )
        .await?;
        tx.commit().await?;
        self.metrics
            .checkpoints_total
            .with_label_values(&[lease.role.as_str()])
            .inc();
        Ok(())
    }

    /// Fija el estado final declarado de la corrida (todavía abierta): `runs.declared_status` y
    /// `runs.declared_reason`, de escritura única.
    pub async fn record_declared_status(
        &self,
        lease: &Lease,
        status: &str,
        reason: &str,
    ) -> Result<(), SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        runs::set_declared_status(&mut conn, lease.run_id, status, reason).await?;
        Ok(())
    }

    /// Emite el aviso de un estado declarado (`run.concerns` o `run.agent_blocked`), uno por
    /// corrida. `declared` es el token que escribió el agente (`blocked` o `needs_context`).
    pub async fn notify_declared(
        &self,
        lease: &Lease,
        notice: DeclaredNotice,
        declared: &str,
        reason: &str,
    ) -> Result<(), SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let now = self.now(&mut tx).await?;
        let correlation = correlation_of(&mut tx, lease.issue_id).await?;
        let mut payload = serde_json::json!({
            "issue_id": lease.issue_id,
            "run_id": lease.run_id,
            "role": lease.role,
            "declared": declared,
            "reason": reason,
        });
        // Clave de fatiga como el camino `failed` (ADR-0034 §1): los repetidos del rol van al
        // digest como contador. Antes del evento: la base ve si el aviso ya existe.
        if let (Some(fatigue), Some(target)) = (
            runs::declared_notice_fatigue(&mut tx, lease.run_id, notice.kind()).await?,
            payload.as_object_mut(),
        ) && let Some(fatigue) = fatigue.as_object()
        {
            target.extend(fatigue.clone());
        }
        emit_internal(
            &mut tx,
            lease.tenant_id,
            notice.kind(),
            Some(format!("{}:{}", notice.kind(), lease.run_id)),
            correlation,
            now,
            payload,
            format!("internal:runs/{}", lease.run_id),
        )
        .await?;
        tx.commit().await?;
        let counter = match notice {
            DeclaredNotice::Concerns => &self.metrics.run_concerns_total,
            DeclaredNotice::AgentBlocked => &self.metrics.agent_blocked_total,
        };
        counter.with_label_values(&[lease.role.as_str()]).inc();
        Ok(())
    }
}

async fn correlation_of(
    conn: &mut ak_store::PgConnection,
    issue: IssueId,
) -> Result<Option<ak_domain::CorrelationId>, SchedulerError> {
    Ok(issues::get(conn, issue).await?.map(|i| i.correlation_id))
}
