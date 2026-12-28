//! Cierre autónomo y merge (E8-S5, ADR-0052): la parte de base del ciclo `merging`. El worker
//! hace lo que sale a la red (forja, PDP, broker) entre [`Scheduler::merge_step`] y
//! [`Scheduler::merge_resolve`]; acá viven las transiciones, los topes y la confirmación por
//! el webhook de la forja. Orden de locks: issue → pedido de merge → `event_seq`.

use std::time::Duration;

use ak_domain::{IssueEvent, IssueId, IssueState, RunId};
use ak_store::merges::{self, MergeRequest, MergeState, MergeUpdate};
use ak_store::{issues, verifications};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{Scheduler, SchedulerError};

/// Fallas de la forja (red, 5xx) por pedido antes de bloquear el issue (topes duros en código,
/// ADR-0034 §7).
pub const MAX_MERGE_ATTEMPTS: i32 = 5;
/// Mientras un worker evalúa un pedido, nadie más lo toma (si muere, otro lo retoma).
pub const MERGE_CLAIM: Duration = Duration::from_secs(120);
/// Cada cuánto se mira, por defecto, si llegó la confirmación o un evento que reevalúe la
/// espera (solo base: no consulta la forja).
pub const DEFAULT_MERGE_POLL: Duration = Duration::from_secs(15);

/// Tiempos del ciclo de merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeTiming {
    pub poll: Duration,
    pub confirm_timeout: Duration,
    /// Tope de espera en `awaiting_review` antes de vencer, emitir `merge.review_timeout` y
    /// bloquear el issue sin mergear (RH-17, ADR-0052).
    pub review_timeout: Duration,
}

impl Default for MergeTiming {
    fn default() -> Self {
        Self {
            poll: DEFAULT_MERGE_POLL,
            confirm_timeout: DEFAULT_MERGE_CONFIRM_TIMEOUT,
            review_timeout: DEFAULT_MERGE_REVIEW_TIMEOUT,
        }
    }
}
const MERGE_BACKOFF_BASE: Duration = Duration::from_secs(30);
const MERGE_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);
/// Tope por defecto para que llegue el webhook después de que la forja aceptó el merge.
pub const DEFAULT_MERGE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Tope por defecto para esperar revisión humana en `awaiting_review` (24 horas; RH-17).
pub const DEFAULT_MERGE_REVIEW_TIMEOUT: Duration = Duration::from_secs(24 * 3600);

/// Qué hacer con un pedido vencido.
#[derive(Debug, Clone, PartialEq)]
pub enum MergeStep {
    /// Otro worker lo tiene, ya terminó o no hay nada que hacer todavía.
    Idle,
    /// Cerrado en esta vuelta (confirmado, bloqueado o el issue volvió a la cola).
    Settled(IssueId, IssueState),
    /// Toca decidir: consultar la forja y el PDP, y mergear si corresponde. El pedido quedó
    /// reclamado por [`MERGE_CLAIM`].
    Evaluate(Box<MergeRequest>),
}

/// Lo que decidió el worker tras consultar la forja y el PDP.
#[derive(Debug, Clone, PartialEq)]
pub enum MergeResolution {
    /// El PDP pidió revisión humana: se espera un evento nuevo del PR. `cursor` es el último
    /// `seq` del PR que se tuvo en cuenta.
    AwaitReview {
        pr: i64,
        cursor: i64,
        decision: serde_json::Value,
    },
    /// La forja aceptó el merge.
    Requested {
        pr: i64,
        decision: serde_json::Value,
    },
    /// No se mergea: PDP en contra, la forja lo rechazó, sin PR único, etc. Bloquea el issue.
    Block {
        pr: Option<i64>,
        reason: String,
        decision: serde_json::Value,
    },
    /// Falla transitoria de la forja: reintento con backoff hasta [`MAX_MERGE_ATTEMPTS`].
    Retry { pr: Option<i64>, error: String },
}

fn backoff(attempts: i32) -> Duration {
    let exp = u32::try_from(attempts.clamp(0, 10)).unwrap_or(10);
    MERGE_BACKOFF_BASE
        .saturating_mul(2u32.saturating_pow(exp))
        .min(MERGE_BACKOFF_MAX)
}

impl Scheduler {
    /// Veredicto en verde de un rol con `[merge]`: registra la verificación y, si no llegó
    /// trabajo nuevo, pasa el issue a `merging` y abre el pedido con el repo y el commit del
    /// verificador de CI. Si `pr_number` es `Some(pr)` (repo gestionado con PR abierto o
    /// reutilizado por la plataforma, T-18b H3), el pedido nace ya atado a ese número de PR en la
    /// misma transacción, de modo que el merger no pueda adoptar otro PR. Sin `target` (el
    /// veredicto no trae el commit verificado) el issue queda bloqueado: sin CI verificado no hay
    /// merge, y tampoco `done`.
    pub async fn record_verification_then_merge(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verdict: &serde_json::Value,
        target: Option<(&str, &str)>,
        pr_number: Option<i64>,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        issues::get_for_update(&mut tx, issue_id).await?;
        // Como `record_verification` (E8-S7): sin lease, el reaper ya cerró la verificación.
        if !verifications::take_lease(&mut tx, run_id).await? {
            tx.rollback().await?;
            return Err(SchedulerError::VerificationLost { run_id });
        }
        verifications::insert(&mut tx, run_id, issue_id, true, verdict).await?;
        if issues::has_pending_work(&mut tx, issue_id).await? {
            let state = issues::apply(&mut tx, issue_id, IssueEvent::PendingEvents).await?;
            let reentry = state == IssueState::Queued;
            let state = self.after_verification(tx, issue_id, state).await?;
            if reentry {
                self.metrics.pending_events_reentries_total.inc();
            }
            return Ok(state);
        }
        issues::apply(&mut tx, issue_id, IssueEvent::MergeRequested).await?;
        let state = match target {
            Some((repo, sha)) => {
                let mut mr = merges::create(&mut tx, issue_id, run_id, repo, sha).await?;
                if let Some(pr) = pr_number {
                    mr = merges::update(
                        &mut tx,
                        mr.id,
                        &MergeUpdate {
                            pr_number: Some(pr),
                            ..MergeUpdate::default()
                        },
                    )
                    .await?;
                }
                merges::emit(&mut tx, &mr, "pending", serde_json::json!({})).await?;
                IssueState::Merging
            }
            None => {
                tracing::error!(%issue_id, %run_id, "veredicto en verde sin commit de CI verificado: no se mergea");
                issues::apply(&mut tx, issue_id, IssueEvent::MergeBlocked).await?
            }
        };
        self.after_verification(tx, issue_id, state).await
    }

    /// Pedidos de merge con trabajo pendiente.
    pub async fn due_merges(&self, limit: i64) -> Result<Vec<Uuid>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        Ok(merges::due_ids(&mut conn, now, limit).await?)
    }

    /// Avanza un pedido con lo que ya está en la base: confirmación por el webhook de la forja,
    /// PR cerrado sin merge, confirmación vencida, eventos nuevos que devuelven el issue a la
    /// cola, o una espera de revisión que un evento nuevo del PR destraba. Si toca decidir,
    /// reclama el pedido y devuelve [`MergeStep::Evaluate`].
    pub async fn merge_step(
        &self,
        id: Uuid,
        timing: MergeTiming,
    ) -> Result<MergeStep, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let Some(peek) = merges::get(&mut tx, id).await? else {
            tx.rollback().await?;
            return Ok(MergeStep::Idle);
        };
        let issue = issues::get_for_update(&mut tx, peek.issue_id).await?;
        let Some(mr) = merges::lock(&mut tx, id).await? else {
            tx.rollback().await?;
            return Ok(MergeStep::Idle);
        };
        let now = self.now(&mut tx).await?;
        if mr.state.is_terminal() || mr.next_attempt_at > now {
            tx.rollback().await?;
            return Ok(MergeStep::Idle);
        }
        if issue.state != IssueState::Merging {
            // El issue salió de `merging` por otro camino: el pedido ya no vale.
            merges::update(
                &mut tx,
                id,
                &MergeUpdate {
                    state: Some(MergeState::Superseded),
                    reason: Some("issue_left_merging".to_owned()),
                    ..MergeUpdate::default()
                },
            )
            .await?;
            tx.commit().await?;
            return Ok(MergeStep::Idle);
        }
        if let Some(closure) = merges::pr_closure(&mut tx, &mr).await? {
            let verified_head = closure.head_sha.as_deref() == Some(mr.head_sha.as_str());
            if closure.merged
                && verified_head
                && closure.self_actor
                && !merges::platform_attempted(&mut tx, id).await?
            {
                // La identidad del agente mergeó un PR que la plataforma nunca intentó mergear
                // (p. ej. desde otra corrida con su credencial, saltando la revisión humana): no
                // es un cierre confirmado; lo decide un humano.
                let state = self
                    .block_in(&mut tx, &mr, "merged_outside_platform", None, None)
                    .await?;
                tx.commit().await?;
                return Ok(MergeStep::Settled(mr.issue_id, state));
            }
            if closure.merged && verified_head {
                let mr = merges::confirm(&mut tx, id, closure.event_id).await?;
                merges::emit(
                    &mut tx,
                    &mr,
                    "confirmed",
                    serde_json::json!({ "confirm_event_id": closure.event_id }),
                )
                .await?;
                let state = issues::apply(&mut tx, mr.issue_id, IssueEvent::MergeConfirmed).await?;
                tx.commit().await?;
                tracing::info!(issue_id = %mr.issue_id, repo = %mr.repo, pr = ?mr.pr_number, "merge confirmado por la forja: issue done");
                return Ok(MergeStep::Settled(mr.issue_id, state));
            }
            let reason = if closure.merged {
                "merged_other_head"
            } else {
                "pr_closed"
            };
            let state = self.block_in(&mut tx, &mr, reason, None, None).await?;
            tx.commit().await?;
            return Ok(MergeStep::Settled(mr.issue_id, state));
        }
        let poll = now + self.delta(timing.poll)?;
        match mr.state {
            MergeState::Requested => {
                let deadline = mr.requested_at.unwrap_or(mr.created_at)
                    + self.delta(timing.confirm_timeout)?;
                if now >= deadline {
                    let state = self
                        .block_in(&mut tx, &mr, "merge_unconfirmed", None, None)
                        .await?;
                    tx.commit().await?;
                    return Ok(MergeStep::Settled(mr.issue_id, state));
                }
                self.wait_in(&mut tx, id, poll, None).await?;
                tx.commit().await?;
                return Ok(MergeStep::Idle);
            }
            MergeState::Pending | MergeState::AwaitingReview => {}
            MergeState::Merged | MergeState::Blocked | MergeState::Superseded => {
                unreachable!("terminal descartado arriba")
            }
        }
        // Parada de emergencia (ADR-0075 §2 y §5): los pedidos que todavía no pidieron el merge a
        // la forja esperan sin sumar fallas ni evaluar; los ya `Requested` siguen cerrando arriba.
        if ak_store::platform_halts::is_halted(&mut tx, mr.tenant_id).await? {
            self.wait_in(&mut tx, id, poll, None).await?;
            tx.commit().await?;
            return Ok(MergeStep::Idle);
        }
        if issues::has_pending_work(&mut tx, mr.issue_id).await? {
            merges::update(
                &mut tx,
                id,
                &MergeUpdate {
                    state: Some(MergeState::Superseded),
                    reason: Some("pending_events".to_owned()),
                    ..MergeUpdate::default()
                },
            )
            .await?;
            merges::emit(
                &mut tx,
                &mr,
                "superseded",
                serde_json::json!({"reason": "pending_events"}),
            )
            .await?;
            let state = issues::apply(&mut tx, mr.issue_id, IssueEvent::PendingEvents).await?;
            tx.commit().await?;
            if state == IssueState::Queued {
                self.metrics.pending_events_reentries_total.inc();
            }
            return Ok(MergeStep::Settled(mr.issue_id, state));
        }
        let mut cursor = None;
        if mr.state == MergeState::AwaitingReview {
            let last = merges::last_pr_event_seq(&mut tx, &mr).await?;
            if last <= mr.event_cursor {
                let deadline = mr.created_at + self.delta(timing.review_timeout)?;
                if now >= deadline {
                    merges::emit(
                        &mut tx,
                        &mr,
                        "review_timeout",
                        serde_json::json!({
                            "reason": "review_timeout",
                            "timeout_secs": timing.review_timeout.as_secs(),
                        }),
                    )
                    .await?;
                    let state = self
                        .block_in(&mut tx, &mr, "review_timeout", None, None)
                        .await?;
                    tx.commit().await?;
                    return Ok(MergeStep::Settled(mr.issue_id, state));
                }
                self.wait_in(&mut tx, id, poll, None).await?;
                tx.commit().await?;
                return Ok(MergeStep::Idle);
            }
            cursor = Some(last);
        }
        if mr.attempts >= MAX_MERGE_ATTEMPTS {
            let state = self
                .block_in(&mut tx, &mr, "merge_unavailable", None, None)
                .await?;
            tx.commit().await?;
            return Ok(MergeStep::Settled(mr.issue_id, state));
        }
        let claimed = merges::update(
            &mut tx,
            id,
            &MergeUpdate {
                state: Some(MergeState::Pending),
                next_attempt_at: Some(now + self.delta(MERGE_CLAIM)?),
                event_cursor: cursor,
                ..MergeUpdate::default()
            },
        )
        .await?;
        tx.commit().await?;
        Ok(MergeStep::Evaluate(Box::new(claimed)))
    }

    /// Aplica lo que decidió el worker para un pedido reclamado por [`Scheduler::merge_step`].
    pub async fn merge_resolve(
        &self,
        id: Uuid,
        resolution: MergeResolution,
        timing: MergeTiming,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let Some(peek) = merges::get(&mut tx, id).await? else {
            tx.rollback().await?;
            return Err(SchedulerError::Store(ak_store::StoreError::NotFound {
                entity: "merge_request",
                id,
            }));
        };
        let issue = issues::get_for_update(&mut tx, peek.issue_id).await?;
        let mr = merges::lock_wait(&mut tx, id).await?.unwrap_or(peek);
        if mr.state.is_terminal() || issue.state != IssueState::Merging {
            tx.rollback().await?;
            return Ok(issue.state);
        }
        let now = self.now(&mut tx).await?;
        let state = match resolution {
            MergeResolution::AwaitReview {
                pr,
                cursor,
                decision,
            } => {
                let was = mr.state;
                let mr = merges::update(
                    &mut tx,
                    id,
                    &MergeUpdate {
                        state: Some(MergeState::AwaitingReview),
                        pr_number: Some(pr),
                        event_cursor: Some(cursor),
                        next_attempt_at: Some(now + self.delta(timing.poll)?),
                        decision: Some(decision.clone()),
                        reason: Some("human_review_required".to_owned()),
                        ..MergeUpdate::default()
                    },
                )
                .await?;
                if was != MergeState::AwaitingReview {
                    merges::emit(
                        &mut tx,
                        &mr,
                        "awaiting_review",
                        serde_json::json!({"decision": decision}),
                    )
                    .await?;
                }
                IssueState::Merging
            }
            MergeResolution::Requested { pr, decision } => {
                let mr = merges::update(
                    &mut tx,
                    id,
                    &MergeUpdate {
                        state: Some(MergeState::Requested),
                        pr_number: Some(pr),
                        count_attempt: true,
                        next_attempt_at: Some(now + self.delta(timing.poll)?),
                        decision: Some(decision.clone()),
                        ..MergeUpdate::default()
                    },
                )
                .await?;
                merges::emit(
                    &mut tx,
                    &mr,
                    "requested",
                    serde_json::json!({"decision": decision}),
                )
                .await?;
                IssueState::Merging
            }
            MergeResolution::Block {
                pr,
                reason,
                decision,
            } => {
                self.block_in(&mut tx, &mr, &reason, pr, Some(decision))
                    .await?
            }
            MergeResolution::Retry { pr, error } => {
                let next = now + self.delta(backoff(mr.attempts))?;
                tracing::warn!(merge_request = %id, attempts = mr.attempts + 1, %error, "la forja no respondió; reintento del merge");
                self.wait_in(&mut tx, id, next, pr).await?;
                merges::update(
                    &mut tx,
                    id,
                    &MergeUpdate {
                        count_attempt: true,
                        ..MergeUpdate::default()
                    },
                )
                .await?;
                IssueState::Merging
            }
        };
        tx.commit().await?;
        Ok(state)
    }

    async fn wait_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        next: DateTime<Utc>,
        pr: Option<i64>,
    ) -> Result<(), SchedulerError> {
        merges::update(
            tx,
            id,
            &MergeUpdate {
                next_attempt_at: Some(next),
                pr_number: pr,
                ..MergeUpdate::default()
            },
        )
        .await?;
        Ok(())
    }

    async fn block_in(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        mr: &MergeRequest,
        reason: &str,
        pr: Option<i64>,
        decision: Option<serde_json::Value>,
    ) -> Result<IssueState, SchedulerError> {
        let mr = merges::update(
            tx,
            mr.id,
            &MergeUpdate {
                state: Some(MergeState::Blocked),
                reason: Some(reason.to_owned()),
                pr_number: pr,
                decision: decision.clone(),
                ..MergeUpdate::default()
            },
        )
        .await?;
        merges::emit(
            tx,
            &mr,
            "blocked",
            serde_json::json!({"reason": reason, "decision": decision}),
        )
        .await?;
        let state = issues::apply(tx, mr.issue_id, IssueEvent::MergeBlocked).await?;
        tracing::warn!(issue_id = %mr.issue_id, repo = %mr.repo, %reason, "merge bloqueado: el issue espera a un humano");
        Ok(state)
    }
}
