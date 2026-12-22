//! Seguimiento de PRs en modo manual (T-18c-3, ADR-0077 §4.1–§4.2, §4.4–§4.7 y §6).
//!
//! Abre la espera al cerrar la verificación en verde de un rol sin `[merge]`
//! ([`Scheduler::record_verification_awaiting_pr`]), avanza las esperas activas con precedencia
//! fija ([`Scheduler::pr_watch_step`]) y resuelve cierres ocurridos fuera de `awaiting_pr`
//! delegando la validación y ejecución en la función SQL `settle_pr_closure_for_issue`
//! ([`Scheduler::settle_pr_closure_if_closed`]).
//!
//! Orden de candados:
//! - `record_verification_awaiting_pr`: `issues (FOR UPDATE)` → `verification_leases` →
//!   `verifications` → `pr_watches` → `runs` → `event_seq`.
//! - `pr_watch_step`: `issues (FOR UPDATE)` → `pr_watches (FOR UPDATE SKIP LOCKED)` → `event_seq`.
//! - `settle_pr_closure_if_closed`: `job arrendado (FOR UPDATE, si existe)` →
//!   `issues (FOR UPDATE)` → `settle_pr_closure_for_issue` (`job en cola` → `runs` → `pr_watches` →
//!   `event_seq`). Coincide con `jobs::lock_leased` (`job arrendado → issue`) y con el router
//!   (`issue → job en cola`) para evitar interbloqueos.

use std::time::Duration;

use ak_domain::{
    IssueEvent, IssueId, IssueState, PrWatchDecision, PrWatchState, PrWatchStepInputs, RunId,
    decide_pr_watch_step,
};
use ak_store::issues::BlockReason;
use ak_store::{
    StoreError, issue_events, issues, jobs, platform_halts, pr_watches, runs, verifications,
};
use sqlx::{Acquire, Postgres, Transaction};
use uuid::Uuid;

use crate::breaker::{self, BreakerTrip};
use crate::{Scheduler, SchedulerError};

/// Reintentos máximos cuando un issue entra a `leased` entre `lock_leased_for_issue` y
/// `issues::get_for_update`.
const MAX_LEASED_LOCK_RETRIES: usize = 4;

/// Intervalo de sondeo por defecto en la base para esperas de PR activas (ADR-0077 §4.5).
pub const DEFAULT_PR_WATCH_POLL: Duration = Duration::from_secs(15);
/// Intervalo mínimo por defecto entre wakes y ventana de agrupación desde el primer evento
/// pendiente (ADR-0077 §4.5, 5 minutos).
pub const DEFAULT_PR_REVIEW_MIN_INTERVAL: Duration = Duration::from_secs(300);
/// Plazo por defecto para emitir el aviso único `pr_watch.stale` (ADR-0077 §4.6, 3 días).
pub const DEFAULT_PR_STALE_NOTIFY: Duration = Duration::from_secs(259_200);

/// Tiempos configurables del seguimiento de PRs. Los valores por defecto salen de ADR-0077 §4.5
/// y §4.6; la lectura de variables de entorno pertenece a `ak-worker` (T-18c-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrWatchTiming {
    pub poll: Duration,
    pub min_review_interval: Duration,
    /// `None` o `Duration::ZERO` apaga el aviso `pr_watch.stale`.
    pub stale_after: Option<Duration>,
}

impl Default for PrWatchTiming {
    fn default() -> Self {
        Self {
            poll: DEFAULT_PR_WATCH_POLL,
            min_review_interval: DEFAULT_PR_REVIEW_MIN_INTERVAL,
            stale_after: Some(DEFAULT_PR_STALE_NOTIFY),
        }
    }
}

/// Resultado de un paso sobre una espera de PR ([`Scheduler::pr_watch_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrWatchStep {
    /// Otro worker la tiene, ya terminó, todavía no venció o sigue esperando sin novedades.
    Idle,
    /// Se emitió el aviso único `pr_watch.stale`; la espera sigue activa en `waiting`.
    StaleNotified(IssueId),
    /// La espera cerró en esta vuelta (`done`, `blocked` o `queued`).
    Settled(IssueId, IssueState),
}

/// Resultado de comprobar cierres de PR fuera de `awaiting_pr`
/// ([`Scheduler::settle_pr_closure_if_closed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrClosureSettlement {
    /// Sin cierre vigente sin asentar (o estado no elegible): quien llama puede continuar.
    Open,
    /// Cierre asentado vía `settle_pr_closure_for_issue`: quien llama debe detener la corrida.
    Settled {
        watch_id: Uuid,
        watch_state: PrWatchState,
        issue_state: IssueState,
    },
}

struct PublishedPrTarget<'a> {
    repo: &'a str,
    pr_number: i64,
    head_sha: &'a str,
}

struct RecordAwaitingPrOutcome {
    state: IssueState,
    settled: Option<runs::RunRecord>,
    trip: Option<BreakerTrip>,
    reentry: bool,
}

enum WatchStepLog {
    Merged {
        issue_id: IssueId,
        repo: String,
        pr: i64,
    },
    BlockedMergedOutside {
        issue_id: IssueId,
        repo: String,
        pr: i64,
    },
    BlockedReviewLimit {
        issue_id: IssueId,
        repo: String,
        pr: i64,
    },
}

impl WatchStepLog {
    fn emit(&self) {
        match self {
            Self::Merged { issue_id, repo, pr } => {
                tracing::info!(
                    %issue_id,
                    %repo,
                    pr = *pr,
                    "PR mergeado por una persona: issue done"
                );
            }
            Self::BlockedMergedOutside { issue_id, repo, pr } => {
                tracing::warn!(
                    %issue_id,
                    %repo,
                    pr = *pr,
                    "PR mergeado por la identidad propia fuera de la plataforma: issue bloqueado"
                );
            }
            Self::BlockedReviewLimit { issue_id, repo, pr } => {
                tracing::warn!(
                    %issue_id,
                    %repo,
                    pr = *pr,
                    "tope de vueltas de revisión alcanzado: issue bloqueado"
                );
            }
        }
    }
}

enum WatchStepAction {
    Rollback(PrWatchStep),
    Commit {
        step: PrWatchStep,
        log: Option<WatchStepLog>,
    },
}

enum SettleOnce {
    Retry,
    Open,
    Settled(PrClosureSettlement),
}

impl Scheduler {
    /// Veredicto en verde de un rol sin `[merge]` con PR publicado (ADR-0077 §4.1): consume el
    /// lease de verificación, guarda el veredicto, y si no llegó trabajo pendiente durante la
    /// corrida pasa el issue `verifying → awaiting_pr`, abre la espera en `pr_watches`, fija el
    /// progreso de la corrida y emite `pr_watch.waiting`. Si llegó trabajo pendiente, el issue
    /// vuelve a `queued` (o `blocked`/`pending_events_limit`) y no entra en espera.
    pub async fn record_verification_awaiting_pr(
        &self,
        run_id: RunId,
        issue_id: IssueId,
        verdict: &serde_json::Value,
        repo: &str,
        pr_number: i64,
        head_sha: &str,
    ) -> Result<IssueState, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        let pr = PublishedPrTarget {
            repo,
            pr_number,
            head_sha,
        };
        match self
            .record_verification_awaiting_pr_tx(&mut tx, run_id, issue_id, verdict, pr)
            .await
        {
            Ok(outcome) => {
                tx.commit().await?;
                if let Some(run) = outcome.settled {
                    self.record_end(&run.role, run.progressed);
                }
                self.record_trips(outcome.trip.as_slice());
                if outcome.reentry {
                    self.metrics.pending_events_reentries_total.inc();
                }
                Ok(outcome.state)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(err)
            }
        }
    }

    async fn record_verification_awaiting_pr_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        run_id: RunId,
        issue_id: IssueId,
        verdict: &serde_json::Value,
        pr: PublishedPrTarget<'_>,
    ) -> Result<RecordAwaitingPrOutcome, SchedulerError> {
        issues::get_for_update(&mut *tx, issue_id).await?;
        if !verifications::take_lease(&mut *tx, run_id).await? {
            return Err(SchedulerError::VerificationLost { run_id });
        }
        verifications::insert(&mut *tx, run_id, issue_id, true, verdict).await?;
        if issues::has_pending_work(&mut *tx, issue_id).await? {
            let state = issues::apply(&mut *tx, issue_id, IssueEvent::PendingEvents).await?;
            let reentry = state == IssueState::Queued;
            let settled = runs::settle_progress(&mut *tx, issue_id, state).await?;
            let mut trip = None;
            let mut final_state = state;
            if let Some(run) = &settled {
                let now = self.now(&mut *tx).await?;
                trip =
                    breaker::check_issue(&mut *tx, issue_id, &self.config.breaker(&run.role), now)
                        .await?;
                if trip.is_some() {
                    final_state = IssueState::Paused;
                }
            }
            return Ok(RecordAwaitingPrOutcome {
                state: final_state,
                settled,
                trip,
                reentry,
            });
        }
        let state = issues::apply(&mut *tx, issue_id, IssueEvent::PrPublished).await?;
        let watch = pr_watches::create(
            &mut *tx,
            issue_id,
            run_id,
            pr.repo,
            pr.pr_number,
            pr.head_sha,
        )
        .await?;
        let settled = runs::settle_progress(&mut *tx, issue_id, state).await?;
        pr_watches::emit(&mut *tx, &watch, "waiting", serde_json::json!({})).await?;
        Ok(RecordAwaitingPrOutcome {
            state,
            settled,
            trip: None,
            reentry: false,
        })
    }

    /// Esperas activas (`waiting`) cuyo próximo sondeo ya venció.
    pub async fn due_pr_watches(&self, limit: i64) -> Result<Vec<Uuid>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        Ok(pr_watches::due_ids(&mut conn, now, limit).await?)
    }

    /// Issues `blocked`/`pr_closed` candidatos a cierre tardío ante un merge humano posterior
    /// (ADR-0077 §4.2.3), usando `issues_blocked_pr_closed`.
    pub async fn due_blocked_pr_closed(&self, limit: i64) -> Result<Vec<IssueId>, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        Ok(pr_watches::blocked_pr_closed_issue_ids(&mut conn, limit).await?)
    }

    /// Reprograma de mejor esfuerzo una espera tras un error en [`Scheduler::pr_watch_step`]
    /// (`next_check_at = ahora + sondeo`), solo si sigue en `waiting`, para evitar reintentos
    /// en cada vuelta del worker.
    pub async fn reschedule_pr_watch_after_error(
        &self,
        id: Uuid,
        timing: PrWatchTiming,
    ) -> Result<(), SchedulerError> {
        let mut tx = self.pool.begin().await?;
        match self
            .reschedule_pr_watch_after_error_tx(&mut tx, id, timing)
            .await
        {
            Ok(true) => {
                tx.commit().await?;
                Ok(())
            }
            Ok(false) => {
                tx.rollback().await?;
                Ok(())
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(err)
            }
        }
    }

    async fn reschedule_pr_watch_after_error_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        timing: PrWatchTiming,
    ) -> Result<bool, SchedulerError> {
        let Some(watch) = pr_watches::lock(&mut *tx, id).await? else {
            return Ok(false);
        };
        if watch.state != PrWatchState::Waiting {
            return Ok(false);
        }
        let now = self.now(&mut *tx).await?;
        let poll = now + self.delta(timing.poll)?;
        pr_watches::reschedule(&mut *tx, watch.id, poll).await?;
        Ok(true)
    }

    /// Avanza una espera de PR con candados en orden (`issues FOR UPDATE` → `pr_watches FOR
    /// UPDATE SKIP LOCKED` → `event_seq`) y precedencia fija (ADR-0077 §4.7):
    /// cierre del PR → parada de emergencia → trabajo pendiente → aviso `pr_watch.stale`.
    pub async fn pr_watch_step(
        &self,
        id: Uuid,
        timing: PrWatchTiming,
    ) -> Result<PrWatchStep, SchedulerError> {
        let mut tx = self.pool.begin().await?;
        match self.pr_watch_step_tx(&mut tx, id, timing).await {
            Ok(WatchStepAction::Rollback(step)) => {
                tx.rollback().await?;
                Ok(step)
            }
            Ok(WatchStepAction::Commit { step, log }) => {
                tx.commit().await?;
                if let Some(log) = log {
                    log.emit();
                }
                Ok(step)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(err)
            }
        }
    }

    async fn pr_watch_step_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        timing: PrWatchTiming,
    ) -> Result<WatchStepAction, SchedulerError> {
        let Some(peek) = pr_watches::get(&mut *tx, id).await? else {
            return Ok(WatchStepAction::Rollback(PrWatchStep::Idle));
        };
        let issue = issues::get_for_update(&mut *tx, peek.issue_id).await?;
        let Some(watch) = pr_watches::lock(&mut *tx, id).await? else {
            return Ok(WatchStepAction::Rollback(PrWatchStep::Idle));
        };
        let now = self.now(&mut *tx).await?;
        if watch.state.is_terminal() || watch.next_check_at > now {
            return Ok(WatchStepAction::Rollback(PrWatchStep::Idle));
        }

        let min_review_interval = self.delta(timing.min_review_interval)?;
        let stale_after = timing.stale_after.map(|d| self.delta(d)).transpose()?;

        let (closure, platform_halted, has_pending_work, first_pending_event_at) =
            if issue.state == IssueState::AwaitingPr {
                let closure = pr_watches::unsettled_pr_closure(
                    &mut *tx,
                    watch.tenant_id,
                    watch.issue_id,
                    &watch.repo,
                    watch.pr_number,
                    true,
                )
                .await?;
                let halted = platform_halts::is_halted(&mut *tx, watch.tenant_id).await?;
                let pending = issues::has_pending_work(&mut *tx, watch.issue_id).await?;
                let first_pending = if pending {
                    issue_events::first_pending_attached_at(&mut *tx, watch.issue_id).await?
                } else {
                    None
                };
                (closure, halted, pending, first_pending)
            } else {
                (None, false, false, None)
            };

        let decision = decide_pr_watch_step(&PrWatchStepInputs {
            watch_state: watch.state,
            issue_state: issue.state,
            now,
            created_at: watch.created_at,
            next_check_at: watch.next_check_at,
            stale_notified_at: watch.stale_notified_at,
            pr_review_rounds: issue.pr_review_rounds,
            max_pr_review_rounds: issue.max_pr_review_rounds,
            closure: closure.as_ref().map(pr_watches::PrClosure::to_observation),
            platform_halted,
            has_pending_work,
            first_pending_event_at,
            min_review_interval,
            stale_after,
        });

        match decision {
            PrWatchDecision::Idle => Ok(WatchStepAction::Rollback(PrWatchStep::Idle)),
            PrWatchDecision::SupersedeLeftAwaitingPr => {
                let watch =
                    pr_watches::mark_superseded(&mut *tx, watch.id, "issue_left_awaiting_pr")
                        .await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "superseded",
                    serde_json::json!({ "reason": "issue_left_awaiting_pr" }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Idle,
                    log: None,
                })
            }
            PrWatchDecision::MergeConfirmed {
                event_id,
                merged_head_sha,
            } => {
                let watch = pr_watches::confirm_merged(&mut *tx, watch.id, event_id).await?;
                let state = issues::apply(&mut *tx, watch.issue_id, IssueEvent::PrMerged).await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "merged",
                    serde_json::json!({
                        "merged_head_sha": merged_head_sha,
                        "confirm_event_id": event_id,
                    }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Settled(watch.issue_id, state),
                    log: Some(WatchStepLog::Merged {
                        issue_id: watch.issue_id,
                        repo: watch.repo,
                        pr: watch.pr_number,
                    }),
                })
            }
            PrWatchDecision::CloseWithoutMerge { event_id } => {
                let watch =
                    pr_watches::mark_closed(&mut *tx, watch.id, event_id, "pr_closed").await?;
                let state = issues::apply(&mut *tx, watch.issue_id, IssueEvent::PrClosed).await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "closed",
                    serde_json::json!({
                        "reason": "pr_closed",
                        "close_event_id": event_id,
                    }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Settled(watch.issue_id, state),
                    log: None,
                })
            }
            PrWatchDecision::BlockMergedOutsidePlatform { event_id } => {
                let watch =
                    pr_watches::mark_blocked(&mut *tx, watch.id, "merged_outside_platform").await?;
                let state = issues::apply(&mut *tx, watch.issue_id, IssueEvent::PrClosed).await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "blocked",
                    serde_json::json!({
                        "reason": "merged_outside_platform",
                        "event_id": event_id,
                    }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Settled(watch.issue_id, state),
                    log: Some(WatchStepLog::BlockedMergedOutside {
                        issue_id: watch.issue_id,
                        repo: watch.repo,
                        pr: watch.pr_number,
                    }),
                })
            }
            PrWatchDecision::WakeForReview => {
                let watch =
                    pr_watches::mark_superseded(&mut *tx, watch.id, "pending_events").await?;
                let state =
                    issues::apply(&mut *tx, watch.issue_id, IssueEvent::PrReviewRequested).await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "superseded",
                    serde_json::json!({ "reason": "pending_events" }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Settled(watch.issue_id, state),
                    log: None,
                })
            }
            PrWatchDecision::BlockReviewLimit => {
                let watch = pr_watches::mark_blocked(&mut *tx, watch.id, "review_limit").await?;
                let state =
                    issues::apply(&mut *tx, watch.issue_id, IssueEvent::PrReviewLimitExhausted)
                        .await?;
                pr_watches::emit(
                    &mut *tx,
                    &watch,
                    "blocked",
                    serde_json::json!({ "reason": "review_limit" }),
                )
                .await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Settled(watch.issue_id, state),
                    log: Some(WatchStepLog::BlockedReviewLimit {
                        issue_id: watch.issue_id,
                        repo: watch.repo,
                        pr: watch.pr_number,
                    }),
                })
            }
            PrWatchDecision::NotifyStale => {
                let poll = now + self.delta(timing.poll)?;
                let watch = pr_watches::mark_stale_notified(&mut *tx, watch.id, poll).await?;
                pr_watches::emit_stale(&mut *tx, &watch).await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::StaleNotified(watch.issue_id),
                    log: None,
                })
            }
            PrWatchDecision::Wait => {
                let poll = now + self.delta(timing.poll)?;
                pr_watches::reschedule(&mut *tx, watch.id, poll).await?;
                Ok(WatchStepAction::Commit {
                    step: PrWatchStep::Idle,
                    log: None,
                })
            }
        }
    }

    /// Resuelve un cierre vigente de PR para un issue en `leased`, `verifying` (ADR-0077 §4.2.4,
    /// solo el último PR vinculado) o `blocked`/`pr_closed` (§4.2.3, cualquier PR vinculado con
    /// merge humano posterior al cierre previo).
    ///
    /// Toma primero los candados en el orden del resto del sistema (`job arrendado` → `issue`),
    /// elige el candidato bajo el candado y llama a `settle_pr_closure_for_issue` dentro de un
    /// savepoint. Si un evento de la forja (p. ej. `pr.reopened`) entró entre la lectura y la
    /// llamada SQL, deshace el savepoint, revalida el cierre vigente y devuelve `Open` en vez de
    /// propagar una violación de restricción (H2).
    pub async fn settle_pr_closure_if_closed(
        &self,
        issue_id: IssueId,
    ) -> Result<PrClosureSettlement, SchedulerError> {
        for _ in 0..MAX_LEASED_LOCK_RETRIES {
            let mut tx = self.pool.begin().await?;
            match self.settle_pr_closure_once_tx(&mut tx, issue_id).await {
                Ok(SettleOnce::Retry) => {
                    tx.rollback().await?;
                    continue;
                }
                Ok(SettleOnce::Open) => {
                    tx.rollback().await?;
                    return Ok(PrClosureSettlement::Open);
                }
                Ok(SettleOnce::Settled(settled)) => {
                    tx.commit().await?;
                    return Ok(settled);
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            }
        }
        Ok(PrClosureSettlement::Open)
    }

    async fn settle_pr_closure_once_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        issue_id: IssueId,
    ) -> Result<SettleOnce, SchedulerError> {
        let leased_job = jobs::lock_leased_for_issue(&mut *tx, issue_id).await?;
        let issue = issues::get_for_update(&mut *tx, issue_id).await?;

        // Si alguien arrendó el job entre las dos lecturas, reintentamos tomando el job
        // arrendado antes del issue para preservar el orden de candados.
        if issue.state == IssueState::Leased && leased_job.is_none() {
            return Ok(SettleOnce::Retry);
        }

        let same_pr_only = match issue.state {
            IssueState::Leased | IssueState::Verifying => true,
            IssueState::Blocked if issue.block_reason == Some(BlockReason::PrClosed) => false,
            _ => return Ok(SettleOnce::Open),
        };

        let candidate = if same_pr_only {
            let linked = pr_watches::linked_github_prs(&mut *tx, issue_id).await?;
            if let Some(pr) = linked.first() {
                if let Some(closure) = pr_watches::unsettled_pr_closure(
                    &mut *tx,
                    issue.tenant_id,
                    issue_id,
                    &pr.repo,
                    pr.pr_number,
                    true,
                )
                .await?
                {
                    pr_watches::published_run_for_pr(
                        &mut *tx,
                        issue_id,
                        &pr.repo,
                        pr.pr_number,
                        pr.run_id,
                    )
                    .await?
                    .map(|pub_run| (pr.clone(), pub_run, closure))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            let linked = pr_watches::linked_github_prs(&mut *tx, issue_id).await?;
            let mut found = None;
            for pr in linked {
                let Some(closure) =
                    pr_watches::pr_closure(&mut *tx, issue.tenant_id, &pr.repo, pr.pr_number)
                        .await?
                else {
                    continue;
                };
                // H6: desde `blocked`/`pr_closed` solo cierra un merge humano; descartar
                // antes de consultar `pr_watches`.
                if !closure.merged || closure.self_actor {
                    continue;
                }
                if !pr_watches::is_closure_unsettled(
                    &mut *tx,
                    issue_id,
                    &pr.repo,
                    pr.pr_number,
                    &closure,
                    false,
                )
                .await?
                {
                    continue;
                }
                if let Some(pub_run) = pr_watches::published_run_for_pr(
                    &mut *tx,
                    issue_id,
                    &pr.repo,
                    pr.pr_number,
                    pr.run_id,
                )
                .await?
                {
                    found = Some((pr, pub_run, closure));
                    break;
                }
            }
            found
        };

        let Some((pr, pub_run, closure)) = candidate else {
            return Ok(SettleOnce::Open);
        };

        let mut sp = tx.begin().await?;
        match pr_watches::settle_closure(
            &mut sp,
            issue_id,
            pub_run.run_id,
            &pr.source,
            &pub_run.repo,
            pr.pr_number,
            &pub_run.head_sha,
            closure.event_id,
        )
        .await
        {
            Ok(settled) => {
                sp.commit().await?;
                Ok(SettleOnce::Settled(PrClosureSettlement::Settled {
                    watch_id: settled.watch_id,
                    watch_state: settled.watch_state,
                    issue_state: settled.issue_state,
                }))
            }
            Err(err) if is_check_violation(&err) => {
                sp.rollback().await?;
                // Un evento de la forja (p. ej. `pr.reopened`) pudo entrar entre la lectura
                // del candidato y la llamada SQL porque el ingress no toma el candado del
                // issue. Revalidamos bajo el mismo candado: solo devolvemos `Open` si el
                // cierre vigente desapareció o cambió.
                let still_same = matches!(
                    pr_watches::unsettled_pr_closure(
                        &mut *tx,
                        issue.tenant_id,
                        issue_id,
                        &pr.repo,
                        pr.pr_number,
                        same_pr_only,
                    )
                    .await?,
                    Some(ref current) if current.event_id == closure.event_id
                );
                if !still_same {
                    return Ok(SettleOnce::Open);
                }
                Err(err.into())
            }
            Err(err) => {
                let _ = sp.rollback().await;
                Err(err.into())
            }
        }
    }
}

fn is_check_violation(err: &StoreError) -> bool {
    matches!(
        err,
        StoreError::Db(db_err)
            if db_err.as_database_error().and_then(|d| d.code()).as_deref() == Some("23514")
    )
}
