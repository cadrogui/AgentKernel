//! Decisión pura del paso de seguimiento de PRs en modo manual (T-18c-3, ADR-0077 §4.2, §4.5–§4.7).
//!
//! Sin IO ni reloj: el scheduler junta los hechos de la base y esta función decide qué hacer
//! respetando la precedencia fija de ADR-0077 §4.7:
//! 1. Cierre del PR (`pr.closed` mergeado / cerrado / `self_actor`), incluso con plataforma parada.
//! 2. Parada de emergencia (`platform_halted`): retiene wake y aviso sin sumar vueltas.
//! 3. Trabajo pendiente (`has_pending_work`): espera `GREATEST(created_at, first_pending_event_at) + min_review_interval`,
//!    y al cumplirse despierta (`WakeForReview`) o bloquea al alcanzar el tope (`BlockReviewLimit`).
//! 4. Aviso único de espera larga (`NotifyStale`) tras `created_at + stale_after`.

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::{EventId, IssueState};

/// Estado de una fila en `pr_watches` (espejo del enum SQL `pr_watch_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrWatchState {
    Waiting,
    Merged,
    Closed,
    Superseded,
    Blocked,
}

impl PrWatchState {
    pub const fn is_terminal(self) -> bool {
        match self {
            Self::Merged | Self::Closed | Self::Superseded | Self::Blocked => true,
            Self::Waiting => false,
        }
    }
}

/// Último cierre vigente del PR observado en `events` (sin `pr.reopened` posterior ni asentado).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrClosureObservation {
    pub event_id: EventId,
    pub merged: bool,
    pub head_sha: Option<String>,
    /// Lo cerró o mergeó la identidad propia del agente (`subject.self_actor`).
    pub self_actor: bool,
}

/// Hechos reunidos por el scheduler para decidir un paso sobre una espera de PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrWatchStepInputs {
    pub watch_state: PrWatchState,
    pub issue_state: IssueState,
    pub now: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub next_check_at: DateTime<Utc>,
    pub stale_notified_at: Option<DateTime<Utc>>,
    pub pr_review_rounds: i32,
    pub max_pr_review_rounds: i32,
    pub closure: Option<PrClosureObservation>,
    pub platform_halted: bool,
    pub has_pending_work: bool,
    /// `MIN(attached_at)` de los eventos pendientes del issue (`job_id IS NULL AND action <> 'annotate'`).
    pub first_pending_event_at: Option<DateTime<Utc>>,
    /// Intervalo mínimo entre wakes y ventana de agrupación (ADR-0077 §4.5).
    pub min_review_interval: TimeDelta,
    /// Plazo tras el cual emitir `pr_watch.stale` una sola vez (`None` o `<= 0` lo apaga; §4.6).
    pub stale_after: Option<TimeDelta>,
}

/// Qué debe aplicar el scheduler sobre la espera y el issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrWatchDecision {
    /// La espera ya terminó o todavía no venció `next_check_at`: no escribe nada.
    Idle,
    /// El issue salió de `awaiting_pr` por otro camino: marcar la espera como `superseded`.
    SupersedeLeftAwaitingPr,
    /// PR mergeado por una persona: `pr_watches → merged`, `issue → done`.
    MergeConfirmed {
        event_id: EventId,
        merged_head_sha: Option<String>,
    },
    /// PR cerrado sin mergear: `pr_watches → closed`, `issue → blocked`/`pr_closed`.
    CloseWithoutMerge { event_id: EventId },
    /// PR mergeado por la identidad propia del agente fuera de la plataforma:
    /// `pr_watches → blocked` (`merged_outside_platform`), `issue → blocked`/`pr_closed`.
    BlockMergedOutsidePlatform { event_id: EventId },
    /// Trabajo pendiente tras cumplir el intervalo mínimo y dentro del tope de vueltas:
    /// `pr_watches → superseded` (`pending_events`), `issue → queued` (`PrReviewRequested`).
    WakeForReview,
    /// Trabajo pendiente tras cumplir el intervalo mínimo con el tope de vueltas agotado:
    /// `pr_watches → blocked` (`review_limit`), `issue → blocked` (`PrReviewLimitExhausted`).
    BlockReviewLimit,
    /// Espera larga sin aviso previo y con la plataforma activa: fijar `stale_notified_at` y
    /// emitir `pr_watch.stale`, reprogramando `next_check_at`.
    NotifyStale,
    /// Nada que cerrar ni despertar todavía: reprogramar `next_check_at`.
    Wait,
}

/// Decide el próximo paso sobre una espera de PR con precedencia fija (ADR-0077 §4.7).
pub fn decide_pr_watch_step(inputs: &PrWatchStepInputs) -> PrWatchDecision {
    if inputs.watch_state.is_terminal() || inputs.next_check_at > inputs.now {
        return PrWatchDecision::Idle;
    }
    if inputs.issue_state != IssueState::AwaitingPr {
        return PrWatchDecision::SupersedeLeftAwaitingPr;
    }

    // 1. Cierre del PR (corre incluso si la plataforma está parada).
    if let Some(closure) = &inputs.closure {
        return if closure.merged && !closure.self_actor {
            PrWatchDecision::MergeConfirmed {
                event_id: closure.event_id,
                merged_head_sha: closure.head_sha.clone(),
            }
        } else if closure.merged {
            PrWatchDecision::BlockMergedOutsidePlatform {
                event_id: closure.event_id,
            }
        } else {
            PrWatchDecision::CloseWithoutMerge {
                event_id: closure.event_id,
            }
        };
    }

    // 2. Parada de emergencia: retiene wake y aviso sin sumar vueltas.
    if inputs.platform_halted {
        return PrWatchDecision::Wait;
    }

    // 3. Trabajo pendiente: intervalo mínimo desde GREATEST(created_at, first_pending_event_at)
    //    y tope de vueltas de revisión (ADR-0077 §4.5).
    if inputs.has_pending_work {
        let anchor = match inputs.first_pending_event_at {
            Some(first) if first > inputs.created_at => first,
            _ => inputs.created_at,
        };
        let min_interval = inputs.min_review_interval.max(TimeDelta::zero());
        let Some(wake_at) = anchor.checked_add_signed(min_interval) else {
            return PrWatchDecision::Wait;
        };
        if inputs.now < wake_at {
            return PrWatchDecision::Wait;
        }
        return if inputs.pr_review_rounds >= inputs.max_pr_review_rounds {
            PrWatchDecision::BlockReviewLimit
        } else {
            PrWatchDecision::WakeForReview
        };
    }

    // 4. Aviso único de espera larga (ADR-0077 §4.6).
    if inputs.stale_notified_at.is_none()
        && let Some(stale_after) = inputs.stale_after
        && stale_after > TimeDelta::zero()
        && let Some(stale_at) = inputs.created_at.checked_add_signed(stale_after)
        && inputs.now >= stale_at
    {
        return PrWatchDecision::NotifyStale;
    }

    PrWatchDecision::Wait
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_790_000_000 + secs, 0).unwrap()
    }

    fn base_inputs() -> PrWatchStepInputs {
        PrWatchStepInputs {
            watch_state: PrWatchState::Waiting,
            issue_state: IssueState::AwaitingPr,
            now: ts(600),
            created_at: ts(0),
            next_check_at: ts(0),
            stale_notified_at: None,
            pr_review_rounds: 0,
            max_pr_review_rounds: 5,
            closure: None,
            platform_halted: false,
            has_pending_work: false,
            first_pending_event_at: None,
            min_review_interval: TimeDelta::seconds(300),
            stale_after: Some(TimeDelta::seconds(259_200)),
        }
    }

    #[test]
    fn terminal_or_not_due_is_idle() {
        for state in [
            PrWatchState::Merged,
            PrWatchState::Closed,
            PrWatchState::Superseded,
            PrWatchState::Blocked,
        ] {
            let mut inp = base_inputs();
            inp.watch_state = state;
            assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Idle);
        }

        let mut not_due = base_inputs();
        not_due.next_check_at = ts(601);
        assert_eq!(decide_pr_watch_step(&not_due), PrWatchDecision::Idle);
    }

    #[test]
    fn issue_left_awaiting_pr_supersedes_watch() {
        for state in [
            IssueState::Open,
            IssueState::Queued,
            IssueState::Leased,
            IssueState::Verifying,
            IssueState::Blocked,
            IssueState::Done,
            IssueState::Failed,
        ] {
            let mut inp = base_inputs();
            inp.issue_state = state;
            assert_eq!(
                decide_pr_watch_step(&inp),
                PrWatchDecision::SupersedeLeftAwaitingPr
            );
        }
    }

    #[test]
    fn closure_precedence_wins_over_halt_pending_and_stale() {
        let ev = EventId::from_uuid(Uuid::from_u128(1));

        // Merge humano, incluso con plataforma parada, trabajo pendiente y espera larga vencida.
        let mut merged = base_inputs();
        merged.now = ts(300_000);
        merged.platform_halted = true;
        merged.has_pending_work = true;
        merged.closure = Some(PrClosureObservation {
            event_id: ev,
            merged: true,
            head_sha: Some("b".repeat(40)),
            self_actor: false,
        });
        assert_eq!(
            decide_pr_watch_step(&merged),
            PrWatchDecision::MergeConfirmed {
                event_id: ev,
                merged_head_sha: Some("b".repeat(40)),
            }
        );

        // Merge por identidad propia → BlockMergedOutsidePlatform (aun con plataforma parada).
        let mut self_merged = merged.clone();
        self_merged.closure.as_mut().unwrap().self_actor = true;
        assert_eq!(
            decide_pr_watch_step(&self_merged),
            PrWatchDecision::BlockMergedOutsidePlatform { event_id: ev }
        );

        // Cierre sin merge → CloseWithoutMerge (aun con plataforma parada).
        let mut closed = merged;
        closed.closure.as_mut().unwrap().merged = false;
        closed.closure.as_mut().unwrap().self_actor = false;
        assert_eq!(
            decide_pr_watch_step(&closed),
            PrWatchDecision::CloseWithoutMerge { event_id: ev }
        );
    }

    #[test]
    fn platform_halt_retains_wake_and_stale() {
        let mut inp = base_inputs();
        inp.now = ts(300_000);
        inp.platform_halted = true;
        inp.has_pending_work = true;
        inp.first_pending_event_at = Some(ts(100));
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);

        inp.has_pending_work = false;
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);
    }

    #[test]
    fn min_interval_uses_greatest_of_created_and_first_pending() {
        // Caso A: evento llegó antes o en t=0; anchor = created_at (0) → wake en t=300.
        let mut inp = base_inputs();
        inp.has_pending_work = true;
        inp.first_pending_event_at = Some(ts(0));
        inp.now = ts(299);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);
        inp.now = ts(300);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::WakeForReview);

        // Caso B: PR abierto hace horas (created_at=0), primer comentario llega en t=7200 →
        // anchor = 7200 → espera 300 s hasta t=7500 (y NO emite stale mientras espera).
        let mut late = base_inputs();
        late.has_pending_work = true;
        late.first_pending_event_at = Some(ts(7200));
        late.now = ts(7499);
        assert_eq!(decide_pr_watch_step(&late), PrWatchDecision::Wait);
        late.now = ts(7500);
        assert_eq!(decide_pr_watch_step(&late), PrWatchDecision::WakeForReview);

        // Caso C: PR abierto hace 4 días (supera stale_after), comentario llega hace 10 s →
        // espera intervalo mínimo y no emite stale.
        let mut very_late = base_inputs();
        very_late.has_pending_work = true;
        very_late.first_pending_event_at = Some(ts(345_600));
        very_late.now = ts(345_610);
        assert_eq!(decide_pr_watch_step(&very_late), PrWatchDecision::Wait);

        // Caso D: sin first_pending_event_at (p. ej. contador sin issue_events) usa created_at.
        let mut no_first = base_inputs();
        no_first.has_pending_work = true;
        no_first.first_pending_event_at = None;
        no_first.now = ts(299);
        assert_eq!(decide_pr_watch_step(&no_first), PrWatchDecision::Wait);
        no_first.now = ts(300);
        assert_eq!(
            decide_pr_watch_step(&no_first),
            PrWatchDecision::WakeForReview
        );
    }

    #[test]
    fn review_limit_blocks_when_rounds_reach_max() {
        let mut inp = base_inputs();
        inp.has_pending_work = true;
        inp.pr_review_rounds = 4;
        inp.max_pr_review_rounds = 5;
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::WakeForReview);

        inp.pr_review_rounds = 5;
        assert_eq!(
            decide_pr_watch_step(&inp),
            PrWatchDecision::BlockReviewLimit
        );

        inp.pr_review_rounds = 6;
        assert_eq!(
            decide_pr_watch_step(&inp),
            PrWatchDecision::BlockReviewLimit
        );
    }

    #[test]
    fn stale_notification_fires_once_when_enabled() {
        let mut inp = base_inputs();
        inp.now = ts(259_199);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);

        inp.now = ts(259_200);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::NotifyStale);

        // Ya notificado: no repite.
        inp.stale_notified_at = Some(ts(259_200));
        inp.now = ts(500_000);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);

        // Desactivado (None o 0): no notifica.
        inp.stale_notified_at = None;
        inp.stale_after = None;
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);

        inp.stale_after = Some(TimeDelta::zero());
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);
    }

    #[test]
    fn min_interval_overflow_treats_as_not_ready() {
        let mut inp = base_inputs();
        inp.has_pending_work = true;
        inp.min_review_interval = TimeDelta::MAX;
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);
    }

    #[test]
    fn stale_after_overflow_does_not_notify() {
        let mut inp = base_inputs();
        inp.has_pending_work = false;
        inp.stale_after = Some(TimeDelta::MAX);
        assert_eq!(decide_pr_watch_step(&inp), PrWatchDecision::Wait);
    }
}
