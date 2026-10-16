//! Objetivos y key results (E8-S3, ADR-0026). El progreso lo calcula código: si un KR se cumple
//! (`Comparator::is_met`), si mejoró, cuándo un objetivo está estancado y cuándo pasa a `done`.
//! Puro: la hora y las mediciones llegan como argumentos.

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

use crate::machine::{InvalidTransition, StateMachine, step};

/// Estado de un objetivo. `done` lo decide el código (todos los KR cumplidos); `closed`, un
/// humano. Ambos son terminales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectiveStatus {
    Active,
    Done,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectiveEvent {
    /// active → done: la recomputación encontró todos los KR cumplidos.
    AllKeyResultsMet,
    /// active → closed: cierre humano (no se cumplió, se abandona o se reemplaza).
    Close,
}

impl StateMachine for ObjectiveStatus {
    type Event = ObjectiveEvent;

    const INITIAL: Self = Self::Active;

    fn apply(self, event: ObjectiveEvent) -> Result<Self, InvalidTransition<Self, ObjectiveEvent>> {
        let next = match event {
            ObjectiveEvent::AllKeyResultsMet => match self {
                Self::Active => Some(Self::Done),
                Self::Done | Self::Closed => None,
            },
            ObjectiveEvent::Close => match self {
                Self::Active => Some(Self::Closed),
                Self::Done | Self::Closed => None,
            },
        };
        step(self, event, next)
    }

    fn is_terminal(self) -> bool {
        match self {
            Self::Done | Self::Closed => true,
            Self::Active => false,
        }
    }
}

/// Cómo se compara `current` con `target`. `==` es igualdad exacta: pensado para métricas
/// enteras (conteos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Comparator {
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = ">")]
    Gt,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "==")]
    Eq,
}

impl Comparator {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "==",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "<" => Some(Self::Lt),
            "<=" => Some(Self::Le),
            ">" => Some(Self::Gt),
            ">=" => Some(Self::Ge),
            "==" => Some(Self::Eq),
            _ => None,
        }
    }

    /// `current` cumple el objetivo. La base verifica lo mismo con un CHECK.
    pub fn is_met(self, current: f64, target: f64) -> bool {
        match self {
            Self::Lt => current < target,
            Self::Le => current <= target,
            Self::Gt => current > target,
            Self::Ge => current >= target,
            Self::Eq => current == target,
        }
    }

    /// `new` está más cerca del objetivo que `old`, en la dirección del comparador.
    pub fn improved(self, old: f64, new: f64, target: f64) -> bool {
        match self {
            Self::Lt | Self::Le => new < old,
            Self::Gt | Self::Ge => new > old,
            Self::Eq => (new - target).abs() < (old - target).abs(),
        }
    }
}

/// De dónde sale el valor de un KR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricSource {
    /// Métrica local de los veredictos de verificación (issues del objetivo cerrados en `done`).
    Verifier,
    /// Consulta PromQL instantánea.
    Prometheus,
    /// Consulta a la forja (PRs mergeados, issues cerrados).
    Forge,
}

impl MetricSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verifier => "verifier",
            Self::Prometheus => "prometheus",
            Self::Forge => "forge",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "verifier" => Some(Self::Verifier),
            "prometheus" => Some(Self::Prometheus),
            "forge" => Some(Self::Forge),
            _ => None,
        }
    }
}

/// Métricas de la fuente `verifier`: se calculan sobre los issues vinculados al objetivo, y un
/// issue llega a `done` solo si pasó la verificación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifierMetric {
    /// Issues del objetivo en `done`.
    IssuesDone,
    /// Porcentaje (0..=100) de issues del objetivo en `done`; 0 si no tiene issues.
    IssuesDonePct,
    /// Porcentaje (0..=100) de veredictos `pass` entre los registrados para los issues del
    /// objetivo (`verifications`, E8-S1); 0 si no hay ninguno.
    VerificationsPassedPct,
}

impl VerifierMetric {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssuesDone => "issues_done",
            Self::IssuesDonePct => "issues_done_pct",
            Self::VerificationsPassedPct => "verifications_passed_pct",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "issues_done" => Some(Self::IssuesDone),
            "issues_done_pct" => Some(Self::IssuesDonePct),
            "verifications_passed_pct" => Some(Self::VerificationsPassedPct),
            _ => None,
        }
    }

    /// Valor de la métrica con `done` aciertos (issues cerrados o veredictos `pass`) de `total`.
    pub fn value(self, done: u64, total: u64) -> f64 {
        match self {
            Self::IssuesDone => done as f64,
            Self::IssuesDonePct | Self::VerificationsPassedPct if total == 0 => 0.0,
            Self::IssuesDonePct | Self::VerificationsPassedPct => {
                (done as f64) * 100.0 / (total as f64)
            }
        }
    }
}

/// Resultado de medir un KR contra su valor anterior.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeyResultAssessment {
    pub current: f64,
    pub met: bool,
    /// El valor cambió (o es la primera medición): se emite `key_result.changed`.
    pub changed: bool,
    /// Se acercó al objetivo. La primera medición es línea de base, no progreso.
    pub improved: bool,
}

pub fn assess_key_result(
    comparator: Comparator,
    target: f64,
    previous: Option<f64>,
    measured: f64,
) -> KeyResultAssessment {
    KeyResultAssessment {
        current: measured,
        met: comparator.is_met(measured, target),
        changed: previous.is_none_or(|old| old != measured),
        improved: previous.is_some_and(|old| comparator.improved(old, measured, target)),
    }
}

/// Qué disparó la recomputación. Solo las corridas cuentan para "sin progreso en K corridas".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecomputeTrigger {
    /// Terminó una corrida de un issue del objetivo.
    Run,
    /// Recomputación periódica (cada hora) o manual.
    Periodic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallPolicy {
    pub after_runs: u32,
    pub after: TimeDelta,
}

/// Contadores de progreso de un objetivo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectiveProgress {
    pub runs_without_progress: u32,
    pub last_progress_at: DateTime<Utc>,
    pub stalled_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StallCause {
    Runs,
    Days,
}

impl StallCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runs => "runs_without_progress",
            Self::Days => "days_without_progress",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectiveDecision {
    /// Todos los KR (al menos uno) cumplidos: el objetivo pasa a `done`.
    pub done: bool,
    pub progress: ObjectiveProgress,
    /// Se estancó en esta recomputación (se emite `objective.stalled` una sola vez).
    pub newly_stalled: Option<StallCause>,
}

/// Decide el estado del objetivo tras medir sus KR. `met` es el cumplimiento de cada KR (los
/// que no se pudieron medir, con su último valor) y `improved`, si alguno se acercó al objetivo.
pub fn decide(
    progress: ObjectiveProgress,
    policy: StallPolicy,
    met: &[bool],
    improved: bool,
    trigger: RecomputeTrigger,
    now: DateTime<Utc>,
) -> ObjectiveDecision {
    let done = !met.is_empty() && met.iter().all(|m| *m);
    let mut next = progress;
    if improved {
        next = ObjectiveProgress {
            runs_without_progress: 0,
            last_progress_at: now.max(progress.last_progress_at),
            stalled_at: None,
        };
    } else {
        match trigger {
            RecomputeTrigger::Run => {
                next.runs_without_progress = progress.runs_without_progress.saturating_add(1);
            }
            RecomputeTrigger::Periodic => {}
        }
    }
    let cause = if done || next.stalled_at.is_some() {
        None
    } else if next.runs_without_progress >= policy.after_runs {
        Some(StallCause::Runs)
    } else if now - next.last_progress_at >= policy.after {
        Some(StallCause::Days)
    } else {
        None
    };
    if cause.is_some() {
        next.stalled_at = Some(now);
    }
    ObjectiveDecision {
        done,
        progress: next,
        newly_stalled: cause,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_790_000_000 + secs, 0).unwrap()
    }

    const DAY: i64 = 86_400;

    fn policy() -> StallPolicy {
        StallPolicy {
            after_runs: 5,
            after: TimeDelta::days(7),
        }
    }

    fn fresh() -> ObjectiveProgress {
        ObjectiveProgress {
            runs_without_progress: 0,
            last_progress_at: at(0),
            stalled_at: None,
        }
    }

    #[test]
    fn comparators_decide_met_and_direction() {
        assert!(Comparator::Lt.is_met(250.0, 300.0));
        assert!(!Comparator::Lt.is_met(300.0, 300.0));
        assert!(Comparator::Le.is_met(300.0, 300.0));
        assert!(Comparator::Gt.is_met(0.99, 0.95));
        assert!(Comparator::Ge.is_met(3.0, 3.0));
        assert!(Comparator::Eq.is_met(3.0, 3.0) && !Comparator::Eq.is_met(2.0, 3.0));
        assert!(Comparator::Lt.improved(400.0, 350.0, 300.0));
        assert!(!Comparator::Lt.improved(350.0, 400.0, 300.0));
        assert!(Comparator::Ge.improved(1.0, 2.0, 3.0));
        assert!(Comparator::Eq.improved(10.0, 4.0, 3.0));
        assert!(!Comparator::Eq.improved(4.0, 2.0, 3.0));
        for c in [
            Comparator::Lt,
            Comparator::Le,
            Comparator::Gt,
            Comparator::Ge,
            Comparator::Eq,
        ] {
            assert_eq!(Comparator::parse(c.as_str()), Some(c));
        }
        assert_eq!(Comparator::parse("=>"), None);
    }

    #[test]
    fn first_measurement_is_a_baseline_not_progress() {
        let a = assess_key_result(Comparator::Lt, 300.0, None, 350.0);
        assert!(a.changed && !a.improved && !a.met);
        let b = assess_key_result(Comparator::Lt, 300.0, Some(350.0), 350.0);
        assert!(!b.changed && !b.improved);
        let c = assess_key_result(Comparator::Lt, 300.0, Some(350.0), 250.0);
        assert!(c.changed && c.improved && c.met);
    }

    #[test]
    fn verifier_metrics() {
        assert_eq!(VerifierMetric::IssuesDone.value(2, 4), 2.0);
        assert_eq!(VerifierMetric::IssuesDonePct.value(1, 4), 25.0);
        assert_eq!(VerifierMetric::IssuesDonePct.value(0, 0), 0.0);
        assert_eq!(VerifierMetric::VerificationsPassedPct.value(3, 4), 75.0);
        assert_eq!(VerifierMetric::VerificationsPassedPct.value(0, 0), 0.0);
        assert_eq!(
            VerifierMetric::parse("verifications_passed_pct"),
            Some(VerifierMetric::VerificationsPassedPct)
        );
    }

    #[test]
    fn stalls_after_k_runs_once_and_progress_clears_it() {
        let mut p = fresh();
        let mut stalls = Vec::new();
        for run in 1..=7 {
            let d = decide(p, policy(), &[false], false, RecomputeTrigger::Run, at(run));
            p = d.progress;
            stalls.extend(d.newly_stalled.map(|c| (run, c)));
        }
        assert_eq!(stalls, vec![(5, StallCause::Runs)]);
        assert_eq!(p.runs_without_progress, 7);
        assert_eq!(p.stalled_at, Some(at(5)));

        let d = decide(p, policy(), &[false], true, RecomputeTrigger::Run, at(8));
        assert_eq!(d.newly_stalled, None);
        assert_eq!(
            d.progress,
            ObjectiveProgress {
                runs_without_progress: 0,
                last_progress_at: at(8),
                stalled_at: None,
            }
        );
    }

    #[test]
    fn periodic_recompute_does_not_count_runs_but_stalls_by_days() {
        let d = decide(
            fresh(),
            policy(),
            &[false],
            false,
            RecomputeTrigger::Periodic,
            at(6 * DAY),
        );
        assert_eq!(d.progress.runs_without_progress, 0);
        assert_eq!(d.newly_stalled, None);
        let d = decide(
            fresh(),
            policy(),
            &[false],
            false,
            RecomputeTrigger::Periodic,
            at(7 * DAY),
        );
        assert_eq!(d.newly_stalled, Some(StallCause::Days));
    }

    #[test]
    fn done_needs_every_key_result_and_at_least_one() {
        let run = RecomputeTrigger::Run;
        assert!(decide(fresh(), policy(), &[true, true], false, run, at(1)).done);
        assert!(!decide(fresh(), policy(), &[true, false], false, run, at(1)).done);
        assert!(!decide(fresh(), policy(), &[], false, run, at(1)).done);
        let stalled = ObjectiveProgress {
            runs_without_progress: 4,
            ..fresh()
        };
        let d = decide(stalled, policy(), &[true], false, run, at(1));
        assert!(d.done);
        assert_eq!(d.newly_stalled, None, "un objetivo cumplido no se estanca");
    }
}
