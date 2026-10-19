//! Cuota de la suscripción (E4-S6, ADR-0033 §1, ADR-0034 §3, ADR-0035 §1).
//!
//! `QuotaGate` es puro: recibe las observaciones, el instante, la prioridad del trabajo y el
//! costo estimado, y decide si pasa o espera. Sin reloj ni red; quien llama persiste el
//! resultado como un hold del rol.

use std::collections::BTreeMap;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};

/// Fracción usada de la ventana, siempre finita y en `0..=1` (por eso puede ser `Eq`).
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize)]
pub struct Utilization(f64);

impl Eq for Utilization {}

impl Utilization {
    /// `None` si el valor no es finito o cae fuera de `0..=1`: un dato raro del proveedor no
    /// se interpreta.
    pub fn new(value: f64) -> Option<Self> {
        (value.is_finite() && (0.0..=1.0).contains(&value)).then_some(Self(value))
    }

    pub const fn get(self) -> f64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaStatus {
    Allowed,
    AllowedWarning,
    Rejected,
}

impl QuotaStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "allowed" => Some(Self::Allowed),
            "allowed_warning" => Some(Self::AllowedWarning),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::AllowedWarning => "allowed_warning",
            Self::Rejected => "rejected",
        }
    }
}

/// Ventana que vigila el gate. `rateLimitType` = `five_hour` o `seven_day*`; otros tipos se
/// guardan pero el gate no los evalúa (los frena el rechazo real).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindow {
    FiveHour,
    Weekly,
}

impl QuotaWindow {
    pub fn from_limit_type(limit_type: &str) -> Option<Self> {
        if limit_type == "five_hour" {
            Some(Self::FiveHour)
        } else if limit_type.starts_with("seven_day") {
            Some(Self::Weekly)
        } else {
            None
        }
    }

    /// Duración de la ventana: una observación más vieja que esto es `unavailable`.
    pub fn length(self) -> TimeDelta {
        match self {
            Self::FiveHour => TimeDelta::hours(5),
            Self::Weekly => TimeDelta::days(7),
        }
    }
}

/// Una `rate_limit_event` tal como la informó la CLI, en orden de llegada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuotaSample {
    pub limit_type: String,
    pub status: QuotaStatus,
    pub utilization: Option<Utilization>,
    pub resets_at: Option<DateTime<Utc>>,
}

/// Última observación persistida de una ventana (`provider_quota`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaObservation {
    pub limit_type: String,
    pub status: QuotaStatus,
    pub utilization: Option<Utilization>,
    pub resets_at: Option<DateTime<Utc>>,
    pub observed_at: DateTime<Utc>,
}

/// Los cinco estados honestos de una ventana (ADR-0035 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaState {
    Healthy,
    ApproachingLimit,
    Exhausted,
    Unavailable,
    Unknown,
}

impl QuotaState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::ApproachingLimit => "approaching_limit",
            Self::Exhausted => "exhausted",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

/// Prioridad del trabajo, en el orden de `issue_events.severity` (0..3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WorkPriority {
    Low,
    Normal,
    /// Urgente: pasa entre `warn` y `reserve`.
    High,
    Critical,
}

impl WorkPriority {
    pub const ALL: [Self; 4] = [Self::Low, Self::Normal, Self::High, Self::Critical];

    pub const fn level(self) -> i16 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

/// Nivel de `role_holds.min_priority` que no deja pasar nada (ventana `exhausted`).
pub const HOLD_NOTHING_PASSES: i16 = 4;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowThresholds {
    pub warn: f64,
    pub reserve: f64,
    pub defer_window: TimeDelta,
}

/// Umbrales por ventana. Los valores por defecto son los de ADR-0033 §1; `policies/quota.toml`
/// los puede sobrescribir.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuotaGate {
    pub five_hour: WindowThresholds,
    pub weekly: WindowThresholds,
}

impl Default for QuotaGate {
    fn default() -> Self {
        Self {
            five_hour: WindowThresholds {
                warn: 0.80,
                reserve: 0.95,
                defer_window: TimeDelta::minutes(15),
            },
            weekly: WindowThresholds {
                warn: 0.70,
                reserve: 0.90,
                defer_window: TimeDelta::minutes(15),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Pass,
    Wait { until: DateTime<Utc> },
}

/// Hold que resulta de las observaciones para un rol: el trabajo con prioridad menor que
/// `min_priority` espera hasta `until`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldSpec {
    pub min_priority: i16,
    pub until: DateTime<Utc>,
}

/// Costo estimado de una corrida del rol por `limit_type` (EWMA local, nunca dato del
/// proveedor: se expone marcado `estimated`, ADR-0035 §1).
pub type CostEstimates = BTreeMap<String, f64>;

/// Espera cuando la ventana se informó llena pero sin hora de reinicio.
const WAIT_WITHOUT_RESET: TimeDelta = TimeDelta::minutes(15);

impl QuotaGate {
    pub const fn thresholds(&self, window: QuotaWindow) -> &WindowThresholds {
        match window {
            QuotaWindow::FiveHour => &self.five_hour,
            QuotaWindow::Weekly => &self.weekly,
        }
    }

    /// Estado honesto de una ventana. `None` (sin observación) es `unknown`; una observación
    /// más vieja que la ventana, o cuyo reinicio ya pasó, es `unavailable`.
    pub fn state(&self, observation: Option<&QuotaObservation>, now: DateTime<Utc>) -> QuotaState {
        let Some(obs) = observation else {
            return QuotaState::Unknown;
        };
        let Some(window) = QuotaWindow::from_limit_type(&obs.limit_type) else {
            return QuotaState::Unknown;
        };
        if now - obs.observed_at > window.length() || obs.resets_at.is_some_and(|r| r <= now) {
            return QuotaState::Unavailable;
        }
        match obs.status {
            QuotaStatus::Rejected => QuotaState::Exhausted,
            QuotaStatus::AllowedWarning => QuotaState::ApproachingLimit,
            QuotaStatus::Allowed => match obs.utilization {
                Some(u) if u.get() >= self.thresholds(window).warn => QuotaState::ApproachingLimit,
                Some(_) | None => QuotaState::Healthy,
            },
        }
    }

    /// Decide para un trabajo de `priority`. `costs` es la estimación local del costo de una
    /// corrida por `limit_type` (fracción de la ventana; sin estimación no se puede probar que
    /// "cabe"). Gana la ventana más restrictiva.
    pub fn decide(
        &self,
        observations: &[QuotaObservation],
        now: DateTime<Utc>,
        priority: WorkPriority,
        costs: &CostEstimates,
    ) -> GateDecision {
        observations
            .iter()
            .map(|obs| self.decide_window(obs, now, priority, costs.get(&obs.limit_type).copied()))
            .fold(GateDecision::Pass, stricter)
    }

    /// El hold que reproduce `decide` para todas las prioridades: la menor que pasa es
    /// `min_priority`, y `until` es la espera más larga de las que no pasan.
    pub fn hold(
        &self,
        observations: &[QuotaObservation],
        now: DateTime<Utc>,
        costs: &CostEstimates,
    ) -> Option<HoldSpec> {
        let mut until = None;
        for priority in WorkPriority::ALL {
            match self.decide(observations, now, priority, costs) {
                GateDecision::Pass => {
                    return until.map(|until| HoldSpec {
                        min_priority: priority.level(),
                        until,
                    });
                }
                GateDecision::Wait { until: u } => until = until.max(Some(u)),
            }
        }
        until.map(|until| HoldSpec {
            min_priority: HOLD_NOTHING_PASSES,
            until,
        })
    }

    fn decide_window(
        &self,
        obs: &QuotaObservation,
        now: DateTime<Utc>,
        priority: WorkPriority,
        cost: Option<f64>,
    ) -> GateDecision {
        let Some(window) = QuotaWindow::from_limit_type(&obs.limit_type) else {
            return GateDecision::Pass;
        };
        let t = self.thresholds(window);
        let until = obs.resets_at.unwrap_or(now + WAIT_WITHOUT_RESET);
        let wait = GateDecision::Wait { until };
        match self.state(Some(obs), now) {
            QuotaState::Healthy | QuotaState::Unknown | QuotaState::Unavailable => {
                GateDecision::Pass
            }
            QuotaState::Exhausted => wait,
            QuotaState::ApproachingLimit => {
                let used = obs.utilization.map(Utilization::get);
                if used.is_some_and(|u| u >= t.reserve) {
                    return if priority == WorkPriority::Critical {
                        GateDecision::Pass
                    } else {
                        wait
                    };
                }
                if priority >= WorkPriority::High {
                    return GateDecision::Pass;
                }
                // El reinicio cercano sale gratis: lo no urgente lo espera.
                if obs.resets_at.is_some_and(|r| r - now <= t.defer_window) {
                    return wait;
                }
                match (used, cost) {
                    (Some(u), Some(c)) if u + c <= t.reserve => GateDecision::Pass,
                    _ => wait,
                }
            }
        }
    }
}

fn stricter(a: GateDecision, b: GateDecision) -> GateDecision {
    match (a, b) {
        (GateDecision::Pass, x) | (x, GateDecision::Pass) => x,
        (GateDecision::Wait { until: x }, GateDecision::Wait { until: y }) => {
            GateDecision::Wait { until: x.max(y) }
        }
    }
}

/// Margen tras `resets_at` antes de la sonda (ADR-0033 §1).
pub const RESUME_MARGIN: TimeDelta = TimeDelta::seconds(60);
/// Tope del jitter que se suma al margen.
pub const RESUME_JITTER_MAX_SECS: i64 = 120;
/// Backoff sin `resets_at`: 15, 30, 60 min... con tope de 2 h.
const BACKOFF_BASE_MIN: i64 = 15;
const BACKOFF_CAP_MIN: i64 = 120;

/// Hasta cuándo dura el hold tras un `UsageLimit`. Con `resets_at`, reinicio + margen +
/// jitter (`jitter_secs` se acota a `0..=120`); sin él, backoff por `step` (1, 2, 3...).
pub fn usage_limit_until(
    now: DateTime<Utc>,
    resets_at: Option<DateTime<Utc>>,
    step: u32,
    jitter_secs: i64,
) -> DateTime<Utc> {
    match resets_at {
        Some(reset) => {
            reset.max(now)
                + RESUME_MARGIN
                + TimeDelta::seconds(jitter_secs.clamp(0, RESUME_JITTER_MAX_SECS))
        }
        None => now + TimeDelta::minutes(backoff_minutes(step)),
    }
}

pub fn backoff_minutes(step: u32) -> i64 {
    let doublings = step.saturating_sub(1).min(8);
    (BACKOFF_BASE_MIN << doublings).min(BACKOFF_CAP_MIN)
}

/// EWMA del costo por corrida: `alpha` sobre el delta nuevo; la primera muestra entra entera.
pub fn ewma(previous: Option<f64>, sample: f64, alpha: f64) -> f64 {
    let sample = sample.clamp(0.0, 1.0);
    match previous {
        Some(prev) => (alpha * sample + (1.0 - alpha) * prev).clamp(0.0, 1.0),
        None => sample,
    }
}

/// Delta de `utilization` de una corrida por `limit_type`: última menos primera observación
/// con utilización. Una sola observación no da delta; un delta negativo (la ventana se
/// reinició en medio) tampoco.
pub fn run_deltas(samples: &[QuotaSample]) -> Vec<(String, f64)> {
    let mut out: Vec<(String, f64, f64)> = Vec::new();
    let mut counts: Vec<usize> = Vec::new();
    for s in samples {
        let Some(u) = s.utilization else { continue };
        match out.iter().position(|(t, _, _)| *t == s.limit_type) {
            Some(i) => {
                out[i].2 = u.get();
                counts[i] += 1;
            }
            None => {
                out.push((s.limit_type.clone(), u.get(), u.get()));
                counts.push(1);
            }
        }
    }
    out.into_iter()
        .zip(counts)
        .filter(|((_, first, last), n)| *n > 1 && last >= first)
        .map(|((t, first, last), _)| (t, last - first))
        .collect()
}

/// `[failover]` de `policies/quota.toml` (E4-S7, ADR-0035 §4, ADR-0059). Apagado por defecto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailoverPolicy {
    pub critical_to_api: bool,
    /// Corridas por la API dentro de un mismo tramo de hold (1..=[`MAX_FAILOVER_RUNS_PER_HOLD`]).
    pub max_runs_per_hold: u8,
}

pub const DEFAULT_FAILOVER_RUNS_PER_HOLD: u8 = 2;
/// Tope duro (CHECK en la base): ni la configuración puede abrir más.
pub const MAX_FAILOVER_RUNS_PER_HOLD: u8 = 10;

impl Default for FailoverPolicy {
    fn default() -> Self {
        Self {
            critical_to_api: false,
            max_runs_per_hold: DEFAULT_FAILOVER_RUNS_PER_HOLD,
        }
    }
}

/// Por qué un job no corre por la API (`quota_failover_denial` en SQL, en este orden).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailoverDenial {
    Disabled,
    NotCritical,
    NotExhausted,
    NoApiProfile,
    MaxRunsPerHold,
    NoBudget,
    NoEstimate,
    InsufficientBudget,
}

impl FailoverDenial {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "disabled" => Self::Disabled,
            "not_critical" => Self::NotCritical,
            "not_exhausted" => Self::NotExhausted,
            "no_api_profile" => Self::NoApiProfile,
            "max_runs_per_hold" => Self::MaxRunsPerHold,
            "no_budget" => Self::NoBudget,
            "no_estimate" => Self::NoEstimate,
            "insufficient_budget" => Self::InsufficientBudget,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::NotCritical => "not_critical",
            Self::NotExhausted => "not_exhausted",
            Self::NoApiProfile => "no_api_profile",
            Self::MaxRunsPerHold => "max_runs_per_hold",
            Self::NoBudget => "no_budget",
            Self::NoEstimate => "no_estimate",
            Self::InsufficientBudget => "insufficient_budget",
        }
    }

    /// Con el failover encendido, un crítico retenido por un hold `exhausted` que no sale por
    /// la API se avisa (criterios 4 y 6 de E4-S7). Apagado, o sin las condiciones, no hay aviso.
    pub const fn notifies(self) -> bool {
        match self {
            Self::Disabled | Self::NotCritical | Self::NotExhausted => false,
            Self::NoApiProfile
            | Self::MaxRunsPerHold
            | Self::NoBudget
            | Self::NoEstimate
            | Self::InsufficientBudget => true,
        }
    }

    /// Texto del aviso (sin datos sensibles).
    pub fn explanation(self, role: &str) -> String {
        let why = match self {
            Self::Disabled => "el failover a la API está apagado",
            Self::NotCritical => "el trabajo no es crítico",
            Self::NotExhausted => "la ventana de la suscripción no está agotada",
            Self::NoApiProfile => "el rol no tiene perfil API",
            Self::MaxRunsPerHold => "se alcanzó max_runs_per_hold en esta pausa",
            Self::NoBudget => "no hay presupuesto (E5-S2) que alcance al issue",
            Self::NoEstimate => "no hay historia del rol para estimar el costo",
            Self::InsufficientBudget => {
                "el remanente del presupuesto no alcanza para el costo estimado"
            }
        };
        format!(
            "Incidente crítico del rol {role} sin failover a la API: {why}; espera el reinicio de la cuota."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_denials_round_trip_and_only_real_blockers_notify() {
        for d in [
            FailoverDenial::Disabled,
            FailoverDenial::NotCritical,
            FailoverDenial::NotExhausted,
            FailoverDenial::NoApiProfile,
            FailoverDenial::MaxRunsPerHold,
            FailoverDenial::NoBudget,
            FailoverDenial::NoEstimate,
            FailoverDenial::InsufficientBudget,
        ] {
            assert_eq!(FailoverDenial::parse(d.as_str()), Some(d));
            assert!(d.explanation("dev").contains("dev"));
        }
        assert!(!FailoverDenial::Disabled.notifies());
        assert!(!FailoverDenial::NotCritical.notifies());
        assert!(FailoverDenial::NoApiProfile.notifies());
        assert!(FailoverDenial::InsufficientBudget.notifies());
        assert_eq!(FailoverDenial::parse("otro"), None);
        assert!(!FailoverPolicy::default().critical_to_api);
        assert_eq!(FailoverPolicy::default().max_runs_per_hold, 2);
    }

    fn c(v: Option<f64>) -> CostEstimates {
        v.map(|v| [("five_hour".to_string(), v), ("seven_day".to_string(), v)].into())
            .unwrap_or_default()
    }

    fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn obs(
        limit_type: &str,
        status: QuotaStatus,
        u: Option<f64>,
        resets_in: i64,
    ) -> QuotaObservation {
        QuotaObservation {
            limit_type: limit_type.into(),
            status,
            utilization: u.and_then(Utilization::new),
            resets_at: Some(at(resets_in)),
            observed_at: at(0),
        }
    }

    const NOW: i64 = 60;
    const HOUR: i64 = 3600;

    #[test]
    fn five_hour_at_85_holds_non_urgent_until_reset_and_lets_urgent_pass() {
        let gate = QuotaGate::default();
        let o = [obs(
            "five_hour",
            QuotaStatus::AllowedWarning,
            Some(0.85),
            2 * HOUR,
        )];
        let wait = GateDecision::Wait {
            until: at(2 * HOUR),
        };
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Normal, &c(None)),
            wait
        );
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::High, &c(None)),
            GateDecision::Pass
        );
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Critical, &c(None)),
            GateDecision::Pass
        );
        assert_eq!(
            gate.hold(&o, at(NOW), &c(None)),
            Some(HoldSpec {
                min_priority: 2,
                until: at(2 * HOUR)
            })
        );
    }

    #[test]
    fn non_urgent_passes_only_if_the_estimate_fits_under_reserve() {
        let gate = QuotaGate::default();
        let o = [obs("five_hour", QuotaStatus::Allowed, Some(0.85), 2 * HOUR)];
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Low, &c(Some(0.05))),
            GateDecision::Pass
        );
        assert!(matches!(
            gate.decide(&o, at(NOW), WorkPriority::Low, &c(Some(0.11))),
            GateDecision::Wait { .. }
        ));
        assert_eq!(gate.hold(&o, at(NOW), &c(Some(0.05))), None);
    }

    #[test]
    fn near_reset_defers_non_urgent_even_if_it_fits() {
        let gate = QuotaGate::default();
        let o = [obs("five_hour", QuotaStatus::Allowed, Some(0.81), 10 * 60)];
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Normal, &c(Some(0.01))),
            GateDecision::Wait { until: at(600) }
        );
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::High, &c(Some(0.01))),
            GateDecision::Pass
        );
    }

    #[test]
    fn over_reserve_only_critical_and_rejected_nothing() {
        let gate = QuotaGate::default();
        let o = [obs("five_hour", QuotaStatus::Allowed, Some(0.96), HOUR)];
        assert!(matches!(
            gate.decide(&o, at(NOW), WorkPriority::High, &c(None)),
            GateDecision::Wait { .. }
        ));
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Critical, &c(None)),
            GateDecision::Pass
        );
        let r = [obs("five_hour", QuotaStatus::Rejected, Some(1.0), HOUR)];
        assert_eq!(gate.state(r.first(), at(NOW)), QuotaState::Exhausted);
        assert_eq!(
            gate.hold(&r, at(NOW), &c(None)),
            Some(HoldSpec {
                min_priority: HOLD_NOTHING_PASSES,
                until: at(HOUR)
            })
        );
    }

    #[test]
    fn weekly_at_92_wins_over_five_hour_at_10() {
        let gate = QuotaGate::default();
        let o = [
            obs("five_hour", QuotaStatus::Allowed, Some(0.10), HOUR),
            obs("seven_day", QuotaStatus::Allowed, Some(0.92), 3 * 24 * HOUR),
        ];
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::Normal, &c(Some(0.01))),
            GateDecision::Wait {
                until: at(3 * 24 * HOUR)
            }
        );
        assert_eq!(
            gate.hold(&o, at(NOW), &c(Some(0.01))),
            Some(HoldSpec {
                min_priority: 3,
                until: at(3 * 24 * HOUR)
            })
        );
    }

    #[test]
    fn warning_without_utilization_counts_as_above_warn() {
        let gate = QuotaGate::default();
        let o = [obs(
            "five_hour",
            QuotaStatus::AllowedWarning,
            None,
            2 * HOUR,
        )];
        assert_eq!(gate.state(o.first(), at(NOW)), QuotaState::ApproachingLimit);
        assert!(matches!(
            gate.decide(&o, at(NOW), WorkPriority::Normal, &c(Some(0.0))),
            GateDecision::Wait { .. }
        ));
        assert_eq!(
            gate.decide(&o, at(NOW), WorkPriority::High, &c(None)),
            GateDecision::Pass
        );
    }

    #[test]
    fn unknown_and_unavailable_pass_as_healthy() {
        let gate = QuotaGate::default();
        assert_eq!(gate.state(None, at(NOW)), QuotaState::Unknown);
        assert_eq!(
            gate.decide(&[], at(NOW), WorkPriority::Low, &c(None)),
            GateDecision::Pass
        );
        let mut old = obs("five_hour", QuotaStatus::Allowed, Some(0.99), 6 * HOUR);
        old.observed_at = at(-6 * HOUR);
        let now = at(NOW);
        assert_eq!(gate.state(Some(&old), now), QuotaState::Unavailable);
        assert_eq!(
            gate.decide(&[old], now, WorkPriority::Low, &c(None)),
            GateDecision::Pass
        );
        let past_reset = obs("five_hour", QuotaStatus::Rejected, Some(1.0), 30);
        assert_eq!(gate.state(Some(&past_reset), now), QuotaState::Unavailable);
    }

    #[test]
    fn usage_limit_hold_uses_reset_plus_margin_or_backoff() {
        let reset = at(HOUR);
        assert_eq!(usage_limit_until(at(0), Some(reset), 1, 30), at(HOUR + 90));
        assert_eq!(
            usage_limit_until(at(0), Some(reset), 1, 999),
            at(HOUR + 180)
        );
        let minutes: Vec<i64> = (1..=6).map(backoff_minutes).collect();
        assert_eq!(minutes, [15, 30, 60, 120, 120, 120]);
        assert_eq!(usage_limit_until(at(0), None, 2, 0), at(30 * 60));
    }

    #[test]
    fn run_deltas_need_two_observations_of_the_same_window() {
        let s = |t: &str, u: f64| QuotaSample {
            limit_type: t.into(),
            status: QuotaStatus::Allowed,
            utilization: Utilization::new(u),
            resets_at: None,
        };
        let d = run_deltas(&[
            s("five_hour", 0.40),
            s("seven_day", 0.2),
            s("five_hour", 0.45),
        ]);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "five_hour");
        assert!((d[0].1 - 0.05).abs() < 1e-9);
        assert!(run_deltas(&[s("five_hour", 0.9), s("five_hour", 0.1)]).is_empty());
        assert!((ewma(Some(0.10), 0.02, 0.3) - 0.076).abs() < 1e-9);
        assert_eq!(ewma(None, 0.05, 0.3), 0.05);
        assert!(Utilization::new(f64::NAN).is_none() && Utilization::new(1.2).is_none());
    }
}
