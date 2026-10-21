//! Router de modelos (E11-S2, ADR-0072): elige el perfil de una corrida entre los del rol con
//! reglas estáticas (Strategy). Código puro: la tabla la parsea quien llama y los datos (fallos,
//! historial, presupuesto, retiros) salen de SQL. Nunca un LLM (invariante 1).

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::RiskClass;

/// Tamaño del modelo (`ARCHITECTURE.md §9.3`). El orden es el de capacidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Small,
    Medium,
    Large,
}

impl Tier {
    pub const ALL: [Tier; 3] = [Tier::Small, Tier::Medium, Tier::Large];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }

    const fn up(self) -> Option<Tier> {
        match self {
            Self::Small => Some(Self::Medium),
            Self::Medium => Some(Self::Large),
            Self::Large => None,
        }
    }

    const fn down(self) -> Option<Tier> {
        match self {
            Self::Small => None,
            Self::Medium => Some(Self::Small),
            Self::Large => Some(Self::Medium),
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Small => 0,
            Self::Medium => 1,
            Self::Large => 2,
        }
    }
}

/// Tipo de trabajo de una corrida (`ARCHITECTURE.md §9.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Triage,
    Summary,
    Handoff,
    ProcedureParams,
    Development,
    Operation,
    Planning,
}

impl TaskKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Triage => "triage",
            Self::Summary => "summary",
            Self::Handoff => "handoff",
            Self::ProcedureParams => "procedure_params",
            Self::Development => "development",
            Self::Operation => "operation",
            Self::Planning => "planning",
        }
    }
}

/// Qué movió el tier por última vez.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteReason {
    /// El tier del tipo de trabajo, sin cambios.
    Task,
    /// El tier mínimo de la clase de riesgo del issue.
    Risk,
    /// N fallos seguidos del issue.
    Escalation,
    /// El perfil del tier tiene un historial de éxito bajo.
    LowSuccess,
    /// El presupuesto restante no cubre la estimación del perfil.
    Budget,
    /// El perfil del tier está retirado o sin precio.
    Ineligible,
}

impl RouteReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Task => "task",
            Self::Risk => "risk",
            Self::Escalation => "escalation",
            Self::LowSuccess => "low_success",
            Self::Budget => "budget",
            Self::Ineligible => "ineligible",
        }
    }
}

/// Topes del router (topes duros en código, CLAUDE.md §3).
pub const MAX_ESCALATE_AFTER: u32 = 10;
pub const MAX_SUCCESS_WINDOW: u32 = 200;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterLimits {
    /// Fallos seguidos del issue que escalan a `large` (N).
    pub escalate_after_failures: u32,
    /// Corridas del perfil que entran en el historial.
    pub success_window: u32,
    /// Mínimo de corridas con progreso fijado para juzgar el historial.
    pub min_success_samples: u32,
    /// Por debajo de este porcentaje de corridas con progreso, se sube un tier.
    pub min_success_pct: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierModels {
    pub small: String,
    pub medium: String,
    pub large: String,
}

impl TierModels {
    pub fn get(&self, tier: Tier) -> &str {
        match tier {
            Tier::Small => &self.small,
            Tier::Medium => &self.medium,
            Tier::Large => &self.large,
        }
    }
}

/// `[roles.<rol>]`: solo los roles listados se enrutan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleRouting {
    /// Tipo de trabajo por defecto del rol.
    #[serde(default)]
    pub task: Option<TaskKind>,
    /// Tipo → tier, gana sobre `[tasks]`.
    #[serde(default)]
    pub tasks: BTreeMap<TaskKind, Tier>,
    /// Tier → nombre de perfil, gana sobre el modelo de `[tiers]`.
    #[serde(default)]
    pub profiles: BTreeMap<Tier, String>,
}

/// Tabla versionada del router (`AK_MODEL_ROUTING_FILE`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoutingTable {
    pub router: RouterLimits,
    pub tiers: TierModels,
    #[serde(default)]
    pub tasks: BTreeMap<TaskKind, Tier>,
    #[serde(default)]
    pub risk: BTreeMap<RiskClass, Tier>,
    /// Kind del evento de origen del issue → tipo de trabajo.
    #[serde(default)]
    pub events: BTreeMap<String, TaskKind>,
    #[serde(default)]
    pub roles: BTreeMap<String, RoleRouting>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ModelRoutingError {
    #[error("tabla del router: {0}")]
    Invalid(String),
    #[error("tabla del router: rol {role:?}, tier {tier}: {message}")]
    Unresolved {
        role: String,
        tier: &'static str,
        message: String,
    },
}

/// Perfil del rol tal como lo ve el router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileOption {
    pub name: String,
    pub model: String,
    /// Perfil de failover a la API (ADR-0059): nunca lo elige el router.
    pub failover_api: bool,
}

/// `model` de la tabla cubre al del perfil si es el mismo id o el id con fecha (`-AAAAMMDD`).
pub fn model_covers(table_model: &str, profile_model: &str) -> bool {
    table_model == profile_model
        || profile_model.strip_prefix(table_model).is_some_and(|rest| {
            rest.len() == 9
                && rest.starts_with('-')
                && rest[1..].bytes().all(|b| b.is_ascii_digit())
        })
}

impl ModelRoutingTable {
    /// Rangos y referencias internas (los modelos sin precio los revisa quien tiene la tabla de
    /// precios).
    pub fn validate(&self) -> Result<(), ModelRoutingError> {
        let r = &self.router;
        let invalid = |m: String| Err(ModelRoutingError::Invalid(m));
        if !(1..=MAX_ESCALATE_AFTER).contains(&r.escalate_after_failures) {
            return invalid(format!(
                "escalate_after_failures fuera de 1..={MAX_ESCALATE_AFTER}"
            ));
        }
        if !(1..=MAX_SUCCESS_WINDOW).contains(&r.success_window) {
            return invalid(format!("success_window fuera de 1..={MAX_SUCCESS_WINDOW}"));
        }
        if !(1..=r.success_window).contains(&r.min_success_samples) {
            return invalid("min_success_samples fuera de 1..=success_window".into());
        }
        if r.min_success_pct > 100 {
            return invalid("min_success_pct fuera de 0..=100".into());
        }
        for tier in Tier::ALL {
            if self.tiers.get(tier).trim().is_empty() {
                return invalid(format!("tiers.{} vacío", tier.as_str()));
            }
        }
        if let Some(kind) = self.events.keys().find(|k| k.trim().is_empty()) {
            return invalid(format!("events: kind vacío {kind:?}"));
        }
        Ok(())
    }

    pub fn routes(&self, role: &str) -> bool {
        self.roles.contains_key(role)
    }

    /// Tipo de trabajo: `[events]` del evento de origen → `task` del rol → `development`.
    pub fn task_for(&self, role: &str, origin_kind: Option<&str>) -> TaskKind {
        origin_kind
            .and_then(|k| self.events.get(k).copied())
            .or_else(|| self.roles.get(role).and_then(|r| r.task))
            .unwrap_or(TaskKind::Development)
    }

    /// Tier del tipo: `tasks` del rol → `[tasks]` → `medium`.
    pub fn base_tier(&self, role: &str, task: TaskKind) -> Tier {
        self.roles
            .get(role)
            .and_then(|r| r.tasks.get(&task).copied())
            .or_else(|| self.tasks.get(&task).copied())
            .unwrap_or(Tier::Medium)
    }

    pub fn risk_floor(&self, risk: RiskClass) -> Option<Tier> {
        self.risk.get(&risk).copied()
    }

    /// Perfil de cada tier del rol (`[small, medium, large]`): el override del rol o el primer
    /// perfil cuyo modelo es el del tier. Nunca el de failover a la API.
    pub fn resolve_profiles(
        &self,
        role: &str,
        profiles: &[ProfileOption],
    ) -> Result<[String; 3], ModelRoutingError> {
        let overrides = self.roles.get(role).map(|r| &r.profiles);
        let resolve = |tier: Tier| -> Result<String, ModelRoutingError> {
            let unresolved = |message: String| ModelRoutingError::Unresolved {
                role: role.to_owned(),
                tier: tier.as_str(),
                message,
            };
            if let Some(name) = overrides.and_then(|o| o.get(&tier)) {
                return match profiles.iter().find(|p| &p.name == name) {
                    None => Err(unresolved(format!("el rol no declara el perfil {name:?}"))),
                    Some(p) if p.failover_api => Err(unresolved(format!(
                        "{name:?} es el perfil de failover a la API (solo corre por failover)"
                    ))),
                    Some(p) => Ok(p.name.clone()),
                };
            }
            let model = self.tiers.get(tier);
            profiles
                .iter()
                .find(|p| !p.failover_api && model_covers(model, &p.model))
                .map(|p| p.name.clone())
                .ok_or_else(|| unresolved(format!("ningún perfil del rol usa {model:?}")))
        };
        Ok([
            resolve(Tier::Small)?,
            resolve(Tier::Medium)?,
            resolve(Tier::Large)?,
        ])
    }
}

/// Fallos seguidos del issue, de la corrida más nueva a la más vieja: `Some(false)` es un fallo,
/// `Some(true)` (progreso) corta la racha y `None` (falla del proveedor, cuota, infraestructura)
/// ni cuenta ni corta.
pub fn consecutive_failures(traces: impl IntoIterator<Item = Option<bool>>) -> u32 {
    let mut n = 0u32;
    for trace in traces {
        match trace {
            Some(true) => break,
            Some(false) => n = n.saturating_add(1),
            None => {}
        }
    }
    n
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ineligibility {
    Retired,
    Unpriced,
}

impl Ineligibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retired => "retired",
            Self::Unpriced => "unpriced",
        }
    }
}

/// Historial del perfil: corridas con progreso fijado y cuántas progresaron.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuccessStats {
    pub samples: u32,
    pub successes: u32,
}

/// Lo que sabe el worker del perfil de un tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub profile: String,
    pub model: String,
    pub ineligible: Option<Ineligibility>,
    pub success: Option<SuccessStats>,
    /// Tokens ponderados estimados de una corrida del perfil (sin historia, `None`).
    pub estimate_weighted: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RouteInputs<'a> {
    pub limits: &'a RouterLimits,
    pub task: TaskKind,
    pub base_tier: Tier,
    pub risk_floor: Option<Tier>,
    pub failures: u32,
    /// Tokens ponderados que quedan antes del límite duro (`None`: sin límite).
    pub remaining_budget: Option<u64>,
    /// Candidato de cada tier, `[small, medium, large]`.
    pub candidates: [&'a RouteCandidate; 3],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub profile: String,
    pub model: String,
    pub tier: Tier,
    pub base_tier: Tier,
    pub task: TaskKind,
    pub reason: RouteReason,
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("ningún perfil elegible para el router de modelos: {}", describe(.tried))]
pub struct NoEligibleProfile {
    pub tried: Vec<(Tier, String, Ineligibility)>,
}

fn describe(tried: &[(Tier, String, Ineligibility)]) -> String {
    tried
        .iter()
        .map(|(t, p, why)| format!("{}={p} ({})", t.as_str(), why.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Decisión del router (ADR-0072 §5).
pub fn decide(inputs: &RouteInputs<'_>) -> Result<RouteDecision, NoEligibleProfile> {
    let cand = |t: Tier| inputs.candidates[t.index()];
    let limits = inputs.limits;
    let mut tier = inputs.base_tier;
    let mut reason = RouteReason::Task;
    if let Some(floor) = inputs.risk_floor
        && floor > tier
    {
        tier = floor;
        reason = RouteReason::Risk;
    }
    if inputs.failures >= limits.escalate_after_failures && tier < Tier::Large {
        tier = Tier::Large;
        reason = RouteReason::Escalation;
    }
    if let Some(s) = cand(tier).success
        && s.samples >= limits.min_success_samples
        && u64::from(s.successes) * 100 < u64::from(limits.min_success_pct) * u64::from(s.samples)
        && let Some(up) = tier.up()
    {
        tier = up;
        reason = RouteReason::LowSuccess;
    }
    // El piso de riesgo es un piso: ni el presupuesto ni la elegibilidad bajan de él (QA
    // E11-S2). Si el presupuesto no alcanza en el piso, la corrida va en el piso y la corta la
    // guarda de presupuesto (ADR-0022); si en el piso y arriba no hay nada elegible, no se lanza.
    let above_floor = |t: Tier| inputs.risk_floor.is_none_or(|floor| t >= floor);
    if let Some(remaining) = inputs.remaining_budget {
        while let Some(down) = tier.down()
            && above_floor(down)
            && cand(tier).estimate_weighted.is_some_and(|e| e > remaining)
        {
            tier = down;
            reason = RouteReason::Budget;
        }
    }
    // Ante la duda, el más capaz: primero hacia arriba, después hacia abajo (hasta el piso).
    let mut order = vec![tier];
    let mut t = tier;
    while let Some(up) = t.up() {
        order.push(up);
        t = up;
    }
    let mut t = tier;
    while let Some(down) = t.down()
        && above_floor(down)
    {
        order.push(down);
        t = down;
    }
    let mut tried = Vec::new();
    for candidate_tier in order {
        let c = cand(candidate_tier);
        match c.ineligible {
            None => {
                return Ok(RouteDecision {
                    profile: c.profile.clone(),
                    model: c.model.clone(),
                    tier: candidate_tier,
                    base_tier: inputs.base_tier,
                    task: inputs.task,
                    reason: if candidate_tier == tier {
                        reason
                    } else {
                        RouteReason::Ineligible
                    },
                    failures: inputs.failures,
                });
            }
            Some(why) => tried.push((candidate_tier, c.profile.clone(), why)),
        }
    }
    Err(NoEligibleProfile { tried })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> RouterLimits {
        RouterLimits {
            escalate_after_failures: 2,
            success_window: 20,
            min_success_samples: 5,
            min_success_pct: 40,
        }
    }

    fn cand(name: &str) -> RouteCandidate {
        RouteCandidate {
            profile: name.into(),
            model: format!("m-{name}"),
            ineligible: None,
            success: None,
            estimate_weighted: None,
        }
    }

    fn run(
        base: Tier,
        failures: u32,
        risk_floor: Option<Tier>,
        remaining: Option<u64>,
        c: [&RouteCandidate; 3],
    ) -> Result<RouteDecision, NoEligibleProfile> {
        let limits = limits();
        decide(&RouteInputs {
            limits: &limits,
            task: TaskKind::Development,
            base_tier: base,
            risk_floor,
            failures,
            remaining_budget: remaining,
            candidates: c,
        })
    }

    #[test]
    fn task_tier_without_other_signals() {
        let (s, m, l) = (cand("s"), cand("m"), cand("l"));
        let d = run(Tier::Small, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!((d.profile.as_str(), d.reason), ("s", RouteReason::Task));
    }

    #[test]
    fn n_failures_escalate_to_large() {
        let (s, m, l) = (cand("s"), cand("m"), cand("l"));
        let one = run(Tier::Medium, 1, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(one.profile, "m");
        let two = run(Tier::Medium, 2, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(
            (two.profile.as_str(), two.tier, two.reason),
            ("l", Tier::Large, RouteReason::Escalation)
        );
    }

    #[test]
    fn risk_floor_raises() {
        let (s, m, l) = (cand("s"), cand("m"), cand("l"));
        let d = run(Tier::Small, 0, Some(Tier::Large), None, [&s, &m, &l]).unwrap();
        assert_eq!((d.tier, d.reason), (Tier::Large, RouteReason::Risk));
        let lower = run(Tier::Medium, 0, Some(Tier::Small), None, [&s, &m, &l]).unwrap();
        assert_eq!(
            (lower.tier, lower.reason),
            (Tier::Medium, RouteReason::Task)
        );
    }

    #[test]
    fn low_success_raises_one_tier_only_with_enough_samples() {
        let (s, l) = (cand("s"), cand("l"));
        let mut m = cand("m");
        m.success = Some(SuccessStats {
            samples: 4,
            successes: 0,
        });
        let few = run(Tier::Medium, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(few.tier, Tier::Medium);
        m.success = Some(SuccessStats {
            samples: 10,
            successes: 3,
        });
        let low = run(Tier::Medium, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(
            (low.tier, low.reason),
            (Tier::Large, RouteReason::LowSuccess)
        );
        m.success = Some(SuccessStats {
            samples: 10,
            successes: 4,
        });
        let ok = run(Tier::Medium, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(ok.tier, Tier::Medium);
    }

    #[test]
    fn budget_steps_down_over_escalation() {
        let s = cand("s");
        let mut m = cand("m");
        let mut l = cand("l");
        m.estimate_weighted = Some(50_000);
        l.estimate_weighted = Some(200_000);
        let d = run(Tier::Medium, 2, None, Some(100_000), [&s, &m, &l]).unwrap();
        assert_eq!((d.tier, d.reason), (Tier::Medium, RouteReason::Budget));
        let tight = run(Tier::Medium, 2, None, Some(10), [&s, &m, &l]).unwrap();
        assert_eq!(tight.tier, Tier::Small);
        let plenty = run(Tier::Medium, 2, None, Some(1_000_000), [&s, &m, &l]).unwrap();
        assert_eq!(plenty.tier, Tier::Large);
        // Sin historia no limita.
        l.estimate_weighted = None;
        let unknown = run(Tier::Medium, 2, None, Some(10), [&s, &m, &l]).unwrap();
        assert_eq!(unknown.tier, Tier::Large);
    }

    #[test]
    fn ineligible_goes_up_first_then_down_and_never_falls_back() {
        let mut s = cand("s");
        let mut m = cand("m");
        let l = cand("l");
        s.ineligible = Some(Ineligibility::Retired);
        let up = run(Tier::Small, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(
            (up.tier, up.reason),
            (Tier::Medium, RouteReason::Ineligible)
        );
        m.ineligible = Some(Ineligibility::Unpriced);
        let up2 = run(Tier::Small, 0, None, None, [&s, &m, &l]).unwrap();
        assert_eq!(up2.tier, Tier::Large);
        let mut l2 = cand("l");
        l2.ineligible = Some(Ineligibility::Retired);
        let mut m2 = cand("m");
        m2.ineligible = None;
        let down = run(Tier::Large, 0, None, None, [&s, &m2, &l2]).unwrap();
        assert_eq!(down.tier, Tier::Medium);
        let err = run(Tier::Medium, 0, None, None, [&s, &m, &l2]).unwrap_err();
        assert_eq!(err.tried.len(), 3);
        assert!(err.to_string().contains("small=s (retired)"), "{err}");
    }

    #[test]
    fn the_risk_floor_bounds_budget_and_ineligibility() {
        let s = cand("s");
        let mut m = cand("m");
        let mut l = cand("l");
        m.estimate_weighted = Some(50_000);
        l.estimate_weighted = Some(200_000);
        // R3 con piso `large` y presupuesto corto: no baja del piso.
        let d = run(Tier::Medium, 0, Some(Tier::Large), Some(10), [&s, &m, &l]).unwrap();
        assert_eq!((d.tier, d.reason), (Tier::Large, RouteReason::Risk));
        // Piso `medium`: el presupuesto baja hasta el piso y no más.
        let mid = run(Tier::Large, 0, Some(Tier::Medium), Some(10), [&s, &m, &l]).unwrap();
        assert_eq!((mid.tier, mid.reason), (Tier::Medium, RouteReason::Budget));
        // El grande retirado con piso `large`: no cae a uno más chico, no se lanza.
        l.ineligible = Some(Ineligibility::Retired);
        let err = run(Tier::Small, 0, Some(Tier::Large), None, [&s, &m, &l]).unwrap_err();
        assert_eq!(
            err.tried,
            vec![(Tier::Large, "l".into(), Ineligibility::Retired)]
        );
        // Piso `medium` con el grande retirado: el mediano sirve.
        let ok = run(Tier::Small, 0, Some(Tier::Medium), None, [&s, &m, &l]).unwrap();
        assert_eq!(ok.tier, Tier::Medium);
    }

    #[test]
    fn failures_skip_neutral_runs_and_stop_at_progress() {
        assert_eq!(consecutive_failures([]), 0);
        assert_eq!(
            consecutive_failures([Some(false), None, Some(false), Some(true), Some(false)]),
            2
        );
        assert_eq!(consecutive_failures([None, None]), 0);
    }

    fn table(src: &str) -> ModelRoutingTable {
        let t: ModelRoutingTable = serde_json::from_str(src).unwrap();
        t.validate().unwrap();
        t
    }

    const BASE: &str = r#"{"router": {"escalate_after_failures": 2, "success_window": 20,
        "min_success_samples": 5, "min_success_pct": 40},
        "tiers": {"small": "haiku", "medium": "sonnet", "large": "opus"},
        "tasks": {"handoff": "small", "planning": "large"},
        "risk": {"R3": "large"},
        "events": {"alert.firing": "operation"},
        "roles": {"dev": {"task": "handoff", "tasks": {"operation": "small"},
                          "profiles": {"large": "dev-big"}}}}"#;

    #[test]
    fn task_and_tier_precedence() {
        let t = table(BASE);
        assert!(t.routes("dev") && !t.routes("sre"));
        assert_eq!(t.task_for("dev", None), TaskKind::Handoff);
        assert_eq!(t.task_for("dev", Some("alert.firing")), TaskKind::Operation);
        assert_eq!(t.task_for("dev", Some("otro")), TaskKind::Handoff);
        assert_eq!(t.task_for("sre", None), TaskKind::Development);
        assert_eq!(t.base_tier("dev", TaskKind::Operation), Tier::Small);
        assert_eq!(t.base_tier("sre", TaskKind::Operation), Tier::Medium);
        assert_eq!(t.base_tier("sre", TaskKind::Planning), Tier::Large);
        assert_eq!(t.risk_floor(RiskClass::R3), Some(Tier::Large));
        assert_eq!(t.risk_floor(RiskClass::R1), None);
    }

    fn opt(name: &str, model: &str, failover_api: bool) -> ProfileOption {
        ProfileOption {
            name: name.into(),
            model: model.into(),
            failover_api,
        }
    }

    #[test]
    fn resolves_profiles_by_override_or_model_never_failover_api() {
        let t = table(BASE);
        // Solo el perfil de failover usa el modelo pequeño: no resuelve.
        let profiles = [
            opt("dev-api", "haiku", true),
            opt("dev-mid", "sonnet", false),
            opt("dev-small", "haiku-2025100x", false),
            opt("dev-big", "opus", false),
        ];
        let err = t.resolve_profiles("dev", &profiles).unwrap_err();
        assert!(err.to_string().contains("tier small"), "{err}");
        // El id con fecha (`-AAAAMMDD`) cubre al alias.
        let profiles = [
            opt("dev-api", "haiku", true),
            opt("dev-mid", "sonnet", false),
            opt("dev-small2", "haiku-20251001", false),
            opt("dev-big", "sonnet", false),
        ];
        assert_eq!(
            t.resolve_profiles("dev", &profiles).unwrap()[0],
            "dev-small2"
        );
        // El override nombra un perfil que el rol no declara.
        let profiles = [
            opt("dev-mid", "sonnet", false),
            opt("dev-small", "haiku", false),
        ];
        assert!(t.resolve_profiles("dev", &profiles).is_err());
        let profiles = [
            opt("dev-api", "haiku", true),
            opt("dev-mid", "sonnet", false),
            opt("dev-small", "haiku", false),
            opt("dev-big", "sonnet", false),
        ];
        assert_eq!(
            t.resolve_profiles("dev", &profiles).unwrap(),
            ["dev-small", "dev-mid", "dev-big"]
        );
        let mut forced = t.clone();
        forced
            .roles
            .get_mut("dev")
            .unwrap()
            .profiles
            .insert(Tier::Small, "dev-api".into());
        let err = forced.resolve_profiles("dev", &profiles).unwrap_err();
        assert!(err.to_string().contains("failover"), "{err}");
        assert!(model_covers("haiku", "haiku-20251001"));
    }

    #[test]
    fn validate_rejects_out_of_range() {
        for (from, to) in [
            (
                r#""escalate_after_failures": 2"#,
                r#""escalate_after_failures": 0"#,
            ),
            (r#""success_window": 20"#, r#""success_window": 201"#),
            (
                r#""min_success_samples": 5"#,
                r#""min_success_samples": 21"#,
            ),
            (r#""min_success_pct": 40"#, r#""min_success_pct": 101"#),
            (r#""small": "haiku""#, r#""small": " ""#),
        ] {
            let src = BASE.replace(from, to);
            assert_ne!(src, BASE);
            let t: ModelRoutingTable = serde_json::from_str(&src).unwrap();
            assert!(t.validate().is_err(), "{to}");
        }
        assert!(
            serde_json::from_str::<ModelRoutingTable>(&BASE.replace(
                "\"tasks\": {\"handoff\"",
                "\"otra\": 1, \"tasks\": {\"handoff\""
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<ModelRoutingTable>(
                &BASE.replace("\"handoff\": \"small\"", "\"handof\": \"small\"")
            )
            .is_err()
        );
    }
}
