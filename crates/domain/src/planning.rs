//! Planificación por objetivo (E8-S4, ADR-0054): cuándo se planifica y qué plan se acepta.
//!
//! Las dos decisiones son código. [`decide_planning`] aplica los topes duros de ADR-0034 §7
//! (intervalo mínimo, máximo de planes por objetivo, un plan activo a la vez) a un disparador
//! registrado; [`parse_plan`] valida la salida del rol planner contra el schema y los topes
//! (cantidad de issues, roles válidos, profundidad 1). El agente solo propone.

use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;

use crate::{Comparator, RiskClass};

/// Techos que ninguna configuración supera (la base tiene los mismos, como defensa).
pub const MAX_PLANS_CEILING: u32 = 20;
pub const MAX_ISSUES_CEILING: u32 = 25;
pub const MIN_INTERVAL_FLOOR_SECS: i64 = 60;
pub const MIN_INTERVAL_CEILING_SECS: i64 = 7 * 24 * 3600;
/// Profundidad: un issue planificado nunca planifica (su rol no puede ser el del planner).
pub const MAX_DEPTH: u32 = 1;

/// Tope de la salida del planner; el driver la corta en el mismo valor.
pub const MAX_PLAN_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 8000;
pub const MAX_ACCEPTANCE: usize = 10;
pub const MAX_ACCEPTANCE_CHARS: usize = 500;
pub const MAX_DEPENDS_ON: usize = 10;
/// Errores que se informan como máximo (van a L2 del reintento).
const MAX_ERRORS: usize = 20;

/// Qué disparó una planificación. Queda en el evento y en `objective_plans.trigger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanTrigger {
    /// `objective.created`: la planificación inicial, una sola vez.
    ObjectiveCreated,
    /// `objective.stalled`.
    ObjectiveStalled,
    /// `key_result.added`: un humano cambió los KR del objetivo.
    KeyResultAdded,
    /// `key_result.changed` de cumplido a no cumplido. Una medición que solo avanza no replanifica.
    KeyResultRegressed,
    /// `objective.exhausted`: se cerraron todos los issues sin cumplir los KR.
    IssuesExhausted,
}

impl PlanTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjectiveCreated => "objective_created",
            Self::ObjectiveStalled => "objective_stalled",
            Self::KeyResultAdded => "key_result_added",
            Self::KeyResultRegressed => "key_result_regressed",
            Self::IssuesExhausted => "issues_exhausted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "objective_created" => Some(Self::ObjectiveCreated),
            "objective_stalled" => Some(Self::ObjectiveStalled),
            "key_result_added" => Some(Self::KeyResultAdded),
            "key_result_regressed" => Some(Self::KeyResultRegressed),
            "issues_exhausted" => Some(Self::IssuesExhausted),
            _ => None,
        }
    }
}

/// Topes de la planificación (`AK_PLANNING_*`), validados contra los techos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanningLimits {
    pub min_interval: TimeDelta,
    pub max_plans: u32,
    pub max_issues: u32,
}

impl Default for PlanningLimits {
    fn default() -> Self {
        Self {
            min_interval: TimeDelta::hours(1),
            max_plans: 5,
            max_issues: 10,
        }
    }
}

impl PlanningLimits {
    pub fn new(min_interval_secs: i64, max_plans: u32, max_issues: u32) -> Result<Self, String> {
        if !(MIN_INTERVAL_FLOOR_SECS..=MIN_INTERVAL_CEILING_SECS).contains(&min_interval_secs) {
            return Err(format!(
                "intervalo mínimo de planificación {min_interval_secs} s fuera de \
                 {MIN_INTERVAL_FLOOR_SECS}..={MIN_INTERVAL_CEILING_SECS}"
            ));
        }
        if !(1..=MAX_PLANS_CEILING).contains(&max_plans) {
            return Err(format!(
                "máximo de planes por objetivo {max_plans} fuera de 1..={MAX_PLANS_CEILING}"
            ));
        }
        if !(1..=MAX_ISSUES_CEILING).contains(&max_issues) {
            return Err(format!(
                "máximo de issues por objetivo {max_issues} fuera de 1..={MAX_ISSUES_CEILING}"
            ));
        }
        Ok(Self {
            min_interval: TimeDelta::seconds(min_interval_secs),
            max_plans,
            max_issues,
        })
    }
}

/// Planes anteriores del objetivo, según la base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlanningHistory {
    pub plans: u32,
    pub last_planned_at: Option<DateTime<Utc>>,
    /// Hay un issue de planificación sin terminar (ni `done` ni `failed`).
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    ObjectiveInactive,
    PlanningActive,
    AlreadyPlanned,
    MaxPlans,
    MinInterval,
    /// El objetivo ya tiene `max_issues` issues activos: ningún plan entraría en el cupo.
    NoSlots,
}

impl SkipReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjectiveInactive => "objective_inactive",
            Self::PlanningActive => "planning_active",
            Self::AlreadyPlanned => "already_planned",
            Self::MaxPlans => "max_plans",
            Self::MinInterval => "min_interval",
            Self::NoSlots => "no_slots",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanningDecision {
    Plan,
    Skip(SkipReason),
}

/// ¿Este disparador crea una planificación? Un disparador descartado no se reprograma: el
/// próximo que llegue (o el estancamiento, que tiene su propio plazo) vuelve a decidir.
pub fn decide_planning(
    trigger: PlanTrigger,
    objective_active: bool,
    history: PlanningHistory,
    limits: PlanningLimits,
    now: DateTime<Utc>,
) -> PlanningDecision {
    use PlanningDecision::{Plan, Skip};
    if !objective_active {
        return Skip(SkipReason::ObjectiveInactive);
    }
    if history.active {
        return Skip(SkipReason::PlanningActive);
    }
    if trigger == PlanTrigger::ObjectiveCreated && history.plans > 0 {
        return Skip(SkipReason::AlreadyPlanned);
    }
    if history.plans >= limits.max_plans {
        return Skip(SkipReason::MaxPlans);
    }
    if let Some(last) = history.last_planned_at
        && now - last < limits.min_interval
    {
        return Skip(SkipReason::MinInterval);
    }
    Plan
}

/// Un `key_result.changed` replanifica solo si el KR estaba cumplido y dejó de estarlo.
pub fn key_result_regressed(
    comparator: Comparator,
    target: f64,
    previous: Option<f64>,
    current: f64,
) -> bool {
    previous.is_some_and(|p| comparator.is_met(p, target)) && !comparator.is_met(current, target)
}

/// Lo que el plan puede proponer en esta planificación.
#[derive(Debug, Clone)]
pub struct PlanRules<'a> {
    /// Roles destino a los que el planner puede asignar issues (`[planning].target_roles`
    /// intersecado con los roles cargados, sin el planner; RH-22). Si está vacío, el plan
    /// falla cerrado.
    pub roles: &'a [String],
    pub planner_role: &'a str,
    /// Issues nuevos como máximo (`max_issues` menos los activos del objetivo).
    pub max_issues: usize,
}

/// Un issue del plan, ya validado. `risk` nunca queda por debajo de R1 (L-113).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedIssue {
    pub title: String,
    pub body: String,
    pub acceptance: Vec<String>,
    pub role: String,
    pub risk: RiskClass,
    /// Posiciones anteriores del mismo plan (acíclico por construcción).
    pub depends_on: Vec<usize>,
}

impl PlannedIssue {
    /// Cuerpo del issue: el del plan más los criterios de aceptación.
    pub fn issue_body(&self) -> String {
        let mut body = self.body.trim().to_owned();
        body.push_str("\n\nCriterios de aceptación:");
        for item in &self.acceptance {
            body.push_str("\n- ");
            body.push_str(item.trim());
        }
        body
    }

    /// Clave estable del título: una replanificación que repite un issue activo no lo duplica.
    pub fn slug(&self) -> String {
        let mut slug = String::new();
        let mut dash = false;
        for c in self.title.trim().chars().flat_map(char::to_lowercase) {
            if c.is_alphanumeric() {
                slug.push(c);
                dash = false;
            } else if !dash && !slug.is_empty() {
                slug.push('-');
                dash = true;
            }
            if slug.chars().count() >= 80 {
                break;
            }
        }
        slug.trim_end_matches('-').to_owned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidPlan {
    pub issues: Vec<PlannedIssue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlan {
    issues: Vec<RawIssue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIssue {
    title: String,
    body: String,
    acceptance: Vec<String>,
    role: String,
    #[serde(default)]
    risk_hint: Option<String>,
    #[serde(default)]
    depends_on: Vec<usize>,
}

/// Saca el objeto JSON del texto final: un bloque cercado con ``` si lo hay, si no, de la
/// primera `{` a la última `}`.
fn extract_json(text: &str) -> Option<&str> {
    if let Some(start) = text.find("```") {
        let after = &text[start + 3..];
        let content = after.split_once('\n').map_or(after, |(_, rest)| rest);
        if let Some(end) = content.find("```") {
            return Some(content[..end].trim());
        }
    }
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    (start < end).then(|| &text[start..=end])
}

fn text_error(field: &str, value: &str, max: usize) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Some(format!("{field}: vacío"))
    } else if trimmed.chars().count() > max {
        Some(format!("{field}: más de {max} caracteres"))
    } else {
        None
    }
}

/// Los textos del plan van al título y al cuerpo de issues, al estado compacto del próximo
/// planner y a los canales: un carácter de control, separador de línea o bidi pasa a espacio. El salto de línea (y el
/// tabulador) solo se conserva en el cuerpo; en un título o un criterio partiría la línea.
fn clean(value: &str, multiline: bool) -> String {
    value
        .chars()
        .map(|c| {
            // Separadores de línea y controles bidi no son `is_control` (L-581).
            let breaking = c.is_control()
                || matches!(
                    c,
                    '\u{2028}' | '\u{2029}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                );
            if breaking && !(multiline && (c == '\n' || c == '\t')) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn parse_risk(hint: &str) -> Option<RiskClass> {
    match hint.trim() {
        "R0" => Some(RiskClass::R0),
        "R1" => Some(RiskClass::R1),
        "R2" => Some(RiskClass::R2),
        "R3" => Some(RiskClass::R3),
        _ => None,
    }
}

/// Valida la salida del planner. Devuelve todos los errores encontrados (hasta 20), en
/// español y con la ruta del campo: van a L2 del reintento.
pub fn parse_plan(text: &str, rules: &PlanRules<'_>) -> Result<ValidPlan, Vec<String>> {
    if rules.roles.is_empty() {
        return Err(vec![
            "roles: el rol planner no tiene roles destino configurados (`target_roles` vacío)"
                .to_owned(),
        ]);
    }
    // El driver corta en un límite de carácter, hasta 3 bytes antes del tope: un texto que
    // llega a esa franja se cortó.
    if text.len() > MAX_PLAN_TEXT_BYTES - 4 {
        return Err(vec![format!(
            "la salida llega al tope de {MAX_PLAN_TEXT_BYTES} bytes: el plan tiene que ser más corto"
        )]);
    }
    let Some(json) = extract_json(text) else {
        return Err(vec![
            "la salida no contiene un objeto JSON {\"issues\": [...]}".to_owned(),
        ]);
    };
    let raw: RawPlan = match serde_json::from_str(json) {
        Ok(raw) => raw,
        Err(err) => {
            return Err(vec![format!(
                "JSON inválido para el schema del plan: {err}"
            )]);
        }
    };
    let mut errors = Vec::new();
    if raw.issues.is_empty() {
        errors.push("issues: el plan no propone ningún issue".to_owned());
    }
    if raw.issues.len() > rules.max_issues {
        errors.push(format!(
            "issues: el plan propone {} issues y el cupo de este objetivo es {}",
            raw.issues.len(),
            rules.max_issues
        ));
    }
    let mut issues = Vec::with_capacity(raw.issues.len());
    let mut slugs: Vec<String> = Vec::new();
    for (i, mut raw) in raw.issues.into_iter().enumerate() {
        raw.title = clean(&raw.title, false);
        raw.body = clean(&raw.body, true);
        raw.role = clean(&raw.role, false);
        for item in &mut raw.acceptance {
            *item = clean(item, false);
        }
        let at = |field: &str| format!("issues[{i}].{field}");
        errors.extend(text_error(&at("title"), &raw.title, MAX_TITLE_CHARS));
        errors.extend(text_error(&at("body"), &raw.body, MAX_BODY_CHARS));
        if raw.acceptance.is_empty() || raw.acceptance.len() > MAX_ACCEPTANCE {
            errors.push(format!(
                "{}: entre 1 y {MAX_ACCEPTANCE} criterios",
                at("acceptance")
            ));
        }
        for (j, item) in raw.acceptance.iter().enumerate() {
            errors.extend(text_error(
                &format!("issues[{i}].acceptance[{j}]"),
                item,
                MAX_ACCEPTANCE_CHARS,
            ));
        }
        let role = raw.role.trim().to_owned();
        if role == rules.planner_role {
            errors.push(format!(
                "{}: un issue planificado no puede ser del rol planner (profundidad {MAX_DEPTH})",
                at("role")
            ));
        } else if !rules.roles.contains(&role) {
            errors.push(format!(
                "{}: {role:?} no es un rol válido (válidos: {})",
                at("role"),
                rules.roles.join(", ")
            ));
        }
        let risk = match raw.risk_hint.as_deref() {
            None => RiskClass::R1,
            Some(hint) => match parse_risk(hint) {
                Some(risk) => risk.max(RiskClass::R1),
                None => {
                    errors.push(format!("{}: {hint:?} no es R0..R3", at("risk_hint")));
                    RiskClass::R1
                }
            },
        };
        if raw.depends_on.len() > MAX_DEPENDS_ON {
            errors.push(format!(
                "{}: más de {MAX_DEPENDS_ON} dependencias",
                at("depends_on")
            ));
        }
        let mut depends_on = Vec::new();
        for dep in raw.depends_on {
            if dep >= i {
                errors.push(format!(
                    "{}: {dep} no es un issue anterior del plan (solo índices < {i})",
                    at("depends_on")
                ));
            } else if !depends_on.contains(&dep) {
                depends_on.push(dep);
            }
        }
        let issue = PlannedIssue {
            title: raw.title.trim().to_owned(),
            body: raw.body,
            acceptance: raw.acceptance,
            role,
            risk,
            depends_on,
        };
        let slug = issue.slug();
        if slug.is_empty() && !issue.title.is_empty() {
            errors.push(format!("{}: sin letras ni números", at("title")));
        } else if !slug.is_empty() && slugs.contains(&slug) {
            errors.push(format!("{}: título repetido en el plan", at("title")));
        }
        slugs.push(slug);
        issues.push(issue);
    }
    if errors.is_empty() {
        Ok(ValidPlan { issues })
    } else {
        errors.truncate(MAX_ERRORS);
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    fn roles() -> Vec<String> {
        vec!["dev".to_owned(), "sre".to_owned()]
    }

    fn rules(roles: &[String], max: usize) -> PlanRules<'_> {
        PlanRules {
            roles,
            planner_role: "planner",
            max_issues: max,
        }
    }

    #[test]
    fn decision_table() {
        use PlanTrigger::*;
        let limits = PlanningLimits::default();
        let fresh = PlanningHistory::default();
        let planned = PlanningHistory {
            plans: 1,
            last_planned_at: Some(t(0)),
            active: false,
        };
        let cases = [
            (ObjectiveCreated, true, fresh, t(0), PlanningDecision::Plan),
            (
                ObjectiveCreated,
                false,
                fresh,
                t(0),
                PlanningDecision::Skip(SkipReason::ObjectiveInactive),
            ),
            (
                ObjectiveCreated,
                true,
                planned,
                t(7200),
                PlanningDecision::Skip(SkipReason::AlreadyPlanned),
            ),
            (
                ObjectiveStalled,
                true,
                planned,
                t(60),
                PlanningDecision::Skip(SkipReason::MinInterval),
            ),
            (
                ObjectiveStalled,
                true,
                planned,
                t(3600),
                PlanningDecision::Plan,
            ),
            (
                IssuesExhausted,
                true,
                PlanningHistory {
                    active: true,
                    ..planned
                },
                t(7200),
                PlanningDecision::Skip(SkipReason::PlanningActive),
            ),
            (
                KeyResultAdded,
                true,
                PlanningHistory {
                    plans: 5,
                    ..planned
                },
                t(99_999),
                PlanningDecision::Skip(SkipReason::MaxPlans),
            ),
            (
                KeyResultRegressed,
                true,
                fresh,
                t(0),
                PlanningDecision::Plan,
            ),
        ];
        for (trigger, active, history, now, expected) in cases {
            assert_eq!(
                decide_planning(trigger, active, history, limits, now),
                expected,
                "{trigger:?} {active} {history:?}"
            );
        }
    }

    #[test]
    fn limits_are_bounded_by_the_ceilings() {
        assert!(PlanningLimits::new(3600, 5, 10).is_ok());
        assert!(PlanningLimits::new(59, 5, 10).is_err());
        assert!(PlanningLimits::new(3600, 0, 10).is_err());
        assert!(PlanningLimits::new(3600, 21, 10).is_err());
        assert!(PlanningLimits::new(3600, 5, 26).is_err());
        assert!(PlanningLimits::new(MIN_INTERVAL_CEILING_SECS + 1, 5, 10).is_err());
    }

    #[test]
    fn only_a_met_to_unmet_change_is_a_regression() {
        assert!(key_result_regressed(Comparator::Ge, 2.0, Some(2.0), 1.0));
        assert!(!key_result_regressed(Comparator::Ge, 2.0, Some(1.0), 1.5));
        assert!(!key_result_regressed(Comparator::Ge, 2.0, None, 0.0));
        assert!(!key_result_regressed(Comparator::Le, 5.0, Some(4.0), 3.0));
    }

    #[test]
    fn a_valid_plan_inside_prose_or_a_fence_is_accepted() {
        let plan = r#"{"issues": [
            {"title": "Medir p99", "body": "b", "acceptance": ["hay panel"], "role": "sre"},
            {"title": "Bajar p99", "body": "b", "acceptance": ["p99 < 200"], "role": "dev",
             "risk_hint": "R0", "depends_on": [0, 0]}
        ]}"#;
        let roles = roles();
        for text in [
            plan.to_owned(),
            format!("Este es el plan:\n```json\n{plan}\n```\nListo."),
            format!("Plan: {plan} fin"),
        ] {
            let valid = parse_plan(&text, &rules(&roles, 10)).unwrap();
            assert_eq!(valid.issues.len(), 2);
            // R0 sugerido nunca baja de R1; la dependencia repetida queda una vez.
            assert_eq!(valid.issues[1].risk, RiskClass::R1);
            assert_eq!(valid.issues[1].depends_on, vec![0]);
        }
    }

    #[test]
    fn every_violation_is_reported_with_its_path() {
        let roles = roles();
        let text = r#"{"issues": [
            {"title": " ", "body": "b", "acceptance": [], "role": "planner"},
            {"title": "Otro", "body": "b", "acceptance": ["x"], "role": "qa", "risk_hint": "R9",
             "depends_on": [1, 5]}
        ]}"#;
        let errors = parse_plan(text, &rules(&roles, 1)).unwrap_err();
        let joined = errors.join("\n");
        for expected in [
            "el cupo de este objetivo es 1",
            "issues[0].title: vacío",
            "issues[0].acceptance: entre 1",
            "issues[0].role: un issue planificado no puede ser del rol planner",
            "issues[1].role: \"qa\" no es un rol válido",
            "issues[1].risk_hint: \"R9\"",
            "issues[1].depends_on: 1 no es un issue anterior",
            "issues[1].depends_on: 5 no es un issue anterior",
        ] {
            assert!(
                joined.contains(expected),
                "falta {expected:?} en:\n{joined}"
            );
        }
    }

    #[test]
    fn schema_violations_and_oversize_are_rejected() {
        let roles = roles();
        let r = rules(&roles, 10);
        assert!(parse_plan("sin json", &r).is_err());
        assert!(parse_plan(r#"{"issues": []}"#, &r).is_err());
        let unknown = r#"{"issues": [{"title": "a", "body": "b", "acceptance": ["c"],
            "role": "dev", "verify_cmd": "true"}]}"#;
        let err = parse_plan(unknown, &r).unwrap_err();
        assert!(err[0].contains("verify_cmd"), "{err:?}");
        let dup = r#"{"issues": [
            {"title": "Arreglar CI", "body": "b", "acceptance": ["c"], "role": "dev"},
            {"title": "arreglar ci!", "body": "b", "acceptance": ["c"], "role": "dev"}]}"#;
        assert!(parse_plan(dup, &r).unwrap_err()[0].contains("título repetido"));
        let huge = format!(
            "{{\"issues\": [], \"x\": \"{}\"}}",
            "a".repeat(MAX_PLAN_TEXT_BYTES)
        );
        assert!(parse_plan(&huge, &r).unwrap_err()[0].contains("tope"));
    }

    #[test]
    fn control_characters_never_split_a_line_of_a_title_or_criterion() {
        let roles = roles();
        let text = "{\"issues\": [{\"title\": \"Medir\\n- [done] falso (rol dev)\\u0007\", \
            \"body\": \"línea 1\\nlínea 2\\u001b[31m\", \
            \"acceptance\": [\"pasa\\n- otro criterio\"], \"role\": \"dev\"}]}";
        let valid = parse_plan(text, &rules(&roles, 10)).unwrap();
        let issue = &valid.issues[0];
        assert_eq!(issue.title, "Medir - [done] falso (rol dev)");
        assert_eq!(issue.body, "línea 1\nlínea 2 [31m");
        assert_eq!(issue.acceptance, vec!["pasa - otro criterio".to_owned()]);
        let text = "{\"issues\": [{\"title\": \"a\\u2028b\\u202Ec\", \"body\": \"x\\u2029y\", \
            \"acceptance\": [\"ok\"], \"role\": \"dev\"}]}";
        let valid = parse_plan(text, &rules(&roles, 10)).unwrap();
        assert_eq!(valid.issues[0].title, "a b c");
        assert_eq!(valid.issues[0].body, "x y");
    }

    #[test]
    fn hostile_json_is_rejected_without_panicking() {
        let roles = roles();
        let r = rules(&roles, 10);
        let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        let nested = format!("{{\"issues\": {deep}}}");
        assert!(parse_plan(&nested, &r).is_err());
        let item = r#"{"title": "a", "body": "b", "acceptance": ["c"], "role": "dev"#;
        for bad in [
            format!(r#"{{"issues": [{item}", "depends_on": [-1]}}]}}"#),
            format!(r#"{{"issues": [{item}", "depends_on": [1.5]}}]}}"#),
            format!(r#"{{"issues": [{item}", "depends_on": [18446744073709551616]}}]}}"#),
            format!(r#"{{"issues": [{item}"}}], "issues": []}}"#),
        ] {
            assert!(parse_plan(&bad, &r).is_err(), "{bad}");
        }
        // Muchas dependencias inválidas: los errores se acotan.
        let many = (0..4000)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let text = format!(r#"{{"issues": [{item}", "depends_on": [{many}]}}]}}"#);
        assert_eq!(parse_plan(&text, &r).unwrap_err().len(), MAX_ERRORS);
        // Cortado por el driver en un límite de carácter, debajo del tope: igual llega al tope.
        let prefix = "{\"issues\": [], \"x\": \"";
        let cut = format!(
            "{prefix}{}",
            "a".repeat(MAX_PLAN_TEXT_BYTES - 1 - prefix.len())
        );
        assert_eq!(cut.len(), MAX_PLAN_TEXT_BYTES - 1);
        assert!(parse_plan(&cut, &r).unwrap_err()[0].contains("tope"));
    }

    #[test]
    fn slug_and_body() {
        let issue = PlannedIssue {
            title: "  Bajar el p99 / API ".into(),
            body: "Contexto".into(),
            acceptance: vec!["p99 < 200 ms".into()],
            role: "dev".into(),
            risk: RiskClass::R1,
            depends_on: vec![],
        };
        assert_eq!(issue.slug(), "bajar-el-p99-api");
        assert_eq!(
            issue.issue_body(),
            "Contexto\n\nCriterios de aceptación:\n- p99 < 200 ms"
        );
    }

    #[test]
    fn empty_target_roles_fails_closed() {
        let text = r#"{"issues": [
            {"title": "Tarea", "body": "b", "acceptance": ["pasa"], "role": "dev"}
        ]}"#;
        let err = parse_plan(text, &rules(&[], 10)).unwrap_err();
        assert!(
            err[0].contains("target_roles"),
            "debe fallar cerrado indicando target_roles vacío: {err:?}"
        );
    }

    #[test]
    fn role_outside_target_roles_is_rejected() {
        let allowed = vec!["dev".to_owned()];
        let text = r#"{"issues": [
            {"title": "Tarea SRE", "body": "b", "acceptance": ["pasa"], "role": "sre"}
        ]}"#;
        let err = parse_plan(text, &rules(&allowed, 10)).unwrap_err();
        assert!(
            err[0].contains("\"sre\" no es un rol válido"),
            "debe rechazar un rol fuera de target_roles: {err:?}"
        );
    }
}
