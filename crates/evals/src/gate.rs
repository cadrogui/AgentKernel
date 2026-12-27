//! Informe del gate del MVP (T-29, E9-S3, `docs/status/plan-2026-12-17.md`).
//!
//! Evalúa de forma pura, determinista y completamente offline el resultado de un período de
//! dogfooding (`--dogfood`) frente al baseline (`--baseline`) según la tabla de decisión del plan:
//!
//! - **Go**: costo por issue entregado `<= 50 %` del baseline, tasa de éxito `>=` baseline,
//!   `idle_wakes == 0`, `orphan_containers == 0`.
//! - **Go condicionado**: tasa de éxito `>=` baseline, `idle_wakes == 0`, `orphan_containers == 0`,
//!   y costo en `(50 %, 75 %]` del baseline.
//! - **No-go**: tasa de éxito `<` baseline, o `idle_wakes > 0`, o `orphan_containers > 0`, o
//!   costo `> 75 %` del baseline.
//!
//! Las comparaciones de costo (`50 %` y `75 %`) se hacen en aritmética entera exacta (`u128`):
//! `dogfood * 2 <= baseline` y `dogfood * 4 <= baseline * 3`, evitando errores de coma flotante en
//! los bordes. Cuando hay varios roles (y/o `[total]` en ambos archivos), se evalúa cada ámbito y
//! el veredicto global toma el **peor veredicto** (`No-go` > `Go condicionado` > `Go`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::EvalError;
use crate::baseline::{Baseline, delta_pct};

/// Ruta de salida Markdown por defecto (`ak-evals gate`).
pub const DEFAULT_OUT_PATH: &str = "docs/evals/mvp-gate.md";

/// Versión del esquema JSON de [`GateReport`].
pub const GATE_SCHEMA_VERSION: u32 = 1;

/// Métricas por rol del período de dogfooding (`[roles.<nombre>]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DogfoodRole {
    /// Tokens ponderados por issue entregado (ADR-0010) con la tabla congelada.
    pub weighted_per_delivered: u64,
    /// Entregados / casos, en `[0.0, 1.0]`.
    pub success_rate: f64,
    pub cases: u64,
    pub delivered: u64,
}

/// Métricas agregadas del sistema entero en el período de dogfooding (`[total]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DogfoodTotal {
    /// Tokens ponderados del sistema entero por issue entregado (ADR-0010).
    pub weighted_per_delivered: u64,
    /// Entregados / casos totales, en `[0.0, 1.0]`.
    pub success_rate: f64,
    pub cases: u64,
    pub delivered: u64,
}

/// Entrada TOML del período de dogfooding para `ak-evals gate --dogfood <archivo>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DogfoodInput {
    /// Documento o referencia que describe cómo se recolectó el período de dogfooding.
    pub source: String,
    /// Período o fechas medidas (p. ej. `"2026-12-26..2027-01-09"`).
    pub period: String,
    /// Huella del set de casos con el que se midió (opcional; advierte si difiere del baseline).
    #[serde(default)]
    pub set_sha256: Option<String>,
    /// Huella de la tabla de precios congelada (opcional; advierte si difiere del baseline).
    #[serde(default)]
    pub prices_sha256: Option<String>,
    /// Despertares ociosos totales (`wakes_idle_total`, invariante 2: exige 0).
    pub idle_wakes: u64,
    /// Contenedores huérfanos detectados en el período (exige 0).
    pub orphan_containers: u64,
    /// Notas opcionales sobre el período.
    #[serde(default)]
    pub notes: Option<String>,
    /// Resumen del sistema entero (opcional; si tanto el baseline como el dogfooding lo declaran,
    /// también se evalúa contra la tabla del gate junto con cada rol).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<DogfoodTotal>,
    /// Métricas por rol (`[roles.<nombre>]`). Debe cubrir todos los roles del baseline.
    pub roles: BTreeMap<String, DogfoodRole>,
}

impl DogfoodInput {
    /// Carga y valida un archivo TOML de dogfooding desde disco.
    pub fn load(path: &Path) -> Result<Self, EvalError> {
        let text = std::fs::read_to_string(path).map_err(|e| EvalError::io(path, &e))?;
        Self::parse(path, &text)
    }

    /// Parsea y valida el contenido TOML de un archivo de dogfooding.
    pub fn parse(path: &Path, text: &str) -> Result<Self, EvalError> {
        let input: Self = toml::from_str(text).map_err(|e| EvalError::parse(path, e))?;
        input.validate(path)?;
        Ok(input)
    }

    fn validate(&self, path: &Path) -> Result<(), EvalError> {
        if self.source.trim().is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}: `source` no puede estar vacío",
                path.display()
            )));
        }
        if self.period.trim().is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}: `period` no puede estar vacío",
                path.display()
            )));
        }
        if self.roles.is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}: `[roles]` no puede estar vacío",
                path.display()
            )));
        }
        if let Some(t) = &self.total {
            validate_metrics(
                path,
                "[total]",
                t.weighted_per_delivered,
                t.success_rate,
                t.cases,
                t.delivered,
            )?;
        }
        for (role, r) in &self.roles {
            if role.trim().is_empty() {
                return Err(EvalError::Invalid(format!(
                    "{}: nombre de rol vacío en `[roles]`",
                    path.display()
                )));
            }
            validate_metrics(
                path,
                &format!("rol {role}"),
                r.weighted_per_delivered,
                r.success_rate,
                r.cases,
                r.delivered,
            )?;
        }
        Ok(())
    }
}

fn validate_metrics(
    path: &Path,
    scope: &str,
    weighted_per_delivered: u64,
    success_rate: f64,
    cases: u64,
    delivered: u64,
) -> Result<(), EvalError> {
    if weighted_per_delivered == 0 {
        return Err(EvalError::Invalid(format!(
            "{}: {scope}: `weighted_per_delivered` debe ser > 0",
            path.display()
        )));
    }
    if !success_rate.is_finite() || !(0.0..=1.0).contains(&success_rate) {
        return Err(EvalError::Invalid(format!(
            "{}: {scope}: `success_rate` debe ser finito y estar en [0.0, 1.0]",
            path.display()
        )));
    }
    if cases == 0 {
        return Err(EvalError::Invalid(format!(
            "{}: {scope}: `cases` debe ser > 0",
            path.display()
        )));
    }
    if delivered > cases {
        return Err(EvalError::Invalid(format!(
            "{}: {scope}: `delivered` ({delivered}) no puede superar `cases` ({cases})",
            path.display()
        )));
    }
    Ok(())
}

/// Carga y valida un baseline obligatorio para el gate (a diferencia de `LoadedBaseline::load`,
/// un archivo ausente es error y `[roles]` no puede estar vacío).
pub fn load_required_baseline(path: &Path) -> Result<Baseline, EvalError> {
    let text = std::fs::read_to_string(path).map_err(|e| EvalError::io(path, &e))?;
    let baseline = Baseline::parse(path, &text)?;
    validate_baseline_for_gate(path, &baseline)?;
    Ok(baseline)
}

fn validate_baseline_for_gate(path: &Path, baseline: &Baseline) -> Result<(), EvalError> {
    if baseline.roles.is_empty() {
        return Err(EvalError::Invalid(format!(
            "{}: `[roles]` no puede estar vacío",
            path.display()
        )));
    }
    if let Some(t) = &baseline.total {
        validate_metrics(
            path,
            "[total]",
            t.weighted_per_delivered,
            t.success_rate,
            t.cases,
            t.delivered,
        )?;
    }
    Ok(())
}

/// Veredicto de la tabla de decisión del gate (`docs/status/plan-2026-12-17.md:132-136`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    Go,
    GoCondicionado,
    NoGo,
}

impl GateVerdict {
    /// Etiqueta canónica en español tal como figura en el plan.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Go => "Go",
            Self::GoCondicionado => "Go condicionado",
            Self::NoGo => "No-go",
        }
    }

    /// Acción asociada en la tabla del plan.
    pub const fn action(self) -> &'static str {
        match self {
            Self::Go => "Se sigue con los experimentos y la fase 2 restante.",
            Self::GoCondicionado => {
                "Se encienden las palancas de ahorro de a una (etapa 5) y se vuelve a medir en dos semanas."
            }
            Self::NoGo => "Se arregla la causa antes de construir nada nuevo.",
        }
    }

    const fn severity(self) -> u8 {
        match self {
            Self::Go => 0,
            Self::GoCondicionado => 1,
            Self::NoGo => 2,
        }
    }

    /// Devuelve el peor veredicto entre `self` y `other` (`No-go` > `Go condicionado` > `Go`).
    pub const fn worst(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

/// Evaluación de un ámbito (`[total]` o un rol) contra su par en el baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeEvaluation {
    pub scope: String,
    pub cases: u64,
    pub delivered: u64,
    pub baseline_weighted_per_delivered: u64,
    pub dogfood_weighted_per_delivered: u64,
    /// `dogfood / baseline * 100` (p. ej. `50.0` significa costo igual al 50 % del baseline).
    pub cost_ratio_pct: f64,
    /// `(dogfood - baseline) / baseline * 100` (negativo = ahorro).
    pub cost_delta_pct: f64,
    pub baseline_success_rate: f64,
    pub dogfood_success_rate: f64,
    /// `(dogfood_success_rate - baseline_success_rate) * 100` en puntos porcentuales.
    pub success_delta_pts: f64,
    pub verdict: GateVerdict,
    pub reasons: Vec<String>,
}

/// Rol presente en el dogfooding pero ausente en el baseline (informado con advertencia).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtraRoleSummary {
    pub role: String,
    pub cases: u64,
    pub delivered: u64,
    pub weighted_per_delivered: u64,
    pub success_rate: f64,
}

/// Metadatos del baseline citados en el informe del gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateBaselineMeta {
    pub path: String,
    pub source: String,
    pub measured: Option<String>,
    pub set_sha256: Option<String>,
    pub prices_sha256: Option<String>,
}

/// Metadatos del período de dogfooding citados en el informe del gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateDogfoodMeta {
    pub path: String,
    pub source: String,
    pub period: String,
    pub set_sha256: Option<String>,
    pub prices_sha256: Option<String>,
    pub notes: Option<String>,
}

/// Informe completo y determinista del gate del MVP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateReport {
    pub schema: u32,
    pub verdict: GateVerdict,
    pub verdict_label: String,
    pub action: String,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    pub idle_wakes: u64,
    pub orphan_containers: u64,
    pub baseline: GateBaselineMeta,
    pub dogfood: GateDogfoodMeta,
    pub total: Option<ScopeEvaluation>,
    pub roles: Vec<ScopeEvaluation>,
    pub extra_roles: Vec<ExtraRoleSummary>,
}

/// Evalúa un ámbito individual contra el baseline con aritmética entera exacta para los cortes de
/// costo del 50 % y 75 % (`u128`).
fn evaluate_scope(
    scope: &str,
    baseline_wpd: u64,
    baseline_sr: f64,
    dogfood_wpd: u64,
    dogfood_sr: f64,
    cases: u64,
    delivered: u64,
) -> ScopeEvaluation {
    let d = u128::from(dogfood_wpd);
    let b = u128::from(baseline_wpd);
    let cost_le_50 = d * 2 <= b;
    let cost_le_75 = d * 4 <= b * 3;
    let success_ok = dogfood_sr >= baseline_sr;

    #[allow(clippy::cast_precision_loss)]
    let cost_ratio_pct = (dogfood_wpd as f64 / baseline_wpd as f64) * 100.0;
    #[allow(clippy::cast_precision_loss)]
    let cost_delta_pct = delta_pct(dogfood_wpd as f64, baseline_wpd as f64).unwrap_or(0.0);
    let success_delta_pts = (dogfood_sr - baseline_sr) * 100.0;

    let mut reasons = Vec::new();
    let verdict = if !success_ok || !cost_le_75 {
        if !success_ok {
            reasons.push(format!(
                "{scope}: tasa de éxito {:.2}% menor que el baseline {:.2}% ({:+.2} pts)",
                dogfood_sr * 100.0,
                baseline_sr * 100.0,
                success_delta_pts
            ));
        }
        if !cost_le_75 {
            reasons.push(format!(
                "{scope}: costo por issue entregado {dogfood_wpd} supera el 75% del baseline {baseline_wpd} ({cost_ratio_pct:.2}%)"
            ));
        }
        GateVerdict::NoGo
    } else if !cost_le_50 {
        reasons.push(format!(
            "{scope}: costo por issue entregado {dogfood_wpd} queda entre 50% y 75% del baseline {baseline_wpd} ({cost_ratio_pct:.2}%)"
        ));
        GateVerdict::GoCondicionado
    } else {
        GateVerdict::Go
    };

    ScopeEvaluation {
        scope: scope.to_owned(),
        cases,
        delivered,
        baseline_weighted_per_delivered: baseline_wpd,
        dogfood_weighted_per_delivered: dogfood_wpd,
        cost_ratio_pct,
        cost_delta_pct,
        baseline_success_rate: baseline_sr,
        dogfood_success_rate: dogfood_sr,
        success_delta_pts,
        verdict,
        reasons,
    }
}

/// Evalúa el gate completo sobre un `Baseline` y un `DogfoodInput` ya validados.
pub fn evaluate_gate(
    baseline: &Baseline,
    baseline_path: &Path,
    dogfood: &DogfoodInput,
    dogfood_path: &Path,
) -> Result<GateReport, EvalError> {
    validate_baseline_for_gate(baseline_path, baseline)?;
    dogfood.validate(dogfood_path)?;

    // Todos los roles del baseline deben estar presentes en el dogfooding.
    let missing_roles: Vec<&str> = baseline
        .roles
        .keys()
        .filter(|role| !dogfood.roles.contains_key(*role))
        .map(String::as_str)
        .collect();
    if !missing_roles.is_empty() {
        return Err(EvalError::Invalid(format!(
            "{}: faltan roles presentes en el baseline ({}): {}",
            dogfood_path.display(),
            baseline_path.display(),
            missing_roles.join(", ")
        )));
    }

    let mut warnings = Vec::new();
    check_fingerprint(
        "set_sha256",
        baseline.set_sha256.as_deref(),
        dogfood.set_sha256.as_deref(),
        &mut warnings,
    );
    check_fingerprint(
        "prices_sha256",
        baseline.prices_sha256.as_deref(),
        dogfood.prices_sha256.as_deref(),
        &mut warnings,
    );

    let mut verdict = GateVerdict::Go;
    let mut reasons = Vec::new();

    if dogfood.idle_wakes > 0 {
        verdict = verdict.worst(GateVerdict::NoGo);
        reasons.push(format!(
            "invariante operativo: idle_wakes = {} (exige 0)",
            dogfood.idle_wakes
        ));
    }
    if dogfood.orphan_containers > 0 {
        verdict = verdict.worst(GateVerdict::NoGo);
        reasons.push(format!(
            "invariante operativo: orphan_containers = {} (exige 0)",
            dogfood.orphan_containers
        ));
    }

    let total_eval = match (&baseline.total, &dogfood.total) {
        (Some(bt), Some(dt)) => {
            let eval = evaluate_scope(
                "[total]",
                bt.weighted_per_delivered,
                bt.success_rate,
                dt.weighted_per_delivered,
                dt.success_rate,
                dt.cases,
                dt.delivered,
            );
            verdict = verdict.worst(eval.verdict);
            reasons.extend(eval.reasons.iter().cloned());
            Some(eval)
        }
        (Some(_), None) => {
            warnings.push(
                "el baseline declara [total] pero el dogfooding no; el veredicto se decide sobre los roles"
                    .to_owned(),
            );
            None
        }
        (None, Some(_)) => {
            warnings.push(
                "el dogfooding declara [total] pero el baseline no; el veredicto se decide sobre los roles"
                    .to_owned(),
            );
            None
        }
        (None, None) => None,
    };

    let mut role_evals = Vec::with_capacity(baseline.roles.len());
    for (role, base_role) in &baseline.roles {
        let dog_role = &dogfood.roles[role];
        let eval = evaluate_scope(
            role,
            base_role.weighted_per_delivered,
            base_role.success_rate,
            dog_role.weighted_per_delivered,
            dog_role.success_rate,
            dog_role.cases,
            dog_role.delivered,
        );
        verdict = verdict.worst(eval.verdict);
        reasons.extend(eval.reasons.iter().cloned());
        role_evals.push(eval);
    }

    let mut extra_roles = Vec::new();
    for (role, dog_role) in &dogfood.roles {
        if !baseline.roles.contains_key(role) {
            warnings.push(format!(
                "el baseline no tiene el rol {role}: se informa sin comparación contra baseline"
            ));
            extra_roles.push(ExtraRoleSummary {
                role: role.clone(),
                cases: dog_role.cases,
                delivered: dog_role.delivered,
                weighted_per_delivered: dog_role.weighted_per_delivered,
                success_rate: dog_role.success_rate,
            });
        }
    }

    if reasons.is_empty() {
        reasons.push(
            "todos los ámbitos cumplen costo <= 50% del baseline, tasa de éxito >= baseline, 0 wakes ociosos y 0 contenedores huérfanos"
                .to_owned(),
        );
    }

    Ok(GateReport {
        schema: GATE_SCHEMA_VERSION,
        verdict,
        verdict_label: verdict.label().to_owned(),
        action: verdict.action().to_owned(),
        reasons,
        warnings,
        idle_wakes: dogfood.idle_wakes,
        orphan_containers: dogfood.orphan_containers,
        baseline: GateBaselineMeta {
            path: baseline_path.display().to_string(),
            source: baseline.source.clone(),
            measured: baseline.measured.clone(),
            set_sha256: baseline.set_sha256.clone(),
            prices_sha256: baseline.prices_sha256.clone(),
        },
        dogfood: GateDogfoodMeta {
            path: dogfood_path.display().to_string(),
            source: dogfood.source.clone(),
            period: dogfood.period.clone(),
            set_sha256: dogfood.set_sha256.clone(),
            prices_sha256: dogfood.prices_sha256.clone(),
            notes: dogfood.notes.clone(),
        },
        total: total_eval,
        roles: role_evals,
        extra_roles,
    })
}

fn check_fingerprint(
    field: &str,
    baseline_val: Option<&str>,
    dogfood_val: Option<&str>,
    warnings: &mut Vec<String>,
) {
    match (baseline_val, dogfood_val) {
        (None, None) => warnings.push(format!(
            "ni el baseline ni el dogfooding declaran `{field}`: no se puede confirmar coincidencia"
        )),
        (None, Some(_)) => warnings.push(format!(
            "el baseline no declara `{field}`: no se puede confirmar coincidencia"
        )),
        (Some(_), None) => warnings.push(format!(
            "el dogfooding no declara `{field}`: no se puede confirmar coincidencia"
        )),
        (Some(b), Some(d)) if b != d => warnings.push(format!(
            "`{field}` distinto (baseline={b}, dogfooding={d}): la comparación es orientativa"
        )),
        (Some(_), Some(_)) => {}
    }
}

/// Genera el informe Markdown determinista del gate (`docs/evals/mvp-gate.md`).
pub fn render_gate_markdown(r: &GateReport) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Gate del MVP · Veredicto: {}\n", r.verdict_label);
    let _ = writeln!(
        s,
        "Generado de forma determinista por `ak-evals gate`. No editar a mano.\n"
    );

    let _ = writeln!(s, "## Veredicto\n");
    let _ = writeln!(s, "- **Veredicto:** **{}**", r.verdict_label);
    let _ = writeln!(s, "- **Acción:** {}", r.action);
    let _ = writeln!(s, "- **Motivos:**");
    for reason in &r.reasons {
        let _ = writeln!(s, "  - {reason}");
    }

    let _ = writeln!(s, "\n## Entradas\n");
    let _ = writeln!(
        s,
        "- **Baseline:** `{}` (`{}`{})",
        r.baseline.path,
        r.baseline.source,
        r.baseline
            .measured
            .as_deref()
            .map(|m| format!(", medido {m}"))
            .unwrap_or_default()
    );
    if let Some(sha) = &r.baseline.set_sha256 {
        let _ = writeln!(s, "  - `set_sha256`: `{sha}`");
    }
    if let Some(sha) = &r.baseline.prices_sha256 {
        let _ = writeln!(s, "  - `prices_sha256`: `{sha}`");
    }
    let _ = writeln!(
        s,
        "- **Dogfooding:** `{}` (`{}`, período `{}`)",
        r.dogfood.path, r.dogfood.source, r.dogfood.period
    );
    if let Some(sha) = &r.dogfood.set_sha256 {
        let _ = writeln!(s, "  - `set_sha256`: `{sha}`");
    }
    if let Some(sha) = &r.dogfood.prices_sha256 {
        let _ = writeln!(s, "  - `prices_sha256`: `{sha}`");
    }
    if let Some(notes) = &r.dogfood.notes {
        let _ = writeln!(s, "  - Notas: {notes}");
    }

    let _ = writeln!(s, "\n## Invariantes operativos\n");
    let _ = writeln!(s, "| Invariante | Medido | Requerido | Estado |");
    let _ = writeln!(s, "|---|---:|---:|---|");
    let _ = writeln!(
        s,
        "| `idle_wakes` | {} | 0 | {} |",
        r.idle_wakes,
        if r.idle_wakes == 0 { "OK" } else { "FALLA" }
    );
    let _ = writeln!(
        s,
        "| `orphan_containers` | {} | 0 | {} |",
        r.orphan_containers,
        if r.orphan_containers == 0 {
            "OK"
        } else {
            "FALLA"
        }
    );

    let _ = writeln!(s, "\n## Comparación contra el baseline\n");
    let _ = writeln!(
        s,
        "| Ámbito | Entregados/Casos | Baseline (tok/issue) | Dogfooding (tok/issue) | Ratio costo | Delta costo | Éxito baseline | Éxito dogfooding | Delta éxito | Resultado |"
    );
    let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|");
    for scope in r.total.iter().chain(r.roles.iter()) {
        let _ = writeln!(
            s,
            "| {} | {}/{} | {} | {} | {:.2}% | {:+.2}% | {:.2}% | {:.2}% | {:+.2} pts | {} |",
            scope.scope,
            scope.delivered,
            scope.cases,
            scope.baseline_weighted_per_delivered,
            scope.dogfood_weighted_per_delivered,
            scope.cost_ratio_pct,
            scope.cost_delta_pct,
            scope.baseline_success_rate * 100.0,
            scope.dogfood_success_rate * 100.0,
            scope.success_delta_pts,
            scope.verdict.label()
        );
    }
    for extra in &r.extra_roles {
        let _ = writeln!(
            s,
            "| {} | {}/{} | — | {} | — | — | — | {:.2}% | — | Sin baseline |",
            extra.role,
            extra.delivered,
            extra.cases,
            extra.weighted_per_delivered,
            extra.success_rate * 100.0
        );
    }

    let _ = writeln!(s, "\n## Regla de decisión\n");
    let _ = writeln!(
        s,
        "- **Go:** costo por issue entregado `<= 50 %` del baseline, tasa de éxito `>=` baseline, `idle_wakes == 0`, `orphan_containers == 0`."
    );
    let _ = writeln!(
        s,
        "- **Go condicionado:** tasa de éxito `>=` baseline, `idle_wakes == 0`, `orphan_containers == 0`, y costo en `(50 %, 75 %]` del baseline."
    );
    let _ = writeln!(
        s,
        "- **No-go:** tasa de éxito `<` baseline, o `idle_wakes > 0`, o `orphan_containers > 0`, o costo `> 75 %` del baseline."
    );
    let _ = writeln!(
        s,
        "- Con múltiples ámbitos (`[total]` y/o varios roles), el veredicto global es el peor entre todos los ámbitos evaluados y los invariantes operativos."
    );

    if !r.warnings.is_empty() {
        let _ = writeln!(s, "\n## Advertencias\n");
        for w in &r.warnings {
            let _ = writeln!(s, "- {w}");
        }
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::RoleBaseline;

    fn sample_baseline() -> Baseline {
        Baseline {
            source: "docs/evals/baseline.md".to_owned(),
            measured: Some("2026-12-19..2026-12-26".to_owned()),
            set_sha256: Some("aaa111".to_owned()),
            prices_sha256: Some("bbb222".to_owned()),
            total: None,
            roles: BTreeMap::from([(
                "dev".to_owned(),
                RoleBaseline {
                    weighted_per_delivered: 100_000,
                    success_rate: 0.75,
                    cases: Some(20),
                },
            )]),
        }
    }

    fn sample_dogfood(wpd: u64, sr: f64, idle_wakes: u64, orphans: u64) -> DogfoodInput {
        DogfoodInput {
            source: "docs/evals/dogfooding.md".to_owned(),
            period: "2026-12-26..2027-01-09".to_owned(),
            set_sha256: Some("aaa111".to_owned()),
            prices_sha256: Some("bbb222".to_owned()),
            idle_wakes,
            orphan_containers: orphans,
            notes: None,
            total: None,
            roles: BTreeMap::from([(
                "dev".to_owned(),
                DogfoodRole {
                    weighted_per_delivered: wpd,
                    success_rate: sr,
                    cases: 20,
                    delivered: 15,
                },
            )]),
        }
    }

    #[test]
    fn exact_cost_boundaries_use_integer_arithmetic() {
        let base = sample_baseline();
        let bp = Path::new("baseline.toml");
        let dp = Path::new("dogfood.toml");

        // 50.00% exact -> Go
        let r = evaluate_gate(&base, bp, &sample_dogfood(50_000, 0.75, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::Go);
        assert!(r.warnings.is_empty());

        // 50.001% (1 token above 50%) -> Go condicionado
        let r = evaluate_gate(&base, bp, &sample_dogfood(50_001, 0.75, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        // 75.00% exact -> Go condicionado
        let r = evaluate_gate(&base, bp, &sample_dogfood(75_000, 0.75, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        // 75.001% (1 token above 75%) -> No-go
        let r = evaluate_gate(&base, bp, &sample_dogfood(75_001, 0.75, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
    }

    #[test]
    fn invariants_and_success_rate_force_no_go_even_with_low_cost() {
        let base = sample_baseline();
        let bp = Path::new("baseline.toml");
        let dp = Path::new("dogfood.toml");

        let r = evaluate_gate(&base, bp, &sample_dogfood(20_000, 0.75, 1, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
        assert!(r.reasons.iter().any(|m| m.contains("idle_wakes")));

        let r = evaluate_gate(&base, bp, &sample_dogfood(20_000, 0.75, 0, 1), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
        assert!(r.reasons.iter().any(|m| m.contains("orphan_containers")));

        let r = evaluate_gate(&base, bp, &sample_dogfood(20_000, 0.7499, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
        assert!(r.reasons.iter().any(|m| m.contains("tasa de éxito")));
    }

    #[test]
    fn multi_role_takes_worst_verdict() {
        let mut base = sample_baseline();
        base.roles.insert(
            "qa".to_owned(),
            RoleBaseline {
                weighted_per_delivered: 80_000,
                success_rate: 0.80,
                cases: Some(10),
            },
        );
        let mut dog = sample_dogfood(40_000, 0.80, 0, 0);
        dog.roles.insert(
            "qa".to_owned(),
            DogfoodRole {
                weighted_per_delivered: 50_000, // 62.5% -> Go condicionado
                success_rate: 0.80,
                cases: 10,
                delivered: 8,
            },
        );
        let r = evaluate_gate(&base, Path::new("b.toml"), &dog, Path::new("d.toml")).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);
    }

    #[test]
    fn rejects_invalid_dogfood_inputs() {
        let p = Path::new("d.toml");
        let base_toml = r#"
source = "dogfood"
period = "2026-12-26..2027-01-09"
idle_wakes = 0
orphan_containers = 0

[roles.dev]
weighted_per_delivered = 50000
success_rate = 0.75
cases = 20
delivered = 15
"#;
        assert!(DogfoodInput::parse(p, base_toml).is_ok());

        // Unknown field
        assert!(DogfoodInput::parse(p, &format!("{base_toml}\nextra_key = 1\n")).is_err());
        // weighted_per_delivered == 0
        assert!(DogfoodInput::parse(p, &base_toml.replace("50000", "0")).is_err());
        // success_rate out of range
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "1.01")).is_err());
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "-0.1")).is_err());
        // NaN / Inf
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "nan")).is_err());
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "inf")).is_err());
        // delivered > cases
        assert!(
            DogfoodInput::parse(p, &base_toml.replace("delivered = 15", "delivered = 21")).is_err()
        );
        // cases == 0
        assert!(
            DogfoodInput::parse(
                p,
                &base_toml
                    .replace("cases = 20", "cases = 0")
                    .replace("delivered = 15", "delivered = 0")
            )
            .is_err()
        );
    }
}
