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
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::EvalError;
use crate::baseline::{Baseline, delta_pct};
use crate::raw::is_role_slug;

/// Ruta de salida Markdown por defecto (`ak-evals gate`).
pub const DEFAULT_OUT_PATH: &str = "docs/evals/mvp-gate.md";

/// Versión del esquema JSON de [`GateReport`].
pub const GATE_SCHEMA_VERSION: u32 = 1;

/// Tolerancia máxima permitida entre `success_rate` declarado y `delivered / cases`.
const SUCCESS_RATE_TOLERANCE: f64 = 1e-4;

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Métricas por rol del período de dogfooding (`[roles.<nombre>]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DogfoodRole {
    /// Tokens ponderados por issue entregado (ADR-0010) con la tabla congelada.
    /// Debe omitirse (`None`) si y solo si `delivered == 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_per_delivered: Option<u64>,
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
    /// Debe omitirse (`None`) si y solo si `delivered == 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weighted_per_delivered: Option<u64>,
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
        validate_single_line(path, "source", &self.source)?;
        validate_single_line(path, "period", &self.period)?;
        validate_optional_single_line(path, "set_sha256", self.set_sha256.as_deref())?;
        validate_optional_single_line(path, "prices_sha256", self.prices_sha256.as_deref())?;
        if self.roles.is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}: `[roles]` no puede estar vacío",
                path.display()
            )));
        }
        if let Some(t) = &self.total {
            validate_dogfood_metrics(
                path,
                "[total]",
                t.weighted_per_delivered,
                t.success_rate,
                t.cases,
                t.delivered,
            )?;
        }
        for (role, r) in &self.roles {
            validate_role_name(path, role)?;
            validate_dogfood_metrics(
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

fn validate_single_line(path: &Path, field: &str, value: &str) -> Result<(), EvalError> {
    if value.trim().is_empty() {
        return Err(EvalError::Invalid(format!(
            "{}: `{field}` no puede estar vacío",
            path.display()
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(EvalError::Invalid(format!(
            "{}: `{field}` no puede contener saltos de línea ni caracteres de control",
            path.display()
        )));
    }
    Ok(())
}

fn validate_optional_single_line(
    path: &Path,
    field: &str,
    value: Option<&str>,
) -> Result<(), EvalError> {
    if let Some(v) = value {
        validate_single_line(path, field, v)?;
    }
    Ok(())
}

fn validate_role_name(path: &Path, role: &str) -> Result<(), EvalError> {
    if !is_role_slug(role) {
        return Err(EvalError::Invalid(format!(
            "{}: nombre de rol inválido {role:?} en `[roles]` (solo [a-z0-9-], 1..=64 caracteres)",
            path.display()
        )));
    }
    Ok(())
}

fn validate_dogfood_metrics(
    path: &Path,
    scope: &str,
    weighted_per_delivered: Option<u64>,
    success_rate: f64,
    cases: u64,
    delivered: u64,
) -> Result<(), EvalError> {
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
    #[allow(clippy::cast_precision_loss)]
    let expected_sr = delivered as f64 / cases as f64;
    if (expected_sr - success_rate).abs() > SUCCESS_RATE_TOLERANCE {
        return Err(EvalError::Invalid(format!(
            "{}: {scope}: `success_rate` ({success_rate}) no es coherente con `delivered/cases` ({delivered}/{cases} = {expected_sr:.6})",
            path.display()
        )));
    }
    match (delivered, weighted_per_delivered) {
        (0, None) => Ok(()),
        (0, Some(_)) => Err(EvalError::Invalid(format!(
            "{}: {scope}: cuando `delivered == 0`, `weighted_per_delivered` debe omitirse",
            path.display()
        ))),
        (_, None) => Err(EvalError::Invalid(format!(
            "{}: {scope}: cuando `delivered > 0`, `weighted_per_delivered` es obligatorio",
            path.display()
        ))),
        (_, Some(0)) => Err(EvalError::Invalid(format!(
            "{}: {scope}: `weighted_per_delivered` debe ser > 0",
            path.display()
        ))),
        (_, Some(_)) => Ok(()),
    }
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
    validate_single_line(path, "source", &baseline.source)?;
    validate_optional_single_line(path, "measured", baseline.measured.as_deref())?;
    validate_optional_single_line(path, "set_sha256", baseline.set_sha256.as_deref())?;
    validate_optional_single_line(path, "prices_sha256", baseline.prices_sha256.as_deref())?;
    if baseline.roles.is_empty() {
        return Err(EvalError::Invalid(format!(
            "{}: `[roles]` no puede estar vacío",
            path.display()
        )));
    }
    for (role, r) in &baseline.roles {
        validate_role_name(path, role)?;
        if r.weighted_per_delivered == 0 {
            return Err(EvalError::Invalid(format!(
                "{}: rol {role}: `weighted_per_delivered` debe ser > 0",
                path.display()
            )));
        }
        if !(r.success_rate.is_finite() && r.success_rate > 0.0 && r.success_rate <= 1.0) {
            return Err(EvalError::Invalid(format!(
                "{}: rol {role}: `success_rate` del baseline debe ser finito y estar en (0.0, 1.0]",
                path.display()
            )));
        }
        if r.cases == Some(0) {
            return Err(EvalError::Invalid(format!(
                "{}: rol {role}: `cases` no puede ser 0",
                path.display()
            )));
        }
    }
    if let Some(t) = &baseline.total {
        if t.weighted_per_delivered == 0 {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `weighted_per_delivered` debe ser > 0",
                path.display()
            )));
        }
        if t.cases == 0 {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `cases` debe ser > 0",
                path.display()
            )));
        }
        if t.delivered == 0 {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `delivered` del baseline debe ser > 0",
                path.display()
            )));
        }
        if t.delivered > t.cases {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `delivered` ({}) no puede superar `cases` ({})",
                path.display(),
                t.delivered,
                t.cases
            )));
        }
        if !(t.success_rate.is_finite() && t.success_rate > 0.0 && t.success_rate <= 1.0) {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `success_rate` del baseline debe ser finito y estar en (0.0, 1.0]",
                path.display()
            )));
        }
        #[allow(clippy::cast_precision_loss)]
        let expected_sr = t.delivered as f64 / t.cases as f64;
        if (expected_sr - t.success_rate).abs() > SUCCESS_RATE_TOLERANCE {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: `success_rate` ({}) no es coherente con `delivered/cases` ({}/{} = {expected_sr:.6})",
                path.display(),
                t.success_rate,
                t.delivered,
                t.cases
            )));
        }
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
    /// `None` cuando `delivered == 0` (no hay entregas para dividir el costo).
    pub dogfood_weighted_per_delivered: Option<u64>,
    /// `dogfood / baseline * 100` (p. ej. `50.0` significa costo igual al 50 % del baseline).
    /// `None` cuando `delivered == 0`.
    pub cost_ratio_pct: Option<f64>,
    /// `(dogfood - baseline) / baseline * 100` (negativo = ahorro). `None` cuando `delivered == 0`.
    pub cost_delta_pct: Option<f64>,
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
    pub weighted_per_delivered: Option<u64>,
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
    dogfood_wpd: Option<u64>,
    cases: u64,
    delivered: u64,
) -> ScopeEvaluation {
    let baseline_sr = normalize_zero(baseline_sr);
    #[allow(clippy::cast_precision_loss)]
    let dogfood_sr = normalize_zero(delivered as f64 / cases as f64);
    let success_delta_pts = normalize_zero((dogfood_sr - baseline_sr) * 100.0);
    let success_ok = dogfood_sr >= baseline_sr;

    let mut reasons = Vec::new();

    if delivered == 0 {
        reasons.push(format!(
            "{scope}: 0/{cases} entregados (sin issues entregados; costo por issue entregado no evaluable)"
        ));
        if !success_ok {
            reasons.push(format!(
                "{scope}: tasa de éxito {:.2}% menor que el baseline {:.2}% ({:+.2} pts)",
                dogfood_sr * 100.0,
                baseline_sr * 100.0,
                success_delta_pts
            ));
        }
        return ScopeEvaluation {
            scope: scope.to_owned(),
            cases,
            delivered,
            baseline_weighted_per_delivered: baseline_wpd,
            dogfood_weighted_per_delivered: None,
            cost_ratio_pct: None,
            cost_delta_pct: None,
            baseline_success_rate: baseline_sr,
            dogfood_success_rate: dogfood_sr,
            success_delta_pts,
            verdict: GateVerdict::NoGo,
            reasons,
        };
    }

    let wpd = dogfood_wpd.unwrap_or(0);
    let d = u128::from(wpd);
    let b = u128::from(baseline_wpd);
    let cost_le_50 = d * 2 <= b;
    let cost_le_75 = d * 4 <= b * 3;

    #[allow(clippy::cast_precision_loss)]
    let cost_ratio_pct = normalize_zero((wpd as f64 / baseline_wpd as f64) * 100.0);
    #[allow(clippy::cast_precision_loss)]
    let cost_delta_pct = normalize_zero(delta_pct(wpd as f64, baseline_wpd as f64).unwrap_or(0.0));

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
                "{scope}: costo por issue entregado {wpd} supera el 75% del baseline {baseline_wpd} ({cost_ratio_pct:.2}%)"
            ));
        }
        GateVerdict::NoGo
    } else if !cost_le_50 {
        reasons.push(format!(
            "{scope}: costo por issue entregado {wpd} queda entre 50% y 75% del baseline {baseline_wpd} ({cost_ratio_pct:.2}%)"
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
        dogfood_weighted_per_delivered: Some(wpd),
        cost_ratio_pct: Some(cost_ratio_pct),
        cost_delta_pct: Some(cost_delta_pct),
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
            #[allow(clippy::cast_precision_loss)]
            let canonical_sr = normalize_zero(dog_role.delivered as f64 / dog_role.cases as f64);
            extra_roles.push(ExtraRoleSummary {
                role: role.clone(),
                cases: dog_role.cases,
                delivered: dog_role.delivered,
                weighted_per_delivered: dog_role.weighted_per_delivered,
                success_rate: canonical_sr,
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
            path: display_path(baseline_path),
            source: baseline.source.clone(),
            measured: baseline.measured.clone(),
            set_sha256: baseline.set_sha256.clone(),
            prices_sha256: baseline.prices_sha256.clone(),
        },
        dogfood: GateDogfoodMeta {
            path: display_path(dogfood_path),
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

/// Comprueba si dos rutas apuntan al mismo archivo, normalizando `.`/`..` y resolviendo enlaces
/// simbólicos del prefijo existente aunque el archivo todavía no exista.
pub fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    normalize_path_for_comparison(a) == normalize_path_for_comparison(b)
}

fn normalize_path_for_comparison(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let lex = clean_lexical_path(&abs);
    if let Ok(canon) = std::fs::canonicalize(&lex) {
        return canon;
    }
    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = lex.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            suffix.push(name.to_os_string());
        } else {
            break;
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    let mut base = std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    base
}

fn clean_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn display_path(path: &Path) -> String {
    if path.is_absolute()
        && let Ok(cwd) = std::env::current_dir()
    {
        if let Ok(rel) = path.strip_prefix(&cwd) {
            return rel.display().to_string();
        }
        if let (Ok(canon_cwd), Ok(canon_path)) =
            (std::fs::canonicalize(&cwd), std::fs::canonicalize(path))
            && let Ok(rel) = canon_path.strip_prefix(&canon_cwd)
        {
            return rel.display().to_string();
        }
    }
    path.display().to_string()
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
            "`{field}` distinto (baseline={}, dogfooding={}): la comparación es orientativa",
            md_inline_text(b),
            md_inline_text(d)
        )),
        (Some(_), Some(_)) => {}
    }
}

/// Colapsa saltos de línea y caracteres de control a espacios simples para evitar inyección de
/// encabezados o rotura de listas/tablas en Markdown.
fn collapse_control_and_newlines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch.is_control() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = ch == ' ';
        }
    }
    out.trim().to_owned()
}

/// Formatea un valor como código en línea CommonMark seguro frente a backticks, pipes y controles.
fn md_code_span(text: &str) -> String {
    let clean = collapse_control_and_newlines(text).replace('|', "\\|");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in clean.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if clean.starts_with('`') || clean.ends_with('`') {
        format!("{fence} {clean} {fence}")
    } else {
        format!("{fence}{clean}{fence}")
    }
}

/// Sanea texto plano interpolado en listas o celdas Markdown (escapa `|`, backticks y controles).
fn md_inline_text(text: &str) -> String {
    let clean = collapse_control_and_newlines(text);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '`' => out.push_str("\\`"),
            other => out.push(other),
        }
    }
    out
}

/// Genera el informe Markdown determinista del gate (`docs/evals/mvp-gate.md`).
pub fn render_gate_markdown(r: &GateReport) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Gate del MVP · Veredicto: {}\n",
        md_inline_text(&r.verdict_label)
    );
    let _ = writeln!(
        s,
        "Generado de forma determinista por `ak-evals gate`. No editar a mano.\n"
    );

    let _ = writeln!(s, "## Veredicto\n");
    let _ = writeln!(
        s,
        "- **Veredicto:** **{}**",
        md_inline_text(&r.verdict_label)
    );
    let _ = writeln!(s, "- **Acción:** {}", md_inline_text(&r.action));
    let _ = writeln!(s, "- **Motivos:**");
    for reason in &r.reasons {
        let _ = writeln!(s, "  - {}", collapse_control_and_newlines(reason));
    }

    let _ = writeln!(s, "\n## Entradas\n");
    let _ = writeln!(
        s,
        "- **Baseline:** {} ({}{})",
        md_code_span(&r.baseline.path),
        md_code_span(&r.baseline.source),
        r.baseline
            .measured
            .as_deref()
            .map(|m| format!(", medido {}", md_inline_text(m)))
            .unwrap_or_default()
    );
    if let Some(sha) = &r.baseline.set_sha256 {
        let _ = writeln!(s, "  - `set_sha256`: {}", md_code_span(sha));
    }
    if let Some(sha) = &r.baseline.prices_sha256 {
        let _ = writeln!(s, "  - `prices_sha256`: {}", md_code_span(sha));
    }
    let _ = writeln!(
        s,
        "- **Dogfooding:** {} ({}, período {})",
        md_code_span(&r.dogfood.path),
        md_code_span(&r.dogfood.source),
        md_code_span(&r.dogfood.period)
    );
    if let Some(sha) = &r.dogfood.set_sha256 {
        let _ = writeln!(s, "  - `set_sha256`: {}", md_code_span(sha));
    }
    if let Some(sha) = &r.dogfood.prices_sha256 {
        let _ = writeln!(s, "  - `prices_sha256`: {}", md_code_span(sha));
    }
    if let Some(notes) = &r.dogfood.notes {
        let _ = writeln!(s, "  - Notas: {}", md_inline_text(notes));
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
        let dogfood_wpd = scope
            .dogfood_weighted_per_delivered
            .map_or_else(|| "—".to_owned(), |v| v.to_string());
        let cost_ratio = scope
            .cost_ratio_pct
            .map_or_else(|| "—".to_owned(), |v| format!("{:.2}%", normalize_zero(v)));
        let cost_delta = scope
            .cost_delta_pct
            .map_or_else(|| "—".to_owned(), |v| format!("{:+.2}%", normalize_zero(v)));
        let _ = writeln!(
            s,
            "| {} | {}/{} | {} | {} | {} | {} | {:.2}% | {:.2}% | {:+.2} pts | {} |",
            md_inline_text(&scope.scope),
            scope.delivered,
            scope.cases,
            scope.baseline_weighted_per_delivered,
            dogfood_wpd,
            cost_ratio,
            cost_delta,
            normalize_zero(scope.baseline_success_rate * 100.0),
            normalize_zero(scope.dogfood_success_rate * 100.0),
            normalize_zero(scope.success_delta_pts),
            scope.verdict.label()
        );
    }
    for extra in &r.extra_roles {
        let extra_wpd = extra
            .weighted_per_delivered
            .map_or_else(|| "—".to_owned(), |v| v.to_string());
        let _ = writeln!(
            s,
            "| {} | {}/{} | — | {} | — | — | — | {:.2}% | — | Sin baseline |",
            md_inline_text(&extra.role),
            extra.delivered,
            extra.cases,
            extra_wpd,
            normalize_zero(extra.success_rate * 100.0)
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
        "- **No-go:** tasa de éxito `<` baseline, o `idle_wakes > 0`, o `orphan_containers > 0`, o costo `> 75 %` del baseline, o `0` issues entregados."
    );
    let _ = writeln!(
        s,
        "- Con múltiples ámbitos (`[total]` y/o varios roles), el veredicto global es el peor entre todos los ámbitos evaluados y los invariantes operativos."
    );

    if !r.warnings.is_empty() {
        let _ = writeln!(s, "\n## Advertencias\n");
        for w in &r.warnings {
            let _ = writeln!(s, "- {}", collapse_control_and_newlines(w));
        }
    }

    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{RoleBaseline, TotalBaseline};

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

    fn dogfood_role(wpd: Option<u64>, cases: u64, delivered: u64) -> DogfoodRole {
        #[allow(clippy::cast_precision_loss)]
        let sr = delivered as f64 / cases as f64;
        DogfoodRole {
            weighted_per_delivered: wpd,
            success_rate: sr,
            cases,
            delivered,
        }
    }

    fn sample_dogfood(
        wpd: Option<u64>,
        cases: u64,
        delivered: u64,
        idle_wakes: u64,
        orphans: u64,
    ) -> DogfoodInput {
        DogfoodInput {
            source: "docs/evals/dogfooding.md".to_owned(),
            period: "2026-12-26..2027-01-09".to_owned(),
            set_sha256: Some("aaa111".to_owned()),
            prices_sha256: Some("bbb222".to_owned()),
            idle_wakes,
            orphan_containers: orphans,
            notes: None,
            total: None,
            roles: BTreeMap::from([("dev".to_owned(), dogfood_role(wpd, cases, delivered))]),
        }
    }

    #[test]
    fn exact_cost_boundaries_use_integer_arithmetic() {
        let base = sample_baseline();
        let bp = Path::new("baseline.toml");
        let dp = Path::new("dogfood.toml");

        // 50.00% exact -> Go
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(50_000), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::Go);
        assert!(r.warnings.is_empty());

        // 50.001% (1 token above 50%) -> Go condicionado
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(50_001), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        // 75.00% exact -> Go condicionado
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(75_000), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        // 75.001% (1 token above 75%) -> No-go
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(75_001), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
    }

    #[test]
    fn large_and_odd_u64_boundaries_use_exact_u128() {
        let bp = Path::new("baseline.toml");
        let dp = Path::new("dogfood.toml");

        // u64::MAX - 2 = 18_446_744_073_709_551_613 (odd, > u64::MAX / 4, mod 4 == 1)
        let big_base_wpd = u64::MAX - 2;
        let mut base = sample_baseline();
        base.roles.get_mut("dev").unwrap().weighted_per_delivered = big_base_wpd;

        let half_floor = big_base_wpd / 2; // 9_223_372_036_854_775_806 (d*2 <= b)
        let three_quarters_floor = u64::try_from(u128::from(big_base_wpd) * 3 / 4).unwrap(); // 13_835_058_055_282_163_709

        let r = evaluate_gate(
            &base,
            bp,
            &sample_dogfood(Some(half_floor), 20, 15, 0, 0),
            dp,
        )
        .unwrap();
        assert_eq!(r.verdict, GateVerdict::Go);

        let r = evaluate_gate(
            &base,
            bp,
            &sample_dogfood(Some(half_floor + 1), 20, 15, 0, 0),
            dp,
        )
        .unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        let r = evaluate_gate(
            &base,
            bp,
            &sample_dogfood(Some(three_quarters_floor), 20, 15, 0, 0),
            dp,
        )
        .unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        let r = evaluate_gate(
            &base,
            bp,
            &sample_dogfood(Some(three_quarters_floor + 1), 20, 15, 0, 0),
            dp,
        )
        .unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);

        // Odd baseline not divisible by 4: 103 * 3 / 4 = 77.25 -> 77 <= 75%, 78 > 75%
        // (truncated `(103 / 4) * 3 = 75` would wrongly reject 77).
        base.roles.get_mut("dev").unwrap().weighted_per_delivered = 103;
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(51), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::Go);
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(52), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(77), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);
        let r = evaluate_gate(&base, bp, &sample_dogfood(Some(78), 20, 15, 0, 0), dp).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
    }

    #[test]
    fn invariants_and_success_rate_force_no_go_even_with_low_or_conditional_cost() {
        let base = sample_baseline();
        let bp = Path::new("baseline.toml");
        let dp = Path::new("dogfood.toml");

        for wpd in [20_000u64, 60_000u64] {
            let r = evaluate_gate(&base, bp, &sample_dogfood(Some(wpd), 20, 15, 1, 0), dp).unwrap();
            assert_eq!(r.verdict, GateVerdict::NoGo);
            assert!(r.reasons.iter().any(|m| m.contains("idle_wakes")));

            let r = evaluate_gate(&base, bp, &sample_dogfood(Some(wpd), 20, 15, 0, 1), dp).unwrap();
            assert_eq!(r.verdict, GateVerdict::NoGo);
            assert!(r.reasons.iter().any(|m| m.contains("orphan_containers")));
        }

        let r = evaluate_gate(
            &base,
            bp,
            &sample_dogfood(Some(20_000), 10_000, 7_499, 0, 0),
            dp,
        )
        .unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
        assert!(r.reasons.iter().any(|m| m.contains("tasa de éxito")));
    }

    #[test]
    fn multi_role_severity_orders_no_go_above_go_condicionado_in_both_orders() {
        let mut base = sample_baseline();
        base.roles.insert(
            "qa".to_owned(),
            RoleBaseline {
                weighted_per_delivered: 80_000,
                success_rate: 0.80,
                cases: Some(10),
            },
        );

        // Order 1: dev = GoCondicionado (60%), qa = NoGo (90%)
        let mut dog1 = sample_dogfood(Some(60_000), 20, 15, 0, 0);
        dog1.roles
            .insert("qa".to_owned(), dogfood_role(Some(72_000), 10, 8));
        let r1 = evaluate_gate(&base, Path::new("b.toml"), &dog1, Path::new("d.toml")).unwrap();
        assert_eq!(r1.verdict, GateVerdict::NoGo);

        // Order 2: dev = NoGo (90%), qa = GoCondicionado (62.5%)
        let mut dog2 = sample_dogfood(Some(90_000), 20, 15, 0, 0);
        dog2.roles
            .insert("qa".to_owned(), dogfood_role(Some(50_000), 10, 8));
        let r2 = evaluate_gate(&base, Path::new("b.toml"), &dog2, Path::new("d.toml")).unwrap();
        assert_eq!(r2.verdict, GateVerdict::NoGo);

        // Go + GoCondicionado -> GoCondicionado
        let mut dog3 = sample_dogfood(Some(40_000), 20, 16, 0, 0);
        dog3.roles
            .insert("qa".to_owned(), dogfood_role(Some(50_000), 10, 8));
        let r3 = evaluate_gate(&base, Path::new("b.toml"), &dog3, Path::new("d.toml")).unwrap();
        assert_eq!(r3.verdict, GateVerdict::GoCondicionado);
    }

    #[test]
    fn total_scope_participates_in_global_verdict() {
        let mut base = sample_baseline();
        base.total = Some(TotalBaseline {
            weighted_per_delivered: 100_000,
            success_rate: 0.75,
            cases: 20,
            delivered: 15,
            total_weighted: 1_500_000,
            idle_wakes: 0,
            idle_weighted: 0,
        });

        // dev = Go (40%), [total] = GoCondicionado (60%) -> GoCondicionado
        let mut dog_cond = sample_dogfood(Some(40_000), 20, 15, 0, 0);
        dog_cond.total = Some(DogfoodTotal {
            weighted_per_delivered: Some(60_000),
            success_rate: 0.75,
            cases: 20,
            delivered: 15,
        });
        let r = evaluate_gate(&base, Path::new("b.toml"), &dog_cond, Path::new("d.toml")).unwrap();
        assert_eq!(r.verdict, GateVerdict::GoCondicionado);

        // dev = Go (40%), [total] = NoGo (85%) -> NoGo
        let mut dog_nogo = sample_dogfood(Some(40_000), 20, 15, 0, 0);
        dog_nogo.total = Some(DogfoodTotal {
            weighted_per_delivered: Some(85_000),
            success_rate: 0.75,
            cases: 20,
            delivered: 15,
        });
        let r = evaluate_gate(&base, Path::new("b.toml"), &dog_nogo, Path::new("d.toml")).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
    }

    #[test]
    fn zero_delivered_evaluates_to_no_go_and_normalizes_negative_zero() {
        let base = sample_baseline();
        let mut dog = sample_dogfood(None, 4, 0, 0, 0);
        dog.roles.get_mut("dev").unwrap().success_rate = -0.0;

        let r = evaluate_gate(&base, Path::new("b.toml"), &dog, Path::new("d.toml")).unwrap();
        assert_eq!(r.verdict, GateVerdict::NoGo);
        assert_eq!(r.roles[0].dogfood_weighted_per_delivered, None);
        assert_eq!(r.roles[0].cost_ratio_pct, None);
        assert_eq!(r.roles[0].cost_delta_pct, None);
        assert!(r.roles[0].dogfood_success_rate.is_sign_positive());
        assert!(r.reasons.iter().any(|m| m.contains("0/4 entregados")));

        let md = render_gate_markdown(&r);
        assert!(
            md.contains("| dev | 0/4 | 100000 | — | — | — | 75.00% | 0.00% | -75.00 pts | No-go |")
        );
        assert!(!md.contains("-0.00%"));
    }

    #[test]
    fn fingerprints_none_and_extra_roles_emit_warnings() {
        let mut base = sample_baseline();
        base.set_sha256 = None;
        base.prices_sha256 = None;

        let mut dog = sample_dogfood(Some(40_000), 20, 16, 0, 0);
        dog.set_sha256 = None;
        dog.prices_sha256 = None;
        dog.roles
            .insert("ops-team".to_owned(), dogfood_role(None, 5, 0));

        let r = evaluate_gate(&base, Path::new("b.toml"), &dog, Path::new("d.toml")).unwrap();
        assert_eq!(r.verdict, GateVerdict::Go);
        assert!(r.warnings.iter().any(|w| w.contains("set_sha256")));
        assert!(r.warnings.iter().any(|w| w.contains("prices_sha256")));
        assert!(r.warnings.iter().any(|w| w.contains("ops-team")));
        assert_eq!(r.extra_roles.len(), 1);
        assert_eq!(r.extra_roles[0].weighted_per_delivered, None);

        let md = render_gate_markdown(&r);
        assert!(md.contains("| ops-team | 0/5 | — | — | — | — | — | 0.00% | — | Sin baseline |"));
    }

    #[test]
    fn markdown_sanitizes_pipes_backticks_and_newlines() {
        let base = sample_baseline();
        let mut dog = sample_dogfood(Some(40_000), 20, 15, 0, 0);
        dog.source = "doc|with`backticks".to_owned();
        dog.period = "p`1|2".to_owned();
        dog.notes = Some("ok | col\n# injected\n`code`".to_owned());

        let r = evaluate_gate(&base, Path::new("b.toml"), &dog, Path::new("d.toml")).unwrap();
        let md = render_gate_markdown(&r);
        assert!(
            !md.lines().any(|line| line.starts_with("# injected")),
            "se inyectó un encabezado en Markdown:\n{md}"
        );
        assert!(md.contains("Notas: ok \\| col # injected \\`code\\`"));
        assert!(md.contains("``doc\\|with`backticks``"));
        assert!(md.contains("``p`1\\|2``"));
    }

    #[test]
    fn rejects_invalid_dogfood_and_baseline_inputs() {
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
        // weighted_per_delivered == 0 when delivered > 0
        assert!(DogfoodInput::parse(p, &base_toml.replace("50000", "0")).is_err());
        // weighted_per_delivered omitted when delivered > 0
        assert!(
            DogfoodInput::parse(
                p,
                &base_toml.replace("weighted_per_delivered = 50000\n", "")
            )
            .is_err()
        );
        // delivered == 0 with weighted_per_delivered present (0 or > 0)
        let zero_del_with_wpd = base_toml
            .replace("delivered = 15", "delivered = 0")
            .replace("success_rate = 0.75", "success_rate = 0.0");
        assert!(DogfoodInput::parse(p, &zero_del_with_wpd).is_err());
        assert!(DogfoodInput::parse(p, &zero_del_with_wpd.replace("50000", "0")).is_err());
        // delivered == 0 without weighted_per_delivered -> OK
        assert!(
            DogfoodInput::parse(
                p,
                &zero_del_with_wpd.replace("weighted_per_delivered = 50000\n", "")
            )
            .is_ok()
        );
        // Incoherent delivered/cases vs success_rate
        assert!(
            DogfoodInput::parse(
                p,
                &base_toml
                    .replace("cases = 20", "cases = 4")
                    .replace("delivered = 15", "delivered = 0")
                    .replace("success_rate = 0.75", "success_rate = 0.80")
            )
            .is_err()
        );
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "0.80")).is_err());
        // success_rate out of range / NaN / Inf
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "1.01")).is_err());
        assert!(DogfoodInput::parse(p, &base_toml.replace("0.75", "-0.1")).is_err());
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
                    .replace("success_rate = 0.75", "success_rate = 0.0")
            )
            .is_err()
        );
        // Invalid role slugs (B2)
        assert!(
            DogfoodInput::parse(p, &base_toml.replace("[roles.dev]", "[roles.\"bad|role\"]"))
                .is_err()
        );
        assert!(DogfoodInput::parse(p, &base_toml.replace("[roles.dev]", "[roles.Dev]")).is_err());
        assert!(
            DogfoodInput::parse(p, &base_toml.replace("[roles.dev]", "[roles.bad_role]")).is_err()
        );
        // Control chars / newlines in single-line fields (B2)
        assert!(
            DogfoodInput::parse(p, &base_toml.replace("\"dogfood\"", "\"dog\\n# injected\""))
                .is_err()
        );
        assert!(
            DogfoodInput::parse(
                p,
                &base_toml.replace("\"2026-12-26..2027-01-09\"", "\"2026\\r\\n2027\"")
            )
            .is_err()
        );

        // Baseline validation for gate (B1 & B2)
        let mut bad_base = sample_baseline();
        bad_base.roles.get_mut("dev").unwrap().success_rate = 0.0;
        assert!(validate_baseline_for_gate(p, &bad_base).is_err());

        let mut bad_base = sample_baseline();
        bad_base.roles.get_mut("dev").unwrap().cases = Some(0);
        assert!(validate_baseline_for_gate(p, &bad_base).is_err());

        let mut bad_base = sample_baseline();
        bad_base.roles.insert(
            "bad|role".to_owned(),
            RoleBaseline {
                weighted_per_delivered: 100,
                success_rate: 0.5,
                cases: Some(2),
            },
        );
        assert!(validate_baseline_for_gate(p, &bad_base).is_err());
    }

    #[test]
    fn paths_refer_to_same_file_detects_equivalent_paths() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("mvp-gate.md");
        let b = dir.path().join("nested").join("..").join("mvp-gate.md");
        let c = dir.path().join("mvp-gate.json");
        assert!(paths_refer_to_same_file(&a, &b));
        assert!(!paths_refer_to_same_file(&a, &c));
    }
}
