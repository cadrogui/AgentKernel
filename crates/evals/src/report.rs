//! Reporte de un perfil: JSON (datos) y markdown (lectura), comparable con el baseline.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::baseline::{LoadedBaseline, RoleBaseline, delta_pct};
use crate::case::CaseSet;
use crate::profile::{ClaudeKind, Profile, RoleProfileOverride};
use crate::runner::{CaseResult, Execution, FrozenPrices, Tokens};

pub const SCHEMA_VERSION: u32 = 1;
/// Criterio de E13-S1: mismo perfil y misma semilla → tokens con diferencia < 10%.
pub const REPRODUCIBILITY_THRESHOLD_PCT: f64 = 10.0;

pub const DELIVERED_DEFINITION: &str = "issue que llegó a `done` con sus verificadores en verde \
    (en el harness no se mide el merge con CI ni el revert en 48 h de docs/evals/README.md)";
pub const WEIGHTED_DEFINITION: &str = "ADR-0010: input + 1.25·cw_5m + 2·cw_1h + 0.1·cache_read + \
    r_out·output, con la tabla congelada; por issue entregado = total del rol (entregados o no) / \
    entregados";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub name: String,
    pub description: String,
    pub claude: ClaudeKind,
    pub seed: u64,
    pub repeat: u32,
    pub roles_dir: PathBuf,
    #[serde(default = "default_report_set")]
    pub set: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repos_file: Option<PathBuf>,
    pub role_profile: RoleProfileOverride,
    pub flags: BTreeMap<String, String>,
}

fn default_report_set() -> PathBuf {
    PathBuf::from(crate::profile::DEFAULT_SET)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSummary {
    pub name: String,
    pub version: u32,
    pub sha256: String,
    pub cases: usize,
    pub license: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricesSummary {
    pub file: String,
    pub sha256: String,
    pub price_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleSummary {
    pub role: String,
    /// Casos × repeticiones.
    pub cases: u64,
    pub delivered: u64,
    pub success_rate: f64,
    pub runs: u64,
    pub tokens: Tokens,
    /// `None` sin entregas.
    pub weighted_per_delivered: Option<u64>,
    pub cache_hit_ratio: Option<f64>,
    pub mean_case_wall_ms: u64,
    /// Tokens ponderados del rol en cada repetición.
    pub weighted_by_repetition: Vec<u64>,
    /// (máx − mín) / mín × 100 entre repeticiones; `None` con una sola repetición o si el mínimo
    /// es 0 y el máximo no.
    pub token_spread_pct: Option<f64>,
    /// De `role_efficiency` sobre la base de los evals (invariante 2: debe ser 0).
    pub wakes_idle: u64,
    pub rtk_bytes_saved: u64,
    pub runs_without_progress: u64,
    pub baseline: Option<RoleBaseline>,
    /// Diferencia porcentual de tokens ponderados por issue entregado contra el baseline.
    pub delta_weighted_per_delivered_pct: Option<f64>,
    /// Diferencia porcentual de la tasa de éxito contra el baseline.
    pub delta_success_rate_pct: Option<f64>,
    /// Diferencia de la tasa de éxito en puntos porcentuales.
    pub delta_success_rate_pts: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reproducibility {
    pub threshold_pct: f64,
    /// `None` si no se pudo medir (una sola repetición).
    pub max_spread_pct: Option<f64>,
    /// `None` con una sola repetición; `false` si algún rol supera el umbral o no es medible.
    pub ok: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineSummary {
    pub path: String,
    pub found: bool,
    pub source: Option<String>,
    pub measured: Option<String>,
    /// Diferencias que hacen la comparación dudosa (otro set, otra tabla, rol sin baseline).
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub generated_at: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub profile: ProfileSummary,
    pub set: SetSummary,
    pub prices: PricesSummary,
    pub definitions: BTreeMap<String, String>,
    pub roles: Vec<RoleSummary>,
    pub reproducibility: Reproducibility,
    pub baseline: BaselineSummary,
    pub cases: Vec<CaseResult>,
    pub limitations: Vec<String>,
}

/// (máx − mín) / mín × 100.
pub fn spread_pct(values: &[u64]) -> Option<f64> {
    if values.len() < 2 {
        return None;
    }
    let max = *values.iter().max()?;
    let min = *values.iter().min()?;
    match (min, max) {
        (0, 0) => Some(0.0),
        (0, _) => None,
        #[allow(clippy::cast_precision_loss)]
        _ => Some((max - min) as f64 / min as f64 * 100.0),
    }
}

#[allow(clippy::cast_precision_loss)]
fn ratio(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        num as f64 / den as f64
    }
}

pub fn build(
    profile: &Profile,
    set: &CaseSet,
    prices: &FrozenPrices,
    baseline: &LoadedBaseline,
    execution: &Execution,
    repo_root: &std::path::Path,
    generated_at: DateTime<Utc>,
) -> Report {
    let rel = |p: &std::path::Path| p.strip_prefix(repo_root).unwrap_or(p).display().to_string();
    let mut warnings = Vec::new();
    if let Some(b) = &baseline.baseline {
        if b.set_sha256.is_none() {
            warnings.push(
                "el baseline no declara set_sha256: no se puede confirmar que sea el mismo set"
                    .to_owned(),
            );
        }
        if b.prices_sha256.is_none() {
            warnings.push(
                "el baseline no declara prices_sha256: no se puede confirmar la tabla de precios"
                    .to_owned(),
            );
        }
        if b.set_sha256.as_deref().is_some_and(|s| s != set.sha256) {
            warnings.push(format!(
                "el baseline se midió con otro set (set_sha256 {}); la comparación es orientativa",
                b.set_sha256.as_deref().unwrap_or_default()
            ));
        }
        if b.prices_sha256
            .as_deref()
            .is_some_and(|s| s != prices.sha256)
        {
            warnings.push(
                "el baseline se calculó con otra tabla de precios (prices_sha256 distinto)"
                    .to_owned(),
            );
        }
    }

    let mut by_role: BTreeMap<&str, Vec<&CaseResult>> = BTreeMap::new();
    for c in &execution.cases {
        by_role.entry(c.role.as_str()).or_default().push(c);
    }
    let mut roles = Vec::new();
    for (role, cases) in by_role {
        let mut tokens = Tokens::default();
        let mut by_rep = vec![0u64; profile.repeat as usize];
        let (mut delivered, mut runs, mut wall) = (0u64, 0u64, 0u64);
        for c in &cases {
            tokens.add(&c.tokens);
            if let Some(slot) = by_rep.get_mut(c.repetition as usize) {
                *slot = slot.saturating_add(c.tokens.weighted);
            }
            delivered += u64::from(c.delivered);
            runs += u64::from(c.runs);
            wall = wall.saturating_add(c.wall_ms);
        }
        let n = cases.len() as u64;
        let success_rate = ratio(delivered, n);
        let weighted_per_delivered =
            ak_ledger::efficiency::per_delivered_issue(tokens.weighted, delivered);
        let eff = execution.efficiency.iter().find(|e| e.role == role);
        let to_u64 = |v: i64| u64::try_from(v).unwrap_or(0);
        let role_baseline = baseline
            .baseline
            .as_ref()
            .and_then(|b| b.roles.get(role).cloned());
        if baseline.baseline.is_some() && role_baseline.is_none() {
            warnings.push(format!("el baseline no tiene el rol {role}"));
        }
        #[allow(clippy::cast_precision_loss)]
        let delta_weighted = role_baseline.as_ref().and_then(|b| {
            weighted_per_delivered
                .and_then(|w| delta_pct(w as f64, b.weighted_per_delivered as f64))
        });
        let delta_success = role_baseline
            .as_ref()
            .and_then(|b| delta_pct(success_rate, b.success_rate));
        let delta_pts = role_baseline
            .as_ref()
            .map(|b| (success_rate - b.success_rate) * 100.0);
        roles.push(RoleSummary {
            role: role.to_owned(),
            cases: n,
            delivered,
            success_rate,
            runs,
            tokens,
            weighted_per_delivered,
            cache_hit_ratio: ak_ledger::efficiency::cache_hit_ratio(
                tokens.cache_read,
                tokens.prompt(),
            ),
            mean_case_wall_ms: wall.checked_div(n).unwrap_or(0),
            token_spread_pct: spread_pct(&by_rep),
            weighted_by_repetition: by_rep,
            wakes_idle: eff.map_or(0, |e| to_u64(e.wakes_idle)),
            rtk_bytes_saved: eff.map_or(0, |e| to_u64(e.rtk_bytes_saved)),
            runs_without_progress: eff.map_or(0, |e| to_u64(e.runs_without_progress)),
            baseline: role_baseline,
            delta_weighted_per_delivered_pct: delta_weighted,
            delta_success_rate_pct: delta_success,
            delta_success_rate_pts: delta_pts,
        });
    }

    let reproducibility = if profile.repeat < 2 {
        Reproducibility {
            threshold_pct: REPRODUCIBILITY_THRESHOLD_PCT,
            max_spread_pct: None,
            ok: None,
        }
    } else {
        let spreads: Vec<Option<f64>> = roles.iter().map(|r| r.token_spread_pct).collect();
        let max = spreads
            .iter()
            .flatten()
            .copied()
            .fold(None, |acc: Option<f64>, s| {
                Some(acc.map_or(s, |a| a.max(s)))
            });
        let ok = spreads
            .iter()
            .all(|s| s.is_some_and(|s| s < REPRODUCIBILITY_THRESHOLD_PCT));
        Reproducibility {
            threshold_pct: REPRODUCIBILITY_THRESHOLD_PCT,
            max_spread_pct: max,
            ok: Some(ok),
        }
    };

    let mut limitations = Vec::new();
    if profile.claude == ClaudeKind::Fake {
        limitations.push(
            "claude FALSO: los tokens son los del stream grabado y la respuesta la fija cada \
             caso en [fake]; mide el harness y la plataforma, no un modelo."
                .to_owned(),
        );
    } else {
        limitations.push(
            "Modelo real: la semilla fija el orden de los casos, no la respuesta; la \
             reproducibilidad se mide repitiendo."
                .to_owned(),
        );
    }
    if baseline.baseline.is_none() {
        limitations.push(format!(
            "Sin baseline: {} no existe (E0-S5 pendiente); no hay diferencia contra el baseline.",
            rel(&baseline.path)
        ));
    }
    let foreign: Vec<&str> = execution
        .cases
        .iter()
        .flat_map(|c| c.price_versions.iter())
        .filter(|v| **v != prices.version)
        .map(String::as_str)
        .collect();
    if !foreign.is_empty() {
        limitations.push(format!(
            "Hay asientos con otra price_version ({}); el reporte los recalcula con la tabla \
             congelada.",
            foreign.join(", ")
        ));
    }
    if execution.cases.iter().any(|c| c.unpriced_entries > 0) {
        limitations.push(
            "Hay asientos de modelos que no están en la tabla congelada (ponderados con el r_out \
             máximo, igual que el ledger)."
                .to_owned(),
        );
    }
    if execution.cases.iter().any(|c| c.timed_out) {
        limitations.push("Algún caso se cortó por timeout_secs (cuenta como no entregado).".into());
    }

    Report {
        schema: SCHEMA_VERSION,
        generated_at,
        started_at: execution.started_at,
        finished_at: execution.finished_at,
        profile: ProfileSummary {
            name: profile.name.clone(),
            description: profile.description.clone(),
            claude: profile.claude,
            seed: profile.seed,
            repeat: profile.repeat,
            roles_dir: profile.roles_dir.clone(),
            set: profile.set.clone(),
            repos_file: profile.repos_file.clone(),
            role_profile: profile.role_profile.clone(),
            flags: profile.flags.clone(),
        },
        set: SetSummary {
            name: set.meta.name.clone(),
            version: set.meta.version,
            sha256: set.sha256.clone(),
            cases: set.cases.len(),
            license: set.meta.provenance.license.clone(),
        },
        prices: PricesSummary {
            file: rel(&prices.file),
            sha256: prices.sha256.clone(),
            price_version: prices.version.clone(),
        },
        definitions: BTreeMap::from([
            ("delivered".to_owned(), DELIVERED_DEFINITION.to_owned()),
            ("weighted_tokens".to_owned(), WEIGHTED_DEFINITION.to_owned()),
        ]),
        roles,
        reproducibility,
        baseline: BaselineSummary {
            path: rel(&baseline.path),
            found: baseline.baseline.is_some(),
            source: baseline.baseline.as_ref().map(|b| b.source.clone()),
            measured: baseline.baseline.as_ref().and_then(|b| b.measured.clone()),
            warnings,
        },
        cases: execution.cases.clone(),
        limitations,
    }
}

fn pct(v: Option<f64>) -> String {
    v.map_or_else(|| "—".to_owned(), |v| format!("{v:+.1}%"))
}

fn opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "—".to_owned(), |v| v.to_string())
}

/// Markdown del reporte: texto fijo + números (sin LLM).
pub fn markdown(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# Evals: {}\n", r.profile.name);
    let _ = writeln!(
        s,
        "Generado por `just evals {}` el {}. No editar a mano: se regenera.\n",
        r.profile.name,
        r.generated_at.format("%Y-%m-%d %H:%M UTC")
    );
    let _ = writeln!(
        s,
        "- Perfil: {} (claude `{}`, semilla {}, {} repetición(es))",
        r.profile.description,
        match r.profile.claude {
            ClaudeKind::Fake => "fake",
            ClaudeKind::Cli => "cli",
        },
        r.profile.seed,
        r.profile.repeat
    );
    let _ = writeln!(
        s,
        "- Set: `{}` v{} ({} casos, licencia {}), sha256 `{}`",
        r.set.name,
        r.set.version,
        r.set.cases,
        r.set.license,
        &r.set.sha256[..r.set.sha256.len().min(16)]
    );
    let _ = writeln!(
        s,
        "- Precios: `{}` (`{}`)",
        r.prices.file, r.prices.price_version
    );
    if r.baseline.found {
        let _ = writeln!(
            s,
            "- Baseline: `{}` ({}{})",
            r.baseline.path,
            r.baseline.source.as_deref().unwrap_or_default(),
            r.baseline
                .measured
                .as_deref()
                .map(|m| format!(", medido {m}"))
                .unwrap_or_default()
        );
    } else {
        let _ = writeln!(
            s,
            "- Baseline: sin baseline (`{}` no existe; E0-S5 pendiente)",
            r.baseline.path
        );
    }
    let _ = writeln!(s, "\n## Por rol\n");
    let _ = writeln!(
        s,
        "| Rol | Casos | Entregados | Éxito | Tokens ponderados | Por issue entregado | vs baseline | Éxito vs baseline | Dispersión | Wakes ociosos |"
    );
    let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for role in &r.roles {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {:.1}% | {} | {} | {} | {} | {} | {} |",
            role.role,
            role.cases,
            role.delivered,
            role.success_rate * 100.0,
            role.tokens.weighted,
            opt_u64(role.weighted_per_delivered),
            pct(role.delta_weighted_per_delivered_pct),
            role.delta_success_rate_pts
                .map_or_else(|| "—".to_owned(), |v| format!("{v:+.1} pts")),
            role.token_spread_pct
                .map_or_else(|| "—".to_owned(), |v| format!("{v:.1}%")),
            role.wakes_idle
        );
    }
    let _ = writeln!(s, "\n## Reproducibilidad\n");
    match r.reproducibility.ok {
        None => {
            let _ = writeln!(s, "No medida: una sola repetición.");
        }
        Some(ok) => {
            let _ = writeln!(
                s,
                "Dispersión máxima de tokens entre repeticiones: {} (umbral < {:.0}%): {}.",
                r.reproducibility
                    .max_spread_pct
                    .map_or_else(|| "no medible".to_owned(), |v| format!("{v:.1}%")),
                r.reproducibility.threshold_pct,
                if ok { "cumple" } else { "NO cumple" }
            );
        }
    }
    let _ = writeln!(s, "\n## Casos\n");
    let _ = writeln!(
        s,
        "| Caso | Rol | Rep. | Estado | Corridas | Tokens ponderados | Tiempo (ms) |"
    );
    let _ = writeln!(s, "|---|---|---:|---|---:|---:|---:|");
    for c in &r.cases {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {}{} | {} | {} | {} |",
            c.case_id,
            c.role,
            c.repetition + 1,
            c.state,
            if c.timed_out { " (timeout)" } else { "" },
            c.runs,
            c.tokens.weighted,
            c.wall_ms
        );
    }
    let _ = writeln!(s, "\n## Definiciones y limitaciones\n");
    for (k, v) in &r.definitions {
        let _ = writeln!(s, "- `{k}`: {v}");
    }
    for l in &r.limitations {
        let _ = writeln!(s, "- {l}");
    }
    for w in &r.baseline.warnings {
        let _ = writeln!(s, "- Aviso: {w}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spread_is_relative_to_the_minimum() {
        assert_eq!(spread_pct(&[100]), None);
        assert_eq!(spread_pct(&[100, 100]), Some(0.0));
        assert_eq!(spread_pct(&[100, 109]), Some(9.0));
        assert_eq!(spread_pct(&[0, 0]), Some(0.0));
        assert_eq!(spread_pct(&[0, 5]), None);
    }
}
