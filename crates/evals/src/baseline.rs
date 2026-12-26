//! Cifras del baseline (E0-S5) en forma legible por máquina: `evals/baseline/baseline.toml`.
//! `docs/evals/baseline.md` las explica y cita; el harness compara contra este archivo.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::EvalError;

/// Ruta por defecto, relativa a la raíz del repo.
pub const DEFAULT_PATH: &str = "evals/baseline/baseline.toml";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBaseline {
    /// Tokens ponderados por issue entregado (ADR-0010) con la tabla congelada.
    pub weighted_per_delivered: u64,
    /// Entregados / casos, en [0, 1].
    pub success_rate: f64,
    #[serde(default)]
    pub cases: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotalBaseline {
    /// Tokens ponderados del sistema entero (todos los roles y despertares sin caso) por issue
    /// entregado: el "costo por issue entregado" del gate del MVP (E9-S3).
    pub weighted_per_delivered: u64,
    /// Entregados / casos totales, en [0, 1].
    pub success_rate: f64,
    pub cases: u64,
    pub delivered: u64,
    pub total_weighted: u64,
    /// Corridas sin trabajo accionable (`actionable_work = false`).
    pub idle_wakes: u64,
    /// Tokens ponderados consumidos en despertares ociosos.
    pub idle_weighted: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// Documento que explica la metodología (`docs/evals/baseline.md`).
    pub source: String,
    #[serde(default)]
    pub measured: Option<String>,
    /// Huella del set con el que se midió (si difiere, el reporte lo advierte).
    #[serde(default)]
    pub set_sha256: Option<String>,
    /// Huella de la tabla de precios congelada con la que se calculó.
    #[serde(default)]
    pub prices_sha256: Option<String>,
    /// Totales del sistema entero (opcional para compatibilidad con archivos previos).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<TotalBaseline>,
    pub roles: BTreeMap<String, RoleBaseline>,
}

/// Baseline encontrado (o su ausencia, que no es un error: E0-S5 todavía no existe).
#[derive(Debug, Clone)]
pub struct LoadedBaseline {
    pub path: PathBuf,
    pub baseline: Option<Baseline>,
}

impl LoadedBaseline {
    pub fn load(path: &Path) -> Result<Self, EvalError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: path.to_path_buf(),
                    baseline: None,
                });
            }
            Err(e) => return Err(EvalError::io(path, &e)),
        };
        let baseline = Baseline::parse(path, &text)?;
        Ok(Self {
            path: path.to_path_buf(),
            baseline: Some(baseline),
        })
    }
}

impl Baseline {
    pub fn parse(path: &Path, text: &str) -> Result<Self, EvalError> {
        let b: Baseline = toml::from_str(text).map_err(|e| EvalError::parse(path, e))?;
        for (role, r) in &b.roles {
            if !(0.0..=1.0).contains(&r.success_rate) || r.weighted_per_delivered == 0 {
                return Err(EvalError::Invalid(format!(
                    "{}: rol {role}: success_rate en [0, 1] y weighted_per_delivered > 0",
                    path.display()
                )));
            }
        }
        if let Some(t) = &b.total
            && (!(0.0..=1.0).contains(&t.success_rate) || t.weighted_per_delivered == 0)
        {
            return Err(EvalError::Invalid(format!(
                "{}: [total]: success_rate en [0, 1] y weighted_per_delivered > 0",
                path.display()
            )));
        }
        Ok(b)
    }
}

/// Diferencia porcentual de `value` contra `base` (positiva = más que el baseline).
pub fn delta_pct(value: f64, base: f64) -> Option<f64> {
    (base != 0.0).then(|| (value - base) / base * 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_baseline_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = LoadedBaseline::load(&dir.path().join("baseline.toml")).unwrap();
        assert!(loaded.baseline.is_none());
    }

    #[test]
    fn invalid_numbers_are_rejected() {
        let text = "source = \"x\"\n[roles.dev]\nweighted_per_delivered = 10\nsuccess_rate = 1.5\n";
        assert!(Baseline::parse(Path::new("b.toml"), text).is_err());
        let ok = text.replace("1.5", "0.5");
        assert_eq!(
            Baseline::parse(Path::new("b.toml"), &ok).unwrap().roles["dev"].success_rate,
            0.5
        );
    }

    #[test]
    fn delta_is_relative_to_the_baseline() {
        assert_eq!(delta_pct(50.0, 100.0), Some(-50.0));
        assert_eq!(delta_pct(150.0, 100.0), Some(50.0));
        assert_eq!(delta_pct(1.0, 0.0), None);
    }
}
