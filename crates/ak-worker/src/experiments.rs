//! Experimentos A/B por rol (E13-S2, ADR-0073): definiciones de `AK_EXPERIMENTS_FILE`.
//!
//! Sin la variable no hay experimentos (apagado por defecto). Cada brazo es el TOML del rol con
//! `overrides` encima; el worker lo carga con el mismo camino que un rol (fábrica, contexto,
//! verificadores), así una variante inválida no arranca el worker. La asignación es
//! `ak_domain::experiment::Arms::assign` (hash del issue, sin LLM).

use std::path::Path;

use ak_domain::experiment::{ArmWeight, Arms, CONTROL_ARM};
use serde::Deserialize;

/// Tope de experimentos declarados en el archivo (activos o no).
pub const MAX_EXPERIMENTS: usize = 32;

/// Claves de primer nivel del rol que un brazo puede pisar. Lista blanca (L-820): `name`,
/// credenciales, `[merge]`, `[[verifiers]]` y `[breaker]` quedan fuera. Cambiar los
/// verificadores cambiaría qué cuenta como éxito y el breaker vive en el scheduler, que no ve
/// brazos.
pub const OVERRIDABLE_KEYS: &[&str] = &["context", "max_read_lines", "profiles", "tools"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    experiments: Vec<ExperimentEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExperimentEntry {
    id: String,
    role: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    hypothesis: Option<String>,
    arms: Vec<ArmEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArmEntry {
    name: String,
    #[serde(default = "one")]
    weight: u32,
    /// El brazo cambia L0 (y con él el prefijo cacheado del rol). Tiene que coincidir con lo
    /// que el worker compila: si no, no arranca (invariante 4 explícito, ADR-0025).
    #[serde(default)]
    changes_l0: bool,
    #[serde(default)]
    overrides: toml::Table,
}

fn one() -> u32 {
    1
}

/// Un brazo ya validado.
#[derive(Debug, Clone, PartialEq)]
pub struct ArmSpec {
    pub name: String,
    pub changes_l0: bool,
    pub overrides: toml::Table,
}

/// Un experimento ya validado (sin mirar todavía los roles cargados).
#[derive(Debug, Clone, PartialEq)]
pub struct ExperimentSpec {
    pub id: String,
    pub role: String,
    pub enabled: bool,
    pub hypothesis: Option<String>,
    pub assignment: Arms,
    pub arms: Vec<ArmSpec>,
}

impl ExperimentSpec {
    pub fn arm(&self, name: &str) -> Option<&ArmSpec> {
        self.arms.iter().find(|a| a.name == name)
    }
}

/// Experimentos del archivo. `Default` = ninguno.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Experiments {
    specs: Vec<ExperimentSpec>,
}

impl Experiments {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        if file.experiments.len() > MAX_EXPERIMENTS {
            return Err(format!("más de {MAX_EXPERIMENTS} experimentos"));
        }
        let mut specs: Vec<ExperimentSpec> = Vec::with_capacity(file.experiments.len());
        for entry in file.experiments {
            let id = entry.id.clone();
            let invalid = |message: String| format!("experimento {id:?}: {message}");
            if specs.iter().any(|s| s.id == entry.id) {
                return Err(invalid("id repetido".to_owned()));
            }
            if entry.enabled && specs.iter().any(|s| s.enabled && s.role == entry.role) {
                return Err(invalid(format!(
                    "el rol {:?} ya tiene un experimento activo: uno por rol, o las variantes se \
                     mezclan en el mismo issue",
                    entry.role
                )));
            }
            let assignment = Arms::new(
                &entry.id,
                entry
                    .arms
                    .iter()
                    .map(|a| ArmWeight {
                        name: a.name.clone(),
                        weight: a.weight,
                    })
                    .collect(),
            )
            .map_err(|e| invalid(e.to_string()))?;
            let mut arms = Vec::with_capacity(entry.arms.len());
            for arm in entry.arms {
                if arm.name == CONTROL_ARM && (!arm.overrides.is_empty() || arm.changes_l0) {
                    return Err(invalid(
                        "el brazo control es el rol tal cual: sin overrides ni changes_l0"
                            .to_owned(),
                    ));
                }
                if arm.name != CONTROL_ARM && arm.overrides.is_empty() {
                    return Err(invalid(format!(
                        "el brazo {:?} no pisa nada: sería otro control",
                        arm.name
                    )));
                }
                if let Some(key) = arm
                    .overrides
                    .keys()
                    .find(|k| !OVERRIDABLE_KEYS.contains(&k.as_str()))
                {
                    return Err(invalid(format!(
                        "el brazo {:?} pisa {key:?}; solo se pueden pisar {OVERRIDABLE_KEYS:?}",
                        arm.name
                    )));
                }
                arms.push(ArmSpec {
                    name: arm.name,
                    changes_l0: arm.changes_l0,
                    overrides: arm.overrides,
                });
            }
            specs.push(ExperimentSpec {
                id: entry.id,
                role: entry.role,
                enabled: entry.enabled,
                hypothesis: entry.hypothesis,
                assignment,
                arms,
            });
        }
        Ok(Self { specs })
    }

    pub fn all(&self) -> &[ExperimentSpec] {
        &self.specs
    }

    /// El experimento activo del rol, si hay uno.
    pub fn active_for(&self, role: &str) -> Option<&ExperimentSpec> {
        self.specs.iter().find(|s| s.enabled && s.role == role)
    }
}

/// TOML del rol con los `overrides` del brazo encima: las tablas se mezclan clave por clave y
/// todo lo demás (escalares, arrays como `profiles`) se reemplaza entero.
pub fn apply_overrides(role_src: &str, overrides: &toml::Table) -> Result<String, String> {
    let mut base: toml::Table = toml::from_str(role_src).map_err(|e| e.to_string())?;
    merge(&mut base, overrides);
    toml::to_string(&base).map_err(|e| e.to_string())
}

fn merge(base: &mut toml::Table, over: &toml::Table) {
    for (key, value) in over {
        match (base.get_mut(key), value) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            _ => {
                base.insert(key.clone(), value.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = r#"
name = "dev"
tools = ["Read"]
max_read_lines = 400

[context]
charter = "Escribe código."
memory = false

[context.budgets]
l0 = 4000

[[profiles]]
name = "cli"
harness = "claude_cli"
"#;

    #[test]
    fn overrides_merge_tables_and_replace_the_rest() {
        let over: toml::Table = toml::from_str(
            r#"
max_read_lines = 0
[context]
memory = true
"#,
        )
        .unwrap();
        let merged: toml::Table = toml::from_str(&apply_overrides(ROLE, &over).unwrap()).unwrap();
        assert_eq!(merged["max_read_lines"].as_integer(), Some(0));
        let context = merged["context"].as_table().unwrap();
        assert_eq!(context["memory"].as_bool(), Some(true));
        assert_eq!(context["charter"].as_str(), Some("Escribe código."));
        assert_eq!(context["budgets"]["l0"].as_integer(), Some(4000));
        assert_eq!(merged["name"].as_str(), Some("dev"));
    }

    fn parse(text: &str) -> Result<Experiments, String> {
        Experiments::parse(text)
    }

    const OK: &str = r#"
[[experiments]]
id = "memory-dev"
role = "dev"
enabled = true
hypothesis = "La memoria baja los tokens por issue entregado."

[[experiments.arms]]
name = "control"

[[experiments.arms]]
name = "memory"
changes_l0 = true
overrides = { context = { memory = true } }
"#;

    #[test]
    fn parses_a_valid_file() {
        let e = parse(OK).unwrap();
        let spec = e.active_for("dev").unwrap();
        assert_eq!(spec.id, "memory-dev");
        assert!(spec.arm("memory").unwrap().changes_l0);
        assert!(e.active_for("sre").is_none());
        assert_eq!(Experiments::default().all().len(), 0);
    }

    #[test]
    fn rejects_what_would_make_the_comparison_dishonest() {
        let cases = [
            (
                OK.replace("context = {", "credentials = [\"x\"], context = {"),
                "solo se pueden pisar",
            ),
            (
                OK.replace("context = {", "verifiers = [], context = {"),
                "solo se pueden pisar",
            ),
            (
                OK.replace("context = {", "name = \"otro\", context = {"),
                "solo se pueden pisar",
            ),
            (
                OK.replace("overrides = { context = { memory = true } }", ""),
                "no pisa nada",
            ),
            (
                OK.replace(
                    "name = \"control\"",
                    "name = \"control\"\nchanges_l0 = true",
                ),
                "brazo control",
            ),
            (
                OK.replace("name = \"control\"", "name = \"base\""),
                "control",
            ),
            (
                format!("{OK}\n{}", OK.replace("memory-dev", "memory-dev-2")),
                "ya tiene un experimento activo",
            ),
            (format!("{OK}\n{OK}"), "id repetido"),
            (OK.replace("hypothesis", "hipotesis"), "unknown field"),
        ];
        for (text, needle) in cases {
            let err = parse(&text).expect_err(needle);
            assert!(err.contains(needle), "{needle:?} no está en {err:?}");
        }
        // Dos experimentos del mismo rol valen si uno solo está activo.
        let two = format!(
            "{OK}\n{}",
            OK.replace("memory-dev", "memory-dev-2")
                .replace("enabled = true", "enabled = false")
        );
        assert_eq!(parse(&two).unwrap().all().len(), 2);
    }

    #[test]
    fn the_draft_in_policies_parses_and_is_off() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies/experiments.toml.example");
        let e = Experiments::load(&path).unwrap();
        assert!(e.all().len() >= 3);
        assert!(e.all().iter().all(|s| !s.enabled));
    }
}
