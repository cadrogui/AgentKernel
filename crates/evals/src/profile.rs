//! Perfil de evals (`evals/profiles/<nombre>.toml`): un punto de la matriz
//! rol × arnés × proveedor × flags.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::EvalError;

const MAX_REPEAT: u32 = 10;
/// La base de los evals es `ak_evals_<nombre>_<14 dígitos>_<pid>`: Postgres trunca los
/// identificadores a 63 bytes, y truncado se perdería la marca que la hace propia.
const MAX_NAME_LEN: usize = 30;

/// Variables del worker que fija el harness: un perfil no puede pisarlas (binario, roles,
/// precios congelados, tope diario, directorios y entorno del agente).
const RESERVED_FLAGS: [&str; 17] = [
    "AK_CLAUDE_BIN",
    "AK_ROLES_DIR",
    "AK_WORKSPACES_DIR",
    "AK_TRACES_DIR",
    "AK_PRICES_FILE",
    "AK_PRICE_VERSION",
    "AK_MAX_RUNS_PER_DAY",
    "AK_AGENT_ENV",
    "AK_TENANT_ID",
    "AK_ADMIN_DATABASE_URL",
    // También las que fija el harness (tabla de ruteo, políticas, entorno), el binario de
    // docker que ejecuta el worker y las fuentes de credenciales o destinos reales.
    "AK_ROUTING_FILE",
    "AK_POLICIES_DIR",
    "AK_ENV",
    "AK_DOCKER_BIN",
    "AK_CREDENTIALS_DIR",
    "AK_GITHUB_API_URL",
    // Obligatoria en docker (H25): la fija el harness, una por proceso de evals.
    "AK_WORKER_ID",
];

/// Fragmentos que nunca van en un flag: URLs (bases, APIs reales), tokens y secretos.
const FORBIDDEN_FLAG_PARTS: [&str; 4] = ["_URL", "TOKEN", "SECRET", "PASSWORD"];

/// Qué `claude` corre. El modelo real nunca es el valor por defecto: lo decide el usuario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudeKind {
    /// El `claude` FALSO de `crates/drivers/tests/fixtures` (CI, tests, corrida nocturna).
    Fake,
    /// La CLI real de `AK_EVALS_CLAUDE_BIN`; exige `AK_EVALS_ALLOW_REAL_MODEL=1`.
    Cli,
}

/// Campos del primer `[[profiles]]` de cada rol que el perfil puede pisar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleProfileOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
}

impl RoleProfileOverride {
    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub description: String,
    pub claude: ClaudeKind,
    pub seed: u64,
    #[serde(default = "default_repeat")]
    pub repeat: u32,
    /// Relativo a la raíz del repo.
    pub roles_dir: PathBuf,
    #[serde(default)]
    pub role_profile: RoleProfileOverride,
    #[serde(default)]
    pub flags: BTreeMap<String, String>,
}

fn default_repeat() -> u32 {
    1
}

impl Profile {
    /// `name_or_path`: el nombre (`evals/profiles/<nombre>.toml`) o una ruta a un `.toml`.
    pub fn load(repo_root: &Path, name_or_path: &str) -> Result<Self, EvalError> {
        let path = if name_or_path.ends_with(".toml") {
            PathBuf::from(name_or_path)
        } else {
            if !is_name(name_or_path) {
                return Err(EvalError::Invalid(format!(
                    "perfil {name_or_path:?}: nombre inválido ([a-z0-9-])"
                )));
            }
            repo_root
                .join("evals/profiles")
                .join(format!("{name_or_path}.toml"))
        };
        let text = std::fs::read_to_string(&path).map_err(|e| EvalError::io(&path, &e))?;
        Self::parse(&path, &text)
    }

    pub fn parse(path: &Path, text: &str) -> Result<Self, EvalError> {
        let profile: Profile = toml::from_str(text).map_err(|e| EvalError::parse(path, e))?;
        let bad = |what: String| EvalError::Invalid(format!("{}: {what}", path.display()));
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !is_name(&profile.name) || profile.name != stem {
            return Err(bad(
                "`name` debe ser el nombre del archivo ([a-z0-9-])".into()
            ));
        }
        if profile.name.len() > MAX_NAME_LEN {
            return Err(bad(format!("`name` de más de {MAX_NAME_LEN} caracteres")));
        }
        if profile.claude == ClaudeKind::Fake && profile.flags.contains_key("AK_SANDBOX_IMAGE") {
            return Err(bad(
                "un perfil falso usa la imagen de test (AK_SANDBOX_TEST_IMAGE), no AK_SANDBOX_IMAGE"
                    .into(),
            ));
        }
        if !(1..=MAX_REPEAT).contains(&profile.repeat) {
            return Err(bad(format!("`repeat` fuera de 1..={MAX_REPEAT}")));
        }
        if profile.roles_dir.is_absolute()
            || profile
                .roles_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(bad(
                "`roles_dir` debe ser relativo a la raíz del repo".into()
            ));
        }
        for (name, value) in &profile.flags {
            if !name.starts_with("AK_")
                || RESERVED_FLAGS.contains(&name.as_str())
                || FORBIDDEN_FLAG_PARTS.iter().any(|part| name.contains(part))
                || name.starts_with("AK_CRED_")
            {
                return Err(bad(format!(
                    "flag {name:?} no permitido (solo AK_* del worker que no fija el harness)"
                )));
            }
            if value.contains('\n') {
                return Err(bad(format!("flag {name:?}: valor de una sola línea")));
            }
        }
        if profile.role_profile.max_turns == Some(0) {
            return Err(bad("`role_profile.max_turns` debe ser > 0".into()));
        }
        match profile.flags.get("AK_SANDBOX").map(|v| v.trim()) {
            Some("host" | "docker") => {}
            None | Some("") => {
                return Err(bad(
                    "falta `AK_SANDBOX` en `[flags]` (`host` o `docker`, sin valor por defecto)"
                        .into(),
                ));
            }
            Some(other) => {
                return Err(bad(format!(
                    "`AK_SANDBOX` inválido en `[flags]`: {other:?} (se espera `host` o `docker`)"
                )));
            }
        }
        Ok(profile)
    }

    /// Sandbox del worker según `[flags]` (`AK_SANDBOX`, obligatorio en [`Self::parse`]).
    pub fn sandbox(&self) -> &str {
        self.flags.get("AK_SANDBOX").map_or("", |v| v.trim())
    }

    /// Aplica `[role_profile]` al primer `[[profiles]]` de un rol (TOML del rol).
    pub fn render_role(&self, role_toml: &str) -> Result<String, String> {
        if self.role_profile.is_empty() {
            return Ok(role_toml.to_owned());
        }
        let mut table: toml::Table = toml::from_str(role_toml).map_err(|e| e.to_string())?;
        let first = table
            .get_mut("profiles")
            .and_then(toml::Value::as_array_mut)
            .and_then(|profiles| profiles.first_mut())
            .and_then(toml::Value::as_table_mut)
            .ok_or("el rol no tiene [[profiles]]")?;
        let o = &self.role_profile;
        for (key, value) in [
            ("harness", o.harness.clone()),
            ("provider", o.provider.clone()),
            ("model", o.model.clone()),
        ] {
            if let Some(value) = value {
                first.insert(key.to_owned(), toml::Value::String(value));
            }
        }
        if let Some(turns) = o.max_turns {
            first.insert(
                "max_turns".to_owned(),
                toml::Value::Integer(i64::from(turns)),
            );
        }
        toml::to_string(&table).map_err(|e| e.to_string())
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
name = "p"
description = "d"
claude = "fake"
seed = 1
roles_dir = "crates/ak-worker/tests/fixtures/roles"

[role_profile]
model = "claude-haiku-4-5"

[flags]
AK_SANDBOX = "host"
"#;

    fn parse(text: &str) -> Result<Profile, EvalError> {
        Profile::parse(Path::new("evals/profiles/p.toml"), text)
    }

    #[test]
    fn a_valid_profile_parses() {
        let p = parse(VALID).unwrap();
        assert_eq!(p.repeat, 1);
        assert_eq!(p.claude, ClaudeKind::Fake);
        assert_eq!(p.sandbox(), "host");
    }

    #[test]
    fn reserved_flags_are_rejected() {
        for flag in [
            "AK_CLAUDE_BIN",
            "AK_PRICES_FILE",
            "AK_MAX_RUNS_PER_DAY",
            "AK_AGENT_ENV",
            "AK_APP_DATABASE_URL",
            "AK_CRED_GITHUB",
            "AK_CREDENTIALS_DIR",
            "AK_DOCKER_BIN",
            "AK_GITHUB_TOKEN",
            "AK_GITHUB_API_URL",
            "AK_PROMETHEUS_URL",
            "AK_POLICIES_DIR",
            "AK_ROUTING_FILE",
            "PATH",
        ] {
            let text = format!("{VALID}{flag} = \"x\"\n");
            assert!(parse(&text).is_err(), "{flag}");
        }
    }

    #[test]
    fn ak_sandbox_is_required_and_validated() {
        let without = VALID.replace("AK_SANDBOX = \"host\"\n", "");
        assert_ne!(without, VALID);
        assert!(parse(&without).is_err());
        for bad in ["", "  ", "vm", "Host"] {
            let text = VALID.replace("AK_SANDBOX = \"host\"", &format!("AK_SANDBOX = {bad:?}"));
            assert!(parse(&text).is_err(), "{bad}");
        }
        let docker = VALID.replace("AK_SANDBOX = \"host\"", "AK_SANDBOX = \"docker\"");
        assert_eq!(parse(&docker).unwrap().sandbox(), "docker");
    }

    #[test]
    fn a_fake_profile_cannot_choose_the_image_nor_a_long_name() {
        let text = VALID.replace(
            "AK_SANDBOX = \"host\"",
            "AK_SANDBOX = \"docker\"\nAK_SANDBOX_IMAGE = \"ak-sandbox:dev\"",
        );
        assert_ne!(text, VALID);
        assert!(parse(&text).is_err());
        let long = "a".repeat(MAX_NAME_LEN + 1);
        let text = VALID.replace("name = \"p\"", &format!("name = {long:?}"));
        let path = PathBuf::from(format!("evals/profiles/{long}.toml"));
        assert!(Profile::parse(&path, &text).is_err());
    }

    #[test]
    fn roles_dir_cannot_escape_the_repo() {
        for dir in ["/etc", "../roles"] {
            let text = VALID.replace(
                "roles_dir = \"crates/ak-worker/tests/fixtures/roles\"",
                &format!("roles_dir = {dir:?}"),
            );
            assert_ne!(text, VALID);
            assert!(parse(&text).is_err(), "{dir}");
        }
    }

    #[test]
    fn the_role_override_touches_only_the_first_profile() {
        let p = parse(VALID).unwrap();
        let role = "name = \"dev\"\n[[profiles]]\nname = \"a\"\nmodel = \"x\"\n[[profiles]]\nname = \"b\"\nmodel = \"y\"\n";
        let rendered: toml::Table = toml::from_str(&p.render_role(role).unwrap()).unwrap();
        let profiles = rendered["profiles"].as_array().unwrap();
        assert_eq!(profiles[0]["model"].as_str(), Some("claude-haiku-4-5"));
        assert_eq!(profiles[1]["model"].as_str(), Some("y"));
    }

    #[test]
    fn the_repo_profiles_parse() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for name in ["fake-host", "fake-docker"] {
            let p = Profile::load(&root, name).unwrap();
            assert_eq!(
                p.claude,
                ClaudeKind::Fake,
                "{name}: el repo solo trae perfiles falsos"
            );
        }
    }
}
