//! Aprobadores autorizados desde Slack (`policies/approvers.toml`, invariante 7: entra por PR
//! revisado por humano). Cada entrada mapea una identidad de Slack (workspace + usuario) a un
//! humano de AgentKernel y nombra la variable con la key `approve` PERSONAL de ese humano
//! (ADR-0047): el adaptador decide con esa key, así la base registra al dueño de la key y prueba
//! su secreto (ADR-0024). La key del adaptador (`read`, `operate`) nunca aprueba.
//!
//! La misma lista dice qué comandos de `/ak` y si el texto libre en un hilo puede usar cada
//! persona (E7-S4, ADR-0060): `commands` (por defecto, ninguno). Pausar, reanudar y resetear el
//! breaker van con la key personal (necesita `operate`); `status`, `budget` y `comment`, con la
//! del adaptador.
//!
//! ```toml
//! [[approvers]]
//! slack_team_id = "T0123ABCD"
//! slack_user_id = "U0456EFGH"
//! human = "mikel"
//! key_env = "AK_APPROVER_KEY_MIKEL"   # o AK_APPROVER_KEY_MIKEL_FILE con la ruta
//! commands = ["status", "budget", "pause", "resume", "breaker_reset", "comment"]
//! ```

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use ak_telemetry::Secret;
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum ApproversError {
    #[error("no se pudo leer {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("{path}: toml inválido: {source}")]
    Parse {
        path: String,
        source: toml::de::Error,
    },
    #[error("{path}: entrada {index}: {reason}")]
    Invalid {
        path: String,
        index: usize,
        reason: String,
    },
    /// La key delegada de un aprobador no se pudo leer. Nunca muestra el valor.
    #[error("key del aprobador {human:?} ({var}): {reason}")]
    Key {
        human: String,
        var: String,
        reason: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    approvers: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    slack_team_id: String,
    slack_user_id: String,
    human: String,
    #[serde(default)]
    key_env: Option<String>,
    #[serde(default)]
    commands: Vec<String>,
}

/// Lo que una persona puede hacer desde Slack además de aprobar (E7-S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    Status,
    Budget,
    Pause,
    Resume,
    BreakerReset,
    /// Texto libre en el hilo de un issue → `comment.human`.
    Comment,
}

impl Permission {
    pub const ALL: [Self; 6] = [
        Self::Status,
        Self::Budget,
        Self::Pause,
        Self::Resume,
        Self::BreakerReset,
        Self::Comment,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Budget => "budget",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::BreakerReset => "breaker_reset",
            Self::Comment => "comment",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == value)
    }

    /// Acciones humanas: van con la key personal (la base registra a su dueño), nunca con la
    /// del adaptador.
    pub const fn needs_personal_key(self) -> bool {
        match self {
            Self::Pause | Self::Resume | Self::BreakerReset => true,
            Self::Status | Self::Budget | Self::Comment => false,
        }
    }
}

/// Un aprobador: el humano y, si se resolvió, su key `approve` personal.
#[derive(Debug, Clone)]
pub struct Approver {
    pub human: String,
    /// Variable que nombra el archivo (validada: `AK_APPROVER_KEY_*`).
    pub key_env: Option<String>,
    /// La key, una vez leída del entorno ([`Approvers::resolve_keys`]). Sin ella, este humano
    /// no puede decidir desde Slack.
    pub key: Option<Secret<String>>,
    /// Comandos y texto libre permitidos (E7-S4).
    pub commands: BTreeSet<Permission>,
}

impl Approver {
    pub fn may(&self, permission: Permission) -> bool {
        self.commands.contains(&permission)
    }
}

impl PartialEq for Approver {
    fn eq(&self, other: &Self) -> bool {
        self.human == other.human
            && self.key_env == other.key_env
            && self.commands == other.commands
    }
}

impl Eq for Approver {}

/// Prefijo obligatorio de `key_env`: el archivo de política no puede apuntar a otra variable del
/// proceso (p. ej. el token del bot).
pub const KEY_ENV_PREFIX: &str = "AK_APPROVER_KEY_";

/// Identidad de Slack → aprobador. Vacío significa que nadie puede aprobar desde Slack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approvers(HashMap<(String, String), Approver>);

fn slack_id(value: &str) -> bool {
    (2..=32).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

impl Approvers {
    pub fn parse(source: &str, path: &str) -> Result<Self, ApproversError> {
        let file: File = toml::from_str(source).map_err(|source| ApproversError::Parse {
            path: path.to_owned(),
            source,
        })?;
        let mut map = HashMap::new();
        for (index, entry) in file.approvers.into_iter().enumerate() {
            let invalid = |reason: &str| ApproversError::Invalid {
                path: path.to_owned(),
                index,
                reason: reason.to_owned(),
            };
            if !slack_id(&entry.slack_team_id) || !slack_id(&entry.slack_user_id) {
                return Err(invalid(
                    "slack_team_id y slack_user_id son ids de Slack (mayúsculas y dígitos)",
                ));
            }
            let human = entry.human.trim();
            if human.is_empty() || human.len() > 200 {
                return Err(invalid("human es obligatorio (hasta 200 caracteres)"));
            }
            if let Some(var) = &entry.key_env {
                let valid = var.strip_prefix(KEY_ENV_PREFIX).is_some_and(|rest| {
                    !rest.is_empty()
                        && !rest.ends_with("_FILE")
                        && rest
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                });
                if !valid {
                    return Err(invalid(
                        "key_env es el nombre de una variable AK_APPROVER_KEY_<NOMBRE> (sin _FILE)",
                    ));
                }
            }
            let mut commands = BTreeSet::new();
            for name in &entry.commands {
                let Some(permission) = Permission::parse(name) else {
                    return Err(invalid(
                        "commands admite status, budget, pause, resume, breaker_reset y comment",
                    ));
                };
                commands.insert(permission);
            }
            let approver = Approver {
                human: human.to_owned(),
                key_env: entry.key_env,
                key: None,
                commands,
            };
            if map
                .insert((entry.slack_team_id, entry.slack_user_id), approver)
                .is_some()
            {
                return Err(invalid("identidad de Slack repetida"));
            }
        }
        Ok(Self(map))
    }

    /// Lee el archivo. Si no existe devuelve `None`: quien llama decide (el adaptador arranca
    /// sin aprobadores y lo avisa en el log).
    pub fn load(path: &Path) -> Result<Option<Self>, ApproversError> {
        let display = path.display().to_string();
        match std::fs::read_to_string(path) {
            Ok(source) => Self::parse(&source, &display).map(Some),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(ApproversError::Read {
                path: display,
                source,
            }),
        }
    }

    /// El humano detrás de una identidad de Slack, si está en la lista.
    pub fn human_for(&self, team_id: &str, user_id: &str) -> Option<&str> {
        self.approver_for(team_id, user_id)
            .map(|a| a.human.as_str())
    }

    pub fn approver_for(&self, team_id: &str, user_id: &str) -> Option<&Approver> {
        self.0.get(&(team_id.to_owned(), user_id.to_owned()))
    }

    /// Lee la key de cada aprobador con `key_env`: de la variable o de `<VAR>_FILE` (nunca las
    /// dos). Tiene que ser una key de la API (`ak_…`). Un aprobador sin `key_env` queda sin key.
    pub fn resolve_keys(
        &mut self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(), ApproversError> {
        for approver in self.0.values_mut() {
            let Some(var) = approver.key_env.clone() else {
                continue;
            };
            let fail = |reason: &str| ApproversError::Key {
                human: approver.human.clone(),
                var: var.clone(),
                reason: reason.to_owned(),
            };
            let direct = lookup(&var).filter(|v| !v.trim().is_empty());
            let file = lookup(&format!("{var}_FILE")).filter(|v| !v.trim().is_empty());
            let value = match (direct, file) {
                (Some(_), Some(_)) => return Err(fail("definida en la variable y en _FILE")),
                (Some(v), None) => v,
                (None, Some(path)) => std::fs::read_to_string(path.trim())
                    .map_err(|e| fail(&format!("no se pudo leer el archivo: {}", e.kind())))?,
                (None, None) => return Err(fail("no está definida")),
            };
            let value = value.trim().to_owned();
            if !value.starts_with("ak_") {
                return Err(fail("no es una key de la API (ak_…)"));
            }
            approver.key = Some(Secret::new(value));
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_team_and_user_to_a_human() {
        let approvers = Approvers::parse(
            r#"
[[approvers]]
slack_team_id = "T01"
slack_user_id = "U01"
human = "mikel"
"#,
            "approvers.toml",
        )
        .unwrap();
        assert_eq!(approvers.human_for("T01", "U01"), Some("mikel"));
        // El mismo usuario desde otro workspace (Slack Connect) no es el mismo humano.
        assert_eq!(approvers.human_for("T02", "U01"), None);
        assert_eq!(approvers.human_for("T01", "U02"), None);
    }

    #[test]
    fn rejects_duplicates_bad_ids_and_unknown_fields() {
        let dup = r#"
[[approvers]]
slack_team_id = "T01"
slack_user_id = "U01"
human = "a"
[[approvers]]
slack_team_id = "T01"
slack_user_id = "U01"
human = "b"
"#;
        assert!(matches!(
            Approvers::parse(dup, "f"),
            Err(ApproversError::Invalid { index: 1, .. })
        ));
        let bad =
            "[[approvers]]\nslack_team_id = \"T01\"\nslack_user_id = \"<!here>\"\nhuman = \"a\"\n";
        assert!(Approvers::parse(bad, "f").is_err());
        let unknown = "[[approvers]]\nslack_team_id = \"T01\"\nslack_user_id = \"U01\"\nhuman = \"a\"\nscope = \"all\"\n";
        assert!(matches!(
            Approvers::parse(unknown, "f"),
            Err(ApproversError::Parse { .. })
        ));
        assert!(Approvers::parse("", "f").unwrap().is_empty());
    }

    #[test]
    fn delegated_keys_come_only_from_approver_variables() {
        let toml = |var: &str| {
            format!(
                "[[approvers]]\nslack_team_id = \"T01\"\nslack_user_id = \"U01\"\nhuman = \"mikel\"\nkey_env = \"{var}\"\n"
            )
        };
        for bad in [
            "AK_SLACK_BOT_TOKEN",
            "AK_APPROVER_KEY_",
            "AK_APPROVER_KEY_X_FILE",
            "ak_approver_key_x",
        ] {
            assert!(Approvers::parse(&toml(bad), "f").is_err(), "{bad}");
        }
        let mut approvers = Approvers::parse(&toml("AK_APPROVER_KEY_MIKEL"), "f").unwrap();
        let err = approvers.resolve_keys(|_| None).unwrap_err().to_string();
        assert!(
            err.contains("AK_APPROVER_KEY_MIKEL") && err.contains("no está definida"),
            "{err}"
        );
        let err = approvers
            .resolve_keys(|n| (n == "AK_APPROVER_KEY_MIKEL").then(|| "xoxb-secreto".to_owned()))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("secreto"), "{err}");
        approvers
            .resolve_keys(|n| (n == "AK_APPROVER_KEY_MIKEL").then(|| "ak_abc_secreto".to_owned()))
            .unwrap();
        let approver = approvers.approver_for("T01", "U01").unwrap();
        assert_eq!(approver.key.as_ref().unwrap().expose(), "ak_abc_secreto");
        assert!(!format!("{approvers:?}").contains("secreto"));
    }

    /// El borrador del repo (`policies/approvers.toml.example`) tiene el formato vigente.
    #[test]
    fn the_example_file_parses() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies/approvers.toml.example");
        let approvers = Approvers::load(&path).unwrap().unwrap();
        let approver = approvers.approver_for("T0123ABCD", "U0456EFGH").unwrap();
        assert_eq!(approver.key_env.as_deref(), Some("AK_APPROVER_KEY_MIKEL"));
    }

    #[test]
    fn commands_are_explicit_and_default_to_none() {
        let base =
            "[[approvers]]\nslack_team_id = \"T01\"\nslack_user_id = \"U01\"\nhuman = \"a\"\n";
        let none = Approvers::parse(base, "f").unwrap();
        let approver = none.approver_for("T01", "U01").unwrap();
        assert!(Permission::ALL.iter().all(|p| !approver.may(*p)));
        let some = Approvers::parse(
            &format!("{base}commands = [\"status\", \"pause\", \"comment\"]\n"),
            "f",
        )
        .unwrap();
        let approver = some.approver_for("T01", "U01").unwrap();
        assert!(approver.may(Permission::Status) && approver.may(Permission::Pause));
        assert!(!approver.may(Permission::BreakerReset));
        assert!(
            Approvers::parse(&format!("{base}commands = [\"approve\"]\n"), "f").is_err(),
            "aprobar no es un comando"
        );
    }

    #[test]
    fn a_missing_file_is_none() {
        let dir = std::env::temp_dir().join("ak-slack-no-existe/approvers.toml");
        assert!(Approvers::load(&dir).unwrap().is_none());
    }
}
