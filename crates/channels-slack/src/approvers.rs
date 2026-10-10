//! Aprobadores autorizados desde Slack (`policies/approvers.toml`, invariante 7: entra por PR
//! revisado por humano). Cada entrada mapea una identidad de Slack (workspace + usuario) a un
//! humano de AgentKernel; una acción que llega de Slack se autoriza solo contra este mapeo.
//!
//! ```toml
//! [[approvers]]
//! slack_team_id = "T0123ABCD"
//! slack_user_id = "U0456EFGH"
//! human = "mikel"
//! ```

use std::collections::HashMap;
use std::path::Path;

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
}

/// Identidad de Slack → humano. Vacío significa que nadie puede aprobar desde Slack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approvers(HashMap<(String, String), String>);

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
            if map
                .insert((entry.slack_team_id, entry.slack_user_id), human.to_owned())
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
        self.0
            .get(&(team_id.to_owned(), user_id.to_owned()))
            .map(String::as_str)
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
    fn a_missing_file_is_none() {
        let dir = std::env::temp_dir().join("ak-slack-no-existe/approvers.toml");
        assert!(Approvers::load(&dir).unwrap().is_none());
    }
}
