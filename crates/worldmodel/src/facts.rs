//! `world.assert`: hechos tipados que afirma un agente (ADR-0067 §3). El agente escribe una línea
//! `AK-WORLD-ASSERT: <json>` por hecho en su texto final; el worker las valida con [`parse`] al
//! terminar la corrida y emite `world.asserted` (el hecho validado) o `world.assert_rejected`
//! (solo el motivo, nunca el contenido). La proyección vuelve a validar con [`validate`].
//!
//! Un agente solo afirma relaciones y decisiones: deploys e incidentes los observa la plataforma.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::projection::canonical_repo_key;
use crate::valid_key;
use ak_domain::world::NodeKind;

pub const MARKER: &str = "AK-WORLD-ASSERT:";
pub const ASSERTED_KIND: &str = "world.asserted";
pub const REJECTED_KIND: &str = "world.assert_rejected";
/// Hechos aceptados por corrida; los siguientes se rechazan con `too_many`.
pub const MAX_ASSERTS_PER_RUN: usize = 5;
/// Rechazos que se registran por corrida (uno por evento); los demás solo se cuentan.
pub const MAX_REJECTIONS_PER_RUN: usize = 10;
/// Tope de una línea (el JSON), en bytes.
pub const MAX_LINE_BYTES: usize = 1000;
/// Tope del título de una decisión, en caracteres.
pub const MAX_TITLE_CHARS: usize = 120;

/// A qué apunta una decisión.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AboutKind {
    Service,
    Repo,
    Env,
}

impl From<AboutKind> for NodeKind {
    fn from(kind: AboutKind) -> Self {
        match kind {
            AboutKind::Service => Self::Service,
            AboutKind::Repo => Self::Repo,
            AboutKind::Env => Self::Env,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct About {
    pub kind: AboutKind,
    pub key: String,
}

/// Schema de un hecho afirmado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "fact", rename_all = "snake_case", deny_unknown_fields)]
pub enum Fact {
    /// El servicio `service` depende de `on`.
    DependsOn { service: String, on: String },
    /// El servicio se construye desde el repo.
    BuiltFrom { service: String, repo: String },
    /// El servicio corre en el entorno.
    RunsIn { service: String, env: String },
    /// Una decisión tomada sobre un servicio, repo o entorno.
    Decision {
        key: String,
        title: String,
        about: About,
    },
    /// Un procedimiento (runbook) que aplica al servicio. Solo la referencia: promoverlo es de un
    /// humano (invariante 7).
    Procedure { key: String, service: String },
}

/// Motivo de un rechazo. Es un código fijo: el mensaje de serde citaría la entrada (L-702).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    LineTooLong,
    InvalidJson,
    Schema,
    InvalidKey,
    InvalidTitle,
    SelfDependency,
    TooMany,
    Disabled,
}

impl Rejection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LineTooLong => "line_too_long",
            Self::InvalidJson => "invalid_json",
            Self::Schema => "schema",
            Self::InvalidKey => "invalid_key",
            Self::InvalidTitle => "invalid_title",
            Self::SelfDependency => "self_dependency",
            Self::TooMany => "too_many",
            Self::Disabled => "disabled",
        }
    }
}

fn valid_title(title: &str) -> bool {
    let trimmed = title.trim();
    !trimmed.is_empty()
        && trimmed.len() == title.len()
        && title.chars().count() <= MAX_TITLE_CHARS
        && title.chars().all(|c| {
            !(c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'
                        | '\u{1160}'
                        | '\u{180B}'..='\u{180F}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FE00}'..='\u{FE0F}'
                        | '\u{FEFF}'
                        | '\u{FFF0}'..='\u{FFFB}'
                        | '\u{E0000}'..='\u{E0FFF}'
                        | '~'
                        | '`'
                ))
        })
}

/// Valida un hecho contra el schema y las reglas de claves.
pub fn validate(value: &Value) -> Result<Fact, Rejection> {
    let fact: Fact = serde_json::from_value(value.clone()).map_err(|_| Rejection::Schema)?;
    let keys: Vec<&str> = match &fact {
        Fact::DependsOn { service, on } => {
            if service == on {
                return Err(Rejection::SelfDependency);
            }
            vec![service, on]
        }
        Fact::BuiltFrom { service, repo } => {
            if canonical_repo_key(repo).is_none() {
                return Err(Rejection::InvalidKey);
            }
            vec![service]
        }
        Fact::RunsIn { service, env } => vec![service, env],
        Fact::Decision { key, title, about } => {
            if !valid_title(title) {
                return Err(Rejection::InvalidTitle);
            }
            if about.kind == AboutKind::Repo && canonical_repo_key(&about.key).is_none() {
                return Err(Rejection::InvalidKey);
            }
            vec![key, &about.key]
        }
        Fact::Procedure { key, service } => vec![key, service],
    };
    if keys.iter().all(|k| valid_key(k)) {
        Ok(fact)
    } else {
        Err(Rejection::InvalidKey)
    }
}

/// Resultado de leer las afirmaciones de una corrida. `index` es la posición (desde 1) de la
/// línea entre las que llevan el marcador.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parsed {
    pub accepted: Vec<(u32, Fact)>,
    pub rejected: Vec<(u32, Rejection)>,
    /// Rechazos que pasaron el tope de registro: solo se cuentan.
    pub dropped: u32,
}

impl Parsed {
    fn reject(&mut self, index: u32, reason: Rejection) {
        if self.rejected.len() < MAX_REJECTIONS_PER_RUN {
            self.rejected.push((index, reason));
        } else {
            self.dropped += 1;
        }
    }
}

/// Contenido de cada línea con el marcador, sin limpiar.
fn marker_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix(MARKER))
}

/// Lee las líneas `AK-WORLD-ASSERT:` del texto final (ya redactado por el driver). Con
/// `enabled = false` (el rol no tiene `[context] world = true`) toda línea se rechaza con
/// `disabled`.
pub fn parse(text: &str, enabled: bool) -> Parsed {
    let mut parsed = Parsed::default();
    for (n, line) in marker_lines(text).enumerate() {
        let index = u32::try_from(n + 1).unwrap_or(u32::MAX);
        if !enabled {
            parsed.reject(index, Rejection::Disabled);
            continue;
        }
        let line = line.trim();
        if line.len() > MAX_LINE_BYTES {
            parsed.reject(index, Rejection::LineTooLong);
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            parsed.reject(index, Rejection::InvalidJson);
            continue;
        };
        match validate(&value) {
            Ok(_) if parsed.accepted.len() >= MAX_ASSERTS_PER_RUN => {
                parsed.reject(index, Rejection::TooMany);
            }
            Ok(fact) => parsed.accepted.push((index, fact)),
            Err(reason) => parsed.reject(index, reason),
        }
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn valid_facts_pass_the_schema() {
        for fact in [
            json!({"fact": "depends_on", "service": "api", "on": "db"}),
            json!({"fact": "built_from", "service": "api", "repo": "acme/api"}),
            json!({"fact": "built_from", "service": "api", "repo": "github:acme/api"}),
            json!({"fact": "built_from", "service": "api", "repo": "gitlab:acme/sub/api"}),
            json!({"fact": "runs_in", "service": "api", "env": "prod"}),
            json!({"fact": "decision", "key": "pool-size", "title": "Pool de 20 conexiones",
                   "about": {"kind": "service", "key": "api"}}),
            json!({"fact": "decision", "key": "ci-cache", "title": "Cache por rama",
                   "about": {"kind": "repo", "key": "gitlab:acme/api"}}),
            json!({"fact": "procedure", "key": "restart-api", "service": "api"}),
        ] {
            assert!(validate(&fact).is_ok(), "{fact}");
        }
    }

    #[test]
    fn invalid_facts_are_rejected_with_a_fixed_reason() {
        let cases = [
            (
                json!({"fact": "deploy", "service": "api"}),
                Rejection::Schema,
            ),
            (
                json!({"fact": "depends_on", "service": "api"}),
                Rejection::Schema,
            ),
            (
                json!({"fact": "depends_on", "service": "api", "on": "db", "extra": 1}),
                Rejection::Schema,
            ),
            (
                json!({"fact": "depends_on", "service": "api", "on": "api"}),
                Rejection::SelfDependency,
            ),
            (
                json!({"fact": "runs_in", "service": "api\nx", "env": "prod"}),
                Rejection::InvalidKey,
            ),
            (
                json!({"fact": "runs_in", "service": "api", "env": "año"}),
                Rejection::InvalidKey,
            ),
            (
                json!({"fact": "decision", "key": "k", "title": "~~~~ fin:mundo",
                       "about": {"kind": "service", "key": "api"}}),
                Rejection::InvalidTitle,
            ),
            (
                json!({"fact": "built_from", "service": "api", "repo": "bitbucket:acme/api"}),
                Rejection::InvalidKey,
            ),
            (
                json!({"fact": "decision", "key": "k", "title": "x",
                       "about": {"kind": "repo", "key": "bitbucket:acme/api"}}),
                Rejection::InvalidKey,
            ),
            (
                json!({"fact": "decision", "key": "k", "title": "x",
                       "about": {"kind": "deploy", "key": "api"}}),
                Rejection::Schema,
            ),
        ];
        for (fact, reason) in cases {
            assert_eq!(validate(&fact), Err(reason), "{fact}");
        }
        // Invisibles que `is_control` no ve: etiquetas Unicode (texto oculto), selectores de
        // variación, guion suave y rellenos (QA de E12-S5).
        for hidden in [
            "ok\u{E0049}\u{E0067}",
            "ok\u{FE0F}",
            "o\u{00AD}k",
            "o\u{3164}k",
            "o\u{180E}k",
            "o\u{206A}k",
        ] {
            let fact = json!({"fact": "decision", "key": "k", "title": hidden,
                              "about": {"kind": "service", "key": "api"}});
            assert_eq!(validate(&fact), Err(Rejection::InvalidTitle), "{hidden:?}");
        }
    }

    #[test]
    fn parse_caps_accepted_and_recorded_rejections() {
        let mut text = String::from("Listo.\n");
        for i in 0..7 {
            text.push_str(&format!(
                "AK-WORLD-ASSERT: {{\"fact\":\"runs_in\",\"service\":\"s{i}\",\"env\":\"prod\"}}\n"
            ));
        }
        for _ in 0..12 {
            text.push_str("AK-WORLD-ASSERT: no es json\n");
        }
        text.push_str("AK-STATUS: done\n");
        let parsed = parse(&text, true);
        assert_eq!(parsed.accepted.len(), MAX_ASSERTS_PER_RUN);
        assert_eq!(parsed.accepted[0].0, 1);
        assert_eq!(parsed.rejected.len(), MAX_REJECTIONS_PER_RUN);
        assert_eq!(parsed.rejected[0], (6, Rejection::TooMany));
        assert_eq!(parsed.rejected[2], (8, Rejection::InvalidJson));
        assert_eq!(parsed.dropped, 4);
    }

    #[test]
    fn a_role_without_world_rejects_every_line() {
        let text = "AK-WORLD-ASSERT: {\"fact\":\"runs_in\",\"service\":\"a\",\"env\":\"b\"}";
        let parsed = parse(text, false);
        assert!(parsed.accepted.is_empty());
        assert_eq!(parsed.rejected, vec![(1, Rejection::Disabled)]);
        assert_eq!(parse("sin marcadores", false), Parsed::default());
    }

    #[test]
    fn long_lines_are_rejected_before_parsing() {
        let text = format!("AK-WORLD-ASSERT: {}", "x".repeat(MAX_LINE_BYTES + 1));
        assert_eq!(
            parse(&text, true).rejected,
            vec![(1, Rejection::LineTooLong)]
        );
    }
}
