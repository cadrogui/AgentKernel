//! Herramientas largas (E3-S4, ADR-0057): qué invocaciones de `Bash` no corren dentro del turno
//! del modelo sino en background, después de la corrida. La tabla vive en
//! `policies/long_tools.toml` (protegida: entra por PR revisado por humano); el worker pasa al
//! PEP las entradas del rol en `pep.json`, y vuelve a decidir con este mismo código en el host.
//!
//! Solo cuenta un comando simple: sin `;`, `&&`, `|`, `&`, redirecciones, subshells,
//! sustituciones ni saltos de línea, y con sus primeras palabras iguales al prefijo de la entrada.
//! Lo que no se entiende corre como siempre (dentro del turno), nunca en background.

use serde::{Deserialize, Serialize};

use crate::shell;

/// Tope del plazo de una herramienta larga (el mismo que acepta la base).
pub const MAX_TIMEOUT_SECS: u32 = 7200;
/// Tope de entradas de la tabla y del prefijo.
pub const MAX_ENTRIES: usize = 64;
pub const MAX_PREFIX_WORDS: usize = 8;
/// Tope del comando que se puede delegar (el mismo que guarda `tool_jobs.command`).
pub const MAX_COMMAND_CHARS: usize = 4000;

/// Una entrada de la tabla.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LongTool {
    /// Nombre estable (`^[a-z0-9][a-z0-9_-]{0,63}$`): va a `tool_jobs.name` y a los eventos.
    pub name: String,
    /// Roles a los que se aplica.
    pub roles: Vec<String>,
    /// Primeras palabras del comando simple (`["cargo", "test"]`).
    pub command: Vec<String>,
    /// Plazo máximo de la herramienta (1..=7200 s). Vencido, se mata.
    pub timeout_secs: u32,
    /// Filtro de `rtk pipe -f` para el resumen; sin él, RTK resume como log.
    #[serde(default)]
    pub rtk_filter: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct LongToolFile {
    #[serde(default)]
    tool: Vec<LongTool>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LongToolsError {
    #[error("long_tools.toml ilegible: {0}")]
    Parse(String),
    #[error("long_tools.toml: {0}")]
    Invalid(String),
}

/// La tabla validada.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LongTools {
    tools: Vec<LongTool>,
}

impl LongTools {
    pub fn parse(text: &str) -> Result<Self, LongToolsError> {
        let file: LongToolFile =
            toml::from_str(text).map_err(|e| LongToolsError::Parse(e.to_string()))?;
        Self::new(file.tool)
    }

    pub fn new(tools: Vec<LongTool>) -> Result<Self, LongToolsError> {
        let invalid = |m: String| Err(LongToolsError::Invalid(m));
        if tools.len() > MAX_ENTRIES {
            return invalid(format!("más de {MAX_ENTRIES} entradas"));
        }
        let mut names = std::collections::HashSet::new();
        for t in &tools {
            if !valid_name(&t.name) {
                return invalid(format!("nombre inválido {:?}", t.name));
            }
            if !names.insert(t.name.as_str()) {
                return invalid(format!("nombre repetido {:?}", t.name));
            }
            if t.roles.is_empty() || t.roles.iter().any(|r| r.trim().is_empty()) {
                return invalid(format!("{}: roles vacíos", t.name));
            }
            if t.command.is_empty()
                || t.command.len() > MAX_PREFIX_WORDS
                || t.command.iter().any(|w| !valid_word(w))
            {
                return invalid(format!(
                    "{}: el prefijo son 1..{MAX_PREFIX_WORDS} palabras simples",
                    t.name
                ));
            }
            if !(1..=MAX_TIMEOUT_SECS).contains(&t.timeout_secs) {
                return invalid(format!(
                    "{}: timeout_secs fuera de 1..={MAX_TIMEOUT_SECS}",
                    t.name
                ));
            }
            if let Some(filter) = &t.rtk_filter
                && !valid_filter(filter)
            {
                return invalid(format!("{}: rtk_filter inválido {filter:?}", t.name));
            }
        }
        Ok(Self { tools })
    }

    /// Las entradas de un rol (lo que el worker escribe en `pep.json`).
    pub fn for_role(&self, role: &str) -> Vec<LongTool> {
        self.tools
            .iter()
            .filter(|t| t.roles.iter().any(|r| r == role))
            .cloned()
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }
}

/// La entrada que marca `input` como herramienta larga para `role`, si alguna lo hace. Solo
/// `Bash` con un comando simple cuyo prefijo coincide palabra por palabra.
pub fn matching<'a>(
    tools: &'a [LongTool],
    role: &str,
    tool: &str,
    input: &serde_json::Value,
) -> Option<&'a LongTool> {
    if tool != "Bash" {
        return None;
    }
    let object = input.as_object()?;
    // Con `run_in_background` la CLI ya lo corre aparte; con otras claves, no se sabe qué hace.
    if object
        .keys()
        .any(|k| !matches!(k.as_str(), "command" | "description" | "timeout"))
    {
        return None;
    }
    let command = object.get("command")?.as_str()?;
    let words = single_simple_command(command)?;
    tools.iter().find(|t| {
        t.roles.iter().any(|r| r == role)
            && words.len() >= t.command.len()
            && words.iter().zip(&t.command).all(|(w, p)| w == p)
    })
}

/// `job_ref` que ve el agente: `lt-` + 16 hex del hash del artefacto (el host lo recalcula).
pub fn job_ref(artifact_hash: &str) -> Option<String> {
    let prefix = artifact_hash.get(..16)?;
    prefix
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        .then(|| format!("lt-{prefix}"))
}

/// Las palabras del comando si es uno solo y simple.
fn single_simple_command(command: &str) -> Option<Vec<String>> {
    let trimmed = command.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_COMMAND_CHARS
        || trimmed.chars().any(|c| {
            matches!(
                c,
                ';' | '&' | '|' | '<' | '>' | '(' | ')' | '`' | '$' | '\n' | '\r'
            ) || (c.is_control() && c != '\t')
        })
    {
        return None;
    }
    let mut parsed = shell::parse(trimmed);
    if parsed.truncated || parsed.ambiguous || parsed.commands.len() != 1 {
        return None;
    }
    let cmd = parsed.commands.pop()?;
    if !cmd.redirects.is_empty() || cmd.words.is_empty() {
        return None;
    }
    let words = cmd.words;
    // Una asignación delante (`FOO=1 cargo test`) cambia el entorno: no es el comando de la tabla.
    (!words.first()?.contains('=')).then_some(words)
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

fn valid_word(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 64
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':'))
}

fn valid_filter(filter: &str) -> bool {
    let bytes = filter.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn table() -> Vec<LongTool> {
        LongTools::parse(
            r#"
[[tool]]
name = "cargo-test"
roles = ["dev"]
command = ["cargo", "test"]
timeout_secs = 1800
rtk_filter = "cargo-test"

[[tool]]
name = "make-build"
roles = ["dev", "sre"]
command = ["make", "build"]
timeout_secs = 600
"#,
        )
        .unwrap()
        .for_role("dev")
    }

    fn bash(command: &str) -> serde_json::Value {
        json!({ "command": command })
    }

    #[test]
    fn a_simple_command_with_the_prefix_is_long() {
        let tools = table();
        let hit = matching(
            &tools,
            "dev",
            "Bash",
            &bash("cargo test --workspace -- --nocapture"),
        );
        assert_eq!(hit.map(|t| t.name.as_str()), Some("cargo-test"));
        let hit = matching(
            &tools,
            "dev",
            "Bash",
            &json!({ "command": "make build", "description": "build", "timeout": 600000 }),
        );
        assert_eq!(hit.map(|t| t.name.as_str()), Some("make-build"));
    }

    #[test]
    fn anything_else_runs_inline() {
        let tools = table();
        for command in [
            "cargo testx",
            "cargo build",
            "cargo",
            "cd crates && cargo test",
            "cargo test; echo listo",
            "cargo test | tail",
            "cargo test > out.txt",
            "cargo test &",
            "FOO=1 cargo test",
            "cargo test $(cat args)",
            "cargo test `cat args`",
            "(cargo test)",
            "cargo test\necho otra",
            // QA de E3-S4: metacaracteres entre comillas, otro programa delante, mayúsculas,
            // espacios invisibles y controles.
            "cargo test \"a;b\"",
            "cargo test 'a|b'",
            "cargo test \"$HOME\"",
            "env cargo test",
            "exec cargo test",
            "command cargo test",
            "sh -c cargo test",
            "Cargo test",
            "cargo\u{200b} test",
            "cargo test\r--lib",
            "cargo test\u{0}",
            "cargo test\u{1b}[2K",
            "",
        ] {
            assert!(
                matching(&tools, "dev", "Bash", &bash(command)).is_none(),
                "{command:?}"
            );
        }
        assert!(matching(&tools, "reviewer", "Bash", &bash("cargo test")).is_none());
        assert!(matching(&tools, "dev", "Read", &bash("cargo test")).is_none());
        let background = json!({ "command": "cargo test", "run_in_background": true });
        assert!(matching(&tools, "dev", "Bash", &background).is_none());
        let long = format!("cargo test {}", "x".repeat(MAX_COMMAND_CHARS));
        assert!(matching(&tools, "dev", "Bash", &bash(&long)).is_none());
    }

    #[test]
    fn invalid_tables_are_rejected() {
        for text in [
            "[[tool]]\nname = \"A\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 1",
            "[[tool]]\nname = \"a\"\nroles = []\ncommand = [\"x\"]\ntimeout_secs = 1",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = []\ntimeout_secs = 1",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"a b\"]\ntimeout_secs = 1",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 0",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 7201",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 1\nrtk_filter = \"X y\"",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 1\nextra = 1",
            "[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"x\"]\ntimeout_secs = 1\n[[tool]]\nname = \"a\"\nroles = [\"dev\"]\ncommand = [\"y\"]\ntimeout_secs = 1",
        ] {
            assert!(LongTools::parse(text).is_err(), "{text}");
        }
        assert!(LongTools::parse("").unwrap().is_empty());
    }

    #[test]
    fn the_job_ref_comes_from_the_hash() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(job_ref(hash).as_deref(), Some("lt-0123456789abcdef"));
        assert_eq!(job_ref("corto"), None);
        assert_eq!(job_ref("0123456789ABCDEF0123"), None);
    }

    #[test]
    fn the_policies_table_parses() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../policies/long_tools.toml"
        );
        let text = std::fs::read_to_string(path).unwrap();
        LongTools::parse(&text).unwrap();
    }
}
