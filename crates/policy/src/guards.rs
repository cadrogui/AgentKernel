//! Denegaciones fijas en código, antes de clasificar y de Cedar (H15, ADR-0045). No son una
//! política configurable: protegen el token de la suscripción (`CLAUDE_CODE_OAUTH_TOKEN`), que
//! vive en el entorno de los procesos del agente y se lee en `/proc/<pid>/environ` (invariante 5).
//!
//! Es texto, no un sandbox: un comando ofuscado (base64, un intérprete) puede pasar. La regla es
//! amplia a propósito (ante la duda, deny): cualquier mención de `environ` junto a `proc`, una ruta
//! de `/proc` con comodines o expansiones, o el directorio entero de un proceso.

use crate::tools::canonical_tool;

/// Motivo del deny, con el que queda en `policy.decided`.
pub const PROC_ENVIRON: &str = "proc_environ";

/// Si la llamada puede leer el entorno de un proceso por `/proc`, el recurso que lo delata.
pub fn proc_environ(tool: &str, input: &serde_json::Value) -> Option<String> {
    let field = |name: &str| input.get(name).and_then(serde_json::Value::as_str);
    match canonical_tool(tool).as_str() {
        "Bash" => field("command").and_then(command_hit),
        "Read" | "Edit" | "MultiEdit" | "Write" | "NotebookEdit" | "Glob" | "LS" => {
            ["file_path", "notebook_path", "path", "pattern"]
                .iter()
                .filter_map(|k| field(k))
                .find(|p| path_hit(p, false))
                .map(str::to_owned)
        }
        // Grep lee el contenido de todo lo que recorre: cualquier ruta bajo /proc.
        "Grep" => ["path", "glob"]
            .iter()
            .filter_map(|k| field(k))
            .find(|p| path_hit(p, true))
            .map(str::to_owned),
        _ => None,
    }
}

/// Una ruta de archivo que es (o puede resolver a) un `environ` de `/proc`. Con `recursive`,
/// cualquier ruta bajo `/proc`.
fn path_hit(path: &str, recursive: bool) -> bool {
    let candidates = std::iter::once(path.to_owned()).chain(
        std::fs::canonicalize(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
    );
    for candidate in candidates {
        let parts: Vec<&str> = candidate
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.contains(&"proc") && parts.iter().any(|p| mentions_environ(p)) {
            return true;
        }
        if parts.first() != Some(&"proc") || !candidate.trim_start().starts_with('/') {
            continue;
        }
        if recursive || parts.iter().any(|p| *p == ".." || has_expansion(p)) {
            return true;
        }
    }
    false
}

/// `environ` como palabra (no `environment`).
fn mentions_environ(text: &str) -> bool {
    text.match_indices("environ").any(|(i, _)| {
        !text[i + "environ".len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn has_expansion(text: &str) -> bool {
    text.contains(['*', '?', '[', '{', '$', '`', '~'])
}

/// Un comando que lee el entorno de un proceso por `/proc`. Se miran el texto sin comillas ni
/// barras (`env""iron`, `/pr'o'c`) y cada ruta que empieza en `/proc`.
fn command_hit(command: &str) -> Option<String> {
    let plain: String = command
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    if plain.contains("proc") && mentions_environ(&plain) {
        return Some(command.to_owned());
    }
    let mut rest = plain.as_str();
    while let Some(i) = rest.find("/proc") {
        let token: String = rest[i..]
            .chars()
            .take_while(|c| {
                !c.is_whitespace() && !matches!(c, ';' | '|' | '&' | '<' | '>' | '(' | ')')
            })
            .collect();
        if proc_token_hit(&token) {
            return Some(command.to_owned());
        }
        rest = &rest[i + 5..];
    }
    None
}

/// Una ruta de `/proc` en un comando: con comodines o expansiones, con `..`, el propio `/proc` o
/// el directorio (o la tarea) de un proceso, que un `grep -r`, `tar` o `cp -r` leerían entero.
fn proc_token_hit(token: &str) -> bool {
    let Some(after) = token.strip_prefix("/proc") else {
        return false;
    };
    if !(after.is_empty() || after.starts_with('/')) {
        return false;
    }
    let parts: Vec<&str> = after
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let is_process = |p: &str| {
        p == "self"
            || p == "thread-self"
            || (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    if parts.iter().any(|p| *p == ".." || has_expansion(p)) {
        return true;
    }
    match parts.as_slice() {
        [] => true,
        [p] => is_process(p),
        [p, "task"] => is_process(p),
        [p, "task", t] => is_process(p) && is_process(t),
        [p, "root" | "cwd", ..] => is_process(p),
        _ => false,
    }
}
