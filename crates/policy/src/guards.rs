//! Denegaciones fijas en código, antes de clasificar y de Cedar (H15 y H17, ADR-0045). No son
//! una política configurable ni se abren con aprobación:
//!
//! - `proc_environ` (H15): protege el entorno de un proceso en `/proc/<pid>/environ` (invariante 5).
//!   Es texto, no un sandbox: un comando ofuscado (base64, un intérprete) puede pasar. La regla es
//!   amplia a propósito (ante la duda, deny): cualquier mención de `environ` junto a `proc`, una
//!   ruta de `/proc` con comodines o expansiones, o el directorio entero de un proceso.
//! - `nested_cli` (H17, T-22): impide que `Bash` lance una sesión hija de la CLI de Claude Code
//!   (que arrancaría sin hooks —ni RTK, ni la guarda de `Read`, ni el PEP— heredando las
//!   credenciales inyectadas en la corrida). Es texto, no un sandbox: no cierra un script escrito
//!   con `Write` y corrido después, una copia del binario con otro nombre hecha en dos pasos, un
//!   nombre armado por partes (`c=cla; ${c}ude`) ni base64.

use crate::rules::{
    EXEC_ENV_VARS, INTERPRETERS, READ_ONLY, git_exec_key, has_flag, positionals, quoted_strings,
    sed_exec_texts, strip_wrappers,
};
use crate::shell::simple_commands;
use crate::tools::canonical_tool;

/// Motivo del deny por `/proc/*/environ`, con el que queda en `policy.decided`.
pub const PROC_ENVIRON: &str = "proc_environ";

/// Motivo del deny por CLI anidada de Claude Code, con el que queda en `policy.decided`.
pub const NESTED_CLI: &str = "nested_cli";

/// Tope de recursión al inspeccionar comandos anidados o argumentos con espacios.
const MAX_NESTED_DEPTH: usize = 6;

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
const JS_TOOLS: &[&str] = &[
    "node", "nodejs", "bun", "deno", "npx", "pnpx", "bunx", "npm", "pnpm", "yarn",
];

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

/// Si una llamada a `Bash` intenta lanzar una CLI anidada de Claude Code, el comando que lo delata.
pub fn nested_cli(tool: &str, input: &serde_json::Value) -> Option<String> {
    if canonical_tool(tool) != "Bash" {
        return None;
    }
    let command = input.get("command").and_then(serde_json::Value::as_str)?;
    nested_cli_text(command, 0, true).then(|| command.to_owned())
}

/// Inspecciona texto de shell partido en comandos simples. `allow_arg_rule` habilita la regla
/// amplia de lanzadores (`claude` como argumento de un programa no `READ_ONLY` ni `git`), y se
/// apaga al re-partir un argumento con espacios para evitar falsos positivos en texto libre.
fn nested_cli_text(src: &str, depth: usize, allow_arg_rule: bool) -> bool {
    simple_commands(src)
        .iter()
        .any(|words| nested_cli_simple(words, depth, allow_arg_rule))
}

fn nested_cli_simple(words: &[String], depth: usize, allow_arg_rule: bool) -> bool {
    // Regla 4: cualquier palabra que sea una ruta cuyo último componente es exactamente `claude`.
    if words.iter().any(|w| is_claude_path(w)) {
        return true;
    }

    // Variables de entorno que ejecutan comandos (`GIT_SSH_COMMAND='claude -p x' git fetch`).
    for (_, value) in words
        .iter()
        .take_while(|w| w.contains('=') && !w.starts_with('-'))
        .filter_map(|w| w.split_once('='))
        .filter(|(name, _)| EXEC_ENV_VARS.contains(name))
    {
        if opaque_hits_claude(value, depth) {
            return true;
        }
    }

    let unwrapped = strip_wrappers(words);
    let Some(first) = unwrapped.first() else {
        return false;
    };

    // `env -S "claude -p x"` deja el comando entero en la primera palabra.
    if first.contains(char::is_whitespace)
        && depth < MAX_NESTED_DEPTH
        && nested_cli_text(&unwrapped.join(" "), depth + 1, allow_arg_rule)
    {
        return true;
    }

    let program = first.rsplit('/').next().unwrap_or(first);
    let args: Vec<&str> = unwrapped[1..].iter().map(String::as_str).collect();

    // Regla 1: el programa es `claude`.
    if program == "claude" {
        return true;
    }

    // Regla 5: distribución de npm (`claude-code` o `@anthropic-ai/`) con runtimes/gestores JS.
    if JS_TOOLS.contains(&program) && args.iter().any(|a| mentions_claude_npm(a)) {
        return true;
    }

    // Regla 2: shells (`-c`, `-lc`, ...), `eval`, `alias`, intérpretes, `git` exec config, `awk` y `sed`.
    if SHELLS.contains(&program) {
        if let Some(cmd) = shell_c_command(&args)
            && depth < MAX_NESTED_DEPTH
            && nested_cli_text(cmd, depth + 1, true)
        {
            return true;
        }
    } else if program == "eval" {
        return depth < MAX_NESTED_DEPTH && nested_cli_text(&args.join(" "), depth + 1, true);
    } else if program == "alias" {
        return depth < MAX_NESTED_DEPTH
            && args
                .iter()
                .filter_map(|a| a.split_once('=').map(|(_, body)| body))
                .any(|body| nested_cli_text(body, depth + 1, true));
    } else if INTERPRETERS.contains(&program) || program == "nodejs" {
        let code = args
            .iter()
            .position(|a| matches!(*a, "-c" | "-e" | "-E" | "--eval" | "-r" | "-p" | "--print"))
            .filter(|&i| i + 1 < args.len())
            .map(|i| args[i + 1..].join(" "));
        if let Some(code) = code
            && opaque_hits_claude(&code, depth)
        {
            return true;
        }
    } else if program == "git" {
        return git_exec_hits_claude(&args, depth);
    } else if matches!(program, "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk") {
        return awk_hits_claude(&args, depth);
    } else if matches!(program, "sed" | "gsed")
        && sed_exec_texts(&args)
            .iter()
            .any(|text| opaque_hits_claude(text, depth))
    {
        return true;
    }

    // Regla 3: lanzadores desconocidos. Salvedad para programas de solo lectura (`git` ya retornó).
    if READ_ONLY.contains(&program) {
        return false;
    }

    for arg in &args {
        if allow_arg_rule && *arg == "claude" {
            return true;
        }
        if arg.contains(char::is_whitespace)
            && depth < MAX_NESTED_DEPTH
            && nested_cli_text(arg, depth + 1, false)
        {
            return true;
        }
    }

    false
}

/// Ruta (contiene `/`) cuyo último componente es exactamente `claude`.
fn is_claude_path(word: &str) -> bool {
    word.contains('/') && word.trim_end_matches('/').rsplit('/').next() == Some("claude")
}

fn mentions_claude_npm(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    lower.contains("claude-code") || lower.contains("@anthropic-ai/")
}

/// Extrae el comando de `-c` (también en grupos como `-lc`, `-ec`, y con `--` antes del comando).
fn shell_c_command<'a>(args: &[&'a str]) -> Option<&'a str> {
    let i = args.iter().position(|a| {
        a.starts_with('-') && !a.starts_with("--") && a[1..].chars().any(|c| c == 'c')
    })?;
    args[i + 1..].iter().find(|a| **a != "--").copied()
}

/// Texto opaco (código en línea de intérpretes, `git -c alias.x='!…'`, etc.): si contiene un
/// comando cuyo programa es `claude`, una ruta a `claude`, o la palabra `claude` sola entre
/// comillas (p. ej. `["claude", "-p"]`).
fn opaque_hits_claude(text: &str, depth: usize) -> bool {
    let stripped = text.trim_start().trim_start_matches('!');
    if depth < MAX_NESTED_DEPTH && nested_cli_text(stripped, depth + 1, true) {
        return true;
    }
    for quoted in quoted_strings(text) {
        let trimmed = quoted.trim();
        if trimmed == "claude" || is_claude_path(trimmed) {
            return true;
        }
        if depth < MAX_NESTED_DEPTH && nested_cli_text(trimmed, depth + 1, false) {
            return true;
        }
    }
    false
}

fn git_exec_hits_claude(args: &[&str], depth: usize) -> bool {
    for window in args.windows(2) {
        if window[0] == "-c"
            && let Some((key, value)) = window[1].split_once('=')
            && git_exec_key(key, Some(value))
            && opaque_hits_claude(value, depth)
        {
            return true;
        }
    }
    let pos = positionals(
        args,
        &["-C", "-c", "--git-dir", "--work-tree", "--file", "-f"],
    );
    if pos.first() == Some(&"config") {
        let rest = &pos[1..];
        let reading = has_flag(
            args,
            &[
                "--get",
                "--get-all",
                "--get-regexp",
                "--list",
                "-l",
                "--show-origin",
            ],
        );
        if let Some(key) = rest.first()
            && !reading
            && rest.len() >= 2
            && git_exec_key(key, rest.get(1).copied())
            && opaque_hits_claude(&rest[1..].join(" "), depth)
        {
            return true;
        }
    }
    false
}

fn awk_hits_claude(args: &[&str], depth: usize) -> bool {
    let program = positionals(args, &["-F", "-v", "--assign", "--field-separator"])
        .first()
        .copied()
        .unwrap_or("");
    let compact: String = program.chars().filter(|c| !c.is_whitespace()).collect();
    let runs_commands = compact.contains("system(")
        || compact.contains("|\"")
        || compact.contains("|&")
        || compact.contains("|getline");
    runs_commands && opaque_hits_claude(program, depth)
}
