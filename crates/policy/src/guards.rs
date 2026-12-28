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

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::rules::{
    FlockCommand, GitExecEntry, INTERPRETERS, READ_ONLY, RtkCommand, Unwrapped,
    collect_env_assignments, exec_env_values, git_exec_entries, interpreter_inline_code,
    interpreter_reads_stdin, make_eval_texts, normalize_env_split_readings, positionals,
    rg_exec_commands, sed_exec_texts, short_group_valued_flag, sort_exec_commands,
    strip_make_recipe_prefixes, strip_wrappers_detail_readings,
    strip_wrappers_detail_readings_with_assigns, tar_exec_commands, unwrap_flock, unwrap_rtk,
    words_byte_len,
};
use crate::shell::{
    self, LexMode, Redirect, RedirectOp, SYNTHETIC_EVAL_BASE_COST, TRUNCATED_SENTINEL,
};
use crate::tools::canonical_tool;

/// Motivo del deny por `/proc/*/environ`, con el que queda en `policy.decided`.
pub const PROC_ENVIRON: &str = "proc_environ";

/// Motivo del deny por CLI anidada de Claude Code, con el que queda en `policy.decided`.
pub const NESTED_CLI: &str = "nested_cli";

/// Tope de recursión al inspeccionar comandos anidados o argumentos con espacios.
const MAX_NESTED_DEPTH: usize = 6;

/// Presupuesto mínimo de bytes inspeccionados por `nested_cli` (256 KiB): evita falsos cortes en
/// comandos normales con varios niveles de anidamiento.
const MIN_NESTED_CLI_BUDGET: usize = 256 * 1024;

/// Presupuesto máximo de bytes inspeccionados por `nested_cli` (8 MiB): permite comandos grandes
/// legítimos (p. ej. `python3 -c` escribiendo textos extensos) y acota el peor caso aunque el
/// evento llegue cerca de `MAX_EVENT_BYTES` (1 MiB) en `ak-pep`. Si se agota, falla cerrado (deny).
const MAX_NESTED_CLI_BUDGET: usize = 8 * 1024 * 1024;

/// Factor sobre la longitud del comando para escalar el presupuesto entre el mínimo y el máximo.
const NESTED_CLI_BUDGET_MULTIPLIER: usize = 8;

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
const JS_TOOLS: &[&str] = &[
    "node", "nodejs", "bun", "deno", "npx", "pnpx", "bunx", "npm", "pnpm", "yarn",
];

/// Programas que no ejecutan a su argumento como binario arbitrario y quedan exentos de la regla
/// amplia de argumento suelto / re-partido (las demás reglas —programa, rutas fuera de `cwd`,
/// `JS_TOOLS`, intérpretes, `git`— siguen aplicando antes).
const NON_LAUNCHER_PROGRAMS: &[&str] = &[
    // Utilidades de archivos de `LOCAL_WRITE` + `rm`.
    "touch",
    "mkdir",
    "cp",
    "mv",
    "rmdir",
    "ln",
    "chmod",
    "chown",
    "tee",
    "tar",
    "unzip",
    "zip",
    "gzip",
    "gunzip",
    "patch",
    "rm",
    // Compilación, pruebas, paquetes y ejecutores por nombre de target.
    "cargo",
    "rustc",
    "rustup",
    "npm",
    "pnpm",
    "yarn",
    "pip",
    "pip3",
    "go",
    "gcc",
    "cc",
    "prettier",
    "eslint",
    "pytest",
    "ruff",
    "black",
    "make",
    "just",
    "task",
    "rake",
    // Consulta de PATH (`type` no ejecuta su argumento; `command -v`/`-V` se filtra arriba).
    "type",
    // Estructuras de control y pruebas del shell cuyos argumentos son expresiones, listas de
    // valores o patrones, no comandos (`for p in claude; do $p -p hi; done` sigue cayendo por
    // expansión en `$p`, R5; `[[` no es un lanzador ni se suma a `READ_ONLY`, E).
    "for",
    "case",
    "select",
    "[[",
    // Red, forja y clientes SQL.
    "gh",
    "curl",
    "wget",
    "psql",
    "mysql",
    "mariadb",
    "sqlite3",
    "clickhouse-client",
];

/// Tope de memoria para la caché de memoización de `nested_cli_simple` (2 MiB).
const MAX_SCAN_MEMO_BYTES: usize = 2 * 1024 * 1024;
const MAX_SCAN_MEMO_KEY_BYTES: usize = 16 * 1024;

/// Clave de memoización para `nested_cli_simple` (solo resultados `false` que no mutan `ScanCtx`).
///
/// Auditoría de todo lo que leen `nested_cli_simple` y `nested_cli_simple_prepared`:
/// - `words`: en la clave; determina las lecturas de `normalize_env_split_readings` y
///   `strip_wrappers_detail_readings` (y por tanto `detail` y `non_path_mask`).
/// - `depth`: en la clave; controla el tope `MAX_NESTED_DEPTH` (falla cerrado si hay `claude`).
/// - `allow_arg_rule`: en la clave; habilita la regla amplia de argumento suelto y re-partido de
///   argumentos con espacios en la regla 3.
/// - `check_local_assigns`: en la clave; activa la comprobación de `exec_env_values` sobre las
///   asignaciones locales del comando desenvuelto.
/// - `assigns` (`AssignIndex`): en la clave mediante `assign_scope` (`0` si no hay asignaciones
///   visibles en el texto; identificador monótono único por cada `AssignIndex` no vacío), porque
///   `git --config-env` consulta `assigns.var_hits_claude`.
/// - `ctx.left_cwd` y `ctx.saw_claude`: en la clave; además solo se inserta en `safe_simple` si
///   ambos permanecieron intactos tras comprobar el comando.
/// - `ctx.cwd`: no hace falta en la clave porque es inmutable durante toda la vida de `ScanCtx`.
/// - `ctx.budget`: no hace falta en la clave; si se agota, la comprobación devuelve `true` y no se
///   inserta en `safe_simple`, mientras que reutilizar un `false` ya verificado preserva el
///   veredicto semántico y evita recomputar sufijos repetidos.
#[derive(Hash, PartialEq, Eq)]
struct SimpleMemoKey {
    words: Vec<String>,
    depth: usize,
    allow_arg_rule: bool,
    check_local_assigns: bool,
    assign_scope: u64,
    left_cwd: bool,
    saw_claude: bool,
}

struct ScanCtx<'a> {
    cwd: Option<&'a str>,
    lex_mode: LexMode,
    piped_stdin: bool,
    piped_base_only: bool,
    in_exact_only: bool,
    saw_piped_producer: bool,
    input_bytes: usize,
    inherited_redirect_bytes: usize,
    synthetic_work: shell::SyntheticWork,
    synthetic_exact_work: shell::SyntheticWork,
    redirect_scan_left: usize,
    redirect_scan_exhausted: bool,
    budget: usize,
    /// Estado acumulado: algún `cd`/`pushd` hacia fuera de `cwd` (o sin destino) o un `ln` con
    /// origen fuera de `cwd` desactiva la exención de rutas relativas para el resto del análisis.
    left_cwd: bool,
    /// Estado acumulado: en algún nivel apareció `claude` (como palabra exacta, `./claude`,
    /// primera palabra de una asignación o ruta fuera de `cwd`).
    saw_claude: bool,
    /// Restos ya comprobados como seguros (`false` sin mutar `left_cwd`/`saw_claude`), evita
    /// recomputar el mismo sufijo tras múltiples lecturas (`env --u rtk rtk`).
    safe_simple: HashSet<SimpleMemoKey>,
    memo_bytes: usize,
    /// Secuencia de ámbitos de `AssignIndex` para separar entradas de `safe_simple` entre textos
    /// con distintas asignaciones visibles (`0` = sin asignaciones).
    assign_scope_seq: u64,
    #[cfg(test)]
    memo_enabled: bool,
}

impl<'a> ScanCtx<'a> {
    fn new_with_options(
        cwd: Option<&'a str>,
        command_len: usize,
        lex_mode: LexMode,
        piped_stdin: bool,
    ) -> Self {
        let budget = command_len
            .saturating_mul(NESTED_CLI_BUDGET_MULTIPLIER)
            .clamp(MIN_NESTED_CLI_BUDGET, MAX_NESTED_CLI_BUDGET);
        Self {
            cwd,
            lex_mode,
            piped_stdin,
            piped_base_only: false,
            in_exact_only: false,
            saw_piped_producer: false,
            input_bytes: command_len,
            inherited_redirect_bytes: 0,
            synthetic_work: shell::SyntheticWork::default(),
            synthetic_exact_work: shell::SyntheticWork::default(),
            redirect_scan_left: shell::redirect_scan_budget(command_len),
            redirect_scan_exhausted: false,
            budget,
            left_cwd: false,
            saw_claude: false,
            safe_simple: HashSet::new(),
            memo_bytes: 0,
            assign_scope_seq: 0,
            #[cfg(test)]
            memo_enabled: true,
        }
    }

    fn new_with_piped_base_only(
        cwd: Option<&'a str>,
        command_len: usize,
        lex_mode: LexMode,
    ) -> Self {
        let mut ctx = Self::new_with_options(cwd, command_len, lex_mode, true);
        ctx.piped_base_only = true;
        ctx
    }

    fn exact_work_used(&self) -> bool {
        self.synthetic_exact_work.is_used()
    }

    fn is_base_work_limited(&self) -> bool {
        self.synthetic_work.is_limited()
    }

    fn piped_eval_mode(&self) -> shell::PipedEvalMode {
        if !self.piped_stdin {
            shell::PipedEvalMode::Off
        } else if self.piped_base_only {
            shell::PipedEvalMode::BaseOnly
        } else if self.in_exact_only {
            shell::PipedEvalMode::ExactOnly
        } else {
            shell::PipedEvalMode::Both
        }
    }

    fn with_exact_only<R>(&mut self, exact_only: bool, f: impl FnOnce(&mut Self) -> R) -> R {
        let prev = self.in_exact_only;
        let saved_state = (exact_only && !prev).then_some((self.left_cwd, self.saw_claude));
        if exact_only {
            self.in_exact_only = true;
        }
        let res = f(self);
        self.in_exact_only = prev;
        if let Some((left_cwd, saw_claude)) = saved_state {
            self.left_cwd = left_cwd;
            self.saw_claude = saw_claude;
        }
        res
    }

    fn next_assign_scope(&mut self, assigns: &[(&str, &str)]) -> u64 {
        if assigns.is_empty() {
            0
        } else {
            self.assign_scope_seq += 1;
            self.assign_scope_seq
        }
    }

    fn is_redirect_scan_exhausted(&self) -> bool {
        self.redirect_scan_exhausted
    }

    fn charge_redirect_scan(&mut self, redirects: &[Redirect]) -> bool {
        if !self.piped_stdin {
            return true;
        }
        if self.redirect_scan_exhausted {
            return false;
        }
        if redirects.is_empty() {
            return true;
        }
        let cost = shell::redirect_scan_cost(redirects);
        if cost > self.redirect_scan_left {
            self.redirect_scan_left = 0;
            self.redirect_scan_exhausted = true;
            false
        } else {
            self.redirect_scan_left -= cost;
            true
        }
    }

    #[cfg(test)]
    fn set_redirect_scan_left(&mut self, left: usize) {
        self.redirect_scan_left = left;
        self.redirect_scan_exhausted = false;
    }

    fn is_safe_simple(
        &self,
        words: &[String],
        depth: usize,
        allow_arg_rule: bool,
        check_local_assigns: bool,
        assign_scope: u64,
    ) -> bool {
        #[cfg(test)]
        if !self.memo_enabled {
            return false;
        }
        if self.safe_simple.is_empty() || words_byte_len(words) > MAX_SCAN_MEMO_KEY_BYTES {
            return false;
        }
        let key = SimpleMemoKey {
            words: words.to_vec(),
            depth,
            allow_arg_rule,
            check_local_assigns,
            assign_scope,
            left_cwd: self.left_cwd,
            saw_claude: self.saw_claude,
        };
        self.safe_simple.contains(&key)
    }

    fn mark_safe_simple(
        &mut self,
        words: &[String],
        depth: usize,
        allow_arg_rule: bool,
        check_local_assigns: bool,
        assign_scope: u64,
    ) {
        if self.in_exact_only {
            return;
        }
        #[cfg(test)]
        if !self.memo_enabled {
            return;
        }
        let key_bytes = words_byte_len(words);
        if key_bytes > MAX_SCAN_MEMO_KEY_BYTES
            || self.memo_bytes.saturating_add(key_bytes) > MAX_SCAN_MEMO_BYTES
        {
            return;
        }
        let key = SimpleMemoKey {
            words: words.to_vec(),
            depth,
            allow_arg_rule,
            check_local_assigns,
            assign_scope,
            left_cwd: self.left_cwd,
            saw_claude: self.saw_claude,
        };
        if self.safe_simple.insert(key) {
            self.memo_bytes = self.memo_bytes.saturating_add(key_bytes);
        }
    }

    fn allow_relative(&self) -> bool {
        !self.left_cwd
    }

    /// Descuenta `bytes` del presupuesto acumulado; devuelve `false` si se agota (falla cerrado).
    fn consume(&mut self, bytes: usize) -> bool {
        let cost = bytes.max(1);
        if cost > self.budget {
            self.budget = 0;
            false
        } else {
            self.budget -= cost;
            true
        }
    }
}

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

#[cfg(test)]
std::thread_local! {
    static TEST_PIPED_READ_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_PIPED_LAST_FALLBACK_REASON: std::cell::Cell<(bool, bool)> =
        const { std::cell::Cell::new((false, false)) };
}

#[cfg(test)]
pub(crate) fn reset_test_piped_read_count() {
    TEST_PIPED_READ_COUNT.with(|c| c.set(0));
    TEST_PIPED_LAST_FALLBACK_REASON.with(|c| c.set((false, false)));
}

#[cfg(test)]
pub(crate) fn test_piped_read_count() -> usize {
    TEST_PIPED_READ_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn test_piped_last_fallback_reason() -> (bool, bool) {
    TEST_PIPED_LAST_FALLBACK_REASON.with(std::cell::Cell::get)
}

/// Si una llamada a `Bash` intenta lanzar una CLI anidada de Claude Code, el comando que lo delata.
///
/// A.4 (red de seguridad con veto) y T-22c-2b-1 D1 (tercera lectura con entrada por tubería):
/// 1. evalúa con el lexer nuevo (`LexMode::New`, sin entrada por tubería); si niega o el texto es
///    equivalente en el heredado (`is_legacy_equivalent`), termina;
/// 2. evalúa con `LexMode::New` y entrada por tubería (`piped_stdin = true`) en contexto propio;
///    si la pasada exacta trabajó y se agotó el recorrido de redirecciones o la pasada base quedó
///    `limited`, repite una vez en modo solo base (`main`) y toma el máximo entre el respaldo y la
///    lectura con dos pasadas (o solo el respaldo si se agotó el recorrido); si niega, termina;
/// 3. evalúa con el lexer heredado (`LexMode::Legacy`) en contexto propio y **solo si el heredado
///    niega vale el heredado**.
pub fn nested_cli(tool: &str, input: &serde_json::Value, cwd: Option<&str>) -> Option<String> {
    if canonical_tool(tool) != "Bash" {
        return None;
    }
    let command = input.get("command").and_then(serde_json::Value::as_str)?;
    let mut ctx_new = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, false);
    if nested_cli_text(command, 0, true, &mut ctx_new) {
        return Some(command.to_owned());
    }
    if shell::is_legacy_equivalent(command) {
        return None;
    }
    if ctx_new.saw_piped_producer {
        #[cfg(test)]
        TEST_PIPED_READ_COUNT.with(|c| c.set(c.get() + 1));
        let mut ctx_piped = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, true);
        let hit = nested_cli_text(command, 0, true, &mut ctx_piped);
        let exhausted = ctx_piped.is_redirect_scan_exhausted();
        let base_limited = ctx_piped.is_base_work_limited();
        if !exhausted && hit {
            return Some(command.to_owned());
        }
        if ctx_piped.exact_work_used() && (exhausted || base_limited) {
            #[cfg(test)]
            {
                TEST_PIPED_READ_COUNT.with(|c| c.set(c.get() + 1));
                TEST_PIPED_LAST_FALLBACK_REASON.with(|c| c.set((exhausted, base_limited)));
            }
            let mut ctx_base = ScanCtx::new_with_piped_base_only(cwd, command.len(), LexMode::New);
            if nested_cli_text(command, 0, true, &mut ctx_base)
                && !ctx_base.is_redirect_scan_exhausted()
            {
                return Some(command.to_owned());
            }
        }
    }
    let mut ctx_legacy = ScanCtx::new_with_options(cwd, command.len(), LexMode::Legacy, false);
    nested_cli_text(command, 0, true, &mut ctx_legacy).then(|| command.to_owned())
}

/// Igual que [`nested_cli`], pero forzando la tercera lectura en modo solo base (`main`, solo tests).
#[cfg(test)]
pub(crate) fn nested_cli_base_only(
    tool: &str,
    input: &serde_json::Value,
    cwd: Option<&str>,
) -> Option<String> {
    if canonical_tool(tool) != "Bash" {
        return None;
    }
    let command = input.get("command").and_then(serde_json::Value::as_str)?;
    let mut ctx_new = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, false);
    if nested_cli_text(command, 0, true, &mut ctx_new) {
        return Some(command.to_owned());
    }
    if shell::is_legacy_equivalent(command) {
        return None;
    }
    if ctx_new.saw_piped_producer {
        let mut ctx_base = ScanCtx::new_with_piped_base_only(cwd, command.len(), LexMode::New);
        if nested_cli_text(command, 0, true, &mut ctx_base)
            && !ctx_base.is_redirect_scan_exhausted()
        {
            return Some(command.to_owned());
        }
    }
    let mut ctx_legacy = ScanCtx::new_with_options(cwd, command.len(), LexMode::Legacy, false);
    nested_cli_text(command, 0, true, &mut ctx_legacy).then(|| command.to_owned())
}

/// Evalúa `nested_cli` en un único modo del lexer (solo tests).
#[cfg(test)]
pub(crate) fn nested_cli_with_mode(
    tool: &str,
    input: &serde_json::Value,
    cwd: Option<&str>,
    mode: LexMode,
) -> Option<String> {
    nested_cli_with_options(tool, input, cwd, mode, false)
}

/// Evalúa `nested_cli` en un único modo y bandera de entrada por tubería (solo tests).
#[cfg(test)]
pub(crate) fn nested_cli_with_options(
    tool: &str,
    input: &serde_json::Value,
    cwd: Option<&str>,
    mode: LexMode,
    piped_stdin: bool,
) -> Option<String> {
    nested_cli_with_options_tracked(tool, input, cwd, mode, piped_stdin).0
}

/// Igual que [`nested_cli_with_options`], devolviendo también si se agotó el presupuesto de
/// recorrido de redirecciones (solo tests).
#[cfg(test)]
pub(crate) fn nested_cli_with_options_tracked(
    tool: &str,
    input: &serde_json::Value,
    cwd: Option<&str>,
    mode: LexMode,
    piped_stdin: bool,
) -> (Option<String>, bool) {
    if canonical_tool(tool) != "Bash" {
        return (None, false);
    }
    let Some(command) = input.get("command").and_then(serde_json::Value::as_str) else {
        return (None, false);
    };
    let mut ctx = ScanCtx::new_with_options(cwd, command.len(), mode, piped_stdin);
    let hit = nested_cli_text(command, 0, true, &mut ctx).then(|| command.to_owned());
    (hit, ctx.is_redirect_scan_exhausted())
}

/// Igual que [`nested_cli`], pero con la caché de memoización apagada (solo tests).
#[cfg(test)]
pub(crate) fn nested_cli_without_cache(
    tool: &str,
    input: &serde_json::Value,
    cwd: Option<&str>,
) -> Option<String> {
    if canonical_tool(tool) != "Bash" {
        return None;
    }
    let command = input.get("command").and_then(serde_json::Value::as_str)?;
    let mut ctx_new = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, false);
    ctx_new.memo_enabled = false;
    if nested_cli_text(command, 0, true, &mut ctx_new) {
        return Some(command.to_owned());
    }
    if shell::is_legacy_equivalent(command) {
        return None;
    }
    if ctx_new.saw_piped_producer {
        let mut ctx_piped = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, true);
        ctx_piped.memo_enabled = false;
        let hit = nested_cli_text(command, 0, true, &mut ctx_piped);
        let exhausted = ctx_piped.is_redirect_scan_exhausted();
        let base_limited = ctx_piped.is_base_work_limited();
        if !exhausted && hit {
            return Some(command.to_owned());
        }
        if ctx_piped.exact_work_used() && (exhausted || base_limited) {
            let mut ctx_base = ScanCtx::new_with_piped_base_only(cwd, command.len(), LexMode::New);
            ctx_base.memo_enabled = false;
            if nested_cli_text(command, 0, true, &mut ctx_base)
                && !ctx_base.is_redirect_scan_exhausted()
            {
                return Some(command.to_owned());
            }
        }
    }
    let mut ctx_legacy = ScanCtx::new_with_options(cwd, command.len(), LexMode::Legacy, false);
    ctx_legacy.memo_enabled = false;
    nested_cli_text(command, 0, true, &mut ctx_legacy).then(|| command.to_owned())
}

/// Inspecciona texto de shell partido en comandos simples. `allow_arg_rule` habilita la regla
/// amplia de lanzadores (`claude` como argumento de un programa que puede lanzar binarios), y se
/// apaga al re-partir un argumento con espacios libre para evitar falsos positivos.
fn nested_cli_text(src: &str, depth: usize, allow_arg_rule: bool, ctx: &mut ScanCtx<'_>) -> bool {
    nested_cli_text_with_redirects(src, &[], depth, allow_arg_rule, ctx)
}

/// Igual que [`nested_cli_text`], propagando redirecciones heredadas del comando exterior (p. ej.
/// `eval bash <<< 'claude -p hi'`, `rtk run -c`, `flock -c`).
fn nested_cli_text_with_redirects(
    src: &str,
    inherited_redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(inherited_redirects) {
        return false;
    }
    if !ctx.consume(src.len()) {
        return true;
    }
    let mode = ctx.lex_mode;
    let piped_mode = ctx.piped_eval_mode();
    let mut parsed = shell::parse_for_eval(
        src,
        mode,
        piped_mode,
        ctx.input_bytes,
        &mut ctx.synthetic_work,
        &mut ctx.synthetic_exact_work,
    );
    if !ctx.piped_stdin
        && mode == LexMode::New
        && !ctx.saw_piped_producer
        && shell::has_piped_producer(&parsed.commands)
    {
        ctx.saw_piped_producer = true;
    }
    nested_cli_parsed_with_redirects(&mut parsed, inherited_redirects, depth, allow_arg_rule, ctx)
}

/// Evalúa un [`shell::Parsed`] ya armado en `nested_cli` (solo tests, C2).
#[cfg(test)]
pub(crate) fn nested_cli_parsed_for_test(
    command: &str,
    parsed: &shell::Parsed,
    cwd: Option<&str>,
) -> bool {
    let mut ctx = ScanCtx::new_with_options(cwd, command.len(), LexMode::New, true);
    let mut cloned = parsed.clone();
    let hit = nested_cli_parsed_with_redirects(&mut cloned, &[], 0, true, &mut ctx);
    assert!(
        !ctx.is_redirect_scan_exhausted(),
        "nested_cli_parsed_for_test agotó redirect_scan en {command:?}"
    );
    hit
}

fn nested_cli_parsed_with_redirects(
    parsed: &mut shell::Parsed,
    inherited_redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let mode = ctx.lex_mode;
    // D11: al superar el tope de profundidad del lexer, `nested_cli` niega siempre.
    if parsed.truncated {
        return true;
    }
    if !inherited_redirects.is_empty() {
        if shell::inherited_redirects_exceed_cap(
            parsed.commands.len(),
            inherited_redirects,
            ctx.input_bytes,
            &mut ctx.inherited_redirect_bytes,
        ) {
            return true;
        }
        if parsed.commands.is_empty() {
            parsed.commands.push(crate::shell::SimpleCommand {
                words: Vec::new(),
                redirects: inherited_redirects.to_vec(),
                terminator: crate::shell::Terminator::End,
                piped_to_next: false,
                piped_base: false,
                in_background: false,
                group: None,
                cwd_group: None,
                stage: None,
                deferred_scope: None,
                parent_builtin: None,
                words_assign_kind: Vec::new(),
                words_quoted: Vec::new(),
                pass_id: 0,
            });
        } else {
            for cmd in &mut parsed.commands {
                cmd.redirects.extend_from_slice(inherited_redirects);
            }
        }
    }
    let mut all_cmds = Vec::with_capacity(parsed.commands.len());
    for cmd in &parsed.commands {
        let norm = normalize_env_split_readings(&cmd.words, false, mode);
        if norm.exhausted {
            return true;
        }
        all_cmds.push((
            Cow::Borrowed(cmd.words.as_slice()),
            cmd.words_assign_kind.as_slice(),
            cmd.words_quoted.as_slice(),
            cmd.redirects.as_slice(),
        ));
        for exp in norm.expanded {
            all_cmds.push((Cow::Owned(exp), &[], &[], cmd.redirects.as_slice()));
        }
    }
    let mut reading_words: Vec<&[String]> = Vec::with_capacity(all_cmds.len());
    let mut reading_redirects: Vec<&[Redirect]> = Vec::with_capacity(all_cmds.len());
    let mut details: Vec<Unwrapped<'_>> = Vec::with_capacity(all_cmds.len());
    for (words, assign_kinds, words_quoted, redirects) in &all_cmds {
        let (base, alt) =
            strip_wrappers_detail_readings_with_assigns(words, assign_kinds, words_quoted, mode);
        reading_words.push(words.as_ref());
        reading_redirects.push(redirects);
        details.push(base);
        if let Some(alt_u) = alt {
            reading_words.push(words.as_ref());
            reading_redirects.push(redirects);
            details.push(alt_u);
        }
    }
    let non_path_masks: Vec<NonPathMask> = reading_words
        .iter()
        .zip(&details)
        .map(|(words, detail)| non_path_word_mask(words, detail.words))
        .collect();

    // Si algún comando sale de `cwd` (`cd`/`pushd` fuera de `cwd` o `ln` desde fuera de `cwd`),
    // el estado se acumula en `ScanCtx` para todos los niveles posteriores.
    if !ctx.left_cwd && leaves_cwd(&details, ctx.cwd) {
        ctx.left_cwd = true;
    }

    // Mención exacta de `claude` acumulada en `ScanCtx` para detectar expansiones en el nombre
    // del programa incluso en shells anidados o comandos desenvueltos (`rtk`, `find -exec`, etc.).
    if !ctx.saw_claude
        && mentions_exact_claude(&reading_words, &reading_redirects, &non_path_masks, ctx)
    {
        ctx.saw_claude = true;
    }
    if ctx.is_redirect_scan_exhausted() {
        return false;
    }

    // Asignaciones presentes en el texto (`FOO='claude -p x'; git --config-env=...`, `export ...`).
    let assigns: Vec<(&str, &str)> = reading_words
        .iter()
        .zip(&details)
        .flat_map(|(words, detail)| collect_env_assignments(words, detail))
        .collect();

    // Variables de entorno ejecutables a nivel de texto (incluye pares `GIT_CONFIG_KEY_0` +
    // `GIT_CONFIG_VALUE_0` repartidos entre comandos simples del mismo script, B5).
    for value in exec_env_values(&assigns, mode) {
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
        if opaque_hits_claude(&value, depth, false, ctx) {
            return true;
        }
    }

    let assign_scope = ctx.next_assign_scope(&assigns);
    let mut assign_index = AssignIndex::new(&assigns, assign_scope);
    for (((words, redirects), detail), mask) in reading_words
        .iter()
        .zip(&reading_redirects)
        .zip(&details)
        .zip(&non_path_masks)
    {
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
        if nested_cli_simple_prepared(
            words,
            redirects,
            detail,
            mask,
            depth,
            allow_arg_rule,
            false,
            &mut assign_index,
            ctx,
        ) {
            return true;
        }
    }
    false
}

fn contains_claude_ci(text: &str) -> bool {
    text.as_bytes()
        .windows(6)
        .any(|w| w.eq_ignore_ascii_case(b"claude"))
}

fn words_contain_claude_ci(words: &[String]) -> bool {
    words.iter().any(|w| contains_claude_ci(w))
}

/// Desciende a `nested_cli_text` o falla cerrado al alcanzar `MAX_NESTED_DEPTH` si el texto
/// restante menciona `claude` (sin distinguir mayúsculas).
fn nested_cli_text_nested(
    src: &str,
    depth: usize,
    allow_arg_rule: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    nested_cli_text_nested_with_redirects(src, &[], depth, allow_arg_rule, ctx)
}

/// Igual que [`nested_cli_text_nested`], propagando redirecciones heredadas del comando exterior.
fn nested_cli_text_nested_with_redirects(
    src: &str,
    redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    if depth >= MAX_NESTED_DEPTH {
        return contains_claude_ci(src) || redirects_contain_claude_ci(redirects, ctx);
    }
    nested_cli_text_with_redirects(src, redirects, depth + 1, allow_arg_rule, ctx)
}

fn redirects_contain_claude_ci(redirects: &[Redirect], ctx: &mut ScanCtx<'_>) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    redirects.iter().any(|r| {
        (!r.is_fd_dup() && contains_claude_ci(&r.target))
            || r.heredoc
                .as_ref()
                .is_some_and(|hd| contains_claude_ci(&hd.body))
    })
}

/// Desciende a `nested_cli_simple` o falla cerrado al alcanzar `MAX_NESTED_DEPTH` si las palabras
/// o redirecciones restantes mencionan `claude` (sin distinguir mayúsculas).
#[allow(clippy::too_many_arguments)]
fn nested_cli_simple_nested(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    check_local_assigns: bool,
    assigns: &mut AssignIndex<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    if depth >= MAX_NESTED_DEPTH {
        return words_contain_claude_ci(words) || redirects_contain_claude_ci(redirects, ctx);
    }
    nested_cli_simple(
        words,
        redirects,
        depth + 1,
        allow_arg_rule,
        check_local_assigns,
        assigns,
        ctx,
    )
}

#[allow(clippy::too_many_arguments)]
fn nested_cli_simple(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    check_local_assigns: bool,
    assigns: &mut AssignIndex<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    let assign_scope = assigns.scope_id();
    // L-1048: `safe_simple` no incluye `redirects` en su clave; con redirecciones no se consulta
    // ni se llena.
    if redirects.is_empty()
        && ctx.is_safe_simple(
            words,
            depth,
            allow_arg_rule,
            check_local_assigns,
            assign_scope,
        )
    {
        return false;
    }
    if !ctx.consume(2usize.saturating_add(words_byte_len(words))) {
        return true;
    }
    let state_before = (ctx.left_cwd, ctx.saw_claude);
    let mode = ctx.lex_mode;
    let norm = normalize_env_split_readings(words, false, mode);
    if norm.exhausted {
        return true;
    }
    for w in std::iter::once(words).chain(norm.expanded.iter().map(Vec::as_slice)) {
        let (base, alt) = strip_wrappers_detail_readings(w, mode);
        for detail in [Some(base), alt].into_iter().flatten() {
            if ctx.is_redirect_scan_exhausted() {
                return false;
            }
            let mask = non_path_word_mask(w, detail.words);
            if nested_cli_simple_prepared(
                w,
                redirects,
                &detail,
                &mask,
                depth,
                allow_arg_rule,
                check_local_assigns,
                assigns,
                ctx,
            ) {
                return true;
            }
        }
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
    }
    if redirects.is_empty()
        && !ctx.is_redirect_scan_exhausted()
        && (ctx.left_cwd, ctx.saw_claude) == state_before
    {
        ctx.mark_safe_simple(
            words,
            depth,
            allow_arg_rule,
            check_local_assigns,
            assign_scope,
        );
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn nested_cli_simple_prepared(
    words: &[String],
    redirects: &[Redirect],
    detail: &Unwrapped<'_>,
    non_path_mask: &NonPathMask,
    depth: usize,
    allow_arg_rule: bool,
    check_local_assigns: bool,
    assigns: &mut AssignIndex<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    let unwrapped = detail.words;

    // Regla 4: cualquier ruta cuyo último componente es `claude` y no queda léxicamente en `cwd`.
    // Los scripts de `sed` y patrones de `grep`/`rg` no son rutas (A4).
    // D2.3: también se revisa cada destino de redirección real (salvo duplicación de descriptor;
    // los sintéticos de tubería se ignoran, T-22c-2b-1 D3).
    if words.iter().enumerate().any(|(idx, w)| {
        !non_path_mask.contains(idx) && is_claude_path_outside(w, ctx.cwd, ctx.allow_relative())
    }) || redirects
        .iter()
        .filter(|r| !r.synthetic && !r.is_fd_dup())
        .any(|r| is_claude_path_outside(&r.target, ctx.cwd, ctx.allow_relative()))
    {
        return true;
    }

    // Variables de entorno que ejecutan comandos (cuando no vienen ya evaluadas por
    // `nested_cli_text`, p. ej. tras desenvolver `rtk`, `flock` o `find -exec`).
    if check_local_assigns {
        let local_assigns = collect_env_assignments(words, detail);
        for value in exec_env_values(&local_assigns, ctx.lex_mode) {
            if opaque_hits_claude(&value, depth, false, ctx) {
                return true;
            }
        }
    }

    #[cfg(test)]
    let use_c_shortcut = ctx.memo_enabled;
    #[cfg(not(test))]
    let use_c_shortcut = true;

    // B.1 y T-22c-2b-1 D3 + B2: si tras desenvolver los envoltorios no queda programa y el
    // envoltorio arranca un shell (`sudo -s|-i|--shell|--login`, `unshare`, `nsenter`), se
    // revisan aquí los here-strings (reales o sintéticos) como texto de comando; el resto queda
    // como en `main` (solo here-strings reales con `here_strings_hit_claude`).
    let Some(first) = unwrapped.first() else {
        if detail.spawns_shell_when_empty
            && shell_here_strings_hit_claude(redirects, depth, use_c_shortcut, ctx)
        {
            return true;
        }
        return here_strings_hit_claude(redirects, depth, allow_arg_rule, false, ctx);
    };

    if first == TRUNCATED_SENTINEL {
        return true;
    }

    // Expansión en el nombre del programa (último componente, sin contar `~` inicial) junto a una
    // mención exacta de `claude` en el mismo texto o en un nivel exterior (`$(which claude) -p x`,
    // `c=claude; rtk $c -p x`, `find /usr/local -name claude -exec {} -p hi \;`).
    if ctx.saw_claude && program_has_expansion(first) {
        return true;
    }

    // `env -S "claude -p x"` deja el comando entero en la primera palabra.
    if first.contains(char::is_whitespace)
        && nested_cli_text_nested_with_redirects(
            &unwrapped.join(" "),
            redirects,
            depth,
            allow_arg_rule,
            ctx,
        )
    {
        return true;
    }

    let program = first.rsplit('/').next().unwrap_or(first);
    let args: Vec<&str> = unwrapped[1..].iter().map(String::as_str).collect();

    // Regla 1: el programa es `claude` (sin distinguir mayúsculas por macOS case-insensitive, B10).
    if program.eq_ignore_ascii_case("claude") {
        return true;
    }

    // `rtk`: lista blanca de subcomandos propios de solo lectura; el resto se desenvuelve.
    if program == "rtk" {
        let mut cur_args: &[&str] = &args;
        let mut cur_depth = depth;
        loop {
            match unwrap_rtk(cur_args).0 {
                RtkCommand::ReadOnly | RtkCommand::Other => return false,
                RtkCommand::Exec(inner) => {
                    if cur_depth >= MAX_NESTED_DEPTH {
                        return inner.iter().any(|w| contains_claude_ci(w))
                            || redirects_contain_claude_ci(redirects, ctx);
                    }
                    cur_depth += 1;
                    if inner
                        .first()
                        .is_some_and(|w| w.rsplit('/').next() == Some("rtk"))
                    {
                        cur_args = &inner[1..];
                        continue;
                    }
                    let offset = unwrapped.len() - inner.len();
                    return nested_cli_simple(
                        &unwrapped[offset..],
                        redirects,
                        cur_depth,
                        allow_arg_rule,
                        true,
                        assigns,
                        ctx,
                    );
                }
                RtkCommand::Shell(cmd) => {
                    return nested_cli_text_nested_with_redirects(
                        cmd, redirects, cur_depth, true, ctx,
                    );
                }
            }
        }
    }

    // `flock`: comando directo o `-c`/`--command` tras el archivo de bloqueo.
    if program == "flock" {
        return match unwrap_flock(&args) {
            FlockCommand::None => false,
            FlockCommand::Exec(inner) => {
                let offset = unwrapped.len() - inner.len();
                nested_cli_simple_nested(
                    &unwrapped[offset..],
                    redirects,
                    depth,
                    allow_arg_rule,
                    true,
                    assigns,
                    ctx,
                )
            }
            FlockCommand::Shell(cmd) => {
                nested_cli_text_nested_with_redirects(cmd, redirects, depth, true, ctx)
            }
        };
    }

    // `command` llega aquí solo con `-v`/`-V` (solo lectura) o sin argumentos.
    if program == "command" {
        return false;
    }

    // Regla 5: distribución de npm (`claude-code` o `@anthropic-ai/`) con runtimes/gestores JS.
    if JS_TOOLS.contains(&program) && args.iter().any(|a| mentions_claude_npm(a)) {
        return true;
    }

    // Regla 2: shells (`-c`, `-lc`, ... y here-strings reales/sintéticos), `eval`, `alias`,
    // intérpretes, `git`, `awk`, `sed`, `find`, `tar` y `make`.
    let mut scanned_c_cmd: Option<(Option<usize>, (bool, bool))> = None;
    if SHELLS.contains(&program) {
        if let Some((cmd_idx, cmd)) = shell_c_command(&args) {
            if use_c_shortcut {
                let Some(stable_state) = scan_c_command_until_stable(cmd, depth, ctx) else {
                    return true;
                };
                scanned_c_cmd = Some((cmd_idx, stable_state));
            } else if nested_cli_text_nested(cmd, depth, true, ctx) {
                return true;
            }
        }
        if shell_here_strings_hit_claude(redirects, depth, use_c_shortcut, ctx) {
            return true;
        }
    } else if program == "eval" {
        if depth >= MAX_NESTED_DEPTH {
            return args.iter().any(|a| contains_claude_ci(a))
                || redirects_contain_claude_ci(redirects, ctx);
        }
        return nested_cli_text_with_redirects(&args.join(" "), redirects, depth + 1, true, ctx);
    } else if program == "alias" {
        return args
            .iter()
            .filter_map(|a| a.split_once('=').map(|(_, body)| body))
            .any(|body| nested_cli_text_nested(body, depth, true, ctx));
    } else if INTERPRETERS.contains(&program) || program == "nodejs" {
        if let Some(code) = interpreter_inline_code(program, &args)
            && opaque_hits_claude(&code, depth, true, ctx)
        {
            return true;
        }
        // D2.2, punto 6c y T-22c-2b-1 B1: here-string (sintético solo si el intérprete lee su
        // programa de stdin; real como en `main`) y cuerpo de here-doc hacia un intérprete.
        let reads_stdin = interpreter_reads_stdin(program, &args);
        for r in redirects {
            if ctx.is_redirect_scan_exhausted() {
                return false;
            }
            if r.op == RedirectOp::HereString && (!r.synthetic || reads_stdin) {
                if r.synthetic
                    && !ctx.consume(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST))
                {
                    return true;
                }
                if ctx.with_exact_only(r.exact_only, |ctx| {
                    opaque_hits_claude(&r.target, depth, true, ctx)
                }) {
                    return true;
                }
            }
            if let Some(hd) = &r.heredoc
                && opaque_hits_claude(&hd.body, depth, true, ctx)
            {
                return true;
            }
        }
        // Los intérpretes corren un archivo o un módulo, no un binario del PATH: quedan exentos
        // de la regla del argumento suelto, salvo `bun exec`/`x`/`dlx` (H4, H8).
        if !(program == "bun" && is_js_exec_subcommand(&args)) {
            return false;
        }
    } else if program == "git" {
        return git_exec_hits_claude(&args, depth, assigns, ctx);
    } else if matches!(program, "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk") {
        return awk_hits_claude(&args, depth, ctx);
    } else if matches!(program, "sed" | "gsed") {
        return sed_exec_texts(&args)
            .iter()
            .any(|text| opaque_hits_claude(text, depth, false, ctx));
    } else if program == "find" {
        return find_exec_hits_claude(&args, redirects, depth, assigns, ctx);
    } else if program == "tar" {
        return tar_exec_commands(&args)
            .into_iter()
            .any(|cmd| nested_cli_text_nested(cmd, depth, true, ctx));
    } else if program == "rg" {
        if rg_exec_commands(&args)
            .into_iter()
            .any(|cmd| nested_cli_text_nested(cmd, depth, true, ctx))
        {
            return true;
        }
    } else if program == "sort" {
        if sort_exec_commands(&args)
            .into_iter()
            .any(|cmd| nested_cli_text_nested(cmd, depth, true, ctx))
        {
            return true;
        }
    } else if program == "make" {
        return make_eval_texts(&args).into_iter().any(|text| {
            let normalized = strip_make_recipe_prefixes(text);
            if depth >= MAX_NESTED_DEPTH {
                contains_claude_ci(&normalized)
            } else {
                opaque_hits_claude(&normalized, depth, false, ctx)
            }
        });
    }

    // Regla 3: lanzadores desconocidos y ejecutores de binarios (`npx`, `uvx`, `npm/pnpm/yarn/bun
    // exec|x|dlx`, ...). Exentos: `READ_ONLY` y `NON_LAUNCHER_PROGRAMS` (salvo `npm`/`pnpm`/`yarn`
    // cuando su subcomando ejecuta un binario del PATH).
    let js_exec = matches!(program, "npm" | "pnpm" | "yarn") && is_js_exec_subcommand(&args);
    if !js_exec && (READ_ONLY.contains(&program) || NON_LAUNCHER_PROGRAMS.contains(&program)) {
        return false;
    }

    // Si el argumento es explícitamente un comando (`-c`/`--command`), mantener `allow_arg_rule`.
    if scanned_c_cmd.is_none()
        && let Some((cmd_idx, cmd)) = shell_c_command(&args)
    {
        if use_c_shortcut {
            let Some(stable_state) = scan_c_command_until_stable(cmd, depth, ctx) else {
                return true;
            };
            scanned_c_cmd = Some((cmd_idx, stable_state));
        } else if nested_cli_text_nested(cmd, depth, true, ctx) {
            return true;
        }
    }

    let arg_is_command = matches!(program, "watch" | "trap");
    for (idx, arg) in args.iter().enumerate() {
        if allow_arg_rule && is_claude_arg(arg) {
            return true;
        }
        // Con la regla del argumento suelto apagada (`allow_arg_rule == false`), no se vuelve a
        // partir recursivamente cada argumento con espacios (alcanza un nivel, H7). Solo se
        // saltea el argumento ya inspeccionado por `-c`/`--command` si coincide por posición y
        // `(left_cwd, saw_claude)` no cambió desde esa revisión (evita 3^k en `bash -c` sin
        // saltear argumentos que deben revisarse con el estado actualizado).
        let already_scanned = scanned_c_cmd.is_some_and(|(c_idx, state)| {
            c_idx == Some(idx) && state == (ctx.left_cwd, ctx.saw_claude)
        });
        if (allow_arg_rule || arg_is_command)
            && !already_scanned
            && arg.contains(char::is_whitespace)
            && nested_cli_text_nested(arg, depth, arg_is_command, ctx)
        {
            return true;
        }
    }

    if here_strings_hit_claude(redirects, depth, allow_arg_rule, arg_is_command, ctx) {
        return true;
    }

    false
}

/// Revisa los here-strings (`<<<`, reales o sintéticos) hacia un shell o envoltorio sin comando
/// como texto de comando, con las mismas reglas que el argumento de `bash -c` (sin exigir
/// espacios, T-22c-2b-1 D3).
fn shell_here_strings_hit_claude(
    redirects: &[Redirect],
    depth: usize,
    use_c_shortcut: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    for r in redirects {
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
        if r.op != RedirectOp::HereString {
            continue;
        }
        if r.synthetic && !ctx.consume(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST)) {
            return true;
        }
        if ctx.with_exact_only(r.exact_only, |ctx| {
            if use_c_shortcut {
                scan_c_command_until_stable(&r.target, depth, ctx).is_none()
            } else {
                nested_cli_text_nested(&r.target, depth, true, ctx)
            }
        }) {
            return true;
        }
    }
    false
}

/// Revisa los here-strings reales (`<<<`, ignorando los sintéticos de tubería) en la regla
/// genérica de `nested_cli` (B.1, T-22c-2b-1 D3).
fn here_strings_hit_claude(
    redirects: &[Redirect],
    depth: usize,
    allow_arg_rule: bool,
    arg_is_command: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    for r in redirects {
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
        if r.op != RedirectOp::HereString || r.synthetic {
            continue;
        }
        if allow_arg_rule && is_claude_arg(&r.target) {
            return true;
        }
        if (allow_arg_rule || arg_is_command)
            && r.target.contains(char::is_whitespace)
            && nested_cli_text_nested(&r.target, depth, arg_is_command, ctx)
        {
            return true;
        }
    }
    false
}

/// Revisa el texto de `-c`/`--command` tomando `(left_cwd, saw_claude)` antes de la revisión; si
/// devolvió `false` pero el estado cambió (un comando posterior mutó el estado que afecta a los
/// anteriores), vuelve a revisar hasta estabilizar (a lo sumo dos repeticiones, ya que ambos
/// indicadores son monótonos `false -> true`). Devuelve `None` si niega o `Some(estado_estable)`.
fn scan_c_command_until_stable(
    cmd: &str,
    depth: usize,
    ctx: &mut ScanCtx<'_>,
) -> Option<(bool, bool)> {
    loop {
        let state_before = (ctx.left_cwd, ctx.saw_claude);
        if nested_cli_text_nested(cmd, depth, true, ctx) {
            return None;
        }
        if ctx.is_redirect_scan_exhausted() {
            return Some((ctx.left_cwd, ctx.saw_claude));
        }
        let state_after = (ctx.left_cwd, ctx.saw_claude);
        if state_after == state_before {
            return Some(state_after);
        }
    }
}

/// `npm`/`pnpm`/`yarn`/`bun` con subcomando `exec`, `x` o `dlx` (ejecutan un binario del PATH).
fn is_js_exec_subcommand(args: &[&str]) -> bool {
    matches!(
        positionals(args, &["-C", "--prefix", "--cwd", "--dir"])
            .first()
            .copied(),
        Some("exec" | "x" | "dlx")
    )
}

/// Argumento que nombra a `claude` directamente o como `./claude`.
fn is_claude_arg(word: &str) -> bool {
    word == "claude" || word.trim_start_matches("./") == "claude"
}

/// El nombre del programa (último componente de ruta, sin contar `~` inicial) contiene una
/// expansión del shell (`$`, `*`, `?`, `[`, `{`). `[` y `[[` son builtins de prueba, no
/// expansiones (R5).
fn program_has_expansion(first: &str) -> bool {
    let program = first.rsplit('/').next().unwrap_or(first);
    if matches!(program, "[" | "[[") {
        return false;
    }
    program.contains(['$', '*', '?', '[', '{'])
}

/// En los comandos del texto aparece `claude` como palabra exacta, `./claude`, ruta terminada en
/// `/claude` fuera de `cwd`, o primera palabra del valor de una asignación (`c=claude`,
/// `c='claude -p x'`). Sensible a mayúsculas y nunca por subcadena.
fn mentions_exact_claude(
    cmds: &[&[String]],
    redirects: &[&[Redirect]],
    masks: &[NonPathMask],
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let cwd = ctx.cwd;
    let allow_relative = ctx.allow_relative();
    let is_mention = |s: &str, check_path: bool| {
        is_claude_arg(s) || (check_path && is_claude_path_outside(s, cwd, allow_relative))
    };
    for ((words, redirs), mask) in cmds.iter().zip(redirects).zip(masks) {
        if !ctx.charge_redirect_scan(redirs) {
            return false;
        }
        if words.iter().enumerate().any(|(idx, w)| {
            let check_path = !mask.contains(idx);
            if is_mention(w, check_path) {
                return true;
            }
            if let Some((_, rhs)) = w.split_once('=') {
                let rhs = rhs.trim_matches(|c| c == '\'' || c == '"');
                if let Some(first_word) = rhs.split_whitespace().next() {
                    let first_word = first_word.trim_matches(|c| c == '\'' || c == '"');
                    return is_mention(first_word, check_path);
                }
            }
            false
        }) || redirs
            .iter()
            .filter(|r| !r.synthetic && !r.is_fd_dup())
            .any(|r| is_mention(&r.target, true))
        {
            return true;
        }
    }
    false
}

/// Normaliza léxicamente una ruta absoluta en segmentos (sin `.` ni vacíos). Devuelve `None` si
/// contiene `..` o no es absoluta.
fn normalize_abs(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => return None,
            p => parts.push(p),
        }
    }
    Some(parts)
}

/// Comprueba si `path` queda léxicamente dentro de `cwd` (sin `~`, sin `..`, sin expansiones).
fn is_lexically_inside_cwd(path: &str, cwd: Option<&str>) -> bool {
    if path.starts_with('~')
        || path.contains(['$', '*', '?', '[', '{', '`'])
        || path.split('/').any(|p| p == "..")
    {
        return false;
    }
    if path.starts_with('/') {
        let Some(cwd_parts) = cwd.and_then(normalize_abs).filter(|p| !p.is_empty()) else {
            return false;
        };
        let Some(path_parts) = normalize_abs(path) else {
            return false;
        };
        return path_parts.starts_with(&cwd_parts);
    }
    true
}

/// `cd` o `pushd` sin destino, con `-` o hacia fuera de `cwd`, o `ln` cuyo origen queda fuera de
/// `cwd` (un enlace a un directorio externo haría parecer interna una ruta relativa).
fn leaves_cwd(details: &[Unwrapped<'_>], cwd: Option<&str>) -> bool {
    details.iter().any(|detail| {
        let unwrapped = detail.words;
        let Some(first) = unwrapped.first() else {
            return false;
        };
        let program = first.rsplit('/').next().unwrap_or(first);
        if matches!(program, "cd" | "pushd") {
            let dest = unwrapped[1..]
                .iter()
                .find(|a| !a.starts_with('-') || a.as_str() == "-")
                .map(String::as_str);
            return match dest {
                None | Some("-") => true,
                Some(target) => !is_lexically_inside_cwd(target, cwd),
            };
        }
        if program == "ln" {
            let args: Vec<&str> = unwrapped[1..].iter().map(String::as_str).collect();
            let mut pos = Vec::new();
            let mut has_target_dir = false;
            let mut opts_done = false;
            let mut i = 0;
            while i < args.len() {
                let a = args[i];
                if !opts_done && a == "--" {
                    opts_done = true;
                    i += 1;
                    continue;
                }
                if !opts_done && a.starts_with('-') && a.len() > 1 {
                    if a == "--target-directory"
                        || a.starts_with("--target-directory=")
                        || short_group_valued_flag(a, &['t', 'S']) == Some('t')
                        || (!a.starts_with("--") && a[1..].contains('t'))
                    {
                        has_target_dir = true;
                    }
                    let takes_value = matches!(a, "--target-directory" | "--suffix")
                        || short_group_valued_flag(a, &['t', 'S']).is_some();
                    i += if takes_value { 2 } else { 1 };
                    continue;
                }
                pos.push(a);
                i += 1;
            }
            let sources = if has_target_dir || pos.len() <= 1 {
                &pos[..]
            } else {
                &pos[..pos.len() - 1]
            };
            return sources.iter().any(|src| !is_lexically_inside_cwd(src, cwd));
        }
        false
    })
}

/// Máscara O(1) de índices en `words` que no son rutas (scripts de `sed`/`gsed` o patrones de
/// `grep`/`egrep`/`fgrep`/`rg`, A4, D). Sin asignación cuando el comando no es uno de esos.
struct NonPathMask(Vec<bool>);

impl NonPathMask {
    fn empty() -> Self {
        Self(Vec::new())
    }

    fn contains(&self, idx: usize) -> bool {
        self.0.get(idx).copied().unwrap_or(false)
    }

    fn from_indices(len: usize, offset: usize, indices: &[usize]) -> Self {
        if indices.is_empty() {
            return Self::empty();
        }
        let mut mask = vec![false; len];
        for &i in indices {
            if let Some(slot) = mask.get_mut(offset + i) {
                *slot = true;
            }
        }
        Self(mask)
    }
}

/// Máscara de índices en `words` correspondientes a scripts de `sed`/`gsed` o patrones de
/// `grep`/`egrep`/`fgrep`/`rg` (no son rutas del sistema de archivos y no se evalúan con la regla
/// de rutas, A4).
fn non_path_word_mask(words: &[String], unwrapped: &[String]) -> NonPathMask {
    let Some(first) = unwrapped.first() else {
        return NonPathMask::empty();
    };
    let prefix_len = words.len().saturating_sub(unwrapped.len());
    let program = first.rsplit('/').next().unwrap_or(first);
    if !matches!(
        program,
        "rtk" | "sed" | "gsed" | "grep" | "egrep" | "fgrep" | "rg"
    ) {
        return NonPathMask::empty();
    }
    let args: Vec<&str> = unwrapped[1..].iter().map(String::as_str).collect();
    if program == "rtk"
        && let RtkCommand::Exec(inner) = unwrap_rtk(&args).0
        && let Some(&inner_first) = inner.first()
    {
        let inner_prog = inner_first.rsplit('/').next().unwrap_or(inner_first);
        let inner_offset = words.len().saturating_sub(inner.len());
        let indices = non_path_arg_indices(inner_prog, &inner[1..]);
        return NonPathMask::from_indices(words.len(), inner_offset + 1, &indices);
    }
    let indices = non_path_arg_indices(program, &args);
    NonPathMask::from_indices(words.len(), prefix_len + 1, &indices)
}

fn non_path_arg_indices(program: &str, args: &[&str]) -> Vec<usize> {
    let (expr_long, expr_eq, file_long, file_eq, valued): (&str, &str, &str, &str, &[&str]) =
        match program {
            "sed" | "gsed" => (
                "--expression",
                "--expression=",
                "--file",
                "--file=",
                &["-l", "--line-length"],
            ),
            "grep" | "egrep" | "fgrep" => (
                "--regexp",
                "--regexp=",
                "--file",
                "--file=",
                &[
                    "-m",
                    "--max-count",
                    "-A",
                    "--after-context",
                    "-B",
                    "--before-context",
                    "-C",
                    "--context",
                    "--label",
                    "--include",
                    "--exclude",
                    "--exclude-dir",
                    "--binary-files",
                    "--devices",
                    "--directories",
                    "--color",
                    "--colour",
                    "-d",
                    "-D",
                ],
            ),
            "rg" => (
                "--regexp",
                "--regexp=",
                "--file",
                "--file=",
                &[
                    "-g",
                    "--glob",
                    "--iglob",
                    "-t",
                    "--type",
                    "-T",
                    "--type-not",
                    "--type-add",
                    "--type-clear",
                    "-A",
                    "--after-context",
                    "-B",
                    "--before-context",
                    "-C",
                    "--context",
                    "-m",
                    "--max-count",
                    "-M",
                    "--max-columns",
                    "--max-depth",
                    "-d",
                    "--max-filesize",
                    "-j",
                    "--threads",
                    "--color",
                    "--colors",
                    "--encoding",
                    "-E",
                    "--engine",
                    "--field-context-separator",
                    "--field-match-separator",
                    "--context-separator",
                    "--path-separator",
                    "-r",
                    "--replace",
                    "--sort",
                    "--sortr",
                    "--pre",
                    "--pre-glob",
                    "--hostname-bin",
                ],
            ),
            _ => return Vec::new(),
        };
    let mut out = Vec::new();
    let mut explicit = false;
    let mut first_pos: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            if first_pos.is_none() && i + 1 < args.len() {
                first_pos = Some(i + 1);
            }
            break;
        }
        if a == "-e" || a == expr_long {
            explicit = true;
            if i + 1 < args.len() {
                out.push(i + 1);
            }
            i += 2;
            continue;
        }
        if a.starts_with(expr_eq) || (a.starts_with("-e") && a.len() > 2) {
            explicit = true;
            out.push(i);
            i += 1;
            continue;
        }
        if a == "-f" || a == file_long {
            explicit = true;
            i += 2;
            continue;
        }
        if a.starts_with(file_eq) || (a.starts_with("-f") && a.len() > 2) {
            explicit = true;
            i += 1;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() > 1 && a.ends_with('e') {
            explicit = true;
            if i + 1 < args.len() {
                out.push(i + 1);
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += if valued.contains(&a) { 2 } else { 1 };
            continue;
        }
        if first_pos.is_none() {
            first_pos = Some(i);
        }
        i += 1;
    }
    if !explicit && let Some(idx) = first_pos {
        out.push(idx);
    }
    out
}

/// Ruta (contiene `/`, no es URL `http(s)://`) cuyo último componente es exactamente `claude` y
/// que **no** queda léxicamente dentro de `cwd` (o es relativa tras un `cd`/`pushd` hacia fuera).
fn is_claude_path_outside(word: &str, cwd: Option<&str>, allow_relative: bool) -> bool {
    if !word.contains('/') || word.trim_end_matches('/').rsplit('/').next() != Some("claude") {
        return false;
    }
    if word
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || word
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        return false;
    }
    // Texto libre con espacios (p. ej. un mensaje de commit) no es una ruta salvo que empiece
    // explícitamente como ruta (`/`, `~`, `./` o `../`, A4).
    if word.contains(char::is_whitespace)
        && !word.starts_with('/')
        && !word.starts_with('~')
        && !word.starts_with("./")
        && !word.starts_with("../")
    {
        return false;
    }
    if !word.starts_with('/') && !word.starts_with('~') && !allow_relative {
        return true;
    }
    !is_lexically_inside_cwd(word, cwd)
}

fn mentions_claude_npm(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    lower.contains("claude-code") || lower.contains("@anthropic-ai/")
}

/// Extrae el comando de `-c` (también en grupos como `-lc`, `-qc`, y con `--` antes del comando)
/// o de `--command` / `--command=<cmd>`, junto con su índice en `args` cuando ocupa un argumento
/// propio (no el sufijo de `--command=`).
fn shell_c_command<'a>(args: &[&'a str]) -> Option<(Option<usize>, &'a str)> {
    for (i, &a) in args.iter().enumerate() {
        if a == "--" {
            break;
        }
        if let Some(cmd) = a.strip_prefix("--command=") {
            return Some((None, cmd));
        }
        if a == "--command"
            || (a.starts_with('-') && !a.starts_with("--") && a[1..].chars().any(|c| c == 'c'))
        {
            return args[i + 1..]
                .iter()
                .enumerate()
                .find(|(_, next)| **next != "--")
                .map(|(off, next)| (Some(i + 1 + off), *next));
        }
    }
    None
}

/// Indicios de ejecución de subprocesos o enlaces en código en línea de intérpretes.
fn has_exec_hint(text: &str) -> bool {
    if text.contains('`') {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    const HINTS: &[&str] = &[
        "subprocess",
        "system",
        "popen",
        "exec",
        "spawn",
        "fork",
        "pty",
        "shutil",
        "symlink",
        "link",
        "child_process",
        "deno.command",
        "bun.spawn",
        "%x",
        "qx",
        "passthru",
        "proc_open",
        "os.execute",
        "do shell script",
    ];
    HINTS.iter().any(|h| lower.contains(h)) || (lower.contains("open(") && lower.contains('|'))
}

/// Extrae literales entrecomillados en una sola pasada y con subcadenas disjuntas, en tiempo
/// lineal estricto: el bucle exterior salta caracteres escapados, un delimitador que no cerró
/// hasta el final no se vuelve a buscar, las comillas simples/dobles no triples no cruzan saltos
/// de línea, y se desescapa `\"` y `\'` al extraer.
fn guard_quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    // [', ", `, ''', """]: si un delimitador llegó al final sin cerrar, no se reintenta.
    let mut unclosed_eof = [false; 5];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        let q = bytes[i];
        if !matches!(q, b'\'' | b'"' | b'`') {
            i += 1;
            continue;
        }
        let triple = q != b'`' && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
        let kind = match (q, triple) {
            (b'\'', false) => 0,
            (b'"', false) => 1,
            (b'`', _) => 2,
            (b'\'', true) => 3,
            _ => 4,
        };
        if unclosed_eof[kind] {
            i += if triple { 3 } else { 1 };
            continue;
        }
        let start = i + if triple { 3 } else { 1 };
        let mut j = start;
        let mut closed = false;
        let mut hit_newline = false;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if !triple && q != b'`' && bytes[j] == b'\n' {
                hit_newline = true;
                break;
            }
            if triple {
                if j + 2 < bytes.len() && bytes[j] == q && bytes[j + 1] == q && bytes[j + 2] == q {
                    out.push(unescape_quotes(&text[start..j]));
                    i = j + 3;
                    closed = true;
                    break;
                }
            } else if bytes[j] == q {
                out.push(unescape_quotes(&text[start..j]));
                i = j + 1;
                closed = true;
                break;
            }
            j += 1;
        }
        if !closed {
            if !hit_newline {
                unclosed_eof[kind] = true;
            }
            i += if triple { 3 } else { 1 };
        }
    }
    out
}

fn unescape_quotes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(q @ ('"' | '\'')) => out.push(q),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Texto opaco (código en línea de intérpretes, `git -c alias.x='!…'`, etc.). Con
/// `require_exec_hint = true` (intérpretes), un literal `"claude"` suelto solo se niega si el
/// código tiene indicio de ejecución; una ruta al binario fuera de `cwd` se niega siempre.
fn opaque_hits_claude(
    text: &str,
    depth: usize,
    require_exec_hint: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.consume(text.len()) {
        return true;
    }
    if !text.is_empty()
        && !matches!(text, "cd" | "pushd")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return !require_exec_hint && text.eq_ignore_ascii_case("claude");
    }
    let exec_ok = !require_exec_hint || has_exec_hint(text);
    if exec_ok {
        let stripped = text.trim_start().trim_start_matches('!');
        if nested_cli_text_nested(stripped, depth, true, ctx) {
            return true;
        }
    }
    for quoted in guard_quoted_strings(text) {
        let trimmed = quoted.trim();
        if is_claude_path_outside(trimmed, ctx.cwd, ctx.allow_relative()) {
            return true;
        }
        if exec_ok {
            if is_claude_arg(trimmed) {
                return true;
            }
            if nested_cli_text_nested(trimmed, depth, false, ctx) {
                return true;
            }
        }
    }
    false
}

fn find_exec_hits_claude(
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    assigns: &mut AssignIndex<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if !ctx.charge_redirect_scan(redirects) {
        return false;
    }
    let mut i = 0;
    while i < args.len() {
        if ctx.is_redirect_scan_exhausted() {
            return false;
        }
        if matches!(args[i], "-exec" | "-execdir" | "-ok" | "-okdir") {
            let mut inner = Vec::new();
            let mut j = i + 1;
            while j < args.len() && !matches!(args[j], ";" | "\\;" | "+") {
                // Se conserva `{}` para que en posición de programa dispare la regla de expansión
                // (`find /usr/local -name claude -exec {} -p hi \;`, H2b).
                inner.push(args[j].to_owned());
                j += 1;
            }
            if !inner.is_empty()
                && nested_cli_simple_nested(&inner, redirects, depth, true, true, assigns, ctx)
            {
                return true;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    false
}

/// Índice perezoso de asignaciones de entorno compartido por todos los comandos de un mismo texto,
/// más caché de variables ya verificadas para `git --config-env` (ronda 5 B).
struct AssignIndex<'a> {
    assigns: &'a [(&'a str, &'a str)],
    scope_id: u64,
    by_var: Option<HashMap<&'a str, Vec<&'a str>>>,
    checked_safe: HashSet<(&'a str, usize, bool, bool)>,
}

impl<'a> AssignIndex<'a> {
    fn new(assigns: &'a [(&'a str, &'a str)], scope_id: u64) -> Self {
        Self {
            assigns,
            scope_id,
            by_var: None,
            checked_safe: HashSet::new(),
        }
    }

    fn scope_id(&self) -> u64 {
        self.scope_id
    }

    fn var_hits_claude(&mut self, var: &str, depth: usize, ctx: &mut ScanCtx<'_>) -> bool {
        let state = (depth, ctx.left_cwd, ctx.saw_claude);
        let by_var = self.by_var.get_or_insert_with(|| {
            let mut m: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
            for &(k, v) in self.assigns {
                m.entry(k).or_default().push(v);
            }
            m
        });
        let Some((&key, vals)) = by_var.get_key_value(var) else {
            return false;
        };
        let cache_key = (key, state.0, state.1, state.2);
        #[cfg(test)]
        let use_cache = ctx.memo_enabled;
        #[cfg(not(test))]
        let use_cache = true;
        if use_cache && self.checked_safe.contains(&cache_key) {
            return false;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        if vals
            .iter()
            .filter(|v| seen.insert(**v))
            .any(|val| opaque_hits_claude(val, depth, false, ctx))
        {
            return true;
        }
        if use_cache {
            self.checked_safe.insert(cache_key);
        }
        false
    }
}

fn git_exec_hits_claude(
    args: &[&str],
    depth: usize,
    assigns: &mut AssignIndex<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let entries = git_exec_entries(args);
    if entries.is_empty() {
        return false;
    }
    for entry in entries {
        match entry {
            GitExecEntry::Value(value) => {
                if opaque_hits_claude(&value, depth, false, ctx) {
                    return true;
                }
            }
            GitExecEntry::EnvVar(var) => {
                if assigns.var_hits_claude(var, depth, ctx) {
                    return true;
                }
            }
        }
    }
    false
}

fn awk_hits_claude(args: &[&str], depth: usize, ctx: &mut ScanCtx<'_>) -> bool {
    let program = positionals(args, &["-F", "-v", "--assign", "--field-separator"])
        .first()
        .copied()
        .unwrap_or("");
    let compact: String = program.chars().filter(|c| !c.is_whitespace()).collect();
    let runs_commands = compact.contains("system(")
        || compact.contains("|\"")
        || compact.contains("|&")
        || compact.contains("|getline");
    runs_commands && opaque_hits_claude(program, depth, false, ctx)
}

#[cfg(test)]
mod redirect_scan_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redirect_scan_budget_exhausted_discards_third_reading() {
        let cmd = "echo 'claude -p hi' | sh";
        let input = json!({ "command": cmd });

        // Con presupuesto de sobra, la lectura 3 sube y bloquea.
        assert!(nested_cli("Bash", &input, Some("/workspace")).is_some());

        // Con el presupuesto de recorrido en 0, la lectura 3 se agota y devuelve `false` (neutra);
        // al descartarla queda exactamente lectura 1 + veto Legacy (`None`).
        let mut ctx_piped =
            ScanCtx::new_with_options(Some("/workspace"), cmd.len(), LexMode::New, true);
        ctx_piped.set_redirect_scan_left(0);
        let piped_hit = nested_cli_text(cmd, 0, true, &mut ctx_piped);
        assert!(ctx_piped.is_redirect_scan_exhausted());
        assert!(!piped_hit);

        let without_third =
            nested_cli_with_options("Bash", &input, Some("/workspace"), LexMode::New, false)
                .or_else(|| {
                    nested_cli_with_options(
                        "Bash",
                        &input,
                        Some("/workspace"),
                        LexMode::Legacy,
                        false,
                    )
                });
        assert!(without_third.is_none());

        // En lectura 1 y Legacy nunca se cobra ni se agota, incluso con saldo 0.
        let mut ctx_new =
            ScanCtx::new_with_options(Some("/workspace"), cmd.len(), LexMode::New, false);
        ctx_new.set_redirect_scan_left(0);
        let _ = nested_cli_text("sh <<< 'claude -p hi'", 0, true, &mut ctx_new);
        assert!(!ctx_new.is_redirect_scan_exhausted());
    }
}
