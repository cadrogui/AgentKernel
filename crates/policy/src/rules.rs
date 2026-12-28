//! Reglas por programa (tabla de decisión de `ARCHITECTURE.md §10.1`). Cada regla mira las
//! palabras de un comando simple; lo que ninguna reconoce es R2 `unknown`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use ak_domain::RiskClass::{R0, R1, R2, R3};

use crate::Classification;
use crate::RiskReason::{DataDestruction, Iam, ProdChange, ReadOnly, Reversible, Secrets};
use crate::shell::{
    self, LexMode, Redirect, RedirectOp, SYNTHETIC_EVAL_BASE_COST, SimpleCommand,
    TRUNCATED_SENTINEL,
};
use crate::tools::{self, ArgvSecretScope, CwdHints, DIR_STATE_BUCKETS, DirState};

type C = Classification;

/// Programas de solo lectura: ver archivos, procesos, red o texto.
pub(crate) const READ_ONLY: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "wc",
    "echo",
    "printf",
    "pwd",
    "which",
    "whoami",
    "id",
    "uname",
    "date",
    "stat",
    "du",
    "df",
    "ps",
    "sort",
    "uniq",
    "cut",
    "tr",
    "jq",
    "yq",
    "awk",
    "diff",
    "cmp",
    "tree",
    "file",
    "true",
    "false",
    "test",
    "[",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "hostname",
    "uptime",
    "free",
    "sleep",
    "seq",
    "sha256sum",
    "sha1sum",
    "md5sum",
    "base64",
    "column",
    "nl",
    "fold",
    "xxd",
    "hexdump",
    "strings",
    "nproc",
    "lsof",
    "netstat",
    "ss",
    "ping",
    "dig",
    "nslookup",
    "host",
    "cd",
    "export",
    "env",
];

/// Programas que cambian el workspace de la corrida (versionado o descartable). Nada que
/// ejecute código arbitrario elegido en la línea de comando: eso es R2 como mínimo (D1).
const LOCAL_WRITE: &[&str] = &[
    "touch", "mkdir", "cp", "mv", "rmdir", "ln", "chmod", "chown", "tee", "cargo", "rustc",
    "rustup", "npm", "pnpm", "yarn", "pip", "pip3", "go", "gcc", "cc", "tar", "unzip", "zip",
    "gzip", "gunzip", "patch", "wget", "prettier", "eslint", "pytest", "ruff", "black",
];

/// Intérpretes: con código en línea o un script, lo que corren no se ve desde el comando.
pub(crate) const INTERPRETERS: &[&str] = &[
    "python",
    "python3",
    "python2",
    "node",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "osascript",
    "pwsh",
    "powershell",
];

/// Ejecutores cuyo efecto lo decide un nombre (target, script, paquete): si el nombre o sus
/// argumentos suenan a destrucción, R3; si no, R2 desconocido.
const RUNNERS: &[&str] = &[
    "npx",
    "pnpx",
    "bunx",
    "uvx",
    "pipx",
    "make",
    "just",
    "task",
    "rake",
    "cdk",
    "cdktf",
    "pulumi",
    "serverless",
    "sls",
    "ansible-playbook",
];

/// Palabras que, en el nombre de un target, script o archivo, indican destrucción.
const DESTRUCTIVE_WORDS: &[&str] = &[
    "destroy", "drop", "delete", "purge", "wipe", "nuke", "teardown", "truncate", "erase",
    "reset-db", "flush",
];

/// Programas que destruyen datos de disco o de archivos sin vuelta atrás.
const DISK_DESTROYERS: &[&str] = &[
    "shred",
    "wipefs",
    "mkswap",
    "fdisk",
    "sfdisk",
    "sgdisk",
    "parted",
    "blkdiscard",
];

/// Palabras de un comando compuesto que no cambian nada por sí mismas.
const SHELL_KEYWORDS: &[&str] = &["{", "}", "then", "do", "else", "elif", "!", "fi", "done"];

/// Palabras clave de control sumadas en T-22b (B6) que en `main` no se quitaban (`R2 unknown`):
/// se quitan para clasificar el comando que les sigue imponiendo piso `R2 unknown` (cero bajadas).
const FLOOR_SHELL_KEYWORDS: &[&str] = &["if", "while", "until"];

/// Envoltorios que no cambian el riesgo del comando que lanzan.
const WRAPPERS: &[&str] = &[
    "sudo", "time", "nohup", "nice", "command", "exec", "xargs", "stdbuf", "setsid", "ionice",
    "taskset", "chrt", "unshare", "nsenter", "prlimit", "builtin",
];

/// Lanzadores sumados en T-22 que en `main` no tenían regla (`R2 unknown`) y que sin comando
/// envuelto pueden actuar sobre procesos, espacios de nombres o abrir un shell: en el clasificador
/// imponen piso `R2 unknown` (A1). `flock` aplica el mismo piso en su rama de `classify_unwrapped`.
const FLOOR_WRAPPERS: &[&str] = &[
    "setsid", "ionice", "taskset", "chrt", "unshare", "nsenter", "prlimit", "builtin",
];

/// Builtins del shell que declaran o exportan variables de entorno (B4).
const VAR_BUILTINS: &[&str] = &["export", "declare", "typeset", "local", "readonly"];

/// Variables de entorno cuyo valor se ejecuta o se carga como código (incondicional).
/// Las variables que llevan opciones de un runtime (`NODE_OPTIONS`, `JAVA_TOOL_OPTIONS`,
/// `JDK_JAVA_OPTIONS`, `_JAVA_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `PS4`) se filtran por valor en
/// `exec_env_values` (R6).
pub(crate) const EXEC_ENV_VARS: &[&str] = &[
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "GIT_EXEC_PATH",
    "SSH_ASKPASS",
    "PAGER",
    "MANPAGER",
    "EDITOR",
    "VISUAL",
    "LESSOPEN",
    "LESSCLOSE",
    "LD_PRELOAD",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PYTHONSTARTUP",
    "OPENSSL_CONF",
    "NPM_CONFIG_SCRIPT_SHELL",
    "npm_config_script_shell",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
];

/// Resultado de quitar palabras clave, asignaciones y envoltorios de un comando simple.
pub(crate) struct Unwrapped<'a> {
    pub(crate) words: &'a [String],
    pub(crate) has_floor: bool,
    pub(crate) stripped_wrapper: bool,
    pub(crate) external_wrapper: bool,
    pub(crate) chdir_dirs: Vec<&'a str>,
    pub(crate) spawns_shell_when_empty: bool,
    pub(crate) saw_abbr_valued: bool,
    pub(crate) env_assigns: Vec<(&'a str, &'a str)>,
}

/// Verdadero si `name` es un identificador de asignación de shell válido (`[A-Za-z_][A-Za-z0-9_]*`,
/// opcionalmente con subíndice de arreglo `[…]` balanceado y sin expansiones `$`/`` ` ``),
/// excluyendo expansiones como `${CMD=pkill}`, `p${empty=kill}` o `s[h]$X]=1` (RH-16 r3/r4 B2b).
fn is_shell_assign_name(name: &str) -> bool {
    let base = match name.split_once('[') {
        Some((prefix, rest)) => {
            let Some(inner) = rest.strip_suffix(']') else {
                return false;
            };
            let mut depth = 1usize;
            for b in inner.bytes() {
                if b == b'$' || b == b'`' {
                    return false;
                }
                if b == b'[' {
                    depth += 1;
                } else if b == b']' {
                    depth -= 1;
                    if depth == 0 {
                        return false;
                    }
                }
            }
            if depth != 1 {
                return false;
            }
            prefix
        }
        None => name,
    };
    let mut bytes = base.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Extrae `(nombre, valor)` de una asignación de shell (`VAR=val` o `VAR+=val`).
fn parse_assignment(word: &str) -> Option<(&str, &str)> {
    if word.starts_with('-') || word.starts_with('=') {
        return None;
    }
    let (raw_name, value) = word.split_once('=')?;
    let name = raw_name.strip_suffix('+').unwrap_or(raw_name);
    if !is_shell_assign_name(name) {
        return None;
    }
    Some((name, value))
}

/// Extrae `(nombre, valor)` de una asignación aceptada por `/usr/bin/env` (`NAME=val`),
/// permitiendo nombres no identificadores de shell (`1=2`, `a-b=1`, `a.b=1`) como en `main`, pero
/// rechazando expansiones (`$`, `` ` ``, `{`, `}`) en el lado izquierdo (`env ${CMD=pkill}`).
fn parse_env_assignment(word: &str) -> Option<(&str, &str)> {
    if word.starts_with('-') || word.starts_with('=') {
        return None;
    }
    let (name, value) = word.split_once('=')?;
    if name.is_empty() || name.contains(['$', '`', '{', '}']) {
        return None;
    }
    Some((name, value))
}

/// Extrae `(nombre, valor)` de una asignación con subíndice en prefijo directo del shell
/// (`IDENT[…][+]=…`) en `LexMode::Legacy` o cuando no se dispone de `SimpleCommand::words_assign_kind`
/// (RH-16 r12/r14 B4.2). En `LexMode::New` con `words_assign_kind` poblado, `strip_wrappers_scan`
/// confía directamente en `AssignKind::Subscript` sin re-parsear la palabra desencapsulada.
fn parse_shell_subscript_assignment(word: &str) -> Option<(&str, &str)> {
    let bracket = word.find('[')?;
    let ident = &word[..bracket];
    if !shell::is_shell_ident(ident) {
        return None;
    }
    let rest = &word[bracket + 1..];
    if let Some(pos) = rest.rfind("]=") {
        let eq = bracket + 1 + pos + 1;
        return Some((&word[..eq], &word[eq + 1..]));
    }
    if let Some(pos) = rest.rfind("]+=") {
        let eq = bracket + 1 + pos + 2;
        return Some((&word[..eq - 1], &word[eq + 1..]));
    }
    None
}

/// Asignaciones de entorno del comando simple: prefijo directo, detrás de `env`/`sudo`, y
/// argumentos de `export`/`declare`/`typeset`/`local`/`readonly` (B4).
pub(crate) fn collect_env_assignments<'a>(
    _words: &'a [String],
    unwrapped: &Unwrapped<'a>,
) -> Vec<(&'a str, &'a str)> {
    let mut assigns = unwrapped.env_assigns.clone();
    if let Some(first) = unwrapped.words.first() {
        let program = first.rsplit('/').next().unwrap_or(first);
        if VAR_BUILTINS.contains(&program) {
            let mut opts_done = false;
            for arg in &unwrapped.words[1..] {
                if !opts_done && arg == "--" {
                    opts_done = true;
                    continue;
                }
                if !opts_done && (arg.starts_with('-') || arg.starts_with('+')) {
                    continue;
                }
                if let Some(pair) = parse_assignment(arg) {
                    assigns.push(pair);
                }
            }
        }
    }
    assigns
}

/// `NODE_OPTIONS` solo carga o ejecuta código con estas opciones (R6, E: `-r` pegado y `_` en
/// opciones largas como `--experimental_loader`).
fn node_options_executes(value: &str, mode: LexMode) -> bool {
    const LONG_EXEC: &[&str] = &[
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--openssl-config",
    ];
    let parsed = shell::parse_with_mode(value, mode);
    if parsed.truncated {
        return true;
    }
    parsed.commands.iter().any(|cmd| {
        cmd.words.iter().any(|tok| {
            if tok.starts_with("-r") && !tok.starts_with("--") {
                return true;
            }
            if !tok.starts_with("--") {
                return false;
            }
            let flag = tok.split_once('=').map_or(tok.as_str(), |(f, _)| f);
            LONG_EXEC
                .iter()
                .any(|f| flag == *f || (flag.contains('_') && flag.replace('_', "-") == *f))
        })
    })
}

/// `JAVA_TOOL_OPTIONS` / `JDK_JAVA_OPTIONS` / `_JAVA_OPTIONS` solo cargan o ejecutan código con
/// agentes nativos/Java, hooks de error o archivos de argumentos `@archivo` (R6, E).
fn java_options_executes(value: &str, mode: LexMode) -> bool {
    const PREFIXES: &[&str] = &[
        "-javaagent:",
        "-agentpath:",
        "-agentlib:",
        "-XX:OnError=",
        "-XX:OnOutOfMemoryError=",
    ];
    let parsed = shell::parse_with_mode(value, mode);
    if parsed.truncated {
        return true;
    }
    parsed.commands.iter().any(|cmd| {
        cmd.words.iter().any(|tok| {
            (tok.starts_with('@') && tok.len() > 1) || PREFIXES.iter().any(|p| tok.starts_with(p))
        })
    })
}

/// `PERL5OPT` solo carga o ejecuta código con `-M`, `-m`, `-I`, `-d` (o `-e`/`-E`) (R6).
fn perl5opt_executes(value: &str, mode: LexMode) -> bool {
    let parsed = shell::parse_with_mode(value, mode);
    if parsed.truncated {
        return true;
    }
    parsed.commands.iter().any(|cmd| {
        cmd.words.iter().any(|tok| {
            let Some(shorts) = tok.strip_prefix('-').filter(|s| !s.starts_with('-')) else {
                return false;
            };
            for ch in shorts.chars() {
                if matches!(ch, 'M' | 'm' | 'I' | 'd' | 'e' | 'E') {
                    return true;
                }
                if matches!(ch, 'C' | 'D' | 'i' | 'F') {
                    break;
                }
            }
            false
        })
    })
}

/// `RUBYOPT` solo carga o ejecuta código con `-r`/`--require`, `-I` (o `-e`) (R6).
fn rubyopt_executes(value: &str, mode: LexMode) -> bool {
    let parsed = shell::parse_with_mode(value, mode);
    if parsed.truncated {
        return true;
    }
    parsed.commands.iter().any(|cmd| {
        cmd.words.iter().any(|tok| {
            if tok == "--require" || tok.starts_with("--require=") {
                return true;
            }
            let Some(shorts) = tok.strip_prefix('-').filter(|s| !s.starts_with('-')) else {
                return false;
            };
            let mut chars = shorts.chars();
            while let Some(ch) = chars.next() {
                if matches!(ch, 'r' | 'I' | 'e') {
                    return true;
                }
                if ch == 'K' {
                    let _ = chars.next();
                    continue;
                }
                if matches!(ch, 'W' | 'E' | 'F' | 'C' | 'T' | 'x') {
                    break;
                }
            }
            false
        })
    })
}

/// Valores de variables ejecutables presentes en `assigns` (B5, R6, R7, C, D: `EXEC_ENV_VARS`,
/// variables de opciones cuando cargan código, `BASH_FUNC_*`, `GIT_CONFIG_PARAMETERS` y
/// `GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>` con todos los valores asignados en el texto).
pub(crate) fn exec_env_values<'a>(
    assigns: &[(&'a str, &'a str)],
    mode: LexMode,
) -> Vec<Cow<'a, str>> {
    let mut out: Vec<Cow<'a, str>> = Vec::new();
    let mut seen_borrowed: HashSet<&'a str> = HashSet::new();
    let mut seen_owned: HashSet<String> = HashSet::new();
    let mut seen_git_keys: HashSet<(&'a str, &'a str)> = HashSet::new();
    let mut git_config_values: Option<HashMap<&'a str, Vec<&'a str>>> = None;

    for &(name, value) in assigns {
        if EXEC_ENV_VARS.contains(&name) || name.starts_with("BASH_FUNC_") {
            let trimmed = if matches!(name, "LESSOPEN" | "LESSCLOSE") {
                let t = value.trim_start_matches('|');
                t.strip_prefix('-').unwrap_or(t)
            } else {
                value
            };
            if seen_borrowed.insert(trimmed) {
                out.push(Cow::Borrowed(trimmed));
            }
        } else if (name == "NODE_OPTIONS"
            && !seen_borrowed.contains(value)
            && node_options_executes(value, mode))
            || (matches!(
                name,
                "JAVA_TOOL_OPTIONS" | "JDK_JAVA_OPTIONS" | "_JAVA_OPTIONS"
            ) && !seen_borrowed.contains(value)
                && java_options_executes(value, mode))
            || (name == "PS4"
                && !seen_borrowed.contains(value)
                && (value.contains("$(") || value.contains('`')))
            || (name == "PERL5OPT"
                && !seen_borrowed.contains(value)
                && perl5opt_executes(value, mode))
            || (name == "RUBYOPT"
                && !seen_borrowed.contains(value)
                && rubyopt_executes(value, mode))
        {
            if seen_borrowed.insert(value) {
                out.push(Cow::Borrowed(value));
            }
        } else if name == "GIT_CONFIG_PARAMETERS" {
            let parsed = shell::parse_with_mode(value, mode);
            if parsed.truncated && seen_borrowed.insert(TRUNCATED_SENTINEL) {
                out.push(Cow::Borrowed(TRUNCATED_SENTINEL));
            }
            for cmd in parsed.commands {
                for word in cmd.words {
                    if let Some((key, val)) = word.split_once('=')
                        && git_exec_key(key, Some(val))
                        && !seen_borrowed.contains(val)
                        && !seen_owned.contains(val)
                    {
                        let owned = val.to_owned();
                        seen_owned.insert(owned.clone());
                        out.push(Cow::Owned(owned));
                    }
                }
            }
        } else if let Some(idx) = name.strip_prefix("GIT_CONFIG_KEY_") {
            if !seen_git_keys.insert((idx, value)) {
                continue;
            }
            let values = git_config_values.get_or_insert_with(|| {
                let mut map: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
                let mut seen: HashSet<(&'a str, &'a str)> = HashSet::new();
                for &(k, v) in assigns {
                    if let Some(i) = k.strip_prefix("GIT_CONFIG_VALUE_")
                        && seen.insert((i, v))
                    {
                        map.entry(i).or_default().push(v);
                    }
                }
                map
            });
            match values.get(idx) {
                Some(vals) if !vals.is_empty() => {
                    for &v in vals {
                        if git_exec_key(value, Some(v)) && seen_borrowed.insert(v) {
                            out.push(Cow::Borrowed(v));
                        }
                    }
                }
                _ => {
                    if git_exec_key(value, None) && seen_borrowed.insert("") {
                        out.push(Cow::Borrowed(""));
                    }
                }
            }
        }
    }
    out
}

/// Tope de profundidad de recursión en el clasificador (`rtk`, `eval`, `sh -c`, `find -exec`,
/// `opaque`, etc.). Holgado para cualquier uso real, pero evita desbordar la pila y corta cadenas
/// patológicas (`rtk ` × 100.000).
const MAX_CLASSIFY_DEPTH: usize = 32;

/// Presupuesto mínimo de unidades de trabajo por clasificación de nivel superior (64 KiB): cubre
/// comandos pequeños con varias capas legítimas y acota árboles no memoizables en pocos ms.
const MIN_CLASSIFY_BUDGET: usize = 64 * 1024;

/// Presupuesto máximo de unidades de trabajo por clasificación de nivel superior (32 MiB): ningún
/// comando lineal de hasta 1 MiB (incluso `:;` o 3 niveles de `bash -c`) lo agota.
const MAX_CLASSIFY_BUDGET: usize = 32 * 1024 * 1024;

/// Factor sobre la longitud de entrada (en bytes) para escalar el presupuesto entre mínimo y máximo.
const CLASSIFY_BUDGET_MULTIPLIER: usize = 24;

/// Costo fijo por lectura evaluada en el clasificador (chico frente al mínimo de 2 bytes de `:;`).
const CALL_WORK_COST: usize = 2;

/// Tope de memoria acumulada para las cachés de memoización por clasificación (4 MiB).
const MAX_MEMO_BYTES: usize = 4 * 1024 * 1024;

/// Largo máximo de una clave individual en las cachés de memoización (64 KiB).
const MAX_MEMO_KEY_BYTES: usize = 64 * 1024;

/// Contexto compartido (presupuesto de trabajo, profundidad de recursión y memoización de restos)
/// de una clasificación de nivel superior. Al agotarse presupuesto o profundidad, falla cerrado a
/// `R3 unknown`.
pub(crate) struct ClassifyCtx {
    lex_mode: LexMode,
    piped_stdin: bool,
    piped_base_only: bool,
    in_exact_only: bool,
    saw_piped_producer: bool,
    /// Directorio de trabajo del llamador (`None` si no se informó). Es inmutable durante toda la
    /// vida de este `ClassifyCtx`, por lo que las cachés quedan acotadas a este `cwd`.
    cwd: Option<String>,
    /// Propiedades precomputadas de `cwd` (expansión, camino rápido, directorio de credenciales/etc).
    cwd_hints: CwdHints,
    /// Estado de directorio acumulado del nivel actual y sus ancestros (incluido en las claves de
    /// `simple_cache` y `nested_cache`).
    dir_state: DirState,
    input_bytes: usize,
    inherited_redirect_bytes: usize,
    synthetic_work: shell::SyntheticWork,
    synthetic_exact_work: shell::SyntheticWork,
    redirect_scan_left: usize,
    redirect_scan_exhausted: bool,
    budget: usize,
    depth: usize,
    exhausted: bool,
    simple_cache: [HashMap<Vec<String>, (C, bool)>; DIR_STATE_BUCKETS],
    nested_cache: [HashMap<String, C>; DIR_STATE_BUCKETS],
    eval_dir_cache: [HashMap<String, DirState>; 2],
    memo_bytes: usize,
    #[cfg(test)]
    memo_enabled: bool,
    #[cfg(test)]
    memo_clears: usize,
}

impl ClassifyCtx {
    #[cfg(test)]
    pub(crate) fn new(input_bytes: usize) -> Self {
        Self::new_with_options(input_bytes, LexMode::New, false)
    }

    pub(crate) fn new_with_mode(input_bytes: usize, lex_mode: LexMode) -> Self {
        Self::new_with_options(input_bytes, lex_mode, false)
    }

    pub(crate) fn new_with_options(
        input_bytes: usize,
        lex_mode: LexMode,
        piped_stdin: bool,
    ) -> Self {
        Self::new_with_cwd(input_bytes, lex_mode, piped_stdin, None)
    }

    pub(crate) fn new_with_cwd(
        input_bytes: usize,
        lex_mode: LexMode,
        piped_stdin: bool,
        cwd: Option<&str>,
    ) -> Self {
        let budget = input_bytes
            .saturating_mul(CLASSIFY_BUDGET_MULTIPLIER)
            .clamp(MIN_CLASSIFY_BUDGET, MAX_CLASSIFY_BUDGET);
        let cwd_norm = tools::normalize_cwd(cwd);
        let cwd_hints = CwdHints::from_cwd(cwd_norm.as_deref());
        Self {
            lex_mode,
            piped_stdin,
            piped_base_only: false,
            in_exact_only: false,
            saw_piped_producer: false,
            cwd: cwd_norm,
            cwd_hints,
            dir_state: DirState::default(),
            input_bytes,
            inherited_redirect_bytes: 0,
            synthetic_work: shell::SyntheticWork::default(),
            synthetic_exact_work: shell::SyntheticWork::default(),
            redirect_scan_left: shell::redirect_scan_budget(input_bytes),
            redirect_scan_exhausted: false,
            budget,
            depth: 0,
            exhausted: false,
            simple_cache: std::array::from_fn(|_| HashMap::new()),
            nested_cache: std::array::from_fn(|_| HashMap::new()),
            eval_dir_cache: std::array::from_fn(|_| HashMap::new()),
            memo_bytes: 0,
            #[cfg(test)]
            memo_enabled: true,
            #[cfg(test)]
            memo_clears: 0,
        }
    }

    pub(crate) fn new_with_piped_base_only(input_bytes: usize, lex_mode: LexMode) -> Self {
        Self::new_with_piped_base_only_in(input_bytes, lex_mode, None)
    }

    pub(crate) fn new_with_piped_base_only_in(
        input_bytes: usize,
        lex_mode: LexMode,
        cwd: Option<&str>,
    ) -> Self {
        let mut ctx = Self::new_with_cwd(input_bytes, lex_mode, true, cwd);
        ctx.piped_base_only = true;
        ctx
    }

    #[cfg(test)]
    pub(crate) fn new_without_cache_with_options(
        input_bytes: usize,
        lex_mode: LexMode,
        piped_stdin: bool,
    ) -> Self {
        let mut ctx = Self::new_with_options(input_bytes, lex_mode, piped_stdin);
        ctx.memo_enabled = false;
        ctx
    }

    #[cfg(test)]
    pub(crate) fn new_without_cache_with_piped_base_only(
        input_bytes: usize,
        lex_mode: LexMode,
    ) -> Self {
        let mut ctx = Self::new_with_piped_base_only(input_bytes, lex_mode);
        ctx.memo_enabled = false;
        ctx
    }

    pub(crate) fn lex_mode(&self) -> LexMode {
        self.lex_mode
    }

    pub(crate) fn cwd(&self) -> Option<&str> {
        self.cwd.as_deref()
    }

    pub(crate) fn cwd_hints(&self) -> CwdHints {
        self.cwd_hints
    }

    pub(crate) fn dir_state(&self) -> DirState {
        self.dir_state
    }

    pub(crate) fn with_dir_state<R>(
        &mut self,
        extra: DirState,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let prev = self.dir_state;
        self.dir_state = prev.union(extra);
        let res = f(self);
        self.dir_state = prev;
        res
    }

    pub(crate) fn piped_stdin(&self) -> bool {
        self.piped_stdin
    }

    pub(crate) fn saw_piped_producer(&self) -> bool {
        self.saw_piped_producer
    }

    pub(crate) fn is_redirect_scan_exhausted(&self) -> bool {
        self.redirect_scan_exhausted
    }

    pub(crate) fn exact_work_used(&self) -> bool {
        self.synthetic_exact_work.is_used()
    }

    pub(crate) fn is_base_work_limited(&self) -> bool {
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

    pub(crate) fn with_exact_only<R>(
        &mut self,
        exact_only: bool,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let prev = self.in_exact_only;
        let prev_dir = self.dir_state;
        if exact_only {
            self.in_exact_only = true;
        }
        let res = f(self);
        self.in_exact_only = prev;
        self.dir_state = prev_dir;
        res
    }

    pub(crate) fn charge_redirect_scan(&mut self, redirects: &[Redirect]) -> bool {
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
    pub(crate) fn set_redirect_scan_left(&mut self, left: usize) {
        self.redirect_scan_left = left;
        self.redirect_scan_exhausted = false;
    }

    #[cfg(test)]
    pub(crate) fn set_piped_stdin(&mut self, piped_stdin: bool) {
        self.piped_stdin = piped_stdin;
    }

    fn note_parsed(&mut self, parsed: &shell::Parsed) {
        if !self.piped_stdin
            && self.lex_mode == LexMode::New
            && !self.saw_piped_producer
            && shell::has_piped_producer(&parsed.commands)
        {
            self.saw_piped_producer = true;
        }
    }

    #[cfg(test)]
    pub(crate) fn memo_clears(&self) -> usize {
        self.memo_clears
    }

    fn charge(&mut self, units: usize) -> bool {
        if self.exhausted {
            return false;
        }
        let cost = units.max(1);
        if cost > self.budget {
            self.budget = 0;
            self.exhausted = true;
            false
        } else {
            self.budget -= cost;
            true
        }
    }

    fn eval_argv_candidate(
        &mut self,
        candidate: &str,
        scope: ArgvSecretScope,
        allow_secret_dir: bool,
        ignore_ext: bool,
    ) -> Option<C> {
        let cwd = self.cwd.as_deref();
        let cwd_hints = self.cwd_hints;
        let dir_state = self.dir_state;
        let budget = &mut self.budget;
        let exhausted = &mut self.exhausted;
        tools::classify_argv_secret_with_charge(
            candidate,
            cwd,
            cwd_hints,
            dir_state,
            scope,
            allow_secret_dir,
            ignore_ext,
            |units| {
                if *exhausted {
                    return false;
                }
                let cost = units.max(1);
                if cost > *budget {
                    *budget = 0;
                    *exhausted = true;
                    false
                } else {
                    *budget -= cost;
                    true
                }
            },
        )
    }

    fn enter(&mut self) -> bool {
        if self.exhausted || self.depth >= MAX_CLASSIFY_DEPTH {
            self.exhausted = true;
            return false;
        }
        self.depth += 1;
        true
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.exhausted
    }

    fn exhaust(&mut self) {
        self.budget = 0;
        self.exhausted = true;
    }

    fn clear_caches(&mut self) {
        for m in &mut self.simple_cache {
            m.clear();
        }
        for m in &mut self.nested_cache {
            m.clear();
        }
        for m in &mut self.eval_dir_cache {
            m.clear();
        }
        self.memo_bytes = 0;
        #[cfg(test)]
        {
            self.memo_clears += 1;
        }
    }

    fn get_eval_dir(&self, can_reach_root: bool, text: &str) -> Option<DirState> {
        #[cfg(test)]
        if !self.memo_enabled {
            return None;
        }
        self.eval_dir_cache[usize::from(can_reach_root)]
            .get(text)
            .copied()
    }

    fn put_eval_dir(&mut self, can_reach_root: bool, text: &str, state: DirState) {
        if self.in_exact_only {
            return;
        }
        #[cfg(test)]
        if !self.memo_enabled {
            return;
        }
        let entry_bytes = text.len().saturating_add(std::mem::size_of::<DirState>());
        if text.len() > MAX_MEMO_KEY_BYTES || entry_bytes > MAX_MEMO_BYTES {
            return;
        }
        let bucket = usize::from(can_reach_root);
        if self.eval_dir_cache[bucket].contains_key(text) {
            return;
        }
        if self.memo_bytes.saturating_add(entry_bytes) > MAX_MEMO_BYTES {
            self.clear_caches();
        }
        self.eval_dir_cache[bucket].insert(text.to_owned(), state);
        self.memo_bytes = self.memo_bytes.saturating_add(entry_bytes);
    }

    fn get_simple(&self, words: &[String]) -> Option<(C, bool)> {
        #[cfg(test)]
        if !self.memo_enabled {
            return None;
        }
        self.simple_cache[self.dir_state.index()]
            .get(words)
            .cloned()
    }

    fn put_simple(&mut self, words: &[String], value: &C, has_r3_floor: bool) {
        if self.in_exact_only {
            return;
        }
        #[cfg(test)]
        if !self.memo_enabled {
            return;
        }
        let key_bytes = words_byte_len(words);
        let entry_bytes = key_bytes.saturating_add(value.subject.len());
        if key_bytes > MAX_MEMO_KEY_BYTES || entry_bytes > MAX_MEMO_BYTES {
            return;
        }
        let bucket = self.dir_state.index();
        if self.simple_cache[bucket].contains_key(words) {
            return;
        }
        if self.memo_bytes.saturating_add(entry_bytes) > MAX_MEMO_BYTES {
            self.clear_caches();
        }
        self.simple_cache[bucket].insert(words.to_vec(), (value.clone(), has_r3_floor));
        self.memo_bytes = self.memo_bytes.saturating_add(entry_bytes);
    }

    fn get_nested(&self, src: &str) -> Option<C> {
        #[cfg(test)]
        if !self.memo_enabled {
            return None;
        }
        self.nested_cache[self.dir_state.index()].get(src).cloned()
    }

    fn put_nested(&mut self, src: &str, value: &C) {
        if self.in_exact_only {
            return;
        }
        #[cfg(test)]
        if !self.memo_enabled {
            return;
        }
        let entry_bytes = src.len().saturating_add(value.subject.len());
        if src.len() > MAX_MEMO_KEY_BYTES || entry_bytes > MAX_MEMO_BYTES {
            return;
        }
        let bucket = self.dir_state.index();
        if self.nested_cache[bucket].contains_key(src) {
            return;
        }
        if self.memo_bytes.saturating_add(entry_bytes) > MAX_MEMO_BYTES {
            self.clear_caches();
        }
        self.nested_cache[bucket].insert(src.to_owned(), value.clone());
        self.memo_bytes = self.memo_bytes.saturating_add(entry_bytes);
    }

    fn with_frame<F>(&mut self, subject: impl FnOnce() -> String, f: F) -> C
    where
        F: FnOnce(&mut Self) -> C,
    {
        if self.redirect_scan_exhausted {
            return C::new(R0, ReadOnly, "");
        }
        if !self.enter() {
            return C::new(R3, crate::RiskReason::Unknown, subject());
        }
        let res = f(self);
        self.leave();
        if self.redirect_scan_exhausted {
            return C::new(R0, ReadOnly, "");
        }
        if self.exhausted {
            res.max(C::new(R3, crate::RiskReason::Unknown, subject()))
        } else {
            res
        }
    }
}

pub(crate) fn words_byte_len(words: &[String]) -> usize {
    words.iter().map(|w| w.len().saturating_add(1)).sum()
}

pub(crate) fn classify_text_ctx(command: &str, ctx: &mut ClassifyCtx) -> C {
    if ctx.is_redirect_scan_exhausted() {
        return C::new(R0, ReadOnly, "");
    }
    if ctx.is_exhausted() {
        return C::new(R3, crate::RiskReason::Unknown, command.trim());
    }
    let mode = ctx.lex_mode();
    let piped_mode = ctx.piped_eval_mode();
    let read_input_bytes = ctx.input_bytes;
    let parsed = shell::parse_for_eval(
        command,
        mode,
        piped_mode,
        read_input_bytes,
        &mut ctx.synthetic_work,
        &mut ctx.synthetic_exact_work,
    );
    ctx.note_parsed(&parsed);
    if parsed.truncated {
        ctx.exhaust();
        return C::new(R3, crate::RiskReason::Unknown, command.trim());
    }
    let result = classify_parsed_ctx(&parsed.commands, command.trim(), ctx);
    if ctx.is_redirect_scan_exhausted() {
        return C::new(R0, ReadOnly, "");
    }
    if result.unknown
        && let Some(hit) = r3_pattern(command, command.trim())
    {
        return result.max(hit);
    }
    result
}

/// Evalúa un [`shell::Parsed`] ya armado con el motor del clasificador (solo tests, C2).
#[cfg(test)]
pub(crate) fn classify_parsed_for_test(command: &str, parsed: &shell::Parsed) -> C {
    let mut ctx = ClassifyCtx::new_with_options(command.len(), LexMode::New, true);
    if parsed.truncated {
        ctx.exhaust();
        return C::new(R3, crate::RiskReason::Unknown, command.trim());
    }
    let result = classify_parsed_ctx(&parsed.commands, command.trim(), &mut ctx);
    assert!(
        !ctx.is_redirect_scan_exhausted(),
        "classify_parsed_for_test agotó redirect_scan en {command:?}"
    );
    if result.unknown
        && let Some(hit) = r3_pattern(command, command.trim())
    {
        return result.max(hit);
    }
    result
}

fn opaque_env_value(value: &str, subject: &str, ctx: &mut ClassifyCtx) -> C {
    if ctx.is_exhausted() {
        return C::new(R3, crate::RiskReason::Unknown, subject);
    }
    let base = opaque(value, subject, ctx);
    if ctx.is_exhausted() {
        return base.max(C::new(R3, crate::RiskReason::Unknown, subject));
    }
    if value.trim().is_empty()
        || (value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && !value.starts_with("mkfs")
            && !DISK_DESTROYERS.contains(&value))
    {
        base
    } else {
        base.max(nested(value, subject, ctx))
    }
}

fn fill_subject(mut c: C, subject: &str) -> C {
    if c.subject.is_empty() {
        c.subject = subject.to_owned();
    }
    c
}

/// Estado de directorio producido por los argumentos de `cd`/`pushd`/`chdir` (H7, A3, D2, D5):
/// cobra el largo de los argumentos al presupuesto, antes de `--` todo `-…` de largo > 1 es opción
/// (salvo `-N`/`+N` en `pushd`, que rotan la pila de directorios y activan `can_reach_root`), y se
/// unen todos los posicionales.
fn dir_state_for_cd_args(
    args: &[String],
    is_pushd: bool,
    ctx: &mut ClassifyCtx,
    can_reach_root: bool,
) -> DirState {
    if !args.is_empty() && !ctx.charge(words_byte_len(args)) {
        return DirState {
            left_cwd: true,
            secret_dir: false,
            argv_secret_dir: false,
            hook_dir: false,
            can_reach_root: true,
            etc_dir: false,
        };
    }
    let cwd = ctx.cwd();
    let cwd_hints = ctx.cwd_hints();
    let mut stop_opts = false;
    let mut saw_positional = false;
    let mut state = DirState {
        left_cwd: true,
        secret_dir: false,
        argv_secret_dir: false,
        hook_dir: false,
        can_reach_root: false,
        etc_dir: false,
    };
    for arg in args {
        let a = arg.as_str();
        if !stop_opts {
            if a == "--" {
                stop_opts = true;
                continue;
            }
            if is_pushd
                && (a.starts_with('+') || a.starts_with('-'))
                && a.len() > 1
                && a[1..].bytes().all(|b| b.is_ascii_digit())
            {
                state.can_reach_root = true;
                saw_positional = true;
                continue;
            }
            if a.starts_with('-') && a.len() > 1 {
                continue;
            }
        }
        saw_positional = true;
        state = state.union(tools::classify_dir_change(
            a,
            cwd,
            cwd_hints,
            can_reach_root,
        ));
    }
    if is_pushd && !saw_positional {
        state.can_reach_root = true;
    }
    state
}

/// Estado de directorio producido por un comando simple ya desenvuelto (T-22c-2b-3b-1 §4, H6, H7,
/// D1, D2). Devuelve `(estado, alcanzó_tope_de_profundidad)` para no memoizar resultados parciales.
fn dir_state_for_unwrapped(
    unwrapped: &[String],
    ctx: &mut ClassifyCtx,
    depth: usize,
    can_reach_root: bool,
) -> (DirState, bool) {
    let Some(first) = unwrapped.first() else {
        return (DirState::default(), false);
    };
    let program = first.rsplit('/').next().unwrap_or(first.as_str());
    let mut state = match program {
        "cd" | "chdir" => dir_state_for_cd_args(&unwrapped[1..], false, ctx, can_reach_root),
        "pushd" => dir_state_for_cd_args(&unwrapped[1..], true, ctx, can_reach_root),
        "popd" | "source" | "." => DirState {
            left_cwd: true,
            secret_dir: false,
            argv_secret_dir: false,
            hook_dir: false,
            can_reach_root: true,
            etc_dir: false,
        },
        "eval" => DirState {
            left_cwd: true,
            secret_dir: false,
            argv_secret_dir: false,
            hook_dir: false,
            can_reach_root: false,
            etc_dir: false,
        },
        _ => DirState::default(),
    };
    if program == "eval" {
        let eval_args = match unwrapped.get(1).map(String::as_str) {
            Some("--") => &unwrapped[2..],
            _ => &unwrapped[1..],
        };
        if eval_args.iter().any(|a| tools::segment_has_expansion(a)) {
            state.can_reach_root = true;
        }
        if !eval_args.is_empty() {
            if depth >= MAX_CLASSIFY_DEPTH {
                return (state, true);
            }
            let text = eval_args.join(" ");
            let pass_crr = can_reach_root || state.can_reach_root;
            if let Some(cached) = ctx.get_eval_dir(pass_crr, &text) {
                return (state.union(cached), false);
            }
            if !ctx.charge(CALL_WORK_COST.saturating_add(text.len())) {
                return (state, true);
            }
            let mode = ctx.lex_mode();
            let parsed = shell::parse_with_mode(&text, mode);
            if parsed.truncated {
                state.can_reach_root = true;
                return (state, true);
            }
            let inner_readings: Vec<_> = parsed
                .commands
                .iter()
                .map(|cmd| {
                    strip_wrappers_readings_with_assigns(
                        &cmd.words,
                        &cmd.words_assign_kind,
                        &cmd.words_quoted,
                        true,
                        mode,
                    )
                })
                .collect();
            let mut inner_state = DirState::default();
            let mut hit_limit = false;
            for (lit_u, lit_alt) in &inner_readings {
                let (s, lim) = dir_state_for_unwrapped(lit_u.words, ctx, depth + 1, pass_crr);
                inner_state = inner_state.union(s);
                hit_limit |= lim;
                if let Some(alt) = lit_alt {
                    let (s, lim) = dir_state_for_unwrapped(alt.words, ctx, depth + 1, pass_crr);
                    inner_state = inner_state.union(s);
                    hit_limit |= lim;
                }
            }
            if !pass_crr && inner_state.can_reach_root && !ctx.is_exhausted() {
                for (lit_u, lit_alt) in &inner_readings {
                    let (s, lim) = dir_state_for_unwrapped(lit_u.words, ctx, depth + 1, true);
                    inner_state = inner_state.union(s);
                    hit_limit |= lim;
                    if let Some(alt) = lit_alt {
                        let (s, lim) = dir_state_for_unwrapped(alt.words, ctx, depth + 1, true);
                        inner_state = inner_state.union(s);
                        hit_limit |= lim;
                    }
                }
            }
            if !hit_limit && !ctx.is_exhausted() {
                ctx.put_eval_dir(pass_crr, &text, inner_state);
            }
            state = state.union(inner_state);
            return (state, hit_limit);
        }
    }
    (state, false)
}

/// Estado de directorio acumulado para todos los comandos de un nivel en `LexMode::New`
/// (independiente del orden; usado por `host_guard` y `approval`).
pub(crate) fn dir_state_for_commands(
    cmds: &[SimpleCommand],
    norms: &[EnvSplitReadings],
    ctx: &mut ClassifyCtx,
) -> DirState {
    let mode = ctx.lex_mode();
    if mode != LexMode::New {
        return DirState::default();
    }
    let mut per_cmd = Vec::with_capacity(cmds.len());
    for (cmd, norm) in cmds.iter().zip(norms) {
        let (lit_u, lit_alt) = strip_wrappers_readings_with_assigns(
            &cmd.words,
            &cmd.words_assign_kind,
            &cmd.words_quoted,
            true,
            mode,
        );
        let mut expanded_u = Vec::new();
        for exp in &norm.expanded {
            let (norm_u, norm_alt) = strip_wrappers_readings(exp.as_slice(), true, mode);
            expanded_u.push((norm_u, norm_alt));
        }
        per_cmd.push((lit_u, lit_alt, expanded_u));
    }
    let base_crr = ctx.dir_state().can_reach_root;
    let mut state = DirState::default();
    for (lit_u, lit_alt, expanded_u) in &per_cmd {
        state = state.union(dir_state_for_unwrapped(lit_u.words, ctx, 0, base_crr).0);
        if let Some(alt) = lit_alt {
            state = state.union(dir_state_for_unwrapped(alt.words, ctx, 0, base_crr).0);
        }
        for (norm_u, norm_alt) in expanded_u {
            state = state.union(dir_state_for_unwrapped(norm_u.words, ctx, 0, base_crr).0);
            if let Some(alt) = norm_alt {
                state = state.union(dir_state_for_unwrapped(alt.words, ctx, 0, base_crr).0);
            }
        }
    }
    if !base_crr && state.can_reach_root && !ctx.is_exhausted() {
        for (lit_u, lit_alt, expanded_u) in &per_cmd {
            state = state.union(dir_state_for_unwrapped(lit_u.words, ctx, 0, true).0);
            if let Some(alt) = lit_alt {
                state = state.union(dir_state_for_unwrapped(alt.words, ctx, 0, true).0);
            }
            for (norm_u, norm_alt) in expanded_u {
                state = state.union(dir_state_for_unwrapped(norm_u.words, ctx, 0, true).0);
                if let Some(alt) = norm_alt {
                    state = state.union(dir_state_for_unwrapped(alt.words, ctx, 0, true).0);
                }
            }
        }
    }
    state
}

/// Helper único de piso por redirecciones reales en `LexMode::New` (T-22c-2b-3b-1 §1–§3).
/// Llamado tanto desde [`classify_parsed_ctx`] como desde [`classify_command_ctx_with_floor`] (y en
/// el atajo `Container::Disposable` de `host_guard`), antes de cualquier retorno temprano o
/// cortocircuito. No vuelve a cobrar `charge_redirect_scan` (sus llamadores ya lo cobraron, H2).
pub(crate) fn redirect_floor(redirects: &[Redirect], ctx: &mut ClassifyCtx) -> Option<C> {
    if ctx.lex_mode() != LexMode::New || redirects.is_empty() {
        return None;
    }
    let dir_state = ctx.dir_state();
    let mut worst: Option<C> = None;
    for r in redirects {
        if r.synthetic
            || r.heredoc.is_some()
            || matches!(
                r.op,
                RedirectOp::HereDoc | RedirectOp::HereDocStrip | RedirectOp::HereString
            )
            || r.is_fd_dup()
            || r.process_sub
        {
            continue;
        }
        let is_write = matches!(
            r.op,
            RedirectOp::Out
                | RedirectOp::Append
                | RedirectOp::Clobber
                | RedirectOp::AndOut
                | RedirectOp::AndAppend
                | RedirectOp::InOut
                | RedirectOp::DupOut
        );
        let is_read = matches!(r.op, RedirectOp::In | RedirectOp::InOut);
        if !is_write && !is_read {
            continue;
        }
        if !ctx.charge(r.target.len()) {
            let subj = if r.target.is_empty() {
                r.op.as_str()
            } else {
                r.target.as_str()
            };
            let fail = C::new(R3, crate::RiskReason::Unknown, subj);
            return Some(match worst {
                Some(prev) => prev.max(fail),
                None => fail,
            });
        }
        let cwd = ctx.cwd();
        let cwd_hints = ctx.cwd_hints();
        if is_write
            && let Some(c) = tools::classify_redirect_write(&r.target, cwd, cwd_hints, dir_state)
        {
            worst = Some(match worst {
                Some(prev) => prev.max(c),
                None => c,
            });
        }
        if is_read
            && let Some(c) = tools::classify_redirect_read(&r.target, cwd, cwd_hints, dir_state)
        {
            worst = Some(match worst {
                Some(prev) => prev.max(c),
                None => c,
            });
        }
    }
    worst
}

/// Verdadero si `s` empieza por un esquema URI `^[A-Za-z][A-Za-z0-9+.-]*://`.
fn uri_scheme_end(s: &str) -> Option<usize> {
    let pos = s.find("://")?;
    if pos == 0 {
        return None;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if bytes[1..pos]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
    {
        Some(pos)
    } else {
        None
    }
}

/// Si `s` es un URI `file://` (sin distinguir mayúsculas), devuelve la ruta local pelada
/// (quitando además `localhost` si sigue a `file://`).
fn strip_file_uri(s: &str) -> Option<&str> {
    let pos = uri_scheme_end(s)?;
    if !s[..pos].eq_ignore_ascii_case("file") {
        return None;
    }
    let rest = &s[pos + 3..];
    if rest.len() >= 10
        && rest.is_char_boundary(9)
        && rest[..9].eq_ignore_ascii_case("localhost")
        && rest.as_bytes()[9] == b'/'
    {
        Some(&rest[9..])
    } else {
        Some(rest)
    }
}

/// Prosa (T-22c-2b-3b-3a ronda 2): una palabra con espacios en blanco que no empieza por `/`, `~`,
/// `./` o `../` no es una ruta, salvo en Nivel B cuando contiene `/` (`cat 'my dir/.env'`).
fn is_argv_prose(s: &str, allow_space_path: bool) -> bool {
    if !s.contains(char::is_whitespace) {
        return false;
    }
    if allow_space_path && s.contains('/') {
        return false;
    }
    !s.starts_with('/') && !s.starts_with('~') && !s.starts_with("./") && !s.starts_with("../")
}

/// Recorre en tiempo lineal `O(word.len())` y sin asignar memoria todas las rutas candidatas
/// contenidas en una palabra de `argv` (T-22c-2b-3b-3a): palabra entera, lado derecho de `=`
/// (y pares `clave=valor` separados por `,`), sin `@` o `<` inicial cortando en `;`, opción corta
/// con `@` pegado (`-d@.env`), y ambos lados de `origen:destino` cuando alguno empieza por `/`,
/// `~` o `.`. Respeta las reglas de URLs y prosa, y corta en el primer acierto o agotamiento.
fn find_argv_candidate<T>(
    word: &str,
    allow_space_path: bool,
    mut f: impl FnMut(&str) -> Option<T>,
) -> Option<T> {
    fn emit_atom<T>(
        s: &str,
        allow_space_path: bool,
        f: &mut impl FnMut(&str) -> Option<T>,
    ) -> Option<T> {
        if s.is_empty() || is_argv_prose(s, allow_space_path) {
            return None;
        }
        if let Some(local) = strip_file_uri(s) {
            if !local.is_empty() && !is_argv_prose(local, allow_space_path) {
                return f(local);
            }
            return None;
        }
        if uri_scheme_end(s).is_some() {
            return None;
        }
        if let Some(rest) = s.strip_prefix('@').or_else(|| s.strip_prefix('<')) {
            let p = rest.split(';').next().unwrap_or(rest);
            if !p.is_empty() && !is_argv_prose(p, allow_space_path) {
                if let Some(local) = strip_file_uri(p) {
                    if !local.is_empty() && !is_argv_prose(local, allow_space_path) {
                        return f(local);
                    }
                } else if uri_scheme_end(p).is_none() {
                    return f(p);
                }
            }
            return None;
        }
        if let Some(hit) = f(s) {
            return Some(hit);
        }
        if s.contains(':')
            && s.split(':')
                .any(|seg| seg.starts_with('/') || seg.starts_with('~') || seg.starts_with('.'))
        {
            for seg in s.split(':') {
                if seg.is_empty() || is_argv_prose(seg, allow_space_path) {
                    continue;
                }
                if let Some(local) = strip_file_uri(seg) {
                    if !local.is_empty()
                        && !is_argv_prose(local, allow_space_path)
                        && let Some(hit) = f(local)
                    {
                        return Some(hit);
                    }
                } else if uri_scheme_end(seg).is_none()
                    && let Some(hit) = f(seg)
                {
                    return Some(hit);
                }
            }
        }
        None
    }

    if let Some(hit) = emit_atom(word, allow_space_path, &mut f) {
        return Some(hit);
    }

    // Opción corta con `@` pegado (`curl -d@.env`, `-F@.env;type=text/plain`).
    if word.starts_with('-')
        && !word.starts_with("--")
        && let Some(at_pos) = word.find('@')
        && at_pos >= 2
        && word[1..at_pos].bytes().all(|b| b.is_ascii_alphanumeric())
        && let Some(hit) = emit_atom(&word[at_pos..], allow_space_path, &mut f)
    {
        return Some(hit);
    }

    if let Some((lhs, rhs)) = word.split_once('=')
        && !lhs.is_empty()
        && !lhs.contains(char::is_whitespace)
    {
        if let Some(hit) = emit_atom(rhs, allow_space_path, &mut f) {
            return Some(hit);
        }
        if rhs.contains(',') {
            for item in rhs.split(',') {
                if let Some((k, v)) = item.split_once('=')
                    && !k.is_empty()
                    && !k.contains(char::is_whitespace)
                    && let Some(hit) = emit_atom(v, allow_space_path, &mut f)
                {
                    return Some(hit);
                }
            }
        }
    }
    None
}

/// Programas que nunca abren un archivo por `argv` (P2.1).
const NO_READ_ARGV_PROGRAMS: &[&str] = &[
    "echo", "printf", "basename", "dirname", "which", "type", "test", "[", "[[", "cd", "pushd",
    "chdir", "export", "declare", "typeset", "local", "readonly",
];

/// Lista cerrada de programas del Nivel B incondicional (P2.4 / Carbon §3.A).
const LEVEL_B_PROGRAMS: &[&str] = &[
    // Lectura, volcado y comparación
    "cat",
    "tac",
    "nl",
    "head",
    "tail",
    "less",
    "more",
    "most",
    "bat",
    "batcat",
    "od",
    "xxd",
    "hexdump",
    "hd",
    "base64",
    "base32",
    "basenc",
    "uuencode",
    "strings",
    "cut",
    "paste",
    "join",
    "sort",
    "uniq",
    "shuf",
    "comm",
    "fold",
    "fmt",
    "pr",
    "column",
    "expand",
    "unexpand",
    "rev",
    "diff",
    "cmp",
    "sdiff",
    "diff3",
    "patch",
    // Copia, archivo y compresión
    "cp",
    "mv",
    "ln",
    "install",
    "dd",
    "tee",
    "tar",
    "bsdtar",
    "gtar",
    "zip",
    "7z",
    "7za",
    "7zr",
    "rar",
    "ar",
    "cpio",
    "pax",
    "gzip",
    "gunzip",
    "zcat",
    "gzcat",
    "bzip2",
    "bunzip2",
    "bzcat",
    "xz",
    "unxz",
    "xzcat",
    "zstd",
    "unzstd",
    "zstdcat",
    "lz4",
    "lz4cat",
    "split",
    "csplit",
    // Envío y portapapeles
    "scp",
    "sftp",
    "rsync",
    "pbcopy",
    "xclip",
    "xsel",
    "wl-copy",
    "socat",
    // Cripto y carga en shell
    "openssl",
    "gpg",
    "gpg2",
    "ssh-add",
    "ssh-keygen",
    "age",
    "sops",
    "source",
    ".",
];

/// Lista cerrada de opciones que leen un archivo en cualquier programa (P2.4 / Carbon §3.B).
const FILE_INPUT_OPTS: &[&str] = &[
    "--env-file",
    "--env-file-if-exists",
    "--from-file",
    "--from-env-file",
    "--config-file",
    "--credentials-file",
    "--passphrase-file",
    "--password-file",
    "--token-file",
    "--authfile",
    "--auth-file",
    "--identity-file",
    "--var-file",
    "--secret",
    "--upload-file",
    "--post-file",
    "--body-file",
    "--files-from",
    "--exclude-from",
    "--include-from",
    "--ignore-path",
    "--ignore-file",
];

/// Opciones globales de filtro/exclusión cuyos valores no abren archivos (P2.1).
const GLOBAL_FILTER_EXEMPT_OPTS: &[&str] = &[
    "--exclude",
    "--exclude-dir",
    "--include",
    "--ignore",
    "--ignore-pattern",
    "--glob",
    "--iglob",
    "-g",
];

const SSH_VALUED_SHORTS: &[char] = &[
    'i', 'p', 'l', 'o', 'F', 'J', 'L', 'R', 'D', 'b', 'c', 'E', 'e', 'm', 'O', 'Q', 'S', 'W', 'w',
    'B',
];

const SCP_VALUED_SHORTS: &[char] = &['i', 'F', 'o', 'P', 'S', 'c', 'l', 'J', 'D', 'X'];

const CURL_VALUED_SHORTS: &[char] = &[
    'A', 'b', 'c', 'C', 'd', 'D', 'e', 'E', 'F', 'H', 'K', 'm', 'o', 'r', 't', 'T', 'u', 'U', 'w',
    'x', 'X', 'y', 'Y', 'z',
];

fn is_argv_secret_exempt_program(program: &str, args: &[&str]) -> bool {
    if NO_READ_ARGV_PROGRAMS.contains(&program) {
        return true;
    }
    if program == "command" {
        for &a in args {
            if a == "--" || !a.starts_with('-') {
                break;
            }
            if !a.starts_with("--") && a[1..].contains(['v', 'V']) {
                return true;
            }
        }
    }
    false
}

fn match_long_exempt_opt(arg: &str, opts: &[&str]) -> usize {
    if opts.contains(&arg) {
        return 2;
    }
    if let Some((flag, _)) = arg.split_once('=')
        && opts.contains(&flag)
    {
        return 1;
    }
    0
}

/// Evalúa un grupo corto (`-vi`, `-sE`, `-iRUTA`, `-li`) reusando [`short_group_takes_next`].
/// Devuelve `2` si la opción exenta cierra el grupo (consume el argumento siguiente), `1` si su
/// valor viene pegado al grupo sin ninguna otra opción con valor delante, o `0` en otro caso
/// (p. ej. `ssh -li RUTA`, donde `-l` consume `i` y `RUTA` queda libre).
fn short_group_exempt_skip(arg: &str, valued_shorts: &[char], exempt_shorts: &[char]) -> usize {
    if let Some(ch) = short_group_takes_next(arg, valued_shorts, &[])
        && exempt_shorts.contains(&ch)
    {
        return 2;
    }
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() <= 2 {
        return 0;
    }
    let shorts = &arg[1..];
    for (idx, ch) in shorts.char_indices() {
        if exempt_shorts.contains(&ch) {
            return if idx + ch.len_utf8() < shorts.len() {
                1
            } else {
                2
            };
        }
        if valued_shorts.contains(&ch) {
            return 0;
        }
    }
    0
}

fn is_ssh_exempt_o_value(val: &str) -> bool {
    let key = val.split(['=', ' ', '\t']).next().unwrap_or("");
    key.eq_ignore_ascii_case("identityfile")
        || key.eq_ignore_ascii_case("certificatefile")
        || key.eq_ignore_ascii_case("userknownhostsfile")
        || key.eq_ignore_ascii_case("globalknownhostsfile")
        || key.eq_ignore_ascii_case("controlpath")
}

fn is_git_exempt_c_value(val: &str) -> bool {
    let key = val.split_once('=').map(|(k, _)| k).unwrap_or(val);
    key.eq_ignore_ascii_case("core.sshcommand")
        || key.eq_ignore_ascii_case("http.sslcainfo")
        || key.eq_ignore_ascii_case("http.sslcert")
        || key.eq_ignore_ascii_case("http.sslkey")
        || key.eq_ignore_ascii_case("user.signingkey")
}

/// Lista cerrada de consumidores exentos (§4) y opciones de filtro/exclusión (P2.1).
/// Devuelve cuántos elementos de `args` saltear desde `idx` (`0` = no exento, `1` = forma pegada,
/// `2` = forma separada), siempre antes de `--`.
fn argv_exempt_option_skip(program: &str, args: &[&str], idx: usize) -> usize {
    let arg = args[idx];
    let zip_exclude_at = program == "zip"
        && ((arg == "--exclude" && args.get(idx + 1).is_some_and(|v| v.starts_with('@')))
            || arg
                .strip_prefix("--exclude=")
                .is_some_and(|v| v.starts_with('@')));
    if !zip_exclude_at {
        let global_skip = match_long_exempt_opt(arg, GLOBAL_FILTER_EXEMPT_OPTS);
        if global_skip > 0 {
            return global_skip;
        }
    }
    if arg.starts_with("-g") && !arg.starts_with("--") && arg.len() > 2 {
        return 1;
    }
    match program {
        "zip" => {
            if arg == "-x" {
                let mut count = 1usize;
                while let Some(&next) = args.get(idx + count) {
                    if next.starts_with('-') || next.starts_with('@') {
                        break;
                    }
                    count += 1;
                }
                count
            } else if let Some(val) = arg.strip_prefix("-x")
                && !val.is_empty()
                && !val.starts_with('@')
            {
                1
            } else {
                0
            }
        }
        "ls" | "tree" => {
            if arg == "-I" {
                2
            } else if arg.starts_with("-I") && arg.len() > 2 {
                1
            } else {
                0
            }
        }
        "rsync" => {
            if arg == "-e" || arg == "--rsh" {
                2
            } else if arg.starts_with("--rsh=") || (arg.starts_with("-e") && arg.len() > 2) {
                1
            } else {
                0
            }
        }
        "ssh" | "scp" | "sftp" | "ssh-copy-id" => {
            let valued = if program == "scp" {
                SCP_VALUED_SHORTS
            } else {
                SSH_VALUED_SHORTS
            };
            let exempt_shorts: &[char] = if program == "ssh" {
                &['i', 'F', 'S']
            } else {
                &['i', 'F']
            };
            let sg = short_group_exempt_skip(arg, valued, exempt_shorts);
            if sg > 0 {
                return sg;
            }
            if short_group_takes_next(arg, valued, &[]) == Some('o') {
                if args.get(idx + 1).is_some_and(|v| is_ssh_exempt_o_value(v)) {
                    return 2;
                }
                return 0;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 {
                let shorts = &arg[1..];
                for (pos, ch) in shorts.char_indices() {
                    if ch == 'o' {
                        let val = &shorts[pos + 1..];
                        if !val.is_empty() && is_ssh_exempt_o_value(val) {
                            return 1;
                        }
                        break;
                    }
                    if valued.contains(&ch) {
                        break;
                    }
                }
            }
            0
        }
        "kubectl" | "oc" => match_long_exempt_opt(
            arg,
            &[
                "--kubeconfig",
                "--certificate-authority",
                "--client-certificate",
                "--client-key",
            ],
        ),
        "helm" => match_long_exempt_opt(
            arg,
            &[
                "--kubeconfig",
                "--ca-file",
                "--cert-file",
                "--key-file",
                "--registry-config",
                "--repository-config",
            ],
        ),
        "aws" => match_long_exempt_opt(arg, &["--ca-bundle"]),
        "curl" => {
            let sg = short_group_exempt_skip(arg, CURL_VALUED_SHORTS, &['E']);
            if sg > 0 {
                return sg;
            }
            match_long_exempt_opt(
                arg,
                &[
                    "--cert",
                    "--key",
                    "--cacert",
                    "--capath",
                    "--netrc-file",
                    "--proxy-cert",
                    "--proxy-key",
                    "--proxy-cacert",
                ],
            )
        }
        "wget" => match_long_exempt_opt(
            arg,
            &[
                "--ca-certificate",
                "--ca-directory",
                "--certificate",
                "--private-key",
            ],
        ),
        "git" => {
            if arg == "-c" {
                if args.get(idx + 1).is_some_and(|v| is_git_exempt_c_value(v)) {
                    2
                } else {
                    0
                }
            } else if let Some(val) = arg.strip_prefix("-c")
                && !val.is_empty()
                && is_git_exempt_c_value(val)
            {
                1
            } else {
                0
            }
        }
        "gpg" | "gpg2" | "gpgv" => match_long_exempt_opt(arg, &["--homedir"]),
        "docker" | "podman" | "nerdctl" => {
            match_long_exempt_opt(arg, &["--config", "--tlscacert", "--tlscert", "--tlskey"])
        }
        "openssl" => {
            let skip = match_long_exempt_opt(
                arg,
                &["-key", "-cert", "-CAfile", "-CApath", "-out", "-keyout"],
            );
            if skip > 0 {
                skip
            } else if matches!(args.first().copied(), Some("x509" | "crl")) {
                match_long_exempt_opt(arg, &["-in"])
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// Evalúa un único argumento ya cobrado al presupuesto contra [`tools::classify_argv_secret`].
fn eval_argv_arg(
    arg: &str,
    scope: ArgvSecretScope,
    allow_secret_dir: bool,
    ignore_ext: bool,
    ctx: &mut ClassifyCtx,
) -> Option<C> {
    let dir_state = ctx.dir_state();
    let cwd_hints = ctx.cwd_hints();
    let secret_dir_active = scope == ArgvSecretScope::LevelB
        && allow_secret_dir
        && (dir_state.argv_secret_dir || cwd_hints.secret_dir);
    // Prefiltro O(len) sin asignaciones (T-22c-2b-3b-3a §6).
    if !secret_dir_active && !cwd_hints.argv_cwd_sensitive {
        let b0 = arg
            .as_bytes()
            .first()
            .copied()
            .unwrap_or(0)
            .to_ascii_lowercase();
        if !matches!(b0, b'c' | b's' | b'g' | b'i' | b'p')
            && !arg
                .as_bytes()
                .iter()
                .any(|&b| matches!(b, b'.' | b'/' | b':' | b'=' | b'@' | b'<'))
        {
            return None;
        }
    }
    let allow_space_path = scope == ArgvSecretScope::LevelB;
    find_argv_candidate(arg, allow_space_path, |cand| {
        ctx.eval_argv_candidate(cand, scope, allow_secret_dir, ignore_ext)
    })
}

fn charge_arg(arg: &str, ctx: &mut ClassifyCtx) -> Option<C> {
    if !ctx.charge(arg.len()) {
        Some(C::new(R3, crate::RiskReason::Unknown, arg))
    } else {
        None
    }
}

fn is_data_or_form_opt(flag: &str) -> bool {
    matches!(
        flag,
        "-d" | "--data"
            | "--data-raw"
            | "--data-binary"
            | "--data-ascii"
            | "--data-urlencode"
            | "-F"
            | "--form"
            | "--form-string"
    )
}

/// Si `args[idx]` es una opción de archivo de [`FILE_INPUT_OPTS`] o `-d`/`--data*`/`-F`/`--form*`
/// con `@`/`<`, evalúa su valor como Nivel B y devuelve `Some((hit, avance))`.
fn check_file_input_opt(
    args: &[&str],
    idx: usize,
    extra_opts: &[&str],
    ctx: &mut ClassifyCtx,
) -> Option<(Option<C>, usize)> {
    let arg = args[idx];
    if FILE_INPUT_OPTS.contains(&arg) || extra_opts.contains(&arg) {
        if let Some(&val) = args.get(idx + 1) {
            if let Some(err) = charge_arg(val, ctx) {
                return Some((Some(err), 2));
            }
            let hit = eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx);
            return Some((hit, 2));
        }
        return Some((None, 1));
    }
    if let Some((flag, val)) = arg.split_once('=')
        && (FILE_INPUT_OPTS.contains(&flag) || extra_opts.contains(&flag))
    {
        let hit = eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx);
        return Some((hit, 1));
    }
    if is_data_or_form_opt(arg) {
        if let Some(&val) = args.get(idx + 1) {
            if let Some(err) = charge_arg(val, ctx) {
                return Some((Some(err), 2));
            }
            if val.contains('@') || val.contains('<') {
                let hit = eval_argv_arg(val, ArgvSecretScope::LevelB, false, false, ctx);
                return Some((hit, 2));
            }
            return Some((None, 2));
        }
        return Some((None, 1));
    }
    if let Some((flag, val)) = arg.split_once('=')
        && is_data_or_form_opt(flag)
    {
        if val.contains('@') || val.contains('<') {
            let hit = eval_argv_arg(val, ArgvSecretScope::LevelB, false, false, ctx);
            return Some((hit, 1));
        }
        return Some((None, 1));
    }
    if (arg.starts_with("-d@") || arg.starts_with("-d<") || arg.starts_with("-F"))
        && arg.len() > 2
        && (arg.contains('@') || arg.contains('<'))
    {
        let hit = eval_argv_arg(&arg[2..], ArgvSecretScope::LevelB, false, false, ctx);
        return Some((hit, 1));
    }
    None
}

fn is_known_grep_bool_long(arg: &str) -> bool {
    matches!(
        arg,
        "--ignore-case"
            | "--no-ignore-case"
            | "--invert-match"
            | "--word-regexp"
            | "--line-regexp"
            | "--count"
            | "--count-matches"
            | "--files-with-matches"
            | "--files-without-match"
            | "--line-number"
            | "--no-line-number"
            | "--with-filename"
            | "--no-filename"
            | "--only-matching"
            | "--quiet"
            | "--silent"
            | "--no-messages"
            | "--fixed-strings"
            | "--extended-regexp"
            | "--basic-regexp"
            | "--perl-regexp"
            | "--recursive"
            | "--dereference-recursive"
            | "--text"
            | "--null"
            | "--null-data"
            | "--byte-offset"
            | "--initial-tab"
            | "--unix-byte-offsets"
            | "--mmap"
            | "--line-buffered"
            | "--hidden"
            | "--no-hidden"
            | "--no-ignore"
            | "--no-ignore-dot"
            | "--no-ignore-exclude"
            | "--no-ignore-files"
            | "--no-ignore-global"
            | "--no-ignore-messages"
            | "--no-ignore-parent"
            | "--no-ignore-vcs"
            | "--smart-case"
            | "--case-sensitive"
            | "--follow"
            | "--no-follow"
            | "--multiline"
            | "--multiline-dotall"
            | "--pcre2"
            | "--no-pcre2"
            | "--heading"
            | "--no-heading"
            | "--column"
            | "--no-column"
            | "--vimgrep"
            | "--json"
            | "--stats"
            | "--trim"
            | "--passthru"
            | "--passthrough"
            | "--search-zip"
            | "--one-file-system"
            | "--unrestricted"
            | "--no-config"
            | "--auto-hybrid-regex"
            | "--crlf"
            | "--no-crlf"
            | "--block-buffered"
            | "--include-zero"
            | "--no-unicode"
            | "--unicode"
            | "--pretty"
            | "--no-require-git"
            | "--no-index"
            | "--untracked"
            | "--cached"
            | "--recurse-submodules"
            | "--no-recurse-submodules"
            | "--all-match"
            | "--and"
            | "--or"
            | "--not"
            | "--break"
            | "--show-function"
            | "--function-context"
            | "--full-name"
            | "--name-only"
            | "--no-color"
            | "--textconv"
            | "--no-textconv"
            | "--exclude-standard"
            | "--no-exclude-standard"
            | "--open-files-in-pager"
    )
}

fn is_git_exclude_pathspec(arg: &str) -> bool {
    if arg.starts_with(":!") || arg.starts_with(":^") {
        return true;
    }
    if let Some(rest) = arg.strip_prefix(":(")
        && let Some((magic, _)) = rest.split_once(')')
    {
        return magic.split(',').any(|m| m == "exclude");
    }
    false
}

/// Buscadores de texto (`grep`/`egrep`/`fgrep`/`rg`/`ag`/`ack`/`ugrep` y `git grep`, P2.2 / Carbon §3.C.1).
fn argv_secret_floor_grep(program: &str, args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const COMMON_VALUED: &[&str] = &[
        "-m",
        "--max-count",
        "-A",
        "--after-context",
        "-B",
        "--before-context",
        "-C",
        "--context",
        "-D",
        "--devices",
        "-d",
        "--directories",
        "--label",
        "--color",
        "--colour",
        "--exclude",
        "--exclude-dir",
        "--include",
        "--binary-files",
    ];
    const RG_VALUED: &[&str] = &[
        "-g",
        "--glob",
        "--iglob",
        "-t",
        "--type",
        "-T",
        "--type-not",
        "--type-add",
        "-r",
        "--replace",
        "-E",
        "--encoding",
        "-j",
        "--threads",
        "-M",
        "--max-columns",
        "--max-depth",
        "--max-filesize",
        "--pre",
        "--pre-glob",
        "--hostname-bin",
        "--path-separator",
        "--sort",
        "--sortr",
        "--engine",
        "--colors",
        "--context-separator",
        "--field-context-separator",
        "--field-match-separator",
    ];
    const GREP_VALUED_SHORTS: &[char] = &['e', 'f', 'm', 'A', 'B', 'C', 'D', 'd'];
    const RG_VALUED_SHORTS: &[char] = &[
        'e', 'f', 'm', 'A', 'B', 'C', 'g', 't', 'T', 'r', 'E', 'j', 'M',
    ];
    let is_rg_like = matches!(program, "rg" | "ag" | "ack" | "ugrep");
    let valued_shorts = if is_rg_like {
        RG_VALUED_SHORTS
    } else {
        GREP_VALUED_SHORTS
    };
    let mut explicit_pat = false;
    let mut unknown_long_no_eq = false;
    let mut after_dd = false;
    let mut pos_idx = 0usize;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if is_rg_like && arg == "--files" {
                explicit_pat = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-e" | "--regexp") {
                explicit_pat = true;
                if let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--regexp=") || (arg.starts_with("-e") && arg.len() > 2) {
                explicit_pat = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-f" | "--file") {
                explicit_pat = true;
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg
                .strip_prefix("--file=")
                .or_else(|| (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..]))
            {
                explicit_pat = true;
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if let Some((hit, step)) = check_file_input_opt(args, i, &[], ctx) {
                if hit.is_some() {
                    return hit;
                }
                i += step;
                continue;
            }
            let skip = match_long_exempt_opt(arg, COMMON_VALUED)
                .max(if is_rg_like {
                    match_long_exempt_opt(arg, RG_VALUED)
                } else {
                    0
                })
                .max(match_long_exempt_opt(arg, GLOBAL_FILTER_EXEMPT_OPTS));
            if skip > 0 {
                if skip == 2
                    && let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += skip;
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=')
                    && !explicit_pat
                    && pos_idx == 0
                    && !is_known_grep_bool_long(arg)
                    && args.get(i + 1).is_some_and(|next| !next.starts_with('-'))
                {
                    unknown_long_no_eq = true;
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                if let Some(ch) = short_group_takes_next(arg, valued_shorts, &[]) {
                    if ch == 'e' {
                        explicit_pat = true;
                    }
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return Some(err);
                        }
                        if ch == 'f' {
                            explicit_pat = true;
                            if let Some(hit) =
                                eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                            {
                                return Some(hit);
                            }
                        }
                    }
                    i += 2;
                    continue;
                }
                // Si el grupo corto contiene `e` o `f` con valor pegado, marca `explicit_pat`.
                for (idx, ch) in arg[1..].char_indices() {
                    if ch == 'e' {
                        explicit_pat = true;
                        break;
                    }
                    if ch == 'f' {
                        explicit_pat = true;
                        let val = &arg[1 + idx + 1..];
                        if !val.is_empty()
                            && let Some(hit) =
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                        break;
                    }
                    if valued_shorts.contains(&ch) {
                        break;
                    }
                }
                i += 1;
                continue;
            }
        }
        // Posicional (o tras `--`): sin `-e`/`-f`, el 1º es patrón y se saltea.
        if !explicit_pat && pos_idx == 0 {
            pos_idx += 1;
            i += 1;
            continue;
        }
        pos_idx += 1;
        if program == "git" && is_git_exclude_pathspec(arg) {
            i += 1;
            continue;
        }
        let scope = if unknown_long_no_eq {
            ArgvSecretScope::LevelA
        } else {
            ArgvSecretScope::LevelB
        };
        if let Some(hit) = eval_argv_arg(arg, scope, true, false, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// Filtros `sed`/`gsed` (P2.2 / Carbon §3.C.2).
fn argv_secret_floor_sed(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const SED_VALUED_SHORTS: &[char] = &['e', 'f'];
    const SED_BOOL_LONGS: &[&str] = &[
        "--quiet",
        "--silent",
        "--regexp-extended",
        "--posix",
        "--separate",
        "--unbuffered",
        "--null-data",
        "--follow-symlinks",
        "--sandbox",
        "--debug",
        "--in-place",
    ];
    let mut explicit_script = false;
    let mut unknown_long_no_eq = false;
    let mut after_dd = false;
    let mut pos_idx = 0usize;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-e" | "--expression") {
                explicit_script = true;
                if let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--expression=") || (arg.starts_with("-e") && arg.len() > 2) {
                explicit_script = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-f" | "--file") {
                explicit_script = true;
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg
                .strip_prefix("--file=")
                .or_else(|| (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..]))
            {
                explicit_script = true;
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            // BSD `sed -i ''`: saltea el sufijo de respaldo vacío `""`.
            if arg == "-i" {
                if args.get(i + 1).is_some_and(|v| v.is_empty()) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=')
                    && !explicit_script
                    && pos_idx == 0
                    && !SED_BOOL_LONGS.contains(&arg)
                    && args.get(i + 1).is_some_and(|next| !next.starts_with('-'))
                {
                    unknown_long_no_eq = true;
                } else if arg.contains('=')
                    && let Some(hit) =
                        eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                if let Some(ch) = short_group_takes_next(arg, SED_VALUED_SHORTS, &[]) {
                    explicit_script = true;
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return Some(err);
                        }
                        if ch == 'f'
                            && let Some(hit) =
                                eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                for (idx, ch) in arg[1..].char_indices() {
                    if ch == 'e' {
                        explicit_script = true;
                        break;
                    }
                    if ch == 'f' {
                        explicit_script = true;
                        let val = &arg[1 + idx + 1..];
                        if !val.is_empty()
                            && let Some(hit) =
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                        break;
                    }
                }
                i += 1;
                continue;
            }
        }
        if !explicit_script && pos_idx == 0 {
            pos_idx += 1;
            i += 1;
            continue;
        }
        pos_idx += 1;
        let scope = if unknown_long_no_eq {
            ArgvSecretScope::LevelA
        } else {
            ArgvSecretScope::LevelB
        };
        if let Some(hit) = eval_argv_arg(arg, scope, true, false, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// Filtros `awk`/`gawk`/`mawk`/`nawk`/`busybox-awk` (P2.2 / Carbon §3.C.2).
fn argv_secret_floor_awk(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const AWK_VALUED_SHORTS: &[char] = &['e', 'f', 'F', 'v', 'E'];
    const AWK_BOOL_LONGS: &[&str] = &[
        "--posix",
        "--traditional",
        "--lint",
        "--lint-old",
        "--non-decimal-data",
        "--re-interval",
        "--sandbox",
        "--bignum",
        "--characters-as-bytes",
        "--use-lc-numeric",
        "--gen-pot",
        "--optimize",
        "--no-optimize",
        "--copyright",
        "--version",
        "--help",
    ];
    let mut explicit_script = false;
    let mut unknown_long_no_eq = false;
    let mut after_dd = false;
    let mut pos_idx = 0usize;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-e" | "--source") {
                explicit_script = true;
                if let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--source=") || (arg.starts_with("-e") && arg.len() > 2) {
                explicit_script = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-f" | "--file" | "-E" | "--exec") {
                explicit_script = true;
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg
                .strip_prefix("--file=")
                .or_else(|| arg.strip_prefix("--exec="))
                .or_else(|| {
                    ((arg.starts_with("-f") || arg.starts_with("-E")) && arg.len() > 2)
                        .then(|| &arg[2..])
                })
            {
                explicit_script = true;
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if matches!(arg, "-F" | "--field-separator" | "-v" | "--assign") {
                if let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += 2;
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=')
                    && !explicit_script
                    && pos_idx == 0
                    && !AWK_BOOL_LONGS.contains(&arg)
                    && args.get(i + 1).is_some_and(|next| !next.starts_with('-'))
                {
                    unknown_long_no_eq = true;
                } else if arg.contains('=')
                    && let Some(hit) =
                        eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                if let Some(ch) = short_group_takes_next(arg, AWK_VALUED_SHORTS, &[]) {
                    if matches!(ch, 'e' | 'f' | 'E') {
                        explicit_script = true;
                    }
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return Some(err);
                        }
                        if matches!(ch, 'f' | 'E')
                            && let Some(hit) =
                                eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                for (idx, ch) in arg[1..].char_indices() {
                    if ch == 'e' {
                        explicit_script = true;
                        break;
                    }
                    if matches!(ch, 'f' | 'E') {
                        explicit_script = true;
                        let val = &arg[1 + idx + 1..];
                        if !val.is_empty()
                            && let Some(hit) =
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                        break;
                    }
                    if AWK_VALUED_SHORTS.contains(&ch) {
                        break;
                    }
                }
                i += 1;
                continue;
            }
        }
        if !explicit_script && pos_idx == 0 {
            pos_idx += 1;
            i += 1;
            continue;
        }
        pos_idx += 1;
        let scope = if unknown_long_no_eq {
            ArgvSecretScope::LevelA
        } else {
            ArgvSecretScope::LevelB
        };
        if let Some(hit) = eval_argv_arg(arg, scope, true, false, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// Filtros `jq`/`yq` (P2.2 / Carbon §3.C.2).
fn argv_secret_floor_jq_yq(is_yq: bool, args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const JQ_VALUED_SHORTS: &[char] = &['f', 'L', 'o', 'p'];
    const JQ_BOOL_LONGS: &[&str] = &[
        "--raw-output",
        "--raw-output0",
        "--raw-input",
        "--slurp",
        "--null-input",
        "--compact-output",
        "--tab",
        "--color-output",
        "--monochrome-output",
        "--ascii-output",
        "--sort-keys",
        "--join-output",
        "--exit-status",
        "--seq",
        "--stream",
        "--stream-errors",
        "--unbuffered",
        "--in-place",
        "--prettyPrint",
        "--no-doc",
        "--no-colors",
        "--colors",
        "--unwrapScalar",
    ];
    let mut explicit_script = false;
    let mut unknown_long_no_eq = false;
    let mut after_dd = false;
    let mut skipped_yq_sub = !is_yq;
    let mut pos_idx = 0usize;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-f" | "--from-file") {
                explicit_script = true;
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg
                .strip_prefix("--from-file=")
                .or_else(|| (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..]))
            {
                explicit_script = true;
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if matches!(arg, "--arg" | "--argjson") {
                for off in [1, 2] {
                    if let Some(&v) = args.get(i + off)
                        && let Some(err) = charge_arg(v, ctx)
                    {
                        return Some(err);
                    }
                }
                i += 3;
                continue;
            }
            if matches!(arg, "--slurpfile" | "--rawfile" | "--argfile") {
                if let Some(&v1) = args.get(i + 1)
                    && let Some(err) = charge_arg(v1, ctx)
                {
                    return Some(err);
                }
                if let Some(&v2) = args.get(i + 2) {
                    if let Some(err) = charge_arg(v2, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) = eval_argv_arg(v2, ArgvSecretScope::LevelB, true, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 3;
                continue;
            }
            if matches!(
                arg,
                "--indent" | "-L" | "-o" | "-p" | "--output-format" | "--input-format"
            ) {
                if let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += 2;
                continue;
            }
            if let Some((flag, val)) = arg.split_once('=')
                && matches!(flag, "--slurpfile" | "--rawfile" | "--argfile")
            {
                if let Some(hit) = eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg.starts_with("--") {
                if !arg.contains('=')
                    && !explicit_script
                    && pos_idx == 0
                    && !JQ_BOOL_LONGS.contains(&arg)
                    && args.get(i + 1).is_some_and(|next| !next.starts_with('-'))
                {
                    unknown_long_no_eq = true;
                } else if arg.contains('=')
                    && let Some(hit) =
                        eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg.len() > 1 {
                if let Some(ch) = short_group_takes_next(arg, JQ_VALUED_SHORTS, &[]) {
                    if ch == 'f' {
                        explicit_script = true;
                    }
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return Some(err);
                        }
                        if ch == 'f'
                            && let Some(hit) =
                                eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                    }
                    i += 2;
                    continue;
                }
                for (idx, ch) in arg[1..].char_indices() {
                    if ch == 'f' {
                        explicit_script = true;
                        let val = &arg[1 + idx + 1..];
                        if !val.is_empty()
                            && let Some(hit) =
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                        {
                            return Some(hit);
                        }
                        break;
                    }
                    if JQ_VALUED_SHORTS.contains(&ch) {
                        break;
                    }
                }
                i += 1;
                continue;
            }
        }
        if !skipped_yq_sub && matches!(arg, "eval" | "ea" | "eval-all") {
            skipped_yq_sub = true;
            i += 1;
            continue;
        }
        skipped_yq_sub = true;
        if !explicit_script && pos_idx == 0 {
            pos_idx += 1;
            i += 1;
            continue;
        }
        pos_idx += 1;
        let scope = if unknown_long_no_eq {
            ArgvSecretScope::LevelA
        } else {
            ArgvSecretScope::LevelB
        };
        if let Some(hit) = eval_argv_arg(arg, scope, true, false, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// `find`: solo evalúa las raíces iniciales y `-files0-from` (P2.2 / Carbon §3.C.3).
fn argv_secret_floor_find(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    let mut i = 0;
    let mut in_roots = true;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if in_roots {
            if matches!(arg, "-H" | "-L" | "-P" | "-E" | "-X" | "-s" | "-x" | "-d")
                || arg.starts_with("-O")
            {
                i += 1;
                continue;
            }
            if arg == "-f" {
                if let Some(&root) = args.get(i + 1) {
                    if let Some(err) = charge_arg(root, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) =
                        eval_argv_arg(root, ArgvSecretScope::LevelA, false, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if arg.starts_with('-') || matches!(arg, "(" | "!") {
                in_roots = false;
            } else {
                if let Some(hit) = eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx) {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
        }
        if arg == "-files0-from" || arg == "--files0-from" {
            if let Some(&file) = args.get(i + 1) {
                if let Some(err) = charge_arg(file, ctx) {
                    return Some(err);
                }
                if let Some(hit) = eval_argv_arg(file, ArgvSecretScope::LevelB, true, false, ctx) {
                    return Some(hit);
                }
            }
            i += 2;
            continue;
        }
        if let Some(file) = arg
            .strip_prefix("-files0-from=")
            .or_else(|| arg.strip_prefix("--files0-from="))
            && let Some(hit) = eval_argv_arg(file, ArgvSecretScope::LevelB, true, false, ctx)
        {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// `sh`/`bash`/`zsh`/`dash`/`ksh`/`fish`: con `-c`, el texto del script se delega a `shell_c`
/// (P4), mientras los argumentos restantes (`$0`, `$1`, …) siguen evaluándose como Nivel A.
fn argv_secret_floor_shell(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    let mut c_script_idx: Option<usize> = None;
    for (idx, &a) in args.iter().enumerate() {
        if a == "--" {
            break;
        }
        if a.starts_with('-') && !a.starts_with("--") && a[1..].contains('c') {
            c_script_idx = args[idx + 1..]
                .iter()
                .position(|x| *x != "--")
                .map(|off| idx + 1 + off);
            break;
        }
    }
    for (idx, &arg) in args.iter().enumerate() {
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if Some(idx) == c_script_idx {
            continue;
        }
        if let Some(hit) = eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx) {
            return Some(hit);
        }
    }
    None
}

/// `curl`: solo evalúa `-T`/`--upload-file`/`-K`/`--config`, `-b`/`--cookie` (archivo sin `=`),
/// `-H`/`--header` con `@`, `--json` y `-d`/`-F`/grupos cortos con `@`/`<`, `FILE_INPUT_OPTS`
/// y URLs `file://`; nunca URLs posicionales (P2 / Carbon §3.A).
fn argv_secret_floor_curl(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            let skip = argv_exempt_option_skip("curl", args, i);
            if skip > 0 {
                if skip == 2
                    && let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                i += skip;
                continue;
            }
            if let Some((hit, step)) = check_file_input_opt(args, i, &["-T", "-K", "--config"], ctx)
            {
                if hit.is_some() {
                    return hit;
                }
                i += step;
                continue;
            }
            if arg == "--json" {
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if (v.contains('@') || v.contains('<'))
                        && let Some(hit) =
                            eval_argv_arg(v, ArgvSecretScope::LevelB, false, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg.strip_prefix("--json=") {
                if (v.contains('@') || v.contains('<'))
                    && let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg == "--header" {
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if v.starts_with('@')
                        && let Some(hit) =
                            eval_argv_arg(v, ArgvSecretScope::LevelB, false, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg.strip_prefix("--header=") {
                if v.starts_with('@')
                    && let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg == "--cookie" {
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if !v.contains('=')
                        && let Some(hit) =
                            eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if let Some(v) = arg.strip_prefix("--cookie=") {
                if !v.contains('=')
                    && let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelB, true, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() >= 2 {
                let shorts = &arg[1..];
                let mut consumed_next = false;
                for (pos, ch) in shorts.char_indices() {
                    if !CURL_VALUED_SHORTS.contains(&ch) {
                        continue;
                    }
                    let rest = &shorts[pos + ch.len_utf8()..];
                    let val = if !rest.is_empty() {
                        Some(rest)
                    } else {
                        consumed_next = true;
                        if let Some(&v) = args.get(i + 1) {
                            if let Some(err) = charge_arg(v, ctx) {
                                return Some(err);
                            }
                            Some(v)
                        } else {
                            None
                        }
                    };
                    if let Some(val) = val {
                        let hit = match ch {
                            'T' | 'K' => {
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                            }
                            'b' if !val.contains('=') => {
                                eval_argv_arg(val, ArgvSecretScope::LevelB, true, false, ctx)
                            }
                            'd' | 'F' if val.contains('@') || val.contains('<') => {
                                eval_argv_arg(val, ArgvSecretScope::LevelB, false, false, ctx)
                            }
                            'H' if val.starts_with('@') => {
                                eval_argv_arg(val, ArgvSecretScope::LevelB, false, false, ctx)
                            }
                            _ => None,
                        };
                        if hit.is_some() {
                            return hit;
                        }
                    }
                    break;
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if let Some(local) = strip_file_uri(arg)
            && !local.is_empty()
            && let Some(hit) = eval_argv_arg(local, ArgvSecretScope::LevelB, true, false, ctx)
        {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// Resultado de un sub-evaluador de [`argv_secret_floor`] que puede delegar a un comando interno
/// (`watch`, `docker`/`podman`/`nerdctl`, `kubectl`/`oc`). El bucle iterativo de
/// [`argv_secret_floor_from_depth`] acota los saltos con `MAX_CLASSIFY_DEPTH` sin usar pila.
enum FloorOutcome<'a> {
    Done(Option<C>),
    Delegate(&'a str, &'a [&'a str]),
}

/// `docker`/`podman`/`nerdctl`: evalúa sus opciones de archivo y volumen; en `run`/`create`/`exec`
/// delega el comando interno tras `<imagen>`/`<contenedor>` a [`argv_secret_floor`] (P4).
fn argv_secret_floor_container<'a>(
    program: &str,
    args: &'a [&'a str],
    ctx: &mut ClassifyCtx,
) -> FloorOutcome<'a> {
    const GLOBAL_VALUED: &[&str] = &["-H", "--host", "--context", "-l", "--log-level"];
    const RUN_VALUED: &[&str] = &[
        "-e",
        "--env",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "--entrypoint",
        "-m",
        "--memory",
        "--cpus",
        "--platform",
        "-l",
        "--label",
        "--add-host",
        "--cap-add",
        "--cap-drop",
        "--device",
        "--dns",
        "--expose",
        "-h",
        "--hostname",
        "--ipc",
        "--link",
        "--log-driver",
        "--log-opt",
        "--pid",
        "--pull",
        "--restart",
        "--runtime",
        "--security-opt",
        "--shm-size",
        "--stop-signal",
        "--stop-timeout",
        "--gpus",
        "--cgroupns",
        "--cgroup-parent",
        "--cpu-period",
        "--cpu-quota",
        "--cpu-shares",
        "--cpuset-cpus",
        "--cpuset-mems",
        "--detach-keys",
        "--dns-option",
        "--dns-search",
        "--domainname",
        "--group-add",
        "--health-cmd",
        "--health-interval",
        "--health-retries",
        "--health-start-period",
        "--health-timeout",
        "--ip",
        "--ip6",
        "--isolation",
        "--kernel-memory",
        "--label-file",
        "--mac-address",
        "--memory-reservation",
        "--memory-swap",
        "--memory-swappiness",
        "--network-alias",
        "--oom-score-adj",
        "--pids-limit",
        "--storage-opt",
        "--sysctl",
        "--userns",
        "--uts",
        "--volume-driver",
        "--tmpfs",
        "--ulimit",
        "--volumes-from",
        "--cidfile",
    ];
    const RUN_VALUED_SHORTS: &[char] = &['e', 'w', 'u', 'p', 'm', 'l', 'h', 'v', 'a', 'c'];
    const FILE_OPTS: &[&str] = &["-v", "--volume", "--mount", "--env-file", "--secret"];

    let mut i = 0;
    let mut sub: Option<&str> = None;
    let mut saw_container_ns = false;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return FloorOutcome::Done(Some(err));
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            let skip = argv_exempt_option_skip(program, args, i);
            if skip > 0 {
                if skip == 2
                    && let Some(&v) = args.get(i + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return FloorOutcome::Done(Some(err));
                }
                i += skip;
                continue;
            }
            if let Some((hit, step)) = check_file_input_opt(args, i, FILE_OPTS, ctx) {
                if hit.is_some() {
                    return FloorOutcome::Done(hit);
                }
                i += step;
                continue;
            }
            if sub.is_none() {
                if GLOBAL_VALUED.contains(&arg) {
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return FloorOutcome::Done(Some(err));
                        }
                        if let Some(hit) =
                            eval_argv_arg(v, ArgvSecretScope::LevelA, false, false, ctx)
                        {
                            return FloorOutcome::Done(Some(hit));
                        }
                    }
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    if let Some(hit) =
                        eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx)
                    {
                        return FloorOutcome::Done(Some(hit));
                    }
                    i += 1;
                    continue;
                }
                if !saw_container_ns && arg == "container" {
                    saw_container_ns = true;
                    i += 1;
                    continue;
                }
                sub = Some(arg);
                i += 1;
                continue;
            }
            if matches!(sub, Some("run" | "create" | "exec")) {
                if RUN_VALUED.contains(&arg) {
                    if let Some(&v) = args.get(i + 1) {
                        if let Some(err) = charge_arg(v, ctx) {
                            return FloorOutcome::Done(Some(err));
                        }
                        if let Some(hit) =
                            eval_argv_arg(v, ArgvSecretScope::LevelA, false, false, ctx)
                        {
                            return FloorOutcome::Done(Some(hit));
                        }
                    }
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') && !arg.starts_with("--") && arg.len() >= 2 {
                    let shorts = &arg[1..];
                    let mut consumed_next = false;
                    let mut handled = false;
                    for (pos, ch) in shorts.char_indices() {
                        if !RUN_VALUED_SHORTS.contains(&ch) {
                            continue;
                        }
                        handled = true;
                        let rest = &shorts[pos + ch.len_utf8()..];
                        let scope = if ch == 'v' {
                            ArgvSecretScope::LevelB
                        } else {
                            ArgvSecretScope::LevelA
                        };
                        let allow_dir = ch == 'v';
                        if !rest.is_empty() {
                            if let Some(hit) = eval_argv_arg(rest, scope, allow_dir, false, ctx) {
                                return FloorOutcome::Done(Some(hit));
                            }
                        } else {
                            consumed_next = true;
                            if let Some(&v) = args.get(i + 1) {
                                if let Some(err) = charge_arg(v, ctx) {
                                    return FloorOutcome::Done(Some(err));
                                }
                                if let Some(hit) = eval_argv_arg(v, scope, allow_dir, false, ctx) {
                                    return FloorOutcome::Done(Some(hit));
                                }
                            }
                        }
                        break;
                    }
                    if handled {
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                }
                if arg.starts_with('-') {
                    if let Some(hit) =
                        eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx)
                    {
                        return FloorOutcome::Done(Some(hit));
                    }
                    i += 1;
                    continue;
                }
                // Primer posicional tras `run`/`create`/`exec`: `<imagen>`/`<contenedor>`.
                // El comando interno siguiente decide por sí mismo (P4).
                if let Some(hit) = eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx) {
                    return FloorOutcome::Done(Some(hit));
                }
                if let Some(&inner_first) = args.get(i + 1) {
                    let inner_prog = inner_first.rsplit('/').next().unwrap_or(inner_first);
                    return FloorOutcome::Delegate(inner_prog, &args[i + 2..]);
                }
                return FloorOutcome::Done(None);
            }
        }
        let scope = if sub == Some("cp") && !arg.starts_with('-') {
            ArgvSecretScope::LevelB
        } else {
            ArgvSecretScope::LevelA
        };
        if let Some(hit) = eval_argv_arg(arg, scope, !arg.starts_with('-'), false, ctx) {
            return FloorOutcome::Done(Some(hit));
        }
        i += 1;
    }
    FloorOutcome::Done(None)
}

/// `kubectl`/`oc`: primera mitad del Nivel A por defecto (`StoreOnly`), Nivel B en `cp` y sus
/// opciones de archivo (`-f`/`--filename`, `-k`/`--kustomize`, `--from-file`, `--from-env-file`),
/// y delegación del comando interno en `exec --` (P2.3, P2.4, P4).
fn argv_secret_floor_kubectl<'a>(
    program: &str,
    args: &'a [&'a str],
    ctx: &mut ClassifyCtx,
) -> FloorOutcome<'a> {
    const FILE_OPTS: &[&str] = &[
        "-f",
        "--filename",
        "-k",
        "--kustomize",
        "--from-file",
        "--from-env-file",
    ];
    const KUBECTL_GLOBAL_VALUED: &[&str] = &[
        "-n",
        "--namespace",
        "--context",
        "--cluster",
        "--user",
        "-s",
        "--server",
        "--token",
        "--as",
        "--as-group",
        "--as-uid",
        "--cache-dir",
        "--request-timeout",
        "-v",
        "--v",
    ];
    let mut sub: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return FloorOutcome::Done(Some(err));
        }
        if arg == "--" {
            if sub == Some("exec")
                && let Some(&inner_first) = args.get(i + 1)
            {
                let inner_prog = inner_first.rsplit('/').next().unwrap_or(inner_first);
                return FloorOutcome::Delegate(inner_prog, &args[i + 2..]);
            }
            for &rest_arg in &args[i + 1..] {
                if let Some(err) = charge_arg(rest_arg, ctx) {
                    return FloorOutcome::Done(Some(err));
                }
                let scope = if sub == Some("cp") {
                    ArgvSecretScope::LevelB
                } else {
                    ArgvSecretScope::StoreOnly
                };
                if let Some(hit) = eval_argv_arg(rest_arg, scope, true, false, ctx) {
                    return FloorOutcome::Done(Some(hit));
                }
            }
            return FloorOutcome::Done(None);
        }
        let skip = argv_exempt_option_skip(program, args, i);
        if skip > 0 {
            if skip == 2
                && let Some(&v) = args.get(i + 1)
                && let Some(err) = charge_arg(v, ctx)
            {
                return FloorOutcome::Done(Some(err));
            }
            i += skip;
            continue;
        }
        if let Some((hit, step)) = check_file_input_opt(args, i, FILE_OPTS, ctx) {
            if hit.is_some() {
                return FloorOutcome::Done(hit);
            }
            i += step;
            continue;
        }
        if sub.is_none() && KUBECTL_GLOBAL_VALUED.contains(&arg) {
            if let Some(&v) = args.get(i + 1) {
                if let Some(err) = charge_arg(v, ctx) {
                    return FloorOutcome::Done(Some(err));
                }
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::StoreOnly, false, false, ctx) {
                    return FloorOutcome::Done(Some(hit));
                }
            }
            i += 2;
            continue;
        }
        if sub.is_none() && !arg.starts_with('-') {
            sub = Some(arg);
            i += 1;
            continue;
        }
        let scope = if sub == Some("cp") && !arg.starts_with('-') {
            ArgvSecretScope::LevelB
        } else {
            ArgvSecretScope::StoreOnly
        };
        if let Some(hit) = eval_argv_arg(arg, scope, !arg.starts_with('-'), false, ctx) {
            return FloorOutcome::Done(Some(hit));
        }
        i += 1;
    }
    FloorOutcome::Done(None)
}

/// `gh`: `StoreOnly` por defecto; Nivel B en `gist create`, `release upload` (tras `<tag>`),
/// `secret set -f`, `--body-file` y `-F` con `@` (P2.3, Carbon §3.A).
fn argv_secret_floor_gh(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const GH_VALUED: &[&str] = &["-R", "--repo", "--hostname"];
    let mut sub1: Option<&str> = None;
    let mut sub2: Option<&str> = None;
    let mut sub_pos = 0usize;
    let mut after_dd = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            let extra: &[&str] = if sub1 == Some("secret") && sub2 == Some("set") {
                &["-f"]
            } else {
                &[]
            };
            if let Some((hit, step)) = check_file_input_opt(args, i, extra, ctx) {
                if hit.is_some() {
                    return hit;
                }
                i += step;
                continue;
            }
            if GH_VALUED.contains(&arg) {
                if let Some(&v) = args.get(i + 1) {
                    if let Some(err) = charge_arg(v, ctx) {
                        return Some(err);
                    }
                    if let Some(hit) =
                        eval_argv_arg(v, ArgvSecretScope::StoreOnly, false, false, ctx)
                    {
                        return Some(hit);
                    }
                }
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                if let Some(hit) = eval_argv_arg(arg, ArgvSecretScope::StoreOnly, false, false, ctx)
                {
                    return Some(hit);
                }
                i += 1;
                continue;
            }
        }
        if sub1.is_none() {
            sub1 = Some(arg);
            i += 1;
            continue;
        }
        if sub2.is_none() {
            sub2 = Some(arg);
            i += 1;
            continue;
        }
        let is_level_b = (sub1 == Some("gist") && sub2 == Some("create"))
            || (sub1 == Some("release") && sub2 == Some("upload") && sub_pos >= 1);
        sub_pos += 1;
        let scope = if is_level_b {
            ArgvSecretScope::LevelB
        } else {
            ArgvSecretScope::StoreOnly
        };
        if let Some(hit) = eval_argv_arg(arg, scope, true, false, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// `git`: Nivel B solo en `git grep`, `git diff --no-index` y el lado derecho de `<rev>:<ruta>` en
/// `git show` / `git cat-file`; el resto usa Nivel A respetando `-c` exentos de §4.
fn argv_secret_floor_git(args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    const GIT_GLOBAL_VALUED: &[&str] = &[
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--config-env",
    ];
    let mut i = 0;
    let mut sub: Option<&str> = None;
    let mut sub_idx = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        let skip = argv_exempt_option_skip("git", args, i);
        if skip > 0 {
            if skip == 2
                && let Some(&v) = args.get(i + 1)
                && let Some(err) = charge_arg(v, ctx)
            {
                return Some(err);
            }
            i += skip;
            continue;
        }
        if GIT_GLOBAL_VALUED.contains(&arg) {
            if let Some(&v) = args.get(i + 1) {
                if let Some(err) = charge_arg(v, ctx) {
                    return Some(err);
                }
                if let Some(hit) = eval_argv_arg(v, ArgvSecretScope::LevelA, false, false, ctx) {
                    return Some(hit);
                }
            }
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            if let Some(hit) = eval_argv_arg(arg, ArgvSecretScope::LevelA, false, false, ctx) {
                return Some(hit);
            }
            i += 1;
            continue;
        }
        sub = Some(arg);
        sub_idx = i;
        break;
    }
    let sub = sub?;
    let tail = &args[sub_idx + 1..];
    if sub == "grep" {
        return argv_secret_floor_grep("git", tail, ctx);
    }
    let diff_no_index = sub == "diff" && tail.contains(&"--no-index");
    let show_rev_path = matches!(sub, "show" | "cat-file");
    let mut j = 0;
    let mut after_dd = false;
    while j < tail.len() {
        let arg = tail[j];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                j += 1;
                continue;
            }
            let skip = argv_exempt_option_skip("git", tail, j);
            if skip > 0 {
                if skip == 2
                    && let Some(&v) = tail.get(j + 1)
                    && let Some(err) = charge_arg(v, ctx)
                {
                    return Some(err);
                }
                j += skip;
                continue;
            }
            if let Some((hit, step)) = check_file_input_opt(tail, j, &[], ctx) {
                if hit.is_some() {
                    return hit;
                }
                j += step;
                continue;
            }
        }
        if show_rev_path
            && !arg.starts_with('-')
            && let Some((_, rhs)) = arg.split_once(':')
            && !rhs.is_empty()
            && let Some(hit) = eval_argv_arg(rhs, ArgvSecretScope::LevelB, true, false, ctx)
        {
            return Some(hit);
        }
        let scope = if diff_no_index && !arg.starts_with('-') {
            ArgvSecretScope::LevelB
        } else {
            ArgvSecretScope::LevelA
        };
        if let Some(hit) = eval_argv_arg(arg, scope, !arg.starts_with('-'), false, ctx) {
            return Some(hit);
        }
        j += 1;
    }
    None
}

/// `watch [opts] <cmd> [args...]`: saltea las opciones propias de `watch` y delega el comando
/// interno a [`argv_secret_floor`] para conservar las exenciones de §4 (`watch kubectl --kubeconfig …`).
fn argv_secret_floor_watch<'a>(args: &'a [&'a str], ctx: &mut ClassifyCtx) -> FloorOutcome<'a> {
    const WATCH_VALUED: &[&str] = &["-n", "--interval"];
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return FloorOutcome::Done(Some(err));
        }
        if arg == "--" {
            i += 1;
            break;
        }
        if WATCH_VALUED.contains(&arg) {
            if let Some(&v) = args.get(i + 1)
                && let Some(err) = charge_arg(v, ctx)
            {
                return FloorOutcome::Done(Some(err));
            }
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    let Some(&inner_first) = args.get(i) else {
        return FloorOutcome::Done(None);
    };
    let inner_prog = inner_first.rsplit('/').next().unwrap_or(inner_first);
    FloorOutcome::Delegate(inner_prog, &args[i + 1..])
}

/// Helper único de piso `R3 secrets` por rutas de credenciales nombradas en `argv` en
/// `LexMode::New` (T-22c-2b-3b-3a ronda 2, P2). Aplicado antes de los retornos tempranos de
/// [`classify_unwrapped`] (que alimenta a [`classify_parsed_ctx`] y [`classify_command_ctx`]) y
/// en el atajo `Container::Disposable` de `host_guard`.
pub(crate) fn argv_secret_floor(program: &str, args: &[&str], ctx: &mut ClassifyCtx) -> Option<C> {
    argv_secret_floor_from_depth(program, args, ctx, 0)
}

fn argv_secret_floor_from_depth<'a>(
    mut program: &'a str,
    mut args: &'a [&'a str],
    ctx: &mut ClassifyCtx,
    base_depth: usize,
) -> Option<C> {
    let mut hops = 0usize;
    loop {
        if ctx.lex_mode() != LexMode::New || args.is_empty() {
            return None;
        }
        if is_argv_secret_exempt_program(program, args) {
            return None;
        }
        let outcome = match program {
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
                return argv_secret_floor_shell(args, ctx);
            }
            "watch" => argv_secret_floor_watch(args, ctx),
            "find" => return argv_secret_floor_find(args, ctx),
            "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack" | "ugrep" => {
                return argv_secret_floor_grep(program, args, ctx);
            }
            "sed" | "gsed" => return argv_secret_floor_sed(args, ctx),
            "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk" => {
                return argv_secret_floor_awk(args, ctx);
            }
            "jq" => return argv_secret_floor_jq_yq(false, args, ctx),
            "yq" => return argv_secret_floor_jq_yq(true, args, ctx),
            "git" => return argv_secret_floor_git(args, ctx),
            "curl" => return argv_secret_floor_curl(args, ctx),
            "docker" | "podman" | "nerdctl" => argv_secret_floor_container(program, args, ctx),
            "kubectl" | "oc" => argv_secret_floor_kubectl(program, args, ctx),
            "gh" => return argv_secret_floor_gh(args, ctx),
            _ => break,
        };
        match outcome {
            FloorOutcome::Done(res) => return res,
            FloorOutcome::Delegate(inner_prog, inner_args) => {
                hops += 1;
                if ctx.depth.saturating_add(base_depth).saturating_add(hops) >= MAX_CLASSIFY_DEPTH {
                    ctx.exhaust();
                    return Some(C::new(R3, crate::RiskReason::Unknown, inner_prog));
                }
                program = inner_prog;
                args = inner_args;
            }
        }
    }

    let base_scope = if matches!(program, "aws" | "gcloud" | "az") {
        ArgvSecretScope::StoreOnly
    } else if LEVEL_B_PROGRAMS.contains(&program) {
        ArgvSecretScope::LevelB
    } else {
        ArgvSecretScope::LevelA
    };
    let extra_file_opts: &[&str] = match program {
        "wget" => &["--config", "-i", "--input-file"],
        "helm" => &["-f", "--values"],
        "psql" | "mysql" | "mariadb" | "sqlite3" => &["-f", "--file"],
        _ => &[],
    };
    let ignore_ext = program == "openssl"
        && matches!(
            args.first().copied(),
            Some("verify" | "x509" | "crl" | "s_client" | "version")
        );

    let mut i = 0;
    let mut after_dd = false;
    while i < args.len() {
        let arg = args[i];
        if let Some(err) = charge_arg(arg, ctx) {
            return Some(err);
        }
        if !after_dd {
            if arg == "--" {
                after_dd = true;
                i += 1;
                continue;
            }
            let skip = argv_exempt_option_skip(program, args, i);
            if skip > 0 {
                let end = (i + skip).min(args.len());
                for &skipped in &args[i + 1..end] {
                    if let Some(err) = charge_arg(skipped, ctx) {
                        return Some(err);
                    }
                }
                i += skip;
                continue;
            }
            if let Some((hit, step)) = check_file_input_opt(args, i, extra_file_opts, ctx) {
                if hit.is_some() {
                    return hit;
                }
                i += step;
                continue;
            }
        }
        let is_opt = !after_dd && arg.starts_with('-');
        if let Some(hit) = eval_argv_arg(arg, base_scope, !is_opt, ignore_ext, ctx) {
            return Some(hit);
        }
        i += 1;
    }
    None
}

/// Conveniencia para evaluar [`argv_secret_floor`] sobre las palabras ya desenvueltas de un
/// comando (usado en el atajo `Container::Disposable` de `host_guard`).
pub(crate) fn argv_secret_floor_words(
    words: &[String],
    base_depth: usize,
    ctx: &mut ClassifyCtx,
) -> Option<C> {
    let mode = ctx.lex_mode();
    if mode != LexMode::New || words.is_empty() {
        return None;
    }
    let (u0, u1) = strip_wrappers_readings(words, true, mode);
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        let Some(first) = u.words.first() else {
            continue;
        };
        let program = first.rsplit('/').next().unwrap_or(first);
        let args: Vec<&str> = u.words[1..].iter().map(String::as_str).collect();
        if let Some(c) = argv_secret_floor_from_depth(program, &args, ctx, base_depth) {
            return Some(c);
        }
    }
    None
}

/// Destinos de redirecciones de escritura cuya clasificación léxica es `R3 DataDestruction`
/// (usado por `approval::confirmation_target` para no perder `/dev/…` cuando otra parte del mismo
/// comando simple tiene otro motivo R3 como `iam` o `secrets`, H8).
pub(crate) fn redirect_destruction_targets(
    redirects: &[Redirect],
    ctx: &mut ClassifyCtx,
) -> Vec<String> {
    if ctx.lex_mode() != LexMode::New || redirects.is_empty() {
        return Vec::new();
    }
    let dir_state = ctx.dir_state();
    let cwd = ctx.cwd();
    let cwd_hints = ctx.cwd_hints();
    let mut out = Vec::new();
    for r in redirects {
        if r.synthetic
            || r.heredoc.is_some()
            || matches!(
                r.op,
                RedirectOp::HereDoc | RedirectOp::HereDocStrip | RedirectOp::HereString
            )
            || r.is_fd_dup()
            || r.process_sub
        {
            continue;
        }
        let is_write = matches!(
            r.op,
            RedirectOp::Out
                | RedirectOp::Append
                | RedirectOp::Clobber
                | RedirectOp::AndOut
                | RedirectOp::AndAppend
                | RedirectOp::DupOut
                | RedirectOp::InOut
        );
        if !is_write {
            continue;
        }
        if let Some(c) = tools::classify_redirect_write(&r.target, cwd, cwd_hints, dir_state)
            && c.reason == crate::RiskReason::DataDestruction
            && !c.subject.is_empty()
        {
            out.push(c.subject);
        }
    }
    out
}

/// Destinos de redirecciones de escritura cuya clasificación léxica es `R3 DataDestruction`,
/// recorriendo también `sh -c` y `eval` anidados con tope `MAX_CLASSIFY_DEPTH` (H8, T-22c-2b-3b-2 A6).
pub(crate) fn redirect_destruction_targets_for_cmd(
    cmd: &SimpleCommand,
    ctx: &mut ClassifyCtx,
) -> Vec<String> {
    if ctx.lex_mode() != LexMode::New {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_redirect_destruction_targets(cmd, ctx, 0, &mut out);
    out
}

fn collect_redirect_destruction_targets(
    cmd: &SimpleCommand,
    ctx: &mut ClassifyCtx,
    depth: usize,
    out: &mut Vec<String>,
) {
    for target in redirect_destruction_targets(&cmd.redirects, ctx) {
        if !out.iter().any(|t| t == &target) {
            out.push(target);
        }
    }
    if depth >= MAX_CLASSIFY_DEPTH || cmd.words.is_empty() {
        return;
    }
    let mode = ctx.lex_mode();
    let (lit_u, lit_alt) = strip_wrappers_readings_with_assigns(
        &cmd.words,
        &cmd.words_assign_kind,
        &cmd.words_quoted,
        true,
        mode,
    );
    let mut nested_texts: Vec<String> = Vec::new();
    for unwrapped in std::iter::once(lit_u.words).chain(lit_alt.as_ref().map(|a| a.words)) {
        let Some(first) = unwrapped.first() else {
            continue;
        };
        let program = first.rsplit('/').next().unwrap_or(first.as_str());
        match program {
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
                let args: Vec<&str> = unwrapped[1..].iter().map(String::as_str).collect();
                let with_c = args.iter().position(|a| {
                    a.starts_with('-') && !a.starts_with("--") && a[1..].chars().any(|c| c == 'c')
                });
                if let Some(i) = with_c
                    && let Some(inner) = args[i + 1..].iter().find(|a| **a != "--")
                    && !nested_texts.iter().any(|s| s == *inner)
                {
                    nested_texts.push((*inner).to_owned());
                }
            }
            "eval" => {
                let eval_args = match unwrapped.get(1).map(String::as_str) {
                    Some("--") => &unwrapped[2..],
                    _ => &unwrapped[1..],
                };
                if !eval_args.is_empty() {
                    let joined = eval_args.join(" ");
                    if !nested_texts.iter().any(|s| s == &joined) {
                        nested_texts.push(joined);
                    }
                }
            }
            _ => {}
        }
    }
    for text in nested_texts {
        if !ctx.charge(CALL_WORK_COST.saturating_add(text.len())) {
            break;
        }
        let parsed = shell::parse_with_mode(&text, mode);
        if parsed.truncated {
            continue;
        }
        let norms: Vec<EnvSplitReadings> = parsed
            .commands
            .iter()
            .map(|c| normalize_env_split_readings(&c.words, true, mode))
            .collect();
        let inner_dir_state = dir_state_for_commands(&parsed.commands, &norms, ctx);
        ctx.with_dir_state(inner_dir_state, |ctx| {
            for inner_cmd in &parsed.commands {
                collect_redirect_destruction_targets(inner_cmd, ctx, depth + 1, out);
            }
        });
    }
}

/// Clasifica un conjunto de comandos simples del mismo texto compartiendo las asignaciones de
/// entorno entre ellos (R10: `export GIT_CONFIG_KEY_0=... && export GIT_CONFIG_VALUE_0=...`).
/// Cuando hay `env -S`/`--split-string`, se evalúan la lectura literal y las normalizadas (sin y
/// con abreviatura con valor) y vale la peor; si se agota `MAX_ENV_SPLIT_PASSES` o el presupuesto
/// compartido, falla cerrado (`R3 unknown`).
pub(crate) fn classify_parsed_ctx(
    cmds: &[SimpleCommand],
    fallback_subject: &str,
    ctx: &mut ClassifyCtx,
) -> C {
    if ctx.is_redirect_scan_exhausted() {
        return C::new(R0, ReadOnly, "");
    }
    if cmds.is_empty() {
        return C::unknown(fallback_subject);
    }
    ctx.with_frame(
        || fallback_subject.to_owned(),
        |ctx| {
            let mode = ctx.lex_mode();
            let norms: Vec<EnvSplitReadings> = cmds
                .iter()
                .map(|cmd| normalize_env_split_readings(&cmd.words, true, mode))
                .collect();
            let mut readings: Vec<(&[String], &[Redirect], Unwrapped<'_>)> =
                Vec::with_capacity(cmds.len());
            let mut exhausted_floor: Option<C> = None;
            let mut has_redirect_only = false;
            for (cmd, norm) in cmds.iter().zip(&norms) {
                let raw = cmd.words.as_slice();
                let redirects = cmd.redirects.as_slice();
                if !ctx.charge_redirect_scan(redirects) {
                    return C::new(R0, ReadOnly, "");
                }
                let heredoc_floor = cmd.has_heredoc();
                if raw.is_empty() && !redirects.is_empty() {
                    // Comando que es solo redirecciones (`> prod.db`, `( echo a ) > ruta`):
                    // conserva R2 `unknown` como piso y suma abajo el piso de `redirects`.
                    has_redirect_only = true;
                    continue;
                }
                let any_expanded = !norm.expanded.is_empty();
                let (mut lit_u, lit_alt) = strip_wrappers_readings_with_assigns(
                    raw,
                    &cmd.words_assign_kind,
                    &cmd.words_quoted,
                    true,
                    mode,
                );
                if any_expanded || heredoc_floor {
                    lit_u.has_floor = true;
                }
                readings.push((raw, redirects, lit_u));
                if let Some(mut alt) = lit_alt {
                    alt.has_floor = true;
                    readings.push((raw, redirects, alt));
                }
                for exp in &norm.expanded {
                    let (mut norm_u, norm_alt) =
                        strip_wrappers_readings(exp.as_slice(), true, mode);
                    norm_u.has_floor = true;
                    readings.push((exp.as_slice(), redirects, norm_u));
                    if let Some(mut alt) = norm_alt {
                        alt.has_floor = true;
                        readings.push((exp.as_slice(), redirects, alt));
                    }
                }
                if norm.exhausted {
                    let fail = C::new(R3, crate::RiskReason::Unknown, raw.join(" "));
                    exhausted_floor = Some(match exhausted_floor {
                        Some(prev) => prev.max(fail),
                        None => fail,
                    });
                }
            }
            let level_dir_state = if mode == LexMode::New {
                let base_crr = ctx.dir_state().can_reach_root;
                let mut st = readings.iter().fold(DirState::default(), |acc, (_, _, u)| {
                    acc.union(dir_state_for_unwrapped(u.words, ctx, 0, base_crr).0)
                });
                if !base_crr && st.can_reach_root && !ctx.is_exhausted() {
                    st = readings.iter().fold(st, |acc, (_, _, u)| {
                        acc.union(dir_state_for_unwrapped(u.words, ctx, 0, true).0)
                    });
                }
                st
            } else {
                DirState::default()
            };
            ctx.with_dir_state(level_dir_state, |ctx| {
                let mut redirect_best: Option<C> = None;
                for cmd in cmds {
                    if let Some(rf) = redirect_floor(&cmd.redirects, ctx) {
                        redirect_best = Some(match redirect_best {
                            Some(prev) => prev.max(rf),
                            None => rf,
                        });
                    }
                    if ctx.is_exhausted() {
                        break;
                    }
                }
                let all_assigns: Vec<(&str, &str)> = readings
                    .iter()
                    .flat_map(|(words, _, u)| collect_env_assignments(words, u))
                    .collect();
                let mut env_index = EnvAssignIndex::new(&all_assigns);
                let mut base: Option<C> = None;
                for (words, redirects, u) in &readings {
                    if ctx.is_exhausted() {
                        break;
                    }
                    if !ctx.charge(CALL_WORK_COST.saturating_add(words_byte_len(words))) {
                        let fail = C::new(R3, crate::RiskReason::Unknown, fallback_subject);
                        return match base {
                            Some(prev) => prev.max(fail),
                            None => fail,
                        };
                    }
                    let (c, _) = classify_base_unwrapped(words, redirects, u, &mut env_index, ctx);
                    if ctx.is_redirect_scan_exhausted() {
                        return C::new(R0, ReadOnly, "");
                    }
                    base = Some(match base {
                        Some(prev) => prev.max(c),
                        None => c,
                    });
                    if ctx.is_exhausted() {
                        break;
                    }
                }
                let mut base = base.unwrap_or_else(|| C::unknown(fallback_subject));
                if has_redirect_only {
                    base = base.max(C::unknown(fallback_subject));
                }
                if let Some(rf) = redirect_best {
                    base = base.max(rf);
                }
                if let Some(fail) = exhausted_floor {
                    base = base.max(fail);
                }
                if ctx.is_exhausted() {
                    return base.max(C::new(R3, crate::RiskReason::Unknown, fallback_subject));
                }
                let mut exec_env: Option<C> = None;
                for value in exec_env_values(&all_assigns, mode) {
                    let c = opaque_env_value(&value, "", ctx);
                    if ctx.is_redirect_scan_exhausted() {
                        return C::new(R0, ReadOnly, "");
                    }
                    exec_env = Some(match exec_env {
                        Some(prev) => prev.max(c),
                        None => c,
                    });
                    if ctx.is_exhausted() {
                        break;
                    }
                }
                let exec_env = exec_env.map(|c| fill_subject(c, &base.subject));
                match exec_env {
                    Some(env) => base.max(env),
                    None => base,
                }
            })
        },
    )
}

pub(crate) fn classify_command_ctx(
    words: &[String],
    redirects: &[Redirect],
    ctx: &mut ClassifyCtx,
) -> C {
    classify_command_ctx_with_floor_and_assigns(words, &[], &[], redirects, ctx).0
}

pub(crate) fn classify_command_ctx_with_assigns(
    words: &[String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    redirects: &[Redirect],
    ctx: &mut ClassifyCtx,
) -> C {
    classify_command_ctx_with_floor_and_assigns(words, assign_kinds, words_quoted, redirects, ctx).0
}

pub(crate) fn classify_command_ctx_with_floor(
    words: &[String],
    redirects: &[Redirect],
    ctx: &mut ClassifyCtx,
) -> (C, bool) {
    classify_command_ctx_with_floor_and_assigns(words, &[], &[], redirects, ctx)
}

pub(crate) fn classify_command_ctx_with_floor_and_assigns(
    words: &[String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    redirects: &[Redirect],
    ctx: &mut ClassifyCtx,
) -> (C, bool) {
    if !ctx.charge_redirect_scan(redirects) {
        return (C::new(R0, ReadOnly, ""), false);
    }
    if ctx.is_exhausted() || ctx.depth >= MAX_CLASSIFY_DEPTH {
        ctx.exhaust();
        return (
            C::new(R3, crate::RiskReason::Unknown, words.join(" ")),
            false,
        );
    }
    let rfloor = redirect_floor(redirects, ctx);
    let rfloor_is_r3 = rfloor.as_ref().is_some_and(|f| f.class == R3);
    if words.is_empty() && !redirects.is_empty() {
        let res = match &rfloor {
            Some(rf) => C::unknown(rf.subject.clone()).max(rf.clone()),
            None => C::unknown(""),
        };
        return (res, rfloor_is_r3);
    }
    let has_lex_meta = (assign_kinds.len() == words.len()
        && (assign_kinds
            .iter()
            .any(|k| matches!(k, shell::AssignKind::Subscript { .. }))
            || words.iter().any(|w| w.contains('['))))
        || (words_quoted.len() == words.len() && words.iter().any(|w| w == "function"));
    // L-1048 + P4: `simple_cache` guarda `(C, has_r3_floor)` indexado por `(dir_state, words)`.
    // Cuando hay metadatos léxicos de asignación (`words_assign_kind`) o `function` con
    // `words_quoted`, evitamos colisiones en caché entre palabras desencapsuladas iguales con
    // distinta citación.
    if redirects.is_empty()
        && !has_lex_meta
        && let Some(cached) = ctx.get_simple(words)
    {
        return cached;
    }
    let heredoc_floor = redirects
        .iter()
        .any(|r| matches!(r.op, RedirectOp::HereDoc | RedirectOp::HereDocStrip));
    let mut has_r3_floor = rfloor_is_r3;
    let result = ctx.with_frame(
        || words.join(" "),
        |ctx| {
            let mode = ctx.lex_mode();
            let norm = normalize_env_split_readings(words, true, mode);
            let any_expanded = !norm.expanded.is_empty();
            let mut readings: Vec<(&[String], Unwrapped<'_>)> = Vec::with_capacity(6);
            let (mut lit_u, lit_alt) =
                strip_wrappers_readings_with_assigns(words, assign_kinds, words_quoted, true, mode);
            if any_expanded || heredoc_floor {
                lit_u.has_floor = true;
            }
            readings.push((words, lit_u));
            if let Some(mut alt) = lit_alt {
                alt.has_floor = true;
                readings.push((words, alt));
            }
            for exp in &norm.expanded {
                let (mut norm_u, norm_alt) = strip_wrappers_readings(exp.as_slice(), true, mode);
                norm_u.has_floor = true;
                readings.push((exp.as_slice(), norm_u));
                if let Some(mut alt) = norm_alt {
                    alt.has_floor = true;
                    readings.push((exp.as_slice(), alt));
                }
            }
            let assigns: Vec<(&str, &str)> = readings
                .iter()
                .flat_map(|(w, u)| collect_env_assignments(w, u))
                .collect();
            let mut env_index = EnvAssignIndex::new(&assigns);
            let mut base: Option<C> = None;
            for (w, u) in &readings {
                if !ctx.charge(CALL_WORK_COST.saturating_add(words_byte_len(w))) {
                    let fail = C::new(R3, crate::RiskReason::Unknown, words.join(" "));
                    return match base {
                        Some(prev) => prev.max(fail),
                        None => fail,
                    };
                }
                let (c, af_r3) = classify_base_unwrapped(w, redirects, u, &mut env_index, ctx);
                has_r3_floor |= af_r3;
                if ctx.is_redirect_scan_exhausted() {
                    return C::new(R0, ReadOnly, "");
                }
                base = Some(match base {
                    Some(prev) => prev.max(c),
                    None => c,
                });
                if ctx.is_exhausted() {
                    break;
                }
            }
            let mut base = base.unwrap_or_else(|| C::unknown(words.join(" ")));
            if norm.exhausted {
                base = base.max(C::new(R3, crate::RiskReason::Unknown, words.join(" ")));
            }
            if ctx.is_exhausted() {
                return base.max(C::new(R3, crate::RiskReason::Unknown, words.join(" ")));
            }
            // Asignaciones que el programa va a ejecutar (`GIT_SSH_COMMAND='…'`, `export ...`, `LESSOPEN`, etc.).
            let mut exec_env: Option<C> = None;
            for value in exec_env_values(&assigns, mode) {
                let c = opaque_env_value(&value, "", ctx);
                if ctx.is_redirect_scan_exhausted() {
                    return C::new(R0, ReadOnly, "");
                }
                exec_env = Some(match exec_env {
                    Some(prev) => prev.max(c),
                    None => c,
                });
                if ctx.is_exhausted() {
                    break;
                }
            }
            let exec_env = exec_env.map(|c| fill_subject(c, &base.subject));
            match exec_env {
                Some(env) => base.max(env),
                None => base,
            }
        },
    );
    let result = match &rfloor {
        Some(rf) => result.max(rf.clone()),
        None => result,
    };
    if redirects.is_empty()
        && !has_lex_meta
        && !ctx.is_exhausted()
        && !ctx.is_redirect_scan_exhausted()
    {
        ctx.put_simple(words, &result, has_r3_floor);
    }
    (result, has_r3_floor)
}

/// Verdadero si `original_words` es una consulta `command -v`/`-V` (precedida opcionalmente por
/// asignaciones de entorno), cuyo `argv` nunca abre archivos (T-22c-2b-3b-3a §2).
fn is_command_lookup_prefix(words: &[String]) -> bool {
    let mut i = 0;
    while i < words.len() && parse_assignment(&words[i]).is_some() {
        i += 1;
    }
    let Some(w) = words.get(i) else {
        return false;
    };
    if w.rsplit('/').next().unwrap_or(w) != "command" {
        return false;
    }
    for a in &words[i + 1..] {
        if a == "--" || !a.starts_with('-') {
            break;
        }
        if !a.starts_with("--") && a[1..].contains(['v', 'V']) {
            return true;
        }
    }
    false
}

fn classify_base_unwrapped(
    original_words: &[String],
    redirects: &[Redirect],
    unwrapped: &Unwrapped<'_>,
    env_index: &mut EnvAssignIndex<'_>,
    ctx: &mut ClassifyCtx,
) -> (C, bool) {
    if !ctx.charge_redirect_scan(redirects) {
        return (C::new(R0, ReadOnly, ""), false);
    }
    let Some(first) = unwrapped.words.first() else {
        // B3: si se quitó algún envoltorio o palabra clave con piso y no quedó nada, nunca es R0.
        // T-22c-2b-1 D3 + B2: solo los envoltorios que sin comando arrancan un shell
        // (`sudo -s|-i|--shell|--login`, `unshare`, `nsenter`) evalúan sus here-strings igual que
        // `shell_c`; el resto queda como en `main`.
        // Solo palabras clave heredadas (`}`, `done`) o asignaciones puras: R0.
        let original = original_words.join(" ");
        let c = if unwrapped.has_floor || unwrapped.stripped_wrapper {
            let mut worst = C::unknown(original.clone());
            if unwrapped.spawns_shell_when_empty {
                for r in redirects {
                    if ctx.is_redirect_scan_exhausted() {
                        return (C::new(R0, ReadOnly, ""), false);
                    }
                    if r.op == RedirectOp::HereString {
                        if r.synthetic
                            && !ctx.charge(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST))
                        {
                            return (
                                worst.max(C::new(R3, crate::RiskReason::Unknown, original)),
                                false,
                            );
                        }
                        let inner = ctx.with_exact_only(r.exact_only, |ctx| {
                            nested(&r.target, &original, ctx).max(opaque(&r.target, &original, ctx))
                        });
                        worst = worst.max(inner);
                    }
                }
            }
            worst
        } else {
            C::new(R0, ReadOnly, original)
        };
        return (c, false);
    };
    let subject: Cow<'_, str> = if unwrapped.words.len() == 1 {
        Cow::Borrowed(first.as_str())
    } else {
        Cow::Owned(unwrapped.words.join(" "))
    };
    let skip_argv_floor = is_command_lookup_prefix(original_words);
    let (result, has_r3_floor) = classify_unwrapped(
        first,
        &unwrapped.words[1..],
        redirects,
        &subject,
        env_index,
        skip_argv_floor,
        ctx,
    );
    let result = if unwrapped.has_floor {
        result.max(C::unknown(original_words.join(" ")))
    } else {
        result
    };
    (result, has_r3_floor)
}

fn classify_unwrapped(
    first: &str,
    rest: &[String],
    redirects: &[Redirect],
    subject: &str,
    env_index: &mut EnvAssignIndex<'_>,
    skip_argv_floor: bool,
    ctx: &mut ClassifyCtx,
) -> (C, bool) {
    if !ctx.charge_redirect_scan(redirects) {
        return (C::new(R0, ReadOnly, ""), false);
    }
    if first == TRUNCATED_SENTINEL {
        ctx.exhaust();
        return (C::new(R3, crate::RiskReason::Unknown, subject), false);
    }
    let program = first.rsplit('/').next().unwrap_or(first);
    let args: Vec<&str> = rest.iter().map(String::as_str).collect();
    // T-22c-2b-3b-3a ronda 2: piso por ruta de credenciales en `argv` aplicado antes de los
    // retornos tempranos de `classify_unwrapped`. `eval` reparsea su `argv` vía
    // `nested_with_redirects`; `rtk` y `flock` aplican `argv_secret_floor` solo sobre su prefijo
    // y delegan el comando interno (P4).
    let arg_floor = if skip_argv_floor || matches!(program, "eval" | "rtk" | "flock") {
        None
    } else {
        argv_secret_floor(program, &args, ctx)
    };
    let mut body_r3_floor = false;
    let res = classify_unwrapped_body(
        program,
        rest,
        &args,
        redirects,
        subject,
        env_index,
        &mut body_r3_floor,
        ctx,
    );
    let has_r3_floor = body_r3_floor || arg_floor.as_ref().is_some_and(|af| af.class == R3);
    // P4: si el comando ya era R3 por otro motivo (incluyendo `r3_pattern` como `truncate -s 0 …`),
    // se conservan su motivo y su sujeto; `has_r3_floor` se propaga igual para `routine_cleanup`.
    let combined = match arg_floor {
        Some(af) => {
            let res = if res.unknown
                && res.class < R3
                && let Some(hit) = r3_pattern(subject, subject)
            {
                res.max(hit)
            } else {
                res
            };
            res.max(af)
        }
        None => res,
    };
    (combined, has_r3_floor)
}

/// Evalúa `argv_secret_floor` sobre `args` omitiendo solo el argumento que contiene el texto de
/// shell `cmd` ya delegado a `nested_with_redirects` (P4).
fn argv_secret_floor_without_shell_arg(
    program: &str,
    args: &[&str],
    cmd: &str,
    ctx: &mut ClassifyCtx,
) -> Option<C> {
    let skip_idx = args.iter().position(|&a| {
        std::ptr::eq(a.as_ptr(), cmd.as_ptr())
            || (a.as_ptr() <= cmd.as_ptr() && cmd.as_ptr() < a.as_ptr().wrapping_add(a.len()))
    });
    match skip_idx {
        Some(idx) => {
            if let Some(hit) = argv_secret_floor(program, &args[..idx], ctx) {
                return Some(hit);
            }
            argv_secret_floor(program, &args[idx + 1..], ctx)
        }
        None => argv_secret_floor(program, args, ctx),
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_unwrapped_body(
    program: &str,
    rest: &[String],
    args: &[&str],
    redirects: &[Redirect],
    subject: &str,
    env_index: &mut EnvAssignIndex<'_>,
    body_r3_floor: &mut bool,
    ctx: &mut ClassifyCtx,
) -> C {
    let mut apply_floor = |c: C, f: Option<C>, extra_r3: bool| -> C {
        if extra_r3 || f.as_ref().is_some_and(|af| af.class == R3) {
            *body_r3_floor = true;
        }
        match f {
            Some(af) => c.max(af),
            None => c,
        }
    };
    let rule = match program {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" => {
            return shell_c(args, redirects, subject, ctx);
        }
        "eval" => {
            if args.len() >= MAX_CLASSIFY_DEPTH
                && args[..MAX_CLASSIFY_DEPTH].iter().all(|&a| a == "eval")
            {
                ctx.exhaust();
                return C::new(R3, crate::RiskReason::Unknown, subject);
            }
            return nested_with_redirects(&args.join(" "), redirects, subject, ctx);
        }
        "alias" => return alias(args, subject, ctx),
        "ssh" => return ssh(args, redirects, subject, ctx),
        "rtk" => {
            let mut cur_args: &[&str] = args;
            let mut unknown_opt = false;
            let mut hops = 0usize;
            loop {
                let (cmd, u_opt) = unwrap_rtk(cur_args);
                unknown_opt |= u_opt;
                let floor = |c: C| {
                    if unknown_opt {
                        c.max(C::unknown(subject))
                    } else {
                        c
                    }
                };
                match cmd {
                    RtkCommand::ReadOnly => {
                        let af = argv_secret_floor("rtk", args, ctx);
                        return apply_floor(floor(C::new(R0, ReadOnly, subject)), af, false);
                    }
                    RtkCommand::Exec(inner) => {
                        hops += 1;
                        if ctx.depth + hops >= MAX_CLASSIFY_DEPTH {
                            ctx.exhaust();
                            return C::new(R3, crate::RiskReason::Unknown, subject);
                        }
                        if inner
                            .first()
                            .is_some_and(|w| w.rsplit('/').next() == Some("rtk"))
                        {
                            cur_args = &inner[1..];
                            continue;
                        }
                        let offset = args.len() - inner.len();
                        let mut af = argv_secret_floor("rtk", &args[..offset], ctx);
                        // P2.4: subcomandos de lectura propios de `rtk` (`rtk read <archivo>`)
                        // cuentan como lectores de Nivel B.
                        if inner.first() == Some(&"read")
                            && let Some(read_af) = argv_secret_floor("cat", &inner[1..], ctx)
                        {
                            af = Some(match af {
                                Some(prev) => prev.max(read_af),
                                None => read_af,
                            });
                        }
                        let (inner_c, inner_r3_floor) =
                            classify_command_ctx_with_floor(&rest[offset..], redirects, ctx);
                        return apply_floor(floor(inner_c), af, inner_r3_floor);
                    }
                    RtkCommand::Shell(cmd) => {
                        let af = argv_secret_floor_without_shell_arg("rtk", args, cmd, ctx);
                        return apply_floor(
                            floor(nested_with_redirects(cmd, redirects, subject, ctx)),
                            af,
                            false,
                        );
                    }
                    RtkCommand::Other => {
                        let af = argv_secret_floor("rtk", args, ctx);
                        return apply_floor(C::unknown(subject), af, false);
                    }
                }
            }
        }
        "flock" => match unwrap_flock(args) {
            FlockCommand::Exec(inner) => {
                let offset = args.len() - inner.len();
                let af = argv_secret_floor("flock", &args[..offset], ctx);
                let (inner_c, inner_r3_floor) =
                    classify_command_ctx_with_floor(&rest[offset..], redirects, ctx);
                return apply_floor(inner_c.max(C::unknown(subject)), af, inner_r3_floor);
            }
            FlockCommand::Shell(cmd) => {
                let af = argv_secret_floor_without_shell_arg("flock", args, cmd, ctx);
                return apply_floor(
                    nested_with_redirects(cmd, redirects, subject, ctx).max(C::unknown(subject)),
                    af,
                    false,
                );
            }
            FlockCommand::None => {
                let af = argv_secret_floor("flock", args, ctx);
                return apply_floor(C::unknown(subject), af, false);
            }
        },
        "tar" => {
            let base = C::new(R1, Reversible, subject);
            let worst = tar_exec_commands(args)
                .into_iter()
                .map(|cmd| nested(cmd, "", ctx))
                .reduce(C::max)
                .map(|c| fill_subject(c, subject));
            return match worst {
                Some(c) => base.max(c),
                None => base,
            };
        }
        "rg" => {
            let base = C::new(R0, ReadOnly, subject);
            let worst = rg_exec_commands(args)
                .into_iter()
                .map(|cmd| nested(cmd, "", ctx).max(C::unknown("")))
                .reduce(C::max)
                .map(|c| fill_subject(c, subject));
            return match worst {
                Some(c) => base.max(c),
                None => base,
            };
        }
        "sort" => {
            let base = C::new(R0, ReadOnly, subject);
            let worst = sort_exec_commands(args)
                .into_iter()
                .map(|cmd| nested(cmd, "", ctx).max(C::unknown("")))
                .reduce(C::max)
                .map(|c| fill_subject(c, subject));
            return match worst {
                Some(c) => base.max(c),
                None => base,
            };
        }
        "make" => {
            let base = runner(args, subject, ctx);
            let worst = make_eval_texts(args)
                .into_iter()
                .map(|text| {
                    let normalized = strip_make_recipe_prefixes(text);
                    opaque_env_value(&normalized, "", ctx)
                })
                .reduce(C::max)
                .map(|c| fill_subject(c, subject));
            return match worst {
                Some(c) => base.max(c),
                None => base,
            };
        }
        p if INTERPRETERS.contains(&p) => return inline_code(p, args, redirects, subject, ctx),
        p if RUNNERS.contains(&p) => return runner(args, subject, ctx),
        p if p.starts_with("mkfs") || DISK_DESTROYERS.contains(&p) => Some((R3, DataDestruction)),
        "dd" => Some(
            if args
                .iter()
                .any(|a| a.starts_with("of=/dev/") || a.starts_with("of=/"))
            {
                (R3, DataDestruction)
            } else {
                (R1, Reversible)
            },
        ),
        "git" => {
            let rule = git(args);
            return match git_exec_config(args, env_index, subject, ctx) {
                Some(exec) => from_rule(rule, subject).max(exec),
                None => from_rule(rule, subject),
            };
        }
        "kubectl" | "oc" => {
            // `kubectl exec|run|debug ... -- comando`: se clasifica el comando (C5).
            let rule = from_rule(kubectl(args), subject);
            return match args.iter().position(|a| *a == "--") {
                Some(i) if i + 1 < args.len() => {
                    rule.max(classify_command_ctx(&rest[i + 1..], redirects, ctx))
                }
                _ => rule,
            };
        }
        "docker" | "podman" | "nerdctl"
            if matches!(docker_sub(args), Some("run" | "exec" | "create")) =>
        {
            return container_command(args, redirects, subject, ctx);
        }
        "awk" | "gawk" | "mawk" | "nawk" | "busybox-awk" => return awk(args, subject, ctx),
        "aws" => aws(args),
        "gcloud" => gcloud(args),
        "gsutil" => gsutil(args),
        "az" => az(args),
        "terraform" | "tofu" => terraform(args),
        "helm" => helm(args),
        "docker" | "podman" => docker(args),
        "psql" | "mysql" | "mariadb" | "sqlite3" | "clickhouse-client" => {
            sql_client(program, args, redirects, ctx)
        }
        "redis-cli" => redis(args),
        "curl" => curl(args),
        "rm" => rm(args),
        "find" => return find(args, redirects, subject, ctx),
        "sed" | "gsed" => return sed(args, subject, ctx),
        p if READ_ONLY.contains(&p) => Some((R0, ReadOnly)),
        p if LOCAL_WRITE.contains(&p) => Some((R1, Reversible)),
        _ => None,
    };
    match rule {
        Some((class, reason)) => C::new(class, reason, subject),
        None => C::unknown(subject),
    }
}

/// Resultado de desenvolver una invocación de `rtk` (versión `rtk-oss` fijada en la imagen).
pub(crate) enum RtkCommand<'a> {
    /// Subcomando propio de RTK que solo lee o transforma stdin sin ejecutar comandos.
    ReadOnly,
    /// Subcomando que ejecuta un comando directo (`rtk proxy`, `rtk test`, `rtk git`, `rtk <cmd>`).
    Exec(&'a [&'a str]),
    /// Subcomando que ejecuta una cadena por un shell (`rtk run -c`, `rtk test --shell ...`).
    Shell(&'a str),
    /// Subcomando que cambia configuración (`init`, `trust`, `config`, ...) o invocación vacía.
    Other,
}

/// Lista blanca cerrada de subcomandos propios de `rtk` 1.0.1 que no ejecutan comandos externos
/// ni modifican configuración.
const RTK_READ_ONLY: &[&str] = &[
    "gain",
    "recall",
    "pipe",
    "help",
    "discover",
    "session",
    "hook-audit",
    "rewrite",
];

/// Subcomandos propios de `rtk` que no deben clasificarse como `R0` ni desenvolver sus argumentos
/// como un comando arbitrario (`cc-economics` lanza `ccusage`/`npx`).
const RTK_CONFIG_OR_OTHER: &[&str] = &[
    "init",
    "trust",
    "untrust",
    "config",
    "telemetry",
    "verify",
    "learn",
    "llm-proxy",
    "hook",
    "cc-economics",
];

/// Subcomandos de `rtk` que lanzan un comando arbitrario recibido en sus argumentos.
const RTK_EXEC_WRAPPERS: &[&str] = &["proxy", "bypass", "test", "err", "summary", "run"];

/// Desenvuelve `rtk` devolviendo el comando interno y si hubo alguna opción global desconocida
/// antes del subcomando (en cuyo caso nunca puede clasificarse como `ReadOnly`).
pub(crate) fn unwrap_rtk<'a>(args: &'a [&'a str]) -> (RtkCommand<'a>, bool) {
    let mut i = 0;
    let mut unknown_opt = false;
    while i < args.len() {
        match args[i] {
            "-h" | "--help" | "-V" | "--version" if !unknown_opt => {
                return (RtkCommand::ReadOnly, false);
            }
            "--skip-env" | "--verbose" | "-u" | "--ultra-compact" => i += 1,
            a if a.starts_with("-v") && a[1..].bytes().all(|b| b == b'v') => i += 1,
            "--" => {
                i += 1;
                break;
            }
            a if a.starts_with('-') => {
                unknown_opt = true;
                i += 1;
            }
            _ => break,
        }
    }
    let Some(&sub) = args.get(i) else {
        return (RtkCommand::Other, unknown_opt);
    };
    if RTK_READ_ONLY.contains(&sub) {
        return if unknown_opt {
            (RtkCommand::Exec(&args[i..]), true)
        } else {
            (RtkCommand::ReadOnly, false)
        };
    }
    if RTK_CONFIG_OR_OTHER.contains(&sub) {
        return (RtkCommand::Other, unknown_opt);
    }
    if RTK_EXEC_WRAPPERS.contains(&sub) {
        i += 1;
        let mut uses_shell = false;
        while i < args.len() && args[i].starts_with('-') {
            let a = args[i];
            if a == "--" {
                i += 1;
                break;
            }
            if a == "--shell" {
                uses_shell = true;
                i += 2;
            } else if a.starts_with("--shell=") {
                uses_shell = true;
                i += 1;
            } else if a == "-c" || a == "--command" {
                return (
                    args.get(i + 1)
                        .map_or(RtkCommand::Other, |cmd| RtkCommand::Shell(cmd)),
                    unknown_opt,
                );
            } else if let Some(cmd) = a.strip_prefix("--command=") {
                return (RtkCommand::Shell(cmd), unknown_opt);
            } else if let Some(cmd) = a.strip_prefix("-c").filter(|c| !c.is_empty()) {
                return (RtkCommand::Shell(cmd), unknown_opt);
            } else {
                i += 1;
            }
        }
        let Some(&next) = args.get(i) else {
            return (RtkCommand::Other, unknown_opt);
        };
        return (
            if uses_shell {
                RtkCommand::Shell(next)
            } else {
                RtkCommand::Exec(&args[i..])
            },
            unknown_opt,
        );
    }
    (RtkCommand::Exec(&args[i..]), unknown_opt)
}

/// Resultado de desenvolver una invocación de `flock`.
pub(crate) enum FlockCommand<'a> {
    Exec(&'a [&'a str]),
    Shell(&'a str),
    None,
}

fn flock_shell_flag<'a>(args: &'a [&'a str], i: usize) -> Option<FlockCommand<'a>> {
    let flag = args.get(i).copied()?;
    if matches!(flag, "-c" | "--command") {
        return Some(
            args.get(i + 1)
                .map_or(FlockCommand::None, |cmd| FlockCommand::Shell(cmd)),
        );
    }
    if let Some(cmd) = flag.strip_prefix("--command=") {
        return Some(FlockCommand::Shell(cmd));
    }
    if let Some(cmd) = flag.strip_prefix("-c").filter(|c| !c.is_empty()) {
        return Some(FlockCommand::Shell(cmd));
    }
    None
}

pub(crate) fn unwrap_flock<'a>(args: &'a [&'a str]) -> FlockCommand<'a> {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        let flag = args[i];
        if flag == "--" {
            i += 1;
            break;
        }
        if let Some(cmd) = flock_shell_flag(args, i) {
            return cmd;
        }
        let takes_value = matches!(flag, "-w" | "--timeout" | "-E" | "--conflict-exit-code");
        i += if takes_value { 2 } else { 1 };
    }
    // Posicional obligatorio `<file|dir>` cuando hay un comando detrás.
    if i + 1 >= args.len() {
        return FlockCommand::None;
    }
    i += 1;
    if let Some(cmd) = flock_shell_flag(args, i) {
        return cmd;
    }
    FlockCommand::Exec(&args[i..])
}

/// Comprueba si `flag` es `full` o un prefijo válido de al menos `min_len` bytes (sin `=`).
fn is_long_prefix(flag: &str, full: &str, min_len: usize) -> bool {
    flag.len() >= min_len && full.starts_with(flag)
}

/// Si `flag` tiene la forma `<pref>=<val>` donde `<pref>` es `full` o un prefijo válido de al
/// menos `min_len` bytes, devuelve `<val>`.
fn strip_long_prefix_eq<'a>(flag: &'a str, full: &str, min_len: usize) -> Option<&'a str> {
    let (opt, val) = flag.split_once('=')?;
    is_long_prefix(opt, full, min_len).then_some(val)
}

/// Comprueba si `flag` es una abreviatura estricta (`--x…`, sin `=`, longitud ≥ 3) de alguna
/// opción larga en `valued_longs`.
fn is_abbr_long_prefix(flag: &str, valued_longs: &[&str]) -> bool {
    flag.len() > 2
        && flag.starts_with("--")
        && !flag.contains('=')
        && valued_longs
            .iter()
            .any(|opt| opt.starts_with(flag) && *opt != flag)
}

/// Quita los prefijos de receta de `make` (`@`, `-`, `+`) y espacios intercalados al inicio de
/// cada línea o segmento tras `;` en `--eval` (B9.4, R10: `make --eval='x:; @ -claude -p hi' x`).
pub(crate) fn strip_make_recipe_prefixes(text: &str) -> String {
    text.split('\n')
        .map(|line| {
            line.split(';')
                .map(|seg| {
                    seg.trim_start_matches(|c: char| {
                        c.is_whitespace() || matches!(c, '@' | '-' | '+')
                    })
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Comandos que `tar` ejecuta por `-I`/`--use-compress-program` (prefijo desde `--us`, `bsdtar`
/// y GNU tar), `--to-command` (desde `--to-c`) o `--checkpoint-action=exec=...` (desde
/// `--checkpoint-`).
pub(crate) fn tar_exec_commands<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            break;
        }
        if a == "-I"
            || is_long_prefix(a, "--use-compress-program", 4)
            || is_long_prefix(a, "--to-command", 6)
        {
            if let Some(&val) = args.get(i + 1) {
                out.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = strip_long_prefix_eq(a, "--use-compress-program", 4)
            .or_else(|| strip_long_prefix_eq(a, "--to-command", 6))
            .or_else(|| {
                strip_long_prefix_eq(a, "--checkpoint-action", 13)
                    .and_then(|v| v.strip_prefix("exec="))
            })
        {
            out.push(val);
        } else if is_long_prefix(a, "--checkpoint-action", 13) {
            if let Some(val) = args.get(i + 1).and_then(|v| v.strip_prefix("exec=")) {
                out.push(val);
            }
            i += 2;
            continue;
        } else if let Some(val) = a.strip_prefix("-I").filter(|s| !s.is_empty()) {
            out.push(val);
        }
        i += 1;
    }
    out
}

/// Textos que `make` evalúa por `-E` / `--eval` (prefijo desde `--ev`).
pub(crate) fn make_eval_texts<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            break;
        }
        if a == "-E" || is_long_prefix(a, "--eval", 4) {
            if let Some(&val) = args.get(i + 1) {
                out.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = strip_long_prefix_eq(a, "--eval", 4)
            .or_else(|| a.strip_prefix("-E").filter(|s| !s.is_empty()))
        {
            out.push(val);
        }
        i += 1;
    }
    out
}

/// Comandos que `rg` ejecuta por `--pre` o `--hostname-bin` (B7).
pub(crate) fn rg_exec_commands<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut seen: HashSet<&'a str> = HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            break;
        }
        if matches!(a, "--pre" | "--hostname-bin") {
            if let Some(&val) = args.get(i + 1)
                && seen.insert(val)
            {
                out.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = a
            .strip_prefix("--pre=")
            .or_else(|| a.strip_prefix("--hostname-bin="))
            && seen.insert(val)
        {
            out.push(val);
        }
        i += 1;
    }
    out
}

/// Comandos que `sort` ejecuta por `--compress-program` (B7; prefijo desde `--co`, C2).
pub(crate) fn sort_exec_commands<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut seen: HashSet<&'a str> = HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            break;
        }
        if is_long_prefix(a, "--compress-program", 4) {
            if let Some(&val) = args.get(i + 1)
                && seen.insert(val)
            {
                out.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = strip_long_prefix_eq(a, "--compress-program", 4)
            && seen.insert(val)
        {
            out.push(val);
        }
        i += 1;
    }
    out
}

/// Evalúa un grupo de opciones cortas (`-abc`) contra las banderas cortas con valor obligatorio
/// (`valued_shorts`) y las que solo aceptan argumento pegado/opcional (`attached_shorts`, R1).
/// Devuelve `Some(c)` si una bandera de `valued_shorts` aparece al final del grupo (consume la
/// palabra siguiente), o `None` si el valor viene pegado, si antes apareció una bandera de
/// `attached_shorts` (el resto del grupo es su argumento pegado y no consume la palabra siguiente),
/// o si ninguna letra lleva valor.
fn short_group_takes_next(
    flag: &str,
    valued_shorts: &[char],
    attached_shorts: &[char],
) -> Option<char> {
    if !flag.starts_with('-') || flag.starts_with("--") || flag.len() <= 1 {
        return None;
    }
    let shorts = &flag[1..];
    for (idx, ch) in shorts.char_indices() {
        if attached_shorts.contains(&ch) {
            return None;
        }
        if valued_shorts.contains(&ch) {
            return (idx + ch.len_utf8() == shorts.len()).then_some(ch);
        }
    }
    None
}

pub(crate) fn short_group_valued_flag(flag: &str, valued_shorts: &[char]) -> Option<char> {
    short_group_takes_next(flag, valued_shorts, &[])
}

/// Tope de pasadas de normalización para `env -S` / `--split-string` anidados.
const MAX_ENV_SPLIT_PASSES: usize = 8;

/// Resultado de normalizar `env -S` / `--split-string` en una lista de palabras: hasta dos
/// lecturas expandidas (sin y con abreviatura con valor, deduplicadas si coinciden) más si alguna
/// agotó `MAX_ENV_SPLIT_PASSES`.
pub(crate) struct EnvSplitReadings {
    pub(crate) expanded: Vec<Vec<String>>,
    pub(crate) exhausted: bool,
}

struct EnvSplitNorm<'a> {
    words: Cow<'a, [String]>,
    expanded: bool,
    exhausted: bool,
}

/// Parte el argumento de `env -S` / `--split-string` siguiendo las reglas de GNU coreutils 9.7
/// (`env --help` y `env -v -S`):
/// - Fuera de comillas: separa por espacios en blanco y por `\_`; `#` al inicio de palabra y `\c`
///   cortan hasta el final; comillas simples y dobles abren regiones entrecomilladas; `;`, `|`,
///   `&`, `(`, `)` y la comilla invertida son caracteres comunes.
/// - Comillas simples: `\\` y `\'` se desescapan; el resto es literal.
/// - Comillas dobles: `\_` produce un espacio literal (sin partir), y `\t`/`\n`/`\r`/`\f`/`\v`/
///   `\\`/`\"`/`\'`/`\$`/`\#` se desescapan.
///
/// Una sola pasada, estrictamente lineal en `val.len()`.
fn split_env_string(val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = val.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else if ch == '\\' {
                match chars.peek().copied() {
                    Some('\\' | '\'') => {
                        if let Some(escaped) = chars.next() {
                            cur.push(escaped);
                        }
                    }
                    _ => cur.push('\\'),
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                match chars.next() {
                    Some('_') => cur.push(' '),
                    Some('t') => cur.push('\t'),
                    Some('n') => cur.push('\n'),
                    Some('r') => cur.push('\r'),
                    Some('f') => cur.push('\x0c'),
                    Some('v') => cur.push('\x0b'),
                    Some(c @ ('\\' | '"' | '\'' | '$' | '#')) => cur.push(c),
                    Some(other) => {
                        cur.push('\\');
                        cur.push(other);
                    }
                    None => cur.push('\\'),
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch.is_whitespace() {
            if in_word {
                out.push(std::mem::take(&mut cur));
                in_word = false;
            }
            continue;
        }
        if ch == '#' && !in_word {
            break;
        }
        if ch == '\'' {
            in_single = true;
            in_word = true;
            continue;
        }
        if ch == '"' {
            in_double = true;
            in_word = true;
            continue;
        }
        if ch == '\\' {
            match chars.next() {
                Some('_') => {
                    if in_word {
                        out.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                Some('c') => break,
                Some('t') => {
                    cur.push('\t');
                    in_word = true;
                }
                Some('n') => {
                    cur.push('\n');
                    in_word = true;
                }
                Some('r') => {
                    cur.push('\r');
                    in_word = true;
                }
                Some('f') => {
                    cur.push('\x0c');
                    in_word = true;
                }
                Some('v') => {
                    cur.push('\x0b');
                    in_word = true;
                }
                Some(c @ ('\\' | '"' | '\'' | '$' | '#')) => {
                    cur.push(c);
                    in_word = true;
                }
                Some(other) => {
                    cur.push(other);
                    in_word = true;
                }
                None => {
                    cur.push('\\');
                    in_word = true;
                }
            }
            continue;
        }
        cur.push(ch);
        in_word = true;
    }
    if in_word {
        out.push(cur);
    }
    out
}

/// Opciones largas con valor obligatorio por envoltorio `getopt_long` (C1).
const ENV_VALUED_LONGS: &[&str] = &["--unset", "--chdir", "--argv0"];
const XARGS_VALUED_LONGS: &[&str] = &[
    "--max-args",
    "--max-procs",
    "--max-chars",
    "--arg-file",
    "--delimiter",
    "--process-slot-var",
];
const TIMEOUT_VALUED_LONGS: &[&str] = &["--kill-after", "--signal"];
const NICE_VALUED_LONGS: &[&str] = &["--adjustment"];
const STDBUF_VALUED_LONGS: &[&str] = &["--input", "--output", "--error"];
const SUDO_VALUED_LONGS: &[&str] = &[
    "--user",
    "--group",
    "--close-from",
    "--chdir",
    "--host",
    "--prompt",
    "--role",
    "--type",
    "--command-timeout",
    "--other-user",
    "--chroot",
];
const TIME_VALUED_LONGS: &[&str] = &["--output", "--format"];
const TASKSET_VALUED_LONGS: &[&str] = &["--cpu-list", "--pid"];
const CHRT_VALUED_LONGS: &[&str] = &["--pid"];
const UNSHARE_VALUED_LONGS: &[&str] = &[
    "--root",
    "--wd",
    "--setuid",
    "--setgid",
    "--propagation",
    "--map-user",
    "--map-group",
    "--map-users",
    "--map-groups",
];
const NSENTER_VALUED_LONGS: &[&str] = &["--target", "--setuid", "--setgid", "--root", "--wd"];
const PRLIMIT_VALUED_LONGS: &[&str] = &["--pid", "--output"];

/// Comprueba si las opciones de un `env` incluyen `-S` o `--split-string` (o un prefijo desde `--s`).
/// `-` suelto cuenta como opción (como `-i` en BSD/macOS) para no perder `env - -S …`.
/// Con `abbr_valued = false` (lectura de `main`/BSD), las abreviaturas de `ENV_VALUED_LONGS`
/// avanzan 1 palabra; con `abbr_valued = true` (GNU `getopt_long`), avanzan 2.
fn env_has_split_option(args: &[String], abbr_valued: bool) -> bool {
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if !flag.starts_with('-') || flag == "--" {
            return false;
        }
        if is_long_prefix(flag, "--split-string", 3)
            || strip_long_prefix_eq(flag, "--split-string", 3).is_some()
        {
            return true;
        }
        if !flag.starts_with("--") && flag.len() > 1 {
            let shorts = &flag[1..];
            if let Some((idx, ch)) = shorts
                .char_indices()
                .find(|&(_, c)| matches!(c, 'u' | 'C' | 'a' | 'P' | 'S'))
            {
                if ch == 'S' {
                    return true;
                }
                i += if idx + ch.len_utf8() == shorts.len() {
                    2
                } else {
                    1
                };
                continue;
            }
        }
        i += if ENV_VALUED_LONGS.contains(&flag)
            || (abbr_valued && is_abbr_long_prefix(flag, ENV_VALUED_LONGS))
        {
            2
        } else {
            1
        };
    }
    false
}

/// Si `words` comienza con `env` (por el último componente de la ruta) y tiene `-S` o
/// `--split-string` (o prefijo desde `--s`, separado, pegado o dentro de un grupo corto), reescribe
/// la lista de palabras como hace `env`: opciones previas de `env`, palabras del texto partido y el
/// resto de las palabras intactas (sin unir ni volver a partir). Consume `-S ''` repetidos en una
/// pasada lineal. Devuelve además si se vio alguna abreviatura de `ENV_VALUED_LONGS` en el prefijo
/// de opciones de `env` (para disparar la segunda lectura en `normalize_env_split_readings`).
fn expand_leading_env_split(words: &[String], abbr_valued: bool) -> (Option<Vec<String>>, bool) {
    let Some(first) = words.first() else {
        return (None, false);
    };
    if first.rsplit('/').next() != Some("env") {
        return (None, false);
    }
    let mut out: Option<Vec<String>> = None;
    let mut saw_abbr = false;
    let mut i = 1;
    while i < words.len() {
        let flag = words[i].as_str();
        if !flag.starts_with('-') {
            break;
        }
        if flag == "--" {
            if let Some(buf) = out.as_mut() {
                buf.extend_from_slice(&words[i..]);
            }
            return (out, saw_abbr);
        }
        if is_long_prefix(flag, "--split-string", 3) {
            let buf = out.get_or_insert_with(|| words[..i].to_vec());
            let split_words = words
                .get(i + 1)
                .map(|v| split_env_string(v))
                .unwrap_or_default();
            i = (i + 2).min(words.len());
            if !split_words.is_empty() {
                buf.extend(split_words);
                buf.extend_from_slice(&words[i..]);
                return (out, saw_abbr);
            }
            continue;
        }
        if let Some(val) = strip_long_prefix_eq(flag, "--split-string", 3) {
            let buf = out.get_or_insert_with(|| words[..i].to_vec());
            let split_words = split_env_string(val);
            i += 1;
            if !split_words.is_empty() {
                buf.extend(split_words);
                buf.extend_from_slice(&words[i..]);
                return (out, saw_abbr);
            }
            continue;
        }
        if !flag.starts_with("--") && flag.len() > 1 {
            let shorts = &flag[1..];
            if let Some((idx, ch)) = shorts
                .char_indices()
                .find(|&(_, c)| matches!(c, 'u' | 'C' | 'a' | 'P' | 'S'))
            {
                if ch == 'S' {
                    let buf = out.get_or_insert_with(|| words[..i].to_vec());
                    if idx > 0 {
                        buf.push(format!("-{}", &shorts[..idx]));
                    }
                    let rest = &shorts[idx + 1..];
                    let split_words = if rest.is_empty() {
                        let w = words
                            .get(i + 1)
                            .map(|v| split_env_string(v))
                            .unwrap_or_default();
                        i = (i + 2).min(words.len());
                        w
                    } else {
                        i += 1;
                        split_env_string(rest)
                    };
                    if !split_words.is_empty() {
                        buf.extend(split_words);
                        buf.extend_from_slice(&words[i..]);
                        return (out, saw_abbr);
                    }
                    continue;
                }
                let step = if idx + ch.len_utf8() == shorts.len() {
                    2
                } else {
                    1
                };
                let next = (i + step).min(words.len());
                if let Some(buf) = out.as_mut() {
                    buf.extend_from_slice(&words[i..next]);
                }
                i = next;
                continue;
            }
        }
        let is_abbr = is_abbr_long_prefix(flag, ENV_VALUED_LONGS);
        if is_abbr {
            saw_abbr = true;
        }
        let step = if ENV_VALUED_LONGS.contains(&flag) || (abbr_valued && is_abbr) {
            2
        } else {
            1
        };
        let next = (i + step).min(words.len());
        if let Some(buf) = out.as_mut() {
            buf.extend_from_slice(&words[i..next]);
        }
        i = next;
    }
    if let Some(buf) = out.as_mut() {
        buf.extend_from_slice(&words[i..]);
    }
    (out, saw_abbr)
}

fn normalize_env_split_one(
    words: &[String],
    unwrap_command_lookup: bool,
    abbr_valued: bool,
    mode: LexMode,
) -> (EnvSplitNorm<'_>, bool) {
    let mut current: Cow<'_, [String]> = Cow::Borrowed(words);
    let mut expanded = false;
    let mut saw_abbr = false;
    for _ in 0..MAX_ENV_SPLIT_PASSES {
        let detail = strip_wrappers_scan(
            &current,
            &[],
            &[],
            unwrap_command_lookup,
            true,
            abbr_valued,
            mode,
        );
        saw_abbr |= detail.saw_abbr_valued;
        let prefix_len = current.len().saturating_sub(detail.words.len());
        let (rewritten, env_abbr) = expand_leading_env_split(detail.words, abbr_valued);
        saw_abbr |= env_abbr;
        let Some(rewritten) = rewritten else {
            return (
                EnvSplitNorm {
                    words: current,
                    expanded,
                    exhausted: false,
                },
                saw_abbr,
            );
        };
        let mut next = Vec::with_capacity(prefix_len + rewritten.len());
        next.extend_from_slice(&current[..prefix_len]);
        next.extend(rewritten);
        current = Cow::Owned(next);
        expanded = true;
    }
    let detail = strip_wrappers_scan(
        &current,
        &[],
        &[],
        unwrap_command_lookup,
        true,
        abbr_valued,
        mode,
    );
    saw_abbr |= detail.saw_abbr_valued;
    let exhausted = detail
        .words
        .first()
        .is_some_and(|w| w.rsplit('/').next() == Some("env"))
        && env_has_split_option(&detail.words[1..], abbr_valued);
    (
        EnvSplitNorm {
            words: current,
            expanded,
            exhausted,
        },
        saw_abbr,
    )
}

/// Normaliza `env -S` / `--split-string` en posición de envoltorio (también detrás de otros
/// envoltorios o palabras clave) hasta `MAX_ENV_SPLIT_PASSES` pasadas. Evalúa la lectura de
/// `main`/BSD (`abbr_valued = false`) y, si apareció alguna abreviatura de opción larga con valor,
/// también la lectura GNU (`abbr_valued = true`) de forma independiente (hallazgo B, L-1042).
pub(crate) fn normalize_env_split_readings(
    words: &[String],
    unwrap_command_lookup: bool,
    mode: LexMode,
) -> EnvSplitReadings {
    if !words.iter().any(|w| w.rsplit('/').next() == Some("env")) {
        return EnvSplitReadings {
            expanded: Vec::new(),
            exhausted: false,
        };
    }
    let (base, saw_abbr) = normalize_env_split_one(words, unwrap_command_lookup, false, mode);
    let mut expanded = Vec::new();
    let mut exhausted = base.exhausted;
    if base.expanded {
        expanded.push(base.words.into_owned());
    }
    if saw_abbr {
        let (alt, _) = normalize_env_split_one(words, unwrap_command_lookup, true, mode);
        exhausted |= alt.exhausted;
        if alt.expanded && expanded.first().map(Vec::as_slice) != Some(alt.words.as_ref()) {
            expanded.push(alt.words.into_owned());
        }
    }
    EnvSplitReadings {
        expanded,
        exhausted,
    }
}

pub(crate) fn strip_wrappers_detail_with_assigns<'a>(
    words: &'a [String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    mode: LexMode,
) -> Unwrapped<'a> {
    strip_wrappers_scan(words, assign_kinds, words_quoted, false, false, false, mode)
}

/// Devuelve una lectura de `words` (sin abreviaturas de opciones largas) o dos lecturas (sin y
/// con abreviaturas) si apareció algún prefijo de opción larga con valor de un envoltorio
/// `getopt_long` (C1). Como máximo dos pasadas por comando simple.
fn strip_wrappers_readings(
    words: &[String],
    unwrap_command_lookup: bool,
    mode: LexMode,
) -> (Unwrapped<'_>, Option<Unwrapped<'_>>) {
    strip_wrappers_readings_with_assigns(words, &[], &[], unwrap_command_lookup, mode)
}

fn strip_wrappers_readings_with_assigns<'a>(
    words: &'a [String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    unwrap_command_lookup: bool,
    mode: LexMode,
) -> (Unwrapped<'a>, Option<Unwrapped<'a>>) {
    let base = strip_wrappers_scan(
        words,
        assign_kinds,
        words_quoted,
        unwrap_command_lookup,
        false,
        false,
        mode,
    );
    let alt = base.saw_abbr_valued.then(|| {
        strip_wrappers_scan(
            words,
            assign_kinds,
            words_quoted,
            unwrap_command_lookup,
            false,
            true,
            mode,
        )
    });
    (base, alt)
}

pub(crate) fn strip_wrappers_detail_readings(
    words: &[String],
    mode: LexMode,
) -> (Unwrapped<'_>, Option<Unwrapped<'_>>) {
    strip_wrappers_readings_with_assigns(words, &[], &[], false, mode)
}

pub(crate) fn strip_wrappers_detail_readings_with_assigns<'a>(
    words: &'a [String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    mode: LexMode,
) -> (Unwrapped<'a>, Option<Unwrapped<'a>>) {
    strip_wrappers_readings_with_assigns(words, assign_kinds, words_quoted, false, mode)
}

fn sudo_flag_spawns_shell(flag: &str) -> bool {
    if matches!(flag, "--shell" | "--login") {
        return true;
    }
    if flag.starts_with('-') && !flag.starts_with("--") && flag.len() > 1 {
        for ch in flag[1..].chars() {
            if matches!(ch, 's' | 'i') {
                return true;
            }
            if matches!(
                ch,
                'u' | 'g' | 'C' | 'D' | 'h' | 'p' | 'r' | 't' | 'T' | 'U' | 'R'
            ) {
                break;
            }
        }
    }
    false
}

fn strip_wrappers_scan<'a>(
    words: &'a [String],
    assign_kinds: &[shell::AssignKind],
    words_quoted: &[bool],
    unwrap_command_lookup: bool,
    stop_before_env_split: bool,
    abbr_valued: bool,
    mode: LexMode,
) -> Unwrapped<'a> {
    let mut i = 0;
    let mut has_floor = false;
    let mut stripped_wrapper = false;
    let mut external_wrapper = false;
    let mut chdir_dirs: Vec<&str> = Vec::new();
    let mut spawns_shell_when_empty = false;
    let mut saw_abbr_valued = false;
    let mut no_unquoted_brace = false;
    let mut env_assigns = Vec::new();
    while i < words.len() {
        let w = words[i].as_str();
        if SHELL_KEYWORDS.contains(&w) {
            i += 1;
            continue;
        }
        if FLOOR_SHELL_KEYWORDS.contains(&w) {
            has_floor = true;
            i += 1;
            continue;
        }
        if w == "coproc" {
            has_floor = true;
            i += 1;
            // `coproc NOMBRE { ...; }`: saltea el nombre antes del bloque.
            if words.get(i + 1).map(String::as_str) == Some("{") {
                i += 1;
            }
            continue;
        }
        if w == "function" && !words_quoted.get(i).copied().unwrap_or(false) {
            has_floor = true;
            i += 1;
            let is_unquoted = |idx: usize| !words_quoted.get(idx).copied().unwrap_or(false);
            // `function f [g …] { …; }`: si el primer token no es `{` sin comillas, salta hasta
            // el primer `{` sin comillas posterior (evita parar en `'{'` citado o en palabras
            // reservadas como `if`/`for` en listas de nombres de `zsh`). Si no hay `{` sin
            // comillas en el comando, salta solo el primer nombre (p. ej. `function f if …`).
            if i < words.len() && !(words[i] == "{" && is_unquoted(i)) {
                i += 1;
                if !no_unquoted_brace {
                    if let Some(rel) =
                        (i..words.len()).position(|idx| words[idx] == "{" && is_unquoted(idx))
                    {
                        i += rel;
                    } else {
                        no_unquoted_brace = true;
                    }
                }
            }
            continue;
        }
        // D12.1: `for <var> do …` y `select <var> do …` sin `in` ni `;` (válido en POSIX).
        // A.3: en modo heredado (`Legacy`) no se desenvuelve, como en `main`.
        if mode == LexMode::New
            && matches!(w, "for" | "select")
            && words.get(i + 2).map(String::as_str) == Some("do")
        {
            has_floor = true;
            i += 3;
            continue;
        }
        let base = w.rsplit('/').next().unwrap_or(w);
        let has_path = w.contains('/');
        let has_lex_assigns = mode == LexMode::New && assign_kinds.len() == words.len();
        let assign = if !stripped_wrapper && has_lex_assigns {
            match assign_kinds[i] {
                shell::AssignKind::Subscript { eq_pos } if eq_pos < w.len() => {
                    let raw_name = &w[..eq_pos];
                    let name = raw_name.strip_suffix('+').unwrap_or(raw_name);
                    Some((name, &w[eq_pos + 1..]))
                }
                _ => parse_env_assignment(w),
            }
        } else {
            parse_env_assignment(w).or_else(|| {
                (!stripped_wrapper)
                    .then(|| parse_shell_subscript_assignment(w))
                    .flatten()
            })
        };
        if let Some(pair) = assign {
            env_assigns.push(pair);
            i += 1;
        } else if base == "command" {
            // `command -v` / `command -V` consulta el PATH sin ejecutar el argumento.
            let mut j = i + 1;
            let mut lookup = false;
            let mut non_builtin_flag = false;
            while j < words.len() && words[j].starts_with('-') {
                let flag = words[j].as_str();
                if flag == "--" {
                    j += 1;
                    break;
                }
                if !(flag.len() >= 2 && flag[1..].bytes().all(|b| b == b'p')) {
                    non_builtin_flag = true;
                }
                if !flag.starts_with("--") && flag[1..].contains(['v', 'V']) {
                    lookup = true;
                }
                j += 1;
            }
            if !unwrap_command_lookup && (lookup || j >= words.len()) {
                break;
            }
            if has_path {
                has_floor = true;
                external_wrapper = true;
            } else if non_builtin_flag {
                external_wrapper = true;
            }
            stripped_wrapper = true;
            spawns_shell_when_empty = false;
            i = j;
        } else if WRAPPERS.contains(&base) || (base == "env" && i + 1 < words.len()) {
            if stop_before_env_split
                && base == "env"
                && env_has_split_option(&words[i + 1..], abbr_valued)
            {
                break;
            }
            stripped_wrapper = true;
            if has_path || !matches!(base, "builtin" | "time") {
                external_wrapper = true;
            }
            spawns_shell_when_empty = matches!(base, "unshare" | "nsenter");
            if FLOOR_WRAPPERS.contains(&base) || (has_path && base != "env") {
                has_floor = true;
            }
            i += 1;
            let mut has_cpu_or_pid = false;
            // Opciones del envoltorio (`sudo -u x`, `nice -n 5`, `xargs -0`, `time -o f`, etc.).
            while i < words.len() && words[i].starts_with('-') {
                let flag = words[i].as_str();
                if flag == "--" {
                    i += 1;
                    break;
                }
                if base == "builtin" || (base == "time" && flag != "-p") {
                    external_wrapper = true;
                }
                if base == "sudo" && sudo_flag_spawns_shell(flag) {
                    spawns_shell_when_empty = true;
                }
                if base == "env" {
                    // En la lectura literal (como en `main`), `-S`/`--split-string` (o prefijo) no
                    // salta la palabra siguiente: queda expuesta para el clasificador y las guardas.
                    if is_long_prefix(flag, "--split-string", 3)
                        || strip_long_prefix_eq(flag, "--split-string", 3).is_some()
                    {
                        has_floor = true;
                        i += 1;
                        continue;
                    }
                    if let Some(dir) = strip_long_prefix_eq(flag, "--chdir", 3) {
                        chdir_dirs.push(dir);
                        i += 1;
                        continue;
                    }
                    if flag.starts_with('-') && !flag.starts_with("--") && flag.len() > 1 {
                        let shorts = &flag[1..];
                        if let Some((idx, ch)) = shorts
                            .char_indices()
                            .find(|&(_, c)| matches!(c, 'u' | 'C' | 'a' | 'P' | 'S'))
                        {
                            if ch == 'S' {
                                has_floor = true;
                                i += 1;
                                continue;
                            }
                            let at_end = idx + ch.len_utf8() == shorts.len();
                            if at_end {
                                if ch == 'C'
                                    && let Some(dir) = words.get(i + 1)
                                {
                                    chdir_dirs.push(dir.as_str());
                                }
                                if !matches!(flag, "-u" | "-P") {
                                    has_floor = true;
                                }
                                i += 2;
                            } else {
                                if ch == 'C' {
                                    chdir_dirs.push(&shorts[idx + ch.len_utf8()..]);
                                }
                                i += 1;
                            }
                            continue;
                        }
                    }
                    if ENV_VALUED_LONGS.contains(&flag) {
                        if flag == "--chdir"
                            && let Some(dir) = words.get(i + 1)
                        {
                            chdir_dirs.push(dir.as_str());
                        }
                        has_floor = true;
                        i += 2;
                        continue;
                    }
                    if is_abbr_long_prefix(flag, ENV_VALUED_LONGS) {
                        saw_abbr_valued = true;
                        if abbr_valued {
                            if is_long_prefix(flag, "--chdir", 3)
                                && let Some(dir) = words.get(i + 1)
                            {
                                chdir_dirs.push(dir.as_str());
                            }
                            has_floor = true;
                            i += 2;
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                    if matches!(flag, "-n" | "-g" | "-I") {
                        has_floor = true;
                    }
                    i += 1;
                    continue;
                }
                let is_short_group =
                    flag.starts_with('-') && !flag.starts_with("--") && flag.len() > 1;
                if (base == "taskset"
                    && (matches!(flag, "-c" | "--cpu-list" | "-p" | "--pid")
                        || flag.starts_with("--cpu-list=")
                        || flag.starts_with("--pid=")
                        || (abbr_valued && is_abbr_long_prefix(flag, TASKSET_VALUED_LONGS))
                        || (is_short_group && flag[1..].contains(['c', 'p']))))
                    || (base == "chrt"
                        && (matches!(flag, "-p" | "--pid")
                            || flag.starts_with("--pid=")
                            || (abbr_valued && is_abbr_long_prefix(flag, CHRT_VALUED_LONGS))
                            || (is_short_group && flag[1..].contains('p'))))
                {
                    has_cpu_or_pid = true;
                }
                let old_valued = matches!(flag, "-u" | "-n" | "-g" | "-I" | "-P");
                let (exact_valued, abbr_longs, changed_vs_main) = match base {
                    "ionice" => (
                        matches!(flag, "-c" | "-n" | "-p" | "-P" | "-u"),
                        &[][..],
                        false,
                    ),
                    "taskset" => (
                        TASKSET_VALUED_LONGS.contains(&flag)
                            || matches!(flag, "-c" | "-p")
                            || (is_short_group && flag.ends_with(['c', 'p'])),
                        TASKSET_VALUED_LONGS,
                        false,
                    ),
                    "chrt" => (
                        CHRT_VALUED_LONGS.contains(&flag)
                            || flag == "-p"
                            || (is_short_group && flag.ends_with('p')),
                        CHRT_VALUED_LONGS,
                        false,
                    ),
                    "unshare" => (
                        UNSHARE_VALUED_LONGS.contains(&flag)
                            || matches!(flag, "-R" | "-w" | "-S" | "-G"),
                        UNSHARE_VALUED_LONGS,
                        false,
                    ),
                    "nsenter" => (
                        NSENTER_VALUED_LONGS.contains(&flag)
                            || matches!(flag, "-t" | "-S" | "-G" | "-r" | "-w"),
                        NSENTER_VALUED_LONGS,
                        false,
                    ),
                    "prlimit" => (
                        PRLIMIT_VALUED_LONGS.contains(&flag) || matches!(flag, "-p" | "-o"),
                        PRLIMIT_VALUED_LONGS,
                        false,
                    ),
                    "time" => {
                        // B: opciones con valor obligatorio de GNU `time`.
                        let tv = TIME_VALUED_LONGS.contains(&flag)
                            || short_group_valued_flag(flag, &['o', 'f']).is_some();
                        (tv, TIME_VALUED_LONGS, tv != old_valued)
                    }
                    "exec" => {
                        let tv = short_group_valued_flag(flag, &['a']).is_some();
                        (tv, &[][..], tv != old_valued)
                    }
                    "xargs" => {
                        // R1: `--max-lines`, `-i`, `-e` y `-l` tienen argumento opcional (solo
                        // pegado); nunca consumen la palabra siguiente.
                        let tv = XARGS_VALUED_LONGS.contains(&flag)
                            || short_group_takes_next(
                                flag,
                                &['I', 'P', 'n', 'L', 's', 'E', 'a', 'd'],
                                &['i', 'e', 'l'],
                            )
                            .is_some();
                        (tv, XARGS_VALUED_LONGS, tv != old_valued)
                    }
                    "sudo" => {
                        if let Some(dir) = strip_long_prefix_eq(flag, "--chdir", 3) {
                            chdir_dirs.push(dir);
                        } else if is_short_group
                            && let Some((idx, ch)) = flag[1..].char_indices().find(|&(_, c)| {
                                matches!(
                                    c,
                                    'u' | 'g' | 'C' | 'D' | 'h' | 'p' | 'r' | 't' | 'T' | 'U' | 'R'
                                )
                            })
                            && ch == 'D'
                        {
                            let tail = &flag[1 + idx + ch.len_utf8()..];
                            if !tail.is_empty() {
                                chdir_dirs.push(tail);
                            } else if let Some(dir) = words.get(i + 1) {
                                chdir_dirs.push(dir.as_str());
                            }
                        } else if (flag == "--chdir"
                            || (abbr_valued && is_long_prefix(flag, "--chdir", 3)))
                            && let Some(dir) = words.get(i + 1)
                        {
                            chdir_dirs.push(dir.as_str());
                        }
                        let tv = SUDO_VALUED_LONGS.contains(&flag)
                            || short_group_valued_flag(
                                flag,
                                &['u', 'g', 'C', 'D', 'h', 'p', 'r', 't', 'T', 'U', 'R'],
                            )
                            .is_some();
                        (tv, SUDO_VALUED_LONGS, tv != old_valued)
                    }
                    "nice" => {
                        let tv = NICE_VALUED_LONGS.contains(&flag)
                            || short_group_valued_flag(flag, &['n']).is_some();
                        (tv, NICE_VALUED_LONGS, tv != old_valued)
                    }
                    "stdbuf" => {
                        let tv = STDBUF_VALUED_LONGS.contains(&flag)
                            || short_group_valued_flag(flag, &['i', 'o', 'e']).is_some();
                        (tv, STDBUF_VALUED_LONGS, tv != old_valued)
                    }
                    _ => (old_valued, &[][..], false),
                };
                let abbr = !abbr_longs.is_empty() && is_abbr_long_prefix(flag, abbr_longs);
                if abbr {
                    saw_abbr_valued = true;
                }
                let takes_value = exact_valued || (abbr_valued && abbr);
                if changed_vs_main || (abbr_valued && abbr) {
                    has_floor = true;
                }
                i += if takes_value { 2 } else { 1 };
            }
            // Posicional obligatorio antes del comando en `taskset <mask>` y `chrt <prio>`.
            if matches!(base, "taskset" | "chrt") && !has_cpu_or_pid && i + 1 < words.len() {
                i += 1;
            }
        } else if base == "timeout" {
            stripped_wrapper = true;
            external_wrapper = true;
            spawns_shell_when_empty = false;
            if has_path {
                has_floor = true;
            }
            i += 1;
            while i < words.len() && words[i].starts_with('-') {
                let flag = words[i].as_str();
                if flag == "--" {
                    i += 1;
                    break;
                }
                let exact_valued = TIMEOUT_VALUED_LONGS.contains(&flag)
                    || short_group_valued_flag(flag, &['k', 's']).is_some();
                let abbr = is_abbr_long_prefix(flag, TIMEOUT_VALUED_LONGS);
                if abbr {
                    saw_abbr_valued = true;
                }
                let takes_value = exact_valued || (abbr_valued && abbr);
                if takes_value {
                    has_floor = true;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            i += 1; // duración
        } else {
            break;
        }
    }
    Unwrapped {
        words: &words[i.min(words.len())..],
        has_floor,
        stripped_wrapper,
        external_wrapper,
        chdir_dirs,
        spawns_shell_when_empty,
        saw_abbr_valued,
        env_assigns,
    }
}

/// Patrones de texto que delatan una acción R3 dentro de código en línea o de un texto que
/// no se parsea como comando (D1). Se comparan en minúsculas.
const R3_PATTERNS: &[(&str, crate::RiskReason)] = &[
    ("aws iam", Iam),
    ("client('iam')", Iam),
    ("client(\"iam\")", Iam),
    ("delete_user", Iam),
    ("create_user", Iam),
    ("create_access_key", Iam),
    ("attach_user_policy", Iam),
    ("attach_role_policy", Iam),
    ("put_role_policy", Iam),
    ("put_user_policy", Iam),
    ("iam-policy-binding", Iam),
    ("setiampolicy", Iam),
    ("set_iam_policy", Iam),
    ("clusterrolebinding", Iam),
    ("role assignment", Iam),
    ("grant ", Iam),
    ("get_secret_value", Secrets),
    ("get-secret-value", Secrets),
    ("secretsmanager", Secrets),
    ("with-decryption", Secrets),
    ("withdecryption", Secrets),
    ("keyvault", Secrets),
    ("kms", Secrets),
    ("drop table", DataDestruction),
    ("drop database", DataDestruction),
    ("drop schema", DataDestruction),
    ("truncate", DataDestruction),
    ("delete from", DataDestruction),
    ("dropdatabase", DataDestruction),
    ("flushall", DataDestruction),
    ("flushdb", DataDestruction),
    ("rm -rf", DataDestruction),
    ("rm -fr", DataDestruction),
    ("rmtree", DataDestruction),
    ("delete_bucket", DataDestruction),
    ("delete_table", DataDestruction),
    ("delete_db", DataDestruction),
    ("delete_objects", DataDestruction),
    ("deletebucket", DataDestruction),
    ("deletetable", DataDestruction),
    ("push --force", DataDestruction),
    ("push -f", DataDestruction),
    ("terraform destroy", DataDestruction),
    ("mkfs", DataDestruction),
    ("of=/dev/", DataDestruction),
];

pub(crate) fn r3_pattern(text: &str, subject: &str) -> Option<C> {
    if text.len() < 3 || !text.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    R3_PATTERNS
        .iter()
        .find(|(needle, _)| lower.contains(needle))
        .map(|(_, reason)| C::new(R3, *reason, subject))
}

/// Texto opaco (código en línea, cuerpo de un script): la clase de cualquier comando que se
/// lea dentro, o un patrón R3; nunca menos que R2 desconocido.
fn opaque(text: &str, subject: &str, ctx: &mut ClassifyCtx) -> C {
    if ctx.is_exhausted() {
        return C::new(R3, crate::RiskReason::Unknown, subject);
    }
    let mut worst = C::unknown(subject);
    if let Some(hit) = r3_pattern(text, subject) {
        worst = worst.max(hit);
    }
    // Comandos escritos entre comillas dentro del código (`execSync('aws iam ...')`).
    // Se omiten fragmentos sin caracteres alfanuméricos (p. ej. `\` repetido en `\"\"...`), que
    // nunca pueden disparar una regla R3 y evitan trabajo ocioso en entradas sintéticas grandes.
    for quoted in quoted_strings(text) {
        if ctx.is_exhausted() {
            return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
        }
        if !quoted.bytes().any(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if ctx.piped_stdin() && !ctx.charge(quoted.len().saturating_add(SYNTHETIC_EVAL_BASE_COST)) {
            return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
        }
        let inner = classify_text_ctx(&quoted, ctx);
        if ctx.is_exhausted() {
            return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
        }
        if inner.class == R3 {
            worst = worst.max(C {
                subject: subject.to_owned(),
                ..inner
            });
        }
    }
    worst
}

/// Extrae trozos impares para cada tipo de comilla (comportamiento exacto de `main`, O(N) por
/// tipo de comilla): ve literales internos en plantillas JS y en comentarios con apóstrofos.
fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for quote in ['\'', '"', '`'] {
        if !text.contains(quote) {
            continue;
        }
        let parts: Vec<&str> = text.split(quote).collect();
        out.extend(parts.iter().skip(1).step_by(2).map(|s| (*s).to_owned()));
    }
    out
}

/// Extrae el código en línea de un intérprete según sus banderas reales (B9.1, R3):
/// - Python: `-c` (`-W`, `-X`, `-m` llevan valor obligatorio).
/// - Node/Bun: `-e`, `-p`, `--eval`, `--print` (`-r`/`-C` llevan valor obligatorio).
/// - Ruby: `-e` (`-r`, `-I`, `-C`, `-E` llevan valor obligatorio; `-F`, `-W`, `-x`, `-i`, `-T`
///   solo pegado; `-K` consume a lo sumo 1 carácter pegado).
/// - Perl: `-e`, `-E` (`-I` lleva valor obligatorio; `-x`, `-M`, `-m`, `-F`, `-i`, `-d`, `-D`,
///   `-C` solo pegado).
/// - PHP: `-r`, `-B`, `-R`, `-E` y sus formas largas `--run`, `--process-begin`, `--process-code`,
///   `--process-end`.
/// - Lua / osascript: `-e`.
/// - Deno: subcomando `eval` o `-e`/`--eval`.
/// - PowerShell (`pwsh`/`powershell`): `-c`, `-Command`, `--command`.
struct InterpreterFlags {
    inline_shorts: &'static [char],
    valued_shorts: &'static [char],
    attached_shorts: &'static [char],
    single_char_shorts: &'static [char],
    long_flags: &'static [&'static str],
    long_valued: &'static [&'static str],
}

fn interpreter_flags(program: &str) -> InterpreterFlags {
    match program {
        "python" | "python3" | "python2" => InterpreterFlags {
            inline_shorts: &['c'],
            valued_shorts: &['W', 'X', 'm'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &[],
            long_valued: &["--check-hash-based-pycs"],
        },
        "node" | "nodejs" | "bun" => InterpreterFlags {
            inline_shorts: &['e', 'p'],
            valued_shorts: &['r', 'C'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &["--eval", "--print"],
            long_valued: &[
                "--require",
                "--import",
                "--loader",
                "--experimental-loader",
                "--conditions",
                "--openssl-config",
                "--env-file",
                "--env-file-if-exists",
                "--input-type",
                "--title",
            ],
        },
        "ruby" => InterpreterFlags {
            inline_shorts: &['e'],
            valued_shorts: &['r', 'I', 'C', 'E'],
            attached_shorts: &['F', 'W', 'x', 'i', 'T'],
            single_char_shorts: &['K'],
            long_flags: &[],
            long_valued: &["--encoding", "--external-encoding", "--internal-encoding"],
        },
        "perl" => InterpreterFlags {
            inline_shorts: &['e', 'E'],
            valued_shorts: &['I'],
            attached_shorts: &['x', 'M', 'm', 'F', 'i', 'd', 'D', 'C'],
            single_char_shorts: &[],
            long_flags: &[],
            long_valued: &[],
        },
        "php" => InterpreterFlags {
            inline_shorts: &['r', 'B', 'R', 'E'],
            valued_shorts: &['c', 'd', 'f', 'F', 'z', 'S', 't'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &[
                "--run",
                "--process-begin",
                "--process-code",
                "--process-end",
            ],
            long_valued: &[
                "--php-ini",
                "--define",
                "--file",
                "--process-file",
                "--zend-extension",
            ],
        },
        "lua" => InterpreterFlags {
            inline_shorts: &['e'],
            valued_shorts: &['l'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &[],
            long_valued: &[],
        },
        "osascript" => InterpreterFlags {
            inline_shorts: &['e'],
            valued_shorts: &['l', 's'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &[],
            long_valued: &[],
        },
        "deno" => InterpreterFlags {
            inline_shorts: &['e'],
            valued_shorts: &[],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &["--eval"],
            long_valued: &[],
        },
        "pwsh" | "powershell" => InterpreterFlags {
            inline_shorts: &['c'],
            valued_shorts: &['f'],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &["--command", "-Command", "-command"],
            long_valued: &["-File", "-file"],
        },
        _ => InterpreterFlags {
            inline_shorts: &['c', 'e'],
            valued_shorts: &[],
            attached_shorts: &[],
            single_char_shorts: &[],
            long_flags: &["--eval", "--print"],
            long_valued: &[],
        },
    }
}

pub(crate) fn interpreter_inline_code(program: &str, args: &[&str]) -> Option<String> {
    if program == "deno" && args.first() == Some(&"eval") {
        return (args.len() > 1).then(|| args[1..].join(" "));
    }
    let InterpreterFlags {
        inline_shorts,
        valued_shorts,
        attached_shorts,
        single_char_shorts,
        long_flags,
        long_valued,
    } = interpreter_flags(program);

    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            break;
        }
        if long_flags.contains(&a) {
            return (i + 1 < args.len()).then(|| args[i + 1..].join(" "));
        }
        for lf in long_flags {
            if let Some(rest) = a.strip_prefix(&format!("{lf}=")) {
                return Some(if i + 1 < args.len() {
                    format!("{rest} {}", args[i + 1..].join(" "))
                } else {
                    rest.to_owned()
                });
            }
        }
        if long_valued.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
            let flags = &a[1..];
            let mut consumed_next = false;
            let mut chars = flags.char_indices();
            while let Some((idx, ch)) = chars.next() {
                if inline_shorts.contains(&ch) {
                    let rest = &flags[idx + ch.len_utf8()..];
                    if rest.is_empty() {
                        return (i + 1 < args.len()).then(|| args[i + 1..].join(" "));
                    }
                    return Some(if i + 1 < args.len() {
                        format!("{rest} {}", args[i + 1..].join(" "))
                    } else {
                        rest.to_owned()
                    });
                }
                if single_char_shorts.contains(&ch) {
                    let _ = chars.next();
                    continue;
                }
                if attached_shorts.contains(&ch) {
                    break;
                }
                if valued_shorts.contains(&ch) {
                    if idx + ch.len_utf8() == flags.len() {
                        consumed_next = true;
                    }
                    break;
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
    None
}

/// Verdadero si el intérprete lee su programa de la entrada estándar: sin código en línea,
/// sin `-m` (Python), sin opción de archivo (`-f`/`--file` en PHP/PowerShell) y sin operando
/// posicional distinto de `-` (T-22c-2b-1 ronda 2 B1 y ronda 3 #2).
pub(crate) fn interpreter_reads_stdin(program: &str, args: &[&str]) -> bool {
    if matches!(program, "pwsh" | "powershell") {
        let mut i = 0;
        while i < args.len() {
            let a = args[i];
            if a.eq_ignore_ascii_case("-file")
                || a.eq_ignore_ascii_case("-f")
                || a.eq_ignore_ascii_case("-command")
                || a.eq_ignore_ascii_case("-c")
                || a.eq_ignore_ascii_case("-encodedcommand")
                || a.eq_ignore_ascii_case("-e")
                || a.eq_ignore_ascii_case("-ec")
            {
                if let Some(&val) = args.get(i + 1) {
                    if val != "-" {
                        return false;
                    }
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if !a.starts_with('-') {
                return false;
            }
            i += 1;
        }
        return true;
    }
    if interpreter_inline_code(program, args).is_some() {
        return false;
    }
    if matches!(program, "deno" | "bun") {
        if args.contains(&"-") {
            return true;
        }
        let mut positionals = Vec::new();
        let mut after_ddash = false;
        for &a in args {
            if !after_ddash && a == "--" {
                after_ddash = true;
                continue;
            }
            if after_ddash || !a.starts_with('-') {
                positionals.push(a);
            }
        }
        return positionals.is_empty() || positionals == ["repl"];
    }
    let InterpreterFlags {
        valued_shorts,
        attached_shorts,
        single_char_shorts,
        long_valued,
        ..
    } = interpreter_flags(program);
    let is_python = matches!(program, "python" | "python3" | "python2");
    let is_php = program == "php";
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "--" {
            return match args.get(i + 1) {
                None | Some(&"-") => true,
                Some(_) => false,
            };
        }
        if a == "-" {
            return true;
        }
        if long_valued.contains(&a) {
            if matches!(a, "--file" | "--process-file") {
                return false;
            }
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            if a.starts_with("--file=") || a.starts_with("--process-file=") {
                return false;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() >= 2 {
            let flags = &a[1..];
            let mut consumed_next = false;
            let mut chars = flags.char_indices();
            while let Some((idx, ch)) = chars.next() {
                if is_python && ch == 'm' {
                    return false;
                }
                if is_php && matches!(ch, 'f' | 'F') {
                    return false;
                }
                if single_char_shorts.contains(&ch) {
                    let _ = chars.next();
                    continue;
                }
                if attached_shorts.contains(&ch) {
                    break;
                }
                if valued_shorts.contains(&ch) {
                    if idx + ch.len_utf8() == flags.len() {
                        consumed_next = true;
                    }
                    break;
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        // Operando posicional distinto de `-`: es un script o subcomando, la entrada son datos.
        return false;
    }
    true
}

fn inline_code(
    program: &str,
    args: &[&str],
    redirects: &[Redirect],
    subject: &str,
    ctx: &mut ClassifyCtx,
) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let mut worst = match interpreter_inline_code(program, args) {
        Some(code) => opaque(&code, subject, ctx),
        // Un script o un REPL: no se sabe qué corre.
        None => opaque(&args.join(" "), subject, ctx),
    };
    let reads_stdin = interpreter_reads_stdin(program, args);
    // D2.2 y T-22c-2b-1 D3 + B1: here-string (sintético solo si el intérprete lee su programa de
    // stdin; real como en `main`) y cuerpo de here-doc hacia un intérprete.
    for r in redirects {
        if ctx.is_redirect_scan_exhausted() {
            return C::new(R0, ReadOnly, "");
        }
        if r.op == RedirectOp::HereString && (!r.synthetic || reads_stdin) {
            if r.synthetic && !ctx.charge(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST)) {
                return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
            }
            let inner = ctx.with_exact_only(r.exact_only, |ctx| opaque(&r.target, subject, ctx));
            worst = worst.max(inner);
        }
        if let Some(hd) = &r.heredoc
            && !hd.body.is_empty()
        {
            worst = worst.max(opaque(&hd.body, subject, ctx));
        }
    }
    worst
}

fn runner(args: &[&str], subject: &str, ctx: &mut ClassifyCtx) -> C {
    let text = args.join(" ").to_ascii_lowercase();
    if DESTRUCTIVE_WORDS.iter().any(|w| text.contains(w)) {
        return C::new(R3, DataDestruction, subject);
    }
    opaque(&args.join(" "), subject, ctx)
}

fn alias(args: &[&str], subject: &str, ctx: &mut ClassifyCtx) -> C {
    args.iter()
        .filter_map(|a| a.split_once('=').map(|(_, body)| body))
        .map(|body| nested(body, "", ctx))
        .reduce(C::max)
        .map(|c| fill_subject(c, subject))
        .unwrap_or_else(|| C::new(R0, ReadOnly, subject))
}

/// `ssh host comando...`: se clasifica el comando remoto (también el texto de un here-string o
/// el cuerpo de un here-doc, que ejecuta el shell remoto); sin comando, sesión interactiva.
fn ssh(args: &[&str], redirects: &[Redirect], subject: &str, ctx: &mut ClassifyCtx) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        if args[i] == "--" {
            i += 1;
            break;
        }
        i += if short_group_takes_next(args[i], SSH_VALUED_SHORTS, &[]).is_some() {
            2
        } else {
            1
        };
    }
    let mut worst = match args.get(i + 1..) {
        Some(remote) if !remote.is_empty() => {
            nested(&remote.join(" "), subject, ctx).max(C::new(R2, ProdChange, subject))
        }
        _ => C::unknown(subject),
    };
    for r in redirects {
        if ctx.is_redirect_scan_exhausted() {
            return C::new(R0, ReadOnly, "");
        }
        if r.op == RedirectOp::HereString {
            if r.synthetic && !ctx.charge(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST)) {
                return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
            }
            let inner = ctx.with_exact_only(r.exact_only, |ctx| nested(&r.target, subject, ctx));
            worst = worst.max(inner.max(C::new(R2, ProdChange, subject)));
        }
        if let Some(hd) = &r.heredoc
            && !hd.body.is_empty()
        {
            worst = worst.max(nested(&hd.body, subject, ctx).max(C::new(R2, ProdChange, subject)));
        }
    }
    worst
}

fn nested(src: &str, subject: &str, ctx: &mut ClassifyCtx) -> C {
    nested_with_redirects(src, &[], subject, ctx)
}

fn nested_with_redirects(
    src: &str,
    inherited_redirects: &[Redirect],
    subject: &str,
    ctx: &mut ClassifyCtx,
) -> C {
    if !ctx.charge_redirect_scan(inherited_redirects) {
        return C::new(R0, ReadOnly, "");
    }
    if ctx.is_exhausted() || ctx.depth >= MAX_CLASSIFY_DEPTH {
        ctx.exhaust();
        return C::new(R3, crate::RiskReason::Unknown, subject);
    }
    // L-1048: `nested_cache` tiene por clave solo `src`; con redirecciones heredadas no se usa.
    if inherited_redirects.is_empty()
        && let Some(cached) = ctx.get_nested(src)
    {
        return fill_subject(cached, subject);
    }
    let mode = ctx.lex_mode();
    let piped_mode = ctx.piped_eval_mode();
    let read_input_bytes = ctx.input_bytes;
    let mut parsed = shell::parse_for_eval(
        src,
        mode,
        piped_mode,
        read_input_bytes,
        &mut ctx.synthetic_work,
        &mut ctx.synthetic_exact_work,
    );
    ctx.note_parsed(&parsed);
    if parsed.truncated {
        ctx.exhaust();
        return C::new(R3, crate::RiskReason::Unknown, subject);
    }
    if !inherited_redirects.is_empty() {
        if shell::inherited_redirects_exceed_cap(
            parsed.commands.len(),
            inherited_redirects,
            ctx.input_bytes,
            &mut ctx.inherited_redirect_bytes,
        ) {
            ctx.exhaust();
            return C::new(R3, crate::RiskReason::Unknown, subject);
        }
        if parsed.commands.is_empty() {
            parsed.commands.push(SimpleCommand {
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
    let res = classify_parsed_ctx(&parsed.commands, "", ctx);
    if inherited_redirects.is_empty() && !ctx.is_exhausted() && !ctx.is_redirect_scan_exhausted() {
        ctx.put_nested(src, &res);
    }
    fill_subject(res, subject)
}

/// `sh -c`, también dentro de un grupo de opciones cortas (`-lc`, `-ec`, `-xc`) y con `--`
/// antes del comando (D3).
fn shell_c(args: &[&str], redirects: &[Redirect], subject: &str, ctx: &mut ClassifyCtx) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let with_c = args.iter().position(|a| {
        a.starts_with('-') && !a.starts_with("--") && a[1..].chars().any(|c| c == 'c')
    });
    let mut worst = match with_c {
        Some(i) => match args[i + 1..].iter().find(|a| **a != "--") {
            Some(cmd) => nested(cmd, subject, ctx),
            None => C::unknown(subject),
        },
        // Un script o un shell interactivo: no se sabe qué corre.
        None => opaque(&args.join(" "), subject, ctx),
    };
    // D2.2 y T-22c-2b-1 D3: here-string (real o sintético) hacia un shell (`bash <<< "..."`).
    for r in redirects {
        if ctx.is_redirect_scan_exhausted() {
            return C::new(R0, ReadOnly, "");
        }
        if r.op == RedirectOp::HereString {
            if r.synthetic && !ctx.charge(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST)) {
                return worst.max(C::new(R3, crate::RiskReason::Unknown, subject));
            }
            let inner = ctx.with_exact_only(r.exact_only, |ctx| {
                nested(&r.target, subject, ctx).max(opaque(&r.target, subject, ctx))
            });
            worst = worst.max(inner);
        }
    }
    worst
}

pub(crate) fn has_flag(args: &[&str], flags: &[&str]) -> bool {
    args.iter().any(|a| {
        flags
            .iter()
            .any(|f| a == f || a.starts_with(&format!("{f}=")))
    })
}

/// Palabras que no son opciones, salteando el valor de las opciones que lo llevan.
pub(crate) fn positionals<'a>(args: &[&'a str], valued: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a.starts_with('-') {
            i += if valued.contains(&a) { 2 } else { 1 };
        } else {
            out.push(a);
            i += 1;
        }
    }
    out
}

fn starts_with_any(op: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| op.starts_with(p))
}

/// Una palabra que el shell puede expandir (variable, sustitución o patrón).
fn has_expansion(word: &str) -> bool {
    word.starts_with('~') || word.contains(['$', '*', '?', '[', '{'])
}

type Rule = Option<(ak_domain::RiskClass, crate::RiskReason)>;

fn git(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &["-C", "-c", "--config-env", "--git-dir", "--work-tree"],
    );
    let sub = *pos.first()?;
    let rest = &pos[1..];
    Some(match sub {
        "status" | "log" | "diff" | "show" | "fetch" | "rev-parse" | "blame" | "ls-files"
        | "ls-remote" | "describe" | "shortlog" | "grep" | "reflog" | "cat-file" | "rev-list"
        | "show-ref" | "remote" | "version" | "help" => (R0, ReadOnly),
        "branch" | "tag"
            if rest.is_empty()
                && !args.iter().any(|a| {
                    a.starts_with('-')
                        && !matches!(*a, "-a" | "-r" | "-l" | "--list" | "-v" | "-vv")
                }) =>
        {
            (R0, ReadOnly)
        }
        "push" => git_push(args, rest),
        "clean"
            if args
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
                || has_flag(args, &["--force"]) =>
        {
            (R2, DataDestruction)
        }
        "reset" if has_flag(args, &["--hard"]) => (R2, DataDestruction),
        "branch" if args.iter().any(|a| matches!(*a, "-D" | "--delete" | "-d")) => {
            (R2, DataDestruction)
        }
        "checkout" | "restore" if args.contains(&".") || has_flag(args, &["--force", "-f"]) => {
            (R2, DataDestruction)
        }
        "add" | "commit" | "checkout" | "switch" | "restore" | "stash" | "reset" | "clean"
        | "merge" | "rebase" | "cherry-pick" | "revert" | "pull" | "clone" | "init" | "am"
        | "apply" | "mv" | "rm" | "tag" | "branch" | "worktree" | "submodule" | "config"
        | "notes" | "gc" | "lfs" => (R1, Reversible),
        _ => return None,
    })
}

fn git_push(args: &[&str], refspecs: &[&str]) -> (ak_domain::RiskClass, crate::RiskReason) {
    let destructive = has_flag(
        args,
        &[
            "--force",
            "-f",
            "--force-with-lease",
            "--force-if-includes",
            "--mirror",
            "--delete",
            "-d",
            "--prune",
        ],
    ) || args
        .iter()
        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('f') && a.len() <= 4)
        || refspecs
            .iter()
            .skip(1)
            .any(|r| r.starts_with('+') || r.starts_with(':'));
    if destructive {
        return (R3, DataDestruction);
    }
    let to_main = refspecs.iter().skip(1).any(|r| {
        let target = r.rsplit(':').next().unwrap_or(r);
        let target = target.trim_start_matches("refs/heads/");
        matches!(target, "main" | "master")
    });
    if to_main {
        (R2, ProdChange)
    } else {
        (R1, Reversible)
    }
}

const KUBECTL_VALUED: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--cluster",
    "--user",
    "--kubeconfig",
    "-o",
    "--output",
    "-l",
    "--selector",
    "-f",
    "--filename",
    "-c",
    "--container",
    "--field-selector",
    "--type",
    "--from-literal",
    "--from-file",
    "--image",
    "--replicas",
    "--clusterrole",
    "--role",
    "--serviceaccount",
    "--verb",
    "--resource",
    "--as",
    "--as-group",
    "--as-uid",
    "--request-timeout",
    "-s",
    "--server",
    "--token",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--tls-server-name",
    "--cache-dir",
    "-v",
    "--v",
    "--username",
    "--password",
    "--proxy-url",
];

fn kubectl(args: &[&str]) -> Rule {
    let pos = positionals(args, KUBECTL_VALUED);
    let verb = *pos.first()?;
    if has_expansion(verb) {
        return Some((R3, Iam));
    }
    let mut kinds: Vec<String> = Vec::new();
    if let Some(&first_kind) = pos.get(1) {
        let mut push_kind = |spec: &str| {
            for item in spec.split(',') {
                kinds.push(item.split('/').next().unwrap_or(item).to_ascii_lowercase());
            }
        };
        push_kind(first_kind);
        // Con formato `tipo/nombre` en el primer recurso, los posicionales siguientes también
        // pueden nombrar otros recursos (`kubectl get pod/a secret/db -o yaml`).
        if first_kind.contains('/') {
            for &extra in &pos[2..] {
                push_kind(extra);
            }
        }
    }
    let kind_expands = kinds.iter().any(|k| has_expansion(k));
    let any = |names: &[&str]| kinds.iter().any(|k| names.contains(&k.as_str()));
    let has_output = has_flag(args, &["-o", "--output"])
        || args.iter().any(|a| a.starts_with("-o") && a.len() > 2);
    const SECRETS: &[&str] = &["secret", "secrets"];
    const RBAC: &[&str] = &[
        "clusterrole",
        "clusterroles",
        "clusterrolebinding",
        "clusterrolebindings",
        "role",
        "roles",
        "rolebinding",
        "rolebindings",
        "serviceaccount",
        "serviceaccounts",
        "sa",
        "token",
    ];
    const DATA: &[&str] = &[
        "pvc",
        "statefulset",
        "statefulsets",
        "sts",
        "persistentvolumeclaim",
        "persistentvolumeclaims",
        "pv",
        "persistentvolume",
        "persistentvolumes",
        "namespace",
        "namespaces",
        "ns",
        "crd",
        "crds",
        "customresourcedefinition",
        "customresourcedefinitions",
    ];
    Some(match verb {
        "get" if kind_expands || (any(SECRETS) && has_output) => (R3, Secrets),
        "get" | "describe" | "logs" | "top" | "explain" | "api-resources" | "api-versions"
        | "version" | "cluster-info" | "diff" | "events" | "wait" | "auth" => (R0, ReadOnly),
        "rollout" if matches!(pos.get(1), Some(&"status" | &"history")) => (R0, ReadOnly),
        "config" => match pos.get(1) {
            Some(&"view" | &"get-contexts" | &"current-context" | &"get-clusters") => {
                (R0, ReadOnly)
            }
            _ => (R1, Reversible),
        },
        "delete" if kind_expands => (R3, DataDestruction),
        "delete" if any(DATA) => (R3, DataDestruction),
        "delete" if any(SECRETS) => (R3, Secrets),
        "delete" if any(RBAC) => (R3, Iam),
        // Lo que borra un manifiesto no se sabe desde el comando.
        "delete" if kinds.is_empty() => return None,
        "create" if kind_expands => (R3, Iam),
        "create" if any(SECRETS) => (R3, Secrets),
        "create" if any(RBAC) => (R3, Iam),
        "delete" | "create" | "apply" | "patch" | "replace" | "edit" | "set" | "scale"
        | "rollout" | "annotate" | "label" | "expose" | "autoscale" | "cordon" | "uncordon"
        | "drain" | "taint" | "run" | "exec" | "cp" | "port-forward" | "attach" | "debug" => {
            (R2, ProdChange)
        }
        _ => return None,
    })
}

const AWS_VALUED: &[&str] = &[
    "--region",
    "--profile",
    "--output",
    "--endpoint-url",
    "--query",
    "--color",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--ca-bundle",
    "--cli-binary-format",
    "--page-size",
    "--max-items",
    "--starting-token",
];

/// Servicios de AWS donde borrar es destruir datos.
const AWS_DATA_SERVICES: &[&str] = &[
    "rds",
    "dynamodb",
    "efs",
    "elasticache",
    "redshift",
    "docdb",
    "neptune",
    "backup",
    "glacier",
    "ecr",
    "logs",
    "opensearch",
    "es",
    "kinesis",
    "timestream-write",
    "memorydb",
    "fsx",
    "ebs",
    "s3control",
];

fn aws(args: &[&str]) -> Rule {
    let pos = positionals(args, AWS_VALUED);
    let service = *pos.first()?;
    if has_expansion(service) {
        return Some((R3, Iam));
    }
    let op = pos.get(1).copied().unwrap_or("");
    if has_expansion(op) {
        return Some(match service {
            "iam" | "identitystore" | "sso-admin" | "organizations" | "sts" => (R3, Iam),
            "secretsmanager" | "ssm" | "kms" => (R3, Secrets),
            "s3" | "s3api" | "ec2" => (R3, DataDestruction),
            s if AWS_DATA_SERVICES.contains(&s) => (R3, DataDestruction),
            "help" | "--version" => (R0, ReadOnly),
            _ => (R2, ProdChange),
        });
    }
    let read = starts_with_any(
        op,
        &[
            "describe-",
            "list-",
            "get-",
            "head-",
            "batch-get-",
            "lookup-",
        ],
    );
    Some(match service {
        "iam" | "identitystore" | "sso-admin" | "organizations" => {
            if read || starts_with_any(op, &["generate-", "simulate-"]) {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "sts" => match op {
            o if o.starts_with("get-") || o == "decode-authorization-message" => (R0, ReadOnly),
            _ => (R3, Iam),
        },
        "secretsmanager" => match op {
            "list-secrets" | "describe-secret" | "list-secret-version-ids" => (R0, ReadOnly),
            _ => (R3, Secrets),
        },
        "ssm" if op.starts_with("get-parameter") && has_flag(args, &["--with-decryption"]) => {
            (R3, Secrets)
        }
        "ssm" if starts_with_any(op, &["put-parameter", "delete-parameter"]) => (R3, Secrets),
        "kms" if starts_with_any(op, &["list-", "describe-", "get-key-rotation-status"]) => {
            (R0, ReadOnly)
        }
        "kms" => (R3, Secrets),
        "s3" => match op {
            "ls" => (R0, ReadOnly),
            "rm" | "rb" => (R3, DataDestruction),
            "sync" if has_flag(args, &["--delete"]) => (R3, DataDestruction),
            _ => (R2, ProdChange),
        },
        "s3api" => match op {
            o if starts_with_any(o, &["delete-bucket", "delete-object"]) => (R3, DataDestruction),
            "put-bucket-policy" | "put-bucket-acl" | "put-object-acl" | "delete-bucket-policy" => {
                (R3, Iam)
            }
            _ if read => (R0, ReadOnly),
            _ => (R2, ProdChange),
        },
        "ec2" if matches!(op, "delete-volume" | "delete-snapshot") => (R3, DataDestruction),
        s if AWS_DATA_SERVICES.contains(&s)
            && starts_with_any(op, &["delete-", "drop-", "purge-"]) =>
        {
            (R3, DataDestruction)
        }
        _ if read => (R0, ReadOnly),
        "help" | "--version" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

const GCLOUD_READ: &[&str] = &[
    "list",
    "describe",
    "get-iam-policy",
    "get",
    "read",
    "get-value",
    "info",
    "version",
];

/// Grupos de datos de `gcloud` donde borrar destruye datos (`data_destruction`).
const GCLOUD_DATA_GROUPS: &[&str] = &[
    "sql",
    "spanner",
    "firestore",
    "bigtable",
    "filestore",
    "redis",
    "storage",
    "alloydb",
];

/// Verbos conocidos de `gcloud` para detectar el fin de los posicionales de grupo/subgrupo.
const GCLOUD_VERBS: &[&str] = &[
    "list",
    "describe",
    "get-iam-policy",
    "get",
    "read",
    "get-value",
    "info",
    "version",
    "ls",
    "cat",
    "cp",
    "mv",
    "rsync",
    "du",
    "stat",
    "tail",
    "hash",
    "sign-url",
    "get-credentials",
    "delete",
    "rm",
    "create",
    "update",
    "patch",
    "set",
    "set-value",
    "unset",
    "add",
    "remove",
    "access",
    "destroy",
    "enable",
    "disable",
    "start",
    "stop",
    "reset",
    "restart",
    "suspend",
    "resume",
    "resize",
    "upgrade",
    "rollback",
    "cancel",
    "failover",
    "promote",
    "ssh",
    "scp",
    "deploy",
    "submit",
    "import",
    "export",
    "clone",
    "restore",
    "publish",
    "pull",
    "ack",
    "call",
    "login",
    "revoke",
    "activate-service-account",
    "print-access-token",
    "print-identity-token",
    "configure-docker",
    "attach-disk",
    "detach-disk",
    "add-metadata",
    "remove-metadata",
    "add-labels",
    "remove-labels",
    "add-tags",
    "remove-tags",
    "add-iam-policy-binding",
    "remove-iam-policy-binding",
    "set-iam-policy",
    "encrypt",
    "decrypt",
    "sign",
    "asymmetric-sign",
    "asymmetric-decrypt",
];

fn gcloud(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "--project",
            "--format",
            "--region",
            "--zone",
            "--filter",
            "--account",
        ],
    );
    let pos = match pos.first().copied() {
        Some("alpha" | "beta") => &pos[1..],
        _ => &pos[..],
    };
    let group = *pos.first()?;
    if !matches!(group, "version" | "info" | "help") {
        // Recorre los posicionales hasta el primer verbo conocido: toda expansión antes del verbo
        // o en su lugar sube a R3 (`secrets` para `secrets`/`kms`, `data_destruction` en grupos
        // de datos y `compute disks`/`snapshots`, `iam` en el resto).
        for &p in pos {
            if has_expansion(p) {
                let reason = match group {
                    "secrets" | "kms" => Secrets,
                    g if GCLOUD_DATA_GROUPS.contains(&g) => DataDestruction,
                    "compute" if pos.iter().any(|w| matches!(*w, "disks" | "snapshots")) => {
                        DataDestruction
                    }
                    _ => Iam,
                };
                return Some((R3, reason));
            }
            if GCLOUD_VERBS.contains(&p) {
                break;
            }
        }
    }
    let has = |w: &str| pos.contains(&w);
    let read = pos.iter().any(|p| GCLOUD_READ.contains(p));
    let mutating_iam = pos.iter().any(|p| {
        matches!(
            *p,
            "add-iam-policy-binding" | "remove-iam-policy-binding" | "set-iam-policy"
        )
    });
    Some(match group {
        _ if mutating_iam => (R3, Iam),
        "iam" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "secrets" if has("access") => (R3, Secrets),
        "secrets" | "kms" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Secrets)
            }
        }
        g if GCLOUD_DATA_GROUPS.contains(&g) && (has("delete") || has("rm")) => {
            (R3, DataDestruction)
        }
        "compute" if (has("disks") || has("snapshots")) && has("delete") => (R3, DataDestruction),
        _ if read || has("ls") || has("cat") => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn gsutil(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-o", "-p"]);
    let sub = *pos.first()?;
    if has_expansion(sub) {
        return Some((R3, DataDestruction));
    }
    Some(match sub {
        "ls" | "cat" | "du" | "stat" | "hash" | "version" => (R0, ReadOnly),
        "rm" | "rb" => (R3, DataDestruction),
        "rsync" if args.contains(&"-d") => (R3, DataDestruction),
        "iam" | "acl" | "defacl" if pos.get(1).is_some_and(|v| has_expansion(v) || *v != "get") => {
            (R3, Iam)
        }
        "iam" | "acl" | "defacl" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

/// Verbos conocidos de `az` para detectar el fin de los posicionales de grupo/subgrupo (B8).
const AZ_VERBS: &[&str] = &[
    "list",
    "show",
    "get",
    "exists",
    "list-deleted",
    "version",
    "delete",
    "delete-batch",
    "purge",
    "create",
    "update",
    "set",
    "reset",
    "download",
    "upload",
    "start",
    "stop",
    "restart",
    "deallocate",
    "login",
    "logout",
    "copy",
    "sync",
    "restore",
    "backup",
    "assign",
    "remove",
    "add",
    "check-name",
    "wait",
    "browse",
    "get-credentials",
];

fn az(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "-g",
            "--resource-group",
            "-n",
            "--name",
            "--subscription",
            "-o",
            "--output",
            "--query",
            "--vault-name",
            "--scope",
            "--assignee",
            "--role",
        ],
    );
    let group = *pos.first()?;
    if has_expansion(group) {
        return Some((R3, Iam));
    }
    if !matches!(group, "version" | "help") {
        for &p in &pos[1..] {
            if has_expansion(p) {
                return Some(match group {
                    "role" | "ad" => (R3, Iam),
                    "keyvault" => (R3, Secrets),
                    "group" | "storage" | "sql" | "cosmosdb" | "disk" | "snapshot" | "postgres"
                    | "mysql" | "redis" | "backup" => (R3, DataDestruction),
                    _ => (R2, ProdChange),
                });
            }
            if AZ_VERBS.contains(&p) {
                break;
            }
        }
    }
    let has = |w: &str| pos.contains(&w);
    let read = pos.iter().any(|p| {
        matches!(
            *p,
            "list" | "show" | "get" | "exists" | "list-deleted" | "version"
        )
    });
    Some(match group {
        "group" if has("delete") => (R3, DataDestruction),
        "role" | "ad" => {
            if read && !has("reset") {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "keyvault" if has("secret") && (has("show") || has("download")) => (R3, Secrets),
        "keyvault" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Secrets)
            }
        }
        "storage" | "sql" | "cosmosdb" | "disk" | "snapshot" | "postgres" | "mysql" | "redis"
        | "backup"
            if has("delete") || has("delete-batch") || has("purge") =>
        {
            (R3, DataDestruction)
        }
        _ if read => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn terraform(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-var", "-var-file", "-target", "-out", "-state"]);
    let sub = *pos.first()?;
    if has_expansion(sub) {
        return Some((R3, DataDestruction));
    }
    Some(match sub {
        "plan" | "show" | "validate" | "fmt" | "init" | "output" | "providers" | "version"
        | "graph" | "console" | "get" => (R0, ReadOnly),
        "state" => match pos.get(1) {
            Some(s) if has_expansion(s) => (R3, DataDestruction),
            Some(&"list" | &"show" | &"pull") => (R0, ReadOnly),
            // Sacar un recurso del estado deja huérfano (o destruible) lo que tenía datos.
            Some(&"rm" | &"push" | &"replace-provider") => (R3, DataDestruction),
            _ => (R2, ProdChange),
        },
        "workspace" => match pos.get(1) {
            Some(&"list" | &"show") => (R0, ReadOnly),
            _ => (R1, Reversible),
        },
        // Sin el plan no se sabe qué destruye: `-destroy` y `destroy` se tratan como R3.
        "apply" if has_flag(args, &["-destroy"]) => (R3, DataDestruction),
        "destroy" => (R3, DataDestruction),
        "apply" | "import" | "taint" | "untaint" | "refresh" => (R2, ProdChange),
        _ => return None,
    })
}

fn helm(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "-n",
            "--namespace",
            "--kube-context",
            "-f",
            "--values",
            "--set",
            "-o",
            "--output",
            "--version",
        ],
    );
    let sub = *pos.first()?;
    if has_expansion(sub) {
        return Some((R3, DataDestruction));
    }
    Some(match sub {
        "list" | "ls" | "status" | "get" | "history" | "template" | "lint" | "show" | "search"
        | "version" | "env" | "verify" => (R0, ReadOnly),
        "repo" | "plugin" | "dependency" | "package" | "pull" => (R1, Reversible),
        "uninstall" | "delete" | "del" | "un" => (R3, DataDestruction),
        "install" | "upgrade" | "rollback" | "test" => (R2, ProdChange),
        _ => return None,
    })
}

fn docker(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &["-f", "--file", "-p", "--project-name", "--context", "-H"],
    );
    let sub = *pos.first()?;
    let next = pos.get(1).copied();
    Some(match sub {
        "ps" | "images" | "logs" | "inspect" | "version" | "info" | "stats" | "top" | "history"
        | "search" => (R0, ReadOnly),
        "volume" if matches!(next, Some("rm" | "prune")) => (R3, DataDestruction),
        "volume" => (R1, Reversible),
        "system" if next == Some("prune") && has_flag(args, &["--volumes"]) => {
            (R3, DataDestruction)
        }
        "compose" if next == Some("down") && has_flag(args, &["-v", "--volumes"]) => {
            (R3, DataDestruction)
        }
        "push" => (R2, ProdChange),
        "build" | "run" | "pull" | "tag" | "rm" | "rmi" | "stop" | "start" | "restart" | "exec"
        | "compose" | "create" | "kill" | "cp" | "network" | "system" | "image" | "container"
        | "buildx" | "login" | "logout" => (R1, Reversible),
        _ => return None,
    })
}

/// Texto SQL de `-c`/`-e`/`--command`/`--execute`, o la última palabra en sqlite3.
fn sql_text(args: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        for flag in ["-c", "-e", "--command", "--execute"] {
            if a == flag {
                return args.get(i + 1).map(|s| (*s).to_owned());
            }
            if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
                return Some(v.to_owned());
            }
        }
        i += 1;
    }
    None
}

fn classify_sql_text(raw_sql: &str) -> (ak_domain::RiskClass, crate::RiskReason) {
    let sql = raw_sql.to_ascii_uppercase();
    let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let has = |needle: &str| sql.contains(needle);
    if has("DROP ") || has("TRUNCATE") || has("DELETE FROM") || has("DELETE ") {
        (R3, DataDestruction)
    } else if has("GRANT ")
        || has("REVOKE ")
        || has("CREATE USER")
        || has("CREATE ROLE")
        || has("ALTER ROLE")
        || has("ALTER USER")
        || has("PASSWORD")
    {
        (R3, Iam)
    } else if [
        "SELECT", "SHOW", "EXPLAIN", "\\D", "\\L", "DESCRIBE", "WITH",
    ]
    .iter()
    .any(|p| sql.trim_start().starts_with(p))
        && !has("INSERT")
        && !has("UPDATE ")
    {
        (R0, ReadOnly)
    } else {
        (R2, ProdChange)
    }
}

fn sql_client(program: &str, args: &[&str], redirects: &[Redirect], ctx: &mut ClassifyCtx) -> Rule {
    if !ctx.charge_redirect_scan(redirects) {
        return Some((R0, ReadOnly));
    }
    let mode = ctx.lex_mode();
    let file = args
        .windows(2)
        .find(|w| matches!(w[0], "-f" | "--file" | "-source"))
        .map(|w| w[1].to_ascii_lowercase());
    if let Some(file) = file {
        // El contenido del archivo no se ve: destructivo por el nombre, si no desconocido.
        return DESTRUCTIVE_WORDS
            .iter()
            .any(|w| file.contains(w))
            .then_some((R3, DataDestruction));
    }
    let positional_sql = if program == "sqlite3" {
        let pos = positionals(args, &["-cmd", "-separator"]);
        (pos.len() > 1).then(|| pos[1..].join(" "))
    } else {
        None
    };
    match mode {
        // A.3: en modo heredado `<<<` queda como palabra en `args` y `redirects` está vacío.
        LexMode::Legacy => {
            let here = args
                .iter()
                .position(|a| *a == "<<<")
                .and_then(|i| args.get(i + 1))
                .map(|s| (*s).to_owned());
            let sql = sql_text(args).or(here).or(positional_sql)?;
            Some(classify_sql_text(&sql))
        }
        // D2.1 y T-22c-2b-1 D3: en `New` se evalúan todas las fuentes presentes (`-c`/`-e`,
        // here-strings reales, cuerpos de here-doc y SQL posicional) y vale la peor. Los
        // here-strings sintéticos se ignoran para no alterar `echo 'SELECT 1' | psql`.
        LexMode::New => {
            let mut worst: Rule = None;
            let mut consider = |raw: &str| {
                let candidate = classify_sql_text(raw);
                worst = Some(match worst {
                    Some(prev) if candidate.0 > prev.0 => candidate,
                    Some(prev) => prev,
                    None => candidate,
                });
            };
            if let Some(text) = sql_text(args) {
                consider(&text);
            }
            let mut real_here_strings: Vec<&str> = Vec::new();
            for r in redirects {
                if r.op == RedirectOp::HereString && !r.synthetic {
                    consider(&r.target);
                    real_here_strings.push(&r.target);
                }
                if let Some(hd) = &r.heredoc
                    && !hd.body.is_empty()
                {
                    consider(&hd.body);
                }
            }
            if real_here_strings.len() >= 2 {
                consider(&real_here_strings.join(" "));
            }
            if let Some(pos_sql) = positional_sql {
                consider(&pos_sql);
            }
            worst
        }
    }
}

fn redis(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-h", "-p", "-a", "-n", "-u", "--user", "--pass"]);
    let cmd = pos.first()?.to_ascii_uppercase();
    Some(match cmd.as_str() {
        "FLUSHALL" | "FLUSHDB" | "DEL" | "UNLINK" => (R3, DataDestruction),
        "ACL" | "CONFIG" => (R3, Iam),
        "GET" | "MGET" | "KEYS" | "SCAN" | "INFO" | "PING" | "TTL" | "TYPE" | "EXISTS" | "HGET"
        | "HGETALL" | "LRANGE" | "SMEMBERS" | "DBSIZE" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

/// Rutas de una URL que apuntan a datos: un DELETE ahí es destrucción.
const DATA_PATHS: &[&str] = &[
    "database",
    "/db",
    "index",
    "bucket",
    "table",
    "collection",
    "volume",
    "snapshot",
    "backup",
    "/data",
    "dataset",
    "keyspace",
    "topic",
];

fn curl(args: &[&str]) -> Rule {
    let deletes = args
        .windows(2)
        .any(|w| matches!(w[0], "-X" | "--request") && w[1].eq_ignore_ascii_case("DELETE"))
        || args.iter().any(|a| a.eq_ignore_ascii_case("-XDELETE"));
    if deletes {
        let lower = args.join(" ").to_ascii_lowercase();
        return Some(if DATA_PATHS.iter().any(|p| lower.contains(p)) {
            (R3, DataDestruction)
        } else {
            (R2, ProdChange)
        });
    }
    let writes = args.windows(2).any(|w| {
        matches!(w[0], "-X" | "--request")
            && matches!(
                w[1].to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
    }) || has_flag(
        args,
        &[
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "-F",
            "--form",
            "-T",
            "--upload-file",
            "--json",
        ],
    );
    Some(if writes {
        (R2, ProdChange)
    } else {
        (R0, ReadOnly)
    })
}

/// Una ruta que puede estar fuera del directorio de la corrida: absoluta, del `HOME`, con
/// `..`, o con datos sensibles (D2).
fn outside_cwd(path: &str) -> bool {
    path.starts_with('/')
        || path.starts_with('~')
        || path.contains("$HOME")
        || path.contains("${HOME}")
        || path.contains("$(")
        || path == ".."
        || path.starts_with("../")
        || path.contains("/../")
        || path.contains(".ssh")
        || path.contains(".aws")
        || path.contains(".kube")
        || path.contains(".gnupg")
}

/// `rm` de algo fuera del cwd: recursivo → R3; no recursivo → R2. Dentro del cwd, R1.
fn rm(args: &[&str]) -> Rule {
    let mut recursive = false;
    let mut targets = Vec::new();
    let mut options_done = false;
    for a in args {
        if !options_done && *a == "--" {
            options_done = true;
        } else if !options_done && a.starts_with("--") {
            recursive |= *a == "--recursive";
            if *a == "--no-preserve-root" {
                return Some((R3, DataDestruction));
            }
        } else if !options_done && a.starts_with('-') && a.len() > 1 {
            recursive |= a.contains('r') || a.contains('R');
        } else {
            targets.push(*a);
        }
    }
    let outside = targets.iter().any(|t| outside_cwd(t));
    Some(match (outside, recursive) {
        (true, true) => (R3, DataDestruction),
        (true, false) => (R2, DataDestruction),
        (false, _) => (R1, Reversible),
    })
}

fn find(args: &[&str], redirects: &[Redirect], subject: &str, ctx: &mut ClassifyCtx) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let roots: Vec<&str> = args
        .iter()
        .take_while(|a| !a.starts_with('-') && **a != "(" && **a != "!")
        .copied()
        .collect();
    let outside = roots.iter().any(|r| outside_cwd(r));
    let destroys = args.contains(&"-delete")
        || args
            .iter()
            .any(|a| matches!(*a, "-exec" | "-execdir" | "-ok" | "-okdir"))
            && args.iter().any(|a| matches!(*a, "rm" | "shred" | "unlink"));
    if destroys && outside {
        return C::new(R3, DataDestruction, subject);
    }
    if args.contains(&"-delete") {
        return C::new(R1, Reversible, subject);
    }
    match args
        .iter()
        .position(|a| matches!(*a, "-exec" | "-execdir" | "-ok" | "-okdir"))
    {
        Some(i) => {
            let inner: Vec<String> = args[i + 1..]
                .iter()
                .take_while(|a| !matches!(**a, ";" | "\\;" | "+"))
                .filter(|a| **a != "{}")
                .map(|a| (*a).to_owned())
                .collect();
            classify_command_ctx(&inner, redirects, ctx).max(C::new(R0, ReadOnly, subject))
        }
        None => C::new(R0, ReadOnly, subject),
    }
}

/// Un comando ya partido en palabras (sin volver a unir y perder las comillas).
fn words_of(words: &[&str], redirects: &[Redirect], ctx: &mut ClassifyCtx) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let owned: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    classify_command_ctx(&owned, redirects, ctx)
}

fn from_rule(rule: Rule, subject: &str) -> C {
    match rule {
        Some((class, reason)) => C::new(class, reason, subject),
        None => C::unknown(subject),
    }
}

/// Claves de git cuyo valor es un comando que git ejecuta (C3). Se comparan en minúsculas.
const GIT_EXEC_KEYS: &[&str] = &[
    "core.sshcommand",
    "core.pager",
    "core.editor",
    "core.fsmonitor",
    "core.hookspath",
    "core.askpass",
    "core.gitproxy",
    "diff.external",
    "credential.helper",
    "sequence.editor",
    "gpg.program",
    "gpg.ssh.program",
    "uploadpack.packobjectshook",
    "receive.procreceiverefs",
];

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

pub(crate) fn git_exec_key(key: &str, value: Option<&str>) -> bool {
    GIT_EXEC_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
        || starts_with_ignore_ascii_case(key, "filter.")
        || starts_with_ignore_ascii_case(key, "pager.")
        || starts_with_ignore_ascii_case(key, "credential.")
        || ends_with_ignore_ascii_case(key, ".textconv")
        || ends_with_ignore_ascii_case(key, ".command")
        || ends_with_ignore_ascii_case(key, ".driver")
        || ends_with_ignore_ascii_case(key, ".cmd")
        || (starts_with_ignore_ascii_case(key, "alias.")
            && value.is_none_or(|v| v.trim_start().starts_with('!')))
}

/// Entrada ejecutable de configuración de `git` (`-c`, `-c<clave>=<valor>`, `--config-env`, `config`).
pub(crate) enum GitExecEntry<'a> {
    /// Valor literal de una clave ejecutable.
    Value(String),
    /// Clave ejecutable cuyo valor proviene de una variable de entorno (`--config-env`).
    EnvVar(&'a str),
}

pub(crate) fn git_exec_entries<'a>(args: &[&'a str]) -> Vec<GitExecEntry<'a>> {
    let mut out = Vec::new();
    let mut seen_vals: HashSet<&'a str> = HashSet::new();
    let mut seen_vars: HashSet<&'a str> = HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a == "-c" {
            if let Some(&kv) = args.get(i + 1)
                && let Some((key, value)) = kv.split_once('=')
                && git_exec_key(key, Some(value))
                && seen_vals.insert(value)
            {
                out.push(GitExecEntry::Value(value.to_owned()));
            }
            i += 2;
            continue;
        }
        if let Some(kv) = a.strip_prefix("-c").filter(|s| !s.is_empty())
            && let Some((key, value)) = kv.split_once('=')
            && git_exec_key(key, Some(value))
            && seen_vals.insert(value)
        {
            out.push(GitExecEntry::Value(value.to_owned()));
        } else if a == "--config-env" {
            if let Some(&spec) = args.get(i + 1)
                && let Some((key, envvar)) = spec.split_once('=')
                && !seen_vars.contains(envvar)
                && git_exec_key(key, None)
            {
                seen_vars.insert(envvar);
                out.push(GitExecEntry::EnvVar(envvar));
            }
            i += 2;
            continue;
        } else if let Some(spec) = a.strip_prefix("--config-env=")
            && let Some((key, envvar)) = spec.split_once('=')
            && !seen_vars.contains(envvar)
            && git_exec_key(key, None)
        {
            seen_vars.insert(envvar);
            out.push(GitExecEntry::EnvVar(envvar));
        }
        i += 1;
    }
    let pos = positionals(
        args,
        &[
            "-C",
            "-c",
            "--config-env",
            "--git-dir",
            "--work-tree",
            "--file",
            "-f",
        ],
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
        {
            out.push(GitExecEntry::Value(rest[1..].join(" ")));
        }
    }
    out
}

/// Índice perezoso de asignaciones de entorno compartido por todos los comandos de un mismo texto,
/// más caché del resultado por variable para `git --config-env` (ronda 5 B).
struct EnvAssignIndex<'a> {
    assigns: &'a [(&'a str, &'a str)],
    by_var: Option<HashMap<&'a str, Vec<&'a str>>>,
    eval_cache: HashMap<&'a str, C>,
}

impl<'a> EnvAssignIndex<'a> {
    fn new(assigns: &'a [(&'a str, &'a str)]) -> Self {
        Self {
            assigns,
            by_var: None,
            eval_cache: HashMap::new(),
        }
    }

    fn eval_var(&mut self, var: &str, ctx: &mut ClassifyCtx) -> C {
        #[cfg(test)]
        let use_cache = ctx.memo_enabled;
        #[cfg(not(test))]
        let use_cache = true;
        if use_cache && let Some(cached) = self.eval_cache.get(var) {
            return cached.clone();
        }
        let by_var = self.by_var.get_or_insert_with(|| {
            let mut m: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
            for &(k, v) in self.assigns {
                m.entry(k).or_default().push(v);
            }
            m
        });
        let Some((&key, vals)) = by_var.get_key_value(var) else {
            return C::unknown("");
        };
        let mut seen: HashSet<&str> = HashSet::new();
        let mut result: Option<C> = None;
        for &v in vals {
            if !seen.insert(v) {
                continue;
            }
            let c = opaque_env_value(v, "", ctx);
            result = Some(match result {
                Some(prev) => prev.max(c),
                None => c,
            });
            if ctx.is_exhausted() {
                break;
            }
        }
        let mut result = result.unwrap_or_else(|| C::unknown(""));
        // C3.2: no retener el texto entero del valor en `subject` dentro del caché (evita copiar
        // cientos de KiB en cada consulta posterior de `git --config-env`).
        result.subject = String::new();
        if use_cache && !ctx.is_exhausted() {
            self.eval_cache.insert(key, result.clone());
        }
        result
    }
}

/// `git config <clave> <valor>`, `git -c clave=valor` (separado o pegado) y `git --config-env`
/// sobre claves que ejecutan comandos: el valor se clasifica como código opaco (R2 `unknown` como
/// mínimo, R3 si lo es). Para `--config-env`, se evalúan todos los valores asignados a la variable
/// en el texto y vale el peor (C, D).
fn git_exec_config(
    args: &[&str],
    env_index: &mut EnvAssignIndex<'_>,
    subject: &str,
    ctx: &mut ClassifyCtx,
) -> Option<C> {
    let entries = git_exec_entries(args);
    if entries.is_empty() {
        return None;
    }
    let mut worst: Option<C> = None;
    for entry in entries {
        let c = match entry {
            GitExecEntry::Value(val) => opaque_env_value(&val, "", ctx),
            GitExecEntry::EnvVar(var) => env_index.eval_var(var, ctx),
        };
        worst = Some(match worst {
            Some(prev) => prev.max(c),
            None => c,
        });
        if ctx.is_exhausted() {
            break;
        }
    }
    worst.map(|c| fill_subject(c, subject))
}

const DOCKER_VALUED: &[&str] = &[
    "-e",
    "--env",
    "-v",
    "--volume",
    "-p",
    "--publish",
    "--name",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--network",
    "--net",
    "-l",
    "--label",
    "--mount",
    "--env-file",
    "--platform",
    "--cpus",
    "-m",
    "--memory",
    "--restart",
    "--hostname",
    "-h",
    "--add-host",
    "--device",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--log-driver",
    "--pull",
    "--gpus",
    "--ulimit",
    "--tmpfs",
    "--shm-size",
    "--pid",
    "--ipc",
    "--uts",
    "--userns",
    "--cidfile",
    "--runtime",
    "--stop-signal",
    "--health-cmd",
    "--context",
    "-H",
    "--detach-keys",
    "--entrypoint",
];

fn docker_sub<'a>(args: &[&'a str]) -> Option<&'a str> {
    positionals(args, &["--context", "-H", "-c", "--config"])
        .first()
        .copied()
}

/// `docker|podman run|create|exec`: se clasifica el comando que corre adentro (C4). Con la
/// imagen se adivina el entrypoint (`amazon/aws-cli` → `aws`). Sin comando, R2 `unknown`.
/// Montar el host o correr privilegiado es escapar del contenedor: R3.
fn container_command(
    args: &[&str],
    redirects: &[Redirect],
    subject: &str,
    ctx: &mut ClassifyCtx,
) -> C {
    if !ctx.charge_redirect_scan(redirects) {
        return C::new(R0, ReadOnly, "");
    }
    let sub_at = args
        .iter()
        .position(|a| matches!(*a, "run" | "exec" | "create"))
        .unwrap_or(0);
    let sub = args.get(sub_at).copied().unwrap_or("");
    let rest = &args[sub_at + 1..];
    let escapes = rest.iter().any(|a| {
        matches!(
            *a,
            "--privileged" | "--pid=host" | "--net=host" | "--network=host"
        ) || a.contains("docker.sock")
            || a.starts_with("/:")
            || a.starts_with("--volume=/:")
            || a.starts_with("type=bind,source=/,")
    }) || rest
        .windows(2)
        .any(|w| matches!(w[0], "-v" | "--volume") && w[1].starts_with("/:"))
        || rest.windows(2).any(|w| w[0] == "--pid" && w[1] == "host");
    if escapes {
        return C::new(R3, Iam, subject);
    }
    let mut entrypoint: Option<String> = None;
    let mut i = 0;
    while i < rest.len() && rest[i].starts_with('-') {
        if let Some(value) = rest[i].strip_prefix("--entrypoint=") {
            entrypoint = Some(value.to_owned());
        } else if rest[i] == "--entrypoint" {
            entrypoint = rest.get(i + 1).map(|v| (*v).to_owned());
        }
        i += if DOCKER_VALUED.contains(&rest[i]) {
            2
        } else {
            1
        };
    }
    // `run`/`create`: imagen y comando; `exec`: contenedor y comando.
    let Some(target) = rest.get(i) else {
        return C::unknown(subject);
    };
    let command: Vec<&str> = rest[i + 1..].to_vec();
    let mut worst = C::new(R1, Reversible, subject);
    if let Some(entry) = &entrypoint {
        let mut words = vec![entry.as_str()];
        words.extend(&command);
        worst = worst.max(words_of(&words, redirects, ctx));
    } else if command.is_empty() {
        return worst.max(C::unknown(subject));
    } else {
        worst = worst.max(words_of(&command, redirects, ctx));
        if ctx.is_redirect_scan_exhausted() {
            return C::new(R0, ReadOnly, "");
        }
        if sub != "exec" {
            let image = target.rsplit('/').next().unwrap_or(target);
            let image = image.split([':', '@']).next().unwrap_or(image);
            let guess = image.strip_suffix("-cli").unwrap_or(image);
            let mut words = vec![guess];
            words.extend(&command);
            // Solo si la imagen nombra un programa conocido (`aws-cli` → `aws`).
            // Al tantear el programa adivinado no pasamos las redirecciones de archivo de afuera
            // para que un piso `R2 unknown` (p. ej. `> /tmp/o`) no contamine `guessed.unknown` y
            // descarte un `R3` o `R2` conocido del entrypoint (H1); el piso de las redirecciones
            // del `docker run` ya se aplica sobre el comando contenedor externo.
            let stdin_redirects: Vec<Redirect> = redirects
                .iter()
                .filter(|r| {
                    r.synthetic
                        || r.heredoc.is_some()
                        || matches!(
                            r.op,
                            RedirectOp::HereDoc | RedirectOp::HereDocStrip | RedirectOp::HereString
                        )
                })
                .cloned()
                .collect();
            // Si hay sintéticos `exact_only`, evaluamos primero como `main` (sin ellos) y después
            // con ellos bajo `with_exact_only`, para que un `exact_only` desconocido no descarte
            // un R3 / R2 conocido que `main` ya veía (T-22c-2b-2b r5 C1).
            if stdin_redirects.iter().any(|r| r.exact_only) {
                let base_redirects: Vec<Redirect> = stdin_redirects
                    .iter()
                    .filter(|r| !r.exact_only)
                    .cloned()
                    .collect();
                let base_guessed = words_of(&words, &base_redirects, ctx);
                let base_known = !base_guessed.unknown;
                if base_known {
                    worst = worst.max(base_guessed);
                }
                if !ctx.is_redirect_scan_exhausted() {
                    let exact_guessed =
                        ctx.with_exact_only(true, |ctx| words_of(&words, &stdin_redirects, ctx));
                    if base_known || !exact_guessed.unknown {
                        worst = worst.max(exact_guessed);
                    }
                }
            } else {
                let guessed = words_of(&words, &stdin_redirects, ctx);
                if !guessed.unknown {
                    worst = worst.max(guessed);
                }
            }
        }
    }
    worst
}

/// `awk`: un programa que lanza comandos (`system(`, `| "cmd"`, `|&`, `"cmd" | getline`) es
/// código opaco: R2 `unknown`, o R3 si lo de adentro lo es (C1). `-f archivo`: no se ve.
fn awk(args: &[&str], subject: &str, ctx: &mut ClassifyCtx) -> C {
    if args.iter().any(|a| *a == "-f" || a.starts_with("--file")) {
        return opaque(&args.join(" "), subject, ctx);
    }
    let program = positionals(args, &["-F", "-v", "--assign", "--field-separator"])
        .first()
        .copied()
        .unwrap_or("");
    let compact: String = program.chars().filter(|c| !c.is_whitespace()).collect();
    let runs_commands = compact.contains("system(")
        || compact.contains("|\"")
        || compact.contains("|&")
        || compact.contains("|getline")
        || compact.contains(">\"/")
        || compact.contains(">>\"/");
    if runs_commands {
        opaque(program, subject, ctx)
    } else {
        C::new(R0, ReadOnly, subject)
    }
}

/// Lo que hace un script de sed más allá de editar texto (C2).
enum SedEffect {
    /// Comando `e` o bandera `e` de `s`: ejecuta el texto con el shell.
    Executes(String),
    /// `w`/`W` (o la bandera `w` de `s`) a un archivo fuera del cwd.
    WritesOutside,
}

fn sed_scripts(args: &[&str]) -> Vec<String> {
    let mut scripts = Vec::new();
    let mut explicit = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if matches!(a, "-e" | "--expression") {
            if let Some(s) = args.get(i + 1) {
                scripts.push((*s).to_owned());
            }
            explicit = true;
            i += 2;
            continue;
        }
        if let Some(s) = a.strip_prefix("--expression=") {
            scripts.push(s.to_owned());
            explicit = true;
        }
        i += 1;
    }
    if !explicit
        && let Some(first) =
            positionals(args, &["-e", "--expression", "-f", "--file", "-l"]).first()
    {
        scripts.push((*first).to_owned());
    }
    scripts
}

/// Saltea la dirección de un comando de sed (`1`, `$`, `/re/`, `1,5`, `!`) y devuelve el resto.
fn skip_sed_address(cmd: &str) -> &str {
    let mut rest = cmd.trim_start();
    loop {
        let before = rest;
        rest = rest.trim_start_matches(|c: char| {
            c.is_ascii_digit() || matches!(c, '$' | ',' | '~' | '!' | ' ' | '+')
        });
        if let Some(after) = rest.strip_prefix('/') {
            let end = after.find('/').map_or(after.len(), |p| p + 1);
            rest = &after[end.min(after.len())..];
        }
        if rest == before {
            return rest;
        }
    }
}

fn sed_effects(script: &str) -> Vec<SedEffect> {
    let mut effects = Vec::new();
    let mut saw_empty_exec = false;
    for line in script.split('\n') {
        let mut pos = 0;
        while pos < line.len() {
            let rest_of_line = &line[pos..];
            let next_sep = rest_of_line
                .find([';', '{', '}'])
                .unwrap_or(rest_of_line.len());
            let raw = &rest_of_line[..next_sep];
            let cmd = skip_sed_address(raw);
            let mut chars = cmd.chars();
            match chars.next() {
                Some('e') if cmd.len() == 1 || cmd[1..].starts_with(char::is_whitespace) => {
                    let trimmed_raw = cmd[1..].trim();
                    if trimmed_raw.is_empty()
                        && next_sep < rest_of_line.len()
                        && matches!(rest_of_line.as_bytes()[next_sep], b';' | b'}')
                    {
                        // `e;` o `1{e}` sin comando ejecuta el espacio de patrón sin consumir lo siguiente.
                        if !saw_empty_exec {
                            saw_empty_exec = true;
                            effects.push(SedEffect::Executes(String::new()));
                        }
                    } else {
                        // En GNU sed, `e <comando>` consume hasta el fin de línea, incluidos `;` y `}`.
                        let cmd_offset = raw.len() - cmd.len();
                        let full = rest_of_line[cmd_offset + 1..].trim();
                        if full.is_empty() {
                            if !saw_empty_exec {
                                saw_empty_exec = true;
                                effects.push(SedEffect::Executes(String::new()));
                            }
                        } else {
                            effects.push(SedEffect::Executes(full.to_owned()));
                        }
                        break;
                    }
                }
                Some('w' | 'W') if cmd[1..].starts_with(char::is_whitespace) => {
                    if outside_cwd(cmd[1..].trim()) {
                        effects.push(SedEffect::WritesOutside);
                    }
                }
                Some('s') => {
                    let Some(delim) = chars.next() else {
                        pos += next_sep + 1;
                        continue;
                    };
                    let body: Vec<&str> = cmd[1 + delim.len_utf8()..].splitn(3, delim).collect();
                    if let Some(flags) = body.get(2) {
                        let (flag_part, file) = match flags.find('w') {
                            Some(p) => (&flags[..p], Some(flags[p + 1..].trim())),
                            None => (*flags, None),
                        };
                        if flag_part.contains('e') {
                            effects.push(SedEffect::Executes(cmd.to_owned()));
                        }
                        if file.is_some_and(outside_cwd) {
                            effects.push(SedEffect::WritesOutside);
                        }
                    }
                }
                _ => {}
            }
            pos += next_sep + 1;
        }
    }
    effects
}

/// `sed`: textos que el script ejecuta con el shell (`e` como comando o bandera de `s`).
pub(crate) fn sed_exec_texts(args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for script in sed_scripts(args) {
        for effect in sed_effects(&script) {
            if let SedEffect::Executes(text) = effect {
                out.push(text);
            }
        }
    }
    out
}

fn sed(args: &[&str], subject: &str, ctx: &mut ClassifyCtx) -> C {
    if args
        .iter()
        .any(|a| matches!(*a, "-f" | "--file") || a.starts_with("--file="))
    {
        // El script vive en un archivo: no se ve.
        return opaque(&args.join(" "), subject, ctx);
    }
    let in_place =
        has_flag(args, &["-i", "--in-place"]) || args.iter().any(|a| a.starts_with("-i"));
    let mut worst = if in_place {
        C::new(R1, Reversible, subject)
    } else {
        C::new(R0, ReadOnly, subject)
    };
    let mut effect_worst: Option<C> = None;
    for script in sed_scripts(args) {
        for effect in sed_effects(&script) {
            let c = match effect {
                SedEffect::Executes(text) => opaque_env_value(&text, "", ctx),
                SedEffect::WritesOutside => C::unknown(""),
            };
            effect_worst = Some(match effect_worst {
                Some(prev) => prev.max(c),
                None => c,
            });
            if ctx.is_exhausted() {
                break;
            }
        }
        if ctx.is_exhausted() {
            break;
        }
    }
    if let Some(c) = effect_worst.map(|c| fill_subject(c, subject)) {
        worst = worst.max(c);
    }
    worst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreter_inline_code_respects_per_interpreter_flags() {
        assert_eq!(
            interpreter_inline_code("python3", &["-Werror", "script.py"]),
            None
        );
        assert_eq!(
            interpreter_inline_code("python3", &["-Wonce", "script.py"]),
            None
        );
        assert_eq!(
            interpreter_inline_code("python3", &["-uc", "print(1)"]),
            Some("print(1)".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("node", &["-r", "dotenv/config", "app.js"]),
            None
        );
        assert_eq!(
            interpreter_inline_code("node", &["-r", "dotenv/config", "-e", "console.log(1)"]),
            Some("console.log(1)".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("ruby", &["-r", "json", "script.rb"]),
            None
        );
        assert_eq!(
            interpreter_inline_code("ruby", &["-rjson", "-e", "puts 1"]),
            Some("puts 1".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("perl", &["-we", "print 1"]),
            Some("print 1".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("php", &["-r", "echo 1;"]),
            Some("echo 1;".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("php", &["-E", "echo 1;"]),
            Some("echo 1;".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("php", &["-B", "echo 1;"]),
            Some("echo 1;".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("php", &["-R", "echo 1;"]),
            Some("echo 1;".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("ruby", &["-Kue", "puts 1"]),
            Some("puts 1".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("ruby", &["-F", "-e", "puts 1"]),
            Some("puts 1".to_owned())
        );
        assert_eq!(
            interpreter_inline_code("perl", &["-x", "-e", "print 1"]),
            Some("print 1".to_owned())
        );
    }

    #[test]
    fn interpreter_reads_stdin_distinguishes_code_from_data() {
        assert!(interpreter_reads_stdin("python3", &[]));
        assert!(interpreter_reads_stdin("python3", &["-"]));
        assert!(interpreter_reads_stdin("python3", &["-u"]));
        assert!(interpreter_reads_stdin("python3", &["-i"]));
        assert!(interpreter_reads_stdin("python3", &["-W", "ignore"]));
        assert!(!interpreter_reads_stdin("python3", &["-m", "json.tool"]));
        assert!(!interpreter_reads_stdin("python3", &["-um", "json.tool"]));
        assert!(!interpreter_reads_stdin("python3", &["-c", "print(1)"]));
        assert!(!interpreter_reads_stdin("python3", &["scripts/leer.py"]));
        assert!(!interpreter_reads_stdin(
            "node",
            &["-e", "process.stdin.pipe(process.stdout)"]
        ));
        assert!(!interpreter_reads_stdin("node", &["scripts/leer.js"]));
        assert!(interpreter_reads_stdin("node", &["-r", "dotenv/config"]));
        assert!(!interpreter_reads_stdin("ruby", &["script.rb"]));
        assert!(!interpreter_reads_stdin("perl", &["-ne", "print"]));
        assert!(interpreter_reads_stdin("ruby", &[]));

        // T-22c-2b-1 ronda 3: deno, bun, pwsh y powershell.
        assert!(interpreter_reads_stdin("deno", &[]));
        assert!(interpreter_reads_stdin("deno", &["repl"]));
        assert!(interpreter_reads_stdin("deno", &["run", "-"]));
        assert!(interpreter_reads_stdin("deno", &["run", "-A", "-"]));
        assert!(!interpreter_reads_stdin("deno", &["run", "leer.ts"]));
        assert!(!interpreter_reads_stdin(
            "deno",
            &["eval", "console.log(1)"]
        ));

        assert!(interpreter_reads_stdin("bun", &[]));
        assert!(interpreter_reads_stdin("bun", &["-"]));
        assert!(interpreter_reads_stdin("bun", &["repl"]));
        assert!(interpreter_reads_stdin("bun", &["run", "-"]));
        assert!(!interpreter_reads_stdin("bun", &["run", "leer.ts"]));
        assert!(!interpreter_reads_stdin("bun", &["-e", "console.log(1)"]));

        for ps in ["pwsh", "powershell"] {
            assert!(interpreter_reads_stdin(ps, &[]));
            assert!(interpreter_reads_stdin(ps, &["-NoProfile"]));
            assert!(interpreter_reads_stdin(ps, &["-NonInteractive"]));
            assert!(interpreter_reads_stdin(ps, &["-Command", "-"]));
            assert!(interpreter_reads_stdin(ps, &["-c", "-"]));
            assert!(interpreter_reads_stdin(ps, &["-File", "-"]));
            assert!(interpreter_reads_stdin(ps, &["-f", "-"]));
            assert!(interpreter_reads_stdin(
                ps,
                &["-NoProfile", "-Command", "-"]
            ));
            assert!(!interpreter_reads_stdin(ps, &["-File", "leer.ps1"]));
            assert!(!interpreter_reads_stdin(ps, &["-FILE", "leer.ps1"]));
            assert!(!interpreter_reads_stdin(ps, &["-f", "leer.ps1"]));
            assert!(!interpreter_reads_stdin(ps, &["-Command", "Get-Date"]));
            assert!(!interpreter_reads_stdin(ps, &["-c", "Get-Date"]));
            assert!(!interpreter_reads_stdin(ps, &["-EncodedCommand", "SQB="]));
            assert!(!interpreter_reads_stdin(ps, &["-e", "SQB="]));
            assert!(!interpreter_reads_stdin(ps, &["-ec", "SQB="]));
            assert!(!interpreter_reads_stdin(ps, &["leer.ps1"]));
        }
    }

    #[test]
    fn sudo_flag_spawns_shell_handles_short_and_long_flags() {
        assert!(sudo_flag_spawns_shell("-s"));
        assert!(sudo_flag_spawns_shell("-i"));
        assert!(sudo_flag_spawns_shell("-Es"));
        assert!(sudo_flag_spawns_shell("--shell"));
        assert!(sudo_flag_spawns_shell("--login"));
        assert!(!sudo_flag_spawns_shell("-u"));
        assert!(!sudo_flag_spawns_shell("-us"));
        assert!(!sudo_flag_spawns_shell("-ui"));
        assert!(!sudo_flag_spawns_shell("-E"));
    }

    #[test]
    fn rh16_r12_b4_subscript_prefix_classification() {
        for cmd in [
            "A[$i]=1 kubectl delete ns prod",
            "A[${i}]=1 kubectl delete ns prod",
            "A[$((1))]=1 kubectl delete ns prod",
            r#"A[0 + $(: $'\''; echo 1)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[0 + "$(echo "'" >/dev/null)"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A[0 + $(case [ in ?) echo 1;; esac)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[${1#[}0]=1 kubectl delete ns prod"#,
            r#"A[${1#]}0]=1 kubectl delete ns prod"#,
            r#"A["$i"'[']=1 kubectl delete ns prod"#,
            "A[0 + $(# ] ' \"\necho 1)$ZERO]=1 kubectl delete ns prod",
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let mut ctx = ClassifyCtx::new(cmd.len());
            let c = classify_parsed_ctx(&parsed.commands, cmd, &mut ctx);
            assert_eq!(c.class, R3, "debe ser R3 en LexMode::New: {cmd}");
        }
        // `env ${CMD=pkill}` sigue sin aceptarse como asignación de entorno.
        assert!(parse_env_assignment("${CMD=pkill}").is_none());
        assert!(parse_shell_subscript_assignment("${CMD=pkill}").is_none());
    }

    #[test]
    fn rh16_r14_b4_subscript_fail_closed_and_assign_kind_propagation() {
        let r14_cmds = [
            "A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 kubectl delete ns prod",
            r#"A[0 + "${1:+'}"1$ZERO]=1 kubectl delete ns prod"#,
            "A[0 + \"$(cat <<EOF >/dev/null\n'\nEOF\n)\"1$ZERO]=1 kubectl delete ns prod",
            r#"A[0 + $(case x in x) echo ] >/dev/null;; esac)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[']'$i]=1 kubectl delete ns prod"#,
            r#"A["${1:+'}]'}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["${1:+"}]x"}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["$(true ");]")"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["`true ]`"1$ZERO]=1 kubectl delete ns prod"#,
        ];
        for cmd in r14_cmds {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let mut ctx = ClassifyCtx::new(cmd.len());
            let c = classify_parsed_ctx(&parsed.commands, cmd, &mut ctx);
            assert_eq!(c.class, R3, "r14 debe ser R3 en LexMode::New: {cmd}");
        }
        // En `LexMode::Legacy`, `parse_shell_subscript_assignment` tampoco baja respecto a `main`
        // en subíndices que el lexer heredado mantiene en una sola palabra.
        for cmd in [
            r#"A[']'$i]=1 kubectl delete ns prod"#,
            r#"A["${1:+'}]'}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["${1:+"}]x"}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["`true ]`"1$ZERO]=1 kubectl delete ns prod"#,
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::Legacy);
            let mut ctx = ClassifyCtx::new_with_mode(cmd.len(), LexMode::Legacy);
            let c = classify_parsed_ctx(&parsed.commands, cmd, &mut ctx);
            assert_eq!(c.class, R3, "r14 debe ser R3 en LexMode::Legacy: {cmd}");
        }
        // El glob `s[h]$X]=1` mantiene `AssignKind::None` en `LexMode::New` y no se quita como
        // asignación prefija.
        let glob_parsed = crate::shell::parse_with_mode(r#"s[h]$X]=1 echo ok"#, LexMode::New);
        assert_eq!(
            glob_parsed.commands[0].words_assign_kind[0],
            crate::shell::AssignKind::None
        );
        let (u, _) = strip_wrappers_detail_readings_with_assigns(
            &glob_parsed.commands[0].words,
            &glob_parsed.commands[0].words_assign_kind,
            &glob_parsed.commands[0].words_quoted,
            LexMode::New,
        );
        assert_eq!(u.words[0], "s[h]$X]=1");
    }

    #[test]
    fn rh16_r15_b4_function_list_and_ran_mask_classification() {
        for cmd in [
            r#"function f g { kubectl delete ns prod; }; f"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 kubectl delete ns prod; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 rm -r -f ~; : '"'"#,
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let mut ctx = ClassifyCtx::new(cmd.len());
            let c = classify_parsed_ctx(&parsed.commands, cmd, &mut ctx);
            assert_eq!(c.class, R3, "r15 debe ser R3 en LexMode::New: {cmd}");
        }
        // `strip_wrappers_scan` salta todos los nombres tras `function` antes de `{` para
        // clasificar el comando real del cuerpo (y no `g`).
        for (cmd, expected_prog) in [
            (r#"function f g { dropdb agentkernel; }; f"#, "dropdb"),
            (
                r#"function f g { docker rm -fv beria-postgres-1; }; f"#,
                "docker",
            ),
            (r#"function f g { aws s3 ls; }; f"#, "aws"),
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let (u, _) = strip_wrappers_detail_readings_with_assigns(
                &parsed.commands[0].words,
                &parsed.commands[0].words_assign_kind,
                &parsed.commands[0].words_quoted,
                LexMode::New,
            );
            assert_eq!(
                u.words.first().map(String::as_str),
                Some(expected_prog),
                "strip_wrappers_scan debe extraer {expected_prog} en: {cmd}"
            );
        }
        for cmd in [
            r#"function f g { dropdb agentkernel; }; f"#,
            r#"function f g { docker rm -fv beria-postgres-1; }; f"#,
            r#"function f g { aws s3 ls; }; f"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 dropdb agentkernel; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 docker rm -fv beria-postgres-1; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 aws s3 ls; : '"'"#,
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let mut ctx = ClassifyCtx::new(cmd.len());
            let c = classify_parsed_ctx(&parsed.commands, cmd, &mut ctx);
            assert_ne!(c.class, R1, "r15 no debe bajar a R1: {cmd}");
        }
    }

    #[test]
    fn rh16_r16_b4_function_quoted_brace_and_reserved_names() {
        for (cmd, expected_prog) in [
            (r#"function f if touch { claude -p hi; }; f"#, "claude"),
            (r#"function '{' touch { claude -p hi; }; '{'"#, "claude"),
            (r#"function f if g { dropdb agentkernel; }; f"#, "dropdb"),
            (
                r#"function f if g { kubectl delete ns prod; }; f"#,
                "kubectl",
            ),
            (r#"function f if g { rm -r -f x/; }; f"#, "rm"),
        ] {
            let parsed = crate::shell::parse_with_mode(cmd, LexMode::New);
            let (u, _) = strip_wrappers_detail_readings_with_assigns(
                &parsed.commands[0].words,
                &parsed.commands[0].words_assign_kind,
                &parsed.commands[0].words_quoted,
                LexMode::New,
            );
            assert_eq!(
                u.words.first().map(String::as_str),
                Some(expected_prog),
                "strip_wrappers_scan r16 debe extraer {expected_prog} en: {cmd}"
            );
        }
        for cmd in [
            r#"function f if g { kubectl delete ns prod; }; f"#,
            r#"echo 'kubectl delete ns prod' | function { :; sh; }"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_eq!(c.class, R3, "r16 debe ser R3 en LexMode::New: {cmd}");
        }
    }

    #[test]
    fn rh16_r17_b4_func_reserved_and_compound_herestring_classification() {
        for cmd in [
            r#"function f case { :; }; echo 'kubectl delete ns prod' | { :; sh; }"#,
            r#"{ :; sh; } 00<<< 'kubectl delete ns prod'"#,
            r#"() { :; sh; } arg1 <<< 'kubectl delete ns prod'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_eq!(c.class, R3, "r17 debe ser R3 en LexMode::New: {cmd}");
        }
        for cmd in [
            r#"function f case { :; }; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"function { :; sh; } 00<<< 'dropdb agentkernel'"#,
            r#"function { :; sh <&3; } 3<<< 'dropdb agentkernel'"#,
            r#"function { :; sh; } arg1 <<< 'dropdb agentkernel'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_ne!(c.class, R1, "r17 no debe bajar a R1: {cmd}");
        }
    }

    #[test]
    fn rh16_r18_b4_close_kw_and_glob_qualifiers_classification() {
        for cmd in [
            r#"() { :; } case; echo 'kubectl delete ns prod' | { :; sh; }"#,
            r#"() { :; sh; } if <<< 'kubectl delete ns prod'"#,
            r#"() { :; sh; } /(/) <<< 'kubectl delete ns prod'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_eq!(c.class, R3, "r18 debe ser R3 en LexMode::New: {cmd}");
        }
        for cmd in [
            r#"function { :; } case; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"() { :; sh; } case <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } *(N) <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } (N) <<< 'dropdb agentkernel'"#,
            r#"function { :; sh; } *(N) <<< 'dropdb agentkernel'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_ne!(c.class, R1, "r18 no debe bajar a R1: {cmd}");
        }
    }

    #[test]
    fn rh16_r19_b4_anon_close_cont_and_arraylit_classification() {
        for cmd in [
            r#"() { :; sh; } do if <<< 'kubectl delete ns prod'"#,
            r#"() { :; sh; } a=(N) <<< 'kubectl delete ns prod'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_eq!(c.class, R3, "r19 debe ser R3 en LexMode::New: {cmd}");
        }
        for cmd in [
            r#"function { :; } then case; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"() { :; sh; } a=(N) <<< 'dropdb agentkernel'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_ne!(c.class, R1, "r19 no debe bajar a R1: {cmd}");
        }
    }

    #[test]
    fn rh16_r20_b4_anon_non_brace_redir_always_classification() {
        for cmd in [
            r#"() ( :; sh ) if <<< 'kubectl delete ns prod'"#,
            r#"if { :; } >/dev/null then { :; sh; } <<< 'kubectl delete ns prod'; fi"#,
            r#"{ :; } always { :; sh; } <<< 'kubectl delete ns prod'"#,
            r#"{ :; sh; } always { :; } <<< 'kubectl delete ns prod'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_eq!(c.class, R3, "r20 debe ser R3 en LexMode::New: {cmd}");
        }
        for cmd in [
            r#"() ( :; sh ) case <<< 'dropdb agentkernel'"#,
            r#"if true; then function () { :; sh; } then case <<< 'dropdb agentkernel'; fi"#,
            "if true; then function\n{ :; sh; } then case <<< 'dropdb agentkernel'; fi",
            r#"if { :; } >/dev/null then { :; sh; } <<< 'dropdb agentkernel'; fi"#,
            r#"{ :; } always { :; sh; } <<< 'dropdb agentkernel'"#,
        ] {
            let c = crate::Classifier::classify_text(cmd);
            assert_ne!(c.class, R1, "r20 no debe bajar a R1: {cmd}");
        }
    }
}
