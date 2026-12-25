//! Riesgo de las herramientas de archivo de Claude Code por su ruta (QA de E6-S2, D1/D2).
//! Ante la duda, hacia arriba: lo que no se puede probar dentro del workspace es R2 y las rutas
//! de credenciales son R3 `secrets`, para leer y para escribir.

use ak_domain::RiskClass;

use crate::{Classification, RiskReason};

/// Nombre canónico de las tools conocidas, sin distinguir mayúsculas (D4).
pub fn canonical_tool(tool: &str) -> String {
    const KNOWN: [&str; 9] = [
        "Bash",
        "Read",
        "Glob",
        "Grep",
        "LS",
        "Edit",
        "MultiEdit",
        "Write",
        "NotebookEdit",
    ];
    let tool = tool.trim();
    KNOWN
        .iter()
        .find(|k| k.eq_ignore_ascii_case(tool))
        .map_or_else(|| tool.to_owned(), |k| (*k).to_owned())
}

/// Entorno normalizado contra una lista cerrada; lo desconocido es `prod` (D3).
pub fn canonical_env(env: &str) -> &'static str {
    match env.trim().to_ascii_lowercase().as_str() {
        "dev" => "dev",
        "staging" => "staging",
        _ => "prod",
    }
}

/// Ruta resuelta lexicamente contra `cwd`, si queda dentro de él y la parte relativa al cwd
/// (la ruta completa si está fuera). Sin `cwd`, una ruta absoluta o con `~` está fuera.
fn resolve(path: &str, cwd: Option<&str>) -> (String, bool, String) {
    let path = path.trim();
    if path.starts_with('~') {
        let lower = path.to_ascii_lowercase();
        return (lower.clone(), false, lower);
    }
    let cwd_real = cwd
        .map(|c| c.trim_end_matches('/'))
        .filter(|c| c.starts_with('/'))
        .map(|c| match std::fs::canonicalize(c) {
            Ok(p) => p.to_string_lossy().trim_end_matches('/').to_owned(),
            Err(_) => c.to_owned(),
        });
    let cwd = cwd_real.as_deref();
    let joined = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", cwd.unwrap_or(""))
    };
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped = false;
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => escaped |= parts.pop().is_none(),
            p => parts.push(p),
        }
    }
    let lexical = format!("/{}", parts.join("/"));
    // R1 de la re-QA: un symlink puede apuntar fuera del cwd o a `.git/hooks`. Se clasifica la
    // ruta real; si existe pero no se puede resolver (symlink roto, sin permiso), está fuera.
    let full = if cwd.is_some() || path.starts_with('/') {
        match real_path(&lexical) {
            Some(Ok(real)) => real,
            Some(Err(())) => {
                escaped = true;
                lexical
            }
            None => lexical,
        }
    } else {
        lexical
    };
    let inside = !escaped
        && match cwd {
            Some(c) => full == c || full.starts_with(&format!("{c}/")),
            None => !path.starts_with('/') && !path.split('/').any(|p| p == ".."),
        };
    let rel = match cwd {
        Some(c) if inside => full[c.len()..].to_owned(),
        _ => full.clone(),
    };
    (full.to_ascii_lowercase(), inside, rel.to_ascii_lowercase())
}

/// `realpath` del archivo, o de su directorio padre más el nombre si el archivo no existe.
/// `None` si no existe ninguno de los dos (no hay symlink que seguir).
fn real_path(path: &str) -> Option<Result<String, ()>> {
    let path = std::path::Path::new(path);
    let text = |p: std::path::PathBuf| p.to_string_lossy().into_owned();
    if path.symlink_metadata().is_ok() {
        return Some(std::fs::canonicalize(path).map(text).map_err(|_| ()));
    }
    let parent = path.parent()?;
    let name = path.file_name()?;
    parent.symlink_metadata().ok()?;
    Some(
        std::fs::canonicalize(parent)
            .map(|p| text(p.join(name)))
            .map_err(|_| ()),
    )
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|p| !p.is_empty()).collect()
}

fn is_secret_path(path: &str) -> bool {
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    const DIRS: [&str; 6] = [".ssh", ".aws", ".kube", ".gnupg", ".azure", ".docker"];
    if parts.first() == Some(&"proc") && matches!(name, "environ" | "cmdline" | "mem") {
        return true;
    }
    const NAMES: [&str; 10] = [
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        ".git-credentials",
        "credentials",
        "shadow",
        "gshadow",
        "sudoers",
    ];
    const EXTS: [&str; 6] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];
    parts
        .iter()
        .any(|p| DIRS.contains(p) || p.starts_with("gcloud"))
        || NAMES.contains(&name)
        || name.starts_with(".env.")
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
        || EXTS.iter().any(|e| name.ends_with(e))
}

fn is_ci_or_hook(path: &str) -> bool {
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    parts.windows(2).any(|w| {
        matches!(
            w,
            [".github", "workflows"] | [".git", "hooks"] | [".git", "config"]
        )
    }) || parts.contains(&".githooks")
        || parts.contains(&".circleci")
        || name == ".gitlab-ci.yml"
        || name == "jenkinsfile"
}

fn is_sensitive_for_write(path: &str) -> bool {
    const DIRS: [&str; 5] = [".git", ".github", ".claude", "policies", ".config"];
    const RC: [&str; 9] = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".inputrc",
    ];
    let parts = components(path);
    let name = parts.last().copied().unwrap_or("");
    parts.first() == Some(&"etc") || parts.iter().any(|p| DIRS.contains(p)) || RC.contains(&name)
}

const CREDENTIAL_PATTERNS: [&str; 13] = [
    "begin rsa",
    "begin openssh",
    "begin ec",
    "ghp_",
    "akia",
    "asia",
    "private key",
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
];

/// Lectura (`Read`, `Glob`, `Grep`, `LS`). `targets` son las rutas o patrones que se van a mirar.
pub fn classify_read(
    targets: &[&str],
    grep_pattern: Option<&str>,
    cwd: Option<&str>,
) -> Classification {
    let mut outside = false;
    for target in targets {
        let (path, inside, rel) = resolve(target, cwd);
        if is_secret_path(if inside { &rel } else { &path })
            || is_secret_path(&target.to_ascii_lowercase())
        {
            return Classification::new(RiskClass::R3, RiskReason::Secrets, *target);
        }
        outside |= !inside;
    }
    if let Some(pattern) = grep_pattern {
        let pattern = pattern.to_ascii_lowercase();
        if outside && CREDENTIAL_PATTERNS.iter().any(|c| pattern.contains(c)) {
            return Classification::new(RiskClass::R3, RiskReason::Secrets, pattern);
        }
    }
    Classification::new(RiskClass::R0, RiskReason::ReadOnly, targets.join(" "))
}

/// Escritura (`Edit`, `MultiEdit`, `Write`, `NotebookEdit`) en `path`.
pub fn classify_write(tool: &str, path: Option<&str>, cwd: Option<&str>) -> Classification {
    let Some(raw) = path.filter(|p| !p.trim().is_empty()) else {
        return Classification::unknown(tool);
    };
    let (path, inside, rel) = resolve(raw, cwd);
    if is_secret_path(&rel) || is_secret_path(&path) && !inside || is_ci_or_hook(&rel) {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    if !inside || is_sensitive_for_write(&rel) {
        return Classification::unknown(raw);
    }
    Classification::new(RiskClass::R1, RiskReason::Reversible, raw)
}

/// Estado de directorio acumulado por nivel de evaluación del clasificador de comandos (T-22c-2b-3b-1).
/// Independiente del orden dentro de un nivel y heredado hacia niveles anidados (`sh -c`, `eval`, …).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct DirState {
    /// El nivel contiene `cd`, `pushd`, `popd`, `eval`, `source` o `.`: un destino relativo no se
    /// puede probar dentro de `cwd`.
    pub(crate) left_cwd: bool,
    /// Algún `cd`/`pushd` del nivel entra en un directorio de credenciales (`is_secret_path`).
    pub(crate) secret_dir: bool,
    /// Algún `cd`/`pushd` del nivel entra en `.git`, `.github`, sus hooks/workflows o `/dev`.
    pub(crate) hook_dir: bool,
}

impl DirState {
    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            left_cwd: self.left_cwd || other.left_cwd,
            secret_dir: self.secret_dir || other.secret_dir,
            hook_dir: self.hook_dir || other.hook_dir,
        }
    }

    /// Índice compacto en `0..8` para indexar cachés sin alocar claves.
    pub(crate) const fn index(self) -> usize {
        (self.left_cwd as usize)
            | ((self.secret_dir as usize) << 1)
            | ((self.hook_dir as usize) << 2)
    }
}

struct LexicalPath {
    full: String,
    inside: bool,
    rel: String,
    is_abs: bool,
    is_rel_input: bool,
}

fn normalize_absolute_parts(joined: &str) -> (String, bool) {
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped = false;
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => escaped |= parts.pop().is_none(),
            p => parts.push(p),
        }
    }
    (format!("/{}", parts.join("/")), escaped)
}

/// Resolución estrictamente léxica (sin IO ni syscalls) para destinos de redirección de `Bash`.
/// Comparte las tablas con [`classify_write`] y [`classify_read`].
fn resolve_lexical(path: &str, cwd: Option<&str>) -> LexicalPath {
    let path = path.trim();
    if path.starts_with('~') {
        let (prefix, rest) = match path.find('/') {
            Some(i) => (&path[..i], &path[i + 1..]),
            None => (path, ""),
        };
        let mut parts: Vec<&str> = Vec::new();
        for part in rest.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                p => parts.push(p),
            }
        }
        let norm = if parts.is_empty() {
            prefix.to_ascii_lowercase()
        } else {
            format!(
                "{}/{}",
                prefix.to_ascii_lowercase(),
                parts.join("/").to_ascii_lowercase()
            )
        };
        return LexicalPath {
            full: norm.clone(),
            inside: false,
            rel: norm,
            is_abs: false,
            is_rel_input: false,
        };
    }
    let cwd_norm: Option<String> = cwd
        .map(|c| c.trim().trim_end_matches('/'))
        .filter(|c| c.starts_with('/'))
        .map(|c| normalize_absolute_parts(c).0);
    let input_abs = path.starts_with('/');
    let is_abs = input_abs || cwd_norm.is_some();
    let joined = if input_abs {
        path.to_owned()
    } else {
        match cwd_norm.as_deref() {
            Some("/") => format!("/{path}"),
            Some(c) => format!("{c}/{path}"),
            None => format!("/{path}"),
        }
    };
    let (full, escaped) = normalize_absolute_parts(&joined);
    let inside = !escaped
        && match cwd_norm.as_deref() {
            Some("/") => true,
            Some(c) => full == c || full.starts_with(&format!("{c}/")),
            None => !input_abs && !path.split('/').any(|p| p == ".."),
        };
    let rel = match cwd_norm.as_deref() {
        Some("/") if inside => full.clone(),
        Some(c) if inside => full[c.len()..].to_owned(),
        _ => full.clone(),
    };
    LexicalPath {
        full: full.to_ascii_lowercase(),
        inside,
        rel: rel.to_ascii_lowercase(),
        is_abs,
        is_rel_input: !input_abs,
    }
}

/// Verdadero si el destino tiene una expansión del shell (`$`, `` ` ``, `*`, `?`, `[`, `{`, `}` o
/// `~usuario`). Impone piso `R2 unknown`, nunca techo sobre las reglas R3.
fn has_target_expansion(raw: &str) -> bool {
    let raw = raw.trim();
    if let Some(after_tilde) = raw.strip_prefix('~')
        && !after_tilde.is_empty()
        && !after_tilde.starts_with('/')
    {
        return true;
    }
    raw.bytes()
        .any(|b| matches!(b, b'$' | b'`' | b'*' | b'?' | b'[' | b'{' | b'}'))
}

/// Piso de riesgo léxico para una redirección de escritura (`>`, `>>`, `>|`, `&>`, `&>>`, `<>`,
/// `>&destino` no duplicación de descriptor). Devuelve `None` solo para sumideros exentos.
pub(crate) fn classify_redirect_write(
    target: &str,
    cwd: Option<&str>,
    dir_state: DirState,
) -> Option<Classification> {
    let raw = target.trim();
    if raw.is_empty() {
        return Some(Classification::unknown(">"));
    }
    let has_exp = has_target_expansion(raw);
    let lex = resolve_lexical(raw, cwd);

    // 1. Sumideros exentos: coincidencia exacta en minúsculas, sin expansión ni `cd` sobre relativo.
    if lex.is_abs
        && !has_exp
        && !(lex.is_rel_input && dir_state.left_cwd)
        && matches!(
            lex.full.as_str(),
            "/dev/null" | "/dev/tty" | "/dev/stdout" | "/dev/stderr" | "/dev/fd/1" | "/dev/fd/2"
        )
    {
        return None;
    }

    // Reglas R3: se evalúan siempre sobre el texto literal aunque haya expansión.
    if is_secret_path(&lex.rel)
        || (is_secret_path(&lex.full) && !lex.inside)
        || is_ci_or_hook(&lex.rel)
    {
        return Some(Classification::new(RiskClass::R3, RiskReason::Secrets, raw));
    }
    if lex.is_rel_input && (dir_state.secret_dir || dir_state.hook_dir) {
        return Some(Classification::new(RiskClass::R3, RiskReason::Secrets, raw));
    }

    // 2. Otros descriptores (`/dev/fd/<n>`, `/proc/<algo>/fd/<algo>`) y 3. resto de `/dev/…`.
    let full_parts = components(&lex.full);
    let is_other_fd = lex.is_abs
        && ((full_parts.len() >= 3 && full_parts[0] == "dev" && full_parts[1] == "fd")
            || (full_parts.len() >= 4 && full_parts[0] == "proc" && full_parts[2] == "fd"));
    if lex.is_abs && !is_other_fd && full_parts.len() >= 2 && full_parts[0] == "dev" {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::DataDestruction,
            raw,
        ));
    }

    if is_other_fd
        || has_exp
        || (lex.is_rel_input && dir_state.left_cwd)
        || !lex.inside
        || is_sensitive_for_write(&lex.rel)
    {
        return Some(Classification::unknown(raw));
    }

    Some(Classification::new(
        RiskClass::R1,
        RiskReason::Reversible,
        raw,
    ))
}

/// Piso de riesgo léxico para una redirección de lectura (`<` y lado lectura de `<>`).
/// Solo sube a `R3 secrets` en rutas de credenciales o bajo `dir_state.secret_dir`.
pub(crate) fn classify_redirect_read(
    target: &str,
    cwd: Option<&str>,
    dir_state: DirState,
) -> Option<Classification> {
    let raw = target.trim();
    if raw.is_empty() {
        return None;
    }
    let lex = resolve_lexical(raw, cwd);
    if is_secret_path(&lex.rel)
        || (is_secret_path(&lex.full) && !lex.inside)
        || (lex.is_rel_input && dir_state.secret_dir)
    {
        return Some(Classification::new(RiskClass::R3, RiskReason::Secrets, raw));
    }
    None
}

/// Efecto sobre [`DirState`] de un `cd`/`pushd` hacia `target`.
pub(crate) fn classify_dir_change(target: &str, cwd: Option<&str>) -> DirState {
    let raw = target.trim();
    if raw.is_empty() || raw == "-" {
        return DirState {
            left_cwd: true,
            secret_dir: false,
            hook_dir: false,
        };
    }
    let lex = resolve_lexical(raw, cwd);
    let secret_dir = is_secret_path(&lex.rel) || (is_secret_path(&lex.full) && !lex.inside);
    let rel_parts = components(&lex.rel);
    let full_parts = components(&lex.full);
    let hook_dir = is_ci_or_hook(&lex.rel)
        || rel_parts.contains(&".git")
        || rel_parts.contains(&".github")
        || (lex.is_abs && full_parts.first() == Some(&"dev"));
    DirState {
        left_cwd: true,
        secret_dir,
        hook_dir,
    }
}
