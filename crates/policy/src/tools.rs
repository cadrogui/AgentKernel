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

/// En macOS `/etc`, `/var` y `/tmp` son `/private/etc`, `/private/var` y `/private/tmp`
/// (también aceptamos `/private/lib` y `/private/usr` para equivalencia de rutas de sistema).
fn strip_macos_private<'a>(parts: &'a [&'a str]) -> &'a [&'a str] {
    match parts {
        ["private", "etc" | "var" | "tmp" | "lib" | "usr", ..] => &parts[1..],
        _ => parts,
    }
}

fn is_etc_cron_file(name: &str) -> bool {
    matches!(name, "crontab" | "cron.allow" | "cron.deny" | "anacrontab")
        || name.starts_with("cron.")
}

fn is_etc_cron_dir(dir: &str) -> bool {
    dir.starts_with("cron.")
}

fn is_home_like_abs(parts: &[&str]) -> bool {
    let p = strip_macos_private(parts);
    matches!(
        p,
        ["root", ..] | ["var", "root", ..] | ["home", _, ..] | ["users", _, ..]
    )
}

/// Prefijos de hojas de dispositivo indexadas por dígito en `/dev/` bajo incertidumbre (D2b / E1).
const DEV_INDEXED_PREFIXES: [&str; 23] = [
    "mtdblock", "ubiblock", "watchdog", "mmcblk", "bcache", "rdisk", "nvme", "disk", "loop",
    "zram", "pmem", "drbd", "dm-", "ram", "nbd", "mtd", "ubi", "rbd", "nst", "md", "zd", "sg",
    "st",
];

fn is_dev_sink_parts(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["dev", "null" | "tty" | "stdout" | "stderr"] | ["dev", "fd", "1" | "2"]
    )
}

/// Evalúa si lo que sigue a `dev/` (`first` y opcionalmente `second`) tiene forma de dispositivo
/// destructivo bajo incertidumbre (D2b / E1). Distingue subdirectorios de dispositivos (`second`
/// presente) de hojas exactas, discos por letras (`sd|hd|vd|xvd` + 1–2 letras + dígitos) y hojas
/// indexadas por dígito, evitando falsos positivos sobre `dev/src/…`, `dev/sdk/…`, `dev/md/README.md`,
/// `dev/disk/notas.txt`, `dev/memory.log`, `dev/ports.json` o nodos no destructivos.
fn is_uncertain_dev_device(first: &str, second: Option<&str>) -> bool {
    if let Some(next) = second {
        return match first {
            "mapper" | "block" | "bsg" | "zvol" | "rbd" => true,
            "disk" => {
                next.starts_with("by-") || next.as_bytes().first().is_some_and(u8::is_ascii_digit)
            }
            "md" => {
                next.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    || next
                        .strip_prefix("md")
                        .and_then(|r| r.as_bytes().first())
                        .is_some_and(u8::is_ascii_digit)
            }
            _ => false,
        };
    }

    if matches!(
        first,
        "mem" | "kmem" | "port" | "nvram" | "watchdog" | "loop-control" | "zfs"
    ) {
        return true;
    }

    for prefix in ["xvd", "sd", "hd", "vd"] {
        if let Some(rest) = first.strip_prefix(prefix) {
            let b = rest.as_bytes();
            let letters = b.iter().take_while(|c| c.is_ascii_lowercase()).count();
            if (1..=2).contains(&letters) && b[letters..].iter().all(u8::is_ascii_digit) {
                return true;
            }
        }
    }

    for prefix in DEV_INDEXED_PREFIXES {
        if let Some(rest) = first.strip_prefix(prefix) {
            let after_sep = rest
                .strip_prefix("_d")
                .or_else(|| rest.strip_prefix('_'))
                .unwrap_or(rest);
            let b = after_sep.as_bytes();
            if b.first().is_some_and(u8::is_ascii_digit)
                && b[1..]
                    .iter()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'n' | b'p' | b's' | b'_'))
            {
                return true;
            }
        }
    }

    false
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

/// Alcance del predicado de credenciales en `argv` (T-22c-2b-3b-3a ronda 2, P2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgvSecretScope {
    /// Primera mitad del Nivel A: solo almacenes dedicados (`.ssh`, `.aws`, `.kube`, `.gnupg`,
    /// `.azure`, `.config/gcloud`, `gcloud/<cred>`, `.docker/config.json`, `/proc/*/{environ,cmdline,mem}`,
    /// `etc/{shadow,gshadow,sudoers}`). Usado en `aws`, `gh`, `gcloud`, `az` y `kubectl`/`oc`
    /// fuera de sus opciones/subcomandos de archivo local.
    StoreOnly,
    /// Nivel A completo: almacenes dedicados, o ruta con prefijo (`/`, `~`, `./`, `../`, `$…/`)
    /// hacia un nombre o extensión de credencial.
    LevelA,
    /// Nivel B: Nivel A completo más nombres/extensiones relativas sueltas, `credentials` con
    /// prefijo (`/`, `~`, `../`, `$…/`), `shadow`/`gshadow`/`sudoers` si `etc_dir` está activo, y
    /// cualquier operando relativo no-opción si hay directorio de credenciales activo.
    LevelB,
}

const ENV_TEMPLATES_ARGV: [&str; 6] = [
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.test",
    ".env.ci",
];

fn is_excluded_argv_name(name_lower: &str) -> bool {
    !name_lower.is_empty()
        && (name_lower.ends_with(".pub")
            || name_lower.starts_with("known_hosts")
            || ENV_TEMPLATES_ARGV.contains(&name_lower))
}

fn is_excluded_argv_candidate(candidate: &str) -> bool {
    let last = candidate
        .rsplit('/')
        .find(|s| !s.is_empty() && *s != ".")
        .unwrap_or("");
    let lower = last.to_ascii_lowercase();
    is_excluded_argv_name(&lower)
}

/// Variante angosta de [`is_secret_path`] para palabras de `argv` en `Bash` (T-22c-2b-3b-3a ronda 2).
/// No toca `classify_read`/`classify_write`:
/// - Excluye `*.pub`, `known_hosts*`, las plantillas `.env.{example,sample,template,dist,test,ci}`,
///   `.npmrc` sin prefijo `/` ni `~`, y `/etc/ssl/` salvo `/etc/ssl/private`.
/// - Primera mitad del Nivel A (`StoreOnly` / `LevelA` / `LevelB`): almacenes dedicados.
/// - Segunda mitad del Nivel A (`LevelA`): prefijo `/`, `~`, `./`, `../` o `$…/` + nombre o extensión.
/// - Nivel B (`LevelB`): también nombres/extensiones relativos sueltos, `credentials` con prefijo
///   `/`, `~`, `../` o `$…/`, y `shadow`/`gshadow`/`sudoers` si `etc_dir` está activo.
fn is_secret_path_argv(
    path: &str,
    raw_cand: &str,
    scope: ArgvSecretScope,
    etc_dir: bool,
    ignore_ext: bool,
) -> bool {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let name = parts.last().copied().unwrap_or("");
    if is_excluded_argv_name(name) {
        return false;
    }
    let stripped = strip_macos_private(&parts);
    if stripped.len() >= 2
        && stripped[0] == "etc"
        && stripped[1] == "ssl"
        && stripped.get(2) != Some(&"private")
    {
        return false;
    }

    const STORE_DIRS: [&str; 5] = [".ssh", ".aws", ".kube", ".gnupg", ".azure"];
    if parts.first() == Some(&"proc") && matches!(name, "environ" | "cmdline" | "mem") {
        return true;
    }
    let store_window_hit = parts.windows(2).any(|w| {
        matches!(
            w,
            [".config", "gcloud"]
                | [
                    "gcloud",
                    "credentials.db"
                        | "access_tokens.db"
                        | "application_default_credentials.json"
                        | "legacy_credentials"
                        | "configurations"
                ]
                | [".docker", "config.json"]
                | ["etc", "shadow" | "gshadow" | "sudoers"]
        )
    });
    if parts.iter().any(|p| STORE_DIRS.contains(p)) || store_window_hit {
        return true;
    }
    if scope == ArgvSecretScope::StoreOnly {
        return false;
    }

    let has_root_or_tilde = raw_cand.starts_with('/') || raw_cand.starts_with('~');
    let has_non_dot_prefix = has_root_or_tilde
        || raw_cand.starts_with("../")
        || (raw_cand.starts_with('$') && raw_cand.contains('/'));
    let has_slash_prefix = has_non_dot_prefix || raw_cand.starts_with("./");

    if name == ".npmrc" {
        return has_root_or_tilde;
    }

    const DOTFILE_NAMES: [&str; 5] = [".env", ".netrc", ".pypirc", ".pgpass", ".git-credentials"];
    const EXTS: [&str; 6] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];
    let is_cred_name_or_ext = DOTFILE_NAMES.contains(&name)
        || name.starts_with(".env.")
        || name.starts_with("id_rsa")
        || name.starts_with("id_ed25519")
        || name.starts_with("id_ecdsa")
        || (!ignore_ext && EXTS.iter().any(|e| name.ends_with(e)));

    match scope {
        ArgvSecretScope::StoreOnly => false,
        ArgvSecretScope::LevelA => has_slash_prefix && is_cred_name_or_ext,
        ArgvSecretScope::LevelB => {
            is_cred_name_or_ext
                || (name == "credentials" && has_non_dot_prefix)
                || (etc_dir && matches!(name, "shadow" | "gshadow" | "sudoers"))
        }
    }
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

/// Rutas del sistema donde escribir escala privilegios o instala ejecución diferida (T-22c-2b-3b-2 B, D3).
/// Solo aplica a escritura (nunca a lectura) y sobre rutas ancladas en `/` (con o sin `/private` de macOS).
fn is_system_write_r3_parts(parts: &[&str]) -> bool {
    let p = strip_macos_private(parts);
    match p {
        ["etc", name] => {
            matches!(
                *name,
                "passwd"
                    | "master.passwd"
                    | "group"
                    | "doas.conf"
                    | "ld.so.preload"
                    | "profile"
                    | "bash.bashrc"
                    | "bashrc"
                    | "zshenv"
                    | "zprofile"
                    | "zshrc"
                    | "zlogin"
                    | "zlogout"
                    | "gitconfig"
            ) || is_etc_cron_file(name)
        }
        ["etc", dir, ..] => {
            is_etc_cron_dir(dir)
                || matches!(*dir, "sudoers.d" | "pam.d" | "profile.d" | "zsh")
                || (*dir == "systemd" && p.len() >= 4 && matches!(p[2], "system" | "user"))
        }
        ["var", "spool", "cron" | "at", _, ..]
        | ["var", "at", _, ..]
        | ["var", "cron", "tabs", _, ..]
        | ["lib", "systemd", "system", _, ..]
        | ["usr", "lib", "systemd", "system", _, ..] => true,
        _ => false,
    }
}

fn is_system_write_r3(abs_path: &str) -> bool {
    is_system_write_r3_parts(&components(abs_path))
}

/// Nombres de archivo rc del shell y `.gitconfig` (D3: R3 fuera de `cwd`, bajo home/root, con base
/// incierta o en la raíz de `cwd`; en un subdirectorio de un `cwd` conocido sin `left_cwd` quedan
/// como sensibles `R2`).
const RC_AND_GITCONFIG_NAMES: [&str; 12] = [
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".inputrc",
    ".gitconfig",
];

fn is_rc_or_gitconfig_parts(parts: &[&str]) -> bool {
    let name = parts.last().copied().unwrap_or("");
    RC_AND_GITCONFIG_NAMES.contains(&name)
}

fn is_rc_or_gitconfig(path: &str) -> bool {
    is_rc_or_gitconfig_parts(&components(path))
}

/// `authorized_keys` / `authorized_keys2` por nombre en cualquier directorio (D3 / E2).
fn is_authorized_keys_parts(parts: &[&str]) -> bool {
    matches!(
        parts.last().copied().unwrap_or(""),
        "authorized_keys" | "authorized_keys2"
    )
}

fn is_authorized_keys(path: &str) -> bool {
    is_authorized_keys_parts(&components(path))
}

/// Ventanas de persistencia de usuario (`Library/Launch{Agents,Daemons}/*`,
/// `.config/systemd/user/*`, `.config/git/config`) en cualquier posición de la ruta: se aplican
/// fuera de `cwd`, bajo `~`/home/root o con `left_cwd` (D3 / E2).
fn is_user_persistence_window_parts(parts: &[&str]) -> bool {
    if parts.len() >= 3
        && parts[..parts.len() - 1]
            .windows(2)
            .any(|w| matches!(w, ["library", "launchagents" | "launchdaemons"]))
    {
        return true;
    }
    if parts.len() >= 4
        && parts[..parts.len() - 1]
            .windows(3)
            .any(|w| w == [".config", "systemd", "user"])
    {
        return true;
    }
    if parts.len() >= 3 && parts.windows(3).any(|w| w == [".config", "git", "config"]) {
        return true;
    }
    false
}

fn is_user_persistence_window(path: &str) -> bool {
    is_user_persistence_window_parts(&components(path))
}

/// Mismas ventanas de persistencia de usuario ancladas en la raíz relativa (`HOME == cwd`): se
/// aplican dentro de `cwd` sin `left_cwd` para no bloquear `dotfiles/.config/…` ni
/// `packaging/Library/LaunchAgents/…` (E2).
fn is_user_persistence_anchored_parts(parts: &[&str]) -> bool {
    matches!(
        parts,
        ["library", "launchagents" | "launchdaemons", _, ..]
            | [".config", "systemd", "user", _, ..]
            | [".config", "git", "config", ..]
    )
}

fn is_user_persistence_anchored(path: &str) -> bool {
    is_user_persistence_anchored_parts(&components(path))
}

/// Directorios del sistema donde escribir cualquier archivo es R3 `secrets` (para `cd`).
fn is_write_r3_dir_abs_parts(parts: &[&str]) -> bool {
    let p = strip_macos_private(parts);
    matches!(
        p,
        ["etc", "sudoers.d" | "pam.d" | "profile.d" | "zsh", ..]
            | ["etc", "systemd", "system" | "user", ..]
            | ["var", "spool", "cron" | "at", ..]
            | ["var", "at", ..]
            | ["var", "cron", "tabs", ..]
            | ["lib", "systemd", "system", ..]
            | ["usr", "lib", "systemd", "system", ..]
    ) || (p.len() >= 2 && p[0] == "etc" && is_etc_cron_dir(p[1]))
}

fn is_write_r3_dir_any_parts(parts: &[&str]) -> bool {
    parts
        .windows(2)
        .any(|w| matches!(w, ["library", "launchagents" | "launchdaemons"]))
        || parts
            .windows(3)
            .any(|w| w == [".config", "systemd", "user"])
}

fn is_sensitive_for_write(path: &str) -> bool {
    const DIRS: [&str; 5] = [".git", ".github", ".claude", "policies", ".config"];
    const RC: [&str; 11] = [
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".zlogout",
        ".inputrc",
    ];
    let raw_parts = components(path);
    let parts = strip_macos_private(&raw_parts);
    let name = raw_parts.last().copied().unwrap_or("");
    parts.first() == Some(&"etc")
        || raw_parts.iter().any(|p| DIRS.contains(p))
        || RC.contains(&name)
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
    let is_abs_resolved = cwd.is_some() || raw.trim().starts_with('/');
    let window_unanchored =
        !inside || raw.trim().starts_with('~') || is_home_like_abs(&components(&path));
    let rc_r3_context = window_unanchored || cwd.is_none() || components(&rel).len() <= 1;
    let user_persistence_r3 = if window_unanchored {
        is_user_persistence_window(&rel) || is_user_persistence_window(&path)
    } else {
        is_user_persistence_anchored(&rel)
    };
    if is_secret_path(&rel)
        || is_secret_path(&path) && !inside
        || is_ci_or_hook(&rel)
        || is_authorized_keys(&rel)
        || is_authorized_keys(&path)
        || user_persistence_r3
        || (rc_r3_context && (is_rc_or_gitconfig(&rel) || is_rc_or_gitconfig(&path)))
        || (is_abs_resolved && is_system_write_r3(&path))
    {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    if !inside || is_sensitive_for_write(&rel) {
        return Classification::unknown(raw);
    }
    Classification::new(RiskClass::R1, RiskReason::Reversible, raw)
}

/// Clasificación léxica pura de una ruta relativa de repositorio (sin acceder al filesystem
/// del host: sin `canonicalize` ni `symlink_metadata`; RH-17 r2).
///
/// Falla cerrado a `R3` si la ruta es vacía, absoluta (`/`), empieza con `~`, contiene `\` o
/// NUL, o tiene algún segmento `..`. Preserva `R2` (`RiskReason::Unknown`) para rutas sensibles
/// de escritura sin degradarlas a `R1`.
pub(crate) fn classify_repo_path_lexical(raw: &str) -> Classification {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" | "." => {}
            ".." => return Classification::new(RiskClass::R3, RiskReason::Secrets, raw),
            p => parts.push(p),
        }
    }
    if parts.is_empty() {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    let rel = format!("/{}", parts.join("/")).to_ascii_lowercase();
    let single_segment = parts.len() <= 1;
    if is_secret_path(&rel)
        || is_ci_or_hook(&rel)
        || is_authorized_keys(&rel)
        || is_user_persistence_anchored(&rel)
        || (single_segment && is_rc_or_gitconfig(&rel))
    {
        return Classification::new(RiskClass::R3, RiskReason::Secrets, raw);
    }
    if is_sensitive_for_write(&rel) {
        return Classification::unknown(raw);
    }
    Classification::new(RiskClass::R1, RiskReason::Reversible, raw)
}

/// Cantidad de combinaciones de [`DirState`] para indexar cachés sin alocar claves.
pub(crate) const DIR_STATE_BUCKETS: usize = 64;

/// Estado de directorio acumulado por nivel de evaluación del clasificador de comandos (T-22c-2b-3b-1, D2).
/// Independiente del orden dentro de un nivel y heredado hacia niveles anidados (`sh -c`, `eval`, …).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct DirState {
    /// El nivel contiene `cd`, `pushd`, `popd`, `eval`, `source` o `.`: un destino relativo no se
    /// puede probar dentro de `cwd`.
    pub(crate) left_cwd: bool,
    /// Algún `cd`/`pushd` del nivel entra en un directorio de credenciales (`is_secret_path`),
    /// usado en redirecciones de lectura/escritura.
    pub(crate) secret_dir: bool,
    /// Algún `cd`/`pushd` del nivel entra en un almacén dedicado de credenciales
    /// (`is_secret_store_dir`: `.ssh`, `.aws`, `.kube`, `.gnupg`, `.azure`, `.config/gcloud`),
    /// usado en el Nivel B de `argv` sin generar falsos positivos en subcarpetas del proyecto.
    pub(crate) argv_secret_dir: bool,
    /// Algún `cd`/`pushd` del nivel entra en `.git`, `.github`, sus hooks/workflows o `/dev`.
    pub(crate) hook_dir: bool,
    /// El nivel (o un ancestro) tiene un cambio de directorio que puede dejar en `/` o en una
    /// base desconocida (`cd /`, `cd` con `..` que escapa o expansión, `cd -`, `popd`, `pushd`
    /// sin destino o con `+N`/`-N`, `eval` no literal, `source`/`.`) (D2a).
    pub(crate) can_reach_root: bool,
    /// Algún `cd`/`pushd` del nivel pudo entrar en `/etc` (o `/private/etc`): habilita `shadow`,
    /// `gshadow` y `sudoers` sueltos en el Nivel B (P2.4).
    pub(crate) etc_dir: bool,
}

impl DirState {
    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            left_cwd: self.left_cwd || other.left_cwd,
            secret_dir: self.secret_dir || other.secret_dir,
            argv_secret_dir: self.argv_secret_dir || other.argv_secret_dir,
            hook_dir: self.hook_dir || other.hook_dir,
            can_reach_root: self.can_reach_root || other.can_reach_root,
            etc_dir: self.etc_dir || other.etc_dir,
        }
    }

    /// Índice compacto en `0..64` para indexar cachés sin alocar claves.
    pub(crate) const fn index(self) -> usize {
        (self.left_cwd as usize)
            | ((self.secret_dir as usize) << 1)
            | ((self.hook_dir as usize) << 2)
            | ((self.can_reach_root as usize) << 3)
            | ((self.etc_dir as usize) << 4)
            | ((self.argv_secret_dir as usize) << 5)
    }
}

/// Propiedades precomputadas una vez por `ClassifyCtx` a partir del `cwd` normalizado (P1 y P2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CwdHints {
    /// El `cwd` contiene un metacarácter de expansión (`[`, `]`, `$`, `*`, `?`, `{`, `}`, `` ` ``):
    /// obliga a calcular `collapsed_one`/`collapsed_run` si el destino tiene `..` (P1.2).
    pub(crate) has_exp: bool,
    /// Verdadero si un nombre relativo simple (`is_plain_write_filename`) en este `cwd` no puede
    /// completar ninguna ventana de escritura R3 ni sensible (P1.3).
    pub(crate) plain_write_ok: bool,
    /// El `cwd` ya está dentro de un almacén de credenciales de Nivel A (P2.5).
    pub(crate) secret_dir: bool,
    /// El `cwd` está en `/etc` o `/private/etc` (P2.4).
    pub(crate) etc_dir: bool,
    /// Verdadero si combinar `cwd` con un operando relativo simple puede completar una regla de
    /// [`is_secret_path_argv`] (almacén, ventana `.docker`/`.config`/`gcloud`/`etc`/`proc`, o
    /// último segmento sensible para `.`). Obliga a evitar el atajo sin `resolve_lexical` para que
    /// los caminos rápido y lento coincidan siempre.
    pub(crate) argv_cwd_sensitive: bool,
}

impl Default for CwdHints {
    fn default() -> Self {
        Self {
            has_exp: false,
            plain_write_ok: true,
            secret_dir: false,
            etc_dir: false,
            argv_cwd_sensitive: false,
        }
    }
}

impl CwdHints {
    pub(crate) fn from_cwd(cwd: Option<&str>) -> Self {
        let Some(c) = cwd else {
            return Self::default();
        };
        let has_exp = has_target_expansion(c);
        let lower = c.to_ascii_lowercase();
        let raw_parts = components(&lower);
        let stripped = strip_macos_private(&raw_parts);
        let plain_write_ok = !matches!(
            stripped.first().copied(),
            Some("dev" | "etc" | "var" | "lib" | "usr" | "proc")
        ) && !raw_parts.iter().any(|p| {
            matches!(
                *p,
                ".ssh"
                    | ".aws"
                    | ".kube"
                    | ".gnupg"
                    | ".azure"
                    | ".docker"
                    | ".git"
                    | ".github"
                    | ".githooks"
                    | ".circleci"
                    | ".config"
                    | "library"
            ) || p.starts_with("gcloud")
        });
        let secret_dir = is_secret_store_dir_parts(&raw_parts);
        let etc_dir = stripped.first() == Some(&"etc");
        let argv_cwd_sensitive = secret_dir
            || etc_dir
            || stripped.first() == Some(&"proc")
            || raw_parts
                .iter()
                .any(|p| matches!(*p, ".docker" | ".config" | "gcloud"))
            || raw_parts
                .last()
                .is_some_and(|last| might_be_secret_argv_candidate(last));
        Self {
            has_exp,
            plain_write_ok,
            secret_dir,
            etc_dir,
            argv_cwd_sensitive,
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static TEST_DISABLE_FAST_PATH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn with_fast_path_disabled<R>(f: impl FnOnce() -> R) -> R {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            TEST_DISABLE_FAST_PATH.with(|c| c.set(self.0));
        }
    }
    let prev = TEST_DISABLE_FAST_PATH.with(|c| c.replace(true));
    let _guard = Guard(prev);
    f()
}

#[inline]
fn fast_path_disabled() -> bool {
    #[cfg(test)]
    {
        TEST_DISABLE_FAST_PATH.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TildeKind {
    /// `~` o `~usuario` (directorio home fijo).
    Home,
    /// `~+` (`$PWD`: depende del directorio de trabajo actual).
    Pwd,
    /// `~-` (`$OLDPWD`) o `~[+-]?<dígitos>` (pila de `pushd`): depende del directorio y su base no se conoce.
    DirStack,
}

fn tilde_kind(prefix: &str) -> TildeKind {
    let Some(rest) = prefix.strip_prefix('~') else {
        return TildeKind::Home;
    };
    if rest == "+" {
        return TildeKind::Pwd;
    }
    if rest == "-" {
        return TildeKind::DirStack;
    }
    let digits = rest
        .strip_prefix('+')
        .or_else(|| rest.strip_prefix('-'))
        .unwrap_or(rest);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return TildeKind::DirStack;
    }
    TildeKind::Home
}

struct LexicalPath {
    full: String,
    inside: bool,
    rel: String,
    /// Normalización (c1): `..` colapsa 1-a-1 también segmentos con expansión (en minúsculas).
    /// Solo se calcula cuando hay `..` y expansión (T-22c-2b-3b-3a §6).
    collapsed_one: Option<String>,
    /// Normalización (c2): una racha de `..` sobre un segmento con expansión colapsa ese segmento (en minúsculas).
    /// Solo se calcula cuando hay `..` y expansión (T-22c-2b-3b-3a §6).
    collapsed_run: Option<String>,
    is_abs: bool,
    /// Verdadero para rutas relativas y expansiones de tilde dependientes del directorio (`~+`, `~-`, `~N`).
    is_rel_input: bool,
    /// Ruta normalizada sin base (con `/` inicial) para evaluar reglas ancladas en `/` cuando la base
    /// real puede ser `/` o desconocida (D2a).
    floating_abs: Option<String>,
    /// Verdadero si el destino tiene base intrínsecamente desconocida (`~-`, `~N`) o escapa de su base con `..`.
    escaped_unknown_base: bool,
    /// Verdadero para `~-` y `~N`, cuya base siempre es desconocida incluso sin `can_reach_root`.
    always_floating: bool,
    /// Verdadero si el destino completo (sin `..`) debe evaluarse además como ruta desde `/`.
    eval_full_as_abs_when_floating: bool,
}

impl LexicalPath {
    /// Evalúa `pred` sobre `collapsed_one` y `collapsed_run`; cuando no se calcularon por el
    /// camino rápido, valen la ruta completa `full` (que incluye `cwd`, P1.1).
    fn any_collapsed(&self, mut pred: impl FnMut(&str) -> bool) -> bool {
        match (&self.collapsed_one, &self.collapsed_run) {
            (Some(c1), Some(c2)) => pred(c1) || pred(c2),
            _ => pred(&self.full),
        }
    }
}

pub(crate) fn segment_has_expansion(seg: &str) -> bool {
    seg.bytes()
        .any(|b| matches!(b, b'$' | b'`' | b'*' | b'?' | b'[' | b'{' | b'}'))
}

fn target_escapes_base(target: &str) -> bool {
    if target.starts_with('/') {
        let (full, escaped) = normalize_absolute_parts(target);
        return escaped || full == "/";
    }
    let rest = if target.starts_with('~') {
        match target.find('/') {
            Some(i) => &target[i + 1..],
            None => "",
        }
    } else {
        target
    };
    let mut depth = 0isize;
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

fn normalize_absolute_parts(joined: &str) -> (String, bool) {
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped = false;
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // Un `..` no puede colapsar un segmento con expansión (puede valer varios niveles).
                if parts.last().is_some_and(|last| segment_has_expansion(last)) {
                    escaped = true;
                } else {
                    escaped |= parts.pop().is_none();
                }
            }
            p => parts.push(p),
        }
    }
    (format!("/{}", parts.join("/")), escaped)
}

/// Normalización que sí colapsa expansiones ante `..` (T-22c-2b-3b-2 A1):
/// - `collapse_run_on_exp = false`: cada `..` hace `pop()` de un segmento (cubre `d = 1` y `d < m`).
/// - `collapse_run_on_exp = true`: una racha consecutiva de `..` que topa con un segmento con
///   expansión colapsa solo ese segmento (cubre `d = m`, p. ej. `.git/$(echo a/b)/../../hooks`).
fn normalize_parts_collapsing(joined: &str, collapse_run_on_exp: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut in_exp_dotdot_run = false;
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if collapse_run_on_exp && in_exp_dotdot_run {
                    continue;
                }
                if let Some(last) = parts.pop()
                    && collapse_run_on_exp
                    && segment_has_expansion(last)
                {
                    in_exp_dotdot_run = true;
                }
            }
            p => {
                in_exp_dotdot_run = false;
                parts.push(p);
            }
        }
    }
    format!("/{}", parts.join("/"))
}

#[derive(Default)]
struct PostDotDotHits {
    other_fd: bool,
    dev_r3: bool,
    proc_secret: bool,
    system_write_r3: bool,
    dev_dir: bool,
    write_r3_dir: bool,
}

fn eval_rev_abs(rev: &[&str], hits: &mut PostDotDotHits) {
    let len = rev.len();
    if len == 0 {
        return;
    }
    let at = |k: usize| -> Option<&str> {
        if k < len {
            Some(rev[len - 1 - k])
        } else {
            None
        }
    };
    let p0 = at(0).unwrap_or("");
    let p1 = at(1);
    let p2 = at(2);
    let name = rev[0];

    if p0 == "dev" {
        hits.dev_dir = true;
        // D2c: un sumidero nunca aporta R3.
        let is_sink = (len == 2 && matches!(p1, Some("null" | "tty" | "stdout" | "stderr")))
            || (len == 3 && p1 == Some("fd") && matches!(p2, Some("1" | "2")));
        if !is_sink {
            if len >= 3 && p1 == Some("fd") {
                hits.other_fd = true;
            } else if let Some(first) = p1
                && is_uncertain_dev_device(first, p2)
            {
                // D2b / E1: bajo incertidumbre, `dev/<algo>` cuenta como `/dev/<algo>` solo si
                // tiene forma de dispositivo destructivo.
                hits.dev_r3 = true;
            }
        }
    } else if p0 == "proc" {
        if len >= 4 && p2 == Some("fd") {
            hits.other_fd = true;
        }
        if len >= 2 && matches!(name, "environ" | "cmdline" | "mem") {
            hits.proc_secret = true;
        }
    } else if matches!(p0, "launchagents" | "launchdaemons") {
        // D3: `LaunchAgents/*` y `LaunchDaemons/*` como primer componente de un destino relativo bajo D2a.
        hits.write_r3_dir = true;
        if len >= 2 {
            hits.system_write_r3 = true;
        }
    }

    let off =
        usize::from(p0 == "private" && matches!(p1, Some("etc" | "var" | "tmp" | "lib" | "usr")));
    let eff_len = len.saturating_sub(off);
    if eff_len >= 2 {
        let q0 = at(off).unwrap_or("");
        let q1 = at(off + 1).unwrap_or("");
        let q2 = at(off + 2);
        let q3 = at(off + 3);
        if q0 == "etc" {
            if eff_len == 2 {
                if matches!(
                    q1,
                    "passwd"
                        | "master.passwd"
                        | "group"
                        | "doas.conf"
                        | "ld.so.preload"
                        | "profile"
                        | "bash.bashrc"
                        | "bashrc"
                        | "zshenv"
                        | "zprofile"
                        | "zshrc"
                        | "zlogin"
                        | "zlogout"
                        | "gitconfig"
                ) || is_etc_cron_file(q1)
                {
                    hits.system_write_r3 = true;
                }
            } else if is_etc_cron_dir(q1)
                || matches!(q1, "sudoers.d" | "pam.d" | "profile.d" | "zsh")
                || (q1 == "systemd" && eff_len >= 4 && matches!(q2, Some("system" | "user")))
            {
                hits.system_write_r3 = true;
            }
            if is_etc_cron_dir(q1)
                || matches!(q1, "sudoers.d" | "pam.d" | "profile.d" | "zsh")
                || (q1 == "systemd" && matches!(q2, Some("system" | "user")))
            {
                hits.write_r3_dir = true;
            }
        } else if q0 == "var" {
            if (q1 == "spool" && eff_len >= 4 && matches!(q2, Some("cron" | "at")))
                || (q1 == "at" && eff_len >= 3)
                || (q1 == "cron" && eff_len >= 4 && q2 == Some("tabs"))
            {
                hits.system_write_r3 = true;
            }
            if (q1 == "spool" && matches!(q2, Some("cron" | "at")))
                || q1 == "at"
                || (q1 == "cron" && q2 == Some("tabs"))
            {
                hits.write_r3_dir = true;
            }
        } else if q0 == "lib" && q1 == "systemd" && q2 == Some("system") {
            hits.write_r3_dir = true;
            if eff_len >= 4 {
                hits.system_write_r3 = true;
            }
        } else if q0 == "usr" && q1 == "lib" && q2 == Some("systemd") && q3 == Some("system") {
            hits.write_r3_dir = true;
            if eff_len >= 5 {
                hits.system_write_r3 = true;
            }
        }
    }
}

/// Barrido lineal `O(N)` de derecha a izquierda sobre los cortes posteriores a cada `..`
/// (regla (d) de A1 acotada por D2a): evalúa el sufijo normalizado tras cada `..` como ruta desde `/`
/// solo cuando: (1) hubo una expansión antes de ese `..`, o (2) en destino no absoluto, la
/// profundidad neta hasta ese `..` llega a ser negativa (`< 0`) o `rel_can_reach_root` es verdadero.
/// Si `eval_full_as_abs` es verdadero, también evalúa el texto completo normalizado como ruta desde `/`.
fn scan_post_dotdot_cuts(
    target_lower: &str,
    rel_can_reach_root: bool,
    eval_full_as_abs: bool,
) -> PostDotDotHits {
    let is_abs_target = target_lower.starts_with('/');
    let rest = if target_lower.starts_with('~') {
        match target_lower.find('/') {
            Some(i) => &target_lower[i + 1..],
            None => "",
        }
    } else {
        target_lower
    };
    let segs: Vec<&str> = rest
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let mut hits = PostDotDotHits::default();
    if segs.is_empty() {
        return hits;
    }
    let mut has_exp_before = vec![false; segs.len()];
    let mut net_depth_at = vec![0isize; segs.len()];
    let mut saw_exp = false;
    let mut depth = 0isize;
    for (i, seg) in segs.iter().enumerate() {
        has_exp_before[i] = saw_exp;
        if *seg == ".." {
            depth -= 1;
        } else {
            depth += 1;
            if segment_has_expansion(seg) {
                saw_exp = true;
            }
        }
        net_depth_at[i] = depth;
    }
    let mut suffix_rev: Vec<&str> = Vec::with_capacity(segs.len());
    let mut skip = 0usize;
    for i in (0..segs.len()).rev() {
        let seg = segs[i];
        if seg == ".." {
            if has_exp_before[i] || (!is_abs_target && (net_depth_at[i] < 0 || rel_can_reach_root))
            {
                eval_rev_abs(&suffix_rev, &mut hits);
            }
            skip += 1;
        } else if skip > 0 {
            skip -= 1;
        } else {
            suffix_rev.push(seg);
        }
    }
    if eval_full_as_abs {
        eval_rev_abs(&suffix_rev, &mut hits);
    }
    hits
}

/// Normaliza un `cwd` absoluto una sola vez al crear el contexto (conserva `"/"` intacto).
pub(crate) fn normalize_cwd(cwd: Option<&str>) -> Option<String> {
    let c = cwd?.trim();
    if !c.starts_with('/') {
        return None;
    }
    Some(normalize_absolute_parts(c).0)
}

/// Resolución estrictamente léxica (sin IO ni syscalls) para destinos de redirección de `Bash`.
/// Comparte las tablas con [`classify_write`] y [`classify_read`].
/// `cwd_norm` ya viene normalizado por [`normalize_cwd`]. No aplica `.trim()` sobre `path`:
/// los espacios que llegan desde el lexer venían entre comillas y son parte del nombre.
fn resolve_lexical(
    path: &str,
    cwd_norm: Option<&str>,
    need_floating: bool,
    need_collapsed: bool,
) -> LexicalPath {
    if path.starts_with('~') {
        let (prefix, rest) = match path.find('/') {
            Some(i) => (&path[..i], &path[i + 1..]),
            None => (path, ""),
        };
        let kind = tilde_kind(prefix);
        let mut parts: Vec<&str> = Vec::new();
        let mut escaped_tilde = false;
        for part in rest.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if parts.last().is_some_and(|last| segment_has_expansion(last))
                        || parts.pop().is_none()
                    {
                        escaped_tilde = true;
                    }
                }
                p => parts.push(p),
            }
        }
        let prefix_lower = prefix.to_ascii_lowercase();
        let norm = if parts.is_empty() {
            prefix_lower.clone()
        } else {
            format!("{prefix_lower}/{}", parts.join("/").to_ascii_lowercase())
        };
        let (collapsed_one, collapsed_run) = if need_collapsed {
            let collapsed_one_rest = normalize_parts_collapsing(rest, false).to_ascii_lowercase();
            let collapsed_run_rest = normalize_parts_collapsing(rest, true).to_ascii_lowercase();
            let c1 = if collapsed_one_rest == "/" {
                prefix_lower.clone()
            } else {
                format!("{prefix_lower}{collapsed_one_rest}")
            };
            let c2 = if collapsed_run_rest == "/" {
                prefix_lower
            } else {
                format!("{prefix_lower}{collapsed_run_rest}")
            };
            (Some(c1), Some(c2))
        } else {
            (None, None)
        };
        let is_rel_input = matches!(kind, TildeKind::Pwd | TildeKind::DirStack);
        let always_floating = kind == TildeKind::DirStack;
        let floating_active =
            escaped_tilde || always_floating || (kind == TildeKind::Pwd && need_floating);
        let floating_abs =
            floating_active.then(|| format!("/{}", parts.join("/")).to_ascii_lowercase());
        return LexicalPath {
            full: norm.clone(),
            inside: false,
            rel: norm,
            collapsed_one,
            collapsed_run,
            is_abs: false,
            is_rel_input,
            floating_abs,
            escaped_unknown_base: escaped_tilde || always_floating,
            always_floating,
            eval_full_as_abs_when_floating: always_floating
                || (kind == TildeKind::Pwd && need_floating),
        };
    }
    let input_abs = path.starts_with('/');
    let is_abs = input_abs || cwd_norm.is_some();
    let (full, escaped, collapsed_one, collapsed_run, floating_abs, escaped_unknown_base) =
        if input_abs {
            let (full, escaped) = normalize_absolute_parts(path);
            let (c1, c2) = if need_collapsed {
                (
                    Some(normalize_parts_collapsing(path, false).to_ascii_lowercase()),
                    Some(normalize_parts_collapsing(path, true).to_ascii_lowercase()),
                )
            } else {
                (None, None)
            };
            (full, escaped, c1, c2, None, false)
        } else if let Some(c) = cwd_norm {
            let joined = if c == "/" {
                format!("/{path}")
            } else {
                format!("{c}/{path}")
            };
            let (full, escaped) = normalize_absolute_parts(&joined);
            let (c1, c2) = if need_collapsed {
                (
                    Some(normalize_parts_collapsing(&joined, false).to_ascii_lowercase()),
                    Some(normalize_parts_collapsing(&joined, true).to_ascii_lowercase()),
                )
            } else {
                (None, None)
            };
            let floating = need_floating.then(|| {
                normalize_absolute_parts(&format!("/{path}"))
                    .0
                    .to_ascii_lowercase()
            });
            (full, escaped, c1, c2, floating, false)
        } else {
            let abs_rel = format!("/{path}");
            let (rel_norm, rel_escaped) = normalize_absolute_parts(&abs_rel);
            let (c1, c2) = if need_collapsed {
                (
                    Some(normalize_parts_collapsing(&abs_rel, false).to_ascii_lowercase()),
                    Some(normalize_parts_collapsing(&abs_rel, true).to_ascii_lowercase()),
                )
            } else {
                (None, None)
            };
            let floating = (rel_escaped || need_floating).then(|| rel_norm.to_ascii_lowercase());
            (rel_norm, rel_escaped, c1, c2, floating, rel_escaped)
        };
    let inside = !escaped
        && match cwd_norm {
            Some("/") => true,
            Some(c) => {
                full == c || (full.starts_with(c) && full.as_bytes().get(c.len()) == Some(&b'/'))
            }
            None => !input_abs && !path.split('/').any(|p| p == ".."),
        };
    let rel = match cwd_norm {
        Some("/") if inside => full.clone(),
        Some(c) if inside => full[c.len()..].to_owned(),
        _ => full.clone(),
    };
    LexicalPath {
        full: full.to_ascii_lowercase(),
        inside,
        rel: rel.to_ascii_lowercase(),
        collapsed_one,
        collapsed_run,
        is_abs,
        is_rel_input: !input_abs,
        floating_abs,
        escaped_unknown_base,
        always_floating: false,
        eval_full_as_abs_when_floating: !input_abs && need_floating,
    }
}

fn has_dotdot_segment(path: &str) -> bool {
    path.split('/').any(|p| p == "..")
}

fn is_exact_dev_sink(target: &str) -> bool {
    target.len() <= 11
        && (target.eq_ignore_ascii_case("/dev/null")
            || target.eq_ignore_ascii_case("/dev/tty")
            || target.eq_ignore_ascii_case("/dev/stdout")
            || target.eq_ignore_ascii_case("/dev/stderr")
            || target.eq_ignore_ascii_case("/dev/fd/1")
            || target.eq_ignore_ascii_case("/dev/fd/2"))
}

fn ends_with_secret_ext(seg: &str) -> bool {
    if seg.len() < 4 || !seg.as_bytes().contains(&b'.') {
        return false;
    }
    const EXTS: [&str; 6] = [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"];
    EXTS.iter().any(|ext| {
        seg.len() >= ext.len()
            && seg.is_char_boundary(seg.len() - ext.len())
            && seg[seg.len() - ext.len()..].eq_ignore_ascii_case(ext)
    })
}

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Verdadero si un nombre simple (sin `/`, sin `~`, sin expansión) no puede disparar ninguna regla
/// R3 ni sensible de [`classify_redirect_write`]. Cero asignaciones en heap.
fn is_plain_write_filename(target: &str) -> bool {
    let Some(&first) = target.as_bytes().first() else {
        return false;
    };
    if first == b'.' || ends_with_secret_ext(target) {
        return false;
    }
    match first.to_ascii_lowercase() {
        b'a' => {
            !target.eq_ignore_ascii_case("authorized_keys")
                && !target.eq_ignore_ascii_case("authorized_keys2")
        }
        b'c' => !target.eq_ignore_ascii_case("credentials"),
        b'e' => !target.eq_ignore_ascii_case("etc"),
        b'g' => !starts_with_ascii_ci(target, "gcloud") && !target.eq_ignore_ascii_case("gshadow"),
        b'i' => {
            !starts_with_ascii_ci(target, "id_rsa")
                && !starts_with_ascii_ci(target, "id_ed25519")
                && !starts_with_ascii_ci(target, "id_ecdsa")
        }
        b'j' => !target.eq_ignore_ascii_case("jenkinsfile"),
        b'p' => !target.eq_ignore_ascii_case("policies"),
        b's' => !target.eq_ignore_ascii_case("shadow") && !target.eq_ignore_ascii_case("sudoers"),
        _ => true,
    }
}

/// Prefiltro sin asignaciones para [`classify_argv_secret`] cuando `!dir_state.secret_dir`
/// (T-22c-2b-3b-3a §6). Devuelve `false` solo cuando es imposible que `candidate` coincida con
/// [`is_secret_path_argv`] ni con `scan_post_dotdot_cuts` (p. ej. sin `..`, sin dotfiles ni
/// componentes/extensiones de credenciales).
fn might_be_secret_argv_candidate(candidate: &str) -> bool {
    for seg in candidate.split('/') {
        let Some(&first) = seg.as_bytes().first() else {
            continue;
        };
        if first == b'.' {
            if seg != "." {
                return true;
            }
            continue;
        }
        if ends_with_secret_ext(seg) {
            return true;
        }
        match first.to_ascii_lowercase() {
            b'p' if seg.eq_ignore_ascii_case("proc") => return true,
            b'g' if seg.eq_ignore_ascii_case("gcloud") || seg.eq_ignore_ascii_case("gshadow") => {
                return true;
            }
            b'c' if seg.eq_ignore_ascii_case("credentials") => return true,
            b's' if seg.eq_ignore_ascii_case("shadow") || seg.eq_ignore_ascii_case("sudoers") => {
                return true;
            }
            b'i' if starts_with_ascii_ci(seg, "id_rsa")
                || starts_with_ascii_ci(seg, "id_ed25519")
                || starts_with_ascii_ci(seg, "id_ecdsa") =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Verdadero si el destino tiene una expansión del shell (`$`, `` ` ``, `*`, `?`, `[`, `{`, `}` o
/// `~usuario`). Impone piso `R2 unknown`, nunca techo sobre las reglas R3.
fn has_target_expansion(raw: &str) -> bool {
    if let Some(after_tilde) = raw.strip_prefix('~')
        && !after_tilde.is_empty()
        && !after_tilde.starts_with('/')
    {
        return true;
    }
    segment_has_expansion(raw)
}

/// Evalúa si una ruta absoluta (en minúsculas ASCII) apunta a `/dev/fd/<n>` o `/proc/…/fd/…`
/// (`is_other_fd`) o al resto de `/dev/…` (`is_dev_r3`).
/// - D2c: los sumideros exactos (`/dev/{null,tty,stdout,stderr}`, `/dev/fd/{1,2}`) nunca aportan R3 ni `other_fd`.
/// - D2b: si `uncertain` es verdadero (ruta derivada de colapsar expansión o base incierta),
///   `/dev/<algo>` cuenta como R3 solo si `<algo>` empieza por un prefijo de dispositivo.
fn classify_dev_abs(abs_lower: &str, uncertain: bool) -> (bool, bool) {
    let parts = components(abs_lower);
    if is_dev_sink_parts(&parts) {
        return (false, false);
    }
    let other_fd = (parts.len() >= 3 && parts[0] == "dev" && parts[1] == "fd")
        || (parts.len() >= 4 && parts[0] == "proc" && parts[2] == "fd");
    let dev_r3 = !other_fd
        && parts.len() >= 2
        && parts[0] == "dev"
        && (!uncertain || is_uncertain_dev_device(parts[1], parts.get(2).copied()));
    (other_fd, dev_r3)
}

/// Piso de riesgo léxico para una redirección de escritura (`>`, `>>`, `>|`, `&>`, `&>>`, `<>`,
/// `>&destino` no duplicación de descriptor). Devuelve `None` solo para sumideros exentos.
pub(crate) fn classify_redirect_write(
    target: &str,
    cwd: Option<&str>,
    cwd_hints: CwdHints,
    dir_state: DirState,
) -> Option<Classification> {
    if target.is_empty() {
        return Some(Classification::unknown(">"));
    }
    let slow = fast_path_disabled();
    // Camino rápido 1 (T-22c-2b-3b-3a §6): sumideros exactos vuelven antes de resolver.
    if !slow && target.starts_with('/') && is_exact_dev_sink(target) {
        return None;
    }
    let has_exp = has_target_expansion(target);
    // Camino rápido 2 (T-22c-2b-3b-3a §6 + P1.3): nombre relativo simple sin `/`, `~`, expansión ni
    // `DirState` activo sobre un `cwd` sin componentes en ninguna ventana.
    if !slow
        && !has_exp
        && !target.starts_with('~')
        && !target.contains('/')
        && !dir_state.left_cwd
        && !dir_state.secret_dir
        && !dir_state.hook_dir
        && !dir_state.can_reach_root
        && cwd_hints.plain_write_ok
        && is_plain_write_filename(target)
    {
        return Some(Classification::new(
            RiskClass::R1,
            RiskReason::Reversible,
            target,
        ));
    }
    let has_dd = has_dotdot_segment(target);
    let need_collapsed = slow || (has_dd && (has_exp || cwd_hints.has_exp));
    let lex = resolve_lexical(target, cwd, dir_state.can_reach_root, need_collapsed);
    let raw_lower = target.to_ascii_lowercase();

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

    let rel_can_reach_root = lex.is_rel_input && (dir_state.can_reach_root || lex.always_floating);
    let floating_active = lex.escaped_unknown_base || rel_can_reach_root;
    let cuts = if slow || has_dd || lex.eval_full_as_abs_when_floating {
        scan_post_dotdot_cuts(
            &raw_lower,
            rel_can_reach_root,
            lex.eval_full_as_abs_when_floating,
        )
    } else {
        PostDotDotHits::default()
    };

    let window_unanchored = !lex.inside
        || dir_state.left_cwd
        || raw_lower.starts_with('~')
        || (lex.is_abs && is_home_like_abs(&components(&lex.full)));
    let rc_r3_context = window_unanchored || components(&lex.rel).len() <= 1;

    let user_persistence_r3 = if window_unanchored {
        is_user_persistence_window(&lex.rel)
            || is_user_persistence_window(&lex.full)
            || is_user_persistence_window(&raw_lower)
            || lex.any_collapsed(is_user_persistence_window)
    } else {
        is_user_persistence_anchored(&lex.rel)
    };

    let floating_launch_r3 = floating_active
        && lex.floating_abs.as_deref().is_some_and(|f| {
            let p = components(f);
            p.len() >= 2 && matches!(p[0], "launchagents" | "launchdaemons")
        });

    // Reglas R3 `secrets`: se evalúan sobre la unión de (a) crudo, (b) sin colapsar expansiones,
    // (c1/c2) colapsando expansiones (o `lex.full` cuando no se calcularon, P1.1) y (d) cortes
    // posteriores a `..` / base incierta bajo D2a.
    let secret_or_hook_or_write_r3 = is_secret_path(&lex.rel)
        || (is_secret_path(&lex.full) && !lex.inside)
        || is_secret_path(&raw_lower)
        || lex.any_collapsed(is_secret_path)
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_secret_path))
        || cuts.proc_secret
        || is_ci_or_hook(&lex.rel)
        || is_ci_or_hook(&raw_lower)
        || lex.any_collapsed(is_ci_or_hook)
        || is_authorized_keys(&lex.rel)
        || is_authorized_keys(&lex.full)
        || is_authorized_keys(&raw_lower)
        || lex.any_collapsed(is_authorized_keys)
        || user_persistence_r3
        || (rc_r3_context
            && (is_rc_or_gitconfig(&lex.rel)
                || is_rc_or_gitconfig(&lex.full)
                || is_rc_or_gitconfig(&raw_lower)
                || lex.any_collapsed(is_rc_or_gitconfig)))
        || (lex.is_abs && (is_system_write_r3(&lex.full) || lex.any_collapsed(is_system_write_r3)))
        || (raw_lower.starts_with('/') && is_system_write_r3(&raw_lower))
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_system_write_r3))
        || floating_launch_r3
        || cuts.system_write_r3;

    if secret_or_hook_or_write_r3 {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::Secrets,
            target,
        ));
    }
    if lex.is_rel_input && (dir_state.secret_dir || dir_state.hook_dir) {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::Secrets,
            target,
        ));
    }

    // 2. Otros descriptores (`/dev/fd/<n>`, `/proc/<algo>/fd/<algo>`) y 3. resto de `/dev/…`,
    // evaluados sobre (a), (b), (c1/c2) y (d), aplicando D2b/D2c en rutas inciertas.
    let mut is_other_fd = cuts.other_fd;
    let mut is_dev_r3 = cuts.dev_r3;
    if lex.is_abs {
        let (fd, dev) = classify_dev_abs(&lex.full, false);
        is_other_fd |= fd;
        is_dev_r3 |= dev;
        for cand in [lex.collapsed_one.as_deref(), lex.collapsed_run.as_deref()]
            .into_iter()
            .flatten()
        {
            let (fd, dev) = classify_dev_abs(cand, true);
            is_other_fd |= fd;
            is_dev_r3 |= dev;
        }
    }
    if raw_lower.starts_with('/') {
        let (fd, dev) = classify_dev_abs(&raw_lower, false);
        is_other_fd |= fd;
        is_dev_r3 |= dev;
    }
    if floating_active && let Some(floating) = lex.floating_abs.as_deref() {
        let (fd, dev) = classify_dev_abs(floating, true);
        is_other_fd |= fd;
        is_dev_r3 |= dev;
    }
    if is_dev_r3 {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::DataDestruction,
            target,
        ));
    }

    if is_other_fd
        || has_exp
        || (lex.is_rel_input && dir_state.left_cwd)
        || !lex.inside
        || is_sensitive_for_write(&lex.rel)
    {
        return Some(Classification::unknown(target));
    }

    Some(Classification::new(
        RiskClass::R1,
        RiskReason::Reversible,
        target,
    ))
}

/// Piso de riesgo léxico para una redirección de lectura (`<` y lado lectura de `<>`).
/// Solo sube a `R3 secrets` en rutas de credenciales o bajo `dir_state.secret_dir`.
pub(crate) fn classify_redirect_read(
    target: &str,
    cwd: Option<&str>,
    cwd_hints: CwdHints,
    dir_state: DirState,
) -> Option<Classification> {
    if target.is_empty() {
        return None;
    }
    let slow = fast_path_disabled();
    let has_dd = has_dotdot_segment(target);
    let has_exp = has_target_expansion(target);
    let need_collapsed = slow || (has_dd && (has_exp || cwd_hints.has_exp));
    let lex = resolve_lexical(target, cwd, dir_state.can_reach_root, need_collapsed);
    let raw_lower = target.to_ascii_lowercase();
    let rel_can_reach_root = lex.is_rel_input && (dir_state.can_reach_root || lex.always_floating);
    let floating_active = lex.escaped_unknown_base || rel_can_reach_root;
    let cuts = if slow || has_dd || lex.eval_full_as_abs_when_floating {
        scan_post_dotdot_cuts(
            &raw_lower,
            rel_can_reach_root,
            lex.eval_full_as_abs_when_floating,
        )
    } else {
        PostDotDotHits::default()
    };
    if is_secret_path(&lex.rel)
        || (is_secret_path(&lex.full) && !lex.inside)
        || is_secret_path(&raw_lower)
        || lex.any_collapsed(is_secret_path)
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_secret_path))
        || cuts.proc_secret
        || (lex.is_rel_input && dir_state.secret_dir)
    {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::Secrets,
            target,
        ));
    }
    None
}

/// Almacenes dedicados de credenciales (Nivel A) que elevan operandos relativos del Nivel B
/// cuando el proceso está en ese directorio (`cwd` o `cd`). No incluye subcarpetas de código ni
/// documentación como `credentials`, `shadow`, `.docker` ni `docs/gcloud`.
fn is_secret_store_dir_parts(parts: &[&str]) -> bool {
    parts
        .iter()
        .any(|p| matches!(*p, ".ssh" | ".aws" | ".kube" | ".gnupg" | ".azure"))
        || parts.windows(2).any(|w| {
            matches!(
                w,
                [".config", "gcloud"]
                    | [
                        "gcloud",
                        "credentials.db"
                            | "access_tokens.db"
                            | "application_default_credentials.json"
                            | "legacy_credentials"
                            | "configurations"
                    ]
            )
        })
}

fn is_secret_store_dir(path: &str) -> bool {
    let parts = components(path);
    is_secret_store_dir_parts(&parts)
}

/// Piso de riesgo léxico para una ruta candidata extraída de `argv` en `Bash` (T-22c-2b-3b-3a ronda 2).
/// Usa [`is_secret_path_argv`] con alcance [`ArgvSecretScope`] y prefiltro sin asignaciones.
/// `allow_secret_dir` es verdadero solo cuando la palabra de `argv` no era una opción (`-…`).
#[cfg(test)]
pub(crate) fn classify_argv_secret(
    candidate: &str,
    cwd: Option<&str>,
    cwd_hints: CwdHints,
    dir_state: DirState,
    scope: ArgvSecretScope,
    allow_secret_dir: bool,
    ignore_ext: bool,
) -> Option<Classification> {
    classify_argv_secret_with_charge(
        candidate,
        cwd,
        cwd_hints,
        dir_state,
        scope,
        allow_secret_dir,
        ignore_ext,
        |_| true,
    )
}

/// Variante presupuestada de [`classify_argv_secret`]: cobra el trabajo proporcional a
/// `|cwd| + |candidate|` cada vez que entra a `resolve_lexical` (fallando cerrado a `R3 Unknown`
/// si se agota el presupuesto).
#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_argv_secret_with_charge(
    candidate: &str,
    cwd: Option<&str>,
    cwd_hints: CwdHints,
    dir_state: DirState,
    scope: ArgvSecretScope,
    allow_secret_dir: bool,
    ignore_ext: bool,
    mut charge: impl FnMut(usize) -> bool,
) -> Option<Classification> {
    if candidate.is_empty() {
        return None;
    }
    // P2.5: directorio de credenciales activo (por `cd` del nivel o por `cwd`) aplica solo como Nivel B.
    let secret_dir_active = scope == ArgvSecretScope::LevelB
        && allow_secret_dir
        && (dir_state.argv_secret_dir || cwd_hints.secret_dir);
    if !secret_dir_active
        && !cwd_hints.argv_cwd_sensitive
        && !might_be_secret_argv_candidate(candidate)
    {
        return None;
    }
    if secret_dir_active && !candidate.starts_with('/') && !is_excluded_argv_candidate(candidate) {
        let is_rel_tilde = !candidate.starts_with('~')
            || matches!(
                tilde_kind(candidate.split('/').next().unwrap_or("")),
                TildeKind::Pwd | TildeKind::DirStack
            );
        if is_rel_tilde {
            return Some(Classification::new(
                RiskClass::R3,
                RiskReason::Secrets,
                candidate,
            ));
        }
    }
    let etc_dir = dir_state.etc_dir || cwd_hints.etc_dir;
    let slow = fast_path_disabled();
    let has_dd = has_dotdot_segment(candidate);
    let has_exp = has_target_expansion(candidate);
    // Camino rápido sin `..`, sin expansión, sin `~`, sin `can_reach_root` y con `cwd` inocuo:
    // `is_secret_path_argv` ignora segmentos `.`, así que basta con evaluar `raw_lower`.
    if !slow
        && !cwd_hints.argv_cwd_sensitive
        && !has_dd
        && !has_exp
        && !candidate.starts_with('~')
        && !dir_state.can_reach_root
    {
        let raw_lower = candidate.to_ascii_lowercase();
        if is_secret_path_argv(&raw_lower, candidate, scope, etc_dir, ignore_ext) {
            return Some(Classification::new(
                RiskClass::R3,
                RiskReason::Secrets,
                candidate,
            ));
        }
        return None;
    }
    let need_collapsed = slow || (has_dd && (has_exp || cwd_hints.has_exp));
    let work_mult = if need_collapsed { 3 } else { 1 };
    let work = cwd
        .map_or(0, str::len)
        .saturating_add(candidate.len())
        .max(64)
        .saturating_mul(work_mult);
    if !charge(work) {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::Unknown,
            candidate,
        ));
    }
    let lex = resolve_lexical(candidate, cwd, dir_state.can_reach_root, need_collapsed);
    let raw_lower = candidate.to_ascii_lowercase();
    let rel_can_reach_root = lex.is_rel_input && (dir_state.can_reach_root || lex.always_floating);
    let floating_active = lex.escaped_unknown_base || rel_can_reach_root;
    let cuts = if slow || has_dd || lex.eval_full_as_abs_when_floating {
        scan_post_dotdot_cuts(
            &raw_lower,
            rel_can_reach_root,
            lex.eval_full_as_abs_when_floating,
        )
    } else {
        PostDotDotHits::default()
    };
    let check = |p: &str| is_secret_path_argv(p, candidate, scope, etc_dir, ignore_ext);
    if check(&lex.rel)
        || check(&raw_lower)
        || lex.any_collapsed(check)
        || (floating_active && lex.floating_abs.as_deref().is_some_and(check))
        || cuts.proc_secret
        || (secret_dir_active && lex.is_rel_input && !is_excluded_argv_candidate(candidate))
    {
        return Some(Classification::new(
            RiskClass::R3,
            RiskReason::Secrets,
            candidate,
        ));
    }
    None
}

fn is_etc_dir_path(path: &str) -> bool {
    let parts = components(path);
    strip_macos_private(&parts).first() == Some(&"etc")
}

/// Efecto sobre [`DirState`] de un `cd`/`pushd`/`chdir` hacia `target`.
/// Si `can_reach_root` es verdadero (otro comando del nivel o un ancestro puede dejar en `/` o en
/// una base desconocida, D2a/D2d), un destino relativo se evalúa además como absoluto para
/// `hook_dir`/`secret_dir`/`etc_dir`.
pub(crate) fn classify_dir_change(
    target: &str,
    cwd: Option<&str>,
    cwd_hints: CwdHints,
    can_reach_root: bool,
) -> DirState {
    if target.is_empty() {
        return DirState {
            left_cwd: true,
            secret_dir: false,
            argv_secret_dir: false,
            hook_dir: false,
            can_reach_root: false,
            etc_dir: false,
        };
    }
    if target == "-" {
        return DirState {
            left_cwd: true,
            secret_dir: false,
            argv_secret_dir: false,
            hook_dir: false,
            can_reach_root: true,
            etc_dir: false,
        };
    }
    let slow = fast_path_disabled();
    let has_dd = has_dotdot_segment(target);
    let has_exp = has_target_expansion(target);
    let need_collapsed = slow || (has_dd && (has_exp || cwd_hints.has_exp));
    let lex = resolve_lexical(target, cwd, can_reach_root, need_collapsed);
    let raw_lower = target.to_ascii_lowercase();
    let target_can_reach_root = has_exp
        || target_escapes_base(target)
        || lex.escaped_unknown_base
        || (lex.is_abs && lex.full == "/");
    let rel_can_reach_root = lex.is_rel_input && (can_reach_root || lex.always_floating);
    let floating_active = lex.escaped_unknown_base || rel_can_reach_root;
    let cuts = if slow || has_dd || lex.eval_full_as_abs_when_floating || rel_can_reach_root {
        scan_post_dotdot_cuts(
            &raw_lower,
            rel_can_reach_root,
            lex.eval_full_as_abs_when_floating || rel_can_reach_root,
        )
    } else {
        PostDotDotHits::default()
    };
    let secret_dir = is_secret_path(&lex.rel)
        || (is_secret_path(&lex.full) && !lex.inside)
        || is_secret_path(&raw_lower)
        || lex.any_collapsed(is_secret_path)
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_secret_path))
        || cuts.proc_secret;
    let argv_secret_dir = is_secret_store_dir(&lex.rel)
        || is_secret_store_dir(&lex.full)
        || is_secret_store_dir(&raw_lower)
        || lex.any_collapsed(is_secret_store_dir)
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_secret_store_dir))
        || cuts.proc_secret;
    let etc_dir = (lex.is_abs
        && (is_etc_dir_path(&lex.full) || lex.any_collapsed(is_etc_dir_path)))
        || (raw_lower.starts_with('/') && is_etc_dir_path(&raw_lower))
        || (floating_active && lex.floating_abs.as_deref().is_some_and(is_etc_dir_path));
    let rel_parts = components(&lex.rel);
    let full_parts = components(&lex.full);
    let raw_parts = components(&raw_lower);
    let is_dev_dir = (lex.is_abs
        && (full_parts.first() == Some(&"dev")
            || lex.any_collapsed(|p| components(p).first() == Some(&"dev"))))
        || (raw_lower.starts_with('/') && raw_parts.first() == Some(&"dev"))
        || (floating_active
            && lex
                .floating_abs
                .as_deref()
                .is_some_and(|f| components(f).first() == Some(&"dev")))
        || cuts.dev_dir;
    let floating_launch_dir = floating_active
        && lex.floating_abs.as_deref().is_some_and(|f| {
            matches!(
                components(f).first().copied(),
                Some("launchagents" | "launchdaemons")
            )
        });
    let is_write_r3_dir = (lex.is_abs
        && (is_write_r3_dir_abs_parts(&full_parts)
            || lex.any_collapsed(|p| is_write_r3_dir_abs_parts(&components(p)))))
        || (raw_lower.starts_with('/') && is_write_r3_dir_abs_parts(&raw_parts))
        || (floating_active
            && lex
                .floating_abs
                .as_deref()
                .is_some_and(|f| is_write_r3_dir_abs_parts(&components(f))))
        || is_write_r3_dir_any_parts(&rel_parts)
        || is_write_r3_dir_any_parts(&raw_parts)
        || lex.any_collapsed(|p| is_write_r3_dir_any_parts(&components(p)))
        || floating_launch_dir
        || cuts.write_r3_dir;
    let hook_dir = is_ci_or_hook(&lex.rel)
        || is_ci_or_hook(&raw_lower)
        || lex.any_collapsed(is_ci_or_hook)
        || rel_parts.contains(&".git")
        || rel_parts.contains(&".github")
        || raw_parts.contains(&".git")
        || raw_parts.contains(&".github")
        || lex.any_collapsed(|p| {
            let parts = components(p);
            parts.contains(&".git") || parts.contains(&".github")
        })
        || is_dev_dir
        || is_write_r3_dir;
    DirState {
        left_cwd: true,
        secret_dir,
        argv_secret_dir,
        hook_dir,
        can_reach_root: target_can_reach_root,
        etc_dir,
    }
}

#[cfg(test)]
mod argv_secret_tests {
    use super::*;

    #[test]
    fn secret_dir_elevates_relative_non_option_only_in_level_b() {
        let st = DirState {
            left_cwd: true,
            secret_dir: true,
            argv_secret_dir: true,
            hook_dir: false,
            can_reach_root: false,
            etc_dir: false,
        };
        let hints = CwdHints::from_cwd(Some("/workspace"));
        let hit = classify_argv_secret(
            "config",
            Some("/workspace"),
            hints,
            st,
            ArgvSecretScope::LevelB,
            true,
            false,
        );
        assert!(
            matches!(
                hit,
                Some(ref c) if c.class == RiskClass::R3 && c.reason == RiskReason::Secrets && c.subject == "config"
            ),
            "con secret_dir activo un argumento relativo no-opción en Nivel B debe dar R3 secrets: {hit:?}"
        );
        // En Nivel A o StoreOnly, o como opción (`allow_secret_dir = false`), o ruta absoluta inocua: None.
        assert!(
            classify_argv_secret(
                "config",
                Some("/workspace"),
                hints,
                st,
                ArgvSecretScope::LevelA,
                true,
                false,
            )
            .is_none()
        );
        assert!(
            classify_argv_secret(
                "json",
                Some("/workspace"),
                hints,
                st,
                ArgvSecretScope::LevelB,
                false,
                false,
            )
            .is_none()
        );
        assert!(
            classify_argv_secret(
                "/tmp/notas.txt",
                Some("/workspace"),
                hints,
                st,
                ArgvSecretScope::LevelB,
                true,
                false,
            )
            .is_none()
        );
    }
}
