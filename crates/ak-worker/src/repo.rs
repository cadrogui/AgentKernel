//! Espejo bare de repositorios en el host (ADR-0074 §2).
//!
//! Cada repo registrado en `AK_REPOS_FILE` tiene un espejo bare en
//! `<AK_REPOS_DIR>/<dueño>/<repo>.git` con permisos `0700` y un candado al lado
//! (`<repo>.lock`) para serializar actualizaciones entre hilos o procesos worker.
//!
//! Un solo camino crea y actualiza el espejo: `git init --bare` si `<espejo>/HEAD` no existe,
//! seguido de `git --git-dir=<espejo> fetch --atomic --prune` con refspecs explícitos en línea de
//! comandos (sin remoto configurado) y refspecs negativos `^refs/heads/ak` y `^refs/heads/ak/*`
//! para reservar la rama `ak` y todo `refs/heads/ak/` a la plataforma (requiere git ≥ 2.36:
//! refspecs negativos desde 2.29 y `--prune` dentro de la transacción `--atomic` desde 2.36). El
//! plazo recibido es único para toda la llamada a `ensure_mirror`.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ak_policy::repos::{RepoEntry, RepoOrigin};
use rustix::process::{Pid, test_kill_process_group};

/// Tope de bytes conservados del final de stderr en [`RepoMirrorError::GitFailed`].
pub const MAX_STDERR_BYTES: usize = 2048;

const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(20);
const KILL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_STDOUT_BYTES: usize = 4096;

/// Resultado de asegurar el espejo bare de un repositorio en el host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mirror {
    /// Ruta del espejo bare (`<repos_dir>/<dueño>/<repo>.git`).
    pub path: PathBuf,
    /// Commit al que apunta `refs/heads/<default_branch>` tras sincronizar.
    pub default_commit: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RepoMirrorError {
    #[error("nombre de repositorio inválido: {0:?}")]
    InvalidRepoName(String),
    #[error("rama por defecto inválida para {repo}: {branch:?}")]
    InvalidDefaultBranch { repo: String, branch: String },
    #[error("venció el plazo ({timeout:?}) esperando el candado del espejo de {repo}")]
    LockTimeout { repo: String, timeout: Duration },
    #[error("venció el plazo ({timeout:?}) en git {operation}")]
    Timeout {
        operation: &'static str,
        timeout: Duration,
    },
    #[error(
        "git {operation} falló (código {}): {stderr}",
        exit_code.map_or_else(|| "señal".to_owned(), |c| c.to_string())
    )]
    GitFailed {
        operation: &'static str,
        exit_code: Option<i32>,
        stderr: String,
    },
    #[error("la rama por defecto {branch:?} no existe en el origen de {repo}")]
    MissingDefaultBranch { repo: String, branch: String },
    #[error("error de E/S en {operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
}

/// Crea (si no existe) o actualiza el espejo bare de `entry` bajo `repos_dir`.
///
/// Bloqueante (`std::process`); pensada para llamarse desde `tokio::task::spawn_blocking`.
pub fn ensure_mirror(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
) -> Result<Mirror, RepoMirrorError> {
    ensure_mirror_with_git(repos_dir, entry, timeout, Path::new("git"))
}

/// Variante de [`ensure_mirror`] que permite inyectar el binario de `git` (para tests sin
/// modificar el entorno del proceso, L-056).
pub fn ensure_mirror_with_git(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
    git_bin: &Path,
) -> Result<Mirror, RepoMirrorError> {
    let (owner, repo) = split_validated_name(&entry.name)?;
    if !valid_branch_name(&entry.default_branch) {
        return Err(RepoMirrorError::InvalidDefaultBranch {
            repo: entry.name.clone(),
            branch: entry.default_branch.clone(),
        });
    }

    let deadline = Instant::now() + timeout;
    let owner_dir = repos_dir.join(owner);
    ensure_dir_0700(repos_dir, "create_repos_dir")?;
    ensure_dir_0700(&owner_dir, "create_owner_dir")?;

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock = acquire_repo_lock(&lock_path, &entry.name, timeout, deadline)?;

    let mirror_path = owner_dir.join(format!("{repo}.git"));
    // Separamos inicializar de borrar: si falta `HEAD`, `git init --bare` recompone el espejo
    // sin tocar refs ni objetos; en cambio, ante una falla solo borramos lo que esta llamada
    // creó o encontró vacío, nunca un directorio que ya tenía contenido.
    let cleanup_on_err = is_absent_or_empty_dir(&mirror_path);
    let needs_init = !mirror_path.join("HEAD").is_file();

    let result = sync_mirror(&mirror_path, needs_init, entry, git_bin, timeout, deadline);
    if result.is_err() && cleanup_on_err {
        // Sin espejo a medias: la llamada siguiente, con el origen sano, parte limpio.
        let _ = std::fs::remove_dir_all(&mirror_path);
    }
    result
}

fn is_absent_or_empty_dir(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Ok(meta) if meta.file_type().is_dir() => std::fs::read_dir(path)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false),
        _ => false,
    }
}

fn sync_mirror(
    mirror_path: &Path,
    needs_init: bool,
    entry: &RepoEntry,
    git_bin: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<Mirror, RepoMirrorError> {
    let protocol = match &entry.origin {
        RepoOrigin::Local(_) => "file",
        RepoOrigin::Https(_) => "https",
    };

    if needs_init {
        ensure_dir_0700(mirror_path, "create_mirror_dir")?;
        run_git(
            git_bin,
            "init",
            protocol,
            &[
                OsStr::new("init"),
                OsStr::new("--bare"),
                OsStr::new("--quiet"),
                mirror_path.as_os_str(),
            ],
            timeout,
            deadline,
        )?;
        // `git init` puede respetar umask; aseguramos 0700 sobre el espejo.
        std::fs::set_permissions(mirror_path, Permissions::from_mode(0o700)).map_err(|source| {
            RepoMirrorError::Io {
                operation: "chmod_mirror_dir",
                source,
            }
        })?;
    }

    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());

    let origin_arg: OsString = match &entry.origin {
        RepoOrigin::Local(path) => path.as_os_str().to_os_string(),
        RepoOrigin::Https(url) => OsString::from(url),
    };
    run_git(
        git_bin,
        "fetch",
        protocol,
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("fetch"),
            OsStr::new("--atomic"),
            OsStr::new("--prune"),
            OsStr::new("--no-tags"),
            OsStr::new("--no-recurse-submodules"),
            OsStr::new("--"),
            origin_arg.as_os_str(),
            OsStr::new("+refs/heads/*:refs/heads/*"),
            OsStr::new("+refs/tags/*:refs/tags/*"),
            OsStr::new("^refs/heads/ak"),
            OsStr::new("^refs/heads/ak/*"),
        ],
        timeout,
        deadline,
    )?;

    let head_ref = format!("refs/heads/{}", entry.default_branch);
    let commit_spec = format!("{head_ref}^{{commit}}");
    let rev_parse = run_git(
        git_bin,
        "rev-parse",
        protocol,
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&commit_spec),
        ],
        timeout,
        deadline,
    );
    let default_commit = match rev_parse {
        Ok(out) => {
            let sha = out.trim().to_owned();
            if sha.is_empty() {
                return Err(RepoMirrorError::MissingDefaultBranch {
                    repo: entry.name.clone(),
                    branch: entry.default_branch.clone(),
                });
            }
            sha
        }
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(1),
            stderr,
            ..
        }) if stderr.is_empty() => {
            return Err(RepoMirrorError::MissingDefaultBranch {
                repo: entry.name.clone(),
                branch: entry.default_branch.clone(),
            });
        }
        Err(err) => return Err(err),
    };

    run_git(
        git_bin,
        "symbolic-ref",
        protocol,
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("symbolic-ref"),
            OsStr::new("HEAD"),
            OsStr::new(&head_ref),
        ],
        timeout,
        deadline,
    )?;

    Ok(Mirror {
        path: mirror_path.to_path_buf(),
        default_commit,
    })
}

fn ensure_dir_0700(path: &Path, operation: &'static str) -> Result<(), RepoMirrorError> {
    if !path.exists() {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
            .map_err(|source| RepoMirrorError::Io { operation, source })?;
    }
    std::fs::set_permissions(path, Permissions::from_mode(0o700))
        .map_err(|source| RepoMirrorError::Io { operation, source })
}

fn acquire_repo_lock(
    lock_path: &Path,
    repo: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<File, RepoMirrorError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|source| RepoMirrorError::Io {
            operation: "open_lock",
            source,
        })?;

    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(RepoMirrorError::LockTimeout {
                        repo: repo.to_owned(),
                        timeout,
                    });
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(LOCK_POLL_INTERVAL.min(remaining));
            }
            Err(TryLockError::Error(source)) => {
                return Err(RepoMirrorError::Io {
                    operation: "lock",
                    source,
                });
            }
        }
    }
}

fn run_git(
    git_bin: &Path,
    operation: &'static str,
    allow_protocol: &str,
    args: &[&OsStr],
    timeout: Duration,
    deadline: Instant,
) -> Result<String, RepoMirrorError> {
    if Instant::now() >= deadline {
        return Err(RepoMirrorError::Timeout { operation, timeout });
    }

    let mut cmd = Command::new(git_bin);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_ALLOW_PROTOCOL", allow_protocol);

    cmd.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "credential.helper=",
    ]);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Grupo propio para matar también ayudantes (`git-remote-https`) si vence el plazo.
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .map_err(|source| RepoMirrorError::Io { operation, source })?;
    let pgid = i32::try_from(child.id()).unwrap_or(0);

    let stdout_reader = child
        .stdout
        .take()
        .map(|pipe| thread::spawn(move || read_head(pipe, MAX_STDOUT_BYTES)));
    let stderr_reader = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || read_tail(pipe, MAX_STDERR_BYTES * 2)));

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_group_and_reap(&mut child, pgid);
                    if let Some(h) = stdout_reader {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return Err(RepoMirrorError::Timeout { operation, timeout });
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(PROCESS_POLL_INTERVAL.min(remaining));
            }
            Err(source) => {
                kill_group_and_reap(&mut child, pgid);
                if let Some(h) = stdout_reader {
                    let _ = h.join();
                }
                if let Some(h) = stderr_reader {
                    let _ = h.join();
                }
                return Err(RepoMirrorError::Io { operation, source });
            }
        }
    };

    // Ningún ayudante del grupo sobrevive a la operación.
    ak_drivers::kill_group(pgid);
    let stdout_bytes = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        return Err(RepoMirrorError::GitFailed {
            operation,
            exit_code: status.code(),
            stderr: tail_stderr(&stderr_bytes),
        });
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn kill_group_and_reap(child: &mut std::process::Child, pgid: i32) {
    ak_drivers::kill_group(pgid);
    let _ = child.kill();
    let _ = child.wait();
    if let Some(pid) = Pid::from_raw(pgid).filter(|_| pgid > 1) {
        let confirm_deadline = Instant::now() + KILL_CONFIRM_TIMEOUT;
        while test_kill_process_group(pid).is_ok() {
            if Instant::now() >= confirm_deadline {
                break;
            }
            ak_drivers::kill_group(pgid);
            thread::sleep(PROCESS_POLL_INTERVAL);
        }
    }
}

fn read_head(mut reader: impl Read, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
        }
    }
    out
}

fn read_tail(mut reader: impl Read, keep_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > keep_bytes {
            let drop = out.len() - keep_bytes;
            out.drain(..drop);
        }
    }
    out
}

fn tail_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= MAX_STDERR_BYTES {
        return trimmed.to_owned();
    }
    let mut start = trimmed.len() - MAX_STDERR_BYTES;
    while !trimmed.is_char_boundary(start) {
        start += 1;
    }
    trimmed[start..].to_owned()
}

fn split_validated_name(name: &str) -> Result<(&str, &str), RepoMirrorError> {
    let invalid = || RepoMirrorError::InvalidRepoName(name.to_owned());
    let (owner, repo) = name.split_once('/').ok_or_else(invalid)?;
    if repo.contains('/') || !valid_name_part(owner) || !valid_name_part(repo) {
        return Err(invalid());
    }
    Ok((owner, repo))
}

fn valid_name_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['-', '.'])
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with(['/', '.'])
        && !branch.ends_with(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
}
