//! Espejo bare de repositorios en el host (ADR-0074 §2) y clon autocontenido para cada corrida
//! `fresh` (ADR-0074 §3).
//!
//! Cada repo registrado en `AK_REPOS_FILE` tiene un espejo bare en
//! `<AK_REPOS_DIR>/<dueño>/<repo>.git` con permisos `0700` y un candado al lado
//! (`<repo>.lock`) para serializar actualizaciones y lecturas entre hilos o procesos worker.
//!
//! Un solo camino crea y actualiza el espejo: `git init --bare` si `<espejo>/HEAD` no existe,
//! seguido de `git --git-dir=<espejo> fetch --atomic --prune` con refspecs explícitos en línea de
//! comandos (sin remoto configurado) y refspecs negativos `^refs/heads/ak` y `^refs/heads/ak/*`
//! para reservar la rama `ak` y todo `refs/heads/ak/` a la plataforma (requiere git ≥ 2.36:
//! refspecs negativos desde 2.29 y `--prune` dentro de la transacción `--atomic` desde 2.36). El
//! plazo recibido es único para toda la operación.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::IssueId;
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

/// Resultado de sincronizar el espejo y preparar el clon autocontenido de una corrida `fresh`
/// (ADR-0074 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedWorkspace {
    /// Espejo sincronizado desde el cual se clonó.
    pub mirror: Mirror,
    /// Rama del issue activa en `HEAD` (`ak/issue-<issue_id>`).
    pub branch: String,
    /// Commit inicial al que apunta `HEAD` en el clon.
    pub head_commit: String,
}

/// Nombre canónico de la rama de trabajo de un issue (ADR-0074 §3).
pub fn issue_branch_name(issue_id: IssueId) -> String {
    format!("ak/issue-{issue_id}")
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

    sync_mirror_locked(&owner_dir, repo, entry, git_bin, timeout, deadline)
}

/// Sincroniza el espejo de `entry` y crea `workdir` como clon autocontenido en la rama
/// `ak/issue-<issue_id>` (ADR-0074 §3), bajo un único candado de repo y un único plazo total.
///
/// `workdir` debe ser un directorio nuevo (si ya existe, falla sin borrarlo, L-1007). Ante
/// cualquier falla tras crear `workdir`, lo elimina completo para no dejar un directorio a
/// medias. Si `docker_permissions` es `true`, ajusta los permisos del árbol tras el checkout
/// para el usuario `agent` del contenedor sin seguir enlaces simbólicos.
///
/// Bloqueante (`std::process`); pensada para llamarse desde `tokio::task::spawn_blocking`.
pub fn prepare_run_workspace(
    repos_dir: &Path,
    entry: &RepoEntry,
    issue_id: IssueId,
    workdir: &Path,
    docker_permissions: bool,
    timeout: Duration,
) -> Result<PreparedWorkspace, RepoMirrorError> {
    prepare_run_workspace_with_git(
        repos_dir,
        entry,
        issue_id,
        workdir,
        docker_permissions,
        timeout,
        Path::new("git"),
    )
}

/// Variante de [`prepare_run_workspace`] con binario `git` inyectable para tests (L-056).
pub fn prepare_run_workspace_with_git(
    repos_dir: &Path,
    entry: &RepoEntry,
    issue_id: IssueId,
    workdir: &Path,
    docker_permissions: bool,
    timeout: Duration,
    git_bin: &Path,
) -> Result<PreparedWorkspace, RepoMirrorError> {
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

    let mirror = sync_mirror_locked(&owner_dir, repo, entry, git_bin, timeout, deadline)?;
    let branch = issue_branch_name(issue_id);
    let issue_ref = format!("refs/heads/{branch}");
    let existing_issue_commit =
        resolve_commit_optional(git_bin, &mirror.path, &issue_ref, timeout, deadline)?;

    if let Some(parent) = workdir.parent()
        && !parent.exists()
    {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)
            .map_err(|source| RepoMirrorError::Io {
                operation: "create_workspaces_dir",
                source,
            })?;
    }
    // Invariante de `RunPaths::create`: el directorio de la corrida es nuevo. Si ya existe,
    // falla sin borrarlo (L-1007).
    std::fs::create_dir(workdir).map_err(|source| RepoMirrorError::Io {
        operation: "create_workdir",
        source,
    })?;

    let result = clone_into_workdir(
        workdir,
        &mirror,
        &entry.default_branch,
        &branch,
        existing_issue_commit.as_deref(),
        docker_permissions,
        git_bin,
        timeout,
        deadline,
    );
    if result.is_err() {
        let _ = std::fs::remove_dir_all(workdir);
    }
    result
}

/// Ajusta los permisos de un directorio clonado para el contenedor Docker (usuario `agent`,
/// uid/gid 10001, ADR-0074): directorios `0777`, archivos `0666` preservando el bit de ejecución
/// (`0777` si tiene algún bit `+x`), sin seguir enlaces simbólicos.
pub fn apply_docker_permissions(root: &Path) -> Result<(), RepoMirrorError> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path).map_err(|source| RepoMirrorError::Io {
            operation: "stat_docker_permissions",
            source,
        })?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            std::fs::set_permissions(&path, Permissions::from_mode(0o777)).map_err(|source| {
                RepoMirrorError::Io {
                    operation: "chmod_docker_dir",
                    source,
                }
            })?;
            let entries = std::fs::read_dir(&path).map_err(|source| RepoMirrorError::Io {
                operation: "read_docker_dir",
                source,
            })?;
            for entry in entries {
                let entry = entry.map_err(|source| RepoMirrorError::Io {
                    operation: "read_docker_dir_entry",
                    source,
                })?;
                stack.push(entry.path());
            }
        } else if file_type.is_file() {
            let mode = if meta.permissions().mode() & 0o111 != 0 {
                0o777
            } else {
                0o666
            };
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).map_err(|source| {
                RepoMirrorError::Io {
                    operation: "chmod_docker_file",
                    source,
                }
            })?;
        }
    }
    Ok(())
}

fn sync_mirror_locked(
    owner_dir: &Path,
    repo: &str,
    entry: &RepoEntry,
    git_bin: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<Mirror, RepoMirrorError> {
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

pub(crate) fn resolve_commit_optional(
    git_bin: &Path,
    git_dir: &Path,
    full_ref: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<Option<String>, RepoMirrorError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    let commit_spec = format!("{full_ref}^{{commit}}");
    match run_git(
        git_bin,
        "rev-parse",
        "file",
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&commit_spec),
        ],
        timeout,
        deadline,
    ) {
        Ok(out) => {
            let sha = out.trim().to_owned();
            Ok((!sha.is_empty()).then_some(sha))
        }
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(1),
            stderr,
            ..
        }) if stderr.is_empty() => Ok(None),
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn clone_into_workdir(
    workdir: &Path,
    mirror: &Mirror,
    default_branch: &str,
    issue_branch: &str,
    existing_issue_commit: Option<&str>,
    docker_permissions: bool,
    git_bin: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<PreparedWorkspace, RepoMirrorError> {
    let initial_branch_arg = format!("--initial-branch={issue_branch}");
    run_git(
        git_bin,
        "init",
        "file",
        &[
            OsStr::new("init"),
            OsStr::new("--quiet"),
            OsStr::new("--template="),
            OsStr::new(&initial_branch_arg),
            OsStr::new("--"),
            workdir.as_os_str(),
        ],
        timeout,
        deadline,
    )?;

    let git_dir = workdir.join(".git");
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    let mut work_tree_arg = OsString::from("--work-tree=");
    work_tree_arg.push(workdir.as_os_str());

    let default_refspec = format!("+refs/heads/{default_branch}:refs/heads/{default_branch}");
    let issue_refspec = format!("+refs/heads/{issue_branch}:refs/heads/{issue_branch}");
    // `fetch` por ruta usa `git-upload-pack` (sin hardlinks ni `alternates` ni remoto guardado);
    // `core.logAllRefUpdates=false` y `--no-write-fetch-head` evitan dejar la ruta del espejo
    // en los metadatos del clon.
    let mut fetch_args: Vec<&OsStr> = vec![
        OsStr::new("-c"),
        OsStr::new("core.logAllRefUpdates=false"),
        git_dir_arg.as_os_str(),
        OsStr::new("fetch"),
        OsStr::new("--update-head-ok"),
        OsStr::new("--no-tags"),
        OsStr::new("--no-write-fetch-head"),
        OsStr::new("--no-recurse-submodules"),
        OsStr::new("--"),
        mirror.path.as_os_str(),
        OsStr::new(&default_refspec),
    ];
    if existing_issue_commit.is_some() {
        fetch_args.push(OsStr::new(&issue_refspec));
    }
    run_git(git_bin, "fetch", "file", &fetch_args, timeout, deadline)?;
    let _ = std::fs::remove_file(git_dir.join("FETCH_HEAD"));

    let (start_ref, head_commit) = match existing_issue_commit {
        Some(sha) => (format!("refs/heads/{issue_branch}"), sha.to_owned()),
        None => (
            format!("refs/heads/{default_branch}"),
            mirror.default_commit.clone(),
        ),
    };
    run_git(
        git_bin,
        "checkout",
        "file",
        &[
            OsStr::new("-c"),
            OsStr::new("core.logAllRefUpdates=false"),
            OsStr::new("-c"),
            OsStr::new("submodule.recurse=false"),
            git_dir_arg.as_os_str(),
            work_tree_arg.as_os_str(),
            OsStr::new("checkout"),
            OsStr::new("--quiet"),
            OsStr::new("--force"),
            OsStr::new("-B"),
            OsStr::new(issue_branch),
            OsStr::new(&start_ref),
        ],
        timeout,
        deadline,
    )?;

    if docker_permissions {
        apply_docker_permissions(workdir)?;
    }

    Ok(PreparedWorkspace {
        mirror: mirror.clone(),
        branch: issue_branch.to_owned(),
        head_commit,
    })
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

pub(crate) fn ensure_dir_0700(path: &Path, operation: &'static str) -> Result<(), RepoMirrorError> {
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

pub(crate) fn acquire_repo_lock(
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

pub(crate) struct GitOutput {
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
}

fn run_git(
    git_bin: &Path,
    operation: &'static str,
    allow_protocol: &str,
    args: &[&OsStr],
    timeout: Duration,
    deadline: Instant,
) -> Result<String, RepoMirrorError> {
    let out = run_git_bytes(
        git_bin,
        operation,
        allow_protocol,
        &[],
        args,
        MAX_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_git_bytes(
    git_bin: &Path,
    operation: &'static str,
    allow_protocol: &str,
    extra_env: &[(&str, &OsStr)],
    args: &[&OsStr],
    max_stdout_bytes: usize,
    timeout: Duration,
    deadline: Instant,
) -> Result<GitOutput, RepoMirrorError> {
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
    for (k, v) in extra_env {
        cmd.env(k, v);
    }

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
        .map(|pipe| thread::spawn(move || read_head(pipe, max_stdout_bytes)));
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
    let (stdout_bytes, stdout_truncated) = stdout_reader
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

    Ok(GitOutput {
        stdout: stdout_bytes,
        stdout_truncated,
    })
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

fn read_head(mut reader: impl Read, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&buf[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }
    (out, truncated)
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

pub(crate) fn split_validated_name(name: &str) -> Result<(&str, &str), RepoMirrorError> {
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

pub(crate) fn valid_branch_name(branch: &str) -> bool {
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
