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
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::{IssueId, RunId};
use ak_drivers::CancelFlag;
use ak_policy::repos::{RepoEntry, RepoOrigin};
use rustix::process::{Pid, test_kill_process_group};
use uuid::Uuid;

/// Tope de bytes conservados del final de stderr en [`RepoMirrorError::GitFailed`].
pub const MAX_STDERR_BYTES: usize = 2048;

/// Umbral de objetos sueltos (`count` de `git count-objects -v`) a partir del cual se compacta
/// el espejo al arrancar el worker. Cada guardado y sincronización pequeña deja pocos objetos
/// sueltos (con `transfer.unpackLimit` por defecto en 100); 512 evita compactar en cada reinicio
/// y acota la acumulación de archivos e inodos antes de degradar el espejo.
pub const MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD: u64 = 512;

/// Umbral de archivos pack (`packs` de `git count-objects -v`) a partir del cual se compacta el
/// espejo al arrancar (git usa 50 por defecto en `gc.autoPackLimit`; 32 es más conservador para
/// mantener las búsquedas de objetos rápidas).
pub const MIRROR_MAINTENANCE_PACKS_THRESHOLD: u64 = 32;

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

/// Resultado del barrido de temporales `.save-<repo>-<run_id>` de un repositorio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SaveTempSweepReport {
    /// Corridas cuyos temporales huérfanos se borraron.
    pub removed: Vec<RunId>,
    /// Temporales conservados porque la corrida sigue abierta o no se pudo confirmar su estado.
    pub kept: usize,
    /// Errores al intentar borrar un temporal (registrados con `warn`; no frenan el arranque).
    pub errors: usize,
}

/// Estadísticas de objetos del espejo informadas por `git count-objects -v`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirrorObjectStats {
    /// Objetos sueltos (`count`).
    pub loose_objects: u64,
    /// Cantidad de archivos pack (`packs`).
    pub packs: u64,
}

impl MirrorObjectStats {
    /// Indica si el espejo supera alguno de los umbrales de compactación al arrancar.
    pub const fn needs_compaction(self) -> bool {
        self.loose_objects >= MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD
            || self.packs >= MIRROR_MAINTENANCE_PACKS_THRESHOLD
    }
}

/// Resultado del mantenimiento conservador de un espejo bare al arrancar (ADR-0074 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorMaintenanceOutcome {
    /// El espejo aún no existe en disco (no hubo primera sincronización).
    Missing,
    /// Los objetos sueltos y paquetes están por debajo del umbral; el espejo no se tocó.
    Skipped(MirrorObjectStats),
    /// El espejo se compactó con `git repack -A -d -q`.
    Compacted { before: MirrorObjectStats },
}

/// Directorio de dueño y candado tomado para operar sobre un repositorio al arrancar.
pub(crate) struct LockedRepoDir {
    pub _lock: File,
    pub owner_dir: PathBuf,
    pub mirror_path: PathBuf,
    pub repo: String,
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

/// Ruta determinista del directorio temporal de `GIT_ASKPASS` de un repositorio bajo
/// `<AK_REPOS_DIR>/<dueño>/` (H3, ADR-0074 §5.3). Se crea y limpia siempre bajo `<repo>.lock`.
pub fn askpass_temp_dir(owner_dir: &Path, repo: &str) -> PathBuf {
    owner_dir.join(format!(".askpass-{repo}"))
}

/// Extrae el `RunId` de un nombre de entrada que cumple exactamente `.save-<repo>-<uuid>`
/// (UUID canónico en minúsculas con guiones, 36 caracteres).
///
/// La comparación de `<repo>` es literal y el sufijo UUID de longitud fija evita ambigüedad
/// entre repos con guion en el nombre (p. ej. `a` no coincide con `.save-a-b-<uuid>`).
pub fn parse_save_temp_run_id(repo: &str, entry_name: &str) -> Option<RunId> {
    let prefix = format!(".save-{repo}-");
    let rest = entry_name.strip_prefix(&prefix)?;
    if rest.len() != 36 {
        return None;
    }
    let uuid = Uuid::parse_str(rest).ok()?;
    if uuid.hyphenated().to_string() != rest {
        return None;
    }
    Some(RunId::from_uuid(uuid))
}

/// Elimina `path` sin seguir enlaces simbólicos en ningún nivel (ni en la entrada raíz ni dentro
/// de un árbol de directorios).
///
/// Si `path` es un enlace simbólico, quita solo el enlace dejando intacto su destino.
pub fn remove_path_no_follow(path: &Path) -> std::io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_dir() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        };
    }

    // Recorrido iterativo post-orden para vaciar subdirectorios reales antes de borrarlos,
    // sin seguir nunca enlaces simbólicos ni depender de la profundidad de pila.
    let mut stack: Vec<(PathBuf, bool)> = vec![(path.to_path_buf(), false)];
    while let Some((dir, visited)) = stack.pop() {
        if visited {
            match std::fs::remove_dir(&dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            continue;
        }
        let dir_meta = match std::fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            match std::fs::remove_file(&dir) {
                Ok(()) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
        // Si algún subdirectorio real quedó sin permiso de escritura (p. ej. 0500),
        // rehabilitamos 0700 antes de listar y borrar sus entradas.
        if dir_meta.permissions().mode() & 0o700 != 0o700 {
            let _ = std::fs::set_permissions(&dir, Permissions::from_mode(0o700));
        }
        stack.push((dir.clone(), true));
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        for entry in entries {
            let entry = entry?;
            let entry_path = entry.path();
            let entry_meta = match std::fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let eft = entry_meta.file_type();
            if eft.is_symlink() || !eft.is_dir() {
                match std::fs::remove_file(&entry_path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            } else {
                stack.push((entry_path, false));
            }
        }
    }
    Ok(())
}

/// Toma el candado `<repo>.lock` si `<repos_dir>/<dueño>` ya existe como directorio real.
///
/// Devuelve `Ok(None)` si el directorio del dueño no existe todavía (sin crear directorios ni
/// archivos vacíos). Si existe como enlace simbólico o archivo, falla sin seguirlo.
pub(crate) fn lock_existing_owner_dir(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
    deadline: Instant,
) -> Result<Option<LockedRepoDir>, RepoMirrorError> {
    let (owner, repo) = split_validated_name(&entry.name)?;
    let owner_dir = repos_dir.join(owner);
    match std::fs::symlink_metadata(&owner_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_owner_dir",
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "el directorio de dueño no es un directorio real",
                ),
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_owner_dir",
                source,
            });
        }
    }

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let lock = acquire_repo_lock(&lock_path, &entry.name, timeout, deadline)?;
    let mirror_path = owner_dir.join(format!("{repo}.git"));
    Ok(Some(LockedRepoDir {
        _lock: lock,
        owner_dir,
        mirror_path,
        repo: repo.to_owned(),
    }))
}

/// Lista los temporales `.save-<repo>-<run_id>` presentes en `owner_dir`.
///
/// Solo devuelve entradas cuyo nombre cumple el patrón exacto; el resto se ignora.
pub(crate) fn list_save_temp_candidates(
    owner_dir: &Path,
    repo: &str,
) -> Result<Vec<(PathBuf, RunId)>, RepoMirrorError> {
    let entries = std::fs::read_dir(owner_dir).map_err(|source| RepoMirrorError::Io {
        operation: "read_owner_dir",
        source,
    })?;
    let mut candidates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| RepoMirrorError::Io {
            operation: "read_owner_dir_entry",
            source,
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(run_id) = parse_save_temp_run_id(repo, name) {
            candidates.push((entry.path(), run_id));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(candidates)
}

/// Barre los temporales `.save-<repo>-<run_id>` de `entry` bajo el candado del repo, borrando
/// solo aquellos para los que `should_remove(run_id)` devuelve `true`.
///
/// Bloqueante (`std::fs`); pensada para tests directos o invocación desde `spawn_blocking`.
pub fn sweep_save_temps<F>(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
    mut should_remove: F,
) -> Result<SaveTempSweepReport, RepoMirrorError>
where
    F: FnMut(RunId) -> bool,
{
    let deadline = Instant::now() + timeout;
    let Some(locked) = lock_existing_owner_dir(repos_dir, entry, timeout, deadline)? else {
        return Ok(SaveTempSweepReport::default());
    };
    let candidates = list_save_temp_candidates(&locked.owner_dir, &locked.repo)?;
    let mut report = SaveTempSweepReport::default();
    for (path, run_id) in candidates {
        if Instant::now() >= deadline {
            return Err(RepoMirrorError::Timeout {
                operation: "sweep_save_temps",
                timeout,
            });
        }
        if !should_remove(run_id) {
            report.kept += 1;
            continue;
        }
        match remove_path_no_follow(&path) {
            Ok(()) => report.removed.push(run_id),
            Err(err) => {
                report.errors += 1;
                tracing::warn!(
                    repo = %entry.name,
                    run_id = %run_id,
                    error = %err,
                    "no se pudo borrar temporal de guardado huérfano"
                );
            }
        }
    }
    Ok(report)
}

/// Ejecuta el mantenimiento conservador del espejo de `entry` bajo el candado del repo,
/// compactando solo si los objetos sueltos o los paquetes superan el umbral (ADR-0074 §2).
///
/// Bloqueante (`std::process`); pensada para llamarse desde `tokio::task::spawn_blocking`.
pub fn maintain_mirror(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
) -> Result<MirrorMaintenanceOutcome, RepoMirrorError> {
    maintain_mirror_with_git(repos_dir, entry, timeout, Path::new("git"))
}

/// Variante de [`maintain_mirror`] con binario `git` inyectable para tests (L-056).
pub fn maintain_mirror_with_git(
    repos_dir: &Path,
    entry: &RepoEntry,
    timeout: Duration,
    git_bin: &Path,
) -> Result<MirrorMaintenanceOutcome, RepoMirrorError> {
    let deadline = Instant::now() + timeout;
    let Some(locked) = lock_existing_owner_dir(repos_dir, entry, timeout, deadline)? else {
        return Ok(MirrorMaintenanceOutcome::Missing);
    };
    maintain_mirror_locked(&locked.mirror_path, git_bin, timeout, deadline)
}

pub(crate) fn maintain_mirror_locked(
    mirror_path: &Path,
    git_bin: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<MirrorMaintenanceOutcome, RepoMirrorError> {
    match std::fs::symlink_metadata(mirror_path) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_mirror",
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "el espejo no es un directorio real",
                ),
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MirrorMaintenanceOutcome::Missing);
        }
        Err(source) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_mirror",
                source,
            });
        }
    }
    let has_head = std::fs::symlink_metadata(mirror_path.join("HEAD"))
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !has_head {
        return Ok(MirrorMaintenanceOutcome::Missing);
    }

    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());

    let count_out = run_git_bytes(
        git_bin,
        "count-objects",
        "",
        &[],
        &[
            OsStr::new("-c"),
            OsStr::new("gc.auto=0"),
            OsStr::new("-c"),
            OsStr::new("maintenance.auto=false"),
            git_dir_arg.as_os_str(),
            OsStr::new("count-objects"),
            OsStr::new("-v"),
        ],
        MAX_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    let stats = parse_count_objects(&String::from_utf8_lossy(&count_out.stdout))?;
    if !stats.needs_compaction() {
        return Ok(MirrorMaintenanceOutcome::Skipped(stats));
    }

    // Compactación conservadora: `-A` conserva objetos inalcanzables sueltos sin podarlos, `-d`
    // elimina packs y sueltos ya incluidos en el nuevo pack; nunca `--prune=now` ni `--aggressive`
    // ni `gc.pid` que pueda trabar arranques futuros si vence el plazo.
    run_git_bytes(
        git_bin,
        "repack",
        "",
        &[],
        &[
            OsStr::new("-c"),
            OsStr::new("gc.auto=0"),
            OsStr::new("-c"),
            OsStr::new("maintenance.auto=false"),
            git_dir_arg.as_os_str(),
            OsStr::new("repack"),
            OsStr::new("-A"),
            OsStr::new("-d"),
            OsStr::new("-q"),
        ],
        MAX_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(MirrorMaintenanceOutcome::Compacted { before: stats })
}

fn parse_count_objects(stdout: &str) -> Result<MirrorObjectStats, RepoMirrorError> {
    let mut loose_objects = None;
    let mut packs = None;
    for line in stdout.lines() {
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        match key.trim() {
            "count" => {
                loose_objects =
                    Some(val.parse::<u64>().map_err(|_| RepoMirrorError::GitFailed {
                        operation: "count-objects",
                        exit_code: Some(0),
                        stderr: "campo 'count' inválido en git count-objects -v".to_owned(),
                    })?);
            }
            "packs" => {
                packs = Some(val.parse::<u64>().map_err(|_| RepoMirrorError::GitFailed {
                    operation: "count-objects",
                    exit_code: Some(0),
                    stderr: "campo 'packs' inválido en git count-objects -v".to_owned(),
                })?);
            }
            _ => {}
        }
    }
    match (loose_objects, packs) {
        (Some(loose_objects), Some(packs)) => Ok(MirrorObjectStats {
            loose_objects,
            packs,
        }),
        _ => Err(RepoMirrorError::GitFailed {
            operation: "count-objects",
            exit_code: Some(0),
            stderr: "faltan campos 'count' o 'packs' en git count-objects -v".to_owned(),
        }),
    }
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

fn is_object_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Comprueba en el espejo bare que `refs/heads/ak/issue-<id>` sigue apuntando a `saved_commit` y
/// resuelve `<saved_commit>^{tree}` con el candado del repo y `git` endurecido sin protocolos
/// (T-18e, ADR-0042).
///
/// Devuelve `Ok(None)` si `saved_commit` es inválido, el espejo o la rama faltan, la rama ya no
/// apunta a `saved_commit`, o la operación fue cancelada.
pub fn resolve_saved_commit_tree(
    repos_dir: &Path,
    entry: &RepoEntry,
    issue_id: IssueId,
    saved_commit: &str,
    timeout: Duration,
    cancel: Option<&CancelFlag>,
) -> Result<Option<String>, RepoMirrorError> {
    resolve_saved_commit_tree_with_git(
        repos_dir,
        entry,
        issue_id,
        saved_commit,
        timeout,
        cancel,
        Path::new("git"),
    )
}

/// Variante de [`resolve_saved_commit_tree`] con binario `git` inyectable para tests (L-056).
pub fn resolve_saved_commit_tree_with_git(
    repos_dir: &Path,
    entry: &RepoEntry,
    issue_id: IssueId,
    saved_commit: &str,
    timeout: Duration,
    cancel: Option<&CancelFlag>,
    git_bin: &Path,
) -> Result<Option<String>, RepoMirrorError> {
    if !is_object_id(saved_commit) {
        return Ok(None);
    }
    let expected_commit = saved_commit.to_ascii_lowercase();
    let (owner, repo) = split_validated_name(&entry.name)?;
    let deadline = Instant::now() + timeout;
    let owner_dir = repos_dir.join(owner);
    match std::fs::symlink_metadata(&owner_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_owner_dir",
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "el directorio de dueño no es un directorio real",
                ),
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(RepoMirrorError::Io {
                operation: "stat_owner_dir",
                source,
            });
        }
    }

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock =
        match acquire_repo_lock_cancellable(&lock_path, &entry.name, timeout, deadline, cancel) {
            Ok(lock) => lock,
            Err(StreamGitError::Cancelled) => return Ok(None),
            Err(StreamGitError::Mirror(err)) => return Err(err),
            Err(StreamGitError::Consumer(())) => return Ok(None),
        };

    let mirror_path = owner_dir.join(format!("{repo}.git"));
    if !mirror_path.join("HEAD").is_file() {
        return Ok(None);
    }

    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());
    let branch_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    let branch_spec = format!("{branch_ref}^{{commit}}");
    let branch_cap = match run_git_capture_cancellable(
        git_bin,
        "rev_parse_branch",
        "",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new("--end-of-options"),
            OsStr::new(&branch_spec),
        ],
        MAX_STDOUT_BYTES,
        timeout,
        deadline,
        cancel,
    ) {
        Ok(cap) => cap,
        Err(StreamGitError::Cancelled) => return Ok(None),
        Err(StreamGitError::Mirror(err)) => return Err(err),
        Err(StreamGitError::Consumer(())) => return Ok(None),
    };
    if !branch_cap.success {
        return Ok(None);
    }
    let branch_tip = String::from_utf8_lossy(&branch_cap.stdout)
        .trim()
        .to_ascii_lowercase();
    if branch_tip != expected_commit {
        return Ok(None);
    }

    let tree_spec = format!("{expected_commit}^{{tree}}");
    let tree_cap = match run_git_capture_cancellable(
        git_bin,
        "rev_parse_tree",
        "",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new("--end-of-options"),
            OsStr::new(&tree_spec),
        ],
        MAX_STDOUT_BYTES,
        timeout,
        deadline,
        cancel,
    ) {
        Ok(cap) => cap,
        Err(StreamGitError::Cancelled) => return Ok(None),
        Err(StreamGitError::Mirror(err)) => return Err(err),
        Err(StreamGitError::Consumer(())) => return Ok(None),
    };
    if !tree_cap.success {
        return Ok(None);
    }
    let tree_id = String::from_utf8_lossy(&tree_cap.stdout)
        .trim()
        .to_ascii_lowercase();
    Ok(is_object_id(&tree_id).then_some(tree_id))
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
    match acquire_repo_lock_cancellable(lock_path, repo, timeout, deadline, None) {
        Ok(file) => Ok(file),
        Err(StreamGitError::Mirror(err)) => Err(err),
        Err(StreamGitError::Cancelled | StreamGitError::Consumer(())) => {
            unreachable!("sin cancelación ni consumidor")
        }
    }
}

pub(crate) fn acquire_repo_lock_cancellable(
    lock_path: &Path,
    repo: &str,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<File, StreamGitError<()>> {
    if cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(StreamGitError::Cancelled);
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|source| {
            StreamGitError::Mirror(RepoMirrorError::Io {
                operation: "open_lock",
                source,
            })
        })?;

    loop {
        if cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(StreamGitError::Cancelled);
        }
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(StreamGitError::Mirror(RepoMirrorError::LockTimeout {
                        repo: repo.to_owned(),
                        timeout,
                    }));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(LOCK_POLL_INTERVAL.min(remaining));
            }
            Err(TryLockError::Error(source)) => {
                return Err(StreamGitError::Mirror(RepoMirrorError::Io {
                    operation: "lock",
                    source,
                }));
            }
        }
    }
}

pub(crate) struct GitOutput {
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
}

pub(crate) struct GitCapture {
    pub exit_code: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) enum StreamGitError<E> {
    Mirror(RepoMirrorError),
    Cancelled,
    Consumer(E),
}

fn hardened_git_command(
    git_bin: &Path,
    allow_protocol: &str,
    extra_env: &[(&str, &OsStr)],
    args: &[&OsStr],
) -> Command {
    let mut cmd = Command::new(git_bin);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("HOME", "/dev/null");
    cmd.env("XDG_CONFIG_HOME", "/dev/null");
    cmd.env("XDG_CACHE_HOME", "/dev/null");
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
    cmd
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

    let mut cmd = hardened_git_command(git_bin, allow_protocol, extra_env, args);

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

/// Ejecuta `git` endurecido capturando `stdout` y `stderr` acotados y devolviendo el estado de
/// salida (éxito o falla), con corte inmediato del grupo de procesos ante `cancel` o `deadline`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_git_capture_cancellable(
    git_bin: &Path,
    operation: &'static str,
    allow_protocol: &str,
    extra_env: &[(&str, &OsStr)],
    args: &[&OsStr],
    max_stdout_bytes: usize,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<GitCapture, StreamGitError<()>> {
    if cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(StreamGitError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(StreamGitError::Mirror(RepoMirrorError::Timeout {
            operation,
            timeout,
        }));
    }

    let mut cmd = hardened_git_command(git_bin, allow_protocol, extra_env, args);
    let mut child = cmd
        .spawn()
        .map_err(|source| StreamGitError::Mirror(RepoMirrorError::Io { operation, source }))?;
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
                if cancel.is_some_and(CancelFlag::is_cancelled) {
                    kill_group_and_reap(&mut child, pgid);
                    if let Some(h) = stdout_reader {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return Err(StreamGitError::Cancelled);
                }
                let now = Instant::now();
                if now >= deadline {
                    kill_group_and_reap(&mut child, pgid);
                    if let Some(h) = stdout_reader {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return Err(StreamGitError::Mirror(RepoMirrorError::Timeout {
                        operation,
                        timeout,
                    }));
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
                return Err(StreamGitError::Mirror(RepoMirrorError::Io {
                    operation,
                    source,
                }));
            }
        }
    };

    ak_drivers::kill_group(pgid);
    let (stdout, _) = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(GitCapture {
        exit_code: status.code(),
        success: status.success(),
        stdout,
        stderr,
    })
}

/// Ejecuta `git` endurecido consumiendo su `stdout` en flujo desde un hilo lector, con corte
/// inmediato si el consumidor aborta (p. ej. tope superado), si se activa `cancel` o si vence
/// `deadline`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_git_stream<T, E, F>(
    git_bin: &Path,
    operation: &'static str,
    allow_protocol: &str,
    extra_env: &[(&str, &OsStr)],
    args: &[&OsStr],
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
    consumer: F,
) -> Result<T, StreamGitError<E>>
where
    T: Send + 'static,
    E: Send + 'static,
    F: FnOnce(std::process::ChildStdout) -> Result<T, E> + Send + 'static,
{
    if cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(StreamGitError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(StreamGitError::Mirror(RepoMirrorError::Timeout {
            operation,
            timeout,
        }));
    }

    let mut cmd = hardened_git_command(git_bin, allow_protocol, extra_env, args);
    let mut child = cmd
        .spawn()
        .map_err(|source| StreamGitError::Mirror(RepoMirrorError::Io { operation, source }))?;
    let pgid = i32::try_from(child.id()).unwrap_or(0);

    let abort_early = Arc::new(AtomicBool::new(false));
    let abort_flag = Arc::clone(&abort_early);
    let stdout_pipe = child.stdout.take().ok_or_else(|| {
        kill_group_and_reap(&mut child, pgid);
        StreamGitError::Mirror(RepoMirrorError::Io {
            operation,
            source: std::io::Error::other("stdout pipe ausente"),
        })
    })?;
    let stdout_reader = thread::spawn(move || {
        let res = consumer(stdout_pipe);
        if res.is_err() {
            abort_flag.store(true, Ordering::Release);
        }
        res
    });
    let stderr_reader = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || read_tail(pipe, MAX_STDERR_BYTES * 2)));

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if abort_early.load(Ordering::Acquire) {
                    kill_group_and_reap(&mut child, pgid);
                    let consumer_res = stdout_reader.join();
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return match consumer_res {
                        Ok(Err(err)) => Err(StreamGitError::Consumer(err)),
                        Ok(Ok(val)) => Ok(val),
                        Err(_) => Err(StreamGitError::Mirror(RepoMirrorError::Io {
                            operation,
                            source: std::io::Error::other("pánico en el lector de stdout"),
                        })),
                    };
                }
                if cancel.is_some_and(CancelFlag::is_cancelled) {
                    kill_group_and_reap(&mut child, pgid);
                    let _ = stdout_reader.join();
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return Err(StreamGitError::Cancelled);
                }
                let now = Instant::now();
                if now >= deadline {
                    kill_group_and_reap(&mut child, pgid);
                    let _ = stdout_reader.join();
                    if let Some(h) = stderr_reader {
                        let _ = h.join();
                    }
                    return Err(StreamGitError::Mirror(RepoMirrorError::Timeout {
                        operation,
                        timeout,
                    }));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(PROCESS_POLL_INTERVAL.min(remaining));
            }
            Err(source) => {
                kill_group_and_reap(&mut child, pgid);
                let _ = stdout_reader.join();
                if let Some(h) = stderr_reader {
                    let _ = h.join();
                }
                return Err(StreamGitError::Mirror(RepoMirrorError::Io {
                    operation,
                    source,
                }));
            }
        }
    };

    ak_drivers::kill_group(pgid);
    let consumer_res = stdout_reader.join().map_err(|_| {
        StreamGitError::Mirror(RepoMirrorError::Io {
            operation,
            source: std::io::Error::other("pánico en el lector de stdout"),
        })
    })?;
    let stderr_bytes = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let value = consumer_res.map_err(StreamGitError::Consumer)?;
    if !status.success() {
        return Err(StreamGitError::Mirror(RepoMirrorError::GitFailed {
            operation,
            exit_code: status.code(),
            stderr: tail_stderr(&stderr_bytes),
        }));
    }
    Ok(value)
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
