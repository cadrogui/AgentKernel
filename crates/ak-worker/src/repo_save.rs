//! Ingesta segura y foto del árbol de trabajo hacia el espejo bare (ADR-0074 §4).
//!
//! Al cerrar una corrida, el agente tuvo escritura total sobre `<workdir>` (`.git/` incluido).
//! Este módulo trata `<workdir>` como entrada hostil:
//! 1. Valida la disposición de `<workdir>/.git` sin seguir enlaces simbólicos y lee `HEAD` y su
//!    ref como archivos planos, sin ejecutar nunca `git` sobre `<workdir>/.git`.
//! 2. Traslada los objetos alcanzables desde `HEAD` a un repo bare de cuarentena (`Q`) con
//!    recalculo de hashes y comprobación de conectividad (`receive.fsckObjects=true`).
//! 3. Decide el avance de `refs/heads/ak/issue-<issue_id>` exclusivamente sobre objetos ya
//!    verificados en `Q` y el espejo.
//! 4. Arma el árbol del directorio de trabajo en `Q` con las mismas reglas que `DiffCheck`
//!    (`--attr-source=<base>`, solo `<base>:.gitignore`, sin `.home`, rechazando gitlinks nuevos).
//! 5. Empuja el commit final de `Q` al espejo sin `+`, sin tags y con `receive.fsckObjects=true`.
//!
//! Precondición: ningún proceso de la corrida sigue vivo al llamar a [`save_run_branch`].

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ak_domain::{IssueId, RunId};
use ak_policy::repos::RepoEntry;
use chrono::{DateTime, Utc};

use crate::repo::{
    RepoMirrorError, acquire_repo_lock, ensure_dir_0700, issue_branch_name,
    resolve_commit_optional, run_git_bytes, split_validated_name, valid_branch_name,
};

/// Nombre de autor y committer de los commits de foto generados por la plataforma.
pub const SNAPSHOT_AUTHOR_NAME: &str = "AgentKernel";
/// Correo de autor y committer de los commits de foto generados por la plataforma.
pub const SNAPSHOT_AUTHOR_EMAIL: &str = "platform@agentkernel.local";
/// Prefijo canónico del mensaje de todo commit de foto.
pub const SNAPSHOT_MESSAGE_PREFIX: &str = "ak: snapshot working tree (run ";
/// Tope de bytes aceptados en un pack al ingerir objetos del clon hacia la cuarentena.
pub const MAX_QUARANTINE_PACK_BYTES: u64 = 256 * 1024 * 1024;
/// Tope por defecto de bytes sin comprimir de blobs nuevos o modificados en una foto (ADR-0074 §4).
pub const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

const MAX_REF_FILE_BYTES: u64 = 4096;
const MAX_PACKED_REFS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SMALL_STDOUT_BYTES: usize = 4096;
const MAX_LIST_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const GITLINK_MODE: &str = "160000";

/// Pedido para guardar la rama del issue desde el directorio de una corrida al espejo bare.
pub struct SaveRequest<'a> {
    pub repos_dir: &'a Path,
    pub entry: &'a RepoEntry,
    pub issue_id: IssueId,
    pub run_id: RunId,
    pub workdir: &'a Path,
    /// Fecha de autor y de commit de la foto (la pone quien llama: reloj del worker).
    pub now: DateTime<Utc>,
    pub timeout: Duration,
    /// Tope de bytes sin comprimir para los blobs nuevos o modificados del árbol de la foto.
    pub max_snapshot_bytes: u64,
}

/// Resultado de guardar la rama del issue en el espejo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedBranch {
    /// Commit que quedó en `refs/heads/ak/issue-<id>` del espejo.
    pub commit: String,
    /// `HEAD` del clon leído como dato.
    pub head: String,
    /// La plataforma creó un commit de foto en esta llamada.
    pub snapshot: bool,
    /// Lo que había en la rama del espejo antes de la llamada.
    pub previous: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RepoSaveError {
    #[error("nombre de repositorio inválido: {0:?}")]
    InvalidRepoName(String),
    #[error("rama por defecto inválida para {repo}: {branch:?}")]
    InvalidDefaultBranch { repo: String, branch: String },
    #[error("espejo ausente para {repo} en {path}")]
    MirrorMissing { repo: String, path: PathBuf },
    #[error(
        "ruta del espejo no soportada en AK_REPOS_DIR ({path}): debe ser absoluta y sin saltos de línea ni NUL"
    )]
    UnsupportedMirrorPath { path: PathBuf },
    #[error("la rama por defecto {branch:?} no existe en el espejo de {repo}")]
    MissingDefaultBranch { repo: String, branch: String },
    #[error("disposición insegura de .git en el clon: {detail}")]
    UnsafeGitLayout { detail: String },
    #[error("HEAD inválido en el clon: {detail}")]
    InvalidHead { detail: String },
    #[error(
        "historia reescrita: la punta del espejo ({mirror_tip}) no es ancestro del HEAD del clon ({clone_head})"
    )]
    HistoryRewritten {
        mirror_tip: String,
        clone_head: String,
    },
    #[error(
        "historia sin relación entre el HEAD del clon ({clone_head}) y la rama por defecto {default_branch:?}"
    )]
    UnrelatedHistory {
        default_branch: String,
        clone_head: String,
    },
    #[error("repositorio anidado o gitlink no permitido en {path:?}")]
    NestedRepo { path: String },
    #[error("la foto del árbol de trabajo ({bytes} B) supera el tope de {max} B")]
    SnapshotTooLarge { bytes: u64, max: u64 },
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
    #[error("error de E/S en {operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
}

impl RepoSaveError {
    /// Código estable en `snake_case` para auditoría (`repo.save_failed`, sin texto de `git`).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRepoName(_) => "invalid_repo_name",
            Self::InvalidDefaultBranch { .. } => "invalid_default_branch",
            Self::MirrorMissing { .. } => "mirror_missing",
            Self::UnsupportedMirrorPath { .. } => "unsupported_mirror_path",
            Self::MissingDefaultBranch { .. } => "missing_default_branch",
            Self::UnsafeGitLayout { .. } => "unsafe_git_layout",
            Self::InvalidHead { .. } => "invalid_head",
            Self::HistoryRewritten { .. } => "history_rewritten",
            Self::UnrelatedHistory { .. } => "unrelated_history",
            Self::NestedRepo { .. } => "nested_repo",
            Self::SnapshotTooLarge { .. } => "snapshot_too_large",
            Self::LockTimeout { .. } => "lock_timeout",
            Self::Timeout { .. } => "timeout",
            Self::GitFailed { .. } => "git_failed",
            Self::Io { .. } => "io",
        }
    }
}

impl From<RepoMirrorError> for RepoSaveError {
    fn from(err: RepoMirrorError) -> Self {
        match err {
            RepoMirrorError::InvalidRepoName(name) => Self::InvalidRepoName(name),
            RepoMirrorError::InvalidDefaultBranch { repo, branch } => {
                Self::InvalidDefaultBranch { repo, branch }
            }
            RepoMirrorError::LockTimeout { repo, timeout } => Self::LockTimeout { repo, timeout },
            RepoMirrorError::Timeout { operation, timeout } => Self::Timeout { operation, timeout },
            RepoMirrorError::GitFailed {
                operation,
                exit_code,
                stderr,
            } => Self::GitFailed {
                operation,
                exit_code,
                stderr,
            },
            RepoMirrorError::MissingDefaultBranch { repo, branch } => {
                Self::MissingDefaultBranch { repo, branch }
            }
            RepoMirrorError::Io { operation, source } => Self::Io { operation, source },
        }
    }
}

/// Guarda `HEAD` y el árbol de trabajo de `req.workdir` en `refs/heads/ak/issue-<issue_id>` del
/// espejo bare (ADR-0074 §4).
///
/// Bloqueante (`std::process`); pensada para llamarse desde `tokio::task::spawn_blocking`.
/// Precondición: ningún proceso de la corrida sigue vivo.
pub fn save_run_branch(req: &SaveRequest<'_>) -> Result<SavedBranch, RepoSaveError> {
    save_run_branch_with_git(req, Path::new("git"))
}

/// Variante de [`save_run_branch`] con binario `git` inyectable para tests (L-056).
pub fn save_run_branch_with_git(
    req: &SaveRequest<'_>,
    git_bin: &Path,
) -> Result<SavedBranch, RepoSaveError> {
    let (owner, repo) = split_validated_name(&req.entry.name)?;
    if !valid_branch_name(&req.entry.default_branch) {
        return Err(RepoSaveError::InvalidDefaultBranch {
            repo: req.entry.name.clone(),
            branch: req.entry.default_branch.clone(),
        });
    }

    let deadline = Instant::now() + req.timeout;
    let owner_dir = req.repos_dir.join(owner);
    let mirror_path = owner_dir.join(format!("{repo}.git"));
    validate_mirror_path(&mirror_path)?;
    if !owner_dir.is_dir() {
        return Err(RepoSaveError::MirrorMissing {
            repo: req.entry.name.clone(),
            path: mirror_path,
        });
    }

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock = acquire_repo_lock(&lock_path, &req.entry.name, req.timeout, deadline)?;

    if !mirror_path.join("HEAD").is_file() {
        return Err(RepoSaveError::MirrorMissing {
            repo: req.entry.name.clone(),
            path: mirror_path,
        });
    }

    // Paso 1: validar `.git` y leer `HEAD` como dato sin invocar `git` sobre el clon.
    let clone_head = validate_and_read_clone_head(req.workdir)?;

    // Leer las puntas confiables del espejo (sin tocar la red ni sincronizar con el origen).
    let default_ref = format!("refs/heads/{}", req.entry.default_branch);
    let default_tip =
        resolve_commit_optional(git_bin, &mirror_path, &default_ref, req.timeout, deadline)?
            .ok_or_else(|| RepoSaveError::MissingDefaultBranch {
                repo: req.entry.name.clone(),
                branch: req.entry.default_branch.clone(),
            })?;

    let issue_branch = issue_branch_name(req.issue_id);
    let issue_ref = format!("refs/heads/{issue_branch}");
    let mirror_tip =
        resolve_commit_optional(git_bin, &mirror_path, &issue_ref, req.timeout, deadline)?;

    // Directorio temporal propio `0700` dentro de `<repos_dir>/<dueño>/`, limpiado al salir.
    let tmp_dir = owner_dir.join(format!(".save-{repo}-{}", req.run_id));
    if tmp_dir.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    let _guard = TempDirGuard::create(tmp_dir.clone())?;

    // Paso 2: cuarentena (`Q`) con el espejo como almacén alterno confiable.
    let quarantine = tmp_dir.join("q");
    let staging = tmp_dir.join("s");
    ingest_into_quarantine(
        git_bin,
        &quarantine,
        &staging,
        &mirror_path,
        req.workdir,
        &clone_head,
        &default_tip,
        mirror_tip.as_deref(),
        req.timeout,
        deadline,
    )?;

    // Paso 3: regla de avance (exclusivamente sobre objetos ya verificados en `Q`).
    let base_commit = merge_base_optional(
        git_bin,
        &quarantine,
        &clone_head,
        &default_tip,
        req.timeout,
        deadline,
    )?
    .ok_or_else(|| RepoSaveError::UnrelatedHistory {
        default_branch: req.entry.default_branch.clone(),
        clone_head: clone_head.clone(),
    })?;

    let plan = decide_advance_plan(
        git_bin,
        &quarantine,
        &clone_head,
        mirror_tip.as_deref(),
        req.timeout,
        deadline,
    )?;

    // Paso 4: foto del árbol de trabajo en `Q` con reglas de `DiffCheck`.
    let working_tree = build_working_tree(
        git_bin,
        &quarantine,
        &tmp_dir,
        req.workdir,
        &clone_head,
        &base_commit,
        req.max_snapshot_bytes,
        req.timeout,
        deadline,
    )?;

    let (final_commit, snapshot) = finalize_commit(
        git_bin,
        &quarantine,
        &plan,
        &working_tree,
        req.run_id,
        req.now,
        req.timeout,
        deadline,
    )?;

    // Paso 5: actualizar el espejo (sin `+`, sin tags, con `receive.fsckObjects=true`).
    if mirror_tip.as_deref() != Some(final_commit.as_str()) {
        push_quarantine_to_mirror(
            git_bin,
            &quarantine,
            &mirror_path,
            &final_commit,
            &issue_ref,
            req.timeout,
            deadline,
        )?;
    }

    Ok(SavedBranch {
        commit: final_commit,
        head: clone_head,
        snapshot,
        previous: mirror_tip,
    })
}

/// Guardia RAII que garantiza la eliminación del directorio temporal ante cualquier salida.
struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(path: PathBuf) -> Result<Self, RepoSaveError> {
        ensure_dir_0700(&path, "create_save_tmp_dir")?;
        Ok(Self { path })
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

enum AdvancePlan {
    /// Casos 1 y 2: un solo padre `P`. Si el árbol del trabajo coincide con `P^{tree}`,
    /// no se crea commit de foto y lo guardado es `P`.
    SingleParent(String),
    /// Caso 3: `H` y `T` divergieron pero `M..T` son solo commits de foto.
    /// Se crea siempre un commit de foto con padres `[T, H]`.
    MergeSnapshot {
        mirror_tip: String,
        clone_head: String,
    },
}

fn is_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_mirror_path(path: &Path) -> Result<(), RepoSaveError> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute() || bytes.iter().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(RepoSaveError::UnsupportedMirrorPath {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn validate_workdir_alternate_path(path: &Path) -> Result<(), RepoSaveError> {
    let bytes = path.as_os_str().as_bytes();
    if bytes
        .iter()
        .any(|b| matches!(b, b':' | b'"' | b'\'' | b'\n' | b'\r' | b'\0'))
    {
        return Err(RepoSaveError::UnsafeGitLayout {
            detail: "la ruta de workdir contiene caracteres prohibidos para alternates".to_owned(),
        });
    }
    Ok(())
}

/// Valida que `<workdir>/.git` tenga una disposición segura (sin enlaces, `alternates`,
/// `commondir`, `grafts`, `shallow`, ni `reftable`) y resuelve `HEAD` leyendo solo archivos
/// planos.
fn validate_and_read_clone_head(workdir: &Path) -> Result<String, RepoSaveError> {
    validate_workdir_alternate_path(workdir)?;
    require_real_dir(workdir, "workdir")?;

    let git_dir = workdir.join(".git");
    require_real_dir(&git_dir, ".git")?;

    let objects_dir = git_dir.join("objects");
    require_real_dir(&objects_dir, ".git/objects")?;

    let refs_dir = git_dir.join("refs");
    require_real_dir(&refs_dir, ".git/refs")?;

    let head_path = git_dir.join("HEAD");
    require_real_file(&head_path, ".git/HEAD")?;

    let packed_refs_path = git_dir.join("packed-refs");
    if let Some(meta) = stat_optional(&packed_refs_path, "stat_packed_refs")?
        && !meta.file_type().is_file()
    {
        return Err(RepoSaveError::UnsafeGitLayout {
            detail: ".git/packed-refs no es un archivo regular".to_owned(),
        });
    }

    // Si `.git/info` existe, no puede ser un enlace simbólico (ocultaría `.git/info/grafts`).
    let info_dir = git_dir.join("info");
    if let Some(meta) = stat_optional(&info_dir, "stat_git_info")?
        && !meta.file_type().is_dir()
    {
        return Err(RepoSaveError::UnsafeGitLayout {
            detail: ".git/info no es un directorio real".to_owned(),
        });
    }

    for forbidden in [
        "objects/info/alternates",
        "objects/info/http-alternates",
        "commondir",
        "info/grafts",
        "shallow",
        "reftable",
    ] {
        let path = git_dir.join(forbidden);
        if stat_optional(&path, "stat_forbidden_git_path")?.is_some() {
            return Err(RepoSaveError::UnsafeGitLayout {
                detail: format!("entrada prohibida presente: .git/{forbidden}"),
            });
        }
    }

    // Recorrer `.git/objects` entero: solo directorios reales y archivos regulares.
    validate_objects_tree(&objects_dir)?;

    let head_raw = read_bounded_utf8(&head_path, MAX_REF_FILE_BYTES, ".git/HEAD")?;
    let head_line = head_raw.trim_end_matches(['\r', '\n']);

    if is_sha1_hex(head_line) {
        return Ok(head_line.to_ascii_lowercase());
    }

    let Some(ref_target) = head_line.strip_prefix("ref: ") else {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("contenido de HEAD no reconocido: {head_line:?}"),
        });
    };

    let Some(branch) = ref_target.strip_prefix("refs/heads/") else {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("HEAD apunta fuera de refs/heads/: {ref_target:?}"),
        });
    };

    if !is_safe_head_branch(branch) {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("nombre de rama inválido en HEAD: {branch:?}"),
        });
    }

    resolve_clone_branch_ref(&git_dir, &refs_dir, &packed_refs_path, branch)
}

fn is_safe_head_branch(branch: &str) -> bool {
    if !valid_branch_name(branch) {
        return false;
    }
    branch
        .split('/')
        .all(|c| !c.is_empty() && !c.starts_with('.') && !c.ends_with(".lock"))
}

fn resolve_clone_branch_ref(
    git_dir: &Path,
    refs_dir: &Path,
    packed_refs_path: &Path,
    branch: &str,
) -> Result<String, RepoSaveError> {
    let heads_dir = refs_dir.join("heads");
    let loose_found = match stat_optional(&heads_dir, "stat_refs_heads")? {
        None => None,
        Some(meta) if !meta.file_type().is_dir() => {
            return Err(RepoSaveError::UnsafeGitLayout {
                detail: ".git/refs/heads no es un directorio real".to_owned(),
            });
        }
        Some(_) => {
            let mut cur = heads_dir;
            let components: Vec<&str> = branch.split('/').collect();
            let mut resolved = None;
            for (idx, comp) in components.iter().enumerate() {
                cur.push(comp);
                let is_last = idx + 1 == components.len();
                match stat_optional(&cur, "stat_loose_ref")? {
                    None => break,
                    Some(meta) if is_last => {
                        if !meta.file_type().is_file() {
                            return Err(RepoSaveError::UnsafeGitLayout {
                                detail: format!(
                                    "ref suelta no es un archivo regular: {}",
                                    cur.strip_prefix(git_dir).unwrap_or(&cur).display()
                                ),
                            });
                        }
                        resolved = Some(cur.clone());
                    }
                    Some(meta) => {
                        if !meta.file_type().is_dir() {
                            return Err(RepoSaveError::UnsafeGitLayout {
                                detail: format!(
                                    "componente de ref no es un directorio real: {}",
                                    cur.strip_prefix(git_dir).unwrap_or(&cur).display()
                                ),
                            });
                        }
                    }
                }
            }
            resolved
        }
    };

    if let Some(loose_path) = loose_found {
        let label = format!("refs/heads/{branch}");
        let raw = read_bounded_utf8(&loose_path, MAX_REF_FILE_BYTES, &label)?;
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.starts_with("ref:") {
            return Err(RepoSaveError::InvalidHead {
                detail: format!("ref simbólica encadenada prohibida en {label}"),
            });
        }
        if !is_sha1_hex(line) {
            return Err(RepoSaveError::InvalidHead {
                detail: format!("contenido inválido en {label}: {line:?}"),
            });
        }
        return Ok(line.to_ascii_lowercase());
    }

    // Respaldo: `.git/packed-refs`.
    if stat_optional(packed_refs_path, "stat_packed_refs")?.is_none() {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("ref refs/heads/{branch} no existe ni en refs/ ni en packed-refs"),
        });
    }
    let packed = read_bounded_utf8(packed_refs_path, MAX_PACKED_REFS_BYTES, ".git/packed-refs")?;
    let expected_ref = format!("refs/heads/{branch}");
    for raw_line in packed.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        if let Some((sha, name)) = line.split_once(' ')
            && name == expected_ref
        {
            if !is_sha1_hex(sha) {
                return Err(RepoSaveError::InvalidHead {
                    detail: format!("id inválido en packed-refs para {expected_ref}: {sha:?}"),
                });
            }
            return Ok(sha.to_ascii_lowercase());
        }
    }

    Err(RepoSaveError::InvalidHead {
        detail: format!("ref {expected_ref} no encontrada en packed-refs"),
    })
}

fn require_real_dir(path: &Path, label: &str) -> Result<(), RepoSaveError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RepoSaveError::UnsafeGitLayout {
                detail: format!("falta directorio obligatorio: {label}"),
            }
        } else {
            RepoSaveError::Io {
                operation: "stat_real_dir",
                source: err,
            }
        }
    })?;
    if !meta.file_type().is_dir() {
        return Err(RepoSaveError::UnsafeGitLayout {
            detail: format!("{label} no es un directorio real"),
        });
    }
    Ok(())
}

fn require_real_file(path: &Path, label: &str) -> Result<(), RepoSaveError> {
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            RepoSaveError::UnsafeGitLayout {
                detail: format!("falta archivo obligatorio: {label}"),
            }
        } else {
            RepoSaveError::Io {
                operation: "stat_real_file",
                source: err,
            }
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(RepoSaveError::UnsafeGitLayout {
            detail: format!("{label} no es un archivo regular"),
        });
    }
    Ok(())
}

fn stat_optional(
    path: &Path,
    operation: &'static str,
) -> Result<Option<std::fs::Metadata>, RepoSaveError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(RepoSaveError::Io { operation, source }),
    }
}

fn validate_objects_tree(objects_dir: &Path) -> Result<(), RepoSaveError> {
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|source| RepoSaveError::Io {
            operation: "read_objects_dir",
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| RepoSaveError::Io {
                operation: "read_objects_entry",
                source,
            })?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|source| RepoSaveError::Io {
                operation: "stat_objects_entry",
                source,
            })?;
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(path);
            } else if !ft.is_file() {
                let rel = path.strip_prefix(objects_dir).unwrap_or(&path);
                return Err(RepoSaveError::UnsafeGitLayout {
                    detail: format!(
                        "entrada no regular dentro de .git/objects: {}",
                        rel.display()
                    ),
                });
            }
        }
    }
    Ok(())
}

fn read_bounded_utf8(path: &Path, max_bytes: u64, label: &str) -> Result<String, RepoSaveError> {
    let file = File::open(path).map_err(|source| RepoSaveError::Io {
        operation: "open_ref_file",
        source,
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|source| RepoSaveError::Io {
            operation: "read_ref_file",
            source,
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("{label} supera el tope de {max_bytes} bytes"),
        });
    }
    String::from_utf8(buf).map_err(|_| RepoSaveError::InvalidHead {
        detail: format!("{label} no es UTF-8 válido"),
    })
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn receive_pack_cmd(git_bin: &Path, max_input_size: Option<u64>) -> String {
    let mut parts = vec![
        sh_quote(&git_bin.to_string_lossy()),
        "-c receive.fsckObjects=true".to_owned(),
        "-c transfer.fsckObjects=true".to_owned(),
        "-c core.hooksPath=/dev/null".to_owned(),
        "-c core.useReplaceRefs=false".to_owned(),
        "-c core.fsmonitor=false".to_owned(),
        "-c core.commitGraph=false".to_owned(),
        "-c core.multiPackIndex=false".to_owned(),
        "-c pack.useBitmaps=false".to_owned(),
        "-c gc.auto=0".to_owned(),
        "-c maintenance.auto=false".to_owned(),
    ];
    if let Some(limit) = max_input_size {
        parts.push(format!("-c receive.maxInputSize={limit}"));
    }
    parts.push("receive-pack".to_owned());
    parts.join(" ")
}

#[allow(clippy::too_many_arguments)]
fn ingest_into_quarantine(
    git_bin: &Path,
    quarantine: &Path,
    staging: &Path,
    mirror_path: &Path,
    workdir: &Path,
    clone_head: &str,
    default_tip: &str,
    mirror_tip: Option<&str>,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    init_bare_clean(git_bin, quarantine, timeout, deadline)?;
    init_bare_clean(git_bin, staging, timeout, deadline)?;

    // `Q` usa el almacén del espejo (confiable) como alterno para negociar solo objetos nuevos.
    let mirror_objects = mirror_path.join("objects");
    let alternates_path = quarantine.join("objects/info/alternates");
    let mut alt_bytes = mirror_objects.as_os_str().as_bytes().to_vec();
    alt_bytes.push(b'\n');
    std::fs::write(&alternates_path, alt_bytes).map_err(|source| RepoSaveError::Io {
        operation: "write_quarantine_alternates",
        source,
    })?;

    // Sembrar las puntas confiables en `Q` para que `push` solo empaquete objetos que el espejo
    // todavía no tiene.
    update_ref_in(
        git_bin,
        quarantine,
        "refs/ak/mirror-default",
        default_tip,
        timeout,
        deadline,
    )?;
    if let Some(tip) = mirror_tip {
        update_ref_in(
            git_bin,
            quarantine,
            "refs/ak/mirror-tip",
            tip,
            timeout,
            deadline,
        )?;
    }

    // Empujar `clone_head` desde el repo vacío `S` (con `<workdir>/.git/objects` como alterno de
    // solo lectura) hacia `Q` con `receive.fsckObjects=true` y tope de tamaño.
    let mut staging_git_dir = OsString::from("--git-dir=");
    staging_git_dir.push(staging.as_os_str());
    let clone_objects = workdir.join(".git/objects");
    let receive_pack = format!(
        "--receive-pack={}",
        receive_pack_cmd(git_bin, Some(MAX_QUARANTINE_PACK_BYTES))
    );
    let refspec = format!("{clone_head}:refs/heads/clone-head");

    run_git_bytes(
        git_bin,
        "quarantine_push",
        "file",
        &[(
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            clone_objects.as_os_str(),
        )],
        &[
            OsStr::new("-c"),
            OsStr::new("core.commitGraph=false"),
            OsStr::new("-c"),
            OsStr::new("core.multiPackIndex=false"),
            OsStr::new("-c"),
            OsStr::new("pack.useBitmaps=false"),
            OsStr::new("-c"),
            OsStr::new("transfer.fsckObjects=true"),
            OsStr::new("-c"),
            OsStr::new("gc.auto=0"),
            OsStr::new("-c"),
            OsStr::new("maintenance.auto=false"),
            staging_git_dir.as_os_str(),
            OsStr::new("push"),
            OsStr::new("--no-tags"),
            OsStr::new("--no-follow-tags"),
            OsStr::new("--recurse-submodules=no"),
            OsStr::new(&receive_pack),
            OsStr::new("--"),
            quarantine.as_os_str(),
            OsStr::new(&refspec),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;

    // Confirmar en `Q` que `clone_head` es efectivamente un commit verificado.
    let mut q_git_dir = OsString::from("--git-dir=");
    q_git_dir.push(quarantine.as_os_str());
    let out = run_git_bytes(
        git_bin,
        "cat_file_head",
        "file",
        &[],
        &[
            q_git_dir.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("-t"),
            OsStr::new(clone_head),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    if String::from_utf8_lossy(&out.stdout).trim() != "commit" {
        return Err(RepoSaveError::InvalidHead {
            detail: format!("{clone_head} no es un objeto commit"),
        });
    }

    Ok(())
}

fn init_bare_clean(
    git_bin: &Path,
    path: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    run_git_bytes(
        git_bin,
        "init_quarantine",
        "file",
        &[],
        &[
            OsStr::new("init"),
            OsStr::new("--bare"),
            OsStr::new("--quiet"),
            OsStr::new("--template="),
            OsStr::new("--"),
            path.as_os_str(),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(())
}

fn update_ref_in(
    git_bin: &Path,
    git_dir: &Path,
    ref_name: &str,
    sha: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    run_git_bytes(
        git_bin,
        "update_ref",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("update-ref"),
            OsStr::new(ref_name),
            OsStr::new(sha),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(())
}

fn merge_base_optional(
    git_bin: &Path,
    git_dir: &Path,
    a: &str,
    b: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<Option<String>, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    match run_git_bytes(
        git_bin,
        "merge_base",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new(a),
            OsStr::new(b),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    ) {
        Ok(out) => {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if is_sha1_hex(&sha) {
                Ok(Some(sha))
            } else {
                Ok(None)
            }
        }
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(1),
            stderr,
            ..
        }) if stderr.is_empty() => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn is_ancestor(
    git_bin: &Path,
    git_dir: &Path,
    ancestor: &str,
    descendant: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<bool, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(git_dir.as_os_str());
    match run_git_bytes(
        git_bin,
        "is_ancestor",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("merge-base"),
            OsStr::new("--is-ancestor"),
            OsStr::new(ancestor),
            OsStr::new(descendant),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    ) {
        Ok(_) => Ok(true),
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(1),
            stderr,
            ..
        }) if stderr.is_empty() => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn decide_advance_plan(
    git_bin: &Path,
    quarantine: &Path,
    clone_head: &str,
    mirror_tip: Option<&str>,
    timeout: Duration,
    deadline: Instant,
) -> Result<AdvancePlan, RepoSaveError> {
    let Some(tip) = mirror_tip else {
        // Caso 1: primera vez que se guarda la rama del issue.
        return Ok(AdvancePlan::SingleParent(clone_head.to_owned()));
    };

    if is_ancestor(git_bin, quarantine, tip, clone_head, timeout, deadline)? {
        // Caso 1: `T` es ancestro de `H` (o igual).
        return Ok(AdvancePlan::SingleParent(clone_head.to_owned()));
    }

    if is_ancestor(git_bin, quarantine, clone_head, tip, timeout, deadline)? {
        // Caso 2: `H` es ancestro propio de `T` (directorio reutilizado tras una foto anterior).
        if all_commits_are_snapshots(git_bin, quarantine, clone_head, tip, timeout, deadline)? {
            return Ok(AdvancePlan::SingleParent(tip.to_owned()));
        }
        return Err(RepoSaveError::HistoryRewritten {
            mirror_tip: tip.to_owned(),
            clone_head: clone_head.to_owned(),
        });
    }

    // Caso 3: `H` y `T` divergieron; se admite solo si todo `M..T` son commits de foto.
    if let Some(m) = merge_base_optional(git_bin, quarantine, clone_head, tip, timeout, deadline)?
        && all_commits_are_snapshots(git_bin, quarantine, &m, tip, timeout, deadline)?
    {
        return Ok(AdvancePlan::MergeSnapshot {
            mirror_tip: tip.to_owned(),
            clone_head: clone_head.to_owned(),
        });
    }

    // Caso 4: en `T` hay commits que no son fotos y que `H` no tiene.
    Err(RepoSaveError::HistoryRewritten {
        mirror_tip: tip.to_owned(),
        clone_head: clone_head.to_owned(),
    })
}

fn all_commits_are_snapshots(
    git_bin: &Path,
    quarantine: &Path,
    base: &str,
    tip: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<bool, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let range = format!("{base}..{tip}");
    let out = run_git_bytes(
        git_bin,
        "log_snapshots",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("log"),
            OsStr::new("-z"),
            OsStr::new("--format=%an%n%ae%n%cn%n%ce%n%B"),
            OsStr::new(&range),
        ],
        MAX_LIST_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    if out.stdout_truncated {
        return Ok(false);
    }

    let mut count = 0usize;
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(record) else {
            return Ok(false);
        };
        let mut lines = text.splitn(5, '\n');
        let Some(an) = lines.next() else {
            return Ok(false);
        };
        let Some(ae) = lines.next() else {
            return Ok(false);
        };
        let Some(cn) = lines.next() else {
            return Ok(false);
        };
        let Some(ce) = lines.next() else {
            return Ok(false);
        };
        let Some(body) = lines.next() else {
            return Ok(false);
        };
        if an != SNAPSHOT_AUTHOR_NAME
            || ae != SNAPSHOT_AUTHOR_EMAIL
            || cn != SNAPSHOT_AUTHOR_NAME
            || ce != SNAPSHOT_AUTHOR_EMAIL
            || !body.starts_with(SNAPSHOT_MESSAGE_PREFIX)
        {
            return Ok(false);
        }
        count += 1;
    }

    Ok(count > 0)
}

#[allow(clippy::too_many_arguments)]
fn build_working_tree(
    git_bin: &Path,
    quarantine: &Path,
    tmp_dir: &Path,
    workdir: &Path,
    clone_head: &str,
    base_commit: &str,
    max_snapshot_bytes: u64,
    timeout: Duration,
    deadline: Instant,
) -> Result<String, RepoSaveError> {
    let index_path = tmp_dir.join("index");
    let exclude_path = tmp_dir.join("exclude");
    let new_files_path = tmp_dir.join("new-files");

    // Extraer únicamente el `.gitignore` raíz de `B` (si no existe, archivo vacío).
    extract_base_gitignore(
        git_bin,
        quarantine,
        base_commit,
        &exclude_path,
        timeout,
        deadline,
    )?;

    let env: [(&str, &OsStr); 4] = [
        ("GIT_DIR", quarantine.as_os_str()),
        ("GIT_WORK_TREE", workdir.as_os_str()),
        ("GIT_INDEX_FILE", index_path.as_os_str()),
        ("GIT_LITERAL_PATHSPECS", OsStr::new("1")),
    ];
    let attr_source = format!("--attr-source={base_commit}");

    let run_wt = |op: &'static str,
                  extra_args: &[&OsStr],
                  max_out: usize|
     -> Result<crate::repo::GitOutput, RepoSaveError> {
        let mut args: Vec<&OsStr> = vec![
            OsStr::new(&attr_source),
            OsStr::new("-c"),
            OsStr::new("core.attributesFile=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("core.excludesFile=/dev/null"),
            OsStr::new("-c"),
            OsStr::new("core.commitGraph=false"),
            OsStr::new("-c"),
            OsStr::new("core.multiPackIndex=false"),
            OsStr::new("-c"),
            OsStr::new("pack.useBitmaps=false"),
            OsStr::new("-c"),
            OsStr::new("core.autocrlf=false"),
            OsStr::new("-c"),
            OsStr::new("core.ignorecase=false"),
            OsStr::new("-c"),
            OsStr::new("core.precomposeunicode=false"),
            OsStr::new("-c"),
            OsStr::new("core.filemode=true"),
            OsStr::new("-c"),
            OsStr::new("core.safecrlf=false"),
            OsStr::new("-c"),
            OsStr::new("gc.auto=0"),
            OsStr::new("-c"),
            OsStr::new("maintenance.auto=false"),
        ];
        args.extend_from_slice(extra_args);
        run_git_bytes(git_bin, op, "file", &env, &args, max_out, timeout, deadline)
            .map_err(Into::into)
    };

    // Partir del árbol de `H` y excluir `.home` si estaba en el índice.
    run_wt(
        "read_tree",
        &[OsStr::new("read-tree"), OsStr::new(clone_head)],
        MAX_SMALL_STDOUT_BYTES,
    )?;
    run_wt(
        "rm_home",
        &[
            OsStr::new("rm"),
            OsStr::new("--cached"),
            OsStr::new("--ignore-unmatch"),
            OsStr::new("-r"),
            OsStr::new("-q"),
            OsStr::new("--"),
            OsStr::new(".home"),
        ],
        MAX_SMALL_STDOUT_BYTES,
    )?;

    // Archivos sin seguimiento filtrados únicamente por `<B>:.gitignore`.
    let mut exclude_arg = OsString::from("--exclude-from=");
    exclude_arg.push(exclude_path.as_os_str());
    let untracked = run_wt(
        "ls_files_others",
        &[
            OsStr::new("ls-files"),
            OsStr::new("-z"),
            OsStr::new("--others"),
            exclude_arg.as_os_str(),
        ],
        MAX_LIST_STDOUT_BYTES,
    )?;
    if untracked.stdout_truncated {
        return Err(RepoSaveError::GitFailed {
            operation: "ls_files_others",
            exit_code: Some(0),
            stderr: format!(
                "la lista de archivos sin seguimiento superó {MAX_LIST_STDOUT_BYTES} B"
            ),
        });
    }

    let mut filtered_paths: Vec<u8> = Vec::new();
    let mut untracked_bytes: u64 = 0;
    for entry in untracked.stdout.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        // `.home` (sesión de la CLI en modo host) nunca entra en la foto.
        if entry == b".home" || entry.starts_with(b".home/") {
            continue;
        }
        // Sin `--directory`, `ls-files --others` emite una entrada terminada en `/` solo para un
        // repositorio git anidado (con o sin commits).
        if let Some(nested) = entry.strip_suffix(b"/") {
            return Err(RepoSaveError::NestedRepo {
                path: String::from_utf8_lossy(nested).into_owned(),
            });
        }
        // Comprobación rápida antes de hashear: suma de archivos regulares sin seguimiento.
        let full_path = workdir.join(OsStr::from_bytes(entry));
        if let Some(meta) = stat_optional(&full_path, "stat_untracked_file")?
            && meta.file_type().is_file()
        {
            untracked_bytes = untracked_bytes.saturating_add(meta.len());
            if untracked_bytes > max_snapshot_bytes {
                return Err(RepoSaveError::SnapshotTooLarge {
                    bytes: untracked_bytes,
                    max: max_snapshot_bytes,
                });
            }
        }
        filtered_paths.extend_from_slice(entry);
        filtered_paths.push(0);
    }

    run_wt(
        "add_tracked",
        &[OsStr::new("add"), OsStr::new("-u")],
        MAX_SMALL_STDOUT_BYTES,
    )?;

    if !filtered_paths.is_empty() {
        std::fs::write(&new_files_path, &filtered_paths).map_err(|source| RepoSaveError::Io {
            operation: "write_new_files",
            source,
        })?;
        let mut pathspec_arg = OsString::from("--pathspec-from-file=");
        pathspec_arg.push(new_files_path.as_os_str());
        run_wt(
            "add_untracked",
            &[
                OsStr::new("add"),
                OsStr::new("--force"),
                pathspec_arg.as_os_str(),
                OsStr::new("--pathspec-file-nul"),
            ],
            MAX_SMALL_STDOUT_BYTES,
        )?;
    }

    let tree_out = run_wt(
        "write_tree",
        &[OsStr::new("write-tree")],
        MAX_SMALL_STDOUT_BYTES,
    )?;
    let working_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();
    if !is_sha1_hex(&working_tree) {
        return Err(RepoSaveError::GitFailed {
            operation: "write_tree",
            exit_code: Some(0),
            stderr: format!("write-tree devolvió un id inesperado: {working_tree:?}"),
        });
    }

    // Rechazar cualquier gitlink (160000) que no esté idéntico (misma ruta e id) en `B`.
    let tree_gitlinks = list_gitlinks(git_bin, quarantine, &working_tree, timeout, deadline)?;
    if !tree_gitlinks.is_empty() {
        let base_gitlinks = list_gitlinks(git_bin, quarantine, base_commit, timeout, deadline)?;
        for (path, sha) in tree_gitlinks {
            if base_gitlinks.get(&path) != Some(&sha) {
                return Err(RepoSaveError::NestedRepo { path });
            }
        }
    }

    // Comprobación definitiva sobre los objetos de la cuarentena: suma de tamaños sin comprimir
    // de los blobs nuevos o distintos respecto del árbol de `HEAD`.
    check_snapshot_size(
        git_bin,
        quarantine,
        clone_head,
        &working_tree,
        max_snapshot_bytes,
        timeout,
        deadline,
    )?;

    Ok(working_tree)
}

fn extract_base_gitignore(
    git_bin: &Path,
    quarantine: &Path,
    base_commit: &str,
    exclude_path: &Path,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let spec = format!("{base_commit}:.gitignore");

    let exists = match run_git_bytes(
        git_bin,
        "check_base_gitignore",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("cat-file"),
            OsStr::new("-e"),
            OsStr::new(&spec),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    ) {
        Ok(_) => true,
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(_), ..
        }) => false,
        Err(err) => return Err(err.into()),
    };

    let bytes = if exists {
        let out = run_git_bytes(
            git_bin,
            "read_base_gitignore",
            "file",
            &[],
            &[
                git_dir_arg.as_os_str(),
                OsStr::new("cat-file"),
                OsStr::new("blob"),
                OsStr::new(&spec),
            ],
            MAX_LIST_STDOUT_BYTES,
            timeout,
            deadline,
        )?;
        out.stdout
    } else {
        Vec::new()
    };

    std::fs::write(exclude_path, bytes).map_err(|source| RepoSaveError::Io {
        operation: "write_base_gitignore",
        source,
    })
}

fn list_gitlinks(
    git_bin: &Path,
    quarantine: &Path,
    tree_ish: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<BTreeMap<String, String>, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let out = run_git_bytes(
        git_bin,
        "ls_tree",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("-z"),
            OsStr::new(tree_ish),
        ],
        MAX_LIST_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    if out.stdout_truncated {
        return Err(RepoSaveError::GitFailed {
            operation: "ls_tree",
            exit_code: Some(0),
            stderr: format!("ls-tree superó {MAX_LIST_STDOUT_BYTES} B"),
        });
    }

    let mut links = BTreeMap::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        // Formato de `ls-tree -z`: `<mode> <type> <sha>\t<path>`.
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let Ok(header) = std::str::from_utf8(&record[..tab]) else {
            continue;
        };
        let mut parts = header.split(' ');
        let Some(mode) = parts.next() else {
            continue;
        };
        if mode != GITLINK_MODE {
            continue;
        }
        let _kind = parts.next();
        let Some(sha) = parts.next() else {
            continue;
        };
        let path = String::from_utf8_lossy(&record[tab + 1..]).into_owned();
        links.insert(path, sha.to_owned());
    }
    Ok(links)
}

fn check_snapshot_size(
    git_bin: &Path,
    quarantine: &Path,
    clone_head: &str,
    working_tree: &str,
    max_snapshot_bytes: u64,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    let head_tree = resolve_tree(git_bin, quarantine, clone_head, timeout, deadline)?;
    if head_tree == working_tree {
        return Ok(());
    }
    let head_blobs = list_tree_blobs(git_bin, quarantine, &head_tree, timeout, deadline)?;
    let working_blobs = list_tree_blobs(git_bin, quarantine, working_tree, timeout, deadline)?;

    let mut total: u64 = 0;
    for (path, (sha, size)) in &working_blobs {
        if head_blobs.get(path).map(|(s, _)| s.as_str()) != Some(sha.as_str()) {
            total = total.saturating_add(*size);
            if total > max_snapshot_bytes {
                return Err(RepoSaveError::SnapshotTooLarge {
                    bytes: total,
                    max: max_snapshot_bytes,
                });
            }
        }
    }
    Ok(())
}

fn list_tree_blobs(
    git_bin: &Path,
    quarantine: &Path,
    tree: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<BTreeMap<Vec<u8>, (String, u64)>, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let out = run_git_bytes(
        git_bin,
        "ls_tree_sizes",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("ls-tree"),
            OsStr::new("-r"),
            OsStr::new("-l"),
            OsStr::new("-z"),
            OsStr::new(tree),
        ],
        MAX_LIST_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    if out.stdout_truncated {
        return Err(RepoSaveError::GitFailed {
            operation: "ls_tree_sizes",
            exit_code: Some(0),
            stderr: format!("ls-tree -l superó {MAX_LIST_STDOUT_BYTES} B"),
        });
    }

    let mut blobs = BTreeMap::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        // Formato de `ls-tree -l -z`: `<mode> <type> <sha> <size>\t<path>`.
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let Ok(header) = std::str::from_utf8(&record[..tab]) else {
            return Err(RepoSaveError::GitFailed {
                operation: "ls_tree_sizes",
                exit_code: Some(0),
                stderr: "cabecera no UTF-8 en ls-tree -l".to_owned(),
            });
        };
        let mut parts = header.split_whitespace();
        let Some(_mode) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        if kind != "blob" {
            continue;
        }
        let Some(sha) = parts.next() else {
            continue;
        };
        let Some(size_str) = parts.next() else {
            continue;
        };
        let size: u64 = size_str.parse().map_err(|_| RepoSaveError::GitFailed {
            operation: "ls_tree_sizes",
            exit_code: Some(0),
            stderr: format!("tamaño inválido en ls-tree -l: {size_str:?}"),
        })?;
        blobs.insert(record[tab + 1..].to_vec(), (sha.to_owned(), size));
    }
    Ok(blobs)
}

#[allow(clippy::too_many_arguments)]
fn finalize_commit(
    git_bin: &Path,
    quarantine: &Path,
    plan: &AdvancePlan,
    working_tree: &str,
    run_id: RunId,
    now: DateTime<Utc>,
    timeout: Duration,
    deadline: Instant,
) -> Result<(String, bool), RepoSaveError> {
    match plan {
        AdvancePlan::SingleParent(parent) => {
            let parent_tree = resolve_tree(git_bin, quarantine, parent, timeout, deadline)?;
            if parent_tree == working_tree {
                return Ok((parent.clone(), false));
            }
            let commit = create_snapshot_commit(
                git_bin,
                quarantine,
                working_tree,
                &[parent.as_str()],
                run_id,
                now,
                timeout,
                deadline,
            )?;
            Ok((commit, true))
        }
        AdvancePlan::MergeSnapshot {
            mirror_tip,
            clone_head,
        } => {
            let commit = create_snapshot_commit(
                git_bin,
                quarantine,
                working_tree,
                &[mirror_tip.as_str(), clone_head.as_str()],
                run_id,
                now,
                timeout,
                deadline,
            )?;
            Ok((commit, true))
        }
    }
}

fn resolve_tree(
    git_bin: &Path,
    quarantine: &Path,
    commit: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<String, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let spec = format!("{commit}^{{tree}}");
    let out = run_git_bytes(
        git_bin,
        "rev_parse_tree",
        "file",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&spec),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[allow(clippy::too_many_arguments)]
fn create_snapshot_commit(
    git_bin: &Path,
    quarantine: &Path,
    tree: &str,
    parents: &[&str],
    run_id: RunId,
    now: DateTime<Utc>,
    timeout: Duration,
    deadline: Instant,
) -> Result<String, RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let date = format!("{} +0000", now.timestamp());
    let message = format!("{SNAPSHOT_MESSAGE_PREFIX}{run_id})");

    let env: [(&str, &OsStr); 6] = [
        ("GIT_AUTHOR_NAME", OsStr::new(SNAPSHOT_AUTHOR_NAME)),
        ("GIT_AUTHOR_EMAIL", OsStr::new(SNAPSHOT_AUTHOR_EMAIL)),
        ("GIT_AUTHOR_DATE", OsStr::new(&date)),
        ("GIT_COMMITTER_NAME", OsStr::new(SNAPSHOT_AUTHOR_NAME)),
        ("GIT_COMMITTER_EMAIL", OsStr::new(SNAPSHOT_AUTHOR_EMAIL)),
        ("GIT_COMMITTER_DATE", OsStr::new(&date)),
    ];

    let mut args: Vec<&OsStr> = vec![
        OsStr::new("-c"),
        OsStr::new("commit.gpgsign=false"),
        git_dir_arg.as_os_str(),
        OsStr::new("commit-tree"),
        OsStr::new(tree),
    ];
    for parent in parents {
        args.push(OsStr::new("-p"));
        args.push(OsStr::new(parent));
    }
    args.push(OsStr::new("-m"));
    args.push(OsStr::new(&message));

    let out = run_git_bytes(
        git_bin,
        "commit_tree",
        "file",
        &env,
        &args,
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    let commit = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !is_sha1_hex(&commit) {
        return Err(RepoSaveError::GitFailed {
            operation: "commit_tree",
            exit_code: Some(0),
            stderr: format!("commit-tree devolvió un id inesperado: {commit:?}"),
        });
    }
    Ok(commit)
}

fn push_quarantine_to_mirror(
    git_bin: &Path,
    quarantine: &Path,
    mirror_path: &Path,
    final_commit: &str,
    issue_ref: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<(), RepoSaveError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(quarantine.as_os_str());
    let receive_pack = format!("--receive-pack={}", receive_pack_cmd(git_bin, None));
    // Sin `+`: git rechaza cualquier actualización que no sea avance rápido.
    let refspec = format!("{final_commit}:{issue_ref}");

    run_git_bytes(
        git_bin,
        "push_mirror",
        "file",
        &[],
        &[
            OsStr::new("-c"),
            OsStr::new("transfer.fsckObjects=true"),
            OsStr::new("-c"),
            OsStr::new("gc.auto=0"),
            OsStr::new("-c"),
            OsStr::new("maintenance.auto=false"),
            git_dir_arg.as_os_str(),
            OsStr::new("push"),
            OsStr::new("--no-tags"),
            OsStr::new("--no-follow-tags"),
            OsStr::new("--recurse-submodules=no"),
            OsStr::new(&receive_pack),
            OsStr::new("--"),
            mirror_path.as_os_str(),
            OsStr::new(&refspec),
        ],
        MAX_SMALL_STDOUT_BYTES,
        timeout,
        deadline,
    )?;
    Ok(())
}
