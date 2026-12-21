//! Publicación (`git push`) de un commit exacto de la rama del issue desde el espejo bare del
//! host hacia el origen registrado (T-16b, ADR-0074 §5.3).
//!
//! Invariantes de seguridad:
//! - Empuja **siempre** el SHA-1 exacto que devolvió el escaneo limpio (`<sha>:refs/heads/ak/issue-<id>`,
//!   sin `+`, nunca forzado), verificando antes bajo `<repo>.lock` que ese commit sigue siendo la
//!   punta de `refs/heads/ak/issue-<id>` en el espejo.
//! - Corre siempre desde el espejo (`--git-dir=<espejo>`, nunca desde el directorio de la corrida
//!   ni desde el sandbox), validando antes que `AK_REPOS_DIR`, `<dueño>`, `<espejo>`, `HEAD` y
//!   `config` no sean enlaces simbólicos y que `<espejo>/config` contenga solo las claves mínimas
//!   de `git init --bare` (H3, H5).
//! - Con origen local (`RepoOrigin::Local`), no se crea `GIT_ASKPASS` ni se expone el token en el
//!   entorno de ningún proceso hijo (H1: los hooks del repo destino heredan el entorno).
//! - Con origen HTTPS (`RepoOrigin::Https`), el token nunca va en `argv`, en ningún archivo ni en
//!   la configuración de `git`: se entrega mediante un ejecutable temporal `0700` de contenido fijo
//!   en `<AK_REPOS_DIR>/<dueño>/.askpass-<repo>/` (borrado siempre por guardia RAII bajo
//!   `<repo>.lock` y barrido al arrancar el worker, H3) que responde únicamente a los dos pedidos
//!   exactos de usuario y contraseña para la autoridad registrada (H2).
//! - Ningún error devuelve texto crudo de `git` ni la URL del origen; solo códigos estables
//!   `snake_case`.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::IssueId;
use ak_drivers::CancelFlag;
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_telemetry::Secret;
use chrono::{DateTime, Utc};

use crate::repo::{
    RepoMirrorError, StreamGitError, acquire_repo_lock_cancellable, askpass_temp_dir,
    issue_branch_name, remove_path_no_follow, run_git_capture_cancellable, split_validated_name,
};

/// Cantidad máxima de intentos de `git push` dentro de una misma verificación ante fallas
/// transitorias (1 intento inicial + 2 reintentos).
pub const MAX_PUSH_ATTEMPTS: u32 = 3;
/// Espera inicial entre reintentos ante fallas transitorias (duplica en cada reintento).
pub const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);
/// Margen mínimo antes del vencimiento de la credencial para no lanzar un `push` con un token a
/// punto de expirar.
pub const CREDENTIAL_EXPIRY_MARGIN: Duration = Duration::from_secs(15);

/// Variable de entorno privada del proceso `git push` (solo HTTPS) que recibe el token.
pub const ASKPASS_TOKEN_ENV: &str = "AK_GIT_PUSH_TOKEN";
/// Variable de entorno privada del proceso `git push` (solo HTTPS) que recibe el usuario.
pub const ASKPASS_USER_ENV: &str = "AK_GIT_PUSH_USER";
/// Variable de entorno privada del proceso `git push` (solo HTTPS) con la autoridad (`host[:puerto]`)
/// del origen registrado.
pub const ASKPASS_AUTHORITY_ENV: &str = "AK_GIT_PUSH_AUTHORITY";
/// Usuario fijo para tokens de instalación / PAT de GitHub vía HTTPS.
pub const DEFAULT_ASKPASS_USER: &str = "x-access-token";

const MAX_CAPTURE_STDOUT_BYTES: usize = 8192;
const MAX_MIRROR_CONFIG_BYTES: u64 = 16 * 1024;
const BACKOFF_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Contenido fijo del ejecutable temporal de `GIT_ASKPASS` (H2). No contiene el token ni secretos.
/// Responde únicamente a los dos pedidos exactos para la autoridad registrada y falla sin salida
/// ante cualquier otro pedido (otro host, proxy `http://`, esquema o texto inesperado).
const ASKPASS_SCRIPT: &str = concat!(
    "#!/bin/sh\n",
    "if [ \"$#\" -lt 1 ] || [ -z \"${AK_GIT_PUSH_AUTHORITY:-}\" ] || [ -z \"${AK_GIT_PUSH_USER:-}\" ]; then\n",
    "  exit 1\n",
    "fi\n",
    "if [ \"$1\" = \"Username for 'https://${AK_GIT_PUSH_AUTHORITY}': \" ]; then\n",
    "  printf '%s\\n' \"${AK_GIT_PUSH_USER}\"\n",
    "  exit 0\n",
    "fi\n",
    "if [ \"$1\" = \"Password for 'https://${AK_GIT_PUSH_USER}@${AK_GIT_PUSH_AUTHORITY}': \" ]; then\n",
    "  if [ -z \"${AK_GIT_PUSH_TOKEN:-}\" ]; then\n",
    "    exit 1\n",
    "  fi\n",
    "  printf '%s\\n' \"${AK_GIT_PUSH_TOKEN}\"\n",
    "  exit 0\n",
    "fi\n",
    "exit 1\n",
);

/// Entrada de [`publish_commit`] (pensada para `tokio::task::spawn_blocking`).
pub struct PublishRequest<'a> {
    pub repos_dir: &'a Path,
    pub entry: &'a RepoEntry,
    pub issue_id: IssueId,
    /// SHA-1 completo (40 hexadecimales minúscula) devuelto por el escaneo limpio.
    pub commit: &'a str,
    /// Secreto emitido por `Broker::issue_for_publish`. Solo se entrega a `git` si el origen es
    /// `RepoOrigin::Https`.
    pub token: &'a Secret<String>,
    /// Vencimiento de la credencial (acota el plazo total con margen).
    pub token_expires_at: DateTime<Utc>,
    /// Plazo total de la operación (`AK_REPO_GIT_TIMEOUT_SECS`).
    pub timeout: Duration,
    /// Máximo de intentos ante fallas transitorias (≥ 1).
    pub max_attempts: u32,
    /// Espera inicial antes del primer reintento transitorio.
    pub initial_backoff: Duration,
    /// Bandera de cancelación (lease perdido o parada de emergencia).
    pub cancel: Option<&'a CancelFlag>,
}

/// Resultado exitoso de publicar el commit exacto en el origen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    pub repo: String,
    pub branch: String,
    pub commit: String,
    pub attempts: u32,
    /// `true` si la rama remota ya estaba en ese commit exacto (idempotente).
    pub already_up_to_date: bool,
}

/// Error de publicación. Nunca contiene texto crudo de `git`, la URL del origen ni el token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PublishError {
    #[error("nombre de repositorio inválido")]
    InvalidRepoName,
    #[error("origen de repositorio inválido para publicar")]
    InvalidOrigin,
    #[error("commit inválido para publicar (se esperaba SHA-1 de 40 hexadecimales)")]
    InvalidCommit,
    #[error("el espejo del repositorio no existe en disco")]
    MirrorMissing,
    #[error("la configuración del espejo contiene claves no permitidas o es un enlace")]
    MirrorConfigUntrusted,
    #[error("el commit escaneado no existe en el espejo")]
    CommitMissing,
    #[error("la rama del issue no existe en el espejo")]
    BranchMissing,
    #[error("la rama del espejo se movió después del escaneo")]
    BranchMovedSinceScan,
    #[error("la credencial de publicación venció o no tiene margen suficiente")]
    CredentialExpired,
    #[error("venció el plazo esperando el candado del espejo")]
    LockTimeout,
    #[error("venció el plazo total de publicación tras {attempts} intento(s)")]
    Timeout { attempts: u32 },
    #[error("publicación cancelada")]
    Cancelled,
    #[error("error de E/S durante la publicación ({operation})")]
    Io { operation: &'static str },
    #[error("falla permanente al publicar ({code}) tras {attempts} intento(s)")]
    Permanent { code: &'static str, attempts: u32 },
    #[error("falla transitoria al publicar ({code}) tras agotar {attempts} intento(s)")]
    TransientExhausted { code: &'static str, attempts: u32 },
}

impl PublishError {
    /// Código estable `snake_case` apto para veredictos, eventos y métricas.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRepoName => "invalid_repo_name",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidCommit => "invalid_commit",
            Self::MirrorMissing => "mirror_missing",
            Self::MirrorConfigUntrusted => "mirror_config_untrusted",
            Self::CommitMissing => "commit_missing",
            Self::BranchMissing => "branch_missing",
            Self::BranchMovedSinceScan => "branch_moved_since_scan",
            Self::CredentialExpired => "credential_expired",
            Self::LockTimeout => "lock_timeout",
            Self::Timeout { .. } => "timeout",
            Self::Cancelled => "cancelled",
            Self::Io { .. } => "io_error",
            Self::Permanent { code, .. } | Self::TransientExhausted { code, .. } => code,
        }
    }

    /// Cantidad de intentos de `git push` ejecutados antes de fallar.
    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Timeout { attempts }
            | Self::Permanent { attempts, .. }
            | Self::TransientExhausted { attempts, .. } => *attempts,
            _ => 0,
        }
    }

    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

/// Publica el commit exacto de `req` desde el espejo bare hacia el origen registrado.
///
/// Bloqueante (`std::process`); pensada para llamarse desde `tokio::task::spawn_blocking`.
pub fn publish_commit(req: &PublishRequest<'_>) -> Result<PublishOutcome, PublishError> {
    publish_commit_with_git(req, Path::new("git"))
}

/// Variante de [`publish_commit`] con binario `git` inyectable para tests (L-056).
pub fn publish_commit_with_git(
    req: &PublishRequest<'_>,
    git_bin: &Path,
) -> Result<PublishOutcome, PublishError> {
    if req.cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(PublishError::Cancelled);
    }
    let (owner, repo) =
        split_validated_name(&req.entry.name).map_err(|_| PublishError::InvalidRepoName)?;
    if !is_sha1_hex(req.commit) {
        return Err(PublishError::InvalidCommit);
    }

    let https_authority = match &req.entry.origin {
        RepoOrigin::Local(_) => None,
        RepoOrigin::Https(url) => Some(extract_https_authority(url)?),
    };

    let usable_token = (req.token_expires_at - Utc::now())
        .to_std()
        .ok()
        .and_then(|rem| rem.checked_sub(CREDENTIAL_EXPIRY_MARGIN))
        .filter(|rem| !rem.is_zero())
        .ok_or(PublishError::CredentialExpired)?;
    let effective_timeout = req.timeout.min(usable_token);
    let deadline = Instant::now() + effective_timeout;

    // H3: comprobación estricta sin seguir enlaces simbólicos en toda la ruta del espejo.
    require_real_dir(req.repos_dir)?;
    let owner_dir = req.repos_dir.join(owner);
    require_real_dir(&owner_dir)?;

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock = acquire_repo_lock_cancellable(
        &lock_path,
        &req.entry.name,
        effective_timeout,
        deadline,
        req.cancel,
    )
    .map_err(|err| map_stream_err(err, 0))?;

    let mirror_path = owner_dir.join(format!("{repo}.git"));
    require_real_dir(&mirror_path)?;
    let has_head = std::fs::symlink_metadata(mirror_path.join("HEAD"))
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !has_head {
        return Err(PublishError::MirrorMissing);
    }

    // H5: validar `<espejo>/config` como dato plano antes de invocar `git` sobre el espejo.
    validate_mirror_config(&mirror_path)?;

    let branch = issue_branch_name(req.issue_id);
    let full_ref = format!("refs/heads/{branch}");
    verify_mirror_commit_and_tip(
        git_bin,
        &mirror_path,
        req.commit,
        &full_ref,
        effective_timeout,
        deadline,
        req.cancel,
    )?;

    // H1 y H3: solo con origen HTTPS se crea el ejecutable temporal bajo `<dueño>/.askpass-<repo>/`
    // y se pasan el token y la autoridad en el entorno del hijo. Con origen local no se crea nada
    // ni se entrega el token a ningún proceso.
    let askpass = match https_authority {
        Some(_) => Some(AskpassGuard::create_in(&owner_dir, repo)?),
        None => None,
    };

    let protocol = match &req.entry.origin {
        RepoOrigin::Local(_) => "file",
        RepoOrigin::Https(_) => "https",
    };
    let origin_arg: OsString = match &req.entry.origin {
        RepoOrigin::Local(path) => path.as_os_str().to_os_string(),
        RepoOrigin::Https(url) => OsString::from(url),
    };
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());
    // Refspec sin `+`: nunca forzado; empuja el SHA exacto escaneado, nunca el nombre de la rama.
    let refspec = format!("{}:{full_ref}", req.commit);

    let push_args: [&OsStr; 21] = [
        OsStr::new("-c"),
        OsStr::new("credential.useHttpPath=false"),
        OsStr::new("-c"),
        OsStr::new("http.followRedirects=false"),
        OsStr::new("-c"),
        OsStr::new("http.sslVerify=true"),
        OsStr::new("-c"),
        OsStr::new("http.proxy="),
        OsStr::new("-c"),
        OsStr::new("push.pushOption="),
        OsStr::new("-c"),
        OsStr::new("push.followTags=false"),
        OsStr::new("-c"),
        OsStr::new("push.recurseSubmodules=no"),
        git_dir_arg.as_os_str(),
        OsStr::new("push"),
        OsStr::new("--porcelain"),
        OsStr::new("--no-recurse-submodules"),
        OsStr::new("--"),
        origin_arg.as_os_str(),
        OsStr::new(&refspec),
    ];

    let mut extra_env: Vec<(&str, &OsStr)> = Vec::new();
    if let (Some(guard), Some(authority)) = (&askpass, https_authority) {
        extra_env.push(("GIT_ASKPASS", guard.script_path().as_os_str()));
        extra_env.push((ASKPASS_TOKEN_ENV, OsStr::new(req.token.expose())));
        extra_env.push((ASKPASS_USER_ENV, OsStr::new(DEFAULT_ASKPASS_USER)));
        extra_env.push((ASKPASS_AUTHORITY_ENV, OsStr::new(authority)));
    }

    let max_attempts = req.max_attempts.max(1);
    for attempt in 1..=max_attempts {
        if req.cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(PublishError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(PublishError::Timeout {
                attempts: attempt.saturating_sub(1),
            });
        }

        let capture = run_git_capture_cancellable(
            git_bin,
            "push",
            protocol,
            &extra_env,
            &push_args,
            MAX_CAPTURE_STDOUT_BYTES,
            effective_timeout,
            deadline,
            req.cancel,
        )
        .map_err(|err| map_stream_err(err, attempt))?;

        if capture.success {
            let stdout_str = String::from_utf8_lossy(&capture.stdout);
            let already_up_to_date = stdout_str.lines().any(|line| line.starts_with("=\t"));
            return Ok(PublishOutcome {
                repo: req.entry.name.clone(),
                branch,
                commit: req.commit.to_owned(),
                attempts: attempt,
                already_up_to_date,
            });
        }

        let class = classify_push_failure(&capture.stdout, &capture.stderr);
        tracing::warn!(
            repo = %req.entry.name,
            branch = %branch,
            commit = %req.commit,
            attempt,
            max_attempts,
            exit_code = ?capture.exit_code,
            reason = class.code(),
            permanent = class.is_permanent(),
            "falló git push desde el espejo"
        );

        match class {
            FailureClass::Permanent(code) => {
                return Err(PublishError::Permanent {
                    code,
                    attempts: attempt,
                });
            }
            FailureClass::Transient(code) => {
                if attempt >= max_attempts {
                    return Err(PublishError::TransientExhausted {
                        code,
                        attempts: attempt,
                    });
                }
                let factor = 1u32 << (attempt - 1).min(4);
                let delay = req.initial_backoff.saturating_mul(factor);
                sleep_cancellable(delay, deadline, req.cancel, attempt)?;
            }
        }
    }

    unreachable!("el bucle 1..=max_attempts siempre retorna")
}

fn require_real_dir(path: &Path) -> Result<(), PublishError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) | Err(_) => Err(PublishError::MirrorMissing),
    }
}

fn extract_https_authority(url: &str) -> Result<&str, PublishError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(PublishError::InvalidOrigin)?;
    let (authority, path) = rest.split_once('/').ok_or(PublishError::InvalidOrigin)?;
    if authority.is_empty()
        || path.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"'))
    {
        return Err(PublishError::InvalidOrigin);
    }
    Ok(authority)
}

/// Comprueba sin seguir enlaces simbólicos que `<espejo>/config` es un archivo regular y contiene
/// únicamente la sección `[core]` con las claves mínimas que escribe `git init --bare` (H5).
fn validate_mirror_config(mirror_path: &Path) -> Result<(), PublishError> {
    let config_path = mirror_path.join("config");
    let meta =
        std::fs::symlink_metadata(&config_path).map_err(|_| PublishError::MirrorConfigUntrusted)?;
    if !meta.file_type().is_file() || meta.len() > MAX_MIRROR_CONFIG_BYTES {
        return Err(PublishError::MirrorConfigUntrusted);
    }
    let file = File::open(&config_path).map_err(|_| PublishError::MirrorConfigUntrusted)?;
    let mut buf = Vec::new();
    file.take(MAX_MIRROR_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| PublishError::MirrorConfigUntrusted)?;
    if buf.len() as u64 > MAX_MIRROR_CONFIG_BYTES || buf.contains(&0) {
        return Err(PublishError::MirrorConfigUntrusted);
    }
    let text = String::from_utf8(buf).map_err(|_| PublishError::MirrorConfigUntrusted)?;
    validate_mirror_config_text(&text)
}

fn validate_mirror_config_text(text: &str) -> Result<(), PublishError> {
    let mut in_core = false;
    let mut saw_bare_true = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // Rechazamos continuaciones de línea o escapes que puedan ocultar directivas.
        if line.ends_with('\\') {
            return Err(PublishError::MirrorConfigUntrusted);
        }
        if line.starts_with('[') {
            let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return Err(PublishError::MirrorConfigUntrusted);
            };
            if inner.trim().eq_ignore_ascii_case("core")
                && !inner.contains('"')
                && !inner.chars().any(char::is_whitespace)
            {
                in_core = true;
                continue;
            }
            return Err(PublishError::MirrorConfigUntrusted);
        }

        if !in_core {
            return Err(PublishError::MirrorConfigUntrusted);
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(PublishError::MirrorConfigUntrusted);
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim().to_ascii_lowercase();
        match key.as_str() {
            "repositoryformatversion" if val == "0" => {}
            "bare" if val == "true" => {
                saw_bare_true = true;
            }
            "filemode" | "ignorecase" | "precomposeunicode" | "symlinks" | "logallrefupdates"
                if matches!(val.as_str(), "true" | "false") => {}
            _ => return Err(PublishError::MirrorConfigUntrusted),
        }
    }

    if !saw_bare_true {
        return Err(PublishError::MirrorConfigUntrusted);
    }
    Ok(())
}

fn verify_mirror_commit_and_tip(
    git_bin: &Path,
    mirror_path: &Path,
    expected_commit: &str,
    full_ref: &str,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<(), PublishError> {
    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());

    let commit_spec = format!("{expected_commit}^{{commit}}");
    let commit_out = run_git_capture_cancellable(
        git_bin,
        "rev-parse",
        "",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&commit_spec),
        ],
        MAX_CAPTURE_STDOUT_BYTES,
        timeout,
        deadline,
        cancel,
    )
    .map_err(|err| map_stream_err(err, 0))?;
    if !commit_out.success || String::from_utf8_lossy(&commit_out.stdout).trim() != expected_commit
    {
        return Err(PublishError::CommitMissing);
    }

    let ref_spec = format!("{full_ref}^{{commit}}");
    let tip_out = run_git_capture_cancellable(
        git_bin,
        "rev-parse",
        "",
        &[],
        &[
            git_dir_arg.as_os_str(),
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(&ref_spec),
        ],
        MAX_CAPTURE_STDOUT_BYTES,
        timeout,
        deadline,
        cancel,
    )
    .map_err(|err| map_stream_err(err, 0))?;
    if !tip_out.success {
        return Err(PublishError::BranchMissing);
    }
    let tip = String::from_utf8_lossy(&tip_out.stdout).trim().to_owned();
    if tip != expected_commit {
        return Err(PublishError::BranchMovedSinceScan);
    }
    Ok(())
}

/// Guardia RAII para el ejecutable temporal `0700` de `GIT_ASKPASS` en
/// `<AK_REPOS_DIR>/<dueño>/.askpass-<repo>/` (H3). Se crea siempre con `<repo>.lock` tomado y se
/// borra al salir del ámbito, incluso ante error, plazo vencido, cancelación o pánico.
struct AskpassGuard {
    dir: PathBuf,
    script: PathBuf,
}

impl AskpassGuard {
    fn create_in(owner_dir: &Path, repo: &str) -> Result<Self, PublishError> {
        let dir = askpass_temp_dir(owner_dir, repo);
        // Borra cualquier resto previo sin seguir enlaces simbólicos (siempre bajo `<repo>.lock`).
        remove_path_no_follow(&dir).map_err(|_| PublishError::Io {
            operation: "clean_askpass_dir",
        })?;
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| PublishError::Io {
                operation: "create_askpass_dir",
            })?;
        let script = dir.join("askpass.sh");
        let guard = Self { dir, script };
        std::fs::set_permissions(&guard.dir, Permissions::from_mode(0o700)).map_err(|_| {
            PublishError::Io {
                operation: "chmod_askpass_dir",
            }
        })?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&guard.script)
            .map_err(|_| PublishError::Io {
                operation: "create_askpass_script",
            })?;
        file.write_all(ASKPASS_SCRIPT.as_bytes())
            .map_err(|_| PublishError::Io {
                operation: "write_askpass_script",
            })?;
        file.sync_all().map_err(|_| PublishError::Io {
            operation: "sync_askpass_script",
        })?;
        drop(file);
        std::fs::set_permissions(&guard.script, Permissions::from_mode(0o700)).map_err(|_| {
            PublishError::Io {
                operation: "chmod_askpass_script",
            }
        })?;
        Ok(guard)
    }

    fn script_path(&self) -> &Path {
        &self.script
    }
}

impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let _ = remove_path_no_follow(&self.dir);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureClass {
    Permanent(&'static str),
    Transient(&'static str),
}

impl FailureClass {
    const fn code(self) -> &'static str {
        match self {
            Self::Permanent(code) | Self::Transient(code) => code,
        }
    }

    const fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent(_))
    }
}

/// Clasifica una falla de `git push --porcelain` en permanente (no reintentar) o transitoria
/// (reintentar hasta agotar el tope).
///
/// Precedencia (H3, H10):
/// 1. Salida `--porcelain` de `git`.
/// 2. Líneas propias de `git` en `stderr` (las que no empiezan por `remote:`): primero fallas
///    permanentes (empezando por `askpass_exec_failed`), después transitorias.
/// 3. Líneas `remote:` del servidor solo como respaldo cuando las líneas propias de `git` no
///    permitieron clasificar.
/// 4. Cualquier salida no reconocida se trata como transitoria (`transient_unknown`).
fn classify_push_failure(stdout: &[u8], stderr: &[u8]) -> FailureClass {
    let out_lower = String::from_utf8_lossy(stdout).to_ascii_lowercase();
    let err_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();

    // 1. Salida `--porcelain` (formato estable de git para rechazos por ref).
    for line in out_lower.lines() {
        if let Some(rest) = line.strip_prefix("!\t") {
            if rest.contains("[rejected]")
                && (rest.contains("non-fast-forward") || rest.contains("fetch first"))
            {
                return FailureClass::Permanent("non_fast_forward");
            }
            if rest.contains("protected branch")
                || rest.contains("gh006")
                || rest.contains("hook declined")
                || rest.contains("branch protection")
                || rest.contains("rule violations")
            {
                return FailureClass::Permanent("protected_branch");
            }
            if rest.contains("[remote rejected]") || rest.contains("[rejected]") {
                return FailureClass::Permanent("remote_rejected");
            }
        }
    }

    // 2. Separar líneas propias de git de las líneas `remote:` emitidas por el servidor (H10).
    let mut git_lines = String::new();
    let mut remote_lines = String::new();
    for line in err_lower.lines() {
        if line.trim_start().starts_with("remote:") {
            remote_lines.push_str(line);
            remote_lines.push('\n');
        } else {
            git_lines.push_str(line);
            git_lines.push('\n');
        }
    }

    if let Some(class) = classify_stderr_block(&git_lines, true) {
        return class;
    }
    if let Some(class) = classify_stderr_block(&remote_lines, false) {
        return class;
    }

    // Lo que no se puede clasificar se trata como transitorio hasta agotar el tope.
    FailureClass::Transient("transient_unknown")
}

fn classify_stderr_block(text: &str, check_askpass: bool) -> Option<FailureClass> {
    if text.is_empty() {
        return None;
    }
    // H3: si git no puede ejecutar el helper de `GIT_ASKPASS`, detectarlo antes que
    // `permission_denied` o `auth_failed`.
    if check_askpass && text.contains("cannot run ") {
        return Some(FailureClass::Permanent("askpass_exec_failed"));
    }

    // Fallas permanentes reconocibles.
    if text.contains("non-fast-forward") || text.contains("fetch first") {
        return Some(FailureClass::Permanent("non_fast_forward"));
    }
    if text.contains("protected branch")
        || text.contains("gh006")
        || text.contains("branch protection")
        || text.contains("rule violations")
        || text.contains("pre-receive hook declined")
        || text.contains("hook declined")
    {
        return Some(FailureClass::Permanent("protected_branch"));
    }
    if text.contains("authentication failed")
        || text.contains("invalid username or token")
        || text.contains("invalid username or password")
        || text.contains("bad credentials")
        || text.contains("could not read username")
        || text.contains("returned error: 401")
        || text.contains("http 401")
    {
        return Some(FailureClass::Permanent("auth_failed"));
    }
    if text.contains("permission to ")
        || text.contains("permission denied")
        || text.contains("write access to repository not granted")
        || text.contains("returned error: 403")
        || text.contains("http 403")
    {
        return Some(FailureClass::Permanent("permission_denied"));
    }
    if text.contains("repository not found")
        || (text.contains("repository '") && text.contains("' not found"))
        || text.contains("does not appear to be a git repository")
        || text.contains("not a git repository")
        || text.contains("returned error: 404")
        || text.contains("http 404")
    {
        return Some(FailureClass::Permanent("repo_not_found"));
    }
    if (text.contains("protocol '") && text.contains("is not allowed"))
        || text.contains("redirection")
        || text.contains("redirect")
    {
        return Some(FailureClass::Permanent("protocol_rejected"));
    }

    // Fallas transitorias reconocibles.
    if text.contains("returned error: 429")
        || text.contains("http 429")
        || text.contains("too many requests")
        || text.contains("rate limit")
    {
        return Some(FailureClass::Transient("rate_limited"));
    }
    if text.contains("returned error: 500")
        || text.contains("returned error: 502")
        || text.contains("returned error: 503")
        || text.contains("returned error: 504")
        || text.contains("http 500")
        || text.contains("http 502")
        || text.contains("http 503")
        || text.contains("http 504")
        || text.contains("internal server error")
        || text.contains("bad gateway")
        || text.contains("service unavailable")
        || text.contains("gateway timeout")
    {
        return Some(FailureClass::Transient("remote_server_error"));
    }
    if text.contains("could not resolve host")
        || text.contains("failed to connect")
        || text.contains("connection refused")
        || text.contains("connection reset")
        || text.contains("connection timed out")
        || text.contains("operation timed out")
        || text.contains("timed out")
        || text.contains("ssl_connect")
        || text.contains("early eof")
        || text.contains("the remote end hung up unexpectedly")
        || text.contains("unexpected disconnect")
        || text.contains("unable to access")
    {
        return Some(FailureClass::Transient("network_error"));
    }

    None
}

fn sleep_cancellable(
    delay: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
    attempts: u32,
) -> Result<(), PublishError> {
    let target = (Instant::now() + delay).min(deadline);
    loop {
        if cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(PublishError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(PublishError::Timeout { attempts });
        }
        if now >= target {
            return Ok(());
        }
        let step = target
            .saturating_duration_since(now)
            .min(BACKOFF_POLL_INTERVAL);
        thread::sleep(step);
    }
}

fn map_stream_err(err: StreamGitError<()>, attempts: u32) -> PublishError {
    match err {
        StreamGitError::Cancelled => PublishError::Cancelled,
        StreamGitError::Mirror(RepoMirrorError::LockTimeout { .. }) => PublishError::LockTimeout,
        StreamGitError::Mirror(RepoMirrorError::Timeout { .. }) => {
            PublishError::Timeout { attempts }
        }
        StreamGitError::Mirror(RepoMirrorError::Io { operation, .. }) => {
            PublishError::Io { operation }
        }
        StreamGitError::Mirror(_) => PublishError::Io { operation: "git" },
        StreamGitError::Consumer(()) => unreachable!("sin consumidor"),
    }
}

fn is_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_permanent_and_transient_failures() {
        assert_eq!(
            classify_push_failure(
                b"To https://example.test/a/b.git\n!\t0123:refs/heads/ak/issue-1\t[rejected] (non-fast-forward)\n",
                b"error: failed to push some refs"
            ),
            FailureClass::Permanent("non_fast_forward")
        );
        assert_eq!(
            classify_push_failure(
                b"!\t0123:refs/heads/ak/issue-1\t[remote rejected] (protected branch hook declined)\n",
                b""
            ),
            FailureClass::Permanent("protected_branch")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"error: cannot run /tmp/.askpass-api/askpass.sh: Permission denied\nfatal: could not read Username for 'https://example.test': terminal prompts disabled"
            ),
            FailureClass::Permanent("askpass_exec_failed")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"remote: Invalid username or token.\nfatal: Authentication failed for 'https://example.test/a/b.git/'"
            ),
            FailureClass::Permanent("auth_failed")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"remote: Permission to acme/api.git denied to bot.\nfatal: unable to access 'https://example.test/': The requested URL returned error: 403"
            ),
            FailureClass::Permanent("permission_denied")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"remote: Repository not found.\nfatal: repository 'https://example.test/' not found"
            ),
            FailureClass::Permanent("repo_not_found")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"fatal: unable to access 'https://example.test/': The requested URL returned error: 429"
            ),
            FailureClass::Transient("rate_limited")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"fatal: unable to access 'https://example.test/': The requested URL returned error: 503"
            ),
            FailureClass::Transient("remote_server_error")
        );
        assert_eq!(
            classify_push_failure(
                b"",
                b"fatal: unable to access 'https://example.test/': Could not resolve host: example.test"
            ),
            FailureClass::Transient("network_error")
        );
        // H10: texto en líneas `remote:` no convierte un corte de red propio de git en permanente.
        assert_eq!(
            classify_push_failure(
                b"",
                b"remote: notice: docs moved, follow redirect or check permission denied FAQ\nfatal: the remote end hung up unexpectedly"
            ),
            FailureClass::Transient("network_error")
        );
        assert_eq!(
            classify_push_failure(b"", b"algo completamente inesperado"),
            FailureClass::Transient("transient_unknown")
        );
    }

    #[test]
    fn validates_mirror_config_allowlist() {
        let valid = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\tignorecase = true\n\tprecomposeunicode = true\n";
        assert_eq!(validate_mirror_config_text(valid), Ok(()));

        for bad in [
            "[core]\n\tbare = false\n",
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n",
            "[core]\n\tbare = true\n\thooksPath = /tmp/h\n",
            "[core]\n\tbare = true\n[url \"https://evil.test/\"]\n\tpushInsteadOf = https://forge.test/\n",
            "[core]\n\tbare = true\n[http \"https://forge.test\"]\n\tsslVerify = false\n",
            "[core]\n\tbare = true\n[include]\n\tpath = /tmp/other\n",
        ] {
            assert_eq!(
                validate_mirror_config_text(bad),
                Err(PublishError::MirrorConfigUntrusted),
                "debe rechazar: {bad:?}"
            );
        }
    }
}
