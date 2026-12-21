//! Publicación (`git push`) de un commit exacto de la rama del issue desde el espejo bare del
//! host hacia el origen registrado (T-16b, ADR-0074 §5.3).
//!
//! Invariantes de seguridad:
//! - Empuja **siempre** el SHA-1 exacto que devolvió el escaneo limpio (`<sha>:refs/heads/ak/issue-<id>`,
//!   sin `+`, nunca forzado), verificando antes bajo `<repo>.lock` que ese commit sigue siendo la
//!   punta de `refs/heads/ak/issue-<id>` en el espejo.
//! - Corre siempre desde el espejo (`--git-dir=<espejo>`, nunca desde el directorio de la corrida
//!   ni desde el sandbox), con el `git` endurecido de [`crate::repo`], sin remotos configurados,
//!   sin seguir redirecciones (`http.followRedirects=false`), sin tags y sin submódulos.
//! - El token nunca va en `argv`, en ningún archivo ni en la configuración de `git`: se entrega a
//!   través de un ejecutable temporal `0700` de contenido fijo (`GIT_ASKPASS`, borrado siempre por
//!   guardia RAII) que lee el token de `AK_GIT_PUSH_TOKEN`, presente únicamente en el entorno del
//!   proceso hijo `git push` de esa invocación.
//! - Ningún error devuelve texto crudo de `git` ni la URL del origen; solo códigos estables
//!   `snake_case`.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::IssueId;
use ak_drivers::CancelFlag;
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_telemetry::Secret;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::repo::{
    RepoMirrorError, StreamGitError, acquire_repo_lock_cancellable, issue_branch_name,
    remove_path_no_follow, run_git_capture_cancellable, split_validated_name,
};

/// Cantidad máxima de intentos de `git push` dentro de una misma verificación ante fallas
/// transitorias (1 intento inicial + 2 reintentos).
pub const MAX_PUSH_ATTEMPTS: u32 = 3;
/// Espera inicial entre reintentos ante fallas transitorias (duplica en cada reintento).
pub const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);
/// Margen mínimo antes del vencimiento de la credencial para no lanzar un `push` con un token a
/// punto de expirar.
pub const CREDENTIAL_EXPIRY_MARGIN: Duration = Duration::from_secs(15);

/// Variable de entorno privada del proceso `git push` que recibe el token.
pub const ASKPASS_TOKEN_ENV: &str = "AK_GIT_PUSH_TOKEN";
/// Variable de entorno privada del proceso `git push` que recibe el usuario del token.
pub const ASKPASS_USER_ENV: &str = "AK_GIT_PUSH_USER";
/// Usuario fijo para tokens de instalación / PAT de GitHub vía HTTPS.
pub const DEFAULT_ASKPASS_USER: &str = "x-access-token";

const MAX_CAPTURE_STDOUT_BYTES: usize = 8192;
const BACKOFF_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Contenido fijo del ejecutable temporal de `GIT_ASKPASS`. No contiene el token ni secretos.
const ASKPASS_SCRIPT: &str = "#!/bin/sh\ncase \"$1\" in\n  *Username*|*username*) printf '%s\\n' \"${AK_GIT_PUSH_USER:-x-access-token}\" ;;\n  *) printf '%s\\n' \"${AK_GIT_PUSH_TOKEN}\" ;;\nesac\n";

/// Entrada de [`publish_commit`] (pensada para `tokio::task::spawn_blocking`).
pub struct PublishRequest<'a> {
    pub repos_dir: &'a Path,
    pub entry: &'a RepoEntry,
    pub issue_id: IssueId,
    /// SHA-1 completo (40 hexadecimales minúscula) devuelto por el escaneo limpio.
    pub commit: &'a str,
    /// Secreto emitido por `Broker::issue_for_publish`.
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
    #[error("commit inválido para publicar (se esperaba SHA-1 de 40 hexadecimales)")]
    InvalidCommit,
    #[error("el espejo del repositorio no existe en disco")]
    MirrorMissing,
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
            Self::InvalidCommit => "invalid_commit",
            Self::MirrorMissing => "mirror_missing",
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

    let usable_token = (req.token_expires_at - Utc::now())
        .to_std()
        .ok()
        .and_then(|rem| rem.checked_sub(CREDENTIAL_EXPIRY_MARGIN))
        .filter(|rem| !rem.is_zero())
        .ok_or(PublishError::CredentialExpired)?;
    let effective_timeout = req.timeout.min(usable_token);
    let deadline = Instant::now() + effective_timeout;

    let owner_dir = req.repos_dir.join(owner);
    let mirror_path = owner_dir.join(format!("{repo}.git"));
    match std::fs::symlink_metadata(&owner_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) | Err(_) => return Err(PublishError::MirrorMissing),
    }

    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock = acquire_repo_lock_cancellable(
        &lock_path,
        &req.entry.name,
        effective_timeout,
        deadline,
        req.cancel,
    )
    .map_err(|err| map_stream_err(err, 0))?;

    let has_head = std::fs::symlink_metadata(mirror_path.join("HEAD"))
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !has_head {
        return Err(PublishError::MirrorMissing);
    }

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

    let askpass = AskpassGuard::create()?;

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

    let push_args: [&OsStr; 13] = [
        OsStr::new("-c"),
        OsStr::new("http.followRedirects=false"),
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

    let extra_env: [(&str, &OsStr); 3] = [
        ("GIT_ASKPASS", askpass.script_path().as_os_str()),
        (ASKPASS_TOKEN_ENV, OsStr::new(req.token.expose())),
        (ASKPASS_USER_ENV, OsStr::new(DEFAULT_ASKPASS_USER)),
    ];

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

/// Guardia RAII para el ejecutable temporal `0700` de `GIT_ASKPASS`. Se borra al salir del ámbito,
/// incluso ante error, plazo vencido, cancelación o pánico.
struct AskpassGuard {
    dir: PathBuf,
    script: PathBuf,
}

impl AskpassGuard {
    fn create() -> Result<Self, PublishError> {
        let dir = std::env::temp_dir().join(format!(".ak-askpass-{}", Uuid::now_v7()));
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
/// (reintentar hasta agotar el tope). Lo que no se reconoce se trata como transitorio
/// (`transient_unknown`).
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

    // 2. Fallas permanentes reconocibles en stderr.
    if err_lower.contains("non-fast-forward") || err_lower.contains("fetch first") {
        return FailureClass::Permanent("non_fast_forward");
    }
    if err_lower.contains("protected branch")
        || err_lower.contains("gh006")
        || err_lower.contains("branch protection")
        || err_lower.contains("rule violations")
        || err_lower.contains("pre-receive hook declined")
        || err_lower.contains("hook declined")
    {
        return FailureClass::Permanent("protected_branch");
    }
    if err_lower.contains("authentication failed")
        || err_lower.contains("invalid username or token")
        || err_lower.contains("invalid username or password")
        || err_lower.contains("bad credentials")
        || err_lower.contains("could not read username")
        || err_lower.contains("returned error: 401")
        || err_lower.contains("http 401")
    {
        return FailureClass::Permanent("auth_failed");
    }
    if err_lower.contains("permission to ")
        || err_lower.contains("permission denied")
        || err_lower.contains("write access to repository not granted")
        || err_lower.contains("returned error: 403")
        || err_lower.contains("http 403")
    {
        return FailureClass::Permanent("permission_denied");
    }
    if err_lower.contains("repository not found")
        || err_lower.contains("does not appear to be a git repository")
        || err_lower.contains("not a git repository")
        || err_lower.contains("returned error: 404")
        || err_lower.contains("http 404")
    {
        return FailureClass::Permanent("repo_not_found");
    }
    if (err_lower.contains("protocol '") && err_lower.contains("is not allowed"))
        || err_lower.contains("redirection")
        || err_lower.contains("redirect")
    {
        return FailureClass::Permanent("protocol_rejected");
    }

    // 3. Fallas transitorias reconocibles en stderr.
    if err_lower.contains("returned error: 429")
        || err_lower.contains("http 429")
        || err_lower.contains("too many requests")
        || err_lower.contains("rate limit")
    {
        return FailureClass::Transient("rate_limited");
    }
    if err_lower.contains("returned error: 500")
        || err_lower.contains("returned error: 502")
        || err_lower.contains("returned error: 503")
        || err_lower.contains("returned error: 504")
        || err_lower.contains("http 500")
        || err_lower.contains("http 502")
        || err_lower.contains("http 503")
        || err_lower.contains("http 504")
        || err_lower.contains("internal server error")
        || err_lower.contains("bad gateway")
        || err_lower.contains("service unavailable")
        || err_lower.contains("gateway timeout")
    {
        return FailureClass::Transient("remote_server_error");
    }
    if err_lower.contains("could not resolve host")
        || err_lower.contains("failed to connect")
        || err_lower.contains("connection refused")
        || err_lower.contains("connection reset")
        || err_lower.contains("connection timed out")
        || err_lower.contains("operation timed out")
        || err_lower.contains("timed out")
        || err_lower.contains("ssl_connect")
        || err_lower.contains("early eof")
        || err_lower.contains("the remote end hung up unexpectedly")
        || err_lower.contains("unexpected disconnect")
        || err_lower.contains("unable to access")
    {
        return FailureClass::Transient("network_error");
    }

    // Lo que no se puede clasificar se trata como transitorio hasta agotar el tope.
    FailureClass::Transient("transient_unknown")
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
        assert_eq!(
            classify_push_failure(b"", b"algo completamente inesperado"),
            FailureClass::Transient("transient_unknown")
        );
    }
}
