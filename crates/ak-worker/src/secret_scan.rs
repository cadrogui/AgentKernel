//! Escaneo de secretos previo a publicar la rama de un issue (T-14, ADR-0074 §5.2).
//!
//! Corre siempre en el host sobre el espejo bare (`--git-dir=<espejo>`, nunca sobre el directorio
//! de trabajo del agente ni dentro del sandbox), bajo el candado del repo y con el mismo `git`
//! endurecido de [`crate::repo`].
//!
//! Qué inspecciona para `refs/heads/ak/issue-<id>` contra `refs/heads/<default_branch>`:
//! 1. H53: presencia de `.home` en la raíz del árbol de la punta de la rama (directorio, archivo,
//!    enlace simbólico o gitlink).
//! 2. Cabeceras (autor, committer y cualquier cabecera extra) y mensajes de todos los commits en
//!    `<default_branch>..<branch>` (incluido el commit de foto), leyendo el formato crudo con `-z`.
//! 3. Nombres de todos los archivos agregados, modificados o con cambio de tipo en todos los
//!    commits de `<default_branch>..<branch>` mediante `--name-status -z` (sin entrecomillado).
//! 4. Diff completo de todos los commits en `<default_branch>..<branch>` (no solo el diff de la
//!    punta: un secreto agregado en un commit y borrado en el siguiente sigue en la historia y
//!    cuenta), decodificando también rutas entrecomilladas por `git` para informar la ubicación.
//!
//! Criterio de detección: aparición literal de cualquier valor secreto de la corrida
//! (`secret_values`, mismo criterio `SandboxEnv::redact(s) != s` que `ak_worker::memory`) más
//! `ak_domain::memory::find_secret`.
//!
//! Falla cerrado: cualquier contenido no escaneable (binario agregado/modificado, cabecera de
//! commit inesperada como `encoding`/`gpgsig`/extra, línea o flujo por encima de los topes, exceso
//! de commits, plazo vencido o error de `git`) devuelve error y nunca se toma como limpio. Ningún
//! hallazgo ni error incluye el texto que coincidió ni la línea.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ak_domain::IssueId;
use ak_domain::memory::{SecretRule, find_secret, is_invisible};
use ak_drivers::{CancelFlag, SandboxEnv};
use ak_policy::repos::RepoEntry;
use serde::{Deserialize, Serialize};

use crate::repo::{
    RepoMirrorError, StreamGitError, acquire_repo_lock_cancellable, issue_branch_name,
    run_git_bytes, run_git_stream, split_validated_name, valid_branch_name,
};

/// Tope por defecto de bytes totales leídos en flujo (mensajes + diffs) por escaneo.
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// Tope por defecto de bytes por línea antes de fallar cerrado.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Tope por defecto de commits en `<default_branch>..<branch>`.
pub const MAX_COMMITS: usize = 1000;
/// Tope de hallazgos detallados devueltos en [`ScanReport::findings`]; `total_findings` cuenta
/// todos los detectados.
pub const MAX_REPORTED_FINDINGS: usize = 20;

const MAX_REF_STDOUT_BYTES: usize = 4096;
const MAX_PATH_CHARS: usize = 256;
const RECORD_SEP: u8 = 0x1e;

/// Topes de memoria y tamaño del escaneo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_total_bytes: u64,
    pub max_line_bytes: usize,
    pub max_commits: usize,
    pub max_reported_findings: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: MAX_SCAN_BYTES,
            max_line_bytes: MAX_LINE_BYTES,
            max_commits: MAX_COMMITS,
            max_reported_findings: MAX_REPORTED_FINDINGS,
        }
    }
}

/// Entrada del escáner bloqueante (pensado para `tokio::task::spawn_blocking`).
pub struct ScanRequest<'a> {
    pub repos_dir: &'a Path,
    pub entry: &'a RepoEntry,
    pub issue_id: IssueId,
    /// Commit exacto guardado por esta corrida (`runs.saved_commit`, H6). Si está presente, el
    /// escáner exige bajo `<repo>.lock` que la punta de `refs/heads/ak/issue-<id>` coincida con
    /// este SHA-1 antes de escanear; si no coincide, falla cerrado con
    /// [`ScanError::BranchMovedSinceSave`].
    pub expected_commit: Option<&'a str>,
    /// Valores secretos de la corrida (entorno del agente filtrado por `is_secret_name` más
    /// credenciales emitidas por el broker).
    pub secrets: &'a SandboxEnv,
    pub timeout: Duration,
    pub limits: ScanLimits,
    /// Bandera de corte compartida con el latido de verificación y la parada de emergencia.
    pub cancel: Option<&'a CancelFlag>,
}

/// Clase de un hallazgo del escaneo previo a publicar. Nunca lleva texto libre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    AwsAccessKey,
    GithubToken,
    GitlabToken,
    SlackToken,
    SlackWebhook,
    ApiKeySk,
    StripeKey,
    GoogleApiKey,
    PrivateKey,
    Jwt,
    AgentKernelKey,
    UrlCredentials,
    GenericAssignment,
    EnvironmentValue,
    /// Entrada `.home` presente en la raíz del árbol de la punta de la rama (H53).
    ForbiddenHome,
}

impl From<SecretRule> for FindingKind {
    fn from(rule: SecretRule) -> Self {
        match rule {
            SecretRule::AwsAccessKey => Self::AwsAccessKey,
            SecretRule::GithubToken => Self::GithubToken,
            SecretRule::GitlabToken => Self::GitlabToken,
            SecretRule::SlackToken => Self::SlackToken,
            SecretRule::SlackWebhook => Self::SlackWebhook,
            SecretRule::ApiKeySk => Self::ApiKeySk,
            SecretRule::StripeKey => Self::StripeKey,
            SecretRule::GoogleApiKey => Self::GoogleApiKey,
            SecretRule::PrivateKey => Self::PrivateKey,
            SecretRule::Jwt => Self::Jwt,
            SecretRule::AgentKernelKey => Self::AgentKernelKey,
            SecretRule::UrlCredentials => Self::UrlCredentials,
            SecretRule::GenericAssignment => Self::GenericAssignment,
            SecretRule::EnvironmentValue => Self::EnvironmentValue,
        }
    }
}

impl FindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "aws_access_key",
            Self::GithubToken => "github_token",
            Self::GitlabToken => "gitlab_token",
            Self::SlackToken => "slack_token",
            Self::SlackWebhook => "slack_webhook",
            Self::ApiKeySk => "api_key_sk",
            Self::StripeKey => "stripe_key",
            Self::GoogleApiKey => "google_api_key",
            Self::PrivateKey => "private_key",
            Self::Jwt => "jwt",
            Self::AgentKernelKey => "agentkernel_key",
            Self::UrlCredentials => "url_credentials",
            Self::GenericAssignment => "generic_assignment",
            Self::EnvironmentValue => "environment_value",
            Self::ForbiddenHome => "forbidden_home",
        }
    }
}

/// Campo de cabecera de un commit donde apareció un hallazgo. Nunca contiene el valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitHeaderField {
    AuthorName,
    AuthorEmail,
    CommitterName,
    CommitterEmail,
    ExtraHeader,
}

/// Dónde apareció un hallazgo. Nunca contiene el texto que coincidió ni la línea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingLocation {
    DiffLine {
        commit: String,
        path: String,
        line: usize,
    },
    CommitMessage {
        commit: String,
        line: usize,
    },
    CommitHeader {
        commit: String,
        field: CommitHeaderField,
    },
    /// El propio nombre del archivo coincidió con un secreto; se omite la ruta para no filtrarlo.
    FilePath {
        commit: String,
    },
    TreeEntry {
        commit: String,
        path: String,
    },
    BranchName,
}

/// Un hallazgo individual: clase y ubicación, nunca contenido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub class: FindingKind,
    pub location: FindingLocation,
}

/// Resultado de un escaneo limpio: fija qué commit exacto se escaneó y contra qué base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanScan {
    pub repo: String,
    pub branch: String,
    /// SHA-1 completo (40 hex) del commit escaneado en `refs/heads/ak/issue-<id>`.
    pub commit: String,
    /// SHA-1 completo (40 hex) de la base (`default_branch`) contra la que se comparó.
    pub base_commit: String,
}

/// Informe acotado cuando el escaneo encontró uno o más secretos o `.home` en la raíz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub repo: String,
    pub branch: String,
    /// SHA-1 completo (40 hex) del commit escaneado en `refs/heads/ak/issue-<id>`.
    pub commit: String,
    /// SHA-1 completo (40 hex) de la base (`default_branch`) contra la que se comparó.
    pub base_commit: String,
    pub findings: Vec<Finding>,
    pub total_findings: usize,
    pub truncated: bool,
    /// Clases distintas detectadas, ordenadas y sin duplicados.
    pub classes: Vec<FindingKind>,
}

/// Resultado de un escaneo que pudo ejecutarse hasta el final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Clean(CleanScan),
    Found(ScanReport),
}

/// Falla del escaneo (falla cerrado: nunca se toma como limpio).
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("nombre de repositorio inválido: {0:?}")]
    InvalidRepoName(String),
    #[error("rama por defecto inválida para {repo}: {branch:?}")]
    InvalidDefaultBranch { repo: String, branch: String },
    #[error("espejo ausente para {repo} en {path}")]
    MirrorMissing { repo: String, path: PathBuf },
    #[error("la rama por defecto {branch:?} no existe en el espejo de {repo}")]
    MissingDefaultBranch { repo: String, branch: String },
    #[error("la rama {branch:?} no existe en el espejo de {repo}")]
    MissingBranch { repo: String, branch: String },
    #[error(
        "la punta de la rama en el espejo ya no coincide con el commit guardado por la corrida"
    )]
    BranchMovedSinceSave,
    #[error("la rama contiene un archivo binario agregado o modificado que no se puede escanear")]
    BinaryFile,
    #[error("un commit de la rama contiene una cabecera no estándar o no escaneable")]
    UnexpectedCommitHeader,
    #[error("el escaneo superó el tope de {max} bytes")]
    LimitExceeded { max: u64 },
    #[error("una línea del escaneo superó el tope de {max} bytes")]
    LineTooLong { max: usize },
    #[error("la rama supera el tope de {max} commits respecto de la rama por defecto")]
    TooManyCommits { max: usize },
    #[error("venció el plazo ({timeout:?}) esperando el candado del espejo de {repo}")]
    LockTimeout { repo: String, timeout: Duration },
    #[error("venció el plazo ({timeout:?}) en git {operation}")]
    Timeout {
        operation: &'static str,
        timeout: Duration,
    },
    #[error("escaneo cancelado por pérdida de lease o parada de emergencia")]
    Cancelled,
    #[error("git {operation} falló durante el escaneo (código {exit_code:?})")]
    GitFailed {
        operation: &'static str,
        exit_code: Option<i32>,
    },
    #[error("error de E/S durante el escaneo en {operation}: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
}

impl ScanError {
    /// Código estable `snake_case` para veredictos, logs y `RunReport` (nunca incluye texto de
    /// `git` ni contenido del repo).
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRepoName(_) => "invalid_repo_name",
            Self::InvalidDefaultBranch { .. } => "invalid_default_branch",
            Self::MirrorMissing { .. } => "mirror_missing",
            Self::MissingDefaultBranch { .. } => "missing_default_branch",
            Self::MissingBranch { .. } => "missing_branch",
            Self::BranchMovedSinceSave => "branch_moved_since_save",
            Self::BinaryFile => "binary_file",
            Self::UnexpectedCommitHeader => "unexpected_commit_header",
            Self::LimitExceeded { .. } => "limit_exceeded",
            Self::LineTooLong { .. } => "line_too_long",
            Self::TooManyCommits { .. } => "too_many_commits",
            Self::LockTimeout { .. } => "lock_timeout",
            Self::Timeout { .. } => "timeout",
            Self::Cancelled => "cancelled",
            Self::GitFailed { .. } => "git_failed",
            Self::Io { .. } => "io_error",
        }
    }
}

/// Escanea la rama `ak/issue-<id>` en el espejo bare antes de publicar.
pub fn scan_branch(req: &ScanRequest<'_>) -> Result<ScanOutcome, ScanError> {
    scan_branch_with_git(req, Path::new("git"))
}

/// Variante con binario `git` inyectable para tests (L-056).
pub fn scan_branch_with_git(
    req: &ScanRequest<'_>,
    git_bin: &Path,
) -> Result<ScanOutcome, ScanError> {
    let (owner, repo) = split_validated_name(&req.entry.name)
        .map_err(|_| ScanError::InvalidRepoName(req.entry.name.clone()))?;
    if !valid_branch_name(&req.entry.default_branch) {
        return Err(ScanError::InvalidDefaultBranch {
            repo: req.entry.name.clone(),
            branch: req.entry.default_branch.clone(),
        });
    }

    let deadline = Instant::now() + req.timeout;
    let owner_dir = req.repos_dir.join(owner);
    let mirror_path = owner_dir.join(format!("{repo}.git"));
    if !mirror_path.join("HEAD").is_file() {
        return Err(ScanError::MirrorMissing {
            repo: req.entry.name.clone(),
            path: mirror_path,
        });
    }

    // Se serializa con `<repo>.lock` para leer refs y objetos coherentes sin competir con
    // `ensure_mirror`, `save_run_branch` o `maintain_mirror`.
    let lock_path = owner_dir.join(format!("{repo}.lock"));
    let _lock = acquire_repo_lock_cancellable(
        &lock_path,
        &req.entry.name,
        req.timeout,
        deadline,
        req.cancel,
    )
    .map_err(map_lock_error)?;

    if !mirror_path.join("HEAD").is_file() {
        return Err(ScanError::MirrorMissing {
            repo: req.entry.name.clone(),
            path: mirror_path,
        });
    }

    let mut git_dir_arg = OsString::from("--git-dir=");
    git_dir_arg.push(mirror_path.as_os_str());

    let default_ref = format!("refs/heads/{}^{{commit}}", req.entry.default_branch);
    let default_sha = resolve_required_commit(
        git_bin,
        git_dir_arg.as_os_str(),
        &default_ref,
        req.timeout,
        deadline,
        req.cancel,
    )?
    .ok_or_else(|| ScanError::MissingDefaultBranch {
        repo: req.entry.name.clone(),
        branch: req.entry.default_branch.clone(),
    })?;

    let branch = issue_branch_name(req.issue_id);
    let branch_ref = format!("refs/heads/{branch}^{{commit}}");
    let branch_sha = resolve_required_commit(
        git_bin,
        git_dir_arg.as_os_str(),
        &branch_ref,
        req.timeout,
        deadline,
        req.cancel,
    )?
    .ok_or_else(|| ScanError::MissingBranch {
        repo: req.entry.name.clone(),
        branch: branch.clone(),
    })?;

    if let Some(expected) = req.expected_commit
        && branch_sha != expected
    {
        return Err(ScanError::BranchMovedSinceSave);
    }

    let mut acc = FindingsAcc::new(req.limits.max_reported_findings);

    if let Some(rule) = detect_secret(&branch, req.secrets) {
        acc.push(Finding {
            class: rule.into(),
            location: FindingLocation::BranchName,
        });
    }

    // H53: rechaza cualquier entrada `.home` en la raíz del árbol de la punta (directorio,
    // archivo, enlace o gitlink).
    if tree_has_root_home(
        git_bin,
        git_dir_arg.as_os_str(),
        &branch_sha,
        req.timeout,
        deadline,
        req.cancel,
    )? {
        acc.push(Finding {
            class: FindingKind::ForbiddenHome,
            location: FindingLocation::TreeEntry {
                commit: short_sha(&branch_sha),
                path: ".home".to_owned(),
            },
        });
    }

    let range = format!("{default_sha}..{branch_sha}");
    let commit_count = count_commits(
        git_bin,
        git_dir_arg.as_os_str(),
        &range,
        req.limits.max_commits,
        req.timeout,
        deadline,
        req.cancel,
    )?;

    let mut remaining_bytes = req.limits.max_total_bytes;
    let mut saw_unexpected_header = false;
    let mut saw_binary = false;

    if commit_count > 0 {
        let (obj_acc, unexpected_header) = scan_commit_objects(
            git_bin,
            git_dir_arg.as_os_str(),
            &range,
            req.secrets,
            req.limits,
            &mut remaining_bytes,
            req.timeout,
            deadline,
            req.cancel,
        )?;
        acc.merge(obj_acc);
        saw_unexpected_header = unexpected_header;

        let paths_acc = scan_commit_paths(
            git_bin,
            git_dir_arg.as_os_str(),
            &range,
            req.secrets,
            req.limits,
            &mut remaining_bytes,
            req.timeout,
            deadline,
            req.cancel,
        )?;
        acc.merge(paths_acc);

        let (diff_acc, diff_binary) = scan_commit_diffs(
            git_bin,
            git_dir_arg.as_os_str(),
            &range,
            req.secrets,
            req.limits,
            &mut remaining_bytes,
            req.timeout,
            deadline,
            req.cancel,
        )?;
        acc.merge(diff_acc);
        saw_binary = diff_binary;
    }

    if acc.total_findings > 0 {
        return Ok(ScanOutcome::Found(acc.into_report(
            req.entry.name.clone(),
            branch,
            branch_sha,
            default_sha,
        )));
    }
    if saw_unexpected_header {
        return Err(ScanError::UnexpectedCommitHeader);
    }
    if saw_binary {
        return Err(ScanError::BinaryFile);
    }
    Ok(ScanOutcome::Clean(CleanScan {
        repo: req.entry.name.clone(),
        branch,
        commit: branch_sha,
        base_commit: default_sha,
    }))
}

fn detect_secret(text: &str, secrets: &SandboxEnv) -> Option<SecretRule> {
    if secrets.redact(text) != text {
        return Some(SecretRule::EnvironmentValue);
    }
    find_secret(text)
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(12).collect()
}

fn is_hex_sha40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sanitize_path(path: &str, secrets: &SandboxEnv) -> String {
    if detect_secret(path, secrets).is_some() {
        return "<redacted>".to_owned();
    }
    path.chars()
        .filter(|c| !is_invisible(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_PATH_CHARS)
        .collect()
}

struct FindingsAcc {
    max_reported: usize,
    findings: Vec<Finding>,
    total_findings: usize,
    classes: BTreeSet<FindingKind>,
}

impl FindingsAcc {
    fn new(max_reported: usize) -> Self {
        Self {
            max_reported,
            findings: Vec::new(),
            total_findings: 0,
            classes: BTreeSet::new(),
        }
    }

    fn push(&mut self, finding: Finding) {
        self.total_findings += 1;
        self.classes.insert(finding.class);
        if self.findings.len() < self.max_reported {
            self.findings.push(finding);
        }
    }

    fn merge(&mut self, other: Self) {
        self.total_findings += other.total_findings;
        self.classes.extend(other.classes);
        for finding in other.findings {
            if self.findings.len() >= self.max_reported {
                break;
            }
            self.findings.push(finding);
        }
    }

    fn into_report(
        self,
        repo: String,
        branch: String,
        commit: String,
        base_commit: String,
    ) -> ScanReport {
        let truncated = self.total_findings > self.findings.len();
        ScanReport {
            repo,
            branch,
            commit,
            base_commit,
            findings: self.findings,
            total_findings: self.total_findings,
            truncated,
            classes: self.classes.into_iter().collect(),
        }
    }
}

fn resolve_required_commit(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    rev_spec: &str,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<Option<String>, ScanError> {
    if cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(ScanError::Cancelled);
    }
    let res = run_git_bytes(
        git_bin,
        "rev-parse",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(rev_spec),
        ],
        MAX_REF_STDOUT_BYTES,
        timeout,
        deadline,
    );
    match res {
        Ok(out) => {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if sha.is_empty() {
                Ok(None)
            } else {
                Ok(Some(sha))
            }
        }
        Err(RepoMirrorError::GitFailed {
            exit_code: Some(1),
            stderr,
            ..
        }) if stderr.is_empty() => Ok(None),
        Err(err) => Err(map_mirror_error(err)),
    }
}

fn tree_has_root_home(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    commit_sha: &str,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<bool, ScanError> {
    if cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(ScanError::Cancelled);
    }
    let out = run_git_bytes(
        git_bin,
        "ls-tree",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("ls-tree"),
            OsStr::new("-z"),
            OsStr::new(commit_sha),
            OsStr::new("--"),
            OsStr::new(".home"),
        ],
        MAX_REF_STDOUT_BYTES,
        timeout,
        deadline,
    )
    .map_err(map_mirror_error)?;
    Ok(!out.stdout.is_empty())
}

fn count_commits(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    range: &str,
    max_commits: usize,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<usize, ScanError> {
    run_git_stream(
        git_bin,
        "rev-list",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("rev-list"),
            OsStr::new("--reverse"),
            OsStr::new(range),
        ],
        timeout,
        deadline,
        cancel,
        move |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut line = Vec::new();
            let mut count = 0usize;
            loop {
                line.clear();
                let n = read_bounded_line(&mut reader, &mut line, 128, "rev-list")?;
                if n == 0 {
                    break;
                }
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                count += 1;
                if count > max_commits {
                    return Err(ScanError::TooManyCommits { max: max_commits });
                }
            }
            Ok(count)
        },
    )
    .map_err(map_stream_error)
}

#[allow(clippy::too_many_arguments)]
fn scan_commit_objects(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    range: &str,
    secrets: &SandboxEnv,
    limits: ScanLimits,
    remaining_bytes: &mut u64,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<(FindingsAcc, bool), ScanError> {
    enum ParseState {
        ExpectCommitHeader,
        InHeaders,
        InBody,
    }

    let secrets_owned = secrets.clone();
    let budget = *remaining_bytes;
    let max_total = limits.max_total_bytes;
    let (acc, saw_unexpected_header, used) = run_git_stream(
        git_bin,
        "log-commits",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("log"),
            OsStr::new("--reverse"),
            OsStr::new("--no-use-mailmap"),
            OsStr::new("--encoding=none"),
            OsStr::new("--format=raw"),
            OsStr::new("-z"),
            OsStr::new(range),
        ],
        timeout,
        deadline,
        cancel,
        move |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            let mut acc = FindingsAcc::new(limits.max_reported_findings);
            let mut used = 0u64;
            let mut saw_unexpected_header = false;
            let mut state = ParseState::ExpectCommitHeader;
            let mut current_commit = String::new();
            let mut line_no = 0usize;

            loop {
                buf.clear();
                let (n, delim) = read_bounded_record(
                    &mut reader,
                    &mut buf,
                    limits.max_line_bytes,
                    b"\n\0",
                    "log-commits",
                )?;
                if n == 0 {
                    break;
                }
                used = used.saturating_add(n as u64);
                if used > budget {
                    return Err(ScanError::LimitExceeded { max: max_total });
                }

                if !(delim == Some(b'\0') && buf.is_empty()) {
                    let text = String::from_utf8_lossy(&buf);
                    let line = text.trim_end_matches('\r');
                    match state {
                        ParseState::ExpectCommitHeader => {
                            if let Some(sha) = line.strip_prefix("commit ")
                                && is_hex_sha40(sha)
                            {
                                current_commit = short_sha(sha);
                                state = ParseState::InHeaders;
                            } else if !line.is_empty() {
                                saw_unexpected_header = true;
                            }
                        }
                        ParseState::InHeaders => {
                            if line.is_empty() {
                                state = ParseState::InBody;
                                line_no = 0;
                            } else if let Some(sha) = line.strip_prefix("tree ")
                                && is_hex_sha40(sha)
                            {
                                // Validado por fsck como SHA-1 hexadecimal.
                            } else if let Some(sha) = line.strip_prefix("parent ")
                                && is_hex_sha40(sha)
                            {
                                // Validado por fsck como SHA-1 hexadecimal.
                            } else if let Some(val) = line.strip_prefix("author ") {
                                scan_ident_header(
                                    val,
                                    &current_commit,
                                    CommitHeaderField::AuthorName,
                                    CommitHeaderField::AuthorEmail,
                                    &secrets_owned,
                                    &mut acc,
                                );
                            } else if let Some(val) = line.strip_prefix("committer ") {
                                scan_ident_header(
                                    val,
                                    &current_commit,
                                    CommitHeaderField::CommitterName,
                                    CommitHeaderField::CommitterEmail,
                                    &secrets_owned,
                                    &mut acc,
                                );
                            } else {
                                // Cabeceras extra (`encoding`, `gpgsig`, `mergetag`, cabeceras
                                // personalizadas y sus líneas de continuación): se escanean primero
                                // por si contienen un secreto detectable y además hacen fallar
                                // cerrado el escaneo.
                                saw_unexpected_header = true;
                                if let Some(rule) = detect_secret(line, &secrets_owned) {
                                    acc.push(Finding {
                                        class: rule.into(),
                                        location: FindingLocation::CommitHeader {
                                            commit: current_commit.clone(),
                                            field: CommitHeaderField::ExtraHeader,
                                        },
                                    });
                                }
                            }
                        }
                        ParseState::InBody => {
                            line_no += 1;
                            let msg_line = line.strip_prefix("    ").unwrap_or(line);
                            if let Some(rule) = detect_secret(msg_line, &secrets_owned) {
                                acc.push(Finding {
                                    class: rule.into(),
                                    location: FindingLocation::CommitMessage {
                                        commit: current_commit.clone(),
                                        line: line_no,
                                    },
                                });
                            }
                        }
                    }
                }

                if delim == Some(b'\0') {
                    state = ParseState::ExpectCommitHeader;
                    current_commit.clear();
                    line_no = 0;
                }
            }
            Ok((acc, saw_unexpected_header, used))
        },
    )
    .map_err(map_stream_error)?;

    *remaining_bytes = remaining_bytes.saturating_sub(used);
    Ok((acc, saw_unexpected_header))
}

fn scan_ident_header(
    value: &str,
    commit: &str,
    name_field: CommitHeaderField,
    email_field: CommitHeaderField,
    secrets: &SandboxEnv,
    acc: &mut FindingsAcc,
) {
    if let Some((name, email)) = parse_ident_name_email(value) {
        if let Some(rule) = detect_secret(name, secrets) {
            acc.push(Finding {
                class: rule.into(),
                location: FindingLocation::CommitHeader {
                    commit: commit.to_owned(),
                    field: name_field,
                },
            });
        }
        if let Some(rule) = detect_secret(email, secrets) {
            acc.push(Finding {
                class: rule.into(),
                location: FindingLocation::CommitHeader {
                    commit: commit.to_owned(),
                    field: email_field,
                },
            });
        }
    } else if let Some(rule) = detect_secret(value, secrets) {
        acc.push(Finding {
            class: rule.into(),
            location: FindingLocation::CommitHeader {
                commit: commit.to_owned(),
                field: name_field,
            },
        });
    }
}

/// Extrae `(nombre, correo)` de una cabecera `author`/`committer` (`<nombre> <<correo>> <ts> <tz>`).
fn parse_ident_name_email(value: &str) -> Option<(&str, &str)> {
    let gt = value.rfind('>')?;
    let lt = value[..gt].rfind('<')?;
    let name = value[..lt].trim_end();
    let email = &value[lt + 1..gt];
    Some((name, email))
}

/// Escanea todos los nombres de archivos agregados, modificados o con cambio de tipo en cada
/// commit de `<range>` usando `--name-status -z`, sin entrecomillado ni ambigüedad (cubre
/// comillas, tabuladores, barras invertidas, saltos de línea, binarios y archivos vacíos).
#[allow(clippy::too_many_arguments)]
fn scan_commit_paths(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    range: &str,
    secrets: &SandboxEnv,
    limits: ScanLimits,
    remaining_bytes: &mut u64,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<FindingsAcc, ScanError> {
    let secrets_owned = secrets.clone();
    let budget = *remaining_bytes;
    let max_total = limits.max_total_bytes;
    let (acc, used) = run_git_stream(
        git_bin,
        "log-paths",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("log"),
            OsStr::new("--reverse"),
            OsStr::new("--root"),
            OsStr::new("-m"),
            OsStr::new("--no-renames"),
            OsStr::new("--diff-filter=AMTC"),
            OsStr::new("-z"),
            OsStr::new("--name-status"),
            OsStr::new("--format=%x1e%H"),
            OsStr::new(range),
        ],
        timeout,
        deadline,
        cancel,
        move |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            let mut acc = FindingsAcc::new(limits.max_reported_findings);
            let mut used = 0u64;
            let mut current_commit = String::new();
            let mut expect_path = false;

            loop {
                buf.clear();
                let (n, _) = read_bounded_record(
                    &mut reader,
                    &mut buf,
                    limits.max_line_bytes,
                    b"\0",
                    "log-paths",
                )?;
                if n == 0 {
                    break;
                }
                used = used.saturating_add(n as u64);
                if used > budget {
                    return Err(ScanError::LimitExceeded { max: max_total });
                }

                if expect_path {
                    expect_path = false;
                    let path = String::from_utf8_lossy(&buf);
                    if let Some(rule) = detect_secret(&path, &secrets_owned) {
                        acc.push(Finding {
                            class: rule.into(),
                            location: FindingLocation::FilePath {
                                commit: current_commit.clone(),
                            },
                        });
                    }
                    continue;
                }

                let trimmed_nl = buf.strip_prefix(b"\n").unwrap_or(&buf);
                if trimmed_nl.first() == Some(&RECORD_SEP) {
                    let candidate = String::from_utf8_lossy(&trimmed_nl[1..]);
                    if is_hex_sha40(candidate.as_ref()) {
                        current_commit = short_sha(candidate.as_ref());
                        continue;
                    }
                }

                if !trimmed_nl.is_empty() {
                    expect_path = true;
                }
            }
            Ok((acc, used))
        },
    )
    .map_err(map_stream_error)?;

    *remaining_bytes = remaining_bytes.saturating_sub(used);
    Ok(acc)
}

#[allow(clippy::too_many_arguments)]
fn scan_commit_diffs(
    git_bin: &Path,
    git_dir_arg: &OsStr,
    range: &str,
    secrets: &SandboxEnv,
    limits: ScanLimits,
    remaining_bytes: &mut u64,
    timeout: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
) -> Result<(FindingsAcc, bool), ScanError> {
    let secrets_owned = secrets.clone();
    let budget = *remaining_bytes;
    let max_total = limits.max_total_bytes;
    let (acc, saw_binary, used) = run_git_stream(
        git_bin,
        "log-diff",
        "",
        &[],
        &[
            git_dir_arg,
            OsStr::new("-c"),
            OsStr::new("core.quotePath=false"),
            OsStr::new("log"),
            OsStr::new("--reverse"),
            OsStr::new("--root"),
            OsStr::new("-p"),
            OsStr::new("-m"),
            OsStr::new("-U0"),
            OsStr::new("--no-color"),
            OsStr::new("--no-ext-diff"),
            OsStr::new("--no-textconv"),
            OsStr::new("--no-renames"),
            OsStr::new("--format=%x1e%H"),
            OsStr::new(range),
        ],
        timeout,
        deadline,
        cancel,
        move |stdout| {
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            let mut acc = FindingsAcc::new(limits.max_reported_findings);
            let mut used = 0u64;
            let mut saw_binary = false;

            let mut current_commit = String::new();
            let mut current_path = String::new();
            let mut in_hunk = false;
            let mut remaining_old = 0usize;
            let mut remaining_new = 0usize;
            let mut new_line_no = 0usize;

            loop {
                buf.clear();
                let n =
                    read_bounded_line(&mut reader, &mut buf, limits.max_line_bytes, "log-diff")?;
                if n == 0 {
                    break;
                }
                used = used.saturating_add(n as u64);
                if used > budget {
                    return Err(ScanError::LimitExceeded { max: max_total });
                }

                if in_hunk {
                    match buf.first() {
                        Some(b'+') => {
                            if buf[1..].contains(&0) {
                                saw_binary = true;
                            } else {
                                let text = String::from_utf8_lossy(&buf[1..]);
                                let line = text.trim_end_matches(['\r', '\n']);
                                if let Some(rule) = detect_secret(line, &secrets_owned) {
                                    acc.push(Finding {
                                        class: rule.into(),
                                        location: FindingLocation::DiffLine {
                                            commit: current_commit.clone(),
                                            path: current_path.clone(),
                                            line: new_line_no,
                                        },
                                    });
                                }
                            }
                            new_line_no += 1;
                            remaining_new = remaining_new.saturating_sub(1);
                            if remaining_old == 0 && remaining_new == 0 {
                                in_hunk = false;
                            }
                            continue;
                        }
                        Some(b'-') => {
                            remaining_old = remaining_old.saturating_sub(1);
                            if remaining_old == 0 && remaining_new == 0 {
                                in_hunk = false;
                            }
                            continue;
                        }
                        Some(b' ') => {
                            remaining_old = remaining_old.saturating_sub(1);
                            remaining_new = remaining_new.saturating_sub(1);
                            new_line_no += 1;
                            if remaining_old == 0 && remaining_new == 0 {
                                in_hunk = false;
                            }
                            continue;
                        }
                        Some(b'\\') => {
                            // `\ No newline at end of file`
                            continue;
                        }
                        _ => {
                            in_hunk = false;
                        }
                    }
                }

                if buf.first() == Some(&RECORD_SEP) {
                    let candidate = String::from_utf8_lossy(&buf[1..]);
                    let trimmed = candidate.trim_end_matches(['\r', '\n']);
                    if is_hex_sha40(trimmed) {
                        current_commit = short_sha(trimmed);
                        current_path.clear();
                        continue;
                    }
                }

                let text = String::from_utf8_lossy(&buf);
                let line = text.trim_end_matches(['\r', '\n']);

                if line.starts_with("diff --git ") || line == "+++ /dev/null" {
                    current_path.clear();
                } else if let Some(path) = parse_diff_plus_path(line) {
                    let sanitized = sanitize_path(&path, &secrets_owned);
                    current_path = if sanitized.is_empty() {
                        "<path>".to_owned()
                    } else {
                        sanitized
                    };
                } else if line.starts_with("Binary files ") && line.ends_with(" differ") {
                    if !line.ends_with(" and /dev/null differ") {
                        saw_binary = true;
                    }
                } else if line.starts_with("@@ ")
                    && let Some((old_count, new_start, new_count)) = parse_hunk_header(line)
                {
                    remaining_old = old_count;
                    remaining_new = new_count;
                    new_line_no = new_start;
                    in_hunk = remaining_old > 0 || remaining_new > 0;
                }
            }

            Ok((acc, saw_binary, used))
        },
    )
    .map_err(map_stream_error)?;

    *remaining_bytes = remaining_bytes.saturating_sub(used);
    Ok((acc, saw_binary))
}

/// Extrae la ruta de una cabecera `+++ b/<ruta>` o `+++ "b/<ruta con escapes C>"`.
fn parse_diff_plus_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("+++ ")?;
    if rest == "/dev/null" {
        return None;
    }
    if let Some(raw) = rest.strip_prefix("b/") {
        return Some(raw.to_owned());
    }
    if rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2 {
        let unquoted = unquote_git_c_string(&rest[1..rest.len() - 1]);
        if let Some(path) = unquoted.strip_prefix("b/") {
            return Some(path.to_owned());
        }
        return Some(unquoted);
    }
    Some(rest.to_owned())
}

/// Decodifica los escapes de C que `git` usa en rutas entrecomilladas (`quote_c_style`).
fn unquote_git_c_string(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'a' => {
                    out.push(0x07);
                    i += 1;
                }
                b'b' => {
                    out.push(0x08);
                    i += 1;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 1;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                b'0'..=b'7' => {
                    let mut val = u16::from(bytes[i] - b'0');
                    i += 1;
                    for _ in 0..2 {
                        if i < bytes.len() && matches!(bytes[i], b'0'..=b'7') {
                            val = val * 8 + u16::from(bytes[i] - b'0');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8);
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parsea `@@ -<old_start>[,<old_count>] +<new_start>[,<new_count>] @@...` devolviendo
/// `(old_count, new_start, new_count)`.
fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let end = rest.find(" @@")?;
    let header = &rest[..end];
    let mut parts = header.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let (_, old_count) = parse_range(old_part)?;
    let (new_start, new_count) = parse_range(new_part)?;
    Some((old_count, new_start, new_count))
}

fn parse_range(part: &str) -> Option<(usize, usize)> {
    match part.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((part.parse().ok()?, 1)),
    }
}

/// Lee un registro terminado en cualquiera de `delims` (o EOF) sin superar `max_bytes`.
/// Devuelve `(bytes_consumidos, delimitador_encontrado)`; el delimitador no se copia en `out`.
fn read_bounded_record<R: Read>(
    reader: &mut BufReader<R>,
    out: &mut Vec<u8>,
    max_bytes: usize,
    delims: &[u8],
    operation: &'static str,
) -> Result<(usize, Option<u8>), ScanError> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|source| ScanError::Io { operation, source })?;
        if available.is_empty() {
            return Ok((total, None));
        }
        let delim_pos = available.iter().position(|b| delims.contains(b));
        let take = delim_pos.map_or(available.len(), |p| p + 1);
        if total + take > max_bytes {
            return Err(ScanError::LineTooLong { max: max_bytes });
        }
        if let Some(p) = delim_pos {
            let delim = available[p];
            out.extend_from_slice(&available[..p]);
            reader.consume(take);
            total += take;
            return Ok((total, Some(delim)));
        }
        out.extend_from_slice(available);
        reader.consume(take);
        total += take;
    }
}

/// Lee una línea terminada en `\n` (o EOF) sin superar `max_bytes`. Si supera el tope, falla
/// cerrado sin seguir acumulando memoria.
fn read_bounded_line<R: Read>(
    reader: &mut BufReader<R>,
    out: &mut Vec<u8>,
    max_bytes: usize,
    operation: &'static str,
) -> Result<usize, ScanError> {
    let mut total = 0usize;
    loop {
        let available = reader
            .fill_buf()
            .map_err(|source| ScanError::Io { operation, source })?;
        if available.is_empty() {
            return Ok(total);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(available.len(), |p| p + 1);
        if total + take > max_bytes {
            return Err(ScanError::LineTooLong { max: max_bytes });
        }
        out.extend_from_slice(&available[..take]);
        reader.consume(take);
        total += take;
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn map_mirror_error(err: RepoMirrorError) -> ScanError {
    match err {
        RepoMirrorError::InvalidRepoName(name) => ScanError::InvalidRepoName(name),
        RepoMirrorError::InvalidDefaultBranch { repo, branch } => {
            ScanError::InvalidDefaultBranch { repo, branch }
        }
        RepoMirrorError::LockTimeout { repo, timeout } => ScanError::LockTimeout { repo, timeout },
        RepoMirrorError::Timeout { operation, timeout } => {
            ScanError::Timeout { operation, timeout }
        }
        RepoMirrorError::GitFailed {
            operation,
            exit_code,
            ..
        } => ScanError::GitFailed {
            operation,
            exit_code,
        },
        RepoMirrorError::MissingDefaultBranch { repo, branch } => {
            ScanError::MissingDefaultBranch { repo, branch }
        }
        RepoMirrorError::Io { operation, source } => ScanError::Io { operation, source },
    }
}

fn map_lock_error(err: StreamGitError<()>) -> ScanError {
    match err {
        StreamGitError::Mirror(e) => map_mirror_error(e),
        StreamGitError::Cancelled => ScanError::Cancelled,
        StreamGitError::Consumer(()) => unreachable!("lock sin consumidor"),
    }
}

fn map_stream_error(err: StreamGitError<ScanError>) -> ScanError {
    match err {
        StreamGitError::Mirror(e) => map_mirror_error(e),
        StreamGitError::Cancelled => ScanError::Cancelled,
        StreamGitError::Consumer(e) => e,
    }
}
