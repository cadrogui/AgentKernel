//! `[[verifiers]]` de un rol (`roles/*.toml`, revisado por humanos). Se valida al cargar: un
//! spec inválido impide arrancar al worker.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;

/// Tope de verificadores por rol (acota tiempo de verificación y tamaño del veredicto).
pub const MAX_VERIFIERS: usize = 20;
const MAX_FORBIDDEN_PATHS: usize = 50;
const MAX_REQUIRED_CHECKS: usize = 50;
const MAX_TIMEOUT_SECS: u64 = 3600;
/// Valores por defecto y techo del verificador `findings` (ADR-0042).
pub const DEFAULT_FINDINGS_FILE: &str = "hallazgos.json";
pub const DEFAULT_MIN_FINDINGS: usize = 1;
pub const DEFAULT_MAX_FINDINGS: usize = 100;
pub const MAX_FINDINGS_CAP: usize = 200;
pub const MAX_SAFE_PATH_BYTES: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerifierSpec {
    /// Comando de shell en el sandbox (tests, lint, `terraform plan`, `kubectl --dry-run`):
    /// exit 0 es `pass`.
    Command {
        name: String,
        run: String,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Política de diff contra `base` (rutas prohibidas, tamaño máximo). `git` corre en el
    /// sandbox; el veredicto se calcula en el worker sobre la salida.
    Diff {
        name: String,
        /// Raíz del repositorio dentro del directorio de la corrida.
        #[serde(default = "dot")]
        dir: String,
        base: String,
        #[serde(default)]
        forbidden_paths: Vec<String>,
        #[serde(default)]
        max_files: Option<u64>,
        #[serde(default)]
        max_changed_lines: Option<u64>,
        /// Tope de bytes cambiados (E8-S8): bytes de las líneas agregadas y borradas, más los
        /// blobs de los binarios y lo que tengan los repos anidados nuevos. Un archivo de 3 MB en
        /// una sola línea cuenta 1 en `max_changed_lines` pero 3 MB acá.
        #[serde(default)]
        max_changed_bytes: Option<u64>,
        /// `owner/repo` de la forja al que empuja la corrida desde este directorio. El diff
        /// también compara la base contra el `after` de cada push propio de la corrida (E8-S8);
        /// sin `repo`, contra los de cualquier repo (un commit que no esté en este repo local
        /// hace fallar cerrado).
        #[serde(default)]
        repo: Option<String>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Estado de los checks de GitHub del commit que empujó el agente durante la corrida
    /// (evento `push` firmado de su propia identidad, ADR-0042).
    GithubChecks {
        name: String,
        /// `owner/repo`.
        repo: String,
        /// Checks que tienen que terminar en `success`, cada uno atado al `app.id` de la app de
        /// GitHub que lo publica (E8-S8: un token con `checks:write` puede crear un check con
        /// cualquier nombre, no con la app de otro). Sin lista, hace falta al menos un `success`
        /// (todo `skipped` o `neutral` no es verde); un issue R2 exige la lista.
        #[serde(default)]
        required_checks: Vec<RequiredCheck>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Lo mismo que `github_checks` en GitLab (E12-S1, ADR-0071): jobs del último pipeline del
    /// commit que empujó el agente a ese proyecto (push con el token del webhook verificado).
    GitlabChecks {
        name: String,
        /// `grupo/[subgrupos/]proyecto` (`path_with_namespace`).
        repo: String,
        /// Jobs que tienen que terminar en `success`. Sin lista, hace falta al menos un
        /// `success`; un issue R2 exige la lista (como `required_checks`).
        #[serde(default)]
        required_jobs: Vec<String>,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Canary de un deploy (E8-S2, ADR-0058): espera el rollout, observa la salud y los SLO
    /// durante la ventana y, si algo falla, revierte solo a la revisión fijada antes de la
    /// corrida. `kubectl` corre en el sandbox del verificador con una credencial del broker.
    Canary {
        name: String,
        #[serde(default)]
        platform: CanaryPlatform,
        namespace: String,
        deployment: String,
        /// URL `https://` de la API del clúster.
        server: String,
        /// CA del clúster en base64 (como `certificate-authority-data` de un kubeconfig).
        #[serde(default)]
        ca_data: Option<String>,
        /// Credencial del catálogo (un token de una sola línea) que el broker emite para el
        /// verificador; el agente no la recibe.
        credential: String,
        /// Tope de `kubectl rollout status` (por defecto 300 s).
        #[serde(default)]
        rollout_timeout_secs: Option<u64>,
        /// Ventana de observación después del rollout.
        window_secs: u64,
        /// Cada cuánto se mira dentro de la ventana (por defecto 30 s, o la ventana si es menor).
        #[serde(default)]
        interval_secs: Option<u64>,
        /// Consultas a Prometheus: cada una tiene que quedar en o por debajo de `max` en cada
        /// muestra de la ventana.
        slo: Vec<SloSpec>,
        /// Tope de cada llamada a `kubectl`.
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
    /// Entregable de auditoría (ADR-0042): lee `file` (JSON versión 1) dentro del sandbox, valida
    /// su estructura en el worker, comprueba `report` si se declara y verifica en el sandbox que
    /// cada archivo y línea citados existan en el árbol de trabajo.
    Findings {
        name: String,
        /// Ruta del archivo de hallazgos relativa al directorio de la corrida.
        #[serde(default = "default_findings_file")]
        file: String,
        /// Informe opcional que tiene que existir como archivo regular (p. ej. `AUDITORIA.md`).
        #[serde(default)]
        report: Option<String>,
        #[serde(default = "default_min_findings")]
        min_findings: usize,
        #[serde(default = "default_max_findings")]
        max_findings: usize,
        #[serde(default)]
        timeout_secs: Option<u64>,
    },
}

/// Plataforma de deploy del canary (Strategy). Hoy solo Kubernetes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryPlatform {
    #[default]
    Kubernetes,
}

impl CanaryPlatform {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kubernetes => "kubernetes",
        }
    }
}

/// SLO del canary: una consulta instantánea de Prometheus con un único valor y su máximo.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SloSpec {
    pub name: String,
    pub query: String,
    pub max: f64,
}

// `max` es finito (se valida al cargar): la igualdad parcial alcanza.
impl Eq for SloSpec {}

/// Tope de SLO por canary.
pub const MAX_CANARY_SLOS: usize = 10;
const MAX_PROMQL_BYTES: usize = 2000;
const DEFAULT_ROLLOUT_TIMEOUT_SECS: u64 = 300;
const DEFAULT_CANARY_INTERVAL_SECS: u64 = 30;

/// Check requerido: nombre y app de GitHub que lo publica (obligatoria en `github_checks`). En
/// `gitlab_checks` son jobs del pipeline (`required_jobs`), sin app.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredCheck {
    pub name: String,
    #[serde(default)]
    pub app_id: Option<u64>,
}

fn dot() -> String {
    ".".to_owned()
}

fn default_findings_file() -> String {
    DEFAULT_FINDINGS_FILE.to_owned()
}

const fn default_min_findings() -> usize {
    DEFAULT_MIN_FINDINGS
}

const fn default_max_findings() -> usize {
    DEFAULT_MAX_FINDINGS
}

impl VerifierSpec {
    pub fn name(&self) -> &str {
        match self {
            Self::Command { name, .. }
            | Self::Diff { name, .. }
            | Self::GithubChecks { name, .. }
            | Self::GitlabChecks { name, .. }
            | Self::Canary { name, .. }
            | Self::Findings { name, .. } => name,
        }
    }

    pub fn timeout_secs(&self) -> Option<u64> {
        match self {
            Self::Command { timeout_secs, .. }
            | Self::Diff { timeout_secs, .. }
            | Self::GithubChecks { timeout_secs, .. }
            | Self::GitlabChecks { timeout_secs, .. }
            | Self::Canary { timeout_secs, .. }
            | Self::Findings { timeout_secs, .. } => *timeout_secs,
        }
    }

    /// Tope de `kubectl rollout status` de un canary.
    pub fn rollout_timeout_secs(&self) -> u64 {
        match self {
            Self::Canary {
                rollout_timeout_secs,
                ..
            } => rollout_timeout_secs.unwrap_or(DEFAULT_ROLLOUT_TIMEOUT_SECS),
            Self::Command { .. }
            | Self::Diff { .. }
            | Self::GithubChecks { .. }
            | Self::GitlabChecks { .. }
            | Self::Findings { .. } => 0,
        }
    }

    /// Intervalo de muestreo de un canary dentro de su ventana.
    pub fn interval_secs(&self) -> u64 {
        match self {
            Self::Canary {
                interval_secs,
                window_secs,
                ..
            } => interval_secs.unwrap_or(DEFAULT_CANARY_INTERVAL_SECS.min(*window_secs)),
            Self::Command { .. }
            | Self::Diff { .. }
            | Self::GithubChecks { .. }
            | Self::GitlabChecks { .. }
            | Self::Findings { .. } => 0,
        }
    }

    /// Comando de un tercero de confianza (el `verify_command` del rol o el `verify_cmd` de un
    /// evento interno, ADR-0018) como verificador.
    pub fn command(name: &str, run: &str) -> Self {
        Self::Command {
            name: name.to_owned(),
            run: run.to_owned(),
            timeout_secs: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{origin}: verificadores inválidos: {message}")]
pub struct SpecError {
    pub origin: String,
    pub message: String,
}

#[derive(Deserialize)]
struct RoleFile {
    #[serde(default)]
    verifiers: Vec<VerifierSpec>,
}

pub fn load_role_file(path: &Path) -> Result<Vec<VerifierSpec>, SpecError> {
    let origin = path.display().to_string();
    let src = std::fs::read_to_string(path).map_err(|e| SpecError {
        origin: origin.clone(),
        message: e.to_string(),
    })?;
    parse_role(&src, &origin)
}

pub fn parse_role(src: &str, origin: &str) -> Result<Vec<VerifierSpec>, SpecError> {
    let invalid = |message: String| SpecError {
        origin: origin.to_owned(),
        message,
    };
    let file: RoleFile = toml::from_str(src).map_err(|e| invalid(e.to_string()))?;
    if file.verifiers.len() > MAX_VERIFIERS {
        return Err(invalid(format!("más de {MAX_VERIFIERS} verificadores")));
    }
    let mut names = BTreeSet::new();
    let mut saw_ci = false;
    for spec in &file.verifiers {
        let name = spec.name();
        if !is_name(name) {
            return Err(invalid(format!(
                "nombre {name:?}: solo [a-z0-9_-], hasta 40, empieza con letra o dígito"
            )));
        }
        if !names.insert(name.to_owned()) {
            return Err(invalid(format!("nombre repetido {name:?}")));
        }
        if let Some(t) = spec.timeout_secs()
            && !(1..=MAX_TIMEOUT_SECS).contains(&t)
        {
            return Err(invalid(format!(
                "{name}: timeout_secs entre 1 y {MAX_TIMEOUT_SECS}"
            )));
        }
        match spec {
            VerifierSpec::Command { run, .. } => {
                if run.trim().is_empty() {
                    return Err(invalid(format!("{name}: run vacío")));
                }
            }
            VerifierSpec::Diff {
                dir,
                base,
                forbidden_paths,
                max_files,
                max_changed_lines,
                max_changed_bytes,
                repo,
                ..
            } => {
                if !is_relative_dir(dir) {
                    return Err(invalid(format!(
                        "{name}: dir {dir:?} tiene que ser relativo, sin `..` y con [A-Za-z0-9._/-]"
                    )));
                }
                if !is_git_ref(base) {
                    return Err(invalid(format!(
                        "{name}: base {base:?} no es una referencia válida"
                    )));
                }
                if forbidden_paths.len() > MAX_FORBIDDEN_PATHS
                    || !forbidden_paths.iter().all(|p| is_forbidden_path(p))
                {
                    return Err(invalid(format!(
                        "{name}: forbidden_paths son rutas literales relativas a la raíz del repo \
                         (sin globs `*?[`, `\\`, `..` ni caracteres de control; hasta {MAX_FORBIDDEN_PATHS})"
                    )));
                }
                if forbidden_paths.is_empty()
                    && max_files.is_none()
                    && max_changed_lines.is_none()
                    && max_changed_bytes.is_none()
                {
                    return Err(invalid(format!("{name}: el diff no declara ninguna regla")));
                }
                // También un proyecto de GitLab con subgrupos (E12-S1).
                if let Some(repo) = repo
                    && !is_gitlab_path(repo)
                {
                    return Err(invalid(format!("{name}: repo {repo:?} no es owner/nombre")));
                }
            }
            VerifierSpec::GithubChecks {
                repo,
                required_checks,
                ..
            } => {
                saw_ci = true;
                if !is_repo(repo) {
                    return Err(invalid(format!("{name}: repo {repo:?} no es owner/nombre")));
                }
                if required_checks.len() > MAX_REQUIRED_CHECKS
                    || required_checks.iter().any(|c| {
                        c.name.trim().is_empty()
                            || c.name.len() > 200
                            || c.name.chars().any(char::is_control)
                            || c.app_id.is_none_or(|id| id == 0)
                    })
                {
                    return Err(invalid(format!(
                        "{name}: required_checks son {{ name, app_id }} (nombre del check y id de \
                         la app que lo publica; hasta {MAX_REQUIRED_CHECKS})"
                    )));
                }
            }
            VerifierSpec::GitlabChecks {
                repo,
                required_jobs,
                ..
            } => {
                saw_ci = true;
                if !is_gitlab_path(repo) {
                    return Err(invalid(format!(
                        "{name}: repo {repo:?} no es grupo/[subgrupos/]proyecto"
                    )));
                }
                if required_jobs.len() > MAX_REQUIRED_CHECKS
                    || required_jobs.iter().any(|j| {
                        j.trim().is_empty() || j.len() > 255 || j.chars().any(char::is_control)
                    })
                {
                    return Err(invalid(format!(
                        "{name}: required_jobs son nombres de jobs (hasta {MAX_REQUIRED_CHECKS})"
                    )));
                }
            }
            VerifierSpec::Canary {
                platform: _,
                namespace,
                deployment,
                server,
                ca_data,
                credential,
                rollout_timeout_secs,
                window_secs,
                interval_secs,
                slo,
                ..
            } => {
                if saw_ci {
                    return Err(invalid(format!(
                        "{name}: un canary no puede declararse después de un verificador de CI \
                         (corre antes de publicar y solo observa deploys hechos durante la corrida)"
                    )));
                }
                if !is_k8s_name(namespace, 63, false) || !is_k8s_name(deployment, 253, true) {
                    return Err(invalid(format!(
                        "{name}: namespace y deployment son nombres de Kubernetes ([a-z0-9-], el \
                         deployment también `.`; empiezan y terminan con letra o dígito)"
                    )));
                }
                if !is_https_url(server) {
                    return Err(invalid(format!(
                        "{name}: server tiene que ser https://host[:puerto][/ruta]"
                    )));
                }
                if let Some(ca) = ca_data
                    && (ca.is_empty()
                        || ca.len() > 16 * 1024
                        || !ca
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)))
                {
                    return Err(invalid(format!("{name}: ca_data no es base64")));
                }
                if !is_catalog_name(credential) {
                    return Err(invalid(format!(
                        "{name}: credential {credential:?}: nombre del catálogo [a-z0-9][a-z0-9_-]*"
                    )));
                }
                let in_range = |v: u64| (1..=MAX_TIMEOUT_SECS).contains(&v);
                if !in_range(*window_secs)
                    || !rollout_timeout_secs.is_none_or(in_range)
                    || !interval_secs.is_none_or(|i| (1..=*window_secs).contains(&i))
                {
                    return Err(invalid(format!(
                        "{name}: window_secs y rollout_timeout_secs entre 1 y {MAX_TIMEOUT_SECS}; \
                         interval_secs entre 1 y window_secs"
                    )));
                }
                if slo.is_empty() || slo.len() > MAX_CANARY_SLOS {
                    return Err(invalid(format!(
                        "{name}: el canary declara entre 1 y {MAX_CANARY_SLOS} slo"
                    )));
                }
                let mut slo_names = BTreeSet::new();
                for s in slo {
                    if !is_name(&s.name)
                        || !slo_names.insert(s.name.as_str())
                        || s.query.trim().is_empty()
                        || s.query.len() > MAX_PROMQL_BYTES
                        || s.query.chars().any(char::is_control)
                        || !s.max.is_finite()
                    {
                        return Err(invalid(format!(
                            "{name}: slo {{ name, query, max }}: nombre único [a-z0-9_-], consulta \
                             de hasta {MAX_PROMQL_BYTES} bytes sin controles y max finito"
                        )));
                    }
                }
            }
            VerifierSpec::Findings {
                file,
                report,
                min_findings,
                max_findings,
                ..
            } => {
                if !is_safe_path(file) {
                    return Err(invalid(format!(
                        "{name}: file {file:?} no cumple la regla de ruta segura"
                    )));
                }
                if let Some(report) = report
                    && !is_safe_path(report)
                {
                    return Err(invalid(format!(
                        "{name}: report {report:?} no cumple la regla de ruta segura"
                    )));
                }
                if *max_findings > MAX_FINDINGS_CAP || min_findings > max_findings {
                    return Err(invalid(format!(
                        "{name}: min_findings ({min_findings}) <= max_findings ({max_findings}) \
                         <= {MAX_FINDINGS_CAP}"
                    )));
                }
            }
        }
    }
    Ok(file.verifiers)
}

fn is_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn safe_chars(s: &str, extra: &[u8]) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b) || extra.contains(&b))
}

/// Ruta segura (ADR-0042): 1..=300 bytes, solo `[A-Za-z0-9._/-]`, relativa, sin componentes
/// vacíos, sin `.` ni `..`, ningún componente empieza con `-`, y el primer componente no es `.git`
/// ni `.home`. Como no admite comillas, espacios, `$` ni saltos, puede ir entre comillas simples en
/// un script del sandbox sin riesgo de inyección.
pub fn is_safe_path(path: &str) -> bool {
    if !(1..=MAX_SAFE_PATH_BYTES).contains(&path.len())
        || path.starts_with('/')
        || !safe_chars(path, &[])
    {
        return false;
    }
    let mut parts = path.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if first == ".git" || first == ".home" {
        return false;
    }
    std::iter::once(first)
        .chain(parts)
        .all(|part| !part.is_empty() && part != "." && part != ".." && !part.starts_with('-'))
}

/// Va entre comillas simples en un script: solo caracteres que no necesitan escape.
pub(crate) fn is_relative_dir(dir: &str) -> bool {
    !dir.is_empty()
        && dir.len() <= 200
        && !dir.starts_with('/')
        && !dir.starts_with('-')
        && !dir.split('/').any(|part| part == "..")
        && safe_chars(dir, &[])
}

/// Las reglas comparan rutas literales (`path_matches`): un glob nunca coincidiría y dejaría la
/// regla sin efecto, así que se rechaza al cargar. Por lo mismo, una ruta que git nunca escribe
/// así (`a//b`, `a/./b`, espacios al borde) ni una bajo `.home` en la raíz (excluido por
/// `DiffCheck` porque aloja el `HOME` de la corrida en modo host; H44) tampoco coincidiría nunca.
pub(crate) fn is_forbidden_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches("./");
    let body = trimmed.strip_suffix('/').unwrap_or(trimmed);
    !body.is_empty()
        && path.len() <= 200
        && path.trim() == path
        && !path.starts_with('/')
        && !path.chars().any(|c| c.is_control() || "*?[\\".contains(c))
        && body.split('/').next() != Some(".home")
        && body
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub(crate) fn is_git_ref(base: &str) -> bool {
    !base.is_empty()
        && base.len() <= 200
        && !base.starts_with('-')
        && !base.contains("..")
        && safe_chars(base, b"@^~")
}

/// Nombre de Kubernetes (RFC 1123): va entre comillas simples a un script.
pub(crate) fn is_k8s_name(s: &str, max: usize, dots: bool) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || (dots && *c == b'.')
        })
}

/// `https://host[:puerto][/ruta]` con caracteres que no necesitan escape en un script ni en YAML.
pub(crate) fn is_https_url(url: &str) -> bool {
    let Some(rest) = url
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
    else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    url.len() <= 300
        && !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._/:".contains(&b))
}

/// Canoniza una URL `https://host[:puerto][/ruta]` (esquema y host en minúsculas, sin `:443` por
/// defecto y sin `/` final) para identidad del candado por deployment (RH-26 B5).
pub fn canonicalize_https_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let Some(rest) = trimmed
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
    else {
        return trimmed.to_owned();
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let authority_lower = authority.to_ascii_lowercase();
    let authority_norm = authority_lower
        .strip_suffix(":443")
        .unwrap_or(&authority_lower);
    format!("https://{authority_norm}{path}")
}

/// Nombre de una credencial del catálogo (ADR-0043).
pub(crate) fn is_catalog_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && (b == b'-' || b == b'_'))
        })
}

pub(crate) fn is_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 100
                && p != "."
                && p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    };
    ok(parts.next()) && ok(parts.next()) && parts.next().is_none()
}

/// Proyecto de GitLab: `grupo/proyecto` o con subgrupos (hasta 20 niveles), cada parte como en
/// [`is_repo`].
pub(crate) fn is_gitlab_path(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    (2..=20).contains(&parts.len())
        && repo.len() <= 255
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 100
                && *p != "."
                && *p != ".."
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLE: &str = r#"
name = "dev"
tools = ["Bash"]

[[verifiers]]
name = "tests"
kind = "command"
run = "cargo test"
timeout_secs = 600

[[verifiers]]
name = "diff"
kind = "diff"
base = "origin/main"
forbidden_paths = ["infra/prod/"]
max_changed_lines = 2000

[[verifiers]]
name = "ci"
kind = "github_checks"
repo = "acme/api"

[[profiles]]
name = "p"
"#;

    #[test]
    fn parses_the_three_kinds_and_ignores_the_rest_of_the_role() {
        let specs = parse_role(ROLE, "dev.toml").unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(
            specs[1],
            VerifierSpec::Diff {
                name: "diff".into(),
                dir: ".".into(),
                base: "origin/main".into(),
                forbidden_paths: vec!["infra/prod/".into()],
                max_files: None,
                max_changed_lines: Some(2000),
                max_changed_bytes: None,
                repo: None,
                timeout_secs: None,
            }
        );
        assert!(parse_role("name = \"x\"\n", "x").unwrap().is_empty());
    }

    /// E8-S8: requeridos atados a la app; un diff puede declarar solo el tope de bytes.
    #[test]
    fn required_checks_carry_the_app_and_bytes_alone_is_a_rule() {
        let src = "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\n\
                   required_checks = [{ name = \"test\", app_id = 15368 }]\n\
                   [[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\n\
                   max_changed_bytes = 100000\nrepo = \"acme/api\"\n";
        let specs = parse_role(src, "r").unwrap();
        assert!(matches!(
            &specs[0],
            VerifierSpec::GithubChecks { required_checks, .. }
                if required_checks == &[RequiredCheck { name: "test".into(), app_id: Some(15368) }]
        ));
        assert!(matches!(
            &specs[1],
            VerifierSpec::Diff { max_changed_bytes: Some(100000), repo: Some(r), .. } if r == "acme/api"
        ));
    }

    /// E12-S1: `gitlab_checks` acepta subgrupos y jobs requeridos por nombre (sin app).
    #[test]
    fn gitlab_checks_take_nested_projects_and_job_names() {
        let src = "[[verifiers]]\nname = \"ci\"\nkind = \"gitlab_checks\"\n\
                   repo = \"acme/payments/api\"\nrequired_jobs = [\"test\", \"lint\"]\n\
                   [[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\n\
                   max_files = 10\nrepo = \"acme/payments/api\"\n";
        let specs = parse_role(src, "r").unwrap();
        assert!(matches!(
            &specs[0],
            VerifierSpec::GitlabChecks { repo, required_jobs, .. }
                if repo == "acme/payments/api" && required_jobs == &["test", "lint"]
        ));
        assert!(is_gitlab_path("a/b"));
        assert!(is_gitlab_path(&["a"; 20].join("/")));
        assert!(!is_gitlab_path(&["a"; 21].join("/")));
    }

    /// E8-S2: el canary valida todo lo que va al script, a la URL o a Prometheus.
    #[test]
    fn canary_specs() {
        let canary = |extra: &str| {
            format!(
                "[[verifiers]]\nname = \"canary\"\nkind = \"canary\"\nnamespace = \"prod\"\n\
                 deployment = \"api\"\nserver = \"https://k8s.example:6443\"\n\
                 credential = \"k8s-prod\"\nwindow_secs = 600\n{extra}"
            )
        };
        let slo = "slo = [{ name = \"errors\", query = \"sum(rate(x[1m]))\", max = 0.01 }]\n";
        let specs = parse_role(&canary(slo), "sre.toml").unwrap();
        assert!(matches!(
            &specs[0],
            VerifierSpec::Canary { platform: CanaryPlatform::Kubernetes, window_secs: 600, slo, .. }
                if slo.len() == 1 && slo[0].max == 0.01
        ));
        assert_eq!(specs[0].interval_secs(), 30);
        assert_eq!(specs[0].rollout_timeout_secs(), 300);
        for bad in [
            String::new(),
            "slo = []\n".to_owned(),
            format!("{slo}namespace2 = 1\n"),
            format!("{slo}platform = \"ecs\"\n"),
            format!("{slo}interval_secs = 601\n"),
            format!("{slo}rollout_timeout_secs = 0\n"),
            format!("{slo}ca_data = \"no base64!\"\n"),
            "slo = [{ name = \"e\", query = \"x\", max = nan }]\n".to_owned(),
            "slo = [{ name = \"e\", query = \" \", max = 1.0 }]\n".to_owned(),
            "slo = [{ name = \"e\", query = \"x\", max = 1.0 }, { name = \"e\", query = \"y\", max = 1.0 }]\n"
                .to_owned(),
        ] {
            assert!(parse_role(&canary(&bad), "r").is_err(), "{bad}");
        }
        for (field, value) in [
            ("namespace", "Prod"),
            ("namespace", "a'b"),
            ("namespace", "-x"),
            ("deployment", "api;id"),
            ("server", "http://k8s.example"),
            ("server", "https://k8s.example/'x"),
            ("server", "https://"),
            ("credential", "K8S"),
            ("credential", "-x"),
        ] {
            let original = [
                ("namespace", "prod"),
                ("deployment", "api"),
                ("server", "https://k8s.example:6443"),
                ("credential", "k8s-prod"),
            ]
            .into_iter()
            .find(|(f, _)| *f == field)
            .unwrap()
            .1;
            let src = canary(slo).replace(
                &format!("{field} = \"{original}\""),
                &format!("{field} = {}", toml::Value::String(value.into())),
            );
            assert_ne!(src, canary(slo));
            assert!(parse_role(&src, "r").is_err(), "{field} = {value:?}");
        }
    }

    /// E8-S7: un glob en `forbidden_paths` nunca coincide con `path_matches` (compara rutas
    /// literales) y la regla quedaba sin efecto en silencio.
    #[test]
    fn forbidden_paths_reject_globs_and_odd_paths() {
        let spec = |path: &str| {
            format!(
                "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nforbidden_paths = [{}]",
                toml::Value::String(path.to_owned())
            )
        };
        for bad in [
            "infra/*",
            "infra/prod/*.tf",
            "infra/pro?",
            "infra/[a-z]rod",
            "infra\\prod",
            "infra/../secrets",
            "./",
            "infra//prod",
            "infra/./prod",
            "infra/prod//",
            "infra/prod/ ",
            " infra/prod",
            "/",
            "a\nb",
            "/etc",
            "",
            ".home",
            ".home/",
            "./.home",
            "./.home/",
            ".home/secret",
        ] {
            assert!(parse_role(&spec(bad), "r").is_err(), "{bad:?}");
        }
        for good in [
            "infra/prod/",
            "infra/prod",
            "./infra/prod/",
            ".github/workflows/",
            "sub/.home/",
            ".homework",
        ] {
            assert!(parse_role(&spec(good), "r").is_ok(), "{good:?}");
        }
    }

    #[test]
    fn rejects_invalid_specs() {
        for bad in [
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \" \"",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\nextra = 1",
            "[[verifiers]]\nname = \"a\"\nkind = \"shell\"\nrun = \"x\"",
            "[[verifiers]]\nname = \"A b\"\nkind = \"command\"\nrun = \"x\"",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\ntimeout_secs = 0",
            "[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"x\"\n[[verifiers]]\nname = \"a\"\nkind = \"command\"\nrun = \"y\"",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"a..b\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main;id\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"--output=x\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\ndir = \"../x\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\ndir = \"a'b\"\nmax_files = 1",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nforbidden_paths = [\"/etc\"]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"acme\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"acme/../x\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [\" \"]",
            // E8-S8: un requerido sin la app que lo publica no se acepta.
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [\"test\"]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \"test\" }]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \"test\", app_id = 0 }]",
            "[[verifiers]]\nname = \"c\"\nkind = \"github_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \" \", app_id = 1 }]",
            "[[verifiers]]\nname = \"d\"\nkind = \"diff\"\nbase = \"main\"\nmax_files = 1\nrepo = \"acme\"",
            // E12-S1: proyecto de GitLab mal formado o jobs vacíos.
            "[[verifiers]]\nname = \"c\"\nkind = \"gitlab_checks\"\nrepo = \"acme\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"gitlab_checks\"\nrepo = \"acme/../api\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"gitlab_checks\"\nrepo = \"acme//api\"",
            "[[verifiers]]\nname = \"c\"\nkind = \"gitlab_checks\"\nrepo = \"a/b\"\nrequired_jobs = [\" \"]",
            "[[verifiers]]\nname = \"c\"\nkind = \"gitlab_checks\"\nrepo = \"a/b\"\nrequired_checks = [{ name = \"t\", app_id = 1 }]",
        ] {
            assert!(parse_role(bad, "r").is_err(), "{bad}");
        }
    }

    #[test]
    fn findings_spec_defaults_bounds_and_safe_paths() {
        let minimal = "[[verifiers]]\nname = \"auditoria\"\nkind = \"findings\"\n";
        let specs = parse_role(minimal, "auditor.toml").unwrap();
        assert_eq!(
            specs,
            vec![VerifierSpec::Findings {
                name: "auditoria".into(),
                file: "hallazgos.json".into(),
                report: None,
                min_findings: 1,
                max_findings: 100,
                timeout_secs: None,
            }]
        );

        let custom = "[[verifiers]]\nname = \"auditoria\"\nkind = \"findings\"\n\
                      file = \"out/hallazgos.json\"\nreport = \"AUDITORIA.md\"\n\
                      min_findings = 0\nmax_findings = 200\ntimeout_secs = 45\n";
        let specs = parse_role(custom, "auditor.toml").unwrap();
        assert_eq!(
            specs,
            vec![VerifierSpec::Findings {
                name: "auditoria".into(),
                file: "out/hallazgos.json".into(),
                report: Some("AUDITORIA.md".into()),
                min_findings: 0,
                max_findings: 200,
                timeout_secs: Some(45),
            }]
        );

        for bad in [
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nmax_findings = 201\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nmin_findings = 5\nmax_findings = 4\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nmin_findings = 101\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"/etc/passwd\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"../hallazgos.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"./hallazgos.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"a//b.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"dir/\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"-hallazgos.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"dir/-hallazgos.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \".git/config\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \".home/x\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"a b.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"a'b.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nfile = \"a$b.json\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nreport = \"../AUDITORIA.md\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nreport = \".git/HEAD\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nreport = \"AUDITORIA md\"\n",
            "[[verifiers]]\nname = \"f\"\nkind = \"findings\"\nextra = 1\n",
        ] {
            assert!(parse_role(bad, "r").is_err(), "{bad}");
        }

        let max_len = "a".repeat(MAX_SAFE_PATH_BYTES);
        assert!(is_safe_path(&max_len));
        let too_long = "a".repeat(MAX_SAFE_PATH_BYTES + 1);
        assert!(!is_safe_path(&too_long));
        assert!(is_safe_path(".github/workflows/ci.yml"));
        assert!(!is_safe_path(".git"));
        assert!(!is_safe_path(".home"));
    }

    #[test]
    fn canary_invalid_server_error_never_leaks_value_or_credentials() {
        let bad = "https://usuario-secreto:clave-secreta-123@k8s.example:6443";
        let src = format!(
            "[[verifiers]]\nname = \"canary\"\nkind = \"canary\"\nnamespace = \"prod\"\n\
             deployment = \"api\"\nserver = {bad:?}\ncredential = \"k8s-prod\"\n\
             window_secs = 600\n\
             slo = [{{ name = \"errors\", query = \"sum(rate(x[1m]))\", max = 0.01 }}]\n"
        );
        let err = parse_role(&src, "sre.toml").unwrap_err();
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(display.contains("server"), "{display}");
        for leaked in [bad, "usuario-secreto", "clave-secreta-123"] {
            assert!(
                !display.contains(leaked),
                "Display filtró {leaked}: {display}"
            );
            assert!(!debug.contains(leaked), "Debug filtró {leaked}: {debug}");
        }
    }

    /// T-18a (H4): `canary` corre en la fase local (antes de publicar), así que declararlo
    /// después de un verificador de CI se rechaza al cargar el rol.
    #[test]
    fn canary_after_ci_verifier_is_rejected_while_canary_before_ci_is_allowed() {
        let canary = "[[verifiers]]\nname = \"canary\"\nkind = \"canary\"\nnamespace = \"prod\"\n\
                      deployment = \"api\"\nserver = \"https://k8s.example:6443\"\n\
                      credential = \"k8s-prod\"\nwindow_secs = 60\n\
                      slo = [{ name = \"errors\", query = \"sum(rate(x[1m]))\", max = 0.01 }]\n";
        let gh_ci = "[[verifiers]]\nname = \"ci\"\nkind = \"github_checks\"\nrepo = \"acme/api\"\n";
        let gl_ci = "[[verifiers]]\nname = \"ci\"\nkind = \"gitlab_checks\"\nrepo = \"acme/api\"\n";

        for (label, ci) in [("github_checks", gh_ci), ("gitlab_checks", gl_ci)] {
            let after = format!("{ci}{canary}");
            let err = parse_role(&after, "sre.toml").unwrap_err().to_string();
            assert!(
                err.contains("canary")
                    && err.contains("antes de publicar")
                    && err.contains("durante la corrida"),
                "{label}: mensaje inesperado: {err}"
            );

            let before = format!("{canary}{ci}");
            assert!(
                parse_role(&before, "sre.toml").is_ok(),
                "{label}: canary antes de CI debía aceptarse"
            );
        }
    }
}
