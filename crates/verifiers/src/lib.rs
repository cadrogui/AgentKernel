#![forbid(unsafe_code)]
//! Framework de verificadores (E8-S1, ADR-0042): "terminado" lo decide código, no el agente.
//!
//! Un [`Verifier`] devuelve un [`CheckResult`] (pass/fail, motivo y evidencia recortada en
//! origen); la [`Suite`] los compone por rol o issue y produce el [`Verdict`]. Los comandos
//! (tests, lint, diff) corren dentro del mismo sandbox que el agente y con menos privilegios
//! ([`SandboxExec`]); el estado de CI se consulta a la forja ([`github`], [`gitlab`]).

pub mod canary;
mod checks;
pub mod findings;
pub mod forge;
pub mod github;
pub mod gitlab;
pub mod merge;
mod sandbox;
mod spec;

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ak_domain::RiskClass;
use ak_drivers::RunOutcome;
use serde::{Deserialize, Serialize};

pub use canary::{
    CanaryBasePin, CanaryCheck, CanaryLock, CanaryLockAcquire, CanaryLockClose, CanaryLockRequest,
    CredentialPhase, DeployOutcome, DeployRecorder, DeployReport, SloSource, VerifierCredentials,
    VerifierSecret,
};
pub use checks::{BasePin, BasePins, CommandCheck, DiffCheck};
pub use findings::{
    Category, FindingsCheck, MAX_FINDINGS_FILE_BYTES, MAX_REPORT_FILE_BYTES, MAX_REPORTED_PROBLEMS,
    Severity,
};
pub use github::{
    CheckApp, CheckRun, ChecksSource, ForgeChecks, GithubApi, HeadRef, HeadRefSource,
};
pub use gitlab::GitlabApi;
pub use sandbox::{ExecStatus, Execution, SandboxExec};
pub use spec::{
    CanaryPlatform, DEFAULT_FINDINGS_FILE, DEFAULT_MAX_FINDINGS, DEFAULT_MIN_FINDINGS,
    MAX_CANARY_SLOS, MAX_FINDINGS_CAP, MAX_SAFE_PATH_BYTES, MAX_VERIFIERS, RequiredCheck, SloSpec,
    SpecError, VerifierSpec, canonicalize_https_url, is_safe_path, load_role_file, parse_role,
};

/// Tope de cada salida (stdout o stderr) que entra en la evidencia: lo demás se descarta al
/// leer, nunca llega a la base ni a L2.
pub const EVIDENCE_TAIL_BYTES: usize = 1024;

/// Tope del veredicto serializado. La base rechaza más de 64 KiB (`verifications_verdict_check`)
/// y un INSERT rechazado dejaría el issue en `verifying` sin salida: el veredicto se achica
/// antes, reemplazando las evidencias más grandes por un marcador.
pub const MAX_VERDICT_BYTES: usize = 48 * 1024;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Forja de un verificador de CI o de un merge (E12-S1, ADR-0071). Cada una es una fuente de
/// eventos con ingress verificado; el resto del flujo es el mismo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Forge {
    Github,
    Gitlab,
}

impl Forge {
    pub const fn source(self) -> ak_domain::EventSource {
        match self {
            Self::Github => ak_domain::EventSource::Github,
            Self::Gitlab => ak_domain::EventSource::Gitlab,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
        }
    }

    /// `kind` del verificador de CI de la forja (en el veredicto).
    pub const fn checks_kind(self) -> &'static str {
        match self {
            Self::Github => "github_checks",
            Self::Gitlab => "gitlab_checks",
        }
    }
}

/// Motivo de un `fail`. Es parte del contrato del veredicto (`verifications.verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailReason {
    /// La corrida del agente no terminó bien: no se corre ningún verificador.
    RunFailed,
    /// `max_turns` sin verificadores: no hay con qué comprobar que la tarea quedó hecha.
    Unverifiable,
    ExitCode,
    /// No terminó dentro de su tope: cuenta como `fail`, nunca como `pass`.
    Timeout,
    SandboxError,
    ForbiddenPath,
    DiffTooLarge,
    DiffUnavailable,
    CiFailed,
    /// No hay commit de un evento de GitHub del issue contra el cual consultar el CI.
    MissingRef,
    CiUnavailable,
    /// Una obligación de la política (`@verifiers` de Cedar) sin verificador que la cubra.
    UnfulfilledObligation,
    /// El worker que verificaba dejó de dar señales (murió o perdió la base): el reaper del
    /// scheduler cierra la verificación con este motivo y el issue vuelve a la cola (E8-S7).
    /// También el de un verificador cortado porque el worker perdió el lease (E8-S8).
    VerificationLost,
    /// La salida del planner no cumple el schema del plan o sus topes (E8-S4, ADR-0054).
    InvalidPlan,
    /// El canary vio el deploy enfermo (rollout, probes o un SLO por encima del umbral) y lo
    /// revirtió solo (E8-S2, ADR-0058).
    DeployUnhealthy,
    /// El canary no pudo observar el deploy (sin credencial, sin Prometheus, sin revisión fijada,
    /// `kubectl` sin respuesta): falla cerrado y, si la corrida cambió el deploy, lo revierte.
    CanaryUnavailable,
    /// Había que revertir y el rollback falló: el deploy quedó como lo dejó el agente.
    RollbackFailed,
    /// La corrida terminó con `AK-STATUS: blocked` (o `needs_context` sin `allow_needs_human`):
    /// el propio agente la sabe rota y no se corre ningún verificador (ADR-0036 §1, E7-S7).
    AgentBlocked,
    /// El entregable de auditoría (`hallazgos.json` / `report`) falta, no cumple el formato v1 o
    /// cita archivos o líneas inexistentes (ADR-0042).
    InvalidFindings,
    /// El escaneo previo a publicar detectó secretos o una entrada `.home` en la raíz de la rama
    /// del issue (T-14, ADR-0074 §5.2, H53).
    SecretDetected,
    /// El escaneo previo a publicar no pudo completarse (binario no escaneable, tope superado,
    /// plazo vencido o error de `git`): falla cerrado (T-14, ADR-0074 §5.2).
    SecretScanFailed,
    /// La publicación (`git push`) de la rama del issue desde el espejo falló de forma permanente,
    /// agotó los reintentos o no obtuvo credencial (T-16b, ADR-0074 §5.3).
    PushFailed,
    /// El árbol de trabajo medido por un `diff` de raíz no coincide con el árbol de
    /// `runs.saved_commit` guardado en el espejo, o falta el árbol esperado (T-18e, ADR-0042).
    SnapshotMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub kind: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<FailReason>,
    pub evidence: serde_json::Value,
}

impl CheckResult {
    pub fn pass(name: &str, kind: &str, evidence: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            kind: kind.to_owned(),
            passed: true,
            reason: None,
            evidence,
        }
    }

    pub fn fail(name: &str, kind: &str, reason: FailReason, evidence: serde_json::Value) -> Self {
        Self {
            name: name.to_owned(),
            kind: kind.to_owned(),
            passed: false,
            reason: Some(reason),
            evidence,
        }
    }
}

/// Veredicto de una corrida: pasa solo si todos los checks pasan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub passed: bool,
    pub checks: Vec<CheckResult>,
}

impl Verdict {
    fn from_checks(checks: Vec<CheckResult>) -> Self {
        let mut verdict = Self {
            passed: checks.iter().all(|c| c.passed),
            checks,
        };
        bound_evidence(&mut verdict, MAX_VERDICT_BYTES);
        verdict
    }

    /// Suma un check calculado fuera de la suite (el plan del planner, E8-S4) y recalcula el
    /// resultado y el tope de la evidencia.
    pub fn with_check(mut self, check: CheckResult) -> Self {
        self.checks.push(check);
        Self::from_checks(self.checks)
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self)
            .unwrap_or_else(|_| serde_json::json!({"passed": false, "checks": []}))
    }

    /// Motivos de los checks fallidos, en orden.
    pub fn reasons(&self) -> Vec<FailReason> {
        self.checks.iter().filter_map(|c| c.reason).collect()
    }

    /// Texto para L2 del wake siguiente: solo los checks fallidos, con su evidencia (dato de la
    /// corrida, que el compilador de contexto cerca).
    pub fn failure_summary(&self) -> Option<String> {
        if self.passed {
            return None;
        }
        let lines: Vec<String> = self
            .checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| {
                let reason = c
                    .reason
                    .and_then(|r| serde_json::to_value(r).ok())
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                format!("- {} ({}): {reason} · {}", c.name, c.kind, c.evidence)
            })
            .collect();
        Some(lines.join("\n"))
    }
}

fn json_len(value: &impl Serialize) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

/// Reemplaza la evidencia más grande por `{"ak_truncated": true, "original_bytes": n}` hasta
/// que el veredicto completo (`{"passed":…,"checks":…}`) entra en `max` (el motivo y el nombre
/// de cada check se conservan).
fn bound_evidence(verdict: &mut Verdict, max: usize) {
    while json_len(verdict) > max {
        let Some((i, bytes)) = verdict
            .checks
            .iter()
            .enumerate()
            .filter(|(_, c)| c.evidence.get("ak_truncated").is_none())
            .map(|(i, c)| (i, json_len(&c.evidence)))
            .max_by_key(|(_, bytes)| *bytes)
        else {
            return;
        };
        verdict.checks[i].evidence =
            serde_json::json!({ "ak_truncated": true, "original_bytes": bytes });
    }
}

/// Redacta los secretos del agente en todas las cadenas de la evidencia (nombres de archivo,
/// nombres de checks de CI): no solo las salidas de los comandos.
fn redact_json(value: &mut serde_json::Value, sandbox: &SandboxExec) {
    match value {
        serde_json::Value::String(s) => *s = sandbox.redact(s),
        serde_json::Value::Array(items) => items.iter_mut().for_each(|v| redact_json(v, sandbox)),
        serde_json::Value::Object(map) => map.values_mut().for_each(|v| redact_json(v, sandbox)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Verificador cortado porque se perdió el lease de la verificación (E8-S8): su veredicto se
/// descarta igual, pero no sigue corriendo.
pub(crate) fn cancelled(name: &str, kind: &str) -> CheckResult {
    CheckResult::fail(
        name,
        kind,
        FailReason::VerificationLost,
        serde_json::json!({ "error": "cancelled" }),
    )
}

/// Lo que un verificador necesita de la corrida.
pub struct VerifyContext<'a> {
    pub sandbox: &'a SandboxExec,
    /// Commit que empujó el agente durante la corrida, según los webhooks firmados de la forja
    /// (nunca lo elige el agente). Se vuelve a consultar mientras se espera el CI.
    pub head_ref: &'a dyn HeadRefSource,
    /// Bases de los `diff` fijadas antes de la corrida ([`Suite::pin_bases`]).
    pub base_pins: &'a BasePins,
}

/// Árbol de trabajo esperado para los verificadores `diff` de raíz (T-18e, ADR-0042).
///
/// En corridas con repositorio gestionado (`runs.workspace_repo`), cada `DiffCheck` cuya ruta es
/// la raíz del directorio de trabajo tiene que producir el mismo árbol que `runs.saved_commit`
/// en el espejo.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ExpectedWorktreeTree {
    /// La corrida no es de un repositorio gestionado: no se compara.
    #[default]
    NotApplicable,
    /// Repositorio gestionado pero falta `saved_commit` o la rama del espejo ya no apunta ahí:
    /// todo `diff` de raíz falla cerrado con [`FailReason::SnapshotMismatch`].
    Missing,
    /// Identificador del árbol (`<saved_commit>^{tree}`).
    Tree(String),
}

/// Compara el `worktree_tree` medido por un `diff` de raíz contra el esperado antes de redactar y
/// recortar la evidencia (T-18e, ADR-0042).
fn check_worktree_tree(mut result: CheckResult, expected: &ExpectedWorktreeTree) -> CheckResult {
    if !result.passed {
        return result;
    }
    let expected_tree = match expected {
        ExpectedWorktreeTree::NotApplicable => return result,
        ExpectedWorktreeTree::Missing => None,
        ExpectedWorktreeTree::Tree(tree) => Some(tree.to_ascii_lowercase()),
    };
    let actual = result
        .evidence
        .get("worktree_tree")
        .and_then(|v| v.as_str())
        .map(str::to_ascii_lowercase);
    if let (Some(exp), Some(act)) = (&expected_tree, &actual)
        && checks::is_object_id(exp)
        && act == exp
    {
        return result;
    }
    let expected_json = match expected_tree {
        Some(exp) => serde_json::Value::String(exp),
        None => serde_json::Value::Null,
    };
    if let Some(obj) = result.evidence.as_object_mut() {
        obj.insert("expected".to_owned(), expected_json);
    } else {
        result.evidence = serde_json::json!({
            "expected": expected_json,
            "worktree_tree": actual,
        });
    }
    CheckResult::fail(
        &result.name,
        &result.kind,
        FailReason::SnapshotMismatch,
        result.evidence,
    )
}

/// Fase de ejecución de un verificador (T-18a, ADR-0074 §5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPhase {
    /// Corre antes de escanear y publicar (`command`, `diff`, `findings`, `canary`).
    Local,
    /// Corre después de publicar la rama y abrir el PR (`github_checks`, `gitlab_checks`).
    Remote,
}

pub trait Verifier: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult>;

    /// Fase en la que corre el verificador: local por defecto; remota solo el CI de la forja.
    fn phase(&self) -> VerifyPhase {
        VerifyPhase::Local
    }

    /// Verdadero si el verificador es un `diff` que mide la raíz del directorio de trabajo
    /// (`.` o `./`): corre antes que verificadores que puedan escribir en `/workspace` y compara
    /// su árbol de trabajo contra el de `saved_commit` (T-18e, ADR-0042).
    fn is_root_diff(&self) -> bool {
        false
    }

    /// Lo que el verificador necesita fijar ANTES de que corra el agente (la base de un
    /// `diff`). `host_root` es el directorio de la corrida visto desde el worker.
    fn pin_base<'a>(
        &'a self,
        _sandbox: &'a SandboxExec,
        _host_root: &'a Path,
    ) -> Option<BoxFuture<'a, BasePin>> {
        None
    }

    /// Un `fail` sin correr si el verificador no alcanza para la clase de riesgo del cambio
    /// (E8-S8: `github_checks` sin `required_checks` en R2).
    fn check_risk(&self, _risk: RiskClass) -> Option<CheckResult> {
        None
    }

    /// Indica si el verificador realiza una segunda mirada (`recheck`, E8-S8): `false` por defecto;
    /// `true` en `diff` y el CI de la forja (`github_checks`, `gitlab_checks`).
    fn needs_recheck(&self) -> bool {
        false
    }

    /// Segunda mirada cuando ya corrieron todos: lo que el verificador vio pudo cambiar mientras
    /// corrían los demás (un webhook de push que llegó tarde, E8-S8).
    fn recheck<'a>(
        &'a self,
        result: CheckResult,
        _ctx: &'a VerifyContext<'a>,
    ) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move { result })
    }
}

/// Dependencias de los verificadores que no salen del spec.
#[derive(Clone)]
pub struct SuiteDeps {
    /// Tope de un verificador que no declara `timeout_secs` (`AK_VERIFY_TIMEOUT_SECS`).
    pub default_timeout: Duration,
    pub checks: Arc<dyn ChecksSource>,
    /// Fuente de los `gitlab_checks` (E12-S1): la API de GitLab o un falso en los tests.
    pub gitlab_checks: Arc<dyn ChecksSource>,
    /// Cada cuánto se vuelve a consultar el CI mientras haya checks sin terminar.
    pub ci_poll_interval: Duration,
    /// SLO del canary (Prometheus, E8-S2). Sin fuente, un canary falla cerrado.
    pub slo: Option<Arc<dyn SloSource>>,
    /// Credenciales de los verificadores (el broker). Sin fuente, un canary falla cerrado.
    pub credentials: Option<Arc<dyn VerifierCredentials>>,
    /// Registro de cada deploy observado por un canary (eventos `deploy.*`).
    pub deploys: Option<Arc<dyn DeployRecorder>>,
    /// Candado por deployment del canary (RH-26). Sin fuente, un canary falla cerrado.
    pub canary_locks: Option<Arc<dyn CanaryLock>>,
}

/// Composite: los verificadores de un rol (y del issue) más las obligaciones de la política.
pub struct Suite {
    verifiers: Vec<Box<dyn Verifier>>,
    obligations: Vec<String>,
    risk: RiskClass,
    expected_worktree_tree: ExpectedWorktreeTree,
}

impl Suite {
    pub fn from_specs(specs: &[VerifierSpec], deps: &SuiteDeps) -> Self {
        let verifiers = specs
            .iter()
            .map(|spec| -> Box<dyn Verifier> {
                let timeout = spec
                    .timeout_secs()
                    .map(Duration::from_secs)
                    .unwrap_or(deps.default_timeout);
                match spec {
                    VerifierSpec::Command { name, run, .. } => {
                        Box::new(CommandCheck::new(name, run, timeout))
                    }
                    VerifierSpec::Diff {
                        name,
                        dir,
                        base,
                        forbidden_paths,
                        max_files,
                        max_changed_lines,
                        max_changed_bytes,
                        repo,
                        ..
                    } => Box::new(DiffCheck {
                        name: name.clone(),
                        dir: dir.clone(),
                        base: base.clone(),
                        forbidden_paths: forbidden_paths.clone(),
                        max_files: *max_files,
                        max_changed_lines: *max_changed_lines,
                        max_changed_bytes: *max_changed_bytes,
                        repo: repo.clone(),
                        timeout,
                    }),
                    VerifierSpec::GithubChecks {
                        name,
                        repo,
                        required_checks,
                        ..
                    } => Box::new(ForgeChecks {
                        name: name.clone(),
                        forge: Forge::Github,
                        repo: repo.clone(),
                        required_checks: required_checks.clone(),
                        source: Arc::clone(&deps.checks),
                        timeout,
                        poll_interval: deps.ci_poll_interval,
                    }),
                    VerifierSpec::GitlabChecks {
                        name,
                        repo,
                        required_jobs,
                        ..
                    } => Box::new(ForgeChecks {
                        name: name.clone(),
                        forge: Forge::Gitlab,
                        repo: repo.clone(),
                        required_checks: required_jobs
                            .iter()
                            .map(|job| RequiredCheck {
                                name: job.clone(),
                                app_id: None,
                            })
                            .collect(),
                        source: Arc::clone(&deps.gitlab_checks),
                        timeout,
                        poll_interval: deps.ci_poll_interval,
                    }),
                    VerifierSpec::Canary {
                        name,
                        platform,
                        namespace,
                        deployment,
                        server,
                        ca_data,
                        credential,
                        window_secs,
                        slo,
                        ..
                    } => Box::new(CanaryCheck {
                        name: name.clone(),
                        platform: *platform,
                        namespace: namespace.clone(),
                        deployment: deployment.clone(),
                        server: server.clone(),
                        ca_data: ca_data.clone(),
                        credential: credential.clone(),
                        rollout_timeout: Duration::from_secs(spec.rollout_timeout_secs()),
                        window: Duration::from_secs(*window_secs),
                        interval: Duration::from_secs(spec.interval_secs()),
                        slo: slo.clone(),
                        timeout,
                        slo_source: deps.slo.clone(),
                        credentials: deps.credentials.clone(),
                        recorder: deps.deploys.clone(),
                        locks: deps.canary_locks.clone(),
                    }),
                    VerifierSpec::Findings {
                        name,
                        file,
                        report,
                        min_findings,
                        max_findings,
                        ..
                    } => Box::new(FindingsCheck {
                        name: name.clone(),
                        file: file.clone(),
                        report: report.clone(),
                        min_findings: *min_findings,
                        max_findings: *max_findings,
                        timeout,
                    }),
                }
            })
            .collect();
        Self {
            verifiers,
            obligations: Vec::new(),
            risk: RiskClass::R0,
            expected_worktree_tree: ExpectedWorktreeTree::NotApplicable,
        }
    }

    /// Clase de riesgo del cambio (la del issue o la mayor de lo que la política permitió en la
    /// corrida): un verificador que no alcanza para ella falla sin correr (E8-S8).
    pub fn with_risk(mut self, risk: RiskClass) -> Self {
        self.risk = risk;
        self
    }

    /// Obligaciones (`@verifiers` de las decisiones `allow` de la política): cada una tiene que
    /// coincidir con el nombre o el tipo de un verificador de la suite.
    pub fn with_obligations(mut self, obligations: Vec<String>) -> Self {
        self.obligations = obligations;
        self
    }

    /// Árbol de trabajo esperado para cada `diff` de raíz (T-18e, ADR-0042).
    pub fn with_expected_worktree_tree(mut self, expected: ExpectedWorktreeTree) -> Self {
        self.expected_worktree_tree = expected;
        self
    }

    /// Fija las bases de los `diff` antes de que corra el agente: después, sus ramas, `refs` y
    /// configuración ya no son de fiar (ADR-0042).
    pub async fn pin_bases(&self, sandbox: &SandboxExec, host_root: &Path) -> BasePins {
        let mut pins = BasePins::new();
        for verifier in &self.verifiers {
            if let Some(pin) = verifier.pin_base(sandbox, host_root) {
                let pin = pin.await;
                tracing::info!(verifier = verifier.name(), pin = ?pin, "base fijada");
                pins.insert(verifier.name().to_owned(), pin);
            }
        }
        pins
    }

    pub fn is_empty(&self) -> bool {
        self.verifiers.is_empty() && self.obligations.is_empty()
    }

    /// Indica si la suite contiene al menos un verificador remoto (CI de la forja).
    pub fn has_remote(&self) -> bool {
        self.verifiers
            .iter()
            .any(|v| v.phase() == VerifyPhase::Remote)
    }

    /// Indica si la suite contiene al menos un verificador `diff` que mide la raíz del
    /// directorio de trabajo (T-18e, ADR-0042).
    pub fn has_root_diff(&self) -> bool {
        self.verifiers.iter().any(|v| v.is_root_diff())
    }

    /// Segunda mirada (E8-S8): primero el CI (¿sigue siendo ese el push?) y después los diffs
    /// (¿apareció un push que no compararon?), para que un push que llegó mientras se esperaba
    /// el CI también pase por el diff. Si el sandbox se corta antes o durante la segunda mirada,
    /// todo verificador que estaba en verde pasa a `cancelled` (`VerificationLost`) para fallar
    /// cerrado.
    async fn run_rechecks(&self, checks: &mut [CheckResult], ctx: &VerifyContext<'_>) {
        for diffs in [false, true] {
            for verifier in &self.verifiers {
                if !verifier.needs_recheck() || (verifier.kind() == "diff") != diffs {
                    continue;
                }
                let Some(idx) = checks
                    .iter()
                    .position(|c| c.name == verifier.name() && c.kind == verifier.kind())
                else {
                    continue;
                };
                if ctx.sandbox.is_cancelled() {
                    if checks[idx].passed {
                        checks[idx] = cancelled(verifier.name(), verifier.kind());
                    }
                    continue;
                }
                let result = std::mem::replace(
                    &mut checks[idx],
                    CheckResult::pass("", "", serde_json::Value::Null),
                );
                let mut rechecked = verifier.recheck(result, ctx).await;
                if ctx.sandbox.is_cancelled() && rechecked.passed {
                    rechecked = cancelled(verifier.name(), verifier.kind());
                }
                redact_json(&mut rechecked.evidence, ctx.sandbox);
                checks[idx] = rechecked;
            }
        }
    }

    /// Fase local (T-18a, ADR-0074 §5.1): valida el resultado de la corrida, la suite vacía, las
    /// obligaciones de la política (cubiertas por cualquier verificador de la suite, local o
    /// remoto) y `check_risk` de todos los verificadores (incluidos los remotos, para fallar antes
    /// de publicar), y corre los verificadores locales en orden.
    ///
    /// Si la suite no tiene verificadores remotos o si la fase local ya falló, ejecuta también la
    /// segunda mirada (`recheck`) al final de esta fase; en caso contrario, queda para el final de
    /// [`Self::run_remote`]. Con el sandbox cortado nunca devuelve `passed: true`.
    pub async fn run_local(&self, outcome: &RunOutcome, ctx: &VerifyContext<'_>) -> Verdict {
        let failed_run = match outcome {
            RunOutcome::Failed(kind) => Some(kind.reason().to_owned()),
            RunOutcome::AbortedBudget => Some("aborted_budget".to_owned()),
            RunOutcome::Completed | RunOutcome::MaxTurns => None,
        };
        if let Some(reason) = failed_run {
            return Verdict::from_checks(vec![CheckResult::fail(
                "run",
                "run",
                FailReason::RunFailed,
                serde_json::json!({ "outcome": reason }),
            )]);
        }
        if self.is_empty() {
            return match outcome {
                RunOutcome::MaxTurns => Verdict::from_checks(vec![CheckResult::fail(
                    "run",
                    "run",
                    FailReason::Unverifiable,
                    serde_json::json!({ "outcome": "max_turns" }),
                )]),
                _ if ctx.sandbox.is_cancelled() => {
                    Verdict::from_checks(vec![cancelled("suite", "suite")])
                }
                _ => Verdict::from_checks(Vec::new()),
            };
        }
        let mut checks = Vec::with_capacity(self.verifiers.len() + self.obligations.len());
        for obligation in &self.obligations {
            let covered = self
                .verifiers
                .iter()
                .any(|v| v.name() == obligation || v.kind() == obligation);
            if !covered {
                checks.push(CheckResult::fail(
                    obligation,
                    "obligation",
                    FailReason::UnfulfilledObligation,
                    serde_json::json!({ "source": "policy" }),
                ));
            }
        }
        let first = checks.len();
        let mut slots: Vec<Option<CheckResult>> = vec![None; self.verifiers.len()];
        // T-18e: los `diff` de raíz corren antes que cualquier verificador que pueda escribir en
        // `/workspace` (`command`, `verify_cmd`), conservando el orden declarado en el veredicto.
        for run_root_diffs in [true, false] {
            for (idx, verifier) in self.verifiers.iter().enumerate() {
                if verifier.is_root_diff() != run_root_diffs {
                    continue;
                }
                match verifier.phase() {
                    VerifyPhase::Local => {
                        let mut result = if ctx.sandbox.is_cancelled() {
                            cancelled(verifier.name(), verifier.kind())
                        } else if let Some(result) = verifier.check_risk(self.risk) {
                            result
                        } else {
                            verifier.verify(ctx).await
                        };
                        if run_root_diffs {
                            result = check_worktree_tree(result, &self.expected_worktree_tree);
                        }
                        slots[idx] = Some(result);
                    }
                    VerifyPhase::Remote => {
                        // `check_risk` es puro: se evalúa siempre para remotos en fase local para
                        // fallar antes de escanear o publicar si el verificador no alcanza para la
                        // clase de riesgo.
                        if let Some(result) = verifier.check_risk(self.risk) {
                            slots[idx] = Some(result);
                        }
                    }
                }
            }
        }
        checks.extend(slots.into_iter().flatten());
        if ctx.sandbox.is_cancelled() {
            for verifier in self
                .verifiers
                .iter()
                .filter(|v| v.phase() == VerifyPhase::Remote)
            {
                let already = checks
                    .iter()
                    .any(|c| c.name == verifier.name() && c.kind == verifier.kind());
                if !already {
                    checks.push(cancelled(verifier.name(), verifier.kind()));
                }
            }
        }
        let local_passed = checks.iter().all(|c| c.passed);
        if !self.has_remote() || !local_passed {
            self.run_rechecks(&mut checks, ctx).await;
        }
        for result in &mut checks[first..] {
            redact_json(&mut result.evidence, ctx.sandbox);
            tracing::info!(
                verifier = %result.name,
                kind = %result.kind,
                passed = result.passed,
                reason = ?result.reason,
                "verificador"
            );
        }
        let verdict = Verdict::from_checks(checks);
        if ctx.sandbox.is_cancelled() && verdict.passed {
            verdict.with_check(cancelled("suite", "suite"))
        } else {
            verdict
        }
    }

    /// Fase remota (T-18a, ADR-0074 §5.1): recibe el veredicto acumulado (tras fase local y, si
    /// aplica, escaneo y publicación), corre los verificadores remotos en orden y ejecuta la
    /// segunda mirada (`recheck`, primero CI y después `diff`) una sola vez al final. Con el
    /// sandbox cortado nunca devuelve `passed: true`.
    pub async fn run_remote(&self, verdict: Verdict, ctx: &VerifyContext<'_>) -> Verdict {
        if !verdict.passed {
            return verdict;
        }
        if !self.has_remote() {
            return if ctx.sandbox.is_cancelled() {
                verdict.with_check(cancelled("suite", "suite"))
            } else {
                verdict
            };
        }
        let mut checks = verdict.checks;
        let first_remote = checks.len();
        for verifier in self
            .verifiers
            .iter()
            .filter(|v| v.phase() == VerifyPhase::Remote)
        {
            let result = if ctx.sandbox.is_cancelled() {
                cancelled(verifier.name(), verifier.kind())
            } else if let Some(result) = verifier.check_risk(self.risk) {
                result
            } else {
                verifier.verify(ctx).await
            };
            checks.push(result);
        }
        self.run_rechecks(&mut checks, ctx).await;
        for result in &mut checks[first_remote..] {
            redact_json(&mut result.evidence, ctx.sandbox);
            tracing::info!(
                verifier = %result.name,
                kind = %result.kind,
                passed = result.passed,
                reason = ?result.reason,
                "verificador"
            );
        }
        let verdict = Verdict::from_checks(checks);
        if ctx.sandbox.is_cancelled() && verdict.passed {
            verdict.with_check(cancelled("suite", "suite"))
        } else {
            verdict
        }
    }

    /// Composición de ambas fases: corre la fase local y, solo si pasó y hay verificadores
    /// remotos, corre la fase remota. Si un verificador local falla, el CI no se consulta.
    pub async fn run(&self, outcome: &RunOutcome, ctx: &VerifyContext<'_>) -> Verdict {
        let local = self.run_local(outcome, ctx).await;
        if local.passed && self.has_remote() {
            self.run_remote(local, ctx).await
        } else {
            local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T-18a (H5): `bound_evidence` mide el veredicto completo (incluida la envoltura
    /// `{"passed":…,"checks":…}`), de modo que el JSON final nunca supera `MAX_VERDICT_BYTES`.
    #[test]
    fn bound_evidence_counts_verdict_envelope() {
        let probe = vec![CheckResult::pass(
            "big",
            "command",
            serde_json::json!({ "stdout": "" }),
        )];
        let base_checks_len = json_len(&probe);
        // Elegimos un relleno tal que la lista `checks` sola entra por 5 bytes en
        // `MAX_VERDICT_BYTES`, pero el `Verdict` completo (envoltura de 26 bytes) lo supera.
        let pad_len = MAX_VERDICT_BYTES - base_checks_len - 5;
        let checks = vec![CheckResult::pass(
            "big",
            "command",
            serde_json::json!({ "stdout": "a".repeat(pad_len) }),
        )];
        assert!(json_len(&checks) <= MAX_VERDICT_BYTES);
        let verdict = Verdict::from_checks(checks);
        let serialized_len = serde_json::to_vec(&verdict).unwrap().len();
        let json_str_len = verdict.to_json().to_string().len();
        assert!(
            serialized_len <= MAX_VERDICT_BYTES,
            "veredicto serializado superó MAX_VERDICT_BYTES: {serialized_len} > {MAX_VERDICT_BYTES}"
        );
        assert!(
            json_str_len <= MAX_VERDICT_BYTES,
            "Verdict::to_json superó MAX_VERDICT_BYTES: {json_str_len} > {MAX_VERDICT_BYTES}"
        );
        assert_eq!(verdict.checks[0].evidence["ak_truncated"], true);
    }
}
