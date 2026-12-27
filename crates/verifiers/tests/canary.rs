//! Canary y rollback automático (E8-S2, ADR-0058) en modo host, con un `kubectl` FALSO
//! (`tests/fixtures/fake-kubectl`, estado en archivos) y fuentes de SLO y credenciales en
//! memoria. Nunca un clúster ni un Prometheus reales.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::RunId;
use ak_drivers::{
    CancelFlag, HostLauncher, Invocation, Launcher, RunOutcome, SandboxEnv, SandboxExit,
    SandboxHandle, SandboxNetwork,
};
use ak_verifiers::{
    BasePin, BasePins, BoxFuture, CanaryLock, CanaryLockAcquire, CanaryLockClose,
    CanaryLockRequest, CheckResult, CredentialPhase, DeployOutcome, DeployRecorder, DeployReport,
    FailReason, GithubApi, GitlabApi, SandboxExec, SloSource, Suite, SuiteDeps,
    VerifierCredentials, VerifierSecret, VerifierSpec, VerifyContext, parse_role,
};
use uuid::Uuid;

const TOKEN: &str = "k8s-token-de-prueba-e8s2.abc";
const AGENT_SECRET: &str = "sk-ant-oat01-secreto-del-agente-e8s2";

struct Cluster {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Cluster {
    fn new(revision: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        let kubectl = root.join("bin/kubectl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-kubectl"),
            &kubectl,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let this = Self { _dir: dir, root };
        this.set("token", TOKEN);
        this.set("revision", &revision.to_string());
        this
    }

    fn set(&self, file: &str, value: &str) {
        std::fs::write(self.root.join("state").join(file), value).unwrap();
    }

    fn get(&self, file: &str) -> String {
        std::fs::read_to_string(self.root.join("state").join(file)).unwrap_or_default()
    }

    fn calls(&self) -> String {
        self.get("calls.log")
    }

    fn sandbox(&self) -> SandboxExec {
        let path = format!(
            "{}:{}",
            self.root.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        SandboxExec::new(
            Arc::new(HostLauncher),
            RunId::from_uuid(Uuid::from_u128(42)),
            self.root.join("work"),
            Vec::new(),
            SandboxEnv::new().with("PATH", path),
            SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", AGENT_SECRET),
        )
    }
}

#[derive(Default)]
struct Creds {
    token: Mutex<Option<String>>,
    deny: bool,
    issued: Mutex<Vec<CredentialPhase>>,
    released: Mutex<usize>,
}

impl Creds {
    fn with_token(token: &str) -> Self {
        Self {
            token: Mutex::new(Some(token.to_owned())),
            ..Self::default()
        }
    }
}

impl VerifierCredentials for Creds {
    fn issue<'a>(
        &'a self,
        _run_id: RunId,
        name: &'a str,
        phase: CredentialPhase,
    ) -> BoxFuture<'a, Result<VerifierSecret, String>> {
        Box::pin(async move {
            assert_eq!(name, "k8s-prod");
            self.issued.lock().unwrap().push(phase);
            if self.deny {
                return Err("no_permit".to_owned());
            }
            let token = self.token.lock().unwrap().clone().unwrap_or_default();
            Ok(VerifierSecret::new(token, Box::new(phase)))
        })
    }

    fn release<'a>(&'a self, secret: VerifierSecret) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            assert!(secret.handle().downcast_ref::<CredentialPhase>().is_some());
            *self.released.lock().unwrap() += 1;
        })
    }
}

/// Valores de cada consulta, en orden (el último se repite).
#[derive(Default)]
struct Slo {
    values: Mutex<VecDeque<Result<f64, String>>>,
    queries: Mutex<usize>,
    /// Activa la bandera en la segunda consulta (lease perdido en medio de la ventana).
    cancel_on_second: Option<CancelFlag>,
}

impl Slo {
    fn seq(values: Vec<Result<f64, String>>) -> Self {
        Self {
            values: Mutex::new(values.into()),
            queries: Mutex::new(0),
            cancel_on_second: None,
        }
    }
}

impl SloSource for Slo {
    fn query<'a>(&'a self, promql: &'a str) -> BoxFuture<'a, Result<f64, String>> {
        Box::pin(async move {
            assert!(promql.contains("http_requests_total"));
            let n = {
                let mut q = self.queries.lock().unwrap();
                *q += 1;
                *q
            };
            if n == 2
                && let Some(flag) = &self.cancel_on_second
            {
                flag.cancel();
            }
            let mut values = self.values.lock().unwrap();
            if values.len() > 1 {
                values.pop_front().unwrap()
            } else {
                values.front().cloned().unwrap_or(Ok(0.0))
            }
        })
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<DeployReport>>);

impl DeployRecorder for Recorder {
    fn record<'a>(&'a self, _run_id: RunId, report: &'a DeployReport) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.0.lock().unwrap().push(report.clone()) })
    }
}

#[derive(Default)]
struct MemLocks {
    active: Mutex<std::collections::BTreeMap<(String, String, String), RunId>>,
    max_concurrent_same: Mutex<std::collections::BTreeMap<(String, String, String), usize>>,
    current_total: Mutex<usize>,
    max_concurrent_total: Mutex<usize>,
    busy_events: Mutex<usize>,
}

impl CanaryLock for MemLocks {
    fn acquire<'a>(
        &'a self,
        req: &'a CanaryLockRequest,
    ) -> BoxFuture<'a, Result<CanaryLockAcquire, String>> {
        Box::pin(async move {
            let key = (
                req.server.clone(),
                req.namespace.clone(),
                req.deployment.clone(),
            );
            let mut active = self.active.lock().unwrap();
            if active.contains_key(&key) {
                *self.busy_events.lock().unwrap() += 1;
                return Ok(CanaryLockAcquire::Busy);
            }
            active.insert(key.clone(), req.run_id);
            let mut same = self.max_concurrent_same.lock().unwrap();
            let entry = same.entry(key).or_insert(0);
            *entry = (*entry).max(1);
            let mut cur = self.current_total.lock().unwrap();
            *cur += 1;
            let mut max_tot = self.max_concurrent_total.lock().unwrap();
            *max_tot = (*max_tot).max(*cur);
            Ok(CanaryLockAcquire::Acquired)
        })
    }

    fn release<'a>(
        &'a self,
        run_id: RunId,
        _verifier: &'a str,
        _outcome: CanaryLockClose,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut active = self.active.lock().unwrap();
            let before = active.len();
            active.retain(|_, owner| *owner != run_id);
            let removed = before - active.len();
            if removed > 0 {
                let mut cur = self.current_total.lock().unwrap();
                *cur = cur.saturating_sub(removed);
            }
            Ok(removed > 0)
        })
    }
}

struct Ports {
    creds: Arc<Creds>,
    slo: Option<Arc<Slo>>,
    recorder: Arc<Recorder>,
    locks: Arc<MemLocks>,
}

impl Ports {
    fn new(slo: Vec<Result<f64, String>>) -> Self {
        Self {
            creds: Arc::new(Creds::with_token(TOKEN)),
            slo: Some(Arc::new(Slo::seq(slo))),
            recorder: Arc::new(Recorder::default()),
            locks: Arc::new(MemLocks::default()),
        }
    }

    fn deps(&self) -> SuiteDeps {
        SuiteDeps {
            default_timeout: Duration::from_secs(10),
            checks: Arc::new(GithubApi::new("http://127.0.0.1:9", None).unwrap()),
            gitlab_checks: Arc::new(GitlabApi::new("http://127.0.0.1:9", None).unwrap()),
            ci_poll_interval: Duration::from_millis(50),
            slo: self.slo.clone().map(|s| s as Arc<dyn SloSource>),
            credentials: Some(Arc::clone(&self.creds) as Arc<dyn VerifierCredentials>),
            deploys: Some(Arc::clone(&self.recorder) as Arc<dyn DeployRecorder>),
            canary_locks: Some(Arc::clone(&self.locks) as Arc<dyn CanaryLock>),
        }
    }

    fn reports(&self) -> Vec<DeployReport> {
        self.recorder.0.lock().unwrap().clone()
    }
}

fn spec(window: u64, interval: u64) -> Vec<VerifierSpec> {
    let src = format!(
        r#"
[[verifiers]]
name = "canary"
kind = "canary"
namespace = "prod"
deployment = "api"
server = "https://k8s.example.internal:6443"
credential = "k8s-prod"
rollout_timeout_secs = 5
window_secs = {window}
interval_secs = {interval}
slo = [{{ name = "error_rate", query = 'sum(rate(http_requests_total{{code=~"5.."}}[1m])) / sum(rate(http_requests_total[1m]))', max = 0.01 }}]
"#
    );
    parse_role(&src, "sre.toml").unwrap()
}

/// Fija la revisión antes de la "corrida", aplica el deploy del agente y verifica.
async fn canary(
    cluster: &Cluster,
    ports: &Ports,
    specs: &[VerifierSpec],
    deploy_to: Option<u64>,
) -> CheckResult {
    canary_with(cluster, ports, specs, deploy_to, cluster.sandbox()).await
}

async fn canary_with(
    cluster: &Cluster,
    ports: &Ports,
    specs: &[VerifierSpec],
    deploy_to: Option<u64>,
    exec: SandboxExec,
) -> CheckResult {
    let suite = Suite::from_specs(specs, &ports.deps());
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    if let Some(rev) = deploy_to {
        cluster.set("revision", &rev.to_string());
    }
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert_eq!(verdict.checks.len(), 1, "{verdict:?}");
    let check = verdict.checks[0].clone();
    assert_eq!(check.kind, "canary");
    let text = check.evidence.to_string();
    assert!(
        !text.contains(TOKEN),
        "el token no llega a la evidencia: {text}"
    );
    assert!(!text.contains(AGENT_SECRET), "{text}");
    check
}

fn assert_undo_to(cluster: &Cluster, revision: u64) {
    let calls = cluster.calls();
    assert!(
        calls.contains(&format!(
            "rollout undo deployment/api -n prod --to-revision={revision}"
        )),
        "{calls}"
    );
}

#[tokio::test]
async fn healthy_deploy_passes_and_is_recorded() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.001)]);
    let check = canary(&cluster, &ports, &spec(2, 1), Some(4)).await;
    assert!(check.passed, "{check:?}");
    assert_eq!(check.evidence["outcome"], "healthy");
    assert_eq!(check.evidence["pinned_revision"], 3);
    assert_eq!(check.evidence["deployed_revision"], 4);
    assert!(
        check.evidence["samples"].as_u64().unwrap() >= 2,
        "{check:?}"
    );
    assert!(!cluster.calls().contains("rollout undo"));
    let reports = ports.reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].outcome, DeployOutcome::Healthy);
    assert_eq!(reports[0].deployed_revision, Some(4));
    // Una credencial para fijar (corrida activa) y otra para verificar; las dos devueltas.
    assert_eq!(
        *ports.creds.issued.lock().unwrap(),
        vec![CredentialPhase::Pin, CredentialPhase::Verify]
    );
    assert_eq!(*ports.creds.released.lock().unwrap(), 2);
    // El kubeconfig temporal no sobrevive.
    let leftovers = cluster.calls();
    assert!(!leftovers.contains(TOKEN));
}

/// Criterio 1: el error sube por encima del umbral durante la ventana → rollback solo.
#[tokio::test]
async fn slo_breach_during_the_window_rolls_back_to_the_pinned_revision() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.001), Ok(0.25)]);
    let check = canary(&cluster, &ports, &spec(5, 1), Some(4)).await;
    assert!(!check.passed);
    assert_eq!(check.reason, Some(FailReason::DeployUnhealthy));
    assert_eq!(check.evidence["outcome"], "rolled_back");
    assert_eq!(check.evidence["rolled_back"], true);
    assert_eq!(check.evidence["cause"]["cause"], "slo_breach");
    assert_eq!(check.evidence["cause"]["slo"], "error_rate");
    assert_undo_to(&cluster, 3);
    assert_eq!(cluster.get("revision").trim(), "5");
    let reports = ports.reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].outcome, DeployOutcome::RolledBack);
    assert_eq!(reports[0].pinned_revision, 3);
}

#[tokio::test]
async fn a_rollout_that_does_not_finish_is_rolled_back() {
    let cluster = Cluster::new(7);
    cluster.set("status_exit", "1");
    let ports = Ports::new(vec![Ok(0.0)]);
    let check = canary(&cluster, &ports, &spec(1, 1), Some(8)).await;
    assert_eq!(check.reason, Some(FailReason::DeployUnhealthy));
    assert_eq!(check.evidence["cause"]["cause"], "rollout_failed");
    assert_undo_to(&cluster, 7);
    assert_eq!(ports.reports()[0].outcome, DeployOutcome::RolledBack);
    // Sin rollout terminado no se consultan los SLO.
    assert_eq!(*ports.slo.as_ref().unwrap().queries.lock().unwrap(), 0);
}

#[tokio::test]
async fn failing_probes_roll_back() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    let suite = Suite::from_specs(&spec(1, 1), &ports.deps());
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    cluster.set("revision", "4");
    cluster.set("unavailable", "2");
    let exec = cluster.sandbox();
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    let check = verdict.checks.into_iter().next().unwrap();
    assert_eq!(check.reason, Some(FailReason::DeployUnhealthy));
    assert_eq!(check.evidence["cause"]["cause"], "not_ready");
    assert_undo_to(&cluster, 3);
}

/// Peor caso visible: había que revertir y no se pudo.
#[tokio::test]
async fn a_failed_rollback_is_its_own_reason() {
    let cluster = Cluster::new(3);
    cluster.set("undo_fail", "1");
    let ports = Ports::new(vec![Ok(0.9)]);
    let check = canary(&cluster, &ports, &spec(1, 1), Some(4)).await;
    assert_eq!(check.reason, Some(FailReason::RollbackFailed));
    assert_eq!(check.evidence["outcome"], "rollback_failed");
    assert_eq!(check.evidence["rolled_back"], false);
    assert_eq!(ports.reports()[0].outcome, DeployOutcome::RollbackFailed);
}

/// Sin dato de Prometheus no hay "sano": falla cerrado y revierte lo que cambió la corrida.
#[tokio::test]
async fn prometheus_without_data_fails_closed_and_rolls_back() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Err("prometheus: timeout".to_owned())]);
    let check = canary(&cluster, &ports, &spec(1, 1), Some(4)).await;
    assert_eq!(check.reason, Some(FailReason::CanaryUnavailable));
    assert_eq!(check.evidence["cause"]["cause"], "slo_unavailable");
    assert_undo_to(&cluster, 3);
}

/// Si la corrida no cambió la revisión, no hay nada que revertir.
#[tokio::test]
async fn unhealthy_without_a_deploy_fails_without_touching_the_cluster() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.5)]);
    let check = canary(&cluster, &ports, &spec(1, 1), None).await;
    assert_eq!(check.reason, Some(FailReason::DeployUnhealthy));
    assert_eq!(check.evidence["outcome"], "not_deployed");
    assert!(!cluster.calls().contains("rollout undo"));
    assert!(ports.reports().is_empty());
}

#[tokio::test]
async fn without_a_pinned_revision_or_ports_it_fails_closed() {
    // Token incorrecto al fijar: `kubectl` responde Unauthorized y no hay destino de rollback.
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    *ports.creds.token.lock().unwrap() = Some("otro-token-invalido-1234".to_owned());
    let suite = Suite::from_specs(&spec(1, 1), &ports.deps());
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    assert!(
        matches!(pins.get("canary"), Some(BasePin::Unpinned(d)) if d.contains("Unauthorized")),
        "{pins:?}"
    );
    *ports.creds.token.lock().unwrap() = Some(TOKEN.to_owned());
    let exec = cluster.sandbox();
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert_eq!(
        verdict.checks[0].reason,
        Some(FailReason::CanaryUnavailable)
    );
    assert_eq!(
        verdict.checks[0].evidence["cause"]["cause"],
        "base_unpinned"
    );
    assert!(!cluster.calls().contains("rollout"), "{}", cluster.calls());

    // Sin Prometheus.
    let mut no_slo = Ports::new(vec![]);
    no_slo.slo = None;
    let check = canary(&cluster, &no_slo, &spec(1, 1), Some(4)).await;
    assert_eq!(check.reason, Some(FailReason::CanaryUnavailable));
    assert_eq!(
        check.evidence["cause"]["cause"],
        "prometheus_not_configured"
    );

    // Credencial negada al verificar.
    let denied = Ports::new(vec![Ok(0.0)]);
    let suite = Suite::from_specs(&spec(1, 1), &denied.deps());
    let mut pins = BasePins::new();
    pins.insert("canary".into(), BasePin::Pinned("3:rev3hash".into()));
    let creds = Arc::new(Creds {
        deny: true,
        ..Creds::default()
    });
    let deps = SuiteDeps {
        credentials: Some(creds as Arc<dyn VerifierCredentials>),
        ..denied.deps()
    };
    let suite_denied = Suite::from_specs(&spec(1, 1), &deps);
    drop(suite);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite_denied.run(&RunOutcome::Completed, &ctx).await;
    assert_eq!(
        verdict.checks[0].reason,
        Some(FailReason::CanaryUnavailable)
    );
    assert_eq!(
        verdict.checks[0].evidence["cause"]["cause"],
        "credential_denied"
    );
}

/// Si se pierde el lease en medio de la ventana, el deploy sin decidir se revierte igual.
#[tokio::test]
async fn losing_the_lease_mid_window_still_rolls_back() {
    let cluster = Cluster::new(3);
    let cancel = CancelFlag::new();
    let mut slo = Slo::seq(vec![Ok(0.0)]);
    slo.cancel_on_second = Some(cancel.clone());
    let mut ports = Ports::new(vec![]);
    ports.slo = Some(Arc::new(slo));
    let exec = cluster.sandbox().with_cancel(cancel);
    let check = canary_with(&cluster, &ports, &spec(30, 1), Some(4), exec).await;
    assert_eq!(
        check.reason,
        Some(FailReason::VerificationLost),
        "{check:?}"
    );
    assert_eq!(check.evidence["cause"]["cause"], "cancelled", "{check:?}");
    assert_undo_to(&cluster, 3);
}

/// La obligación `canary` de la política (ADR-0038) la cumple un verificador de ese tipo.
#[tokio::test]
async fn the_canary_kind_fulfils_the_policy_obligation() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    let mut specs = spec(1, 1);
    if let VerifierSpec::Canary { name, .. } = &mut specs[0] {
        *name = "api-canary".into();
    }
    let suite = Suite::from_specs(&specs, &ports.deps()).with_obligations(vec!["canary".into()]);
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    let exec = cluster.sandbox();
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(verdict.passed, "{verdict:?}");
}

/// Invariante 5: si `kubectl` imprime el token, la evidencia lo lleva redactado.
#[tokio::test]
async fn a_token_printed_by_kubectl_is_redacted_from_the_evidence() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    let suite = Suite::from_specs(&spec(1, 1), &ports.deps());
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    cluster.set("revision", "4");
    cluster.set("leak_token", "1");
    let exec = cluster.sandbox();
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    let check = &verdict.checks[0];
    // Con RH-26, `rollback` también consulta `kubectl get` tras el `undo` para confirmar el
    // `pod-template-hash`; como `leak_token` sigue fallando `get`, falla cerrado como
    // `RollbackFailed` y redacta el token tanto en `cause.detail` como en `rollback.error`.
    assert_eq!(check.reason, Some(FailReason::RollbackFailed), "{check:?}");
    let detail = check.evidence["cause"]["detail"].as_str().unwrap();
    assert!(detail.contains("token rechazado: ***"), "{detail}");
    assert!(!check.evidence.to_string().contains(TOKEN));
}

/// QA de E8-S2: el error de serde cita valores de la salida de `kubectl`, que no pasó por el
/// redactor; la causa va al evento `deploy.*` (que la suite no redacta), así que se redacta
/// antes de salir del verificador.
#[tokio::test]
async fn an_unreadable_deployment_never_carries_the_token_into_the_deploy_report() {
    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    let suite = Suite::from_specs(&spec(1, 1), &ports.deps());
    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;
    cluster.set("revision", "4");
    cluster.set("json_token", "1");
    let exec = cluster.sandbox();
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(!verdict.passed, "{verdict:?}");
    let reports = ports.reports();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = serde_json::to_string(&reports[0]).unwrap();
    assert!(report.contains("deployment ilegible"), "{report}");
    assert!(!report.contains(TOKEN), "{report}");
}

/// ADR-0076 §4: en una suite mixta (`canary` + `command`), solo `canary` pide red (tanto en
/// `pin_base` como en `verify`) sobre su copia de `SandboxExec`; el verificador `command` de la
/// misma suite corre siempre con `SandboxNetwork::Disabled`.
#[tokio::test]
async fn mixed_suite_enables_network_only_for_canary_not_command() {
    #[derive(Debug, Default)]
    struct RecordingLauncher {
        calls: Mutex<Vec<(String, bool, SandboxNetwork)>>,
    }

    impl Launcher for RecordingLauncher {
        fn command(&self, invocation: &Invocation<'_>) -> std::io::Result<std::process::Command> {
            let script = invocation
                .args
                .last()
                .map(|a| a.to_string_lossy().into_owned())
                .unwrap_or_default();
            self.calls
                .lock()
                .unwrap()
                .push((script, invocation.verifier, invocation.network));
            HostLauncher.command(invocation)
        }

        fn handle(
            &self,
            invocation: &Invocation<'_>,
            child: &std::process::Child,
        ) -> SandboxHandle {
            HostLauncher.handle(invocation, child)
        }

        fn kill(&self, handle: &SandboxHandle) {
            HostLauncher.kill(handle);
        }

        fn finish(&self, handle: &SandboxHandle) -> SandboxExit {
            HostLauncher.finish(handle)
        }
    }

    let cluster = Cluster::new(3);
    let ports = Ports::new(vec![Ok(0.0)]);
    let mut specs = spec(1, 1);
    specs.push(VerifierSpec::Command {
        name: "tests".into(),
        run: "echo suite-command-marker".into(),
        timeout_secs: Some(10),
    });
    let suite = Suite::from_specs(&specs, &ports.deps());

    let recorder = Arc::new(RecordingLauncher::default());
    let path = format!(
        "{}:{}",
        cluster.root.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let sandbox = SandboxExec::new(
        Arc::clone(&recorder) as Arc<dyn Launcher>,
        RunId::from_uuid(Uuid::from_u128(42)),
        cluster.root.join("work"),
        Vec::new(),
        SandboxEnv::new().with("PATH", path),
        SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", AGENT_SECRET),
    );

    let pins = suite.pin_bases(&sandbox, &cluster.root.join("work")).await;
    cluster.set("revision", "4");
    let head: Option<String> = None;
    let ctx = VerifyContext {
        sandbox: &sandbox,
        head_ref: &head,
        base_pins: &pins,
    };
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(verdict.passed, "{verdict:?}");

    let calls = recorder.calls.lock().unwrap();
    let command_calls: Vec<_> = calls
        .iter()
        .filter(|(script, _, _)| script.contains("suite-command-marker"))
        .collect();
    let canary_calls: Vec<_> = calls
        .iter()
        .filter(|(script, _, _)| script.contains("kubectl"))
        .collect();

    assert_eq!(
        command_calls.len(),
        1,
        "se esperaba una llamada de command: {calls:?}"
    );
    assert!(
        canary_calls.len() >= 2,
        "se esperaban llamadas de canary en pin_base y verify: {calls:?}"
    );
    for (script, verifier, network) in &command_calls {
        assert!(*verifier, "command debe correr como verificador: {script}");
        assert_eq!(
            *network,
            SandboxNetwork::Disabled,
            "command en suite mixta debe correr sin red: {script}"
        );
    }
    for (script, verifier, network) in &canary_calls {
        assert!(*verifier, "canary debe correr como verificador: {script}");
        assert_eq!(
            *network,
            SandboxNetwork::Sandbox,
            "canary debe recibir la excepción de red: {script}"
        );
    }
}

/// RH-26 (1a): tras un `rollout undo` que vuelve al `pod-template-hash` fijado, el rollback queda
/// verificado como exitoso y registra ambos hashes en la evidencia.
#[tokio::test]
async fn rollback_verifies_matching_pod_template_hash() {
    let cluster = Cluster::new(3);
    cluster.set("hash.3", "abc1234567");
    cluster.set("hash.4", "def8901234");
    let ports = Ports::new(vec![Ok(0.5)]);
    let check = canary(&cluster, &ports, &spec(2, 1), Some(4)).await;
    assert!(!check.passed);
    assert_eq!(check.reason, Some(FailReason::DeployUnhealthy));
    assert_eq!(check.evidence["outcome"], "rolled_back");
    assert_eq!(check.evidence["rolled_back"], true);
    assert_eq!(check.evidence["pinned_hash"], "abc1234567");
    assert_eq!(check.evidence["deployed_hash"], "def8901234");
    assert_eq!(
        check.evidence["rollback"]["expected_pod_template_hash"],
        "abc1234567"
    );
    assert_eq!(
        check.evidence["rollback"]["observed_pod_template_hash"],
        "abc1234567"
    );
    assert_eq!(check.evidence["rollback"]["hash_matched"], true);
    assert_eq!(ports.reports()[0].outcome, DeployOutcome::RolledBack);
    assert_eq!(ports.reports()[0].pinned_hash, "abc1234567");
}

/// RH-26 (1b): si `rollout undo` sale con rc 0 pero deja otro `pod-template-hash`, falla cerrado
/// con `RollbackFailed` reportando el desajuste explícitamente.
#[tokio::test]
async fn rollback_fails_closed_when_pod_template_hash_mismatches() {
    let cluster = Cluster::new(3);
    cluster.set("hash.3", "abc1234567");
    cluster.set("hash.4", "def8901234");
    cluster.set("undo_wrong_hash", "zzz9999999");
    let ports = Ports::new(vec![Ok(0.5)]);
    let check = canary(&cluster, &ports, &spec(2, 1), Some(4)).await;
    assert!(!check.passed);
    assert_eq!(check.reason, Some(FailReason::RollbackFailed), "{check:?}");
    assert_eq!(check.evidence["outcome"], "rollback_failed");
    assert_eq!(check.evidence["rolled_back"], false);
    assert_eq!(check.evidence["rollback"]["hash_matched"], false);
    assert_eq!(
        check.evidence["rollback"]["expected_pod_template_hash"],
        "abc1234567"
    );
    assert_eq!(
        check.evidence["rollback"]["observed_pod_template_hash"],
        "zzz9999999"
    );
    let err = check.evidence["rollback"]["error"].as_str().unwrap_or("");
    assert!(
        err.contains("abc1234567") && err.contains("zzz9999999"),
        "{err}"
    );
    assert_eq!(ports.reports()[0].outcome, DeployOutcome::RollbackFailed);
}

/// RH-26 (2): dos canarios concurrentes del mismo deployment se serializan (solo uno activo a la
/// vez), mientras dos deployments distintos corren en paralelo.
#[tokio::test]
async fn same_deployment_canaries_are_serialized_while_different_deployments_run_in_parallel() {
    fn spec_for(deployment: &str, window: u64) -> Vec<VerifierSpec> {
        let src = format!(
            r#"
[[verifiers]]
name = "canary"
kind = "canary"
namespace = "prod"
deployment = "{deployment}"
server = "https://k8s.example.internal:6443"
credential = "k8s-prod"
rollout_timeout_secs = 5
window_secs = {window}
interval_secs = 1
slo = [{{ name = "error_rate", query = 'sum(rate(http_requests_total{{code=~"5.."}}[1m]))', max = 0.01 }}]
"#
        );
        parse_role(&src, "sre.toml").unwrap()
    }

    let cluster_a = Cluster::new(3);
    let cluster_b = Cluster::new(3);
    cluster_b.set("deployments", "billing");
    let shared_locks = Arc::new(MemLocks::default());

    let mut ports_a1 = Ports::new(vec![Ok(0.001)]);
    ports_a1.locks = Arc::clone(&shared_locks);
    let mut ports_a2 = Ports::new(vec![Ok(0.001)]);
    ports_a2.locks = Arc::clone(&shared_locks);
    let mut ports_b = Ports::new(vec![Ok(0.001)]);
    ports_b.locks = Arc::clone(&shared_locks);

    let sandbox_with_id = |c: &Cluster, id: u128| {
        let path = format!(
            "{}:{}",
            c.root.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        SandboxExec::new(
            Arc::new(HostLauncher),
            RunId::from_uuid(Uuid::from_u128(id)),
            c.root.join("work"),
            Vec::new(),
            SandboxEnv::new().with("PATH", path),
            SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", AGENT_SECRET),
        )
    };

    // Dos canarios para `api` en paralelo: el segundo espera al primero (`busy_events > 0`),
    // mientras `billing` corre en paralelo (`max_concurrent_total == 2`).
    let api_spec = spec_for("api", 2);
    let billing_spec = spec_for("billing", 2);
    let suite_a1 = Suite::from_specs(&api_spec, &ports_a1.deps());
    let suite_a2 = Suite::from_specs(&api_spec, &ports_a2.deps());
    let suite_b = Suite::from_specs(&billing_spec, &ports_b.deps());
    let pins_a1 = suite_a1
        .pin_bases(
            &sandbox_with_id(&cluster_a, 101),
            &cluster_a.root.join("work"),
        )
        .await;
    let pins_a2 = suite_a2
        .pin_bases(
            &sandbox_with_id(&cluster_a, 102),
            &cluster_a.root.join("work"),
        )
        .await;
    let pins_b = suite_b
        .pin_bases(
            &sandbox_with_id(&cluster_b, 103),
            &cluster_b.root.join("work"),
        )
        .await;
    cluster_a.set("revision", "4");
    cluster_b.set("revision", "4");
    let head: Option<String> = None;
    let exec_a1 = sandbox_with_id(&cluster_a, 101);
    let exec_a2 = sandbox_with_id(&cluster_a, 102);
    let exec_b = sandbox_with_id(&cluster_b, 103);
    let ctx_a1 = VerifyContext {
        sandbox: &exec_a1,
        head_ref: &head,
        base_pins: &pins_a1,
    };
    let ctx_a2 = VerifyContext {
        sandbox: &exec_a2,
        head_ref: &head,
        base_pins: &pins_a2,
    };
    let ctx_b = VerifyContext {
        sandbox: &exec_b,
        head_ref: &head,
        base_pins: &pins_b,
    };
    let (v1, v2, v3) = tokio::join!(
        suite_a1.run(&RunOutcome::Completed, &ctx_a1),
        suite_a2.run(&RunOutcome::Completed, &ctx_a2),
        suite_b.run(&RunOutcome::Completed, &ctx_b),
    );
    assert!(v1.passed, "{v1:?}");
    assert!(v2.passed, "{v2:?}");
    assert!(v3.passed, "{v3:?}");
    assert!(
        *shared_locks.busy_events.lock().unwrap() > 0,
        "el segundo canary del mismo deployment debe esperar al primero"
    );
    assert_eq!(
        *shared_locks.max_concurrent_total.lock().unwrap(),
        2,
        "deployments distintos (api y billing) deben correr en paralelo"
    );
    assert!(shared_locks.active.lock().unwrap().is_empty());
}

/// RH-26 B3: si un `rollout undo --to-revision=3` previo ya renumeró el ReplicaSet bueno a la
/// revisión 5 (consumiendo la revisión 3 en K8s) pero el despliegue todavía no está `ready()`,
/// `recover_rollback_with_credentials` NO re-ejecuta `undo`: espera `rollout status` y reconfirma
/// salud + `pod-template-hash == pinned_hash`.
#[tokio::test]
async fn recovery_awaits_in_progress_rollback_without_re_running_undo() {
    let cluster = Cluster::new(5);
    cluster.set("hash.5", "good3hash");
    cluster.set("consumed.api.3", "1");
    cluster.set("unavailable", "1");
    cluster.set("clear_unavailable_on_status", "1");
    let ports = Ports::new(vec![Ok(0.001)]);
    let check = ak_verifiers::CanaryCheck {
        name: "canary".to_owned(),
        platform: ak_verifiers::CanaryPlatform::Kubernetes,
        namespace: "prod".to_owned(),
        deployment: "api".to_owned(),
        server: "https://k8s.example.internal:6443".to_owned(),
        ca_data: None,
        credential: "k8s-prod".to_owned(),
        rollout_timeout: Duration::from_secs(5),
        window: Duration::from_secs(0),
        interval: Duration::from_secs(1),
        slo: Vec::new(),
        timeout: Duration::from_secs(5),
        slo_source: None,
        credentials: Some(Arc::clone(&ports.creds) as Arc<dyn ak_verifiers::VerifierCredentials>),
        recorder: Some(Arc::clone(&ports.recorder) as Arc<dyn ak_verifiers::DeployRecorder>),
        locks: None,
    };
    let pinned = ak_verifiers::CanaryBasePin {
        revision: 3,
        pod_template_hash: "good3hash".to_owned(),
    };

    let (ok, detail) = check
        .recover_rollback_with_credentials(&cluster.sandbox(), &pinned)
        .await;

    assert!(
        ok,
        "recuperación debe esperar el rollback en progreso: {detail}"
    );
    assert_eq!(detail["rollback_in_progress_awaited"], true);
    assert_eq!(detail["hash_matched"], true);
    assert_eq!(detail["observed_pod_template_hash"], "good3hash");
    let calls = cluster.calls();
    assert!(
        !calls.contains("rollout undo"),
        "no debe re-ejecutar undo si el hash ya coincide: {calls}"
    );
    assert!(
        calls.contains("rollout status"),
        "debe esperar rollout status del rollback en progreso: {calls}"
    );
}

/// RH-26 B4: `pin_base` exige `state.ready()` y rechaza fijar un deployment no listo.
#[tokio::test]
async fn pin_base_rejects_unready_deployment() {
    let cluster = Cluster::new(3);
    cluster.set("unavailable", "1");
    let ports = Ports::new(vec![Ok(0.001)]);
    let suite = Suite::from_specs(&spec(1, 1), &ports.deps());

    let pins = suite
        .pin_bases(&cluster.sandbox(), &cluster.root.join("work"))
        .await;

    match pins.get("canary") {
        Some(BasePin::Unpinned(msg)) => {
            assert!(
                msg.contains("no está listo"),
                "motivo inesperado en pin_base: {msg}"
            );
        }
        other => panic!("pin_base debía rechazar deployment no listo, devolvió {other:?}"),
    }
}

/// RH-26 B2: si `locks.release` devuelve `Ok(false)` (reclamado por recuperación) devuelve
/// `VerificationLost`; si devuelve `Err` falla cerrado con `CanaryUnavailable`.
#[tokio::test]
async fn lock_release_lost_or_error_fails_closed() {
    struct StubReleaseLock {
        release_result: Result<bool, String>,
    }
    impl CanaryLock for StubReleaseLock {
        fn acquire<'a>(
            &'a self,
            _req: &'a CanaryLockRequest,
        ) -> BoxFuture<'a, Result<CanaryLockAcquire, String>> {
            Box::pin(async { Ok(CanaryLockAcquire::Acquired) })
        }
        fn release<'a>(
            &'a self,
            _run_id: RunId,
            _verifier: &'a str,
            _outcome: CanaryLockClose,
        ) -> BoxFuture<'a, Result<bool, String>> {
            let res = self.release_result.clone();
            Box::pin(async move { res })
        }
    }

    for (release_result, expected_reason) in [
        (Ok(false), FailReason::VerificationLost),
        (Err("db down".to_owned()), FailReason::CanaryUnavailable),
    ] {
        let cluster = Cluster::new(3);
        let ports = Ports::new(vec![Ok(0.001)]);
        let mut deps = ports.deps();
        deps.canary_locks = Some(Arc::new(StubReleaseLock { release_result }));
        let suite = Suite::from_specs(&spec(1, 1), &deps);
        let mut pins = BasePins::new();
        pins.insert(
            "canary".to_owned(),
            BasePin::Pinned("3:rev3hash".to_owned()),
        );
        cluster.set("revision", "4");
        let exec = cluster.sandbox();
        let head: Option<String> = None;
        let ctx = VerifyContext {
            sandbox: &exec,
            head_ref: &head,
            base_pins: &pins,
        };
        let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
        assert!(!verdict.passed, "{verdict:?}");
        assert_eq!(
            verdict.checks[0].reason,
            Some(expected_reason),
            "{verdict:?}"
        );
    }
}
