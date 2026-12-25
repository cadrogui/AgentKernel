//! Canary de un deploy y rollback automático (E8-S2, ADR-0058).
//!
//! Strategy por plataforma (hoy solo Kubernetes): antes de la corrida se fija la revisión del
//! deployment ([`Verifier::pin_base`]); al verificar se espera `kubectl rollout status`, se
//! observa la salud del deployment y los SLO de Prometheus durante la ventana y, si algo falla,
//! se revierte solo (`kubectl rollout undo --to-revision=<fijada>`), sin humanos. La decisión es
//! código ([`judge`], [`needs_rollback`]): ningún modelo participa (invariante 1).
//!
//! `kubectl` corre en el sandbox del verificador con una credencial que emite el broker para la
//! verificación ([`VerifierCredentials`]); el agente nunca la recibe. Prometheus se consulta
//! desde el worker ([`SloSource`]). Cada deploy observado se registra ([`DeployRecorder`]): el
//! worker lo vuelve evento (`deploy.healthy`, `deploy.rolled_back`, `deploy.rollback_failed`).

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::CancelFlag;
use serde::{Deserialize, Serialize};

use crate::checks::BasePin;
use crate::spec::{CanaryPlatform, SloSpec};
use crate::{
    BoxFuture, CheckResult, ExecStatus, Execution, FailReason, SandboxExec, Verifier, VerifyContext,
};

/// Variable con la que el token llega al script del verificador. La pone la plataforma (por
/// eso `AK_`): el catálogo no puede nombrar una así y el script la borra antes de `kubectl`.
pub const CANARY_TOKEN_ENV: &str = "AK_CANARY_TOKEN";
/// Tope de la salida de `kubectl get deployment -o json` que se lee.
const MAX_STATE_BYTES: usize = 1024 * 1024;
/// Margen sobre `--timeout` de `rollout status` antes de matar el proceso.
const ROLLOUT_SLACK: Duration = Duration::from_secs(30);
const SLEEP_TICK: Duration = Duration::from_millis(200);

/// Consulta instantánea de Prometheus (el worker usa el cliente de objetivos, ADR-0026: sin
/// redirecciones, cuerpo acotado, timeout). Un error o un valor no finito es "sin dato".
pub trait SloSource: Send + Sync {
    fn query<'a>(&'a self, promql: &'a str) -> BoxFuture<'a, Result<f64, String>>;
}

/// Para qué se pide la credencial: fijar la revisión antes de la corrida (la corrida está
/// activa: credencial normal de la corrida) o verificar (la corrida terminó: credencial atada
/// al lease de verificación).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialPhase {
    Pin,
    Verify,
}

/// Credencial emitida para un verificador. `Debug` no muestra el valor (invariante 5).
pub struct VerifierSecret {
    value: String,
    handle: Box<dyn Any + Send + Sync>,
}

impl VerifierSecret {
    /// `handle` es lo que la fuente necesita para revocarla en [`VerifierCredentials::release`].
    pub fn new(value: String, handle: Box<dyn Any + Send + Sync>) -> Self {
        Self { value, handle }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn handle(&self) -> &(dyn Any + Send + Sync) {
        self.handle.as_ref()
    }
}

impl std::fmt::Debug for VerifierSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifierSecret(..)")
    }
}

/// Puerto hacia el broker (ADR-0043): el verificador pide la credencial del spec del rol y la
/// devuelve apenas terminó.
pub trait VerifierCredentials: Send + Sync {
    fn issue<'a>(
        &'a self,
        run_id: RunId,
        name: &'a str,
        phase: CredentialPhase,
    ) -> BoxFuture<'a, Result<VerifierSecret, String>>;

    fn release<'a>(&'a self, secret: VerifierSecret) -> BoxFuture<'a, ()>;
}

/// Resultado de un deploy observado por el canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployOutcome {
    Healthy,
    RolledBack,
    /// Había que revertir y `rollout undo` (o su `rollout status`) falló: el peor caso.
    RollbackFailed,
}

impl DeployOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
        }
    }

    /// Kind del evento que registra el deploy.
    pub const fn event_kind(self) -> &'static str {
        match self {
            Self::Healthy => "deploy.healthy",
            Self::RolledBack => "deploy.rolled_back",
            Self::RollbackFailed => "deploy.rollback_failed",
        }
    }
}

/// Registro de un deploy (el modelo del mundo lo proyecta desde el evento, E12-S5).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeployReport {
    pub verifier: String,
    pub platform: &'static str,
    pub namespace: String,
    pub deployment: String,
    pub outcome: DeployOutcome,
    /// Revisión fijada antes de la corrida (el destino del rollback).
    pub pinned_revision: u64,
    /// Revisión que dejó la corrida (`None` si no se pudo leer).
    pub deployed_revision: Option<u64>,
    pub cause: Option<Cause>,
    pub samples: u32,
    pub window_secs: u64,
}

/// Puerto hacia el log de eventos: el worker lo implementa con `append_event`.
pub trait DeployRecorder: Send + Sync {
    fn record<'a>(&'a self, run_id: RunId, report: &'a DeployReport) -> BoxFuture<'a, ()>;
}

/// Estado de un deployment leído de `kubectl get deployment -o json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DeploymentState {
    pub revision: u64,
    pub generation: i64,
    pub observed_generation: i64,
    pub replicas: i64,
    pub updated: i64,
    pub available: i64,
    pub unavailable: i64,
}

#[derive(Deserialize)]
struct RawDeployment {
    metadata: RawMeta,
    #[serde(default)]
    spec: RawSpec,
    #[serde(default)]
    status: RawStatus,
}

#[derive(Deserialize)]
struct RawMeta {
    #[serde(default)]
    generation: i64,
    #[serde(default)]
    annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
struct RawSpec {
    #[serde(default)]
    replicas: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStatus {
    #[serde(default)]
    observed_generation: i64,
    #[serde(default)]
    updated_replicas: i64,
    #[serde(default)]
    available_replicas: i64,
    #[serde(default)]
    unavailable_replicas: i64,
}

const REVISION_ANNOTATION: &str = "deployment.kubernetes.io/revision";

impl DeploymentState {
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let raw: RawDeployment =
            serde_json::from_slice(json).map_err(|e| format!("deployment ilegible: {e}"))?;
        let revision = raw
            .metadata
            .annotations
            .get(REVISION_ANNOTATION)
            .ok_or_else(|| format!("el deployment no tiene la anotación {REVISION_ANNOTATION}"))?
            .parse::<u64>()
            .map_err(|_| format!("{REVISION_ANNOTATION} no es un número"))?;
        Ok(Self {
            revision,
            generation: raw.metadata.generation,
            observed_generation: raw.status.observed_generation,
            replicas: raw.spec.replicas.unwrap_or(1),
            updated: raw.status.updated_replicas,
            available: raw.status.available_replicas,
            unavailable: raw.status.unavailable_replicas,
        })
    }

    /// Las probes de Kubernetes, agregadas por el controlador: todo actualizado y disponible.
    /// Un deployment sin réplicas no tiene nada que observar: no está listo (QA de E8-S2).
    pub fn ready(&self) -> bool {
        self.replicas >= 1
            && self.observed_generation >= self.generation
            && self.updated >= self.replicas
            && self.available >= self.replicas
            && self.unavailable == 0
    }
}

/// Por qué el canary no dio sano.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum Cause {
    /// `rollout status` no terminó bien (o venció su tope).
    RolloutFailed {
        detail: String,
    },
    /// El deployment dejó de estar listo durante la ventana (probes).
    NotReady {
        state: DeploymentState,
    },
    /// Otro cambio movió la revisión durante la ventana.
    RevisionChanged {
        expected: u64,
        seen: u64,
    },
    SloBreach {
        slo: String,
        value: f64,
        max: f64,
    },
    /// Sin dato de un SLO: no se puede decir que está sano (falla cerrado).
    SloUnavailable {
        slo: String,
        error: String,
    },
    KubectlUnavailable {
        detail: String,
    },
    CredentialDenied {
        detail: String,
    },
    /// No se fijó la revisión antes de la corrida: no hay destino de rollback.
    BaseUnpinned {
        detail: String,
    },
    PrometheusNotConfigured,
    /// Se perdió el lease de la verificación en medio de la ventana.
    Cancelled,
}

impl Cause {
    /// `true` si es un problema del deploy (salud o SLO), no de la observación.
    pub fn is_unhealthy(&self) -> bool {
        match self {
            Self::RolloutFailed { .. }
            | Self::NotReady { .. }
            | Self::RevisionChanged { .. }
            | Self::SloBreach { .. } => true,
            Self::SloUnavailable { .. }
            | Self::KubectlUnavailable { .. }
            | Self::CredentialDenied { .. }
            | Self::BaseUnpinned { .. }
            | Self::PrometheusNotConfigured
            | Self::Cancelled => false,
        }
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

/// Una muestra de la ventana: el deployment y cada SLO.
#[derive(Debug, Clone)]
pub struct Sample {
    pub state: Result<DeploymentState, String>,
    pub slo: Vec<(String, Result<f64, String>)>,
}

/// Decisión pura de una muestra (invariante 1): `None` es sano.
pub fn judge(sample: &Sample, expected_revision: u64, slos: &[SloSpec]) -> Option<Cause> {
    let state = match &sample.state {
        Ok(state) => state,
        Err(detail) => {
            return Some(Cause::KubectlUnavailable {
                detail: detail.clone(),
            });
        }
    };
    if state.revision != expected_revision {
        return Some(Cause::RevisionChanged {
            expected: expected_revision,
            seen: state.revision,
        });
    }
    if !state.ready() {
        return Some(Cause::NotReady { state: *state });
    }
    for spec in slos {
        let value = sample
            .slo
            .iter()
            .find(|(name, _)| *name == spec.name)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| Err("sin muestra".to_owned()));
        match value {
            Ok(value) if !value.is_finite() => {
                return Some(Cause::SloUnavailable {
                    slo: spec.name.clone(),
                    error: "valor no finito".to_owned(),
                });
            }
            Ok(value) if value > spec.max => {
                return Some(Cause::SloBreach {
                    slo: spec.name.clone(),
                    value,
                    max: spec.max,
                });
            }
            Ok(_) => {}
            Err(error) => {
                return Some(Cause::SloUnavailable {
                    slo: spec.name.clone(),
                    error,
                });
            }
        }
    }
    None
}

/// Se revierte salvo que se sepa que la corrida no cambió la revisión. `rollout undo
/// --to-revision` a la revisión vigente no cambia nada, así que ante la duda se revierte.
pub fn needs_rollback(pinned: u64, deployed: Option<u64>) -> bool {
    deployed != Some(pinned)
}

/// Token de una sola línea que entra en un kubeconfig entre comillas dobles sin escapes.
fn token_ok(token: &str) -> bool {
    (ak_drivers::MIN_REDACTED_LEN..=8192).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b))
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub struct CanaryCheck {
    pub name: String,
    pub platform: CanaryPlatform,
    pub namespace: String,
    pub deployment: String,
    pub server: String,
    pub ca_data: Option<String>,
    pub credential: String,
    pub rollout_timeout: Duration,
    pub window: Duration,
    pub interval: Duration,
    pub slo: Vec<SloSpec>,
    /// Tope de cada llamada a `kubectl` que no es `rollout status`.
    pub timeout: Duration,
    pub slo_source: Option<Arc<dyn SloSource>>,
    pub credentials: Option<Arc<dyn VerifierCredentials>>,
    pub recorder: Option<Arc<dyn DeployRecorder>>,
}

/// Lo que pasó desde el rollout hasta el fin de la ventana.
struct Observation {
    deployed: Option<u64>,
    cause: Option<Cause>,
    samples: u32,
    last_slo: serde_json::Map<String, serde_json::Value>,
}

impl CanaryCheck {
    const KIND: &'static str = "canary";

    /// Script del sandbox: kubeconfig temporal (0600) con el token de la variable, que se borra
    /// del entorno antes de `kubectl`. `printf` es un builtin: el token no aparece en argv.
    /// `HOME`, `KUBERC` y `KUBECACHEDIR` apuntan al directorio temporal (QA de E8-S2): en modo
    /// host el `HOME` es el del agente, y un `~/.kube/kuberc` suyo podría agregar flags por
    /// defecto (`--dry-run` en `rollout undo`) o un caché de discovery envenenado.
    fn script(&self, args: &[String], request_timeout: Duration) -> String {
        let mut s = String::from(
            "set -u\numask 077\nd=$(mktemp -d) || exit 97\ntrap 'rm -rf \"$d\"' EXIT\n",
        );
        s.push_str(&format!(
            "printf 'apiVersion: v1\\nkind: Config\\nclusters:\\n- name: ak\\n  cluster:\\n    server: \"%s\"\\n' {} > \"$d/config\" || exit 97\n",
            quote(&self.server)
        ));
        if let Some(ca) = &self.ca_data {
            s.push_str(&format!(
                "printf '    certificate-authority-data: \"%s\"\\n' {} >> \"$d/config\" || exit 97\n",
                quote(ca)
            ));
        }
        s.push_str(&format!(
            "printf 'users:\\n- name: ak\\n  user:\\n    token: \"%s\"\\ncontexts:\\n- name: ak\\n  context:\\n    cluster: ak\\n    user: ak\\n    namespace: \"%s\"\\ncurrent-context: ak\\n' \"${CANARY_TOKEN_ENV}\" {} >> \"$d/config\" || exit 97\n",
            quote(&self.namespace)
        ));
        s.push_str(&format!("unset {CANARY_TOKEN_ENV}\n"));
        s.push_str(&format!(
            "HOME=\"$d\" KUBERC=off KUBECACHEDIR=\"$d/cache\" KUBECONFIG=\"$d/config\" kubectl --request-timeout={}s",
            request_timeout.as_secs().max(1)
        ));
        for arg in args {
            s.push(' ');
            s.push_str(&quote(arg));
        }
        s.push('\n');
        s
    }

    async fn kubectl(
        &self,
        exec: &SandboxExec,
        args: &[String],
        timeout: Duration,
        max_stdout: usize,
    ) -> Execution {
        exec.run(
            &self.script(args, timeout),
            timeout + ROLLOUT_SLACK,
            max_stdout,
        )
        .await
    }

    fn target(&self) -> String {
        format!("deployment/{}", self.deployment)
    }

    fn ns_args(&self) -> [String; 2] {
        ["-n".to_owned(), self.namespace.clone()]
    }

    async fn read_state(&self, exec: &SandboxExec) -> Result<DeploymentState, String> {
        let mut args = vec!["get".to_owned(), self.target()];
        args.extend(self.ns_args());
        args.extend(["-o".to_owned(), "json".to_owned()]);
        let out = self
            .kubectl(exec, &args, self.timeout, MAX_STATE_BYTES)
            .await;
        match out.status {
            // El error de serde puede citar un valor de la salida, que no pasó por el
            // redactor: va al evento `deploy.*` (QA de E8-S2).
            ExecStatus::Exited(Some(0)) if !out.stdout_truncated => {
                DeploymentState::parse(&out.stdout).map_err(|e| exec.redact(&e))
            }
            ExecStatus::Exited(Some(0)) => Err("deployment demasiado grande".to_owned()),
            ExecStatus::Exited(code) => Err(format!(
                "kubectl get (exit {code:?}): {}",
                out.stderr_tail.trim()
            )),
            ExecStatus::TimedOut => Err("kubectl get: timeout".to_owned()),
            ExecStatus::Cancelled => Err("cancelado".to_owned()),
            ExecStatus::Error(e) => Err(format!("kubectl get: {e}")),
        }
    }

    async fn rollout_status(&self, exec: &SandboxExec) -> Result<(), Option<String>> {
        let mut args = vec!["rollout".to_owned(), "status".to_owned(), self.target()];
        args.extend(self.ns_args());
        args.push(format!("--timeout={}s", self.rollout_timeout.as_secs()));
        let out = self.kubectl(exec, &args, self.rollout_timeout, 0).await;
        match out.status {
            ExecStatus::Exited(Some(0)) => Ok(()),
            ExecStatus::Exited(code) => Err(Some(format!(
                "kubectl rollout status (exit {code:?}): {}",
                out.stderr_tail.trim()
            ))),
            ExecStatus::TimedOut => Err(Some("kubectl rollout status: timeout".to_owned())),
            ExecStatus::Cancelled => Err(None),
            ExecStatus::Error(e) => Err(Some(format!("kubectl rollout status: {e}"))),
        }
    }

    async fn sample(&self, exec: &SandboxExec, source: &dyn SloSource) -> Sample {
        let state = self.read_state(exec).await;
        let mut slo = Vec::with_capacity(self.slo.len());
        for spec in &self.slo {
            slo.push((spec.name.clone(), source.query(&spec.query).await));
        }
        Sample { state, slo }
    }

    /// Espera `dur` mirando la cancelación; `false` si se canceló.
    async fn sleep(exec: &SandboxExec, dur: Duration) -> bool {
        let deadline = Instant::now() + dur;
        loop {
            if exec.is_cancelled() {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            tokio::time::sleep(SLEEP_TICK.min(deadline - now)).await;
        }
    }

    async fn observe(&self, exec: &SandboxExec, source: &dyn SloSource) -> Observation {
        let mut obs = Observation {
            deployed: None,
            cause: None,
            samples: 0,
            last_slo: serde_json::Map::new(),
        };
        let rollout = self.rollout_status(exec).await;
        let first = self.read_state(exec).await;
        obs.deployed = first.as_ref().ok().map(|s| s.revision);
        match rollout {
            Ok(()) => {}
            Err(None) => {
                obs.cause = Some(Cause::Cancelled);
                return obs;
            }
            Err(Some(detail)) => {
                obs.cause = Some(Cause::RolloutFailed { detail });
                return obs;
            }
        }
        let expected = match &first {
            Ok(state) => state.revision,
            Err(detail) => {
                obs.cause = Some(Cause::KubectlUnavailable {
                    detail: detail.clone(),
                });
                return obs;
            }
        };
        let started = Instant::now();
        let mut state = Some(first);
        loop {
            if exec.is_cancelled() {
                obs.cause = Some(Cause::Cancelled);
                return obs;
            }
            let mut sample = self.sample(exec, source).await;
            if let Some(first) = state.take() {
                // La primera muestra usa el estado que se leyó tras el rollout.
                sample.state = first;
            }
            obs.samples += 1;
            obs.last_slo = sample
                .slo
                .iter()
                .map(|(name, v)| {
                    let value = match v {
                        Ok(x) => serde_json::json!(x),
                        Err(e) => serde_json::json!({ "error": e }),
                    };
                    (name.clone(), value)
                })
                .collect();
            if let Some(cause) = judge(&sample, expected, &self.slo) {
                obs.cause = Some(cause);
                return obs;
            }
            let elapsed = started.elapsed();
            if elapsed >= self.window {
                return obs;
            }
            if !Self::sleep(exec, self.interval.min(self.window - elapsed)).await {
                obs.cause = Some(Cause::Cancelled);
                return obs;
            }
        }
    }

    /// `rollout undo` a la revisión fijada y `rollout status` de la vuelta. Nunca se corta por
    /// el lease: revertir a lo que había antes de la corrida es la salida segura.
    async fn rollback(&self, exec: &SandboxExec, pinned: u64) -> (bool, serde_json::Value) {
        let exec = exec.clone().with_cancel(CancelFlag::new());
        let mut args = vec!["rollout".to_owned(), "undo".to_owned(), self.target()];
        args.extend(self.ns_args());
        args.push(format!("--to-revision={pinned}"));
        let undo = self.kubectl(&exec, &args, self.timeout, 0).await;
        let undo_ok = undo.status == ExecStatus::Exited(Some(0));
        let status = if undo_ok {
            Some(self.rollout_status(&exec).await)
        } else {
            None
        };
        let ok = undo_ok && matches!(status, Some(Ok(())));
        let detail = serde_json::json!({
            "to_revision": pinned,
            "undo": format!("{:?}", undo.status),
            "undo_stderr": undo.stderr_tail,
            "status": status.map(|s| match s {
                Ok(()) => "ok".to_owned(),
                Err(e) => e.unwrap_or_else(|| "cancelado".to_owned()),
            }),
        });
        (ok, detail)
    }

    fn base_evidence(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut e = serde_json::Map::new();
        e.insert("platform".into(), self.platform.as_str().into());
        e.insert("namespace".into(), self.namespace.clone().into());
        e.insert("deployment".into(), self.deployment.clone().into());
        e.insert("window_secs".into(), self.window.as_secs().into());
        e
    }

    fn unavailable(&self, cause: Cause) -> CheckResult {
        let mut e = self.base_evidence();
        e.insert("outcome".into(), "unobserved".into());
        e.insert("cause".into(), cause.to_json());
        CheckResult::fail(
            &self.name,
            Self::KIND,
            FailReason::CanaryUnavailable,
            serde_json::Value::Object(e),
        )
    }

    async fn run_canary(&self, ctx: &VerifyContext<'_>) -> CheckResult {
        let pinned = match ctx.base_pins.get(&self.name) {
            Some(BasePin::Pinned(rev)) => match rev.parse::<u64>() {
                Ok(rev) => rev,
                Err(_) => {
                    return self.unavailable(Cause::BaseUnpinned {
                        detail: "revisión fijada ilegible".to_owned(),
                    });
                }
            },
            Some(BasePin::Unpinned(detail)) => {
                return self.unavailable(Cause::BaseUnpinned {
                    detail: detail.clone(),
                });
            }
            None => {
                return self.unavailable(Cause::BaseUnpinned {
                    detail: "base_unpinned".to_owned(),
                });
            }
        };
        let Some(source) = &self.slo_source else {
            return self.unavailable(Cause::PrometheusNotConfigured);
        };
        let Some(credentials) = &self.credentials else {
            return self.unavailable(Cause::CredentialDenied {
                detail: "sin broker de credenciales".to_owned(),
            });
        };
        let run_id = ctx.sandbox.run_id();
        let secret = match credentials
            .issue(run_id, &self.credential, CredentialPhase::Verify)
            .await
        {
            Ok(secret) if token_ok(secret.value()) => secret,
            Ok(secret) => {
                credentials.release(secret).await;
                return self.unavailable(Cause::CredentialDenied {
                    detail: "el token no es de una línea con [A-Za-z0-9._~+/=-]".to_owned(),
                });
            }
            Err(detail) => return self.unavailable(Cause::CredentialDenied { detail }),
        };
        let exec = ctx
            .sandbox
            .with_network()
            .with_secret_env(CANARY_TOKEN_ENV, secret.value());
        let obs = self.observe(&exec, source.as_ref()).await;
        let mut e = self.base_evidence();
        e.insert("pinned_revision".into(), pinned.into());
        e.insert(
            "deployed_revision".into(),
            obs.deployed.map_or(serde_json::Value::Null, Into::into),
        );
        e.insert("samples".into(), obs.samples.into());
        e.insert(
            "slo".into(),
            serde_json::Value::Object(obs.last_slo.clone()),
        );
        let deployed = obs.deployed.is_none_or(|d| d != pinned);
        let result = match &obs.cause {
            None => {
                e.insert("outcome".into(), "healthy".into());
                if deployed {
                    self.record(run_id, DeployOutcome::Healthy, pinned, &obs)
                        .await;
                }
                e.insert("deployed".into(), deployed.into());
                CheckResult::pass(&self.name, Self::KIND, serde_json::Value::Object(e))
            }
            Some(cause) => {
                e.insert("cause".into(), cause.to_json());
                let reason = if cause.is_unhealthy() {
                    FailReason::DeployUnhealthy
                } else {
                    FailReason::CanaryUnavailable
                };
                let reason = if *cause == Cause::Cancelled {
                    FailReason::VerificationLost
                } else {
                    reason
                };
                if needs_rollback(pinned, obs.deployed) {
                    let (ok, detail) = self.rollback(&exec, pinned).await;
                    let outcome = if ok {
                        DeployOutcome::RolledBack
                    } else {
                        DeployOutcome::RollbackFailed
                    };
                    e.insert("outcome".into(), outcome.as_str().into());
                    e.insert("rolled_back".into(), ok.into());
                    e.insert("rollback".into(), detail);
                    self.record(run_id, outcome, pinned, &obs).await;
                    let reason = if ok {
                        reason
                    } else {
                        FailReason::RollbackFailed
                    };
                    CheckResult::fail(&self.name, Self::KIND, reason, serde_json::Value::Object(e))
                } else {
                    e.insert("outcome".into(), "not_deployed".into());
                    e.insert("rolled_back".into(), false.into());
                    CheckResult::fail(&self.name, Self::KIND, reason, serde_json::Value::Object(e))
                }
            }
        };
        credentials.release(secret).await;
        result
    }

    async fn record(&self, run_id: RunId, outcome: DeployOutcome, pinned: u64, obs: &Observation) {
        let Some(recorder) = &self.recorder else {
            return;
        };
        let report = DeployReport {
            verifier: self.name.clone(),
            platform: self.platform.as_str(),
            namespace: self.namespace.clone(),
            deployment: self.deployment.clone(),
            outcome,
            pinned_revision: pinned,
            deployed_revision: obs.deployed,
            cause: obs.cause.clone(),
            samples: obs.samples,
            window_secs: self.window.as_secs(),
        };
        recorder.record(run_id, &report).await;
    }

    async fn pin(&self, sandbox: &SandboxExec) -> BasePin {
        let Some(credentials) = &self.credentials else {
            return BasePin::Unpinned("sin broker de credenciales".to_owned());
        };
        let secret = match credentials
            .issue(sandbox.run_id(), &self.credential, CredentialPhase::Pin)
            .await
        {
            Ok(secret) => secret,
            Err(detail) => return BasePin::Unpinned(format!("credencial: {detail}")),
        };
        if !token_ok(secret.value()) {
            credentials.release(secret).await;
            return BasePin::Unpinned("credencial: token inválido".to_owned());
        }
        let exec = sandbox
            .with_network()
            .with_secret_env(CANARY_TOKEN_ENV, secret.value());
        let state = self.read_state(&exec).await;
        credentials.release(secret).await;
        match state {
            Ok(state) => BasePin::Pinned(state.revision.to_string()),
            Err(detail) => BasePin::Unpinned(detail),
        }
    }
}

impl Verifier for CanaryCheck {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(self.run_canary(ctx))
    }

    fn pin_base<'a>(
        &'a self,
        sandbox: &'a SandboxExec,
        _host_root: &'a std::path::Path,
    ) -> Option<BoxFuture<'a, BasePin>> {
        Some(Box::pin(self.pin(sandbox)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(revision: u64) -> DeploymentState {
        DeploymentState {
            revision,
            generation: 2,
            observed_generation: 2,
            replicas: 3,
            updated: 3,
            available: 3,
            unavailable: 0,
        }
    }

    fn slo(name: &str, max: f64) -> SloSpec {
        SloSpec {
            name: name.to_owned(),
            query: "q".to_owned(),
            max,
        }
    }

    /// Tabla de la decisión pura: estado, revisión y SLO.
    #[test]
    fn judge_table() {
        let slos = [slo("errors", 0.01), slo("p95", 300.0)];
        let ok = |v: f64| Ok::<f64, String>(v);
        let sample = |st: Result<DeploymentState, String>, e: Result<f64, String>| Sample {
            state: st,
            slo: vec![("errors".into(), e), ("p95".into(), ok(120.0))],
        };
        assert_eq!(judge(&sample(Ok(state(4)), ok(0.001)), 4, &slos), None);
        assert_eq!(judge(&sample(Ok(state(4)), ok(0.01)), 4, &slos), None);
        assert!(matches!(
            judge(&sample(Ok(state(4)), ok(0.2)), 4, &slos),
            Some(Cause::SloBreach { slo, .. }) if slo == "errors"
        ));
        assert!(matches!(
            judge(&sample(Ok(state(4)), Err("caído".into())), 4, &slos),
            Some(Cause::SloUnavailable { .. })
        ));
        assert!(matches!(
            judge(&sample(Ok(state(4)), ok(f64::NAN)), 4, &slos),
            Some(Cause::SloUnavailable { .. })
        ));
        assert!(matches!(
            judge(&sample(Ok(state(5)), ok(0.0)), 4, &slos),
            Some(Cause::RevisionChanged {
                expected: 4,
                seen: 5
            })
        ));
        let mut degraded = state(4);
        degraded.unavailable = 1;
        assert!(matches!(
            judge(&sample(Ok(degraded), ok(0.0)), 4, &slos),
            Some(Cause::NotReady { .. })
        ));
        let mut empty = state(4);
        (empty.replicas, empty.updated, empty.available) = (0, 0, 0);
        assert!(matches!(
            judge(&sample(Ok(empty), ok(0.0)), 4, &slos),
            Some(Cause::NotReady { .. })
        ));
        let mut stale = state(4);
        stale.observed_generation = 1;
        assert!(matches!(
            judge(&sample(Ok(stale), ok(0.0)), 4, &slos),
            Some(Cause::NotReady { .. })
        ));
        assert!(matches!(
            judge(&sample(Err("x".into()), ok(0.0)), 4, &slos),
            Some(Cause::KubectlUnavailable { .. })
        ));
        // Un SLO sin muestra no es sano.
        let missing = Sample {
            state: Ok(state(4)),
            slo: vec![("errors".into(), ok(0.0))],
        };
        assert!(matches!(
            judge(&missing, 4, &slos),
            Some(Cause::SloUnavailable { slo, .. }) if slo == "p95"
        ));
    }

    #[test]
    fn rollback_unless_known_unchanged() {
        assert!(needs_rollback(3, Some(4)));
        assert!(needs_rollback(3, None));
        assert!(!needs_rollback(3, Some(3)));
    }

    #[test]
    fn parses_a_deployment() {
        let json = br#"{"metadata":{"generation":7,"annotations":{"deployment.kubernetes.io/revision":"12"}},
            "spec":{"replicas":2},"status":{"observedGeneration":7,"updatedReplicas":2,"availableReplicas":2}}"#;
        let s = DeploymentState::parse(json).unwrap();
        assert_eq!(s.revision, 12);
        assert!(s.ready());
        assert!(DeploymentState::parse(br#"{"metadata":{}}"#).is_err());
    }

    #[test]
    fn tokens_that_fit_a_kubeconfig() {
        assert!(token_ok("eyJhbGciOi.JIUzI1NiJ9-_~+/="));
        for bad in [
            "short",
            "has space here",
            "quo\"te-token",
            "new\nline-token",
            "back\\slash1",
        ] {
            assert!(!token_ok(bad), "{bad:?}");
        }
    }
}
