//! Ejecución de un verificador en el sandbox de la corrida (ADR-0042). Usa el mismo
//! [`Launcher`] que el agente con `verifier = true`: en Docker, contenedor propio como `agent`,
//! sin capacidades, con los mismos límites y sin red (`--network none` por defecto, ADR-0076 §4;
//! excepción explícita vía [`SandboxExec::with_network`]); en host, grupo de procesos propio. El
//! entorno es mínimo (sin las credenciales del agente). Un verificador que no termina se mata al
//! vencer su tope.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{CancelFlag, Invocation, Launcher, Mount, SandboxEnv, SandboxNetwork};

use crate::EVIDENCE_TAIL_BYTES;

const POLL: Duration = Duration::from_millis(25);
const READER_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecStatus {
    Exited(Option<i32>),
    TimedOut,
    /// Cortado porque el worker perdió el lease de la verificación (E8-S8).
    Cancelled,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execution {
    pub status: ExecStatus,
    /// Primeros `max_stdout` bytes de stdout (para quien parsea la salida).
    pub stdout: Vec<u8>,
    pub stdout_truncated: bool,
    /// Últimos bytes de stdout y stderr, redactados: la evidencia.
    pub stdout_tail: String,
    pub stderr_tail: String,
}

impl Execution {
    fn error(message: String) -> Self {
        Self::error_status(ExecStatus::Error(message))
    }

    fn error_status(status: ExecStatus) -> Self {
        Self {
            status,
            stdout: Vec::new(),
            stdout_truncated: false,
            stdout_tail: String::new(),
            stderr_tail: String::new(),
        }
    }

    pub fn evidence(&self) -> serde_json::Value {
        serde_json::json!({ "stdout": self.stdout_tail, "stderr": self.stderr_tail })
    }
}

#[derive(Clone)]
pub struct SandboxExec {
    launcher: Arc<dyn Launcher>,
    run_id: RunId,
    /// `cwd` tal como lo ve el proceso (en Docker, `/workspace`).
    cwd: PathBuf,
    mounts: Vec<Mount>,
    env: SandboxEnv,
    /// Secretos a redactar de la evidencia (el entorno del agente).
    redact_with: SandboxEnv,
    /// La activa el latido de la verificación si se perdió el lease: lo que está corriendo se
    /// mata y no se lanza nada más (E8-S8).
    cancel: CancelFlag,
    /// Política de red del verificador (ADR-0076 §4): desactivada por defecto.
    network: SandboxNetwork,
}

impl SandboxExec {
    pub fn new(
        launcher: Arc<dyn Launcher>,
        run_id: RunId,
        cwd: PathBuf,
        mounts: Vec<Mount>,
        env: SandboxEnv,
        redact_with: SandboxEnv,
    ) -> Self {
        Self {
            launcher,
            run_id,
            cwd,
            mounts,
            env,
            redact_with,
            cancel: CancelFlag::new(),
            network: SandboxNetwork::Disabled,
        }
    }

    /// Mismo sandbox, cortado cuando se active `cancel`.
    pub fn with_cancel(mut self, cancel: CancelFlag) -> Self {
        self.cancel = cancel;
        self
    }

    /// Mismo sandbox con una variable más (la credencial de un verificador, E8-S2): solo para
    /// este verificador, y su valor también se redacta de la evidencia (invariante 5).
    pub fn with_secret_env(&self, key: &str, value: &str) -> Self {
        let mut this = self.clone();
        this.env.set(key, value);
        this.redact_with.set(format!("{key}#verifier"), value);
        this
    }

    /// Mismo sandbox con acceso a la red del sandbox (ADR-0076 §4): excepción explícita solo
    /// para `CanaryCheck`. Devuelve una copia para que los demás verificadores de la misma
    /// suite sigan sin red.
    pub fn with_network(&self) -> Self {
        let mut this = self.clone();
        this.network = SandboxNetwork::Sandbox;
        this
    }

    pub fn run_id(&self) -> RunId {
        self.run_id
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Redacta los secretos del agente de un texto que va a la evidencia.
    pub fn redact(&self, text: &str) -> String {
        self.redact_with.redact(text)
    }

    /// Corre `script` con `/bin/sh -c`. Nunca devuelve `Exited` si venció el tope.
    pub async fn run(&self, script: &str, timeout: Duration, max_stdout: usize) -> Execution {
        let this = self.clone();
        let script = script.to_owned();
        tokio::task::spawn_blocking(move || this.run_blocking(&script, timeout, max_stdout))
            .await
            .unwrap_or_else(|e| Execution::error(format!("el verificador entró en pánico: {e}")))
    }

    fn run_blocking(&self, script: &str, timeout: Duration, max_stdout: usize) -> Execution {
        if self.cancel.is_cancelled() {
            return Execution::error_status(ExecStatus::Cancelled);
        }
        let invocation = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), script.into()],
            env: &self.env,
            cwd: Some(&self.cwd),
            mounts: &self.mounts,
            run_id: Some(self.run_id),
            verifier: true,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: self.network,
        };
        let spawned = self.launcher.command(&invocation).and_then(|mut cmd| {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        });
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => return Execution::error(self.redact_with.redact(&e.to_string())),
        };
        let handle = self.launcher.handle(&invocation, &child);
        let stdout = child.stdout.take().map(|out| reader(out, max_stdout));
        let stderr = child.stderr.take().map(|err| reader(err, 0));
        let status = wait(&mut child, timeout, &self.cancel);
        if matches!(status, ExecStatus::TimedOut | ExecStatus::Cancelled) {
            self.launcher.kill(&handle);
            let _ = child.kill();
            let _ = child.wait();
        }
        // Restos (procesos en segundo plano, el contenedor) no sobreviven a la verificación;
        // recién entonces se cierran los pipes y terminan los lectores.
        self.launcher.finish(&handle);
        let out = stdout.map(Reader::finish).unwrap_or_default();
        let err = stderr.map(Reader::finish).unwrap_or_default();
        let stdout_tail = self.redact_with.redact(&out.tail_text());
        Execution {
            status,
            stdout: out.head,
            stdout_truncated: out.truncated,
            stdout_tail,
            stderr_tail: self.redact_with.redact(&err.tail_text()),
        }
    }
}

fn wait(child: &mut Child, timeout: Duration, cancel: &CancelFlag) -> ExecStatus {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return ExecStatus::Exited(status.code()),
            Ok(None) if cancel.is_cancelled() => return ExecStatus::Cancelled,
            Ok(None) if Instant::now() >= deadline => return ExecStatus::TimedOut,
            Ok(None) => std::thread::sleep(POLL),
            Err(e) => return ExecStatus::Error(e.to_string()),
        }
    }
}

#[derive(Default)]
struct Captured {
    head: Vec<u8>,
    truncated: bool,
    tail: Vec<u8>,
}

impl Captured {
    fn tail_text(&self) -> String {
        let text = String::from_utf8_lossy(&self.tail);
        let skip = text.len().saturating_sub(EVIDENCE_TAIL_BYTES);
        let start = (skip..=text.len())
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(text.len());
        text[start..].to_owned()
    }
}

struct Reader {
    captured: Arc<Mutex<Captured>>,
    done: mpsc::Receiver<()>,
}

impl Reader {
    /// Lo leído hasta EOF o, si un proceso que escapó del grupo retiene el pipe (modo host),
    /// lo leído hasta [`READER_GRACE`]: el lector queda suelto hasta que el pipe se cierre.
    fn finish(self) -> Captured {
        let _ = self.done.recv_timeout(READER_GRACE);
        let guard = self.captured.lock().unwrap_or_else(|e| e.into_inner());
        Captured {
            head: guard.head.clone(),
            truncated: guard.truncated,
            tail: guard.tail.clone(),
        }
    }
}

/// Lee hasta EOF: guarda los primeros `max_head` bytes y una cola acotada; lo demás se descarta
/// (recorte en origen).
fn reader(mut pipe: impl Read + Send + 'static, max_head: usize) -> Reader {
    let captured = Arc::new(Mutex::new(Captured::default()));
    let (tx, done) = mpsc::channel();
    let shared = Arc::clone(&captured);
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            let n = match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let chunk = &buf[..n];
            let mut c = shared.lock().unwrap_or_else(|e| e.into_inner());
            let room = max_head.saturating_sub(c.head.len());
            c.head.extend_from_slice(&chunk[..room.min(n)]);
            if n > room {
                c.truncated = true;
            }
            c.tail.extend_from_slice(chunk);
            if c.tail.len() > 2 * EVIDENCE_TAIL_BYTES {
                let excess = c.tail.len() - EVIDENCE_TAIL_BYTES;
                c.tail.drain(..excess);
            }
        }
        let _ = tx.send(());
    });
    Reader { captured, done }
}
