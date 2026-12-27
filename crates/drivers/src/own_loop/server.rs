//! Proceso del servidor de herramientas dentro del sandbox (uno por corrida): se lanza con el
//! `Launcher` como cualquier corrida (en Docker, contenedor `ak-run-<run_id>` bajo el relay) y
//! habla por stdin/stdout una línea JSON por pedido (`infra/sandbox/ak-own-tool-server.pl`).

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::claude_cli::stream::RTK_GAIN_TYPE;
use crate::env::SandboxEnv;
use crate::launcher::{Invocation, Launcher, SandboxExit, SandboxHandle, SandboxNetwork};
use crate::port::{CancelFlag, RunRequest};

/// El servidor, embebido: no vive en la imagen (como `ak-tool-run.sh`).
pub const SERVER_SCRIPT: &str = include_str!("../../../../infra/sandbox/ak-own-tool-server.pl");

const POLL: Duration = Duration::from_millis(20);
const STDERR_WINDOW: usize = 16 * 1024;
/// Espera al cierre: el relay escribe `ak_rtk_gain` después de que el servidor sale.
const DRAIN_GRACE: Duration = Duration::from_secs(5);
/// Margen sobre el tope de una herramienta antes de dar por perdido al servidor.
const RESPONSE_GRACE: Duration = Duration::from_secs(15);
/// Tope de grupos anotados por corrida.
const MAX_GROUPS: usize = 4096;

/// Cómo terminó una espera.
pub enum Wait {
    Reply(Value),
    Cancelled,
    TimedOut,
    /// El servidor murió o respondió algo ilegible.
    Lost(String),
}

pub struct ToolServer {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    reader: Option<thread::JoinHandle<()>>,
    stderr: Arc<Mutex<Vec<u8>>>,
    rtk_gain: Arc<Mutex<Option<String>>>,
    handle: SandboxHandle,
    next_id: u64,
    /// Grupos de procesos que lanzó el servidor (modo host: se matan al terminar).
    groups: Vec<i32>,
    /// `shutdown` ya mató todo.
    closed: bool,
}

/// Grupo de procesos del worker.
fn own_pgid() -> i32 {
    rustix::process::getpgrp().as_raw_nonzero().get()
}

/// Un pánico en medio de la corrida no deja huérfanos en modo host: la medición mata el grupo
/// del servidor, pero cada herramienta corre en su propio grupo.
impl Drop for ToolServer {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        if let SandboxHandle::ProcessGroup(pgid) = self.handle {
            crate::launcher::kill_group(pgid);
        }
        self.kill_groups();
    }
}

pub struct ServerOptions<'a> {
    pub perl: &'a Path,
    pub max_output_bytes: usize,
    pub tool_timeout_secs: u64,
}

impl ToolServer {
    pub fn spawn(
        launcher: &dyn Launcher,
        request: &RunRequest,
        env: &SandboxEnv,
        options: &ServerOptions<'_>,
    ) -> Result<Self, String> {
        let rtk_hook = request
            .rtk_hook
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let args: Vec<OsString> = vec![
            "-e".into(),
            SERVER_SCRIPT.into(),
            "--".into(),
            "--max-output".into(),
            options.max_output_bytes.to_string().into(),
            "--timeout".into(),
            options.tool_timeout_secs.to_string().into(),
            "--rtk-hook".into(),
            rtk_hook.into(),
        ];
        let invocation = Invocation {
            program: options.perl,
            args,
            env,
            cwd: Some(&request.cwd),
            mounts: &request.mounts,
            run_id: Some(request.run_id),
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Sandbox,
        };
        let mut child = launcher
            .command(&invocation)
            .and_then(|mut cmd| {
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
            })
            .map_err(|e| e.to_string())?;
        let handle = launcher.handle(&invocation, &child);
        if let Some(notice) = &request.on_spawn {
            let _ = notice.send(handle.clone());
        }
        let stdin = child.stdin.take();
        let (tx, lines) = mpsc::channel();
        let rtk_gain = Arc::new(Mutex::new(None));
        let gain_sink = Arc::clone(&rtk_gain);
        let stdout = child.stdout.take();
        let reader = thread::spawn(move || {
            let Some(stdout) = stdout else { return };
            for line in BufReader::new(stdout).split(b'\n') {
                let Ok(bytes) = line else { break };
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let is_gain = serde_json::from_str::<Value>(&text)
                    .ok()
                    .is_some_and(|v| v["type"] == RTK_GAIN_TYPE);
                if is_gain {
                    *gain_sink.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
                } else if tx.send(text).is_err() {
                    break;
                }
            }
        });
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stderr_sink = Arc::clone(&stderr);
        if let Some(mut err) = child.stderr.take() {
            thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = err.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let mut buf = stderr_sink.lock().unwrap_or_else(|e| e.into_inner());
                    buf.extend_from_slice(&chunk[..n]);
                    let excess = buf.len().saturating_sub(STDERR_WINDOW);
                    buf.drain(..excess);
                }
            });
        }
        Ok(Self {
            child,
            stdin,
            lines,
            reader: Some(reader),
            stderr,
            rtk_gain,
            handle,
            next_id: 1,
            groups: Vec::new(),
            closed: false,
        })
    }

    /// Manda un pedido y espera su respuesta, cortando si la corrida se cancela o vence.
    pub fn call(
        &mut self,
        mut request: Value,
        tool_timeout: Duration,
        cancel: &CancelFlag,
        deadline: Instant,
    ) -> Wait {
        let id = self.next_id;
        self.next_id += 1;
        request["id"] = Value::from(id);
        let Some(stdin) = self.stdin.as_mut() else {
            return Wait::Lost("el servidor de herramientas no tiene stdin".into());
        };
        let mut line = request.to_string();
        line.push('\n');
        if stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.flush())
            .is_err()
        {
            return Wait::Lost("el servidor de herramientas cerró stdin".into());
        }
        let limit = Instant::now() + tool_timeout + RESPONSE_GRACE;
        loop {
            if cancel.is_cancelled() {
                return Wait::Cancelled;
            }
            if Instant::now() >= deadline {
                return Wait::TimedOut;
            }
            if Instant::now() >= limit {
                return Wait::Lost("el servidor de herramientas no respondió a tiempo".into());
            }
            match self.lines.recv_timeout(POLL) {
                Ok(text) => {
                    let Ok(value) = serde_json::from_str::<Value>(&text) else {
                        return Wait::Lost(
                            "respuesta ilegible del servidor de herramientas".into(),
                        );
                    };
                    if let Some(pgid) = value["pgid"].as_i64().and_then(|p| i32::try_from(p).ok()) {
                        // Un aviso falso (en modo host una herramienta podría escribir en este
                        // pipe) nunca apunta al grupo del worker ni a 0/1.
                        if pgid > 1
                            && pgid != own_pgid()
                            && self.groups.len() < MAX_GROUPS
                            && !self.groups.contains(&pgid)
                        {
                            self.groups.push(pgid);
                        }
                        continue;
                    }
                    // Una respuesta vieja (de un pedido que ya se dio por perdido) se descarta.
                    if value["id"].as_u64() == Some(id) {
                        return Wait::Reply(value);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Wait::Lost("el servidor de herramientas terminó".into());
                }
            }
        }
    }

    pub fn kill(&self, launcher: &dyn Launcher) {
        launcher.kill(&self.handle);
        self.kill_groups();
    }

    /// En modo host cada herramienta corre en su propio grupo (para poder cortarla sin matar
    /// al servidor): matar el grupo del servidor no los alcanza. En Docker los ids son del
    /// contenedor y matarlo alcanza.
    fn kill_groups(&self) {
        if matches!(self.handle, SandboxHandle::ProcessGroup(_)) {
            for pgid in &self.groups {
                crate::launcher::kill_group(*pgid);
            }
        }
    }

    /// Cierra el servidor, espera (con tope) la línea `ak_rtk_gain` del relay y destruye el
    /// sandbox. Devuelve la línea, el final del sandbox y la cola de stderr.
    pub fn shutdown(
        mut self,
        launcher: &dyn Launcher,
        graceful: bool,
    ) -> (Option<String>, SandboxExit, Vec<u8>) {
        if let Some(mut stdin) = self.stdin.take()
            && graceful
        {
            let _ = stdin.write_all(b"{\"op\":\"exit\"}\n");
        }
        if graceful {
            let until = Instant::now() + DRAIN_GRACE;
            while Instant::now() < until && !matches!(self.child.try_wait(), Ok(Some(_))) {
                thread::sleep(POLL);
            }
            // El reader termina con el EOF; si algo retiene el pipe, no se espera más (L-725).
            while Instant::now() < until && self.reader.as_ref().is_some_and(|r| !r.is_finished()) {
                thread::sleep(POLL);
            }
        }
        launcher.kill(&self.handle);
        self.kill_groups();
        self.closed = true;
        let _ = self.child.wait();
        let exit = launcher.finish(&self.handle);
        if let Some(reader) = self.reader.take()
            && reader.is_finished()
        {
            let _ = reader.join();
        }
        let gain = self
            .rtk_gain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let stderr = std::mem::take(&mut *self.stderr.lock().unwrap_or_else(|e| e.into_inner()));
        (gain, exit, stderr)
    }
}
