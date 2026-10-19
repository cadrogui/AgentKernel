//! Dónde corre el proceso del agente (E3-S1, ADR-0019). El arnés arma binario, argumentos y
//! entorno; el [`Launcher`] decide cómo se lanza (proceso del host o contenedor), cómo se
//! mata y qué queda al terminar. La implementación con Docker vive en `ak-supervisor`.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use ak_domain::RunId;
use rustix::process::{Pid, Signal, kill_process_group};

use crate::env::SandboxEnv;

/// Directorio del host visible dentro del sandbox en `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub host: PathBuf,
    pub target: PathBuf,
    pub read_only: bool,
}

/// Lo que hay que matar para terminar una corrida. Se guarda en `runs` (deuda R2): la
/// recuperación lo lee de la base, nunca de un archivo que el agente pueda escribir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxHandle {
    /// Grupo de procesos del host (modo `host`).
    ProcessGroup(i32),
    /// Contenedor por corrida (modo `docker`) y el grupo del cliente `docker run`.
    Container { name: String, client_group: i32 },
}

/// Qué lanzar. `program`, `cwd` y los `target` de `mounts` son rutas tal como las ve el
/// proceso (en Docker, rutas del contenedor).
#[derive(Debug)]
pub struct Invocation<'a> {
    pub program: &'a Path,
    pub args: Vec<OsString>,
    pub env: &'a SandboxEnv,
    pub cwd: Option<&'a Path>,
    pub mounts: &'a [Mount],
    /// `Some` para una corrida (en Docker, contenedor con nombre y etiquetas que sobrevive
    /// hasta [`Launcher::finish`]); `None` para una sonda (`--version`, `auth status`).
    pub run_id: Option<RunId>,
    /// Verificador de la corrida `run_id` (E8-S1, ADR-0042): mismo sandbox que el agente pero
    /// con menos privilegios (en Docker, `agent` sin capacidades ni relay, contenedor propio).
    pub verifier: bool,
    /// Herramienta larga que pidió la corrida `run_id` (E3-S4, ADR-0057): corre después de la
    /// corrida con los privilegios de un verificador, en su contenedor (`ak-tool-<id>`).
    pub tool_job: Option<ak_domain::ToolJobId>,
}

/// Lo que el sandbox sabe del final que el proceso no informa.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SandboxExit {
    /// El kernel mató un proceso del sandbox por exceder la memoria.
    pub oom_killed: bool,
}

pub trait Launcher: Send + Sync + fmt::Debug {
    /// Comando listo para lanzar, con entorno limpio y grupo de procesos propio.
    fn command(&self, invocation: &Invocation<'_>) -> io::Result<Command>;
    /// Identifica lo lanzado para poder matarlo.
    fn handle(&self, invocation: &Invocation<'_>, child: &Child) -> SandboxHandle;
    /// Mata todo lo de la corrida (tope de tiempo, cancelación o restos).
    fn kill(&self, handle: &SandboxHandle);
    /// Después de que el proceso salió: lee cómo terminó el sandbox y lo destruye.
    fn finish(&self, handle: &SandboxHandle) -> SandboxExit;
}

/// Modo `host`: el proceso corre como el usuario del worker, en su propio grupo de
/// procesos, con el `cwd` y el entorno del pedido. No es una frontera de seguridad
/// (ADR-0018): solo aísla `HOME` y entorno. Ignora `mounts` (las rutas ya son del host).
#[derive(Debug, Clone, Copy, Default)]
pub struct HostLauncher;

impl Launcher for HostLauncher {
    fn command(&self, invocation: &Invocation<'_>) -> io::Result<Command> {
        let mut cmd = Command::new(invocation.program);
        cmd.env_clear();
        for (k, v) in invocation.env.iter() {
            cmd.env(k, v);
        }
        cmd.args(&invocation.args);
        if let Some(cwd) = invocation.cwd {
            cmd.current_dir(cwd);
        }
        // Grupo propio: al matar se mata el grupo entero, incluidos los nietos que heredaron
        // stdout y mantendrían el pipe abierto (L-059).
        cmd.process_group(0);
        Ok(cmd)
    }

    fn handle(&self, _invocation: &Invocation<'_>, child: &Child) -> SandboxHandle {
        SandboxHandle::ProcessGroup(i32::try_from(child.id()).unwrap_or(0))
    }

    fn kill(&self, handle: &SandboxHandle) {
        match handle {
            SandboxHandle::ProcessGroup(pgid) => kill_group(*pgid),
            SandboxHandle::Container { client_group, .. } => kill_group(*client_group),
        }
    }

    fn finish(&self, handle: &SandboxHandle) -> SandboxExit {
        // Restos del grupo (procesos en segundo plano) no sobreviven a la corrida.
        self.kill(handle);
        SandboxExit::default()
    }
}

/// `SIGKILL` al grupo. ESRCH (ya no existe) no es un error.
pub fn kill_group(pgid: i32) {
    if pgid > 1
        && let Some(pid) = Pid::from_raw(pgid)
    {
        let _ = kill_process_group(pid, Signal::KILL);
    }
}
