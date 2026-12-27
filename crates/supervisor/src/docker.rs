//! Runner con Docker. Se usa la CLI `docker` y no la API (bollard): el arnés es síncrono, la
//! CLI ya resuelve contextos y sockets de Docker Desktop, y `docker run -i` entrega stdin,
//! stdout y stderr como pipes del proceso hijo, igual que en modo host (ADR-0019).

use std::ffi::OsString;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{
    API_KEY_ENV, API_KEY_RELAY_ENV, Invocation, Launcher, OAUTH_FD_TRAMPOLINE, OAUTH_RELAY_ENV,
    SandboxEnv, SandboxExit, SandboxHandle, SandboxNetwork, kill_group,
};

/// `cwd` del agente dentro del contenedor: el directorio de la corrida del host, montado.
pub const CONTAINER_WORKDIR: &str = "/workspace";
/// Prompt y settings de la corrida, montados de solo lectura.
pub const CONTAINER_INPUT: &str = "/ak";

/// Variables del worker que necesita el cliente `docker` (contexto, socket, config). Nunca
/// llegan al contenedor: una variable del agente con estos nombres se descarta.
pub const CLIENT_ENV: [&str; 8] = [
    "HOME",
    "PATH",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "XDG_RUNTIME_DIR",
];

const LABEL_RUN: &str = "ak.run_id";
/// Herramienta larga del contenedor (E3-S4): el reconciliador mira su estado en `tool_jobs`,
/// no el de la corrida que la pidió (que ya terminó).
const LABEL_TOOL: &str = "ak.tool_job";
/// Cuánto se espera en `finish` a un contenedor que todavía no existe: si el cliente murió
/// (tope vencido) con el `create` en vuelo, el daemon lo crea igual un poco después (QA de E8-S7).
const LATE_CREATE_WAIT: Duration = Duration::from_secs(5);
const LATE_CREATE_POLL: Duration = Duration::from_millis(100);
const LABEL_OWNER: &str = "ak.owner";

pub fn container_name(run_id: RunId) -> String {
    format!("ak-run-{run_id}")
}

/// Contenedor de los verificadores de una corrida (E8-S1, ADR-0042). Lleva las mismas
/// etiquetas: el reconciliador lo elimina si el worker muere a mitad de la verificación.
pub fn verifier_container_name(run_id: RunId) -> String {
    format!("ak-verify-{run_id}")
}

/// Contenedor de una herramienta larga (E3-S4, ADR-0057): corre después de la corrida que la
/// pidió, con los privilegios de un verificador.
pub fn tool_container_name(tool_job: ak_domain::ToolJobId) -> String {
    format!("ak-tool-{tool_job}")
}

fn named(invocation: &Invocation<'_>) -> Option<String> {
    if let Some(tool_job) = invocation.tool_job {
        return Some(tool_container_name(tool_job));
    }
    invocation.run_id.map(|run_id| {
        if invocation.verifier {
            verifier_container_name(run_id)
        } else {
            container_name(run_id)
        }
    })
}

#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("no se pudo ejecutar {bin}: {message}")]
    Exec { bin: String, message: String },
    #[error("docker {command} falló: {stderr}")]
    Failed { command: String, stderr: String },
}

/// Condición de protección no volcable de la CLI que falló en la imagen Docker (ADR-0078 §1b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliNonDumpableIssue {
    /// El binario configurado no es `0711` de `root:root` (o no existe).
    BinaryPermissions { detail: String },
    /// `fs.suid_dumpable` en el kernel del contenedor no vale `0` (o no se pudo leer).
    SuidDumpable { detail: String },
    /// Un proceso hermano de `agent` pudo abrir `/proc/<pid>/{mem,environ,fd}` de la CLI viva
    /// (o la sonda no pudo confirmar `EACCES` con el proceso vivo).
    ProcReadable { detail: String },
}

impl CliNonDumpableIssue {
    /// Descripción operativa de la condición fallida y cómo corregirla (sin datos sensibles).
    pub fn describe(&self) -> String {
        match self {
            Self::BinaryPermissions { detail } => format!(
                "permisos del binario de la CLI ({detail}): reconstruí la imagen con `just sandbox-build` para instalarlo como 0711 root:root"
            ),
            Self::SuidDumpable { detail } => format!(
                "ajuste del kernel fs.suid_dumpable ({detail}): configurá fs.suid_dumpable = 0 en el kernel del host o VM de Docker"
            ),
            Self::ProcReadable { detail } => format!(
                "prueba negativa sobre /proc/<pid>/{{mem,environ,fd}} ({detail}): reconstruí la imagen con `just sandbox-build` (binario 0711 root:root) y verificá fs.suid_dumpable = 0 en el kernel"
            ),
        }
    }
}

/// Resultado de comprobar que la CLI corre como proceso no volcable en la imagen Docker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliNonDumpableStatus {
    /// Las tres condiciones pasaron (`0711 root:root`, `fs.suid_dumpable = 0` y `EACCES` real).
    Protected,
    /// Falló al menos una condición; el worker decide según `AK_ENV`.
    Unprotected(Vec<CliNonDumpableIssue>),
}

/// Sonda Perl ejecutada dentro de un contenedor desechable `--rm --network none` como `agent`
/// para comprobar la protección no volcable del binario de la CLI (ADR-0078 §1b).
///
/// Mantiene viva la CLI sin modelo ni token real: crea un `socketpair` en FD 3 cuyo extremo de
/// escritura queda abierto y vacío, de modo que `auth status --json` bloquea leyendo FD 3 tras
/// completar `execve`. Cuando `/proc/<pid>/cmdline` confirma el `execve`, el padre intenta abrir
/// `/proc/<pid>/{mem,environ,fd}` y verifica `errno == EACCES` con el hijo aún vivo.
const CLI_NON_DUMPABLE_PROBE: &str = r#"
use strict;
use warnings;
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
use POSIX ();
use Socket;
use Time::HiRes qw(time);

my $bin = $ARGV[0];
defined $bin && length $bin or die "falta ruta de binario\n";

my @st = stat($bin);
if (!@st) {
    print "PERMS=FAIL:no se pudo leer stat de $bin ($!)\n";
} else {
    my $mode = $st[2] & 07777;
    my ($uid, $gid) = @st[4, 5];
    if ($mode == 0711 && $uid == 0 && $gid == 0) {
        print "PERMS=OK\n";
    } else {
        printf "PERMS=FAIL:modo %04o dueño %d:%d (esperado 0711 0:0)\n", $mode, $uid, $gid;
    }
}

if (open(my $sd, "<", "/proc/sys/fs/suid_dumpable")) {
    my $v = <$sd> // "";
    close $sd;
    chomp $v;
    if ($v eq "0") {
        print "SUID=OK\n";
    } else {
        print "SUID=FAIL:valor actual $v (esperado 0)\n";
    }
} else {
    print "SUID=FAIL:no se pudo leer /proc/sys/fs/suid_dumpable ($!)\n";
}

socketpair(my $r, my $w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or do {
    print "PROC=FAIL:socketpair falló ($!)\n";
    exit 0;
};
my $pid = fork();
if (!defined $pid) {
    close $r;
    close $w;
    print "PROC=FAIL:fork falló ($!)\n";
    exit 0;
}
if (!$pid) {
    POSIX::setpgid(0, 0);
    close $w;
    open(STDIN, "<", "/dev/null");
    open(STDOUT, ">", "/dev/null");
    open(STDERR, ">", "/dev/null");
    my $rfd = fileno($r);
    defined $rfd or POSIX::_exit(126);
    if ($rfd == 3) {
        my $fl = fcntl($r, F_GETFD, 0);
        defined $fl or POSIX::_exit(126);
        fcntl($r, F_SETFD, $fl & ~FD_CLOEXEC) or POSIX::_exit(126);
    } else {
        my $d = POSIX::dup2($rfd, 3);
        (defined $d && $d == 3) or POSIX::_exit(126);
        close $r;
    }
    $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = "3";
    delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};
    exec { $bin } $bin, "auth", "status", "--json" or POSIX::_exit(127);
}
close $r;

my $re = qr/(?:\A|\x00)\Q$bin\E\x00auth\x00status\x00--json\x00\z/;
my $deadline = time() + 5.0;
my $seen = 0;
while (time() < $deadline) {
    if (waitpid($pid, POSIX::WNOHANG()) == $pid) {
        close $w;
        print "PROC=FAIL:la CLI terminó antes de observar exec (estado=$?)\n";
        exit 0;
    }
    if (open(my $cf, "<", "/proc/$pid/cmdline")) {
        local $/;
        my $cl = <$cf> // "";
        close $cf;
        if ($cl =~ $re) {
            $seen = 1;
            last;
        }
    }
    select(undef, undef, undef, 0.005);
}
if (!$seen) {
    kill "KILL", -$pid;
    kill "KILL", $pid;
    close $w;
    waitpid($pid, 0);
    print "PROC=FAIL:tiempo agotado esperando exec de $bin\n";
    exit 0;
}

my %res;
for my $f ("mem", "environ") {
    if (open(my $fh, "<", "/proc/$pid/$f")) {
        close $fh;
        $res{$f} = "OPEN";
    } else {
        my $err = $! + 0;
        $res{$f} = ($err == POSIX::EACCES) ? "EACCES" : "ERR($err:$!)";
    }
}
if (opendir(my $dh, "/proc/$pid/fd")) {
    closedir $dh;
    $res{fd} = "OPEN";
} else {
    my $err = $! + 0;
    $res{fd} = ($err == POSIX::EACCES) ? "EACCES" : "ERR($err:$!)";
}

my $alive = (waitpid($pid, POSIX::WNOHANG()) == 0) ? 1 : 0;
kill "KILL", -$pid;
kill "KILL", $pid;
close $w;
waitpid($pid, 0);

if (!$alive) {
    print "PROC=FAIL:el proceso murió antes de completar la lectura de /proc\n";
} elsif ($res{mem} eq "EACCES" && $res{environ} eq "EACCES" && $res{fd} eq "EACCES") {
    print "PROC=OK\n";
} else {
    print "PROC=FAIL:mem=$res{mem}, environ=$res{environ}, fd=$res{fd}\n";
}
"#;

fn parse_cli_non_dumpable_output(stdout: &str) -> Result<CliNonDumpableStatus, String> {
    let mut perms: Option<&str> = None;
    let mut suid: Option<&str> = None;
    let mut proc_check: Option<&str> = None;
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("PERMS=") {
            perms = Some(rest);
        } else if let Some(rest) = line.strip_prefix("SUID=") {
            suid = Some(rest);
        } else if let Some(rest) = line.strip_prefix("PROC=") {
            proc_check = Some(rest);
        }
    }
    let (Some(perms), Some(suid), Some(proc_check)) = (perms, suid, proc_check) else {
        return Err(format!(
            "salida incompleta de la sonda de CLI no volcable: {}",
            stdout.trim()
        ));
    };
    let mut issues = Vec::new();
    match perms {
        "OK" => {}
        other => {
            let detail = other.strip_prefix("FAIL:").unwrap_or(other).to_owned();
            issues.push(CliNonDumpableIssue::BinaryPermissions { detail });
        }
    }
    match suid {
        "OK" => {}
        other => {
            let detail = other.strip_prefix("FAIL:").unwrap_or(other).to_owned();
            issues.push(CliNonDumpableIssue::SuidDumpable { detail });
        }
    }
    match proc_check {
        "OK" => {}
        other => {
            let detail = other.strip_prefix("FAIL:").unwrap_or(other).to_owned();
            issues.push(CliNonDumpableIssue::ProcReadable { detail });
        }
    }
    if issues.is_empty() {
        Ok(CliNonDumpableStatus::Protected)
    } else {
        Ok(CliNonDumpableStatus::Unprotected(issues))
    }
}

/// Cliente `docker` con un entorno propio (solo [`CLIENT_ENV`] del worker).
#[derive(Debug, Clone)]
pub struct DockerClient {
    bin: PathBuf,
    env: SandboxEnv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// Existía y se eliminó (si corría, se mató).
    Removed,
    /// No existía.
    Absent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedContainer {
    pub name: String,
    /// Etiqueta `ak.run_id` (vacía en una sonda).
    pub run_id: Option<String>,
    /// Etiqueta `ak.tool_job` (solo en el contenedor de una herramienta larga).
    pub tool_job: Option<String>,
}

impl DockerClient {
    /// `env` debería traer solo nombres de [`CLIENT_ENV`]; el resto se ignora.
    pub fn new(bin: impl Into<PathBuf>, env: &SandboxEnv) -> Self {
        let mut env = env.clone();
        env.retain(|name| CLIENT_ENV.contains(&name));
        Self {
            bin: bin.into(),
            env,
        }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear();
        for (k, v) in self.env.iter() {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null());
        cmd
    }

    fn output(&self, args: &[&str]) -> Result<Output, DockerError> {
        self.command()
            .args(args)
            .output()
            .map_err(|e| DockerError::Exec {
                bin: self.bin.display().to_string(),
                message: e.to_string(),
            })
    }

    fn checked(&self, args: &[&str]) -> Result<String, DockerError> {
        let out = self.output(args)?;
        if !out.status.success() {
            return Err(DockerError::Failed {
                command: args.first().copied().unwrap_or_default().to_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// La imagen existe localmente (el runner usa `--pull never`).
    pub fn check_image(&self, image: &str) -> Result<(), DockerError> {
        self.checked(&["image", "inspect", "--format", "{{.Id}}", image])
            .map(drop)
    }

    /// La red existe y es interna (sin gateway): la única salida es el proxy.
    pub fn check_network(&self, network: &str) -> Result<(), DockerError> {
        let internal =
            self.checked(&["network", "inspect", "--format", "{{.Internal}}", network])?;
        if internal.trim() != "true" {
            return Err(DockerError::Failed {
                command: "network inspect".to_owned(),
                stderr: format!(
                    "la red {network} no es interna (--internal): el sandbox tendría salida libre"
                ),
            });
        }
        Ok(())
    }

    /// Contenedores conectados a la red, también los detenidos (nombres, sin la `/` inicial).
    /// `network inspect` solo lista los que corren: uno detenido con `--restart` entraría a la
    /// red después de la verificación (QA E3-S6).
    pub fn network_members(&self, network: &str) -> Result<Vec<String>, DockerError> {
        let text = self.checked(&[
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            &format!("network={network}"),
            "--format",
            "{{.Names}}",
        ])?;
        Ok(text
            .lines()
            .flat_map(|l| l.split(','))
            .map(|l| l.trim().trim_start_matches('/').to_owned())
            .filter(|l| !l.is_empty())
            .collect())
    }

    pub fn exists(&self, name: &str) -> Result<bool, DockerError> {
        let out = self.output(&["container", "inspect", "--format", "{{.Id}}", name])?;
        if out.status.success() {
            return Ok(true);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("No such") {
            return Ok(false);
        }
        Err(DockerError::Failed {
            command: "container inspect".to_owned(),
            stderr: stderr.trim().to_owned(),
        })
    }

    /// Dueño (etiqueta `ak.owner`) y si el kernel mató algo del contenedor por memoria.
    /// `None` si no existe o no se pudo leer.
    pub fn inspect(&self, name: &str) -> Option<(String, bool)> {
        let format =
            format!("{{{{index .Config.Labels \"{LABEL_OWNER}\"}}}}\t{{{{.State.OOMKilled}}}}");
        let text = self
            .checked(&["container", "inspect", "--format", &format, name])
            .ok()?;
        let (owner, oom) = text.trim_end().rsplit_once('\t')?;
        Some((owner.to_owned(), oom == "true"))
    }

    pub fn kill(&self, name: &str) {
        // Si ya terminó, `docker kill` falla: no hay nada que matar.
        let _ = self.output(&["kill", name]);
    }

    /// Mata y elimina el contenedor, y confirma que ya no existe.
    pub fn remove(&self, name: &str) -> Result<Removal, DockerError> {
        if !self.exists(name)? {
            return Ok(Removal::Absent);
        }
        let out = self.output(&["rm", "-f", name])?;
        if self.exists(name)? {
            return Err(DockerError::Failed {
                command: "rm -f".to_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            });
        }
        Ok(Removal::Removed)
    }

    /// Contenedores (en cualquier estado) con la etiqueta `ak.owner = owner`.
    pub fn owned(&self, owner: &str) -> Result<Vec<OwnedContainer>, DockerError> {
        let filter = format!("label={LABEL_OWNER}={owner}");
        let format = format!(
            "{{{{.Names}}}}\t{{{{.Label \"{LABEL_RUN}\"}}}}\t{{{{.Label \"{LABEL_TOOL}\"}}}}"
        );
        let text = self.checked(&["ps", "-a", "--filter", &filter, "--format", &format])?;
        let label = |v: Option<&str>| {
            v.map(str::trim)
                .filter(|r| !r.is_empty())
                .map(str::to_owned)
        };
        Ok(text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let mut parts = line.split('\t');
                OwnedContainer {
                    name: parts.next().unwrap_or(line).trim().to_owned(),
                    run_id: label(parts.next()),
                    tool_job: label(parts.next()),
                }
            })
            .collect())
    }
}

/// Host del proxy (`http://<host>:<puerto>`): el nombre de su contenedor en la red.
fn proxy_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', ':']).next()?;
    (!host.is_empty()).then_some(host)
}

/// Perfil seccomp del sandbox (E3-S6, ADR-0029): el `default.json` de Docker 29.4.2 sin
/// `ptrace`, `process_vm_readv`, `process_vm_writev` ni `pidfd_getfd`, que devuelven EPERM.
/// Así un proceso del agente no lee ni escribe la memoria o los fds de la CLI.
pub const SECCOMP_PROFILE: &str = include_str!("../../../infra/sandbox/seccomp.json");

/// Escribe [`SECCOMP_PROFILE`] una vez por proceso en un directorio propio (0700, del uid del
/// worker) del temporal del sistema: la CLI `docker` lo lee por ruta.
fn seccomp_profile_path() -> io::Result<PathBuf> {
    static PATH: std::sync::OnceLock<Result<PathBuf, String>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| write_seccomp_profile().map_err(|e| e.to_string()))
        .clone()
        .map_err(io::Error::other)
}

fn write_seccomp_profile() -> io::Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let uid = rustix::process::geteuid().as_raw();
    let dir = std::env::temp_dir().join(format!("ak-seccomp-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    // Un directorio ajeno, abierto o un enlace no se usa: otro usuario podría cambiar el perfil.
    let meta = std::fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(format!(
            "{} no es un directorio privado del worker",
            dir.display()
        )));
    }
    let path = dir.join("seccomp.json");
    let tmp = dir.join(format!("seccomp.json.{}", std::process::id()));
    std::fs::write(&tmp, SECCOMP_PROFILE)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Límites y red de cada contenedor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerSettings {
    /// Imagen local del sandbox (E0-S6), p. ej. `ak-sandbox:dev`.
    pub image: String,
    /// `--cpus`.
    pub cpus: String,
    /// `--memory` y `--memory-swap` (sin swap).
    pub memory: String,
    /// `--pids-limit`.
    pub pids_limit: u32,
    /// `none` (sin red) o una red interna sin gateway cuya única salida es el proxy.
    pub network: String,
    /// Proxy de egress con lista blanca (`http://<red>-egress:3128`). URL sin credenciales:
    /// va en los argumentos de `docker run`.
    pub proxy: Option<String>,
}

/// Un contenedor por corrida (modo `docker`).
#[derive(Debug, Clone)]
pub struct DockerLauncher {
    client: DockerClient,
    settings: DockerSettings,
    owner: String,
}

impl DockerLauncher {
    /// `owner` va en la etiqueta `ak.owner` de cada contenedor: el reconciliador solo toca
    /// los suyos (el `spool_ref` del worker).
    pub fn new(client: DockerClient, settings: DockerSettings, owner: impl Into<String>) -> Self {
        Self {
            client,
            settings,
            owner: owner.into(),
        }
    }

    fn is_mine(&self, name: &str) -> bool {
        self.client
            .inspect(name)
            .is_some_and(|(owner, _)| owner == self.owner)
    }

    pub fn client(&self) -> &DockerClient {
        &self.client
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Verificación al arrancar el worker: imagen local con el ejecutable de hooks, y red
    /// interna sin contenedores ajenos.
    pub fn check(&self) -> Result<(), DockerError> {
        self.client.check_image(&self.settings.image)?;
        if self.settings.network != "none" {
            self.client.check_network(&self.settings.network)?;
            self.check_network_members()?;
        }
        self.check_hook()
    }

    /// En la red del sandbox solo puede estar el proxy y los `ak-run-*`/`ak-verify-*` de este
    /// worker (ADR-0034 §8): cualquier otro contenedor (una base, otro servicio) sería alcanzable
    /// por el agente.
    pub fn check_network_members(&self) -> Result<(), DockerError> {
        let network = &self.settings.network;
        let proxy = self.settings.proxy.as_deref().and_then(proxy_host);
        let foreign: Vec<String> = self
            .client
            .network_members(network)?
            .into_iter()
            .filter(|name| {
                let is_proxy = proxy.is_some_and(|p| p == name);
                // Un `ak-verify-*` propio que dejó un worker caído lo elimina `recover`, que
                // corre después de este chequeo (igual que un `ak-run-*`).
                let is_own_run = (name.starts_with("ak-run-")
                    || name.starts_with("ak-verify-")
                    || name.starts_with("ak-tool-"))
                    && self.is_mine(name);
                !is_proxy && !is_own_run
            })
            .collect();
        if foreign.is_empty() {
            return Ok(());
        }
        Err(DockerError::Failed {
            command: "ps --filter network".to_owned(),
            stderr: format!(
                "la red {network} tiene conectados contenedores ajenos al sandbox: {}. Solo puede \
                 estar el proxy y los ak-run-*/ak-verify-*/ak-tool-* de este worker; desconectalos con `docker network \
                 disconnect {network} <contenedor>`",
                foreign.join(", ")
            ),
        })
    }

    /// La imagen trae los ejecutables de hooks: `ak-sandbox-hook` (E3-S6) y `ak-pep` (E6-S5).
    /// Sin ellos, la CLI trataría el error del hook como no bloqueante: la guarda de `Read`
    /// quedaría abierta y el PEP bloquearía toda herramienta (`|| exit 2`) sin decir por qué.
    pub fn check_hook(&self) -> Result<(), DockerError> {
        self.probe(crate::read_guard::HOOK_BIN, "ak-sandbox-hook ")?;
        self.probe(crate::pep::PEP_BIN, "ak-pep ")
    }

    fn cli_non_dumpable_command(&self, cli_bin: &Path) -> io::Result<Command> {
        let s = &self.settings;
        let seccomp = seccomp_profile_path()?;
        let mut cmd = self.client.command();
        cmd.args([
            "run",
            "--rm",
            "--init",
            "--pull",
            "never",
            "--log-driver",
            "none",
            "--user",
            "agent",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--security-opt",
            &format!("seccomp={}", seccomp.display()),
            "--cpus",
            &s.cpus,
            "--memory",
            &s.memory,
            "--memory-swap",
            &s.memory,
            "--pids-limit",
            &s.pids_limit.to_string(),
            "--ulimit",
            "core=0",
            "--network",
            "none",
            "--label",
            &format!("{LABEL_OWNER}={}", self.owner),
            &s.image,
            "perl",
            "-e",
            CLI_NON_DUMPABLE_PROBE,
            "--",
        ]);
        cmd.arg(cli_bin);
        Ok(cmd)
    }

    /// Comprueba en un contenedor desechable `--rm --network none` que `cli_bin` corre como
    /// proceso no volcable (ADR-0078 §1b): `0711 root:root`, `fs.suid_dumpable = 0` y prueba
    /// negativa real sobre `/proc/<pid>/{mem,environ,fd}` desde un hermano `agent`.
    ///
    /// El incumplimiento de alguna condición se devuelve en `Ok(CliNonDumpableStatus::Unprotected)`
    /// para que el worker aplique la regla según `AK_ENV` (`prod`/`staging` fallan cerrado, `dev`
    /// emite un único aviso). `Err` se reserva a errores al lanzar el contenedor o parsear su salida.
    pub fn check_cli_non_dumpable(
        &self,
        cli_bin: &Path,
    ) -> Result<CliNonDumpableStatus, DockerError> {
        let failed = |stderr: String| DockerError::Failed {
            command: "run (sonda de CLI no volcable)".to_owned(),
            stderr: format!(
                "no se pudo comprobar la protección no volcable de {} en {}: {stderr}",
                cli_bin.display(),
                self.settings.image,
            ),
        };
        let out = self
            .cli_non_dumpable_command(cli_bin)
            .map_err(|e| failed(e.to_string()))?
            .output()
            .map_err(|e| failed(e.to_string()))?;
        if !out.status.success() {
            return Err(failed(
                String::from_utf8_lossy(&out.stderr).trim().to_owned(),
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_cli_non_dumpable_output(&stdout).map_err(failed)
    }

    fn probe(&self, program: &str, expected: &str) -> Result<(), DockerError> {
        let env = SandboxEnv::new();
        let invocation = Invocation {
            program: Path::new(program),
            args: vec!["version".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let failed = |stderr: String| DockerError::Failed {
            command: "run (sonda del hook)".to_owned(),
            stderr: format!(
                "la imagen {} no trae {program} ({stderr}); reconstruila con `just sandbox-build`",
                self.settings.image,
            ),
        };
        let out = self
            .command(&invocation)
            .map_err(|e| failed(e.to_string()))?
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| failed(e.to_string()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if out.status.success() && stdout.starts_with(expected) {
            return Ok(());
        }
        Err(failed(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }

    /// Argumentos de `docker run` (sin el entorno: los valores del agente viajan en el entorno
    /// del cliente y aquí solo van sus nombres).
    fn run_args(&self, invocation: &Invocation<'_>) -> io::Result<(Vec<OsString>, SandboxEnv)> {
        let s = &self.settings;
        // Solo la corrida del agente arranca como root bajo el relay; un verificador nunca
        // tiene más privilegios que el agente (ADR-0042).
        let agent_run =
            invocation.run_id.is_some() && !invocation.verifier && invocation.tool_job.is_none();
        let is_probe =
            invocation.run_id.is_none() && !invocation.verifier && invocation.tool_job.is_none();
        let mut args: Vec<OsString> = Vec::new();
        let mut push = |a: &str| args.push(a.into());
        push("run");
        push("-i");
        push("--init");
        push("--pull");
        push("never");
        // La salida del agente no queda copiada en el daemon (puede traer secretos).
        push("--log-driver");
        push("none");
        // Corrida: el contenedor arranca como root solo para el relay (que no expone su stdout
        // al agente) y la CLI baja a `agent` (QA D3, ADR-0029). Sonda: directamente `agent`.
        push("--user");
        push(if agent_run { "root" } else { "agent" });
        push("--cap-drop");
        push("ALL");
        if agent_run {
            push("--cap-add");
            push("SETUID");
            push("--cap-add");
            push("SETGID");
        }
        push("--security-opt");
        push("no-new-privileges");
        // Perfil propio: el de Docker sin ptrace, process_vm_* ni pidfd_getfd (E3-S6).
        let seccomp = seccomp_profile_path()?;
        push("--security-opt");
        push(&format!("seccomp={}", seccomp.display()));
        push("--cpus");
        push(&s.cpus);
        push("--memory");
        push(&s.memory);
        push("--memory-swap");
        push(&s.memory);
        push("--pids-limit");
        push(&s.pids_limit.to_string());
        // Sin core dumps en ningún contenedor (ADR-0078 §1b).
        push("--ulimit");
        push("core=0");
        // ADR-0076 §4: solo llevan red las invocaciones con `SandboxNetwork::Sandbox`.
        let network = match invocation.network {
            SandboxNetwork::Disabled => "none",
            SandboxNetwork::Sandbox => s.network.as_str(),
        };
        push("--network");
        push(network);
        push("--label");
        push(&format!("{LABEL_OWNER}={}", self.owner));
        match invocation.run_id {
            Some(run_id) => {
                push("--name");
                push(&named(invocation).unwrap_or_default());
                push("--label");
                push(&format!("{LABEL_RUN}={run_id}"));
                if let Some(tool_job) = invocation.tool_job {
                    push("--label");
                    push(&format!("{LABEL_TOOL}={tool_job}"));
                }
            }
            None => push("--rm"),
        }
        if let Some(cwd) = invocation.cwd {
            args.push("-w".into());
            args.push(cwd.into());
        }
        for m in invocation.mounts {
            let host = m.host.to_str().filter(|p| !p.contains(','));
            let target = m.target.to_str().filter(|p| !p.contains(','));
            let (Some(host), Some(target)) = (host, target) else {
                return Err(io::Error::other(format!(
                    "ruta de montaje no soportada (no UTF-8 o con coma): {}",
                    m.host.display()
                )));
            };
            let mut spec = format!("type=bind,source={host},target={target}");
            if m.read_only {
                spec.push_str(",readonly");
            }
            args.push("--mount".into());
            args.push(spec.into());
        }
        if invocation.network == SandboxNetwork::Sandbox
            && let Some(proxy) = &s.proxy
        {
            for name in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
                args.push("-e".into());
                args.push(format!("{name}={proxy}").into());
            }
            args.push("-e".into());
            args.push("NO_PROXY=localhost,127.0.0.1".into());
        }
        if invocation.run_id.is_some() {
            push_safe_directory_env(&mut args);
        }
        // Verificadores y herramientas largas nunca reciben credenciales de descriptor, aunque el
        // campo viniera en `Some` por error (ADR-0078 §7, RH-31).
        let relay_secret = if agent_run || is_probe {
            match (&invocation.oauth_token, &invocation.api_key) {
                (Some(_), Some(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "oauth_token y api_key son mutuamente excluyentes",
                    ));
                }
                (Some(token), None) => Some((OAUTH_RELAY_ENV, token.relay_env_value())),
                (None, Some(key)) => Some((API_KEY_RELAY_ENV, key.relay_env_value())),
                (None, None) => None,
            }
        } else {
            None
        };
        // `-e NOMBRE` sin valor: docker toma el valor del entorno del cliente. Así los secretos
        // no aparecen en argv ni en un archivo (sí en `docker inspect` mientras el contenedor
        // existe; se elimina al terminar la corrida, ADR-0019).
        let strip_api_key = invocation.verifier
            || invocation.tool_job.is_some()
            || is_probe
            || invocation.api_key.is_some();
        let mut passed = SandboxEnv::new();
        for (name, value) in invocation.env.iter() {
            if CLIENT_ENV.contains(&name)
                || name.starts_with("DOCKER_")
                || name == OAUTH_RELAY_ENV
                || name == API_KEY_RELAY_ENV
                || (strip_api_key && name == API_KEY_ENV)
            {
                continue;
            }
            args.push("-e".into());
            args.push(name.into());
            passed.set(name, value);
        }
        if let Some((relay_env, relay_val)) = relay_secret {
            args.push("-e".into());
            args.push(relay_env.into());
            passed.set(relay_env, relay_val);
        }
        args.push(s.image.clone().into());
        if agent_run {
            // Corrida: la CLI bajo el relay (canal propio, `rtk gain` al terminar, FD 3 para
            // `AK_RELAY_OAUTH_TOKEN` o `AK_RELAY_API_KEY`).
            args.push("perl".into());
            args.push("-e".into());
            args.push(crate::rtk::RELAY.into());
            args.push("--".into());
        } else if is_probe && relay_secret.is_some() {
            // Sonda con secreto por descriptor: el relay no interviene; se envuelve con el trampolín FD 3.
            args.push("perl".into());
            args.push("-e".into());
            args.push(OAUTH_FD_TRAMPOLINE.into());
            args.push("--".into());
        }
        args.push(invocation.program.into());
        args.extend(invocation.args.iter().cloned());
        Ok((args, passed))
    }
}

/// Permite a `git` operar sobre `/workspace` aunque el propietario del bind mount en el host
/// difiera de `agent` (uid 10001). Acotado al directorio del workspace, nunca `*` (ADR-0074).
fn push_safe_directory_env(args: &mut Vec<OsString>) {
    for pair in [
        "GIT_CONFIG_COUNT=1",
        "GIT_CONFIG_KEY_0=safe.directory",
        &format!("GIT_CONFIG_VALUE_0={CONTAINER_WORKDIR}"),
    ] {
        args.push("-e".into());
        args.push(pair.into());
    }
}

impl Launcher for DockerLauncher {
    fn command(&self, invocation: &Invocation<'_>) -> io::Result<Command> {
        let (args, passed) = self.run_args(invocation)?;
        let mut cmd = self.client.command();
        for (k, v) in passed.iter() {
            cmd.env(k, v);
        }
        cmd.args(args);
        // El cliente en su propio grupo: matar al worker no lo mata, y matarlo no mata el
        // contenedor; por eso `kill` y la recuperación usan `docker kill`/`rm` por nombre.
        cmd.process_group(0);
        Ok(cmd)
    }

    fn handle(&self, invocation: &Invocation<'_>, child: &Child) -> SandboxHandle {
        let client_group = i32::try_from(child.id()).unwrap_or(0);
        match named(invocation) {
            Some(name) => SandboxHandle::Container { name, client_group },
            None => SandboxHandle::ProcessGroup(client_group),
        }
    }

    fn kill(&self, handle: &SandboxHandle) {
        match handle {
            SandboxHandle::Container { name, client_group } => {
                // Solo un contenedor propio: si `docker run` falló por nombre repetido, el que
                // existe con ese nombre es de otro.
                if self.is_mine(name) {
                    self.client.kill(name);
                }
                kill_group(*client_group);
            }
            SandboxHandle::ProcessGroup(pgid) => kill_group(*pgid),
        }
    }

    fn finish(&self, handle: &SandboxHandle) -> SandboxExit {
        match handle {
            SandboxHandle::Container { name, client_group } => {
                let mut found = self.client.inspect(name);
                if found.is_none() {
                    // Un contenedor con nombre nunca lleva `--rm`: si no está, el `create` no
                    // terminó. Con el cliente muerto, el daemon igual puede crearlo después y
                    // quedaría huérfano, con el nombre ocupado para el próximo verificador.
                    kill_group(*client_group);
                    let deadline = Instant::now() + LATE_CREATE_WAIT;
                    while found.is_none() && Instant::now() < deadline {
                        std::thread::sleep(LATE_CREATE_POLL);
                        found = self.client.inspect(name);
                    }
                }
                let exit = match found {
                    Some((owner, oom_killed)) if owner == self.owner => {
                        // Si falla, el reconciliador lo elimina en la próxima vuelta.
                        let _ = self.client.remove(name);
                        SandboxExit { oom_killed }
                    }
                    _ => SandboxExit::default(),
                };
                kill_group(*client_group);
                exit
            }
            SandboxHandle::ProcessGroup(pgid) => {
                kill_group(*pgid);
                SandboxExit::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ak_drivers::Mount;
    use uuid::Uuid;

    fn launcher_with_network(network: &str, proxy: Option<&str>) -> DockerLauncher {
        let client_env = SandboxEnv::new()
            .with("HOME", "/Users/worker")
            .with("PATH", "/usr/bin")
            .with("DATABASE_URL", "postgres://no-va");
        DockerLauncher::new(
            DockerClient::new("docker", &client_env),
            DockerSettings {
                image: "ak-sandbox:dev".into(),
                cpus: "1.5".into(),
                memory: "512m".into(),
                pids_limit: 128,
                network: network.into(),
                proxy: proxy.map(str::to_owned),
            },
            "host:/ws",
        )
    }

    fn launcher(proxy: Option<&str>) -> DockerLauncher {
        launcher_with_network("none", proxy)
    }

    const PROXY_ENV_VARS: [&str; 5] = [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "NO_PROXY",
    ];

    fn assert_no_proxy_vars(args: &[String]) {
        let joined = args.join(" ");
        for var in PROXY_ENV_VARS {
            assert!(
                !args
                    .iter()
                    .any(|a| a.starts_with(&format!("{var}=")) || a == var),
                "no debía pasar {var}: {joined}"
            );
        }
    }

    fn assert_all_proxy_vars(args: &[String], proxy: &str) {
        let joined = args.join(" ");
        for var in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
            let expected = format!("-e {var}={proxy}");
            assert!(joined.contains(&expected), "faltó {expected}: {joined}");
        }
        assert!(
            joined.contains("-e NO_PROXY=localhost,127.0.0.1"),
            "faltó NO_PROXY: {joined}"
        );
    }

    const TOKEN: &str = "sk-ant-oat01-secreto-de-prueba";

    fn args_of(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn secrets_travel_by_name_only_and_client_env_never_reaches_the_container() {
        let env = SandboxEnv::new()
            .with("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
            .with("HOME", "/run/.home")
            .with("PATH", "/usr/local/bin")
            .with("DOCKER_HOST", "tcp://evil:2375");
        let mounts = [
            Mount {
                host: "/tmp/ws/run".into(),
                target: CONTAINER_WORKDIR.into(),
                read_only: false,
            },
            Mount {
                host: "/tmp/ws/.spool/run/input".into(),
                target: CONTAINER_INPUT.into(),
                read_only: true,
            },
        ];
        let run_id = RunId::from_uuid(Uuid::from_u128(5));
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["-p".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &mounts,
            run_id: Some(run_id),
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Sandbox,
        };
        let cmd = launcher(None).command(&inv).unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        assert!(!joined.contains(TOKEN), "{joined}");
        assert!(joined.contains("-e CLAUDE_CODE_OAUTH_TOKEN "), "{joined}");
        for word in ["/run/.home", "/usr/local/bin ", "evil", "DATABASE_URL"] {
            assert!(!joined.contains(word), "{word}: {joined}");
        }
        for expected in [
            "--cpus 1.5",
            "--memory 512m --memory-swap 512m",
            "--pids-limit 128",
            "--network none",
            "--user root",
            "--cap-add SETUID --cap-add SETGID",
            "--cap-drop ALL",
            "--log-driver none",
            "--pull never",
            "-w /workspace",
            "type=bind,source=/tmp/ws/.spool/run/input,target=/ak,readonly",
            "type=bind,source=/tmp/ws/run,target=/workspace ",
            "--label ak.owner=host:/ws",
            "-e GIT_CONFIG_COUNT=1",
            "-e GIT_CONFIG_KEY_0=safe.directory",
            "-e GIT_CONFIG_VALUE_0=/workspace",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }
        assert!(joined.contains(&format!("--name {}", container_name(run_id))));
        assert!(
            joined.ends_with(&format!(
                "ak-sandbox:dev perl -e {} -- /usr/local/bin/claude -p",
                crate::rtk::RELAY
            )),
            "{joined}"
        );
        // El valor viaja en el entorno del cliente, junto con el del worker para docker.
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("CLAUDE_CODE_OAUTH_TOKEN".into(), Some(TOKEN.into()))));
        assert!(envs.contains(&("HOME".into(), Some("/Users/worker".into()))));
        assert!(
            !envs
                .iter()
                .any(|(k, _)| k == "DATABASE_URL" || k == "DOCKER_HOST")
        );
    }

    /// ADR-0076 §4: la corrida del agente recibe la red configurada del sandbox y las cinco
    /// variables de proxy.
    #[test]
    fn agent_run_receives_sandbox_network_and_all_proxy_vars() {
        let env = SandboxEnv::new();
        let run_id = RunId::from_uuid(Uuid::from_u128(6));
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["-p".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Sandbox,
        };
        let proxy = "http://ak-sandbox-egress:3128";
        let cmd = launcher_with_network("ak-sandbox", Some(proxy))
            .command(&inv)
            .unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        assert!(joined.contains("--network ak-sandbox"), "{joined}");
        assert!(!joined.contains("--network none"), "{joined}");
        assert_all_proxy_vars(&args, proxy);
    }

    /// ADR-0076 §4: las sondas de arranque corren con `--rm`, `--network none` y sin ninguna
    /// variable de proxy aunque el lanzador tenga red y proxy configurados.
    #[test]
    fn probes_are_removed_on_exit_without_network_or_proxy() {
        let env = SandboxEnv::new();
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["--version".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let cmd = launcher_with_network("ak-sandbox", Some("http://ak-sandbox-egress:3128"))
            .command(&inv)
            .unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        assert!(joined.contains("--rm"), "{joined}");
        assert!(joined.contains("--user agent"), "{joined}");
        assert!(joined.contains("--security-opt seccomp=/"), "{joined}");
        assert!(!joined.contains("--cap-add"), "{joined}");
        // Las sondas no llevan el relay.
        assert!(
            joined.ends_with("ak-sandbox:dev /usr/local/bin/claude --version"),
            "{joined}"
        );
        assert!(!joined.contains("--name"), "{joined}");
        assert!(joined.contains("--network none"), "{joined}");
        assert!(!joined.contains("--network ak-sandbox"), "{joined}");
        assert_no_proxy_vars(&args);
    }

    /// E8-S1 (ADR-0042) y ADR-0076 §4: el verificador corre en el sandbox con menos privilegios
    /// que el agente, con `--network none` y sin variables de proxy.
    #[test]
    fn verifiers_run_as_agent_without_capabilities_nor_relay() {
        let env = SandboxEnv::new();
        let mounts = [Mount {
            host: "/tmp/ws/run".into(),
            target: CONTAINER_WORKDIR.into(),
            read_only: false,
        }];
        let run_id = RunId::from_uuid(Uuid::from_u128(9));
        let inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &mounts,
            run_id: Some(run_id),
            verifier: true,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let l = launcher_with_network("ak-sandbox", Some("http://ak-sandbox-egress:3128"));
        let cmd = l.command(&inv).unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        for expected in [
            "--user agent",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--network none",
            "--pids-limit 128",
            &format!("--name {}", verifier_container_name(run_id)),
            &format!("--label ak.run_id={run_id}"),
            "--label ak.owner=host:/ws",
            "-e GIT_CONFIG_COUNT=1",
            "-e GIT_CONFIG_KEY_0=safe.directory",
            "-e GIT_CONFIG_VALUE_0=/workspace",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }
        for absent in [
            "--cap-add",
            "--user root",
            "--rm",
            "perl",
            "--network ak-sandbox",
        ] {
            assert!(!joined.contains(absent), "{absent}: {joined}");
        }
        assert_no_proxy_vars(&args);
        assert!(
            joined.ends_with("ak-sandbox:dev /bin/sh -c cargo test"),
            "{joined}"
        );
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let handle = l.handle(&inv, &child);
        child.wait().unwrap();
        assert!(matches!(
            handle,
            SandboxHandle::Container { name, .. } if name == verifier_container_name(run_id)
        ));
    }

    /// ADR-0076 §4: excepción explícita de red para un verificador (`canary`): recibe la red del
    /// sandbox y las cinco variables de proxy, manteniendo el resto de restricciones de verificador.
    #[test]
    fn verifier_with_network_exception_receives_sandbox_network_and_all_proxy_vars() {
        let env = SandboxEnv::new();
        let run_id = RunId::from_uuid(Uuid::from_u128(11));
        let inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "kubectl rollout status".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: true,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Sandbox,
        };
        let proxy = "http://ak-sandbox-egress:3128";
        let cmd = launcher_with_network("ak-sandbox", Some(proxy))
            .command(&inv)
            .unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        assert!(joined.contains("--user agent"), "{joined}");
        assert!(joined.contains("--cap-drop ALL"), "{joined}");
        assert!(joined.contains("--network ak-sandbox"), "{joined}");
        assert!(!joined.contains("--network none"), "{joined}");
        assert!(!joined.contains("--cap-add"), "{joined}");
        assert!(!joined.contains("perl"), "{joined}");
        assert_all_proxy_vars(&args, proxy);
    }

    /// E3-S4 (ADR-0057) y ADR-0076 §4: la herramienta larga corre con los privilegios de un
    /// verificador, en su contenedor, con `--network none` y sin variables de proxy, etiquetada
    /// con su herramienta para que el reconciliador no la mate al ver terminada la corrida que la
    /// pidió.
    #[test]
    fn long_tools_run_as_agent_in_their_own_labelled_container() {
        let env = SandboxEnv::new().with("RTK_RECALL_DB", "/ak-tool/recall.db");
        let mounts = [Mount {
            host: "/tmp/ws/run".into(),
            target: CONTAINER_WORKDIR.into(),
            read_only: false,
        }];
        let run_id = RunId::from_uuid(Uuid::from_u128(9));
        let tool = ak_domain::ToolJobId::from_uuid(Uuid::from_u128(10));
        let inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &mounts,
            run_id: Some(run_id),
            verifier: false,
            tool_job: Some(tool),
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let l = launcher_with_network("ak-sandbox", Some("http://ak-sandbox-egress:3128"));
        let args = args_of(&l.command(&inv).unwrap());
        let joined = args.join(" ");
        for expected in [
            "--user agent",
            "--cap-drop ALL",
            "--network none",
            &format!("--name {}", tool_container_name(tool)),
            &format!("--label ak.run_id={run_id}"),
            &format!("--label ak.tool_job={tool}"),
            "--label ak.owner=host:/ws",
            "-e GIT_CONFIG_COUNT=1",
            "-e GIT_CONFIG_KEY_0=safe.directory",
            "-e GIT_CONFIG_VALUE_0=/workspace",
            "-e RTK_RECALL_DB",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }
        for absent in [
            "--cap-add",
            "--user root",
            "--rm",
            "perl",
            "--network ak-sandbox",
        ] {
            assert!(!joined.contains(absent), "{absent}: {joined}");
        }
        assert_no_proxy_vars(&args);
        assert!(tool_container_name(tool).starts_with("ak-tool-"));
    }

    #[test]
    fn the_proxy_container_is_the_host_of_its_url() {
        assert_eq!(
            proxy_host("http://ak-sandbox-egress:3128"),
            Some("ak-sandbox-egress")
        );
        assert_eq!(proxy_host("http://p/"), Some("p"));
        assert_eq!(proxy_host("http://:3128"), None);
    }

    #[test]
    fn a_mount_with_a_comma_is_refused() {
        let env = SandboxEnv::new();
        let mounts = [Mount {
            host: "/tmp/a,b".into(),
            target: CONTAINER_WORKDIR.into(),
            read_only: false,
        }];
        let inv = Invocation {
            program: Path::new("/x"),
            args: vec![],
            env: &env,
            cwd: None,
            mounts: &mounts,
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        assert!(launcher(None).command(&inv).is_err());
    }

    #[test]
    fn docker_run_args_pass_relay_var_by_name_never_value_and_ulimit_core_zero() {
        use ak_drivers::OAuthToken;

        let token = "ak-test-fixture-oauth-0123456789";
        let env = SandboxEnv::new().with("PATH", "/usr/local/bin");
        let run_id = RunId::from_uuid(Uuid::from_u128(42));
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["-p".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(token)),
            api_key: None,
            network: SandboxNetwork::Sandbox,
        };
        let cmd = launcher(None).command(&inv).unwrap();
        let joined = args_of(&cmd).join(" ");
        assert!(joined.contains("--ulimit core=0"), "{joined}");
        assert!(
            joined.contains(&format!("-e {OAUTH_RELAY_ENV} ")),
            "{joined}"
        );
        assert!(!joined.contains(token), "{joined}");
        assert!(!joined.contains("-e CLAUDE_CODE_OAUTH_TOKEN"), "{joined}");
        assert!(
            joined.ends_with(&format!(
                "ak-sandbox:dev perl -e {} -- /usr/local/bin/claude -p",
                crate::rtk::RELAY
            )),
            "{joined}"
        );
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(OAUTH_RELAY_ENV.into(), Some(token.into()))));
        assert!(!envs.iter().any(|(k, _)| k == "CLAUDE_CODE_OAUTH_TOKEN"));
    }

    #[test]
    fn docker_probe_with_oauth_token_uses_perl_fd_trampoline() {
        use ak_drivers::OAuthToken;

        let token = "ak-test-fixture-probe-0123456789";
        let env = SandboxEnv::new();
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["auth".into(), "status".into(), "--json".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(token)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let cmd = launcher(None).command(&inv).unwrap();
        let joined = args_of(&cmd).join(" ");
        assert!(joined.contains("--rm"), "{joined}");
        assert!(joined.contains("--user agent"), "{joined}");
        assert!(joined.contains("--ulimit core=0"), "{joined}");
        assert!(
            joined.contains(&format!("-e {OAUTH_RELAY_ENV} ")),
            "{joined}"
        );
        assert!(!joined.contains(token), "{joined}");
        assert!(!joined.contains("-e CLAUDE_CODE_OAUTH_TOKEN"), "{joined}");
        assert!(
            joined.ends_with(&format!(
                "ak-sandbox:dev perl -e {OAUTH_FD_TRAMPOLINE} -- /usr/local/bin/claude auth status --json"
            )),
            "{joined}"
        );
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(OAUTH_RELAY_ENV.into(), Some(token.into()))));
    }

    #[test]
    fn docker_verifier_and_long_tool_never_receive_oauth_relay_var() {
        use ak_drivers::OAuthToken;

        let token = "ak-test-fixture-never-verifier-0123";
        let env = SandboxEnv::new().with(OAUTH_RELAY_ENV, "ak-test-injected-via-env");
        let run_id = RunId::from_uuid(Uuid::from_u128(77));
        let tool_id = ak_domain::ToolJobId::from_uuid(Uuid::from_u128(78));

        let verifier_inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: true,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(token)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let tool_inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: false,
            tool_job: Some(tool_id),
            oauth_token: Some(OAuthToken::new(token)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };

        for inv in [&verifier_inv, &tool_inv] {
            let cmd = launcher(None).command(inv).unwrap();
            let joined = args_of(&cmd).join(" ");
            assert!(joined.contains("--ulimit core=0"), "{joined}");
            assert!(!joined.contains(OAUTH_RELAY_ENV), "{joined}");
            assert!(!joined.contains(token), "{joined}");
            assert!(!joined.contains("perl"), "{joined}");
            let envs: Vec<String> = cmd
                .get_envs()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            assert!(!envs.iter().any(|k| k == OAUTH_RELAY_ENV), "{envs:?}");
        }
    }

    #[test]
    fn cli_non_dumpable_command_runs_isolated_without_network_or_secrets() {
        let cmd = launcher(Some("http://proxy:3128"))
            .cli_non_dumpable_command(Path::new("/opt/otra/claude"))
            .unwrap();
        let args = args_of(&cmd);
        let joined = args.join(" ");
        for expected in [
            "run --rm --init --pull never --log-driver none",
            "--user agent",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--security-opt seccomp=",
            "--ulimit core=0",
            "--network none",
            "ak-sandbox:dev perl -e",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }
        assert_eq!(
            &args[args.len() - 2..],
            ["--", "/opt/otra/claude"],
            "se esperaba el separador -- seguido de la ruta pasada: {args:?}"
        );
        assert!(!joined.contains("HTTPS_PROXY"), "{joined}");
        assert!(!joined.contains(OAUTH_RELAY_ENV), "{joined}");
        let img_pos = args.iter().position(|a| a == "ak-sandbox:dev").unwrap();
        assert!(
            !args[..img_pos].iter().any(|a| a == "-e"),
            "docker run no debe pasar variables -e en la sonda: {:?}",
            &args[..img_pos]
        );
        let envs: Vec<String> = cmd
            .get_envs()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert!(
            !envs
                .iter()
                .any(|k| k == OAUTH_RELAY_ENV || k == "CLAUDE_CODE_OAUTH_TOKEN"),
            "{envs:?}"
        );
    }

    #[test]
    fn parse_cli_non_dumpable_output_classifies_all_conditions() {
        assert_eq!(
            parse_cli_non_dumpable_output("PERMS=OK\nSUID=OK\nPROC=OK\n").unwrap(),
            CliNonDumpableStatus::Protected
        );
        assert_eq!(
            parse_cli_non_dumpable_output(
                "PERMS=FAIL:modo 0755 dueño 0:0 (esperado 0711 0:0)\nSUID=OK\nPROC=FAIL:mem=OPEN, environ=OPEN, fd=OPEN\n"
            )
            .unwrap(),
            CliNonDumpableStatus::Unprotected(vec![
                CliNonDumpableIssue::BinaryPermissions {
                    detail: "modo 0755 dueño 0:0 (esperado 0711 0:0)".into(),
                },
                CliNonDumpableIssue::ProcReadable {
                    detail: "mem=OPEN, environ=OPEN, fd=OPEN".into(),
                },
            ])
        );
        assert_eq!(
            parse_cli_non_dumpable_output(
                "PERMS=OK\nSUID=FAIL:valor actual 1 (esperado 0)\nPROC=OK\n"
            )
            .unwrap(),
            CliNonDumpableStatus::Unprotected(vec![CliNonDumpableIssue::SuidDumpable {
                detail: "valor actual 1 (esperado 0)".into(),
            }])
        );
        assert!(parse_cli_non_dumpable_output("PERMS=OK\n").is_err());
    }

    #[test]
    fn all_launch_modes_apply_custom_seccomp_profile_and_never_unconfined() {
        use ak_drivers::OAuthToken;

        let expected_path = seccomp_profile_path().unwrap();
        let written = std::fs::read_to_string(&expected_path).unwrap();
        assert_eq!(written, SECCOMP_PROFILE);
        let expected_opt = format!("seccomp={}", expected_path.display());

        let l = launcher(None);
        let env = SandboxEnv::new();
        let run_id = RunId::from_uuid(Uuid::from_u128(101));
        let tool_id = ak_domain::ToolJobId::from_uuid(Uuid::from_u128(102));

        let cases: [(&str, Command); 6] = [
            (
                "corrida del agente",
                l.command(&Invocation {
                    program: Path::new("/usr/local/bin/claude"),
                    args: vec!["-p".into()],
                    env: &env,
                    cwd: Some(Path::new(CONTAINER_WORKDIR)),
                    mounts: &[],
                    run_id: Some(run_id),
                    verifier: false,
                    tool_job: None,
                    oauth_token: None,
                    api_key: None,
                    network: SandboxNetwork::Sandbox,
                })
                .unwrap(),
            ),
            (
                "verificador",
                l.command(&Invocation {
                    program: Path::new("/bin/sh"),
                    args: vec!["-c".into(), "true".into()],
                    env: &env,
                    cwd: Some(Path::new(CONTAINER_WORKDIR)),
                    mounts: &[],
                    run_id: Some(run_id),
                    verifier: true,
                    tool_job: None,
                    oauth_token: None,
                    api_key: None,
                    network: SandboxNetwork::Disabled,
                })
                .unwrap(),
            ),
            (
                "herramienta larga",
                l.command(&Invocation {
                    program: Path::new("/bin/sh"),
                    args: vec!["-c".into(), "true".into()],
                    env: &env,
                    cwd: Some(Path::new(CONTAINER_WORKDIR)),
                    mounts: &[],
                    run_id: Some(run_id),
                    verifier: false,
                    tool_job: Some(tool_id),
                    oauth_token: None,
                    api_key: None,
                    network: SandboxNetwork::Disabled,
                })
                .unwrap(),
            ),
            (
                "sonda sin token",
                l.command(&Invocation {
                    program: Path::new("/usr/local/bin/claude"),
                    args: vec!["--version".into()],
                    env: &env,
                    cwd: None,
                    mounts: &[],
                    run_id: None,
                    verifier: false,
                    tool_job: None,
                    oauth_token: None,
                    api_key: None,
                    network: SandboxNetwork::Disabled,
                })
                .unwrap(),
            ),
            (
                "sonda con token OAuth",
                l.command(&Invocation {
                    program: Path::new("/usr/local/bin/claude"),
                    args: vec!["auth".into(), "status".into(), "--json".into()],
                    env: &env,
                    cwd: None,
                    mounts: &[],
                    run_id: None,
                    verifier: false,
                    tool_job: None,
                    oauth_token: Some(OAuthToken::new("ak-test-seccomp-probe-0123456789")),
                    api_key: None,
                    network: SandboxNetwork::Disabled,
                })
                .unwrap(),
            ),
            (
                "sonda check_cli_non_dumpable",
                l.cli_non_dumpable_command(Path::new("/usr/local/bin/claude"))
                    .unwrap(),
            ),
        ];

        for (label, cmd) in cases {
            let args = args_of(&cmd);
            let img_pos = args
                .iter()
                .position(|a| a == "ak-sandbox:dev")
                .unwrap_or_else(|| panic!("{label}: falta imagen en {args:?}"));
            let docker_flags = &args[..img_pos];
            let has_seccomp = docker_flags
                .windows(2)
                .any(|w| w[0] == "--security-opt" && w[1] == expected_opt);
            assert!(
                has_seccomp,
                "{label}: faltó --security-opt {expected_opt} en {docker_flags:?}"
            );
            assert!(
                !args.iter().any(|a| a.contains("seccomp=unconfined")),
                "{label}: nunca debe pasar seccomp=unconfined: {args:?}"
            );
        }
    }

    #[test]
    fn docker_run_args_pass_api_key_relay_var_by_name_never_value() {
        use ak_drivers::ApiKey;

        let key = "sk-ant-api03-docker-fixture-0123456789";
        let env = SandboxEnv::new()
            .with("PATH", "/usr/local/bin")
            .with(API_KEY_ENV, "ak-test-no-debe-pasar-por-env");
        let run_id = RunId::from_uuid(Uuid::from_u128(142));
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["-p".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: Some(ApiKey::new(key)),
            network: SandboxNetwork::Sandbox,
        };
        let cmd = launcher(None).command(&inv).unwrap();
        let joined = args_of(&cmd).join(" ");
        assert!(joined.contains("--ulimit core=0"), "{joined}");
        assert!(
            joined.contains(&format!("-e {API_KEY_RELAY_ENV} ")),
            "{joined}"
        );
        assert!(!joined.contains(key), "{joined}");
        assert!(!joined.contains(&format!("-e {API_KEY_ENV}")), "{joined}");
        assert!(
            joined.ends_with(&format!(
                "ak-sandbox:dev perl -e {} -- /usr/local/bin/claude -p",
                crate::rtk::RELAY
            )),
            "{joined}"
        );
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(API_KEY_RELAY_ENV.into(), Some(key.into()))));
        assert!(!envs.iter().any(|(k, _)| k == API_KEY_ENV));
    }

    #[test]
    fn docker_run_args_reject_both_oauth_token_and_api_key() {
        use ak_drivers::{ApiKey, OAuthToken};

        let env = SandboxEnv::new();
        let inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["-p".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(RunId::from_uuid(Uuid::from_u128(143))),
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new("ak-test-oauth-0123456789")),
            api_key: Some(ApiKey::new("sk-ant-api03-test-0123456789")),
            network: SandboxNetwork::Sandbox,
        };
        let err = launcher(None).command(&inv).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
    }

    #[test]
    fn docker_verifier_long_tool_and_probe_never_receive_api_key_or_relay_var() {
        use ak_drivers::ApiKey;

        let key = "sk-ant-api03-never-verifier-0123456789";
        let env = SandboxEnv::new()
            .with(API_KEY_RELAY_ENV, "ak-test-injected-relay")
            .with(API_KEY_ENV, "ak-test-injected-env");
        let run_id = RunId::from_uuid(Uuid::from_u128(177));
        let tool_id = ak_domain::ToolJobId::from_uuid(Uuid::from_u128(178));

        let verifier_inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: true,
            tool_job: None,
            oauth_token: None,
            api_key: Some(ApiKey::new(key)),
            network: SandboxNetwork::Disabled,
        };
        let tool_inv = Invocation {
            program: Path::new("/bin/sh"),
            args: vec!["-c".into(), "cargo test".into()],
            env: &env,
            cwd: Some(Path::new(CONTAINER_WORKDIR)),
            mounts: &[],
            run_id: Some(run_id),
            verifier: false,
            tool_job: Some(tool_id),
            oauth_token: None,
            api_key: Some(ApiKey::new(key)),
            network: SandboxNetwork::Disabled,
        };
        let probe_inv = Invocation {
            program: Path::new("/usr/local/bin/claude"),
            args: vec!["--version".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };

        for inv in [&verifier_inv, &tool_inv, &probe_inv] {
            let cmd = launcher(None).command(inv).unwrap();
            let joined = args_of(&cmd).join(" ");
            assert!(joined.contains("--ulimit core=0"), "{joined}");
            assert!(!joined.contains(API_KEY_RELAY_ENV), "{joined}");
            assert!(!joined.contains(API_KEY_ENV), "{joined}");
            assert!(!joined.contains(key), "{joined}");
            assert!(!joined.contains("perl"), "{joined}");
            let envs: Vec<String> = cmd
                .get_envs()
                .map(|(k, _)| k.to_string_lossy().into_owned())
                .collect();
            assert!(
                !envs
                    .iter()
                    .any(|k| k == API_KEY_RELAY_ENV || k == API_KEY_ENV),
                "{envs:?}"
            );
        }
    }
}
