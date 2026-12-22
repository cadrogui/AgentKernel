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
use crate::own_loop::DEFAULT_PERL;

/// Variable interna que transporta el token OAuth desde el lanzador hasta el relay o el
/// trampolín Perl (ADR-0078 §2). La CLI de Claude Code no la conoce: falla cerrado si algo
/// omite el relay o el trampolín.
pub const OAUTH_RELAY_ENV: &str = "AK_RELAY_OAUTH_TOKEN";

/// Largo máximo aceptado para el token OAuth entregado por descriptor (ADR-0078 §1).
/// Acotado a 4096 bytes para no bloquear el búfer `AF_UNIX` de macOS (8192 bytes).
pub const OAUTH_TOKEN_MAX_BYTES: usize = 4096;

/// Trampolín Perl compartido entre [`HostLauncher`] y las sondas de `DockerLauncher`
/// (ADR-0078 §1–§2). Texto fijo sin interpolación: lee [`OAUTH_RELAY_ENV`], limpia el entorno,
/// valida 1..=4096 bytes sin controles ASCII, escribe el valor en un `socketpair` con
/// `O_NONBLOCK`, deja el extremo de lectura en FD 3 sin `FD_CLOEXEC` (L-1030), fija
/// `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` y ejecuta `exec` del programa. Ante cualquier
/// fallo sale con código 126 (falla cerrada).
pub const OAUTH_FD_TRAMPOLINE: &str = r#"use strict;
use warnings;
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC F_SETFL O_NONBLOCK);
use POSIX ();
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);

my $tok = delete $ENV{AK_RELAY_OAUTH_TOKEN};
delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};

if (!defined($tok) || length($tok) < 1 || length($tok) > 4096 || $tok =~ /[\x00-\x1f\x7f]/) {
    POSIX::_exit(126);
}

socketpair(my $tok_r, my $tok_w, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or POSIX::_exit(126);
fcntl($tok_w, F_SETFL, O_NONBLOCK) or POSIX::_exit(126);

my $buf = "$tok\n";
my $off = 0;
my $len = length($buf);
while ($off < $len) {
    my $n = syswrite($tok_w, $buf, $len - $off, $off);
    if (!defined($n)) {
        next if $! == POSIX::EINTR;
        POSIX::_exit(126);
    }
    if ($n <= 0) {
        POSIX::_exit(126);
    }
    $off += $n;
}
close($tok_w) or POSIX::_exit(126);

my $rfd = fileno($tok_r);
if (!defined($rfd)) {
    POSIX::_exit(126);
}
if ($rfd == 3) {
    my $flags = fcntl($tok_r, F_GETFD, 0);
    if (!defined($flags)) {
        POSIX::_exit(126);
    }
    fcntl($tok_r, F_SETFD, $flags & ~FD_CLOEXEC) or POSIX::_exit(126);
} else {
    my $d = POSIX::dup2($rfd, 3);
    if (!defined($d) || $d != 3) {
        POSIX::_exit(126);
    }
    close($tok_r);
}

$ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} = '3';
if (!@ARGV) {
    POSIX::_exit(126);
}
{
    no warnings 'exec';
    exec { $ARGV[0] } @ARGV;
}
POSIX::_exit(126);
"#;

const REDACTED_TOKEN: &str = "<redacted>";

/// Token OAuth opaco que viaja por descriptor (ADR-0078 §2, invariante 5). Ni `Debug` ni
/// `Display` imprimen el valor; para pasarlo al proceso hijo se usa [`Self::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthToken(String);

impl OAuthToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Acceso explícito al valor; solo para el entorno del proceso lanzador, nunca para logs.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TOKEN)
    }
}

impl fmt::Display for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TOKEN)
    }
}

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
    /// Token OAuth para entregar por descriptor de archivo (FD 3, ADR-0078). Opaco en `Debug`.
    /// Si es `None`, los lanzadores no alteran el comando respecto del comportamiento previo.
    pub oauth_token: Option<OAuthToken>,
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
        let mut cmd = if let Some(token) = &invocation.oauth_token {
            // Si el programa es una ruta y no existe, devolver el error de lanzamiento antes
            // de envolver con `perl` para conservar `FailureKind::Spawn` (ADR-0078 §2).
            if invocation.program.is_absolute() || invocation.program.components().count() > 1 {
                let candidate = if invocation.program.is_absolute() {
                    invocation.program.to_path_buf()
                } else if let Some(cwd) = invocation.cwd {
                    cwd.join(invocation.program)
                } else {
                    invocation.program.to_path_buf()
                };
                std::fs::metadata(&candidate)?;
            }
            let mut cmd = Command::new(DEFAULT_PERL);
            cmd.env_clear();
            for (k, v) in invocation.env.iter() {
                if k == OAUTH_RELAY_ENV {
                    continue;
                }
                cmd.env(k, v);
            }
            // POSIX `execve` no admite NUL en el entorno (`Command::spawn` fallaría con
            // `InvalidInput`): si el token trae `\0`, pasar cadena vacía para que el trampolín
            // rechace y salga con código 126 sin ejecutar el programa.
            let relay_value = if token.expose().contains('\0') {
                ""
            } else {
                token.expose()
            };
            cmd.env(OAUTH_RELAY_ENV, relay_value);
            cmd.arg("-e");
            cmd.arg(OAUTH_FD_TRAMPOLINE);
            cmd.arg("--");
            cmd.arg(invocation.program);
            cmd.args(&invocation.args);
            cmd
        } else {
            let mut cmd = Command::new(invocation.program);
            cmd.env_clear();
            for (k, v) in invocation.env.iter() {
                cmd.env(k, v);
            }
            cmd.args(&invocation.args);
            cmd
        };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const TEST_TOKEN: &str = "ak-test-fixture-value-0123456789";

    #[test]
    fn invocation_debug_never_prints_oauth_token() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin");
        let tok = OAuthToken::new(TEST_TOKEN);
        let inv = Invocation {
            program: Path::new("/usr/bin/true"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(tok.clone()),
        };
        let dbg_inv = format!("{inv:?}");
        let dbg_inv_pretty = format!("{inv:#?}");
        let dbg_tok = format!("{tok:?}");
        let disp_tok = format!("{tok}");
        for rendered in [&dbg_inv, &dbg_inv_pretty, &dbg_tok, &disp_tok] {
            assert!(
                !rendered.contains(TEST_TOKEN),
                "el valor del token se filtró en: {rendered}"
            );
            assert!(
                rendered.contains(REDACTED_TOKEN),
                "faltó el marcador redactado en: {rendered}"
            );
        }
    }

    #[test]
    fn host_launcher_without_oauth_token_matches_direct_command() {
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin")
            .with("AK_TEST_VAR", "valor-visible");
        let inv = Invocation {
            program: Path::new("/usr/bin/env"),
            args: vec!["--arg1".into(), "val2".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
        };
        let cmd = HostLauncher.command(&inv).unwrap();
        assert_eq!(cmd.get_program(), Path::new("/usr/bin/env"));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["--arg1", "val2"]);
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs,
            vec![
                ("AK_TEST_VAR".into(), Some("valor-visible".into())),
                ("PATH".into(), Some("/usr/bin".into())),
            ]
        );
    }

    #[test]
    fn host_launcher_delivers_oauth_token_on_fd3_up_to_4096_bytes_and_scrubs_env() {
        let reader = r#"
use strict;
use warnings;
die "fd_env=" . ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '') eq '3';
die "relay_present" if exists $ENV{AK_RELAY_OAUTH_TOKEN};
die "claude_oauth_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN};
open(my $fh, '<&=', 3) or die "open_fd3: $!";
local $/;
my $data = <$fh>;
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data;
"#;
        // Incluimos CLAUDE_CODE_OAUTH_TOKEN en `invocation.env` a propósito para comprobar
        // que el trampolín limpia tanto AK_RELAY_OAUTH_TOKEN como CLAUDE_CODE_OAUTH_TOKEN.
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin:/bin")
            .with("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse-del-env");

        for expected in [TEST_TOKEN.to_owned(), "x".repeat(OAUTH_TOKEN_MAX_BYTES)] {
            let inv = Invocation {
                program: Path::new(DEFAULT_PERL),
                args: vec!["-e".into(), reader.into()],
                env: &env,
                cwd: None,
                mounts: &[],
                run_id: None,
                verifier: false,
                tool_job: None,
                oauth_token: Some(OAuthToken::new(expected.clone())),
            };
            let out = HostLauncher
                .command(&inv)
                .unwrap()
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "len={} falló con {:?}: stderr={}",
                expected.len(),
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&out.stdout), expected);
        }

        // Casos inválidos: deben salir con 126 sin ejecutar el programa.
        let tmp = tempfile::tempdir().unwrap();
        let sentinel = tmp.path().join("no-debe-crearse");
        let marker_script = r#"
open(my $f, '>', $ARGV[0]) or die $!;
print $f "ran\n";
close($f);
"#;
        let invalid_cases: Vec<(&str, String)> = vec![
            ("vacío", String::new()),
            ("4097 bytes", "y".repeat(OAUTH_TOKEN_MAX_BYTES + 1)),
            ("salto de línea", "ak-test-con\nsalto".into()),
            ("retorno de carro", "ak-test-con\rretorno".into()),
            ("tabulador", "ak-test-con\ttab".into()),
            ("byte nulo", "ak-test-con\0nulo".into()),
            ("DEL 0x7f", "ak-test-con\x7fdel".into()),
        ];
        for (label, bad_token) in invalid_cases {
            let _ = std::fs::remove_file(&sentinel);
            let inv = Invocation {
                program: Path::new(DEFAULT_PERL),
                args: vec![
                    "-e".into(),
                    marker_script.into(),
                    sentinel.as_os_str().into(),
                ],
                env: &env,
                cwd: None,
                mounts: &[],
                run_id: None,
                verifier: false,
                tool_job: None,
                oauth_token: Some(OAuthToken::new(bad_token)),
            };
            let out = HostLauncher
                .command(&inv)
                .unwrap()
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(126),
                "caso inválido '{label}' debía salir con 126, salió con {:?} (stderr={})",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !sentinel.exists(),
                "caso inválido '{label}' no debía ejecutar el programa"
            );
        }
    }

    #[test]
    fn host_launcher_missing_binary_with_oauth_token_preserves_spawn_error() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let missing = Path::new("/nonexistent/ak-missing-binary-t21b");
        let inv_with_token = Invocation {
            program: missing,
            args: vec!["--version".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
        };
        let err = HostLauncher.command(&inv_with_token).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");

        // Sin token, el fallo al lanzar es también NotFound.
        let inv_without_token = Invocation {
            oauth_token: None,
            ..inv_with_token
        };
        let spawn_err = HostLauncher
            .command(&inv_without_token)
            .unwrap()
            .spawn()
            .unwrap_err();
        assert_eq!(spawn_err.kind(), io::ErrorKind::NotFound, "{spawn_err}");
    }

    #[test]
    fn host_launcher_oauth_token_never_appears_in_child_argv() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let script = r#"
open(my $fh, '<&=', 3) or die "open_fd3: $!";
my $tok = <$fh>;
close($fh);
print "ARGV:" . join('|', $0, @ARGV) . "\n";
print "FD3_OK\n" if defined($tok) && length($tok) > 1;
"#;
        let inv = Invocation {
            program: Path::new(DEFAULT_PERL),
            args: vec![
                "-e".into(),
                script.into(),
                "arg-uno".into(),
                "arg-dos".into(),
            ],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
        };
        let mut cmd = HostLauncher.command(&inv).unwrap();
        let launcher_args: String = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            !launcher_args.contains(TEST_TOKEN),
            "el token apareció en argv del lanzador: {launcher_args}"
        );
        let out = cmd.stdin(Stdio::null()).output().unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("FD3_OK"), "{stdout}");
        assert!(stdout.contains("arg-uno|arg-dos"), "{stdout}");
        assert!(
            !stdout.contains(TEST_TOKEN),
            "el token apareció en argv del proceso hijo: {stdout}"
        );
    }

    #[test]
    fn host_launcher_preserves_stdin_through_trampoline() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let script = r#"
open(my $fh, '<&=', 3) or die "open_fd3: $!";
local $/;
my $tok = <$fh>;
close($fh);
$tok =~ s/\n\z//;
my $in = <STDIN>;
print "TOK=$tok\nIN=$in";
"#;
        let payload = "línea uno de L2\nlínea dos con acentos: áéíóú\n";
        let inv = Invocation {
            program: Path::new(DEFAULT_PERL),
            args: vec!["-e".into(), script.into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
        };
        let mut child = HostLauncher
            .command(&inv)
            .unwrap()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("TOK={TEST_TOKEN}\nIN={payload}")
        );
    }

    #[test]
    fn host_launcher_trampoline_keeps_child_in_own_process_group() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let script = r#"
$| = 1;
my $pid = fork();
die "fork: $!" unless defined $pid;
if ($pid == 0) {
    sleep 60;
    exit 0;
}
print "$pid\n";
sleep 60;
"#;
        let inv = Invocation {
            program: Path::new(DEFAULT_PERL),
            args: vec!["-e".into(), script.into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
        };
        let mut child = HostLauncher
            .command(&inv)
            .unwrap()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let handle = HostLauncher.handle(&inv, &child);
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let grandchild_raw: i32 = line.trim().parse().unwrap();
        let grandchild = Pid::from_raw(grandchild_raw).unwrap();
        assert!(
            rustix::process::test_kill_process(grandchild).is_ok(),
            "el nieto debía estar vivo antes de matar el grupo"
        );

        HostLauncher.kill(&handle);
        let _ = child.wait();

        let deadline = Instant::now() + Duration::from_secs(5);
        while rustix::process::test_kill_process(grandchild).is_ok() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            rustix::process::test_kill_process(grandchild).is_err(),
            "matar el grupo del hijo debió matar también al nieto {grandchild_raw}"
        );
    }
}
