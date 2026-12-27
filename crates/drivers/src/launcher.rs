//! Dónde corre el proceso del agente (E3-S1, ADR-0019). El arnés arma binario, argumentos y
//! entorno; el [`Launcher`] decide cómo se lanza (proceso del host o contenedor), cómo se
//! mata y qué queda al terminar. La implementación con Docker vive en `ak-supervisor`.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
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

/// Variable interna que transporta la clave de la API del failover desde el lanzador hasta el
/// relay o el trampolín Perl (RH-31 / ADR-0078 §7). La CLI de Claude Code no la conoce: falla
/// cerrado si algo omite el relay o el trampolín.
pub const API_KEY_RELAY_ENV: &str = "AK_RELAY_API_KEY";

/// Largo máximo aceptado para el token OAuth entregado por descriptor (ADR-0078 §1).
/// Acotado a 4096 bytes para no bloquear el búfer `AF_UNIX` de macOS (8192 bytes).
pub const OAUTH_TOKEN_MAX_BYTES: usize = 4096;

/// Largo máximo aceptado para la clave de la API entregada por descriptor (RH-31 / ADR-0078 §1).
pub const API_KEY_MAX_BYTES: usize = 4096;

/// Trampolín Perl compartido entre [`HostLauncher`] y las sondas de `DockerLauncher`
/// (ADR-0078 §1–§2, RH-31). Texto fijo sin interpolación: lee [`OAUTH_RELAY_ENV`] o
/// [`API_KEY_RELAY_ENV`] (mutuamente excluyentes), limpia el entorno, valida 1..=4096 bytes sin
/// controles ASCII, escribe el valor en un `socketpair` con `O_NONBLOCK`, deja el extremo de
/// lectura en FD 3 sin `FD_CLOEXEC` (L-1030), fija `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3` o
/// `CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=3` y ejecuta `exec` del programa. Ante cualquier fallo
/// sale con código 126 (falla cerrada).
pub const OAUTH_FD_TRAMPOLINE: &str = r#"use strict;
use warnings;
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC F_SETFL O_NONBLOCK);
use POSIX ();
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);

my $has_oauth = exists $ENV{AK_RELAY_OAUTH_TOKEN};
my $has_api   = exists $ENV{AK_RELAY_API_KEY};
my $oauth_tok = delete $ENV{AK_RELAY_OAUTH_TOKEN};
my $api_key   = delete $ENV{AK_RELAY_API_KEY};
delete $ENV{CLAUDE_CODE_OAUTH_TOKEN};
delete $ENV{ANTHROPIC_API_KEY};
delete $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR};
delete $ENV{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR};

if (($has_oauth && $has_api) || (!$has_oauth && !$has_api)) {
    POSIX::_exit(126);
}

my ($tok, $fd_env) = $has_oauth
    ? ($oauth_tok, 'CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR')
    : ($api_key,   'CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR');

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

$ENV{$fd_env} = '3';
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

/// Token OAuth opaco que viaja por descriptor (ADR-0078 §2, invariante 5). `Debug` nunca
/// imprime el valor y el tipo no implementa `Display` para evitar `to_string()` accidentales;
/// los lanzadores leen el valor listo para el entorno interno mediante [`Self::relay_env_value`].
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthToken(String);

impl OAuthToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Valor listo para la variable interna [`OAUTH_RELAY_ENV`]. POSIX `execve` no admite NUL en
    /// el entorno (`Command::spawn` fallaría con `InvalidInput`): si el token trae `\0`, devuelve
    /// cadena vacía para que el trampolín o el relay rechacen con código 126 sin ejecutar el
    /// programa (ADR-0078 §1/§8).
    pub fn relay_env_value(&self) -> &str {
        if self.0.contains('\0') { "" } else { &self.0 }
    }
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_TOKEN)
    }
}

/// Clave de la API de Anthropic opaca que viaja por descriptor (RH-31 / ADR-0078 §7, invariante 5).
/// `Debug` nunca imprime el valor y el tipo no implementa `Display`; los lanzadores leen el valor
/// listo para el entorno interno mediante [`Self::relay_env_value`].
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Valor listo para la variable interna [`API_KEY_RELAY_ENV`]. Si la clave trae `\0`,
    /// devuelve cadena vacía para que el trampolín o el relay rechacen con código 126 sin
    /// ejecutar el programa (RH-31 / ADR-0078 §1/§8).
    pub fn relay_env_value(&self) -> &str {
        if self.0.contains('\0') { "" } else { &self.0 }
    }
}

impl fmt::Debug for ApiKey {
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

/// Política de red del contenedor en el sandbox (ADR-0076 §4).
/// Sin `Default`: cada lugar que construye un [`Invocation`] decide de forma explícita.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxNetwork {
    /// Sin red (`--network none`) y sin variables de proxy.
    Disabled,
    /// Red configurada para el sandbox (`AK_SANDBOX_NETWORK`) y su proxy (`AK_SANDBOX_PROXY`).
    Sandbox,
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
    /// Mutuamente excluyente con `api_key`. Si ambos son `None`, los lanzadores no alteran el
    /// comando respecto del comportamiento previo.
    pub oauth_token: Option<OAuthToken>,
    /// Clave de la API de Anthropic para entregar por descriptor de archivo (FD 3, RH-31 /
    /// ADR-0078 §7). Opaca en `Debug`. Mutuamente excluyente con `oauth_token`.
    pub api_key: Option<ApiKey>,
    /// Política de red del contenedor (ADR-0076 §4). Sin efecto en modo host.
    pub network: SandboxNetwork,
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

/// Si `program` es una ruta (contiene `/`), verifica antes de envolver con el trampolín que
/// exista, no sea un directorio y tenga al menos un bit de ejecución, conservando el mismo
/// error de lanzamiento (`FailureKind::Spawn`) que el `exec` directo (ADR-0078 §2).
fn check_program_executable(program: &Path, cwd: Option<&Path>) -> io::Result<()> {
    if !program.as_os_str().as_bytes().contains(&b'/') {
        return Ok(());
    }
    let candidate = if program.is_absolute() {
        program.to_path_buf()
    } else if let Some(cwd) = cwd {
        cwd.join(program)
    } else {
        program.to_path_buf()
    };
    let meta = std::fs::metadata(&candidate)?;
    if meta.is_dir() || (meta.permissions().mode() & 0o111 == 0) {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

impl Launcher for HostLauncher {
    fn command(&self, invocation: &Invocation<'_>) -> io::Result<Command> {
        // En modo host no hay contenedor: `invocation.network` no tiene efecto (ADR-0076 §4).
        let _ = invocation.network;
        // Verificadores y herramientas largas nunca reciben credenciales de descriptor ni el
        // trampolín, aunque el campo viniera en `Some` por error (paridad con `DockerLauncher`,
        // ADR-0078 §7, RH-31).
        let allow_fd_secret = !invocation.verifier && invocation.tool_job.is_none();
        let fd_secret = if allow_fd_secret {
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
        let strip_api_key =
            !allow_fd_secret || invocation.run_id.is_none() || invocation.api_key.is_some();
        let mut cmd = if let Some((relay_env, relay_val)) = fd_secret {
            check_program_executable(invocation.program, invocation.cwd)?;
            let mut cmd = Command::new(DEFAULT_PERL);
            cmd.env_clear();
            for (k, v) in invocation.env.iter() {
                if k == OAUTH_RELAY_ENV
                    || k == API_KEY_RELAY_ENV
                    || (strip_api_key && k == crate::anthropic_api::API_KEY_ENV)
                {
                    continue;
                }
                cmd.env(k, v);
            }
            cmd.env(relay_env, relay_val);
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
                if k == OAUTH_RELAY_ENV
                    || k == API_KEY_RELAY_ENV
                    || (strip_api_key && k == crate::anthropic_api::API_KEY_ENV)
                {
                    continue;
                }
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
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let dbg_inv = format!("{inv:?}");
        let dbg_inv_pretty = format!("{inv:#?}");
        let dbg_tok = format!("{tok:?}");
        for rendered in [&dbg_inv, &dbg_inv_pretty, &dbg_tok] {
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
    fn oauth_token_relay_env_value_sanitizes_nul() {
        assert_eq!(OAuthToken::new(TEST_TOKEN).relay_env_value(), TEST_TOKEN);
        assert_eq!(OAuthToken::new("ak-test\0nulo").relay_env_value(), "");
    }

    #[test]
    fn host_launcher_without_oauth_token_matches_direct_command() {
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin")
            .with("AK_TEST_VAR", "valor-visible")
            .with(OAUTH_RELAY_ENV, "ak-test-no-debe-pasar");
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
            api_key: None,
            network: SandboxNetwork::Disabled,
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
    fn host_launcher_verifier_and_long_tool_never_receive_oauth_token_or_trampoline() {
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin")
            .with(OAUTH_RELAY_ENV, "ak-test-inyectado-por-env");
        let verifier_inv = Invocation {
            program: Path::new("/usr/bin/env"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(1))),
            verifier: true,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let tool_inv = Invocation {
            program: Path::new("/usr/bin/env"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(2))),
            verifier: false,
            tool_job: Some(ak_domain::ToolJobId::from_uuid(uuid::Uuid::from_u128(3))),
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };

        for inv in [&verifier_inv, &tool_inv] {
            let cmd = HostLauncher.command(inv).unwrap();
            assert_eq!(cmd.get_program(), Path::new("/usr/bin/env"));
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(args, vec!["--flag"]);
            let envs: Vec<(String, Option<String>)> = cmd
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|v| v.to_string_lossy().into_owned()),
                    )
                })
                .collect();
            assert!(
                !envs.iter().any(|(k, _)| k == OAUTH_RELAY_ENV),
                "la variable interna no debe llegar a verificadores ni herramientas largas: {envs:?}"
            );
            assert!(
                !envs.iter().any(|(_, v)| v.as_deref() == Some(TEST_TOKEN)),
                "el valor del token no debe aparecer en el entorno: {envs:?}"
            );
        }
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
die "fd3_not_socket" unless -S $fh;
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

        // Borde exacto de 4096 bytes en UTF-8 multibyte (2048 caracteres de 2 bytes cada uno):
        // demuestra que el trampolín mide bytes y no caracteres.
        let multibyte_4096 = "é".repeat(OAUTH_TOKEN_MAX_BYTES / 2);
        assert_eq!(multibyte_4096.len(), OAUTH_TOKEN_MAX_BYTES);
        assert_eq!(multibyte_4096.chars().count(), OAUTH_TOKEN_MAX_BYTES / 2);

        for expected in [
            TEST_TOKEN.to_owned(),
            "x".repeat(OAUTH_TOKEN_MAX_BYTES),
            multibyte_4096,
        ] {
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
                api_key: None,
                network: SandboxNetwork::Disabled,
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
        // 4097 bytes con menos de 4097 caracteres (2048 × "é" + "a" = 2049 chars, 4097 bytes).
        let multibyte_4097 = format!("{}a", "é".repeat(OAUTH_TOKEN_MAX_BYTES / 2));
        assert_eq!(multibyte_4097.len(), OAUTH_TOKEN_MAX_BYTES + 1);
        assert_eq!(
            multibyte_4097.chars().count(),
            OAUTH_TOKEN_MAX_BYTES / 2 + 1
        );

        let invalid_cases: Vec<(&str, String)> = vec![
            ("vacío", String::new()),
            ("4097 bytes ASCII", "y".repeat(OAUTH_TOKEN_MAX_BYTES + 1)),
            ("4097 bytes UTF-8 multibyte", multibyte_4097),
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
                api_key: None,
                network: SandboxNetwork::Disabled,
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
            api_key: None,
            network: SandboxNetwork::Disabled,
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
            api_key: None,
            network: SandboxNetwork::Disabled,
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
            api_key: None,
            network: SandboxNetwork::Disabled,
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
            api_key: None,
            network: SandboxNetwork::Disabled,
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

    #[test]
    fn host_launcher_trampoline_handles_occupied_fd3_and_closes_intermediate_fds() {
        let reader = r#"
use strict;
use warnings;
use POSIX ();
die "fd_env=" . ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '') eq '3';
die "relay_present" if exists $ENV{AK_RELAY_OAUTH_TOKEN};
die "claude_oauth_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN};
open(my $fh, '<&=', 3) or die "open_fd3: $!";
die "fd3_not_socket" unless -S $fh;
for my $fd (4..15) {
    if (open(my $leaked, '<&=', $fd)) {
        close($leaked);
        die "leaked_fd=$fd";
    }
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}
local $/;
my $data = <$fh>;
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data;
"#;
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin:/bin")
            .with("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse-del-env");
        let inv = Invocation {
            program: Path::new(DEFAULT_PERL),
            args: vec!["-e".into(), reader.into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let inner = HostLauncher.command(&inv).unwrap();

        // Perl externo: ocupa FD 3 con `/dev/null` sin `FD_CLOEXEC` y hace `exec` del comando
        // armado por `HostLauncher`, forzando que `socketpair` caiga en FD >= 4 y ejecute la
        // rama `POSIX::dup2($rfd, 3)` + `close($tok_r)` del trampolín.
        let occupy_fd3 = r#"
use strict;
use warnings;
use Fcntl qw(F_GETFD F_SETFD FD_CLOEXEC);
use POSIX ();
open(my $occ, '<', '/dev/null') or die "open_devnull: $!";
my $ofd = fileno($occ);
if ($ofd == 3) {
    my $flags = fcntl($occ, F_GETFD, 0);
    die "getfd: $!" unless defined $flags;
    fcntl($occ, F_SETFD, $flags & ~FD_CLOEXEC) or die "setfd: $!";
} else {
    my $d = POSIX::dup2($ofd, 3);
    die "dup2: $!" unless defined($d) && $d == 3;
    close($occ);
}
# Cierra cualquier descriptor ajeno heredado del entorno de ejecución para que el lector
# pueda comprobar con certeza que el trampolín no dejó abiertos los fds del socketpair.
POSIX::close($_) for 4..15;
exec { $ARGV[0] } @ARGV or die "exec: $!";
"#;
        let mut outer = Command::new(DEFAULT_PERL);
        outer.env_clear();
        for (k, v) in inner.get_envs() {
            if let Some(val) = v {
                outer.env(k, val);
            }
        }
        outer.arg("-e").arg(occupy_fd3).arg("--");
        outer.arg(inner.get_program());
        outer.args(inner.get_args());

        let out = outer.stdin(Stdio::null()).output().unwrap();
        assert!(
            out.status.success(),
            "trampolín con FD 3 ocupado falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), TEST_TOKEN);
    }

    #[test]
    fn host_launcher_non_executable_and_directory_preserve_spawn_error() {
        let tmp = tempfile::tempdir().unwrap();
        let no_exec = tmp.path().join("no-exec.sh");
        std::fs::write(&no_exec, "#!/bin/sh\necho ran\n").unwrap();
        std::fs::set_permissions(&no_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

        let dir = tmp.path().join("un-directorio");
        std::fs::create_dir(&dir).unwrap();
        // Ruta con barra al final (`un-directorio/`): tiene un solo componente pero contiene `/`.
        let dir_trailing_slash = PathBuf::from("un-directorio/");

        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let cases: [(&str, &Path, Option<&Path>); 3] = [
            ("archivo sin permiso de ejecución", &no_exec, None),
            ("directorio", &dir, None),
            (
                "directorio relativo con barra final",
                &dir_trailing_slash,
                Some(tmp.path()),
            ),
        ];

        for (label, program, cwd) in cases {
            let inv_with_token = Invocation {
                program,
                args: vec![],
                env: &env,
                cwd,
                mounts: &[],
                run_id: None,
                verifier: false,
                tool_job: None,
                oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
                api_key: None,
                network: SandboxNetwork::Disabled,
            };
            let err_with_token = HostLauncher
                .command(&inv_with_token)
                .expect_err(&format!("{label}: debía fallar antes del trampolín"));

            let inv_without_token = Invocation {
                oauth_token: None,
                ..inv_with_token
            };
            let err_direct = HostLauncher
                .command(&inv_without_token)
                .unwrap()
                .spawn()
                .expect_err(&format!("{label}: el lanzamiento directo debía fallar"));

            assert_eq!(
                err_with_token.kind(),
                io::ErrorKind::PermissionDenied,
                "{label}: {err_with_token}"
            );
            assert_eq!(
                err_with_token.kind(),
                err_direct.kind(),
                "{label}: el error con token debe coincidir con el lanzamiento directo"
            );
        }
    }

    #[test]
    fn host_launcher_relative_program_with_cwd_and_oauth_token() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir(&bin_dir).unwrap();

        let script_path = bin_dir.join("reader.pl");
        let script = format!(
            "#!{DEFAULT_PERL}\n\
use strict;\n\
use warnings;\n\
open(my $fh, '<&=', 3) or die \"open_fd3: $!\";\n\
die \"fd3_not_socket\" unless -S $fh;\n\
local $/;\n\
my $data = <$fh>;\n\
close($fh);\n\
die \"no_newline\" unless defined($data) && $data =~ s/\\n\\z//;\n\
print $data;\n"
        );
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let ok_inv = Invocation {
            program: Path::new("bin/reader.pl"),
            args: vec![],
            env: &env,
            cwd: Some(tmp.path()),
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        let out = HostLauncher
            .command(&ok_inv)
            .unwrap()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ruta relativa con cwd falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), TEST_TOKEN);

        let missing_inv = Invocation {
            program: Path::new("bin/no-existe.pl"),
            ..ok_inv
        };
        let err = HostLauncher.command(&missing_inv).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    }

    const TEST_API_KEY: &str = "sk-ant-api03-test-fixture-value-0123456789";

    #[test]
    fn invocation_debug_never_prints_api_key_and_sanitizes_nul() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin");
        let key = ApiKey::new(TEST_API_KEY);
        let inv = Invocation {
            program: Path::new("/usr/bin/true"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token: None,
            api_key: Some(key.clone()),
            network: SandboxNetwork::Disabled,
        };
        for rendered in [format!("{inv:?}"), format!("{inv:#?}"), format!("{key:?}")] {
            assert!(
                !rendered.contains(TEST_API_KEY),
                "el valor de la clave se filtró en: {rendered}"
            );
            assert!(
                rendered.contains(REDACTED_TOKEN),
                "faltó el marcador redactado en: {rendered}"
            );
        }
        assert_eq!(ApiKey::new(TEST_API_KEY).relay_env_value(), TEST_API_KEY);
        assert_eq!(ApiKey::new("ak-api\0nulo").relay_env_value(), "");
    }

    #[test]
    fn host_launcher_delivers_api_key_on_fd3_up_to_4096_bytes_and_scrubs_env() {
        let reader = r#"
use strict;
use warnings;
die "fd_env=" . ($ENV{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR} // '') eq '3';
die "oauth_fd_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR};
die "relay_present" if exists $ENV{AK_RELAY_API_KEY};
die "anthropic_api_key_present" if exists $ENV{ANTHROPIC_API_KEY};
open(my $fh, '<&=', 3) or die "open_fd3: $!";
die "fd3_not_socket" unless -S $fh;
local $/;
my $data = <$fh>;
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data;
"#;
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin:/bin")
            .with("ANTHROPIC_API_KEY", "ak-test-debe-borrarse-del-env")
            .with("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3");

        let multibyte_4096 = "é".repeat(API_KEY_MAX_BYTES / 2);
        assert_eq!(multibyte_4096.len(), API_KEY_MAX_BYTES);

        for expected in [
            TEST_API_KEY.to_owned(),
            "k".repeat(API_KEY_MAX_BYTES),
            multibyte_4096,
        ] {
            let inv = Invocation {
                program: Path::new(DEFAULT_PERL),
                args: vec!["-e".into(), reader.into()],
                env: &env,
                cwd: None,
                mounts: &[],
                run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(50))),
                verifier: false,
                tool_job: None,
                oauth_token: None,
                api_key: Some(ApiKey::new(expected.clone())),
                network: SandboxNetwork::Sandbox,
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

        let tmp = tempfile::tempdir().unwrap();
        let sentinel = tmp.path().join("no-debe-crearse-api");
        let marker_script = r#"
open(my $f, '>', $ARGV[0]) or die $!;
print $f "ran\n";
close($f);
"#;
        let multibyte_4097 = format!("{}a", "é".repeat(API_KEY_MAX_BYTES / 2));
        let invalid_cases: Vec<(&str, String)> = vec![
            ("vacío", String::new()),
            ("4097 bytes ASCII", "k".repeat(API_KEY_MAX_BYTES + 1)),
            ("4097 bytes UTF-8 multibyte", multibyte_4097),
            ("salto de línea", "ak-api-con\nsalto".into()),
            ("retorno de carro", "ak-api-con\rretorno".into()),
            ("tabulador", "ak-api-con\ttab".into()),
            ("byte nulo", "ak-api-con\0nulo".into()),
            ("DEL 0x7f", "ak-api-con\x7fdel".into()),
        ];
        for (label, bad_key) in invalid_cases {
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
                run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(51))),
                verifier: false,
                tool_job: None,
                oauth_token: None,
                api_key: Some(ApiKey::new(bad_key)),
                network: SandboxNetwork::Sandbox,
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
                "caso inválido '{label}' debía salir con 126, salió con {:?}",
                out.status.code()
            );
            assert!(
                !sentinel.exists(),
                "caso inválido '{label}' no debía ejecutar el programa"
            );
        }
    }

    #[test]
    fn host_launcher_rejects_both_oauth_token_and_api_key_and_trampoline_fails_closed() {
        let env = SandboxEnv::new().with("PATH", "/usr/bin:/bin");
        let both_inv = Invocation {
            program: Path::new(DEFAULT_PERL),
            args: vec!["-e".into(), "print 'ok'".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(52))),
            verifier: false,
            tool_job: None,
            oauth_token: Some(OAuthToken::new(TEST_TOKEN)),
            api_key: Some(ApiKey::new(TEST_API_KEY)),
            network: SandboxNetwork::Sandbox,
        };
        let err = HostLauncher.command(&both_inv).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");

        // Defensa en profundidad: si el trampolín Perl recibe ambas variables, sale 126.
        let out = Command::new(DEFAULT_PERL)
            .arg("-e")
            .arg(OAUTH_FD_TRAMPOLINE)
            .arg("--")
            .arg(DEFAULT_PERL)
            .arg("-e")
            .arg("print 'ran'")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env(OAUTH_RELAY_ENV, TEST_TOKEN)
            .env(API_KEY_RELAY_ENV, TEST_API_KEY)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(126));
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn host_launcher_verifier_long_tool_and_probe_strip_api_key_and_relay_vars() {
        let env = SandboxEnv::new()
            .with("PATH", "/usr/bin")
            .with(API_KEY_RELAY_ENV, "ak-test-inyectado-relay")
            .with("ANTHROPIC_API_KEY", "ak-test-inyectado-env");
        let verifier_inv = Invocation {
            program: Path::new("/usr/bin/env"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(61))),
            verifier: true,
            tool_job: None,
            oauth_token: None,
            api_key: Some(ApiKey::new(TEST_API_KEY)),
            network: SandboxNetwork::Disabled,
        };
        let tool_inv = Invocation {
            program: Path::new("/usr/bin/env"),
            args: vec!["--flag".into()],
            env: &env,
            cwd: None,
            mounts: &[],
            run_id: Some(RunId::from_uuid(uuid::Uuid::from_u128(62))),
            verifier: false,
            tool_job: Some(ak_domain::ToolJobId::from_uuid(uuid::Uuid::from_u128(63))),
            oauth_token: None,
            api_key: Some(ApiKey::new(TEST_API_KEY)),
            network: SandboxNetwork::Disabled,
        };
        let probe_inv = Invocation {
            program: Path::new("/usr/bin/env"),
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
            let cmd = HostLauncher.command(inv).unwrap();
            assert_eq!(cmd.get_program(), Path::new("/usr/bin/env"));
            let envs: Vec<(String, Option<String>)> = cmd
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|v| v.to_string_lossy().into_owned()),
                    )
                })
                .collect();
            for forbidden in [API_KEY_RELAY_ENV, "ANTHROPIC_API_KEY"] {
                assert!(
                    !envs.iter().any(|(k, _)| k == forbidden),
                    "{forbidden} no debe llegar a verificadores, herramientas largas ni sondas: {envs:?}"
                );
            }
            assert!(
                !envs.iter().any(|(_, v)| v.as_deref() == Some(TEST_API_KEY)),
                "el valor de la clave no debe aparecer en el entorno: {envs:?}"
            );
        }
    }
}
