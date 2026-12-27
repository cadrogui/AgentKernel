//! E3-S1 con Docker real y el `claude` FALSO dentro del contenedor (imagen de test
//! `ak-sandbox-test:dev`, `just sandbox-test-image`). Ningún test invoca un modelo.
//! Ignorados por defecto: los corre `just test-sandbox`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ak_domain::{RunId, TenantId};
use ak_drivers::{
    CancelFlag, ExecutionPort, FactoryConfig, FailureKind, Mount, Profile, ProfileFactory, Role,
    RunOutcome, RunRequest, SandboxEnv, SandboxHandle,
};
use ak_supervisor::{
    CLIENT_ENV, CONTAINER_INPUT, CONTAINER_WORKDIR, DockerClient, DockerLauncher, DockerSettings,
    container_name,
};
use tempfile::TempDir;
use uuid::Uuid;

const FAKE: &str = "/opt/fake-claude/fake-claude";
const TOKEN: &str = "sk-ant-oat01-token-de-prueba-0123456789";

fn image() -> String {
    std::env::var("AK_SANDBOX_TEST_IMAGE").unwrap_or_else(|_| "ak-sandbox-test:dev".into())
}

fn client() -> DockerClient {
    let mut env = SandboxEnv::new();
    for name in CLIENT_ENV {
        if let Ok(v) = std::env::var(name) {
            env.set(name, v);
        }
    }
    DockerClient::new("docker", &env)
}

/// Único entre tests en paralelo: en macOS el reloj tiene resolución de microsegundos y dos
/// tests pueden leer el mismo instante (dos contenedores con el mismo nombre).
fn unique() -> u128 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    (nanos << 16) | u128::from(NEXT.fetch_add(1, Ordering::SeqCst) & 0xffff)
}

/// Etiqueta `ak.owner` propia del test: limpia sus contenedores al terminar.
struct Owner(String);

impl Owner {
    fn new() -> Self {
        Self(format!("ak-test-{}", unique()))
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        let c = client();
        for owned in c.owned(&self.0).unwrap_or_default() {
            let _ = c.remove(&owned.name);
        }
    }
}

fn settings(memory: &str, network: &str, proxy: Option<String>) -> DockerSettings {
    DockerSettings {
        image: image(),
        cpus: "1".into(),
        memory: memory.into(),
        pids_limit: 128,
        network: network.into(),
        proxy,
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../drivers/tests/fixtures")
}

fn role(launcher: Arc<DockerLauncher>, auth: &str) -> Role {
    let mut probe_env = SandboxEnv::new().with("FAKE_CLAUDE_AUTH", auth);
    if auth == "oauth_token" {
        probe_env.set("CLAUDE_CODE_OAUTH_TOKEN", TOKEN);
    }
    let factory = ProfileFactory::new(FactoryConfig {
        tenant: TenantId::INTERNAL,
        internal_tenant: TenantId::INTERNAL,
        claude_bin: FAKE.into(),
        launcher,
        probe_env,
        allowed_env: [
            "FAKE_CLAUDE_SCENARIO",
            "FAKE_CLAUDE_RECORD",
            "FAKE_CLAUDE_AUTH",
            "FAKE_CLAUDE_OOM_BYTES",
            "FAKE_EGRESS_HOSTS",
            "CLAUDE_CODE_OAUTH_TOKEN",
        ]
        .map(str::to_owned)
        .to_vec(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap()
}

struct Run {
    request: RunRequest,
    workdir: TempDir,
    spool: TempDir,
    spawned: mpsc::Receiver<SandboxHandle>,
}

impl Run {
    fn record(&self, file: &str) -> String {
        std::fs::read_to_string(self.workdir.path().join(".record").join(file)).unwrap_or_default()
    }

    fn stream(&self) -> String {
        std::fs::read_to_string(self.spool.path().join("stream.jsonl")).unwrap_or_default()
    }

    fn container(&self) -> String {
        match self.spawned.try_recv().unwrap() {
            SandboxHandle::Container { name, .. } => name,
            other => panic!("se esperaba un contenedor: {other:?}"),
        }
    }
}

fn run(scenario: &str, extra: &[(&str, &str)], timeout: Duration) -> Run {
    let workdir = tempfile::tempdir().unwrap();
    let spool = tempfile::tempdir().unwrap();
    let input = spool.path().join("input");
    std::fs::create_dir(&input).unwrap();
    std::fs::write(input.join("l0_l1.txt"), "L0 de prueba\n").unwrap();
    std::fs::write(input.join("settings.json"), "{}\n").unwrap();
    let mut env = SandboxEnv::new()
        .with("FAKE_CLAUDE_SCENARIO", scenario)
        .with("FAKE_CLAUDE_RECORD", format!("{CONTAINER_WORKDIR}/.record"))
        .with("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
        .with("DATABASE_URL", "postgres://worker:secreto@db/ak");
    for (k, v) in extra {
        env.set(*k, *v);
    }
    let (tx, rx) = mpsc::channel();
    let request = RunRequest {
        run_id: RunId::from_uuid(Uuid::from_u128(unique())),
        cwd: CONTAINER_WORKDIR.into(),
        system_prompt_file: Path::new(CONTAINER_INPUT).join("l0_l1.txt"),
        append_system_prompt_file: None,
        settings_file: Path::new(CONTAINER_INPUT).join("settings.json"),
        mcp_config: None,
        tools: vec!["Bash".into(), "Read".into()],
        deferred_tools: Vec::new(),
        pep: None,
        rtk_hook: None,
        task: "Actualizar el título del README".into(),
        resume_session: None,
        env,
        timeout,
        cancel: CancelFlag::new(),
        spool_dir: Some(spool.path().to_path_buf()),
        trace_limits: ak_drivers::TraceLimits::default(),
        mounts: vec![
            Mount {
                host: workdir.path().to_path_buf(),
                target: CONTAINER_WORKDIR.into(),
                read_only: false,
            },
            Mount {
                host: input,
                target: CONTAINER_INPUT.into(),
                read_only: true,
            },
        ],
        on_spawn: Some(tx),
        on_turn: None,
        on_checkpoint: None,
        checkpoint_interval: ak_drivers::CHECKPOINT_MIN_INTERVAL,
        credentials: ak_drivers::SandboxEnv::new(),
        git_identity: None,
    };
    Run {
        request,
        workdir,
        spool,
        spawned: rx,
    }
}

fn launcher(owner: &Owner, s: DockerSettings) -> Arc<DockerLauncher> {
    let launcher = DockerLauncher::new(client(), s, owner.0.clone());
    launcher.check().unwrap();
    Arc::new(launcher)
}

fn first(role: &Role) -> &Profile {
    &role.profiles[0]
}

#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn runs_in_its_own_container_as_agent_and_leaves_nothing_behind() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("256m", "none", None)),
        "oauth_token",
    );
    role.health_check().unwrap();
    let r = run("success", &[], Duration::from_secs(60));

    let result = first(&role).run(&r.request);

    assert_eq!(result.outcome, RunOutcome::Completed);
    let total = result.usage.turn_total();
    assert_eq!((total.input, total.output), (58, 285));
    // Usuario no root, cwd montado y HOME de la imagen (nada del worker).
    assert_eq!(r.record("uid").trim(), "10001");
    assert_eq!(r.record("cwd").trim(), CONTAINER_WORKDIR);
    assert_eq!(r.record("home").trim(), "/home/agent");
    let keys = r.record("env_keys");
    for absent in [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
        "DATABASE_URL",
    ] {
        assert!(!keys.lines().any(|k| k == absent), "{absent} en {keys}");
    }
    assert_eq!(r.record("oauth_fd").trim(), "received socket");
    // El prompt llega por el montaje de solo lectura, nunca la ruta del host.
    let argv = r.record("argv");
    assert!(argv.contains("/ak/l0_l1.txt"), "{argv}");
    assert!(!argv.contains(TOKEN));
    // El contenedor se eliminó, y la sonda de login también (--rm).
    let name = r.container();
    assert_eq!(name, container_name(r.request.run_id));
    assert!(!client().exists(&name).unwrap());
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn oom_ends_failed_with_reason_oom_and_removes_the_container() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("64m", "none", None)),
        "oauth_token",
    );
    let r = run(
        "oom",
        &[("FAKE_CLAUDE_OOM_BYTES", "268435456")],
        Duration::from_secs(60),
    );

    let result = first(&role).run(&r.request);

    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::OutOfMemory { .. })
        ),
        "{:?}",
        result.outcome
    );
    assert_eq!(result.terminal_state().1, "oom");
    // El uso medido antes del OOM se conserva (invariante 3).
    assert!(result.usage.turn_total().input > 0);
    assert!(!client().exists(&r.container()).unwrap());
}

#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn timeout_kills_the_container() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("256m", "none", None)),
        "oauth_token",
    );
    // Mide el arranque real de un contenedor en esta corrida para fijar un tope holgado que
    // garantice que `hang` emite uso antes de vencer, sin depender de cuánto tarde `docker run`,
    // y siempre muy por debajo de los 60 s que duerme `hang`.
    let probe = run("success", &[], Duration::from_secs(60));
    let probe_started = Instant::now();
    let probe_result = first(&role).run(&probe.request);
    assert_eq!(probe_result.outcome, RunOutcome::Completed);
    let startup = probe_started.elapsed();
    let timeout = (startup * 3).clamp(Duration::from_secs(10), Duration::from_secs(25));

    let r = run("hang", &[], timeout);
    let started = Instant::now();

    let result = first(&role).run(&r.request);

    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Timeout { .. })
        ),
        "{:?}",
        result.outcome
    );
    // Cota superior contra el tope elegido (máx. 45 s < 60 s de `hang`): falla si no mata el
    // contenedor al vencer.
    assert!(
        started.elapsed() < timeout + Duration::from_secs(20),
        "tardó {:?} con timeout={timeout:?} (arranque medido={startup:?})",
        started.elapsed()
    );
    assert!(result.usage.turn_total().input > 0);
    assert!(!client().exists(&r.container()).unwrap());
}

#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn without_network_the_attempt_fails_and_stays_in_the_trace() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("256m", "none", None)),
        "oauth_token",
    );
    let r = run("egress", &[], Duration::from_secs(60));

    let result = first(&role).run(&r.request);

    assert_eq!(result.outcome, RunOutcome::Completed);
    let egress = r.record("egress");
    assert!(egress.contains("directo 1.1.1.1"), "{egress}");
    assert!(!egress.contains("abierto"), "{egress}");
    assert!(egress.contains("unreachable"), "{egress}");
    // El intento queda en el stream redactado de la corrida (la traza, fuera del sandbox).
    assert!(r.stream().contains("directo 1.1.1.1"), "{}", r.stream());
}

/// Red interna sin gateway + proxy con lista blanca (`scripts/sandbox-net.sh`).
struct Net(String);

impl Net {
    fn up() -> Self {
        let name = format!("ak-test-net-{}", unique());
        let status = std::process::Command::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/sandbox-net.sh"),
        )
        .args(["up", &name])
        .status()
        .unwrap();
        assert!(status.success(), "sandbox-net.sh up {name}");
        Self(name)
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = std::process::Command::new(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/sandbox-net.sh"),
        )
        .args(["down", &self.0])
        .status();
    }
}

#[test]
#[ignore = "requiere Docker, ak-sandbox-test:dev y ak-egress:dev (just test-sandbox)"]
fn egress_only_through_the_allowlisted_proxy() {
    let owner = Owner::new();
    let net = Net::up();
    let proxy = format!("http://{}-egress:3128", net.0);
    let role = role(
        launcher(&owner, settings("256m", &net.0, Some(proxy))),
        "oauth_token",
    );
    let r = run(
        "egress",
        &[("FAKE_EGRESS_HOSTS", "example.com api.anthropic.com")],
        Duration::from_secs(60),
    );

    let result = first(&role).run(&r.request);

    assert_eq!(result.outcome, RunOutcome::Completed);
    let egress = r.record("egress");
    // Sin proxy no hay ruta; por el proxy, solo la lista blanca.
    assert!(!egress.contains("abierto"), "{egress}");
    assert!(
        egress.contains("proxy example.com: HTTP/1.1 403"),
        "{egress}"
    );
    let allowed = egress
        .lines()
        .find(|l| l.starts_with("proxy api.anthropic.com"))
        .unwrap();
    // Solo CONNECT (TLS sin abrir): nunca se habla con el modelo. Sin Internet el proxy no
    // conecta, pero tampoco lo rechaza por filtro.
    assert!(!allowed.contains("403"), "{egress}");
    assert!(r.stream().contains("proxy example.com"), "{}", r.stream());
    drop(net);
}

/// Red interna sin proxy, para conectar contenedores a mano.
struct BareNet(String);

impl Drop for BareNet {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["network", "rm", &self.0])
            .output();
    }
}

fn sleeper(net: &str, name: &str, owner: &str) {
    let out = std::process::Command::new("docker")
        .args(["run", "-d", "--name", name, "--network", net])
        .args([
            "--label",
            &format!("ak.owner={owner}"),
            &image(),
            "sleep",
            "300",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// E3-S6 (ADR-0034 §8): con un contenedor ajeno en la red del sandbox el worker no arranca y el
/// error lo nombra; el proxy y los `ak-run-*`/`ak-verify-*` propios no cuentan.
#[test]
#[ignore = "requiere Docker y ak-sandbox-test:dev (just test-sandbox)"]
fn a_foreign_container_on_the_sandbox_network_stops_the_worker() {
    let me = Owner::new();
    let other = Owner::new();
    let net = BareNet(format!("ak-test-net-{}", unique()));
    let created = std::process::Command::new("docker")
        .args(["network", "create", "--internal", &net.0])
        .output()
        .unwrap();
    assert!(created.status.success());
    let proxy = format!("ak-test-proxy-{}", unique());
    sleeper(&net.0, &proxy, &other.0);
    sleeper(
        &net.0,
        &format!("ak-run-{}", Uuid::from_u128(unique())),
        &me.0,
    );
    // El verificador que dejó un worker caído (E8-S1) es propio: lo elimina `recover`, que
    // corre después de esta verificación.
    sleeper(
        &net.0,
        &format!("ak-verify-{}", Uuid::from_u128(unique())),
        &me.0,
    );
    let launcher = DockerLauncher::new(
        client(),
        settings("256m", &net.0, Some(format!("http://{proxy}:3128"))),
        me.0.clone(),
    );
    launcher.check().unwrap();

    let foreign = format!("ak-test-postgres-{}", unique());
    sleeper(&net.0, &foreign, &other.0);
    let mimic = format!("ak-run-{}", Uuid::from_u128(unique()));
    sleeper(&net.0, &mimic, &other.0);
    let mimic_verify = format!("ak-verify-{}", Uuid::from_u128(unique()));
    sleeper(&net.0, &mimic_verify, &other.0);
    // Detenido (con `--restart` entraría a la red después de la verificación): también cuenta.
    let stopped = format!("ak-test-stopped-{}", unique());
    let out = std::process::Command::new("docker")
        .args(["create", "--name", &stopped, "--network", &net.0])
        .args([
            "--label",
            &format!("ak.owner={}", other.0),
            &image(),
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = launcher.check().unwrap_err().to_string();
    assert!(err.contains(&foreign), "{err}");
    assert!(err.contains(&stopped), "{err}");
    assert!(
        err.contains(&mimic),
        "un ak-run-* de otro dueño también es ajeno: {err}"
    );
    assert!(err.contains(&mimic_verify), "{err}");
    assert!(!err.contains(&proxy), "{err}");
    // Los contenedores se borran antes que la red (orden de los Drop: al revés de la creación).
    drop(other);
    drop(me);
}

#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_probe_delivers_oauth_token_on_fd3_and_scrubs_relay_var() {
    use ak_drivers::{Invocation, Launcher, OAuthToken, SandboxNetwork};
    use std::process::Stdio;

    let owner = Owner::new();
    let l = launcher(&owner, settings("256m", "none", None));
    let token = "ak-test-docker-probe-fd3-0123456789";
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
    let env = SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse");
    let inv = Invocation {
        program: Path::new("/usr/bin/perl"),
        args: vec!["-e".into(), reader.into()],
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
    let out = l
        .command(&inv)
        .unwrap()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sonda Docker falló con {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), token);

    // Control negativo: token inválido con carácter de control sale con 126.
    let bad_inv = Invocation {
        oauth_token: Some(OAuthToken::new("ak-test-con\nsalto")),
        ..inv
    };
    let bad_out = l
        .command(&bad_inv)
        .unwrap()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        bad_out.status.code(),
        Some(126),
        "token inválido debía salir 126, salió {:?}",
        bad_out.status.code()
    );
}

#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_run_relay_delivers_oauth_token_on_fd3_and_blocks_proc_1_environ() {
    use ak_drivers::{Invocation, Launcher, OAuthToken, SandboxNetwork};
    use std::process::Stdio;

    let owner = Owner::new();
    let l = launcher(&owner, settings("256m", "none", None));
    let token = "ak-test-docker-relay-fd3-0123456789";
    let reader = r#"
use strict;
use warnings;
use POSIX ();
die "running_as_root:$>/$<" if $> == 0 || $< == 0;
die "expected_agent_uid:$>/$<" unless $> == 10001 && $< == 10001;
die "fd_env=" . ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '<undef>')
    unless ($ENV{CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR} // '') eq '3';
die "relay_present" if exists $ENV{AK_RELAY_OAUTH_TOKEN};
die "claude_oauth_present" if exists $ENV{CLAUDE_CODE_OAUTH_TOKEN};
for my $fd (4..31) {
    if (open(my $leaked, '<&=', $fd)) {
        close($leaked);
        die "leaked_fd=$fd";
    }
    die "unexpected_errno_fd_$fd=$!" unless $! == POSIX::EBADF;
}
if (open(my $p1, '<', '/proc/1/environ')) {
    close($p1);
    die "proc_1_environ_readable";
}
die "proc_1_environ_errno=$!" unless $! == POSIX::EACCES;
open(my $fh, '<&=', 3) or die "open_fd3: $!";
die "fd3_not_socket" unless -S $fh;
local $SIG{ALRM} = sub { die "eof_timeout_write_end_open\n" };
alarm(2);
local $/;
my $data = <$fh>;
alarm(0);
close($fh);
die "no_newline" unless defined($data) && $data =~ s/\n\z//;
print $data . "\n";
"#;
    let env = SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", "ak-test-debe-borrarse");
    let run_id = RunId::from_uuid(Uuid::from_u128(unique()));
    let inv = Invocation {
        program: Path::new("/usr/bin/perl"),
        args: vec!["-e".into(), reader.into()],
        env: &env,
        cwd: None,
        mounts: &[],
        run_id: Some(run_id),
        verifier: false,
        tool_job: None,
        oauth_token: Some(OAuthToken::new(token)),
        api_key: None,
        network: SandboxNetwork::Sandbox,
    };
    let child = l
        .command(&inv)
        .unwrap()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let handle = l.handle(&inv, &child);
    let out = child.wait_with_output().unwrap();
    l.finish(&handle);
    assert!(
        out.status.success(),
        "corrida Docker con relay falló con {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first_line = stdout.lines().next().unwrap_or("");
    assert_eq!(first_line, token, "stdout={stdout}");
    assert!(
        !client().exists(&container_name(run_id)).unwrap(),
        "el contenedor de la corrida debía eliminarse"
    );

    // Control negativo: token inválido sale con 126 sin ejecutar el lector ni emitir stdout.
    let workdir = tempfile::tempdir().unwrap();
    let sentinel_host = workdir.path().join("no-debe-crearse");
    let marker = r#"
open(my $f, '>', $ARGV[0]) or die $!;
print $f "ran\n";
close($f);
"#;
    let bad_run_id = RunId::from_uuid(Uuid::from_u128(unique()));
    let mounts = [Mount {
        host: workdir.path().to_path_buf(),
        target: CONTAINER_WORKDIR.into(),
        read_only: false,
    }];
    let bad_inv = Invocation {
        program: Path::new("/usr/bin/perl"),
        args: vec![
            "-e".into(),
            marker.into(),
            format!("{CONTAINER_WORKDIR}/no-debe-crearse").into(),
        ],
        env: &env,
        cwd: Some(Path::new(CONTAINER_WORKDIR)),
        mounts: &mounts,
        run_id: Some(bad_run_id),
        verifier: false,
        tool_job: None,
        oauth_token: Some(OAuthToken::new("ak-test-con\nsalto")),
        api_key: None,
        network: SandboxNetwork::Sandbox,
    };
    let bad_child = l
        .command(&bad_inv)
        .unwrap()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bad_handle = l.handle(&bad_inv, &bad_child);
    let bad_out = bad_child.wait_with_output().unwrap();
    l.finish(&bad_handle);
    assert_eq!(
        bad_out.status.code(),
        Some(126),
        "token inválido en corrida Docker debía salir 126, salió {:?} (stderr={})",
        bad_out.status.code(),
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert!(
        !sentinel_host.exists(),
        "con token inválido el programa no debía ejecutarse"
    );
    assert!(
        bad_out.stdout.is_empty(),
        "con token inválido stdout debía quedar vacío: {}",
        String::from_utf8_lossy(&bad_out.stdout)
    );
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

/// ADR-0078 (T-21d): corrida completa con `ClaudeCodeCli` + `SubscriptionAdapter` + `DockerLauncher`:
/// FD 3 recibido como socket, subproceso hijo (`env; printenv; set; export -p` y
/// `/proc/self/environ`) limpio, `/proc/1/environ` → `EACCES`, `open(/proc/<cli>/fd/3)` →
/// `ENOENT`/`ENXIO`, `CapEff == 0`.
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_sandbox_oauth_token_absent_from_agent_env_and_proc_environ() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("256m", "none", None)),
        "oauth_token",
    );
    let r = run("oauth_tool_env", &[], Duration::from_secs(60));

    let result = first(&role).run(&r.request);
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    assert_eq!(r.record("oauth_fd").trim(), "received socket");

    let env_keys = r.record("env_keys");
    let tool_env = r.record("tool_env");
    let proc_checks = r.record("proc_checks");
    let stream = r.stream();
    assert!(tool_env.contains("PATH="), "tool_env vacío: {tool_env}");

    for forbidden in [
        TOKEN,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(!env_keys.contains(forbidden), "{forbidden} en env_keys");
        assert!(!tool_env.contains(forbidden), "{forbidden} en tool_env");
        assert!(
            !proc_checks.contains(forbidden),
            "{forbidden} en /proc/self/environ"
        );
        assert!(!stream.contains(forbidden), "{forbidden} en stream.jsonl");
    }

    assert!(
        proc_checks.contains("PROC_1_ENVIRON=EACCES"),
        "esperaba PROC_1_ENVIRON=EACCES: {proc_checks}"
    );
    assert!(
        proc_checks.contains("PARENT_FD3=ENOENT")
            || proc_checks.contains("PARENT_FD3=ENXIO")
            || proc_checks.contains("PARENT_FD3=EACCES"),
        "FD 3 del padre no debía poderse abrir: {proc_checks}"
    );
    assert!(
        proc_checks.contains("CAP_EFF=0000000000000000"),
        "CapEff debía ser 0: {proc_checks}"
    );
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

/// ADR-0078 (T-21d): un token OAuth inválido en corrida Docker falla cerrado con salida `126`
/// sin ejecutar `fake-claude` y limpia el contenedor.
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_sandbox_oauth_token_invalid_fails_closed_exit_126() {
    let owner = Owner::new();
    let role = role(
        launcher(&owner, settings("256m", "none", None)),
        "oauth_token",
    );
    let oversized = "x".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1);
    for (label, bad) in [
        ("4097 bytes", oversized.as_str()),
        ("control ASCII", "ak-test-con\nsalto-0123456789"),
    ] {
        let r = run(
            "success",
            &[("CLAUDE_CODE_OAUTH_TOKEN", bad)],
            Duration::from_secs(60),
        );
        let result = first(&role).run(&r.request);
        assert!(
            matches!(
                result.outcome,
                RunOutcome::Failed(FailureKind::MissingResult {
                    exit_code: Some(126),
                    ..
                })
            ),
            "{label}: se esperaba MissingResult(126), llegó {:?}",
            result.outcome
        );
        assert!(
            r.record("env_keys").is_empty(),
            "{label}: fake-claude no debía haberse ejecutado"
        );
        assert!(client().owned(&owner.0).unwrap().is_empty());
    }
}

/// ADR-0078 (T-21d): la sonda `health_check` en Docker entrega el token por FD 3 y falla cerrado
/// si falta.
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_sandbox_auth_status_probe_works_via_fd() {
    let owner = Owner::new();
    let l = launcher(&owner, settings("256m", "none", None));

    // Camino feliz: con token en `probe_env`, la sonda autentica por FD 3.
    let ok_role = role(Arc::clone(&l), "oauth_token");
    ok_role.health_check().unwrap();

    // Control negativo: `FAKE_CLAUDE_AUTH=oauth_token` sin token en `probe_env` falla cerrado.
    let bad_factory = ProfileFactory::new(FactoryConfig {
        tenant: TenantId::INTERNAL,
        internal_tenant: TenantId::INTERNAL,
        claude_bin: FAKE.into(),
        launcher: l,
        probe_env: SandboxEnv::new().with("FAKE_CLAUDE_AUTH", "oauth_token"),
        allowed_env: vec!["FAKE_CLAUDE_AUTH".into()],
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let bad_role = bad_factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    let err = bad_role.health_check().unwrap_err();
    assert!(
        matches!(err, ak_drivers::HealthError::NotLoggedIn { .. }),
        "se esperaba NotLoggedIn, llegó {err:?}"
    );
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

/// ADR-0078 (T-21e): `DockerLauncher::check_cli_non_dumpable` aprueba el binario real `0711`
/// (`/usr/local/bin/claude`) e informa permisos + `/proc` abiertos para el `claude` falso legible.
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_launcher_check_enforces_non_dumpable_cli_in_prod_and_warns_in_dev() {
    use ak_supervisor::{CliNonDumpableIssue, CliNonDumpableStatus};

    let owner = Owner::new();
    let l = launcher(&owner, settings("256m", "none", None));

    // Binario real de la imagen (0711 root:root): pasa las tres condiciones sin correr sesión.
    let real_status = l
        .check_cli_non_dumpable(Path::new("/usr/local/bin/claude"))
        .unwrap();
    assert_eq!(real_status, CliNonDumpableStatus::Protected);

    // Binario falso legible (script 0755): informa permisos y prueba negativa abierta.
    let fake_status = l.check_cli_non_dumpable(Path::new(FAKE)).unwrap();
    let CliNonDumpableStatus::Unprotected(issues) = fake_status else {
        panic!("se esperaba Unprotected para {FAKE}, llegó {fake_status:?}");
    };
    assert!(
        issues
            .iter()
            .any(|i| matches!(i, CliNonDumpableIssue::BinaryPermissions { .. })),
        "debía informar BinaryPermissions: {issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|i| matches!(i, CliNonDumpableIssue::ProcReadable { .. })),
        "debía informar ProcReadable: {issues:?}"
    );
    assert!(
        !issues
            .iter()
            .any(|i| matches!(i, CliNonDumpableIssue::SuidDumpable { .. })),
        "fs.suid_dumpable debía ser 0: {issues:?}"
    );
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

fn seccomp_probe_fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

const SECCOMP_PROBE_CMD: &str =
    "cc -O2 -Wall -Wextra -Werror /ak/seccomp_probe.c -o /tmp/seccomp_probe && /tmp/seccomp_probe";

struct SeccompProbeOutput {
    uid_line: String,
    seccomp_mode: String,
    ptrace: String,
    process_vm_readv: String,
    process_vm_writev: String,
    pidfd_getfd: String,
}

fn parse_seccomp_probe_output(stdout: &str) -> SeccompProbeOutput {
    let find = |prefix: &str| {
        stdout
            .lines()
            .find(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("falta línea '{prefix}' en salida de sonda:\n{stdout}"))
            .to_owned()
    };
    SeccompProbeOutput {
        uid_line: find("uid="),
        seccomp_mode: find("seccomp_mode="),
        ptrace: find("ptrace "),
        process_vm_readv: find("process_vm_readv "),
        process_vm_writev: find("process_vm_writev "),
        pidfd_getfd: find("pidfd_getfd "),
    }
}

fn run_seccomp_probe_with_launcher(
    l: &DockerLauncher,
    run_id: Option<RunId>,
    verifier: bool,
    tool_job: Option<ak_domain::ToolJobId>,
) -> String {
    use ak_drivers::{Invocation, Launcher, SandboxNetwork};
    use std::process::Stdio;

    let env = SandboxEnv::new();
    let mounts = [Mount {
        host: seccomp_probe_fixture_dir(),
        target: CONTAINER_INPUT.into(),
        read_only: true,
    }];
    let network = if run_id.is_some() && !verifier && tool_job.is_none() {
        SandboxNetwork::Sandbox
    } else {
        SandboxNetwork::Disabled
    };
    let inv = Invocation {
        program: Path::new("/bin/sh"),
        args: vec!["-c".into(), SECCOMP_PROBE_CMD.into()],
        env: &env,
        cwd: None,
        mounts: &mounts,
        run_id,
        verifier,
        tool_job,
        oauth_token: None,
        api_key: None,
        network,
    };
    let child = l
        .command(&inv)
        .unwrap()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let handle = l.handle(&inv, &child);
    let out = child.wait_with_output().unwrap();
    l.finish(&handle);
    assert!(
        out.status.success(),
        "sonda seccomp falló con {:?}: stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// RH-10 (T-23, ADR-0029, ADR-0078 §3): el perfil `infra/sandbox/seccomp.json` aplicado por
/// `DockerLauncher` niega con `EPERM` (`errno=1`) `ptrace`, `process_vm_readv`,
/// `process_vm_writev` y `pidfd_getfd` y activa `Seccomp: 2` en las cuatro formas de lanzar
/// (corrida del agente bajo relay, verificador, herramienta larga y sonda).
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_seccomp_profile_denies_ptrace_vm_io_and_pidfd_getfd_across_launch_modes() {
    let owner = Owner::new();
    let l = launcher(&owner, settings("256m", "none", None));

    let modes: [(&str, Option<RunId>, bool, Option<ak_domain::ToolJobId>); 4] = [
        (
            "corrida del agente",
            Some(RunId::from_uuid(Uuid::from_u128(unique()))),
            false,
            None,
        ),
        (
            "verificador",
            Some(RunId::from_uuid(Uuid::from_u128(unique()))),
            true,
            None,
        ),
        (
            "herramienta larga",
            Some(RunId::from_uuid(Uuid::from_u128(unique()))),
            false,
            Some(ak_domain::ToolJobId::from_uuid(Uuid::from_u128(unique()))),
        ),
        ("sonda", None, false, None),
    ];

    for (label, run_id, verifier, tool_job) in modes {
        let stdout = run_seccomp_probe_with_launcher(&l, run_id, verifier, tool_job);
        let parsed = parse_seccomp_probe_output(&stdout);
        assert_eq!(parsed.uid_line, "uid=10001 euid=10001", "{label}: {stdout}");
        assert_eq!(parsed.seccomp_mode, "seccomp_mode=2", "{label}: {stdout}");
        assert_eq!(
            parsed.ptrace, "ptrace ret=-1 errno=1 (EPERM)",
            "{label}: {stdout}"
        );
        assert_eq!(
            parsed.process_vm_readv, "process_vm_readv ret=-1 errno=1 (EPERM) match=0",
            "{label}: {stdout}"
        );
        assert_eq!(
            parsed.process_vm_writev, "process_vm_writev ret=-1 errno=1 (EPERM) match=0",
            "{label}: {stdout}"
        );
        assert_eq!(
            parsed.pidfd_getfd, "pidfd_getfd ret=-1 errno=1 (EPERM)",
            "{label}: {stdout}"
        );
    }
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

/// Control positivo de RH-10 (L-1031): el mismo programa en la misma imagen como `agent`, sin
/// nuestro perfil seccomp:
/// - Con el perfil por defecto de Docker (`seccomp_mode=2`): `ptrace`, `process_vm_readv` y
///   `process_vm_writev` tienen éxito (`errno=0`), demostrando que nuestro perfil es el que las
///   niega. `pidfd_getfd` ya devuelve `EPERM` bajo el perfil por defecto de Docker sin
///   `CAP_SYS_PTRACE` (ningún uso sin esa capacidad distingue ambos perfiles).
/// - Con `seccomp=unconfined` (`seccomp_mode=0`): las cuatro llamadas (incluida `pidfd_getfd`)
///   tienen éxito (`errno=0`), demostrando que el uso de `pidfd_getfd` es válido en este kernel
///   y que la denegación proviene de seccomp.
#[test]
#[ignore = "requiere Docker y la imagen ak-sandbox-test (just test-sandbox)"]
fn docker_seccomp_positive_control_allows_syscalls_without_custom_profile() {
    let owner = Owner::new();
    let mount = format!(
        "type=bind,source={},target={CONTAINER_INPUT},readonly",
        seccomp_probe_fixture_dir().display()
    );
    let run_manual = |extra_args: &[&str]| -> String {
        let out = std::process::Command::new("docker")
            .args([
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
                "--network",
                "none",
                "--label",
                &format!("ak.owner={}", owner.0),
                "--mount",
                &mount,
            ])
            .args(extra_args)
            .args([&image(), "/bin/sh", "-c", SECCOMP_PROBE_CMD])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "control positivo ({extra_args:?}) falló con {:?}: stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // 1. Perfil por defecto de Docker: ptrace, process_vm_readv y process_vm_writev funcionan.
    let default_out = run_manual(&[]);
    let default_parsed = parse_seccomp_probe_output(&default_out);
    assert_eq!(default_parsed.uid_line, "uid=10001 euid=10001");
    assert_eq!(default_parsed.seccomp_mode, "seccomp_mode=2");
    assert_eq!(default_parsed.ptrace, "ptrace ret=0 errno=0 (OK)");
    assert_eq!(
        default_parsed.process_vm_readv,
        "process_vm_readv ret=8 errno=0 (OK) match=1"
    );
    assert_eq!(
        default_parsed.process_vm_writev,
        "process_vm_writev ret=8 errno=0 (OK) match=1"
    );
    // El perfil por defecto de Docker ya niega `pidfd_getfd` con EPERM sin CAP_SYS_PTRACE.
    assert_eq!(
        default_parsed.pidfd_getfd,
        "pidfd_getfd ret=-1 errno=1 (EPERM)"
    );

    // 2. Sin filtro seccomp: confirma que el uso de `pidfd_getfd` es válido en este kernel como
    //    `agent` sin capacidades y que solo seccomp la niega.
    let unconfined_out = run_manual(&["--security-opt", "seccomp=unconfined"]);
    let unconfined_parsed = parse_seccomp_probe_output(&unconfined_out);
    assert_eq!(unconfined_parsed.uid_line, "uid=10001 euid=10001");
    assert_eq!(unconfined_parsed.seccomp_mode, "seccomp_mode=0");
    assert_eq!(unconfined_parsed.ptrace, "ptrace ret=0 errno=0 (OK)");
    assert_eq!(
        unconfined_parsed.process_vm_readv,
        "process_vm_readv ret=8 errno=0 (OK) match=1"
    );
    assert_eq!(
        unconfined_parsed.process_vm_writev,
        "process_vm_writev ret=8 errno=0 (OK) match=1"
    );
    assert!(
        unconfined_parsed.pidfd_getfd.ends_with("errno=0 (OK)")
            && !unconfined_parsed.pidfd_getfd.contains("ret=-1"),
        "pidfd_getfd debía tener éxito con seccomp=unconfined: {unconfined_out}"
    );
    assert!(client().owned(&owner.0).unwrap().is_empty());
}

/// T-22c-2a: conformidad del lexer de shell contra `bash` 5 real dentro de la imagen de test
/// (`--rm --network none`), cubriendo las formas que `bash` 3.2 de macOS no soporta (`\u`/`\U`,
/// `|&`, `&>>`, `{nombre}>`, `;;&`, `;&`). Solo comandos inofensivos (`p1`, `p2`, `echo`, `true`).
#[test]
#[ignore = "requiere Docker y la imagen de test (just test-sandbox)"]
fn shell_lexer_conformance_matches_bash_5_in_sandbox() {
    let img = image();
    let ver_out = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            &img,
            "bash",
            "-c",
            "printf '%s' \"$BASH_VERSION\"",
        ])
        .output()
        .expect("falló al ejecutar docker");
    assert!(
        ver_out.status.success(),
        "docker bash --version falló: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let bash_ver = String::from_utf8_lossy(&ver_out.stdout);
    assert!(
        bash_ver.starts_with('5'),
        "se esperaba bash 5 en la imagen {img}, salió {bash_ver:?}"
    );

    // (script, desviación deliberada)
    let cases: &[(&str, Option<&str>)] = &[
        ("2>/dev/null p1>out -a", None),
        ("</dev/null p1 -a >out 2>&1", None),
        ("p1 &>>out -a", None),
        ("exec {fd}>out; p1 -a", None),
        ("$'\\u00701' -a", None),
        ("$'\\U000000701' -a", None),
        ("$'p1\\0ignorado' -a", None),
        ("p\\\n1 -a \\\n -b", None),
        ("p1 #'\np2 -a\n#'", None),
        ("p1 a\u{00a0}b c", None),
        ("echo $(echo ')'; p1 -a) >/dev/null", None),
        ("echo \"$(echo ')'; p1 -a)\" >/dev/null", None),
        ("echo `echo \\`p1 -a\\`` >/dev/null", None),
        ("p1 -a |& p2 -b", None),
        ("case x in x) p1 -a;& y) p2 -b;; esac", None),
        ("case x in x) p1 -a;;& x) p2 -b;; esac", None),
        ("p1 <<'EOF' -a\n'comilla sin cerrar\nEOF\np2 -b", None),
        ("p1 <<-'EOF' -a\n\tlinea\n\tEOF\np2 -b", None),
        ("p1 <<<'hola mundo'", None),
        ("(( 1 < 2 )) && p1 -a", None),
        ("[[ a == @(#|a) ]] && p1 -a", None),
        // D3: desviación deliberada en comillas dobles.
        ("p1 \"a\\zb\"", Some("D3")),
    ];

    // Ejecuta todos los casos en un único contenedor efímero sin red dentro de un directorio temporal.
    let mut full_script = String::from(
        "set -u\n\
         exec 9>&1\n\
         p1() { printf '%s\\0' CMD p1 \"$#\" \"$@\" >&9; }\n\
         p2() { printf '%s\\0' CMD p2 \"$#\" \"$@\" >&9; }\n\
         d=$(mktemp -d)\n\
         cd \"$d\"\n",
    );
    for (idx, &(script, _)) in cases.iter().enumerate() {
        full_script.push_str(&format!("printf 'CASE\\0%d\\0' {idx} >&9\n"));
        full_script.push_str(script);
        full_script.push('\n');
    }

    let out = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            &img,
            "bash",
            "-f",
            "-c",
            &full_script,
        ])
        .output()
        .expect("falló al ejecutar bash 5 en docker");
    assert!(
        out.status.success(),
        "bash 5 falló (stderr={})",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut by_case: Vec<Vec<Vec<String>>> = vec![Vec::new(); cases.len()];
    let mut cur_case: Option<usize> = None;
    let mut fields = out.stdout.split(|&b| b == 0);
    while let Some(tag) = fields.next() {
        if tag == b"CASE" {
            let idx: usize = std::str::from_utf8(fields.next().expect("idx"))
                .unwrap()
                .parse()
                .unwrap();
            cur_case = Some(idx);
        } else if tag == b"CMD" {
            let idx = cur_case.expect("CMD antes de CASE");
            let name = String::from_utf8_lossy(fields.next().expect("name")).into_owned();
            let argc: usize = std::str::from_utf8(fields.next().expect("argc"))
                .unwrap()
                .parse()
                .unwrap();
            let mut argv = Vec::with_capacity(1 + argc);
            argv.push(name);
            for _ in 0..argc {
                argv.push(String::from_utf8_lossy(fields.next().expect("arg")).into_owned());
            }
            by_case[idx].push(argv);
        }
    }

    for (idx, &(script, deviation)) in cases.iter().enumerate() {
        let bash_calls = &by_case[idx];
        let parsed_p_calls: Vec<Vec<String>> = ak_policy::simple_commands(script)
            .into_iter()
            .filter(|w| matches!(w.first().map(String::as_str), Some("p1" | "p2")))
            .collect();
        if deviation == Some("D3") {
            assert_eq!(bash_calls, &vec![vec!["p1".to_owned(), "a\\zb".into()]]);
            assert_eq!(parsed_p_calls, vec![vec!["p1".to_owned(), "azb".into()]]);
        } else {
            for call in bash_calls {
                assert!(
                    parsed_p_calls.contains(call),
                    "divergencia con bash {bash_ver} en {script:?}:\n  bash: {bash_calls:?}\n  parse: {parsed_p_calls:?}"
                );
            }
            assert_eq!(
                parsed_p_calls.len(),
                bash_calls.len(),
                "cantidad distinta con bash {bash_ver} en {script:?}:\n  bash: {bash_calls:?}\n  parse: {parsed_p_calls:?}"
            );
        }
    }
}
