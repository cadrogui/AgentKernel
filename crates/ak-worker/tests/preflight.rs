#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

const TOKEN_SENTINEL: &str = "AK_FAKE_KEYCHAIN_TOKEN_SENTINEL_9911";
const FILE_TOKEN_SENTINEL: &str = "AK_FAKE_FILE_TOKEN_SENTINEL_7744";
const OPERATOR_PASS_SENTINEL: &str = "AK_FAKE_OPERATOR_PASS_5588";
const DEFAULT_OPERATOR_URL: &str =
    "postgres://agentkernel_op:AK_FAKE_OPERATOR_PASS_5588@127.0.0.1:5433/agentkernel";
// Huellas sintéticas con el formato exacto de dos líneas que valida `egress_validate_fingerprint_output`.
const EGRESS_FP_CURRENT: &str = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  /usr/local/bin/ak-egress-proxy\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  /etc/egress/allowlist";
const EGRESS_FP_STALE: &str = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  /usr/local/bin/ak-egress-proxy\n\
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  /etc/egress/allowlist";
const EGRESS_FP_STALE_BINARY: &str = "\
dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd  /usr/local/bin/ak-egress-proxy\n\
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  /etc/egress/allowlist";

#[derive(Clone, Copy)]
enum EgressImageFingerprint {
    /// `docker image inspect` y `docker run` devuelven la huella válida indicada.
    Valid(&'static str),
    /// `docker image inspect` falla (imagen de egress ausente).
    MissingImage,
}

#[derive(Clone, Copy)]
enum EgressContainerFingerprint {
    /// `docker exec` devuelve las dos líneas `sha256sum` indicadas.
    Valid(&'static str),
    /// `docker exec` falla con código distinto de 0.
    ExecError,
    /// `docker exec` sale 0 pero devuelve una salida que no cumple el formato esperado.
    MalformedOutput,
}

#[derive(Clone, Copy)]
enum EgressContainerEnv {
    /// Entorno limpio del proxy real (sin `AK_EGRESS_ALLOW_CIDRS`).
    Clean,
    /// `AK_EGRESS_ALLOW_CIDRS` definida en `Config.Env` con el valor indicado (puede ser vacío).
    AllowCidrsSet(&'static str),
    /// `docker container inspect` para `Config.Env` falla.
    InspectError,
}

enum TokenFileLocation {
    OutsideRepo,
    InsideRepo,
}

struct TokenFileFixture {
    content: String,
    mode: u32,
    location: TokenFileLocation,
    symlink: bool,
}

impl TokenFileFixture {
    fn valid() -> Self {
        Self {
            content: format!("CLAUDE_TOKEN={FILE_TOKEN_SENTINEL}\n"),
            mode: 0o600,
            location: TokenFileLocation::OutsideRepo,
            symlink: false,
        }
    }
}

struct PreflightFixture {
    docker_info_ok: bool,
    docker_image_ok: bool,
    docker_cli_perms_ok: bool,
    docker_suid_dumpable_ok: bool,
    docker_network_ok: bool,
    docker_proxy_running: bool,
    docker_egress_image: EgressImageFingerprint,
    docker_egress_container: EgressContainerFingerprint,
    docker_egress_env: EgressContainerEnv,
    real_role_exists: bool,
    keychain_ok: bool,
    token_file: Option<TokenFileFixture>,
    prices_file_exists: bool,
    git_hash: &'static str,
    git_status: &'static str,
    operator_url: Option<&'static str>,
    psql_ok: bool,
}

impl Default for PreflightFixture {
    fn default() -> Self {
        Self {
            docker_info_ok: true,
            docker_image_ok: true,
            docker_cli_perms_ok: true,
            docker_suid_dumpable_ok: true,
            docker_network_ok: true,
            docker_proxy_running: true,
            docker_egress_image: EgressImageFingerprint::Valid(EGRESS_FP_CURRENT),
            docker_egress_container: EgressContainerFingerprint::Valid(EGRESS_FP_CURRENT),
            docker_egress_env: EgressContainerEnv::Clean,
            real_role_exists: true,
            keychain_ok: true,
            token_file: None,
            prices_file_exists: true,
            git_hash: "68a68e4",
            git_status: "",
            operator_url: Some(DEFAULT_OPERATOR_URL),
            psql_ok: true,
        }
    }
}

struct RunResult {
    output: Output,
    docker_run_args: String,
    security_args: String,
    psql_args: String,
    psql_env: String,
}

impl RunResult {
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.output.stdout).into_owned()
    }

    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.output.stderr).into_owned()
    }

    fn combined(&self) -> String {
        format!("{}\n{}", self.stdout(), self.stderr())
    }
}

fn script_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("scripts/preflight-real-run.sh")
}

fn write_executable(path: &Path, content: &str) {
    fs::write(path, content).expect("escribir script falso");
    let mut perms = fs::metadata(path).expect("metadata").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod 755");
}

fn run_preflight(fixture: &PreflightFixture) -> RunResult {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("bin");
    let work_dir = tmp.path().join("work");
    let home_dir = tmp.path().join("home");
    let docker_run_log = tmp.path().join("docker-run-args.log");
    let security_log = tmp.path().join("security-args.log");
    let psql_args_log = tmp.path().join("psql-args.log");
    let psql_env_log = tmp.path().join("psql-env.log");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    fs::create_dir_all(&home_dir).expect("mkdir home");
    fs::create_dir_all(work_dir.join("roles")).expect("mkdir roles");
    fs::create_dir_all(work_dir.join("policies")).expect("mkdir policies");

    let token_file_path = match &fixture.token_file {
        Some(spec) => {
            let path = match spec.location {
                TokenFileLocation::OutsideRepo => tmp.path().join("claude.env"),
                TokenFileLocation::InsideRepo => work_dir.join("claude.env"),
            };
            if spec.symlink {
                let target = tmp.path().join("claude-target.env");
                fs::write(&target, &spec.content).expect("escribir destino del enlace");
                let mut perms = fs::metadata(&target).expect("metadata").permissions();
                perms.set_mode(spec.mode);
                fs::set_permissions(&target, perms).expect("chmod destino");
                symlink(&target, &path).expect("crear enlace simbólico");
            } else {
                fs::write(&path, &spec.content).expect("escribir archivo de token");
                let mut perms = fs::metadata(&path).expect("metadata").permissions();
                perms.set_mode(spec.mode);
                fs::set_permissions(&path, perms).expect("chmod archivo de token");
            }
            path
        }
        None => tmp.path().join("claude.env"),
    };

    fs::write(work_dir.join("roles/dev.toml.example"), "name = \"dev\"\n").expect("rol ejemplo");
    if fixture.real_role_exists {
        fs::write(work_dir.join("roles/dev.toml"), "name = \"dev\"\n").expect("rol real");
    }
    if fixture.prices_file_exists {
        fs::write(work_dir.join("policies/prices.toml"), "# precios\n").expect("prices.toml");
    }

    let (egress_image_rc, egress_image_fp) = match fixture.docker_egress_image {
        EgressImageFingerprint::Valid(fp) => (0, fp),
        EgressImageFingerprint::MissingImage => (1, ""),
    };
    let (egress_container_rc, egress_container_out) = match fixture.docker_egress_container {
        EgressContainerFingerprint::Valid(fp) => (0, fp),
        EgressContainerFingerprint::ExecError => (1, ""),
        EgressContainerFingerprint::MalformedOutput => (0, "salida inesperada sin hashes"),
    };
    let (egress_env_rc, egress_env_out) = match fixture.docker_egress_env {
        EgressContainerEnv::Clean => (
            0,
            "AK_EGRESS_LISTEN_PORT=3128\nAK_EGRESS_CLIENT_CIDR=172.28.0.0/16\nAK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist"
                .to_string(),
        ),
        EgressContainerEnv::AllowCidrsSet(val) => (
            0,
            format!(
                "AK_EGRESS_LISTEN_PORT=3128\nAK_EGRESS_CLIENT_CIDR=172.28.0.0/16\nAK_EGRESS_ALLOWLIST_FILE=/etc/egress/allowlist\nAK_EGRESS_ALLOW_CIDRS={val}"
            ),
        ),
        EgressContainerEnv::InspectError => (1, String::new()),
    };

    let docker_script = format!(
        "#!/usr/bin/env bash\n\
         case \"$1\" in\n\
           info) exit {info_rc} ;;\n\
           image)\n\
             if [ \"${{2:-}}\" = \"inspect\" ] && [ \"${{3:-}}\" = \"ak-egress:dev\" ]; then\n\
               exit {egress_image_rc}\n\
             fi\n\
             exit {image_rc} ;;\n\
           run)\n\
             printf '%s\\n' \"$@\" >> '{run_log}'\n\
             case \"$*\" in\n\
               *--entrypoint*/bin/sh*ak-egress:dev*sha256sum*)\n\
                 if [ {egress_image_rc} -eq 0 ]; then\n\
                   printf '%s\\n' '{egress_image_fp}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1 ;;\n\
             esac\n\
             if [ {perms_ok} -eq 1 ]; then\n\
               printf 'PERMS=OK\\n'\n\
             else\n\
               printf 'PERMS=FAIL:modo 0755 dueño 0:0 (esperado 0711 0:0)\\n'\n\
             fi\n\
             if [ {suid_ok} -eq 1 ]; then\n\
               printf 'SUID=OK\\n'\n\
             else\n\
               printf 'SUID=FAIL:fs.suid_dumpable=1 (esperado 0)\\n'\n\
             fi\n\
             exit 0 ;;\n\
           exec)\n\
             case \"$*\" in\n\
               */bin/sh*sha256sum*)\n\
                 if [ {egress_container_rc} -eq 0 ]; then\n\
                   printf '%s\\n' '{egress_container_out}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1 ;;\n\
               *) exit 1 ;;\n\
             esac ;;\n\
           network) exit {net_rc} ;;\n\
           container)\n\
             case \"$*\" in\n\
               *Config.Env*)\n\
                 if [ {egress_env_rc} -eq 0 ]; then\n\
                   printf '%s\\n' '{egress_env_out}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1 ;;\n\
             esac\n\
             if [ {proxy_running} -eq 1 ]; then\n\
               printf 'true\\n'\n\
               exit 0\n\
             else\n\
               printf 'false\\n'\n\
               exit 0\n\
             fi ;;\n\
           *) exit 1 ;;\n\
         esac\n",
        info_rc = if fixture.docker_info_ok { 0 } else { 1 },
        image_rc = if fixture.docker_image_ok { 0 } else { 1 },
        egress_image_rc = egress_image_rc,
        egress_image_fp = egress_image_fp,
        egress_container_rc = egress_container_rc,
        egress_container_out = egress_container_out,
        egress_env_rc = egress_env_rc,
        egress_env_out = egress_env_out,
        run_log = docker_run_log.display(),
        perms_ok = if fixture.docker_cli_perms_ok { 1 } else { 0 },
        suid_ok = if fixture.docker_suid_dumpable_ok {
            1
        } else {
            0
        },
        net_rc = if fixture.docker_network_ok { 0 } else { 1 },
        proxy_running = if fixture.docker_proxy_running { 1 } else { 0 },
    );
    write_executable(&bin_dir.join("docker"), &docker_script);

    let security_script = format!(
        "#!/usr/bin/env bash\n\
         printf '%s\\n' \"$@\" >> '{log}'\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"-w\" ] || [ \"$arg\" = \"-g\" ]; then\n\
             printf '%s\\n' '{sentinel}'\n\
           fi\n\
         done\n\
         exit {rc}\n",
        log = security_log.display(),
        sentinel = TOKEN_SENTINEL,
        rc = if fixture.keychain_ok { 0 } else { 44 },
    );
    write_executable(&bin_dir.join("security"), &security_script);

    let git_script = format!(
        "#!/usr/bin/env bash\n\
         case \"$1\" in\n\
           log)\n\
             printf '%s\\n' '{hash}'\n\
             exit 0 ;;\n\
           status)\n\
             if [ -n '{status}' ]; then\n\
               printf '%s\\n' '{status}'\n\
             fi\n\
             exit 0 ;;\n\
           *) exit 1 ;;\n\
         esac\n",
        hash = fixture.git_hash,
        status = fixture.git_status,
    );
    write_executable(&bin_dir.join("git"), &git_script);

    let psql_script = format!(
        "#!/usr/bin/env bash\n\
         printf '%s\\n' \"$@\" >> '{args_log}'\n\
         printf 'PGHOST=%s\\nPGPORT=%s\\nPGDATABASE=%s\\nPGUSER=%s\\nPGPASSWORD=%s\\nPGSSLMODE=%s\\n' \\\n\
           \"${{PGHOST:-}}\" \"${{PGPORT:-}}\" \"${{PGDATABASE:-}}\" \"${{PGUSER:-}}\" \"${{PGPASSWORD:-}}\" \"${{PGSSLMODE:-}}\" > '{env_log}'\n\
         if [ {rc} -eq 0 ]; then\n\
           printf 'f\\n'\n\
           exit 0\n\
         fi\n\
         printf 'error de conexión con %s\\n' \"${{PGPASSWORD:-}}\" >&2\n\
         exit 2\n",
        args_log = psql_args_log.display(),
        env_log = psql_env_log.display(),
        rc = if fixture.psql_ok { 0 } else { 2 },
    );
    write_executable(&bin_dir.join("psql"), &psql_script);

    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    let mut cmd = Command::new(script_path());
    cmd.current_dir(&work_dir)
        .env("PATH", path_env)
        .env("HOME", &home_dir)
        .env("AK_CLAUDE_TOKEN_FILE", &token_file_path)
        .env_remove("AK_SANDBOX_IMAGE")
        .env_remove("AK_CLAUDE_BIN")
        .env_remove("AK_SANDBOX_NETWORK")
        .env_remove("AK_EGRESS_IMAGE")
        .env_remove("AK_ROLES_DIR")
        .env_remove("AK_PRICES_FILE")
        .env_remove("AK_OPERATOR_DATABASE_URL");
    if let Some(url) = fixture.operator_url {
        cmd.env("AK_OPERATOR_DATABASE_URL", url);
    }
    let output = cmd.output().expect("ejecutar preflight-real-run.sh");

    let docker_run_args = fs::read_to_string(&docker_run_log).unwrap_or_default();
    let security_args = fs::read_to_string(&security_log).unwrap_or_default();
    let psql_args = fs::read_to_string(&psql_args_log).unwrap_or_default();
    let psql_env = fs::read_to_string(&psql_env_log).unwrap_or_default();
    RunResult {
        output,
        docker_run_args,
        security_args,
        psql_args,
        psql_env,
    }
}

fn assert_no_token_read(result: &RunResult) {
    assert!(
        !result.stdout().contains(TOKEN_SENTINEL),
        "el centinela del llavero apareció en stdout: {}",
        result.stdout()
    );
    assert!(
        !result.stderr().contains(TOKEN_SENTINEL),
        "el centinela del llavero apareció en stderr: {}",
        result.stderr()
    );
    assert!(
        !result.stdout().contains(FILE_TOKEN_SENTINEL),
        "el centinela del archivo apareció en stdout: {}",
        result.stdout()
    );
    assert!(
        !result.stderr().contains(FILE_TOKEN_SENTINEL),
        "el centinela del archivo apareció en stderr: {}",
        result.stderr()
    );
    assert!(
        !result.combined().contains(OPERATOR_PASS_SENTINEL),
        "la contraseña del operador apareció en la salida: {}",
        result.combined()
    );
    assert!(
        !result.psql_args.contains(OPERATOR_PASS_SENTINEL),
        "la contraseña del operador apareció en argv de psql: {}",
        result.psql_args
    );
    assert!(
        !result.psql_args.contains(DEFAULT_OPERATOR_URL)
            && !result.psql_args.contains("postgres://")
            && !result.psql_args.contains("postgresql://"),
        "la URL del operador apareció en argv de psql: {}",
        result.psql_args
    );
    let args: Vec<&str> = result.security_args.lines().collect();
    assert!(
        !args.contains(&"-w") && !args.contains(&"-g"),
        "security recibió -w o -g: {args:?}"
    );
    if !args.is_empty() {
        assert!(
            args.contains(&"find-generic-password")
                && args.contains(&"-s")
                && args.contains(&"ak-claude-token"),
            "argumentos inesperados a security: {args:?}"
        );
    }
}

#[test]
fn all_requirements_present_exits_zero_and_never_reads_token() {
    let result = run_preflight(&PreflightFixture::default());
    assert!(
        result.output.status.success(),
        "esperaba salida 0, salió {:?}:\n{}",
        result.output.status.code(),
        result.combined()
    );
    assert!(!result.stdout().contains("falta:"), "{}", result.stdout());
    assert!(
        result
            .stdout()
            .contains("0711 root:root y fs.suid_dumpable=0"),
        "{}",
        result.stdout()
    );
    let run_args: Vec<&str> = result.docker_run_args.lines().collect();
    assert!(
        run_args.contains(&"--rm")
            && run_args.contains(&"--network")
            && run_args.contains(&"none")
            && run_args.contains(&"ak-sandbox:dev")
            && run_args.contains(&"/usr/local/bin/claude"),
        "docker run debe correr aislado sobre la imagen configurada: {run_args:?}"
    );
    assert_no_token_read(&result);
}

#[test]
fn stale_sandbox_image_with_readable_cli_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_cli_perms_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: binario /usr/local/bin/claude en ak-sandbox:dev no es 0711 root:root")
            && out.contains("just sandbox-build"),
        "esperaba falla por permisos del binario con instrucción de reconstruir:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn nonzero_suid_dumpable_in_sandbox_image_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_suid_dumpable_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: fs.suid_dumpable en ak-sandbox:dev no vale 0"),
        "esperaba falla por fs.suid_dumpable != 0:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn docker_not_responding_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_info_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result.stdout().contains("falta: docker no responde"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn missing_sandbox_image_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_image_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: imagen Docker ak-sandbox:dev"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn missing_sandbox_network_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_network_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result.stdout().contains("falta: red Docker ak-sandbox"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn stopped_egress_proxy_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_proxy_running: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: proxy de egress ak-sandbox-egress"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_matching_fingerprint_reports_current_image() {
    let result = run_preflight(&PreflightFixture::default());
    assert!(
        result.output.status.success(),
        "esperaba salida 0 con huellas iguales, salió {:?}:\n{}",
        result.output.status.code(),
        result.combined()
    );
    let out = result.stdout();
    assert!(
        out.contains(
            "ok: proxy de egress ak-sandbox-egress corriendo con la imagen actual (ak-egress:dev)"
        ),
        "esperaba confirmación de imagen actual del proxy de egress:\n{out}"
    );
    assert!(!out.contains("falta:"), "{out}");
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_with_different_config_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_container: EgressContainerFingerprint::Valid(EGRESS_FP_STALE),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: proxy de egress ak-sandbox-egress usa una imagen distinta a ak-egress:dev"
        ) && out.contains("just sandbox-net up"),
        "esperaba falla por configuración distinta del proxy con instrucción de remediación:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando las huellas difieren:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_with_different_binary_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_container: EgressContainerFingerprint::Valid(EGRESS_FP_STALE_BINARY),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: proxy de egress ak-sandbox-egress usa una imagen distinta a ak-egress:dev"
        ) && out.contains("just sandbox-net up"),
        "esperaba falla cuando cambia el binario del proxy aunque la lista sea igual:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando cambia el binario del proxy:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_with_allow_cidrs_defined_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_env: EgressContainerEnv::AllowCidrsSet("172.30.0.0/24"),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: proxy de egress ak-sandbox-egress tiene AK_EGRESS_ALLOW_CIDRS definida"
        ) && out.contains("just sandbox-net down && just sandbox-net up"),
        "esperaba falla por AK_EGRESS_ALLOW_CIDRS definida con instrucción de remediación:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando AK_EGRESS_ALLOW_CIDRS está definida:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_with_empty_allow_cidrs_defined_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_env: EgressContainerEnv::AllowCidrsSet(""),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: proxy de egress ak-sandbox-egress tiene AK_EGRESS_ALLOW_CIDRS definida"
        ) && out.contains("just sandbox-net down && just sandbox-net up"),
        "esperaba falla incluso cuando AK_EGRESS_ALLOW_CIDRS está definida vacía:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando AK_EGRESS_ALLOW_CIDRS está definida vacía:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn egress_proxy_with_unreadable_env_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_env: EgressContainerEnv::InspectError,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: no se pudo leer el entorno del contenedor ak-sandbox-egress para comprobar AK_EGRESS_ALLOW_CIDRS"
        ),
        "esperaba falla cerrada cuando no se puede leer Config.Env del proxy:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando no se puede inspeccionar el entorno:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn missing_egress_image_fingerprint_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_image: EgressImageFingerprint::MissingImage,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: no se pudo calcular la huella de la imagen esperada ak-egress:dev")
            && out.contains("just egress-build")
            && out.contains("just sandbox-net up"),
        "esperaba falla por huella de imagen esperada no calculable:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando falta la imagen esperada:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn unreadable_egress_container_fingerprint_on_exec_error_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_container: EgressContainerFingerprint::ExecError,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: no se pudo calcular la huella de la imagen del contenedor ak-sandbox-egress"
        ) && out.contains("just sandbox-net up"),
        "esperaba falla por huella del contenedor no calculable tras error de docker exec:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando falla docker exec:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn unreadable_egress_container_fingerprint_on_malformed_output_exits_one() {
    let result = run_preflight(&PreflightFixture {
        docker_egress_container: EgressContainerFingerprint::MalformedOutput,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains(
            "falta: no se pudo calcular la huella de la imagen del contenedor ak-sandbox-egress"
        ) && out.contains("just sandbox-net up"),
        "esperaba falla por salida malformada de huella del contenedor:\n{out}"
    );
    assert!(
        !out.contains("ok: proxy de egress"),
        "no debe reportar ok cuando la salida del contenedor no son las dos líneas sha256sum:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn only_example_role_exits_one() {
    let result = run_preflight(&PreflightFixture {
        real_role_exists: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: al menos un rol real *.toml"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn missing_keychain_token_exits_one() {
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: token ak-claude-token en el llavero"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn missing_prices_file_exits_one() {
    let result = run_preflight(&PreflightFixture {
        prices_file_exists: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: archivo de precios policies/prices.toml"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn prices_file_without_git_hash_exits_one() {
    let result = run_preflight(&PreflightFixture {
        git_hash: "",
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: versión git de policies/prices.toml"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn dirty_prices_file_exits_one() {
    let result = run_preflight(&PreflightFixture {
        git_status: " M policies/prices.toml",
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: policies/prices.toml sin cambios sin commitear"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn two_missing_requirements_reports_both() {
    let result = run_preflight(&PreflightFixture {
        docker_image_ok: false,
        keychain_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: imagen Docker ak-sandbox:dev"),
        "no nombró la imagen faltante:\n{out}"
    );
    assert!(
        out.contains("falta: token ak-claude-token en el llavero"),
        "no nombró el token faltante:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn valid_token_file_without_keychain_exits_zero() {
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(TokenFileFixture::valid()),
        ..Default::default()
    });
    assert!(
        result.output.status.success(),
        "esperaba salida 0, salió {:?}:\n{}",
        result.output.status.code(),
        result.combined()
    );
    let out = result.stdout();
    assert!(out.contains("ok: token en "), "{out}");
    assert!(!out.contains("falta:"), "{out}");
    assert!(!out.contains("aviso:"), "{out}");
    assert_no_token_read(&result);
}

#[test]
fn missing_file_and_keychain_names_both_options() {
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: None,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: token ak-claude-token en el llavero") && out.contains("claude.env"),
        "debe nombrar las dos opciones:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn token_file_with_0644_permissions_exits_one() {
    let mut file = TokenFileFixture::valid();
    file.mode = 0o644;
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(file),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: permisos de ") && out.contains("644"),
        "esperaba falla por permisos:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn token_file_with_split_token_exits_one() {
    let tail_sentinel = "AK_FAKE_FILE_TOKEN_TAIL_8822";
    let mut file = TokenFileFixture::valid();
    file.content = format!("CLAUDE_TOKEN={FILE_TOKEN_SENTINEL}\n{tail_sentinel}\n");
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(file),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: formato de ") && out.contains("una sola línea"),
        "esperaba falla por formato en una sola línea:\n{out}"
    );
    assert!(
        !result.stdout().contains(tail_sentinel) && !result.stderr().contains(tail_sentinel),
        "la segunda línea del token apareció en la salida:\n{}",
        result.combined()
    );
    assert_no_token_read(&result);
}

#[test]
fn token_file_with_empty_value_exits_one() {
    let mut file = TokenFileFixture::valid();
    file.content = "CLAUDE_TOKEN=\n".to_string();
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(file),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: formato de "),
        "esperaba falla por valor vacío:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn token_file_inside_repo_exits_one() {
    let mut file = TokenFileFixture::valid();
    file.location = TokenFileLocation::InsideRepo;
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(file),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: ")
            && out.contains("dentro del repo")
            && out.contains("sacarlo del repo"),
        "esperaba falla por archivo dentro del repo:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn token_file_symlink_exits_one() {
    let mut file = TokenFileFixture::valid();
    file.symlink = true;
    let result = run_preflight(&PreflightFixture {
        keychain_ok: false,
        token_file: Some(file),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    let out = result.stdout();
    assert!(
        out.contains("falta: ") && out.contains("enlace simbólico"),
        "esperaba falla por enlace simbólico:\n{out}"
    );
    assert_no_token_read(&result);
}

#[test]
fn invalid_token_file_with_keychain_exits_zero_with_warning() {
    let mut file = TokenFileFixture::valid();
    file.mode = 0o644;
    let result = run_preflight(&PreflightFixture {
        keychain_ok: true,
        token_file: Some(file),
        ..Default::default()
    });
    assert!(
        result.output.status.success(),
        "esperaba salida 0 al pasar por el llavero, salió {:?}:\n{}",
        result.output.status.code(),
        result.combined()
    );
    let out = result.stdout();
    assert!(
        out.contains("aviso: permisos de "),
        "esperaba aviso sobre el archivo inválido:\n{out}"
    );
    assert!(
        out.contains("ok: token ak-claude-token en el llavero de macOS"),
        "esperaba ok por el llavero:\n{out}"
    );
    assert!(!out.contains("falta:"), "{out}");
    assert_no_token_read(&result);
}

#[test]
fn missing_operator_url_exits_one() {
    let result = run_preflight(&PreflightFixture {
        operator_url: None,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result.stdout().contains("falta: AK_OPERATOR_DATABASE_URL"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn operator_url_psql_failure_exits_one_without_leaking_password() {
    let result = run_preflight(&PreflightFixture {
        psql_ok: false,
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: AK_OPERATOR_DATABASE_URL no pudo consultar platform_is_halted"),
        "{}",
        result.stdout()
    );
    assert_no_token_read(&result);
}

#[test]
fn operator_url_uses_libpq_env_never_argv_and_reminds_worker_unset() {
    let url_with_ssl = "postgresql://agentkernel_op:AK_FAKE_OPERATOR_PASS_5588@127.0.0.1:5433/agentkernel?sslmode=require";
    let result = run_preflight(&PreflightFixture {
        operator_url: Some(url_with_ssl),
        ..Default::default()
    });
    assert!(
        result.output.status.success(),
        "esperaba salida 0, salió {:?}:\n{}",
        result.output.status.code(),
        result.combined()
    );
    assert!(
        result.stdout().contains("env -u AK_OPERATOR_DATABASE_URL"),
        "la salida de éxito debe recordar lanzar ak-worker sin la variable:\n{}",
        result.stdout()
    );
    assert!(
        result.psql_env.contains("PGHOST=127.0.0.1\n")
            && result.psql_env.contains("PGPORT=5433\n")
            && result.psql_env.contains("PGDATABASE=agentkernel\n")
            && result.psql_env.contains("PGUSER=agentkernel_op\n")
            && result
                .psql_env
                .contains(&format!("PGPASSWORD={OPERATOR_PASS_SENTINEL}\n"))
            && result.psql_env.contains("PGSSLMODE=require\n"),
        "variables libpq inesperadas:\n{}",
        result.psql_env
    );
    assert!(!result.psql_args.is_empty(), "psql debería haberse llamado");
    assert_no_token_read(&result);
}

#[test]
fn invalid_operator_url_exits_one_without_invoking_psql_or_leaking_password() {
    let bad_url = "http://agentkernel_op:AK_FAKE_OPERATOR_PASS_5588@127.0.0.1:5433/agentkernel";
    let result = run_preflight(&PreflightFixture {
        operator_url: Some(bad_url),
        ..Default::default()
    });
    assert_eq!(result.output.status.code(), Some(1));
    assert!(
        result
            .stdout()
            .contains("falta: AK_OPERATOR_DATABASE_URL con formato inválido"),
        "{}",
        result.stdout()
    );
    assert!(
        result.psql_args.is_empty(),
        "no debía llamar a psql con URL inválida: {}",
        result.psql_args
    );
    assert_no_token_read(&result);
}
