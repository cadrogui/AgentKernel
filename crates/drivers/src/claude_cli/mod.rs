//! Arnés Claude Code CLI headless (E4-S2). Flags verificadas contra la 2.1.285
//! (`docs/reference/claude-code-headless.md`).

mod stream;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use crate::capabilities::Capabilities;
use crate::env::SandboxEnv;
use crate::factory::ProfileSpec;
use crate::kinds::HarnessKind;
use crate::port::{FailureKind, Harness, ProviderAdapter, RunOutcome, RunRequest, RunResult};
use crate::usage::RunUsage;

use stream::StreamParser;

const STDERR_TAIL_BYTES: usize = 2048;

/// Lanza `claude -p` con nuestro prompt y nada del usuario. Quién lo ejecuta y dónde (el
/// sandbox de E3-S1) se decide afuera: el arnés recibe binario, `cwd` y entorno.
#[derive(Debug, Clone)]
pub struct ClaudeCodeCli {
    bin: PathBuf,
}

impl ClaudeCodeCli {
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self { bin: bin.into() }
    }

    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Argumentos de la corrida. Nunca llevan credenciales ni la instrucción (va por stdin).
    pub fn args(&self, spec: &ProfileSpec, request: &RunRequest) -> Vec<OsString> {
        let mut args: Vec<OsString> = Vec::new();
        let mut push = |a: &str| args.push(a.into());
        push("-p");
        push("--output-format");
        push("stream-json");
        // stream-json en modo -p exige --verbose.
        push("--verbose");
        // Sin settings de usuario, proyecto ni local: la CLI acepta la lista vacía.
        push("--setting-sources=");
        push("--permission-mode");
        push("dontAsk");
        push("--strict-mcp-config");
        push("--model");
        push(&spec.model);
        push("--max-turns");
        push(&spec.max_turns.to_string());
        let tools = spec.tools.join(",");
        // --tools fija qué definiciones entran al prompt (L0 mínimo); --allowedTools las
        // aprueba sin preguntar. En dontAsk, lo que no está permitido se niega.
        push("--tools");
        push(&tools);
        push("--allowedTools");
        push(&tools);

        args.push("--system-prompt-file".into());
        args.push(request.system_prompt_file.clone().into());
        if let Some(l2) = &request.append_system_prompt_file {
            args.push("--append-system-prompt-file".into());
            args.push(l2.clone().into());
        }
        args.push("--settings".into());
        args.push(request.settings_file.clone().into());
        if let Some(mcp) = &request.mcp_config {
            args.push("--mcp-config".into());
            args.push(mcp.clone().into());
        }
        if let Some(session) = &request.resume_session {
            args.push("--resume".into());
            args.push(session.into());
        }
        args
    }

    fn command(&self, env: &SandboxEnv) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear();
        for (k, v) in env.iter() {
            cmd.env(k, v);
        }
        cmd
    }

    /// `claude --version`, para comparar con `infra/versions.toml` (L-001).
    pub fn version(&self, env: &SandboxEnv) -> Result<String, String> {
        let out = self
            .command(env)
            .arg("--version")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| env.redact(&e.to_string()))?;
        if !out.status.success() {
            return Err(format!("claude --version salió con {}", out.status));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned())
    }

    /// `claude auth status --json`: devuelve (exit ok, stdout). Lo usa la verificación de
    /// login del proveedor suscripción. stdout incluye el email: no se guarda ni se loguea.
    pub(crate) fn auth_status(&self, env: &SandboxEnv) -> Result<(bool, String), String> {
        let out = self
            .command(env)
            .args(["auth", "status", "--json"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| env.redact(&e.to_string()))?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    fn execute(&self, spec: &ProfileSpec, request: &RunRequest, env: &SandboxEnv) -> RunResult {
        let spawned = self
            .command(env)
            .args(self.args(spec, request))
            .current_dir(&request.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                return RunResult {
                    outcome: RunOutcome::Failed(FailureKind::Spawn {
                        message: env.redact(&e.to_string()),
                    }),
                    session_id: None,
                    num_turns: None,
                    usage: RunUsage::default(),
                    directive: None,
                };
            }
        };

        // stdin y stderr en hilos propios: si el proceso llena un pipe mientras leemos otro,
        // no hay deadlock.
        let task = request.task.clone();
        let stdin = child.stdin.take();
        let writer = thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                // Si el proceso cerró stdin antes, el error se ve en el resultado.
                let _ = stdin.write_all(task.as_bytes());
            }
        });
        let stderr = child.stderr.take();
        let stderr_reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut stderr) = stderr {
                let _ = stderr.read_to_end(&mut buf);
            }
            buf
        });

        let mut parser = StreamParser::default();
        if let Some(stdout) = child.stdout.take() {
            for (i, line) in BufReader::new(stdout).split(b'\n').enumerate() {
                match line {
                    Ok(bytes) => parser.feed(i + 1, &String::from_utf8_lossy(&bytes)),
                    Err(_) => break,
                }
            }
        }
        let _ = writer.join();
        let stderr_bytes = stderr_reader.join().unwrap_or_default();
        let exit_code = child.wait().ok().and_then(|s| s.code());

        let tail_start = stderr_bytes.len().saturating_sub(STDERR_TAIL_BYTES);
        let stderr_tail = env.redact(&String::from_utf8_lossy(&stderr_bytes[tail_start..]));
        let parsed = parser.finish(exit_code, stderr_tail);
        RunResult {
            outcome: parsed.outcome,
            session_id: parsed.session_id,
            num_turns: parsed.num_turns,
            usage: parsed.usage,
            directive: None,
        }
    }
}

impl Harness for ClaudeCodeCli {
    fn kind(&self) -> HarnessKind {
        HarnessKind::ClaudeCodeCli
    }

    /// Con la CLI la plataforma no controla breakpoints ni TTL de cache, ni las herramientas
    /// de contexto de la API: todo en falso (los decide la CLI).
    fn capabilities(&self) -> Capabilities {
        Capabilities::NONE
    }

    fn run(
        &self,
        spec: &ProfileSpec,
        provider: &dyn ProviderAdapter,
        request: &RunRequest,
    ) -> RunResult {
        let mut env = request.env.clone();
        provider.prepare_env(&mut env);
        let mut result = self.execute(spec, request, &env);
        result.directive = provider.directive_for(&spec.role, &result.outcome);
        result
    }
}
