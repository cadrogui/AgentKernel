//! Arnés Claude Code CLI headless (E4-S2). Flags verificadas contra la 2.1.285 y revisadas en
//! la 2.1.292 (`docs/reference/claude-code-headless.md`).

pub(crate) mod stream;

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::anthropic_api::API_KEY_ENV;
use crate::capabilities::Capabilities;
use crate::declared::{CheckpointLimiter, Declared};
use crate::env::SandboxEnv;
use crate::factory::ProfileSpec;
use crate::handoff::Handoff;
use crate::kinds::{HarnessKind, ProviderKind};
use crate::launcher::{ApiKey, HostLauncher, Invocation, Launcher, OAuthToken, SandboxNetwork};
use crate::port::{FailureKind, Harness, ProviderAdapter, RunOutcome, RunRequest, RunResult};
use crate::subscription::{OAUTH_TOKEN_ENV, is_blocked};
use crate::trace::TraceWriter;
use crate::usage::{RunUsage, TurnUsage};

use stream::StreamParser;

pub(crate) use stream::limit_reset_epoch;

/// Uso reconstruido desde un `stream.jsonl` del spool (recuperación tras una caída del
/// worker). Mismo parser que la corrida en vivo: dedupe por `message.id` incluido.
pub fn usage_from_stream(text: &str, redactor: &SandboxEnv) -> RunUsage {
    let mut parser = StreamParser::new(redactor.clone());
    for (i, line) in text.lines().enumerate() {
        if !line.trim().is_empty() {
            parser.feed(i + 1, line);
        }
    }
    parser.finish(None, String::new()).usage
}

/// Variable con la que la CLI activa su búsqueda de herramientas (`true`, `auto`, `auto:N`).
pub const TOOL_SEARCH_ENV: &str = "ENABLE_TOOL_SEARCH";

const STDERR_TAIL_BYTES: usize = 2048;
/// Lo que se retiene de stderr mientras corre: más que la cola final para poder redactar
/// antes de recortar.
const STDERR_WINDOW_BYTES: usize = 16 * 1024;

/// Lanza `claude -p` con nuestro prompt y nada del usuario. Dónde corre (host o contenedor
/// por corrida, E3-S1) lo decide el [`Launcher`]; `bin` es la ruta tal como la ve el proceso.
#[derive(Debug, Clone)]
pub struct ClaudeCodeCli {
    bin: PathBuf,
    launcher: Arc<dyn Launcher>,
}

impl ClaudeCodeCli {
    /// Modo host ([`HostLauncher`]).
    pub fn new(bin: impl Into<PathBuf>) -> Self {
        Self::with_launcher(bin, Arc::new(HostLauncher))
    }

    pub fn with_launcher(bin: impl Into<PathBuf>, launcher: Arc<dyn Launcher>) -> Self {
        Self {
            bin: bin.into(),
            launcher,
        }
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
        let tools = request.tools.join(",");
        // --tools fija qué definiciones entran al prompt (el plan de herramientas del rol,
        // ADR-0066); --allowedTools las aprueba sin preguntar. En dontAsk, lo que no está
        // permitido se niega.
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

    /// Sonda sin corrida (`--version`, `auth status`), en el mismo sandbox que las corridas.
    /// `redactor` es el entorno completo sin filtrar (incluye el token OAuth aunque haya salido
    /// del entorno del proceso).
    fn probe(
        &self,
        env: &SandboxEnv,
        args: &[&str],
        oauth_token: Option<OAuthToken>,
        redactor: &SandboxEnv,
    ) -> Result<Output, String> {
        let invocation = Invocation {
            program: &self.bin,
            args: args.iter().map(OsString::from).collect(),
            env,
            cwd: None,
            mounts: &[],
            run_id: None,
            verifier: false,
            tool_job: None,
            oauth_token,
            api_key: None,
            network: SandboxNetwork::Disabled,
        };
        self.launcher
            .command(&invocation)
            .and_then(|mut cmd| cmd.stdin(Stdio::null()).output())
            .map_err(|e| redactor.redact(&e.to_string()))
    }

    /// `claude --version`, para comparar con `infra/versions.toml` (L-001).
    /// Nunca recibe el token OAuth ni variables bloqueadas, aunque vengan en `env`.
    pub fn version(&self, env: &SandboxEnv) -> Result<String, String> {
        let mut probe_env = env.clone();
        probe_env.retain(|name| !is_blocked(name));
        let out = self.probe(&probe_env, &["--version"], None, env)?;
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
    pub(crate) fn auth_status(
        &self,
        env: &SandboxEnv,
        oauth_token: Option<OAuthToken>,
        redactor: &SandboxEnv,
    ) -> Result<(bool, String), String> {
        let out = self.probe(env, &["auth", "status", "--json"], oauth_token, redactor)?;
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    /// `env` es el entorno del proceso; `redactor`, el del pedido completo (incluye lo que
    /// el proveedor quitó), con el que se redacta todo texto antes de recortarlo.
    fn execute(
        &self,
        spec: &ProfileSpec,
        request: &RunRequest,
        env: &SandboxEnv,
        oauth_token: Option<OAuthToken>,
        api_key: Option<ApiKey>,
        redactor: &SandboxEnv,
    ) -> RunResult {
        let failed = |kind: FailureKind| RunResult {
            outcome: RunOutcome::Failed(kind),
            session_id: None,
            num_turns: None,
            usage: RunUsage::default(),
            directive: None,
            handoff: None,
            retry: None,
            needs_human: None,
            final_text: None,
            declared: crate::declared::Declared::default(),
        };
        let invocation = Invocation {
            program: &self.bin,
            args: self.args(spec, request),
            env,
            cwd: Some(&request.cwd),
            mounts: &request.mounts,
            run_id: Some(request.run_id),
            verifier: false,
            tool_job: None,
            oauth_token,
            api_key,
            network: SandboxNetwork::Sandbox,
        };
        // El launcher da grupo de procesos propio (host) o contenedor propio (Docker): al
        // vencer el tope se mata todo, incluidos los nietos que retendrían el pipe.
        let spawned = self.launcher.command(&invocation).and_then(|mut cmd| {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        });
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                return failed(FailureKind::Spawn {
                    message: e.to_string(),
                });
            }
        };
        let handle = self.launcher.handle(&invocation, &child);
        if let Some(notice) = &request.on_spawn {
            // Si el worker ya no escucha, la corrida sigue igual.
            let _ = notice.send(handle.clone());
        }
        let spool = request.spool_dir.as_deref().and_then(|dir| {
            // Sin spool la corrida sigue: es una red para recuperar, no una condición.
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("stream.jsonl"))
                .ok()
        });
        // Traza: cada línea redactada antes de recortarla, con topes (E3-S5, ADR-0028).
        let trace =
            spool.map(|file| TraceWriter::new(file, redactor.clone(), request.trace_limits));
        let kill_group = || self.launcher.kill(&handle);

        let task = request.task.clone();
        let stdin = child.stdin.take();
        let writer = thread::spawn(move || {
            if let Some(mut stdin) = stdin {
                // Si el proceso cerró stdin antes, el error se ve en el resultado.
                let _ = stdin.write_all(task.as_bytes());
            }
        });

        let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr = child.stderr.take();
        let stderr_sink = Arc::clone(&stderr_buf);
        let stderr_reader = thread::spawn(move || {
            let Some(stderr) = stderr else { return };
            let mut chunk = [0u8; 4096];
            let mut reader = BufReader::new(stderr);
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let mut buf = stderr_sink.lock().unwrap_or_else(|e| e.into_inner());
                buf.extend_from_slice(&chunk[..n]);
                let excess = buf.len().saturating_sub(STDERR_WINDOW_BYTES);
                buf.drain(..excess);
            }
        });

        // El parser es compartido para conservar el uso medido aunque el lector no termine
        // (un proceso fuera del grupo que retenga el pipe).
        let parser = Arc::new(Mutex::new(StreamParser::new(redactor.clone())));
        let stdout = child.stdout.take();
        let parser_sink = Arc::clone(&parser);
        let on_turn = request.on_turn.clone();
        // El emisor vive detrás de un `Option` compartido: si el lector sobrevive a la corrida
        // (un proceso fuera del grupo retiene el pipe), se suelta igual al terminar y quien
        // espera el cierre del canal no queda colgado (L-541).
        let checkpoint_sender = Arc::new(Mutex::new(request.on_checkpoint.clone()));
        let on_checkpoint = Arc::clone(&checkpoint_sender);
        // El tope de checkpoints se aplica a la hora de llegada al worker (E7-S7, ADR-0053).
        let limiter = Arc::new(Mutex::new(CheckpointLimiter::new(
            request.checkpoint_interval,
        )));
        let limiter_sink = Arc::clone(&limiter);
        let turn_redactor = redactor.clone();
        // Avance del lector: la gracia tras la salida de la CLI cuenta tiempo SIN leer nada, no
        // tiempo desde la salida (una línea enorme puede tardar en procesarse, L-725).
        let lines_read = Arc::new(AtomicU64::new(0));
        let processing = Arc::new(AtomicBool::new(false));
        let (lines_sink, processing_sink) = (Arc::clone(&lines_read), Arc::clone(&processing));
        let stdout_reader = thread::spawn(move || {
            let Some(stdout) = stdout else { return };
            let mut trace = trace;
            for (i, line) in BufReader::new(stdout).split(b'\n').enumerate() {
                let Ok(bytes) = line else { break };
                processing_sink.store(true, Ordering::SeqCst);
                if let Some(trace) = trace.as_mut() {
                    // Línea completa redactada antes de recortar y escribir (L-062, inv. 5).
                    trace.line(&bytes);
                }
                let (closed, checkpoints) = {
                    let mut parser = parser_sink.lock().unwrap_or_else(|e| e.into_inner());
                    let closed = parser.feed(i + 1, &String::from_utf8_lossy(&bytes));
                    (closed, parser.take_checkpoints())
                };
                for text in checkpoints {
                    let accepted = limiter_sink
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .offer(Instant::now(), text);
                    let sender = on_checkpoint.lock().unwrap_or_else(|e| e.into_inner());
                    if let (Some(checkpoint), Some(tx)) = (accepted, sender.as_ref()) {
                        // Si nadie escucha, la corrida sigue igual.
                        let _ = tx.send(checkpoint);
                    }
                }
                if let (Some(turn), Some(tx)) = (closed, on_turn.as_ref()) {
                    // Si nadie escucha, la corrida sigue igual.
                    let _ = tx.send(TurnUsage {
                        message_id: turn_redactor.redact(&turn.message_id),
                        model: turn_redactor.redact(&turn.model),
                        counts: turn.counts,
                    });
                }
                lines_sink.fetch_add(1, Ordering::SeqCst);
                processing_sink.store(false, Ordering::SeqCst);
            }
            if let Some(trace) = trace {
                trace.finish();
            }
        });

        let started = Instant::now();
        let deadline = started + request.timeout;
        let mut timed_out = false;
        let mut cancelled = false;
        let mut exited_at: Option<Instant> = None;
        let mut seen_lines = 0;
        let mut last_progress = started;
        // El pipe siguió abierto toda la gracia tras la salida: ya se esperó, no se espera más.
        let mut held_open = false;
        let mut last_kill = started;
        while !stdout_reader.is_finished() {
            if Instant::now() >= deadline {
                timed_out = true;
                kill_group();
                break;
            }
            if request.cancel.is_cancelled() {
                cancelled = true;
                kill_group();
                break;
            }
            // La CLI terminó pero algo sigue con stdout abierto: se limpia el grupo. El kill se
            // repite (un nieto que estaba naciendo cuando llegó el primero no lo recibe) y la
            // espera tiene tope: un proceso fuera del grupo (`setsid`) que retenga el pipe no
            // estira la corrida hasta el timeout (L-725).
            if exited_at.is_none() && matches!(child.try_wait(), Ok(Some(_))) {
                exited_at = Some(Instant::now());
                last_kill = Instant::now();
                kill_group();
            }
            let read = lines_read.load(Ordering::SeqCst);
            if read != seen_lines || processing.load(Ordering::SeqCst) {
                seen_lines = read;
                last_progress = Instant::now();
            }
            if let Some(at) = exited_at {
                if at.max(last_progress).elapsed() >= DRAIN_GRACE {
                    held_open = true;
                    break;
                }
                if last_kill.elapsed() >= REKILL_EVERY {
                    last_kill = Instant::now();
                    kill_group();
                }
            }
            thread::sleep(POLL);
        }
        if !timed_out && !cancelled {
            // Restos del grupo (procesos en segundo plano) no sobreviven a la corrida.
            kill_group();
        }
        let exit_code = child.wait().ok().and_then(|s| s.code());
        // Lee cómo terminó el sandbox (OOM) y lo destruye: después de esto no queda nada vivo.
        let sandbox_exit = self.launcher.finish(&handle);
        let drain = if held_open { POLL * 5 } else { DRAIN_GRACE };
        wait_finished(&stdout_reader, drain);
        // Lo que llegue después ya no se avisa: el canal se cierra acá.
        drop(
            checkpoint_sender
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        wait_finished(&stderr_reader, drain);
        if writer.is_finished() {
            let _ = writer.join();
        }
        if stdout_reader.is_finished() {
            let _ = stdout_reader.join();
        }
        if stderr_reader.is_finished() {
            let _ = stderr_reader.join();
        }

        let stderr_tail = {
            let buf = stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
            stderr_tail(&buf, redactor)
        };
        let parser = std::mem::take(&mut *parser.lock().unwrap_or_else(|e| e.into_inner()));
        let parsed = parser.finish(exit_code, stderr_tail);
        let (checkpoints, checkpoints_dropped) = std::mem::replace(
            &mut *limiter.lock().unwrap_or_else(|e| e.into_inner()),
            CheckpointLimiter::new(request.checkpoint_interval),
        )
        .finish();
        // Una señal de límite gana sobre el timeout: la causa es la cuota y el rol se pausa.
        let limit_seen = matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::UsageLimit { .. } | FailureKind::RateLimited { .. })
        );
        let after_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let outcome = if sandbox_exit.oom_killed && !limit_seen {
            RunOutcome::Failed(FailureKind::OutOfMemory { after_ms })
        } else if timed_out && !limit_seen {
            RunOutcome::Failed(FailureKind::Timeout { after_ms })
        } else if cancelled && !limit_seen {
            RunOutcome::Failed(FailureKind::Cancelled { after_ms })
        } else {
            parsed.outcome
        };
        RunResult {
            outcome,
            session_id: parsed.session_id,
            num_turns: parsed.num_turns,
            usage: parsed.usage,
            directive: None,
            handoff: Some(Handoff::from_transcript(request.run_id, &parsed.notes)),
            retry: None,
            needs_human: parsed.needs_human,
            final_text: parsed.final_text,
            declared: Declared {
                status: parsed.status,
                checkpoints,
                checkpoints_dropped,
            },
        }
    }
}

const POLL: Duration = Duration::from_millis(20);
const DRAIN_GRACE: Duration = Duration::from_secs(2);
/// Cada cuánto se repite el kill del grupo mientras stdout sigue abierto tras la salida de la
/// CLI (en docker cada kill es un `docker kill`).
const REKILL_EVERY: Duration = Duration::from_millis(250);

/// Redacta la ventana de stderr y después se queda con la cola. Si la ventana o la cola
/// empiezan a mitad de línea, esa primera línea se descarta: podría empezar con la cola de
/// un secreto partido que ya no coincide con nada.
fn stderr_tail(window: &[u8], redactor: &SandboxEnv) -> String {
    let redacted = redactor.redact(&String::from_utf8_lossy(window));
    let window_cut = window.len() >= STDERR_WINDOW_BYTES;
    let mut start = redacted.len().saturating_sub(STDERR_TAIL_BYTES);
    while !redacted.is_char_boundary(start) {
        start += 1;
    }
    let tail = &redacted[start..];
    if start == 0 && !window_cut {
        return tail.to_owned();
    }
    match tail.split_once('\n') {
        Some((_, rest)) => rest.to_owned(),
        None => "[stderr recortado]".to_owned(),
    }
}

fn wait_finished<T>(handle: &thread::JoinHandle<T>, grace: Duration) {
    let until = Instant::now() + grace;
    while !handle.is_finished() && Instant::now() < until {
        thread::sleep(POLL);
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
        // El redactor se arma primero con el entorno completo del pedido (incluido el token
        // OAuth) antes de extraerlo del entorno (ADR-0078 §6).
        let redactor = request.redactor();
        let mut env = request.env.clone();
        // Extraer el token antes de `prepare_env` (que lo descarta por `BLOCKED_NAMES` y lista
        // blanca), solo para el proveedor de suscripción (ADR-0078 §2/§6).
        let oauth_token = (provider.kind() == ProviderKind::Subscription)
            .then(|| env.remove(OAUTH_TOKEN_ENV))
            .flatten()
            .map(OAuthToken::new);
        provider.prepare_env(&mut env);
        // Las credenciales del broker entran después del filtro del proveedor: la lista negra
        // de nombres la aplica el catálogo (ADR-0048) y, además, el proveedor (ADR-0059).
        // Para `anthropic_api`, `ANTHROPIC_API_KEY` viaja por descriptor FD 3
        // (`CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=3`, RH-31 / ADR-0078 §7) y nunca en el entorno.
        let mut api_key = None;
        for (name, value) in request.credentials.iter() {
            if !provider.admits_credential(name) {
                continue;
            }
            if provider.kind() == ProviderKind::AnthropicApi && name == API_KEY_ENV {
                api_key = Some(ApiKey::new(value));
                continue;
            }
            env.set(name, value);
        }
        env.remove(API_KEY_ENV);
        // Identidad git de la plataforma (H40, ADR-0074): después del filtro del proveedor y de
        // las credenciales, pisa cualquier variable homónima y no entra al redactor.
        if let Some(identity) = &request.git_identity {
            for (name, value) in identity.env_vars() {
                env.set(name, value);
            }
        }
        // La CLI difiere por su cuenta algunas herramientas (y las de MCP) detrás de su propia
        // búsqueda si la variable no está. Sin verificarlo con la CLI real, viaja exactamente
        // `--tools` (ADR-0066); ni el agente, ni `AK_AGENT_ENV`, ni una credencial lo cambian.
        env.set(TOOL_SEARCH_ENV, "false");
        let mut result = self.execute(spec, request, &env, oauth_token, api_key, &redactor);
        // Se redacta con el entorno completo del pedido, también lo que el proveedor quitó:
        // todo texto del proceso pasa por aquí antes de quedar en el resultado (invariante 5).
        result.outcome = provider.refine_outcome(result.outcome).redacted(&redactor);
        result.session_id = result.session_id.map(|s| redactor.redact(&s));
        result.usage = result.usage.redacted(&redactor);
        result.directive = provider.directive_for(&spec.role, &result.outcome);
        result
    }
}
