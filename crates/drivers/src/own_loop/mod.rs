//! Arnés de loop propio (E11-S1, ADR-0069): la plataforma conduce el loop del agente contra la
//! Messages API y ejecuta las herramientas en el sandbox de la corrida, detrás del mismo
//! `ExecutionPort` y la misma pila de decoradores que la CLI (ADR-0030).
//!
//! - El prompt es nuestro byte a byte: `system` = L0+L1 con breakpoint de cache al final; las
//!   definiciones de herramientas van ordenadas (antes del system en el prefijo cacheado) y el
//!   último mensaje lleva otro breakpoint, así el turno siguiente lee el prefijo (`cache_read`).
//! - Toda herramienta pasa por el PEP en el host antes de ejecutarse (ADR-0045): mismo
//!   `decide_hook` que `ak-pep`, mismo log `decisions.jsonl` que lee el worker.
//! - La traza (`stream.jsonl`) se sintetiza en el host con la forma de stream-json de la CLI y
//!   pasa por el mismo `StreamParser`: uso por turno, `on_turn`, checkpoints, estado declarado,
//!   handoff y la recuperación desde el spool (`usage_from_stream`) no cambian.

mod messages;
mod server;
mod tools;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::CacheTtl;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::anthropic_api::API_KEY_ENV;
use crate::capabilities::{Capabilities, PromptLayer};
use crate::claude_cli::stream::StreamParser;
use crate::declared::{CheckpointLimiter, Declared};
use crate::env::SandboxEnv;
use crate::factory::ProfileSpec;
use crate::handoff::Handoff;
use crate::kinds::HarnessKind;
use crate::launcher::{Launcher, Mount};
use crate::port::{FailureKind, Harness, ProviderAdapter, RunOutcome, RunRequest, RunResult};
use crate::trace::TraceWriter;
use crate::usage::{RunUsage, TurnUsage};

use messages::{ApiFailure, MessagesClient};
use server::{ServerOptions, ToolServer, Wait};

pub use messages::ANTHROPIC_VERSION;
pub use server::SERVER_SCRIPT as OWN_LOOP_TOOL_SERVER;
pub use tools::{SUPPORTED as OWN_LOOP_TOOLS, TOOL_SEARCH_NAME, TOOL_SEARCH_TYPE};

/// URL de la API de primera parte.
pub const DEFAULT_API_URL: &str = "https://api.anthropic.com";
/// `perl` tal como lo ve el sandbox (imagen Debian y macOS).
pub const DEFAULT_PERL: &str = "/usr/bin/perl";
const POLL: Duration = Duration::from_millis(20);
const STDERR_TAIL_BYTES: usize = 2048;

/// `[own_loop]` de `policies/own_loop.toml` (protegido, ADR-0069). Sin el archivo o sin
/// `enabled = true`, ningún rol puede declarar un perfil `own_loop`: lo habilita un humano por PR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnLoopConfig {
    pub enabled: bool,
    /// Base de la Messages API (`<api_url>/v1/messages`). `https`, o `http` solo a loopback.
    pub api_url: String,
    /// `max_tokens` de cada llamada.
    pub max_tokens: u32,
    /// Tope de cada herramienta, en segundos.
    pub tool_timeout_secs: u64,
    /// Tope de la salida de cada herramienta (se recorta en origen, en el sandbox).
    pub max_tool_output_bytes: usize,
    /// `perl` dentro del sandbox (corre el servidor de herramientas).
    pub perl_bin: PathBuf,
}

impl Default for OwnLoopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_url: DEFAULT_API_URL.to_owned(),
            max_tokens: 32_000,
            tool_timeout_secs: 300,
            max_tool_output_bytes: 32 * 1024,
            perl_bin: PathBuf::from(DEFAULT_PERL),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnLoopFile {
    own_loop: OwnLoopTable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnLoopTable {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    api_url: Option<String>,
    #[serde(default)]
    max_tokens: Option<u32>,
    #[serde(default)]
    tool_timeout_secs: Option<u64>,
    #[serde(default)]
    max_tool_output_bytes: Option<usize>,
}

impl OwnLoopConfig {
    /// Lee el archivo; si no existe, el loop propio queda apagado.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(src) => Self::from_toml_str(&src).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let file: OwnLoopFile = toml::from_str(src).map_err(|e| e.to_string())?;
        let t = file.own_loop;
        let d = Self::default();
        let config = Self {
            enabled: t.enabled,
            api_url: t.api_url.unwrap_or(d.api_url),
            max_tokens: t.max_tokens.unwrap_or(d.max_tokens),
            tool_timeout_secs: t.tool_timeout_secs.unwrap_or(d.tool_timeout_secs),
            max_tool_output_bytes: t.max_tool_output_bytes.unwrap_or(d.max_tool_output_bytes),
            perl_bin: d.perl_bin,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !api_url_allowed(&self.api_url) {
            return Err(
                "api_url inválida: tiene que ser https://, o http:// a 127.0.0.1, localhost o [::1] sin credenciales ni espacios"
                    .into(),
            );
        }
        if !(1..=128_000).contains(&self.max_tokens) {
            return Err("max_tokens fuera de 1..=128000".into());
        }
        if !(1..=3600).contains(&self.tool_timeout_secs) {
            return Err("tool_timeout_secs fuera de 1..=3600".into());
        }
        if !(1024..=1 << 20).contains(&self.max_tool_output_bytes) {
            return Err("max_tool_output_bytes fuera de 1024..=1048576".into());
        }
        Ok(())
    }
}

/// `https://<host>` o `http://` a loopback (servidores falsos de los tests), sin credenciales ni
/// espacios en la URL.
fn api_url_allowed(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c == '@') {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        return !rest.is_empty();
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

#[derive(Debug, Clone)]
pub struct OwnLoop {
    launcher: Arc<dyn Launcher>,
    config: OwnLoopConfig,
}

impl OwnLoop {
    pub fn new(launcher: Arc<dyn Launcher>, config: OwnLoopConfig) -> Self {
        Self { launcher, config }
    }
}

impl Harness for OwnLoop {
    fn kind(&self) -> HarnessKind {
        HarnessKind::OwnLoop
    }

    /// Breakpoints y búsqueda de herramientas los arma este arnés; el perfil expone la
    /// intersección con lo que soporta el proveedor.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            cache_ttl_1h: true,
            tool_search: true,
            prompt_cache_breakpoints: true,
            ..Capabilities::NONE
        }
    }

    fn run(
        &self,
        spec: &ProfileSpec,
        provider: &dyn ProviderAdapter,
        request: &RunRequest,
    ) -> RunResult {
        let mut env = request.env.clone();
        provider.prepare_env(&mut env);
        // La clave de la API es del arnés (header), nunca del sandbox: las herramientas no la ven.
        for (name, value) in request.credentials.iter() {
            if name != API_KEY_ENV && provider.admits_credential(name) {
                env.set(name, value);
            }
        }
        // Identidad git de la plataforma (H40, ADR-0074): llega al servidor de herramientas
        // después del filtro del proveedor y de las credenciales, sin entrar al redactor.
        if let Some(identity) = &request.git_identity {
            for (name, value) in identity.env_vars() {
                env.set(name, value);
            }
        }
        let redactor = request.redactor();
        let caps = self.capabilities().intersect(provider.capabilities());
        let mut result = self.execute(spec, request, &env, &redactor, caps);
        result.outcome = provider.refine_outcome(result.outcome).redacted(&redactor);
        result.usage = result.usage.redacted(&redactor);
        result.directive = provider.directive_for(&spec.role, &result.outcome);
        result
    }
}

fn failed(kind: FailureKind) -> RunResult {
    RunResult {
        outcome: RunOutcome::Failed(kind),
        session_id: None,
        num_turns: None,
        usage: RunUsage::default(),
        directive: None,
        handoff: None,
        retry: None,
        needs_human: None,
        final_text: None,
        declared: Declared::default(),
    }
}

/// Ruta del host de una ruta del sandbox (por los montajes; en modo host, la misma).
fn host_path(mounts: &[Mount], path: &Path) -> PathBuf {
    mounts
        .iter()
        .find_map(|m| {
            path.strip_prefix(&m.target)
                .ok()
                .map(|rel| m.host.join(rel))
        })
        .unwrap_or_else(|| path.to_path_buf())
}

fn cache_control(ttl: Option<CacheTtl>) -> Option<Value> {
    match ttl? {
        CacheTtl::OneHour => Some(json!({"type": "ephemeral", "ttl": "1h"})),
        CacheTtl::FiveMinutes => Some(json!({"type": "ephemeral", "ttl": "5m"})),
        CacheTtl::None => None,
    }
}

/// Mensajes con un breakpoint en el último bloque del último mensaje: el turno siguiente lee
/// todo lo anterior del cache. Los mensajes guardados no se tocan (historia de solo agregar).
fn with_breakpoint(messages: &[Value], marker: Option<&Value>) -> Vec<Value> {
    let mut out = messages.to_vec();
    if let (Some(marker), Some(last)) = (marker, out.last_mut())
        && let Some(block) = last["content"].as_array_mut().and_then(|c| c.last_mut())
        && block.is_object()
    {
        block["cache_control"] = marker.clone();
    }
    out
}

fn text_of(content: &Value) -> String {
    content
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Traza sintética + parser de la CLI: cada línea va redactada al spool y al parser, y los
/// avisos de turno y checkpoint salen como con la CLI.
struct Transcript<'a> {
    trace: Option<TraceWriter<std::fs::File>>,
    parser: StreamParser,
    limiter: CheckpointLimiter,
    request: &'a RunRequest,
    redactor: &'a SandboxEnv,
    line_no: usize,
}

impl Transcript<'_> {
    fn emit(&mut self, event: &Value) {
        self.raw(&event.to_string());
    }

    fn raw(&mut self, line: &str) {
        self.line_no += 1;
        if let Some(trace) = self.trace.as_mut() {
            trace.line(line.as_bytes());
        }
        let closed = self.parser.feed(self.line_no, line);
        for text in self.parser.take_checkpoints() {
            if let (Some(checkpoint), Some(tx)) = (
                self.limiter.offer(Instant::now(), text),
                self.request.on_checkpoint.as_ref(),
            ) {
                let _ = tx.send(checkpoint);
            }
        }
        if let (Some(turn), Some(tx)) = (closed, self.request.on_turn.as_ref()) {
            let _ = tx.send(TurnUsage {
                message_id: self.redactor.redact(&turn.message_id),
                model: self.redactor.redact(&turn.model),
                counts: turn.counts,
            });
        }
    }
}

/// Totales de la corrida para el evento `result` (los compara la telemetría con la suma por turno).
#[derive(Default)]
struct Totals {
    input: u64,
    cache_creation: u64,
    cache_1h: u64,
    cache_read: u64,
    output: u64,
}

impl Totals {
    fn add(&mut self, usage: &Value) {
        let n = |k: &str| usage[k].as_u64().unwrap_or(0);
        self.input += n("input_tokens");
        self.cache_creation += n("cache_creation_input_tokens");
        self.cache_read += n("cache_read_input_tokens");
        self.output += n("output_tokens");
        self.cache_1h += usage["cache_creation"]["ephemeral_1h_input_tokens"]
            .as_u64()
            .unwrap_or(0);
    }

    fn json(&self) -> Value {
        json!({
            "input_tokens": self.input,
            "cache_creation_input_tokens": self.cache_creation,
            "cache_read_input_tokens": self.cache_read,
            "output_tokens": self.output,
            "cache_creation": {"ephemeral_1h_input_tokens": self.cache_1h},
        })
    }
}

/// Qué cortó la corrida antes de su `result`.
enum Stop {
    Failure(FailureKind),
}

impl OwnLoop {
    fn execute(
        &self,
        spec: &ProfileSpec,
        request: &RunRequest,
        env: &SandboxEnv,
        redactor: &SandboxEnv,
        caps: Capabilities,
    ) -> RunResult {
        let started = Instant::now();
        let deadline = started + request.timeout;
        let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let Some(api_key) = request.credentials.get(API_KEY_ENV) else {
            return failed(FailureKind::NotLoggedIn {
                message: "el loop propio necesita la clave de la API (credencial del broker)"
                    .into(),
            });
        };
        let Some(pep) = request.pep.as_ref() else {
            return failed(FailureKind::Spawn {
                message: "el loop propio no corre sin el PEP (ADR-0069)".into(),
            });
        };
        let mut system_text = match std::fs::read_to_string(host_path(
            &request.mounts,
            &request.system_prompt_file,
        )) {
            Ok(t) => t,
            Err(e) => {
                return failed(FailureKind::Spawn {
                    message: format!("no se pudo leer el system prompt: {e}"),
                });
            }
        };
        let client = match MessagesClient::new(&self.config.api_url) {
            Ok(c) => Arc::new(c),
            Err(message) => return failed(FailureKind::Spawn { message }),
        };
        let (tool_defs, unsupported) =
            tools::definitions(&request.tools, &request.deferred_tools, caps.tool_search);
        if !unsupported.is_empty() {
            tracing::warn!(run_id = %request.run_id, tools = ?unsupported, "herramientas del rol que el loop propio no soporta: no se declaran");
        }
        let marker = cache_control(caps.cache_breakpoints().breakpoint(PromptLayer::L1));
        let mut system = vec![{
            let mut block = json!({"type": "text", "text": std::mem::take(&mut system_text)});
            if let Some(m) = &marker {
                block["cache_control"] = m.clone();
            }
            block
        }];
        if let Some(l2) = &request.append_system_prompt_file
            && let Ok(text) = std::fs::read_to_string(host_path(&request.mounts, l2))
            && !text.is_empty()
        {
            system.push(json!({"type": "text", "text": text}));
        }

        let trace = request.spool_dir.as_deref().and_then(|dir| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("stream.jsonl"))
                .ok()
                .map(|file| TraceWriter::new(file, redactor.clone(), request.trace_limits))
        });
        let mut transcript = Transcript {
            trace,
            parser: StreamParser::new(redactor.clone()),
            limiter: CheckpointLimiter::new(request.checkpoint_interval),
            request,
            redactor,
            line_no: 0,
        };
        let options = ServerOptions {
            perl: &self.config.perl_bin,
            max_output_bytes: self.config.max_tool_output_bytes,
            tool_timeout_secs: self.config.tool_timeout_secs,
        };
        let mut server = match ToolServer::spawn(self.launcher.as_ref(), request, env, &options) {
            Ok(s) => s,
            Err(message) => return failed(FailureKind::Spawn { message }),
        };

        let mut messages =
            vec![json!({"role": "user", "content": [{"type": "text", "text": request.task}]})];
        let mut totals = Totals::default();
        let mut calls: u32 = 0;
        let mut stop: Option<Stop> = None;
        let mut finished = false;
        while calls < spec.max_turns {
            if request.cancel.is_cancelled() {
                stop = Some(Stop::Failure(FailureKind::Cancelled {
                    after_ms: elapsed_ms(),
                }));
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                stop = Some(Stop::Failure(FailureKind::Timeout {
                    after_ms: elapsed_ms(),
                }));
                break;
            }
            let mut body = json!({
                "model": spec.model,
                "max_tokens": self.config.max_tokens,
                "system": system,
                "messages": with_breakpoint(&messages, marker.as_ref()),
                "stream": true,
            });
            if !tool_defs.is_empty() {
                body["tools"] = Value::Array(tool_defs.clone());
            }
            let response = match self.call_api(&client, body, api_key, remaining, request, started)
            {
                Ok(message) => message,
                Err(cut) => {
                    let (kind, partial) = *cut;
                    // La llamada se cortó después de `message_start`: lo que la API ya informó
                    // se cobró igual y se asienta (invariante 3).
                    if let Some(mut message) = partial {
                        message["content"] = json!([]);
                        totals.add(&message["usage"]);
                        transcript.emit(&json!({"type": "assistant", "message": message, "parent_tool_use_id": null}));
                    }
                    stop = Some(Stop::Failure(kind));
                    break;
                }
            };
            calls += 1;
            totals.add(&response["usage"]);
            transcript.emit(
                &json!({"type": "assistant", "message": response, "parent_tool_use_id": null}),
            );
            let content = response["content"].clone();
            messages.push(json!({"role": "assistant", "content": content}));
            match response["stop_reason"].as_str().unwrap_or_default() {
                "tool_use" => {
                    let outcome = self.run_tools(
                        &content,
                        request,
                        pep,
                        &mut server,
                        redactor,
                        deadline,
                        started,
                    );
                    transcript.emit(&json!({"type": "user", "message": {"role": "user", "content": outcome.results}}));
                    messages.push(json!({"role": "user", "content": outcome.results}));
                    if let Some(kind) = outcome.fatal {
                        stop = Some(Stop::Failure(kind));
                        break;
                    }
                    if let Some(reason) = outcome.end {
                        // Aprobación requerida o herramienta larga (ADR-0045/0057): termina la
                        // corrida como `continue: false` en la CLI.
                        transcript.emit(&json!({
                            "type": "result", "subtype": "success", "is_error": false,
                            "num_turns": calls, "result": reason, "usage": totals.json(),
                        }));
                        finished = true;
                        break;
                    }
                }
                "pause_turn" => {}
                "end_turn" | "stop_sequence" => {
                    transcript.emit(&json!({
                        "type": "result", "subtype": "success", "is_error": false,
                        "num_turns": calls, "result": text_of(&content), "usage": totals.json(),
                    }));
                    finished = true;
                    break;
                }
                other => {
                    transcript.emit(&json!({
                        "type": "result", "subtype": format!("error_{other}"), "is_error": true,
                        "num_turns": calls, "result": text_of(&content), "usage": totals.json(),
                    }));
                    finished = true;
                    break;
                }
            }
        }
        if !finished && stop.is_none() {
            transcript.emit(&json!({
                "type": "result", "subtype": "error_max_turns", "is_error": true,
                "num_turns": calls, "usage": totals.json(),
            }));
        }
        let graceful = !matches!(
            stop,
            Some(Stop::Failure(
                FailureKind::Cancelled { .. } | FailureKind::Timeout { .. }
            ))
        );
        let (gain, sandbox_exit, stderr) = server.shutdown(self.launcher.as_ref(), graceful);
        if let Some(line) = gain {
            transcript.raw(&line);
        }
        let Transcript {
            trace,
            parser,
            limiter,
            ..
        } = transcript;
        if let Some(trace) = trace {
            trace.finish();
        }
        let parsed = parser.finish(None, stderr_tail(&stderr, redactor));
        let (checkpoints, checkpoints_dropped) = limiter.finish();
        let outcome = if sandbox_exit.oom_killed {
            RunOutcome::Failed(FailureKind::OutOfMemory {
                after_ms: elapsed_ms(),
            })
        } else {
            match stop {
                Some(Stop::Failure(kind)) => RunOutcome::Failed(kind),
                None => parsed.outcome,
            }
        };
        RunResult {
            outcome,
            session_id: None,
            num_turns: parsed.num_turns.or(Some(calls)),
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

    /// Llamada en otro hilo para poder cortar por cancelación o tope sin esperar a la red. Si
    /// falla, devuelve también el mensaje parcial (id, modelo y uso) que ya había llegado.
    fn call_api(
        &self,
        client: &Arc<MessagesClient>,
        body: Value,
        api_key: &str,
        remaining: Duration,
        request: &RunRequest,
        started: Instant,
    ) -> Result<Value, Box<(FailureKind, Option<Value>)>> {
        let progress = Arc::new(Mutex::new(None));
        let partial = || progress.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.call_api_inner(
            client, body, api_key, remaining, request, started, &progress,
        )
        .map_err(|kind| Box::new((kind, partial())))
    }

    #[allow(clippy::too_many_arguments)]
    fn call_api_inner(
        &self,
        client: &Arc<MessagesClient>,
        body: Value,
        api_key: &str,
        remaining: Duration,
        request: &RunRequest,
        started: Instant,
        progress: &Arc<Mutex<Option<Value>>>,
    ) -> Result<Value, FailureKind> {
        let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (tx, rx) = mpsc::channel();
        let (client, key) = (Arc::clone(client), api_key.to_owned());
        let sink = Arc::clone(progress);
        thread::spawn(move || {
            let _ = tx.send(client.create(&body, &key, remaining, &sink));
        });
        let deadline = Instant::now() + remaining;
        loop {
            if request.cancel.is_cancelled() {
                return Err(FailureKind::Cancelled {
                    after_ms: elapsed_ms(),
                });
            }
            if Instant::now() >= deadline {
                return Err(FailureKind::Timeout {
                    after_ms: elapsed_ms(),
                });
            }
            match rx.recv_timeout(POLL) {
                Ok(Ok(message)) => return Ok(message),
                Ok(Err(failure)) => {
                    return Err(match failure {
                        ApiFailure::Auth { message } => FailureKind::NotLoggedIn { message },
                        ApiFailure::RateLimited { message } => FailureKind::RateLimited { message },
                        ApiFailure::Api { code, message } => FailureKind::Api { code, message },
                        ApiFailure::Timeout => FailureKind::Timeout {
                            after_ms: elapsed_ms(),
                        },
                    });
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(FailureKind::Api {
                        code: "server_error".into(),
                        message: "la llamada a la API terminó sin respuesta".into(),
                    });
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_tools(
        &self,
        content: &Value,
        request: &RunRequest,
        pep: &ak_policy::pep::PepConfig,
        server: &mut ToolServer,
        redactor: &SandboxEnv,
        deadline: Instant,
        started: Instant,
    ) -> ToolTurn {
        let mut turn = ToolTurn::default();
        let blocks = content.as_array().cloned().unwrap_or_default();
        for block in blocks.iter().filter(|b| b["type"] == "tool_use") {
            let id = block["id"].as_str().unwrap_or_default().to_owned();
            let name = block["name"].as_str().unwrap_or_default();
            let (text, is_error) = self.run_tool(
                &mut turn,
                request,
                pep,
                server,
                deadline,
                started,
                name,
                &block["input"],
                &id,
            );
            turn.results.push(json!({
                "type": "tool_result", "tool_use_id": id, "content": redactor.redact(&text), "is_error": is_error,
            }));
        }
        turn
    }

    /// Una llamada: PEP, pedido al servidor y texto del `tool_result` (`true` = error).
    #[allow(clippy::too_many_arguments)]
    fn run_tool(
        &self,
        turn: &mut ToolTurn,
        request: &RunRequest,
        pep: &ak_policy::pep::PepConfig,
        server: &mut ToolServer,
        deadline: Instant,
        started: Instant,
        name: &str,
        input: &Value,
        id: &str,
    ) -> (String, bool) {
        let elapsed_ms = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if turn.end.is_some() || turn.fatal.is_some() {
            return (
                "AgentKernel: no se ejecutó, la corrida termina.".into(),
                true,
            );
        }
        if !request.tools.iter().any(|t| t == name) {
            return (
                format!("la herramienta {name} no está disponible en esta corrida"),
                true,
            );
        }
        match decide(pep, name, input, id) {
            PepVerdict::Deny(text) => return (text, true),
            PepVerdict::End(text) => {
                turn.end = Some(text.clone());
                return (text, true);
            }
            PepVerdict::Allow => {}
        }
        let call = match tools::server_request(name, input, self.config.tool_timeout_secs) {
            Ok(call) => call,
            Err(text) => return (text, true),
        };
        let timeout = Duration::from_secs(self.config.tool_timeout_secs);
        match server.call(call, timeout, &request.cancel, deadline) {
            Wait::Reply(reply) => {
                let mut text = reply["output"].as_str().unwrap_or_default().to_owned();
                if reply["truncated"] == true {
                    text.push_str(&format!(
                        "\n[AgentKernel: salida recortada en origen a {} bytes]",
                        self.config.max_tool_output_bytes
                    ));
                }
                if let Some(code) = reply["exit"].as_i64().filter(|c| *c != 0) {
                    text.push_str(&format!("\n[código de salida {code}]"));
                }
                (text, reply["ok"] != true)
            }
            Wait::Cancelled => {
                server.kill(self.launcher.as_ref());
                turn.fatal = Some(FailureKind::Cancelled {
                    after_ms: elapsed_ms(),
                });
                ("AgentKernel: corrida cancelada".into(), true)
            }
            Wait::TimedOut => {
                server.kill(self.launcher.as_ref());
                turn.fatal = Some(FailureKind::Timeout {
                    after_ms: elapsed_ms(),
                });
                ("AgentKernel: venció el tiempo de la corrida".into(), true)
            }
            Wait::Lost(message) => {
                turn.fatal = Some(FailureKind::Execution {
                    subtype: "tool_server_lost".into(),
                    errors: vec![message.clone()],
                });
                (format!("AgentKernel: {message}"), true)
            }
        }
    }
}

#[derive(Default)]
struct ToolTurn {
    results: Vec<Value>,
    /// La corrida termina tras este turno (aprobación requerida o herramienta larga).
    end: Option<String>,
    fatal: Option<FailureKind>,
}

enum PepVerdict {
    Allow,
    Deny(String),
    End(String),
}

/// PEP en el host (ADR-0045 + ADR-0069): misma decisión que `ak-pep` y la misma línea en el log
/// que el worker convierte en `policy.decided`. Falla cerrado: si el log no se puede escribir,
/// no se ejecuta.
fn decide(pep: &ak_policy::pep::PepConfig, name: &str, input: &Value, id: &str) -> PepVerdict {
    let started = Instant::now();
    let event = json!({"tool_name": name, "tool_input": input, "tool_use_id": id}).to_string();
    let mut response = ak_policy::pep::decide_hook(pep, event.as_bytes());
    response.record.elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    if let Err(e) = append_record(Path::new(&pep.log_file), &response.record) {
        return PepVerdict::Deny(format!(
            "AgentKernel PEP: no se pudo registrar la decisión ({e}); por seguridad la herramienta no se ejecuta."
        ));
    }
    if response.exit_code != 0 {
        return PepVerdict::Deny(response.stderr.trim().to_owned());
    }
    let out: Value = serde_json::from_str(response.stdout.trim()).unwrap_or(Value::Null);
    if out["continue"] == false {
        let reason = out["stopReason"]
            .as_str()
            .unwrap_or("AgentKernel PEP: la corrida termina acá.")
            .to_owned();
        return PepVerdict::End(reason);
    }
    if out["hookSpecificOutput"]["permissionDecision"] == "deny" {
        return PepVerdict::Deny(
            out["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap_or("AgentKernel PEP: acción denegada.")
                .to_owned(),
        );
    }
    PepVerdict::Allow
}

fn append_record(path: &Path, record: &ak_policy::pep::PepRecord) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut line = serde_json::to_string(record).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(line.as_bytes())
}

fn stderr_tail(buf: &[u8], redactor: &SandboxEnv) -> String {
    let redacted = redactor.redact(&String::from_utf8_lossy(buf));
    let mut start = redacted.len().saturating_sub(STDERR_TAIL_BYTES);
    while !redacted.is_char_boundary(start) {
        start += 1;
    }
    redacted[start..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_url_is_https_or_loopback_http() {
        for ok in [
            "https://api.anthropic.com",
            "http://127.0.0.1:4010",
            "http://localhost",
            "http://[::1]:9",
        ] {
            assert!(api_url_allowed(ok), "{ok}");
        }
        for bad in [
            "http://api.anthropic.com",
            "http://127.0.0.1.evil.com",
            "ftp://x",
            "https://u:p@x",
            "http://localhost.evil:80",
            "",
        ] {
            assert!(!api_url_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn config_defaults_off_and_validates() {
        let c = OwnLoopConfig::from_toml_str("[own_loop]\n").unwrap();
        assert!(!c.enabled);
        assert_eq!(c.api_url, DEFAULT_API_URL);
        assert!(
            OwnLoopConfig::from_toml_str(
                "[own_loop]\nenabled = true\napi_url = \"http://10.0.0.1\"\n"
            )
            .is_err()
        );
        let leaky_url = "https://usuario-secreto:clave-secreta-123@api.anthropic.com";
        let err = OwnLoopConfig::from_toml_str(&format!(
            "[own_loop]\nenabled = true\napi_url = {leaky_url:?}\n"
        ))
        .unwrap_err();
        assert!(err.contains("api_url"), "{err}");
        for leaked in [leaky_url, "usuario-secreto", "clave-secreta-123"] {
            assert!(!err.contains(leaked), "error filtró {leaked}: {err}");
        }
        assert!(OwnLoopConfig::from_toml_str("[own_loop]\nmax_tokens = 0\n").is_err());
        assert!(OwnLoopConfig::from_toml_str("[own_loop]\nnope = 1\n").is_err());
        assert!(
            !OwnLoopConfig::load(Path::new("/no/existe/own_loop.toml"))
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn the_policy_draft_parses_and_is_off() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies/own_loop.toml.example");
        let c = OwnLoopConfig::load(&path).unwrap();
        assert_eq!(c, OwnLoopConfig::default());
    }

    #[test]
    fn breakpoint_goes_on_the_last_block_only() {
        let msgs = vec![
            json!({"role": "user", "content": [{"type": "text", "text": "a"}]}),
            json!({"role": "assistant", "content": [{"type": "text", "text": "b"}]}),
            json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "c"}]}),
        ];
        let marker = json!({"type": "ephemeral"});
        let out = with_breakpoint(&msgs, Some(&marker));
        assert!(out[0]["content"][0].get("cache_control").is_none());
        assert_eq!(out[2]["content"][0]["cache_control"], marker);
        assert!(msgs[2]["content"][0].get("cache_control").is_none());
    }

    #[test]
    fn host_path_maps_through_mounts() {
        let mounts = [Mount {
            host: "/h/in".into(),
            target: "/ak".into(),
            read_only: true,
        }];
        assert_eq!(
            host_path(&mounts, Path::new("/ak/l0_l1.txt")),
            PathBuf::from("/h/in/l0_l1.txt")
        );
        assert_eq!(host_path(&[], Path::new("/x/y")), PathBuf::from("/x/y"));
    }
}
