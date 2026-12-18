//! Capa anticorrupción: eventos stream-json de Claude Code → `RunUsage` y `RunOutcome`.
//! Formato asumido y verificado en `docs/reference/claude-code-headless.md`.

use std::collections::{BTreeMap, HashMap, HashSet};

use ak_domain::{QuotaSample, QuotaStatus, Utilization};
use chrono::DateTime;
use serde::Deserialize;
use serde_json::Value;

use crate::declared::{
    CHECKPOINT_MARKER, CHECKPOINT_MAX_CHARS, STATUS_MARKER, StatusLine, checkpoint_lines, clean,
    status_line,
};
use crate::env::SandboxEnv;
use crate::handoff::{HANDOFF_MAX_ITEM_CHARS, HANDOFF_MAX_ITEMS, TranscriptNotes, clip};
use crate::port::{FailureKind, RunOutcome};
use crate::usage::{READ_GUARD_MARKER, RtkGain, RunUsage, TokenCounts, TurnUsage};

/// Línea que el sandbox agrega a stdout al terminar la CLI con `rtk gain --format json`
/// (E3-S3, ADR-0029). No es de la CLI: la escribe el epílogo del contenedor.
pub(crate) const RTK_GAIN_TYPE: &str = "ak_rtk_gain";

/// Modelo de los mensajes que la CLI fabrica para mostrar un error de API (sin llamada real).
const SYNTHETIC_MODEL: &str = "<synthetic>";
const EXCERPT_LEN: usize = 120;
/// Herramientas de la CLI que escriben archivos, y el campo con la ruta (handoff, E4-S4).
const FILE_TOOLS: [(&str, &str); 4] = [
    ("Edit", "file_path"),
    ("Write", "file_path"),
    ("MultiEdit", "file_path"),
    ("NotebookEdit", "notebook_path"),
];

#[derive(Deserialize, Default)]
struct ApiUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_creation: Option<CacheCreation>,
}

/// Desglose por TTL. `ephemeral_5m_input_tokens` no se lee: 5m es el resto del total.
#[derive(Deserialize, Default)]
struct CacheCreation {
    #[serde(default)]
    ephemeral_1h_input_tokens: u64,
}

impl ApiUsage {
    fn counts(&self) -> TokenCounts {
        let total = self.cache_creation_input_tokens;
        // Sin desglose, la escritura se toma como 5m (el TTL por defecto de la CLI).
        let w1h = self
            .cache_creation
            .as_ref()
            .map_or(0, |c| c.ephemeral_1h_input_tokens.min(total));
        TokenCounts {
            input: self.input_tokens,
            cache_write_5m: total - w1h,
            cache_write_1h: w1h,
            cache_read: self.cache_read_input_tokens,
            output: self.output_tokens,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ModelUsageJson {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
}

#[derive(Deserialize)]
struct AssistantEvent {
    message: AssistantMessage,
    #[serde(default)]
    parent_tool_use_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Deserialize)]
struct AssistantMessage {
    id: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    usage: Option<ApiUsage>,
    #[serde(default)]
    content: Vec<Value>,
}

#[derive(Deserialize)]
struct ResultEvent {
    subtype: String,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    num_turns: Option<u32>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default)]
    usage: Option<ApiUsage>,
    #[serde(default, rename = "modelUsage")]
    model_usage: Option<BTreeMap<String, ModelUsageJson>>,
    #[serde(default)]
    errors: Option<Vec<String>>,
    #[serde(default)]
    api_error_status: Option<i64>,
}

#[derive(Deserialize)]
struct RateLimitEvent {
    rate_limit_info: RateLimitInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RateLimitInfo {
    status: String,
    #[serde(default)]
    resets_at: Option<i64>,
    #[serde(default)]
    rate_limit_type: Option<String>,
    /// Fracción usada de la ventana (0..1) en formato heredado. Puede no venir (ADR-0033 §1, H3).
    #[serde(default)]
    utilization: Option<f64>,
    /// Formato real de la CLI (2.1.292): mapa por ventana con `{ utilization, resetsAt }`.
    /// Se conserva como `Value` para que un valor mal formado no haga perder la muestra ni
    /// la señal `rejected`.
    #[serde(default)]
    unified_windows: Option<Value>,
}

impl RateLimitInfo {
    fn window(&self) -> Option<&serde_json::Map<String, Value>> {
        let key = self.rate_limit_type.as_deref()?;
        self.unified_windows
            .as_ref()?
            .as_object()?
            .get(key)?
            .as_object()
    }

    fn effective_utilization(&self) -> Option<f64> {
        self.utilization
            .or_else(|| self.window()?.get("utilization")?.as_f64())
    }

    fn effective_resets_at(&self) -> Option<i64> {
        self.resets_at
            .or_else(|| self.window()?.get("resetsAt")?.as_i64())
    }
}

#[derive(Deserialize)]
struct SystemEvent {
    #[serde(default)]
    subtype: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

struct LimitSignal {
    resets_at: Option<i64>,
    limit_type: Option<String>,
}

struct ApiErrorSignal {
    code: String,
    text: String,
}

#[derive(Default)]
pub(crate) struct StreamParser {
    turns: Vec<TurnUsage>,
    by_message: HashMap<String, usize>,
    session_id: Option<String>,
    result: Option<ResultEvent>,
    limit: Option<LimitSignal>,
    api_error: Option<ApiErrorSignal>,
    corrupt: Option<(usize, String)>,
    rtk: Option<RtkGain>,
    /// `tool_use` de `Read` vistos, para contar los que la guarda bloqueó (E3-S6).
    read_tool_uses: HashSet<String>,
    read_guard_blocks: u64,
    quota: Vec<QuotaSample>,
    /// Para el handoff (E4-S4): archivos escritos (sin repetir) y la última lista de tareas.
    files_touched: Vec<String>,
    files_seen: HashSet<String>,
    todos: Option<(Vec<String>, Vec<String>)>,
    /// `AK-CHECKPOINT` del loop principal todavía no entregados al arnés (ya limpios), y los
    /// `(mensaje, línea)` vistos: la CLI puede repetir un bloque con el mismo id (E7-S7).
    checkpoints: Vec<String>,
    checkpoints_seen: HashSet<(String, String)>,
    /// Turno del loop principal que todavía puede recibir eventos (índice en `turns`).
    open_turn: Option<usize>,
    /// Entorno con el que se redacta la línea corrupta antes de recortarla: recortar
    /// primero podría partir un secreto y dejar un fragmento que ya no coincide.
    redactor: SandboxEnv,
}

pub(crate) struct Parsed {
    pub outcome: RunOutcome,
    pub session_id: Option<String>,
    pub num_turns: Option<u32>,
    pub usage: RunUsage,
    pub needs_human: Option<String>,
    pub notes: TranscriptNotes,
    /// Texto final completo (redactado, hasta `MAX_FINAL_TEXT_BYTES`) para la salida
    /// estructurada del planner (E8-S4); el handoff usa el resumen de `notes`.
    pub final_text: Option<String>,
    pub status: Option<StatusLine>,
}

/// Marcador con el que el agente pide criterio humano (ADR-0034 §4).
pub(crate) const NEEDS_HUMAN_MARKER: &str = "AK-NEEDS-HUMAN:";
/// Tope de la pregunta, en caracteres.
pub(crate) const NEEDS_HUMAN_MAX: usize = 500;

/// Texto final redactado y acotado a [`crate::MAX_FINAL_TEXT_BYTES`] (redactar antes de recortar,
/// como la pregunta). Un texto más largo se corta en un límite de carácter: quien lo valida ve
/// que llegó al tope y lo rechaza.
pub(crate) fn bounded_final_text(text: &str, redactor: &SandboxEnv) -> String {
    let redacted = redactor.redact(text);
    let mut end = redacted.len().min(crate::MAX_FINAL_TEXT_BYTES);
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

/// Última línea `AK-NEEDS-HUMAN: <pregunta>` del texto final del agente. La pregunta se
/// redacta con el entorno antes de recortarla (recortar primero podría partir un secreto) y
/// los caracteres de control pasan a espacios. Una pregunta vacía no cuenta.
pub(crate) fn needs_human_question(text: &str, redactor: &SandboxEnv) -> Option<String> {
    let line = text
        .lines()
        .rev()
        .find_map(|l| l.trim_start().strip_prefix(NEEDS_HUMAN_MARKER))?;
    let redacted = redactor.redact(line.trim());
    let question: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(NEEDS_HUMAN_MAX)
        .collect();
    let question = question.trim().to_owned();
    (!question.is_empty()).then_some(question)
}

impl StreamParser {
    pub fn new(redactor: SandboxEnv) -> Self {
        Self {
            redactor,
            ..Self::default()
        }
    }

    /// Procesa una línea de stdout (numerada desde 1). Una línea inválida marca la corrida
    /// como corrupta pero no detiene el parseo: el uso posterior también se cuenta.
    ///
    /// Devuelve el turno del loop principal que cerró con esta línea, si alguno: lo cierra el
    /// `tool_result` siguiente (`user`), el `result` o un mensaje con otro id (ADR-0030).
    pub fn feed(&mut self, line_no: usize, line: &str) -> Option<TurnUsage> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        let value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                self.mark_corrupt(line_no, line);
                return None;
            }
        };
        let kind = value.get("type").and_then(Value::as_str).map(str::to_owned);
        let before = self.open_turn;
        let ok = match kind.as_deref() {
            Some("assistant") => self.on_assistant(value),
            Some("result") => self.on_result(value),
            Some("rate_limit_event") => self.on_rate_limit(value),
            Some("system") => self.on_system(value),
            Some(RTK_GAIN_TYPE) => {
                self.on_rtk_gain(&value);
                true
            }
            Some("user") => {
                self.on_user(&value);
                true
            }
            // stream_event y tipos nuevos no aportan uso.
            Some(_) => true,
            None => false,
        };
        if !ok {
            self.mark_corrupt(line_no, line);
        }
        if matches!(kind.as_deref(), Some("user" | "result")) {
            self.open_turn = None;
        }
        match before {
            Some(i) if self.open_turn != Some(i) => self.turns.get(i).cloned(),
            _ => None,
        }
    }

    /// Cuenta los `Read` que denegó la guarda: `tool_result` con error de un `tool_use` de
    /// `Read` cuyo texto lleva el marcador. Cada `tool_use` cuenta una vez.
    fn on_user(&mut self, value: &Value) {
        let Some(blocks) = value.pointer("/message/content").and_then(Value::as_array) else {
            return;
        };
        for block in blocks {
            if block.get("type").and_then(Value::as_str) != Some("tool_result")
                || block.get("is_error").and_then(Value::as_bool) != Some(true)
            {
                continue;
            }
            let text = match block.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(parts)) => message_text(parts),
                _ => continue,
            };
            if text.contains(READ_GUARD_MARKER)
                && let Some(id) = block.get("tool_use_id").and_then(Value::as_str)
                && self.read_tool_uses.remove(id)
            {
                self.read_guard_blocks += 1;
            }
        }
    }

    fn mark_corrupt(&mut self, line_no: usize, line: &str) {
        if self.corrupt.is_none() {
            let excerpt: String = self
                .redactor
                .redact(line)
                .chars()
                .take(EXCERPT_LEN)
                .collect();
            self.corrupt = Some((line_no, excerpt));
        }
    }

    /// `raw` es la salida de `rtk gain --format json` como texto. Si no se entiende se ignora:
    /// es una métrica, no puede volver corrupta la corrida. Gana la última línea.
    fn on_rtk_gain(&mut self, value: &Value) {
        let summary = value
            .get("raw")
            .and_then(Value::as_str)
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .and_then(|v| v.get("summary").cloned());
        let Some(summary) = summary else { return };
        let field = |name: &str| summary.get(name).and_then(Value::as_u64);
        if let (Some(commands), Some(input), Some(output), Some(saved)) = (
            field("total_commands"),
            field("total_input"),
            field("total_output"),
            field("total_saved"),
        ) {
            self.rtk = Some(RtkGain {
                commands,
                input_tokens: input,
                output_tokens: output,
                saved_tokens: saved,
            });
        }
    }

    fn on_system(&mut self, value: Value) -> bool {
        let Ok(ev) = serde_json::from_value::<SystemEvent>(value) else {
            return false;
        };
        if ev.subtype.as_deref() == Some("init") && self.session_id.is_none() {
            self.session_id = ev.session_id;
        }
        true
    }

    fn on_assistant(&mut self, value: Value) -> bool {
        let Ok(ev) = serde_json::from_value::<AssistantEvent>(value) else {
            return false;
        };
        if self.session_id.is_none() {
            self.session_id = ev.session_id.clone();
        }
        for block in &ev.message.content {
            if block.get("type").and_then(Value::as_str) == Some("tool_use")
                && block.get("name").and_then(Value::as_str) == Some("Read")
                && let Some(id) = block.get("id").and_then(Value::as_str)
            {
                self.read_tool_uses.insert(id.to_owned());
            }
        }
        self.note_tool_uses(&ev.message.content, ev.parent_tool_use_id.is_none());
        if ev.parent_tool_use_id.is_none() && ev.message.model != SYNTHETIC_MODEL {
            self.note_checkpoints(&ev.message.id, &ev.message.content);
        }
        if let Some(code) = ev.error {
            self.api_error = Some(ApiErrorSignal {
                code,
                text: message_text(&ev.message.content),
            });
        }
        // Los subagentes no entran en el total del loop principal; los cubre modelUsage.
        if ev.parent_tool_use_id.is_some() || ev.message.model == SYNTHETIC_MODEL {
            return true;
        }
        let counts = ev.message.usage.as_ref().map(ApiUsage::counts);
        let Some(counts) = counts else { return true };
        // La CLI emite un evento por bloque de contenido con el mismo id y el uso repetido:
        // se queda el máximo campo a campo de cada mensaje, nunca la suma ni el último (un
        // evento tardío con menos salida no puede achicar lo ya medido).
        match self.by_message.get(&ev.message.id) {
            Some(&i) => {
                let prev = self.turns[i].counts;
                self.turns[i].counts = prev.max_each(&counts);
            }
            None => {
                self.open_turn = Some(self.turns.len());
                self.by_message
                    .insert(ev.message.id.clone(), self.turns.len());
                self.turns.push(TurnUsage {
                    message_id: ev.message.id,
                    model: ev.message.model,
                    counts,
                });
            }
        }
        true
    }

    /// Datos del handoff de los `tool_use`: rutas escritas (también de subagentes) y la
    /// última lista de `TodoWrite` del loop principal. Todo se redacta antes de recortarlo.
    fn note_tool_uses(&mut self, content: &[Value], main_loop: bool) {
        for block in content {
            if block.get("type").and_then(Value::as_str) != Some("tool_use") {
                continue;
            }
            let name = block
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let input = block.get("input");
            if let Some((_, field)) = FILE_TOOLS.iter().find(|(tool, _)| *tool == name)
                && let Some(path) = input.and_then(|i| i.get(*field)).and_then(Value::as_str)
                && self.files_touched.len() < HANDOFF_MAX_ITEMS
            {
                let path = clip(&self.redactor.redact(path), HANDOFF_MAX_ITEM_CHARS);
                if !path.is_empty() && self.files_seen.insert(path.clone()) {
                    self.files_touched.push(path);
                }
            }
            if main_loop
                && name == "TodoWrite"
                && let Some(todos) = input.and_then(|i| i.get("todos")).and_then(Value::as_array)
            {
                let mut done = Vec::new();
                let mut pending = Vec::new();
                for todo in todos.iter().take(HANDOFF_MAX_ITEMS) {
                    let Some(content) = todo.get("content").and_then(Value::as_str) else {
                        continue;
                    };
                    let text = clip(&self.redactor.redact(content), HANDOFF_MAX_ITEM_CHARS);
                    if text.is_empty() {
                        continue;
                    }
                    match todo.get("status").and_then(Value::as_str) {
                        Some("completed") => done.push(text),
                        _ => pending.push(text),
                    }
                }
                self.todos = Some((done, pending));
            }
        }
    }

    /// Líneas `AK-CHECKPOINT:` de los bloques de texto del loop principal (E7-S7).
    fn note_checkpoints(&mut self, message_id: &str, content: &[Value]) {
        for block in content {
            if block.get("type").and_then(Value::as_str) != Some("text") {
                continue;
            }
            let Some(text) = block.get("text").and_then(Value::as_str) else {
                continue;
            };
            for line in checkpoint_lines(text) {
                let line = clean(line, &self.redactor, CHECKPOINT_MAX_CHARS);
                if !line.is_empty()
                    && self
                        .checkpoints_seen
                        .insert((message_id.to_owned(), line.clone()))
                {
                    self.checkpoints.push(line);
                }
            }
        }
    }

    /// Checkpoints nuevos desde la última llamada, en orden de llegada.
    pub fn take_checkpoints(&mut self) -> Vec<String> {
        std::mem::take(&mut self.checkpoints)
    }

    fn on_rate_limit(&mut self, value: Value) -> bool {
        let Ok(ev) = serde_json::from_value::<RateLimitEvent>(value) else {
            return false;
        };
        let info = &ev.rate_limit_info;
        let resets_at = info.effective_resets_at();
        if let Some(status) = QuotaStatus::parse(&info.status) {
            // Un tipo con caracteres raros no se guarda tal cual: es un dato de terceros.
            let limit_type = info
                .rate_limit_type
                .as_deref()
                .filter(|t| {
                    !t.is_empty()
                        && t.len() <= 64
                        && t.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
                .unwrap_or("unknown");
            self.quota.push(QuotaSample {
                limit_type: limit_type.to_owned(),
                status,
                utilization: info.effective_utilization().and_then(Utilization::new),
                resets_at: resets_at.and_then(|t| DateTime::from_timestamp(t, 0)),
            });
        }
        if ev.rate_limit_info.status == "rejected" {
            self.limit = Some(LimitSignal {
                resets_at,
                limit_type: ev.rate_limit_info.rate_limit_type,
            });
        }
        true
    }

    fn on_result(&mut self, value: Value) -> bool {
        let Ok(ev) = serde_json::from_value::<ResultEvent>(value) else {
            return false;
        };
        if ev.session_id.is_some() {
            self.session_id = ev.session_id.clone();
        }
        self.result = Some(ev);
        true
    }

    pub fn finish(self, exit_code: Option<i32>, stderr_tail: String) -> Parsed {
        let reported_main_loop = self
            .result
            .as_ref()
            .and_then(|r| r.usage.as_ref())
            .map(ApiUsage::counts);
        let reported_by_model = self
            .result
            .as_ref()
            .and_then(|r| r.model_usage.as_ref())
            .map(|m| {
                m.iter()
                    .map(|(model, u)| {
                        let counts = TokenCounts {
                            input: u.input_tokens,
                            cache_write_5m: u.cache_creation_input_tokens,
                            cache_write_1h: 0,
                            cache_read: u.cache_read_input_tokens,
                            output: u.output_tokens,
                        };
                        (model.clone(), counts)
                    })
                    .filter(|(model, c)| model != SYNTHETIC_MODEL && !c.is_zero())
                    .collect()
            })
            .unwrap_or_default();
        let outcome = self.outcome(exit_code, stderr_tail);
        // Solo el texto final de una corrida que no terminó en error.
        let needs_human = self
            .result
            .as_ref()
            .filter(|r| !r.is_error)
            .and_then(|r| r.result.as_deref())
            .and_then(|text| needs_human_question(text, &self.redactor));
        // Estado declarado (ADR-0036 §1): del mismo texto final, nunca de un error.
        let status = self
            .result
            .as_ref()
            .filter(|r| !r.is_error)
            .and_then(|r| r.result.as_deref())
            .and_then(|text| status_line(text, &self.redactor));
        // El resumen del agente se redacta completo antes de recortarlo (lo recorta el handoff).
        // Sin las líneas `AK-NEEDS-HUMAN`: la pregunta solo vuelve a L2 en el wake que la
        // contesta (L-370), nunca por el handoff.
        let final_text = self
            .result
            .as_ref()
            .filter(|r| !r.is_error)
            .and_then(|r| r.result.as_deref())
            .map(|text| {
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|l| {
                        // Los marcadores son canales de control: cada uno entra por su camino
                        // (L-491); el checkpoint, como campo propio del handoff (E7-S7).
                        let l = l.trim_start();
                        ![NEEDS_HUMAN_MARKER, STATUS_MARKER, CHECKPOINT_MARKER]
                            .iter()
                            .any(|m| l.starts_with(m))
                    })
                    .collect();
                self.redactor.redact(&kept.join("\n"))
            });
        let full_text = self
            .result
            .as_ref()
            .filter(|r| !r.is_error)
            .and_then(|r| r.result.as_deref())
            .map(|text| bounded_final_text(text, &self.redactor));
        let (todos_done, todos_pending) = self.todos.unwrap_or_default();
        Parsed {
            notes: TranscriptNotes {
                final_text,
                files_touched: self.files_touched,
                todos_done,
                todos_pending,
            },
            needs_human,
            final_text: full_text,
            status,
            outcome,
            session_id: self.session_id,
            num_turns: self.result.as_ref().and_then(|r| r.num_turns),
            usage: RunUsage {
                turns: self.turns,
                reported_main_loop,
                reported_by_model,
                rtk: self.rtk,
                read_guard_blocks: self.read_guard_blocks,
                quota: self.quota,
            },
        }
    }

    fn outcome(&self, exit_code: Option<i32>, stderr_tail: String) -> RunOutcome {
        // El texto del resultado solo se interpreta si es un error: una respuesta normal del
        // agente puede mencionar "/login" o "usage limit" sin que haya pasado nada.
        let result_text = self
            .result
            .as_ref()
            .filter(|r| r.is_error)
            .and_then(|r| r.result.clone())
            .unwrap_or_default();
        let api_code = self.api_error.as_ref().map(|e| e.code.as_str());
        let api_text = self.api_error.as_ref().map_or("", |e| e.text.as_str());

        if api_code == Some("authentication_failed")
            || is_login_text(&result_text)
            || is_login_text(api_text)
        {
            let message = first_non_empty(&[api_text, &result_text, "sin login"]);
            return RunOutcome::Failed(FailureKind::NotLoggedIn { message });
        }

        // Señal explícita de cuota: evento `rejected` o el texto de límite de la CLI.
        let text_reset = limit_reset_epoch(api_text).or_else(|| limit_reset_epoch(&result_text));
        if self.limit.is_some()
            || text_reset.is_some()
            || is_limit_text(&result_text)
            || is_limit_text(api_text)
        {
            return RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: self.limit.as_ref().and_then(|l| l.resets_at).or(text_reset),
                limit_type: self.limit.as_ref().and_then(|l| l.limit_type.clone()),
                message: first_non_empty(&[api_text, &result_text, "límite de uso"]),
            });
        }

        // 429 sin señal de cuota: el proveedor decide (`refine_outcome`).
        let status_429 = self.result.as_ref().and_then(|r| r.api_error_status) == Some(429);
        if api_code == Some("rate_limit") || status_429 {
            return RunOutcome::Failed(FailureKind::RateLimited {
                message: first_non_empty(&[api_text, &result_text, "rate limit (429)"]),
            });
        }

        if let Some((line, excerpt)) = &self.corrupt {
            return RunOutcome::Failed(FailureKind::CorruptOutput {
                line: *line,
                excerpt: excerpt.clone(),
            });
        }

        let Some(result) = &self.result else {
            return RunOutcome::Failed(FailureKind::MissingResult {
                exit_code,
                stderr_tail,
            });
        };

        match result.subtype.as_str() {
            "success" if !result.is_error => RunOutcome::Completed,
            "error_max_turns" => RunOutcome::MaxTurns,
            _ => match &self.api_error {
                Some(e) => RunOutcome::Failed(FailureKind::Api {
                    code: e.code.clone(),
                    message: e.text.clone(),
                }),
                None => RunOutcome::Failed(FailureKind::Execution {
                    subtype: result.subtype.clone(),
                    errors: match &result.errors {
                        Some(errors) => errors.clone(),
                        None => vec![result_text],
                    },
                }),
            },
        }
    }
}

fn message_text(content: &[Value]) -> String {
    content
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|b| b.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_login_text(s: &str) -> bool {
    s.contains("Not logged in") || s.contains("Invalid API key") || s.contains("Please run /login")
}

/// Formato heredado de la CLI: `"Claude AI usage limit reached|<epoch>"`.
pub(crate) fn limit_reset_epoch(s: &str) -> Option<i64> {
    let (head, tail) = s.split_once('|')?;
    if !head.to_lowercase().contains("usage limit reached") {
        return None;
    }
    let digits: String = tail
        .trim()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

fn is_limit_text(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.contains("usage limit") || (lower.contains("hit your") && lower.contains("limit"))
}

fn first_non_empty(candidates: &[&str]) -> String {
    candidates
        .iter()
        .find(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(lines: &[&str]) -> Parsed {
        let mut p = StreamParser::default();
        for (i, l) in lines.iter().enumerate() {
            p.feed(i + 1, l);
        }
        p.finish(Some(0), String::new())
    }

    #[test]
    fn handoff_notes_come_from_tool_uses_and_the_final_text() {
        let secret = "s3cr3t-valor-largo";
        let mut env = SandboxEnv::new();
        env.set("GH_TOKEN", secret);
        let assistant = |id: &str, parent: Option<&str>, content: serde_json::Value| {
            serde_json::json!({
                "type": "assistant", "parent_tool_use_id": parent,
                "message": {"id": id, "model": "m", "content": content,
                            "usage": {"input_tokens": 1, "output_tokens": 1}},
            })
            .to_string()
        };
        let tool = |name: &str, input: serde_json::Value| serde_json::json!([{"type": "tool_use", "id": "t", "name": name, "input": input}]);
        let lines = [
            assistant(
                "m1",
                None,
                tool("Edit", serde_json::json!({"file_path": "/w/a.rs"})),
            ),
            assistant(
                "m2",
                None,
                tool(
                    "Write",
                    serde_json::json!({"file_path": format!("/w/{secret}.txt")}),
                ),
            ),
            assistant(
                "m3",
                Some("t0"),
                tool(
                    "NotebookEdit",
                    serde_json::json!({"notebook_path": "/w/n.ipynb"}),
                ),
            ),
            assistant(
                "m4",
                None,
                tool("Edit", serde_json::json!({"file_path": "/w/a.rs"})),
            ),
            assistant(
                "m5",
                None,
                tool("Read", serde_json::json!({"file_path": "/w/leido.rs"})),
            ),
            assistant(
                "m6",
                None,
                tool(
                    "TodoWrite",
                    serde_json::json!({"todos": [
                {"content": "viejo", "status": "pending"}]}),
                ),
            ),
            assistant(
                "m7",
                Some("t0"),
                tool(
                    "TodoWrite",
                    serde_json::json!({"todos": [
                {"content": "del subagente", "status": "pending"}]}),
                ),
            ),
            assistant(
                "m8",
                None,
                tool(
                    "TodoWrite",
                    serde_json::json!({"todos": [
                {"content": "leer", "status": "completed"},
                {"content": format!("subir {secret}"), "status": "in_progress"},
                {"content": "probar", "status": "pending"}]}),
                ),
            ),
            serde_json::json!({"type": "result", "subtype": "success", "is_error": false,
                               "result": format!("Listo con {secret}\n  AK-NEEDS-HUMAN: ¿borro?")})
            .to_string(),
        ];
        let mut p = StreamParser::new(env);
        for (i, l) in lines.iter().enumerate() {
            p.feed(i + 1, l);
        }
        let notes = p.finish(Some(0), String::new()).notes;
        assert_eq!(notes.files_touched, ["/w/a.rs", "/w/***.txt", "/w/n.ipynb"]);
        assert_eq!(notes.todos_done, ["leer"]);
        assert_eq!(notes.todos_pending, ["subir ***", "probar"]);
        assert_eq!(notes.final_text.as_deref(), Some("Listo con ***"));
    }

    #[test]
    fn handoff_notes_are_bounded_and_skip_an_error_result() {
        let lines: Vec<String> = (0..(HANDOFF_MAX_ITEMS + 20))
            .map(|i| {
                serde_json::json!({"type": "assistant", "message": {"id": format!("m{i}"),
                    "model": "m", "content": [{"type": "tool_use", "id": "t", "name": "Write",
                    "input": {"file_path": format!("/w/{i}{}", "x".repeat(1_000))}}]}})
                .to_string()
            })
            .chain([
                serde_json::json!({"type": "result", "subtype": "error_during_execution",
                "is_error": true, "result": "falló"})
                .to_string(),
            ])
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let notes = parse(&refs).notes;
        assert_eq!(notes.files_touched.len(), HANDOFF_MAX_ITEMS);
        assert!(
            notes
                .files_touched
                .iter()
                .all(|f| f.chars().count() <= HANDOFF_MAX_ITEM_CHARS)
        );
        assert_eq!(notes.final_text, None);
    }

    #[test]
    fn checkpoints_come_from_main_loop_text_once_per_message() {
        let mut env = SandboxEnv::new();
        env.set("GH_TOKEN", "s3cr3t-valor-largo");
        let assistant = |id: &str, parent: Option<&str>, content: serde_json::Value| {
            serde_json::json!({"type": "assistant", "parent_tool_use_id": parent,
                "message": {"id": id, "model": "m", "content": content}})
            .to_string()
        };
        let text = |t: &str| serde_json::json!([{"type": "text", "text": t}]);
        let lines = [
            assistant(
                "m1",
                None,
                text("Leo.\nAK-CHECKPOINT: leí el repo, sigo con tests"),
            ),
            // El mismo bloque repetido con el mismo id no cuenta dos veces.
            assistant(
                "m1",
                None,
                text("AK-CHECKPOINT: leí el repo, sigo con tests"),
            ),
            assistant("m2", Some("toolu_1"), text("AK-CHECKPOINT: del subagente")),
            assistant(
                "m3",
                None,
                serde_json::json!([{"type": "tool_use", "id": "t", "name": "Bash",
                    "input": {"command": "echo AK-CHECKPOINT: falso"}}]),
            ),
            assistant(
                "m4",
                None,
                text("AK-CHECKPOINT: usé s3cr3t-valor-largo\nAK-CHECKPOINT:   "),
            ),
        ];
        let mut p = StreamParser::new(env);
        let mut seen = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            p.feed(i + 1, l);
            seen.extend(p.take_checkpoints());
        }
        assert_eq!(seen, ["leí el repo, sigo con tests", "usé ***"]);
        assert!(p.take_checkpoints().is_empty());
    }

    #[test]
    fn status_comes_only_from_a_successful_result() {
        let result = |is_error: bool, text: &str| {
            serde_json::json!({"type": "result", "subtype": if is_error { "error_during_execution" } else { "success" },
                "is_error": is_error, "result": text})
            .to_string()
        };
        let ok = parse(&[&result(
            false,
            "listo\nAK-STATUS: done_with_concerns — sin tests de carga",
        )]);
        let status = ok.status.unwrap();
        assert_eq!(status.status, crate::DeclaredStatus::DoneWithConcerns);
        assert_eq!(status.reason, "sin tests de carga");
        assert_eq!(parse(&[&result(true, "AK-STATUS: done — ok")]).status, None);
        assert_eq!(parse(&[&result(false, "sin línea")]).status, None);
    }

    #[test]
    fn needs_human_is_the_last_marker_line_of_a_successful_result() {
        let ok = |text: &str| {
            let line = serde_json::json!({
                "type": "result", "subtype": "success", "is_error": false, "result": text,
            })
            .to_string();
            parse(&[&line]).needs_human
        };
        assert_eq!(ok("hice algo\nlisto"), None);
        assert_eq!(
            ok("AK-NEEDS-HUMAN: vieja\nresumen\n  AK-NEEDS-HUMAN:  ¿borro la rama x?  "),
            Some("¿borro la rama x?".to_owned())
        );
        assert_eq!(ok("AK-NEEDS-HUMAN:   "), None);
        assert_eq!(
            ok(&format!("AK-NEEDS-HUMAN: {}", "q".repeat(900)))
                .unwrap()
                .chars()
                .count(),
            NEEDS_HUMAN_MAX
        );
        let error = serde_json::json!({
            "type": "result", "subtype": "error_during_execution", "is_error": true,
            "result": "AK-NEEDS-HUMAN: ¿sigo?",
        })
        .to_string();
        assert_eq!(parse(&[&error]).needs_human, None);
    }

    #[test]
    fn final_text_is_kept_only_for_a_successful_result_and_bounded() {
        let line = |is_error: bool, text: &str| {
            serde_json::json!({
                "type": "result", "subtype": if is_error { "error_during_execution" } else { "success" },
                "is_error": is_error, "result": text,
            })
            .to_string()
        };
        assert_eq!(
            parse(&[&line(false, "{\"issues\": []}")])
                .final_text
                .as_deref(),
            Some("{\"issues\": []}")
        );
        assert_eq!(parse(&[&line(true, "{}")]).final_text, None);
        // Un carácter de dos bytes justo en el tope no se parte.
        let long = format!(
            "{}ñ{}",
            "a".repeat(crate::MAX_FINAL_TEXT_BYTES - 1),
            "b".repeat(10)
        );
        let kept = parse(&[&line(false, &long)]).final_text.unwrap();
        assert_eq!(kept.len(), crate::MAX_FINAL_TEXT_BYTES - 1);
        let secret = "s3cr3t-token-del-plan";
        let env = SandboxEnv::new().with("AK_TOKEN", secret);
        assert!(!bounded_final_text(&format!("plan con {secret}"), &env).contains(secret));
    }

    #[test]
    fn needs_human_question_is_redacted_before_the_cap() {
        let secret = "s3cr3t-token-que-no-sale";
        let env = SandboxEnv::new().with("AK_TOKEN", secret);
        let q =
            needs_human_question(&format!("AK-NEEDS-HUMAN: uso {secret}\tpara x"), &env).unwrap();
        assert!(!q.contains(secret) && !q.contains('\t'), "{q}");
    }

    #[test]
    fn repeated_message_id_keeps_max_per_field_without_result() {
        let parsed = parse(&[
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[],"usage":{"input_tokens":5,"output_tokens":500}}}"#,
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[],"usage":{"input_tokens":5,"output_tokens":3}}}"#,
        ]);
        assert_eq!(parsed.usage.reported_main_loop, None);
        assert_eq!(parsed.usage.turn_total().output, 500);
        let ctx = crate::usage::LedgerContext {
            tenant_id: ak_domain::TenantId::from_uuid(Default::default()),
            run_id: ak_domain::RunId::from_uuid(Default::default()),
            role: "r".into(),
            profile: "p".into(),
            provider: "subscription".into(),
            default_model: "x".into(),
            provider_cost_micros: None,
        };
        let drafts = crate::usage::ledger_drafts(&ctx, &parsed.usage);
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].usage.output_tokens, 500);
    }

    #[test]
    fn rtk_gain_line_is_read_and_a_broken_one_is_not_corruption() {
        let ok = r#"{"type":"ak_rtk_gain","raw":"{\"summary\":{\"total_commands\":2,\"total_input\":4092,\"total_output\":1519,\"total_saved\":2573,\"avg_savings_pct\":62.8}}","history":"rtk git status"}"#;
        let broken = r#"{"type":"ak_rtk_gain","raw":"no es json"}"#;
        let success = r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1}"#;
        let parsed = parse(&[success, ok, broken]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(
            parsed.usage.rtk,
            Some(RtkGain {
                commands: 2,
                input_tokens: 4092,
                output_tokens: 1519,
                saved_tokens: 2573,
            })
        );
        assert_eq!(parse(&[success, broken]).usage.rtk, None);
        // QA D1: valores absurdos no rompen nada; `1e18` no es entero y se ignora.
        let float = r#"{"type":"ak_rtk_gain","raw":"{\"summary\":{\"total_commands\":1,\"total_input\":1e18,\"total_output\":0,\"total_saved\":1e18}}"}"#;
        assert_eq!(parse(&[success, float]).usage.rtk, None);
        let max = r#"{"type":"ak_rtk_gain","raw":"{\"summary\":{\"total_commands\":1,\"total_input\":18446744073709551615,\"total_output\":0,\"total_saved\":18446744073709551615}}"}"#;
        let parsed = parse(&[success, max]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.usage.rtk.and_then(|g| g.bytes_saved()), None);
    }

    #[test]
    fn legacy_limit_text_carries_reset_epoch() {
        assert_eq!(
            limit_reset_epoch("Claude AI usage limit reached|1791306000"),
            Some(1_791_306_000)
        );
        assert_eq!(limit_reset_epoch("otra cosa|123"), None);
        let parsed = parse(&[
            r#"{"type":"result","subtype":"success","is_error":true,"num_turns":1,"result":"Claude AI usage limit reached|1791306000"}"#,
        ]);
        assert!(matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: Some(1_791_306_000),
                ..
            })
        ));
    }

    #[test]
    fn bare_429_is_rate_limited_not_quota() {
        let parsed = parse(&[
            r#"{"type":"result","subtype":"success","is_error":true,"api_error_status":429,"num_turns":1,"result":"API Error: 429 rate_limit_error"}"#,
        ]);
        assert!(matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::RateLimited { .. })
        ));
    }

    #[test]
    fn repeated_message_id_counts_once() {
        let parsed = parse(&[
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}"#,
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[],"usage":{"input_tokens":5,"output_tokens":9}}}"#,
        ]);
        assert_eq!(parsed.usage.turns.len(), 1);
        assert_eq!(parsed.usage.turn_total().output, 9);
        assert_eq!(parsed.usage.turn_total().input, 5);
    }

    #[test]
    fn json_without_type_is_corrupt() {
        let parsed = parse(&[r#"{"hello":1}"#]);
        assert!(matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::CorruptOutput { line: 1, .. })
        ));
    }

    #[test]
    fn unknown_event_types_are_ignored() {
        let parsed = parse(&[
            r#"{"type":"stream_event","event":{}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":0,"session_id":"s"}"#,
        ]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
    }

    #[test]
    fn split_cache_creation_is_respected() {
        let parsed = parse(&[
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[],"usage":{"cache_creation_input_tokens":30,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20}}}}"#,
        ]);
        let t = parsed.usage.turn_total();
        assert_eq!((t.cache_write_5m, t.cache_write_1h), (10, 20));
    }

    #[test]
    fn a_turn_closes_with_the_next_tool_result_message_or_result() {
        let mut p = StreamParser::default();
        let a = |id: &str, out: u64| {
            format!(
                r#"{{"type":"assistant","message":{{"id":"{id}","model":"x","content":[],"usage":{{"input_tokens":5,"output_tokens":{out}}}}}}}"#
            )
        };
        let closed = |t: Option<TurnUsage>| t.map(|t| (t.message_id, t.counts.output));
        assert_eq!(closed(p.feed(1, &a("m1", 3))), None);
        assert_eq!(closed(p.feed(2, &a("m1", 9))), None);
        assert_eq!(
            closed(p.feed(
                3,
                r#"{"type":"user","message":{"role":"user","content":[]}}"#
            )),
            Some(("m1".into(), 9))
        );
        assert_eq!(closed(p.feed(4, &a("m2", 4))), None);
        assert_eq!(closed(p.feed(5, &a("m3", 1))), Some(("m2".into(), 4)));
        assert_eq!(
            closed(p.feed(
                6,
                r#"{"type":"result","subtype":"success","is_error":false}"#
            )),
            Some(("m3".into(), 1))
        );
        assert_eq!(
            closed(p.feed(
                7,
                r#"{"type":"user","message":{"role":"user","content":[]}}"#
            )),
            None
        );
    }

    #[test]
    fn counts_only_read_tool_uses_denied_by_the_guard() {
        let mut p = StreamParser::new(SandboxEnv::default());
        let lines = [
            r#"{"type":"assistant","message":{"id":"m1","model":"x","content":[{"type":"tool_use","id":"r1","name":"Read","input":{}},{"type":"tool_use","id":"b1","name":"Bash","input":{}},{"type":"tool_use","id":"r2","name":"Read","input":{}},{"type":"tool_use","id":"r3","name":"Read","input":{}}]}}"#,
            r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"r1","is_error":true,"content":"ak-read-guard: f tiene 2000 líneas"},{"type":"tool_result","tool_use_id":"b1","is_error":true,"content":"ak-read-guard: falso"},{"type":"tool_result","tool_use_id":"r2","is_error":false,"content":"ak-read-guard: texto del archivo"},{"type":"tool_result","tool_use_id":"r3","is_error":true,"content":[{"type":"text","text":"Hook: ak-read-guard: x"}]}]}}"#,
            r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"r1","is_error":true,"content":"ak-read-guard: repetido"}]}}"#,
        ];
        for (i, l) in lines.iter().enumerate() {
            p.feed(i + 1, l);
        }
        assert_eq!(p.finish(Some(0), String::new()).usage.read_guard_blocks, 2);
    }

    #[test]
    fn rate_limit_reads_unified_windows_real_format() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"seven_day","overageStatus":"rejected","overageDisabledReason":"org_level_disabled","isUsingOverage":false,"unifiedWindows":{"seven_day":{"utilization":0.05,"resetsAt":1797933600}}},"uuid":"c58506f8-af26-4b71-840e-5edf72d611c4","session_id":"0eb0cab0-9c39-4d31-9ba5-4c7b73bcbcf1"}"#,
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","rateLimitType":"five_hour","unifiedWindows":{"five_hour":{"utilization":0.82,"resetsAt":1797937200}}}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1}"#,
        ]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.usage.quota.len(), 2);
        let q0 = &parsed.usage.quota[0];
        assert_eq!(q0.limit_type, "seven_day");
        assert_eq!(q0.status, QuotaStatus::Allowed);
        assert_eq!(q0.utilization.map(Utilization::get), Some(0.05));
        assert_eq!(q0.resets_at.map(|t| t.timestamp()), Some(1_797_933_600));
        let q1 = &parsed.usage.quota[1];
        assert_eq!(q1.limit_type, "five_hour");
        assert_eq!(q1.status, QuotaStatus::AllowedWarning);
        assert_eq!(q1.utilization.map(Utilization::get), Some(0.82));
        assert_eq!(q1.resets_at.map(|t| t.timestamp()), Some(1_797_937_200));
    }

    #[test]
    fn rate_limit_keeps_legacy_top_level_utilization() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed_warning","resetsAt":1797933600,"rateLimitType":"five_hour","utilization":0.85}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1}"#,
        ]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.usage.quota.len(), 1);
        let q = &parsed.usage.quota[0];
        assert_eq!(q.limit_type, "five_hour");
        assert_eq!(q.utilization.map(Utilization::get), Some(0.85));
        assert_eq!(q.resets_at.map(|t| t.timestamp()), Some(1_797_933_600));
    }

    #[test]
    fn rate_limit_prefers_top_level_over_unified_windows() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"five_hour","utilization":0.30,"unifiedWindows":{"five_hour":{"utilization":0.90,"resetsAt":1797999999}}}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1}"#,
        ]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.usage.quota.len(), 1);
        let q = &parsed.usage.quota[0];
        assert_eq!(q.utilization.map(Utilization::get), Some(0.30));
        assert_eq!(q.resets_at.map(|t| t.timestamp()), Some(1_797_933_600));
    }

    #[test]
    fn rate_limit_ignores_other_windows_in_unified_windows() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"five_hour","unifiedWindows":{"seven_day":{"utilization":0.95,"resetsAt":1797999999}}}}"#,
            r#"{"type":"result","subtype":"success","is_error":false,"num_turns":1}"#,
        ]);
        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.usage.quota.len(), 1);
        let q = &parsed.usage.quota[0];
        assert_eq!(q.limit_type, "five_hour");
        assert_eq!(q.utilization, None);
        assert_eq!(q.resets_at.map(|t| t.timestamp()), Some(1_797_933_600));
    }

    #[test]
    fn rate_limit_tolerates_malformed_unified_windows() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"five_hour","unifiedWindows":"no-es-objeto"}}"#,
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"five_hour","unifiedWindows":["lista"]}}"#,
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed","resetsAt":1797933600,"rateLimitType":"five_hour","unifiedWindows":{"five_hour":"mal"}}}"#,
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","resetsAt":1797933600,"rateLimitType":"five_hour","unifiedWindows":{"five_hour":{"utilization":"mal","resetsAt":"mal"}}}}"#,
            r#"{"type":"result","subtype":"success","is_error":true,"result":"You've hit your limit"}"#,
        ]);
        assert!(matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: Some(1_797_933_600),
                limit_type: Some(ref t),
                ..
            }) if t == "five_hour"
        ));
        assert_eq!(parsed.usage.quota.len(), 4);
        assert!(parsed.usage.quota.iter().all(|q| q.utilization.is_none()));
        assert_eq!(parsed.usage.quota[3].status, QuotaStatus::Rejected);
    }

    #[test]
    fn rate_limit_rejected_reads_unified_windows() {
        let parsed = parse(&[
            r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected","rateLimitType":"five_hour","overageStatus":"rejected","overageDisabledReason":"org_level_disabled","isUsingOverage":false,"unifiedWindows":{"five_hour":{"utilization":1.0,"resetsAt":1797933600}}}}"#,
            r#"{"type":"result","subtype":"success","is_error":true,"result":"You've hit your limit"}"#,
        ]);
        assert!(matches!(
            parsed.outcome,
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: Some(1_797_933_600),
                limit_type: Some(ref t),
                ..
            }) if t == "five_hour"
        ));
        assert_eq!(parsed.usage.quota.len(), 1);
        let q = &parsed.usage.quota[0];
        assert_eq!(q.status, QuotaStatus::Rejected);
        assert_eq!(q.utilization.map(Utilization::get), Some(1.0));
        assert_eq!(q.resets_at.map(|t| t.timestamp()), Some(1_797_933_600));
    }

    /// Evidencia real (L-1005): traza de la CLI 2.1.292 capturada el 2026-12-18
    /// (`docs/evals/primera-corrida.md`, corrida `af57ca25-e46c-425f-9e96-87dd93153df2`,
    /// sin la línea `ak_rtk_gain` del relay).
    #[test]
    fn real_cli_2_1_292_trace_parses_partial_turn_output_and_quota() {
        let raw = include_str!("../../tests/fixtures/stream/real_2_1_292_hola.jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        let parsed = parse(&lines);

        assert_eq!(parsed.outcome, RunOutcome::Completed);
        assert_eq!(parsed.num_turns, Some(2));
        assert_eq!(parsed.usage.turns.len(), 2);
        // Los turnos informan salida parcial (16 + 118 = 134); `result` trae el total (198).
        assert_eq!(parsed.usage.turn_total().output, 134);
        assert_eq!(parsed.usage.matches_reported(), Some(true));
        let reported = parsed
            .usage
            .reported_main_loop
            .expect("result.usage presente");
        assert_eq!(reported.output, 198);

        let ctx = crate::usage::LedgerContext {
            tenant_id: ak_domain::TenantId::from_uuid(Default::default()),
            run_id: ak_domain::RunId::from_uuid(Default::default()),
            role: "dev".into(),
            profile: "dev-subscription".into(),
            provider: "subscription".into(),
            default_model: "claude-sonnet-5-5".into(),
            provider_cost_micros: Some(0),
        };
        let drafts = crate::usage::ledger_drafts(&ctx, &parsed.usage);
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].model, "claude-sonnet-5-5");
        assert_eq!(drafts[0].usage.input_tokens, 4);
        assert_eq!(drafts[0].usage.cache_write_tokens, 6_236);
        assert_eq!(
            drafts[0].usage.cache_write_ttl,
            ak_domain::CacheTtl::OneHour
        );
        assert_eq!(drafts[0].usage.cache_read_tokens, 6_093);
        assert_eq!(drafts[0].usage.output_tokens, 198);

        assert_eq!(parsed.usage.quota.len(), 1);
        let q = &parsed.usage.quota[0];
        assert_eq!(q.limit_type, "seven_day");
        assert_eq!(q.status, QuotaStatus::Allowed);
        assert_eq!(q.utilization.map(Utilization::get), Some(0.05));
    }
}
