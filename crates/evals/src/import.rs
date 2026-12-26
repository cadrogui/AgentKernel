//! Importador de salidas `stream-json` de Claude Code CLI a registros crudos [`RunRecord`].
//!
//! Reusa [`ak_drivers::usage_from_stream`] (mismo `StreamParser` que el worker): los mensajes
//! repetidos con el mismo `message.id` se dedupen tomando el máximo campo a campo, las corridas
//! cortadas sin `result` conservan los turnos medidos, y el uso de subagentes y modelos
//! auxiliares entra vía `RunUsage::billable_by_model()` **sin reclasificar ningún contador**.
//!
//! De la salida completa solo pasan al repositorio los contadores por modelo y los metadatos
//! explícitos de la corrida: ni texto, ni rutas, ni prompts, ni ids de sesión o cuenta.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ak_drivers::{SandboxEnv, usage_from_stream};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EvalError;
use crate::raw::{
    CaseOutcomeRecord, HeaderRecord, ModelTokenUsage, RAW_SCHEMA_VERSION, RawRecord, RawRunOutcome,
    RunRecord, parse_jsonl_str,
};

/// Razón de despertar por timer sin tarea en Paperclip (`02addd8598d34401ba0189cb210de657222c7361`):
/// `server/src/services/heartbeat/scheduling.ts:1419`, `run-state.ts:1105`,
/// `packages/adapters/claude-local/src/server/execute.ts:263-271`.
pub const PAPERCLIP_TIMER_WAKE_REASON: &str = "heartbeat_timer";

/// Marcador en `--map` para una tarea real de Paperclip que no pertenece al set de casos
/// (por ejemplo, sub-issues o tareas auxiliares creadas por los agentes): se importa con
/// `case_id = None` y `actionable_work = true`.
pub const OUT_OF_SET_TASK_MARKER: &str = "-";

/// Motivos de despertar sin `PAPERCLIP_TASK_ID` que son claramente trabajo accionable fuera del
/// set en Paperclip (`02addd8598d34401ba0189cb210de657222c7361`):
/// - `approval_approved` y `approval_cancelled`: `server/src/routes/approvals.ts:228-252`,
///   `:577-600` (aprobación sin issue asociado, `primaryIssueId == null`).
/// - `approval_rejected`: `server/src/services/plugin-host-services.ts:2949-2964`.
pub const PAPERCLIP_ACTIONABLE_NO_TASK_WAKE_REASONS: &[&str] = &[
    "approval_approved",
    "approval_rejected",
    "approval_cancelled",
];

/// Metadatos que acompañan a un `stream-json` para construir un [`RunRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRunMeta {
    pub id: String,
    pub role: String,
    pub case_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub actionable_work: bool,
    /// Si es `None`, se infiere de la presencia y estado del evento `result` en el stream.
    pub outcome: Option<RawRunOutcome>,
}

/// Metadatos mínimos que emite `scripts/paperclip-claude-capture.sh` junto al stream.
///
/// El envoltorio los escribe **al empezar** (sin `finished_at` ni `exit_code`) y los completa al
/// terminar. Si Paperclip mata el grupo de procesos con `SIGKILL` por timeout
/// (`packages/adapter-utils/src/server-utils.ts:147`), la captura queda sin cierre y el
/// importador la registra como `truncated`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSidecar {
    pub started_at: DateTime<Utc>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub paperclip_run_id: Option<String>,
    #[serde(default)]
    pub paperclip_task_id: Option<String>,
    #[serde(default)]
    pub paperclip_wake_reason: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

impl CaptureSidecar {
    /// `true` si el envoltorio llegó a cerrar el sidecar al terminar el proceso hijo.
    pub fn is_closed(&self) -> bool {
        self.finished_at.is_some()
    }
}

/// Resumen de la importación de un directorio completo de capturas (`baseline import --captures`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchImportSummary {
    pub total_captures: usize,
    pub imported: usize,
    /// Cantidad de `paperclip_run_id` distintos que generaron más de una captura
    /// (por ejemplo, cuando `claude_local` relanza la CLI tras fallar `--resume`).
    pub multi_capture_runs: usize,
    /// Capturas de trabajo real fuera del set (`-` en `--map` o motivo accionable sin tarea).
    pub out_of_set: usize,
    pub truncated: usize,
    pub unclosed: usize,
    pub zero_usage: usize,
    /// Pares `(archivo, paperclip_task_id)` cuyo issue no figura en `--map`.
    pub unmapped: Vec<(String, String)>,
    /// Archivos `.jsonl` sin su `.meta.json` correspondiente.
    pub missing_meta: Vec<String>,
    /// Pares `(archivo, motivo)` en los que no se pudo decidir `actionable_work` o `role`.
    pub undecidable: Vec<(String, String)>,
}

impl BatchImportSummary {
    pub fn has_errors(&self) -> bool {
        !self.unmapped.is_empty() || !self.missing_meta.is_empty() || !self.undecidable.is_empty()
    }
}

/// Resultado de importar un directorio completo de capturas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchImportOutcome {
    pub records: Vec<RunRecord>,
    pub summary: BatchImportSummary,
}

/// Convierte un stream NDJSON de Claude Code CLI (`--output-format stream-json --verbose`) en un
/// [`RunRecord`] con exactamente los contadores de `RunUsage::billable_by_model()`.
pub fn import_stream_json(stream_text: &str, meta: &ImportRunMeta) -> Result<RunRecord, EvalError> {
    if meta.id.trim().is_empty() {
        return Err(EvalError::Invalid(
            "import: `id` de corrida vacío".to_owned(),
        ));
    }
    if meta.role.trim().is_empty() {
        return Err(EvalError::Invalid("import: `role` vacío".to_owned()));
    }
    if meta.finished_at < meta.started_at {
        return Err(EvalError::Invalid(format!(
            "import: finished_at ({}) es anterior a started_at ({})",
            meta.finished_at, meta.started_at
        )));
    }

    let run_usage = usage_from_stream(stream_text, &SandboxEnv::new());
    let inspection = inspect_stream(stream_text);
    let billable = run_usage.billable_by_model();

    // Suma por modelo de los turnos medidos en `assistant`, para saber cuántos tokens de escritura
    // de cache vinieron del exceso de `modelUsage` (que no trae desglose 5m/1h).
    let mut turn_cache_writes: BTreeMap<String, u64> = BTreeMap::new();
    for t in &run_usage.turns {
        let entry = turn_cache_writes.entry(t.model.clone()).or_default();
        *entry = entry.saturating_add(t.counts.cache_write());
    }

    let mut usage_by_model = BTreeMap::new();
    for (model, counts) in billable {
        let measured_cw = turn_cache_writes.get(&model).copied().unwrap_or(0);
        let reported_cw = run_usage
            .reported_by_model
            .get(&model)
            .map_or(0, ak_drivers::TokenCounts::cache_write);
        let excess_unsplit = reported_cw.saturating_sub(measured_cw);
        let assistant_unsplit = inspection
            .assistant_unsplit_by_model
            .get(&model)
            .copied()
            .unwrap_or(0);
        // Nunca reclasificamos: emitimos exactamente `billable_by_model()` y registramos cuántos
        // tokens de escritura llegaron sin desglose de TTL (siempre `<= cache_write_5m`).
        let unsplit = assistant_unsplit
            .saturating_add(excess_unsplit)
            .min(counts.cache_write_5m);
        usage_by_model.insert(
            model,
            ModelTokenUsage {
                input: counts.input,
                cache_write_5m: counts.cache_write_5m,
                cache_write_1h: counts.cache_write_1h,
                cache_read: counts.cache_read,
                output: counts.output,
                cache_write_unsplit_tokens: unsplit,
            },
        );
    }

    let outcome = meta.outcome.unwrap_or(inspection.inferred_outcome);

    Ok(RunRecord {
        schema: RAW_SCHEMA_VERSION,
        id: meta.id.clone(),
        role: meta.role.clone(),
        case_id: meta.case_id.clone(),
        started_at: meta.started_at,
        finished_at: meta.finished_at,
        actionable_work: meta.actionable_work,
        outcome,
        usage_by_model,
    })
}

/// Lee un archivo `stream-json` desde disco y lo importa a [`RunRecord`].
pub fn import_stream_file(path: &Path, meta: &ImportRunMeta) -> Result<RunRecord, EvalError> {
    let text = std::fs::read_to_string(path).map_err(|e| EvalError::io(path, &e))?;
    import_stream_json(&text, meta)
}

/// Lee un archivo sidecar `.meta.json` escrito por el envoltorio de captura.
pub fn load_sidecar(path: &Path) -> Result<CaptureSidecar, EvalError> {
    let text = std::fs::read_to_string(path).map_err(|e| EvalError::io(path, &e))?;
    serde_json::from_str(&text).map_err(|e| EvalError::parse(path, e))
}

/// Resuelve `finished_at` a partir del sidecar; si quedó sin cierre (por ejemplo tras `SIGKILL`),
/// usa el `mtime` del archivo de stream acotado a `>= started_at` para ser determinista.
pub fn resolve_finished_at(stream_path: &Path, sidecar: &CaptureSidecar) -> DateTime<Utc> {
    if let Some(finished) = sidecar.finished_at {
        return finished;
    }
    std::fs::metadata(stream_path)
        .and_then(|m| m.modified())
        .map(DateTime::<Utc>::from)
        .map_or(sidecar.started_at, |mtime| mtime.max(sidecar.started_at))
}

/// Carga un mapa `<paperclip_issue_id> <case_id|->` (también acepta `=` o `->`; ignora líneas
/// vacías y comentarios `#`). El valor `-` indica una tarea real fuera del set (`None`); falla
/// con archivo y línea ante formato inválido o clave repetida.
pub fn load_task_map(path: &Path) -> Result<BTreeMap<String, Option<String>>, EvalError> {
    let text = std::fs::read_to_string(path).map_err(|e| EvalError::io(path, &e))?;
    let mut map = BTreeMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line_no = idx + 1;
        let parsed = if let Some((k, v)) = line.split_once("->") {
            Some((k.trim(), v.trim()))
        } else if let Some((k, v)) = line.split_once('=') {
            Some((k.trim(), v.trim()))
        } else {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next(), parts.next()) {
                (Some(k), Some(v), None) => Some((k, v)),
                _ => None,
            }
        };
        let Some((task_id, case_id)) = parsed else {
            return Err(EvalError::Invalid(format!(
                "{}:{line_no}: línea de mapa inválida (esperado `<paperclip_issue_id> <case_id|->`)",
                path.display()
            )));
        };
        if task_id.is_empty() || case_id.is_empty() {
            return Err(EvalError::Invalid(format!(
                "{}:{line_no}: clave o case_id vacío en el mapa",
                path.display()
            )));
        }
        let mapped = if case_id == OUT_OF_SET_TASK_MARKER {
            None
        } else {
            Some(case_id.to_owned())
        };
        if map.insert(task_id.to_owned(), mapped).is_some() {
            return Err(EvalError::Invalid(format!(
                "{}:{line_no}: paperclip_issue_id repetido en el mapa: {task_id:?}",
                path.display()
            )));
        }
    }
    Ok(map)
}

/// Importa un directorio completo de capturas (`<base>.jsonl` + `<base>.meta.json`) usando el
/// mapa `<paperclip_issue_id> → <case_id|->` y la regla comprobada en Paperclip para decidir
/// `actionable_work`:
/// - con `paperclip_task_id` presente: debe existir en `task_map` (`case_id` del set o `-` para
///   trabajo real fuera del set) → `actionable_work = true`;
/// - sin `paperclip_task_id` y `paperclip_wake_reason == "heartbeat_timer"`: despertar por timer
///   sin tarea (`scheduling.ts:1419`, `run-state.ts:1105`) → `case_id = None`,
///   `actionable_work = false`;
/// - sin `paperclip_task_id` y `paperclip_wake_reason` en
///   [`PAPERCLIP_ACTIONABLE_NO_TASK_WAKE_REASONS`] (`approvals.ts:228-252`, `:577-600`;
///   `plugin-host-services.ts:2949-2964`): trabajo accionable fuera del set → `case_id = None`,
///   `actionable_work = true`;
/// - cualquier otro caso sin `paperclip_task_id`: no se supone, se lista en `undecidable`.
///
/// El `id` del registro es el nombre único de la captura (el archivo sin `.jsonl`), no
/// `paperclip_run_id`, porque `claude_local` puede relanzar la CLI más de una vez dentro de una
/// misma corrida (`packages/adapters/claude-local/src/server/execute.ts:951`).
pub fn import_captures_dir(
    captures_dir: &Path,
    task_map: &BTreeMap<String, Option<String>>,
    default_role: Option<&str>,
) -> Result<BatchImportOutcome, EvalError> {
    let entries = std::fs::read_dir(captures_dir).map_err(|e| EvalError::io(captures_dir, &e))?;
    let mut streams: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| EvalError::io(captures_dir, &e))?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            streams.push(path);
        }
    }
    streams.sort();

    let mut summary = BatchImportSummary {
        total_captures: streams.len(),
        ..Default::default()
    };
    let mut records = Vec::new();
    let mut pc_run_counts: BTreeMap<String, usize> = BTreeMap::new();

    for stream_path in streams {
        let file_name = stream_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let stem = stream_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        let meta_path = stream_path.with_file_name(format!("{stem}.meta.json"));
        if !meta_path.is_file() {
            summary.missing_meta.push(file_name);
            continue;
        }
        let sidecar = load_sidecar(&meta_path)?;
        let role = sidecar
            .role
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .or(default_role);
        let Some(role) = role else {
            summary.undecidable.push((
                file_name,
                "falta `role` en .meta.json (y sin --role)".to_owned(),
            ));
            continue;
        };

        let task_id = sidecar
            .paperclip_task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (case_id, actionable_work, is_out_of_set) = if let Some(tid) = task_id {
            match task_map.get(tid) {
                Some(Some(cid)) => (Some(cid.clone()), true, false),
                Some(None) => (None, true, true),
                None => {
                    summary.unmapped.push((file_name, tid.to_owned()));
                    continue;
                }
            }
        } else {
            let wake_reason = sidecar
                .paperclip_wake_reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match wake_reason {
                Some(PAPERCLIP_TIMER_WAKE_REASON) => (None, false, false),
                Some(r) if PAPERCLIP_ACTIONABLE_NO_TASK_WAKE_REASONS.contains(&r) => {
                    (None, true, true)
                }
                Some(r) => {
                    summary.undecidable.push((
                        file_name,
                        format!(
                            "sin `paperclip_task_id` y `paperclip_wake_reason = {r:?}` (no clasificado automáticamente)"
                        ),
                    ));
                    continue;
                }
                None => {
                    summary.undecidable.push((
                        file_name,
                        "sin `paperclip_task_id` ni `paperclip_wake_reason`".to_owned(),
                    ));
                    continue;
                }
            }
        };

        // El id del registro es el de la captura (único por archivo), nunca `paperclip_run_id`.
        let capture_id = if stem.is_empty() {
            file_name.clone()
        } else {
            stem.clone()
        };
        if let Some(pc_run) = sidecar
            .paperclip_run_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *pc_run_counts.entry(pc_run.to_owned()).or_default() += 1;
        }
        if is_out_of_set {
            summary.out_of_set += 1;
        }
        let unclosed = !sidecar.is_closed();
        if unclosed {
            summary.unclosed += 1;
        }
        let finished_at = resolve_finished_at(&stream_path, &sidecar);
        let meta = ImportRunMeta {
            id: capture_id,
            role: role.to_owned(),
            case_id,
            started_at: sidecar.started_at,
            finished_at,
            actionable_work,
            outcome: unclosed.then_some(RawRunOutcome::Truncated),
        };
        let record = import_stream_file(&stream_path, &meta)?;
        if record.outcome == RawRunOutcome::Truncated {
            summary.truncated += 1;
        }
        if record.usage_by_model.is_empty()
            || record.usage_by_model.values().all(ModelTokenUsage::is_zero)
        {
            summary.zero_usage += 1;
        }
        records.push(record);
        summary.imported += 1;
    }

    summary.multi_capture_runs = pc_run_counts.values().filter(|&&count| count > 1).count();
    records.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(BatchImportOutcome { records, summary })
}

/// Escribe o fusiona `new_runs` en `out_path` de forma **idempotente** y determinista:
/// conserva `header` y `case_outcome` existentes, admite reimportar un registro con el mismo `id`
/// **solo si su contenido es idéntico** (si el contenido difiere, falla sin sobrescribir), y
/// verifica al final que el archivo escrito contiene tantos registros nuevos o ya presentes como
/// elementos de `new_runs`.
pub fn merge_runs_into_jsonl(out_path: &Path, new_runs: &[RunRecord]) -> Result<(), EvalError> {
    let mut headers: Vec<HeaderRecord> = Vec::new();
    let mut runs_by_id: BTreeMap<String, RunRecord> = BTreeMap::new();
    let mut outcomes_by_key: BTreeMap<(String, u32), CaseOutcomeRecord> = BTreeMap::new();

    if out_path.exists() {
        let existing =
            std::fs::read_to_string(out_path).map_err(|e| EvalError::io(out_path, &e))?;
        for item in parse_jsonl_str(out_path, &existing)? {
            match item.record {
                RawRecord::Header(h) => headers.push(h),
                RawRecord::Run(r) => {
                    if let Some(prev) = runs_by_id.get(&r.id) {
                        if prev != &r {
                            return Err(EvalError::Invalid(format!(
                                "{}:{}: id de corrida repetido con contenido distinto: {:?}",
                                out_path.display(),
                                item.loc.line,
                                r.id
                            )));
                        }
                    } else {
                        runs_by_id.insert(r.id.clone(), r);
                    }
                }
                RawRecord::CaseOutcome(o) => {
                    outcomes_by_key.insert((o.case_id.clone(), o.repetition), o);
                }
            }
        }
    }

    let existing_before = runs_by_id.len();
    let mut seen_in_batch: BTreeSet<&str> = BTreeSet::new();
    let mut added_new: usize = 0;
    let mut already_present: usize = 0;

    for run in new_runs {
        if !seen_in_batch.insert(run.id.as_str()) {
            return Err(EvalError::Invalid(format!(
                "id de corrida duplicado en el lote de importación: {:?} (dos capturas no pueden compartir id)",
                run.id
            )));
        }
        if let Some(existing) = runs_by_id.get(&run.id) {
            if existing != run {
                return Err(EvalError::Invalid(format!(
                    "conflicto al fusionar {}: el id {:?} ya existe con contenido distinto (no se sobrescribe en silencio)",
                    out_path.display(),
                    run.id
                )));
            }
            already_present += 1;
        } else {
            runs_by_id.insert(run.id.clone(), run.clone());
            added_new += 1;
        }
    }

    if added_new + already_present != new_runs.len()
        || runs_by_id.len() != existing_before + added_new
    {
        return Err(EvalError::Invalid(format!(
            "inconsistencia al fusionar {}: se esperaban {} registros (nuevos={}, ya_presentes={}) pero quedaron {}",
            out_path.display(),
            new_runs.len(),
            added_new,
            already_present,
            runs_by_id.len()
        )));
    }

    let mut out = String::new();
    for h in headers {
        let line = serde_json::to_string(&RawRecord::Header(h))
            .map_err(|e| EvalError::Invalid(format!("error al serializar cabecera: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }
    let mut written_runs: usize = 0;
    for r in runs_by_id.into_values() {
        let line = serde_json::to_string(&RawRecord::Run(r))
            .map_err(|e| EvalError::Invalid(format!("error al serializar corrida: {e}")))?;
        out.push_str(&line);
        out.push('\n');
        written_runs += 1;
    }
    if written_runs != existing_before + added_new {
        return Err(EvalError::Invalid(format!(
            "inconsistencia al serializar {}: se escribieron {written_runs} corridas en lugar de {}",
            out_path.display(),
            existing_before + added_new
        )));
    }
    for o in outcomes_by_key.into_values() {
        let line = serde_json::to_string(&RawRecord::CaseOutcome(o))
            .map_err(|e| EvalError::Invalid(format!("error al serializar resultado: {e}")))?;
        out.push_str(&line);
        out.push('\n');
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| EvalError::io(parent, &e))?;
    }
    std::fs::write(out_path, out).map_err(|e| EvalError::io(out_path, &e))
}

struct StreamInspection {
    inferred_outcome: RawRunOutcome,
    /// Tokens de escritura de cache en turnos `assistant` top-level que no trajeron objeto
    /// `cache_creation`, deduplicados por `message.id` (mismo criterio que `StreamParser`).
    assistant_unsplit_by_model: BTreeMap<String, u64>,
}

/// Inspección liviana del stream: detecta si hubo evento `result` (y su resultado) y suma por
/// modelo los tokens de escritura de cache de turnos `assistant` sin objeto `cache_creation`.
fn inspect_stream(text: &str) -> StreamInspection {
    let mut inferred_outcome = RawRunOutcome::Truncated;
    // Dedup por `(model, message.id)` igual que `StreamParser` (toma el máximo si se repite).
    let mut per_msg: BTreeMap<(String, String), (u64, bool)> = BTreeMap::new();
    let mut anon_seq: u64 = 0;

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        match v.get("type").and_then(Value::as_str) {
            Some("assistant") => {
                if v.get("parent_tool_use_id").is_some_and(|p| !p.is_null()) {
                    continue;
                }
                let Some(msg) = v.get("message") else {
                    continue;
                };
                let model = msg.get("model").and_then(Value::as_str).unwrap_or_default();
                let Some(usage) = msg.get("usage") else {
                    continue;
                };
                if model.is_empty() {
                    continue;
                }
                let msg_id = match msg.get("id").and_then(Value::as_str) {
                    Some(id) if !id.is_empty() => id.to_owned(),
                    _ => {
                        anon_seq += 1;
                        format!("__anon_{anon_seq}")
                    }
                };
                let cw = usage
                    .get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let has_split = usage.get("cache_creation").is_some_and(Value::is_object);
                let entry = per_msg
                    .entry((model.to_owned(), msg_id))
                    .or_insert((0, false));
                entry.0 = entry.0.max(cw);
                entry.1 = entry.1 || has_split;
            }
            Some("result") => {
                let subtype = v.get("subtype").and_then(Value::as_str).unwrap_or_default();
                let is_error = v.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                inferred_outcome = match subtype {
                    "success" if !is_error => RawRunOutcome::Completed,
                    "error_max_turns" => RawRunOutcome::MaxTurns,
                    _ if is_error || subtype.starts_with("error") => RawRunOutcome::Error,
                    _ => RawRunOutcome::Failed,
                };
            }
            _ => {}
        }
    }

    let mut assistant_unsplit_by_model: BTreeMap<String, u64> = BTreeMap::new();
    for ((model, _), (cw, has_split)) in per_msg {
        if !has_split && cw > 0 {
            let entry = assistant_unsplit_by_model.entry(model).or_default();
            *entry = entry.saturating_add(cw);
        }
    }

    StreamInspection {
        inferred_outcome,
        assistant_unsplit_by_model,
    }
}
