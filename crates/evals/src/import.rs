//! Importador de salidas `stream-json` de Claude Code CLI a registros crudos [`RunRecord`].
//!
//! Reusa [`ak_drivers::usage_from_stream`] (mismo `StreamParser` que el worker): los mensajes
//! repetidos con el mismo `message.id` se dedupen tomando el máximo campo a campo, las corridas
//! cortadas sin `result` conservan los turnos medidos, y el uso de subagentes y modelos
//! auxiliares entra vía `RunUsage::billable_by_model()`.
//!
//! De la salida completa solo pasan al repositorio los contadores por modelo y los metadatos
//! explícitos de la corrida: ni texto, ni rutas, ni prompts, ni ids de sesión o cuenta.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ak_drivers::{SandboxEnv, usage_from_stream};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EvalError;
use crate::raw::{ModelTokenUsage, RAW_SCHEMA_VERSION, RawRunOutcome, RunRecord};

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

/// Metadatos mínimos que puede emitir `scripts/paperclip-claude-capture.sh` junto al stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSidecar {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub exit_code: i32,
    #[serde(default)]
    pub paperclip_run_id: Option<String>,
    #[serde(default)]
    pub paperclip_task_id: Option<String>,
    #[serde(default)]
    pub paperclip_wake_reason: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// Convierte un stream NDJSON de Claude Code CLI (`--output-format stream-json --verbose`) en un
/// [`RunRecord`] con solo contadores por modelo.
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

    // Suma por modelo de los turnos medidos en `assistant`, para detectar si `reported_by_model`
    // (que no separa TTL) aportó escritura de cache adicional.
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
        let has_unsplit_excess = reported_cw > measured_cw;
        let assistant_missing_split = inspection.models_without_ttl_split.contains(&model);
        let ttl_split = if counts.cache_write() == 0 {
            true
        } else {
            !has_unsplit_excess && !assistant_missing_split
        };
        // Si la fuente no separó TTL en algún tramo, no adivinamos en silencio: marcamos
        // `cache_write_ttl_split = false`. Si además había una parte 1h medida en turnos y
        // exceso sin desglose en `modelUsage`, solo marcamos `false` si no hay `cache_write_1h`
        // o unificamos en 5m para respetar la invariante de `ModelTokenUsage`.
        let (cw5, cw1h, split_flag) = if ttl_split {
            (counts.cache_write_5m, counts.cache_write_1h, true)
        } else if counts.cache_write_1h == 0 {
            (counts.cache_write_5m, 0, false)
        } else {
            // Caso mixto raro (turnos con 1h + exceso de modelUsage sin TTL): conservamos
            // la parte 1h medida y marcamos `true` solo si no se perdió información, o bien
            // todo el exceso ya fue a 5m. Como el validador exige `cache_write_1h == 0` cuando
            // `cache_write_ttl_split == false`, colapsamos a 5m para ser conservadores y
            // explícitos en la limitación.
            (counts.cache_write(), 0, false)
        };
        usage_by_model.insert(
            model,
            ModelTokenUsage {
                input: counts.input,
                cache_write_5m: cw5,
                cache_write_1h: cw1h,
                cache_read: counts.cache_read,
                output: counts.output,
                cache_write_ttl_split: split_flag,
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

struct StreamInspection {
    inferred_outcome: RawRunOutcome,
    models_without_ttl_split: BTreeSet<String>,
}

/// Inspección liviana del stream: detecta si hubo evento `result` (y su resultado) y si algún
/// evento `assistant` tuvo `cache_creation_input_tokens > 0` sin objeto `cache_creation`.
fn inspect_stream(text: &str) -> StreamInspection {
    let mut inferred_outcome = RawRunOutcome::Truncated;
    let mut models_without_ttl_split = BTreeSet::new();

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
                let cw = usage
                    .get("cache_creation_input_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let has_split = usage.get("cache_creation").is_some_and(Value::is_object);
                if cw > 0 && !has_split && !model.is_empty() {
                    models_without_ttl_split.insert(model.to_owned());
                }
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

    StreamInspection {
        inferred_outcome,
        models_without_ttl_split,
    }
}
