//! Formato de datos crudos del baseline (E0-S5, RH-15, ADR-0063) y su validador.
//!
//! NDJSON (un objeto JSON por línea), `schema = 1`, tipos fuertes y `deny_unknown_fields`.
//! Tres clases de registro (`kind`):
//! - `header`: herramienta, versión, ventana de fechas UTC, huella del set, flags y máquina.
//! - `run`: una corrida del agente (con `case_id` opcional) y su uso por modelo en 5 contadores.
//! - `case_outcome`: resultado de correr `verify_cmd` sobre el árbol final (`verify_exit_code == 0`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EvalError;
use crate::case::CaseSet;
use crate::runner::FrozenPrices;

/// Versión del esquema de los registros crudos.
pub const RAW_SCHEMA_VERSION: u32 = 1;

/// Desglose de tokens por modelo de una corrida.
///
/// Si la fuente no separó la escritura de cache de 5 min y la de 1 h, `cache_write_ttl_split`
/// debe ser `false` y `cache_write_1h` debe ser `0`: el total se asigna a `cache_write_5m` y el
/// cálculo lo deja explícito en las limitaciones de `baseline.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelTokenUsage {
    pub input: u64,
    pub cache_write_5m: u64,
    pub cache_write_1h: u64,
    pub cache_read: u64,
    pub output: u64,
    pub cache_write_ttl_split: bool,
}

impl ModelTokenUsage {
    /// Suma todos los contadores comprobando desborde.
    pub fn checked_total_raw(&self) -> Option<u64> {
        self.input
            .checked_add(self.cache_write_5m)?
            .checked_add(self.cache_write_1h)?
            .checked_add(self.cache_read)?
            .checked_add(self.output)
    }
}

/// Resultado técnico de una corrida capturada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawRunOutcome {
    Completed,
    Failed,
    MaxTurns,
    TimedOut,
    Truncated,
    Cancelled,
    Error,
}

/// Cabecera de una medición del baseline (exactamente una por conjunto de datos crudos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRecord {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub set_name: String,
    pub set_sha256: String,
    #[serde(default)]
    pub flags: BTreeMap<String, String>,
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Registro de una corrida individual (de un caso o un despertar sin caso).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRecord {
    pub schema: u32,
    pub id: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub actionable_work: bool,
    pub outcome: RawRunOutcome,
    pub usage_by_model: BTreeMap<String, ModelTokenUsage>,
}

/// Resultado de verificación de un caso sobre el árbol final.
///
/// La entrega la decide exclusivamente `verify_exit_code == 0` (misma definición del harness),
/// nunca `agent_declared_done`. Los campos de PR/merge/CI/revert en 48 h son opcionales y se
/// informan por separado en `baseline.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseOutcomeRecord {
    pub schema: u32,
    pub case_id: String,
    pub repetition: u32,
    pub verify_exit_code: i32,
    pub verified_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_declared_done: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_opened: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_merged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverted_within_48h: Option<bool>,
}

impl CaseOutcomeRecord {
    /// Definición canónica de entrega del harness: `verify_cmd` en verde (`exit_code == 0`).
    pub fn delivered(&self) -> bool {
        self.verify_exit_code == 0
    }

    /// `true` si este registro trae algún dato de la definición ampliada (PR/merge/CI/revert).
    pub fn has_pr_fields(&self) -> bool {
        self.pr_opened.is_some()
            || self.pr_merged.is_some()
            || self.ci_passed.is_some()
            || self.reverted_within_48h.is_some()
    }

    /// Entrega según la definición aprobada de `docs/evals/README.md`:
    /// PR mergeado + CI en verde + sin revert en 48 h. `None` si faltan campos.
    pub fn delivered_pr_48h(&self) -> Option<bool> {
        match (self.pr_merged, self.ci_passed, self.reverted_within_48h) {
            (Some(merged), Some(ci), Some(reverted)) => Some(merged && ci && !reverted),
            _ => None,
        }
    }
}

/// Un registro del NDJSON de datos crudos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RawRecord {
    Header(HeaderRecord),
    Run(RunRecord),
    CaseOutcome(CaseOutcomeRecord),
}

impl RawRecord {
    pub fn schema(&self) -> u32 {
        match self {
            Self::Header(h) => h.schema,
            Self::Run(r) => r.schema,
            Self::CaseOutcome(o) => o.schema,
        }
    }
}

/// Ubicación exacta (archivo y línea 1-based) de un registro crudo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLoc {
    pub file: PathBuf,
    pub line: usize,
}

impl SourceLoc {
    fn format_err(&self, msg: impl std::fmt::Display) -> EvalError {
        EvalError::Invalid(format!("{}:{}: {msg}", self.file.display(), self.line))
    }
}

/// Registro crudo junto a su origen en disco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedRecord {
    pub loc: SourceLoc,
    pub record: RawRecord,
}

/// Conjunto de datos crudos validado y ordenado canónicamente (independiente del orden de líneas).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRawDataset {
    pub header: HeaderRecord,
    pub runs: Vec<RunRecord>,
    pub outcomes: Vec<CaseOutcomeRecord>,
    /// Huella SHA-256 de los registros en orden canónico: invariante al orden de líneas.
    pub canonical_sha256: String,
}

/// Carga registros crudos desde un archivo `.jsonl` o un directorio con archivos `.jsonl`.
pub fn load_raw_records(path: &Path) -> Result<Vec<LocatedRecord>, EvalError> {
    let files = collect_jsonl_files(path)?;
    if files.is_empty() {
        return Err(EvalError::Invalid(format!(
            "{}: no se encontraron archivos .jsonl de datos crudos",
            path.display()
        )));
    }
    let mut records = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).map_err(|e| EvalError::io(&file, &e))?;
        parse_jsonl_into(&file, &text, &mut records)?;
    }
    Ok(records)
}

/// Parsea texto NDJSON con ubicación `file:line`.
pub fn parse_jsonl_str(file: &Path, text: &str) -> Result<Vec<LocatedRecord>, EvalError> {
    let mut records = Vec::new();
    parse_jsonl_into(file, text, &mut records)?;
    Ok(records)
}

fn parse_jsonl_into(
    file: &Path,
    text: &str,
    out: &mut Vec<LocatedRecord>,
) -> Result<(), EvalError> {
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let loc = SourceLoc {
            file: file.to_path_buf(),
            line: idx + 1,
        };
        let record: RawRecord = serde_json::from_str(line)
            .map_err(|e| loc.format_err(format!("JSON inválido: {e}")))?;
        if record.schema() != RAW_SCHEMA_VERSION {
            return Err(loc.format_err(format!(
                "schema = {} no soportado (esperado {RAW_SCHEMA_VERSION})",
                record.schema()
            )));
        }
        out.push(LocatedRecord { loc, record });
    }
    Ok(())
}

fn collect_jsonl_files(path: &Path) -> Result<Vec<PathBuf>, EvalError> {
    let meta = std::fs::metadata(path).map_err(|e| EvalError::io(path, &e))?;
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut files = Vec::new();
    let entries = std::fs::read_dir(path).map_err(|e| EvalError::io(path, &e))?;
    for entry in entries {
        let entry = entry.map_err(|e| EvalError::io(path, &e))?;
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
            files.push(p);
        }
    }
    files.sort();
    Ok(files)
}

/// Valida un conjunto de registros crudos contra el set de casos y la tabla de precios congelada.
///
/// Falla con `archivo:línea` ante: cabecera ausente o repetida, fechas invertidas, huella de set
/// distinta, id de corrida repetido, caso fuera del set, caso del set sin resultado, modelo
/// ausente de la tabla congelada, corrida fuera de la ventana de la cabecera, uso de cache
/// incoherente o desborde de tokens.
pub fn validate_raw(
    records: &[LocatedRecord],
    set: &CaseSet,
    prices: &FrozenPrices,
) -> Result<ValidatedRawDataset, EvalError> {
    let case_ids: BTreeSet<&str> = set.cases.iter().map(|c| c.id.as_str()).collect();

    let mut header: Option<(&SourceLoc, HeaderRecord)> = None;
    let mut runs_located: Vec<(&SourceLoc, RunRecord)> = Vec::new();
    let mut outcomes_located: Vec<(&SourceLoc, CaseOutcomeRecord)> = Vec::new();

    for item in records {
        match &item.record {
            RawRecord::Header(h) => {
                if header.is_some() {
                    return Err(item
                        .loc
                        .format_err("cabecera duplicada (solo se admite una)"));
                }
                validate_header(&item.loc, h, set)?;
                header = Some((&item.loc, h.clone()));
            }
            RawRecord::Run(r) => runs_located.push((&item.loc, r.clone())),
            RawRecord::CaseOutcome(o) => outcomes_located.push((&item.loc, o.clone())),
        }
    }

    let (_, header) = header.ok_or_else(|| {
        EvalError::Invalid("falta el registro de cabecera (`kind = \"header\"`)".to_owned())
    })?;

    let mut seen_run_ids = BTreeSet::new();
    let mut running_input: u64 = 0;
    let mut running_cw5: u64 = 0;
    let mut running_cw1h: u64 = 0;
    let mut running_read: u64 = 0;
    let mut running_output: u64 = 0;
    let mut running_weighted: u64 = 0;

    for (loc, run) in &runs_located {
        if run.id.trim().is_empty() {
            return Err(loc.format_err("`id` de corrida vacío"));
        }
        if !seen_run_ids.insert(run.id.as_str()) {
            return Err(loc.format_err(format!("id de corrida repetido: {:?}", run.id)));
        }
        if !is_role_slug(&run.role) {
            return Err(loc.format_err(format!("rol inválido: {:?}", run.role)));
        }
        if let Some(cid) = &run.case_id
            && !case_ids.contains(cid.as_str())
        {
            return Err(loc.format_err(format!(
                "caso {:?} no está en el set {}",
                cid, set.meta.name
            )));
        }
        if run.finished_at < run.started_at {
            return Err(loc.format_err(format!(
                "corrida {:?}: finished_at ({}) es anterior a started_at ({})",
                run.id, run.finished_at, run.started_at
            )));
        }
        if run.started_at < header.started_at || run.finished_at > header.finished_at {
            return Err(loc.format_err(format!(
                "corrida {:?} fuera de las fechas de la cabecera ([{}, {}])",
                run.id, header.started_at, header.finished_at
            )));
        }
        for (model, u) in &run.usage_by_model {
            let price = prices.table.model(model).map_err(|_| {
                loc.format_err(format!(
                    "modelo {:?} ausente de la tabla congelada ({})",
                    model,
                    prices.file.display()
                ))
            })?;
            if !u.cache_write_ttl_split && u.cache_write_1h > 0 {
                return Err(loc.format_err(format!(
                    "modelo {:?}: cache_write_ttl_split = false es incompatible con cache_write_1h = {}",
                    model, u.cache_write_1h
                )));
            }
            if u.checked_total_raw().is_none() {
                return Err(loc.format_err(format!(
                    "desborde de tokens en corrida {:?}, modelo {:?}",
                    run.id, model
                )));
            }
            let weighted = checked_model_weighted(u, price).ok_or_else(|| {
                loc.format_err(format!(
                    "desborde de tokens ponderados en corrida {:?}, modelo {:?}",
                    run.id, model
                ))
            })?;
            running_input = running_input
                .checked_add(u.input)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens input"))?;
            running_cw5 = running_cw5
                .checked_add(u.cache_write_5m)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens cache_write_5m"))?;
            running_cw1h = running_cw1h
                .checked_add(u.cache_write_1h)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens cache_write_1h"))?;
            running_read = running_read
                .checked_add(u.cache_read)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens cache_read"))?;
            running_output = running_output
                .checked_add(u.output)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens output"))?;
            running_weighted = running_weighted
                .checked_add(weighted)
                .ok_or_else(|| loc.format_err("desborde acumulado de tokens ponderados"))?;
        }
    }

    let mut seen_outcomes = BTreeSet::new();
    let mut covered_cases = BTreeSet::new();
    for (loc, outcome) in &outcomes_located {
        if !case_ids.contains(outcome.case_id.as_str()) {
            return Err(loc.format_err(format!(
                "resultado para caso {:?} que no está en el set {}",
                outcome.case_id, set.meta.name
            )));
        }
        if outcome.repetition == 0 {
            return Err(loc.format_err("`repetition` debe ser >= 1"));
        }
        if !seen_outcomes.insert((outcome.case_id.as_str(), outcome.repetition)) {
            return Err(loc.format_err(format!(
                "resultado repetido para caso {:?}, repetición {}",
                outcome.case_id, outcome.repetition
            )));
        }
        covered_cases.insert(outcome.case_id.as_str());
    }

    let missing: Vec<&str> = case_ids
        .iter()
        .copied()
        .filter(|id| !covered_cases.contains(id))
        .collect();
    if !missing.is_empty() {
        return Err(EvalError::Invalid(format!(
            "casos del set sin registro de resultado (no se omiten; registrá su verify_exit_code): {}",
            missing.join(", ")
        )));
    }

    let mut runs: Vec<RunRecord> = runs_located.into_iter().map(|(_, r)| r).collect();
    runs.sort_by(|a, b| a.id.cmp(&b.id));

    let mut outcomes: Vec<CaseOutcomeRecord> =
        outcomes_located.into_iter().map(|(_, o)| o).collect();
    outcomes.sort_by(|a, b| {
        a.case_id
            .cmp(&b.case_id)
            .then_with(|| a.repetition.cmp(&b.repetition))
    });

    let canonical_sha256 = compute_canonical_sha256(&header, &runs, &outcomes)?;

    Ok(ValidatedRawDataset {
        header,
        runs,
        outcomes,
        canonical_sha256,
    })
}

fn validate_header(loc: &SourceLoc, h: &HeaderRecord, set: &CaseSet) -> Result<(), EvalError> {
    if h.tool.trim().is_empty() {
        return Err(loc.format_err("cabecera: `tool` no puede estar vacío"));
    }
    if h.tool_version.trim().is_empty() {
        return Err(loc.format_err("cabecera: `tool_version` no puede estar vacío"));
    }
    if h.set_name.trim().is_empty() {
        return Err(loc.format_err("cabecera: `set_name` no puede estar vacío"));
    }
    if h.machine.trim().is_empty() {
        return Err(loc.format_err("cabecera: `machine` no puede estar vacío"));
    }
    if h.finished_at < h.started_at {
        return Err(loc.format_err(format!(
            "cabecera: finished_at ({}) es anterior a started_at ({})",
            h.finished_at, h.started_at
        )));
    }
    if h.set_sha256 != set.sha256 {
        return Err(loc.format_err(format!(
            "cabecera: set_sha256 ({}) no coincide con el set cargado ({})",
            h.set_sha256, set.sha256
        )));
    }
    Ok(())
}

fn is_role_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Comprueba que el cálculo ponderado en u128 no desborde u64 (sin saturar en silencio).
fn checked_model_weighted(u: &ModelTokenUsage, price: &ak_ledger::ModelPrice) -> Option<u64> {
    // Fórmula ADR-0010 en aritmética entera (igual que `ak_ledger::weighted_tokens`):
    // `input + 1.25·cw_5m + 2.0·cw_1h + 0.1·cache_read + (output_price / input_price)·output`
    let base_centi = 100u128
        .checked_mul(u128::from(u.input))?
        .checked_add(125u128.checked_mul(u128::from(u.cache_write_5m))?)?
        .checked_add(200u128.checked_mul(u128::from(u.cache_write_1h))?)?
        .checked_add(10u128.checked_mul(u128::from(u.cache_read))?)?;
    // Para modelos locales (`input == 0`), `r_out_f64` da el cociente configurado.
    let (num, den) = if price.input > 0 {
        (u128::from(price.output), u128::from(price.input))
    } else {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let centi = (price.r_out_f64() * 100.0).round() as u128;
        (centi, 100u128)
    };
    let numerator = base_centi.checked_mul(den)?.checked_add(
        100u128
            .checked_mul(u128::from(u.output))?
            .checked_mul(num)?,
    )?;
    let divisor = 100u128.checked_mul(den)?;
    let rounded = numerator.checked_add(divisor / 2)? / divisor;
    u64::try_from(rounded).ok()
}

/// Hash SHA-256 sobre la serialización JSON canónica de la cabecera y los registros ordenados.
fn compute_canonical_sha256(
    header: &HeaderRecord,
    runs: &[RunRecord],
    outcomes: &[CaseOutcomeRecord],
) -> Result<String, EvalError> {
    let mut hasher = Sha256::new();
    let feed = |h: &mut Sha256, rec: &RawRecord| -> Result<(), EvalError> {
        let json = serde_json::to_string(rec)
            .map_err(|e| EvalError::Invalid(format!("error al serializar registro: {e}")))?;
        h.update(json.as_bytes());
        h.update(b"\n");
        Ok(())
    };
    feed(&mut hasher, &RawRecord::Header(header.clone()))?;
    for r in runs {
        feed(&mut hasher, &RawRecord::Run(r.clone()))?;
    }
    for o in outcomes {
        feed(&mut hasher, &RawRecord::CaseOutcome(o.clone()))?;
    }
    Ok(hex::encode(hasher.finalize()))
}
