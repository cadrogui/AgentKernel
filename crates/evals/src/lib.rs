#![forbid(unsafe_code)]
//! Harness de evals (E13-S1, ADR-0063): corre un perfil (rol × arnés × proveedor × flags) sobre
//! el set fijo de `evals/issues/` con la plataforma real y produce un reporte JSON y markdown
//! comparable con el baseline (E0-S5) y entre perfiles (E13-S2, gate del MVP de E9-S3).
//!
//! La puntuación es de datos, nunca de un LLM (invariante 1): éxito = el issue llegó a `done`
//! por sus verificadores; costo = tokens ponderados del ledger (ADR-0010) recalculados con la
//! tabla congelada `evals/baseline/prices.toml`. En tests y CI el `claude` es siempre el FALSO;
//! la CLI real exige `claude = "cli"` en el perfil y `AK_EVALS_ALLOW_REAL_MODEL=1`.

use std::path::Path;

pub mod baseline;
pub mod baseline_calc;
pub mod case;
pub mod gate;
pub mod import;
pub mod orphans;
pub mod profile;
pub mod raw;
pub mod report;
pub mod runner;

pub use baseline::{Baseline, LoadedBaseline, RoleBaseline, TotalBaseline};
pub use baseline_calc::{ComputedBaseline, compute_baseline, price_model_usage};
pub use case::{Case, CaseSet};
pub use gate::{
    DEFAULT_OUT_PATH as DEFAULT_GATE_OUT_PATH, DogfoodInput, DogfoodRole, DogfoodTotal,
    ExtraRoleSummary, GateReport, GateVerdict, ScopeEvaluation, evaluate_gate,
    load_required_baseline, render_gate_markdown,
};
pub use import::{
    BatchImportOutcome, BatchImportSummary, CaptureSidecar, ImportRunMeta,
    PAPERCLIP_TIMER_WAKE_REASON, import_captures_dir, import_stream_file, import_stream_json,
    load_sidecar, load_task_map, merge_runs_into_jsonl, resolve_finished_at,
};
pub use profile::{
    ClaudeKind, DEFAULT_SET, Profile, load_eval_repos_file, parse_eval_repos_toml,
    resolve_contained_path,
};
pub use raw::{
    CaseOutcomeRecord, HeaderRecord, LocatedRecord, ModelTokenUsage, RAW_SCHEMA_VERSION, RawRecord,
    RawRunOutcome, RunRecord, SourceLoc, ValidatedRawDataset, load_raw_records, parse_jsonl_str,
    validate_raw,
};
pub use report::Report;
pub use runner::{CaseResult, Execution, FrozenPrices, HarnessEnv, execute};

#[derive(Debug, thiserror::Error)]
pub enum EvalError {
    #[error("{path}: {message}")]
    Io { path: String, message: String },
    #[error("{path}: {message}")]
    Parse { path: String, message: String },
    #[error("{0}")]
    Invalid(String),
    #[error(
        "el perfil usa la CLI real (claude = \"cli\"): solo con AK_EVALS_ALLOW_REAL_MODEL=1, y lo decide el usuario"
    )]
    RealModelNotAllowed,
    #[error("worker: {0}")]
    Worker(#[from] ak_worker::WorkerError),
    #[error("store: {0}")]
    Store(#[from] ak_store::StoreError),
    #[error("ledger: {0}")]
    Ledger(#[from] ak_ledger::LedgerError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
}

impl EvalError {
    pub(crate) fn io(path: &Path, e: &std::io::Error) -> Self {
        Self::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        }
    }

    pub(crate) fn parse(path: &Path, e: impl std::fmt::Display) -> Self {
        Self::Parse {
            path: path.display().to_string(),
            message: e.to_string(),
        }
    }
}
