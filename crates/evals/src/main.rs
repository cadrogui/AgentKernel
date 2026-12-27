#![forbid(unsafe_code)]
//! `ak-evals <perfil> [--out <dir>] [--baseline <archivo>] [--keep-db]` (lo llama `just evals`).
//!
//! Crea una base propia (`ak_evals_<perfil>_<marca>`) con el usuario dueño (`DATABASE_URL`), la
//! migra, corre el perfil con el usuario de la aplicación y la borra al terminar: los evals no
//! se mezclan con la base de trabajo (stats, digest, tope diario).

use std::error::Error;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use ak_evals::baseline_calc::{DEFAULT_SOURCE_DOC, compute_baseline, render_markdown, render_toml};
use ak_evals::gate::{
    DEFAULT_OUT_PATH as DEFAULT_GATE_OUT_PATH, DogfoodInput, evaluate_gate, load_required_baseline,
    paths_refer_to_same_file, render_gate_markdown,
};
use ak_evals::import::{
    ImportRunMeta, import_captures_dir, import_stream_file, load_sidecar, load_task_map,
    merge_runs_into_jsonl, resolve_finished_at,
};
use ak_evals::orphans::{self, DbOwnerTag, OrphanMode, OrphanOutcome};
use ak_evals::raw::{RawRecord, RawRunOutcome, load_raw_records, validate_raw};
use ak_evals::{CaseSet, FrozenPrices, HarnessEnv, LoadedBaseline, Profile, baseline, report};
use chrono::{DateTime, Utc};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};

const USAGE: &str = "uso:
  ak-evals <perfil|ruta.toml> [--out <dir>] [--baseline <archivo>] [--keep-db] [--orphans clean|dry-run|skip]
  ak-evals baseline import --captures <dir> --map <archivo> --out <archivo.jsonl> [--role <rol>]
  ak-evals baseline import <stream.jsonl> --id <id> --role <rol> --actionable true|false [--case-id <id>] [--started-at <utc>] [--finished-at <utc>] [--sidecar <meta.json>] [--outcome <estado>] [--out <archivo.jsonl>]
  ak-evals baseline compute --raw <archivo|dir> --set <dir> [--prices <archivo>] --out-toml <archivo> --out-md <archivo> [--source <doc>]
  ak-evals baseline validate-set <dir>
  ak-evals gate [--baseline <archivo>] --dogfood <archivo> [--out <ruta.md>] [--json-out <ruta.json>]";

enum Command {
    Eval(EvalArgs),
    BaselineImportSingle(ImportSingleArgs),
    BaselineImportDir(ImportDirArgs),
    BaselineCompute(ComputeArgs),
    BaselineValidateSet { dir: PathBuf },
    Gate(GateArgs),
}

struct GateArgs {
    baseline: PathBuf,
    dogfood: PathBuf,
    out: PathBuf,
    json_out: Option<PathBuf>,
}

struct EvalArgs {
    profile: String,
    out: PathBuf,
    baseline: Option<PathBuf>,
    keep_db: bool,
    orphans: OrphanMode,
}

struct ImportSingleArgs {
    stream: PathBuf,
    id: String,
    role: String,
    case_id: Option<String>,
    started_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    sidecar: Option<PathBuf>,
    actionable: bool,
    outcome: Option<RawRunOutcome>,
    out: Option<PathBuf>,
}

struct ImportDirArgs {
    captures: PathBuf,
    map: PathBuf,
    out: PathBuf,
    default_role: Option<String>,
}

struct ComputeArgs {
    raw: PathBuf,
    set: PathBuf,
    prices: Option<PathBuf>,
    out_toml: PathBuf,
    out_md: PathBuf,
    source: String,
}

fn parse_args() -> Result<Command, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.first().map(String::as_str) == Some("baseline") {
        return parse_baseline_args(&raw[1..]);
    }
    if raw.first().map(String::as_str) == Some("gate") {
        return parse_gate_args(&raw[1..]);
    }
    let mut args = raw.into_iter();
    let mut profile = None;
    let mut out = PathBuf::from("docs/evals/reports");
    let mut baseline = None;
    let mut keep_db = false;
    let mut orphans = OrphanMode::Clean;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out = args.next().map(PathBuf::from).ok_or(USAGE)?,
            "--baseline" => baseline = Some(args.next().map(PathBuf::from).ok_or(USAGE)?),
            "--keep-db" => keep_db = true,
            "--orphans" => {
                let raw = args.next().ok_or(USAGE)?;
                orphans = OrphanMode::parse(&raw)?;
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other if other.starts_with('-') => {
                return Err(format!("opción desconocida {other:?}; {USAGE}"));
            }
            other if profile.is_none() => profile = Some(other.to_owned()),
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok(Command::Eval(EvalArgs {
        profile: profile.ok_or(USAGE)?,
        out,
        baseline,
        keep_db,
        orphans,
    }))
}

fn parse_baseline_args(rest: &[String]) -> Result<Command, String> {
    let sub = rest.first().map(String::as_str).ok_or(USAGE)?;
    match sub {
        "import" => parse_import_args(&rest[1..]),
        "compute" => parse_compute_args(&rest[1..]),
        "validate-set" => {
            if rest.len() != 2 || rest[1].starts_with('-') {
                return Err(USAGE.to_owned());
            }
            Ok(Command::BaselineValidateSet {
                dir: PathBuf::from(&rest[1]),
            })
        }
        "-h" | "--help" => Err(USAGE.to_owned()),
        other => Err(format!(
            "subcomando baseline desconocido {other:?}; {USAGE}"
        )),
    }
}

fn parse_import_args(rest: &[String]) -> Result<Command, String> {
    let mut it = rest.iter();
    let mut captures = None;
    let mut map = None;
    let mut stream = None;
    let mut id = None;
    let mut role = None;
    let mut case_id = None;
    let mut started_at = None;
    let mut finished_at = None;
    let mut sidecar = None;
    let mut actionable: Option<bool> = None;
    let mut outcome = None;
    let mut out = None;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--captures" => captures = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--map" => map = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--id" => id = Some(it.next().ok_or(USAGE)?.clone()),
            "--role" => role = Some(it.next().ok_or(USAGE)?.clone()),
            "--case-id" => case_id = Some(it.next().ok_or(USAGE)?.clone()),
            "--started-at" => {
                let s = it.next().ok_or(USAGE)?;
                started_at = Some(
                    DateTime::parse_from_rfc3339(s)
                        .map_err(|e| format!("--started-at inválido: {e}"))?
                        .with_timezone(&Utc),
                );
            }
            "--finished-at" => {
                let s = it.next().ok_or(USAGE)?;
                finished_at = Some(
                    DateTime::parse_from_rfc3339(s)
                        .map_err(|e| format!("--finished-at inválido: {e}"))?
                        .with_timezone(&Utc),
                );
            }
            "--sidecar" => sidecar = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--actionable" => {
                let s = it.next().ok_or(USAGE)?;
                actionable = Some(match s.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(format!("--actionable debe ser true o false, no {s:?}")),
                });
            }
            "--outcome" => {
                let s = it.next().ok_or(USAGE)?;
                outcome = Some(parse_outcome(s)?);
            }
            "--out" => out = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other if other.starts_with('-') => {
                return Err(format!("opción desconocida {other:?}; {USAGE}"));
            }
            other if stream.is_none() => stream = Some(PathBuf::from(other)),
            _ => return Err(USAGE.to_owned()),
        }
    }

    if let Some(captures_dir) = captures {
        if stream.is_some()
            || id.is_some()
            || case_id.is_some()
            || started_at.is_some()
            || finished_at.is_some()
            || sidecar.is_some()
            || actionable.is_some()
            || outcome.is_some()
        {
            return Err(format!(
                "baseline import --captures no admite opciones de archivo único; {USAGE}"
            ));
        }
        return Ok(Command::BaselineImportDir(ImportDirArgs {
            captures: captures_dir,
            map: map.ok_or("baseline import --captures: falta --map")?,
            out: out.ok_or("baseline import --captures: falta --out")?,
            default_role: role,
        }));
    }

    if map.is_some() {
        return Err(format!("--map solo se usa con --captures; {USAGE}"));
    }

    Ok(Command::BaselineImportSingle(ImportSingleArgs {
        stream: stream.ok_or(USAGE)?,
        id: id.ok_or("baseline import: falta --id")?,
        role: role.ok_or("baseline import: falta --role")?,
        case_id,
        started_at,
        finished_at,
        sidecar,
        actionable: actionable.ok_or("baseline import: falta --actionable true|false")?,
        outcome,
        out,
    }))
}

fn parse_compute_args(rest: &[String]) -> Result<Command, String> {
    let mut it = rest.iter();
    let mut raw = None;
    let mut set = None;
    let mut prices = None;
    let mut out_toml = None;
    let mut out_md = None;
    let mut source = DEFAULT_SOURCE_DOC.to_owned();

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--raw" => raw = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--set" => set = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--prices" => prices = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--out-toml" => out_toml = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--out-md" => out_md = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--source" => source = it.next().ok_or(USAGE)?.clone(),
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("opción desconocida {other:?}; {USAGE}")),
        }
    }

    Ok(Command::BaselineCompute(ComputeArgs {
        raw: raw.ok_or("baseline compute: falta --raw")?,
        set: set.ok_or("baseline compute: falta --set")?,
        prices,
        out_toml: out_toml.ok_or("baseline compute: falta --out-toml")?,
        out_md: out_md.ok_or("baseline compute: falta --out-md")?,
        source,
    }))
}

fn parse_gate_args(rest: &[String]) -> Result<Command, String> {
    let mut it = rest.iter();
    let mut baseline_path = PathBuf::from(baseline::DEFAULT_PATH);
    let mut dogfood = None;
    let mut out = PathBuf::from(DEFAULT_GATE_OUT_PATH);
    let mut json_out = None;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--baseline" => baseline_path = PathBuf::from(it.next().ok_or(USAGE)?),
            "--dogfood" => dogfood = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "--out" => out = PathBuf::from(it.next().ok_or(USAGE)?),
            "--json-out" => json_out = Some(PathBuf::from(it.next().ok_or(USAGE)?)),
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("opción desconocida {other:?}; {USAGE}")),
        }
    }

    Ok(Command::Gate(GateArgs {
        baseline: baseline_path,
        dogfood: dogfood.ok_or("gate: falta --dogfood")?,
        out,
        json_out,
    }))
}

fn parse_outcome(s: &str) -> Result<RawRunOutcome, String> {
    match s {
        "completed" => Ok(RawRunOutcome::Completed),
        "failed" => Ok(RawRunOutcome::Failed),
        "max_turns" => Ok(RawRunOutcome::MaxTurns),
        "timed_out" => Ok(RawRunOutcome::TimedOut),
        "truncated" => Ok(RawRunOutcome::Truncated),
        "cancelled" => Ok(RawRunOutcome::Cancelled),
        "error" => Ok(RawRunOutcome::Error),
        _ => Err(format!("--outcome inválido: {s:?}")),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("ak-evals: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<ExitCode, Box<dyn Error>> {
    let cmd = parse_args().map_err(|e| -> Box<dyn Error> { e.into() })?;
    match cmd {
        Command::BaselineImportSingle(args) => run_baseline_import_single(args),
        Command::BaselineImportDir(args) => run_baseline_import_dir(args),
        Command::BaselineCompute(args) => run_baseline_compute(args),
        Command::BaselineValidateSet { dir } => run_validate_set(&dir),
        Command::Gate(args) => run_gate(args),
        Command::Eval(args) => run_eval(args).await,
    }
}

fn run_baseline_import_single(args: ImportSingleArgs) -> Result<ExitCode, Box<dyn Error>> {
    let sidecar = match &args.sidecar {
        Some(path) => Some(load_sidecar(path)?),
        None => None,
    };
    let started_at = args
        .started_at
        .or_else(|| sidecar.as_ref().map(|s| s.started_at))
        .ok_or("baseline import: indicá --started-at o --sidecar")?;
    let unclosed = sidecar.as_ref().is_some_and(|s| !s.is_closed());
    let finished_at = args
        .finished_at
        .or_else(|| {
            sidecar
                .as_ref()
                .map(|s| resolve_finished_at(&args.stream, s))
        })
        .ok_or("baseline import: indicá --finished-at o --sidecar")?;

    let meta = ImportRunMeta {
        id: args.id,
        role: args.role,
        case_id: args.case_id,
        started_at,
        finished_at,
        actionable_work: args.actionable,
        outcome: args
            .outcome
            .or_else(|| unclosed.then_some(RawRunOutcome::Truncated)),
    };
    let record = import_stream_file(&args.stream, &meta)?;
    if let Some(out) = args.out {
        merge_runs_into_jsonl(&out, &[record])?;
    } else {
        let line = serde_json::to_string(&RawRecord::Run(record))? + "\n";
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(line.as_bytes())?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_baseline_import_dir(args: ImportDirArgs) -> Result<ExitCode, Box<dyn Error>> {
    let task_map = load_task_map(&args.map)?;
    let outcome = import_captures_dir(&args.captures, &task_map, args.default_role.as_deref())?;
    let s = &outcome.summary;
    println!(
        "ak-evals: capturas={} importadas={} corridas_multicaptura={} fuera_del_set={} truncadas={} sin_cierre={} sin_uso={} sin_mapa={} sin_meta={} indecidibles={}",
        s.total_captures,
        s.imported,
        s.multi_capture_runs,
        s.out_of_set,
        s.truncated,
        s.unclosed,
        s.zero_usage,
        s.unmapped.len(),
        s.missing_meta.len(),
        s.undecidable.len()
    );
    if s.has_errors() {
        for (file, tid) in &s.unmapped {
            eprintln!("ak-evals: sin mapa: {file} (paperclip_task_id={tid:?})");
        }
        for file in &s.missing_meta {
            eprintln!("ak-evals: sin .meta.json: {file}");
        }
        for (file, reason) in &s.undecidable {
            eprintln!("ak-evals: indecidible: {file} ({reason})");
        }
        return Ok(ExitCode::FAILURE);
    }
    if outcome.records.len() != s.imported {
        return Err(format!(
            "inconsistencia interna: se importaron {} capturas pero se generaron {} registros",
            s.imported,
            outcome.records.len()
        )
        .into());
    }
    merge_runs_into_jsonl(&args.out, &outcome.records)?;
    println!("ak-evals: escrito {}", args.out.display());
    Ok(ExitCode::SUCCESS)
}

fn run_baseline_compute(args: ComputeArgs) -> Result<ExitCode, Box<dyn Error>> {
    let set = CaseSet::load(&args.set)?;
    let prices_path = args
        .prices
        .unwrap_or_else(|| PathBuf::from(ak_evals::runner::FROZEN_PRICES));
    let prices = FrozenPrices::load(&prices_path)?;
    let located = load_raw_records(&args.raw)?;
    let dataset = validate_raw(&located, &set, &prices)?;
    let computed = compute_baseline(&dataset, &set, &prices, &args.source)?;
    let toml_text = render_toml(&computed)?;
    let md_text = render_markdown(&computed);

    for (path, content) in [(&args.out_toml, &toml_text), (&args.out_md, &md_text)] {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
    }

    if let Some(t) = &computed.baseline.total {
        println!(
            "ak-evals: baseline calculado ({}/{} entregados, {} tokens ponderados por issue entregado en [total], {} despertares ociosos)",
            t.delivered, t.cases, t.weighted_per_delivered, t.idle_wakes
        );
    }
    println!(
        "ak-evals: escrito {} y {}",
        args.out_toml.display(),
        args.out_md.display()
    );
    Ok(ExitCode::SUCCESS)
}

fn run_gate(args: GateArgs) -> Result<ExitCode, Box<dyn Error>> {
    if let Some(json_path) = &args.json_out
        && paths_refer_to_same_file(&args.out, json_path)
    {
        return Err(format!(
            "gate: --out ({}) y --json-out ({}) apuntan al mismo archivo",
            args.out.display(),
            json_path.display()
        )
        .into());
    }
    let baseline = load_required_baseline(&args.baseline)?;
    let dogfood = DogfoodInput::load(&args.dogfood)?;
    let report = evaluate_gate(&baseline, &args.baseline, &dogfood, &args.dogfood)?;
    let md_text = render_gate_markdown(&report);
    let json_text = if args.json_out.is_some() {
        Some(serde_json::to_string_pretty(&report)? + "\n")
    } else {
        None
    };

    if let Some(parent) = args.out.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&args.out, &md_text)?;

    if let (Some(json_path), Some(json_body)) = (&args.json_out, &json_text) {
        if let Some(parent) = json_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(json_path, json_body)?;
        println!(
            "ak-evals: gate = {} (escrito {} y {})",
            report.verdict_label,
            args.out.display(),
            json_path.display()
        );
    } else {
        println!(
            "ak-evals: gate = {} (escrito {})",
            report.verdict_label,
            args.out.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_validate_set(dir: &std::path::Path) -> Result<ExitCode, Box<dyn Error>> {
    match CaseSet::validate_all(dir) {
        Ok(set) => {
            println!(
                "ak-evals: set {} v{} válido ({} casos, sha256={})",
                set.meta.name,
                set.meta.version,
                set.cases.len(),
                set.sha256
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(errors) => {
            for err in &errors {
                eprintln!("ak-evals: {err}");
            }
            eprintln!("ak-evals: {} error(es) en {}", errors.len(), dir.display());
            Ok(ExitCode::FAILURE)
        }
    }
}

async fn run_eval(args: EvalArgs) -> Result<ExitCode, Box<dyn Error>> {
    // Como el worker: nunca con la URL del rol administrativo en el entorno (ADR-0024).
    ak_store::forbid_admin_url_in_env()?;
    let _telemetry = ak_telemetry::init("ak-evals")?;
    let repo_root = std::env::current_dir()?.canonicalize()?;
    if !repo_root.join("evals/profiles").is_dir() && !repo_root.join("evals/issues").is_dir() {
        return Err("correr desde la raíz del repo (no hay evals/)".into());
    }
    let profile = Profile::load(&repo_root, &args.profile)?;
    let set = CaseSet::load(&profile.set_dir(&repo_root)?)?;
    let prices = FrozenPrices::load(&repo_root.join(ak_evals::runner::FROZEN_PRICES))?;
    let baseline_path = args
        .baseline
        .clone()
        .unwrap_or_else(|| repo_root.join(baseline::DEFAULT_PATH));
    let loaded = LoadedBaseline::load(&baseline_path)?;
    let scratch = tempfile::Builder::new().prefix("ak-evals.").tempdir()?;
    let env = HarnessEnv::from_process(repo_root.clone(), scratch.path().to_path_buf());
    // Preflight antes de tocar Postgres: valida CLI real, contención de rutas, `repos_file`
    // (sin `publish_credential`, `origin` local existente y pertenencia de cada `case.repo`),
    // `real_agent_env`, roles y flags de archivo como `AK_MODEL_ROUTING_FILE`.
    let _ = ak_evals::runner::build_worker_vars(&profile, &set, &env, &prices)?;

    let owner_url = std::env::var("DATABASE_URL").map_err(|_| "falta DATABASE_URL (dueño)")?;
    let owner: PgConnectOptions = owner_url.parse()?;
    let database = format!(
        "ak_evals_{}_{}_{}",
        profile.name.replace('-', "_"),
        chrono::Utc::now().format("%Y%m%d%H%M%S"),
        std::process::id()
    );
    let mut admin = PgConnection::connect_with(&owner).await?;
    let host = orphans::current_host();
    match orphans::sweep_orphans(&mut admin, args.orphans, &host, None).await {
        Ok(report) => {
            for entry in &report.entries {
                match &entry.outcome {
                    OrphanOutcome::Dropped { pid } => {
                        eprintln!(
                            "ak-evals: base huérfana borrada: {} (pid dueño muerto: {pid})",
                            entry.database
                        );
                    }
                    OrphanOutcome::WouldDrop { pid } => {
                        eprintln!(
                            "ak-evals: [dry-run] borraría base huérfana: {} (pid dueño muerto: {pid})",
                            entry.database
                        );
                    }
                    OrphanOutcome::SkippedAlive { pid } => {
                        eprintln!(
                            "ak-evals: aviso: base {} conservada (proceso dueño vivo, pid {pid})",
                            entry.database
                        );
                    }
                    OrphanOutcome::SkippedKept => {
                        eprintln!(
                            "ak-evals: aviso: base {} conservada (--keep-db)",
                            entry.database
                        );
                    }
                    OrphanOutcome::SkippedOtherHost { host } => {
                        eprintln!(
                            "ak-evals: aviso: base {} conservada (creada en otro host: {host})",
                            entry.database
                        );
                    }
                    OrphanOutcome::SkippedUntagged => {
                        eprintln!(
                            "ak-evals: aviso: base {} conservada (sin marca de dueño)",
                            entry.database
                        );
                    }
                    OrphanOutcome::SkippedUnknown { pid, reason } => {
                        eprintln!(
                            "ak-evals: aviso: base {} conservada (no se pudo comprobar pid {pid}: {reason})",
                            entry.database
                        );
                    }
                    OrphanOutcome::DropFailed { pid, error } => {
                        eprintln!(
                            "ak-evals: aviso: no se pudo borrar la base huérfana {} (pid {pid}): {error}",
                            entry.database
                        );
                    }
                }
            }
        }
        Err(err) => {
            eprintln!("ak-evals: aviso: no se pudieron limpiar bases huérfanas: {err}");
        }
    }
    let owner_tag = DbOwnerTag::for_current_process(args.keep_db)?;
    orphans::create_eval_database(&mut admin, &database, &owner_tag).await?;
    let result = evaluate(&profile, &set, &prices, &loaded, &env, &owner, &database).await;
    if args.keep_db {
        eprintln!("ak-evals: base {database} conservada (--keep-db)");
    } else {
        orphans::drop_own_eval_database(&mut admin, &database).await?;
    }
    admin.close().await?;
    let report = result?;

    std::fs::create_dir_all(&args.out)?;
    let json = args.out.join(format!("{}.json", profile.name));
    let md = args.out.join(format!("{}.md", profile.name));
    std::fs::write(&json, serde_json::to_string_pretty(&report)? + "\n")?;
    std::fs::write(&md, report::markdown(&report))?;
    for role in &report.roles {
        println!(
            "ak-evals: {} rol {}: {}/{} entregados, {} tokens ponderados por issue entregado, vs baseline {}{}",
            profile.name,
            role.role,
            role.delivered,
            role.cases,
            role.weighted_per_delivered
                .map_or_else(|| "—".to_owned(), |v| v.to_string()),
            role.delta_weighted_per_delivered_pct
                .map_or_else(|| "—".to_owned(), |v| format!("{v:+.1}%")),
            if report.baseline.warnings.is_empty() {
                ""
            } else {
                " (con advertencias del baseline: ver el reporte)"
            }
        );
    }
    println!("ak-evals: reporte en {} y {}", json.display(), md.display());
    if report.reproducibility.ok == Some(false) {
        eprintln!(
            "ak-evals: la dispersión de tokens entre repeticiones supera el {:.0}% (E13-S1)",
            report.reproducibility.threshold_pct
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

async fn evaluate(
    profile: &Profile,
    set: &CaseSet,
    prices: &FrozenPrices,
    baseline: &LoadedBaseline,
    env: &HarnessEnv,
    owner: &PgConnectOptions,
    database: &str,
) -> Result<report::Report, Box<dyn Error>> {
    let owner_db = owner.clone().database(database);
    let owner_pool = ak_store::connect_with(owner_db.clone(), 2).await?;
    ak_store::MIGRATOR.run(&owner_pool).await?;
    owner_pool.close().await;
    let app = ak_store::connect_with(ak_store::app_options_for(&owner_db)?, 5).await?;
    ak_store::verify_app_privileges(&app).await?;
    let execution = ak_evals::execute(&app, profile, set, env, prices).await;
    app.close().await;
    let execution = execution?;
    Ok(report::build(
        profile,
        set,
        prices,
        baseline,
        &execution,
        &env.repo_root,
        chrono::Utc::now(),
    ))
}
