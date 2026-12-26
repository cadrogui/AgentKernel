#![forbid(unsafe_code)]
//! `ak-evals <perfil> [--out <dir>] [--baseline <archivo>] [--keep-db]` (lo llama `just evals`).
//!
//! Crea una base propia (`ak_evals_<perfil>_<marca>`) con el usuario dueño (`DATABASE_URL`), la
//! migra, corre el perfil con el usuario de la aplicación y la borra al terminar: los evals no
//! se mezclan con la base de trabajo (stats, digest, tope diario).

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;

use ak_evals::orphans::{self, DbOwnerTag, OrphanMode, OrphanOutcome};
use ak_evals::{CaseSet, FrozenPrices, HarnessEnv, LoadedBaseline, Profile, baseline, report};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection};

const USAGE: &str = "uso: ak-evals <perfil|ruta.toml> [--out <dir>] [--baseline <archivo>] [--keep-db] [--orphans clean|dry-run|skip]";

struct Args {
    profile: String,
    out: PathBuf,
    baseline: Option<PathBuf>,
    keep_db: bool,
    orphans: OrphanMode,
}

fn parse_args() -> Result<Args, String> {
    let mut args = std::env::args().skip(1);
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
    Ok(Args {
        profile: profile.ok_or(USAGE)?,
        out,
        baseline,
        keep_db,
        orphans,
    })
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
    let args = parse_args().map_err(|e| -> Box<dyn Error> { e.into() })?;
    // Como el worker: nunca con la URL del rol administrativo en el entorno (ADR-0024).
    ak_store::forbid_admin_url_in_env()?;
    let _telemetry = ak_telemetry::init("ak-evals")?;
    let repo_root = std::env::current_dir()?.canonicalize()?;
    if !repo_root.join("evals/issues").is_dir() {
        return Err("correr desde la raíz del repo (no hay evals/issues/)".into());
    }
    let profile = Profile::load(&repo_root, &args.profile)?;
    let set = CaseSet::load(&repo_root.join("evals/issues"))?;
    let prices = FrozenPrices::load(&repo_root.join(ak_evals::runner::FROZEN_PRICES))?;
    let baseline_path = args
        .baseline
        .clone()
        .unwrap_or_else(|| repo_root.join(baseline::DEFAULT_PATH));
    let loaded = LoadedBaseline::load(&baseline_path)?;
    let scratch = tempfile::Builder::new().prefix("ak-evals.").tempdir()?;
    let env = HarnessEnv::from_process(repo_root.clone(), scratch.path().to_path_buf());
    // Antes de tocar la base: el perfil real sin las dos llaves no arranca.
    ak_evals::runner::claude_bin(&profile, &env)?;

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
