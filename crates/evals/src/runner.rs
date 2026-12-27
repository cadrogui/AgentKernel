//! Ejecución de un perfil sobre el set: un issue por caso y repetición, creado por el mismo
//! camino que `akctl issue create` (`issues::request`), y el worker real hasta que no queda
//! trabajo. La puntuación sale de la base: estado del issue (verificadores) y ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ak_domain::{CacheTtl, CorrelationId, EventId, IssueEvent, IssueState, TenantId};
use ak_ledger::{EntryDraft, LedgerRepository, PriceTable, PriceVersion};
use ak_store::{PgPool, issues, reports, runs};
use ak_worker::{Worker, WorkerConfig};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EvalError;
use crate::case::{Case, CaseSet};
use crate::profile::{ClaudeKind, Profile};

/// Tabla de precios congelada de los evals (ruta relativa a la raíz del repo).
pub const FROZEN_PRICES: &str = "evals/baseline/prices.toml";
/// Binario del `claude` FALSO en el host y dentro de la imagen de test.
pub const FAKE_CLAUDE_HOST: &str = "crates/drivers/tests/fixtures/fake-claude";
pub const FAKE_CLAUDE_IMAGE: &str = "/opt/fake-claude/fake-claude";
/// Variable que habilita la CLI real (además de `claude = "cli"` en el perfil).
pub const ALLOW_REAL_VAR: &str = "AK_EVALS_ALLOW_REAL_MODEL";
pub const REAL_BIN_VAR: &str = "AK_EVALS_CLAUDE_BIN";

/// Tope diario del worker durante los evals: la base de los evals es propia y el set es chico,
/// pero el tope sigue existiendo (ADR-0018).
const EVAL_MAX_RUNS_PER_DAY: &str = "1000";

/// Variables del `claude` FALSO que pasan al agente.
const FAKE_AGENT_ENV: &str =
    "FAKE_CLAUDE_SCENARIO,FAKE_EVAL_PATH,FAKE_EVAL_TEXT,FAKE_CLAUDE_RECORD";

/// Lo que el harness toma del entorno del proceso, explícito para que los tests no toquen el
/// entorno (L-056).
#[derive(Debug, Clone)]
pub struct HarnessEnv {
    /// Raíz absoluta del repo.
    pub repo_root: PathBuf,
    /// Directorio temporal propio (roles renderizados, workspaces y trazas).
    pub scratch: PathBuf,
    /// `PATH` del agente.
    pub agent_path: String,
    /// `AK_EVALS_CLAUDE_BIN`.
    pub real_claude_bin: Option<PathBuf>,
    /// `AK_EVALS_ALLOW_REAL_MODEL=1`.
    pub allow_real_model: bool,
    /// `AK_SANDBOX_TEST_IMAGE` (perfil falso en docker).
    pub sandbox_test_image: Option<String>,
    /// Con la CLI real: `AK_AGENT_ENV` del proceso y sus valores (p. ej. el token de login).
    pub real_agent_env: Vec<(String, String)>,
}

impl HarnessEnv {
    pub fn from_process(repo_root: PathBuf, scratch: PathBuf) -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let real_agent_env = var("AK_AGENT_ENV")
            .map(|list| {
                list.split(',')
                    .map(str::trim)
                    .filter(|n| !n.is_empty() && !is_forbidden_real_agent_env_key(n))
                    .filter_map(|n| var(n).map(|v| (n.to_owned(), v)))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            repo_root,
            scratch,
            agent_path: var("PATH").unwrap_or_default(),
            real_claude_bin: var(REAL_BIN_VAR).map(PathBuf::from),
            allow_real_model: var(ALLOW_REAL_VAR).as_deref() == Some("1"),
            sandbox_test_image: var("AK_SANDBOX_TEST_IMAGE"),
            real_agent_env,
        }
    }
}

/// Tabla congelada cargada, con su huella. La versión que queda en cada asiento es
/// `evals-<12 hex de la huella>`.
#[derive(Debug, Clone)]
pub struct FrozenPrices {
    pub file: PathBuf,
    pub sha256: String,
    pub version: String,
    pub table: PriceTable,
}

impl FrozenPrices {
    pub fn load(file: &Path) -> Result<Self, EvalError> {
        let text = std::fs::read_to_string(file).map_err(|e| EvalError::io(file, &e))?;
        let sha256 = hex::encode(Sha256::digest(text.as_bytes()));
        let version = format!("evals-{}", &sha256[..12]);
        let table = PriceTable::parse(&text, PriceVersion::new(version.clone())?)?;
        Ok(Self {
            file: file.to_path_buf(),
            sha256,
            version,
            table,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tokens {
    pub input: u64,
    pub cache_write_5m: u64,
    pub cache_write_1h: u64,
    pub cache_read: u64,
    pub output: u64,
    /// Tokens ponderados (ADR-0010) recalculados con la tabla congelada.
    pub weighted: u64,
}

impl Tokens {
    pub fn add(&mut self, o: &Self) {
        self.input = self.input.saturating_add(o.input);
        self.cache_write_5m = self.cache_write_5m.saturating_add(o.cache_write_5m);
        self.cache_write_1h = self.cache_write_1h.saturating_add(o.cache_write_1h);
        self.cache_read = self.cache_read.saturating_add(o.cache_read);
        self.output = self.output.saturating_add(o.output);
        self.weighted = self.weighted.saturating_add(o.weighted);
    }

    /// Entrada + escritura + lectura de cache (denominador del ratio de cache, ADR-0056).
    pub fn prompt(&self) -> u64 {
        self.input
            .saturating_add(self.cache_write_5m)
            .saturating_add(self.cache_write_1h)
            .saturating_add(self.cache_read)
    }
}

/// Resultado de un caso en una repetición.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseResult {
    pub case_id: String,
    pub role: String,
    pub repetition: u32,
    pub issue_id: String,
    /// Estado final del issue.
    pub state: String,
    /// El issue llegó a `done` con sus verificadores en verde.
    pub delivered: bool,
    /// El caso superó `timeout_secs` y se cortó.
    pub timed_out: bool,
    pub runs: u32,
    pub ledger_entries: u32,
    /// Asientos cuyo modelo no está en la tabla congelada (ponderados con el `r_out` máximo).
    pub unpriced_entries: u32,
    pub tokens: Tokens,
    /// Tiempo de pared del caso (worker incluido).
    pub wall_ms: u64,
    /// Suma de la duración de sus corridas.
    pub run_ms: u64,
    /// `price_version` de los asientos (debe ser solo la congelada).
    pub price_versions: Vec<String>,
}

/// Todo lo que salió de ejecutar un perfil.
#[derive(Debug, Clone)]
pub struct Execution {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub cases: Vec<CaseResult>,
    /// `role_efficiency` de la base de los evals (wakes ociosos, RTK, progreso).
    pub efficiency: Vec<reports::RoleEfficiency>,
}

/// Orden de los casos para una semilla (Fisher-Yates con splitmix64): misma semilla, mismo
/// orden, en cualquier máquina.
pub fn seeded_order(n: usize, seed: u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..n).collect();
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    for i in (1..n).rev() {
        let j = usize::try_from(next() % (i as u64 + 1)).unwrap_or(0);
        order.swap(i, j);
    }
    order
}

/// Binario de `claude` del perfil. La CLI real solo con las dos llaves: `claude = "cli"` y
/// `AK_EVALS_ALLOW_REAL_MODEL=1` (más `AK_EVALS_CLAUDE_BIN` absoluto).
pub fn claude_bin(profile: &Profile, env: &HarnessEnv) -> Result<PathBuf, EvalError> {
    match profile.claude {
        ClaudeKind::Fake if profile.sandbox() == "docker" => Ok(PathBuf::from(FAKE_CLAUDE_IMAGE)),
        ClaudeKind::Fake => Ok(env.repo_root.join(FAKE_CLAUDE_HOST)),
        ClaudeKind::Cli => {
            if !env.allow_real_model {
                return Err(EvalError::RealModelNotAllowed);
            }
            match &env.real_claude_bin {
                Some(bin) if bin.is_absolute() => Ok(bin.clone()),
                _ => Err(EvalError::Invalid(format!(
                    "claude = \"cli\" exige {REAL_BIN_VAR} con una ruta absoluta"
                ))),
            }
        }
    }
}

/// Claves prohibidas en `real_agent_env` (`AK_AGENT_ENV`): ninguna variable de configuración
/// del worker (`AK_*`) ni `PATH` puede inyectarse desde el entorno del agente para pisar
/// `AK_REPOS_FILE`, `AK_REPOS_DIR`, `AK_CREDENTIALS_DIR` o el resto de `RESERVED_FLAGS`.
pub fn is_forbidden_real_agent_env_key(name: &str) -> bool {
    name.is_empty()
        || name.starts_with("AK_")
        || name == "PATH"
        || crate::profile::RESERVED_FLAGS.contains(&name)
}

/// Copia los roles del perfil al scratch con `[role_profile]` aplicado.
fn render_roles(
    profile: &Profile,
    env: &HarnessEnv,
) -> Result<(PathBuf, BTreeSet<String>), EvalError> {
    let src = profile.roles_dir_path(&env.repo_root)?;
    let dst = env.scratch.join("roles");
    std::fs::create_dir_all(&dst).map_err(|e| EvalError::io(&dst, &e))?;
    let mut names = BTreeSet::new();
    let entries = std::fs::read_dir(&src).map_err(|e| EvalError::io(&src, &e))?;
    for entry in entries {
        let path = entry.map_err(|e| EvalError::io(&src, &e))?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|e| EvalError::io(&path, &e))?;
        let rendered = profile
            .render_role(&text)
            .map_err(|e| EvalError::Invalid(format!("{}: {e}", path.display())))?;
        let name = path
            .file_name()
            .ok_or_else(|| EvalError::Invalid(format!("{}: sin nombre", path.display())))?;
        let out = dst.join(name);
        std::fs::write(&out, rendered).map_err(|e| EvalError::io(&out, &e))?;
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            names.insert(stem.to_owned());
        }
    }
    Ok((dst, names))
}

/// Prepara el archivo `AK_REPOS_FILE` para el worker de evals dentro de `env.scratch`.
///
/// - Si el perfil declara `repos_file`, verifica contención dentro de `repo_root`
///   (`canonicalize()`), valida con `load_eval_repos_file_with_text` (falla cerrado si cualquier
///   entrada declara `publish_credential` o un `origin` local inexistente), exige que **todos**
///   los casos del set declaren `repo` y existan en ese registro, y escribe una copia inmutable
///   del texto validado en `env.scratch/repos.toml` (eliminando la ventana TOCTOU entre casos).
/// - Si el perfil no declara `repos_file`, falla cerrado si algún caso declara `repo`, y escribe
///   un registro vacío en `env.scratch/empty-repos.toml` para que el worker nunca herede un
///   `policies/repos.toml` local con `publish_credential`.
pub fn prepare_repos_file(
    profile: &Profile,
    set: &CaseSet,
    env: &HarnessEnv,
) -> Result<PathBuf, EvalError> {
    std::fs::create_dir_all(&env.scratch).map_err(|e| EvalError::io(&env.scratch, &e))?;
    if let Some(rel) = &profile.repos_file {
        let src = profile
            .repos_file_path(&env.repo_root)?
            .expect("verificado arriba");
        let (registry, text) = crate::profile::load_eval_repos_file_with_text(&src)?;
        if let Some(case) = set.cases.iter().find(|c| c.repo.is_none()) {
            return Err(EvalError::Invalid(format!(
                "caso {}: el perfil declara repos_file ({}) pero el caso no declara `repo`",
                case.id,
                rel.display()
            )));
        }
        if let Some(case) = set
            .cases
            .iter()
            .find(|c| c.repo.as_deref().is_some_and(|r| registry.get(r).is_none()))
        {
            return Err(EvalError::Invalid(format!(
                "caso {}: el repo {:?} no está en {}",
                case.id,
                case.repo.as_deref().unwrap_or_default(),
                rel.display()
            )));
        }
        let dst = env.scratch.join("repos.toml");
        write_scratch_file(&dst, text.as_bytes())?;
        return Ok(dst);
    }
    if let Some(case) = set.cases.iter().find(|c| c.repo.is_some()) {
        return Err(EvalError::Invalid(format!(
            "caso {}: declara repo {:?} pero el perfil no declara `repos_file`",
            case.id,
            case.repo.as_deref().unwrap_or_default()
        )));
    }
    let empty = env.scratch.join("empty-repos.toml");
    write_scratch_file(
        &empty,
        b"# evals: sin repositorios configurados (sin publish_credential)\n",
    )?;
    Ok(empty)
}

fn write_scratch_file(path: &Path, bytes: &[u8]) -> Result<(), EvalError> {
    std::fs::write(path, bytes).map_err(|e| EvalError::io(path, &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| EvalError::io(path, &e))?;
    }
    Ok(())
}

/// Construye el `IssueRequest` que el harness pasa a `ak_store::issues::request` para un caso,
/// propagando `case.repo` a `IssueRequest.repo` (`subject.repo` en el evento `issue.requested`).
pub fn issue_request_for_case(case: &Case) -> issues::IssueRequest {
    issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: case.role.clone(),
        title: case.title.clone(),
        body: case.body.clone(),
        verify_cmd: Some(case.verify_cmd.clone()),
        max_attempts: case.max_attempts,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: case.repo.clone(),
        channel: "evals",
        requested_by: format!("ak-evals:{}", case.id),
        event_id: EventId::from_uuid(uuid::Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(uuid::Uuid::now_v7()),
    }
}

/// Construye y valida el mapa de entorno base que se entrega a `WorkerConfig::from_lookup`.
///
/// 1. Valida `claude_bin`, `prepare_repos_file` (copia inmutable en `scratch` sin
///    `publish_credential`) y `render_roles` (con contención por `canonicalize()`).
/// 2. Rechaza cualquier clave prohibida (`AK_*`, `PATH`, `RESERVED_FLAGS`) en `real_agent_env`.
/// 3. Resuelve y verifica contención en `repo_root` para los flags de archivo del perfil (como
///    `AK_MODEL_ROUTING_FILE`) y valida `AK_MODEL_ROUTING_FILE` con `ModelRouter::load`.
/// 4. Fija al final todas las variables reservadas del harness (`AK_REPOS_FILE`, `AK_REPOS_DIR`,
///    `AK_CLAUDE_BIN`, `AK_AGENT_ENV`, etc.) para que nada pueda pisarlas.
pub fn build_worker_vars(
    profile: &Profile,
    set: &CaseSet,
    env: &HarnessEnv,
    prices: &FrozenPrices,
) -> Result<BTreeMap<String, String>, EvalError> {
    let claude = claude_bin(profile, env)?;
    let repos_file = prepare_repos_file(profile, set, env)?;
    let (roles_dir, roles) = render_roles(profile, env)?;
    if let Some(case) = set.cases.iter().find(|c| !roles.contains(&c.role)) {
        return Err(EvalError::Invalid(format!(
            "caso {}: el rol {:?} no está en {}",
            case.id,
            case.role,
            profile.roles_dir.display()
        )));
    }
    let workspaces = env.scratch.join("workspaces");
    let traces = env.scratch.join("traces");
    let repos_dir = env.scratch.join("repos");
    for dir in [&workspaces, &traces, &repos_dir] {
        std::fs::create_dir_all(dir).map_err(|e| EvalError::io(dir, &e))?;
    }

    let mut base = BTreeMap::new();

    // 1. Entorno passthrough del agente real (validado y aplicado ANTES de los flags del harness).
    let mut cli_agent_env_names: Vec<String> = Vec::new();
    if profile.claude == ClaudeKind::Cli {
        for (k, v) in &env.real_agent_env {
            if is_forbidden_real_agent_env_key(k) {
                return Err(EvalError::Invalid(format!(
                    "real_agent_env: variable {k:?} no permitida (no puede tocar AK_* ni PATH del harness)"
                )));
            }
            base.insert(k.clone(), v.clone());
            cli_agent_env_names.push(k.clone());
        }
    }

    // 2. Flags del perfil: los de archivo/directorio se resuelven contenidos en `repo_root`.
    for (k, v) in &profile.flags {
        if crate::profile::is_path_flag(k) {
            let resolved = crate::profile::resolve_contained_path(&env.repo_root, Path::new(v), k)?;
            if k == "AK_MODEL_ROUTING_FILE" {
                ak_worker::model_router::ModelRouter::load(
                    &resolved,
                    &BTreeMap::new(),
                    &prices.table,
                )?;
            }
            base.insert(k.clone(), resolved.display().to_string());
        } else {
            base.insert(k.clone(), v.clone());
        }
    }

    // 3. Variables reservadas del harness: siempre al final para que nunca puedan pisarse.
    let mut put = |k: &str, v: String| {
        base.insert(k.to_owned(), v);
    };
    put("AK_CLAUDE_BIN", claude.display().to_string());
    put("AK_ROLES_DIR", roles_dir.display().to_string());
    put("AK_WORKSPACES_DIR", workspaces.display().to_string());
    put("AK_TRACES_DIR", traces.display().to_string());
    put("AK_PRICES_FILE", prices.file.display().to_string());
    put("AK_PRICE_VERSION", prices.version.clone());
    put("AK_MAX_RUNS_PER_DAY", EVAL_MAX_RUNS_PER_DAY.to_owned());
    put(
        "AK_ROUTING_FILE",
        env.repo_root
            .join("policies/routing.toml")
            .display()
            .to_string(),
    );
    put(
        "AK_POLICIES_DIR",
        env.repo_root.join("policies").display().to_string(),
    );
    put("AK_REPOS_FILE", repos_file.display().to_string());
    put("AK_REPOS_DIR", repos_dir.display().to_string());
    put("AK_ENV", "dev".to_owned());
    // Obligatoria con AK_SANDBOX=docker (H25); propia de este proceso para que dos evals en
    // paralelo no reconozcan como suyos los contenedores del otro.
    put("AK_WORKER_ID", format!("ak-evals-{}", std::process::id()));
    put("PATH", env.agent_path.clone());
    match profile.claude {
        ClaudeKind::Fake => {
            put("AK_AGENT_ENV", FAKE_AGENT_ENV.to_owned());
            if profile.sandbox() == "docker" {
                let image = env.sandbox_test_image.clone().ok_or_else(|| {
                    EvalError::Invalid(
                        "perfil falso en docker: falta AK_SANDBOX_TEST_IMAGE (just sandbox-test-image)"
                            .to_owned(),
                    )
                })?;
                put("AK_SANDBOX_IMAGE", image);
            }
        }
        ClaudeKind::Cli => {
            put("AK_AGENT_ENV", cli_agent_env_names.join(","));
        }
    }

    Ok(base)
}

/// Corre el set completo `profile.repeat` veces sobre la base de `pool` (la aplicación). La
/// base debería ser propia de los evals: el binario crea una por invocación.
pub async fn execute(
    pool: &PgPool,
    profile: &Profile,
    set: &CaseSet,
    env: &HarnessEnv,
    prices: &FrozenPrices,
) -> Result<Execution, EvalError> {
    let base = build_worker_vars(profile, set, env, prices)?;

    let started_at = Utc::now();
    let mut results = Vec::new();
    let order = seeded_order(set.cases.len(), profile.seed);
    for repetition in 0..profile.repeat {
        for &i in &order {
            let case = &set.cases[i];
            let mut vars = base.clone();
            if profile.claude == ClaudeKind::Fake {
                let fake = case.fake.as_ref();
                let scenario = fake.map_or("success", |f| f.scenario.as_str());
                vars.insert("FAKE_CLAUDE_SCENARIO".into(), scenario.to_owned());
                if let Some(path) = fake.and_then(|f| f.path.clone()) {
                    vars.insert("FAKE_EVAL_PATH".into(), path);
                }
                if let Some(text) = fake.and_then(|f| f.text.clone()) {
                    vars.insert("FAKE_EVAL_TEXT".into(), text);
                }
                if profile.sandbox() == "docker" {
                    // En Docker el directorio de trabajo es `/workspace`: activamos `.record` solo
                    // para escenarios que lo necesitan (p. ej. `hang`), evitando ensuciar el
                    // workdir en los casos normales (`eval_write` / `success`).
                    if !matches!(scenario, "eval_write" | "success") {
                        vars.insert("FAKE_CLAUDE_RECORD".into(), "/workspace/.record".into());
                    }
                } else {
                    let record_dir = env
                        .scratch
                        .join("fake-record")
                        .join(format!("{}-{repetition}", case.id));
                    std::fs::create_dir_all(&record_dir)
                        .map_err(|e| EvalError::io(&record_dir, &e))?;
                    vars.insert(
                        "FAKE_CLAUDE_RECORD".into(),
                        record_dir.display().to_string(),
                    );
                }
            }
            results.push(run_case(pool, case, repetition, &vars, prices).await?);
        }
    }
    let finished_at = Utc::now();
    let efficiency = {
        let mut conn = pool.acquire().await?;
        // La base es de los evals: toda su historia es esta ejecución (margen por relojes).
        reports::role_efficiency(
            &mut conn,
            TenantId::INTERNAL,
            None,
            finished_at + chrono::Duration::minutes(1),
        )
        .await?
    };
    Ok(Execution {
        started_at,
        finished_at,
        cases: results,
        efficiency,
    })
}

async fn run_case(
    pool: &PgPool,
    case: &Case,
    repetition: u32,
    vars: &BTreeMap<String, String>,
    prices: &FrozenPrices,
) -> Result<CaseResult, EvalError> {
    let request = issue_request_for_case(case);
    let issue_id = {
        let mut tx = pool.begin().await?;
        let issue = issues::request(&mut tx, &request).await?;
        tx.commit().await?;
        issue.id
    };
    let config = WorkerConfig::from_lookup(|k| vars.get(k).cloned())
        .map_err(|e| EvalError::Invalid(format!("configuración del worker: {e}")))?;
    let metrics = ak_telemetry::Metrics::new().map_err(|e| EvalError::Invalid(e.to_string()))?;
    let clock = Instant::now();
    let mut worker = Worker::new(config, pool.clone(), metrics).await?;
    let idle = worker
        .run_until_idle_with_timeout(Duration::from_secs(case.timeout_secs))
        .await?;
    drop(worker);
    if !idle.surviving_sandboxes.is_empty() {
        return Err(EvalError::Invalid(format!(
            "caso {}: tras vencer timeout_secs ({} s) quedaron sandboxes vivos: {}",
            case.id,
            case.timeout_secs,
            idle.surviving_sandboxes.join(", ")
        )));
    }
    let timed_out = idle.timed_out;
    if timed_out {
        tracing::warn!(case = %case.id, "caso cortado por timeout_secs");
        // La corrida cortada vuelve el issue a `queued` (InfraFailure): lo pausamos para que el
        // worker del caso siguiente (con otro entorno/escenario) no vuelva a tomar este issue.
        let mut tx = pool.begin().await?;
        if let Some(current) = issues::get(&mut tx, issue_id).await? {
            let state = if current.state == IssueState::Open {
                issues::apply(&mut tx, issue_id, IssueEvent::MarkActionable).await?
            } else {
                current.state
            };
            if state == IssueState::Queued {
                issues::pause(&mut tx, issue_id, issues::PauseReason::NoProgress).await?;
            }
        }
        tx.commit().await?;
    }
    let wall_ms = u64::try_from(clock.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut conn = pool.acquire().await?;
    let issue = issues::get(&mut conn, issue_id)
        .await?
        .ok_or_else(|| EvalError::Invalid(format!("issue {issue_id} desapareció")))?;
    let issue_runs = runs::for_issue(&mut conn, issue_id).await?;
    drop(conn);
    let ledger = LedgerRepository::new(pool.clone());
    let mut tokens = Tokens::default();
    let (mut entries, mut unpriced, mut run_ms) = (0u32, 0u32, 0u64);
    let mut versions = BTreeSet::new();
    for run in &issue_runs {
        if let Some(ended) = run.ended_at {
            let ms = (ended - run.started_at).num_milliseconds().max(0);
            run_ms = run_ms.saturating_add(u64::try_from(ms).unwrap_or(0));
        }
        for entry in ledger.entries_for_run(run.id).await? {
            entries += 1;
            versions.insert(entry.price_version.clone());
            let usage = entry.usage;
            let priced = ak_ledger::price(
                &prices.table,
                EntryDraft {
                    tenant_id: entry.tenant_id,
                    run_id: entry.run_id,
                    role: entry.role.clone(),
                    profile: entry.profile.clone(),
                    provider: entry.provider.clone(),
                    model: entry.model.clone(),
                    usage,
                    rtk_bytes_saved: entry.rtk_bytes_saved,
                },
            );
            if priced.unpriced() {
                unpriced += 1;
            }
            let usage = &priced.draft().usage;
            let (cw5, cw1h) = match usage.cache_write_ttl {
                CacheTtl::OneHour => (0, usage.cache_write_tokens),
                CacheTtl::FiveMinutes | CacheTtl::None => (usage.cache_write_tokens, 0),
            };
            tokens.add(&Tokens {
                input: usage.input_tokens,
                cache_write_5m: cw5,
                cache_write_1h: cw1h,
                cache_read: usage.cache_read_tokens,
                output: usage.output_tokens,
                weighted: priced.weighted_tokens(),
            });
        }
    }
    Ok(CaseResult {
        case_id: case.id.clone(),
        role: case.role.clone(),
        repetition,
        issue_id: issue_id.to_string(),
        state: state_name(issue.state),
        delivered: issue.state == IssueState::Done,
        timed_out,
        runs: u32::try_from(issue_runs.len()).unwrap_or(u32::MAX),
        ledger_entries: entries,
        unpriced_entries: unpriced,
        tokens,
        wall_ms,
        run_ms,
        price_versions: versions.into_iter().collect(),
    })
}

fn state_name(state: IssueState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{state:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_gives_the_same_order() {
        assert_eq!(seeded_order(7, 42), seeded_order(7, 42));
        let mut sorted = seeded_order(7, 42);
        sorted.sort_unstable();
        assert_eq!(sorted, (0..7).collect::<Vec<_>>());
        assert_ne!(seeded_order(7, 42), seeded_order(7, 43));
        assert!(seeded_order(0, 1).is_empty());
    }

    fn env(allow: bool, bin: Option<&str>) -> HarnessEnv {
        HarnessEnv {
            repo_root: PathBuf::from("/repo"),
            scratch: PathBuf::from("/tmp/x"),
            agent_path: String::new(),
            real_claude_bin: bin.map(PathBuf::from),
            allow_real_model: allow,
            sandbox_test_image: None,
            real_agent_env: Vec::new(),
        }
    }

    fn profile(claude: &str) -> Profile {
        let text = format!(
            "name = \"p\"\ndescription = \"d\"\nclaude = \"{claude}\"\nseed = 1\nroles_dir = \"r\"\n\
             [flags]\nAK_SANDBOX = \"host\"\n"
        );
        Profile::parse(Path::new("p.toml"), &text).unwrap()
    }

    #[test]
    fn the_real_cli_needs_both_keys() {
        let cli = profile("cli");
        assert!(matches!(
            claude_bin(&cli, &env(false, Some("/usr/local/bin/claude"))),
            Err(EvalError::RealModelNotAllowed)
        ));
        assert!(claude_bin(&cli, &env(true, None)).is_err());
        assert!(claude_bin(&cli, &env(true, Some("claude"))).is_err());
        assert_eq!(
            claude_bin(&cli, &env(true, Some("/usr/local/bin/claude"))).unwrap(),
            PathBuf::from("/usr/local/bin/claude")
        );
    }

    #[test]
    fn the_fake_profile_never_uses_the_real_cli() {
        let fake = profile("fake");
        let bin = claude_bin(&fake, &env(true, Some("/usr/local/bin/claude"))).unwrap();
        assert_eq!(bin, PathBuf::from("/repo").join(FAKE_CLAUDE_HOST));
    }

    #[test]
    fn issue_request_propagates_case_repo() {
        let text = r#"
id = "caso-repo"
role = "dev"
repo = "limceron-lang/limceron"
title = "Corregir bug"
body = "Detalle"
verify_cmd = "make test"

[provenance]
source = "test"
author = "test"
license = "CC0-1.0"
"#;
        let case = crate::case::parse_case(Path::new("caso-repo.toml"), text).unwrap();
        let req = issue_request_for_case(&case);
        assert_eq!(req.repo.as_deref(), Some("limceron-lang/limceron"));
        assert_eq!(req.role, "dev");
        assert_eq!(req.channel, "evals");
        assert_eq!(req.requested_by, "ak-evals:caso-repo");

        let without = text.replace("repo = \"limceron-lang/limceron\"\n", "");
        let case_no_repo = crate::case::parse_case(Path::new("caso-repo.toml"), &without).unwrap();
        let req_no_repo = issue_request_for_case(&case_no_repo);
        assert_eq!(req_no_repo.repo, None);
    }
}
