//! Router de modelos (E11-S2, ADR-0072) de punta a punta en el worker, con el `claude` FALSO, la
//! Messages API FALSA y Postgres real. Ningún test invoca un modelo real.

mod common;

#[path = "../../drivers/tests/common/fake_anthropic.rs"]
mod fake_anthropic;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ak_domain::{
    ApprovalState, CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource,
    IssueId, IssueState, RawRef, RunId, Subject, TenantId,
};
use ak_scheduler::JobOutcome;
use ak_store::PgPool;
use ak_store::approvals::{self, Decision};
use ak_store::{api_keys, issues, runs};
use common::{
    app_pool, decide_as_human, drivers_fixtures, issue, new_issue, setup, worker, write_role,
};
use fake_anthropic::{FakeAnthropic, Reply};
use serde_json::{Value, json};
use tempfile::TempDir;

const SMALL: &str = "claude-haiku-4-5-20251001";
const MEDIUM: &str = "claude-sonnet-5-5";
const LARGE: &str = "claude-opus-5-5";

/// Tres perfiles con la suscripción; el principal (el primero) es el mediano.
const ROLE: &str = "name = \"dev\"\n\
     tools = [\"Bash\", \"Read\"]\n\
     [[profiles]]\n\
     name = \"dev-medium\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-sonnet-5-5\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"dev-small\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-haiku-4-5-20251001\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"dev-large\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-opus-5-5\"\n\
     max_turns = 30\n";

fn table(role_section: &str) -> String {
    format!(
        "[router]\n\
         escalate_after_failures = 2\n\
         success_window = 20\n\
         min_success_samples = 5\n\
         min_success_pct = 0\n\
         [tiers]\n\
         small = \"{SMALL}\"\n\
         medium = \"{MEDIUM}\"\n\
         large = \"{LARGE}\"\n\
         [tasks]\n\
         handoff = \"small\"\n\
         development = \"medium\"\n\
         planning = \"large\"\n\
         [risk]\n\
         R3 = \"large\"\n\
         {role_section}"
    )
}

/// Precios del fixture más el modelo grande (no son precios oficiales).
fn prices(dir: &TempDir) -> PathBuf {
    let mut text = std::fs::read_to_string(drivers_fixtures().join("prices.toml")).unwrap();
    text.push_str(&format!(
        "\n[models.\"{LARGE}\"]\ninput = 4.00\ncache_write_5m = 5.00\ncache_write_1h = 8.00\ncache_read = 0.20\noutput = 20.00\n"
    ));
    let path = dir.path().join("prices.toml");
    std::fs::write(&path, text).unwrap();
    path
}

struct Routed {
    setup: common::Setup,
    _files: TempDir,
}

fn routed(scenario: &str, role_section: &str) -> Routed {
    let mut s = setup(scenario, None);
    write_role(&s.roles, ROLE);
    let files = tempfile::tempdir().unwrap();
    s.config.prices_file = prices(&files);
    let path = files.path().join("routing_models.toml");
    std::fs::write(&path, table(role_section)).unwrap();
    s.config.model_routing_file = Some(path);
    Routed {
        setup: s,
        _files: files,
    }
}

async fn profile(pool: &PgPool, run_id: RunId) -> Value {
    sqlx::query_scalar("SELECT profile FROM runs WHERE id = $1")
        .bind(run_id.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap()
}

fn argv_model(record: &Path) -> String {
    let argv = std::fs::read_to_string(record.join("argv")).unwrap();
    let lines: Vec<&str> = argv.lines().collect();
    let at = lines.iter().position(|l| *l == "--model").expect("--model");
    lines[at + 1].to_owned()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_a_table_the_role_profile_runs_as_today(pool: PgPool) {
    let s = setup("success", None);
    write_role(&s.roles, ROLE);
    new_issue(&pool, "Sin tabla", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let run = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(
        profile(&pool, run.run_id).await,
        json!({"name": "dev-medium"})
    );
    assert_eq!(argv_model(s.record.path()), MEDIUM);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_handoff_task_runs_on_the_small_model(pool: PgPool) {
    let r = routed("success", "[roles.dev]\ntask = \"handoff\"\n");
    new_issue(&pool, "Resumir el handoff", None, 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;

    let run = w.tick().await.unwrap().runs[0].clone();

    let p = profile(&pool, run.run_id).await;
    assert_eq!(p["name"], "dev-small");
    assert_eq!(p["model"], SMALL);
    assert_eq!(p["reason"], "task");
    assert_eq!(p["router"]["task"], "handoff");
    assert_eq!(p["router"]["tier"], "small");
    assert_eq!(p["router"]["table"].as_str().unwrap().len(), 16);
    assert_eq!(argv_model(r.setup.record.path()), SMALL);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_role_missing_from_the_table_is_not_routed(pool: PgPool) {
    let r = routed("success", "[roles.otro]\ntask = \"handoff\"\n");
    new_issue(&pool, "Rol fuera de la tabla", None, 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;

    let run = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(
        profile(&pool, run.run_id).await,
        json!({"name": "dev-medium"})
    );
}

/// N = 2: dos verificaciones en rojo seguidas → el wake siguiente usa el modelo grande, con el
/// motivo registrado, y no reanuda la sesión del modelo anterior.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn two_failures_escalate_the_next_wake_to_the_large_model(pool: PgPool) {
    let r = routed("success", "[roles.dev]\n");
    let id = new_issue(&pool, "Nunca verifica", Some("exit 1"), 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 3, "{reports:?}");
    let mut seen = Vec::new();
    for report in &reports {
        let p = profile(&pool, report.run_id).await;
        seen.push((
            p["name"].as_str().unwrap().to_owned(),
            p["reason"].as_str().unwrap().to_owned(),
            p["router"]["failures"].as_u64().unwrap(),
        ));
    }
    assert_eq!(
        seen,
        [
            ("dev-medium".to_owned(), "task".to_owned(), 0),
            ("dev-medium".to_owned(), "task".to_owned(), 1),
            ("dev-large".to_owned(), "escalation".to_owned(), 2),
        ]
    );
    assert_eq!(argv_model(r.setup.record.path()), LARGE);
    let wake: String = sqlx::query_scalar("SELECT wake_reason FROM runs WHERE id = $1")
        .bind(reports[2].run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(wake, "warm_same_task");
    assert_eq!(issue(&pool, id).await.state, IssueState::Failed);
}

async fn retire(pool: &PgPool, model: &str, source: EventSource) {
    retire_on(pool, model, source, "2026-01-01", false).await;
}

async fn retire_on(pool: &PgPool, model: &str, source: EventSource, on: &str, tentative: bool) {
    let id = uuid::Uuid::now_v7();
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: TenantId::INTERNAL,
        source,
        kind: EventKind::new("model.retirement_scheduled"),
        dedupe_key: DedupeKey::new(format!("model.retirement_scheduled:{model}:{id}")),
        correlation_id: CorrelationId::from_uuid(id),
        occurred_at: chrono::Utc::now(),
        subject: Subject::default(),
        payload: json!({"model": model, "source_model": model, "retires_on": on,
                        "tentative": tentative, "notify": "realtime"}),
        raw_ref: RawRef::new(format!("internal:test/{id}")),
    };
    let mut conn = pool.acquire().await.unwrap();
    ak_store::events::append(&mut conn, &event).await.unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_retired_model_is_skipped_upwards(pool: PgPool) {
    let r = routed("success", "[roles.dev]\ntask = \"handoff\"\n");
    retire(&pool, SMALL, EventSource::Internal).await;
    // Un evento de otra fuente no retira nada.
    retire(&pool, MEDIUM, EventSource::Hook).await;
    new_issue(&pool, "Pequeño retirado", None, 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;

    let run = w.tick().await.unwrap().runs[0].clone();

    let p = profile(&pool, run.run_id).await;
    assert_eq!(
        (
            p["name"].as_str(),
            p["reason"].as_str(),
            p["router"]["tier"].as_str()
        ),
        (Some("dev-medium"), Some("ineligible"), Some("medium"))
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_postponed_or_tentative_retirement_does_not_retire(pool: PgPool) {
    let r = routed("success", "[roles.dev]\ntask = \"handoff\"\n");
    // QA E11-S2: el aviso más nuevo manda (postergación) y "not sooner than" no es un retiro.
    retire_on(&pool, SMALL, EventSource::Internal, "2026-01-01", false).await;
    retire_on(&pool, SMALL, EventSource::Internal, "2099-01-01", false).await;
    retire_on(&pool, MEDIUM, EventSource::Internal, "2026-01-01", true).await;
    let mut conn = pool.acquire().await.unwrap();
    let today = chrono::Utc::now().date_naive();
    let retired = ak_store::model_routing::retired_models(&mut conn, today)
        .await
        .unwrap();
    assert!(retired.is_empty(), "{retired:?}");
    drop(conn);
    new_issue(&pool, "Retiro postergado", None, 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;

    let run = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(profile(&pool, run.run_id).await["name"], "dev-small");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn with_every_model_retired_the_run_is_not_launched_and_the_issue_blocks(pool: PgPool) {
    let r = routed("success", "[roles.dev]\n");
    for model in [SMALL, MEDIUM, LARGE] {
        retire(&pool, model, EventSource::Internal).await;
    }
    let id = new_issue(&pool, "Todo retirado", None, 3).await;
    let mut w = worker(&pool, r.setup.config.clone()).await;
    let _ = std::fs::remove_file(r.setup.record.path().join("argv"));

    let run = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(run.job_outcome, Some(JobOutcome::ModelUnavailable));
    let blocked = issue(&pool, id).await;
    assert_eq!(blocked.state, IssueState::Blocked);
    assert_eq!(
        blocked.block_reason,
        Some(ak_store::issues::BlockReason::ModelUnavailable)
    );
    assert!(
        !r.setup.record.path().join("argv").exists(),
        "la CLI no se lanzó"
    );
    let p = profile(&pool, run.run_id).await;
    assert_eq!(p["reason"], "model_unavailable");
    assert_eq!(p["router"]["tried"].as_array().unwrap().len(), 3);
    // Invariante 3: la corrida no lanzada deja su asiento en cero.
    let entries: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ledger_entries WHERE run_id = $1 AND weighted_tokens = 0",
    )
    .bind(run.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(entries, 1);
    // Invariante 2: nada queda en cola para el issue bloqueado y la vuelta siguiente no corre.
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE issue_id = $1 AND state IN ('queued', 'leased')",
    )
    .bind(id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pending, 0);
    assert!(w.tick().await.unwrap().runs.is_empty());
    // La corrida no lanzada no dice nada del modelo: no suma al historial del perfil.
    let mut conn = pool.acquire().await.unwrap();
    let (samples, _) = ak_store::model_routing::profile_success(
        &mut conn,
        TenantId::INTERNAL,
        "dev",
        "dev-medium",
        20,
    )
    .await
    .unwrap();
    assert_eq!(samples, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_invalid_table_stops_the_worker(pool: PgPool) {
    // El rol no declara un perfil con el modelo grande.
    let r = routed(
        "success",
        "[roles.dev]\nprofiles = { large = \"dev-xl\" }\n",
    );
    let err = ak_worker::Worker::new(
        r.setup.config.clone(),
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("la tabla no resuelve el tier grande");
    assert!(err.to_string().contains("dev-xl"), "{err}");

    // Un modelo de `[tiers]` sin precio.
    let mut config = r.setup.config.clone();
    config.prices_file = drivers_fixtures().join("prices.toml");
    let err = ak_worker::Worker::new(
        config,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("el modelo grande no tiene precio");
    assert!(err.to_string().contains("no tiene precio"), "{err}");
}

const SECRET: &str = "sk-ant-api03-e11s2-SECRETO-de-prueba-0123456789";

/// La suscripción como principal y el loop propio con la API como `fallback_profile` (otro
/// proveedor), con el router encendido.
const ROLE_WITH_API_FALLBACK: &str = "name = \"dev\"\n\
     tools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n\
     fallback_profile = \"dev-loop\"\n\
     [[profiles]]\n\
     name = \"dev-medium\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-sonnet-5-5\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"dev-small\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-haiku-4-5-20251001\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"dev-large\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-opus-5-5\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"dev-loop\"\n\
     harness = \"own_loop\"\n\
     provider = \"anthropic_api\"\n\
     model = \"claude-sonnet-5-5\"\n\
     max_turns = 10\n\
     api_key_credential = \"anthropic-api\"\n";

const CATALOG_ENTRY: &str = "\n[[credential]]\n\
     name = \"anthropic-api\"\n\
     kind = \"anthropic_api_key\"\n\
     provider = \"static\"\n\
     risk = \"R1\"\n\
     reason = \"reversible\"\n\
     ttl_secs = 3600\n\
     env_var = \"MODEL_API_KEY\"\n\
     scope = {}\n";

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dst = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dst);
        } else {
            std::fs::copy(entry.path(), dst).unwrap();
        }
    }
}

/// Copia de `policies/` con la clave de la API permitida al rol `dev` (lo que un humano
/// agregaría por PR), como en `own_loop.rs`.
fn policies_with_api_key() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy_dir(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies"),
        dir.path(),
    );
    let catalog = dir.path().join("credentials.toml");
    let mut text = std::fs::read_to_string(&catalog).unwrap();
    text.push_str(CATALOG_ENTRY);
    std::fs::write(&catalog, text).unwrap();
    let cedar = dir.path().join("credentials.cedar");
    let text = std::fs::read_to_string(&cedar).unwrap();
    let from =
        "(principal == AgentKernel::Role::\"dev\" &&\n        [\"credential:github-dev\"].contains";
    assert_eq!(text.matches(from).count(), 1, "cambió credentials.cedar");
    std::fs::write(
        &cedar,
        text.replace(
            from,
            "(principal == AgentKernel::Role::\"dev\" &&\n        [\"credential:github-dev\", \"credential:anthropic-api\"].contains",
        ),
    )
    .unwrap();
    dir
}

async fn load_catalog(pool: &PgPool, dir: &Path) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let catalog = ak_broker::Catalog::load_dir(dir).unwrap();
    let mut conn = admin.acquire().await.unwrap();
    for spec in catalog.specs() {
        ak_store::credentials::catalog_set(&mut conn, &spec.to_entry(), "test")
            .await
            .unwrap();
    }
}

async fn providers(pool: &PgPool, run_id: RunId) -> Vec<String> {
    sqlx::query_scalar("SELECT DISTINCT provider FROM ledger_entries WHERE run_id = $1")
        .bind(run_id.as_uuid())
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Un 529 a mitad de corrida: el cambio de proveedor (suscripción → API) ocurre en un wake
/// nuevo, por el plan de reintento y no por el router, y ninguna corrida tiene dos proveedores.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_provider_failure_switches_provider_only_in_a_new_wake(pool: PgPool) {
    let policies = policies_with_api_key();
    load_catalog(&pool, policies.path()).await;
    let api = FakeAnthropic::start(SECRET, |_, _| Reply::text("Listo.\nAK-STATUS: done"));
    let r = routed("api_529", "[roles.dev]\n");
    write_role(&r.setup.roles, ROLE_WITH_API_FALLBACK);
    let mut config = r.setup.config.clone();
    config.policies_dir = policies.path().to_path_buf();
    config
        .static_credentials
        .set("AK_CRED_ANTHROPIC_API", SECRET);
    config.own_loop = ak_drivers::OwnLoopConfig {
        enabled: true,
        api_url: api.url.clone(),
        tool_timeout_secs: 20,
        ..ak_drivers::OwnLoopConfig::default()
    };
    let id = new_issue(&pool, "Sobrecarga", None, 3).await;
    let mut w = worker(&pool, config).await;

    let first = w.tick().await.unwrap().runs[0].clone();
    assert!(
        matches!(
            first.job_outcome,
            Some(JobOutcome::ProviderUnavailable { .. })
        ),
        "{:?}",
        first.job_outcome
    );
    let p = profile(&pool, first.run_id).await;
    assert_eq!(
        (p["name"].as_str(), p["reason"].as_str()),
        (Some("dev-medium"), Some("task"))
    );
    sqlx::query("UPDATE jobs SET not_before = now() - interval '1 second' WHERE state = 'queued'")
        .execute(&pool)
        .await
        .unwrap();
    let second = w.tick().await.unwrap().runs[0].clone();

    assert_ne!(second.run_id, first.run_id);
    // El plan de reintento manda sobre el router: perfil del plan, sin motivo del router.
    assert_eq!(
        profile(&pool, second.run_id).await,
        json!({"name": "dev-loop"})
    );
    assert_eq!(providers(&pool, first.run_id).await, ["subscription"]);
    assert_eq!(providers(&pool, second.run_id).await, ["anthropic_api"]);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
}

fn load_role(src: &str) -> std::sync::Arc<ak_drivers::Role> {
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: TenantId::INTERNAL,
        internal_tenant: TenantId::INTERNAL,
        claude_bin: drivers_fixtures().join("fake-claude"),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: ak_drivers::SandboxEnv::new(),
        allowed_env: Vec::new(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    std::sync::Arc::new(factory.load_role_str(src, "test").unwrap())
}

/// Unión con E13-S2: el brazo de un experimento puede pisar los `profiles` del rol. El router
/// resuelve los tiers con el rol de la corrida que recibe, no con el cargado al arrancar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_router_resolves_tiers_with_the_profiles_of_the_run_role(pool: PgPool) {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("routing_models.toml");
    std::fs::write(&path, table("[roles.dev]\ntask = \"handoff\"\n")).unwrap();
    let prices_path = prices(&files);
    let price_table = ak_ledger::PriceTable::parse(
        &std::fs::read_to_string(&prices_path).unwrap(),
        ak_ledger::PriceVersion::new("fixture").unwrap(),
    )
    .unwrap();
    let base = load_role(ROLE);
    let roles = std::collections::BTreeMap::from([("dev".to_owned(), base)]);
    let router = ak_worker::model_router::ModelRouter::load(&path, &roles, &price_table).unwrap();
    let id = new_issue(&pool, "Brazo", None, 3).await;
    let record = issue(&pool, id).await;
    let mut conn = pool.acquire().await.unwrap();
    let now = chrono::Utc::now();

    // El brazo renombra el perfil pequeño: el router elige el del brazo.
    let arm = load_role(&ROLE.replace("dev-small", "dev-small-arm"));
    match router
        .route(
            &mut conn,
            &arm,
            &record,
            RunId::from_uuid(uuid::Uuid::now_v7()),
            &price_table,
            now,
        )
        .await
        .unwrap()
    {
        ak_worker::model_router::Routed::Chosen(d) => assert_eq!(d.profile, "dev-small-arm"),
        _ => panic!("el brazo resuelve los tres tiers"),
    }
    // Un brazo sin perfil para el modelo grande no resuelve: la corrida no se lanzaría.
    let no_large = ROLE
        .split("[[profiles]]\nname = \"dev-large\"")
        .next()
        .unwrap()
        .to_owned();
    assert_ne!(no_large, ROLE);
    let arm = load_role(&no_large);
    assert!(matches!(
        router
            .route(&mut conn, &arm, &record, RunId::from_uuid(uuid::Uuid::now_v7()), &price_table, now)
            .await
            .unwrap(),
        ak_worker::model_router::Routed::Unresolved(m) if m.contains("tier large")
    ));
}

/// Brazo `arm` que pisa los perfiles del rol con otros nombres (y, en `lean`, sin el grande).
fn experiment(with_large: bool) -> String {
    let large = if with_large {
        ", { name = \"arm-large\", harness = \"claude_code_cli\", provider = \"subscription\", \
         model = \"claude-opus-5-5\", max_turns = 30 }"
    } else {
        ""
    };
    format!(
        "[[experiments]]\n\
         id = \"router-dev\"\n\
         role = \"dev\"\n\
         enabled = true\n\
         hypothesis = \"Unión E11-S2 × E13-S2.\"\n\
         [[experiments.arms]]\n\
         name = \"control\"\n\
         [[experiments.arms]]\n\
         name = \"arm\"\n\
         overrides = {{ profiles = [\
           {{ name = \"arm-medium\", harness = \"claude_code_cli\", provider = \"subscription\", \
              model = \"claude-sonnet-5-5\", max_turns = 30 }}, \
           {{ name = \"arm-small\", harness = \"claude_code_cli\", provider = \"subscription\", \
              model = \"claude-haiku-4-5-20251001\", max_turns = 30 }}{large}] }}\n"
    )
}

/// QA E11-S2 × E13-S2 sobre el árbol integrado: `run_job` reasigna `role` con `assign_arm` y el
/// router elige entre los perfiles del brazo; un brazo de un rol enrutado que no resuelve los
/// tres tiers impide arrancar (si no, cada issue del brazo quedaría `blocked`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn experiment_arms_are_routed_with_their_own_profiles(pool: PgPool) {
    let mut r = routed("success", "[roles.dev]\ntask = \"handoff\"\n");
    r.setup.config.experiments =
        ak_worker::experiments::Experiments::parse(&experiment(false)).unwrap();
    let err = ak_worker::Worker::new(
        r.setup.config.clone(),
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("el brazo no resuelve el tier grande");
    assert!(err.to_string().contains("brazo \"arm\""), "{err}");

    r.setup.config.experiments =
        ak_worker::experiments::Experiments::parse(&experiment(true)).unwrap();
    let mut w = worker(&pool, r.setup.config.clone()).await;
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..16 {
        new_issue(&pool, &format!("Brazo {i}"), None, 3).await;
        let run = w.tick().await.unwrap().runs[0].clone();
        let arm: Option<String> =
            sqlx::query_scalar("SELECT experiment_arm FROM runs WHERE id = $1")
                .bind(run.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        let arm = arm.expect("la corrida registra su brazo");
        let p = profile(&pool, run.run_id).await;
        let expected = if arm == "control" {
            "dev-small"
        } else {
            "arm-small"
        };
        assert_eq!(p["name"], expected, "brazo {arm}: {p}");
        assert_eq!(p["router"]["tier"], "small");
        seen.insert(arm);
    }
    assert_eq!(
        seen.len(),
        2,
        "16 issues deberían caer en los dos brazos: {seen:?}"
    );
}

/// RH-28: el perfil del plan de reintento (`handoff.retry.profile`) se valida contra retiros de
/// modelos cuando el router enruta el rol: retirado → rechazado (`model_unavailable`, sin lanzar);
/// activo (o postergado) → aceptado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn retry_profile_is_validated_against_model_retirements(pool: PgPool) {
    let policies = policies_with_api_key();
    load_catalog(&pool, policies.path()).await;
    let api_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_api = Arc::clone(&api_hits);
    let api = FakeAnthropic::start(SECRET, move |_, _| {
        hits_for_api.fetch_add(1, Ordering::SeqCst);
        Reply::text("Listo.\nAK-STATUS: done")
    });
    let r = routed("api_529", "[roles.dev]\n");
    write_role(&r.setup.roles, ROLE_WITH_API_FALLBACK);
    let mut config = r.setup.config.clone();
    config.policies_dir = policies.path().to_path_buf();
    config
        .static_credentials
        .set("AK_CRED_ANTHROPIC_API", SECRET);
    config.own_loop = ak_drivers::OwnLoopConfig {
        enabled: true,
        api_url: api.url.clone(),
        tool_timeout_secs: 20,
        ..ak_drivers::OwnLoopConfig::default()
    };

    // Caso 1: primera corrida falla con 529 (plan de reintento apunta a `dev-loop`, modelo MEDIUM);
    // antes del reintento se retira MEDIUM → el reintento se rechaza cerrado sin lanzar.
    let retired_issue = new_issue(&pool, "Reintento con modelo retirado", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;

    let first = w.tick().await.unwrap().runs[0].clone();
    assert!(
        matches!(
            first.job_outcome,
            Some(JobOutcome::ProviderUnavailable { .. })
        ),
        "{:?}",
        first.job_outcome
    );
    retire(&pool, MEDIUM, EventSource::Internal).await;
    sqlx::query("UPDATE jobs SET not_before = now() - interval '1 second' WHERE state = 'queued'")
        .execute(&pool)
        .await
        .unwrap();

    let second = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(second.job_outcome, Some(JobOutcome::ModelUnavailable));
    let blocked = issue(&pool, retired_issue).await;
    assert_eq!(blocked.state, IssueState::Blocked);
    assert_eq!(
        blocked.block_reason,
        Some(ak_store::issues::BlockReason::ModelUnavailable)
    );
    let p = profile(&pool, second.run_id).await;
    assert_eq!(p["name"], "dev-loop");
    assert_eq!(p["model"], MEDIUM);
    assert_eq!(p["reason"], "model_unavailable");
    assert_eq!(p["router"]["retry_profile"], "dev-loop");
    assert_eq!(p["router"]["why"], "retired");
    assert_eq!(
        api_hits.load(Ordering::SeqCst),
        0,
        "no debía invocar la API con un modelo retirado"
    );
    let zero_entries: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ledger_entries WHERE run_id = $1 AND weighted_tokens = 0",
    )
    .bind(second.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(zero_entries, 1);

    // Caso 2: retiro postergado (modelo activo) → el perfil del plan de reintento es aceptado.
    retire_on(&pool, MEDIUM, EventSource::Internal, "2099-01-01", false).await;
    let active_issue = new_issue(&pool, "Reintento con modelo activo", None, 3).await;

    let third = w.tick().await.unwrap().runs[0].clone();
    assert!(
        matches!(
            third.job_outcome,
            Some(JobOutcome::ProviderUnavailable { .. })
        ),
        "{:?}",
        third.job_outcome
    );
    sqlx::query("UPDATE jobs SET not_before = now() - interval '1 second' WHERE state = 'queued'")
        .execute(&pool)
        .await
        .unwrap();

    let fourth = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(fourth.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(
        profile(&pool, fourth.run_id).await,
        json!({"name": "dev-loop"})
    );
    assert_eq!(providers(&pool, fourth.run_id).await, ["anthropic_api"]);
    assert!(api_hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(issue(&pool, active_issue).await.state, IssueState::Done);
}

async fn reopen_issue_as_human(pool: &PgPool, id: IssueId, comment: Option<&str>) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let prefix: String = sqlx::query_scalar("SELECT substr(md5(random()::text), 1, 16)")
        .fetch_one(pool)
        .await
        .unwrap();
    let secret = prefix.repeat(4);
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(&secret)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut admin_conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut admin_conn,
        &api_keys::NewApiKey {
            tenant_id: TenantId::INTERNAL,
            prefix: prefix.clone(),
            secret_sha256: sha,
            owner: "mikel".into(),
            label: "test-reopen-rh28".into(),
            scopes: vec!["operate".into()],
        },
    )
    .await
    .unwrap();
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    issues::reopen_with_key(&mut tx, id, &prefix, &secret, comment)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// RH-28: una corrida que termina `model_unavailable` sin invocar al modelo NO consume la
/// aprobación R3 del issue; el reintento posterior con un modelo elegible SÍ la consume y luego no
/// puede reutilizarse.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn model_unavailable_preserves_r3_approval_until_an_eligible_run_executes(pool: PgPool) {
    let r = routed("success", "[roles.dev]\n");
    let issue_id = new_issue(&pool, "Acción R3 sin modelo disponible", None, 3).await;

    // Dejamos una aprobación R3 válida (`approved`) sobre el issue.
    let hash = "b".repeat(64);
    let approval_id = {
        let app = app_pool(&pool).await;
        let sched = ak_scheduler::Scheduler::new(
            app.clone(),
            ak_scheduler::SchedulerConfig::new(ak_scheduler::LeaseConfig {
                ttl: Duration::from_secs(60),
                grace: Duration::from_secs(10),
            }),
            ak_telemetry::Metrics::new().unwrap(),
        );
        sched.schedule_actionable().await.unwrap();
        let lease = sched
            .checkout(&ak_scheduler::WorkerId::new("prep-rh28"))
            .await
            .unwrap()
            .expect("job listo");
        sched.start_run(&lease).await.unwrap();
        {
            let mut conn = app.acquire().await.unwrap();
            runs::set_handoff(
                &mut conn,
                lease.run_id,
                &json!({ "summary": "acción R3 pendiente" }),
            )
            .await
            .unwrap();
        }
        let req = ak_scheduler::ApprovalRequest {
            env: "dev".into(),
            tool: "Bash".into(),
            input: json!({ "command": "terraform apply" }),
            subject: "terraform apply".into(),
            risk_reason: "terraform_apply".into(),
            artifact_hash: hash.clone(),
            confirm_text: None,
            summary: json!({ "preview": "terraform apply" }),
            timeout: Duration::from_secs(3600),
        };
        let (_, aid) = sched.finish_awaiting_approval(&lease, &req).await.unwrap();
        decide_as_human(&pool, aid, Decision::Approve, &hash).await;
        aid
    };
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Queued);

    // Retiramos todos los modelos del router: la corrida termina `model_unavailable` sin lanzarse.
    for model in [SMALL, MEDIUM, LARGE] {
        retire(&pool, model, EventSource::Internal).await;
    }
    let mut w = worker(&pool, r.setup.config.clone()).await;
    let _ = std::fs::remove_file(r.setup.record.path().join("argv"));

    let unavailable = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(unavailable.job_outcome, Some(JobOutcome::ModelUnavailable));
    assert!(
        !r.setup.record.path().join("argv").exists(),
        "la CLI no debía lanzarse en model_unavailable"
    );
    let blocked = issue(&pool, issue_id).await;
    assert_eq!(blocked.state, IssueState::Blocked);
    assert_eq!(
        blocked.block_reason,
        Some(ak_store::issues::BlockReason::ModelUnavailable)
    );

    // La aprobación R3 sigue `approved`, sin `consumed_run_id` ni evento `approval.consumed`.
    {
        let mut conn = pool.acquire().await.unwrap();
        let appr = approvals::get(&mut conn, TenantId::INTERNAL, approval_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(appr.state, ApprovalState::Approved);
        assert_eq!(appr.consumed_run_id, None);
        assert_eq!(appr.consumed_at, None);
        let usable = approvals::usable_for_issue(&mut conn, issue_id)
            .await
            .unwrap();
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].id, approval_id);
        let consumed_events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM events WHERE kind = 'approval.consumed' AND payload->>'approval_id' = $1",
        )
        .bind(approval_id.as_uuid().to_string())
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(consumed_events, 0);
    }

    // Se posterga el retiro del modelo grande y un humano reabre el issue: ahora SÍ corre el modelo
    // y SÍ consume la aprobación R3, dejándola inutilizable para cualquier corrida posterior.
    retire_on(&pool, LARGE, EventSource::Internal, "2099-01-01", false).await;
    reopen_issue_as_human(&pool, issue_id, Some("Modelo disponible nuevamente")).await;

    let executed = w.tick().await.unwrap().runs[0].clone();
    assert_eq!(executed.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(argv_model(r.setup.record.path()), LARGE);
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Done);

    let mut conn = pool.acquire().await.unwrap();
    let appr = approvals::get(&mut conn, TenantId::INTERNAL, approval_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(appr.state, ApprovalState::Consumed);
    assert_eq!(appr.consumed_run_id, Some(executed.run_id));
    assert!(appr.consumed_at.is_some());
    assert!(
        approvals::usable_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .is_empty(),
        "una aprobación consumida no puede volver a usarse"
    );
    let consumed_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE kind = 'approval.consumed' AND payload->>'approval_id' = $1",
    )
    .bind(approval_id.as_uuid().to_string())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(consumed_events, 1);
}
