//! E11-S1 (ADR-0069): loop propio de punta a punta en el worker, en modo host, contra una
//! Messages API FALSA local (nunca la real). El rol usa un perfil `own_loop` + `anthropic_api`
//! (lo habilita un humano con `[own_loop] enabled`); la clave la emite el broker; cada
//! herramienta pasa por el PEP en el host y queda como `policy.decided`; el ledger asienta el uso
//! por turno con la tabla de precios y la versión de la tabla.

mod common;

#[path = "../../drivers/tests/common/fake_anthropic.rs"]
mod fake_anthropic;

use std::path::Path;

use ak_store::PgPool;
use common::{count, new_issue, setup, worker, write_role};
use fake_anthropic::{FakeAnthropic, Reply};
use serde_json::json;

const SECRET: &str = "sk-ant-api03-e11s1-SECRETO-de-prueba-0123456789";

const ROLE_FILE: &str = "name = \"dev\"\n\
     tools = [\"Bash\", \"Read\", \"Write\", \"Edit\"]\n\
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

/// Copia de `policies/` con la clave de la API permitida al rol `dev` y el loop propio
/// encendido: lo que un humano agregaría por PR.
fn policies_for_own_loop() -> tempfile::TempDir {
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

fn assert_secret_absent(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_secret_absent(&path);
        } else if let Ok(bytes) = std::fs::read(&path) {
            assert!(
                !String::from_utf8_lossy(&bytes).contains(SECRET),
                "la clave quedó en {}",
                path.display()
            );
        }
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn own_loop_run_is_metered_policed_and_verified(pool: PgPool) {
    let policies = policies_for_own_loop();
    load_catalog(&pool, policies.path()).await;
    let api = FakeAnthropic::start(SECRET, |n, _| match n {
        0 => Reply::tool(
            "t1",
            "Write",
            json!({"file_path": "hola.txt", "content": "hola\n"}),
        ),
        1 => Reply::tool("t2", "Bash", json!({"command": "cat hola.txt"})),
        _ => Reply::text("Escribí hola.txt.\nAK-STATUS: done"),
    });
    let s = setup("success", None);
    write_role(&s.roles, ROLE_FILE);
    let mut config = s.config.clone();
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
    let issue = new_issue(&pool, "Crear hola.txt", Some("test -f hola.txt"), 3).await;
    let mut w = worker(&pool, config).await;
    let report = w.tick().await.unwrap();
    assert_eq!(report.runs.len(), 1, "{report:?}");
    let run = &report.runs[0];
    assert_eq!(run.outcome, "completed", "{run:?}");
    assert_eq!(run.issue_id, issue);
    let state: String = sqlx::query_scalar("SELECT state::text FROM issues WHERE id = $1")
        .bind(issue.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        state, "done",
        "el verificador vio el archivo que escribió el loop"
    );

    // La clave del broker fue solo al header.
    {
        let seen = api.seen();
        assert_eq!(seen.bodies.len(), 3);
        assert!(seen.keys.iter().all(|k| k == SECRET));
    }
    // Invariante 3: asiento valorizado con la tabla y su versión; los turnos 2 y 3 leyeron el
    // prefijo del cache.
    let rows: Vec<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT provider, model, price_version, cache_read_tokens, cost_micros
           FROM ledger_entries WHERE run_id = $1 ORDER BY id",
    )
    .bind(run.run_id.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "un asiento por modelo: {rows:?}");
    let (provider, model, version, cache_read, cost) = &rows[0];
    assert_eq!(
        (provider.as_str(), model.as_str(), version.as_str()),
        ("anthropic_api", "claude-sonnet-5-5", "fixture-prices")
    );
    assert!(*cache_read > 0 && *cost > 0, "{rows:?}");
    // Perfil, prefijo y huella del plan de herramientas, como con la CLI.
    let (profile, prefix, fingerprint): (serde_json::Value, Option<String>, Option<String>) =
        sqlx::query_as("SELECT profile, prefix_hash, tools_fingerprint FROM runs WHERE id = $1")
            .bind(run.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(profile["name"], "dev-loop");
    assert!(prefix.is_some() && fingerprint.is_some());
    // Cada herramienta pasó por el PEP en el host y quedó registrada.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'policy.decided' AND payload->>'source' = 'sandbox_pep' AND payload->>'decision' = 'allow'"
        )
        .await,
        2
    );
    // Nada de la clave en eventos, spool, trazas ni workspace.
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(SECRET)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
    assert_secret_absent(s.workspaces.path());
    // Credencial emitida para la corrida y revocada al terminar.
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT name, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(run.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [("anthropic-api".to_owned(), Some("run_ended".to_owned()))]
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_own_loop_role_does_not_load_while_the_harness_is_off(pool: PgPool) {
    let s = setup("success", None);
    write_role(&s.roles, ROLE_FILE);
    let config = s.config.clone();
    let err = ak_worker::Worker::new(
        config,
        common::app_pool(&pool).await,
        ak_telemetry::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("con el loop propio apagado el rol no carga");
    assert!(err.to_string().contains("own_loop"), "{err}");
}
