//! E4-S7 (ADR-0035 §4, ADR-0059): failover a la API de punta a punta con el `claude` FALSO. La
//! suscripción corta una corrida del rol por cuota (hold `exhausted`); un incidente crítico que
//! llega después corre con el perfil API, con la clave que emite el broker, contra un servidor
//! FALSO local (nunca Anthropic), y el ledger asienta su costo con la tabla de precios.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, FailoverPolicy,
    HumanId, RawRef, Subject, TenantId,
};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec};
use ak_scheduler::JobOutcome;
use ak_store::{PgPool, events};
use common::{count, setup, worker, write_role};
use uuid::Uuid;

const SECRET: &str = "sk-ant-api03-e4s7-SECRETO-de-prueba-0123456789";
const OAUTH: &str = "sk-ant-oat01-e4s7-login-de-la-suscripcion-0123";

const ROLE_FILE: &str = "name = \"sre\"\n\
     tools = [\"Bash\", \"Read\"]\n\
     [[profiles]]\n\
     name = \"sre-subscription\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"subscription\"\n\
     model = \"claude-sonnet-5-5\"\n\
     max_turns = 30\n\
     [[profiles]]\n\
     name = \"sre-api\"\n\
     harness = \"claude_code_cli\"\n\
     provider = \"anthropic_api\"\n\
     model = \"claude-sonnet-5-5\"\n\
     max_turns = 30\n\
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

/// Copia de `policies/` con la clave de la API en el catálogo y permitida al rol `sre` (lo que
/// un humano agregaría por PR para encender el failover).
fn policies_with_api_key() -> tempfile::TempDir {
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
    let from = "[\"credential:github-dev\", \"credential:aws-readonly\"].contains";
    assert_eq!(text.matches(from).count(), 1, "cambió credentials.cedar");
    std::fs::write(
        &cedar,
        text.replace(
            from,
            "[\"credential:github-dev\", \"credential:aws-readonly\", \"credential:anthropic-api\"].contains",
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

/// Alerta de Alertmanager: la regla `incident` (alta) o `incident-critical` la vuelve un issue
/// del rol `sre`.
async fn alert(pool: &PgPool, fingerprint: &str, severity: &str) {
    let mut conn = pool.acquire().await.unwrap();
    let event = CanonicalEvent {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source: EventSource::Alertmanager,
        kind: EventKind::new("alert.firing"),
        dedupe_key: DedupeKey::new(Uuid::now_v7().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        occurred_at: chrono::Utc::now(),
        subject: Subject {
            service: Some("api".into()),
            fingerprint: Some(fingerprint.into()),
            ..Subject::default()
        },
        payload: serde_json::json!({
            "alertname": "ApiDown",
            "severity": severity,
            "summary": "la API no responde",
        }),
        raw_ref: RawRef::new("s3://raw/e4s7"),
    };
    events::append(&mut conn, &event).await.unwrap();
}

/// Servidor FALSO de la API: guarda la `x-api-key` de cada pedido.
async fn fake_api() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::clone(&seen);
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |headers: axum::http::HeaderMap| {
            let state = Arc::clone(&state);
            async move {
                let key = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                state.lock().unwrap().push(key);
                "{}"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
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
async fn critical_incident_fails_over_to_the_api_with_a_broker_key(pool: PgPool) {
    let policies = policies_with_api_key();
    load_catalog(&pool, policies.path()).await;

    // 1. Con el failover apagado, la suscripción corta por cuota la corrida de un incidente
    // crítico: hold `exhausted` y el incidente espera.
    let s = setup("usage_limit_future", None);
    write_role(
        &s.roles,
        "# sin rol dev\nname = \"dev\"\ntools = [\"Read\"]\n[[profiles]]\nname = \"dev-subscription\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 5\n",
    );
    std::fs::write(s.roles.path().join("sre.toml"), ROLE_FILE).unwrap();
    let mut first = s.config.clone();
    first.policies_dir = policies.path().to_path_buf();
    first
        .static_credentials
        .set("AK_CRED_ANTHROPIC_API", SECRET);
    alert(&pool, "fp-critica", "critical").await;
    let mut w1 = worker(&pool, first.clone()).await;
    let report = w1.tick().await.unwrap();
    assert_eq!(report.runs.len(), 1, "{report:?}");
    assert_eq!(report.runs[0].job_outcome, Some(JobOutcome::QuotaDeferred));
    let incident = report.runs[0].issue_id;
    assert!(w1.held_roles().await.unwrap().contains(&"sre".to_owned()));
    let again = w1.tick().await.unwrap();
    assert!(
        again.runs.is_empty(),
        "apagado, el crítico espera: {again:?}"
    );
    drop(w1);

    // Presupuesto del rol (E5-S2 manda): lo fija el dueño como operador.
    {
        let mut conn = pool.acquire().await.unwrap();
        budgets::set(
            &mut conn,
            &BudgetSpec {
                tenant_id: TenantId::INTERNAL,
                scope: BudgetScope::Role,
                scope_id: "sre".into(),
                period: BudgetPeriod::Day,
                limit_weighted: 10_000_000,
                limit_cost_micros: None,
                soft_pct: 80,
                hard_pct: 100,
            },
            &HumanId::new("operadora"),
        )
        .await
        .unwrap();
    }

    // 2. Encendido (`[failover] critical_to_api = true`): el incidente corre por la API.
    let (api_url, seen) = fake_api().await;
    let mut second = first;
    second.quota_failover = FailoverPolicy {
        critical_to_api: true,
        max_runs_per_hold: 2,
    };
    second.agent_env.set("FAKE_CLAUDE_SCENARIO", "api_call");
    second.agent_env.set("FAKE_API_URL", &api_url);
    second.agent_env.set("CLAUDE_CODE_OAUTH_TOKEN", OAUTH);
    second.allowed_env.push("FAKE_API_URL".into());
    second.allowed_env.push("CLAUDE_CODE_OAUTH_TOKEN".into());
    let mut w2 = worker(&pool, second).await;
    let report = w2.tick().await.unwrap();

    assert_eq!(report.runs.len(), 1, "solo el crítico: {report:?}");
    let run = &report.runs[0];
    assert_eq!(run.outcome, "completed", "{run:?}");
    assert_eq!(run.issue_id, incident);
    let profile: serde_json::Value = sqlx::query_scalar("SELECT profile FROM runs WHERE id = $1")
        .bind(run.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(profile["name"], "sre-api");
    assert_eq!(profile["reason"], "quota_failover");
    // La clave del broker llegó por FD 3 (socket) al proceso y al servidor falso; nunca al
    // entorno de la CLI ni de sus herramientas (`env`, `printenv`, `set`, `export -p`).
    let record = s.record.path();
    assert_eq!(
        std::fs::read_to_string(record.join("api_key"))
            .unwrap()
            .trim(),
        "set"
    );
    assert_eq!(
        std::fs::read_to_string(record.join("api_key_fd"))
            .unwrap()
            .trim(),
        "received socket"
    );
    assert_eq!(
        std::fs::read_to_string(record.join("oauth"))
            .unwrap()
            .trim(),
        "unset"
    );
    let env_keys = std::fs::read_to_string(record.join("env_keys")).unwrap();
    let tool_env = std::fs::read_to_string(record.join("tool_env")).unwrap();
    assert!(tool_env.contains("PATH="), "tool_env vacío");
    for forbidden in [
        SECRET,
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
        "AK_RELAY_API_KEY",
        OAUTH,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(!env_keys.contains(forbidden), "{forbidden} en env_keys");
        assert!(!tool_env.contains(forbidden), "{forbidden} en tool_env");
    }
    assert_eq!(seen.lock().unwrap().as_slice(), [SECRET]);
    // Invariante 3: asiento valorizado con la tabla (pago por token).
    let (provider, priced): (String, i64) = sqlx::query_as(
        "SELECT min(provider), sum(cost_micros)::bigint FROM ledger_entries WHERE run_id = $1",
    )
    .bind(run.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(provider, "anthropic_api");
    assert!(priced > 0, "costo real asentado: {priced}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'quota.failover'"
        )
        .await,
        1
    );
    // Credencial emitida para la corrida y revocada al terminar; nunca en eventos ni archivos.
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
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(SECRET)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
    assert_secret_absent(s.workspaces.path());
    assert_secret_absent(record);
    // La corrida por la API no toca la cuota de la suscripción: el hold sigue y lo demás espera.
    assert!(w2.held_roles().await.unwrap().contains(&"sre".to_owned()));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM provider_quota WHERE profile <> 'subscription'"
        )
        .await,
        0
    );
    let again = w2.tick().await.unwrap();
    assert!(again.runs.is_empty(), "{again:?}");
}
