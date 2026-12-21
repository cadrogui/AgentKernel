#![forbid(unsafe_code)]
//! T-16a (ADR-0074 §5.3, ADR-0075 §4): credencial de publicación emitida por el broker.
//!
//! Usa una copia temporal de `policies/` con credenciales de publicación agregadas al catálogo y
//! a Cedar (sin tocar `policies/` del repo) y un proveedor falso sin red.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_broker::{
    Broker, BrokerError, Catalog, CredentialProvider, Grant, IssueRequest, MAX_ISSUES_PER_PUBLISH,
    ProviderError, ProviderFuture, Secret,
};
use ak_domain::{HumanId, RunId, TenantId};
use ak_policy::PolicyEngine;
use ak_store::PgPool;
use ak_store::credentials::{self, CatalogEntry};
use tempfile::TempDir;
use uuid::Uuid;

fn repo_policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

/// Copia temporal de `policies/` agregando credenciales de publicación solo para `dev` (y no
/// para `sre`) en `credentials.cedar`.
fn temp_policies_dir() -> TempDir {
    let tmp = TempDir::new().unwrap();
    for entry in std::fs::read_dir(repo_policies_dir()).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            std::fs::copy(&path, tmp.path().join(entry.file_name())).unwrap();
        }
    }
    let cedar_path = tmp.path().join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    let updated = cedar.replace(
        r#"["credential:github-dev"].contains(resource.tool)"#,
        r#"["credential:github-dev", "credential:limceron-push", "credential:limceron-push-short", "credential:limceron-push-r3", "credential:other-push"].contains(resource.tool)"#,
    );
    assert_ne!(
        cedar, updated,
        "credentials.cedar no tenía el patrón esperado"
    );
    std::fs::write(&cedar_path, updated).unwrap();
    tmp
}

#[derive(Default)]
struct FakeProvider {
    fail: bool,
    minted: Mutex<Vec<(Grant, String)>>,
    revoked: Mutex<Vec<Uuid>>,
}

impl CredentialProvider for FakeProvider {
    fn id(&self) -> &str {
        "static"
    }
    fn allowed_in_prod(&self) -> bool {
        true
    }
    fn mint<'a>(&'a self, grant: &'a Grant) -> ProviderFuture<'a, Secret<String>> {
        Box::pin(async move {
            if self.fail {
                return Err(ProviderError::Failed("caído".to_owned()));
            }
            let token = format!("ghs_pub_fake_{}", Uuid::new_v4().simple());
            self.minted
                .lock()
                .unwrap()
                .push((grant.clone(), token.clone()));
            Ok(Secret::new(token))
        })
    }
    fn revoke<'a>(&'a self, grant: &'a Grant) -> ProviderFuture<'a, ()> {
        Box::pin(async move {
            self.revoked.lock().unwrap().push(grant.id());
            Ok(())
        })
    }
}

struct Env {
    _policies: TempDir,
    owner: PgPool,
    app: PgPool,
    engine: Arc<PolicyEngine>,
}

async fn setup(pool: PgPool) -> Env {
    let policies = temp_policies_dir();
    let engine = Arc::new(PolicyEngine::load_dir(policies.path()).unwrap());
    let app = ak_store::connect_with(
        ak_store::app_options_for(&pool.connect_options()).unwrap(),
        2,
    )
    .await
    .unwrap();
    let mut conn = app.acquire().await.unwrap();
    ak_store::policies::record_version(&mut conn, "unknown", engine.digest(), &engine.policy_ids())
        .await
        .unwrap();
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let catalog = Catalog::load_dir(policies.path()).unwrap();
    let mut conn = admin.acquire().await.unwrap();
    for spec in catalog.specs() {
        credentials::catalog_set(&mut conn, &spec.to_entry(), "ana")
            .await
            .unwrap();
    }
    let publish_entries = [
        CatalogEntry {
            name: "limceron-push".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 3600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": ["limceron-lang/limceron"],
                "permissions": { "contents": "write", "pull_requests": "write" }
            }),
        },
        CatalogEntry {
            name: "limceron-push-short".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 120,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": ["limceron-lang/limceron"],
                "permissions": { "contents": "write" }
            }),
        },
        CatalogEntry {
            name: "limceron-push-r3".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 3,
            reason: "secrets".to_owned(),
            ttl_secs: 600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": ["limceron-lang/limceron"],
                "permissions": { "contents": "write" }
            }),
        },
        CatalogEntry {
            name: "other-push".to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": ["acme/other"],
                "permissions": { "contents": "write" }
            }),
        },
    ];
    for entry in &publish_entries {
        assert!(
            credentials::catalog_set(&mut conn, entry, "ana")
                .await
                .unwrap()
        );
    }
    drop(conn);
    Env {
        _policies: policies,
        owner: pool,
        app,
        engine,
    }
}

struct VerifyingFixture {
    tenant: Uuid,
    issue: Uuid,
    run: RunId,
}

impl Env {
    fn broker(&self, env: &str, provider: Arc<dyn CredentialProvider>) -> Broker {
        Broker::new(self.app.clone(), self.engine.clone(), env)
            .with_publish_credentials([("limceron-lang/limceron", "limceron-push")])
            .with_provider(provider)
    }

    async fn verifying_run(
        &self,
        role: &str,
        workspace_repo: Option<&str>,
        lease_secs_from_now: Option<i64>,
    ) -> VerifyingFixture {
        let tenant = Uuid::new_v4();
        let issue: Uuid = sqlx::query_scalar(
            "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
             VALUES ($1, 'pub', 'R1', $2, gen_random_uuid()) RETURNING id",
        )
        .bind(tenant)
        .bind(role)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        for state in ["queued", "leased", "verifying"] {
            sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
                .bind(issue)
                .bind(state)
                .execute(&self.owner)
                .await
                .unwrap();
        }
        let job: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts, state)
             VALUES ($1, $2, $3, 3, 'completed') RETURNING id",
        )
        .bind(tenant)
        .bind(issue)
        .bind(role)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        let run: Uuid = sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
                issue_state_at_start, started_at)
             VALUES ($1, $2, $3, $4, 'w', 'queued', now())
             RETURNING id",
        )
        .bind(tenant)
        .bind(job)
        .bind(issue)
        .bind(role)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        if let Some(repo) = workspace_repo {
            sqlx::query("UPDATE runs SET workspace_repo = $2 WHERE id = $1")
                .bind(run)
                .bind(repo)
                .execute(&self.owner)
                .await
                .unwrap();
        }
        sqlx::query(
            "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now()
             WHERE id = $1",
        )
        .bind(run)
        .execute(&self.owner)
        .await
        .unwrap();
        if let Some(secs) = lease_secs_from_now {
            sqlx::query(
                "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
                 VALUES ($1, $2, $3, 'w', now() + make_interval(secs => $4))",
            )
            .bind(run)
            .bind(issue)
            .bind(tenant)
            .bind(secs as f64)
            .execute(&self.owner)
            .await
            .unwrap();
        }
        VerifyingFixture {
            tenant,
            issue,
            run: RunId::from_uuid(run),
        }
    }

    async fn events(&self, kind: &str) -> Vec<serde_json::Value> {
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
            .bind(kind)
            .fetch_all(&self.owner)
            .await
            .unwrap()
    }

    async fn dump(&self) -> String {
        sqlx::query_scalar(
            "SELECT coalesce((SELECT string_agg(row_to_json(c)::text, '') FROM credentials_issued c), '')
                 || coalesce((SELECT string_agg(row_to_json(e)::text, '') FROM events e), '')",
        )
        .fetch_one(&self.owner)
        .await
        .unwrap()
    }
}

fn denied(result: Result<ak_broker::IssuedCredential, BrokerError>) -> String {
    match result {
        Err(BrokerError::Denied { reason }) => reason,
        other => panic!("se esperaba Denied: {other:?}"),
    }
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

/// Con lease vivo, issue en `verifying` y `workspace_repo` fijado: emite, vence en ≤ 10 min
/// aunque el catálogo diga 1 h (y respeta un TTL menor del catálogo), y el evento marca
/// `publish = true` y nombra el repo sin filtrar el secreto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_issued_with_live_lease_and_capped_at_ten_minutes(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    let cred = broker
        .issue_for_publish(fx.run, "limceron-push")
        .await
        .unwrap();
    let token = cred.secret().expose().clone();
    assert_eq!(cred.name(), "limceron-push");
    assert_eq!(cred.env_var(), "GH_TOKEN");
    assert!(
        !format!("{cred:?}").contains(&token),
        "Debug no debe filtrar el secreto"
    );

    let (issued_at, expires_at, publish, verification, merge_request_id): (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        bool,
        bool,
        Option<Uuid>,
    ) = sqlx::query_as(
        "SELECT issued_at, expires_at, publish, verification, merge_request_id
         FROM credentials_issued WHERE id = $1",
    )
    .bind(cred.id())
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert!(publish);
    assert!(!verification);
    assert!(merge_request_id.is_none());
    assert!(
        expires_at <= issued_at + chrono::Duration::minutes(10),
        "debe vencer en <= 10 min aunque el catálogo tenga 3600 s"
    );
    assert!(expires_at > issued_at + chrono::Duration::minutes(9));

    // Un TTL más corto en el catálogo (120 s) se respeta.
    let broker_short = Broker::new(env.app.clone(), env.engine.clone(), "dev")
        .with_publish_credentials([("limceron-lang/limceron", "limceron-push-short")])
        .with_provider(fake.clone());
    let short = broker_short
        .issue_for_publish(fx.run, "limceron-push-short")
        .await
        .unwrap();
    let (short_issued, short_expires): (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as("SELECT issued_at, expires_at FROM credentials_issued WHERE id = $1")
        .bind(short.id())
        .fetch_one(&env.owner)
        .await
        .unwrap();
    assert!(short_expires <= short_issued + chrono::Duration::seconds(120));

    let issued_events = env.events("credential.issued").await;
    assert_eq!(issued_events.len(), 2);
    assert_eq!(issued_events[0]["publish"], serde_json::json!(true));
    assert_eq!(
        issued_events[0]["repo"],
        serde_json::json!("limceron-lang/limceron")
    );
    assert_eq!(
        issued_events[0]["credential_id"],
        serde_json::json!(cred.id())
    );

    let dump = env.dump().await;
    assert!(
        !dump.contains(&token),
        "el secreto no debe quedar en la base"
    );
    assert!(
        !dump.contains(short.secret().expose()),
        "el secreto corto no debe quedar en la base"
    );
}

/// Sin lease, con lease vencido, con el issue en otro estado, con la corrida aún activa o sin
/// `workspace_repo` → denegada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_requires_live_verification_and_workspace_repo(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());

    // 1. Sin lease de verificación.
    let no_lease = env
        .verifying_run("dev", Some("limceron-lang/limceron"), None)
        .await;
    assert_eq!(
        denied(
            broker
                .issue_for_publish(no_lease.run, "limceron-push")
                .await
        ),
        "issue_rejected"
    );

    // 2. Con lease vencido.
    let expired = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(-60))
        .await;
    assert_eq!(
        denied(broker.issue_for_publish(expired.run, "limceron-push").await),
        "issue_rejected"
    );

    // 3. Issue en otro estado (`done` aunque el lease exista).
    let wrong_state = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;
    sqlx::query(
        "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict)
         VALUES ($1, $2, $3, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(wrong_state.tenant)
    .bind(wrong_state.run.as_uuid())
    .bind(wrong_state.issue)
    .execute(&env.owner)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'done'::issue_state WHERE id = $1")
        .bind(wrong_state.issue)
        .execute(&env.owner)
        .await
        .unwrap();
    assert_eq!(
        denied(
            broker
                .issue_for_publish(wrong_state.run, "limceron-push")
                .await
        ),
        "issue_rejected"
    );

    // 4. Corrida sin `workspace_repo` (H7: denegada antes de consultar catálogo/Cedar/SQL).
    let no_repo = env.verifying_run("dev", None, Some(600)).await;
    assert_eq!(
        denied(broker.issue_for_publish(no_repo.run, "limceron-push").await),
        "run_without_workspace_repo"
    );

    // 5. Corrida todavía activa (`ended_at IS NULL`) con `workspace_repo`: ni el broker ni un
    //    INSERT directo con `publish = true` la aceptan.
    let tenant = Uuid::new_v4();
    let issue: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
         VALUES ($1, 'active', 'R1', 'dev', gen_random_uuid()) RETURNING id",
    )
    .bind(tenant)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue)
            .bind(state)
            .execute(&env.owner)
            .await
            .unwrap();
    }
    let job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
         VALUES ($1, $2, 'dev', 3) RETURNING id",
    )
    .bind(tenant)
    .bind(issue)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let active_run = RunId::from_uuid(
        sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
                issue_state_at_start, started_at)
             VALUES ($1, $2, $3, 'dev', 'w', 'queued', now())
             RETURNING id",
        )
        .bind(tenant)
        .bind(job)
        .bind(issue)
        .fetch_one(&env.owner)
        .await
        .unwrap(),
    );
    sqlx::query("UPDATE runs SET workspace_repo = 'limceron-lang/limceron' WHERE id = $1")
        .bind(active_run.as_uuid())
        .execute(&env.owner)
        .await
        .unwrap();
    assert_eq!(
        denied(broker.issue_for_publish(active_run, "limceron-push").await),
        "issue_rejected"
    );

    assert!(fake.minted.lock().unwrap().is_empty());
    let denied_events = env.events("broker.denied").await;
    assert_eq!(denied_events.len(), 5);
    assert!(
        denied_events
            .iter()
            .all(|e| e["publish"] == serde_json::json!(true)),
        "{denied_events:?}"
    );
}

/// R3 nunca se emite por publicación: la niega el PDP, la niega `issue_publish_credential` y la
/// rechaza `credentials_issued_guard` incluso forzando un INSERT directo como dueño.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_never_allows_r3_in_pdp_or_guard(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = Broker::new(env.app.clone(), env.engine.clone(), "dev")
        .with_publish_credentials([("limceron-lang/limceron", "limceron-push-r3")])
        .with_provider(fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    // 1. Por el broker (PDP sin aprobación → `approval_required`).
    assert_eq!(
        denied(broker.issue_for_publish(fx.run, "limceron-push-r3").await),
        "approval_required"
    );
    assert!(fake.minted.lock().unwrap().is_empty());

    // 2. Llamando directo a `issue_publish_credential` como la app → guarda rechaza con 42501.
    let err = sqlx::query(
        "SELECT * FROM issue_publish_credential($1, 'limceron-push-r3', $2, ARRAY['p']::text[])",
    )
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // 3. Forzando INSERT directo como dueño en `credentials_issued` con `publish = true` y
    //    `risk = 3` → la guarda lo rechaza con 42501.
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, approval_id, name, kind, provider,
            scope, risk, policy_digest, policies, expires_at, publish)
         VALUES ($1, $2, gen_random_uuid(), 'limceron-push-r3', 'github_installation_token',
            'static', '{}'::jsonb, 3, $3, ARRAY['p']::text[], now() + interval '5 minutes', true)",
    )
    .bind(fx.tenant)
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.owner)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

/// Si Cedar no concede la credencial al rol (`sre` no tiene `limceron-push`), el broker niega
/// con `credential_not_granted` y deja el evento de auditoría con `publish = true` y `repo`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_denied_when_cedar_does_not_grant_role(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("sre", Some("limceron-lang/limceron"), Some(600))
        .await;

    assert_eq!(
        denied(broker.issue_for_publish(fx.run, "limceron-push").await),
        "credential_not_granted"
    );
    assert!(fake.minted.lock().unwrap().is_empty());

    let denied_events = env.events("broker.denied").await;
    assert_eq!(denied_events.len(), 1);
    assert_eq!(
        denied_events[0]["reason"],
        serde_json::json!("credential_not_granted")
    );
    assert_eq!(denied_events[0]["publish"], serde_json::json!(true));
    assert_eq!(
        denied_events[0]["repo"],
        serde_json::json!("limceron-lang/limceron")
    );
}

/// Parada de emergencia (ADR-0075 §4): con el tenant parado, `issue_publish_credential` levanta
/// SQLSTATE `55000` y el broker devuelve `Denied { reason: "platform_halted" }`; al reanudar,
/// vuelve a emitir.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_denied_when_platform_halted(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    {
        let mut op = env.owner.acquire().await.unwrap();
        let out = ak_store::platform_halts::halt(
            &mut op,
            TenantId::from_uuid(fx.tenant),
            &HumanId::new("ana"),
            "emergencia",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }

    // SQLSTATE exacto 55000 desde la función SQL.
    let err = sqlx::query(
        "SELECT * FROM issue_publish_credential($1, 'limceron-push', $2, ARRAY['p']::text[])",
    )
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("55000"), "{err}");

    // Mapeo en el broker.
    assert_eq!(
        denied(broker.issue_for_publish(fx.run, "limceron-push").await),
        "platform_halted"
    );
    assert!(fake.minted.lock().unwrap().is_empty());

    // Al reanudar, vuelve a emitir.
    {
        let mut op = env.owner.acquire().await.unwrap();
        let out = ak_store::platform_halts::resume(
            &mut op,
            TenantId::from_uuid(fx.tenant),
            &HumanId::new("ana"),
            None,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }
    let cred = broker
        .issue_for_publish(fx.run, "limceron-push")
        .await
        .unwrap();
    broker.revoke_publish(&cred).await.unwrap();
}

/// Tope de emisiones por verificación: la constante SQL coincide con `MAX_ISSUES_PER_PUBLISH`,
/// el broker niega la siguiente con `publish_cap_exceeded` y el tope es independiente del de
/// verificación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_cap_matches_sql_and_enforces_limit(pool: PgPool) {
    let env = setup(pool).await;
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('issue_publish_credential(uuid, text, text, text[])'::regprocedure)",
    )
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert!(
        def.contains(&format!(
            "c_max_issues CONSTANT bigint := {};",
            MAX_ISSUES_PER_PUBLISH
        )),
        "{def}"
    );

    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    for _ in 0..MAX_ISSUES_PER_PUBLISH {
        let cred = broker
            .issue_for_publish(fx.run, "limceron-push")
            .await
            .unwrap();
        broker.revoke_publish(&cred).await.unwrap();
    }
    assert_eq!(
        denied(broker.issue_for_publish(fx.run, "limceron-push").await),
        "publish_cap_exceeded"
    );

    // El tope de publicación no consume el cupo del verificador.
    let vcred = broker
        .issue_for_verification(fx.run, "github-dev")
        .await
        .unwrap();
    broker.revoke_verifier(&vcred).await.unwrap();
}

/// `revoke_publish` registra `publish_done` y revoca en el proveedor; si queda alguna credencial
/// de publicación vigente al borrarse el lease de verificación, el trigger la revoca en la misma
/// transacción con `verification_done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_revokes_on_revoke_publish_and_verification_close(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    let explicit = broker
        .issue_for_publish(fx.run, "limceron-push")
        .await
        .unwrap();
    broker.revoke_publish(&explicit).await.unwrap();

    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE id = $1")
            .bind(explicit.id())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("publish_done"));
    assert!(fake.revoked.lock().unwrap().contains(&explicit.id()));

    // Segunda emisión dejada vigente al cerrarse la verificación (borrado del lease).
    let dangling = broker
        .issue_for_publish(fx.run, "limceron-push")
        .await
        .unwrap();
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(fx.run.as_uuid())
        .execute(&env.owner)
        .await
        .unwrap();

    let (revoked_at, reason): (Option<chrono::DateTime<chrono::Utc>>, Option<String>) =
        sqlx::query_as("SELECT revoked_at, revoke_reason FROM credentials_issued WHERE id = $1")
            .bind(dangling.id())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(revoked_at.is_some());
    assert_eq!(reason.as_deref(), Some("verification_done"));

    let revoked_events = env.events("credential.revoked").await;
    assert_eq!(revoked_events.len(), 2);
    assert_eq!(
        revoked_events[0]["reason"],
        serde_json::json!("publish_done")
    );
    assert_eq!(
        revoked_events[1]["reason"],
        serde_json::json!("verification_done")
    );
}

/// La app no puede insertar filas a mano ni marcar una fila existente como de publicación; la
/// guarda y el CHECK de exclusión mutua impiden cruzar ramas (publicación ↔ verificación ↔ merge).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_blocks_app_direct_writes_and_cross_branch_bypass(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;

    // 1. La app no puede insertar directo en `credentials_issued` con `publish = true`.
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '5 minutes', true)",
    )
    .bind(fx.tenant)
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // 2. Emitimos una de verificación normal y comprobamos que ni la app ni el dueño pueden
    //    marcarla como `publish = true`.
    let vcred = broker
        .issue_for_verification(fx.run, "github-dev")
        .await
        .unwrap();
    let err = sqlx::query("UPDATE credentials_issued SET publish = true WHERE id = $1")
        .bind(vcred.id())
        .execute(&env.app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let err = sqlx::query("UPDATE credentials_issued SET publish = true WHERE id = $1")
        .bind(vcred.id())
        .execute(&env.owner)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{err}");

    // 3. Ni el dueño puede insertar `publish = true` con vida > 10 min (la rama de verificación
    //    admite 60 min, la de publicación no).
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '30 minutes', true)",
    )
    .bind(fx.tenant)
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.owner)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // 4. Exclusión mutua: `publish = true` y `verification = true` juntos → 23514.
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, verification, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '5 minutes', true, true)",
    )
    .bind(fx.tenant)
    .bind(fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.owner)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // 5. Una fila de verificación no sirve para saltear la exigencia de `workspace_repo` de
    //    publicación, ni una de publicación sirve para saltear la rama de merge.
    let no_repo = env.verifying_run("dev", None, Some(600)).await;
    let vcred_no_repo = broker
        .issue_for_verification(no_repo.run, "github-dev")
        .await
        .unwrap();
    let is_publish: bool =
        sqlx::query_scalar("SELECT publish FROM credentials_issued WHERE id = $1")
            .bind(vcred_no_repo.id())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(!is_publish);
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '5 minutes', true)",
    )
    .bind(no_repo.tenant)
    .bind(no_repo.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.owner)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // 6. En un issue en `merging` con pedido de merge vivo: `publish = true` (con o sin
    //    `merge_request_id`) se rechaza.
    let merge_fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), None)
        .await;
    sqlx::query(
        "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict)
         VALUES ($1, $2, $3, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.run.as_uuid())
    .bind(merge_fx.issue)
    .execute(&env.owner)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'merging'::issue_state WHERE id = $1")
        .bind(merge_fx.issue)
        .execute(&env.owner)
        .await
        .unwrap();
    let mr_id: Uuid = sqlx::query_scalar(
        "INSERT INTO merge_requests (tenant_id, issue_id, run_id, repo, head_sha, state)
         VALUES ($1, $2, $3, 'limceron-lang/limceron', repeat('a', 40), 'pending')
         RETURNING id",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.issue)
    .bind(merge_fx.run.as_uuid())
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, merge_request_id, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '5 minutes', $4, true)",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.run.as_uuid())
    .bind(env.engine.digest())
    .bind(mr_id)
    .execute(&env.owner)
    .await
    .unwrap_err();
    // El trigger BEFORE INSERT corre antes del CHECK y rechaza porque no hay verificación viva.
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let err = sqlx::query(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at, publish)
         VALUES ($1, $2, 'limceron-push', 'github_installation_token', 'static', '{}'::jsonb, 1,
            $3, ARRAY['p']::text[], now() + interval '5 minutes', true)",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.run.as_uuid())
    .bind(env.engine.digest())
    .execute(&env.owner)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
}

/// Defensa en el broker (`with_publish_credentials`): una credencial reservada para publicación no
/// se puede emitir por el camino normal de una corrida (`Broker::issue`) aunque Cedar se la conceda
/// al rol, mientras `Broker::issue_for_publish` la emite normalmente durante la verificación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_only_credential_denied_on_normal_run_issue(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());

    // Corrida activa del rol `dev` (al que Cedar sí le concede `limceron-push`).
    let tenant = Uuid::new_v4();
    let issue: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
         VALUES ($1, 'active', 'R1', 'dev', gen_random_uuid()) RETURNING id",
    )
    .bind(tenant)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
         VALUES ($1, $2, 'dev', 3) RETURNING id",
    )
    .bind(tenant)
    .bind(issue)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let active_run = RunId::from_uuid(
        sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
                issue_state_at_start, started_at)
             VALUES ($1, $2, $3, 'dev', 'w', 'open', now()) RETURNING id",
        )
        .bind(tenant)
        .bind(job)
        .bind(issue)
        .fetch_one(&env.owner)
        .await
        .unwrap(),
    );

    let req = IssueRequest {
        run_id: active_run,
        name: "limceron-push",
        run_max: Duration::from_secs(600),
        approval: None,
    };
    assert_eq!(
        denied(broker.issue(&req).await),
        "publish_credential_not_for_run"
    );
    assert!(fake.minted.lock().unwrap().is_empty());

    // Por `issue_for_publish` durante la verificación sí se emite.
    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;
    let cred = broker
        .issue_for_publish(fx.run, "limceron-push")
        .await
        .unwrap();
    broker.revoke_publish(&cred).await.unwrap();
}

/// T-16b (ADR-0074 §5.3): `issue_for_publish` ata la credencial al `runs.workspace_repo` de la
/// corrida según el mapa del registro. Rechaza y audita (`broker.denied`) cuando:
/// 1. El repo de la corrida no declara `publish_credential` (`repo_without_publish_credential`).
/// 2. Se pide la credencial de otro repo (`publish_credential_mismatch`).
/// 3. Se pide una credencial normal del rol aunque Cedar la conceda (`publish_credential_mismatch`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_bound_to_run_workspace_repo(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = Broker::new(env.app.clone(), env.engine.clone(), "dev")
        .with_publish_credentials([
            ("limceron-lang/limceron", "limceron-push"),
            ("acme/other", "other-push"),
        ])
        .with_provider(fake.clone());

    // 1. Repo sin credencial de publicación declarada en el registro.
    let no_pub = env
        .verifying_run("dev", Some("acme/readonly"), Some(600))
        .await;
    assert_eq!(
        denied(broker.issue_for_publish(no_pub.run, "limceron-push").await),
        "repo_without_publish_credential"
    );

    // 2. Nombre de la credencial de otro repo (`other-push` pedido para `limceron-lang/limceron`).
    let limceron = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;
    assert_eq!(
        denied(broker.issue_for_publish(limceron.run, "other-push").await),
        "publish_credential_mismatch"
    );

    // 3. Nombre de una credencial normal del rol (`github-dev`, que Cedar sí concede a `dev`).
    assert_eq!(
        denied(broker.issue_for_publish(limceron.run, "github-dev").await),
        "publish_credential_mismatch"
    );

    assert!(fake.minted.lock().unwrap().is_empty());

    let denied_events = env.events("broker.denied").await;
    assert_eq!(denied_events.len(), 3);
    assert_eq!(
        denied_events[0]["reason"],
        serde_json::json!("repo_without_publish_credential")
    );
    assert_eq!(denied_events[0]["publish"], serde_json::json!(true));
    assert_eq!(denied_events[0]["repo"], serde_json::json!("acme/readonly"));
    assert_eq!(
        denied_events[1]["reason"],
        serde_json::json!("publish_credential_mismatch")
    );
    assert_eq!(
        denied_events[1]["repo"],
        serde_json::json!("limceron-lang/limceron")
    );
    assert_eq!(
        denied_events[2]["reason"],
        serde_json::json!("publish_credential_mismatch")
    );
    assert_eq!(denied_events[2]["name"], serde_json::json!("github-dev"));

    // 4. La credencial propia de `acme/other` sí se emite para una corrida de `acme/other`.
    let other = env
        .verifying_run("dev", Some("acme/other"), Some(600))
        .await;
    let cred = broker
        .issue_for_publish(other.run, "other-push")
        .await
        .unwrap();
    assert_eq!(cred.name(), "other-push");
    broker.revoke_publish(&cred).await.unwrap();
}

/// H7 (ADR-0074 §5.3): una credencial reservada para publicación se deniega con
/// `publish_credential_not_for_run` también por los caminos de verificación y de merge (incluso
/// con la plataforma parada), y `issue_for_publish` deniega antes que nada una corrida sin
/// `workspace_repo` (`run_without_workspace_repo`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_denied_on_verification_merge_and_null_repo(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(FakeProvider::default());
    let broker = env.broker("dev", fake.clone());

    let fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), Some(600))
        .await;
    // 1. Verificación con el nombre reservado → denegada.
    assert_eq!(
        denied(broker.issue_for_verification(fx.run, "limceron-push").await),
        "publish_credential_not_for_run"
    );

    // 2. Merge con el nombre reservado → denegada (con pedido de merge vivo).
    let merge_fx = env
        .verifying_run("dev", Some("limceron-lang/limceron"), None)
        .await;
    sqlx::query(
        "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict)
         VALUES ($1, $2, $3, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.run.as_uuid())
    .bind(merge_fx.issue)
    .execute(&env.owner)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'merging'::issue_state WHERE id = $1")
        .bind(merge_fx.issue)
        .execute(&env.owner)
        .await
        .unwrap();
    let mr_id: Uuid = sqlx::query_scalar(
        "INSERT INTO merge_requests (tenant_id, issue_id, run_id, repo, head_sha, state)
         VALUES ($1, $2, $3, 'limceron-lang/limceron', repeat('a', 40), 'pending')
         RETURNING id",
    )
    .bind(merge_fx.tenant)
    .bind(merge_fx.issue)
    .bind(merge_fx.run.as_uuid())
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(
        denied(
            broker
                .issue_for_merge(mr_id, merge_fx.run, "limceron-push")
                .await
        ),
        "publish_credential_not_for_run"
    );

    // 3. Con la plataforma parada, verificación y merge siguen denegando el nombre reservado.
    for tenant in [fx.tenant, merge_fx.tenant] {
        let mut op = env.owner.acquire().await.unwrap();
        let out = ak_store::platform_halts::halt(
            &mut op,
            TenantId::from_uuid(tenant),
            &HumanId::new("ana"),
            "parada H7",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }
    assert_eq!(
        denied(broker.issue_for_verification(fx.run, "limceron-push").await),
        "publish_credential_not_for_run"
    );
    assert_eq!(
        denied(
            broker
                .issue_for_merge(mr_id, merge_fx.run, "limceron-push")
                .await
        ),
        "publish_credential_not_for_run"
    );

    // 4. Publicación con `workspace_repo` nulo → denegada antes de consultar nada más.
    let no_repo = env.verifying_run("dev", None, Some(600)).await;
    assert_eq!(
        denied(broker.issue_for_publish(no_repo.run, "limceron-push").await),
        "run_without_workspace_repo"
    );

    assert!(fake.minted.lock().unwrap().is_empty());
    let denied_events = env.events("broker.denied").await;
    assert_eq!(denied_events.len(), 5);
}
