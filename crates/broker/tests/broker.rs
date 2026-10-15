#![forbid(unsafe_code)]
//! E6-S4: broker de credenciales contra Postgres, con el catálogo y las políticas reales del
//! repo y un proveedor falso (sin servicios externos).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_broker::{
    Broker, BrokerError, Catalog, CredentialProvider, Grant, ProviderError, ProviderFuture, Secret,
    StaticProvider,
};
use ak_domain::RunId;
use ak_policy::PolicyEngine;
use ak_store::PgPool;
use uuid::Uuid;

fn policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

/// Proveedor falso: secreto único por grant, registra emisiones y revocaciones, y simula el
/// servicio (GitHub) aplicando el scope del grant.
#[derive(Default)]
struct Fake {
    fail: bool,
    minted: Mutex<Vec<(Grant, String)>>,
    revoked: Mutex<Vec<Uuid>>,
}

impl Fake {
    /// Respuesta del servicio a una escritura en `repo` con `token`.
    fn github_write(&self, token: &str, repo: &str) -> u16 {
        let minted = self.minted.lock().unwrap();
        let Some((grant, _)) = minted.iter().find(|(_, t)| t == token) else {
            return 401;
        };
        if self.revoked.lock().unwrap().contains(&grant.id()) {
            return 401;
        }
        let allowed = grant.scope()["repositories"]
            .as_array()
            .is_some_and(|r| r.iter().any(|v| v == repo));
        if allowed { 200 } else { 403 }
    }
}

impl CredentialProvider for Fake {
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
            let token = format!("ghs_fake_{}", Uuid::new_v4().simple());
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
    owner: PgPool,
    app: PgPool,
    engine: Arc<PolicyEngine>,
}

async fn setup(pool: PgPool) -> Env {
    let engine = Arc::new(PolicyEngine::load_dir(&policies_dir()).unwrap());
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
    Env {
        owner: pool,
        app,
        engine,
    }
}

impl Env {
    fn broker(&self, env: &str, provider: Arc<dyn CredentialProvider>) -> Broker {
        let catalog = Catalog::load_dir(&policies_dir()).unwrap();
        Broker::new(self.app.clone(), self.engine.clone(), catalog, env).with_provider(provider)
    }

    async fn run(&self, role: &str, started_ago_secs: i64) -> RunId {
        let tenant = Uuid::new_v4();
        let issue: Uuid = sqlx::query_scalar(
            "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
             VALUES ($1, 'x', 'R1', $2, gen_random_uuid()) RETURNING id",
        )
        .bind(tenant)
        .bind(role)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        let job: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts) VALUES ($1, $2, $3, 3)
             RETURNING id",
        )
        .bind(tenant)
        .bind(issue)
        .bind(role)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        let run: Uuid = sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
                started_at)
             VALUES ($1, $2, $3, $4, 'w', 'open', now() - make_interval(secs => $5))
             RETURNING id",
        )
        .bind(tenant)
        .bind(job)
        .bind(issue)
        .bind(role)
        .bind(started_ago_secs as f64)
        .fetch_one(&self.owner)
        .await
        .unwrap();
        RunId::from_uuid(run)
    }

    async fn end_run(&self, run: RunId) {
        sqlx::query(
            "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now()
             WHERE id = $1",
        )
        .bind(run.as_uuid())
        .execute(&self.owner)
        .await
        .unwrap();
    }

    async fn events(&self, kind: &str) -> Vec<serde_json::Value> {
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
            .bind(kind)
            .fetch_all(&self.owner)
            .await
            .unwrap()
    }

    /// Todo el contenido de `credentials_issued` y de `events` como texto.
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

fn request(run: RunId, name: &str, run_max_secs: u64) -> ak_broker::IssueRequest<'_> {
    ak_broker::IssueRequest {
        run_id: run,
        name,
        run_max: Duration::from_secs(run_max_secs),
        approval_id: None,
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

/// Criterios 1 y 4: el token solo sirve para el repo de su scope, y ni la tabla ni el log
/// contienen el secreto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issued_token_is_scoped_and_never_stored(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("dev", fake.clone());
    let run = env.run("dev", 0).await;

    let cred = broker
        .issue(&request(run, "github-dev", 3600))
        .await
        .unwrap();
    assert_eq!(cred.env_var(), "GH_TOKEN");
    assert_eq!(
        format!("{cred:?}").matches("ghs_fake").count(),
        0,
        "Debug filtra"
    );
    let token = cred.secret().expose().clone();

    assert_eq!(fake.github_write(&token, "acme/api"), 200);
    assert_eq!(fake.github_write(&token, "acme/otro"), 403);

    let dump = env.dump().await;
    assert!(dump.contains("credential.issued") && dump.contains("acme/api"));
    assert!(!dump.contains(&token), "el secreto quedó en la base");

    let issued = env.events("credential.issued").await;
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0]["run_id"], serde_json::json!(run.as_uuid()));
    assert_eq!(issued[0]["credential_id"], serde_json::json!(cred.id()));
}

/// Criterio 2: con una corrida de 30 minutos máximos, la credencial vence a más tardar ahí,
/// aunque el catálogo permita una hora.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn expiry_never_outlives_the_run(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("dev", fake.clone());

    let run = env.run("sre", 0).await;
    let cred = broker
        .issue(&request(run, "aws-readonly", 30 * 60))
        .await
        .unwrap();
    let started: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT started_at FROM runs WHERE id = $1")
            .bind(run.as_uuid())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(cred.expires_at() <= started + chrono::Duration::minutes(30));
    assert_eq!(
        fake.minted.lock().unwrap()[0].0.expires_at(),
        cred.expires_at()
    );

    // Corrida que empezó hace 20 minutos con 30 de máximo: vence en ≤ 10.
    let run = env.run("dev", 20 * 60).await;
    let cred = broker
        .issue(&request(run, "github-dev", 30 * 60))
        .await
        .unwrap();
    assert!(cred.expires_at() <= chrono::Utc::now() + chrono::Duration::minutes(10));

    // Corrida que ya superó su vida máxima: no hay credencial.
    let run = env.run("dev", 40 * 60).await;
    assert_eq!(
        denied(broker.issue(&request(run, "github-dev", 30 * 60)).await),
        "issue_rejected"
    );
}

/// Criterio 3: R3 sin aprobación se rechaza con `broker.denied`; con un `approval_id` que la
/// base no reconoce (E6-S3 no existe), también. El proveedor nunca se llama.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn r3_without_valid_approval_is_denied_and_audited(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("prod", fake.clone());
    let run = env.run("security", 0).await;

    assert_eq!(
        denied(broker.issue(&request(run, "vault-admin", 3600)).await),
        "approval_required"
    );
    let mut req = request(run, "vault-admin", 3600);
    req.approval_id = Some(Uuid::new_v4());
    assert_eq!(denied(broker.issue(&req).await), "approval_invalid");

    let denials = env.events("broker.denied").await;
    assert_eq!(denials.len(), 2);
    assert_eq!(denials[0]["reason"], "approval_required");
    assert_eq!(denials[0]["name"], "vault-admin");
    assert_eq!(denials[1]["reason"], "approval_invalid");
    assert!(fake.minted.lock().unwrap().is_empty());
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials_issued")
        .fetch_one(&env.owner)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

/// El PDP decide qué rol recibe qué: el pedido no elige alcance ni rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn policy_and_catalog_bound_the_request(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("dev", fake.clone());
    let run = env.run("reviewer", 0).await;

    assert_eq!(
        denied(broker.issue(&request(run, "github-dev", 3600)).await),
        "credential_not_granted"
    );
    assert_eq!(
        denied(broker.issue(&request(run, "github-prod-admin", 3600)).await),
        "unknown_credential"
    );
    assert_eq!(
        denied(
            broker
                .issue(&request(
                    RunId::from_uuid(Uuid::new_v4()),
                    "github-dev",
                    3600
                ))
                .await
        ),
        "unknown_run"
    );
    assert_eq!(env.events("broker.denied").await.len(), 2);
    assert!(fake.minted.lock().unwrap().is_empty());

    // El estático no se acepta en prod.
    let static_broker = env.broker("prod", Arc::new(StaticProvider::default()));
    let run = env.run("dev", 0).await;
    assert_eq!(
        denied(static_broker.issue(&request(run, "github-dev", 3600)).await),
        "provider_not_allowed_in_prod"
    );
}

/// Al terminar la corrida la base revoca los registros y el broker revoca en el proveedor;
/// después no se emite nada más para esa corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_end_revokes_and_blocks_new_credentials(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("dev", fake.clone());
    let run = env.run("sre", 0).await;
    let a = broker
        .issue(&request(run, "github-dev", 3600))
        .await
        .unwrap();
    let b = broker
        .issue(&request(run, "aws-readonly", 3600))
        .await
        .unwrap();

    env.end_run(run).await;
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials_issued WHERE run_id = $1 AND revoked_at IS NULL",
    )
    .bind(run.as_uuid())
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(active, 0);
    let revoked = env.events("credential.revoked").await;
    assert_eq!(revoked.len(), 2);
    assert!(revoked.iter().all(|e| e["reason"] == "run_ended"));

    assert_eq!(broker.revoke_run(run).await.unwrap(), 2);
    let ids = fake.revoked.lock().unwrap().clone();
    assert!(ids.contains(&a.id()) && ids.contains(&b.id()));
    assert_eq!(fake.github_write(a.secret().expose(), "acme/api"), 401);

    assert_eq!(
        denied(broker.issue(&request(run, "github-dev", 3600)).await),
        "run_not_active"
    );

    // Si el proveedor falla, el registro queda revocado con `provider_error`.
    let failing = Arc::new(Fake {
        fail: true,
        ..Fake::default()
    });
    let run = env.run("dev", 0).await;
    let err = env
        .broker("dev", failing)
        .issue(&request(run, "github-dev", 3600))
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Provider(_)), "{err:?}");
    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(run.as_uuid())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("provider_error"));
}

/// Grants mínimos y guardas (L-067, L-077): la app solo lee y emite por la función; ni la app
/// ni el dueño fabrican, alargan ni borran registros.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_issue_outside_the_flow(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("dev", fake);
    let run = env.run("dev", 0).await;
    let cred = broker
        .issue(&request(run, "github-dev", 3600))
        .await
        .unwrap();
    let digest = env.engine.digest().to_owned();
    let id = cred.id().to_string();

    let insert = format!(
        "INSERT INTO credentials_issued (tenant_id, run_id, name, kind, provider, scope, risk,
            policy_digest, policies, expires_at)
         SELECT tenant_id, id, 'x', 'k', 'static', '{{}}', 1, '{digest}', '{{p}}',
            now() + interval '5 minutes' FROM runs WHERE id = '{}'",
        run.as_uuid()
    );
    for statement in [
        insert.clone(),
        format!(
            "UPDATE credentials_issued SET expires_at = now() + interval '50 minutes' WHERE id = '{id}'"
        ),
        format!(
            "UPDATE credentials_issued SET revoked_at = now(), revoke_reason = 'manual' WHERE id = '{id}'"
        ),
        format!("DELETE FROM credentials_issued WHERE id = '{id}'"),
        "TRUNCATE credentials_issued".to_owned(),
        "SELECT append_event(gen_random_uuid(), gen_random_uuid(), 'internal', 'credential.issued',
            'x', gen_random_uuid(), now(), '{}', '{}', 'r')"
            .to_owned(),
        "SELECT append_event(gen_random_uuid(), gen_random_uuid(), 'internal', 'issue.created',
            'broker.denied:x', gen_random_uuid(), now(), '{}', '{}', 'r')"
            .to_owned(),
        "SELECT credential_approval_is_valid(gen_random_uuid(), gen_random_uuid())".to_owned(),
        format!(
            "SELECT broker_event('{}', 'credential.issued', '{{}}')",
            run.as_uuid()
        ),
    ] {
        let err = sqlx::query(&statement).execute(&env.app).await.unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }

    // Por la función: digest no cargado, R3 sin aprobación válida → 42501.
    let issue = |digest: &str, risk: i16, approval: Option<Uuid>| {
        sqlx::query(
            "SELECT * FROM issue_credential($1, 'x', 'k', 'static', '{}', $2, $3, '{p}', 600, 3600, $4)",
        )
        .bind(run.as_uuid())
        .bind(risk)
        .bind(digest.to_owned())
        .bind(approval)
    };
    for (d, risk, approval) in [
        ("b".repeat(64), 1, None),
        (digest.clone(), 3, None),
        (digest.clone(), 3, Some(Uuid::new_v4())),
    ] {
        let err = issue(&d, risk, approval)
            .execute(&env.app)
            .await
            .unwrap_err();
        assert!(
            matches!(sqlstate(&err).as_deref(), Some("42501" | "23514")),
            "{risk}: {err}"
        );
    }
    // TTL desmesurado: la base lo acota a 60 minutos.
    let ok: bool = sqlx::query_scalar(
        "SELECT out_expires_at <= now() + interval '60 minutes'
         FROM issue_credential($1, 'x', 'k', 'static', '{}', 1::smallint, $2, '{p}', 2000000000, 2000000000, NULL)",
    )
    .bind(run.as_uuid())
    .bind(&digest)
    .fetch_one(&env.app)
    .await
    .unwrap();
    assert!(ok);

    // El dueño tampoco: nada de R3 sin aprobación, de alargar ni de borrar.
    let r3 = insert
        .replace(", 1, '", ", 3, '")
        .replace("(tenant_id, run_id,", "(approval_id, tenant_id, run_id,")
        .replace("SELECT tenant_id,", "SELECT gen_random_uuid(), tenant_id,");
    for statement in [
        r3,
        format!(
            "UPDATE credentials_issued SET expires_at = now() + interval '50 minutes' WHERE id = '{id}'"
        ),
        format!("DELETE FROM credentials_issued WHERE id = '{id}'"),
        "TRUNCATE credentials_issued".to_owned(),
    ] {
        let err = sqlx::query(&statement)
            .execute(&env.owner)
            .await
            .unwrap_err();
        assert!(
            matches!(sqlstate(&err).as_deref(), Some("42501" | "23001" | "23514")),
            "{statement}: {err}"
        );
    }
}
