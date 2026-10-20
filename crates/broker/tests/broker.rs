#![forbid(unsafe_code)]
//! E6-S4: broker de credenciales contra Postgres, con el catálogo y las políticas reales del
//! repo y un proveedor falso (sin servicios externos). El catálogo lo carga en la base el rol
//! administrativo, como `akctl credentials sync`; la app solo lo lee.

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
use ak_store::credentials;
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
    admin: PgPool,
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
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let catalog = Catalog::load_dir(&policies_dir()).unwrap();
    let mut conn = admin.acquire().await.unwrap();
    for spec in catalog.specs() {
        assert!(
            credentials::catalog_set(&mut conn, &spec.to_entry(), "ana")
                .await
                .unwrap()
        );
    }
    drop(conn);
    Env {
        owner: pool,
        app,
        admin,
        engine,
    }
}

impl Env {
    fn broker(&self, env: &str, provider: Arc<dyn CredentialProvider>) -> Broker {
        Broker::new(self.app.clone(), self.engine.clone(), env).with_provider(provider)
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
    // Contra el reloj de la base, no el del host: el Postgres de Docker puede ir unos ms
    // adelantado y el tope exacto (inicio + 30 min) quedaba "después" de `Utc::now()` + 10 (L-729).
    let started: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT started_at FROM runs WHERE id = $1")
            .bind(run.as_uuid())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert!(cred.expires_at() <= started + chrono::Duration::minutes(30));
    let db_now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&env.owner)
        .await
        .unwrap();
    assert!(cred.expires_at() <= db_now + chrono::Duration::minutes(10));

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

    // Por la función: digest no cargado, nombre fuera del catálogo y R3 (riesgo del catálogo)
    // sin aprobación válida → 42501.
    let issue = |name: &str, digest: &str, approval: Option<Uuid>| {
        sqlx::query("SELECT * FROM issue_credential($1, $2, $3, '{p}', 3600, $4)")
            .bind(run.as_uuid())
            .bind(name.to_owned())
            .bind(digest.to_owned())
            .bind(approval)
    };
    for (name, d, approval) in [
        ("github-dev", "b".repeat(64), None),
        ("github-prod-admin", digest.clone(), None),
        ("vault-admin", digest.clone(), None),
        ("vault-admin", digest.clone(), Some(Uuid::new_v4())),
    ] {
        let err = issue(name, &d, approval)
            .execute(&env.app)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{name}: {err}");
    }
    // Vida de la corrida desmesurada: la base acota al TTL del catálogo (github-dev: 3600 s).
    let ok: bool = sqlx::query_scalar(
        "SELECT out_expires_at <= now() + interval '60 minutes'
         FROM issue_credential($1, 'github-dev', $2, '{p}', 2000000000, NULL)",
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

/// QA D1: el que pide no declara riesgo ni scope. La app no escribe el catálogo; la firma vieja
/// (con kind, scope, riesgo y TTL del llamador) no existe; lo registrado es lo del catálogo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn catalog_is_human_only_and_decides_risk_and_scope(pool: PgPool) {
    let env = setup(pool).await;
    let run = env.run("dev", 0).await;
    let digest = env.engine.digest().to_owned();

    for statement in [
        "INSERT INTO credential_catalog (name, kind, provider, risk, reason, ttl_secs, env_var,
            scope, updated_by)
         VALUES ('vault-admin2', 'vault_token', 'static', 0, 'read_only', 900, 'VAULT_TOKEN',
            '{}', 'agente')",
        "UPDATE credential_catalog SET risk = 0 WHERE name = 'vault-admin'",
        "UPDATE credential_catalog SET scope = '{\"repositories\": [\"*\"]}'
         WHERE name = 'github-dev'",
        "DELETE FROM credential_catalog WHERE name = 'vault-admin'",
        "TRUNCATE credential_catalog",
        "SELECT set_credential_spec('vault-admin', 'vault_token', 'static', 0::smallint,
            'read_only', 900, 'VAULT_TOKEN', '{}', 'agente')",
        "SELECT remove_credential_spec('vault-admin', 'agente')",
        "SELECT append_event(gen_random_uuid(), gen_random_uuid(), 'internal',
            'credential.catalog_set', 'x', gen_random_uuid(), now(), '{}', '{}', 'r')",
    ] {
        let err = sqlx::query(statement).execute(&env.app).await.unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }
    // El servidor y el worker no arrancan con una URL de app que pueda escribir el catálogo.
    ak_store::verify_app_privileges(&env.app).await.unwrap();
    ak_store::verify_admin_privileges(&env.admin).await.unwrap();

    // La firma anterior, con riesgo y scope del llamador, ya no existe.
    let err = sqlx::query(
        "SELECT * FROM issue_credential($1, 'github-dev', 'github_installation_token', 'static',
            '{\"repositories\": [\"*\"]}', 0::smallint, $2, '{p}', 600, 3600, NULL)",
    )
    .bind(run.as_uuid())
    .bind(&digest)
    .execute(&env.app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42883"), "{err}");

    // Lo registrado (y lo que recibe el proveedor) es lo del catálogo.
    let fake = Arc::new(Fake::default());
    let cred = env
        .broker("dev", fake.clone())
        .issue(&request(run, "github-dev", 3600))
        .await
        .unwrap();
    let (risk, scope): (i16, serde_json::Value) =
        sqlx::query_as("SELECT risk, scope FROM credentials_issued WHERE id = $1")
            .bind(cred.id())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    let mut conn = env.app.acquire().await.unwrap();
    let entry = credentials::catalog_get(&mut conn, "github-dev")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((risk, &scope), (entry.risk, &entry.scope));
    assert_eq!(fake.minted.lock().unwrap()[0].0.scope(), &entry.scope);
    assert_eq!(fake.github_write(cred.secret().expose(), "acme/otro"), 403);

    // Un cambio humano del catálogo rige en la próxima emisión, sin reiniciar el broker, y deja
    // su evento.
    let mut admin = env.admin.acquire().await.unwrap();
    let mut stricter = entry.clone();
    stricter.risk = 3;
    stricter.reason = "secrets".to_owned();
    assert!(
        credentials::catalog_set(&mut admin, &stricter, "ana")
            .await
            .unwrap()
    );
    assert!(
        !credentials::catalog_set(&mut admin, &stricter, "ana")
            .await
            .unwrap(),
        "sin cambios no hay evento"
    );
    let err =
        sqlx::query("SELECT * FROM issue_credential($1, 'github-dev', $2, '{p}', 3600, NULL)")
            .bind(run.as_uuid())
            .bind(&digest)
            .execute(&env.app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    assert_eq!(
        denied(
            env.broker("dev", fake.clone())
                .issue(&request(run, "github-dev", 3600))
                .await
        ),
        "approval_required"
    );
    assert!(
        credentials::catalog_remove(&mut admin, "github-dev", "ana")
            .await
            .unwrap()
    );
    assert_eq!(
        denied(
            env.broker("dev", fake)
                .issue(&request(run, "github-dev", 3600))
                .await
        ),
        "unknown_credential"
    );
    let set = env.events("credential.catalog_set").await;
    assert_eq!(set.len(), 4, "tres altas del setup y un cambio");
    assert_eq!(set[3]["previous_risk"], 1);
    assert_eq!(set[3]["risk"], 3);
    assert_eq!(env.events("credential.catalog_removed").await.len(), 1);
}

/// D12-1 (E3-S2, ADR-0048): endurecer o quitar una entrada revoca en la misma transacción lo
/// vigente con ese nombre; un alta igual a la existente no revoca nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn catalog_change_or_removal_revokes_active_credentials(pool: PgPool) {
    let env = setup(pool).await;
    let broker = env.broker("dev", Arc::new(Fake::default()));
    let catalog = Catalog::load_dir(&policies_dir()).unwrap();
    let mut entry = catalog.get("github-dev").unwrap().to_entry();
    let (run_a, run_b) = (env.run("dev", 0).await, env.run("sre", 0).await);
    let a = broker
        .issue(&request(run_a, "github-dev", 3600))
        .await
        .unwrap();
    let aws = broker
        .issue(&request(run_b, "aws-readonly", 3600))
        .await
        .unwrap();
    let active = |id: Uuid| {
        let owner = env.owner.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT revoke_reason FROM credentials_issued WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&owner)
            .await
            .unwrap()
        }
    };
    let mut admin = env.admin.acquire().await.unwrap();

    // Igual: sin cambio ni revocación.
    assert!(
        !credentials::catalog_set(&mut admin, &entry, "ana")
            .await
            .unwrap()
    );
    assert_eq!(active(a.id()).await, None);

    // Endurecida (scope más chico): revoca la vigente de ese nombre, no las otras.
    entry.scope = serde_json::json!({ "repositories": [] });
    assert!(
        credentials::catalog_set(&mut admin, &entry, "ana")
            .await
            .unwrap()
    );
    assert_eq!(active(a.id()).await.as_deref(), Some("catalog_changed"));
    assert_eq!(active(aws.id()).await, None);
    let set = env.events("credential.catalog_set").await;
    assert_eq!(set.last().unwrap()["revoked"], 1);

    // Baja: revoca lo vigente de ese nombre.
    assert!(
        credentials::catalog_remove(&mut admin, "aws-readonly", "ana")
            .await
            .unwrap()
    );
    assert_eq!(active(aws.id()).await.as_deref(), Some("catalog_changed"));
    let removed = env.events("credential.catalog_removed").await;
    assert_eq!(removed.last().unwrap()["revoked"], 1);
}

/// D12-2: tope de emisiones por corrida (incluidas las revocadas), en la base y con su código.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issues_per_run_are_capped(pool: PgPool) {
    let env = setup(pool).await;
    let broker = env.broker("dev", Arc::new(Fake::default()));
    let run = env.run("dev", 0).await;
    for _ in 0..ak_broker::MAX_ISSUES_PER_RUN {
        let cred = broker
            .issue(&request(run, "github-dev", 3600))
            .await
            .unwrap();
        let mut conn = env.app.acquire().await.unwrap();
        credentials::revoke(&mut conn, cred.id(), credentials::RevokeReason::Manual)
            .await
            .unwrap();
    }
    assert_eq!(
        denied(broker.issue(&request(run, "github-dev", 3600)).await),
        "run_cap_exceeded"
    );
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM credentials_issued WHERE run_id = $1")
            .bind(run.as_uuid())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert_eq!(total, ak_broker::MAX_ISSUES_PER_RUN);
    // El tope de la base es el mismo número que el de Rust (L-340: test estructural).
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('issue_credential(uuid, text, text, text[], integer, uuid)'::regprocedure)",
    )
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert!(
        def.contains(&format!(
            "c_max_issues CONSTANT bigint := {}",
            ak_broker::MAX_ISSUES_PER_RUN
        )),
        "{def}"
    );
    assert!(
        def.contains("FOR UPDATE"),
        "el conteo bloquea la corrida: {def}"
    );
}

/// D12-3: la lista negra de `env_var` es la misma en Rust y en la base, y la base la aplica
/// aunque el que escribe sea el rol administrativo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn env_var_blacklist_matches_the_database(pool: PgPool) {
    let env = setup(pool).await;
    let mut names: Vec<String> = ak_broker::ENV_VAR_DENIED_NAMES
        .iter()
        .map(|n| (*n).to_owned())
        .collect();
    for prefix in ak_broker::ENV_VAR_DENIED_PREFIXES {
        names.push(prefix.to_owned());
        names.push(format!("{prefix}X"));
    }
    for name in [
        "PATH",
        "HOME",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "AK_CRED_GITHUB_DEV",
        "AK_ENV",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "BASH_ENV",
        "GIT_SSH_COMMAND",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "PERL5OPT",
        "RTK_DB_PATH",
        "XDG_CONFIG_HOME",
        "gh_token",
        "",
    ] {
        names.push(name.to_owned());
    }
    let allowed = [
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "AWS_SESSION_TOKEN",
        "VAULT_TOKEN",
        "KUBECONFIG_TOKEN",
    ];
    for name in names.iter().map(String::as_str).chain(allowed) {
        let db: bool = sqlx::query_scalar("SELECT credential_env_var_allowed($1)")
            .bind(name)
            .fetch_one(&env.owner)
            .await
            .unwrap();
        assert_eq!(db, ak_broker::env_var_allowed(name), "{name:?}");
        assert_eq!(db, allowed.contains(&name), "{name:?}");
    }

    let catalog = Catalog::load_dir(&policies_dir()).unwrap();
    let mut entry = catalog.get("github-dev").unwrap().to_entry();
    entry.env_var = "CLAUDE_CODE_OAUTH_TOKEN".to_owned();
    let mut admin = env.admin.acquire().await.unwrap();
    let err = credentials::catalog_set(&mut admin, &entry, "ana")
        .await
        .unwrap_err();
    let ak_store::StoreError::Db(err) = err else {
        panic!("{err:?}")
    };
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
}
