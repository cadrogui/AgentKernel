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
        approval: None,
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
    let hash = "a".repeat(64);
    req.approval = Some(ak_broker::ApprovalRef {
        id: Uuid::new_v4(),
        artifact_hash: &hash,
    });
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
        sqlx::query("SELECT * FROM issue_credential($1, $2, $3, '{p}', 3600, $4, $5)")
            .bind(run.as_uuid())
            .bind(name.to_owned())
            .bind(digest.to_owned())
            .bind(approval)
            .bind(approval.map(|_| "a".repeat(64)))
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
         FROM issue_credential($1, 'github-dev', $2, '{p}', 2000000000, NULL, NULL)",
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
    let err = sqlx::query(
        "SELECT * FROM issue_credential($1, 'github-dev', $2, '{p}', 3600, NULL, NULL)",
    )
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
        "SELECT pg_get_functiondef('issue_credential(uuid, text, text, text[], integer, uuid, text)'::regprocedure)",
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
    // ADR-0062 (D3): una R3 vence a más tardar en el `use_by` de su aprobación.
    assert!(def.contains("v_use_by);"), "{def}");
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
        "GLIBC_TUNABLES",
        "OPENSSL_CONF",
        "SSLKEYLOGFILE",
        "AWS_CA_BUNDLE",
        "AWS_ENDPOINT_URL",
        "LESSOPEN",
        "HOSTALIASES",
        "RES_OPTIONS",
        "RUSTC_WRAPPER",
        "PIP_INDEX_URL",
        "KUBECONFIG",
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
    let base = catalog.get("github-dev").unwrap().to_entry();
    let mut admin = env.admin.acquire().await.unwrap();
    for denied in [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "GLIBC_TUNABLES",
        "OPENSSL_CONF",
        "SSLKEYLOGFILE",
        "AWS_CA_BUNDLE",
        "AWS_ENDPOINT_URL",
        "LESSOPEN",
        "HOSTALIASES",
        "RES_OPTIONS",
        "RUSTC_WRAPPER",
        "PIP_INDEX_URL",
        "KUBECONFIG",
    ] {
        let mut entry = base.clone();
        entry.env_var = denied.to_owned();
        assert!(
            ak_broker::CredentialSpec::validate(entry.clone()).is_err(),
            "CredentialSpec::validate debió rechazar {denied}"
        );
        let err = credentials::catalog_set(&mut admin, &entry, "ana")
            .await
            .unwrap_err();
        let ak_store::StoreError::Db(err) = err else {
            panic!("{denied}: {err:?}")
        };
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{denied}");
    }
}

const H21_HASH: &str = "abababababababababababababababababababababababababababababababab";

impl Env {
    /// Otra corrida (con su job) del mismo issue que `run`, arrancada ahora.
    async fn next_run(&self, run: RunId) -> RunId {
        let id: Uuid = sqlx::query_scalar(
            "WITH r AS (SELECT * FROM runs WHERE id = $1),
                  j AS (INSERT INTO jobs (tenant_id, issue_id, role, max_attempts, state)
                        SELECT tenant_id, issue_id, role, 3, 'completed' FROM r RETURNING id)
             INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
                started_at)
             SELECT r.tenant_id, j.id, r.issue_id, r.role, 'w', 'queued', now() FROM r, j
             RETURNING id",
        )
        .bind(run.as_uuid())
        .fetch_one(&self.owner)
        .await
        .unwrap();
        RunId::from_uuid(id)
    }

    /// Aprobación R3 concedida por un humano para el issue de `run` (la saga se prueba en
    /// `ak-scheduler`; acá el dueño la deja `approved` respetando la guarda).
    async fn approval(&self, run: RunId, risk_reason: &str, use_by_secs: i64) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO approvals (id, tenant_id, issue_id, run_id, role, env, tool, input,
                subject, risk_reason, artifact_hash, expires_at)
             SELECT $1, tenant_id, issue_id, id, role, 'prod', 'Bash', '{\"command\": \"x\"}',
                'x', $2, $3, now() + interval '1 hour' FROM runs WHERE id = $4",
        )
        .bind(id)
        .bind(risk_reason)
        .bind(H21_HASH)
        .bind(run.as_uuid())
        .execute(&self.owner)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE approvals SET state = 'approved', decided_at = now(), decided_by = 'ana',
                decided_key_id = gen_random_uuid(), decision = 'approve',
                use_by = now() + make_interval(secs => $2)
             WHERE id = $1",
        )
        .bind(id)
        .bind(use_by_secs as f64)
        .execute(&self.owner)
        .await
        .unwrap();
        id
    }

    async fn claim(&self, run: RunId) -> Vec<Uuid> {
        let mut conn = self.app.acquire().await.unwrap();
        ak_store::approvals::claim_for_run(&mut conn, run)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.id.as_uuid())
            .collect()
    }
}

fn r3_request<'a>(run: RunId, approval: Uuid, hash: &'a str) -> ak_broker::IssueRequest<'a> {
    let mut req = request(run, "vault-admin", 3600);
    req.approval = Some(ak_broker::ApprovalRef {
        id: approval,
        artifact_hash: hash,
    });
    req
}

/// H21 D1-D3 (ADR-0062): la credencial R3 sale solo para la corrida que consumió la
/// aprobación, con el hash y el motivo R3 aprobados, y vence a más tardar en `use_by`. La
/// aprobación es de un solo uso: otra corrida del mismo issue ya no la puede reclamar ni usar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn r3_credential_is_bound_to_the_consumed_approval(pool: PgPool) {
    let env = setup(pool).await;
    let fake = Arc::new(Fake::default());
    let broker = env.broker("prod", fake.clone());
    let asked = env.run("security", 60).await;
    let approval = env.approval(asked, "secrets", 600).await;
    let woke = env.next_run(asked).await;

    // Aprobada pero sin entregar a la corrida: no vale (D2).
    assert_eq!(
        denied(broker.issue(&r3_request(woke, approval, H21_HASH)).await),
        "approval_invalid"
    );
    assert_eq!(
        broker.r3_reason("vault-admin").await.unwrap(),
        Some("secrets")
    );
    assert_eq!(broker.r3_reason("github-dev").await.unwrap(), None);
    assert_eq!(broker.r3_reason("no-existe").await.unwrap(), None);

    // La corrida que pidió no la puede reclamar (arrancó antes de la decisión).
    assert!(env.claim(asked).await.is_empty());
    assert_eq!(env.claim(woke).await, vec![approval]);
    assert_eq!(env.events("approval.consumed").await.len(), 1);

    // Otro hash: no es el artefacto aprobado (D1).
    let other = "cd".repeat(32);
    assert_eq!(
        denied(broker.issue(&r3_request(woke, approval, &other)).await),
        "approval_invalid"
    );
    let cred = broker
        .issue(&r3_request(woke, approval, H21_HASH))
        .await
        .unwrap();
    let (hash, approval_id, within): (Option<String>, Option<Uuid>, bool) = sqlx::query_as(
        "SELECT c.approval_hash, c.approval_id, c.expires_at <= a.use_by
         FROM credentials_issued c JOIN approvals a ON a.id = c.approval_id WHERE c.id = $1",
    )
    .bind(cred.id())
    .fetch_one(&env.owner)
    .await
    .unwrap();
    assert_eq!(hash.as_deref(), Some(H21_HASH));
    assert_eq!(approval_id, Some(approval));
    // vault-admin vive 900 s y `use_by` está a 600 s: manda `use_by` (D3).
    assert!(within);
    let issued = env.events("credential.issued").await;
    assert_eq!(issued.last().unwrap()["approval_hash"], H21_HASH);

    // Una R0 con la aprobación no la guarda: solo una R3 lleva aprobación.
    let mut ro = request(woke, "aws-readonly", 3600);
    ro.approval = Some(ak_broker::ApprovalRef {
        id: approval,
        artifact_hash: H21_HASH,
    });
    let ro = broker.issue(&ro).await.unwrap();
    let (ro_approval, ro_hash): (Option<Uuid>, Option<String>) =
        sqlx::query_as("SELECT approval_id, approval_hash FROM credentials_issued WHERE id = $1")
            .bind(ro.id())
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert_eq!((ro_approval, ro_hash), (None, None));

    // Un solo uso: la corrida siguiente del mismo issue ni la reclama ni la usa.
    env.end_run(woke).await;
    let later = env.next_run(asked).await;
    assert!(env.claim(later).await.is_empty());
    assert_eq!(
        denied(broker.issue(&r3_request(later, approval, H21_HASH)).await),
        "approval_invalid"
    );
    let state: String = sqlx::query_scalar("SELECT state::text FROM approvals WHERE id = $1")
        .bind(approval)
        .fetch_one(&env.owner)
        .await
        .unwrap();
    assert_eq!(state, "consumed");
}

/// D1: una aprobación de otro motivo R3 (IAM) no abre una credencial de secretos; y una
/// ventana de uso vencida tampoco se puede reclamar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn r3_credential_needs_the_same_reason_and_a_live_window(pool: PgPool) {
    let env = setup(pool).await;
    let broker = env.broker("prod", Arc::new(Fake::default()));
    let asked = env.run("security", 60).await;
    let approval = env.approval(asked, "iam", 600).await;
    let woke = env.next_run(asked).await;
    assert_eq!(env.claim(woke).await, vec![approval]);
    assert_eq!(
        denied(broker.issue(&r3_request(woke, approval, H21_HASH)).await),
        "approval_invalid"
    );

    let asked = env.run("security", 60).await;
    let approval = env.approval(asked, "secrets", 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let woke = env.next_run(asked).await;
    assert!(env.claim(woke).await.is_empty());
    assert_eq!(
        denied(broker.issue(&r3_request(woke, approval, H21_HASH)).await),
        "approval_invalid"
    );
}

/// La guarda vale también para el dueño (L-067): el consumo solo sale de `approved`, hacia una
/// corrida viva del issue posterior a la decisión, y `consumed` es terminal.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn approval_consumption_is_guarded_even_for_the_owner(pool: PgPool) {
    let env = setup(pool).await;
    let asked = env.run("security", 60).await;
    let approval = env.approval(asked, "secrets", 600).await;
    let other_issue = env.run("security", 0).await;
    let woke = env.next_run(asked).await;
    let consume = |run: RunId| {
        format!(
            "UPDATE approvals SET state = 'consumed', consumed_run_id = '{}' WHERE id = '{approval}'",
            run.as_uuid()
        )
    };
    for statement in [
        consume(asked),
        consume(other_issue),
        format!(
            "UPDATE approvals SET consumed_run_id = '{}' WHERE id = '{approval}'",
            woke.as_uuid()
        ),
    ] {
        let err = sqlx::query(&statement)
            .execute(&env.owner)
            .await
            .unwrap_err();
        assert!(
            matches!(sqlstate(&err).as_deref(), Some("42501" | "23514")),
            "{statement}: {err}"
        );
    }
    // La app no escribe la tabla.
    let err = sqlx::query(&consume(woke))
        .execute(&env.app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    sqlx::query(&consume(woke))
        .execute(&env.owner)
        .await
        .unwrap();
    for to in ["approved", "superseded", "consumed"] {
        let err = sqlx::query(&format!(
            "UPDATE approvals SET state = '{to}' WHERE id = '{approval}'"
        ))
        .execute(&env.owner)
        .await
        .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{to}: {err}");
    }
}

/// QA de H21: dos corridas vivas del mismo issue reclaman a la vez. La segunda espera el lock
/// de la primera y, al reevaluar, ya no encuentra la aprobación `approved`: un solo uso
/// también bajo concurrencia. Ni una corrida de otro issue, ni una aprobación sin decidir o
/// rechazada, se pueden reclamar; una corrida terminada no recibe la credencial.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_claims_and_dead_approvals_never_reuse(pool: PgPool) {
    let env = setup(pool).await;
    let broker = env.broker("prod", Arc::new(Fake::default()));
    let app = ak_store::connect_with(
        ak_store::app_options_for(&env.owner.connect_options()).unwrap(),
        3,
    )
    .await
    .unwrap();
    let asked = env.run("security", 60).await;
    let approval = env.approval(asked, "secrets", 600).await;
    let a = env.next_run(asked).await;
    let b = env.next_run(asked).await;
    let other_issue = env.run("security", 0).await;
    assert!(env.claim(other_issue).await.is_empty());

    let mut first = app.begin().await.unwrap();
    let claimed_a: Vec<Uuid> = sqlx::query_scalar("SELECT claim_approval_for_run($1)")
        .bind(a.as_uuid())
        .fetch_all(&mut *first)
        .await
        .unwrap();
    assert_eq!(claimed_a, vec![approval]);
    let app2 = app.clone();
    let second = tokio::spawn(async move {
        let mut tx = app2.begin().await.unwrap();
        let ids: Vec<Uuid> = sqlx::query_scalar("SELECT claim_approval_for_run($1)")
            .bind(b.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        ids
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !second.is_finished(),
        "la segunda corrida debía esperar el lock"
    );
    first.commit().await.unwrap();
    assert!(second.await.unwrap().is_empty());
    let (state, run): (String, Option<Uuid>) =
        sqlx::query_as("SELECT state::text, consumed_run_id FROM approvals WHERE id = $1")
            .bind(approval)
            .fetch_one(&env.owner)
            .await
            .unwrap();
    assert_eq!((state.as_str(), run), ("consumed", Some(a.as_uuid())));
    assert_eq!(env.events("approval.consumed").await.len(), 1);
    assert_eq!(
        denied(broker.issue(&r3_request(b, approval, H21_HASH)).await),
        "approval_invalid"
    );
    // La corrida que la consumió, ya terminada, tampoco.
    env.end_run(a).await;
    assert!(
        broker
            .issue(&r3_request(a, approval, H21_HASH))
            .await
            .is_err()
    );

    // Sin decidir y rechazada: nada que reclamar.
    let asked = env.run("security", 60).await;
    let pending = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO approvals (id, tenant_id, issue_id, run_id, role, env, tool, input,
            subject, risk_reason, artifact_hash, expires_at)
         SELECT $1, tenant_id, issue_id, id, role, 'prod', 'Bash', '{\"command\": \"x\"}',
            'x', 'secrets', $2, now() + interval '1 hour' FROM runs WHERE id = $3",
    )
    .bind(pending)
    .bind(H21_HASH)
    .bind(asked.as_uuid())
    .execute(&env.owner)
    .await
    .unwrap();
    let woke = env.next_run(asked).await;
    assert!(env.claim(woke).await.is_empty());
    sqlx::query(
        "UPDATE approvals SET state = 'rejected', decided_at = now(), decided_by = 'ana',
            decided_key_id = gen_random_uuid(), decision = 'reject' WHERE id = $1",
    )
    .bind(pending)
    .execute(&env.owner)
    .await
    .unwrap();
    let woke = env.next_run(asked).await;
    assert!(env.claim(woke).await.is_empty());
    assert_eq!(
        denied(broker.issue(&r3_request(woke, pending, H21_HASH)).await),
        "approval_invalid"
    );
}

/// T-11 (ADR-0075 §4): con la parada de emergencia activa, `issue` e `issue_for_merge` devuelven
/// `Denied { reason: "platform_halted" }` (SQLSTATE 55000); `issue_for_verification` sigue
/// emitiendo (excepción de rollback de `canary`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_denies_run_and_merge_credentials_but_allows_verification(pool: PgPool) {
    let env = setup(pool).await;
    let broker = env.broker("dev", Arc::new(Fake::default()));

    // Corrida activa para `issue`.
    let active_run = env.run("dev", 0).await;
    let tenant_id: Uuid = sqlx::query_scalar("SELECT tenant_id FROM runs WHERE id = $1")
        .bind(active_run.as_uuid())
        .fetch_one(&env.owner)
        .await
        .unwrap();

    // Segunda corrida terminada del mismo tenant con un issue en `merging` y pedido pendiente.
    let merge_issue: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
         VALUES ($1, 'merge', 'R1', 'dev', gen_random_uuid()) RETURNING id",
    )
    .bind(tenant_id)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(merge_issue)
            .bind(state)
            .execute(&env.owner)
            .await
            .unwrap();
    }
    let merge_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts, state)
         VALUES ($1, $2, 'dev', 3, 'completed') RETURNING id",
    )
    .bind(tenant_id)
    .bind(merge_issue)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let merge_run = RunId::from_uuid(
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
                issue_state_at_start, started_at)
             VALUES ($1, $2, $3, 'dev', 'w', 'queued', now())
             RETURNING id",
        )
        .bind(tenant_id)
        .bind(merge_job)
        .bind(merge_issue)
        .fetch_one(&env.owner)
        .await
        .unwrap(),
    );
    env.end_run(merge_run).await;
    sqlx::query(
        "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict)
         VALUES ($1, $2, $3, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(tenant_id)
    .bind(merge_run.as_uuid())
    .bind(merge_issue)
    .execute(&env.owner)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'merging'::issue_state WHERE id = $1")
        .bind(merge_issue)
        .execute(&env.owner)
        .await
        .unwrap();
    let merge_request_id: Uuid = sqlx::query_scalar(
        "INSERT INTO merge_requests (tenant_id, issue_id, run_id, repo, head_sha, state)
         VALUES ($1, $2, $3, 'acme/api', repeat('a', 40), 'pending')
         RETURNING id",
    )
    .bind(tenant_id)
    .bind(merge_issue)
    .bind(merge_run.as_uuid())
    .fetch_one(&env.owner)
    .await
    .unwrap();

    // Tercera corrida terminada del mismo tenant cuyo issue está en `verifying` con lease vivo.
    let verify_issue: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
         VALUES ($1, 'canary', 'R1', 'dev', gen_random_uuid()) RETURNING id",
    )
    .bind(tenant_id)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(verify_issue)
            .bind(state)
            .execute(&env.owner)
            .await
            .unwrap();
    }
    let verify_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts, state)
         VALUES ($1, $2, 'dev', 3, 'completed') RETURNING id",
    )
    .bind(tenant_id)
    .bind(verify_issue)
    .fetch_one(&env.owner)
    .await
    .unwrap();
    let verify_run = RunId::from_uuid(
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
                issue_state_at_start, started_at)
             VALUES ($1, $2, $3, 'dev', 'w', 'queued', now())
             RETURNING id",
        )
        .bind(tenant_id)
        .bind(verify_job)
        .bind(verify_issue)
        .fetch_one(&env.owner)
        .await
        .unwrap(),
    );
    env.end_run(verify_run).await;
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
         VALUES ($1, $2, $3, 'w', now() + interval '10 minutes')",
    )
    .bind(verify_run.as_uuid())
    .bind(verify_issue)
    .bind(tenant_id)
    .execute(&env.owner)
    .await
    .unwrap();

    // Paramos el tenant.
    {
        let mut op = env.owner.acquire().await.unwrap();
        let out = ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::from_uuid(tenant_id),
            &ak_domain::HumanId::new("ana"),
            "emergencia",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }

    assert_eq!(
        denied(broker.issue(&request(active_run, "github-dev", 3600)).await),
        "platform_halted"
    );
    assert_eq!(
        denied(
            broker
                .issue_for_merge(merge_request_id, merge_run, "github-dev")
                .await
        ),
        "platform_halted"
    );
    // Excepción de ADR-0075 §4: `issue_for_verification` sigue funcionando durante la parada.
    let vcred = broker
        .issue_for_verification(verify_run, "github-dev")
        .await
        .unwrap();
    broker.revoke_verifier(&vcred).await.unwrap();

    // Al reanudar, tanto `issue` como `issue_for_merge` vuelven a emitir.
    {
        let mut op = env.owner.acquire().await.unwrap();
        let out = ak_store::platform_halts::resume(
            &mut op,
            ak_domain::TenantId::from_uuid(tenant_id),
            &ak_domain::HumanId::new("ana"),
            None,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }
    let cred = broker
        .issue(&request(active_run, "github-dev", 3600))
        .await
        .unwrap();
    assert_eq!(cred.name(), "github-dev");
    let mcred = broker
        .issue_for_merge(merge_request_id, merge_run, "github-dev")
        .await
        .unwrap();
    broker.revoke_merge(&mcred).await.unwrap();
}

/// RH-17 r2 (Carbon bloqueante 3): `github-merge` está reservada exclusivamente a
/// `Binding::Merge`; `Broker::issue` y `Broker::issue_for_verification` la niegan incluso si
/// está en el catálogo y `credentials.cedar` la concede al rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_merge_credential_is_denied_for_run_and_verification(pool: PgPool) {
    let env = setup(pool).await;
    // Agregamos `github-merge` al catálogo y un motor que la concede a `dev`.
    {
        let mut admin = env.admin.acquire().await.unwrap();
        ak_store::credentials::catalog_set(
            &mut admin,
            &ak_store::credentials::CatalogEntry {
                name: "github-merge".to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_MERGE_TOKEN".to_owned(),
                scope: serde_json::json!({ "repositories": ["acme/api"] }),
            },
            "ana",
        )
        .await
        .unwrap();
    }
    let mut files = ak_policy::PolicyFiles::read_dir(&policies_dir()).unwrap();
    for (name, text) in &mut files.policies {
        if name == "credentials.cedar" {
            *text = text.replace(
                r#"["credential:github-dev"].contains(resource.tool)"#,
                r#"["credential:github-dev", "credential:github-merge"].contains(resource.tool)"#,
            );
        }
    }
    let engine = Arc::new(ak_policy::PolicyEngine::from_files(&files).unwrap());
    {
        let mut conn = env.app.acquire().await.unwrap();
        ak_store::policies::record_version(
            &mut conn,
            "unknown",
            engine.digest(),
            &engine.policy_ids(),
        )
        .await
        .unwrap();
    }
    let broker =
        Broker::new(env.app.clone(), engine, "dev").with_provider(Arc::new(Fake::default()));

    let active_run = env.run("dev", 0).await;
    assert_eq!(
        denied(
            broker
                .issue(&request(active_run, "github-merge", 600))
                .await
        ),
        "merge_credential_not_for_run"
    );

    let verify_run = env.run("dev", 0).await;
    env.end_run(verify_run).await;
    assert_eq!(
        denied(
            broker
                .issue_for_verification(verify_run, "github-merge")
                .await
        ),
        "merge_credential_not_for_verification"
    );
}
