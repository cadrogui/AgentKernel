#![forbid(unsafe_code)]
//! Criterio de E9-S2: cada subcomando de `akctl`, por el binario real, con su camino feliz, su
//! camino de error y el código de salida. La API corre en proceso sobre un puerto efímero,
//! conectada como la aplicación (L-045); las keys las crea el rol administrativo (ADR-0024).

use std::process::Output;
use std::sync::Arc;

use ak_api::{ApiState, Scope};
use ak_cli::{
    EXIT_APPROVAL_REQUIRED, EXIT_CONFLICT, EXIT_FAILURE, EXIT_FORBIDDEN, EXIT_NOT_FOUND, EXIT_OK,
    EXIT_UNAUTHENTICATED, EXIT_USAGE,
};
use ak_domain::{
    ApprovalId, CacheTtl, CorrelationId, EventId, IssueEvent, IssueState, JobEvent, RunEvent,
    RunId, TenantId, Usage,
};
use ak_ledger::{EntryDraft, LedgerRepository, PriceTable, PriceVersion};
use ak_store::issues::{self, IssueRecord, IssueRequest};
use ak_store::jobs::{self, NewJob};
use ak_store::runs::{self, NewRun, RunEnd, RunOutcome};
use ak_store::{PgPool, api_keys};
use serde_json::Value;
use tokio::process::Command;
use uuid::Uuid;

const PRICES: &str = r#"
[models."test-medium"]
input = 3.00
cache_write_5m = 3.75
cache_write_1h = 6.00
cache_read = 0.30
output = 15.00
"#;

/// El dueño en un pool propio, fuera del de `#[sqlx::test]`: el de sqlx toma permisos de un
/// pool maestro de 20 compartido por todo el binario (incluidas las conexiones que esperan
/// el lock de creación de bases), y con 14 tests en paralelo una corrida cargada esperaba más
/// de 30 s y fallaba con `PoolTimedOut` al empezar (L-721). Este pool no compite por ellos.
async fn own_pool(test_pool: PgPool) -> PgPool {
    let options = (*test_pool.connect_options()).clone();
    test_pool.close().await;
    ak_store::connect_with(options, 3).await.unwrap()
}

/// URL de `var` apuntando a la base del test.
fn url_for(var: &str, pool: &PgPool) -> String {
    let base = std::env::var(var).unwrap_or_else(|_| panic!("{var} (la exporta just)"));
    let database = pool.connect_options().get_database().unwrap().to_owned();
    let (prefix, _) = base.rsplit_once('/').unwrap();
    format!("{prefix}/{database}")
}

struct Env {
    api_url: String,
    admin_url: String,
    app_url: String,
    tenant: TenantId,
    admin: PgPool,
}

impl Env {
    async fn new(pool: &PgPool) -> Self {
        Self::with_repos(pool, ak_policy::repos::RepoRegistry::default()).await
    }

    async fn with_repos(pool: &PgPool, repos: ak_policy::repos::RepoRegistry) -> Self {
        let app_options = ak_store::app_options_for(&pool.connect_options()).unwrap();
        let app = ak_store::connect_with(app_options, 4).await.unwrap();
        let admin_options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
        let admin = ak_store::connect_with(admin_options, 1).await.unwrap();
        // El dueño hace de operador humano (E8-S3, ADR-0026).
        let router = ak_api::router(ApiState {
            pool: app,
            roles: Arc::from(Vec::new()),
            repos: Arc::new(repos),
            traces: None,
            operator: Some(pool.clone()),
            metrics: None,
            objective_max_issues: None,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        Self {
            api_url: format!("http://{addr}"),
            admin_url: url_for("AK_ADMIN_DATABASE_URL", pool),
            app_url: url_for("AK_APP_DATABASE_URL", pool),
            tenant: TenantId::from_uuid(Uuid::now_v7()),
            admin,
        }
    }

    async fn key(&self, owner: &str, scopes: &[Scope]) -> String {
        let generated = ak_api::generate_key().unwrap();
        let mut conn = self.admin.acquire().await.unwrap();
        api_keys::create(
            &mut conn,
            &api_keys::NewApiKey {
                tenant_id: self.tenant,
                prefix: generated.prefix,
                secret_sha256: generated.secret_sha256,
                owner: owner.to_owned(),
                label: "test".to_owned(),
                scopes: scopes.iter().map(|s| s.as_str().to_owned()).collect(),
            },
        )
        .await
        .unwrap();
        generated.token.expose().clone()
    }

    /// `akctl` contra la API con `key` (o sin `AK_API_KEY`).
    async fn api(&self, key: Option<&str>, args: &[&str]) -> Run {
        let mut env = vec![("AK_API_URL", self.api_url.clone())];
        if let Some(key) = key {
            env.push(("AK_API_KEY", key.to_owned()));
        }
        akctl(&env, args).await
    }
}

struct Run {
    code: u8,
    stdout: String,
    stderr: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|e| panic!("stdout no es JSON ({e}): {}", self.stdout))
    }

    #[track_caller]
    fn expect(&self, code: u8) -> &Self {
        assert_eq!(
            self.code, code,
            "código {} (esperado {code})\nstdout: {}\nstderr: {}",
            self.code, self.stdout, self.stderr
        );
        self
    }
}

/// El binario con un entorno limpio: solo `PATH` y lo que pasa el test.
async fn akctl(env: &[(&str, String)], args: &[&str]) -> Run {
    let out: Output = Command::new(env!("CARGO_BIN_EXE_akctl"))
        .args(args)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .output()
        .await
        .unwrap();
    Run {
        code: u8::try_from(out.status.code().expect("terminó por señal")).unwrap(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

async fn new_issue(pool: &PgPool, tenant: TenantId, title: &str) -> IssueRecord {
    new_issue_with_repo(pool, tenant, title, None).await
}

async fn new_issue_with_repo(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
    repo: Option<&str>,
) -> IssueRecord {
    let mut tx = pool.begin().await.unwrap();
    let issue = issues::request(
        &mut tx,
        &IssueRequest {
            tenant_id: tenant,
            role: "dev".into(),
            title: title.into(),
            body: String::new(),
            verify_cmd: None,
            max_attempts: 3,
            max_pending_reentries: 3,
            priority: 0,
            objective_id: None,
            repo: repo.map(str::to_owned),
            channel: "test",
            requested_by: "test".into(),
            event_id: EventId::from_uuid(Uuid::now_v7()),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    issue
}

/// Issue arrendado con su corrida abierta y un asiento en el ledger. Devuelve issue y corrida.
const APPROVAL_HASH: &str = "77aa000000000000000000000000000000000000000000000000000000000001";

/// Issue en `waiting_approval` con su pedido R3, como lo deja la saga (E6-S3).
async fn waiting_approval(pool: &PgPool, tenant: TenantId, confirm: Option<&str>) -> Uuid {
    let (_, run_id) = leased_with_run(pool, tenant, "R3").await;
    let run = RunId::from_uuid(run_id);
    let mut conn = pool.acquire().await.unwrap();
    runs::set_handoff(&mut conn, run, &serde_json::json!({ "blockers": ["R3"] }))
        .await
        .unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT job_id FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    jobs::release(
        &mut conn,
        ak_domain::JobId::from_uuid(job),
        JobEvent::CompleteAwaitingApproval,
    )
    .await
    .unwrap();
    runs::apply(&mut conn, run, RunEvent::Start).await.unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    runs::end(
        &mut conn,
        run,
        RunEvent::Finish,
        RunEnd {
            outcome: RunOutcome::AwaitingApproval,
            ended_at: now,
            issue_state: IssueState::WaitingApproval,
        },
    )
    .await
    .unwrap();
    // Solo texto (L-078).
    ak_store::approvals::request(
        &mut conn,
        &ak_store::approvals::NewRequest {
            id: ApprovalId::from_uuid(Uuid::now_v7()),
            run_id: run,
            env: "prod",
            tool: "Bash",
            input: &serde_json::json!({ "command": "kubectl delete namespace prod" }),
            subject: "kubectl delete namespace prod",
            risk_reason: "data_destruction",
            artifact_hash: APPROVAL_HASH,
            confirm_text: confirm,
            summary: &serde_json::json!({}),
            timeout_secs: 3600,
        },
    )
    .await
    .unwrap()
    .as_uuid()
}

async fn leased_with_run(pool: &PgPool, tenant: TenantId, title: &str) -> (IssueRecord, Uuid) {
    leased_with_run_in_repo(pool, tenant, title, None).await
}

async fn leased_with_run_in_repo(
    pool: &PgPool,
    tenant: TenantId,
    title: &str,
    repo: Option<&str>,
) -> (IssueRecord, Uuid) {
    let issue = new_issue_with_repo(pool, tenant, title, repo).await;
    let mut conn = pool.acquire().await.unwrap();
    issues::apply(&mut conn, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(
        &mut conn,
        &NewJob {
            tenant_id: tenant,
            issue_id: issue.id,
            role: "dev".into(),
            priority: 0,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    jobs::lease(&mut conn, job.id, "w1", now + chrono::Duration::minutes(5))
        .await
        .unwrap();
    let run = runs::insert(
        &mut conn,
        &NewRun {
            tenant_id: tenant,
            job_id: job.id,
            issue_id: issue.id,
            role: "dev".into(),
            worker_id: "w1".into(),
            issue_state_at_start: IssueState::Leased,
            started_at: now,
        },
    )
    .await
    .unwrap();
    let table = PriceTable::parse(PRICES, PriceVersion::new("abc1234").unwrap()).unwrap();
    let entry = ak_ledger::price(
        &table,
        EntryDraft {
            tenant_id: tenant,
            run_id: run.id,
            role: "dev".into(),
            profile: "dev-subscription".into(),
            provider: "subscription".into(),
            model: "test-medium".into(),
            usage: Usage {
                input_tokens: 100,
                cache_write_tokens: 10,
                cache_write_ttl: CacheTtl::OneHour,
                cache_read_tokens: 1000,
                output_tokens: 50,
                provider_cost_micros: None,
            },
            rtk_bytes_saved: None,
        },
    );
    LedgerRepository::new(pool.clone())
        .append(&entry)
        .await
        .unwrap();
    (issue, run.id.as_uuid())
}

async fn blocked_issue(pool: &PgPool, tenant: TenantId) -> IssueRecord {
    let (issue, _) = leased_with_run(pool, tenant, "bloqueado").await;
    let mut conn = pool.acquire().await.unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT id FROM jobs WHERE issue_id = $1")
        .bind(issue.id.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    jobs::release(
        &mut conn,
        ak_domain::JobId::from_uuid(job),
        JobEvent::Cancel,
    )
    .await
    .unwrap();
    issues::get(&mut conn, issue.id).await.unwrap().unwrap()
}

/// Issue `done` con su corrida terminada ahora (como lo deja la verificación en verde).
async fn delivered_issue(pool: &PgPool, tenant: TenantId, title: &str) -> Uuid {
    let (issue, run_id) = leased_with_run(pool, tenant, title).await;
    let run = RunId::from_uuid(run_id);
    let mut conn = pool.acquire().await.unwrap();
    let job: Uuid = sqlx::query_scalar("SELECT job_id FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    jobs::release(
        &mut conn,
        ak_domain::JobId::from_uuid(job),
        JobEvent::Complete,
    )
    .await
    .unwrap();
    runs::apply(&mut conn, run, RunEvent::Start).await.unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    runs::end(
        &mut conn,
        run,
        RunEvent::Finish,
        RunEnd {
            outcome: RunOutcome::Completed,
            ended_at: now,
            issue_state: IssueState::Done,
        },
    )
    .await
    .unwrap();
    issues::apply(&mut conn, issue.id, IssueEvent::VerificationPassed)
        .await
        .unwrap();
    run_id
}

/// Criterio de E5-S4: un día con 10 issues entregados y 4M de tokens ponderados da 400k por
/// issue en `akctl stats --period day`, también por rol, con las demás métricas a la vista.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn stats_per_delivered_issue_and_role(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let mut runs = Vec::new();
    for i in 0..10 {
        runs.push(delivered_issue(&pool, env.tenant, &format!("entregado {i}")).await);
    }
    let mut conn = pool.acquire().await.unwrap();
    let so_far: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(weighted_tokens), 0)::bigint FROM ledger_entries WHERE tenant_id = $1",
    )
    .bind(env.tenant.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    // Asiento de relleno hasta 4M exactos, con 2.000 bytes de RTK.
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, price_version, rtk_bytes_saved)
         VALUES ($1, $2, 'dev', 'dev-subscription', 'subscription', 'test-medium',
            0, 0, 'none', 0, 0, $3, 0, 'abc1234', 2000)",
    )
    .bind(env.tenant.as_uuid())
    .bind(runs[0])
    .bind(4_000_000 - so_far)
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let read = env.key("ana", &[Scope::Read]).await;

    let json = env
        .api(Some(&read), &["stats", "--period", "day", "--json"])
        .await;
    let json = json.expect(EXIT_OK).json();
    assert_eq!(json["delivered_issues"], 10);
    assert_eq!(json["weighted_tokens"], 4_000_000);
    assert_eq!(json["weighted_tokens_per_delivered_issue"], 400_000);
    assert_eq!(json["wakes_idle_total"], 0);
    assert_eq!(json["runs_without_progress"], 0);
    assert_eq!(json["rtk_bytes_saved_total"], 2000);
    // Cada corrida del fixture lee 1000 de cache sobre un prompt de 1110.
    let ratio = json["cache_hit_ratio"].as_f64().unwrap();
    assert!((ratio - 10_000.0 / 11_100.0).abs() < 1e-9, "{ratio}");
    let dev = &json["by_role"][0];
    assert_eq!(dev["role"], "dev");
    assert_eq!(dev["delivered_issues"], 10);
    assert_eq!(dev["runs"], 10);
    assert_eq!(dev["weighted_tokens_per_delivered_issue"], 400_000);

    let text = env.api(Some(&read), &["stats", "--period", "day"]).await;
    let text = &text.expect(EXIT_OK).stdout;
    assert!(
        text.contains("Ponderados por issue entregado: 400000"),
        "{text}"
    );
    assert!(text.contains("Wakes ociosos: 0"), "{text}");
    assert!(text.contains("Cache leído / prompt: 90.1%"), "{text}");
    assert!(
        text.contains("dev          entregados 10, ponderados 4000000, por issue 400000"),
        "{text}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn status_and_stats(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (_, run) = leased_with_run(&pool, env.tenant, "con corrida").await;
    let read = env.key("ana", &[Scope::Read]).await;

    let out = env.api(Some(&read), &["status"]).await;
    out.expect(EXIT_OK);
    assert!(out.stdout.contains("Issues por estado"), "{}", out.stdout);
    assert!(out.stdout.contains("leased"), "{}", out.stdout);
    assert!(out.stdout.contains(&run.to_string()), "{}", out.stdout);
    let json = env.api(Some(&read), &["status", "--json"]).await;
    let json = json.expect(EXIT_OK).json();
    assert_eq!(json["runs"][0]["id"], run.to_string());
    assert_eq!(json["runs"][0]["ledger_entries"], 1);
    assert!(json["stats"]["weighted_tokens"].as_u64().unwrap() > 0);
    assert_eq!(
        json["runs"][0]["weighted_tokens"],
        json["stats"]["weighted_tokens"]
    );

    let stats = env
        .api(Some(&read), &["stats", "--period", "all", "--json"])
        .await;
    let stats = stats.expect(EXIT_OK).json();
    assert_eq!(stats["period"], "all");
    assert_eq!(stats["delivered_issues"], 0);
    assert_eq!(stats["weighted_tokens_per_delivered_issue"], Value::Null);
    assert_eq!(stats["runs_by_outcome"][0]["key"], "running");
    let text = env.api(Some(&read), &["stats"]).await;
    assert!(text.expect(EXIT_OK).stdout.contains("Período day"));

    // Errores: sin key (configuración), key inválida, período inválido, API caída.
    env.api(None, &["status"]).await.expect(EXIT_USAGE);
    let fake = format!("ak_{}_{}", "a".repeat(16), "b".repeat(64));
    let out = env.api(Some(&fake), &["status"]).await;
    out.expect(EXIT_UNAUTHENTICATED);
    assert!(
        !out.stderr.contains(&"b".repeat(64)),
        "la key no se imprime"
    );
    env.api(Some(&read), &["stats", "--period", "year"])
        .await
        .expect(EXIT_USAGE);
    let down = akctl(
        &[
            ("AK_API_URL", "http://127.0.0.1:9".to_owned()),
            ("AK_API_KEY", read.clone()),
        ],
        &["stats"],
    )
    .await;
    down.expect(EXIT_FAILURE);
    assert!(
        down.stderr.contains("no se pudo hablar con la API"),
        "{}",
        down.stderr
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issues_create_show_and_list(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let operate = env.key("ana", &[Scope::Operate]).await;
    let read = env.key("ana", &[Scope::Read]).await;

    let created = env
        .api(
            Some(&operate),
            &[
                "issue",
                "create",
                "--role",
                "dev",
                "--title",
                "Desde akctl",
                "--verify-cmd",
                "test -d .",
                "--json",
            ],
        )
        .await;
    let created = created.expect(EXIT_OK).json();
    assert_eq!(created["state"], "open");
    let id = created["id"].as_str().unwrap().to_owned();
    // Mismo camino que la API: el evento de origen lleva la key humana y el verificador.
    let payload: Value = sqlx::query_scalar(
        "SELECT e.payload FROM events e JOIN issues i ON i.created_from_event = e.id
         WHERE i.id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["requested_by"], "api:ana");
    assert_eq!(payload["verify_cmd"], "test -d .");

    let show = env.api(Some(&read), &["issue", "show", &id]).await;
    assert!(show.expect(EXIT_OK).stdout.contains("Desde akctl"));
    let list = env.api(Some(&read), &["issues", "--json"]).await;
    let list = list.expect(EXIT_OK).json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let filtered = env
        .api(Some(&read), &["issues", "--state", "done", "--json"])
        .await;
    assert_eq!(filtered.expect(EXIT_OK).json(), Value::Array(vec![]));
    // Más issues que el tamaño de página pedido: `--limit` corta y recorre páginas.
    for n in 0..4 {
        new_issue(&pool, env.tenant, &format!("extra {n}")).await;
    }
    let limited = env
        .api(Some(&read), &["issues", "--limit", "3", "--json"])
        .await;
    assert_eq!(limited.expect(EXIT_OK).json().as_array().unwrap().len(), 3);

    // Errores: `read` no crea (403), issue inexistente (404), argumentos (2).
    env.api(
        Some(&read),
        &["issue", "create", "--role", "dev", "--title", "x"],
    )
    .await
    .expect(EXIT_FORBIDDEN);
    env.api(Some(&read), &["issue", "show", &Uuid::now_v7().to_string()])
        .await
        .expect(EXIT_NOT_FOUND);
    env.api(Some(&read), &["issues", "--state", "dormido"])
        .await
        .expect(EXIT_USAGE);
    env.api(Some(&operate), &["issue", "create", "--title", "sin rol"])
        .await
        .expect(EXIT_USAGE);
    env.api(
        Some(&operate),
        &[
            "issue",
            "create",
            "--role",
            "dev",
            "--title",
            "x",
            "--max-attempts",
            "50",
        ],
    )
    .await
    .expect(EXIT_USAGE);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_reopen_records_the_key(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let blocked = blocked_issue(&pool, env.tenant).await;
    let operate = env.key("carla", &[Scope::Operate]).await;
    let read = env.key("carla", &[Scope::Read]).await;
    let id = blocked.id.to_string();

    env.api(Some(&read), &["issue", "reopen", &id])
        .await
        .expect(EXIT_FORBIDDEN);
    let out = env.api(Some(&operate), &["issue", "reopen", &id]).await;
    assert!(out.expect(EXIT_OK).stdout.contains("queued"));
    let payload: Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'issue.reopened'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(payload["human"], "carla");
    assert_eq!(payload["key_prefix"], &operate[3..19]);
    env.api(Some(&operate), &["issue", "reopen", &id])
        .await
        .expect(EXIT_CONFLICT);
}

/// E7-S5 (ADR-0034 §4): `--comment` lleva la respuesta humana a la reapertura.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_reopen_with_a_comment_stores_the_answer(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let blocked = blocked_issue(&pool, env.tenant).await;
    let operate = env.key("carla", &[Scope::Operate]).await;
    let id = blocked.id.to_string();
    env.api(Some(&operate), &["issue", "reopen", &id, "--otra"])
        .await
        .expect(EXIT_USAGE);
    let out = env
        .api(
            Some(&operate),
            &["issue", "reopen", &id, "--comment", "Archivala", "--json"],
        )
        .await;
    assert_eq!(out.expect(EXIT_OK).json()["state"], "queued");
    let answer: Option<String> =
        sqlx::query_scalar("SELECT human_answer FROM issues WHERE id = $1")
            .bind(blocked.id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(answer.as_deref(), Some("Archivala"));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runs_lists_and_filters(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (issue, run) = leased_with_run(&pool, env.tenant, "a").await;
    leased_with_run(&pool, env.tenant, "b").await;
    let read = env.key("ana", &[Scope::Read]).await;

    let all = env.api(Some(&read), &["runs", "--json"]).await;
    assert_eq!(all.expect(EXIT_OK).json().as_array().unwrap().len(), 2);
    let one = env
        .api(
            Some(&read),
            &["runs", "--issue", &issue.id.to_string(), "--json"],
        )
        .await;
    let one = one.expect(EXIT_OK).json();
    assert_eq!(one.as_array().unwrap().len(), 1);
    assert_eq!(one[0]["id"], run.to_string());
    let text = env.api(Some(&read), &["runs"]).await;
    assert!(text.expect(EXIT_OK).stdout.contains(&run.to_string()));

    env.api(Some(&read), &["runs", "--issue", "x"])
        .await
        .expect(EXIT_USAGE);
    env.api(None, &["runs"]).await.expect(EXIT_USAGE);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn cache_diagnoses_a_run_against_the_previous_of_its_role(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (_, first) = leased_with_run(&pool, env.tenant, "a").await;
    let (_, second) = leased_with_run(&pool, env.tenant, "b").await;
    let span = |section: &str, start: u32, end: u32| ak_domain::PrefixSpan {
        layer: ak_domain::PrefixLayer::L0,
        section: section.to_owned(),
        start,
        end,
    };
    let spans = [span("identity", 0, 4), span("charter", 6, 19)];
    {
        let mut conn = pool.acquire().await.unwrap();
        for (run, l0, body) in [
            (first, "a", "IDEN\n\ncharter 10:00\n\n\n"),
            (second, "b", "IDEN\n\ncharter 10:05\n\n\n"),
        ] {
            let run = RunId::from_uuid(run);
            runs::set_l0_hash(&mut conn, run, &l0.repeat(64))
                .await
                .unwrap();
            let hash = format!("{:0>64}", l0.repeat(2));
            runs::record_prefix(&mut conn, run, "dev", &l0.repeat(64), &hash, body, &spans)
                .await
                .unwrap();
        }
    }
    let read = env.key("ana", &[Scope::Read]).await;

    let json = env
        .api(Some(&read), &["cache", &second.to_string(), "--json"])
        .await
        .expect(EXIT_OK)
        .json();
    assert_eq!(json["previous_run_id"], first.to_string());
    assert!(json["cache_hit_ratio"].as_f64().unwrap() > 0.0);
    let reasons: Vec<_> = json["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(reasons, ["l0_changed"]);
    assert_eq!(json["reasons"][0]["offset"], 18);
    assert_eq!(json["reasons"][0]["section"], "charter");
    let text = env
        .api(Some(&read), &["cache", &second.to_string()])
        .await
        .expect(EXIT_OK)
        .stdout
        .clone();
    assert!(
        text.contains("l0_changed: primer byte distinto en 18 (sección charter de l0)"),
        "{text}"
    );
    let first_text = env
        .api(Some(&read), &["cache", &first.to_string()])
        .await
        .expect(EXIT_OK)
        .stdout
        .clone();
    assert!(first_text.contains("- role_cold"), "{first_text}");

    env.api(Some(&read), &["cache", &Uuid::now_v7().to_string()])
        .await
        .expect(EXIT_NOT_FOUND);
    env.api(Some(&read), &["cache", "x"])
        .await
        .expect(EXIT_USAGE);
    env.api(Some(&read), &["cache"]).await.expect(EXIT_USAGE);
}

/// E13-S2 (ADR-0073): `akctl experiments` y `akctl experiment show` leen lo que registró el
/// worker; sin muestra suficiente la decisión es dejar la palanca apagada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn experiments_list_and_show_the_analysis(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (_, run) = leased_with_run(&pool, env.tenant, "a").await;
    {
        let mut conn = pool.acquire().await.unwrap();
        ak_store::experiments::set_arm(&mut conn, RunId::from_uuid(run), "memory-dev", "control")
            .await
            .unwrap();
    }
    let read = env.key("ana", &[Scope::Read]).await;

    let list = env
        .api(Some(&read), &["experiments", "--json"])
        .await
        .expect(EXIT_OK)
        .json();
    assert_eq!(list["items"][0]["experiment"], "memory-dev");
    assert_eq!(list["items"][0]["runs"], 1);
    let text = env.api(Some(&read), &["experiments"]).await;
    assert!(text.expect(EXIT_OK).stdout.contains("memory-dev (rol dev)"));

    let json = env
        .api(
            Some(&read),
            &[
                "experiment",
                "show",
                "memory-dev",
                "--min-issues",
                "10",
                "--json",
            ],
        )
        .await
        .expect(EXIT_OK)
        .json();
    assert_eq!(json["min_issues_per_arm"], 10);
    assert_eq!(json["arms"][0]["arm"], "control");
    assert_eq!(json["arms"][0]["pending_issues"], 1);
    assert_eq!(json["decision"]["action"], "keep_control");
    let text = env
        .api(Some(&read), &["experiment", "show", "memory-dev"])
        .await
        .expect(EXIT_OK)
        .stdout
        .clone();
    assert!(text.contains("decisión: queda apagada"), "{text}");

    env.api(Some(&read), &["experiment", "show", "otro"])
        .await
        .expect(EXIT_NOT_FOUND);
    env.api(
        Some(&read),
        &["experiment", "show", "memory-dev", "--min-issues", "x"],
    )
    .await
    .expect(EXIT_USAGE);
    env.api(
        Some(&read),
        &["experiment", "show", "memory-dev", "--since", "ayer"],
    )
    .await
    .expect(EXIT_USAGE);
    env.api(Some(&read), &["experiment", "show"])
        .await
        .expect(EXIT_USAGE);
    env.api(Some(&read), &["experiments", "x"])
        .await
        .expect(EXIT_USAGE);
    env.api(Some("ak_nada_nada"), &["experiments"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
}

/// E10-S2 (ADR-0065): `akctl skills promote --dry-run` lista las skills leídas en más del 80%
/// de las corridas medidas del rol; sin `--dry-run` no hace nada (la promoción es un PR).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn skills_promote_dry_run_lists_the_skills_over_the_threshold(pool: PgPool) {
    let env = Env::new(&pool).await;
    let mut runs = Vec::new();
    for i in 0..10 {
        runs.push(leased_with_run(&pool, env.tenant, &format!("r{i}")).await.1);
    }
    let mut conn = pool.acquire().await.unwrap();
    for (i, run) in runs.iter().enumerate() {
        let run = ak_domain::RunId::from_uuid(*run);
        let mut loaded = Vec::new();
        if i < 9 {
            loaded.push("git-commits".to_owned());
        }
        if i < 8 {
            loaded.push("cargo-tests".to_owned());
        }
        ak_store::skills::record_loads(&mut conn, run, &loaded)
            .await
            .unwrap();
    }
    let read = env.key("ana", &[Scope::Read]).await;

    let out = env
        .api(Some(&read), &["skills", "promote", "--dry-run", "--json"])
        .await;
    let report = out.expect(EXIT_OK).json();
    assert_eq!(report["days"], 30);
    let dev = &report["roles"][0];
    assert_eq!(dev["role"], "dev");
    assert_eq!(dev["measured_runs"], 10);
    assert_eq!(dev["skills"][0]["skill"], "git-commits");
    assert_eq!(dev["skills"][0]["pct"], 90);
    assert_eq!(dev["skills"][0]["promote"], true);
    assert_eq!(dev["skills"][1]["skill"], "cargo-tests");
    assert_eq!(dev["skills"][1]["promote"], false);

    let text = env
        .api(
            Some(&read),
            &[
                "skills",
                "promote",
                "--dry-run",
                "--role",
                "dev",
                "--days",
                "7",
            ],
        )
        .await;
    let text = &text.expect(EXIT_OK).stdout;
    assert!(text.contains("dev  git-commits  9/10 (90%)"), "{text}");
    assert!(!text.contains("cargo-tests"), "{text}");
    let other = env
        .api(
            Some(&read),
            &["skills", "promote", "--dry-run", "--role", "sre"],
        )
        .await;
    assert!(other.expect(EXIT_OK).stdout.contains("(ninguna)"));

    // Sin `--dry-run`, con días fuera de rango o sin key: error de uso.
    let no_dry = env.api(Some(&read), &["skills", "promote"]).await;
    assert!(no_dry.expect(EXIT_USAGE).stderr.contains("PR en roles/"));
    env.api(
        Some(&read),
        &["skills", "promote", "--dry-run", "--days", "0"],
    )
    .await
    .expect(EXIT_USAGE);
    env.api(None, &["skills", "promote", "--dry-run"])
        .await
        .expect(EXIT_USAGE);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn events_replay_walks_the_log_in_order(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    for n in 0..5 {
        new_issue(&pool, env.tenant, &format!("evento {n}")).await;
    }
    // Otro tenant: no aparece.
    new_issue(&pool, TenantId::from_uuid(Uuid::now_v7()), "ajeno").await;
    let read = env.key("ana", &[Scope::Read]).await;

    let out = env
        .api(
            Some(&read),
            &["events", "replay", "--kind", "issue.requested", "--json"],
        )
        .await;
    out.expect(EXIT_OK);
    let events: Vec<Value> = out
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.len(), 5);
    let seqs: Vec<i64> = events.iter().map(|e| e["seq"].as_i64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");

    let after = env
        .api(
            Some(&read),
            &[
                "events",
                "replay",
                "--kind",
                "issue.requested",
                "--after",
                &seqs[1].to_string(),
                "--limit",
                "2",
                "--json",
            ],
        )
        .await;
    let after: Vec<i64> = after
        .expect(EXIT_OK)
        .stdout
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["seq"]
                .as_i64()
                .unwrap()
        })
        .collect();
    assert_eq!(after, seqs[2..4].to_vec());
    let text = env.api(Some(&read), &["events", "replay"]).await;
    assert!(text.expect(EXIT_OK).stdout.contains("issue.requested"));

    env.api(Some(&read), &["events", "replay", "--limit", "0"])
        .await
        .expect(EXIT_USAGE);
    env.api(Some("ak_basura"), &["events", "replay"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
}

/// E6-S3: `approvals`, `approval show`, `approve` y `reject` por la API. La decisión queda a
/// nombre del dueño de la key; sin `approve` sale 4, inexistente 5, hash equivocado 6 y una
/// confirmación que no coincide 2.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn approve_and_reject_go_through_the_api(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let approve = env.key("ana", &[Scope::Read, Scope::Approve]).await;
    let read = env.key("ana", &[Scope::Read]).await;
    let to_approve = waiting_approval(&pool, env.tenant, Some("namespace/prod"))
        .await
        .to_string();
    let to_reject = waiting_approval(&pool, env.tenant, None).await.to_string();

    let listed = env
        .api(Some(&read), &["approvals", "--state", "requested"])
        .await;
    let listed = listed.expect(EXIT_OK).stdout.clone();
    assert!(
        listed.contains(&to_approve) && listed.contains(APPROVAL_HASH),
        "{listed}"
    );
    assert!(
        listed.contains("confirmar tipeando: \"namespace/prod\""),
        "{listed}"
    );
    let shown = env
        .api(Some(&read), &["approval", "show", &to_reject, "--json"])
        .await;
    let shown: Value = serde_json::from_str(&shown.expect(EXIT_OK).stdout).unwrap();
    assert_eq!(shown["state"], "requested");
    assert_eq!(shown["artifact_hash"], APPROVAL_HASH);

    let missing = Uuid::now_v7().to_string();
    for verb in ["approve", "reject"] {
        env.api(Some(&read), &[verb, &to_reject, "--hash", APPROVAL_HASH])
            .await
            .expect(EXIT_FORBIDDEN);
        env.api(Some(&approve), &[verb, &missing, "--hash", APPROVAL_HASH])
            .await
            .expect(EXIT_NOT_FOUND);
        env.api(Some(&approve), &[verb, &to_reject])
            .await
            .expect(EXIT_USAGE);
        env.api(
            Some(&approve),
            &[verb, &to_reject, "--hash", &"0".repeat(64)],
        )
        .await
        .expect(EXIT_CONFLICT);
    }
    env.api(
        Some(&approve),
        &[
            "approve",
            &to_approve,
            "--hash",
            APPROVAL_HASH,
            "--confirm",
            "prod",
        ],
    )
    .await
    .expect(EXIT_USAGE);
    let ok = env
        .api(
            Some(&approve),
            &[
                "approve",
                &to_approve,
                "--hash",
                APPROVAL_HASH,
                "--confirm",
                "namespace/prod",
            ],
        )
        .await;
    assert!(
        ok.expect(EXIT_OK).stdout.contains("approved por ana"),
        "{}",
        ok.stdout
    );
    let rejected = env
        .api(
            Some(&approve),
            &[
                "reject",
                &to_reject,
                "--hash",
                APPROVAL_HASH,
                "--changes",
                "--comment",
                "usar otro bucket",
            ],
        )
        .await;
    assert!(rejected.expect(EXIT_OK).stdout.contains("rejected por ana"));
    let decision: (String, Option<String>) =
        sqlx::query_as("SELECT decision, comment FROM approvals WHERE id = $1::uuid")
            .bind(&to_reject)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        decision,
        (
            "changes_requested".to_owned(),
            Some("usar otro bucket".to_owned())
        )
    );
    // Ya decidida: conflicto.
    env.api(
        Some(&approve),
        &["approve", &to_approve, "--hash", APPROVAL_HASH],
    )
    .await
    .expect(EXIT_CONFLICT);
    // `--changes` no existe en approve.
    env.api(
        Some(&approve),
        &["approve", &to_reject, "--hash", APPROVAL_HASH, "--changes"],
    )
    .await
    .expect(EXIT_USAGE);
}

/// Sin base: `#[sqlx::test]` le pedía una igual y bajo carga fallaba con `PoolTimedOut` antes
/// de empezar (L-721).
#[tokio::test]
async fn unknown_commands_are_usage_errors() {
    akctl(&[], &["nada"]).await.expect(EXIT_USAGE);
    akctl(&[], &[]).await.expect(EXIT_USAGE);
    // El formato de Slack (`rol:dev`) no es el de akctl.
    akctl(&[], &["pause", "rol:dev"]).await.expect(EXIT_USAGE);
}

/// E7-S4 / RH-20: `pause`/`resume` por la API con una key `control` (una key solo con
/// `operate` o `read` recibe 403); el humano es el dueño de la key.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pause_and_resume_a_role_by_hand(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let control = env.key("ana", &[Scope::Control]).await;
    let operate = env.key("ana", &[Scope::Operate]).await;
    let read = env.key("ana", &[Scope::Read]).await;

    env.api(Some(&operate), &["pause", "--role", "devops"])
        .await
        .expect(EXIT_FORBIDDEN);

    let out = env
        .api(Some(&control), &["pause", "--role", "devops"])
        .await;
    out.expect(EXIT_OK);
    assert!(
        out.stdout.contains("rol devops: en pausa manual"),
        "{}",
        out.stdout
    );
    let again = env
        .api(Some(&control), &["pause", "--role", "devops", "--json"])
        .await;
    again.expect(EXIT_OK);
    assert_eq!(again.json()["changed"], false);
    let human: String = sqlx::query_scalar(
        "SELECT payload->>'human' FROM events WHERE kind = 'role.paused' AND tenant_id = $1",
    )
    .bind(env.tenant.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(human, "ana");

    env.api(Some(&read), &["resume", "--role", "devops"])
        .await
        .expect(EXIT_FORBIDDEN);
    env.api(Some(&operate), &["resume", "--role", "devops"])
        .await
        .expect(EXIT_FORBIDDEN);
    env.api(Some(&control), &["resume", "--role", "devops"])
        .await
        .expect(EXIT_OK);
    env.api(Some(&control), &["resume", "--role", "devops"])
        .await
        .expect(EXIT_CONFLICT);
    env.api(
        Some(&control),
        &["pause", "--issue", &Uuid::now_v7().to_string()],
    )
    .await
    .expect(EXIT_NOT_FOUND);
}

/// E6-S2: `policy check` decide sin red ni base, con las políticas reales del repo, en menos
/// de 100 ms (criterio de E9-S2). Los comandos solo se clasifican (L-078).
#[tokio::test]
async fn policy_check_decides_locally_and_fast() {
    let dir = format!("{}/../../policies", env!("CARGO_MANIFEST_DIR"));
    let env = [("AK_POLICIES_DIR", dir.clone())];
    let check = |role: &'static str, env_name: &'static str, input: &'static str| {
        [
            "policy", "check", "--role", role, "--env", env_name, "--tool", "Bash", "--input",
            input, "--json",
        ]
    };
    // Calentar el binario (la primera ejecución paga la carga del ejecutable, L-331).
    akctl(&env, &check("dev", "dev", r#"{"command":"ls -la"}"#)).await;
    // Mínimo de hasta 10 mediciones, cortando en la primera bajo el tope: una sola medición de
    // reloj de pared mide la carga del host (L-502, L-720).
    let limit = std::time::Duration::from_millis(100);
    let mut best = std::time::Duration::MAX;
    let mut out = None;
    for _ in 0..10 {
        let start = std::time::Instant::now();
        let run = akctl(&env, &check("dev", "dev", r#"{"command":"ls -la"}"#)).await;
        best = best.min(start.elapsed());
        out = Some(run);
        if best < limit {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(best < limit, "{best:?} (mínimo de 10)");
    let out = out.unwrap();
    let out = out.expect(EXIT_OK);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(
        (v["decision"].as_str(), v["risk"].as_str()),
        (Some("allow"), Some("R0"))
    );
    assert_eq!(v["policy_digest"].as_str().map(str::len), Some(64));

    let out = akctl(
        &env,
        &check("sre", "prod", r#"{"command":"kubectl apply -f d.yaml"}"#),
    )
    .await;
    let v: Value = serde_json::from_str(&out.expect(EXIT_OK).stdout).unwrap();
    assert_eq!(v["verifiers"], serde_json::json!(["canary"]));

    let out = akctl(
        &env,
        &check("dev", "prod", r#"{"command":"kubectl apply -f d.yaml"}"#),
    )
    .await;
    out.expect(EXIT_FORBIDDEN);

    let out = akctl(
        &env,
        &check(
            "dev",
            "dev",
            r#"{"command":"git push --force origin main"}"#,
        ),
    )
    .await;
    let v: Value = serde_json::from_str(&out.expect(EXIT_APPROVAL_REQUIRED).stdout).unwrap();
    assert_eq!(v["reason"].as_str(), Some("approval_required"));

    // AK_ROLE desde el entorno; sin rol, error de configuración.
    let with_role = [
        ("AK_POLICIES_DIR", dir.clone()),
        ("AK_ROLE", "dev".to_owned()),
    ];
    akctl(
        &with_role,
        &["policy", "check", "--tool", "Read", "--input", "{}"],
    )
    .await
    .expect(EXIT_OK);
    akctl(
        &env,
        &["policy", "check", "--tool", "Read", "--input", "{}"],
    )
    .await
    .expect(EXIT_USAGE);
    // Entrada inválida y políticas inexistentes: nunca allow.
    akctl(
        &with_role,
        &["policy", "check", "--tool", "Bash", "--input", "{}"],
    )
    .await
    .expect(EXIT_USAGE);
    akctl(
        &with_role,
        &["policy", "check", "--tool", "Read", "--input", "[]"],
    )
    .await
    .expect(EXIT_USAGE);
    let missing = [
        ("AK_POLICIES_DIR", "/nonexistent".to_owned()),
        ("AK_ROLE", "dev".to_owned()),
    ];
    akctl(
        &missing,
        &["policy", "check", "--tool", "Read", "--input", "{}"],
    )
    .await
    .expect(EXIT_USAGE);
}

/// H17 (T-22): `akctl policy check` niega la CLI anidada con código 4 (deny) y motivo `nested_cli`.
#[tokio::test]
async fn policy_check_denies_nested_cli() {
    let dir = format!("{}/../../policies", env!("CARGO_MANIFEST_DIR"));
    let env = [("AK_POLICIES_DIR", dir)];
    let args = [
        "policy",
        "check",
        "--role",
        "dev",
        "--env",
        "dev",
        "--tool",
        "Bash",
        "--input",
        r#"{"command":"claude --version"}"#,
    ];
    assert_eq!(EXIT_FORBIDDEN, 4);
    let run = akctl(&env, &args).await;
    let out = run.expect(EXIT_FORBIDDEN);
    assert!(out.stdout.contains("nested_cli"), "{}", out.stdout);

    let mut json_args = args.to_vec();
    json_args.push("--json");
    let run = akctl(&env, &json_args).await;
    let out = run.expect(EXIT_FORBIDDEN);
    let v: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(v["decision"].as_str(), Some("deny"));
    assert_eq!(v["reason"].as_str(), Some("nested_cli"));
    assert_eq!(v["risk"].as_str(), Some("R3"));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn key_create_and_revoke_need_the_admin_role(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let admin_env = |url: &str| {
        vec![
            ("AK_ADMIN_DATABASE_URL", url.to_owned()),
            ("AK_TENANT_ID", env.tenant.as_uuid().to_string()),
        ]
    };

    let out = akctl(
        &admin_env(&env.admin_url),
        &["key", "create", "--owner", "ana", "--scopes", "read"],
    )
    .await;
    out.expect(EXIT_OK);
    let token = out.stdout.trim().to_owned();
    assert!(token.starts_with("ak_"), "{token}");
    assert!(
        !out.stderr.contains(&token[20..]),
        "el secreto va solo a stdout"
    );
    env.api(Some(&token), &["status"]).await.expect(EXIT_OK);

    // `--json` también trae la key en texto plano, a propósito (única vez que se muestra).
    let json = akctl(
        &admin_env(&env.admin_url),
        &[
            "key", "create", "--owner", "ana", "--scopes", "read", "--json",
        ],
    )
    .await;
    let json = json.expect(EXIT_OK).json();
    let second = json["token"].as_str().unwrap().to_owned();
    assert_eq!(json["prefix"], &second[3..19]);
    env.api(Some(&second), &["status"]).await.expect(EXIT_OK);
    akctl(
        &admin_env(&env.admin_url),
        &["key", "revoke", &second[3..19], "--by", "ana"],
    )
    .await
    .expect(EXIT_OK);

    let prefix = &token[3..19];
    akctl(
        &admin_env(&env.admin_url),
        &["key", "revoke", prefix, "--by", "beto"],
    )
    .await
    .expect(EXIT_OK);
    env.api(Some(&token), &["status"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
    akctl(
        &admin_env(&env.admin_url),
        &["key", "revoke", prefix, "--by", "beto"],
    )
    .await
    .expect(EXIT_NOT_FOUND);

    // Con la URL de la aplicación (o del dueño) en lugar de la administrativa: se niega.
    let owner_url = std::env::var("DATABASE_URL")
        .map(|u| u.rsplit_once('/').unwrap().0.to_owned())
        .map(|p| format!("{p}/{}", pool.connect_options().get_database().unwrap()))
        .unwrap();
    for wrong in [&env.app_url, &owner_url] {
        let out = akctl(
            &admin_env(wrong),
            &["key", "create", "--owner", "ana", "--scopes", "approve"],
        )
        .await;
        out.expect(EXIT_FAILURE);
        assert!(out.stderr.contains("agentkernel_admin"), "{}", out.stderr);
    }
    akctl(
        &[],
        &["key", "create", "--owner", "ana", "--scopes", "read"],
    )
    .await
    .expect(EXIT_USAGE);
    akctl(
        &admin_env(&env.admin_url),
        &["key", "create", "--owner", "ana", "--scopes", "root"],
    )
    .await
    .expect(EXIT_USAGE);
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM api_keys")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(keys, 2, "solo las keys del rol administrativo");
}

/// E6-S4 (ADR-0043, QA D1): `credentials sync` carga el catálogo revisado con el rol
/// administrativo; la app no puede, y un archivo inválido no toca la base.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn credentials_sync_needs_the_admin_role(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let admin_env = |url: &str| vec![("AK_ADMIN_DATABASE_URL", url.to_owned())];
    let repo = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../policies/credentials.toml"
    );
    let sync = |file: &'static str| vec!["credentials", "sync", "--file", file, "--by", "ana"];
    let catalog = |pool: PgPool| async move {
        sqlx::query_as::<_, (String, i16)>(
            "SELECT name, risk FROM credential_catalog ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };

    let out = akctl(&admin_env(&env.admin_url), &sync(repo)).await;
    out.expect(EXIT_OK);
    assert!(out.stdout.contains("3 con cambios"), "{}", out.stdout);
    let mut json_args = sync(repo);
    json_args.push("--json");
    let report = akctl(&admin_env(&env.admin_url), &json_args).await;
    let report = report.expect(EXIT_OK).json();
    assert_eq!(report["changed"], serde_json::json!([]));
    assert_eq!(report["unchanged"].as_array().unwrap().len(), 3);
    let before = catalog(pool.clone()).await;

    // Un archivo con una sola entrada: las otras se quitan.
    let dir = tempfile::tempdir().unwrap();
    let text = std::fs::read_to_string(repo).unwrap();
    let first = text.split("[[credential]]").nth(1).unwrap();
    let one = dir.path().join("one.toml");
    std::fs::write(&one, format!("[[credential]]{first}")).unwrap();
    let one: &'static str = Box::leak(one.to_str().unwrap().to_owned().into_boxed_str());
    let mut json_args = sync(one);
    json_args.push("--json");
    let report = akctl(&admin_env(&env.admin_url), &json_args).await;
    let report = report.expect(EXIT_OK).json();
    assert_eq!(report["removed"].as_array().unwrap().len(), 2);
    assert_eq!(catalog(pool.clone()).await.len(), 1);
    akctl(&admin_env(&env.admin_url), &sync(repo))
        .await
        .expect(EXIT_OK);
    assert_eq!(catalog(pool.clone()).await, before);

    // Archivo inválido (riesgo fuera de R0..R3): uso, sin tocar la base.
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, text.replacen("risk = \"R1\"", "risk = \"R9\"", 1)).unwrap();
    let bad: &'static str = Box::leak(bad.to_str().unwrap().to_owned().into_boxed_str());
    akctl(&admin_env(&env.admin_url), &sync(bad))
        .await
        .expect(EXIT_USAGE);
    // T-15 (RH-06): variable de la lista negra ampliada rechazada antes de tocar la base.
    let denied_env = dir.path().join("denied_env.toml");
    std::fs::write(
        &denied_env,
        text.replacen("env_var = \"GH_TOKEN\"", "env_var = \"KUBECONFIG\"", 1),
    )
    .unwrap();
    let denied_env: &'static str =
        Box::leak(denied_env.to_str().unwrap().to_owned().into_boxed_str());
    akctl(&admin_env(&env.admin_url), &sync(denied_env))
        .await
        .expect(EXIT_USAGE);
    // Con la URL de la aplicación no se escribe el catálogo (QA D1).
    let out = akctl(&admin_env(&env.app_url), &sync(repo)).await;
    out.expect(EXIT_FAILURE);
    assert!(out.stderr.contains("agentkernel_admin"), "{}", out.stderr);
    akctl(
        &admin_env(&env.admin_url),
        &["credentials", "sync", "--file", repo],
    )
    .await
    .expect(EXIT_USAGE);
    assert_eq!(catalog(pool.clone()).await, before);

    // D12-4 (ADR-0048): un archivo vacío no vacía el catálogo sin `--allow-empty`.
    let empty = dir.path().join("empty.toml");
    std::fs::write(&empty, "# sin credenciales\n").unwrap();
    let empty: &'static str = Box::leak(empty.to_str().unwrap().to_owned().into_boxed_str());
    let out = akctl(&admin_env(&env.admin_url), &sync(empty)).await;
    out.expect(EXIT_USAGE);
    assert!(out.stderr.contains("--allow-empty"), "{}", out.stderr);
    assert_eq!(catalog(pool.clone()).await, before);
    let mut allow = sync(empty);
    allow.push("--allow-empty");
    allow.push("--json");
    let report = akctl(&admin_env(&env.admin_url), &allow).await;
    let report = report.expect(EXIT_OK).json();
    assert_eq!(report["removed"].as_array().unwrap().len(), 3);
    assert!(catalog(pool).await.is_empty());
}

/// E12-S4 (ADR-0032): `hooks add|disable` con el rol administrativo y `hooks dlq` por la API.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hooks_add_disable_and_dlq(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let admin_env = |url: &str, extra: &[(&'static str, &str)]| {
        let mut vars = vec![
            ("AK_ADMIN_DATABASE_URL", url.to_owned()),
            ("AK_TENANT_ID", env.tenant.as_uuid().to_string()),
        ];
        vars.extend(extra.iter().map(|(k, v)| (*k, (*v).to_owned())));
        vars
    };
    let add = |name: &'static str, url: &'static str| {
        vec![
            "hooks", "add", "--name", name, "--url", url, "--kinds", "issue.*", "--by", "ana",
        ]
    };

    let out = akctl(
        &admin_env(&env.admin_url, &[]),
        &add("crm", "https://hooks.example.com/crm"),
    )
    .await;
    out.expect(EXIT_OK);
    assert!(
        out.stdout.contains("AK_OUTHOOK_SECRET_CRM"),
        "{}",
        out.stdout
    );
    let mut json_args = add("erp", "https://hooks.example.com/erp");
    json_args.push("--json");
    let created = akctl(&admin_env(&env.admin_url, &[]), &json_args).await;
    let created = created.expect(EXIT_OK).json();
    assert_eq!(created["secret_var"], "AK_OUTHOOK_SECRET_ERP");

    // Guarda SSRF al registrar: IP interna literal, http sin permiso explícito.
    for (url, extra) in [
        ("https://169.254.169.254/latest", &[][..]),
        ("https://10.0.0.8/x", &[][..]),
        ("http://hooks.example.com/x", &[][..]),
        (
            "https://127.0.0.2/x",
            &[("AK_HOOKS_ALLOW_CIDRS", "127.0.0.1/32")][..],
        ),
    ] {
        let out = akctl(&admin_env(&env.admin_url, extra), &add("mala", url)).await;
        out.expect(EXIT_USAGE);
        assert!(out.stderr.contains("--url"), "{}", out.stderr);
    }
    akctl(
        &admin_env(
            &env.admin_url,
            &[
                ("AK_HOOKS_ALLOW_HTTP", "true"),
                ("AK_HOOKS_ALLOW_CIDRS", "127.0.0.1"),
            ],
        ),
        &add("local", "http://127.0.0.1:9/x"),
    )
    .await
    .expect(EXIT_OK);
    // Con la URL de la aplicación no se registra nada (L-077).
    let out = akctl(
        &admin_env(&env.app_url, &[]),
        &add("agente", "https://evil.example.com/"),
    )
    .await;
    out.expect(EXIT_FAILURE);
    assert!(out.stderr.contains("agentkernel_admin"), "{}", out.stderr);

    akctl(
        &admin_env(&env.admin_url, &[]),
        &["hooks", "disable", "erp", "--by", "ana"],
    )
    .await
    .expect(EXIT_OK);
    akctl(
        &admin_env(&env.admin_url, &[]),
        &["hooks", "disable", "erp", "--by", "ana"],
    )
    .await
    .expect(EXIT_NOT_FOUND);

    // Una entrega del hook `crm` que agotó sus intentos.
    let app_options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app = ak_store::connect_with(app_options, 2).await.unwrap();
    new_issue(&pool, env.tenant, "para la DLQ").await;
    let event_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM events WHERE tenant_id = $1 AND kind = 'issue.requested'
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(env.tenant.as_uuid())
    .fetch_one(&app)
    .await
    .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let event = ak_store::events::get(&mut conn, EventId::from_uuid(event_id))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ak_store::hooks::enqueue(&mut conn, &event).await.unwrap(),
        2
    );
    let crm: Uuid = sqlx::query_scalar(
        "SELECT d.id FROM hook_deliveries d JOIN hook_subscriptions s ON s.id = d.subscription_id
         WHERE s.name = 'crm'",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    ak_store::hooks::mark_failed(
        &mut conn,
        crm,
        Some(500),
        "HTTP 500",
        1,
        false,
        std::time::Duration::ZERO,
    )
    .await
    .unwrap();
    drop(conn);

    let read = env.key("ana", &[Scope::Read]).await;
    let out = env.api(Some(&read), &["hooks", "dlq"]).await;
    out.expect(EXIT_OK);
    assert!(out.stdout.contains("crm"), "{}", out.stdout);
    assert!(out.stdout.contains("issue.requested"), "{}", out.stdout);
    assert!(out.stdout.contains("HTTP 500"), "{}", out.stdout);
    assert!(
        !out.stdout.contains("hooks.example.com"),
        "la URL no se muestra"
    );
    let items = env
        .api(Some(&read), &["hooks", "dlq", "--json"])
        .await
        .expect(EXIT_OK)
        .json();
    assert_eq!(items.as_array().unwrap().len(), 1);
    assert_eq!(items[0]["subscription"], "crm");
    assert_eq!(items[0]["attempts"], 1);
    env.api(None, &["hooks", "dlq"]).await.expect(EXIT_USAGE);
    env.api(Some("ak_0000000000000000_x"), &["hooks", "dlq"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
}

/// E8-S3: `objective create|show|kr add|close`, `objectives` e `issue create --objective`, por el
/// binario real contra la API.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objectives_are_defined_listed_and_closed(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let operate = env.key("ana", &[Scope::Operate]).await;
    let read = env.key("ana", &[Scope::Read]).await;
    let create = [
        "objective",
        "create",
        "--title",
        "API rápida",
        "--owner-role",
        "dev",
        "--kr",
        "p95_latency_ms < 300 prometheus histogram_quantile(0.95, x) * 1000",
        "--json",
    ];

    env.api(Some(&read), &create).await.expect(EXIT_FORBIDDEN);
    let created = env.api(Some(&operate), &create).await;
    let created = created.expect(EXIT_OK).json();
    assert_eq!(created["created_by"], "ana");
    assert_eq!(
        created["key_results"][0]["query"],
        "histogram_quantile(0.95, x) * 1000"
    );
    let id = created["id"].as_str().unwrap().to_owned();

    let added = env
        .api(
            Some(&operate),
            &[
                "objective",
                "kr",
                "add",
                &id,
                "--metric",
                "issues",
                "--op",
                ">=",
                "--target",
                "2",
                "--source",
                "verifier",
                "--query",
                "issues_done",
            ],
        )
        .await;
    assert!(added.expect(EXIT_OK).stdout.contains("agregado"));
    env.api(
        Some(&operate),
        &[
            "objective",
            "kr",
            "add",
            &id,
            "--metric",
            "m",
            "--op",
            "<",
            "--target",
            "1",
            "--source",
            "verifier",
            "--query",
            "otra",
        ],
    )
    .await
    .expect(EXIT_USAGE);

    let issue = env
        .api(
            Some(&operate),
            &[
                "issue",
                "create",
                "--role",
                "dev",
                "--title",
                "bajar latencia",
                "--objective",
                &id,
                "--json",
            ],
        )
        .await;
    assert_eq!(issue.expect(EXIT_OK).json()["objective_id"], id.as_str());

    let shown = env.api(Some(&read), &["objective", "show", &id]).await;
    let text = &shown.expect(EXIT_OK).stdout;
    assert!(
        text.contains("p95_latency_ms < 300") && text.contains("issues >= 2"),
        "{text}"
    );
    let listed = env
        .api(Some(&read), &["objectives", "--status", "active", "--json"])
        .await;
    assert_eq!(listed.expect(EXIT_OK).json().as_array().unwrap().len(), 1);
    env.api(
        Some(&read),
        &["objective", "show", &Uuid::now_v7().to_string()],
    )
    .await
    .expect(EXIT_NOT_FOUND);

    env.api(Some(&read), &["objective", "close", &id])
        .await
        .expect(EXIT_FORBIDDEN);
    let closed = env.api(Some(&operate), &["objective", "close", &id]).await;
    assert!(closed.expect(EXIT_OK).stdout.contains("closed"));
    env.api(Some(&operate), &["objective", "close", &id])
        .await
        .expect(EXIT_CONFLICT);
    env.api(None, &["objectives"]).await.expect(EXIT_USAGE);
}

/// E10-S5 (ADR-0037 §4): `memory list` lee por la API y `memory purge` es humano (`operate`):
/// la entrada deja de listarse, la fila conserva `purged_at` y queda `memory.purged`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn memory_list_and_purge(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (_, run) = leased_with_run_in_repo(&pool, env.tenant, "memoria", Some("org/r")).await;
    let app = ak_store::connect_with(
        ak_store::app_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let draft = ak_domain::memory::MemoryDraft {
        kind: ak_domain::memory::MemoryKind::Concern,
        provenance: ak_domain::memory::MemoryProvenance::Agent,
        title: "el test de integración es lento".to_owned(),
        body: "AK-STATUS: done_with_concerns".to_owned(),
    };
    let id = Uuid::now_v7();
    let mut conn = app.acquire().await.unwrap();
    ak_store::memory::insert(
        &mut conn,
        &ak_store::memory::NewEntry {
            id,
            run_id: RunId::from_uuid(run),
            project: "org/r",
            draft: &draft,
            source_event_id: None,
            slot: "declared",
        },
    )
    .await
    .unwrap();
    drop(conn);
    let read = env.key("ana", &[Scope::Read]).await;
    let operate = env.key("ana", &[Scope::Operate]).await;
    let id_text = id.to_string();

    let out = env
        .api(
            Some(&read),
            &["memory", "list", "--role", "dev", "--project", "org/r"],
        )
        .await;
    let text = &out.expect(EXIT_OK).stdout;
    assert!(text.contains(&id_text) && text.contains("concern · ") && text.contains("agent"));
    let listed = env
        .api(
            Some(&read),
            &["memory", "list", "--kind", "concern", "--json"],
        )
        .await;
    assert_eq!(listed.expect(EXIT_OK).json()[0]["id"], id_text);
    env.api(Some(&read), &["memory", "list", "--kind", "otro"])
        .await
        .expect(EXIT_USAGE);
    env.api(None, &["memory", "list"]).await.expect(EXIT_USAGE);

    let purge = [
        "memory",
        "purge",
        "--role",
        "dev",
        "--project",
        "org/r",
        "--id",
        &id_text,
    ];
    env.api(Some(&read), &purge).await.expect(EXIT_FORBIDDEN);
    env.api(Some(&operate), &["memory", "purge", "--role", "dev"])
        .await
        .expect(EXIT_USAGE);
    let out = env.api(Some(&operate), &purge).await;
    assert!(
        out.expect(EXIT_OK)
            .stdout
            .contains("1 entrada(s) purgada(s)")
    );
    env.api(Some(&operate), &purge).await.expect(EXIT_NOT_FOUND);
    let out = env
        .api(Some(&read), &["memory", "list", "--role", "dev"])
        .await;
    assert!(!out.expect(EXIT_OK).stdout.contains(&id_text));
    let out = env
        .api(Some(&read), &["memory", "list", "--role", "dev", "--all"])
        .await;
    assert!(out.expect(EXIT_OK).stdout.contains("purgada por ana"));
    let human: String =
        sqlx::query_scalar("SELECT payload->>'human' FROM events WHERE kind = 'memory.purged'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(human, "ana");
    let bad = env.key("ana", &[Scope::Read]).await.replace("ak_", "ak_0");
    env.api(Some(&bad), &["memory", "list"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
}

/// E12-S5 (ADR-0067): `akctl world` lee el modelo del mundo por la API, con la procedencia de
/// cada hecho.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn world_reads_nodes_deploys_and_incidents(pool: PgPool) {
    use ak_domain::world::{EdgeWrite, NodeKind, NodeRef, NodeWrite, Rel};
    let env = Env::new(&pool).await;
    let app_options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app = ak_store::connect_with(app_options, 1).await.unwrap();
    let event = Uuid::now_v7();
    {
        let mut conn = app.acquire().await.unwrap();
        let from = ak_store::worldmodel::Provenance {
            event_id: EventId::from_uuid(event),
            seq: 7,
            occurred_at: chrono::Utc::now(),
            via: "deploy.healthy".into(),
        };
        let node = |kind, key: &str, attrs: Value| NodeWrite {
            node: NodeRef::new(kind, key),
            attrs: attrs.as_object().unwrap().clone(),
        };
        let service = node(NodeKind::Service, "api", serde_json::json!({}));
        let deploy = node(
            NodeKind::Deploy,
            "run-1:canary",
            serde_json::json!({"service": "api", "env": "prod", "outcome": "healthy", "deployed_revision": 4}),
        );
        let incident = node(
            NodeKind::Incident,
            "alertmanager:f1",
            serde_json::json!({"service": "api", "state": "firing"}),
        );
        for n in [&service, &deploy, &incident] {
            ak_store::worldmodel::upsert_node(&mut conn, env.tenant, n, &from)
                .await
                .unwrap();
        }
        let edge = EdgeWrite {
            from: deploy.node.clone(),
            rel: Rel::Of,
            to: service.node.clone(),
        };
        ak_store::worldmodel::upsert_edge(&mut conn, env.tenant, &edge, &from)
            .await
            .unwrap();
    }
    let read = env.key("ana", &[Scope::Read]).await;

    let node = env
        .api(
            Some(&read),
            &[
                "world", "node", "--kind", "service", "--key", "api", "--json",
            ],
        )
        .await;
    let node = node.expect(EXIT_OK).json();
    assert_eq!(node["node"]["key"], "api");
    assert_eq!(node["edges"][0]["rel"], "of");
    assert_eq!(
        node["edges"][0]["provenance"]["event_id"],
        event.to_string()
    );
    let text = env
        .api(
            Some(&read),
            &["world", "node", "--kind", "service", "--key", "api"],
        )
        .await;
    assert!(
        text.expect(EXIT_OK).stdout.contains(&format!(
            "deploy run-1:canary of service api  · deploy.healthy · ev:{event}"
        )),
        "{}",
        text.stdout
    );

    let last = env
        .api(Some(&read), &["world", "last-healthy", "api", "--json"])
        .await;
    assert_eq!(last.expect(EXIT_OK).json()["key"], "run-1:canary");
    env.api(Some(&read), &["world", "last-healthy", "web"])
        .await
        .expect(EXIT_NOT_FOUND);
    let incidents = env
        .api(
            Some(&read),
            &["world", "incidents", "api", "--state", "firing", "--json"],
        )
        .await;
    assert_eq!(
        incidents.expect(EXIT_OK).json()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let resolved = env
        .api(
            Some(&read),
            &["world", "incidents", "api", "--state", "resolved"],
        )
        .await;
    assert!(resolved.expect(EXIT_OK).stdout.contains("ningún incidente"));

    env.api(
        Some(&read),
        &["world", "node", "--kind", "cluster", "--key", "x"],
    )
    .await
    .expect(EXIT_USAGE);
    env.api(Some(&read), &["world", "last-healthy", "a/b"])
        .await
        .expect(EXIT_USAGE);
    env.api(
        Some(&read),
        &["world", "incidents", "api", "--state", "open"],
    )
    .await
    .expect(EXIT_USAGE);
    env.api(Some("ak_x_y"), &["world", "last-healthy", "api"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_create_repo_accepted_when_registered_and_exits_2_otherwise(pool: PgPool) {
    let repos = ak_policy::repos::RepoRegistry::parse(
        r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
"#,
    )
    .unwrap();
    let env = Env::with_repos(&pool, repos).await;
    let operate = env.key("ana", &[Scope::Operate]).await;

    let ok = env
        .api(
            Some(&operate),
            &[
                "issue",
                "create",
                "--role",
                "dev",
                "--title",
                "Con repo registrado",
                "--repo",
                "limceron-lang/limceron",
                "--json",
            ],
        )
        .await;
    let created = ok.expect(EXIT_OK).json();
    let id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
    let subject: Value = sqlx::query_scalar(
        "SELECT e.subject FROM events e JOIN issues i ON i.created_from_event = e.id WHERE i.id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(subject["repo"], "limceron-lang/limceron");

    let bad = env
        .api(
            Some(&operate),
            &[
                "issue",
                "create",
                "--role",
                "dev",
                "--title",
                "Con repo desconocido",
                "--repo",
                "otra-org/desconocido",
            ],
        )
        .await;
    bad.expect(EXIT_USAGE);
    assert!(
        bad.stderr.contains("otra-org/desconocido"),
        "stderr: {}",
        bad.stderr
    );
}

/// T-09e (H42 punto 4): `akctl runs` muestra el repo y el commit guardado abreviado a 12
/// caracteres cuando existen, y con `--json` entrega ambos campos completos (o `null`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runs_show_saved_commit_and_workspace_repo(test_pool: PgPool) {
    let pool = own_pool(test_pool).await;
    let env = Env::new(&pool).await;
    let (_issue_saved, run_saved) = leased_with_run(&pool, env.tenant, "con commit").await;
    let (_issue_plain, run_plain) = leased_with_run(&pool, env.tenant, "sin commit").await;
    let sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
    let pub_sha = "11223344556677889900aabbccddeeff00112233";
    {
        let mut conn = pool.acquire().await.unwrap();
        runs::set_workspace_repo(&mut conn, RunId::from_uuid(run_saved), "acme/limceron")
            .await
            .unwrap();
        runs::set_saved_commit(&mut conn, RunId::from_uuid(run_saved), sha)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE runs SET published_commit = $2 WHERE id = $1")
        .bind(run_saved)
        .bind(pub_sha)
        .execute(&pool)
        .await
        .unwrap();

    let read = env.key("ana", &[Scope::Read]).await;
    let text = env.api(Some(&read), &["runs"]).await;
    let stdout = &text.expect(EXIT_OK).stdout;
    let saved_line = stdout
        .lines()
        .find(|l| l.contains(&run_saved.to_string()))
        .expect("línea de la corrida con commit guardado");
    assert!(
        saved_line.contains("acme/limceron@a1b2c3d4e5f6"),
        "línea: {saved_line}"
    );
    assert!(
        saved_line.contains("pub 112233445566"),
        "línea: {saved_line}"
    );
    assert!(
        !saved_line.contains(sha) && !saved_line.contains(pub_sha),
        "el texto debe abreviar a 12 caracteres: {saved_line}"
    );
    let plain_line = stdout
        .lines()
        .find(|l| l.contains(&run_plain.to_string()))
        .expect("línea de la corrida sin commit guardado");
    assert!(!plain_line.contains('@'), "línea: {plain_line}");

    let json = env.api(Some(&read), &["runs", "--json"]).await;
    let items = json.expect(EXIT_OK).json();
    let arr = items.as_array().unwrap();
    let saved_item = arr
        .iter()
        .find(|r| r["id"] == run_saved.to_string())
        .unwrap();
    assert_eq!(saved_item["workspace_repo"], "acme/limceron");
    assert_eq!(saved_item["saved_commit"], sha);
    assert_eq!(saved_item["published_commit"], pub_sha);
    let plain_item = arr
        .iter()
        .find(|r| r["id"] == run_plain.to_string())
        .unwrap();
    assert!(plain_item["workspace_repo"].is_null(), "{plain_item}");
    assert!(plain_item["saved_commit"].is_null(), "{plain_item}");
    assert!(plain_item["published_commit"].is_null(), "{plain_item}");
}

/// T-12 (ADR-0075 §7 y §9): `akctl halt`, `akctl resume-all`, encabezado en `akctl status`
/// (texto saneado y `--json`), idempotencia, códigos de salida (0, 2, 3, 4, 1) y respaldo
/// `--direct --actor` directo a Postgres sin `ak-server`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_resume_status_and_direct_backup(pool: PgPool) {
    let pool = own_pool(pool).await;
    let env = Env::new(&pool).await;
    let read = env.key("lector", &[Scope::Read]).await;
    let operate = env.key("mikel", &[Scope::Read, Scope::Operate]).await;

    // Errores de uso (código 2).
    for bad in [
        &["halt"][..],
        &["halt", "--reason", "   "][..],
        &["halt", "--reason", "ok", "--actor", "mikel"][..],
        &["halt", "--reason", "ok", "--direct"][..],
        &["resume-all", "--actor", "mikel"][..],
        &["resume-all", "--direct"][..],
        &["resume-all", "--reason", "   "][..],
    ] {
        akctl(&[], bad).await.expect(EXIT_USAGE);
    }
    let too_long = "x".repeat(501);
    akctl(&[], &["halt", "--reason", &too_long])
        .await
        .expect(EXIT_USAGE);

    // --direct sin AK_OPERATOR_DATABASE_URL → error de configuración (2).
    akctl(
        &[],
        &[
            "halt",
            "--reason",
            "emergencia",
            "--direct",
            "--actor",
            "mikel",
        ],
    )
    .await
    .expect(EXIT_USAGE);

    // Auth y scopes por la API: 401 → 3, 403 → 4.
    env.api(Some("ak_invalida_secreto"), &["halt", "--reason", "x"])
        .await
        .expect(EXIT_UNAUTHENTICATED);
    env.api(Some(&read), &["halt", "--reason", "x"])
        .await
        .expect(EXIT_FORBIDDEN);
    env.api(Some(&read), &["resume-all"])
        .await
        .expect(EXIT_FORBIDDEN);

    // `resume-all` cuando nunca estuvo parada → idempotente (código 0).
    let idle_resume = env.api(Some(&operate), &["resume-all"]).await;
    assert!(
        idle_resume
            .expect(EXIT_OK)
            .stdout
            .contains("ya estaba operativa"),
        "{}",
        idle_resume.stdout
    );

    // `halt` con secuencias de escape en el motivo → código 0 y salida saneada.
    let hostile_reason = "bucle\x1b[31m caro\x1b[0m\nen dev";
    let halted = env
        .api(Some(&operate), &["halt", "--reason", hostile_reason])
        .await;
    let out = &halted.expect(EXIT_OK).stdout;
    assert!(out.contains("plataforma parada"), "{out}");
    assert!(out.contains("bucle caro en dev"), "{out}");
    assert!(!out.contains('\x1b'), "{out:?}");

    // Repetir `halt` → código 0 idempotente.
    let repeated = env
        .api(Some(&operate), &["halt", "--reason", "otro", "--json"])
        .await;
    let repeated_json = repeated.expect(EXIT_OK).json();
    assert_eq!(repeated_json["halted"], true);
    assert_eq!(repeated_json["changed"], false);

    // `akctl status` en texto muestra el encabezado al principio y saneado.
    let status_text = env.api(Some(&read), &["status"]).await;
    let first_line = status_text
        .expect(EXIT_OK)
        .stdout
        .lines()
        .next()
        .unwrap_or("");
    assert!(
        first_line.starts_with("PLATAFORMA PARADA desde "),
        "primera línea: {first_line:?}"
    );
    assert!(
        first_line.contains("por mikel: bucle caro en dev"),
        "{first_line:?}"
    );
    assert!(!first_line.contains('\x1b'), "{first_line:?}");

    // `akctl status --json` expone `stats.platform_halt`.
    let status_json = env
        .api(Some(&read), &["status", "--json"])
        .await
        .expect(EXIT_OK)
        .json();
    assert_eq!(status_json["stats"]["platform_halt"]["halted"], true);
    assert_eq!(status_json["stats"]["platform_halt"]["by"], "mikel");

    // `akctl resume-all` levanta la parada (código 0).
    let resumed = env
        .api(
            Some(&operate),
            &["resume-all", "--reason", "resuelto", "--json"],
        )
        .await;
    let resumed_json = resumed.expect(EXIT_OK).json();
    assert_eq!(resumed_json["halted"], false);
    assert_eq!(resumed_json["changed"], true);

    // `akctl status` ya no muestra el encabezado.
    let status_after = env.api(Some(&read), &["status"]).await;
    assert!(
        !status_after
            .expect(EXIT_OK)
            .stdout
            .contains("PLATAFORMA PARADA"),
        "{}",
        status_after.stdout
    );

    // Respaldo `--direct --actor` sin `ak-server` (usando el usuario LOGIN de operador).
    let op_url = url_for("AK_OPERATOR_DATABASE_URL", &pool);
    let tenant_str = env.tenant.as_uuid().to_string();
    let direct_env = [
        ("AK_OPERATOR_DATABASE_URL", op_url),
        ("AK_TENANT_ID", tenant_str.clone()),
    ];
    let d_halt = akctl(
        &direct_env,
        &[
            "halt",
            "--reason",
            "server caído",
            "--direct",
            "--actor",
            "guardia",
            "--json",
        ],
    )
    .await;
    let d_halt_json = d_halt.expect(EXIT_OK).json();
    assert_eq!(d_halt_json["halted"], true);
    assert_eq!(d_halt_json["changed"], true);
    assert_eq!(d_halt_json["by"], "guardia");
    assert!(d_halt_json["key_prefix"].is_null());

    // Verificar en SQL que `via` es `{"channel": "direct_db"}` y `key_id IS NULL`.
    let (via, key_id): (Value, Option<Uuid>) = sqlx::query_as(
        "SELECT via, key_id FROM platform_halts WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(env.tenant.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(via["channel"], "direct_db");
    assert!(key_id.is_none());

    // Con la URL de la aplicación en `--direct`, Postgres rechaza (42501 → EXIT_FAILURE).
    let app_direct_env = [
        ("AK_OPERATOR_DATABASE_URL", env.app_url.clone()),
        ("AK_TENANT_ID", tenant_str),
    ];
    akctl(
        &app_direct_env,
        &["resume-all", "--direct", "--actor", "guardia"],
    )
    .await
    .expect(EXIT_FAILURE);

    // Reanudar con `--direct` y el operador real → código 0.
    let d_resume = akctl(
        &direct_env,
        &["resume-all", "--direct", "--actor", "guardia", "--json"],
    )
    .await;
    let d_resume_json = d_resume.expect(EXIT_OK).json();
    assert_eq!(d_resume_json["halted"], false);
    assert_eq!(d_resume_json["changed"], true);
    assert_eq!(d_resume_json["by"], "guardia");
}

/// T-18c-1 (ADR-0077 §7): `akctl issues --state awaiting_pr` filtra el estado nuevo y el error
/// de uso para un estado inválido menciona `awaiting_pr`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn akctl_issues_filters_awaiting_pr_and_help_mentions_it(pool: PgPool) {
    let env = Env::new(&pool).await;
    let read = env.key("ana", &[Scope::Read]).await;

    let issue_id = new_issue(&pool, env.tenant, "esperando revision PR")
        .await
        .id
        .as_uuid();
    for next in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed', 3)
         RETURNING id",
    )
    .bind(env.tenant.as_uuid())
    .bind(issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased', now())
         RETURNING id",
    )
    .bind(env.tenant.as_uuid())
    .bind(job_id)
    .bind(issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now() WHERE id = $1",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict)
         VALUES ($1, $2, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(run_id)
    .bind(issue_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(issue_id)
        .execute(&pool)
        .await
        .unwrap();

    let filtered = env
        .api(Some(&read), &["issues", "--state", "awaiting_pr", "--json"])
        .await
        .expect(EXIT_OK)
        .json();
    let arr = filtered.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], issue_id.to_string());
    assert_eq!(arr[0]["state"], "awaiting_pr");
    assert_eq!(arr[0]["pr_review_rounds"], 0);
    assert_eq!(arr[0]["max_pr_review_rounds"], 5);

    let invalid = env
        .api(Some(&read), &["issues", "--state", "dormido"])
        .await;
    assert_eq!(invalid.code, EXIT_USAGE);
    assert!(
        invalid.stderr.contains("awaiting_pr"),
        "stderr debe mencionar awaiting_pr: {}",
        invalid.stderr
    );
}
