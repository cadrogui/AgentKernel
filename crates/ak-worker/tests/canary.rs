//! E8-S2 (ADR-0058): canary y rollback automático de punta a punta en el worker. `claude`
//! FALSO, `kubectl` FALSO (`crates/verifiers/tests/fixtures/fake-kubectl`, estado en archivos),
//! Prometheus FALSO local (axum) y el broker real con el proveedor estático. Nunca un clúster,
//! un Prometheus ni una forja reales.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ak_domain::IssueState;
use ak_scheduler::JobOutcome;
use ak_store::PgPool;
use axum::extract::{Query, State};
use axum::routing::get;
use common::{ROLE, count, issue, load_credential_catalog, new_issue, setup, worker, write_role};

/// Token de la credencial del canary (en el test, `github-dev` del catálogo real, que `dev`
/// puede pedir; en producción, una credencial propia del clúster).
const TOKEN: &str = "ghs_e8s2-token-del-canary-0123456789";

/// Prometheus falso: devuelve los valores en orden (el último se repite).
#[derive(Clone, Default)]
struct FakeProm {
    values: Arc<Mutex<Vec<f64>>>,
    queries: Arc<Mutex<Vec<String>>>,
}

async fn query(
    State(prom): State<FakeProm>,
    Query(params): Query<std::collections::BTreeMap<String, String>>,
) -> axum::Json<serde_json::Value> {
    prom.queries
        .lock()
        .unwrap()
        .push(params.get("query").cloned().unwrap_or_default());
    let value = {
        let mut values = prom.values.lock().unwrap();
        if values.len() > 1 {
            values.remove(0)
        } else {
            values.first().copied().unwrap_or(0.0)
        }
    };
    axum::Json(serde_json::json!({
        "status": "success",
        "data": { "resultType": "vector", "result": [ { "metric": {}, "value": [1.0, value.to_string()] } ] }
    }))
}

impl FakeProm {
    async fn serve(&self, values: Vec<f64>) -> String {
        *self.values.lock().unwrap() = values;
        let app = axum::Router::new()
            .route("/api/v1/query", get(query))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

/// Clúster falso: `<dir>/bin/kubectl` y su estado en `<dir>/state`.
struct Cluster {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Cluster {
    fn new(revision: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("state")).unwrap();
        let kubectl = root.join("bin/kubectl");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../verifiers/tests/fixtures/fake-kubectl"),
            &kubectl,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&kubectl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let this = Self { _dir: dir, root };
        this.set("token", TOKEN);
        this.set("revision", &revision.to_string());
        // El agente "despliega" después de que se fijó la revisión.
        this.set("bump_after_first_get", "1");
        this
    }

    fn set(&self, file: &str, value: &str) {
        std::fs::write(self.root.join("state").join(file), value).unwrap();
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.root.join("state/calls.log")).unwrap_or_default()
    }

    fn bin(&self) -> PathBuf {
        self.root.join("bin")
    }
}

fn write_canary_role(roles: &tempfile::TempDir, window_secs: u64) {
    write_role(
        roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[verifiers]]\n\
             name = \"canary\"\n\
             kind = \"canary\"\n\
             namespace = \"prod\"\n\
             deployment = \"api\"\n\
             server = \"https://k8s.example.internal:6443\"\n\
             credential = \"github-dev\"\n\
             rollout_timeout_secs = 5\n\
             window_secs = {window_secs}\n\
             interval_secs = 1\n\
             slo = [{{ name = \"error_rate\", query = \"sum(rate(http_requests_total{{code=~'5..'}}[1m]))\", max = 0.01 }}]\n"
        ),
    );
}

async fn canary_setup(
    pool: &PgPool,
    cluster: &Cluster,
    prom_values: Vec<f64>,
) -> (common::Setup, FakeProm) {
    canary_setup_with_window(pool, cluster, prom_values, 2).await
}

async fn canary_setup_with_window(
    pool: &PgPool,
    cluster: &Cluster,
    prom_values: Vec<f64>,
    window_secs: u64,
) -> (common::Setup, FakeProm) {
    let mut s = setup("success", None);
    write_canary_role(&s.roles, window_secs);
    load_credential_catalog(pool).await;
    s.config.static_credentials.set("AK_CRED_GITHUB_DEV", TOKEN);
    let path = format!(
        "{}:{}",
        cluster.bin().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    s.config.agent_env.set("PATH", path);
    let prom = FakeProm::default();
    s.config.prometheus_url = Some(prom.serve(prom_values).await);
    (s, prom)
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Ninguna credencial queda vigente; dos emisiones (fijar y verificar), las dos revocadas
/// como `verification_done`, y el secreto en ningún evento.
async fn assert_credentials_closed(pool: &PgPool) {
    let rows: Vec<(bool, Option<String>)> = sqlx::query_as(
        "SELECT verification, revoke_reason FROM credentials_issued ORDER BY issued_at",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        rows,
        [
            (false, Some("verification_done".to_owned())),
            (true, Some("verification_done".to_owned())),
        ]
    );
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(TOKEN)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
    let in_verdicts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM verifications WHERE verdict::text LIKE '%' || $1 || '%'",
    )
    .bind(TOKEN)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(in_verdicts, 0);
}

/// Criterio 2: un deploy sano pasa al terminar la ventana y queda `deploy.healthy`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn healthy_deploy_passes_and_records_deploy_healthy(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (s, prom) = canary_setup(&pool, &cluster, vec![0.001]).await;
    let id = new_issue(&pool, "Deploy sano", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::Completed));
    let verdict = reports[0].verdict.clone().unwrap();
    assert!(verdict.passed, "{verdict:?}");
    assert_eq!(verdict.checks[0].kind, "canary");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let healthy = events_of(&pool, "deploy.healthy").await;
    assert_eq!(healthy.len(), 1);
    assert_eq!(healthy[0]["deployment"], "api");
    assert_eq!(healthy[0]["pinned_revision"], 3);
    assert_eq!(healthy[0]["deployed_revision"], 4);
    assert_eq!(healthy[0]["issue_id"], id.as_uuid().to_string());
    assert!(events_of(&pool, "deploy.rolled_back").await.is_empty());
    assert!(!cluster.calls().contains("rollout undo"));
    assert!(prom.queries.lock().unwrap().len() >= 2);
    assert_credentials_closed(&pool).await;
}

/// Criterios 1 y 3: el error sube por encima del umbral en la ventana → rollback solo, el issue
/// vuelve a `queued` con el veredicto y no hay ninguna aprobación humana de por medio.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn error_rate_above_threshold_rolls_back_and_requeues_without_humans(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (s, _prom) = canary_setup(&pool, &cluster, vec![0.001, 0.3]).await;
    let id = new_issue(&pool, "Deploy roto", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let mut report = None;
    for _ in 0..5 {
        if let Some(run) = w.tick().await.unwrap().runs.pop() {
            report = Some(run);
            break;
        }
    }
    let report = report.expect("una corrida");

    let verdict = report.verdict.clone().unwrap();
    assert!(!verdict.passed);
    assert_eq!(
        verdict.checks[0].reason,
        Some(ak_verifiers::FailReason::DeployUnhealthy)
    );
    assert_eq!(verdict.checks[0].evidence["outcome"], "rolled_back");
    assert!(
        cluster
            .calls()
            .contains("rollout undo deployment/api -n prod --to-revision=3"),
        "{}",
        cluster.calls()
    );
    let issue_row = issue(&pool, id).await;
    assert_eq!(issue_row.state, IssueState::Queued);
    let rolled = events_of(&pool, "deploy.rolled_back").await;
    assert_eq!(rolled.len(), 1);
    assert_eq!(rolled[0]["cause"]["cause"], "slo_breach");
    assert_eq!(rolled[0]["cause"]["slo"], "error_rate");
    // El veredicto quedó para el wake siguiente (L2).
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored["checks"][0]["reason"], "deploy_unhealthy");
    // Sin humanos: ninguna aprobación pedida ni decidida.
    assert_eq!(count(&pool, "SELECT count(*) FROM approvals").await, 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind LIKE 'approval.%'"
        )
        .await,
        0
    );
    assert_credentials_closed(&pool).await;
}

/// Un rol con canary no arranca sin Prometheus (los SLO de la ventana).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_refuses_a_canary_without_prometheus(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (mut s, _prom) = canary_setup(&pool, &cluster, vec![0.0]).await;
    s.config.prometheus_url = None;
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no arranca");
    assert!(err.to_string().contains("AK_PROMETHEUS_URL"), "{err}");
}

/// L-340: el tope de emisiones por verificación de la base coincide con el de Rust.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verification_credential_cap_matches_the_database(pool: PgPool) {
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('issue_verification_credential(uuid, text, text, text[])'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        def.contains(&format!(
            "c_max_issues CONSTANT bigint := {};",
            ak_broker::MAX_ISSUES_PER_VERIFICATION
        )),
        "{def}"
    );
}

/// Guardas de la base (L-067, L-350): la credencial de un verificador solo con la verificación
/// de esa corrida en curso, nunca R3, con tope, y se revoca sola al cerrarse la verificación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verification_credentials_are_guarded_by_the_database(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (s, _prom) = canary_setup_with_window(&pool, &cluster, vec![0.0], 6).await;
    new_issue(&pool, "Deploy vigilado", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let running = tokio::spawn(async move { w.run_until_idle().await });

    let app = common::app_pool(&pool).await;
    // Espera a que el canary esté dentro de la ventana (su credencial ya emitida).
    let mut run_id = None;
    for _ in 0..200 {
        run_id = sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT run_id FROM credentials_issued WHERE verification",
        )
        .fetch_optional(&pool)
        .await
        .unwrap();
        if run_id.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let run_id = ak_domain::RunId::from_uuid(run_id.expect("el canary pidió su credencial"));
    let digest: String = sqlx::query_scalar("SELECT digest FROM policy_versions LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let policies = vec!["credentials/credentials-by-role".to_owned()];
    let mut conn = app.acquire().await.unwrap();
    let code = |err: ak_store::StoreError| match err {
        ak_store::StoreError::Db(e) => e
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        other => panic!("{other:?}"),
    };
    // R3 nunca, aunque la verificación esté en curso.
    let r3 = ak_store::credentials::issue_verification(
        &mut conn,
        run_id,
        "vault-admin",
        &digest,
        &policies,
    )
    .await
    .unwrap_err();
    assert_eq!(code(r3).as_deref(), Some("42501"));
    // Una de más que nadie revoca: la cierra la base al terminar la verificación.
    let orphan = ak_store::credentials::issue_verification(
        &mut conn,
        run_id,
        "github-dev",
        &digest,
        &policies,
    )
    .await
    .unwrap();
    // Tope por verificación (con la del canary ya van dos).
    for _ in 2..ak_broker::MAX_ISSUES_PER_VERIFICATION {
        ak_store::credentials::issue_verification(
            &mut conn,
            run_id,
            "github-dev",
            &digest,
            &policies,
        )
        .await
        .unwrap();
    }
    let capped = ak_store::credentials::issue_verification(
        &mut conn,
        run_id,
        "github-dev",
        &digest,
        &policies,
    )
    .await
    .unwrap_err();
    assert_eq!(code(capped).as_deref(), Some("54000"));
    drop(conn);

    let reports = running.await.unwrap().unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let reason: Option<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE id = $1")
            .bind(orphan.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason.as_deref(), Some("verification_done"));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    // Cerrada la verificación, ya no se emite nada para esa corrida.
    let mut conn = app.acquire().await.unwrap();
    let late = ak_store::credentials::issue_verification(
        &mut conn,
        run_id,
        "github-dev",
        &digest,
        &policies,
    )
    .await
    .unwrap_err();
    assert_eq!(code(late).as_deref(), Some("42501"));
}

/// QA de E8-S2: una corrida que reanuda (E4-S4) después de un rollback no puede usar la revisión
/// que fijó la corrida dueña del directorio. En Kubernetes, `rollout undo --to-revision=N`
/// renumera la revisión N, que deja de existir en el historial: revertir otra vez a la revisión
/// vieja fallaría y dejaría puesto el deploy roto. El canary se fija en cada corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_resumed_run_pins_the_canary_again(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (s, _prom) = canary_setup(&pool, &cluster, vec![0.001, 0.3]).await;
    new_issue(&pool, "Deploy roto dos veces", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let mut runs = Vec::new();
    for _ in 0..10 {
        if runs.len() == 1 && !cluster.root.join("state/bump_after_first_get").exists() {
            // La segunda corrida vuelve a desplegar (sobre la revisión 5 del rollback).
            cluster.set("bump_after_first_get", "1");
        }
        runs.extend(w.tick().await.unwrap().runs);
        if runs.len() == 2 {
            break;
        }
    }
    assert_eq!(runs.len(), 2, "{runs:?}");
    let (mode, pins): (Option<String>, Option<serde_json::Value>) =
        sqlx::query_as("SELECT wake_mode, base_pins FROM runs WHERE id = $1")
            .bind(runs[1].run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(mode.as_deref(), Some("resume"), "el caso es la reanudación");
    let calls = cluster.calls();
    assert!(
        calls.contains("--to-revision=3"),
        "primer rollback a la fijada: {calls}"
    );
    assert!(
        calls.contains("--to-revision=5"),
        "el segundo rollback va a la revisión de antes de la segunda corrida ({pins:?}): {calls}"
    );
}

/// T-13b (ADR-0075 §2 y §5): si entra una parada de emergencia durante la ventana del canary, el
/// verificador se corta por `halt_cancel`, ejecuta `rollout undo` a la revisión fijada (gracias a
/// la excepción de `issue_verification_credential`) y el issue vuelve `verifying → queued` con
/// `requeue_reason = platform_halted`, sin veredicto ni intento.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn canary_cut_by_platform_halt_still_rolls_back(pool: PgPool) {
    let cluster = Cluster::new(3);
    let (mut s, _prom) = canary_setup_with_window(&pool, &cluster, vec![0.001], 30).await;
    s.config.halt_poll_interval = std::time::Duration::from_millis(50);
    let id = new_issue(&pool, "Deploy cortado por parada", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let running = tokio::spawn(async move { w.tick().await });

    // Hito: el canary ya entró a `rollout status` (fase de verificación viva).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !cluster.calls().contains("rollout status") {
        assert!(
            std::time::Instant::now() < deadline,
            "el canary no llegó a rollout status; calls: {}",
            cluster.calls()
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    {
        let mut op = pool.acquire().await.unwrap();
        ak_store::platform_halts::halt(
            &mut op,
            ak_domain::TenantId::INTERNAL,
            &ak_domain::HumanId::new("ana"),
            "parada durante canary",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    }

    let tick = running.await.unwrap().unwrap();
    assert_eq!(tick.runs.len(), 1, "{tick:?}");
    let r = &tick.runs[0];
    assert_eq!(r.issue_state, Some(IssueState::Queued));
    assert!(r.verdict.is_none(), "sin veredicto al cortar por parada");
    assert!(!r.lease_lost);

    let calls = cluster.calls();
    assert!(
        calls.contains("rollout undo") && calls.contains("--to-revision=3"),
        "el canary debe revertir a la revisión fijada al cortarse por parada: {calls}"
    );
    let iss = issue(&pool, id).await;
    assert_eq!(iss.state, IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(ak_store::issues::RequeueReason::PlatformHalted)
    );
    assert_eq!(iss.attempts, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM verifications").await,
        0,
        "no debe quedar veredicto"
    );
    assert_credentials_closed(&pool).await;
}

/// RH-26 (1): de punta a punta en el worker, si `rollout undo` termina con otro
/// `pod-template-hash`, falla cerrado como `rollback_failed` y emite `deploy.rollback_failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rollback_hash_mismatch_fails_closed_end_to_end(pool: PgPool) {
    let cluster = Cluster::new(3);
    cluster.set("hash.3", "good3hash");
    cluster.set("undo_wrong_hash", "bad99hash");
    let (s, _prom) = canary_setup(&pool, &cluster, vec![0.001, 0.4]).await;
    let id = new_issue(&pool, "Deploy con rollback desfasado", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let mut report = None;
    for _ in 0..5 {
        if let Some(run) = w.tick().await.unwrap().runs.pop() {
            report = Some(run);
            break;
        }
    }
    let report = report.expect("una corrida");
    let verdict = report.verdict.clone().unwrap();
    assert!(!verdict.passed);
    assert_eq!(
        verdict.checks[0].reason,
        Some(ak_verifiers::FailReason::RollbackFailed),
        "{verdict:?}"
    );
    assert_eq!(verdict.checks[0].evidence["outcome"], "rollback_failed");
    assert_eq!(
        verdict.checks[0].evidence["rollback"]["hash_matched"],
        false
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
    let failed = events_of(&pool, "deploy.rollback_failed").await;
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["pinned_hash"], "good3hash");
    let lock_state: String =
        sqlx::query_scalar("SELECT state FROM canary_deployments WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lock_state, "rollback_failed");
    assert_credentials_closed(&pool).await;
}

/// RH-26 (3): un worker muere en medio de la ventana canary (sin reportar éxito ni rollback);
/// al vencer el lease, otro worker reclama el canary, ejecuta el rollback idempotente verificando
/// el `pod-template-hash` previo, emite `deploy.rolled_back`, cierra el veredicto y libera el
/// candado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn dead_worker_mid_canary_window_is_rolled_back_on_recovery(pool: PgPool) {
    let cluster = Cluster::new(3);
    cluster.set("hash.3", "stable3hash");
    let (mut s, _prom) = canary_setup_with_window(&pool, &cluster, vec![0.001], 30).await;
    s.config.lease_ttl = std::time::Duration::from_secs(2);
    s.config.lease_grace = std::time::Duration::from_secs(1);
    let id = new_issue(&pool, "Worker muerto en ventana canary", None, 3).await;

    let mut cfg1 = s.config.clone();
    cfg1.worker_id = "worker-muerto".to_owned();
    let mut w1 = worker(&pool, cfg1).await;
    let dead_task = tokio::spawn(async move { w1.tick().await });

    // Espera a que el canary haya tomado el candado en Postgres y esté dentro de la ventana.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let run_id = loop {
        if let Some(rid) = sqlx::query_scalar::<_, uuid::Uuid>(
            "SELECT run_id FROM canary_deployments WHERE state = 'active'",
        )
        .fetch_optional(&pool)
        .await
        .unwrap()
            && cluster.calls().contains("rollout status")
        {
            break rid;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "el canary no llegó a la ventana; calls: {}",
            cluster.calls()
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    };

    // Simula la muerte abrupta del worker en medio de la ventana.
    dead_task.abort();
    let _ = dead_task.await;

    // El deploy quedó en revisión 4, el issue en `verifying` y el candado en `active`.
    assert_eq!(issue(&pool, id).await.state, IssueState::Verifying);
    assert!(
        !cluster.calls().contains("rollout undo"),
        "el worker muerto no ejecutó rollback: {}",
        cluster.calls()
    );

    // Expiramos el lease del worker muerto para simular el paso del TTL + gracia.
    sqlx::query(
        "UPDATE verification_leases SET lease_until = now() - interval '30 seconds' WHERE run_id = $1",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();

    // Arranca un segundo worker vivo y barre: recupera el canary, revierte al hash fijado y
    // cierra la verificación.
    let mut cfg2 = s.config.clone();
    cfg2.worker_id = "worker-recuperador".to_owned();
    // Evitamos que el tick vuelva a despachar el issue recién reencolado en la misma vuelta
    // (ya se corrió 1 vez hoy con `worker-muerto`).
    cfg2.max_runs_per_day = 1;
    let mut w2 = worker(&pool, cfg2).await;
    w2.tick().await.unwrap();

    let calls = cluster.calls();
    assert!(
        calls.contains("rollout undo deployment/api -n prod --to-revision=3"),
        "el worker recuperador debe revertir a la revisión fijada: {calls}"
    );
    let lock_state: String =
        sqlx::query_scalar("SELECT state FROM canary_deployments WHERE run_id = $1")
            .bind(run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lock_state, "rolled_back");
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    let rolled = events_of(&pool, "deploy.rolled_back").await;
    assert_eq!(rolled.len(), 1, "{rolled:?}");
    assert_eq!(rolled[0]["pinned_revision"], 3);
    assert_eq!(rolled[0]["pinned_hash"], "stable3hash");

    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT verdict FROM verifications WHERE run_id = $1")
            .bind(run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored["checks"][0]["reason"], "verification_lost");
    assert_eq!(stored["checks"][0]["evidence"]["rolled_back"], true);
    assert_eq!(
        stored["checks"][0]["evidence"]["rollback"]["hash_matched"],
        true
    );
    assert_eq!(
        stored["checks"][0]["evidence"]["rollback"]["observed_pod_template_hash"],
        "stable3hash"
    );
    // Ninguna credencial vigente tras la recuperación.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
}

/// RH-26 B4: tras `rollback_failed`, un segundo wake (u otro issue en cola) sobre el mismo
/// deployment NO fija el hash roto como `pinned_hash` ni apila un segundo canary encima.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn second_wake_after_rollback_failed_does_not_poison_pinned_hash_or_stack_canary(
    pool: PgPool,
) {
    let cluster = Cluster::new(3);
    cluster.set("hash.3", "good3hash");
    cluster.set("hash.4", "broken4hash");
    cluster.set("undo_fail", "1");
    let (s, _prom) = canary_setup(&pool, &cluster, vec![0.001, 0.4, 0.001]).await;
    let id = new_issue(&pool, "Deploy con rollback fallido", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Primer wake: despliega rev 4 (`broken4hash`), falla SLO, falla `rollout undo` ->
    // `rollback_failed` y el issue vuelve a `queued`.
    let mut first_report = None;
    for _ in 0..5 {
        if let Some(run) = w.tick().await.unwrap().runs.pop() {
            first_report = Some(run);
            break;
        }
    }
    let first = first_report.expect("primera corrida");
    assert_eq!(
        first.verdict.as_ref().unwrap().checks[0].reason,
        Some(ak_verifiers::FailReason::RollbackFailed)
    );
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);

    // Segundo wake con el clúster todavía en el hash roto (`broken4hash`): `pin_base` debe
    // rechazar fijar `broken4hash` como base sana y no debe abrir otra fila en
    // `canary_deployments`.
    let mut second_report = None;
    for _ in 0..5 {
        if let Some(run) = w.tick().await.unwrap().runs.pop() {
            second_report = Some(run);
            break;
        }
    }
    let second = second_report.expect("segunda corrida");
    let verdict = second.verdict.clone().unwrap();
    assert!(!verdict.passed, "{verdict:?}");
    assert_eq!(
        verdict.checks[0].reason,
        Some(ak_verifiers::FailReason::CanaryUnavailable),
        "{verdict:?}"
    );
    assert_eq!(
        verdict.checks[0].evidence["cause"]["cause"], "base_unpinned",
        "{verdict:?}"
    );
    assert!(
        verdict.checks[0].evidence["cause"]["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("rollback_failed"),
        "{verdict:?}"
    );
    // Solo debe existir la fila original de `canary_deployments` (no se apiló un segundo canary).
    assert_eq!(
        count(&pool, "SELECT count(*) FROM canary_deployments").await,
        1
    );
}
