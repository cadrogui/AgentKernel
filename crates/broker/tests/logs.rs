#![forbid(unsafe_code)]
//! Los secretos que emite el broker nunca llegan a los logs (invariante 5). Va en su propio
//! binario de test (L-100, L-121): el subscriber de `tracing` es por hilo y el caché de interés
//! de los callsites es global.

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_broker::{Broker, BrokerError, Catalog, IssueRequest, StaticProvider};
use ak_domain::RunId;
use ak_policy::PolicyEngine;
use ak_store::{PgPool, credentials};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

async fn run(owner: &PgPool, role: &str) -> RunId {
    let tenant = Uuid::new_v4();
    let issue: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
         VALUES ($1, 'x', 'R1', $2, gen_random_uuid()) RETURNING id",
    )
    .bind(tenant)
    .bind(role)
    .fetch_one(owner)
    .await
    .unwrap();
    let job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts) VALUES ($1, $2, $3, 3)
         RETURNING id",
    )
    .bind(tenant)
    .bind(issue)
    .bind(role)
    .fetch_one(owner)
    .await
    .unwrap();
    let run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at)
         VALUES ($1, $2, $3, $4, 'w', 'open', now()) RETURNING id",
    )
    .bind(tenant)
    .bind(job)
    .bind(issue)
    .bind(role)
    .fetch_one(owner)
    .await
    .unwrap();
    RunId::from_uuid(run)
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn secrets_never_reach_the_logs(pool: PgPool) {
    let policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    let engine = Arc::new(PolicyEngine::load_dir(&policies).unwrap());
    let app = ak_store::connect_with(
        ak_store::app_options_for(&pool.connect_options()).unwrap(),
        2,
    )
    .await
    .unwrap();
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = app.acquire().await.unwrap();
    ak_store::policies::record_version(&mut conn, "unknown", engine.digest(), &engine.policy_ids())
        .await
        .unwrap();
    drop(conn);
    let mut conn = admin.acquire().await.unwrap();
    for spec in Catalog::load_dir(&policies).unwrap().specs() {
        credentials::catalog_set(&mut conn, &spec.to_entry(), "ana")
            .await
            .unwrap();
    }
    drop(conn);

    let token = format!("ghs_logcheck_{}", Uuid::new_v4().simple());
    let provider = StaticProvider::from_vars(
        &["github-dev"],
        [("AK_CRED_GITHUB_DEV".to_owned(), token.clone())],
    );
    let broker = Broker::new(app.clone(), engine, "dev").with_provider(Arc::new(provider));
    let dev = run(&pool, "dev").await;
    let reviewer = run(&pool, "reviewer").await;
    let sre = run(&pool, "sre").await;
    let request = |run_id, name| IssueRequest {
        run_id,
        name,
        run_max: Duration::from_secs(3600),
        approval_id: None,
    };

    let logs = Captured::default();
    let subscriber = ak_telemetry::subscriber(EnvFilter::new("trace"), logs.clone(), None);
    let _guard = tracing::subscriber::set_default(subscriber);

    let cred = broker.issue(&request(dev, "github-dev")).await.unwrap();
    assert_eq!(cred.secret().expose(), &token);
    tracing::info!(credential = ?cred, secret = %cred.secret(), "emitida");
    let denied = broker.issue(&request(reviewer, "github-dev")).await;
    assert!(matches!(denied, Err(BrokerError::Denied { .. })));
    let missing = broker.issue(&request(sre, "aws-readonly")).await;
    assert!(matches!(missing, Err(BrokerError::Provider(_))));
    broker.revoke_run(dev).await.unwrap();

    let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(captured.contains("broker.denied"), "{captured}");
    assert!(captured.contains("emitida"), "{captured}");
    assert!(!captured.contains(&token), "el secreto llegó a los logs");
}
