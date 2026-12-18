//! T-05 (ADR-0074 §1): cruce entre `publish_credential` del registro de repositorios y
//! `credentials` declaradas por los roles cargados al arrancar el worker.

mod common;

use ak_policy::repos::RepoRegistry;
use ak_store::PgPool;
use ak_telemetry::Metrics;
use ak_worker::{Worker, WorkerError};
use common::{load_credential_catalog, setup, write_role_with_credentials};

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_declared_in_role_prevents_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config.repos = RepoRegistry::parse(
        r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
publish_credential = "github-dev"
"#,
    )
    .unwrap();

    let app_opts = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app_pool = ak_store::connect_with(app_opts, 2).await.unwrap();
    let err = match Worker::new(s.config, app_pool, Metrics::new().unwrap()).await {
        Ok(_) => panic!("el worker no debería arrancar con publish_credential en un rol"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            WorkerError::Roles { ref message, .. }
                if message.contains("dev")
                    && message.contains("limceron-lang/limceron")
                    && message.contains("github-dev")
        ),
        "error inesperado: {err}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn disjoint_publish_credential_allows_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", "ghs_test_secret_0123456789");
    load_credential_catalog(&pool).await;
    s.config.repos = RepoRegistry::parse(
        r#"
[repos."limceron-lang/limceron"]
origin = "https://github.com/limceron-lang/limceron.git"
default_branch = "main"
publish_credential = "limceron-push"
"#,
    )
    .unwrap();

    let app_opts = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let app_pool = ak_store::connect_with(app_opts, 2).await.unwrap();
    Worker::new(s.config, app_pool, Metrics::new().unwrap())
        .await
        .expect("sin coincidencia entre publish_credential y roles, el worker arranca");
}
