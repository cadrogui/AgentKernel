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

/// T-16a: si la `publish_credential` aparece como `api_key_credential` de algún perfil del rol,
/// el worker tampoco arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_in_profile_api_key_prevents_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[profiles]]\n\
             name = \"dev-api\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"anthropic_api\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             api_key_credential = \"limceron-push\"\n",
            common::ROLE
        ),
    );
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
    let err = match Worker::new(s.config, app_pool, Metrics::new().unwrap()).await {
        Ok(_) => {
            panic!("el worker no debería arrancar con publish_credential en api_key_credential")
        }
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            WorkerError::Roles { ref message, .. }
                if message.contains("dev")
                    && message.contains("limceron-lang/limceron")
                    && message.contains("limceron-push")
        ),
        "error inesperado: {err}"
    );
}

/// T-16a: un brazo de experimento no puede introducir la `publish_credential` en `profiles`
/// (tanto `load_variants` como `check_publish_credentials` impiden arrancar).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_in_experiment_arm_prevents_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n",
            common::ROLE
        ),
    );
    s.config.experiments = ak_worker::experiments::Experiments::parse(
        r#"
[[experiments]]
id = "exp-publish-cred"
role = "dev"
enabled = true
[[experiments.arms]]
name = "control"
weight = 1
[[experiments.arms]]
name = "with-publish"
weight = 1
[experiments.arms.overrides]
profiles = [
  { name = "dev-subscription", harness = "claude_code_cli", provider = "subscription", model = "claude-sonnet-5-5", max_turns = 20 },
  { name = "dev-api", harness = "claude_code_cli", provider = "anthropic_api", model = "claude-sonnet-5-5", max_turns = 20, api_key_credential = "limceron-push" },
]
"#,
    )
    .unwrap();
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
    let err = match Worker::new(s.config, app_pool, Metrics::new().unwrap()).await {
        Ok(_) => panic!("el worker no debería arrancar con publish_credential en un brazo"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            WorkerError::Roles { ref message, .. } if message.contains("limceron-push")
        ),
        "error inesperado: {err}"
    );
}

/// H7: si la `publish_credential` de algún repo aparece en un verificador `canary` de algún rol,
/// el worker no arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_in_canary_verifier_prevents_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.prometheus_url = Some("http://127.0.0.1:9090".to_owned());
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[verifiers]]\n\
             name = \"deploy-canary\"\n\
             kind = \"canary\"\n\
             namespace = \"prod\"\n\
             deployment = \"api\"\n\
             server = \"https://k8s.example.invalid\"\n\
             credential = \"limceron-push\"\n\
             window_secs = 30\n\
             interval_secs = 5\n\
             rollout_timeout_secs = 60\n\
             [[verifiers.slo]]\n\
             name = \"errors\"\n\
             query = \"up\"\n\
             max = 0.05\n",
            common::ROLE
        ),
    );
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
    let err = match Worker::new(s.config, app_pool, Metrics::new().unwrap()).await {
        Ok(_) => panic!("el worker no debería arrancar con publish_credential en canary"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            WorkerError::Roles { ref message, .. }
                if message.contains("canary")
                    && message.contains("limceron-push")
                    && message.contains("limceron-lang/limceron")
        ),
        "error inesperado: {err}"
    );
}

/// H7: si la `publish_credential` de algún repo aparece en `[merge]` de algún rol, el worker no
/// arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_in_merge_spec_prevents_worker_startup(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.github_self_logins = vec!["ak-bot".to_owned()];
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"limceron-lang/limceron\"\n\
             [merge]\n\
             credential = \"limceron-push\"\n\
             method = \"squash\"\n",
            common::ROLE
        ),
    );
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
    let err = match Worker::new(s.config, app_pool, Metrics::new().unwrap()).await {
        Ok(_) => panic!("el worker no debería arrancar con publish_credential en [merge]"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            WorkerError::Roles { ref message, .. }
                if message.contains("[merge]")
                    && message.contains("limceron-push")
                    && message.contains("limceron-lang/limceron")
        ),
        "error inesperado: {err}"
    );
}
