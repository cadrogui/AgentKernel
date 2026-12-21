//! E3-S2 (ADR-0048): el worker pide al broker las credenciales que declara el rol, las inyecta
//! en el entorno del proceso de la corrida (nunca en un archivo, el prompt ni el spool) y las
//! revoca al terminar. `claude` FALSO (`cred_echo` imprime la credencial en stdout y stderr),
//! catálogo y políticas reales del repo, proveedor estático con un secreto de prueba.

mod common;

use std::path::Path;
use std::time::Duration;

use ak_domain::IssueState;
use ak_scheduler::JobOutcome;
use ak_store::PgPool;
use ak_store::issues::BlockReason;
use common::{
    count, issue, load_credential_catalog, new_issue, setup, worker, write_role_with_credentials,
};

const SECRET: &str = "ghs_e3s2-SECRETO-de-prueba-0123456789";

/// Ningún archivo bajo `dir` contiene el secreto.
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
                "el secreto quedó en {}",
                path.display()
            );
        }
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn declared_credential_is_injected_redacted_and_revoked(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    load_credential_catalog(&pool).await;
    // El verificador corre sin las credenciales del agente (ADR-0042).
    let id = new_issue(
        &pool,
        "Con credencial",
        Some("test -z \"${GH_TOKEN:-}\""),
        3,
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    // Llegó al proceso, con el nombre del catálogo.
    let cred = std::fs::read_to_string(s.record.path().join("cred")).unwrap();
    assert_eq!(cred.trim(), "set");
    let keys = std::fs::read_to_string(s.record.path().join("env_keys")).unwrap();
    assert!(keys.lines().any(|k| k == "GH_TOKEN"), "{keys}");
    assert!(!keys.lines().any(|k| k.starts_with("AK_CRED_")), "{keys}");

    // Ni el spool (stream, stdin, input), ni el directorio de la corrida, ni la traza guardada.
    let paths = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id);
    let stream = std::fs::read_to_string(paths.stream_file()).unwrap();
    assert!(stream.contains("token=***"), "{stream}");
    assert_secret_absent(s.workspaces.path());
    assert_secret_absent(&s.config.traces_dir);
    assert_secret_absent(s.record.path());
    let trace_ref = report.trace_ref.clone().expect("trace_ref");
    assert!(trace_ref.starts_with("traces/"));

    // Un registro, revocado al terminar; eventos sin el secreto.
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT name, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [("github-dev".to_owned(), Some("run_ended".to_owned()))]
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind IN ('credential.issued', 'credential.revoked')"
        )
        .await,
        2
    );
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(SECRET)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn credential_denied_by_policy_blocks_without_launching(pool: PgPool) {
    let s = setup("cred_echo", None);
    // `credentials.cedar` no le da `aws-readonly` (R0) a `dev`.
    write_role_with_credentials(&s.roles, &["github-dev", "aws-readonly"]);
    load_credential_catalog(&pool).await;
    let mut config = s.config.clone();
    config.static_credentials.set("AK_CRED_GITHUB_DEV", SECRET);
    config
        .static_credentials
        .set("AK_CRED_AWS_READONLY", SECRET);
    let id = new_issue(&pool, "Credencial negada", None, 3).await;
    let mut w = worker(&pool, config).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "sin reintentos: {reports:?}");
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::CredentialDenied));
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Blocked);
    assert_eq!(issue.block_reason, Some(BlockReason::CredentialDenied));
    // El agente no corrió y lo que alcanzó a emitirse quedó revocado.
    assert!(!s.record.path().join("stdin").exists());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'broker.denied'
               AND payload->>'name' = 'aws-readonly'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
}

/// H21 (ADR-0062): una credencial R3 (`vault-admin`) en un wake sin aprobación entregada no se
/// pide: la corrida se lanza sin ella, sin `broker.denied` ni registro. En `host` no hay PEP, así
/// que nunca se pide.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_r3_credential_is_not_requested_without_a_claimed_approval(pool: PgPool) {
    let s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev", "vault-admin"]);
    load_credential_catalog(&pool).await;
    let mut config = s.config.clone();
    config.static_credentials.set("AK_CRED_GITHUB_DEV", SECRET);
    config.static_credentials.set("AK_CRED_VAULT_ADMIN", SECRET);
    new_issue(&pool, "Credencial R3 sin aprobación", None, 3).await;
    let mut w = worker(&pool, config).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports[0].outcome, "completed", "{reports:?}");
    assert!(s.record.path().join("stdin").exists());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'broker.denied'"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE name = 'vault-admin'"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE name = 'github-dev'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn missing_static_secret_blocks_the_issue(pool: PgPool) {
    let s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    load_credential_catalog(&pool).await;
    let id = new_issue(&pool, "Sin secreto", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::CredentialDenied));
    assert_eq!(
        issue(&pool, id).await.block_reason,
        Some(BlockReason::CredentialDenied)
    );
    let reasons: Vec<String> =
        sqlx::query_scalar("SELECT revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(reports[0].run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(reasons, ["provider_error"]);
}

/// Un rol sin `credentials` no necesita broker ni catálogo: el worker no carga políticas para
/// emitir y la corrida no recibe nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn role_without_credentials_gets_none(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    s.config.policies_dir = "/no/existe".into();
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    new_issue(&pool, "Sin credenciales", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports[0].job_outcome, Some(JobOutcome::Completed));
    let cred = std::fs::read_to_string(s.record.path().join("cred")).unwrap();
    assert_eq!(cred.trim(), "unset");
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credentials_issued").await,
        0
    );
}

/// Un rol que declara credenciales no arranca con políticas inválidas (la emisión las necesita).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_refuses_to_start_without_policies_when_a_role_declares_credentials(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config.policies_dir = "/no/existe".into();
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar");
    assert!(err.to_string().contains("políticas del broker"), "{err}");
}

/// Rol de prueba con credenciales y tope de corrida (QA de E3-S2).
fn write_role_with_credentials_and_timeout(s: &common::Setup, credentials: &str, secs: u64) {
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             run_timeout_secs = {secs}\n\
             credentials = [{credentials}]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n",
            common::ROLE
        ),
    );
}

/// QA de E3-S2: con el lease perdido la corrida no se cierra (el trigger de `runs.ended_at` no
/// corre), así que lo revocado solo pudo revocarlo el worker.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_revokes_credentials_before_the_run_ends(pool: PgPool) {
    let mut s = setup("hang", None);
    write_role_with_credentials_and_timeout(&s, "\"github-dev\"", 30);
    s.config.lease_ttl = Duration::from_secs(3);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    load_credential_catalog(&pool).await;
    let id = new_issue(&pool, "Lease robado con credencial", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Otro worker "se queda" con el lease mientras la corrida está colgada.
    let thief = common::steal_lease_once_running(&pool, s.record.path(), id);
    let report = w.tick().await.unwrap();
    thief.await.unwrap();

    let run = &report.runs[0];
    assert!(run.lease_lost, "{run:?}");
    let ended: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT ended_at FROM runs WHERE id = $1")
            .bind(run.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(ended, None, "la corrida no debería estar cerrada");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM credentials_issued").await,
        1
    );
}

/// QA de E3-S2: una corrida que vence su tope revoca sus credenciales.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn timeout_revokes_credentials(pool: PgPool) {
    let mut s = setup("hang", None);
    write_role_with_credentials_and_timeout(&s, "\"github-dev\"", 2);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    load_credential_catalog(&pool).await;
    new_issue(&pool, "Timeout con credencial", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap();

    assert_eq!(report.runs[0].outcome, "timeout", "{:?}", report.runs[0]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
        )
        .await,
        0
    );
    assert_secret_absent(s.workspaces.path());
    assert_secret_absent(&s.config.traces_dir);
}

/// QA de E3-S2: un secreto que el redactor no puede tapar (menos de 8 bytes, o con caracteres
/// que JSON escapa y entonces no aparece literal en el stream) no se entrega al agente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unredactable_secret_is_denied_and_never_reaches_the_trace(pool: PgPool) {
    for secret in ["abc1234", "ghs_abc\"defgh123456", "ghs_abc\\defgh123456"] {
        let mut s = setup("cred_echo", None);
        write_role_with_credentials(&s.roles, &["github-dev"]);
        s.config
            .static_credentials
            .set("AK_CRED_GITHUB_DEV", secret);
        load_credential_catalog(&pool).await;
        let id = new_issue(&pool, &format!("Secreto {}", secret.len()), None, 3).await;
        let mut w = worker(&pool, s.config.clone()).await;

        let reports = w.run_until_idle().await.unwrap();

        assert_eq!(reports.len(), 1, "{reports:?}");
        assert_eq!(
            reports[0].job_outcome,
            Some(JobOutcome::CredentialDenied),
            "{secret:?}"
        );
        assert_eq!(
            issue(&pool, id).await.block_reason,
            Some(BlockReason::CredentialDenied)
        );
        assert!(!s.record.path().join("stdin").exists(), "{secret:?}");
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM credentials_issued WHERE revoked_at IS NULL"
            )
            .await,
            0
        );
    }
}

/// QA de E3-S2: el agente dejó la credencial en un archivo del workspace y el verificador lo
/// muestra. La evidencia va a `verifications` y, si falla, a L2 del próximo wake: se redacta
/// con el redactor de la corrida, no solo con el entorno del agente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verifier_evidence_never_carries_the_credential(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    write_role_with_credentials(&s.roles, &["github-dev"]);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    s.config.agent_env.set("FAKE_CRED_FILE", "dejado.txt");
    s.config.allowed_env.push("FAKE_CRED_FILE".into());
    load_credential_catalog(&pool).await;
    let id = new_issue(&pool, "Evidencia", Some("cat dejado.txt; exit 1"), 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(reports[0].verdict.as_ref().is_some_and(|v| !v.passed));
    let verdicts: Vec<String> =
        sqlx::query_scalar("SELECT verdict::text FROM verifications WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(verdicts.len(), 2);
    for v in &verdicts {
        assert!(!v.contains(SECRET), "el secreto quedó en el veredicto: {v}");
        assert!(v.contains("token=***"), "{v}");
    }
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), reports[1].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(!l2.contains(SECRET), "el secreto quedó en L2");
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'")
            .bind(SECRET)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

async fn set_catalog_entry(pool: &PgPool, name: &str, kind: &str, env_var: &str, ttl_secs: i32) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    let entry = ak_store::credentials::CatalogEntry {
        name: name.to_owned(),
        kind: kind.to_owned(),
        provider: "static".to_owned(),
        risk: 1,
        reason: "reversible".to_owned(),
        ttl_secs,
        env_var: env_var.to_owned(),
        scope: serde_json::json!({}),
    };
    ak_store::credentials::catalog_set(&mut conn, &entry, "test")
        .await
        .unwrap();
}

/// T-15 (H18, RH-06): el worker no arranca si una credencial del rol tiene `ttl_secs` menor que
/// el tope de tiempo de su corrida (tanto `run_timeout_secs` del rol como `default_run_timeout`
/// del worker, y también para credenciales R3). El error nombra el rol, la credencial y ambos
/// números, sin incluir secretos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_refuses_to_start_when_credential_ttl_is_shorter_than_run_timeout(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    s.config
        .static_credentials
        .set("AK_CRED_GITHUB_DEV", SECRET);
    s.config
        .static_credentials
        .set("AK_CRED_VAULT_ADMIN", SECRET);
    load_credential_catalog(&pool).await;
    // `aws-readonly` tiene ttl_secs = 1800 en `policies/credentials.toml`.
    write_role_with_credentials_and_timeout(&s, "\"aws-readonly\"", 1801);
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con ttl < run_timeout_secs");
    let msg = err.to_string();
    assert!(msg.contains("\"dev\""), "{msg}");
    assert!(msg.contains("\"aws-readonly\""), "{msg}");
    assert!(msg.contains("1800"), "{msg}");
    assert!(msg.contains("1801"), "{msg}");
    assert!(!msg.contains(SECRET), "{msg}");

    // Sin `run_timeout_secs` en el rol, aplica `default_run_timeout` del worker.
    write_role_with_credentials(&s.roles, &["aws-readonly"]);
    s.config.default_run_timeout = Duration::from_secs(2400);
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con ttl < default_run_timeout");
    let msg = err.to_string();
    assert!(msg.contains("\"dev\""), "{msg}");
    assert!(msg.contains("\"aws-readonly\""), "{msg}");
    assert!(msg.contains("1800"), "{msg}");
    assert!(msg.contains("2400"), "{msg}");
    assert!(!msg.contains(SECRET), "{msg}");

    // Credencial R3 (`vault-admin`, ttl_secs = 900) también entra en la regla.
    write_role_with_credentials_and_timeout(&s, "\"vault-admin\"", 1200);
    s.config.default_run_timeout = Duration::from_secs(30);
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con credencial R3 más corta que la corrida");
    let msg = err.to_string();
    assert!(msg.contains("\"vault-admin\""), "{msg}");
    assert!(msg.contains("900"), "{msg}");
    assert!(msg.contains("1200"), "{msg}");
}

/// T-15 (H18, RH-06): la base acota toda emisión a 60 min (`MAX_TTL_SECS = 3600`); un rol con
/// credenciales cuyo tope supera 3600 s nunca puede cumplir la regla y el error indica bajar el
/// tope de la corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_refuses_to_start_when_run_timeout_exceeds_broker_max_ttl(pool: PgPool) {
    let s = setup("cred_echo", None);
    load_credential_catalog(&pool).await;
    write_role_with_credentials_and_timeout(&s, "\"github-dev\"", 3601);
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con run_timeout > MAX_TTL_SECS");
    let msg = err.to_string();
    assert!(msg.contains("\"dev\""), "{msg}");
    assert!(msg.contains("\"github-dev\""), "{msg}");
    assert!(msg.contains("3601"), "{msg}");
    assert!(msg.contains("3600"), "{msg}");
    assert!(msg.contains("bajar run_timeout_secs"), "{msg}");
}

/// T-15 (H18, RH-06): el worker arranca cuando `ttl_secs` es igual o mayor que el tope de la
/// corrida, y las credenciales de `[merge]` quedan fuera de esta regla.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_starts_when_credential_ttl_matches_or_exceeds_run_timeout(pool: PgPool) {
    let s = setup("cred_echo", None);
    load_credential_catalog(&pool).await;
    // Igual: `aws-readonly` tiene ttl_secs = 1800 y run_timeout_secs = 1800.
    write_role_with_credentials_and_timeout(&s, "\"aws-readonly\"", 1800);
    let _w = worker(&pool, s.config.clone()).await;

    // Mayor: `github-dev` tiene ttl_secs = 3600 y run_timeout_secs = 1800.
    write_role_with_credentials_and_timeout(&s, "\"github-dev\"", 1800);
    let _w = worker(&pool, s.config.clone()).await;

    // `[merge]` usa su propio tope (<= 10 min en la base) y queda fuera de esta regla aunque su
    // credencial tenga ttl_secs menor que `run_timeout_secs` del rol.
    set_catalog_entry(
        &pool,
        "github-merge-short",
        "github_installation_token",
        "GH_MERGE_TOKEN",
        300,
    )
    .await;
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             run_timeout_secs = 1800\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[verifiers]]\n\
             name = \"ci\"\n\
             kind = \"github_checks\"\n\
             repo = \"acme/api\"\n\
             [merge]\n\
             credential = \"github-merge-short\"\n\
             method = \"squash\"\n",
            common::ROLE
        ),
    );
    let mut cfg = s.config.clone();
    cfg.github_self_logins = vec!["ak-bot".to_owned()];
    let _w = worker(&pool, cfg).await;
}

/// T-15 (H18, RH-06): la `api_key_credential` de un perfil también se valida contra el tope de
/// tiempo de la corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_validates_api_key_credential_ttl_against_run_timeout(pool: PgPool) {
    let s = setup("cred_echo", None);
    set_catalog_entry(
        &pool,
        "anthropic-api-short",
        "anthropic_api_key",
        "LLM_API_KEY_HOLDER",
        600,
    )
    .await;
    let role_toml = |timeout: u64| {
        format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             run_timeout_secs = {timeout}\n\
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
             api_key_credential = \"anthropic-api-short\"\n",
            common::ROLE
        )
    };
    common::write_role(&s.roles, &role_toml(900));
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con api_key_credential más corta que la corrida");
    let msg = err.to_string();
    assert!(msg.contains("\"dev\""), "{msg}");
    assert!(msg.contains("\"anthropic-api-short\""), "{msg}");
    assert!(msg.contains("600"), "{msg}");
    assert!(msg.contains("900"), "{msg}");

    common::write_role(&s.roles, &role_toml(600));
    let _w = worker(&pool, s.config.clone()).await;
}

/// T-15 (H18, RH-06): un rol con experimento A/B activo cuyos brazos cargan una credencial más
/// corta que la corrida no arranca.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_refuses_to_start_with_experiment_arm_short_credential_ttl(pool: PgPool) {
    let mut s = setup("cred_echo", None);
    set_catalog_entry(
        &pool,
        "anthropic-arm-short",
        "anthropic_api_key",
        "LLM_ARM_KEY_HOLDER",
        300,
    )
    .await;
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             run_timeout_secs = 600\n\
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
             api_key_credential = \"anthropic-arm-short\"\n",
            common::ROLE
        ),
    );
    s.config.experiments = ak_worker::experiments::Experiments::parse(
        r#"
[[experiments]]
id = "exp-cred-ttl"
role = "dev"
enabled = true
[[experiments.arms]]
name = "control"
weight = 1
[[experiments.arms]]
name = "api-only"
weight = 1
[experiments.arms.overrides]
profiles = [
  { name = "dev-subscription", harness = "claude_code_cli", provider = "subscription", model = "claude-sonnet-5-5", max_turns = 20 },
  { name = "dev-api", harness = "claude_code_cli", provider = "anthropic_api", model = "claude-sonnet-5-5", max_turns = 20, api_key_credential = "anthropic-arm-short" },
]
"#,
    )
    .unwrap();
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("no debería arrancar con brazo de experimento y credencial más corta");
    let msg = err.to_string();
    assert!(msg.contains("\"dev\""), "{msg}");
    assert!(msg.contains("\"anthropic-arm-short\""), "{msg}");
    assert!(msg.contains("300"), "{msg}");
    assert!(msg.contains("600"), "{msg}");
}
