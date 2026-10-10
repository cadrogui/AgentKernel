#![forbid(unsafe_code)]
//! E6-S2: `policy_versions` append-only con grants mínimos (L-067) y `policy.decided` en el log.

use ak_domain::{CorrelationId, TenantId};
use ak_store::{PgPool, policies};
use uuid::Uuid;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 1).await.unwrap()
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_records_versions_but_cannot_rewrite_them(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let files = vec!["base/allow-r0-r1".to_owned()];
    let id = policies::record_version(&mut conn, SHA, DIGEST, &files)
        .await
        .unwrap();
    policies::record_version(&mut conn, "unknown", DIGEST, &files)
        .await
        .unwrap();

    // La fecha de carga la pone la base aunque el INSERT traiga otra.
    let fabricated: bool = sqlx::query_scalar(
        "INSERT INTO policy_versions (git_sha, digest, policies, loaded_at)
         VALUES ($1, $2, '{x}', '2000-01-01') RETURNING loaded_at > now() - interval '1 minute'",
    )
    .bind(SHA)
    .bind(DIGEST)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(fabricated);

    // Formatos inválidos: CHECK.
    for (sha, digest) in [("main", DIGEST), (SHA, "corto"), ("", DIGEST)] {
        let err = policies::record_version(&mut conn, sha, digest, &files)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("check"), "{sha} {digest}: {err}");
    }
    let err = policies::record_version(&mut conn, SHA, DIGEST, &[])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("check"), "{err}");

    // Sin privilegio: 42501.
    for statement in [
        "UPDATE policy_versions SET git_sha = 'unknown'",
        "DELETE FROM policy_versions",
        "TRUNCATE policy_versions",
        "ALTER TABLE policy_versions DISABLE TRIGGER USER",
        "INSERT INTO policy_versions (git_sha, digest, policies) VALUES ('unknown', repeat('a', 64), '{x}')
         ON CONFLICT (id) DO UPDATE SET git_sha = 'unknown'",
    ] {
        let err = sqlx::query(statement).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{statement}: {err}");
    }

    // Ni el dueño la reescribe: el trigger es la segunda barrera.
    for statement in [
        "UPDATE policy_versions SET git_sha = 'unknown'",
        "DELETE FROM policy_versions",
        "TRUNCATE policy_versions",
    ] {
        let err = sqlx::query(statement).execute(&pool).await.unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23001"),
            "{statement}: {err}"
        );
    }
    let sha: String = sqlx::query_scalar("SELECT git_sha FROM policy_versions WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sha, SHA);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn decisions_are_logged_as_policy_decided(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let payload = serde_json::json!({"decision": "approval_required", "role": "sre"});
    policies::record_decision(
        &mut conn,
        tenant,
        CorrelationId::from_uuid(Uuid::new_v4()),
        payload.clone(),
    )
    .await
    .unwrap();
    let (kind, stored): (String, serde_json::Value) =
        sqlx::query_as("SELECT kind, payload FROM events WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((kind.as_str(), stored), ("policy.decided", payload));
}
