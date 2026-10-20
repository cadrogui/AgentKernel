//! Guardas de la base del diagnóstico de cache (E10-S4, ADR-0064), como la aplicación.

use ak_domain::{PrefixDivergence, PrefixLayer, PrefixSpan, RunId, TenantId};
use ak_ledger::cache::{CacheMissReason, diagnose, run_facts};
use ak_store::{PgPool, runs};
use uuid::Uuid;

const TENANT: u128 = 1;

async fn seed_run(pool: &PgPool, run: RunId) {
    sqlx::query(
        "WITH i AS (
            INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
            VALUES ($2, 'fixture de cache', 'R1', 'dev', gen_random_uuid())
            RETURNING id, tenant_id
         ), j AS (
            INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
            SELECT tenant_id, id, 'dev', 3 FROM i
            RETURNING id, issue_id, tenant_id
         )
         INSERT INTO runs (id, tenant_id, job_id, issue_id, role, worker_id,
            issue_state_at_start, started_at)
         SELECT $1, tenant_id, id, issue_id, 'dev', 'fixture', 'queued', now() FROM j",
    )
    .bind(run.as_uuid())
    .bind(Uuid::from_u128(TENANT))
    .execute(pool)
    .await
    .unwrap();
}

async fn app(pool: &PgPool) -> PgPool {
    ak_store::connect_with(
        ak_store::app_options_for(&pool.connect_options()).unwrap(),
        2,
    )
    .await
    .unwrap()
}

fn check_violation(err: sqlx::Error) -> String {
    let db = err.as_database_error().expect("error de la base").code();
    db.map(|c| c.into_owned()).unwrap_or_default()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn drift_and_prefix_are_write_once_and_feed_the_diagnosis(pool: PgPool) {
    let run = RunId::from_uuid(Uuid::from_u128(77));
    seed_run(&pool, run).await;
    let app = app(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let drift = PrefixDivergence {
        offset: 42,
        layer: Some(PrefixLayer::L0),
        section: Some("charter".into()),
    };
    runs::set_l0_drift(&mut conn, run, &drift).await.unwrap();
    let other = PrefixDivergence {
        offset: 1,
        ..drift.clone()
    };
    let err = runs::set_l0_drift(&mut conn, run, &other)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("escritura única"), "{err}");

    let facts = run_facts(&mut conn, TenantId::from_uuid(Uuid::from_u128(TENANT)), run)
        .await
        .unwrap()
        .unwrap();
    let reasons = diagnose(&facts).reasons;
    assert_eq!(
        reasons[..3],
        [
            CacheMissReason::NotMeasured,
            CacheMissReason::L0Drift {
                offset: 42,
                section: Some("charter".into()),
            },
            CacheMissReason::RoleCold,
        ]
    );
    // Otro tenant no ve la corrida.
    assert!(
        run_facts(&mut conn, TenantId::from_uuid(Uuid::from_u128(2)), run)
            .await
            .unwrap()
            .is_none()
    );

    let spans = [PrefixSpan {
        layer: PrefixLayer::L0,
        section: "identity".into(),
        start: 0,
        end: 4,
    }];
    let l0 = "a".repeat(64);
    let hash = "b".repeat(64);
    runs::record_prefix(&mut conn, run, "dev", &l0, &hash, "IDEN\n", &spans)
        .await
        .unwrap();
    // El mismo prefijo otra vez: no duplica ni falla.
    runs::record_prefix(&mut conn, run, "dev", &l0, &hash, "IDEN\n", &spans)
        .await
        .unwrap();
    let err = runs::record_prefix(&mut conn, run, "dev", &l0, &"c".repeat(64), "X\n", &spans)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("escritura única"), "{err}");

    // La instantánea es inmutable para la app.
    for sql in [
        "UPDATE context_prefixes SET body = 'otro'",
        "DELETE FROM context_prefixes",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(check_violation(err), "42501", "{sql}");
    }
    // La huella del plan de herramientas también es de escritura única (H28).
    let tools = "e".repeat(64);
    runs::set_tools_fingerprint(&mut conn, run, &tools)
        .await
        .unwrap();
    runs::set_tools_fingerprint(&mut conn, run, &tools)
        .await
        .unwrap();
    let err = runs::set_tools_fingerprint(&mut conn, run, &"f".repeat(64))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("escritura única"), "{err}");
    let err = sqlx::query(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at, tools_fingerprint)
         SELECT tenant_id, job_id, issue_id, role, 'w3', issue_state_at_start, now(), $2
         FROM runs WHERE id = $1",
    )
    .bind(run.as_uuid())
    .bind("d".repeat(64))
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(check_violation(err), "23514");
    // Una corrida no nace con prefijo ni deriva.
    let err = sqlx::query(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at, prefix_hash)
         SELECT tenant_id, job_id, issue_id, role, 'w2', issue_state_at_start, now(), $2
         FROM runs WHERE id = $1",
    )
    .bind(run.as_uuid())
    .bind("d".repeat(64))
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(check_violation(err), "23514");
}

/// Una corrida anterior que registró su prefijo pero no llegó al modelo (sin asientos) no
/// escribió el cache: la siguiente es `role_cold`, no "debería haber pegado" (QA, L-770).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_previous_run_that_never_reached_the_model_does_not_warm_the_role(pool: PgPool) {
    let spans = [PrefixSpan {
        layer: PrefixLayer::L0,
        section: "identity".into(),
        start: 0,
        end: 4,
    }];
    let l0 = "a".repeat(64);
    let hash = "b".repeat(64);
    let first = RunId::from_uuid(Uuid::from_u128(80));
    let second = RunId::from_uuid(Uuid::from_u128(81));
    seed_run(&pool, first).await;
    seed_run(&pool, second).await;
    let app = app(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    for run in [first, second] {
        runs::record_prefix(&mut conn, run, "dev", &l0, &hash, "IDEN\n", &spans)
            .await
            .unwrap();
    }
    let facts = run_facts(
        &mut conn,
        TenantId::from_uuid(Uuid::from_u128(TENANT)),
        second,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(facts.previous, None, "la primera no asentó nada");
    assert!(
        diagnose(&facts)
            .reasons
            .contains(&CacheMissReason::RoleCold)
    );
}
