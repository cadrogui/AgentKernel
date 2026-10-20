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

async fn ledger_entry(pool: &PgPool, run: RunId) {
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version)
         VALUES ($1, $2, 'dev', 'p', 'subscription', 'm', 100, 50, '5m', 0, 0, 1000, 0, false,
            't')",
    )
    .bind(Uuid::from_u128(TENANT))
    .bind(run.as_uuid())
    .execute(pool)
    .await
    .unwrap();
}

/// H26: `context_prefixes` guarda a lo sumo `CONTEXT_PREFIXES_PER_ROLE` instantáneas por
/// `(tenant, rol)`, las usadas más recientemente. Un prefijo viejo que se vuelve a usar sobrevive;
/// si la instantánea de la anterior ya no está, el diagnóstico sigue dando el motivo, sin diff.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn context_prefixes_keep_the_most_recently_used_per_role(pool: PgPool) {
    let keep = usize::try_from(runs::CONTEXT_PREFIXES_PER_ROLE).unwrap();
    let spans = [PrefixSpan {
        layer: PrefixLayer::L0,
        section: "identity".into(),
        start: 0,
        end: 4,
    }];
    let l0 = "a".repeat(64);
    let hex = |n: usize| format!("{n:064x}");
    let app = app(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let insert = |hash: String, role: &'static str| {
        sqlx::query(
            "INSERT INTO context_prefixes (tenant_id, hash, role, l0_hash, body, spans)
             VALUES ($1, $2, $3, $4, 'IDEN\n', '[]')",
        )
        .bind(Uuid::from_u128(TENANT))
        .bind(hash)
        .bind(role)
        .bind("a".repeat(64))
    };
    // Otro rol del mismo tenant: no entra en la cuenta de `dev`.
    insert(hex(9999), "sre").execute(&mut *conn).await.unwrap();

    // La primera corrida registra el prefijo 0 y llega al modelo; la segunda, el 1, y no.
    let (reused, evicted) = (
        RunId::from_uuid(Uuid::from_u128(90)),
        RunId::from_uuid(Uuid::from_u128(91)),
    );
    seed_run(&pool, reused).await;
    seed_run(&pool, evicted).await;
    runs::record_prefix(&mut conn, reused, "dev", &l0, &hex(0), "IDEN\n", &spans)
        .await
        .unwrap();
    runs::record_prefix(&mut conn, evicted, "dev", &l0, &hex(1), "IDEN\n", &spans)
        .await
        .unwrap();
    ledger_entry(&pool, evicted).await;
    for n in 2..keep {
        insert(hex(n), "dev").execute(&mut *conn).await.unwrap();
    }
    // Una corrida nueva vuelve a usar el prefijo 0: pasa a ser el más reciente.
    let again = RunId::from_uuid(Uuid::from_u128(92));
    seed_run(&pool, again).await;
    runs::record_prefix(&mut conn, again, "dev", &l0, &hex(0), "IDEN\n", &spans)
        .await
        .unwrap();
    // Uno más del tope: sale el usado hace más tiempo (el 1), no el 0.
    let current = RunId::from_uuid(Uuid::from_u128(93));
    seed_run(&pool, current).await;
    runs::record_prefix(&mut conn, current, "dev", &l0, &hex(keep), "IDEN\n", &spans)
        .await
        .unwrap();

    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT hash FROM context_prefixes WHERE tenant_id = $1 AND role = 'dev'",
    )
    .bind(Uuid::from_u128(TENANT))
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(hashes.len(), keep, "tope por rol");
    assert!(hashes.contains(&hex(0)), "el reusado sobrevive");
    assert!(hashes.contains(&hex(keep)), "el nuevo nunca se borra");
    assert!(!hashes.contains(&hex(1)), "sale el usado hace más tiempo");
    let other: i64 = sqlx::query_scalar("SELECT count(*) FROM context_prefixes WHERE role = 'sre'")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(other, 1, "otro rol no se toca");

    // La anterior medida de `current` es la del prefijo 1, ya sin instantánea: el motivo sale
    // igual, sin el diff por byte.
    let facts = run_facts(
        &mut conn,
        TenantId::from_uuid(Uuid::from_u128(TENANT)),
        current,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(facts.previous.as_ref().map(|p| p.run_id), Some(evicted));
    assert!(
        diagnose(&facts)
            .reasons
            .contains(&CacheMissReason::PrefixChanged {
                previous_run: evicted,
                divergence: None,
            }),
        "{:?}",
        diagnose(&facts).reasons
    );

    // La app solo puede tocar `last_used_at`.
    let err = sqlx::query("UPDATE context_prefixes SET role = 'otro'")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(check_violation(err), "42501");
}

/// QA de H26 (L-880): una corrida que reusa el prefijo menos reciente mientras otra inserta uno
/// nuevo del mismo `(tenant, rol)` conserva su instantánea, aunque el DELETE de la retención haya
/// tomado su foto antes del reuso. Otro tenant no se toca y la app no puede borrar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn retention_spares_a_prefix_touched_concurrently(pool: PgPool) {
    let hex = |n: u32| format!("{n:064x}");
    let other_tenant = Uuid::from_u128(2);
    for n in 0..64u32 {
        sqlx::query(
            "INSERT INTO context_prefixes (tenant_id, hash, role, l0_hash, body, spans,
                last_used_at)
             VALUES ($1, $2, 'dev', $3, 'x', '[]', now() - make_interval(mins => $4))",
        )
        .bind(Uuid::from_u128(TENANT))
        .bind(hex(n))
        .bind("a".repeat(64))
        .bind(i32::try_from(n).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO context_prefixes (tenant_id, hash, role, l0_hash, body, spans, last_used_at)
         VALUES ($1, $2, 'dev', $3, 'x', '[]', now() - interval '1 day')",
    )
    .bind(other_tenant)
    .bind(hex(5000))
    .bind("a".repeat(64))
    .execute(&pool)
    .await
    .unwrap();

    let app = app(&pool).await;
    let insert = "INSERT INTO context_prefixes (tenant_id, hash, role, l0_hash, body, spans)
                  VALUES ($1, $2, 'dev', $3, 'x', '[]')
                  ON CONFLICT (tenant_id, hash) DO UPDATE SET last_used_at = now()";
    let (oldest, fresh) = (hex(63), hex(1000));
    let mut toucher = app.begin().await.unwrap();
    sqlx::query(insert)
        .bind(Uuid::from_u128(TENANT))
        .bind(&oldest)
        .bind("a".repeat(64))
        .execute(&mut *toucher)
        .await
        .unwrap();
    let inserter = {
        let app = app.clone();
        let fresh = fresh.clone();
        tokio::spawn(async move {
            sqlx::query(insert)
                .bind(Uuid::from_u128(TENANT))
                .bind(fresh)
                .bind("a".repeat(64))
                .execute(&app)
                .await
        })
    };
    // El DELETE de la retención queda esperando el lock de la fila tocada.
    let mut waited = false;
    for _ in 0..500 {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                WHERE datname = current_database() AND wait_event_type = 'Lock'
                  AND usename = 'agentkernel_app')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if blocked {
            waited = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(waited, "la retención no llegó a esperar el lock");
    toucher.commit().await.unwrap();
    inserter.await.unwrap().unwrap();

    let hashes: Vec<String> =
        sqlx::query_scalar("SELECT hash FROM context_prefixes WHERE tenant_id = $1")
            .bind(Uuid::from_u128(TENANT))
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(hashes.contains(&oldest), "el reusado en carrera sobrevive");
    assert!(hashes.contains(&fresh), "el nuevo nunca se borra");
    assert!(hashes.len() <= 65, "tope blando: {}", hashes.len());
    let other: i64 =
        sqlx::query_scalar("SELECT count(*) FROM context_prefixes WHERE tenant_id = $1")
            .bind(other_tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(other, 1, "otro tenant no se toca");

    let err = sqlx::query("DELETE FROM context_prefixes")
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(check_violation(err), "42501");
}
