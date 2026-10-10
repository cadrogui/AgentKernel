//! Integración contra Postgres (ADR-0016): asientos inmutables con `price_version` congelado.

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_ledger::{EntryDraft, LedgerRepository, PriceTable, PriceVersion, price};
use ak_store::PgPool;
use uuid::Uuid;

const V1: &str = include_str!("fixtures/prices_v1.toml");
const V2: &str = include_str!("fixtures/prices_v2.toml");

/// Crea issue → job → run con `run` para cumplir la FK `ledger_entries.run_id → runs.id`.
async fn seed_run(pool: &PgPool, run: RunId) {
    sqlx::query(
        "WITH i AS (
            INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id)
            VALUES ($2, 'fixture de ledger', 'R1', 'dev', gen_random_uuid())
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
    .bind(Uuid::from_u128(1))
    .execute(pool)
    .await
    .unwrap();
}

fn draft(run: RunId, model: &str) -> EntryDraft {
    EntryDraft {
        tenant_id: TenantId::from_uuid(Uuid::from_u128(1)),
        run_id: run,
        role: "dev".into(),
        profile: "dev-api".into(),
        provider: "anthropic_api".into(),
        model: model.into(),
        usage: Usage {
            input_tokens: 10_000,
            cache_write_tokens: 5_000,
            cache_write_ttl: CacheTtl::OneHour,
            cache_read_tokens: 100_000,
            output_tokens: 2_000,
            provider_cost_micros: None,
        },
        rtk_bytes_saved: None,
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn append_round_trips(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(10));
    seed_run(&pool, run).await;
    let priced = price(&table, draft(run, "test-medium"));

    let stored = repo.append(&priced).await.unwrap();
    assert_eq!(stored.weighted_tokens, 40_000);
    assert_eq!(stored.cost_micros, Some(120_000));
    assert!(!stored.unpriced);
    assert_eq!(stored.price_version, "sha-v1");
    assert_eq!(stored.usage.cache_write_ttl, CacheTtl::OneHour);

    let listed = repo.entries_for_run(run).await.unwrap();
    assert_eq!(listed, vec![stored]);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rtk_bytes_saved_round_trips_in_the_first_entry(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(30));
    seed_run(&pool, run).await;
    let mut first = draft(run, "test-medium");
    first.rtk_bytes_saved = Some(10_292);
    let stored = repo
        .append_run_once(
            run,
            &[
                price(&table, first),
                price(&table, draft(run, "test-small")),
            ],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored[0].rtk_bytes_saved, Some(10_292));
    assert_eq!(stored[1].rtk_bytes_saved, None);
    let total: Option<i64> = sqlx::query_scalar(
        "SELECT sum(rtk_bytes_saved)::bigint FROM ledger_entries WHERE run_id = $1",
    )
    .bind(run.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(total, Some(10_292));
}

/// QA D1: un `rtk_bytes_saved` fuera de rango (u64::MAX) nunca impide el asiento.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_out_of_range_optional_field_never_blocks_the_entry(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    for (n, bytes) in [(31u128, u64::MAX), (32, 1_000_000_000_000_000_000)] {
        let run = RunId::from_uuid(Uuid::from_u128(n));
        seed_run(&pool, run).await;
        let mut d = draft(run, "test-medium");
        d.rtk_bytes_saved = Some(bytes);
        let stored = repo
            .append_run_once(run, &[price(&table, d)])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].usage.input_tokens, 10_000);
        assert!(stored[0].rtk_bytes_saved.is_none_or(|b| b == bytes));
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn price_change_does_not_rewrite_history(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let run = RunId::from_uuid(Uuid::from_u128(11));
    seed_run(&pool, run).await;
    let v1 = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let before = repo
        .append(&price(&v1, draft(run, "test-medium")))
        .await
        .unwrap();

    let v2 = PriceTable::parse(V2, PriceVersion::new("sha-v2").unwrap()).unwrap();
    let after = repo
        .append(&price(&v2, draft(run, "test-medium")))
        .await
        .unwrap();

    let listed = repo.entries_for_run(run).await.unwrap();
    let old = listed.iter().find(|e| e.id == before.id).unwrap();
    assert_eq!(old.price_version, "sha-v1");
    assert_eq!(old.weighted_tokens, 40_000);
    assert_eq!(old.cost_micros, Some(120_000));
    // r_out pasa a 8: 30000 + 8×2000.
    assert_eq!(after.weighted_tokens, 46_000);
    assert_eq!(after.price_version, "sha-v2");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn local_provider_entry_costs_zero(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(12));
    seed_run(&pool, run).await;
    let mut d = draft(run, "test-local");
    d.provider = "local".into();
    let stored = repo.append(&price(&table, d)).await.unwrap();
    assert_eq!(stored.cost_micros, Some(0));
    assert!(stored.weighted_tokens > 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn database_rejects_update_delete_and_truncate(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(13));
    seed_run(&pool, run).await;
    let stored = repo
        .append(&price(&table, draft(run, "test-medium")))
        .await
        .unwrap();

    for sql in [
        "UPDATE ledger_entries SET weighted_tokens = 1 WHERE id = $1",
        "DELETE FROM ledger_entries WHERE id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(stored.id)
            .execute(&pool)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("append-only"), "{sql}: {err}");
    }
    let err = sqlx::query("TRUNCATE ledger_entries")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("append-only"), "{err}");

    assert_eq!(repo.entries_for_run(run).await.unwrap(), vec![stored]);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn database_rejects_cache_write_without_ttl(pool: PgPool) {
    let err = sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model, \
         input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens, \
         weighted_tokens, cost_micros, price_version) \
         VALUES (gen_random_uuid(), gen_random_uuid(), 'r', 'p', 'x', 'm', 0, 5, 'none', 0, 0, 0, 0, 'v')",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(err.to_string().contains("check"), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unpriced_model_still_lands_in_ledger(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(14));
    seed_run(&pool, run).await;
    let stored = repo
        .append(&price(&table, draft(run, "claude-opus-5-5[1m]")))
        .await
        .unwrap();
    assert!(stored.unpriced);
    assert_eq!(stored.cost_micros, None);
    assert_eq!(stored.weighted_tokens, 40_000);
    assert_eq!(stored.usage.input_tokens, 10_000);
    assert_eq!(stored.price_version, "sha-v1");

    // Sin la marca, la base no acepta un costo nulo.
    let err = sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model, \
         input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens, \
         weighted_tokens, cost_micros, unpriced, price_version) \
         VALUES (gen_random_uuid(), gen_random_uuid(), 'r', 'p', 'x', 'm', 0, 0, 'none', 0, 0, 0, NULL, false, 'v')",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(err.to_string().contains("check"), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn append_run_once_is_idempotent_under_concurrency(pool: PgPool) {
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(30));
    seed_run(&pool, run).await;
    let entries = vec![
        price(&table, draft(run, "test-medium")),
        price(&table, draft(run, "test-small")),
    ];
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let repo = LedgerRepository::new(pool.clone());
        let entries = entries.clone();
        tasks.push(tokio::spawn(async move {
            repo.append_run_once(run, &entries).await.unwrap().is_some()
        }));
    }
    let mut inserted = 0;
    for t in tasks {
        if t.await.unwrap() {
            inserted += 1;
        }
    }
    assert_eq!(inserted, 1);
    let stored = LedgerRepository::new(pool.clone())
        .entries_for_run(run)
        .await
        .unwrap();
    assert_eq!(stored.len(), 2);
}
