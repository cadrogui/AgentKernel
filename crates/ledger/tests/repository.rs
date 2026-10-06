//! Integración contra Postgres (ADR-0016): asientos inmutables con `price_version` congelado.

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_ledger::{EntryDraft, LedgerRepository, PriceTable, PriceVersion, price};
use ak_store::PgPool;
use uuid::Uuid;

const V1: &str = include_str!("fixtures/prices_v1.toml");
const V2: &str = include_str!("fixtures/prices_v2.toml");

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
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn append_round_trips(pool: PgPool) {
    let repo = LedgerRepository::new(pool);
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(10));
    let priced = price(&table, draft(run, "test-medium")).unwrap();

    let stored = repo.append(&priced).await.unwrap();
    assert_eq!(stored.weighted_tokens, 40_000);
    assert_eq!(stored.cost_micros, 120_000);
    assert_eq!(stored.price_version, "sha-v1");
    assert_eq!(stored.usage.cache_write_ttl, CacheTtl::OneHour);

    let listed = repo.entries_for_run(run).await.unwrap();
    assert_eq!(listed, vec![stored]);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn price_change_does_not_rewrite_history(pool: PgPool) {
    let repo = LedgerRepository::new(pool);
    let run = RunId::from_uuid(Uuid::from_u128(11));
    let v1 = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let before = repo
        .append(&price(&v1, draft(run, "test-medium")).unwrap())
        .await
        .unwrap();

    let v2 = PriceTable::parse(V2, PriceVersion::new("sha-v2").unwrap()).unwrap();
    let after = repo
        .append(&price(&v2, draft(run, "test-medium")).unwrap())
        .await
        .unwrap();

    let listed = repo.entries_for_run(run).await.unwrap();
    let old = listed.iter().find(|e| e.id == before.id).unwrap();
    assert_eq!(old.price_version, "sha-v1");
    assert_eq!(old.weighted_tokens, 40_000);
    assert_eq!(old.cost_micros, 120_000);
    // r_out pasa a 8: 30000 + 8×2000.
    assert_eq!(after.weighted_tokens, 46_000);
    assert_eq!(after.price_version, "sha-v2");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn local_provider_entry_costs_zero(pool: PgPool) {
    let repo = LedgerRepository::new(pool);
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(12));
    let mut d = draft(run, "test-local");
    d.provider = "local".into();
    let stored = repo.append(&price(&table, d).unwrap()).await.unwrap();
    assert_eq!(stored.cost_micros, 0);
    assert!(stored.weighted_tokens > 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn database_rejects_update_delete_and_truncate(pool: PgPool) {
    let repo = LedgerRepository::new(pool.clone());
    let table = PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap();
    let run = RunId::from_uuid(Uuid::from_u128(13));
    let stored = repo
        .append(&price(&table, draft(run, "test-medium")).unwrap())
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
