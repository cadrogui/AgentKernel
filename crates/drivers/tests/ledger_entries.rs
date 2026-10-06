//! Invariante 3 de punta a punta: corrida con el `claude` falso → asientos en Postgres, y
//! lo asentado del loop principal coincide con el total del evento `result`.

mod common;

use ak_drivers::{ExecutionPort, ledger_drafts};
use ak_ledger::{LedgerRepository, PriceTable, PriceVersion, price};
use ak_store::PgPool;
use common::{dev_profile, fixtures, internal_tenant};

fn table() -> PriceTable {
    let src = std::fs::read_to_string(fixtures().join("prices.toml")).unwrap();
    PriceTable::parse(&src, PriceVersion::new("fixture-sha").unwrap()).unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_usage_lands_in_ledger_and_matches_result(pool: PgPool) {
    let s = common::scenario("success");
    let profile = dev_profile();
    let result = profile.run(&s.request);
    let reported = result.usage.reported_main_loop.unwrap();

    let repo = LedgerRepository::new(pool);
    let table = table();
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    for draft in ledger_drafts(&ctx, &result.usage) {
        repo.append(&price(&table, draft).unwrap()).await.unwrap();
    }

    let entries = repo.entries_for_run(s.request.run_id).await.unwrap();
    let main: Vec<_> = entries
        .iter()
        .filter(|e| e.model == "claude-sonnet-5-5")
        .collect();
    let sum = |f: fn(&ak_ledger::LedgerEntry) -> u64| main.iter().map(|e| f(e)).sum::<u64>();
    assert_eq!(sum(|e| e.usage.input_tokens), reported.input);
    assert_eq!(sum(|e| e.usage.cache_write_tokens), reported.cache_write());
    assert_eq!(sum(|e| e.usage.cache_read_tokens), reported.cache_read);
    assert_eq!(sum(|e| e.usage.output_tokens), reported.output);

    // La llamada auxiliar (solo en modelUsage) también quedó asentada.
    assert!(
        entries
            .iter()
            .any(|e| e.model == "claude-haiku-4-5-20251001")
    );
    // Suscripción: costo 0, tokens ponderados > 0, versión de precios congelada.
    assert!(entries.iter().all(|e| e.cost_micros == 0));
    assert!(entries.iter().all(|e| e.weighted_tokens > 0));
    assert!(entries.iter().all(|e| e.price_version == "fixture-sha"));
}
