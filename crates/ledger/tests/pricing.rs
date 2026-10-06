//! Criterios de E5-S1 que no tocan la base: fórmula de tokens ponderados y valorización.

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_ledger::{EntryDraft, LedgerError, PriceTable, PriceVersion, price, weighted_tokens};
use uuid::Uuid;

const V1: &str = include_str!("fixtures/prices_v1.toml");

fn table_v1() -> PriceTable {
    PriceTable::parse(V1, PriceVersion::new("sha-v1").unwrap()).unwrap()
}

fn usage(input: u64, cw: u64, ttl: CacheTtl, read: u64, output: u64) -> Usage {
    Usage {
        input_tokens: input,
        cache_write_tokens: cw,
        cache_write_ttl: ttl,
        cache_read_tokens: read,
        output_tokens: output,
        provider_cost_micros: None,
    }
}

fn draft(model: &str, usage: Usage) -> EntryDraft {
    EntryDraft {
        tenant_id: TenantId::from_uuid(Uuid::from_u128(1)),
        run_id: RunId::from_uuid(Uuid::from_u128(2)),
        role: "dev".into(),
        profile: "dev-api".into(),
        provider: "anthropic_api".into(),
        model: model.into(),
        usage,
        rtk_bytes_saved: None,
    }
}

#[test]
fn acceptance_example_weighs_40000() {
    let table = table_v1();
    let model = table.model("test-medium").unwrap();
    assert_eq!(model.r_out_f64(), 5.0);
    let u = usage(10_000, 5_000, CacheTtl::OneHour, 100_000, 2_000);
    assert_eq!(weighted_tokens(&u, model), 40_000);
}

#[test]
fn five_minute_writes_weigh_1_25() {
    let table = table_v1();
    let model = table.model("test-medium").unwrap();
    let u = usage(0, 4_000, CacheTtl::FiveMinutes, 0, 0);
    assert_eq!(weighted_tokens(&u, model), 5_000);
}

#[test]
fn rounding_is_half_up() {
    let table = table_v1();
    let model = table.model("test-medium").unwrap();
    // 0.1 × 15 = 1.5 → 2.
    assert_eq!(
        weighted_tokens(&usage(0, 0, CacheTtl::None, 15, 0), model),
        2
    );
    // 1.25 × 1 = 1.25 → 1.
    assert_eq!(
        weighted_tokens(&usage(0, 1, CacheTtl::FiveMinutes, 0, 0), model),
        1
    );
}

#[test]
fn priced_entry_freezes_version_and_cost() {
    let table = table_v1();
    let entry = price(
        &table,
        draft(
            "test-medium",
            usage(10_000, 5_000, CacheTtl::OneHour, 100_000, 2_000),
        ),
    );
    assert_eq!(entry.weighted_tokens(), 40_000);
    // 10k×3 + 5k×6 + 100k×0.3 + 2k×15 micro-USD.
    assert_eq!(entry.cost_micros(), Some(120_000));
    assert!(!entry.unpriced());
    assert_eq!(entry.price_version().as_str(), "sha-v1");
}

#[test]
fn local_provider_costs_zero_but_weighs() {
    let table = table_v1();
    let entry = price(
        &table,
        draft("test-local", usage(1_000, 0, CacheTtl::None, 0, 100)),
    );
    assert_eq!(entry.cost_micros(), Some(0));
    assert_eq!(entry.weighted_tokens(), 1_400);
}

#[test]
fn provider_reported_cost_wins_over_table() {
    let table = table_v1();
    let mut u = usage(1_000, 0, CacheTtl::None, 0, 100);
    u.provider_cost_micros = Some(0);
    let entry = price(&table, draft("test-medium", u));
    assert_eq!(entry.cost_micros(), Some(0));
    assert!(entry.weighted_tokens() > 0);
}

#[test]
fn unknown_model_gets_conservative_unpriced_entry() {
    let table = table_v1();
    // r_out máximo de la tabla v1: test-medium (5), test-small (5), test-local (4).
    assert_eq!(table.max_r_out_f64(), 5.0);
    for model in ["claude-opus-5-5[1m]", "no-existe"] {
        let u = usage(10_000, 5_000, CacheTtl::OneHour, 100_000, 2_000);
        let entry = price(&table, draft(model, u));
        assert!(entry.unpriced(), "{model}");
        assert_eq!(entry.cost_micros(), None);
        assert_eq!(entry.weighted_tokens(), 40_000);
        assert_eq!(entry.draft().usage, u, "tokens crudos completos");
        assert_eq!(entry.price_version().as_str(), "sha-v1");
    }
}

#[test]
fn unpriced_keeps_provider_cost() {
    let mut u = usage(1, 0, CacheTtl::None, 0, 1);
    u.provider_cost_micros = Some(0);
    let entry = price(&table_v1(), draft("no-existe", u));
    assert!(entry.unpriced());
    assert_eq!(entry.cost_micros(), Some(0));
}

#[test]
fn cache_write_without_ttl_is_kept_as_5m() {
    let entry = price(
        &table_v1(),
        draft("test-medium", usage(0, 4_000, CacheTtl::None, 0, 0)),
    );
    assert_eq!(entry.draft().usage.cache_write_ttl, CacheTtl::FiveMinutes);
    assert_eq!(entry.weighted_tokens(), 5_000);
}

#[test]
fn table_rejects_free_model_without_r_out() {
    let src = "[models.x]\ninput = 0\ncache_write_5m = 0\ncache_write_1h = 0\ncache_read = 0\noutput = 0\n";
    let err = PriceTable::parse(src, PriceVersion::new("v").unwrap()).unwrap_err();
    assert!(matches!(err, LedgerError::InvalidPriceTable(m) if m.contains("r_out")));
}

#[test]
fn table_rejects_negative_prices_and_unknown_fields() {
    let negative = "[models.x]\ninput = -1\ncache_write_5m = 0\ncache_write_1h = 0\ncache_read = 0\noutput = 1\n";
    assert!(PriceTable::parse(negative, PriceVersion::new("v").unwrap()).is_err());
    let typo = "[models.x]\ninput = 1\ncache_write_5m = 0\ncache_write_1h = 0\ncache_read = 0\noutput = 1\noutptu = 2\n";
    assert!(PriceTable::parse(typo, PriceVersion::new("v").unwrap()).is_err());
}

#[test]
fn empty_price_version_is_rejected() {
    assert!(PriceVersion::new("  ").is_err());
}

#[test]
fn draft_policy_prices_toml_parses() {
    // El borrador de policies/prices.toml tiene que ser cargable aunque esté pendiente de
    // revisión humana; si un valor quedó como TODO, el parse falla y este test lo muestra.
    let src = include_str!("../../../policies/prices.toml");
    let table = PriceTable::parse(src, PriceVersion::new("draft").unwrap()).unwrap();
    assert!(table.models().count() > 0);
}
