#![forbid(unsafe_code)]
//! E10-S4 de punta a punta con el `claude` FALSO: el diagnóstico de cache ubica el primer byte
//! distinto de un L0 que cambió entre corridas, y un rol bajo su umbral de cache durante 3
//! corridas emite `cache.degraded` una sola vez.

mod common;

use ak_domain::TenantId;
use ak_ledger::cache::{CacheMissReason, diagnose, run_facts};
use ak_store::PgPool;
use common::{ROLE, app_pool, count, new_issue, setup, worker, write_role};
use serde_json::Value;

fn role(context: &str) -> String {
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [context]\n\
         {context}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    )
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_timestamp_injected_in_l0_is_located_by_offset_and_section(pool: PgPool) {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role("charter = \"Mantenés el README. Generado 2026-10-20T10:00:00Z.\""),
    );
    new_issue(&pool, "Primera", None, 3).await;
    let first = worker(&pool, s.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    assert_eq!(first.len(), 1, "{first:?}");

    // El rol se recarga con otro timestamp en el charter: otro L0.
    write_role(
        &s.roles,
        &role("charter = \"Mantenés el README. Generado 2026-10-20T10:05:00Z.\""),
    );
    new_issue(&pool, "Segunda", None, 3).await;
    let second = worker(&pool, s.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    assert_eq!(second.len(), 1, "{second:?}");

    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let body: String = sqlx::query_scalar(
        "SELECT c.body FROM context_prefixes c JOIN runs r ON r.prefix_hash = c.hash
         WHERE r.id = $1",
    )
    .bind(first[0].run_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let expected = body.find("10:00:00Z").unwrap() + 4;
    let facts = run_facts(&mut conn, TenantId::INTERNAL, second[0].run_id)
        .await
        .unwrap()
        .unwrap();
    let diagnosis = diagnose(&facts);
    assert_eq!(diagnosis.previous_run, Some(first[0].run_id));
    let Some(CacheMissReason::L0Changed {
        previous_run,
        divergence: Some(divergence),
    }) = diagnosis
        .reasons
        .iter()
        .find(|r| matches!(r, CacheMissReason::L0Changed { .. }))
    else {
        panic!("{:?}", diagnosis.reasons);
    };
    assert_eq!(*previous_run, first[0].run_id);
    assert_eq!(divergence.offset as usize, expected);
    assert_eq!(divergence.section.as_deref(), Some("charter"));
    assert_eq!(divergence.layer, Some(ak_domain::PrefixLayer::L0));
    // La primera no tiene anterior: nadie escribió el prefijo del rol.
    let facts = run_facts(&mut conn, TenantId::INTERNAL, first[0].run_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        diagnose(&facts)
            .reasons
            .contains(&CacheMissReason::RoleCold)
    );
    // Mismo rol y proyecto: una sola instantánea por prefijo, no una por corrida.
    assert_eq!(
        count(&pool, "SELECT count(*) FROM context_prefixes").await,
        2
    );
}

async fn run_issues(pool: &PgPool, threshold_pct: u8, issues: usize) -> Vec<Value> {
    let s = setup("success", None);
    write_role(
        &s.roles,
        &role(&format!("cache_hit_threshold_pct = {threshold_pct}")),
    );
    for i in 0..issues {
        new_issue(pool, &format!("Issue {i}"), None, 3).await;
    }
    let reports = worker(pool, s.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    assert_eq!(reports.len(), issues, "{reports:?}");
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'cache.degraded' ORDER BY seq")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn three_runs_below_the_role_threshold_emit_cache_degraded_once(pool: PgPool) {
    // El escenario `success` lee ~66% del prompt del cache: bajo un umbral de 95%.
    let events = run_issues(&pool, 95, 4).await;
    assert_eq!(events.len(), 1, "una racha, un aviso: {events:?}");
    let event = &events[0];
    assert_eq!(event["role"], ROLE);
    assert_eq!(event["threshold_pct"], 95);
    assert_eq!(event["streak"], 3);
    assert_eq!(event["runs"].as_array().unwrap().len(), 3);
    assert!(event["runs"][0]["cache_hit_ratio"].as_f64().unwrap() < 0.95);
    assert!(event["reasons"].is_array(), "{event}");
    // Interno y sin despertar a nadie: la tabla de ruteo lo ignora.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'rules.unmatched'
             AND payload::text LIKE '%cache.degraded%'"
        )
        .await,
        0
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_role_above_its_threshold_or_without_one_is_not_reported(pool: PgPool) {
    assert_eq!(run_issues(&pool, 50, 3).await.len(), 0);
}
