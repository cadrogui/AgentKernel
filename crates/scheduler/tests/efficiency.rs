#![forbid(unsafe_code)]
//! E5-S4: digest diario de eficiencia (ADR-0056). Un `efficiency.daily` por tenant con
//! actividad y día, con las mismas cifras que cuentan las métricas del scheduler.

mod common;

use std::time::Duration;

use ak_scheduler::{Clock, JobOutcome, ManualClock, WorkerId};
use ak_store::PgPool;
use chrono::NaiveDate;
use common::{ROLE, app_pool, config, count, issue_from_event, start, tenant};

async fn digests(pool: &PgPool) -> Vec<(uuid::Uuid, serde_json::Value)> {
    sqlx::query_as(
        "SELECT tenant_id, payload FROM events WHERE kind = 'efficiency.daily' ORDER BY seq",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn one_digest_per_active_tenant_and_day_with_the_scheduler_figures(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    );
    let active = tenant();
    let _quiet = tenant();
    issue_from_event(&app, active).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .unwrap();
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::InfraFailure)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version, rtk_bytes_saved)
         VALUES ($1, $2, $3, 'p', 'subscription', 'm', 100, 0, 'none', 300, 0, 1000, 0, false,
            't', 64)",
    )
    .bind(active.as_uuid())
    .bind(lease.run_id.as_uuid())
    .bind(ROLE)
    .execute(&app)
    .await
    .unwrap();
    let today: NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&app)
        .await
        .unwrap();
    let ledger_before = count(&app, "ledger_entries").await;

    let report = scheduler.emit_efficiency_digest_for(today).await.unwrap();
    assert_eq!(
        report.emitted,
        vec![active],
        "el tenant sin actividad no recibe digest"
    );
    let again = scheduler.emit_efficiency_digest_for(today).await.unwrap();
    assert!(again.emitted.is_empty());
    assert_eq!(again.duplicates, 1, "idempotente por tenant y día");

    let all = digests(&app).await;
    assert_eq!(all.len(), 1);
    let (owner, payload) = &all[0];
    assert_eq!(*owner, active.as_uuid());
    assert_eq!(payload["day"], today.to_string());
    let total = &payload["total"];
    assert_eq!(total["weighted_tokens"], 1000);
    assert_eq!(total["prompt_tokens"], 400);
    assert_eq!(total["cache_hit_ratio"], 0.75);
    assert_eq!(total["rtk_bytes_saved"], 64);
    assert_eq!(total["runs"], 1);
    assert_eq!(total["delivered_issues"], 0);
    assert!(total["weighted_tokens_per_delivered_issue"].is_null());
    let metrics = scheduler.metrics();
    assert_eq!(total["wakes_idle"], metrics.wakes_idle_total.get());
    assert_eq!(total["wakes_idle"], 0);
    assert_eq!(
        total["runs_without_progress"],
        metrics
            .runs_without_progress
            .with_label_values(&[ROLE])
            .get()
    );
    assert_eq!(payload["roles"][0]["role"], ROLE);
    assert_eq!(
        count(&app, "ledger_entries").await,
        ledger_before,
        "emitir el digest no gasta tokens"
    );
    assert_eq!(count(&app, "jobs").await, 1, "ni crea trabajo");
}

/// Sin `day`: cubre el día UTC anterior según el reloj del scheduler, y un día sin actividad
/// no emite nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_default_day_is_the_previous_closed_utc_day(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let clock = ManualClock::new(start());
    let scheduler = common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    )
    .with_clock(Clock::Manual(clock));
    let report = scheduler.emit_efficiency_digest().await.unwrap();
    assert_eq!(report.day, Some(start().date_naive().pred_opt().unwrap()));
    assert!(report.emitted.is_empty());
    assert!(digests(&app).await.is_empty());
}

/// QA de E5-S4: dos servers que emiten a la vez el digest del mismo día dejan uno por tenant y
/// ninguno de los dos falla (el lock de `event_seq` serializa el chequeo del dedupe).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn two_servers_emitting_at_once_leave_one_digest_per_tenant(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let setup = common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    );
    let tenants = [tenant(), tenant(), tenant()];
    for t in tenants {
        issue_from_event(&app, t).await;
    }
    setup.schedule_actionable().await.unwrap();
    let mut leases = Vec::new();
    for _ in tenants {
        let lease = setup.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
        setup.start_run(&lease).await.unwrap();
        leases.push(lease);
    }
    for lease in &leases {
        setup.finish(lease, JobOutcome::InfraFailure).await.unwrap();
    }
    let active: i64 = sqlx::query_scalar("SELECT count(DISTINCT tenant_id) FROM runs")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(active, 3, "una corrida por tenant");
    let today: NaiveDate = sqlx::query_scalar("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&app)
        .await
        .unwrap();
    let a = common::scheduler(
        app_pool(&pool, 2).await,
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    );
    let b = common::scheduler(
        app_pool(&pool, 2).await,
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    );
    for _ in 0..5 {
        let (ra, rb) = tokio::join!(
            a.emit_efficiency_digest_for(today),
            b.emit_efficiency_digest_for(today)
        );
        let (ra, rb) = (ra.unwrap(), rb.unwrap());
        assert_eq!(ra.emitted.len() + ra.duplicates, tenants.len());
        assert_eq!(rb.emitted.len() + rb.duplicates, tenants.len());
    }
    let all = digests(&app).await;
    assert_eq!(
        all.len(),
        tenants.len(),
        "uno por tenant, no uno por server"
    );
    let mut owners: Vec<uuid::Uuid> = all.iter().map(|(t, _)| *t).collect();
    owners.sort();
    owners.dedup();
    assert_eq!(owners.len(), tenants.len());
}
