#![forbid(unsafe_code)]
//! E2-S6: agrupación por TTL de rol (ADR-0041), contra Postgres real, con el usuario de la
//! aplicación y el reloj manual.

mod common;

use std::time::Duration;

use ak_domain::{IssueId, JobId, RiskClass, TenantId};
use ak_scheduler::{
    CacheTtl, Clock, JobOutcome, Lease, ManualClock, RoleCachePolicy, Scheduler, SchedulerConfig,
    TtlPolicy, WorkerId,
};
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events, runs};
use chrono::{DateTime, Utc};
use common::{app_pool, config, count, event, tenant};

const TTL: Duration = Duration::from_secs(3600);
const GRACE: Duration = Duration::from_secs(10);
const MINUTE: Duration = Duration::from_secs(60);
const L0: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn issue(
    pool: &PgPool,
    tenant: TenantId,
    role: &str,
    severity: Severity,
    human_mention: bool,
) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    let event = event(tenant, "alert.firing");
    let appended = events::append(&mut conn, &event).await.unwrap();
    let issue = issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: format!("{role} {severity:?}"),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: role.into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap();
    issue_events::attach(
        &mut conn,
        &Attach {
            issue_id: issue.id,
            event_id: appended.id(),
            action: Action::Create,
            rule: "test".into(),
            coalesce_key: None,
            window_secs: 0,
            summary: serde_json::json!({}),
            severity,
            human_mention,
        },
    )
    .await
    .unwrap();
    issue.id
}

fn policy(ttl_policy: TtlPolicy, window: Duration, min: u32) -> RoleCachePolicy {
    RoleCachePolicy {
        ttl_policy,
        batch_window: window,
        batch_min: min,
    }
}

/// Scheduler con las políticas publicadas y el reloj manual en la hora de la base
/// (`jobs.created_at` lo pone la base).
async fn manual(pool: &PgPool, policies: &[(&str, RoleCachePolicy)]) -> (Scheduler, ManualClock) {
    let mut cfg: SchedulerConfig = config(TTL, GRACE, 3);
    for (role, policy) in policies {
        cfg.cache_by_role.insert((*role).to_owned(), *policy);
    }
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap();
    let clock = ManualClock::new(now);
    let scheduler = common::scheduler(pool.clone(), cfg).with_clock(Clock::Manual(clock.clone()));
    scheduler.publish_cache_policies().await.unwrap();
    (scheduler, clock)
}

async fn take(scheduler: &Scheduler, role: &str) -> Option<Lease> {
    scheduler
        .checkout_for_roles(&WorkerId::new("w"), &[role.to_owned()])
        .await
        .unwrap()
}

/// Hasta dónde llegó una corrida completa del rol.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reached {
    /// Falló antes de compilar: sin `l0_hash`.
    Nothing,
    /// Compiló su L0 y no llegó al modelo (sandbox, presupuesto): sin asiento (H26, L-770).
    Compiled,
    /// Compiló y llegó al modelo (asiento con prompt > 0): calienta el cache del rol.
    Model,
}

async fn warm_run(
    pool: &PgPool,
    scheduler: &Scheduler,
    tenant: TenantId,
    role: &str,
    reached: Reached,
) {
    issue(pool, tenant, role, Severity::High, false).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = take(scheduler, role)
        .await
        .expect("urgente sale de inmediato");
    scheduler.start_run(&lease).await.unwrap();
    if reached != Reached::Nothing {
        let mut conn = pool.acquire().await.unwrap();
        runs::set_l0_hash(&mut conn, lease.run_id, L0)
            .await
            .unwrap();
    }
    if reached == Reached::Model {
        sqlx::query(
            "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
                input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens,
                output_tokens, weighted_tokens, cost_micros, unpriced, price_version)
             VALUES ($1, $2, $3, 'p', 'subscription', 'm', 100, 900, '1h', 0, 10, 1000, 0,
                false, 't')",
        )
        .bind(tenant.as_uuid())
        .bind(lease.run_id.as_uuid())
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
    }
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
}

async fn queued_job(pool: &PgPool, issue_id: IssueId) -> JobId {
    let id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM jobs WHERE issue_id = $1 AND state = 'queued'")
            .bind(issue_id.as_uuid())
            .fetch_one(pool)
            .await
            .unwrap();
    JobId::from_uuid(id)
}

/// Criterio 1: con separación media de 20 minutos, `auto` devuelve `1h`. Sin media, o con
/// separaciones largas, `5m`; las corridas de una misma ráfaga (< 60 s) no cuentan.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn auto_policy_follows_the_mean_gap_between_wakes(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, clock) = manual(
        &app,
        &[("fixed", policy(TtlPolicy::FiveMinutes, Duration::ZERO, 1))],
    )
    .await;
    assert_eq!(
        scheduler.cache_ttl("dev").await.unwrap(),
        CacheTtl::FiveMinutes
    );

    for _ in 0..4 {
        for role in ["dev", "fixed"] {
            warm_run(&app, &scheduler, tenant, role, Reached::Model).await;
        }
        clock.advance(20 * MINUTE);
    }
    let stats = scheduler.wake_stats("dev").await.unwrap().unwrap();
    assert_eq!(stats.wakes, 4);
    assert_eq!(stats.ewma_gap, Some(20 * MINUTE));
    assert_eq!(scheduler.cache_ttl("dev").await.unwrap(), CacheTtl::OneHour);
    // Política fija: la media no la cambia.
    assert_eq!(
        scheduler.cache_ttl("fixed").await.unwrap(),
        CacheTtl::FiveMinutes
    );

    // Ráfagas cada 2 h: dentro de la ráfaga no se mide, entre ráfagas sí.
    for _ in 0..3 {
        for _ in 0..3 {
            warm_run(&app, &scheduler, tenant, "sre", Reached::Model).await;
            clock.advance(Duration::from_secs(5));
        }
        clock.advance(120 * MINUTE);
    }
    let stats = scheduler.wake_stats("sre").await.unwrap().unwrap();
    assert_eq!(stats.wakes, 9);
    assert!(stats.ewma_gap.unwrap() > 115 * MINUTE, "{stats:?}");
    assert_eq!(
        scheduler.cache_ttl("sre").await.unwrap(),
        CacheTtl::FiveMinutes
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 2: rol caliente (último uso hace 10 min con TTL 1 h) y un job no urgente: sale de
/// inmediato. Una corrida sin `l0_hash` no calentó nada, tampoco una que compiló y no llegó al
/// modelo (sin asiento, H26), y con TTL de 5 min el cache ya venció.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn warm_role_dispatches_non_urgent_work_at_once(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let hour = policy(TtlPolicy::OneHour, Duration::from_secs(3600), 3);
    let (scheduler, clock) = manual(
        &app,
        &[
            ("dev", hour),
            ("nol0", hour),
            ("nomodel", hour),
            (
                "short",
                policy(TtlPolicy::FiveMinutes, Duration::from_secs(3600), 3),
            ),
        ],
    )
    .await;
    warm_run(&app, &scheduler, tenant, "dev", Reached::Model).await;
    warm_run(&app, &scheduler, tenant, "nol0", Reached::Nothing).await;
    warm_run(&app, &scheduler, tenant, "nomodel", Reached::Compiled).await;
    warm_run(&app, &scheduler, tenant, "short", Reached::Model).await;
    clock.advance(10 * MINUTE);

    for role in ["dev", "nol0", "nomodel", "short"] {
        issue(&app, tenant, role, Severity::Normal, false).await;
    }
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 4);
    assert!(take(&scheduler, "dev").await.is_some(), "caliente: sale ya");
    assert!(
        take(&scheduler, "nol0").await.is_none(),
        "sin l0_hash: frío"
    );
    assert!(
        take(&scheduler, "nomodel").await.is_none(),
        "compiló y no llegó al modelo: frío"
    );
    assert!(
        take(&scheduler, "short").await.is_none(),
        "TTL de 5 min vencido"
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 3: rol frío y job no urgente: espera hasta `batch_window` o hasta `batch_min`
/// jobs, lo primero que ocurra. Mientras espera no hay corrida ni job nuevo (invariante 2).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn cold_role_holds_until_the_window_or_the_minimum(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let ten_minutes = policy(TtlPolicy::Auto, 10 * MINUTE, 3);
    let (scheduler, clock) = manual(&app, &[("dev", ten_minutes), ("ops", ten_minutes)]).await;

    // Mínimo: con el tercer job listo sale la ráfaga entera, antes de la ventana.
    let mut burst = Vec::new();
    for _ in 0..2 {
        burst.push(issue(&app, tenant, "ops", Severity::Low, false).await);
    }
    scheduler.schedule_actionable().await.unwrap();
    assert!(take(&scheduler, "ops").await.is_none(), "2 de 3: espera");
    burst.push(issue(&app, tenant, "ops", Severity::Normal, false).await);
    scheduler.schedule_actionable().await.unwrap();
    let mut leased = Vec::new();
    while let Some(lease) = take(&scheduler, "ops").await {
        leased.push(lease.issue_id);
    }
    leased.sort();
    burst.sort();
    assert_eq!(leased, burst);

    // Ventana: un job solo sale a los 10 minutos.
    let lonely = issue(&app, tenant, "dev", Severity::Normal, false).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 1);
    let job = queued_job(&app, lonely).await;
    assert!(take(&scheduler, "dev").await.is_none());
    assert!(!scheduler.batch_released(job).await.unwrap());
    clock.advance(9 * MINUTE);
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert!(take(&scheduler, "dev").await.is_none());
    assert_eq!(count(&app, "runs").await, 3);
    // Margen: el reloj arrancó antes de que la base fijara `created_at` (L-280).
    clock.advance(2 * MINUTE);
    assert!(scheduler.batch_released(job).await.unwrap());
    assert_eq!(take(&scheduler, "dev").await.unwrap().issue_id, lonely);
    assert_eq!(count(&app, "jobs").await, 4);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 4: lo urgente (severidad alta o crítica, mención humana) no espera la ventana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn urgent_work_skips_the_window_of_a_cold_role(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, _clock) = manual(
        &app,
        &[("dev", policy(TtlPolicy::OneHour, 10 * MINUTE, 50))],
    )
    .await;
    for (severity, mention) in [
        (Severity::Critical, false),
        (Severity::High, false),
        (Severity::Low, true),
    ] {
        let id = issue(&app, tenant, "dev", severity, mention).await;
        scheduler.schedule_actionable().await.unwrap();
        let lease = take(&scheduler, "dev").await.expect("urgente");
        assert_eq!(lease.issue_id, id, "{severity:?} {mention}");
        // La corrida termina sin `l0_hash`: el rol sigue frío para el siguiente.
        scheduler.start_run(&lease).await.unwrap();
        scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
    }
    issue(&app, tenant, "dev", Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();
    assert!(
        take(&scheduler, "dev").await.is_none(),
        "no urgente: espera"
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// La EWMA la escribe solo el trigger: la aplicación no la puede fabricar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_write_wake_stats(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    for sql in [
        "INSERT INTO role_wake_stats (role, wakes, last_wake_at) VALUES ('dev', 1, now())",
        "UPDATE role_wake_stats SET ewma_gap_secs = 1",
        "DELETE FROM role_wake_stats",
        "TRUNCATE role_wake_stats",
    ] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        let code = err.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("42501"), "{sql}");
    }
}

/// QA D1/D2: dos workers que publican a la vez no chocan, y uno sin políticas no borra las
/// vigentes.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_publications_do_not_collide(pool: PgPool) {
    let app = app_pool(&pool, 8).await;
    let configured = |window: u64| {
        let mut cfg: SchedulerConfig = config(TTL, GRACE, 3);
        for role in ["dev", "ops", "sre"] {
            cfg.cache_by_role.insert(
                role.to_owned(),
                policy(TtlPolicy::Auto, Duration::from_secs(window), 3),
            );
        }
        common::scheduler(app.clone(), cfg)
    };
    for _ in 0..10 {
        let (a, b) = (configured(600), configured(900));
        let (ra, rb) = tokio::join!(a.publish_cache_policies(), b.publish_cache_policies());
        ra.unwrap();
        rb.unwrap();
    }
    assert_eq!(count(&app, "role_cache_policies").await, 3);

    common::scheduler(app.clone(), config(TTL, GRACE, 3))
        .publish_cache_policies()
        .await
        .unwrap();
    assert_eq!(count(&app, "role_cache_policies").await, 3);
}
