#![forbid(unsafe_code)]
//! E4-S6: cuota de la suscripción proactiva (ADR-0033 §1, ADR-0034 §3, ADR-0035 §1), contra
//! Postgres real y con el usuario de la aplicación.

mod common;

use std::time::Duration;

use ak_domain::{IssueId, QuotaSample, QuotaStatus, RiskClass, RunId, TenantId, Utilization};
use ak_scheduler::quota::{QuotaRun, UsageLimitSignal};
use ak_scheduler::{
    Clock, JobOutcome, Lease, ManualClock, RoleCachePolicy, Scheduler, TtlPolicy, WorkerId,
};
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events, quota};
use chrono::{DateTime, TimeDelta, Utc};
use common::{app_pool, config, event, tenant};

const ROLE: &str = "dev";
const PROFILE: &str = "subscription";

async fn issue(pool: &PgPool, tenant: TenantId, severity: Severity) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    let event = event(tenant, "alert.firing");
    let appended = events::append(&mut conn, &event).await.unwrap();
    let issue = issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: format!("{severity:?}"),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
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
            human_mention: false,
        },
    )
    .await
    .unwrap();
    issue.id
}

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn manual(pool: &PgPool) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(db_now(pool).await);
    let scheduler = common::scheduler(
        pool.clone(),
        config(Duration::from_secs(3600), Duration::from_secs(10), 3),
    )
    .with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

async fn lease(scheduler: &Scheduler, worker: &str) -> Option<Lease> {
    scheduler.checkout(&WorkerId::new(worker)).await.unwrap()
}

fn sample(
    limit_type: &str,
    status: QuotaStatus,
    u: Option<f64>,
    resets_at: DateTime<Utc>,
) -> QuotaSample {
    QuotaSample {
        limit_type: limit_type.into(),
        status,
        utilization: u.and_then(Utilization::new),
        resets_at: Some(resets_at),
    }
}

fn run(tenant: TenantId, run_id: RunId, samples: Vec<QuotaSample>) -> QuotaRun {
    QuotaRun {
        tenant_id: tenant,
        role: ROLE.into(),
        profile: PROFILE.into(),
        run_id,
        correlation_id: None,
        samples,
        usage_limit: None,
        roles: vec![ROLE.into()],
    }
}

/// Una corrida real (para la FK de `run_id`) que termina bien.
async fn finished_run(scheduler: &Scheduler, app: &PgPool, tenant: TenantId) -> RunId {
    issue(app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = lease(scheduler, "w0").await.expect("corrida de apoyo");
    done(scheduler, &lease).await;
    lease.run_id
}

async fn done(scheduler: &Scheduler, lease: &Lease) {
    scheduler.start_run(lease).await.unwrap();
    scheduler
        .finish(lease, JobOutcome::Completed)
        .await
        .unwrap();
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// Criterios 1, 2 y 7: 5 h al 85% → lo no urgente espera hasta `resets_at` (un solo
/// `quota.warning` por ventana), lo crítico pasa y el hold no cuenta como wake ocioso.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn five_hour_at_85_holds_non_urgent_and_lets_critical_through(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, clock) = manual(&app).await;
    let run_id = finished_run(&scheduler, &app, tenant).await;
    let now = clock.now();
    let reset = now + TimeDelta::hours(2);
    let warn = sample("five_hour", QuotaStatus::AllowedWarning, Some(0.85), reset);
    let report = scheduler
        .record_quota(&run(tenant, run_id, vec![warn.clone()]))
        .await
        .unwrap();
    assert_eq!(report.warnings, 1);
    assert_eq!(report.holds.len(), 1);
    assert_eq!(report.holds[0].min_priority, 2);
    assert_eq!(report.holds[0].until, reset);
    // Otra corrida con la misma ventana: ni aviso nuevo ni hold duplicado.
    let again = scheduler
        .record_quota(&run(tenant, run_id, vec![warn]))
        .await
        .unwrap();
    assert_eq!((again.warnings, again.holds.len()), (0, 0));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'quota.warning'"
        )
        .await,
        1
    );
    let estimated: bool = sqlx::query_scalar(
        "SELECT (payload->'cost_estimate'->>'estimated')::boolean FROM events
         WHERE kind = 'quota.warning'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(estimated, "la estimación va marcada como local (ADR-0035)");

    let normal = issue(&app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    for _ in 0..3 {
        assert!(lease(&scheduler, "w1").await.is_none());
    }
    let critical = issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let taken = lease(&scheduler, "w1").await.expect("lo crítico pasa");
    assert_eq!(taken.issue_id, critical);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    done(&scheduler, &taken).await;

    // Pasado `resets_at`, lo no urgente corre.
    clock.advance(Duration::from_secs(2 * 3600 + 1));
    assert_eq!(
        lease(&scheduler, "w1").await.map(|l| l.issue_id),
        Some(normal)
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 6: la semanal al 92% con la de 5 h al 10% retiene lo no urgente (gana la más
/// restrictiva).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn weekly_at_92_wins_over_five_hour_at_10(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, clock) = manual(&app).await;
    let run_id = finished_run(&scheduler, &app, tenant).await;
    let now = clock.now();
    let weekly_reset = now + TimeDelta::days(3);
    let report = scheduler
        .record_quota(&run(
            tenant,
            run_id,
            vec![
                sample(
                    "five_hour",
                    QuotaStatus::Allowed,
                    Some(0.10),
                    now + TimeDelta::hours(4),
                ),
                sample("seven_day", QuotaStatus::Allowed, Some(0.92), weekly_reset),
            ],
        ))
        .await
        .unwrap();
    assert_eq!(report.holds.len(), 1);
    assert_eq!(report.holds[0].min_priority, 3, "solo lo crítico");
    assert_eq!(report.holds[0].until, weekly_reset);
    issue(&app, tenant, Severity::High).await;
    scheduler.schedule_actionable().await.unwrap();
    assert!(lease(&scheduler, "w1").await.is_none());
}

/// Criterio 9: sin observación (`unknown`) o con una más vieja que la ventana
/// (`unavailable`), el trabajo pasa como `healthy`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unknown_and_stale_observations_let_work_through(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, _clock) = manual(&app).await;
    let run_id = finished_run(&scheduler, &app, tenant).await;
    // Unknown: nunca hubo observación y el job sale.
    issue(&app, tenant, Severity::Low).await;
    scheduler.schedule_actionable().await.unwrap();
    let taken = lease(&scheduler, "w1").await.expect("unknown pasa");
    done(&scheduler, &taken).await;

    // Unavailable: una observación de 5 h al 99% de hace 6 h (el dueño la siembra en el pasado).
    sqlx::query(
        "INSERT INTO provider_quota (tenant_id, profile, limit_type, status, utilization,
             resets_at, observed_at)
         VALUES ($1, $2, 'five_hour', 'allowed_warning', 0.99, now() + interval '1 hour',
             now() - interval '6 hours')",
    )
    .bind(tenant.as_uuid())
    .bind(PROFILE)
    .execute(&pool)
    .await
    .unwrap();
    let now = db_now(&pool).await;
    let report = scheduler
        .record_quota(&run(
            tenant,
            run_id,
            vec![sample(
                "seven_day",
                QuotaStatus::Allowed,
                Some(0.05),
                now + TimeDelta::days(5),
            )],
        ))
        .await
        .unwrap();
    assert!(report.holds.is_empty(), "{report:?}");
    issue(&app, tenant, Severity::Low).await;
    scheduler.schedule_actionable().await.unwrap();
    assert!(lease(&scheduler, "w1").await.is_some(), "unavailable pasa");
}

/// Criterios 3 y 8: tras un `UsageLimit`, el hold vence en `resets_at` + margen; al vencer,
/// con 12 issues encolados, sale un solo job (la sonda) hasta que haya una observación
/// posterior; la primera `allowed` emite `role.resumed` y suelta la cola.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn usage_limit_hold_expires_into_a_single_probe(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = common::scheduler(
        app.clone(),
        config(Duration::from_secs(3600), Duration::from_secs(10), 3),
    );
    issue(&app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    let first = lease(&scheduler, "w0").await.unwrap();
    let now = db_now(&pool).await;
    let reset = now + TimeDelta::minutes(30);
    let mut limited = run(
        tenant,
        first.run_id,
        vec![sample("five_hour", QuotaStatus::Rejected, Some(1.0), reset)],
    );
    limited.usage_limit = Some(UsageLimitSignal {
        resets_at: Some(reset),
        limit_type: Some("five_hour".into()),
        notification: None,
    });
    limited.roles = vec![ROLE.into(), "reviewer".into()];
    let report = scheduler.record_quota(&limited).await.unwrap();
    assert_eq!(report.holds.len(), 2, "un hold por rol de la cuenta");
    let until = report.holds[0].until;
    assert!(until >= reset + TimeDelta::seconds(60) && until <= reset + TimeDelta::seconds(180));
    scheduler.start_run(&first).await.unwrap();
    let finished = scheduler
        .finish(&first, JobOutcome::QuotaDeferred)
        .await
        .unwrap();
    assert_eq!(finished.job, ak_domain::JobState::Queued);
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE id = $1")
        .bind(first.job_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0, "el rechazo por cuota no consume intento");
    let paused_until: Option<String> = sqlx::query_scalar(
        "SELECT payload->>'until' FROM events WHERE kind = 'role.paused' AND payload->>'role' = 'dev'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(paused_until.is_some());

    for _ in 0..11 {
        issue(&app, tenant, Severity::Normal).await;
    }
    scheduler.schedule_actionable().await.unwrap();
    assert!(lease(&scheduler, "w1").await.is_none(), "hold vigente");

    // Vence el hold (el dueño simula el paso del tiempo), siempre después del rechazo.
    sqlx::query(
        "UPDATE role_holds SET until = (SELECT max(observed_at) FROM provider_quota)
             + interval '1 microsecond'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let probe = lease(&scheduler, "w1").await.expect("la sonda");
    for _ in 0..3 {
        assert!(
            lease(&scheduler, "w2").await.is_none(),
            "un solo job por perfil"
        );
    }
    let now = db_now(&pool).await;
    let report = scheduler
        .record_quota(&run(
            tenant,
            probe.run_id,
            vec![sample(
                "five_hour",
                QuotaStatus::Allowed,
                Some(0.02),
                now + TimeDelta::hours(5),
            )],
        ))
        .await
        .unwrap();
    assert_eq!(report.resumed, [ROLE]);
    done(&scheduler, &probe).await;
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'role.resumed'"
        )
        .await,
        1
    );
    let mut leased = 0;
    while let Some(l) = lease(&scheduler, "w3").await {
        leased += 1;
        assert!(leased <= 12, "{l:?}");
    }
    assert_eq!(leased, 11, "con la observación nueva rige el gate normal");
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 5: sin `resets_at`, los rechazos repetidos siguen el backoff 15/30/60 min con
/// tope de 2 h.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn usage_limit_without_reset_backs_off_up_to_two_hours(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let (scheduler, clock) = manual(&app).await;
    let run_id = finished_run(&scheduler, &app, tenant).await;
    let mut minutes = Vec::new();
    for _ in 0..6 {
        let mut r = run(
            tenant,
            run_id,
            vec![QuotaSample {
                limit_type: "five_hour".into(),
                status: QuotaStatus::Rejected,
                utilization: None,
                resets_at: None,
            }],
        );
        r.usage_limit = Some(UsageLimitSignal {
            resets_at: None,
            limit_type: None,
            notification: None,
        });
        let report = scheduler.record_quota(&r).await.unwrap();
        minutes.push((report.holds[0].until - clock.now()).num_minutes());
    }
    assert_eq!(minutes, [15, 30, 60, 120, 120, 120]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'quota.escalated'"
        )
        .await,
        1,
        "aviso escalado una sola vez (QA D4)"
    );
}

/// L-067: grants mínimos y guardas de las dos tablas, conectados como la aplicación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn quota_tables_guard_against_the_app(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let tenant = tenant();
    let scheduler = common::scheduler(
        app.clone(),
        config(Duration::from_secs(3600), Duration::from_secs(10), 3),
    );
    let run_id = finished_run(&scheduler, &app, tenant).await;
    let now = db_now(&pool).await;
    let s = sample(
        "five_hour",
        QuotaStatus::Allowed,
        Some(0.5),
        now + TimeDelta::hours(1),
    );
    let mut conn = app.acquire().await.unwrap();
    quota::record(&mut conn, tenant, PROFILE, ROLE, run_id, &s, Some(0.04))
        .await
        .unwrap();
    quota::record(&mut conn, tenant, PROFILE, ROLE, run_id, &s, Some(0.02))
        .await
        .unwrap();
    let rows = quota::observations(&mut conn, tenant, PROFILE)
        .await
        .unwrap();
    let ewma = rows[0].cost_ewma[ROLE];
    assert!((ewma - (0.3 * 0.02 + 0.7 * 0.04)).abs() < 1e-9, "{ewma}");

    let denied = |sql: &'static str| {
        let app = app.clone();
        async move {
            let err = sqlx::query(sql).execute(&app).await.unwrap_err();
            err.to_string()
        }
    };
    for sql in [
        "DELETE FROM provider_quota",
        "TRUNCATE provider_quota",
        "UPDATE provider_quota SET tenant_id = gen_random_uuid()",
        "ALTER TABLE provider_quota DISABLE TRIGGER provider_quota_guard",
        "UPDATE role_holds SET until = now() + interval '1 day'",
        "DELETE FROM role_holds",
        "TRUNCATE role_holds",
        "ALTER TABLE role_holds DISABLE TRIGGER role_holds_insert_guard",
    ] {
        let msg = denied(sql).await;
        assert!(
            msg.contains("permission denied") || msg.contains("must be owner"),
            "{sql}: {msg}"
        );
    }
    for sql in [
        "UPDATE provider_quota SET observed_at = observed_at - interval '1 hour'",
        "UPDATE provider_quota SET observed_at = now() + interval '1 hour'",
        "UPDATE provider_quota SET cost_ewma = '{\"dev\": 7}'",
        "UPDATE provider_quota SET utilization = 1.5",
    ] {
        let msg = denied(sql).await;
        assert!(
            msg.contains("provider_quota") || msg.contains("check"),
            "{sql}: {msg}"
        );
    }
    let insert = |until: &'static str, reason: &'static str, prio: i16| {
        let app = app.clone();
        async move {
            sqlx::query(&format!(
                "INSERT INTO role_holds (tenant_id, role, profile, reason, min_priority, until,
                     created_at)
                 VALUES ($1, 'dev', 'subscription', '{reason}', $2, {until}, now() - interval '1 day')
                 RETURNING created_at > now() - interval '1 minute', until <= now()"
            ))
            .bind(tenant.as_uuid())
            .bind(prio)
            .fetch_one(&app)
            .await
            .map(|row| {
                use sqlx::Row;
                (row.get::<bool, _>(0), row.get::<bool, _>(1))
            })
        }
    };
    assert!(
        insert("now() - interval '1 minute'", "quota", 2)
            .await
            .is_err(),
        "nace vencido"
    );
    assert!(
        insert("now() + interval '9 days'", "quota", 2)
            .await
            .is_err(),
        "más de 8 días"
    );
    assert!(
        insert("now() + interval '1 hour'", "release", 2)
            .await
            .is_err(),
        "forma de release"
    );
    assert!(
        insert("now() + interval '1 hour'", "quota", 5)
            .await
            .is_err(),
        "prioridad"
    );
    // `created_at` lo pone la base y una liberación vence en el acto.
    assert_eq!(
        insert("now() + interval '1 hour'", "quota", 2)
            .await
            .unwrap(),
        (true, false)
    );
    // QA D1: la app no levanta ni acorta un hold con una fila nueva.
    assert!(insert("now()", "release", 0).await.is_err(), "hold vigente");
    assert!(
        insert("now() + interval '2 hours'", "usage_limit", 4)
            .await
            .is_ok()
    );
    assert!(
        insert("now() + interval '1 hour'", "quota", 4)
            .await
            .is_err(),
        "acorta"
    );
    assert!(
        insert("now() + interval '3 hours'", "usage_limit", 2)
            .await
            .is_err(),
        "afloja"
    );
    assert!(
        insert("now() + interval '3 hours'", "usage_limit", 4)
            .await
            .is_ok()
    );
    sqlx::query(
        "UPDATE role_holds SET until = (SELECT max(observed_at) FROM provider_quota)
             + interval '1 microsecond'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        insert("now()", "release", 0).await.is_err(),
        "sin observación posterior"
    );
    quota::record(&mut conn, tenant, PROFILE, ROLE, run_id, &s, None)
        .await
        .unwrap();
    assert_eq!(insert("now()", "release", 0).await.unwrap(), (true, true));
}

/// L-340: E4-S6 y E2-S6 redefinieron `job_dispatchable` en paralelo y la última migración pisó
/// a la otra. En la misma base, la agrupación por TTL y un hold de cuota tienen que retener
/// cada uno lo suyo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn quota_hold_and_ttl_batching_apply_together(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let mut cfg = config(Duration::from_secs(3600), Duration::from_secs(10), 3);
    cfg.cache_by_role.insert(
        ROLE.into(),
        RoleCachePolicy {
            ttl_policy: TtlPolicy::FiveMinutes,
            batch_window: Duration::from_secs(3600),
            batch_min: 50,
        },
    );
    let clock = ManualClock::new(db_now(&app).await);
    let scheduler = common::scheduler(app.clone(), cfg).with_clock(Clock::Manual(clock.clone()));
    scheduler.publish_cache_policies().await.unwrap();

    // Corrida de apoyo crítica (urgente: no espera la ventana) y sin `l0_hash`: el rol queda frío.
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let support = lease(&scheduler, "w0").await.expect("lo crítico no espera");
    done(&scheduler, &support).await;

    // Sin hold, lo no urgente espera la ventana de 1 h (L-280: el job nace antes de avanzar).
    let normal = issue(&app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    assert!(
        lease(&scheduler, "w1").await.is_none(),
        "la agrupación por TTL se perdió"
    );

    let report = scheduler
        .record_quota(&run(
            tenant,
            support.run_id,
            vec![sample(
                "five_hour",
                QuotaStatus::AllowedWarning,
                Some(0.85),
                clock.now() + TimeDelta::hours(2),
            )],
        ))
        .await
        .unwrap();
    assert_eq!(report.holds.len(), 1);
    assert_eq!(report.holds[0].min_priority, 2);

    // Cumplida la ventana, el hold de cuota sigue reteniendo lo no urgente.
    clock.advance(Duration::from_secs(3600 + 60));
    assert!(
        lease(&scheduler, "w1").await.is_none(),
        "el hold de cuota se perdió"
    );
    let critical = issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let taken = lease(&scheduler, "w1").await.expect("lo crítico pasa");
    assert_eq!(taken.issue_id, critical);
    done(&scheduler, &taken).await;

    // Vencido el hold, lo no urgente corre.
    clock.advance(Duration::from_secs(3600));
    assert_eq!(
        lease(&scheduler, "w1").await.map(|l| l.issue_id),
        Some(normal)
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// L-340: la definición vigente de `job_dispatchable` conserva todas las condiciones (E5, E4-S6,
/// E2-S6, E4-S7). Quien la redefina parte de la última versión.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn job_dispatchable_keeps_every_condition(pool: PgPool) {
    let def: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('job_dispatchable(jobs, timestamptz)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for part in [
        "platform_is_halted",
        "role_is_paused",
        "issue_exhausted_budget",
        "role_held",
        "quota_failover_denial",
        "quota_probe_busy",
        "job_batch_released",
    ] {
        assert!(def.contains(part), "job_dispatchable perdió {part}: {def}");
    } // `role_cache_warm` va dentro de `job_batch_released`: un rol caliente lo es por un job
    // arrendado o por una corrida que llegó al modelo (asiento con prompt > 0; H26, L-770).
    let warm: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('role_cache_warm(text, timestamptz)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for part in [
        "jobs",
        "role_cache_ttl_secs",
        "ledger_entries",
        "cache_write_tokens",
    ] {
        assert!(warm.contains(part), "role_cache_warm perdió {part}: {warm}");
    }
    let released: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('job_batch_released(jobs, timestamptz)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(released.contains("role_cache_warm"), "{released}");
}
