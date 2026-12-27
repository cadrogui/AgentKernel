#![forbid(unsafe_code)]
//! E4-S7: failover a la API para trabajo crítico (ADR-0035 §4, ADR-0059), contra Postgres real
//! y con el usuario de la aplicación. El hold sale de una corrida real cortada por cuota
//! (`record_quota` con `UsageLimit`); los presupuestos los fija el dueño con `set_budget`.

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueId, QuotaSample, QuotaStatus, RiskClass, RunId, TenantId};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec};
use ak_scheduler::quota::{QuotaRun, UsageLimitSignal};
use ak_scheduler::{JobOutcome, Lease, Scheduler, SchedulerConfig, WorkerId};
use ak_store::failover::RoleFailoverPolicy;
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events};
use chrono::{DateTime, TimeDelta, Utc};
use common::{app_pool, config, event, tenant};

const ROLE: &str = "sre";
const API: &str = "sre-api";
/// Tokens ponderados de la corrida de apoyo: la estimación del costo del rol.
const HISTORY: i64 = 1_000;

fn policy(api_profile: Option<&str>, max: u8) -> Vec<RoleFailoverPolicy> {
    vec![RoleFailoverPolicy {
        role: ROLE.into(),
        api_profile: api_profile.map(str::to_owned),
        max_runs_per_hold: max,
    }]
}

async fn scheduler(app: &PgPool, failover: Vec<RoleFailoverPolicy>) -> Scheduler {
    let mut cfg: SchedulerConfig = config(Duration::from_secs(3600), Duration::from_secs(10), 3);
    cfg.failover = failover;
    let scheduler = common::scheduler(app.clone(), cfg);
    scheduler.publish_failover_policies().await.unwrap();
    scheduler
}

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

async fn lease(scheduler: &Scheduler) -> Option<Lease> {
    scheduler.checkout(&WorkerId::new("w")).await.unwrap()
}

async fn spend(app: &PgPool, tenant: TenantId, run: RunId, weighted: i64) {
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version)
         VALUES ($1, $2, $3, 'sre-subscription', 'subscription', 'm', $4, 0, 'none', 0, 0, $4,
            0, false, 't')",
    )
    .bind(tenant.as_uuid())
    .bind(run.as_uuid())
    .bind(ROLE)
    .bind(weighted)
    .execute(app)
    .await
    .unwrap();
}

/// La suscripción rechaza la corrida `run_id` por cuota: hold `exhausted` (nada pasa).
async fn usage_limit(scheduler: &Scheduler, app: &PgPool, tenant: TenantId, run_id: RunId) {
    let reset = db_now(app).await + TimeDelta::minutes(30);
    let report = scheduler
        .record_quota(&QuotaRun {
            tenant_id: tenant,
            role: ROLE.into(),
            profile: "subscription".into(),
            run_id,
            correlation_id: None,
            samples: vec![QuotaSample {
                limit_type: "five_hour".into(),
                status: QuotaStatus::Rejected,
                utilization: None,
                resets_at: Some(reset),
            }],
            usage_limit: Some(UsageLimitSignal {
                resets_at: Some(reset),
                limit_type: Some("five_hour".into()),
                notification: None,
            }),
            roles: vec![ROLE.into()],
        })
        .await
        .unwrap();
    assert_eq!(report.holds.len(), 1);
}

/// Una corrida normal del rol gasta `HISTORY` (la historia para la estimación) y la suscripción
/// la corta por cuota. Queda el hold vigente y ese job en cola, retenido.
async fn held(scheduler: &Scheduler, app: &PgPool, tenant: TenantId) {
    issue(app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    let first = lease(scheduler).await.expect("corrida de apoyo");
    scheduler.start_run(&first).await.unwrap();
    spend(app, tenant, first.run_id, HISTORY).await;
    usage_limit(scheduler, app, tenant, first.run_id).await;
    scheduler
        .finish(&first, JobOutcome::QuotaDeferred)
        .await
        .unwrap();
}

async fn set_budget(owner: &PgPool, tenant: TenantId, limit: u64) {
    let mut conn = owner.acquire().await.unwrap();
    budgets::set(
        &mut conn,
        &BudgetSpec {
            tenant_id: tenant,
            scope: BudgetScope::Role,
            scope_id: ROLE.into(),
            period: BudgetPeriod::Day,
            limit_weighted: limit,
            limit_cost_micros: None,
            soft_pct: 80,
            hard_pct: 100,
        },
        &HumanId::new("operadora"),
    )
    .await
    .unwrap();
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn denials(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT payload->>'reason' FROM events WHERE kind = 'quota.failover_denied' ORDER BY seq",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Criterio 1: con la configuración por defecto (sin `[failover]`), el crítico espera el hold
/// y no hay avisos de failover.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn default_config_critical_waits_for_the_hold(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, Vec::new()).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();

    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind LIKE 'quota.failover%'"
        )
        .await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM role_failover_policies").await,
        0
    );
}

/// Criterio 2: encendido, con hold vigente, crítico y presupuesto, la corrida sale por el perfil
/// API, se emite `quota.failover` y `runs.profile` lleva el motivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn critical_with_budget_runs_through_the_api_profile(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 2)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    let critical = issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();

    let leased = lease(&scheduler).await.expect("el crítico sale por la API");
    assert_eq!(leased.issue_id, critical);
    let profile: serde_json::Value = sqlx::query_scalar("SELECT profile FROM runs WHERE id = $1")
        .bind(leased.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(profile["name"], API);
    assert_eq!(profile["reason"], "quota_failover");
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        ak_store::failover::profile_for_run(&mut conn, leased.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(API)
    );
    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'quota.failover'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(payload["role"], ROLE);
    assert_eq!(payload["profile"], API);
    assert_eq!(payload["issue_id"], critical.to_string());
    assert_eq!(payload["cost_estimate"]["weighted_tokens"], HISTORY);
    assert_eq!(payload["cost_estimate"]["estimated"], true);
    // El trabajo normal sigue esperando el hold.
    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 3: el mismo caso con un issue no crítico espera el hold, sin aviso.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn non_critical_waits_for_the_hold(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 2)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    issue(&app, tenant, Severity::High).await;
    scheduler.schedule_actionable().await.unwrap();

    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM quota_failovers").await,
        0
    );
}

/// Criterio 4: sin presupuesto suficiente para la estimación (o sin presupuesto), no hay
/// failover y el aviso lo dice, una sola vez por motivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_enough_budget_there_is_no_failover_and_the_notice_says_why(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 2)).await;
    held(&scheduler, &app, tenant).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();

    // Sin ningún presupuesto que lo alcance: no hay techo, no hay failover.
    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 1);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 0, "una sola vez");
    // Remanente 500 < estimación 1000.
    set_budget(&pool, tenant, 1_500).await;
    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 1);
    assert_eq!(denials(&pool).await, ["no_budget", "insufficient_budget"]);
    let text: String = sqlx::query_scalar(
        "SELECT payload->'notification'->>'text' FROM events
         WHERE kind = 'quota.failover_denied' AND payload->>'reason' = 'insufficient_budget'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(text.contains("presupuesto"), "{text}");
    // Con remanente suficiente, sale.
    set_budget(&pool, tenant, 1_000_000).await;
    assert!(lease(&scheduler).await.is_some());
}

/// Criterio 5: tres críticos durante el mismo hold con `max_runs_per_hold = 2`: solo dos por la
/// API. Un rechazo repetido (hold nuevo contiguo) no reabre el cupo del tramo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn max_runs_per_hold_caps_the_whole_stretch(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 2)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    for _ in 0..3 {
        issue(&app, tenant, Severity::Critical).await;
    }
    scheduler.schedule_actionable().await.unwrap();

    let a = lease(&scheduler).await.expect("primera por la API");
    let b = lease(&scheduler).await.expect("segunda por la API");
    assert_ne!(a.issue_id, b.issue_id);
    assert_eq!(lease(&scheduler).await, None, "la tercera espera el hold");
    assert_eq!(scheduler.audit_failover().await.unwrap(), 1);
    assert_eq!(denials(&pool).await, ["max_runs_per_hold"]);
    let slots: Vec<i16> = sqlx::query_scalar("SELECT slot FROM quota_failovers ORDER BY slot")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(slots, [1, 2]);

    // La suscripción vuelve a rechazar mientras dura la caída: hold nuevo, mismo tramo.
    usage_limit(&scheduler, &app, tenant, a.run_id).await;
    assert_eq!(
        lease(&scheduler).await,
        None,
        "un hold repetido no reabre el cupo"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(DISTINCT stretch_seq) FROM quota_failovers"
        )
        .await,
        1
    );
}

/// Criterio 6: un rol sin perfil API no tiene failover y el motivo queda registrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn role_without_api_profile_waits_and_the_reason_is_recorded(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(None, 2)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();

    assert_eq!(lease(&scheduler).await, None);
    assert_eq!(scheduler.audit_failover().await.unwrap(), 1);
    assert_eq!(denials(&pool).await, ["no_api_profile"]);
}

/// L-483: dos checkouts a la vez con `max_runs_per_hold = 1` arriendan un solo crítico.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_checkouts_respect_the_cap(pool: PgPool) {
    let app = app_pool(&pool, 8).await;
    let tenant = tenant();
    let s1 = scheduler(&app, policy(Some(API), 1)).await;
    let s2 = scheduler(&app, policy(Some(API), 1)).await;
    held(&s1, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    for _ in 0..2 {
        issue(&app, tenant, Severity::Critical).await;
    }
    s1.schedule_actionable().await.unwrap();

    let (w1, w2) = (WorkerId::new("w1"), WorkerId::new("w2"));
    let (x, y) = tokio::join!(s1.checkout(&w1), s2.checkout(&w2));
    let leased = [x.unwrap(), y.unwrap()].into_iter().flatten().count();
    assert_eq!(leased, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM quota_failovers").await,
        1
    );
}

/// La app no edita ni borra el registro, no cambia la marca del perfil y no pasa el tope a
/// mano; con el failover apagado la tabla de políticas queda vacía (L-522).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failover_records_guard_against_the_app(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 1)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;
    issue(&app, tenant, Severity::Critical).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let leased = lease(&scheduler).await.expect("por la API");

    for sql in [
        "UPDATE quota_failovers SET slot = 1",
        "DELETE FROM quota_failovers",
    ] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    let err =
        sqlx::query("UPDATE runs SET profile = '{\"name\": \"sre-subscription\"}' WHERE id = $1")
            .bind(leased.run_id.as_uuid())
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514")
    );
    // Un segundo registro a mano en el mismo tramo choca con el tope de la base.
    let (job, issue_id, run): (uuid::Uuid, uuid::Uuid, uuid::Uuid) = sqlx::query_as(
        "SELECT j.id, j.issue_id, r.id FROM jobs j JOIN runs r ON r.job_id = j.id
         WHERE r.id <> $1 ORDER BY r.started_at LIMIT 1",
    )
    .bind(leased.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    let hold: uuid::Uuid =
        sqlx::query_scalar("SELECT hold_id FROM quota_failovers WHERE run_id = $1")
            .bind(leased.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let err = sqlx::query(
        "INSERT INTO quota_failovers (tenant_id, role, job_id, issue_id, run_id, hold_id,
             stretch_seq, slot, profile, estimate_weighted)
         VALUES ($1, $2, $3, $4, $5, $6, 0, 1, $7, 0)",
    )
    .bind(tenant.as_uuid())
    .bind(ROLE)
    .bind(job)
    .bind(issue_id)
    .bind(run)
    .bind(hold)
    .bind(API)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.code()).as_deref(),
        Some("23514"),
        "{err}"
    );

    // Apagado: la publicación vacía la tabla y el crítico restante espera.
    let off = self::scheduler(&app, Vec::new()).await;
    assert_eq!(
        count(&pool, "SELECT count(*) FROM role_failover_policies").await,
        0
    );
    assert_eq!(lease(&off).await, None);
}

/// RH-25 (QA E4-S7, ADR-0059 §2): la sonda que sigue a un hold vencido y vuelve a chocar con la
/// cuota crea un hold nuevo sin `release` intermedio, así que sigue en el mismo tramo y no
/// renueva el cupo `max_runs_per_hold` mientras dura la misma caída. Tarda hasta ~2 min (jitter).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_rejected_probe_does_not_reopen_the_cap(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 1)).await;
    // Hold corto (vence en 2 s de reloj real).
    issue(&app, tenant, Severity::Normal).await;
    scheduler.schedule_actionable().await.unwrap();
    let first = lease(&scheduler).await.expect("corrida de apoyo");
    scheduler.start_run(&first).await.unwrap();
    spend(&app, tenant, first.run_id, HISTORY).await;
    short_usage_limit(&scheduler, &app, tenant, first.run_id, 2).await;
    scheduler
        .finish(&first, JobOutcome::QuotaDeferred)
        .await
        .unwrap();
    set_budget(&pool, tenant, 1_000_000).await;
    issue(&app, tenant, Severity::Critical).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();

    let a = lease(&scheduler).await.expect("primera por la API");
    assert_eq!(lease(&scheduler).await, None, "tope 1");
    scheduler.start_run(&a).await.unwrap();
    scheduler.finish(&a, JobOutcome::Completed).await.unwrap();

    // Vence el hold: la sonda sale por la suscripción y vuelve a chocar con la cuota.
    // El hold suma hasta 120 s de jitter: se espera a que venza de verdad.
    let until: DateTime<Utc> =
        sqlx::query_scalar("SELECT until FROM role_holds ORDER BY seq DESC LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    while db_now(&app).await <= until {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let probe = lease(&scheduler).await.expect("sonda");
    scheduler.start_run(&probe).await.unwrap();
    short_usage_limit(&scheduler, &app, tenant, probe.run_id, 1800).await;
    scheduler
        .finish(&probe, JobOutcome::QuotaDeferred)
        .await
        .unwrap();

    // Misma caída: el cupo del tramo ya se usó.
    let again = lease(&scheduler).await;
    let api_runs = count(&pool, "SELECT count(*) FROM quota_failovers").await;
    assert_eq!(
        (again.is_none(), api_runs),
        (true, 1),
        "la sonda rechazada reabrió el cupo: {again:?}"
    );
}

async fn short_usage_limit(
    scheduler: &Scheduler,
    app: &PgPool,
    tenant: TenantId,
    run_id: RunId,
    secs: i64,
) {
    let reset = db_now(app).await + TimeDelta::seconds(secs);
    let report = scheduler
        .record_quota(&QuotaRun {
            tenant_id: tenant,
            role: ROLE.into(),
            profile: "subscription".into(),
            run_id,
            correlation_id: None,
            samples: vec![QuotaSample {
                limit_type: "five_hour".into(),
                status: QuotaStatus::Rejected,
                utilization: None,
                resets_at: Some(reset),
            }],
            usage_limit: Some(UsageLimitSignal {
                resets_at: Some(reset),
                limit_type: Some("five_hour".into()),
                notification: None,
            }),
            roles: vec![ROLE.into()],
        })
        .await
        .unwrap();
    assert_eq!(report.holds.len(), 1);
}

/// RH-25: tras recuperarse la cuota (sonda `allowed` que emite `release`), una caída genuinamente
/// nueva abre un tramo nuevo y un cupo nuevo de `max_runs_per_hold`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_new_outage_after_recovery_opens_a_fresh_cap(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let scheduler = scheduler(&app, policy(Some(API), 1)).await;
    held(&scheduler, &app, tenant).await;
    set_budget(&pool, tenant, 1_000_000).await;

    // Primera caída: se consume el cupo (1 de 1).
    issue(&app, tenant, Severity::Critical).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let first_api = lease(&scheduler).await.expect("primera caída: cupo 1");
    assert_eq!(lease(&scheduler).await, None, "primera caída: tope 1");
    scheduler.start_run(&first_api).await.unwrap();
    scheduler
        .finish(&first_api, JobOutcome::Completed)
        .await
        .unwrap();

    // Vence el hold (simulado por el dueño para no esperar jitter) y la sonda vuelve a chocar:
    // sigue siendo la misma caída y el cupo no se reabre.
    sqlx::query("UPDATE role_holds SET until = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let rejected_probe = lease(&scheduler).await.expect("sonda rechazada");
    scheduler.start_run(&rejected_probe).await.unwrap();
    usage_limit(&scheduler, &app, tenant, rejected_probe.run_id).await;
    scheduler
        .finish(&rejected_probe, JobOutcome::QuotaDeferred)
        .await
        .unwrap();
    assert_eq!(
        lease(&scheduler).await,
        None,
        "sonda rechazada no reabre el cupo"
    );

    // Vence el hold y la sonda se recupera con `allowed` -> se inserta `release`.
    sqlx::query("UPDATE role_holds SET until = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let ok_probe = lease(&scheduler).await.expect("sonda de recuperación");
    scheduler.start_run(&ok_probe).await.unwrap();
    let recovered = scheduler
        .record_quota(&QuotaRun {
            tenant_id: tenant,
            role: ROLE.into(),
            profile: "subscription".into(),
            run_id: ok_probe.run_id,
            correlation_id: None,
            samples: vec![QuotaSample {
                limit_type: "five_hour".into(),
                status: QuotaStatus::Allowed,
                utilization: ak_domain::Utilization::new(0.2),
                resets_at: Some(db_now(&app).await + TimeDelta::hours(4)),
            }],
            usage_limit: None,
            roles: vec![ROLE.into()],
        })
        .await
        .unwrap();
    assert_eq!(recovered.resumed, [ROLE]);
    scheduler
        .finish(&ok_probe, JobOutcome::Completed)
        .await
        .unwrap();

    // Segunda caída genuina tras la recuperación: abre un tramo nuevo y un cupo nuevo.
    issue(&app, tenant, Severity::Normal).await;
    issue(&app, tenant, Severity::Critical).await;
    issue(&app, tenant, Severity::Critical).await;
    scheduler.schedule_actionable().await.unwrap();
    let trigger = lease(&scheduler)
        .await
        .expect("corrida que dispara 2da caída");
    scheduler.start_run(&trigger).await.unwrap();
    usage_limit(&scheduler, &app, tenant, trigger.run_id).await;
    scheduler
        .finish(&trigger, JobOutcome::QuotaDeferred)
        .await
        .unwrap();

    let second_api = lease(&scheduler)
        .await
        .expect("segunda caída: cupo nuevo tras release");
    assert_eq!(lease(&scheduler).await, None, "segunda caída: tope 1");
    scheduler.start_run(&second_api).await.unwrap();
    scheduler
        .finish(&second_api, JobOutcome::Completed)
        .await
        .unwrap();

    assert_eq!(
        count(&pool, "SELECT count(*) FROM quota_failovers").await,
        2
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(DISTINCT stretch_seq) FROM quota_failovers"
        )
        .await,
        2
    );
}
