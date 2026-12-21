#![forbid(unsafe_code)]
//! T-11 (ADR-0075 §4): la parada de emergencia frena todo despacho en `job_dispatchable`
//! (normal, crítico, con mención humana y con failover a la API), aísla por tenant y reanuda al
//! levantarse.

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueId, QuotaSample, QuotaStatus, RiskClass, RunId, TenantId};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec};
use ak_scheduler::quota::{QuotaRun, UsageLimitSignal};
use ak_scheduler::{Checkout, JobOutcome, SchedulerConfig, WorkerId};
use ak_store::failover::RoleFailoverPolicy;
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events, platform_halts};
use chrono::{DateTime, TimeDelta, Utc};
use common::{app_pool, config, event, tenant};
use serde_json::json;
use uuid::Uuid;

const ROLE: &str = "sre";
const API: &str = "sre-api";

async fn new_issue(
    pool: &PgPool,
    tenant_id: TenantId,
    role: &str,
    severity: Severity,
    human_mention: bool,
) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    let ev = event(tenant_id, "alert.firing");
    let appended = events::append(&mut conn, &ev).await.unwrap();
    let issue = issues::create(
        &mut conn,
        &NewIssue {
            tenant_id,
            objective_id: None,
            title: format!("{role}-{severity:?}-{human_mention}"),
            body: String::new(),
            priority: 50,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: role.to_owned(),
            correlation_id: ev.correlation_id,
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
            summary: json!({}),
            severity,
            human_mention,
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

async fn spend(app: &PgPool, tenant_id: TenantId, run: RunId, weighted: i64) {
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version)
         VALUES ($1, $2, $3, 'sre-subscription', 'subscription', 'm', $4, 0, 'none', 0, 0, $4,
            0, false, 't')",
    )
    .bind(tenant_id.as_uuid())
    .bind(run.as_uuid())
    .bind(ROLE)
    .bind(weighted)
    .execute(app)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_stops_all_dispatch_paths_and_isolates_tenants(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let other_tenant = TenantId::from_uuid(Uuid::new_v4());

    let mut cfg: SchedulerConfig = config(Duration::from_secs(3600), Duration::from_secs(10), 3);
    cfg.failover = vec![RoleFailoverPolicy {
        role: ROLE.into(),
        api_profile: Some(API.into()),
        max_runs_per_hold: 2,
    }];
    let scheduler = common::scheduler(app.clone(), cfg);
    scheduler.publish_failover_policies().await.unwrap();

    // Presupuesto y corrida de apoyo para que `quota_failover_denial` sea NULL bajo hold.
    {
        let mut op = pool.acquire().await.unwrap();
        budgets::set(
            &mut op,
            &BudgetSpec {
                tenant_id: t,
                scope: BudgetScope::Role,
                scope_id: ROLE.into(),
                period: BudgetPeriod::Day,
                limit_weighted: 100_000,
                limit_cost_micros: None,
                soft_pct: 80,
                hard_pct: 100,
            },
            &HumanId::new("ana"),
        )
        .await
        .unwrap();
    }

    // Corrida semilla que registra costo histórico y luego dispara un hold `exhausted`.
    let seed = new_issue(&app, t, ROLE, Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();
    let seed_lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seed_lease.issue_id, seed);
    scheduler.start_run(&seed_lease).await.unwrap();
    spend(&app, t, seed_lease.run_id, 1_000).await;
    let reset = db_now(&app).await + TimeDelta::minutes(30);
    scheduler
        .record_quota(&QuotaRun {
            tenant_id: t,
            role: ROLE.into(),
            profile: "subscription".into(),
            run_id: seed_lease.run_id,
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
    scheduler
        .finish(&seed_lease, JobOutcome::QuotaDeferred)
        .await
        .unwrap();

    // En `t`: un job crítico con mención humana (en `sre`, habilitado para failover bajo hold) y
    // un job normal en otro rol (`dev`, sin hold). En `other_tenant`: un job normal.
    let crit_mention = new_issue(&app, t, ROLE, Severity::Critical, true).await;
    let normal_dev = new_issue(&app, t, "dev", Severity::Normal, false).await;
    let other_issue = new_issue(&app, other_tenant, "dev", Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();

    // Activamos la parada solo para `t`.
    {
        let mut op = pool.acquire().await.unwrap();
        let out = platform_halts::halt(&mut op, t, &HumanId::new("ana"), "emergencia", &json!({}))
            .await
            .unwrap();
        assert!(out.changed);
    }

    let roles = [ROLE.to_owned(), "dev".to_owned()];

    // El otro tenant sigue despachando normalmente.
    let other_lease = match scheduler
        .checkout_capped(&WorkerId::new("w"), &roles, 100)
        .await
        .unwrap()
    {
        Checkout::Leased(l) => l,
        other => panic!("el otro tenant debía despachar: {other:?}"),
    };
    assert_eq!(other_lease.issue_id, other_issue);

    // Con la parada activa, `t` no entrega NADA (ni crítico, ni mención humana, ni failover, ni dev).
    assert!(matches!(
        scheduler
            .checkout_capped(&WorkerId::new("w"), &roles, 100)
            .await
            .unwrap(),
        Checkout::Empty
    ));

    // Al reanudar `t`, tanto el crítico por failover como el normal se despachan.
    {
        let mut op = pool.acquire().await.unwrap();
        let out = platform_halts::resume(&mut op, t, &HumanId::new("ana"), None, &json!({}))
            .await
            .unwrap();
        assert!(out.changed);
    }

    let first = match scheduler
        .checkout_capped(&WorkerId::new("w"), &roles, 100)
        .await
        .unwrap()
    {
        Checkout::Leased(l) => l,
        other => panic!("tras reanudar debía despachar el crítico por failover: {other:?}"),
    };
    assert_eq!(first.issue_id, crit_mention);

    let second = match scheduler
        .checkout_capped(&WorkerId::new("w"), &roles, 100)
        .await
        .unwrap()
    {
        Checkout::Leased(l) => l,
        other => panic!("tras reanudar debía despachar el job normal: {other:?}"),
    };
    assert_eq!(second.issue_id, normal_dev);
}
