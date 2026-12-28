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

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halted_outcome_defers_without_attempt_breaker_or_historical_counts(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();

    // Breaker muy sensible (2 fallas o 2 sin progreso): `PlatformHalted` no debe dispararlo nunca.
    let mut cfg = config(Duration::from_secs(3600), Duration::from_secs(10), 3);
    cfg.default_breaker = ak_scheduler::BreakerConfig {
        issue_no_progress_runs: Some(2),
        role_consecutive_failures: Some(2),
        ..ak_scheduler::BreakerConfig::default()
    };
    let scheduler = common::scheduler(app.clone(), cfg);
    let issue_id = new_issue(&app, t, ROLE, Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();

    let day_start = db_now(&app).await - TimeDelta::minutes(5);
    let mut first_job_id = None;

    for _ in 0..3 {
        let lease = scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .expect("job listo");
        if let Some(prev) = first_job_id {
            assert_eq!(lease.job_id, prev, "el mismo job vuelve a queued");
        } else {
            first_job_id = Some(lease.job_id);
        }
        scheduler.start_run(&lease).await.unwrap();
        {
            let mut conn = app.acquire().await.unwrap();
            ak_store::runs::set_driver_outcome(
                &mut conn,
                lease.run_id,
                ak_scheduler::PLATFORM_HALTED_OUTCOME,
            )
            .await
            .unwrap();
        }
        let finished = scheduler
            .finish(&lease, JobOutcome::PlatformHalted)
            .await
            .unwrap();
        assert_eq!(finished.issue, ak_domain::IssueState::Queued);

        let mut conn = app.acquire().await.unwrap();
        let run = ak_store::runs::get(&mut conn, lease.run_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.state, ak_domain::RunState::Failed);
        assert_eq!(run.outcome, Some(ak_store::runs::RunOutcome::Cancelled));
        let driver_outcome: Option<String> =
            sqlx::query_scalar("SELECT driver_outcome FROM runs WHERE id = $1")
                .bind(lease.run_id.as_uuid())
                .fetch_one(&app)
                .await
                .unwrap();
        assert_eq!(
            driver_outcome.as_deref(),
            Some(ak_scheduler::PLATFORM_HALTED_OUTCOME)
        );
    }

    let mut conn = app.acquire().await.unwrap();
    let issue = ak_store::issues::get(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issue.state, ak_domain::IssueState::Queued);
    assert_eq!(issue.attempts, 0, "PlatformHalted no consume intentos");
    assert!(
        ak_store::pauses::active(&mut conn, t, db_now(&app).await)
            .await
            .unwrap()
            .is_empty(),
        "PlatformHalted no dispara el breaker del rol"
    );

    // Exclusiones históricas: tope diario, breaker, router de modelos y role_efficiency.
    assert_eq!(
        ak_store::runs::count_started_since(&mut conn, day_start)
            .await
            .unwrap(),
        0
    );
    assert!(
        ak_store::runs::recent_for_issue(&mut conn, issue_id, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        ak_store::runs::recent_for_role(&mut conn, t, ROLE, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        ak_store::model_routing::failure_traces(&mut conn, issue_id, None)
            .await
            .unwrap()
            .is_empty()
    );
    let now = db_now(&app).await + TimeDelta::minutes(1);
    let eff = ak_store::reports::role_efficiency(&mut conn, t, Some(day_start), now)
        .await
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].role, ROLE);
    assert_eq!(
        eff[0].runs, 3,
        "started sigue contando las corridas iniciadas"
    );
    assert_eq!(
        eff[0].runs_without_progress, 0,
        "role_efficiency excluye platform_halted de runs_without_progress"
    );

    // Mismo tratamiento para `driver_outcome = 'pr_settled'` (ADR-0077 §4.2.4): una corrida
    // cortada antes de lanzar al agente tampoco cuenta en tope diario, breaker, router ni
    // `role_efficiency` (ni en `runs` ni en `runs_without_progress`).
    let pr_settled_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, $3, 'cancelled', 3)
         RETURNING id",
    )
    .bind(t.as_uuid())
    .bind(issue_id.as_uuid())
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .unwrap();
    let pr_settled_run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, $4, 'w', 'queued', now())
         RETURNING id",
    )
    .bind(t.as_uuid())
    .bind(pr_settled_job)
    .bind(issue_id.as_uuid())
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE runs
         SET state = 'failed', outcome = 'cancelled', driver_outcome = 'pr_settled',
             ended_at = now(), progressed = false
         WHERE id = $1",
    )
    .bind(pr_settled_run)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        ak_store::runs::count_started_since(&mut conn, day_start)
            .await
            .unwrap(),
        0,
        "pr_settled excluido de count_started_since"
    );
    assert!(
        ak_store::runs::recent_for_issue(&mut conn, issue_id, None, 10)
            .await
            .unwrap()
            .is_empty(),
        "pr_settled excluido de recent_for_issue"
    );
    assert!(
        ak_store::runs::recent_for_role(&mut conn, t, ROLE, None, 10)
            .await
            .unwrap()
            .is_empty(),
        "pr_settled excluido de recent_for_role"
    );
    assert!(
        ak_store::model_routing::failure_traces(&mut conn, issue_id, None)
            .await
            .unwrap()
            .is_empty(),
        "pr_settled excluido de failure_traces"
    );
    let now2 = db_now(&app).await + TimeDelta::minutes(1);
    let eff2 = ak_store::reports::role_efficiency(&mut conn, t, Some(day_start), now2)
        .await
        .unwrap();
    assert_eq!(eff2.len(), 1);
    assert_eq!(eff2[0].runs, 3, "pr_settled no suma a role_efficiency.runs");
    assert_eq!(
        eff2[0].runs_without_progress, 0,
        "pr_settled no suma a role_efficiency.runs_without_progress"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failover_job_halted_redispatches_without_23505_and_audit_skips_halted_tenant(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();

    let mut cfg: SchedulerConfig = config(Duration::from_secs(3600), Duration::from_secs(10), 3);
    cfg.failover = vec![RoleFailoverPolicy {
        role: ROLE.into(),
        api_profile: Some(API.into()),
        max_runs_per_hold: 2,
    }];
    let scheduler = common::scheduler(app.clone(), cfg);
    scheduler.publish_failover_policies().await.unwrap();

    // Presupuesto y corrida semilla para dejar el rol bajo hold `exhausted`.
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

    // Un job crítico sale por failover (lugar 1 de 2).
    let crit = new_issue(&app, t, ROLE, Severity::Critical, false).await;
    scheduler.schedule_actionable().await.unwrap();
    let first = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("crítico despachado por failover");
    assert_eq!(first.issue_id, crit);
    scheduler.start_run(&first).await.unwrap();

    // La parada corta la corrida: el mismo job_id vuelve a `queued`.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(&mut op, t, &HumanId::new("ana"), "emergencia", &json!({}))
            .await
            .unwrap();
    }
    scheduler
        .finish(&first, JobOutcome::PlatformHalted)
        .await
        .unwrap();

    // Mientras el tenant está parado, `audit_failover` no emite `quota.failover_denied`.
    // Agregamos además un segundo crítico en un rol sin presupuesto/perfil o con tope lleno
    // después; primero comprobamos con el crítico actual en cola.
    assert_eq!(scheduler.audit_failover().await.unwrap(), 0);
    let denied_while_halted: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'quota.failover_denied'")
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(denied_while_halted, 0);

    // Reanudamos: el MISMO `job_id` se vuelve a despachar por failover sin `23505` (lugar 2 de 2).
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::resume(&mut op, t, &HumanId::new("ana"), None, &json!({}))
            .await
            .unwrap();
    }
    let second = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("el mismo job_id debe re-despacharse bajo el mismo hold sin 23505");
    assert_eq!(second.job_id, first.job_id);
    assert_ne!(second.run_id, first.run_id);

    // Ambos lugares (1 y 2) quedaron registrados en `quota_failovers` para el mismo `job_id`.
    let slots: Vec<i16> =
        sqlx::query_scalar("SELECT slot FROM quota_failovers WHERE job_id = $1 ORDER BY slot")
            .bind(first.job_id.as_uuid())
            .fetch_all(&app)
            .await
            .unwrap();
    assert_eq!(slots, [1, 2]);

    // Con el tope de 2 agotado, si el job vuelve a `queued` (otra parada + reanudación),
    // `audit_failover` NO avisa durante la parada y SÍ avisa al reanudar.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(
            &mut op,
            t,
            &HumanId::new("ana"),
            "segunda parada",
            &json!({}),
        )
        .await
        .unwrap();
    }
    scheduler.start_run(&second).await.unwrap();
    scheduler
        .finish(&second, JobOutcome::PlatformHalted)
        .await
        .unwrap();
    assert_eq!(
        scheduler.audit_failover().await.unwrap(),
        0,
        "audit_failover no debe emitir quota.failover_denied durante la parada"
    );
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::resume(&mut op, t, &HumanId::new("ana"), None, &json!({}))
            .await
            .unwrap();
    }
    assert_eq!(
        scheduler.audit_failover().await.unwrap(),
        1,
        "tras reanudar con el tope lleno, audit_failover avisa max_runs_per_hold"
    );
}

/// T-13b (ADR-0075 §5): `abort_verification_for_halt` consume el lease de verificación, pasa
/// `verifying → queued` con `requeue_reason = platform_halted`, deja `attempts = 0`, sin
/// veredicto, `runs.progressed IS NULL` (no cuenta para el breaker ni `role_efficiency`), y la
/// app no puede fijar `platform_halted` ni salir de `verifying` sin intento/reentrada por fuera.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn abort_verification_for_halt_guards_and_sql_contract(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.default_breaker.issue_no_progress_runs = Some(1);
    cfg.default_breaker.issue_consecutive_failures = Some(1);
    let scheduler = common::scheduler(app.clone(), cfg);

    // La arista `verifying>queued` está habilitada en `issue_state_edge_allowed`.
    let allowed: bool = sqlx::query_scalar(
        "SELECT issue_state_edge_allowed('verifying'::issue_state, 'queued'::issue_state)",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert!(allowed);

    let issue_id = new_issue(&app, t, ROLE, Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    let finished = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(finished.issue, ak_domain::IssueState::Verifying);

    // 1. La app NO puede fijar `requeue_reason = 'platform_halted'` directamente (42501).
    let err = sqlx::query(
        "UPDATE issues SET state = 'queued', requeue_reason = 'platform_halted' WHERE id = $1",
    )
    .bind(issue_id.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    let code = err
        .as_database_error()
        .and_then(|e| e.code())
        .map(std::borrow::Cow::into_owned);
    assert_eq!(code.as_deref(), Some("42501"), "{err}");

    // 2. La app NO puede sacar el issue de `verifying` a `queued` sin contar intento ni reentrada (42501).
    let err = sqlx::query("UPDATE issues SET state = 'queued' WHERE id = $1")
        .bind(issue_id.as_uuid())
        .execute(&app)
        .await
        .unwrap_err();
    let code = err
        .as_database_error()
        .and_then(|e| e.code())
        .map(std::borrow::Cow::into_owned);
    assert_eq!(code.as_deref(), Some("42501"), "{err}");

    // 3. `issues::apply(Verifying, ReleaseLease)` también se rechaza en Rust.
    {
        let mut conn = app.acquire().await.unwrap();
        let err = issues::apply(&mut conn, issue_id, ak_domain::IssueEvent::ReleaseLease)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("abort_for_halt"), "{err}");
    }

    // 4. Sin parada activa (ni parada previa durante el lease), la función SQL rechaza con 55000.
    let err = scheduler
        .abort_verification_for_halt(lease.run_id, issue_id)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("no tuvo parada"),
        "esperaba rechazo 55000 sin parada: {err}"
    );

    // 5. Con la parada activa, la función cierra limpio.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(&mut op, t, &HumanId::new("ana"), "parada", &json!({}))
            .await
            .unwrap();
    }
    let state = scheduler
        .abort_verification_for_halt(lease.run_id, issue_id)
        .await
        .unwrap();
    assert_eq!(state, ak_domain::IssueState::Queued);

    let mut conn = app.acquire().await.unwrap();
    let iss = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(iss.state, ak_domain::IssueState::Queued);
    assert_eq!(
        iss.requeue_reason,
        Some(issues::RequeueReason::PlatformHalted)
    );
    assert_eq!(iss.attempts, 0);
    assert_eq!(iss.pending_reentries, 0);
    assert_eq!(iss.pause_reason, None);

    let lease_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verification_leases WHERE run_id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(lease_left, 0);

    let verdicts: i64 = sqlx::query_scalar("SELECT count(*) FROM verifications WHERE run_id = $1")
        .bind(lease.run_id.as_uuid())
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(verdicts, 0);

    // `runs.progressed` queda NULL: no cuenta para el breaker ni para `role_efficiency`.
    let progressed: Option<bool> = sqlx::query_scalar("SELECT progressed FROM runs WHERE id = $1")
        .bind(lease.run_id.as_uuid())
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(progressed, None);

    let now = db_now(&pool).await;
    let eff = ak_store::reports::role_efficiency(
        &mut conn,
        t,
        Some(now - TimeDelta::hours(1)),
        now + TimeDelta::hours(1),
    )
    .await
    .unwrap();
    let no_progress: i64 = eff.iter().map(|r| r.runs_without_progress).sum();
    assert_eq!(no_progress, 0, "NULL no cuenta en role_efficiency: {eff:?}");

    // Llamarla una segunda vez sin lease devuelve `VerificationLost`.
    let again = scheduler
        .abort_verification_for_halt(lease.run_id, issue_id)
        .await
        .unwrap_err();
    assert!(
        matches!(again, ak_scheduler::SchedulerError::VerificationLost { .. }),
        "sin lease debe devolver VerificationLost: {again}"
    );
}

/// T-13b (ADR-0075 §2 y §5): dentro de `Scheduler::merge_step`, con el tenant parado los pedidos
/// `Pending` y `AwaitingReview` esperan sin sumar fallas ni evaluar, mientras que uno ya
/// `Requested` sigue confirmando por `pr.closed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn merge_step_holds_pending_and_awaiting_review_but_confirms_requested_during_halt(
    pool: PgPool,
) {
    use ak_scheduler::merges::{MergeResolution, MergeStep, MergeTiming};
    use ak_store::merges::{self, MergeState};

    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let clock = ak_scheduler::ManualClock::new(db_now(&pool).await);
    let cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    let scheduler =
        common::scheduler(app.clone(), cfg).with_clock(ak_scheduler::Clock::Manual(clock.clone()));
    let timing = MergeTiming {
        poll: Duration::from_secs(15),
        confirm_timeout: Duration::from_secs(600),
        review_timeout: ak_scheduler::merges::DEFAULT_MERGE_REVIEW_TIMEOUT,
    };

    let make_merging = |sha: &str| {
        let app = app.clone();
        let scheduler = scheduler.clone();
        let sha = sha.to_owned();
        async move {
            let issue_id = new_issue(&app, t, ROLE, Severity::Normal, false).await;
            scheduler.schedule_actionable().await.unwrap();
            let lease = scheduler
                .checkout(&WorkerId::new("w"))
                .await
                .unwrap()
                .expect("job listo");
            scheduler.start_run(&lease).await.unwrap();
            scheduler
                .finish(&lease, JobOutcome::Completed)
                .await
                .unwrap();
            let verdict = json!({"passed": true, "checks": []});
            let state = scheduler
                .record_verification_then_merge(
                    lease.run_id,
                    issue_id,
                    &verdict,
                    Some(("acme/api", sha.as_str())),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(state, ak_domain::IssueState::Merging);
            let mr_id: Uuid = sqlx::query_scalar(
                "SELECT id FROM merge_requests WHERE issue_id = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(issue_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
            (issue_id, mr_id)
        }
    };

    let sha_pending = "1111111111111111111111111111111111111111";
    let sha_review = "2222222222222222222222222222222222222222";
    let sha_requested = "3333333333333333333333333333333333333333";

    let (_, pending_id) = make_merging(sha_pending).await;
    let (_, review_id) = make_merging(sha_review).await;
    let (requested_issue, requested_id) = make_merging(sha_requested).await;

    // `merge_requests.next_attempt_at` nace con `now()` de la base (L-280): avanzamos el reloj
    // manual para que queden vencidos.
    clock.advance(Duration::from_secs(5));

    // Pasamos `review_id` a `AwaitingReview` y `requested_id` a `Requested` antes de la parada.
    assert!(matches!(
        scheduler.merge_step(review_id, timing).await.unwrap(),
        MergeStep::Evaluate(_)
    ));
    scheduler
        .merge_resolve(
            review_id,
            MergeResolution::AwaitReview {
                pr: 20,
                cursor: 0,
                decision: json!({}),
            },
            timing,
        )
        .await
        .unwrap();

    assert!(matches!(
        scheduler.merge_step(requested_id, timing).await.unwrap(),
        MergeStep::Evaluate(_)
    ));
    scheduler
        .merge_resolve(
            requested_id,
            MergeResolution::Requested {
                pr: 30,
                decision: json!({}),
            },
            timing,
        )
        .await
        .unwrap();

    // Ponemos la parada de emergencia y avanzamos el reloj para que venzan los polls.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(&mut op, t, &HumanId::new("ana"), "parada", &json!({}))
            .await
            .unwrap();
    }
    clock.advance(Duration::from_secs(30));

    // `Pending` y `AwaitingReview` esperan (`Idle`), sin sumar `attempts` ni evaluar.
    assert!(matches!(
        scheduler.merge_step(pending_id, timing).await.unwrap(),
        MergeStep::Idle
    ));
    assert!(matches!(
        scheduler.merge_step(review_id, timing).await.unwrap(),
        MergeStep::Idle
    ));
    {
        let mut conn = app.acquire().await.unwrap();
        let p = merges::get(&mut conn, pending_id).await.unwrap().unwrap();
        let r = merges::get(&mut conn, review_id).await.unwrap().unwrap();
        assert_eq!((p.state, p.attempts), (MergeState::Pending, 0));
        assert_eq!((r.state, r.attempts), (MergeState::AwaitingReview, 0));
    }

    // `Requested` SÍ se confirma con su webhook `pr.closed` (merged = true) durante la parada.
    {
        let mut conn = app.acquire().await.unwrap();
        let mut ev = event(t, "pr.closed");
        ev.source = ak_domain::EventSource::Github;
        ev.subject = ak_domain::Subject {
            repo: Some("acme/api".into()),
            pr: Some(30),
            ..ak_domain::Subject::default()
        };
        ev.payload = json!({
            "merged": true,
            "head_sha": sha_requested,
        });
        events::append(&mut conn, &ev).await.unwrap();
    }
    let step = scheduler.merge_step(requested_id, timing).await.unwrap();
    assert!(
        matches!(
            step,
            MergeStep::Settled(id, ak_domain::IssueState::Done) if id == requested_issue
        ),
        "Requested debe cerrarse por pr.closed incluso durante la parada: {step:?}"
    );

    // Al reanudar y vencer el poll, `Pending` vuelve a reclamarse para evaluar.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::resume(&mut op, t, &HumanId::new("ana"), None, &json!({}))
            .await
            .unwrap();
    }
    clock.advance(Duration::from_secs(30));
    assert!(matches!(
        scheduler.merge_step(pending_id, timing).await.unwrap(),
        MergeStep::Evaluate(_)
    ));
}

/// T-13b (ADR-0075 §2): `check_workers` no emite `worker.missing` para un tenant parado (sí para
/// otro tenant activo), y mantiene `worker.back` para cerrar episodios previos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn check_workers_suppresses_worker_missing_for_halted_tenant_but_keeps_worker_back(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let halted_tenant = tenant();
    let active_tenant = TenantId::from_uuid(Uuid::new_v4());
    let now = db_now(&pool).await;
    let clock = ak_scheduler::ManualClock::new(now);
    let cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    let scheduler =
        common::scheduler(app.clone(), cfg).with_clock(ak_scheduler::Clock::Manual(clock.clone()));

    // Ambos tenants tienen un job en cola y no hay ningún worker vivo.
    new_issue(&app, halted_tenant, ROLE, Severity::Normal, false).await;
    new_issue(&app, active_tenant, ROLE, Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();

    // Paramos solo `halted_tenant`.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(
            &mut op,
            halted_tenant,
            &HumanId::new("ana"),
            "parada",
            &json!({}),
        )
        .await
        .unwrap();
    }

    let report = scheduler
        .check_workers(Duration::from_secs(120))
        .await
        .unwrap();
    assert_eq!(
        report.missing,
        vec![active_tenant],
        "no debe emitir worker.missing para el tenant parado"
    );
    assert!(report.back.is_empty());

    // Si existía un episodio `worker.missing` previo en `halted_tenant`, `worker.back` SÍ sale
    // al volver un latido aunque el tenant siga parado.
    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::resume(
            &mut op,
            halted_tenant,
            &HumanId::new("ana"),
            None,
            &json!({}),
        )
        .await
        .unwrap();
    }
    let opened = scheduler
        .check_workers(Duration::from_secs(120))
        .await
        .unwrap();
    assert_eq!(opened.missing, vec![halted_tenant]);

    {
        let mut op = pool.acquire().await.unwrap();
        platform_halts::halt(
            &mut op,
            halted_tenant,
            &HumanId::new("ana"),
            "parada de nuevo",
            &json!({}),
        )
        .await
        .unwrap();
    }
    {
        let mut conn = app.acquire().await.unwrap();
        ak_store::workers::beat(&mut conn, "w-back", "host", "0.1.0", now)
            .await
            .unwrap();
    }
    let closed = scheduler
        .check_workers(Duration::from_secs(120))
        .await
        .unwrap();
    assert!(closed.missing.is_empty());
    assert!(
        closed.back.contains(&halted_tenant) && closed.back.contains(&active_tenant),
        "worker.back debe cerrar el episodio previo incluso con el tenant parado: {closed:?}"
    );
}
