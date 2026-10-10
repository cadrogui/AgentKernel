#![forbid(unsafe_code)]
//! E5-S2: presupuestos jerárquicos. El scheduler y el checkout entran como la aplicación; los
//! presupuestos los fija el dueño con `set_budget` (en producción, un operador humano).

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueId, IssueState, RiskClass, RunId, TenantId};
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec};
use ak_scheduler::{Clock, JobOutcome, ManualClock, Scheduler, WorkerId};
use ak_store::issues::{self, NewIssue, PauseReason};
use ak_store::{PgPool, events};
use chrono::{DateTime, TimeDelta, Utc};
use common::{ROLE, app_pool, config, event, tenant};
use uuid::Uuid;

fn scheduler(app: &PgPool) -> Scheduler {
    common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    )
}

async fn set_budget(
    owner: &PgPool,
    tenant: TenantId,
    scope: BudgetScope,
    scope_id: &str,
    period: BudgetPeriod,
    limit: u64,
) -> Uuid {
    let mut conn = owner.acquire().await.unwrap();
    budgets::set(
        &mut conn,
        &BudgetSpec {
            tenant_id: tenant,
            scope,
            scope_id: scope_id.to_owned(),
            period,
            limit_weighted: limit,
            limit_cost_micros: None,
            soft_pct: 80,
            hard_pct: 100,
        },
        &HumanId::new("operadora"),
    )
    .await
    .unwrap()
}

/// Issue `open` accionable, del rol `ROLE`, opcionalmente de un objetivo.
async fn new_issue(app: &PgPool, tenant: TenantId, objective: Option<Uuid>) -> IssueId {
    let mut conn = app.acquire().await.unwrap();
    let event = event(tenant, "check_suite.completed");
    let appended = events::append(&mut conn, &event).await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: objective,
            title: "CI rojo".into(),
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
    .unwrap()
    .id
}

/// Asiento de `weighted` tokens ponderados para la corrida (como lo haría el worker).
async fn spend(app: &PgPool, tenant: TenantId, run: RunId, weighted: i64) {
    sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version)
         VALUES ($1, $2, $3, 'p', 'subscription', 'm', $4, 0, 'none', 0, 0, $4, 0, false, 't')",
    )
    .bind(tenant.as_uuid())
    .bind(run.as_uuid())
    .bind(ROLE)
    .bind(weighted)
    .execute(app)
    .await
    .unwrap();
}

/// Corre un issue de punta a punta gastando `weighted` y lo cierra verificado.
async fn run_spending(scheduler: &Scheduler, app: &PgPool, tenant: TenantId, weighted: i64) {
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("hay un job listo");
    scheduler.start_run(&lease).await.unwrap();
    spend(app, tenant, lease.run_id, weighted).await;
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    scheduler.verification_passed(lease.issue_id).await.unwrap();
}

async fn issue(app: &PgPool, id: IssueId) -> issues::IssueRecord {
    let mut conn = app.acquire().await.unwrap();
    issues::get(&mut conn, id).await.unwrap().unwrap()
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Criterio 1: rol al 100% de su presupuesto diario; llega trabajo → `paused` con motivo
/// `budget_hard` y `budget.exhausted`, sin job, sin corrida y sin wake.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn role_at_its_daily_limit_pauses_new_work_and_emits_exhausted(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let scheduler = scheduler(&app);
    let budget = set_budget(&pool, t, BudgetScope::Role, ROLE, BudgetPeriod::Day, 1_000).await;
    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 1_000).await;

    let late = new_issue(&app, t, None).await;
    let created = scheduler.schedule_actionable().await.unwrap();

    assert!(created.is_empty());
    let late = issue(&app, late).await;
    assert_eq!(late.state, IssueState::Paused);
    assert_eq!(late.pause_reason, Some(PauseReason::BudgetHard));
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    let exhausted = events_of(&pool, "budget.exhausted").await;
    assert_eq!(exhausted.len(), 1);
    assert_eq!(exhausted[0]["budget_id"], budget.to_string());
    assert_eq!(exhausted[0]["scope_kind"], "role");
    assert_eq!(exhausted[0]["spent_weighted"], 1_000);
    // Más pasadas no repiten el aviso ni despiertan a nadie.
    for _ in 0..3 {
        assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    }
    assert_eq!(events_of(&pool, "budget.exhausted").await.len(), 1);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    assert_eq!(scheduler.metrics().budget_exhausted_total.get(), 1);
    assert_eq!(scheduler.metrics().breaker_trips_total.get(), 0);
    let runs: i64 = sqlx::query_scalar("SELECT count(*) FROM runs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(runs, 1);
}

/// Criterio 2: cruzar el 80% emite una sola notificación hasta el próximo período.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn crossing_the_soft_threshold_notifies_once_per_period(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let scheduler = scheduler(&app);
    set_budget(&pool, t, BudgetScope::Role, ROLE, BudgetPeriod::Day, 1_000).await;
    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 700).await;
    assert!(
        scheduler
            .enforce_budgets()
            .await
            .unwrap()
            .soft_notified
            .is_empty()
    );

    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 150).await; // 850 = 85%
    let report = scheduler.enforce_budgets().await.unwrap();
    assert_eq!(report.soft_notified.len(), 1);
    assert!(report.exhausted_notified.is_empty());

    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 50).await; // 900: sigue arriba del 80%
    for _ in 0..3 {
        let again = scheduler.enforce_budgets().await.unwrap();
        assert!(again.soft_notified.is_empty(), "{again:?}");
    }
    let soft = events_of(&pool, "budget.soft_threshold").await;
    assert_eq!(soft.len(), 1);
    assert_eq!(soft[0]["spent_weighted"], 850);

    // Otro período (el reloj del scheduler en el día anterior: su consumo ya cruza): un
    // aviso nuevo, con la clave de ese período.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let other = scheduler
        .clone()
        .with_clock(Clock::Manual(ManualClock::new(now - TimeDelta::days(1))));
    assert_eq!(
        other.enforce_budgets().await.unwrap().soft_notified.len(),
        1
    );
    assert_eq!(events_of(&pool, "budget.soft_threshold").await.len(), 2);
}

/// Criterio 3: un objetivo con presupuesto menor que el del rol: aplica el más restrictivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objective_budget_smaller_than_the_role_one_wins(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    // Objetivo real y activo (E8-S3 lo exige al crear el issue); lo crea el operador.
    let objective: Uuid = sqlx::query_scalar(
        "SELECT create_objective($1, 'Bajar el gasto', '', $2, NULL, 5, 7, 'operadora')",
    )
    .bind(t.as_uuid())
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .unwrap();
    let scheduler = scheduler(&app);
    set_budget(
        &pool,
        t,
        BudgetScope::Role,
        ROLE,
        BudgetPeriod::Month,
        100_000,
    )
    .await;
    let tight = set_budget(
        &pool,
        t,
        BudgetScope::Objective,
        &objective.to_string(),
        BudgetPeriod::Day,
        1_000,
    )
    .await;
    new_issue(&app, t, Some(objective)).await;
    run_spending(&scheduler, &app, t, 1_200).await;

    let same_objective = new_issue(&app, t, Some(objective)).await;
    let no_objective = new_issue(&app, t, None).await;
    let created = scheduler.schedule_actionable().await.unwrap();

    assert_eq!(created.len(), 1, "solo el issue sin objetivo recibe job");
    assert_eq!(issue(&app, same_objective).await.state, IssueState::Paused);
    assert_eq!(issue(&app, no_objective).await.state, IssueState::Queued);
    let mut conn = app.acquire().await.unwrap();
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        issues::exhausted_budget(&mut conn, same_objective, now)
            .await
            .unwrap(),
        Some(tight)
    );
    assert_eq!(
        issues::exhausted_budget(&mut conn, no_objective, now)
            .await
            .unwrap(),
        None
    );
    let statuses = budgets::statuses(&mut conn, Some(t), now).await.unwrap();
    let role = statuses
        .iter()
        .find(|b| b.scope == BudgetScope::Role)
        .unwrap();
    assert_eq!(
        (role.spent_weighted, role.remaining_weighted()),
        (1_200, 98_800)
    );
}

/// Un job creado antes de agotar el presupuesto no se toma (decisión SQL del checkout, sin
/// wake); la pasada siguiente pausa el issue, y vuelve solo cuando el presupuesto alcanza.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn queued_job_over_budget_is_not_taken_and_resumes_when_the_limit_allows(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let scheduler = scheduler(&app);
    set_budget(
        &pool,
        t,
        BudgetScope::Tenant,
        &t.to_string(),
        BudgetPeriod::Day,
        500,
    )
    .await;
    let first = new_issue(&app, t, None).await;
    let second = new_issue(&app, t, None).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 2);
    let worker = WorkerId::new("w");
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    let waiting = if lease.issue_id == first {
        second
    } else {
        first
    };
    scheduler.start_run(&lease).await.unwrap();
    spend(&app, t, lease.run_id, 600).await;
    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    scheduler.verification_passed(lease.issue_id).await.unwrap();

    assert!(scheduler.checkout(&worker).await.unwrap().is_none());
    assert_eq!(issue(&app, waiting).await.state, IssueState::Queued);
    let report = scheduler.enforce_budgets().await.unwrap();
    assert_eq!(report.paused, vec![waiting]);
    assert_eq!(issue(&app, waiting).await.state, IssueState::Paused);

    // Un humano sube el límite: la pasada siguiente lo reanuda y el job se toma.
    set_budget(
        &pool,
        t,
        BudgetScope::Tenant,
        &t.to_string(),
        BudgetPeriod::Day,
        5_000,
    )
    .await;
    let report = scheduler.enforce_budgets().await.unwrap();
    assert_eq!(report.resumed, vec![waiting]);
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    assert_eq!(lease.issue_id, waiting);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
    assert_eq!(events_of(&pool, "budget.set").await.len(), 2);
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

/// La aplicación no puede subir sus propios límites ni sacar un issue de la pausa, ni
/// esquivar un presupuesto con el asiento (L-065, L-067).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_raise_its_limits_or_lift_a_pause(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let t = tenant();
    let scheduler = scheduler(&app);
    let budget = set_budget(&pool, t, BudgetScope::Role, ROLE, BudgetPeriod::Day, 100).await;
    let denied = |sql: &'static str| {
        let app = app.clone();
        async move {
            let err = sqlx::query(sql)
                .bind(budget)
                .execute(&app)
                .await
                .unwrap_err();
            sqlstate(&err)
        }
    };
    let insufficient = Some("42501".to_owned());
    assert_eq!(
        denied("UPDATE budgets SET limit_weighted = 1000000 WHERE id = $1").await,
        insufficient
    );
    assert_eq!(
        denied("DELETE FROM budgets WHERE id = $1").await,
        insufficient
    );
    assert_eq!(
        denied(
            "INSERT INTO budgets (id, tenant_id, scope_kind, scope_id, period, limit_weighted,
                updated_by) VALUES ($1, gen_random_uuid(), 'role', 'x', 'month', 9, 'app')
             ON CONFLICT DO NOTHING"
        )
        .await,
        insufficient
    );
    assert_eq!(
        sqlstate(
            &sqlx::query("TRUNCATE budgets")
                .execute(&app)
                .await
                .unwrap_err()
        ),
        insufficient
    );
    assert_eq!(
        denied(
            "SELECT set_budget(gen_random_uuid(), 'role', 'dev', 'day', 999999, NULL,
                80::smallint, 100::smallint, 'app') WHERE $1 IS NOT NULL"
        )
        .await,
        insufficient
    );

    // Issue pausado por presupuesto: la aplicación no lo reanuda con un UPDATE ni cambiando
    // el motivo de la pausa.
    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 100).await;
    let paused = new_issue(&app, t, None).await;
    scheduler.schedule_actionable().await.unwrap();
    assert_eq!(issue(&app, paused).await.state, IssueState::Paused);
    let update = |sql: &'static str| {
        let app = app.clone();
        async move {
            let err = sqlx::query(sql)
                .bind(paused.as_uuid())
                .execute(&app)
                .await
                .unwrap_err();
            sqlstate(&err)
        }
    };
    assert_eq!(
        update("UPDATE issues SET state = 'queued', pause_reason = NULL WHERE id = $1").await,
        insufficient
    );
    assert_eq!(
        update("UPDATE issues SET pause_reason = 'no_progress' WHERE id = $1").await,
        Some("23514".to_owned())
    );
    assert_eq!(
        update("UPDATE issues SET breaker_reset_at = now() WHERE id = $1").await,
        insufficient
    );
    let mut conn = app.acquire().await.unwrap();
    assert!(
        !issues::resume_budget_paused(&mut conn, paused)
            .await
            .unwrap(),
        "el presupuesto sigue agotado"
    );
    // Un issue no nace pausado ni con un reset fabricado.
    let err = sqlx::query(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, pause_reason)
         VALUES (gen_random_uuid(), 'x', 'R1', 'coder', gen_random_uuid(), 'budget_hard')",
    )
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), Some("23514".to_owned()));

    // El asiento hereda rol y hora de su corrida: no se esquiva el presupuesto.
    let run: Uuid = sqlx::query_scalar("SELECT id FROM runs LIMIT 1")
        .fetch_one(&app)
        .await
        .unwrap();
    let err = sqlx::query(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version)
         VALUES ($1, $2, 'otro-rol', 'p', 's', 'm', 1, 0, 'none', 0, 0, 1, 0, false, 't')",
    )
    .bind(t.as_uuid())
    .bind(run)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), Some("23514".to_owned()));
    let recorded: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO ledger_entries (tenant_id, run_id, role, profile, provider, model,
            input_tokens, cache_write_tokens, cache_write_ttl, cache_read_tokens, output_tokens,
            weighted_tokens, cost_micros, unpriced, price_version, recorded_at)
         VALUES ($1, $2, $3, 'p', 's', 'm', 1, 0, 'none', 0, 0, 1, 0, false, 't',
            now() - interval '40 days')
         RETURNING recorded_at",
    )
    .bind(t.as_uuid())
    .bind(run)
    .bind(ROLE)
    .fetch_one(&app)
    .await
    .unwrap();
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(recorded > now - TimeDelta::hours(1), "{recorded}");
}

/// Re-QA D1: `akctl budget` entra como un usuario LOGIN del rol `agentkernel_operator`, que no
/// tiene SELECT sobre el ledger. El reporte va por `budget_report` (SECURITY DEFINER, solo
/// lectura) y funciona; leer el ledger directo sigue prohibido, y la app no tiene el reporte.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn operator_login_reads_the_budget_report_but_not_the_ledger(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let scheduler = scheduler(&app);
    set_budget(&pool, t, BudgetScope::Role, ROLE, BudgetPeriod::Day, 1_000).await;
    new_issue(&app, t, None).await;
    run_spending(&scheduler, &app, t, 900).await;

    // Usuario LOGIN propio del test, miembro del rol de operador (los roles son globales).
    let user = format!("ak_operator_test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE ROLE {user} LOGIN PASSWORD 'operador-test' IN ROLE agentkernel_operator"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let options = (*pool.connect_options())
        .clone()
        .username(&user)
        .password("operador-test");
    let operator = ak_store::connect_with(options, 1).await.unwrap();

    let mut conn = operator.acquire().await.unwrap();
    let report = budgets::operator_report(&mut conn, t).await.unwrap();
    assert_eq!(report.len(), 1);
    assert_eq!(
        (report[0].spent_weighted, report[0].remaining_weighted()),
        (900, 100)
    );
    assert_eq!(report[0].level, ak_ledger::BudgetLevel::Soft);
    let denied = sqlx::query("SELECT count(*) FROM ledger_entries")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&denied).as_deref(), Some("42501"));
    drop(conn);
    operator.close().await;

    let mut app_conn = app.acquire().await.unwrap();
    let err = budgets::operator_report(&mut app_conn, t)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("permission denied"), "{err}");
    drop(app_conn);

    sqlx::query(&format!("DROP ROLE {user}"))
        .execute(&pool)
        .await
        .unwrap();
}
