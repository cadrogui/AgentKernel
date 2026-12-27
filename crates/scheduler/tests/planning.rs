#![forbid(unsafe_code)]
//! Criterios de E8-S4 (ADR-0054) en el plano de control, sin modelo: cuándo se planifica
//! (consumidor `planner`), los topes duros de ADR-0034 §7 y la aplicación del plan
//! (`Scheduler::record_planning`). Las corridas se simulan con la API del scheduler; el
//! consumidor y el scheduler comparten un reloj manual. El tracker usa el de la base: la base
//! acota `measured_at` a `now()` + 5 s, así que con el reloj adelantado no podría medir.

mod common;

use std::time::Duration;

use ak_domain::{
    Comparator, IssueId, IssueState, MetricSource, ObjectiveStatus, PlannedIssue, PlanningLimits,
    RiskClass, TenantId, ValidPlan,
};
use ak_scheduler::objectives::{MetricSources, ObjectiveTracker};
use ak_scheduler::{
    Clock, JobOutcome, ManualClock, PlanVerdict, PlannerConsumer, PlanningConfig, Scheduler,
    WorkerId,
};
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use ak_store::{PgPool, bus, planning};
use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{app_pool, config, scheduler};

const PLANNER: &str = "planner";
const DEV: &str = "coder";

struct Harness {
    owner: PgPool,
    app: PgPool,
    clock: ManualClock,
    scheduler: Scheduler,
    planner: PlannerConsumer,
    tracker: ObjectiveTracker,
    limits: PlanningLimits,
}

impl Harness {
    async fn new(owner: PgPool, limits: PlanningLimits) -> Self {
        let app = app_pool(&owner, 5).await;
        // Arranca en la hora de la base: las marcas que pone la base (`created_at`) y las del
        // reloj manual son comparables (L-191).
        let clock = ManualClock::new(Utc::now());
        let mut cfg = config(Duration::from_secs(60), Duration::from_secs(5), 1);
        cfg.default_breaker = ak_scheduler::BreakerConfig::disabled();
        let scheduler = scheduler(app.clone(), cfg).with_clock(Clock::Manual(clock.clone()));
        let planner = PlannerConsumer::new(PlanningConfig {
            role: PLANNER.into(),
            limits,
        })
        .with_clock(Clock::Manual(clock.clone()));
        let tracker = ObjectiveTracker::new(app.clone(), MetricSources::default());
        Self {
            owner,
            app,
            clock,
            scheduler,
            planner,
            tracker,
            limits,
        }
    }

    async fn objective(&self, target_done: f64, stall_after_days: u32) -> Uuid {
        let mut owner = self.owner.acquire().await.unwrap();
        let id = objectives::create(
            &mut owner,
            &NewObjective {
                tenant_id: TenantId::INTERNAL,
                title: "Bajar el p99".into(),
                description: String::new(),
                owner_role: DEV.into(),
                deadline: None,
                stall_after_runs: 100,
                stall_after_days,
                created_by: "ana".into(),
            },
        )
        .await
        .unwrap();
        objectives::add_key_result(
            &mut owner,
            &NewKeyResult {
                objective_id: id,
                metric: "issues_cerrados".into(),
                comparator: Comparator::Ge,
                target: target_done,
                source: MetricSource::Verifier,
                query: "issues_done".into(),
                added_by: "ana".into(),
            },
        )
        .await
        .unwrap();
        id
    }

    /// Lo que el consumidor `planner` no consumió todavía; devuelve `(kind, resultado)`.
    async fn pump(&self) -> Vec<(String, Value)> {
        bus::publish_all_pending(&self.app, 100).await.unwrap();
        let before = self
            .scalar("SELECT count(*) FROM event_consumptions WHERE consumer = 'planner'")
            .await;
        let report = bus::catch_up(&self.app, &self.planner, 100).await.unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        sqlx::query_as(
            "SELECT e.kind, c.outcome FROM event_consumptions c JOIN events e ON e.id = c.event_id
             WHERE c.consumer = 'planner' ORDER BY e.seq OFFSET $1",
        )
        .bind(before)
        .fetch_all(&self.owner)
        .await
        .unwrap()
    }

    async fn emit(&self, objective: Uuid, kind: &str, payload: Value) {
        let mut conn = self.app.acquire().await.unwrap();
        planning::append_event(
            &mut conn,
            TenantId::INTERNAL,
            objective,
            kind,
            &Uuid::new_v4().to_string(),
            payload,
        )
        .await
        .unwrap();
    }

    /// Corre la planificación en cola con un plan ya validado.
    async fn run_planner(&self, plan: &ValidPlan) -> ak_scheduler::PlanningRecorded {
        self.scheduler.schedule_actionable().await.unwrap();
        let lease = self
            .scheduler
            .checkout_for_roles(&WorkerId::new("w"), &[PLANNER.to_owned()])
            .await
            .unwrap()
            .expect("hay una planificación en cola");
        self.scheduler.start_run(&lease).await.unwrap();
        self.scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        self.scheduler
            .record_planning(
                lease.run_id,
                lease.issue_id,
                PlanVerdict {
                    passed: true,
                    verdict: json!({"passed": true, "checks": []}),
                    plan: Some(plan),
                    allowed_roles: &[DEV.to_owned()],
                    max_issues: self.limits.max_issues,
                },
            )
            .await
            .unwrap()
    }

    /// Corre un issue del rol dev y lo verifica con `passed`. `None` si no había nada.
    async fn run_dev(&self, passed: bool) -> Option<IssueId> {
        self.scheduler.schedule_actionable().await.unwrap();
        let lease = self
            .scheduler
            .checkout_for_roles(&WorkerId::new("w"), &[DEV.to_owned()])
            .await
            .unwrap()?;
        self.scheduler.start_run(&lease).await.unwrap();
        self.scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        self.scheduler
            .record_verification(
                lease.run_id,
                lease.issue_id,
                passed,
                &json!({"passed": passed, "checks": []}),
            )
            .await
            .unwrap();
        self.tracker.after_run(lease.issue_id).await.unwrap();
        Some(lease.issue_id)
    }

    async fn scalar(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(&self.owner)
            .await
            .unwrap()
    }
}

/// Resultado del último evento `kind` consumido.
fn of<'a>(out: &'a [(String, Value)], kind: &str) -> &'a Value {
    &out.iter()
        .rev()
        .find(|(k, _)| k == kind)
        .unwrap_or_else(|| panic!("sin {kind} en {out:?}"))
        .1
}

fn issue(title: &str, depends_on: Vec<usize>) -> PlannedIssue {
    PlannedIssue {
        title: title.into(),
        body: "b".into(),
        acceptance: vec!["c".into()],
        role: DEV.into(),
        risk: RiskClass::R1,
        depends_on,
    }
}

/// Issue vinculado al objetivo, creado como la aplicación.
async fn linked_issue(app: &PgPool, objective: Uuid, role: &str, n: usize) -> IssueId {
    ak_store::issues::create(
        &mut app.acquire().await.unwrap(),
        &ak_store::issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: Some(objective),
            title: format!("i{n}"),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: role.into(),
            correlation_id: ak_domain::CorrelationId::from_uuid(Uuid::new_v4()),
            created_from_event: None,
            max_attempts: 1,
            max_pending_reentries: 1,
        },
    )
    .await
    .unwrap()
    .id
}

fn plan(issues: Vec<PlannedIssue>) -> ValidPlan {
    ValidPlan { issues }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_objective_in_progress_has_no_planning_run_in_seven_days(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 10).unwrap()).await;
    // Sin eventos de disparo: estancarse por días queda fuera de la semana (30 días).
    let objective = h.objective(3.0, 30).await;
    let outcomes = h.pump().await;
    assert_eq!(of(&outcomes, "objective.created")["decision"], "plan");
    let recorded = h
        .run_planner(&plan(vec![
            issue("Medir", vec![]),
            issue("Bajar", vec![]),
            issue("Vigilar", vec![]),
        ]))
        .await;
    assert_eq!(recorded.state, ak_domain::IssueState::Done);
    assert_eq!(recorded.created.len(), 3);

    // Una semana, hora por hora: recomputación periódica, consumidor y scheduler. Dos issues
    // se cierran en el camino (los KR avanzan: `key_result.changed` sin regresión).
    for hour in 1..=7 * 24 {
        h.clock.advance(Duration::from_secs(3600));
        h.tracker.recompute_active().await.unwrap();
        for (kind, outcome) in h.pump().await {
            assert_ne!(outcome["decision"], "plan", "hora {hour}: {kind} {outcome}");
        }
        if hour == 24 || hour == 48 {
            assert!(h.run_dev(true).await.is_some());
        } else {
            h.scheduler.schedule_actionable().await.unwrap();
        }
    }

    assert!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'key_result.changed'")
            .await
            >= 2
    );
    assert_eq!(h.scalar("SELECT count(*) FROM objective_plans").await, 1);
    assert_eq!(
        h.scalar("SELECT count(*) FROM runs WHERE role = 'planner'")
            .await,
        1
    );
    assert_eq!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'planning.scheduled'")
            .await,
        1
    );
    let mut conn = h.owner.acquire().await.unwrap();
    let o = objectives::get(&mut conn, TenantId::INTERNAL, objective)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(o.status, ObjectiveStatus::Active);
    assert_eq!(h.scheduler.metrics().wakes_idle_total.get(), 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn replanning_needs_a_trigger_and_respects_the_hard_caps(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 2, 10).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    h.run_planner(&plan(vec![issue("Uno", vec![])])).await;

    // Estancado a los 10 minutos: dentro del intervalo mínimo.
    h.clock.advance(Duration::from_secs(600));
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    let out = h.pump().await;
    assert_eq!(of(&out, "objective.stalled")["decision"], "skip");
    assert_eq!(of(&out, "objective.stalled")["reason"], "min_interval");

    // Pasado el intervalo, un KR que solo avanza no replanifica; una regresión sí.
    h.clock.advance(Duration::from_secs(2 * 3600));
    let kr = |previous: f64, current: f64| {
        json!({"objective_id": objective, "comparator": ">=", "target": 5.0,
            "previous": previous, "current": current, "met": current >= 5.0})
    };
    h.emit(objective, "key_result.changed", kr(0.0, 1.0)).await;
    assert_eq!(
        of(&h.pump().await, "key_result.changed")["decision"],
        "ignore"
    );
    h.emit(objective, "key_result.changed", kr(5.0, 4.0)).await;
    let out = h.pump().await;
    assert_eq!(
        of(&out, "key_result.changed")["decision"],
        "plan",
        "{out:?}"
    );
    assert_eq!(
        of(&out, "key_result.changed")["trigger"],
        "key_result_regressed"
    );

    // Con una planificación en curso, otro disparador no crea una segunda.
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    assert_eq!(
        of(&h.pump().await, "objective.stalled")["reason"],
        "planning_active"
    );
    // `objective.created` repetido nunca replanifica; uno de otra fuente se ignora.
    h.run_planner(&plan(vec![issue("Dos", vec![])])).await;
    h.clock.advance(Duration::from_secs(2 * 3600));
    h.emit(
        objective,
        "objective.created",
        json!({"objective_id": objective}),
    )
    .await;
    assert_eq!(
        of(&h.pump().await, "objective.created")["reason"],
        "already_planned"
    );
    let mut foreign = common::event(TenantId::INTERNAL, "objective.stalled");
    foreign.correlation_id = ak_domain::CorrelationId::from_uuid(objective);
    ak_store::events::append(&mut h.app.acquire().await.unwrap(), &foreign)
        .await
        .unwrap();
    assert_eq!(
        of(&h.pump().await, "objective.stalled")["decision"],
        "ignore"
    );

    // Tope de planes por objetivo (2).
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    assert_eq!(
        of(&h.pump().await, "objective.stalled")["reason"],
        "max_plans"
    );
    assert_eq!(h.scalar("SELECT count(*) FROM objective_plans").await, 2);
    let triggers: Vec<String> =
        sqlx::query_scalar("SELECT trigger FROM objective_plans ORDER BY seq")
            .fetch_all(&h.owner)
            .await
            .unwrap();
    assert_eq!(triggers, vec!["objective_created", "key_result_regressed"]);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn closing_every_issue_without_meeting_the_kr_triggers_one_replanning(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 10).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    // El segundo depende del primero, que falla: nunca se libera y no cuenta como vivo.
    h.run_planner(&plan(vec![issue("Uno", vec![]), issue("Dos", vec![0])]))
        .await;
    assert_eq!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'objective.exhausted'")
            .await,
        0
    );
    assert!(h.run_dev(false).await.is_some());
    assert!(
        h.run_dev(true).await.is_none(),
        "el dependiente no se libera"
    );
    h.tracker.recompute_active().await.unwrap();
    assert_eq!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'objective.exhausted'")
            .await,
        1,
        "una sola vez por generación de plan"
    );

    h.clock.advance(Duration::from_secs(2 * 3600));
    let out = h.pump().await;
    let planned: Vec<&Value> = out
        .iter()
        .map(|(_, o)| o)
        .filter(|o| o["decision"] == "plan")
        .collect();
    assert_eq!(planned.len(), 1, "{out:?}");
    assert_eq!(planned[0]["trigger"], "issues_exhausted");
    assert_eq!(planned[0]["objective_id"], json!(objective));

    // El huérfano no ocupa cupo; si el nuevo plan lo vuelve a pedir, se reutiliza y despierta.
    let orphan: Uuid =
        sqlx::query_scalar("SELECT p.issue_id FROM planned_issues p WHERE p.position = 1")
            .fetch_one(&h.owner)
            .await
            .unwrap();
    let mut conn = h.app.acquire().await.unwrap();
    assert_eq!(
        planning::active_linked_issues(&mut conn, objective)
            .await
            .unwrap(),
        0
    );
    drop(conn);
    let replanned = h.run_planner(&plan(vec![issue("Dos", vec![])])).await;
    assert_eq!(
        replanned.reused,
        vec![IssueId::from_uuid(orphan)],
        "{replanned:?}"
    );
    assert!(replanned.created.is_empty());
    assert_eq!(h.run_dev(true).await, Some(IssueId::from_uuid(orphan)));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_full_objective_is_not_planned(pool: PgPool) {
    // Sin cupo, ningún plan es válido: no se gastan dos corridas para terminar en `failed`.
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 2).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    h.run_planner(&plan(vec![issue("Uno", vec![])])).await;
    // Un issue más del objetivo (p. ej. a la espera de un humano) llena el cupo de 2.
    linked_issue(&h.app, objective, DEV, 0).await;
    h.clock.advance(Duration::from_secs(2 * 3600));
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    let out = h.pump().await;
    assert_eq!(
        of(&out, "objective.stalled")["reason"],
        "no_slots",
        "{out:?}"
    );
    assert_eq!(h.scalar("SELECT count(*) FROM objective_plans").await, 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_plan_that_repeats_an_active_issue_reuses_it(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 2).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    let first = h
        .run_planner(&plan(vec![issue("Medir el p99", vec![])]))
        .await;
    h.clock.advance(Duration::from_secs(2 * 3600));
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    h.pump().await;
    // "medir el P99" tiene la misma huella: no ocupa cupo ni se duplica.
    let second = h
        .run_planner(&plan(vec![
            issue("medir el P99", vec![]),
            issue("Otro", vec![]),
        ]))
        .await;
    assert_eq!(second.reused, first.created);
    assert_eq!(second.created.len(), 1);
    assert_eq!(
        h.scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
            .await,
        2
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_database_bounds_plans_and_depth_for_the_app(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 10).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    let mut app = h.app.acquire().await.unwrap();
    let plan_issue: Uuid = sqlx::query_scalar("SELECT issue_id FROM objective_plans")
        .fetch_one(&mut *app)
        .await
        .unwrap();
    let plan_id: Uuid = sqlx::query_scalar("SELECT id FROM objective_plans")
        .fetch_one(&mut *app)
        .await
        .unwrap();
    let code = |err: sqlx::Error| {
        err.as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()))
            .unwrap_or_default()
    };
    // Profundidad: un issue del rol del planner no puede ser parte de un plan.
    let deep = linked_issue(&h.app, objective, PLANNER, 0).await;
    let err = planning::insert_planned(&mut app, deep, plan_id, 0, &[])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("rol del planner"), "{err}");
    // Un issue de planificación tampoco.
    let ok = linked_issue(&h.app, objective, DEV, 1).await;
    planning::insert_planned(&mut app, ok, plan_id, 0, &[])
        .await
        .unwrap();
    let event: Uuid = sqlx::query_scalar("SELECT id FROM events LIMIT 1")
        .fetch_one(&mut *app)
        .await
        .unwrap();
    let ok_as_plan = planning::insert_plan(
        &mut app,
        TenantId::INTERNAL,
        objective,
        ok,
        ak_domain::PlanTrigger::ObjectiveStalled,
        ak_domain::EventId::from_uuid(event),
    )
    .await
    .unwrap_err();
    assert!(
        ok_as_plan.to_string().contains("profundidad"),
        "{ok_as_plan}"
    );
    // Dependencias solo dentro del plan.
    let other = linked_issue(&h.app, objective, DEV, 2).await;
    let err = planning::insert_planned(&mut app, other, plan_id, 1, &[plan_issue])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("mismo plan"), "{err}");

    // La definición del plan es inmutable, no se borra y la app no tiene UPDATE de `seq`.
    let err = sqlx::query("UPDATE objective_plans SET seq = 7")
        .execute(&mut *app)
        .await
        .unwrap_err();
    assert_eq!(code(err), "42501");
    let err = sqlx::query("DELETE FROM objective_plans")
        .execute(&mut *app)
        .await
        .unwrap_err();
    assert_eq!(code(err), "42501");
    planning::finish_plan(&mut app, plan_id, Some(1))
        .await
        .unwrap();
    let err = sqlx::query("UPDATE objective_plans SET status = 'failed', issues_created = NULL")
        .execute(&mut *app)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ya terminó"), "{err}");

    // Techo de 20 planes por objetivo, numerados por la base.
    for n in 2..=21 {
        let issue = linked_issue(&h.app, objective, PLANNER, 100 + n).await;
        let inserted = planning::insert_plan(
            &mut app,
            TenantId::INTERNAL,
            objective,
            issue,
            ak_domain::PlanTrigger::ObjectiveStalled,
            ak_domain::EventId::from_uuid(event),
        )
        .await;
        match n {
            21 => assert!(inserted.is_err(), "el plan 21 entra"),
            _ => assert_eq!(inserted.unwrap().seq, i32::try_from(n).unwrap()),
        }
    }
}

/// T-18c-1 (ADR-0077 §4.1 y §7): un objetivo cuyo issue planificado está en `awaiting_pr`
/// sigue teniendo trabajo vivo (`planning::has_live_work == true`) y no emite
/// `objective.exhausted` al recalcular; al pasar a `blocked/pr_closed`, sí se agota.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objective_with_awaiting_pr_issue_is_not_exhausted(pool: PgPool) {
    let h = Harness::new(pool.clone(), PlanningLimits::new(3600, 5, 10).unwrap()).await;
    let objective = h.objective(2.0, 30).await;
    h.pump().await;

    // Cerrar la planificación inicial para que el único trabajo posible del objetivo sea el
    // issue planificado.
    let recorded = h.run_planner(&plan(vec![issue("Uno", vec![])])).await;
    assert_eq!(recorded.state, ak_domain::IssueState::Done);
    assert_eq!(recorded.created.len(), 1);
    let planned_issue = recorded.created[0];

    // Llevamos el issue planificado a `awaiting_pr` con una verificación en verde.
    for next in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(planned_issue.as_uuid())
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed', 3)
         RETURNING id",
    )
    .bind(TenantId::INTERNAL.as_uuid())
    .bind(planned_issue.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased', now())
         RETURNING id",
    )
    .bind(TenantId::INTERNAL.as_uuid())
    .bind(job_id)
    .bind(planned_issue.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now() WHERE id = $1",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict)
         VALUES ($1, $2, true, '{\"passed\": true, \"checks\": []}'::jsonb)",
    )
    .bind(run_id)
    .bind(planned_issue.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(planned_issue.as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    let mut app_conn = h.app.acquire().await.unwrap();
    assert!(
        planning::has_live_work(&mut app_conn, objective)
            .await
            .unwrap(),
        "un issue en awaiting_pr cuenta como trabajo vivo del objetivo"
    );
    h.tracker.recompute_active().await.unwrap();
    assert_eq!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'objective.exhausted'")
            .await,
        0,
        "con un issue en awaiting_pr no se emite objective.exhausted"
    );

    // Al pasar a `blocked/pr_closed`, deja de haber trabajo vivo y el objetivo se declara agotado.
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(planned_issue.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !planning::has_live_work(&mut app_conn, objective)
            .await
            .unwrap(),
        "un issue en blocked/pr_closed ya no cuenta como trabajo vivo"
    );
    h.tracker.recompute_active().await.unwrap();
    assert_eq!(
        h.scalar("SELECT count(*) FROM events WHERE kind = 'objective.exhausted'")
            .await,
        1,
        "al bloquear el único issue vivo se emite objective.exhausted"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_plan_depending_on_a_non_done_reused_issue_is_rejected_without_partial_children(
    pool: PgPool,
) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 5).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    // Primer plan: crea "Medir el p99", que queda activo (no `done`).
    let first = h
        .run_planner(&plan(vec![issue("Medir el p99", vec![])]))
        .await;
    assert_eq!(first.created.len(), 1);
    let before_count = h
        .scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
        .await;
    assert_eq!(before_count, 1);

    // Disparamos una replanificación mientras "Medir el p99" todavía NO está `done`.
    h.clock.advance(Duration::from_secs(2 * 3600));
    h.emit(
        objective,
        "objective.stalled",
        json!({"objective_id": objective}),
    )
    .await;
    h.pump().await;

    // El nuevo plan reutiliza "medir el P99" (índice 0, no `done`), propone un hijo
    // independiente (índice 1) y otro que depende del reutilizado (índice 2 -> depends_on [0]).
    // RH-22: debe rechazarse entero sin crear hijos parciales ni perder la dependencia.
    let rejected = h
        .run_planner(&plan(vec![
            issue("medir el P99", vec![]),
            issue("Hijo independiente", vec![]),
            issue("Depende del reutilizado", vec![0]),
        ]))
        .await;
    assert_eq!(rejected.state, IssueState::Queued);
    assert!(rejected.created.is_empty(), "{rejected:?}");
    assert!(rejected.reused.is_empty(), "{rejected:?}");
    assert_eq!(
        h.scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
            .await,
        before_count,
        "no se debe crear ningún hijo parcial cuando se rechaza el plan"
    );
    let verdict: Value = sqlx::query_scalar(
        "SELECT verdict FROM verifications ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert_eq!(verdict["passed"], false, "{verdict}");
    let summary = verdict.to_string();
    assert!(
        summary.contains("reutilizado") && summary.contains("no en done"),
        "el veredicto debe explicar el rechazo de la dependencia reutilizada: {summary}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn apply_plan_rejects_empty_or_disallowed_target_roles(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 5).unwrap()).await;
    let _objective = h.objective(5.0, 30).await;
    h.pump().await;

    h.scheduler.schedule_actionable().await.unwrap();
    let lease = h
        .scheduler
        .checkout_for_roles(&WorkerId::new("w"), &[PLANNER.to_owned()])
        .await
        .unwrap()
        .expect("hay una planificación en cola");
    h.scheduler.start_run(&lease).await.unwrap();
    h.scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();

    // Sin target_roles (`allowed_roles` vacío): falla cerrado y no crea hijos.
    let valid = plan(vec![issue("Tarea", vec![])]);
    let recorded = h
        .scheduler
        .record_planning(
            lease.run_id,
            lease.issue_id,
            PlanVerdict {
                passed: true,
                verdict: json!({"passed": true, "checks": []}),
                plan: Some(&valid),
                allowed_roles: &[],
                max_issues: h.limits.max_issues,
            },
        )
        .await
        .unwrap();
    assert_eq!(recorded.state, IssueState::Queued);
    assert!(recorded.created.is_empty());
    assert_eq!(
        h.scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
            .await,
        0
    );

    // En el segundo intento, con `allowed_roles` que no incluye `coder`: también rechaza y falla.
    h.scheduler.schedule_actionable().await.unwrap();
    let lease2 = h
        .scheduler
        .checkout_for_roles(&WorkerId::new("w"), &[PLANNER.to_owned()])
        .await
        .unwrap()
        .expect("reintento en cola");
    h.scheduler.start_run(&lease2).await.unwrap();
    h.scheduler
        .finish(&lease2, JobOutcome::Completed)
        .await
        .unwrap();
    let recorded2 = h
        .scheduler
        .record_planning(
            lease2.run_id,
            lease2.issue_id,
            PlanVerdict {
                passed: true,
                verdict: json!({"passed": true, "checks": []}),
                plan: Some(&valid),
                allowed_roles: &["sre".to_owned()],
                max_issues: h.limits.max_issues,
            },
        )
        .await
        .unwrap();
    assert_eq!(recorded2.state, IssueState::Failed);
    assert!(recorded2.created.is_empty());
    assert_eq!(
        h.scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
            .await,
        0
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn apply_plan_rejects_planner_role_even_if_in_allowed_roles(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 5).unwrap()).await;
    let _objective = h.objective(5.0, 30).await;
    h.pump().await;

    h.scheduler.schedule_actionable().await.unwrap();
    let lease = h
        .scheduler
        .checkout_for_roles(&WorkerId::new("w"), &[PLANNER.to_owned()])
        .await
        .unwrap()
        .expect("hay una planificación en cola");
    h.scheduler.start_run(&lease).await.unwrap();
    h.scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();

    let mut planner_issue = issue("Auto-plan", vec![]);
    planner_issue.role = PLANNER.to_owned();
    let valid = plan(vec![planner_issue]);
    let recorded = h
        .scheduler
        .record_planning(
            lease.run_id,
            lease.issue_id,
            PlanVerdict {
                passed: true,
                verdict: json!({"passed": true, "checks": []}),
                plan: Some(&valid),
                // Incluso si el llamador incluyera al planner en allowed_roles, apply_plan falla cerrado.
                allowed_roles: &[PLANNER.to_owned(), DEV.to_owned()],
                max_issues: h.limits.max_issues,
            },
        )
        .await
        .unwrap();
    assert_eq!(recorded.state, IssueState::Queued);
    assert!(recorded.created.is_empty());
    assert!(recorded.reused.is_empty());
    let verdict: Value = sqlx::query_scalar(
        "SELECT verdict FROM verifications ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert_eq!(verdict["passed"], false, "{verdict}");
    assert!(
        verdict.to_string().contains("no puede ser del rol planner"),
        "{verdict}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn apply_plan_rejects_reused_issue_with_mismatched_role_or_objective(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 5).unwrap()).await;
    let objective = h.objective(5.0, 30).await;
    h.pump().await;
    // Segundo objetivo creado después de `pump`: solo `objective` tiene planificación en cola.
    let other_objective = h.objective(5.0, 30).await;

    let step_role_mismatch = issue("Reusar con otro rol", vec![]);
    let step_obj_mismatch = issue("Reusar de otro objetivo", vec![]);

    // Creamos manualmente un issue activo con la misma huella del objetivo pero rol distinto (`sre`).
    ak_store::issues::create(
        &mut h.app.acquire().await.unwrap(),
        &ak_store::issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: Some(objective),
            title: step_role_mismatch.title.clone(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: Some(format!("plan:{objective}:{}", step_role_mismatch.slug())),
            role: "sre".into(),
            correlation_id: ak_domain::CorrelationId::from_uuid(Uuid::new_v4()),
            created_from_event: None,
            max_attempts: 1,
            max_pending_reentries: 1,
        },
    )
    .await
    .unwrap();

    // Creamos manualmente un issue activo con la huella del objetivo 1 pero `objective_id` del objetivo 2.
    ak_store::issues::create(
        &mut h.app.acquire().await.unwrap(),
        &ak_store::issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: Some(other_objective),
            title: step_obj_mismatch.title.clone(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: Some(format!("plan:{objective}:{}", step_obj_mismatch.slug())),
            role: DEV.into(),
            correlation_id: ak_domain::CorrelationId::from_uuid(Uuid::new_v4()),
            created_from_event: None,
            max_attempts: 1,
            max_pending_reentries: 1,
        },
    )
    .await
    .unwrap();

    // Obtenemos la planificación del primer objetivo (`objective`).
    let plan_issue_id: Uuid =
        sqlx::query_scalar("SELECT issue_id FROM objective_plans WHERE objective_id = $1")
            .bind(objective)
            .fetch_one(&h.owner)
            .await
            .unwrap();

    // Intento 1: issue reutilizado con rol distinto (`sre` vs `coder`).
    let recorded1 = h.run_planner(&plan(vec![step_role_mismatch])).await;
    assert_eq!(recorded1.state, IssueState::Queued);
    assert!(recorded1.created.is_empty());
    assert!(recorded1.reused.is_empty());
    let verdict1: Value = sqlx::query_scalar(
        "SELECT verdict FROM verifications WHERE issue_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(plan_issue_id)
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert!(
        verdict1.to_string().contains("tiene rol") && verdict1.to_string().contains("el plan pide"),
        "{verdict1}"
    );

    // Intento 2: issue reutilizado perteneciente a otro objetivo.
    let recorded2 = h.run_planner(&plan(vec![step_obj_mismatch])).await;
    assert_eq!(recorded2.state, IssueState::Failed);
    assert!(recorded2.created.is_empty());
    assert!(recorded2.reused.is_empty());
    let verdict2: Value = sqlx::query_scalar(
        "SELECT verdict FROM verifications WHERE issue_id = $1 ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(plan_issue_id)
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert!(
        verdict2.to_string().contains("pertenece a otro objetivo"),
        "{verdict2}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn apply_plan_rejects_invalid_dependency_indices_without_panicking(pool: PgPool) {
    let h = Harness::new(pool, PlanningLimits::new(3600, 5, 5).unwrap()).await;
    let _objective = h.objective(5.0, 30).await;
    h.pump().await;

    // Intento 1: dependencia hacia adelante (`0 -> [1]`) y auto-dependencia (`1 -> [1]`).
    let recorded1 = h
        .run_planner(&plan(vec![
            issue("Paso A", vec![1]),
            issue("Paso B", vec![1]),
        ]))
        .await;
    assert_eq!(recorded1.state, IssueState::Queued);
    assert!(recorded1.created.is_empty());
    let verdict1: Value = sqlx::query_scalar(
        "SELECT verdict FROM verifications ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&h.owner)
    .await
    .unwrap();
    assert!(
        verdict1.to_string().contains("dependencia inválida"),
        "{verdict1}"
    );

    // Intento 2: índice fuera de rango (`0 -> [99]`).
    let recorded2 = h.run_planner(&plan(vec![issue("Paso C", vec![99])])).await;
    assert_eq!(recorded2.state, IssueState::Failed);
    assert!(recorded2.created.is_empty());
    assert_eq!(
        h.scalar("SELECT count(*) FROM issues WHERE role = 'coder'")
            .await,
        0
    );
}
