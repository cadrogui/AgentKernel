#![forbid(unsafe_code)]
//! E2-S4: prioridad con aging y bulkheads por rol y por tenant (ADR-0031), contra Postgres real
//! y con el usuario de la aplicación.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ak_domain::{IssueId, RiskClass, TenantId};
use ak_scheduler::{
    Bulkheads, Checkout, Clock, JobOutcome, ManualClock, Scheduler, SchedulerConfig, WorkerId,
};
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, events, jobs};
use chrono::{DateTime, Utc};
use common::{app_pool, config, event, tenant};

const TTL: Duration = Duration::from_secs(3600);
const GRACE: Duration = Duration::from_secs(10);

/// Issue creado por un evento asociado con su severidad y mención humana (como lo deja el
/// router), con prioridad del objetivo `objective`.
async fn issue(
    pool: &PgPool,
    tenant: TenantId,
    role: &str,
    severity: Severity,
    human_mention: bool,
    objective: i32,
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
            priority: objective,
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

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Scheduler con el reloj manual en la hora de la base (`jobs.created_at` lo pone la base).
async fn manual(pool: &PgPool, cfg: SchedulerConfig) -> (Scheduler, ManualClock) {
    let clock = ManualClock::new(db_now(pool).await);
    let scheduler = common::scheduler(pool.clone(), cfg).with_clock(Clock::Manual(clock.clone()));
    (scheduler, clock)
}

fn cfg() -> SchedulerConfig {
    config(TTL, GRACE, 3)
}

async fn leased_issue(scheduler: &Scheduler, worker: &str) -> Option<IssueId> {
    scheduler
        .checkout(&WorkerId::new(worker))
        .await
        .unwrap()
        .map(|lease| lease.issue_id)
}

/// Criterio 1: 100 jobs de baja prioridad y 1 crítico (el último en llegar); con un cupo libre,
/// sale el crítico.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn critical_job_leaves_before_a_hundred_low_ones(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    for _ in 0..100 {
        issue(&app, tenant, "dev", Severity::Low, false, 100).await;
    }
    let critical = issue(&app, tenant, "dev", Severity::Critical, false, 0).await;
    let mut cfg = cfg();
    cfg.batch_size = 200;
    cfg.bulkheads.per_role.insert("dev".into(), 1);
    let (scheduler, _clock) = manual(&app, cfg).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 101);
    assert_eq!(
        scheduler
            .metrics()
            .jobs_queued
            .with_label_values(&["dev"])
            .get(),
        101
    );

    assert_eq!(leased_issue(&scheduler, "w1").await, Some(critical));
    // Un solo cupo: el siguiente espera a que termine el crítico.
    assert_eq!(leased_issue(&scheduler, "w2").await, None);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Orden lexicográfico de los componentes: severidad, después mención humana, después la
/// prioridad del objetivo; a igualdad, el más antiguo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn priority_components_order_lexicographically(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let normal_old = issue(&app, tenant, "dev", Severity::Normal, false, 0).await;
    let normal_objective = issue(&app, tenant, "dev", Severity::Normal, false, 80).await;
    let normal_human = issue(&app, tenant, "dev", Severity::Normal, true, 0).await;
    let normal_human_objective = issue(&app, tenant, "dev", Severity::Normal, true, 100).await;
    let high = issue(&app, tenant, "dev", Severity::High, false, 0).await;
    let normal_new = issue(&app, tenant, "dev", Severity::Normal, false, 0).await;
    // Fuera de rango, la prioridad del objetivo se acota a 0..100: no le gana a la mención.
    let huge_objective = issue(&app, tenant, "dev", Severity::Normal, false, 1_000_000).await;
    let (scheduler, _clock) = manual(&app, cfg()).await;
    let created = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(created.len(), 7);

    let mut order = Vec::new();
    while let Some(issue) = leased_issue(&scheduler, "w").await {
        order.push(issue);
    }
    assert_eq!(
        order,
        [
            high,
            normal_human_objective,
            normal_human,
            huge_objective,
            normal_objective,
            normal_old,
            normal_new,
        ]
    );

    let mut conn = app.acquire().await.unwrap();
    let now = db_now(&app).await;
    let mut parts = BTreeMap::new();
    for job in created {
        let p = jobs::priority(&mut conn, job, now, 0).await.unwrap();
        parts.insert((p.severity, p.human_mention, p.objective), p.base);
    }
    assert_eq!(parts[&(2, false, 0)], 2000);
    assert_eq!(parts[&(1, true, 100)], 1600);
    assert_eq!(parts[&(1, false, 1_000_000)], 1100);
}

/// Un pedido de un operador (`issues::request`, con su `issue.requested`) cuenta como mención
/// humana aunque no tenga fila en `issue_events`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn operator_request_counts_as_a_human_mention(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let plain = issue(&app, tenant, "dev", Severity::Normal, false, 0).await;
    let requested = {
        let mut conn = app.acquire().await.unwrap();
        issues::request(
            &mut conn,
            &issues::IssueRequest {
                tenant_id: tenant,
                objective_id: None,
                repo: None,
                role: "dev".into(),
                title: "pedido".into(),
                body: String::new(),
                verify_cmd: None,
                max_attempts: 3,
                max_pending_reentries: 3,
                priority: 0,
                channel: "akctl",
                requested_by: "ana".into(),
                event_id: ak_domain::EventId::from_uuid(uuid::Uuid::new_v4()),
                correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::new_v4()),
            },
        )
        .await
        .unwrap()
        .id
    };
    let (scheduler, _clock) = manual(&app, cfg()).await;
    let created = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(created.len(), 2);
    assert_eq!(leased_issue(&scheduler, "w").await, Some(requested));
    assert_eq!(leased_issue(&scheduler, "w").await, Some(plain));
}

/// Pasan `minutes` para los jobs en cola: `jobs.created_at` lo pone la base, así que el tiempo
/// se simula corriendo hacia atrás su llegada (como dueño; con el reloj de la base).
async fn wait_minutes(owner: &PgPool, minutes: i32) {
    sqlx::query(
        "UPDATE jobs SET created_at = created_at - make_interval(mins => $1),
            not_before = not_before - make_interval(mins => $1)
         WHERE state = 'queued'",
    )
    .bind(minutes)
    .execute(owner)
    .await
    .unwrap();
}

/// Un job de baja severidad y una cola alta que nunca se vacía: por vuelta llega un job alto,
/// pasan 10 minutos y sale uno. Devuelve en qué vuelta salió el bajo, si salió.
async fn starvation_rounds(owner: &PgPool, aging_per_minute: u32, rounds: usize) -> Option<usize> {
    let app = app_pool(owner, 4).await;
    let tenant = tenant();
    let low = issue(&app, tenant, "dev", Severity::Low, false, 0).await;
    for _ in 0..3 {
        issue(&app, tenant, "dev", Severity::High, false, 0).await;
    }
    let mut cfg = cfg();
    cfg.aging_per_minute = aging_per_minute;
    let scheduler = common::scheduler(app.clone(), cfg);
    let worker = WorkerId::new("w");
    let mut low_job = None;
    for round in 0..rounds {
        issue(&app, tenant, "dev", Severity::High, false, 0).await;
        for job in scheduler.schedule_actionable().await.unwrap() {
            let mut conn = app.acquire().await.unwrap();
            if jobs::get(&mut conn, job).await.unwrap().unwrap().issue_id == low {
                low_job = Some(job);
            }
        }
        let low_job = low_job.expect("el job bajo existe desde la primera vuelta");
        let before = scheduler.priority(low_job).await.unwrap();
        wait_minutes(owner, 10).await;
        let after = scheduler.priority(low_job).await.unwrap();
        if after.base == before.base {
            // La prioridad efectiva sube 10 minutos de aging, nada más.
            assert_eq!(
                after.effective - before.effective,
                i64::from(aging_per_minute) * 10
            );
        }
        let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
        scheduler.start_run(&lease).await.unwrap();
        scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE state = 'queued'")
            .fetch_one(&app)
            .await
            .unwrap();
        if lease.issue_id == low {
            assert!(queued > 0, "la cola alta ya se había agotado");
            assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
            return Some(round);
        }
        assert!(queued >= 3, "la cola alta se agotó");
    }
    None
}

/// Criterio 2 (aging, sin inanición): un job de baja severidad espera mientras llegan sin parar
/// jobs de severidad alta. Su prioridad efectiva sube con el tiempo y sale antes de que se
/// agote la cola alta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn aging_lets_a_low_job_out_before_the_high_queue_drains(pool: PgPool) {
    let round = starvation_rounds(&pool, 10, 40)
        .await
        .expect("el job bajo nunca salió: inanición");
    // El alto que sale lleva 4 vueltas esperando (2000 + 400); el bajo lo alcanza con 240
    // minutos de espera, en la vuelta 23.
    assert!((22..=24).contains(&round), "salió en la vuelta {round}");
}

/// Contraprueba: sin aging, el mismo escenario deja al job bajo esperando para siempre.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_aging_the_low_job_starves(pool: PgPool) {
    assert_eq!(starvation_rounds(&pool, 0, 30).await, None);
}

/// La prioridad efectiva sube con la espera, desde que la ventana de coalescing cerró.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn effective_priority_rises_with_waiting_time(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    issue(&app, tenant(), "dev", Severity::Normal, false, 30).await;
    let mut cfg = cfg();
    cfg.aging_per_minute = 7;
    let (scheduler, clock) = manual(&app, cfg).await;
    let job = scheduler.schedule_actionable().await.unwrap()[0];
    let start = scheduler.priority(job).await.unwrap();
    assert_eq!(start.base, 1030);
    assert_eq!(start.effective, 1030);
    clock.advance(Duration::from_secs(45 * 60 + 30));
    assert_eq!(
        scheduler.priority(job).await.unwrap().effective,
        1030 + 7 * 45
    );
}

/// Criterio 3: con tope 3 en un rol y 10 jobs listos, 10 workers en paralelo nunca tienen más
/// de 3 corridas simultáneas de ese rol. Otro rol sin tope no queda bloqueado (bulkhead).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn role_cap_bounds_concurrent_runs(pool: PgPool) {
    const DEV_JOBS: usize = 10;
    const OPS_JOBS: usize = 4;
    let app = app_pool(&pool, 30).await;
    let tenant = tenant();
    for _ in 0..DEV_JOBS {
        issue(&app, tenant, "dev", Severity::Critical, false, 0).await;
    }
    for _ in 0..OPS_JOBS {
        issue(&app, tenant, "ops", Severity::Low, false, 0).await;
    }
    let mut cfg = cfg();
    cfg.bulkheads.per_role.insert("dev".into(), 3);
    let scheduler = common::scheduler(app.clone(), cfg);
    assert_eq!(
        scheduler.schedule_actionable().await.unwrap().len(),
        DEV_JOBS + OPS_JOBS
    );

    let current = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    let ops_done = Arc::new(AtomicUsize::new(0));
    let workers: Vec<_> = (0..10)
        .map(|n| {
            let scheduler = scheduler.clone();
            let app = app.clone();
            let (current, peak, done, ops_done) = (
                Arc::clone(&current),
                Arc::clone(&peak),
                Arc::clone(&done),
                Arc::clone(&ops_done),
            );
            tokio::spawn(async move {
                let worker = WorkerId::new(format!("w{n}"));
                while done.load(Ordering::SeqCst) < DEV_JOBS + OPS_JOBS {
                    let Some(lease) = scheduler.checkout(&worker).await.unwrap() else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    if lease.role == "dev" {
                        let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                        peak.fetch_max(now, Ordering::SeqCst);
                        let leased: i64 = sqlx::query_scalar(
                            "SELECT count(*) FROM jobs WHERE state = 'leased' AND role = 'dev'",
                        )
                        .fetch_one(&app)
                        .await
                        .unwrap();
                        assert!(leased <= 3, "{leased} corridas de dev a la vez");
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        current.fetch_sub(1, Ordering::SeqCst);
                    } else {
                        ops_done.fetch_add(1, Ordering::SeqCst);
                    }
                    scheduler.start_run(&lease).await.unwrap();
                    scheduler
                        .finish(&lease, JobOutcome::Completed)
                        .await
                        .unwrap();
                    done.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(60), async {
        for w in workers {
            w.await.unwrap();
        }
    })
    .await
    .expect("los workers no terminaron");
    assert_eq!(peak.load(Ordering::SeqCst), 3, "el tope se usó entero");
    assert_eq!(ops_done.load(Ordering::SeqCst), OPS_JOBS);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Tope por tenant: un tenant con el cupo lleno no frena a otro. Los jobs que esperan cupo no
/// son wakes ociosos ni crean jobs nuevos (invariante 2).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn tenant_cap_isolates_tenants_without_idle_wakes(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let (busy, quiet) = (tenant(), tenant());
    for _ in 0..5 {
        issue(&app, busy, "dev", Severity::Critical, false, 0).await;
    }
    let quiet_issue = issue(&app, quiet, "dev", Severity::Low, false, 0).await;
    let mut cfg = cfg();
    cfg.bulkheads = Bulkheads {
        per_tenant: Some(2),
        ..Bulkheads::default()
    };
    let (scheduler, _clock) = manual(&app, cfg).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 6);

    let mut leased = Vec::new();
    for n in 0..4 {
        match scheduler
            .checkout_capped(&WorkerId::new(format!("w{n}")), &["dev".to_owned()], 50)
            .await
            .unwrap()
        {
            Checkout::Leased(lease) => leased.push(lease),
            Checkout::Empty => break,
            Checkout::DailyCapReached { .. } => panic!("tope diario inesperado"),
        }
    }
    let tenants: Vec<TenantId> = leased.iter().map(|l| l.tenant_id).collect();
    assert_eq!(tenants, [busy, busy, quiet]);
    assert_eq!(leased[2].issue_id, quiet_issue);

    // Tres jobs del tenant ocupado esperan cupo: siguen en cola, sin jobs nuevos ni wakes.
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE state = 'queued'")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(queued, 3);
    assert_eq!(
        scheduler
            .metrics()
            .jobs_queued
            .with_label_values(&["dev"])
            .get(),
        3
    );
    assert_eq!(
        scheduler
            .metrics()
            .jobs_leased
            .with_label_values(&["dev"])
            .get(),
        3
    );

    // Al liberar un cupo del tenant ocupado, sale uno de los suyos.
    scheduler.start_run(&leased[0]).await.unwrap();
    scheduler
        .finish(&leased[0], JobOutcome::Completed)
        .await
        .unwrap();
    let next = scheduler
        .checkout(&WorkerId::new("w9"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(next.tenant_id, busy);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Punto de composición: otra historia (presupuestos y breaker) reemplaza `job_dispatchable`
/// en una migración y el checkout lo respeta junto con la prioridad y los topes.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn checkout_composes_with_job_dispatchable(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = tenant();
    let paused = issue(&app, tenant, "paused", Severity::Critical, false, 0).await;
    let runnable = issue(&app, tenant, "dev", Severity::Low, false, 0).await;
    // Como lo haría la migración de otra historia (el dueño, no la app).
    sqlx::query(
        "CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz)
         RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT j.role <> 'paused' $$",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (scheduler, _clock) = manual(&app, cfg()).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 2);
    assert_eq!(leased_issue(&scheduler, "w").await, Some(runnable));
    assert_eq!(leased_issue(&scheduler, "w").await, None);
    // El job del rol no despachable sigue en cola: no se pierde ni crea otro.
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    let state: String = sqlx::query_scalar("SELECT state::text FROM jobs WHERE issue_id = $1")
        .bind(paused.as_uuid())
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(state, "queued");
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Guardas (L-067): la aplicación no reescribe severidad ni mención de una asociación; el dueño
/// tampoco (trigger); el rango lo impone un CHECK.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_event_priority_fields_are_immutable(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let tenant = tenant();
    let issue_id = issue(&app, tenant, "dev", Severity::Low, false, 0).await;
    for statement in [
        "UPDATE issue_events SET severity = 3 WHERE issue_id = $1",
        "UPDATE issue_events SET human_mention = true WHERE issue_id = $1",
    ] {
        let err = sqlx::query(statement)
            .bind(issue_id.as_uuid())
            .execute(&app)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().unwrap().code().as_deref(),
            Some("42501"),
            "{statement}"
        );
        let err = sqlx::query(statement)
            .bind(issue_id.as_uuid())
            .execute(&pool)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().unwrap().code().as_deref(),
            Some("23514"),
            "dueño: {statement}"
        );
    }
    let event_id = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &event(tenant, "x"))
            .await
            .unwrap()
            .id()
    };
    let err = sqlx::query(
        "INSERT INTO issue_events (issue_id, event_id, tenant_id, seq, action, rule, window_secs,
            severity)
         SELECT $1, e.id, i.tenant_id, e.seq, 'update', 'r', 0, 7
         FROM events e, issues i WHERE e.id = $2 AND i.id = $1",
    )
    .bind(issue_id.as_uuid())
    .bind(event_id.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        err.as_database_error().unwrap().code().as_deref(),
        Some("23514")
    );
    let unique: HashSet<i16> = sqlx::query_scalar("SELECT severity FROM issue_events")
        .fetch_all(&app)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(unique, HashSet::from([0]));
}

/// D5 (QA, regresión de L-190): un checkout que no toma nada (vacío o con el tope diario
/// alcanzado) suelta el advisory lock al volver, no cuando el pool reusa la conexión.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn empty_checkout_releases_the_advisory_lock(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let mut cfg = cfg();
    cfg.bulkheads.per_role.insert("dev".into(), 1);
    let scheduler = common::scheduler(app.clone(), cfg);
    let advisory = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let roles = ["dev".to_owned()];
    let worker = WorkerId::new("w");
    assert_eq!(
        scheduler.checkout_capped(&worker, &roles, 5).await.unwrap(),
        Checkout::Empty
    );
    assert_eq!(advisory().await, 0, "lock retenido tras un checkout vacío");
    assert!(matches!(
        scheduler.checkout_capped(&worker, &roles, 0).await.unwrap(),
        Checkout::DailyCapReached { .. }
    ));
    assert_eq!(advisory().await, 0, "lock retenido tras el tope diario");
}
