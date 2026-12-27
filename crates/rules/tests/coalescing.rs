#![forbid(unsafe_code)]
//! Coalescing por ventanas (E2-S2) y relación evento ↔ issue/job (deuda de ADR-0003), con el
//! router, el scheduler y el reloj manual. Todo como el usuario de la aplicación.

mod common;

use std::time::Duration;

use ak_domain::{IssueState, JobState};
use ak_rules::{RouterConsumer, issue_from_outcome};
use ak_scheduler::{JobOutcome, WorkerId};
use ak_store::{PgPool, events, issue_events, issues, jobs};
use common::*;

/// Criterio 1: 10 fallos de CI del mismo PR en 2 minutos con una ventana de 5. Hasta que cierra
/// la ventana no sale nada; al cerrar hay un solo job con el resumen agregado de los 10.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ci_storm_produces_one_job_with_the_aggregated_summary(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");

    let mut created = Vec::new();
    for n in 0..10 {
        let outcome = route(&app, &router, &ci_failure(n)).await;
        assert_eq!(issue_from_outcome(&outcome), Some(issue_id));
        // El scheduler corre entre eventos: crea el job con el primero y suma el resto.
        created.extend(scheduler.schedule_actionable().await.unwrap());
        clock.advance(Duration::from_secs(12));
        assert!(
            scheduler.checkout(&worker).await.unwrap().is_none(),
            "la ventana sigue abierta (evento {n})"
        );
    }
    assert_eq!(created.len(), 1);
    assert_eq!(count(&app, "SELECT count(*) FROM jobs").await, 1);

    // 2 minutos de tormenta; la ventana de 5 cierra a los 300 s del primer evento.
    clock.advance(Duration::from_secs(300 - 120 + 1));
    let lease = scheduler.checkout(&worker).await.unwrap().expect("cerró");
    assert_eq!(lease.job_id, created[0]);
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, lease.job_id)
        .await
        .unwrap();
    assert_eq!(covered.len(), 10);
    let urls: Vec<_> = covered
        .iter()
        .map(|r| r.summary["fields"]["payload.html_url"].clone())
        .collect();
    for n in 0..10 {
        assert!(urls.contains(&serde_json::json!(format!("https://ci/{n}"))));
    }
    let job = jobs::get(&mut conn, lease.job_id).await.unwrap().unwrap();
    assert_eq!(job.coalesce_key.as_deref(), Some("ci:suite:1"));
    assert_eq!(job.covered_events, 10);
    drop(conn);

    complete(&scheduler, &lease).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Done,
        "los 10 eventos los cubrió la misma corrida"
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Criterio 2: un incidente `critical` que llega con una ventana abierta del mismo rol sale de
/// inmediato, sea un issue nuevo o el mismo issue de la ventana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn critical_incident_is_dispatched_without_waiting(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, _clock) = scheduler(&app).await;
    let worker = WorkerId::new("w");

    // Ventana abierta del rol sre (incident, 60 s).
    let warning = route(&app, &router, &alert("f1", "warning")).await;
    let windowed = issue_from_outcome(&warning).unwrap();
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 1);
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());

    // Otro incidente, crítico: issue nuevo que sale ya, sin esperar la ventana del otro.
    let critical = route(&app, &router, &alert("f2", "critical")).await;
    assert_eq!(critical["rule"], "incident-critical");
    let urgent = issue_from_outcome(&critical).unwrap();
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 1);
    let lease = scheduler.checkout(&worker).await.unwrap().expect("urgente");
    assert_eq!(lease.issue_id, urgent);
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());

    // El mismo incidente de la ventana se vuelve crítico: el job en espera sale ya.
    let escalated = route(&app, &router, &alert("f1", "critical")).await;
    assert_eq!(escalated["merged"], true);
    assert_eq!(escalated["attached"], "coalesced");
    assert_eq!(issue_from_outcome(&escalated), Some(windowed));
    let lease = scheduler
        .checkout(&worker)
        .await
        .unwrap()
        .expect("escalado");
    assert_eq!(lease.issue_id, windowed);
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        issue_events::for_job(&mut conn, lease.job_id)
            .await
            .unwrap()
            .len(),
        2
    );
}

/// Criterio 3: con un job ya `leased`, los eventos nuevos del mismo `coalesce_key` se anotan en
/// el issue y se crea un job nuevo que espera a que termine el actual; después corre él.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn events_during_a_lease_wait_in_a_new_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");
    route(&app, &router, &ci_failure(0)).await;
    scheduler.schedule_actionable().await.unwrap();
    clock.advance(Duration::from_secs(301));
    let first = scheduler.checkout(&worker).await.unwrap().unwrap();

    for n in 1..=3 {
        route(&app, &router, &ci_failure(n)).await;
    }
    let waiting = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(waiting.len(), 1, "un job en espera, no tres");
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    let mut conn = app.acquire().await.unwrap();
    let rows = issue_events::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(rows.len(), 4);
    assert!(rows[1..].iter().all(|r| r.job_id == Some(waiting[0])));
    let job = jobs::get(&mut conn, waiting[0]).await.unwrap().unwrap();
    assert_eq!(job.state, JobState::Queued);
    drop(conn);
    // Espera aunque su ventana ya cerró: el issue está arrendado.
    clock.advance(Duration::from_secs(301));
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());

    complete(&scheduler, &first).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Queued
    );
    let second = scheduler.checkout(&worker).await.unwrap().unwrap();
    assert_eq!(second.job_id, waiting[0]);
    complete(&scheduler, &second).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Done
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// Si el lease del job actual vence con un job esperando detrás, el que vuelve a la cola
/// absorbe al que esperaba (a lo sumo un job en cola por issue) con sus eventos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn expired_lease_absorbs_the_waiting_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    route(&app, &router, &ci_failure(0)).await;
    scheduler.schedule_actionable().await.unwrap();
    clock.advance(Duration::from_secs(301));
    let first = scheduler
        .checkout(&WorkerId::new("muerto"))
        .await
        .unwrap()
        .unwrap();
    route(&app, &router, &ci_failure(1)).await;
    let waiting = scheduler.schedule_actionable().await.unwrap()[0];

    clock.advance(Duration::from_secs(3600 + 11));
    let reaped = scheduler.reap_expired().await.unwrap();
    assert_eq!(reaped.requeued, vec![first.job_id]);
    let mut conn = app.acquire().await.unwrap();
    let superseded = jobs::get(&mut conn, waiting).await.unwrap().unwrap();
    assert_eq!(superseded.state, JobState::Cancelled);
    assert_eq!(
        issue_events::for_job(&mut conn, first.job_id)
            .await
            .unwrap()
            .len(),
        2
    );
    drop(conn);
    let retry = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry.job_id, first.job_id);
    complete(&scheduler, &retry).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Done
    );
}

/// Deuda de ADR-0003: un evento asociado fuera de orden (su `seq` es menor que lo ya atendido)
/// no se da por atendido. Con solo los contadores, el `GREATEST` lo perdía y el issue se
/// cerraba sin que ningún job lo viera.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn late_association_is_not_lost(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");

    // El evento 5 entra al log, pero el router lo enruta tarde (reintento, otro router).
    let late = ci_failure(5);
    let late_seq = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &late).await.unwrap().seq()
    };
    route(&app, &router, &ci_failure(6)).await;
    route(&app, &router, &ci_failure(7)).await;
    scheduler.schedule_actionable().await.unwrap();
    clock.advance(Duration::from_secs(301));
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    let handled = {
        let mut conn = app.acquire().await.unwrap();
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .handled_seq
    };
    assert!(late_seq < handled);

    // Llega tarde, con la corrida en curso.
    assert_eq!(catch_up_work(&app, &router).await, 1);
    let waiting = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(waiting.len(), 1, "el evento tardío tiene su job");
    complete(&scheduler, &lease).await;
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Queued,
        "no se cierra con un evento sin atender"
    );
    clock.advance(Duration::from_secs(301));
    let second = scheduler.checkout(&worker).await.unwrap().unwrap();
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, second.job_id)
        .await
        .unwrap();
    assert_eq!(covered.len(), 1);
    assert_eq!(covered[0].seq, late_seq);
    assert_eq!(
        scheduler.metrics().wakes_idle_total.get(),
        0,
        "cubrir un evento tardío no es un wake ocioso"
    );
}

/// Variante: el evento tardío llega con el issue en verificación (sin job en espera). La
/// verificación no lo cierra y el scheduler le crea un job aunque los contadores digan que no
/// hay nada nuevo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn late_association_while_verifying_is_not_lost(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");
    let late = ci_failure(5);
    let late_seq = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &late).await.unwrap().seq()
    };
    route(&app, &router, &ci_failure(6)).await;
    scheduler.schedule_actionable().await.unwrap();
    clock.advance(Duration::from_secs(301));
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    complete(&scheduler, &lease).await;

    assert_eq!(catch_up_work(&app, &router).await, 1);
    let issue = {
        let mut conn = app.acquire().await.unwrap();
        issues::get(&mut conn, issue_id).await.unwrap().unwrap()
    };
    assert_eq!(issue.state, IssueState::Verifying);
    assert_eq!(
        issue.last_event_seq, issue.handled_seq,
        "los contadores no lo ven"
    );
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Queued
    );
    let jobs = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs.len(), 1);
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, jobs[0]).await.unwrap();
    assert_eq!(
        covered.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![late_seq]
    );
}

/// Un issue que agota sus intentos con un job esperando detrás no deja ese job vivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_issue_cancels_the_waiting_job(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");
    route(&app, &router, &ci_failure(0)).await;
    scheduler.schedule_actionable().await.unwrap();
    for attempt in 1..=3 {
        clock.advance(Duration::from_secs(301));
        let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
        route(&app, &router, &ci_failure(attempt)).await;
        scheduler.schedule_actionable().await.unwrap();
        scheduler.finish(&lease, JobOutcome::Failed).await.unwrap();
        let state = scheduler.verification_failed(issue_id).await.unwrap();
        if attempt < 3 {
            assert_eq!(state, IssueState::Queued);
        } else {
            assert_eq!(state, IssueState::Failed);
        }
    }
    assert_eq!(
        count(
            &app,
            "SELECT count(*) FROM jobs WHERE state IN ('queued', 'leased')"
        )
        .await,
        0
    );
}

/// QA (bajo): los eventos que cubría un job cancelado por presupuesto pasan al job siguiente
/// después del `Reset`, así la corrida siguiente los ve.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn events_of_an_aborted_job_move_to_the_next_one(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let worker = WorkerId::new("w");
    route(&app, &router, &ci_failure(0)).await;
    scheduler.schedule_actionable().await.unwrap();
    clock.advance(Duration::from_secs(301));
    let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
    scheduler
        .finish(&lease, JobOutcome::AbortedBudget)
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    // Sin presupuesto en la base que lo alcance, la pausa del driver no se reanuda sola: la
    // levanta un humano con el rol de operador (en los tests, el dueño), nunca la app (ADR-0022).
    assert!(
        !issues::resume_budget_paused(&mut conn, issue_id)
            .await
            .unwrap()
    );
    let mut operator = pool.acquire().await.unwrap();
    issues::reset_breaker(&mut operator, issue_id, &ak_domain::HumanId::new("ana"))
        .await
        .unwrap();
    drop(operator);
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Queued
    );
    drop(conn);
    let next = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(next.len(), 1);
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, next[0]).await.unwrap();
    assert_eq!(covered.len(), 1, "el evento pasó del job abortado al nuevo");
    assert!(
        issue_events::for_job(&mut conn, lease.job_id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Consumos del router de eventos de trabajo en un `catch_up`. Los `agent.state_changed` (E7-S5)
/// que dejan las transiciones también pasan por el router (se ignoran) y no cuentan acá.
async fn catch_up_work(app: &PgPool, router: &RouterConsumer) -> i64 {
    let work = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM event_consumptions c JOIN events e ON e.id = c.event_id
             WHERE c.consumer = 'router' AND e.kind NOT LIKE 'agent.%'",
        )
        .fetch_one(app)
        .await
        .unwrap()
    };
    let before = work().await;
    ak_store::bus::catch_up(app, router, 50).await.unwrap();
    work().await - before
}

/// RH-20 (H23): una ráfaga de comentarios con mención en el mismo issue respeta el intervalo
/// mínimo por issue (el primero despierta ya; los siguientes dentro del intervalo se difieren y
/// se agrupan en un solo wake), sin afectar a otros issues.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn mention_comments_enforce_minimum_interval_per_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer().with_mention_min_interval_secs(60);
    let (scheduler, clock) = scheduler(&app).await;
    let worker = WorkerId::new("w");

    let create_issue = |fp: &str| {
        let app = app.clone();
        let fp = fp.to_owned();
        async move {
            let mut conn = app.acquire().await.unwrap();
            let issue = issues::create_unless_fingerprint_active(
                &mut conn,
                &issues::NewIssue {
                    tenant_id: ak_domain::TenantId::INTERNAL,
                    objective_id: None,
                    title: format!("Issue {fp}"),
                    body: String::new(),
                    priority: 10,
                    risk_class: ak_domain::RiskClass::R1,
                    fingerprint: Some(fp),
                    role: "dev".into(),
                    correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                    created_from_event: None,
                    max_attempts: 3,
                    max_pending_reentries: 3,
                },
            )
            .await
            .unwrap()
            .unwrap();
            issue.id
        }
    };
    let mention = |issue_id: ak_domain::IssueId, n: usize| {
        event(
            ak_domain::EventSource::Slack,
            "comment.human",
            ak_domain::Subject::default(),
            serde_json::json!({
                "issue_id": issue_id,
                "role": "dev",
                "text": format!("<@UBOT> ping {n}"),
                "mention": true,
                "by": "slack-bot",
                "via": {"channel": "slack", "user_id": "U1"},
            }),
        )
    };

    let issue_a = create_issue("mention:a").await;
    let issue_b = create_issue("mention:b").await;

    // 1. Primera mención en A: sale inmediata (sin throttle).
    let out1 = route(&app, &router, &mention(issue_a, 1)).await;
    assert_eq!(out1["rule"], "human-comment-mention");
    assert!(out1.get("mention_throttled").is_none(), "{out1}");
    let jobs1 = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs1.len(), 1);
    let lease_a1 = scheduler
        .checkout(&worker)
        .await
        .unwrap()
        .expect("la primera mención despierta ya");
    assert_eq!(lease_a1.issue_id, issue_a);

    // 2. Ráfaga de menciones #2 y #3 en A dentro del intervalo: se difieren y se coalescen en
    //    un solo job con `not_before`, sin disparar wake inmediato.
    let out2 = route(&app, &router, &mention(issue_a, 2)).await;
    assert_eq!(out2["mention_throttled"], true, "{out2}");
    let jobs2 = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs2.len(), 1);

    let out3 = route(&app, &router, &mention(issue_a, 3)).await;
    assert_eq!(out3["mention_throttled"], true, "{out3}");
    assert_eq!(out3["attached"], "coalesced", "{out3}");
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());

    // Liberamos A del primer wake: vuelve a `queued` con el job diferido esperando su intervalo.
    complete(&scheduler, &lease_a1).await;
    assert_eq!(
        scheduler.verification_passed(issue_a).await.unwrap(),
        IssueState::Queued
    );
    assert!(
        scheduler.checkout(&worker).await.unwrap().is_none(),
        "la ráfaga en A no debe despertar antes del intervalo mínimo"
    );

    // 3. Mención en B mientras A está enfriando: el límite es por issue, B sale ya.
    let out_b = route(&app, &router, &mention(issue_b, 1)).await;
    assert!(out_b.get("mention_throttled").is_none(), "{out_b}");
    let jobs_b = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs_b.len(), 1);
    let lease_b = scheduler
        .checkout(&worker)
        .await
        .unwrap()
        .expect("el intervalo es por issue: B despierta ya");
    assert_eq!(lease_b.issue_id, issue_b);

    // 4. Al vencer el intervalo de 60 s, el job diferido de A despierta una sola vez cubriendo
    //    las dos menciones de la ráfaga (#2 y #3).
    clock.advance(Duration::from_secs(61));
    let lease_a2 = scheduler
        .checkout(&worker)
        .await
        .unwrap()
        .expect("al vencer el intervalo despierta el job agrupado de A");
    assert_eq!(lease_a2.issue_id, issue_a);
    let mut conn = app.acquire().await.unwrap();
    let covered = issue_events::for_job(&mut conn, lease_a2.job_id)
        .await
        .unwrap();
    assert_eq!(covered.len(), 2, "ambas menciones de la ráfaga van juntas");
    drop(conn);

    // 5. Con un intervalo corto (1 s), una mención posterior al vencimiento vuelve a salir ya.
    let short_router = consumer().with_mention_min_interval_secs(1);
    let issue_c = create_issue("mention:c").await;
    let c1 = route(&app, &short_router, &mention(issue_c, 1)).await;
    assert!(c1.get("mention_throttled").is_none(), "{c1}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let c2 = route(&app, &short_router, &mention(issue_c, 2)).await;
    assert!(
        c2.get("mention_throttled").is_none(),
        "pasado el intervalo mínimo vuelve a despertar inmediato: {c2}"
    );
}

/// RH-20 r2 (B1): una mención concurrente o fuera de orden con `received_at` anterior o igual a
/// una mención ya confirmada no saltea el throttle ni borra a `NULL` el `not_before` de un job
/// diferido ya en cola.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn out_of_order_mention_is_throttled_and_preserves_not_before(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer().with_mention_min_interval_secs(60);
    let (scheduler, _clock) = scheduler(&app).await;
    let worker = WorkerId::new("w");

    let issue_id = {
        let mut conn = app.acquire().await.unwrap();
        issues::create_unless_fingerprint_active(
            &mut conn,
            &issues::NewIssue {
                tenant_id: ak_domain::TenantId::INTERNAL,
                objective_id: None,
                title: "Issue ráfaga concurrente".into(),
                body: String::new(),
                priority: 10,
                risk_class: ak_domain::RiskClass::R1,
                fingerprint: Some("mention:out-of-order".into()),
                role: "dev".into(),
                correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                created_from_event: None,
                max_attempts: 3,
                max_pending_reentries: 3,
            },
        )
        .await
        .unwrap()
        .unwrap()
        .id
    };
    let make_mention = |n: usize| {
        event(
            ak_domain::EventSource::Slack,
            "comment.human",
            ak_domain::Subject::default(),
            serde_json::json!({
                "issue_id": issue_id,
                "role": "dev",
                "text": format!("<@UBOT> concurrent {n}"),
                "mention": true,
                "by": "slack-bot",
                "via": {"channel": "slack", "user_id": "U1"},
            }),
        )
    };

    // 0. Mención m3 entra primero al log (su `received_at` queda ANTERIOR al de m1), pero el
    //    router la procesará después de m1 y m2 (simula ráfaga concurrente o entrega fuera de orden).
    let m3 = make_mention(3);
    {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &m3).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(25)).await;

    // 1. Primera mención en enrutarse (m1): se confirma y toma el lease inmediato.
    let m1 = make_mention(1);
    let out1 = route(&app, &router, &m1).await;
    assert!(out1.get("mention_throttled").is_none(), "{out1}");
    scheduler.schedule_actionable().await.unwrap();
    let _lease = scheduler
        .checkout(&worker)
        .await
        .unwrap()
        .expect("m1 despierta ya");

    let (m3_received_at, m1_received_at): (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT (SELECT received_at FROM events WHERE id = $1),
                    (SELECT received_at FROM events WHERE id = $2)",
    )
    .bind(m3.id.as_uuid())
    .bind(m1.id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        m3_received_at < m1_received_at,
        "precondición: m3 ({m3_received_at}) debe tener received_at anterior a m1 ({m1_received_at})"
    );

    // 2. Segunda mención normal dentro del intervalo: crea el job diferido en cola con not_before.
    let m2 = make_mention(2);
    let out2 = route(&app, &router, &m2).await;
    assert_eq!(out2["mention_throttled"], true, "{out2}");
    let jobs2 = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs2.len(), 1);
    let deferred_job_id = jobs2[0];
    let not_before_before: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT not_before FROM jobs WHERE id = $1")
            .bind(deferred_job_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let not_before_before = not_before_before.expect("el job diferido tiene not_before");

    // 3. Ahora el router procesa m3 (con `received_at < m1.received_at`): debe throttlearse y no
    //    borrar ni achicar `not_before`.
    assert_eq!(catch_up_work(&app, &router).await, 1);
    let out3: serde_json::Value = sqlx::query_scalar(
        "SELECT outcome FROM event_consumptions WHERE consumer = 'router' AND event_id = $1",
    )
    .bind(m3.id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(out3["mention_throttled"], true, "{out3}");
    assert_eq!(out3["attached"], "coalesced", "{out3}");

    let not_before_after: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT not_before FROM jobs WHERE id = $1")
            .bind(deferred_job_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let not_before_after = not_before_after.expect("m3 no debe borrar not_before a NULL");
    assert!(
        not_before_after >= not_before_before - chrono::Duration::seconds(1),
        "m3 no debe achicar la ventana: before={not_before_before}, after={not_before_after}"
    );
}
