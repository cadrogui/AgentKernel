#![forbid(unsafe_code)]
//! Router por contenido contra la base (E2-S1): decisiones aplicadas, `rules.unmatched`, eco
//! del propio actor e idempotencia. Todo como el usuario de la aplicación.

mod common;

use std::time::Duration;

use ak_domain::{EventSource, IssueState, Subject};
use ak_rules::issue_from_outcome;
use ak_scheduler::{JobOutcome, WorkerId};
use ak_store::bus::{self, Delivery};
use ak_store::issue_events::{self, Action};
use ak_store::{PgPool, events, issues};
use common::*;

/// Criterio 1: `check_suite.completed` fallido sobre el PR de un agente → `update_issue` sobre
/// el issue del PR, con el resumen de los checks fallidos. El issue queda accionable y el job
/// respeta la ventana de CI del rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_check_suite_updates_the_pr_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let issue_id = pr_issue(&app).await;
    let mut conn = app.acquire().await.unwrap();
    assert!(!issues::is_actionable(&mut conn, issue_id).await.unwrap());

    let outcome = route(&app, &router, &ci_failure(1)).await;
    assert_eq!(outcome["decision"], "update_issue");
    assert_eq!(outcome["rule"], "check-run-failed");
    assert_eq!(issue_from_outcome(&outcome), Some(issue_id));

    let rows = issue_events::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, Action::Update);
    assert_eq!(rows[0].window_secs, 300);
    assert_eq!(rows[0].coalesce_key.as_deref(), Some("ci:suite:1"));
    assert_eq!(
        rows[0].summary["fields"]["payload.html_url"],
        "https://ci/1"
    );
    assert!(issues::is_actionable(&mut conn, issue_id).await.unwrap());
    let issue = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(issue.last_event_seq, rows[0].seq);

    let (scheduler, _clock) = scheduler(&app).await;
    let jobs = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs.len(), 1);
    let (not_before_secs,): (f64,) = sqlx::query_as(
        "SELECT extract(epoch FROM j.not_before - e.received_at)::float8
         FROM jobs j, issue_events ie JOIN events e ON e.id = ie.event_id
         WHERE j.id = $1 AND ie.job_id = j.id",
    )
    .bind(jobs[0].as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!((not_before_secs - 300.0).abs() < 0.001, "{not_before_secs}");
}

/// Criterio 2: un evento sin regla registra `rules.unmatched` y no crea trabajo. El propio
/// `rules.unmatched` se ignora (no genera otro).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn event_without_rule_is_recorded_as_unmatched(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let e = event(
        EventSource::Hook,
        "inventado.algo",
        Subject::default(),
        serde_json::json!({"x": 1}),
    );
    let outcome = route(&app, &router, &e).await;
    assert_eq!(outcome["decision"], "unmatched");

    let mut conn = app.acquire().await.unwrap();
    let logged: Vec<_> = events::read_after(&mut conn, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|s| s.event.kind.as_str() == "rules.unmatched")
        .collect();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].event.payload["event_id"], e.id.to_string());
    assert_eq!(logged[0].event.payload["reason"], "no_rule");
    assert_eq!(logged[0].event.correlation_id, e.correlation_id);
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 0);
    assert_eq!(count(&app, "SELECT count(*) FROM jobs").await, 0);

    // El router consume también su propio evento: lo ignora, sin bucle.
    let report = bus::catch_up(&app, &router, 100).await.unwrap();
    assert_eq!(report.processed, 1);
    let own = bus::outcome(&mut conn, "router", logged[0].event.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(own["decision"], "ignore");
    assert_eq!(
        count(
            &app,
            "SELECT count(*) FROM events WHERE kind = 'rules.unmatched'"
        )
        .await,
        1
    );
    let (scheduler, _clock) = scheduler(&app).await;
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
}

/// Un `update_issue` sin issue destino tampoco crea trabajo: queda como `rules.unmatched`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn update_without_target_issue_is_unmatched(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let outcome = route(&app, &consumer(), &ci_failure(1)).await;
    assert_eq!(outcome["decision"], "update_issue");
    assert_eq!(outcome["reason"], "no_target_issue");
    let reason: String =
        sqlx::query_scalar("SELECT payload->>'reason' FROM events WHERE kind = 'rules.unmatched'")
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(reason, "no_target_issue");
    assert_eq!(count(&app, "SELECT count(*) FROM issue_events").await, 0);
}

/// Criterio 4 (deuda de ADR-0003): el eco del propio agente durante una corrida no se asocia
/// al issue ni crea trabajo: queda como anotación y la verificación cierra el issue sin
/// `PendingEvents`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn own_actor_echo_during_a_run_does_not_reenter(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    route(&app, &router, &ci_failure(1)).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 1);
    clock.advance(Duration::from_secs(301));
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("la ventana cerró");
    scheduler.start_run(&lease).await.unwrap();
    let before = {
        let mut conn = app.acquire().await.unwrap();
        issues::get(&mut conn, issue_id).await.unwrap().unwrap()
    };

    // El agente comenta en su PR y vuelve el webhook.
    let outcome = route(&app, &router, &own_comment()).await;
    assert_eq!(outcome["decision"], "annotate");
    assert_eq!(outcome["own_actor"], true);
    assert_eq!(issue_from_outcome(&outcome), Some(issue_id));
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());

    let mut conn = app.acquire().await.unwrap();
    let after = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(after.last_event_seq, before.last_event_seq);
    let rows = issue_events::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!((rows[1].action, rows[1].job_id), (Action::Annotate, None));
    drop(conn);

    scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(
        scheduler.verification_passed(issue_id).await.unwrap(),
        IssueState::Done
    );
    assert_eq!(scheduler.metrics().pending_events_reentries_total.get(), 0);
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// El mismo evento entregado dos veces (aviso repetido, dos routers) crea un solo issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn redelivered_request_creates_one_issue(pool: PgPool) {
    let app = app_pool(&pool, 8).await;
    let router = consumer();
    let e = event(
        EventSource::Internal,
        "issue.requested",
        Subject::default(),
        serde_json::json!({"role": "dev", "title": "T", "body": "B", "priority": 2,
            "max_attempts": 4, "requested_by": "akctl"}),
    );
    let appended = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &e).await.unwrap()
    };
    let tasks: Vec<_> = (0..6)
        .map(|_| {
            let app = app.clone();
            let router = router.clone();
            tokio::spawn(async move { bus::deliver(&app, &router, appended.id()).await.unwrap() })
        })
        .collect();
    let mut processed = 0;
    for t in tasks {
        match t.await.unwrap() {
            Delivery::Processed(_) => processed += 1,
            Delivery::AlreadyProcessed => {}
            Delivery::Unknown => panic!("evento desconocido"),
        }
    }
    assert_eq!(processed, 1);
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 1);
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::find_active_by_fingerprint(&mut conn, e.tenant_id, "x")
        .await
        .unwrap();
    assert!(issue.is_none());
    let (title, priority, max_attempts): (String, i32, i32) =
        sqlx::query_as("SELECT title, priority, max_attempts FROM issues")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!((title.as_str(), priority, max_attempts), ("T", 2, 4));
}

/// `create_issue` con huella: si ya hay un issue activo con ella, el evento se le suma.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn create_issue_with_active_fingerprint_merges(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let first = route(&app, &router, &alert("f1", "warning")).await;
    let second = route(&app, &router, &alert("f1", "warning")).await;
    assert_eq!(first["merged"], false);
    assert_eq!(second["merged"], true);
    assert_eq!(issue_from_outcome(&first), issue_from_outcome(&second));
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 1);
    let mut conn = app.acquire().await.unwrap();
    let rows = issue_events::for_issue(&mut conn, issue_from_outcome(&first).unwrap())
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|r| r.action).collect::<Vec<_>>(),
        vec![Action::Create, Action::Update]
    );
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

/// Permisos sobre `issue_events` (L-045, L-067): conectada como la aplicación, no fabrica
/// asociaciones incoherentes, no reescribe una asociación, no reasigna el job que la cubrió y
/// no borra.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_tamper_with_issue_events(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let router = consumer();
    let (scheduler, _clock) = scheduler(&app).await;
    let issue_id = pr_issue(&app).await;
    let other_issue = issue_with_fingerprint(&app, "github:pr:acme/api#13").await;
    route(&app, &router, &ci_failure(1)).await;
    let job = scheduler.schedule_actionable().await.unwrap()[0];
    let mut conn = app.acquire().await.unwrap();
    let row = &issue_events::for_issue(&mut conn, issue_id).await.unwrap()[0];
    assert_eq!(row.job_id, Some(job));
    let other_job: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
         SELECT tenant_id, id, role, 3 FROM issues WHERE id = $1 RETURNING id",
    )
    .bind(other_issue.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();

    let ids = [
        ("{event}", row.event_id.as_uuid()),
        ("{issue}", issue_id.as_uuid()),
        ("{other_issue}", other_issue.as_uuid()),
        ("{other_job}", other_job),
    ];
    let insert = "INSERT INTO issue_events
        (issue_id, event_id, tenant_id, seq, action, rule, window_secs, job_id)";
    let cases = [
        // seq que no es el del evento
        (
            format!(
                "{insert} SELECT '{{other_issue}}', e.id, e.tenant_id, e.seq + 100, 'update',
                'r', 0, NULL FROM events e WHERE e.id = '{{event}}'"
            ),
            "23514",
        ),
        // anotación con job
        (
            format!(
                "{insert} SELECT '{{other_issue}}', e.id, e.tenant_id, e.seq, 'annotate', 'r', 0,
                '{{other_job}}' FROM events e WHERE e.id = '{{event}}'"
            ),
            "23514",
        ),
        // job de otro issue
        (
            format!(
                "{insert} SELECT '{{issue}}', e.id, e.tenant_id, e.seq, 'update', 'r', 0,
                '{{other_job}}' FROM events e WHERE e.id = '{{event}}'
                ON CONFLICT DO NOTHING"
            ),
            "23514",
        ),
        // ventana fuera de rango
        (
            format!(
                "{insert} SELECT '{{other_issue}}', e.id, e.tenant_id, e.seq, 'update', 'r',
                90000, NULL FROM events e WHERE e.id = '{{event}}'"
            ),
            "23514",
        ),
        // reescribir una asociación por ON CONFLICT
        (
            format!(
                "{insert} SELECT '{{issue}}', e.id, e.tenant_id, e.seq, 'update', 'r', 0, NULL
                FROM events e WHERE e.id = '{{event}}'
                ON CONFLICT (issue_id, event_id) DO UPDATE SET summary = '{{}}'"
            ),
            "42501",
        ),
        (
            "UPDATE issue_events SET summary = '{}' WHERE issue_id = '{issue}'".to_owned(),
            "42501",
        ),
        (
            "UPDATE issue_events SET action = 'annotate' WHERE issue_id = '{issue}'".to_owned(),
            "42501",
        ),
        // el job que lo cubrió sigue activo: no se borra ni se pasa a otro
        (
            "UPDATE issue_events SET job_id = NULL WHERE issue_id = '{issue}'".to_owned(),
            "23514",
        ),
        (
            "UPDATE issue_events SET job_id = '{other_job}' WHERE issue_id = '{issue}'".to_owned(),
            "23514",
        ),
        (
            "DELETE FROM issue_events WHERE issue_id = '{issue}'".to_owned(),
            "42501",
        ),
    ];
    for (template, code) in cases {
        let mut statement = template.clone();
        for (name, id) in ids {
            statement = statement.replace(name, &id.to_string());
        }
        let err = sqlx::query(&statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{statement}: {err}");
    }
    let err = sqlx::query("TRUNCATE issue_events")
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    let after = issue_events::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].job_id, Some(job));
}

/// QA (alto): 20 alertas con la misma huella nueva, enrutadas en paralelo, crean un solo issue
/// activo; las otras 19 se le suman. La barrera es el índice único
/// `issues_one_active_per_fingerprint` (mutación: sin él, nacen varios issues).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_alerts_with_the_same_fingerprint_create_one_issue(pool: PgPool) {
    const ALERTS: usize = 20;
    let app = app_pool(&pool, 25).await;
    let router = consumer();
    let mut ids = Vec::new();
    {
        let mut conn = app.acquire().await.unwrap();
        for _ in 0..ALERTS {
            ids.push(
                events::append(&mut conn, &alert("nueva", "warning"))
                    .await
                    .unwrap()
                    .id(),
            );
        }
    }
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(ALERTS));
    let tasks: Vec<_> = ids
        .into_iter()
        .map(|id| {
            let app = app.clone();
            let router = router.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                bus::deliver(&app, &router, id).await.unwrap()
            })
        })
        .collect();
    let mut merged = 0;
    for t in tasks {
        let Delivery::Processed(outcome) = t.await.unwrap() else {
            panic!("cada alerta se procesa una vez");
        };
        merged += usize::from(outcome["merged"] == true);
    }
    assert_eq!(merged, ALERTS - 1);
    assert_eq!(
        count(
            &app,
            "SELECT count(*) FROM issues WHERE fingerprint = 'alert:nueva'"
        )
        .await,
        1
    );
    assert_eq!(
        count(&app, "SELECT count(*) FROM issue_events").await,
        i64::try_from(ALERTS).unwrap()
    );
}

/// QA (medio-alto), con la base: una alerta con `payload.actor = "self"` y otra con
/// `subject.self_actor = true` desde alertmanager crean su issue igual (la fuente no verifica al
/// emisor). Un comentario de GitHub marcado por ingress se anota.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forged_own_actor_marks_do_not_silence_alerts(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let mut by_payload = alert("f-payload", "critical");
    by_payload.payload["actor"] = serde_json::json!("self");
    let mut by_subject = alert("f-subject", "critical");
    by_subject.subject.self_actor = true;
    for e in [by_payload, by_subject] {
        let outcome = route(&app, &router, &e).await;
        assert_eq!(outcome["decision"], "create_issue", "{outcome}");
        assert_eq!(outcome["rule"], "incident-critical");
    }
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 2);

    pr_issue(&app).await;
    let outcome = route(&app, &router, &own_comment()).await;
    assert_eq!(outcome["decision"], "annotate");
    assert_eq!(outcome["own_actor"], true);
}

/// QA (medio): ni un INSERT ni un UPDATE atan un evento a un job terminado (lo silenciarían).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issue_events_cannot_point_to_a_finished_job(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let router = consumer();
    let issue_id = pr_issue(&app).await;
    let mut conn = app.acquire().await.unwrap();
    let finished: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts, state)
         SELECT tenant_id, id, role, 3, 'completed' FROM issues WHERE id = $1 RETURNING id",
    )
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    route(&app, &router, &ci_failure(1)).await;
    let mut conn = app.acquire().await.unwrap();
    let row = issue_events::for_issue(&mut conn, issue_id).await.unwrap()[0].clone();
    assert_eq!(row.job_id, None);

    let err = sqlx::query("UPDATE issue_events SET job_id = $1 WHERE event_id = $2")
        .bind(finished)
        .bind(row.event_id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let late = ci_failure(2);
    events::append(&mut conn, &late).await.unwrap();
    let err = sqlx::query(
        "INSERT INTO issue_events (issue_id, event_id, tenant_id, seq, action, rule, window_secs, job_id)
         SELECT $1, e.id, e.tenant_id, e.seq, 'update', 'r', 0, $2 FROM events e WHERE e.id = $3",
    )
    .bind(issue_id.as_uuid())
    .bind(finished)
    .bind(late.id.as_uuid())
    .execute(&mut *conn)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    assert!(issues::is_actionable(&mut conn, issue_id).await.unwrap());
}

/// Deja un issue `open` en `verifying` con una corrida terminada (`workspace_repo`) y un lease
/// de verificación vivo para `"w-1"`.
async fn enter_verifying(
    owner: &PgPool,
    issue_id: ak_domain::IssueId,
    workspace_repo: &str,
) -> ak_domain::RunId {
    let mut tx = owner.begin().await.unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue_id.as_uuid())
            .bind(state)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let job_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed'::job_state, 3) RETURNING id",
    )
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let run_id: uuid::Uuid = sqlx::query_scalar(
        "INSERT INTO runs (
             tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, started_at
         )
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased'::issue_state, now() - interval '10 seconds')
         RETURNING id",
    )
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .bind(job_id)
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("UPDATE runs SET workspace_repo = $2 WHERE id = $1")
        .bind(run_id)
        .bind(workspace_repo)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE runs SET state = 'running'::run_state WHERE id = $1")
        .bind(run_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE runs
         SET state = 'finished'::run_state,
             outcome = 'completed',
             ended_at = now()
         WHERE id = $1",
    )
    .bind(run_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, tenant_id, worker_id, lease_until)
         VALUES ($1, $2, $3, 'w-1', now() + interval '5 minutes')",
    )
    .bind(run_id)
    .bind(issue_id.as_uuid())
    .bind(ak_domain::TenantId::INTERNAL.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    ak_domain::RunId::from_uuid(run_id)
}

/// Consumidor con una regla `create_issue` que usa la huella de PR (`github:pr:{subject.repo}#{subject.pr}`)
/// para probar fusión tras cierre y carreras `create_issue` vs `link_issue_fingerprint`.
fn pr_create_consumer() -> ak_rules::RouterConsumer {
    let toml = r#"
[[rule]]
name = "pr-opened-create"
kind = "pr.opened"
source = "github"
action = "create_issue"
role = "dev"
priority = 50
risk = "R1"
class = "review"
title = "PR #{subject.pr} en {subject.repo}"
fingerprint = "github:pr:{subject.repo}#{subject.pr}"
"#;
    let router = ak_rules::Router::from_toml(toml).unwrap();
    ak_rules::RouterConsumer::new(std::sync::Arc::new(router))
}

/// T-17a: eventos por huella original y por huella adicional se enrutan al mismo issue con el
/// mismo efecto (`issue_events`, severidad, mención humana, anotación y wake).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn routes_by_original_and_additional_fingerprint_to_same_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = consumer();
    let (scheduler, _clock) = scheduler(&app).await;

    let issue_id = issue_with_fingerprint(&app, "alert:orig-1").await;
    let run_id = enter_verifying(&pool, issue_id, "acme/api").await;
    {
        let mut conn = app.acquire().await.unwrap();
        let linked = issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#12",
            "publish_pr",
        )
        .await
        .unwrap();
        assert!(linked.changed);
    }

    // Volvemos el issue a `queued` (tras consumir el lease) para comprobar que también despierta un job.
    {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE issues SET state = 'queued'::issue_state, requeue_reason = NULL WHERE id = $1",
        )
        .bind(issue_id.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // El evento de auditoría `issue.fingerprint_linked` se ignora por regla propia.
    let audit_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM events WHERE kind = 'issue.fingerprint_linked'")
            .fetch_one(&app)
            .await
            .unwrap();
    let Delivery::Processed(audit_outcome) =
        bus::deliver(&app, &router, ak_domain::EventId::from_uuid(audit_id))
            .await
            .unwrap()
    else {
        panic!("se esperaba procesar issue.fingerprint_linked");
    };
    assert_eq!(audit_outcome["decision"], "ignore");
    assert_eq!(audit_outcome["rule"], "issue-fingerprint-linked");

    // Revisión de PR por huella adicional → update_issue con mención humana.
    let review = route(
        &app,
        &router,
        &event(
            EventSource::Github,
            "pr_review.submitted",
            pr_subject(),
            serde_json::json!({
                "author": "ana",
                "author_trusted": true,
                "body_empty": false,
                "state": "changes_requested",
                "body": "revisar"
            }),
        ),
    )
    .await;
    assert_eq!(review["decision"], "update_issue");
    assert_eq!(issue_from_outcome(&review), Some(issue_id));

    // Alerta crítica por huella original → se suma al mismo issue con severidad crítica.
    let critical = route(&app, &router, &alert("orig-1", "critical")).await;
    assert_eq!(critical["decision"], "create_issue");
    assert_eq!(critical["merged"], true);
    assert_eq!(issue_from_outcome(&critical), Some(issue_id));

    // Eco del propio agente sobre el PR (huella adicional) → annotate sobre el mismo issue.
    let echo = route(&app, &router, &own_comment()).await;
    assert_eq!(echo["decision"], "annotate");
    assert_eq!(issue_from_outcome(&echo), Some(issue_id));

    let mut conn = app.acquire().await.unwrap();
    let rows = issue_events::for_issue(&mut conn, issue_id).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].action, Action::Update);
    assert!(rows[0].human_mention);
    assert_eq!(rows[1].action, Action::Update);
    assert_eq!(rows[1].severity, issue_events::Severity::Critical);
    assert_eq!(rows[2].action, Action::Annotate);
    assert!(issues::is_actionable(&mut conn, issue_id).await.unwrap());
    drop(conn);

    // El issue despierta un job.
    let jobs = scheduler.schedule_actionable().await.unwrap();
    assert_eq!(jobs.len(), 1);
}

/// T-17a: cuando el issue dueño de una huella adicional se cierra (`done`), un evento posterior
/// con esa huella crea un issue nuevo en lugar de reabrir o asociarse al cerrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn event_with_closed_issue_additional_fingerprint_creates_new_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let router = pr_create_consumer();

    let closed_id = issue_with_fingerprint(&app, "orig:cerrado").await;
    let run_id = enter_verifying(&pool, closed_id, "acme/api").await;
    {
        let mut conn = app.acquire().await.unwrap();
        issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#12",
            "publish_pr",
        )
        .await
        .unwrap();
    }

    // Cerramos el issue en `done`.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'done'::issue_state WHERE id = $1")
        .bind(closed_id.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let outcome = route(
        &app,
        &router,
        &event(
            EventSource::Github,
            "pr.opened",
            pr_subject(),
            serde_json::json!({}),
        ),
    )
    .await;
    assert_eq!(outcome["decision"], "create_issue");
    assert_eq!(outcome["merged"], false);
    let new_id = issue_from_outcome(&outcome).unwrap();
    assert_ne!(new_id, closed_id);
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 2);
}

/// T-17a: si el router intenta crear un issue con huella `github:pr:acme/api#12` mientras otra
/// transacción vincula esa misma huella a un issue existente, el router pierde la carrera
/// limpiamente (savepoint sobre 23505) y fusiona el evento en el issue ganador.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn router_merges_when_losing_race_against_link_fingerprint(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let router = pr_create_consumer();

    let existing_id = issue_with_fingerprint(&app, "orig:ganador").await;
    let run_id = enter_verifying(&pool, existing_id, "acme/api").await;
    let incoming = event(
        EventSource::Github,
        "pr.opened",
        pr_subject(),
        serde_json::json!({}),
    );
    let event_id = {
        let mut conn = app.acquire().await.unwrap();
        events::append(&mut conn, &incoming).await.unwrap().id()
    };

    // Tx1 vincula `github:pr:acme/api#12` sin commitear todavía.
    let mut tx1 = app.begin().await.unwrap();
    issues::link_fingerprint(
        &mut tx1,
        run_id,
        "w-1",
        "github:pr:acme/api#12",
        "publish_pr",
    )
    .await
    .unwrap();

    // El router corre en paralelo en otra conexión: no ve todavía la huella, intenta insertar en
    // `issues`, bloquea en `issue_active_fingerprints_pkey` esperando a Tx1.
    let app_clone = app.clone();
    let router_clone = router.clone();
    let handle = tokio::spawn(async move {
        bus::deliver(&app_clone, &router_clone, event_id)
            .await
            .unwrap()
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database()
               AND usename = 'agentkernel_app'
               AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting >= 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "el router nunca bloqueó esperando el candado de issue_active_fingerprints"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    tx1.commit().await.unwrap();

    let Delivery::Processed(outcome) = handle.await.unwrap() else {
        panic!("el router debe procesar el evento sin fallar");
    };
    assert_eq!(outcome["decision"], "create_issue");
    assert_eq!(outcome["merged"], true);
    assert_eq!(issue_from_outcome(&outcome), Some(existing_id));
    assert_eq!(count(&app, "SELECT count(*) FROM issues").await, 1);
}

/// T-17a (H1): la forma de huella de PR/MR que produce la tabla de ruteo (`policies/routing.toml`
/// y `crates/rules/fixtures/routing.toml`) coincide exactamente con la que acepta
/// `link_issue_fingerprint`. Si alguien cambia una de las dos, este test falla.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn routing_table_pr_fingerprint_format_matches_link_issue_fingerprint(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let issue_id = issue_with_fingerprint(&app, "orig:paridad").await;
    let run_id = enter_verifying(&pool, issue_id, "acme/api").await;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let tables = [
        root.join("policies/routing.toml"),
        root.join("crates/rules/fixtures/routing.toml"),
    ];

    // Eventos reales de PR (GitHub) y MR (GitLab) cuyas reglas producen la huella de PR/MR.
    let probes = [
        event(
            EventSource::Github,
            "check_suite.completed",
            pr_subject(),
            serde_json::json!({
                "failed": true,
                "conclusion": "failure",
                "head_sha": "abc",
                "head_branch": "feat",
                "checks_url": "https://example.invalid",
                "check_suite_id": 1
            }),
        ),
        event(
            EventSource::Gitlab,
            "check_suite.completed",
            pr_subject(),
            serde_json::json!({
                "failed": true,
                "conclusion": "failure",
                "head_sha": "abc",
                "head_branch": "feat",
                "checks_url": "https://example.invalid",
                "check_suite_id": 2,
                "failed_jobs": []
            }),
        ),
    ];

    let mut conn = app.acquire().await.unwrap();
    let mut linked_fps = std::collections::BTreeSet::new();
    for table_path in &tables {
        let router = ak_rules::Router::load(table_path).unwrap();
        for ev in &probes {
            let decision = router.route(ev, 1);
            let fp = match decision {
                ak_rules::Decision::UpdateIssue {
                    target: ak_rules::UpdateTarget::Fingerprint(fp),
                    ..
                } => fp,
                other => panic!(
                    "en {} se esperaba UpdateIssue con Fingerprint para {:?}/{}, llegó {other:?}",
                    table_path.display(),
                    ev.source,
                    ev.kind.as_str()
                ),
            };
            let out = issues::link_fingerprint(&mut conn, run_id, "w-1", &fp, "publish_pr")
                .await
                .unwrap_or_else(|e| {
                    panic!(
                        "link_issue_fingerprint rechazó la huella {fp:?} producida por {}: {e}",
                        table_path.display()
                    )
                });
            if linked_fps.insert(fp.clone()) {
                assert!(out.changed, "primera vinculación de {fp} debe cambiar");
            }
        }
    }
    assert_eq!(linked_fps.len(), 2);
    assert!(linked_fps.contains("github:pr:acme/api#12"));
    assert!(linked_fps.contains("gitlab:pr:acme/api#12"));
}
