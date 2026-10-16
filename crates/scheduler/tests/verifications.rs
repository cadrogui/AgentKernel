#![forbid(unsafe_code)]
//! E8-S1 (ADR-0042): el veredicto de los verificadores se registra en `verifications` en la
//! misma transacción que la transición del issue; la tabla es append-only con guardas de las
//! dos caras (L-067). Todo como la aplicación salvo donde se prueba al dueño.

mod common;

use std::time::Duration;

use ak_domain::{CorrelationId, IssueState, TenantId};
use ak_scheduler::{JobOutcome, Lease, Scheduler, WorkerId};
use ak_store::{PgPool, events, issues, policies, verifications};
use common::{app_pool, config, event, issue_from_event, tenant};
use serde_json::json;

fn scheduler(app: &PgPool) -> Scheduler {
    common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    )
}

/// Issue en `verifying` con su corrida terminada.
async fn verifying(s: &Scheduler, app: &PgPool, tenant: TenantId) -> Lease {
    issue_from_event(app, tenant).await;
    s.schedule_actionable().await.unwrap();
    let lease = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&lease).await.unwrap();
    s.finish(&lease, JobOutcome::Completed).await.unwrap();
    lease
}

fn verdict(passed: bool) -> serde_json::Value {
    json!({ "passed": passed, "checks": [{
        "name": "ci", "kind": "github_checks", "passed": passed,
        "reason": if passed { None } else { Some("ci_failed") },
        "evidence": { "failed": ["test (failure)"] },
    }]})
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
        .unwrap_or_default()
}

async fn count_kind(app: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
        .bind(kind)
        .fetch_one(app)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn red_ci_requeues_and_green_closes_with_issue_done(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();

    let lease = verifying(&s, &app, t).await;
    let state = s
        .record_verification(lease.run_id, lease.issue_id, false, &verdict(false))
        .await
        .unwrap();
    assert_eq!(state, IssueState::Queued);
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(issue.attempts, 1);
    let last = verifications::last_for_issue(&mut conn, lease.issue_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!last.passed);
    assert_eq!(
        last.verdict["checks"][0]["evidence"]["failed"][0],
        "test (failure)"
    );
    drop(conn);
    assert_eq!(count_kind(&app, "issue.done").await, 0);

    // Wake siguiente: corre otra vez y ahora todo en verde.
    s.schedule_actionable().await.unwrap();
    let again = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&again).await.unwrap();
    s.finish(&again, JobOutcome::Completed).await.unwrap();
    let state = s
        .record_verification(again.run_id, again.issue_id, true, &verdict(true))
        .await
        .unwrap();
    assert_eq!(state, IssueState::Done);
    assert_eq!(count_kind(&app, "issue.done").await, 1);
    let payload: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'issue.done'")
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(payload["issue_id"], json!(again.issue_id));

    // Una sola fila por corrida y nunca para un issue fuera de `verifying`.
    let mut conn = app.acquire().await.unwrap();
    let err = verifications::insert(
        &mut conn,
        again.run_id,
        again.issue_id,
        true,
        &verdict(true),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("verifications"), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verifications_are_append_only_and_cannot_be_fabricated(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let a = verifying(&s, &app, t).await;

    let insert = |run: uuid::Uuid, issue: uuid::Uuid, passed: bool, v: serde_json::Value| {
        let app = app.clone();
        async move {
            sqlx::query(
                "INSERT INTO verifications (tenant_id, run_id, issue_id, passed, verdict, created_at)
                 VALUES ($1, $2, $3, $4, $5, '2000-01-01')",
            )
            .bind(uuid::Uuid::nil())
            .bind(run)
            .bind(issue)
            .bind(passed)
            .bind(v)
            .execute(&app)
            .await
        }
    };
    // `passed` que contradice el JSON, JSON sin checks, corrida inexistente: rechazados.
    let run = a.run_id.as_uuid();
    let issue = a.issue_id.as_uuid();
    for (passed, v) in [
        (true, verdict(false)),
        (true, json!({ "passed": true })),
        (true, json!({ "checks": [] })),
    ] {
        let err = insert(run, issue, passed, v).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{err}");
    }
    let err = insert(uuid::Uuid::nil(), issue, true, verdict(true))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // Corrida abierta (otro issue, todavía `leased`): rechazada.
    issue_from_event(&app, t).await;
    s.schedule_actionable().await.unwrap();
    let open = s.checkout(&WorkerId::new("w")).await.unwrap().unwrap();
    s.start_run(&open).await.unwrap();
    let err = insert(
        open.run_id.as_uuid(),
        open.issue_id.as_uuid(),
        true,
        verdict(true),
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");
    // Corrida de un issue con otro issue: rechazada.
    let err = insert(run, open.issue_id.as_uuid(), true, verdict(true))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "{err}");

    // La fila buena: tenant y fecha los pone la base.
    insert(run, issue, false, verdict(false)).await.unwrap();
    let (tenant_id, fresh): (uuid::Uuid, bool) = sqlx::query_as(
        "SELECT tenant_id, created_at > now() - interval '1 minute' FROM verifications",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(tenant_id, t.as_uuid());
    assert!(fresh);
    // Segunda fila de la misma corrida: UNIQUE (también con ON CONFLICT DO UPDATE).
    let err = insert(run, issue, false, verdict(false)).await.unwrap_err();
    assert_eq!(sqlstate(&err), "23505", "{err}");
    let err = sqlx::query(
        "INSERT INTO verifications (run_id, issue_id, passed, verdict) VALUES ($1, $2, true, $3)
         ON CONFLICT (run_id) DO UPDATE SET passed = true, verdict = EXCLUDED.verdict",
    )
    .bind(run)
    .bind(issue)
    .bind(verdict(true))
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), "42501", "{err}");

    // La app no reescribe; el dueño tampoco (trigger).
    for statement in [
        "UPDATE verifications SET passed = true",
        "DELETE FROM verifications",
        "TRUNCATE verifications",
        "ALTER TABLE verifications DISABLE TRIGGER verifications_guard",
    ] {
        let err = sqlx::query(statement).execute(&app).await.unwrap_err();
        assert_eq!(sqlstate(&err), "42501", "{statement}: {err}");
    }
    for statement in [
        "UPDATE verifications SET passed = true, verdict = jsonb_set(verdict, '{passed}', 'true')",
        "DELETE FROM verifications",
        "TRUNCATE verifications",
    ] {
        let err = sqlx::query(statement).execute(&pool).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23001", "{statement}: {err}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn head_sha_comes_from_github_events_and_obligations_from_allow_decisions(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let mut conn = app.acquire().await.unwrap();
    let mut origin = event(t, "pr.opened");
    origin.payload = json!({ "head_sha": "a".repeat(40) });
    let appended = events::append(&mut conn, &origin).await.unwrap();
    let issue = issues::create(
        &mut conn,
        &issues::NewIssue {
            tenant_id: t,
            objective_id: None,
            title: "PR".into(),
            body: String::new(),
            priority: 0,
            risk_class: ak_domain::RiskClass::R1,
            fingerprint: None,
            role: common::ROLE.into(),
            correlation_id: origin.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id;
    assert_eq!(
        verifications::head_sha(&mut conn, issue).await.unwrap(),
        Some("a".repeat(40))
    );

    // Obligaciones: solo de decisiones `allow` de la correlación del issue.
    let decide = |decision: &str, verifiers: serde_json::Value| json!({ "decision": decision, "reason": "x", "verifiers": verifiers, "policies": [] });
    for (corr, payload) in [
        (origin.correlation_id, decide("allow", json!(["canary"]))),
        (
            origin.correlation_id,
            decide("allow", json!(["canary", "tests"])),
        ),
        (origin.correlation_id, decide("deny", json!(["nunca"]))),
        (origin.correlation_id, decide("allow", json!("no-es-lista"))),
        (
            CorrelationId::from_uuid(uuid::Uuid::new_v4()),
            decide("allow", json!(["ajena"])),
        ),
    ] {
        policies::record_decision(&mut conn, t, corr, payload)
            .await
            .unwrap();
    }
    assert_eq!(
        verifications::obligations(&mut conn, origin.correlation_id)
            .await
            .unwrap(),
        vec!["canary".to_owned(), "tests".to_owned()]
    );
}
