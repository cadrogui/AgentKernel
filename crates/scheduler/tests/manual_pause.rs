#![forbid(unsafe_code)]
//! E7-S4 (ADR-0060): pausa manual de un rol o de un issue. Pausar y reanudar son acciones
//! humanas: la aplicación no las tiene (42501); el operador (en los tests, el dueño) sí, siempre
//! con un humano. Un rol o un issue en pausa manual no se despierta, y el reset del breaker no la
//! levanta.

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueState};
use ak_scheduler::{JobOutcome, Scheduler, WorkerId};
use ak_store::PgPool;
use ak_store::issues::{self, PauseReason};
use ak_store::pauses;
use common::{ROLE, app_pool, config, issue_from_event, tenant};
use serde_json::json;

fn sqlstate(err: &ak_store::StoreError) -> Option<String> {
    match err {
        ak_store::StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

fn scheduler(app: &PgPool) -> Scheduler {
    common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 10),
    )
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_manual_role_pause_stops_checkouts_until_a_human_resumes_it(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let t = tenant();
    issue_from_event(&app, t).await;
    scheduler.schedule_actionable().await.unwrap();
    let via = json!({"channel": "slack", "team_id": "T1", "user_id": "U1"});

    let mut conn = app.acquire().await.unwrap();
    let err = pauses::pause_manual(&mut conn, t, ROLE, &HumanId::new("bot"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    drop(conn);

    let mut operator = pool.acquire().await.unwrap();
    assert!(
        pauses::pause_manual(&mut operator, t, ROLE, &HumanId::new(" "), &via)
            .await
            .is_err()
    );
    assert!(
        pauses::pause_manual(&mut operator, t, ROLE, &HumanId::new("ana"), &via)
            .await
            .unwrap()
    );
    // No se apilan: la segunda no crea otra.
    assert!(
        !pauses::pause_manual(&mut operator, t, ROLE, &HumanId::new("ana"), &via)
            .await
            .unwrap()
    );
    let paused = events_of(&pool, "role.paused").await;
    assert_eq!(paused.len(), 1);
    assert_eq!(paused[0]["human"], "ana");
    assert_eq!(paused[0]["via"]["user_id"], "U1");

    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    // El reset del breaker no levanta una pausa manual (no hay pausas del breaker).
    assert!(
        pauses::reset_breaker(&mut operator, t, ROLE, &HumanId::new("ana"))
            .await
            .is_err()
    );
    let mut conn = app.acquire().await.unwrap();
    let err = pauses::resume_manual(&mut conn, t, ROLE, &HumanId::new("bot"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    drop(conn);

    assert_eq!(
        pauses::resume_manual(&mut operator, t, ROLE, &HumanId::new("ana"), &via)
            .await
            .unwrap(),
        1
    );
    let err = pauses::resume_manual(&mut operator, t, ROLE, &HumanId::new("ana"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    assert_eq!(events_of(&pool, "role.resumed").await.len(), 1);
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_some()
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_queued_issue_pauses_and_resumes_by_hand_only(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app);
    let t = tenant();
    let id = issue_from_event(&app, t).await;
    let via = json!({});
    let mut operator = pool.acquire().await.unwrap();

    // `open` todavía no está en cola: no se pausa.
    let err = issues::pause_manual(&mut operator, t, id, &HumanId::new("ana"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    scheduler.schedule_actionable().await.unwrap();

    // Otro tenant no ve el issue.
    let other = ak_domain::TenantId::from_uuid(uuid::Uuid::from_u128(7));
    let err = issues::pause_manual(&mut operator, other, id, &HumanId::new("ana"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("P0002"), "{err}");

    let mut conn = app.acquire().await.unwrap();
    let err = issues::pause_manual(&mut conn, t, id, &HumanId::new("bot"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    drop(conn);

    assert_eq!(
        issues::pause_manual(&mut operator, t, id, &HumanId::new("ana"), &via)
            .await
            .unwrap(),
        IssueState::Paused
    );
    let mut conn = app.acquire().await.unwrap();
    let record = issues::get(&mut conn, id).await.unwrap().unwrap();
    assert_eq!(record.pause_reason, Some(PauseReason::Manual));
    drop(conn);
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    // El reset del breaker no la levanta.
    let err = issues::reset_breaker(&mut operator, id, &HumanId::new("ana"))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    assert_eq!(
        issues::resume_manual(&mut operator, t, id, &HumanId::new("ana"), &via)
            .await
            .unwrap(),
        IssueState::Queued
    );
    assert_eq!(events_of(&pool, "issue.paused").await.len(), 1);
    assert_eq!(events_of(&pool, "issue.resumed").await[0]["human"], "ana");
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("reanudado, el job vuelve a estar listo");
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::InfraFailure)
        .await
        .unwrap();
    // Una pausa que no es manual no se reanuda con resume.
    let err = issues::resume_manual(&mut operator, t, id, &HumanId::new("ana"), &via)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
}
