#![forbid(unsafe_code)]
//! T-18c-3 (ADR-0077 §4.1–§4.2, §4.4–§4.7, §6 y §7): pruebas de integración del store y del
//! scheduler de `pr_watches`. Todas las operaciones del scheduler corren como `agentkernel_app`
//! (`common::app_pool`), el tiempo usa `ManualClock` y las carreras se disparan desde un hito de
//! la base (sin temporizadores).

mod common;

use std::sync::Arc;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueId,
    IssueState, PrWatchState, RawRef, RunId, Subject, TenantId,
};
use ak_scheduler::pr_watches::{
    DEFAULT_PR_REVIEW_MIN_INTERVAL, DEFAULT_PR_STALE_NOTIFY, PrClosureSettlement, PrWatchStep,
    PrWatchTiming,
};
use ak_scheduler::{
    BreakerConfig, Clock, JobOutcome, ManualClock, Metrics, Scheduler, SchedulerConfig,
    SchedulerError, WorkerId,
};
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, BlockReason};
use ak_store::{PgPool, StoreError, api_keys, events, platform_halts, pr_watches, runs};
use chrono::{DateTime, TimeDelta, Utc};
use common::{app_pool, config, event, issue_from_event, tenant};
use serde_json::json;
use tokio::sync::Notify;
use uuid::Uuid;

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REPO: &str = "Acme/Limceron";
const WORKER: &str = "w-pr-watch";

async fn db_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn advance_to(clock: &ManualClock, target: DateTime<Utc>) {
    let cur = clock.now();
    if target > cur {
        let delta = (target - cur).to_std().unwrap();
        clock.advance(delta);
    }
}

fn scheduler_with_clock(pool: PgPool, clock: ManualClock) -> Scheduler {
    let mut cfg: SchedulerConfig = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.default_breaker = BreakerConfig::disabled();
    Scheduler::new(pool, cfg, Metrics::new().unwrap()).with_clock(Clock::Manual(clock))
}

async fn operator_pool(owner: &PgPool) -> PgPool {
    let options = ak_store::operator_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

async fn admin_pool(owner: &PgPool) -> PgPool {
    let options = ak_store::admin_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

/// Lleva un issue nuevo hasta `verifying` con lease de verificación vivo, `workspace_repo`,
/// `saved_commit`, `published_commit` y opcionalmente la huella del PR vinculada vía
/// `issues::link_fingerprint`.
async fn drive_to_verifying(
    owner: &PgPool,
    app: &PgPool,
    sched: &Scheduler,
    tenant_id: TenantId,
    repo: &str,
    pr_number: Option<i64>,
    sha: &str,
) -> (IssueId, RunId) {
    let issue_id = issue_from_event(owner, tenant_id).await;
    sched.schedule_actionable().await.unwrap();
    let worker = WorkerId::new(WORKER);
    let lease = sched.checkout(&worker).await.unwrap().unwrap();
    assert_eq!(lease.issue_id, issue_id);
    sched.start_run(&lease).await.unwrap();

    // Fija `workspace_repo` y `saved_commit` mientras la corrida está abierta.
    sqlx::query("UPDATE runs SET workspace_repo = $2, saved_commit = $3 WHERE id = $1")
        .bind(lease.run_id.as_uuid())
        .bind(repo)
        .bind(sha)
        .execute(owner)
        .await
        .unwrap();

    let finished = sched.finish(&lease, JobOutcome::Completed).await.unwrap();
    assert_eq!(finished.issue, IssueState::Verifying);

    // Registra `published_commit`.
    sqlx::query("UPDATE runs SET published_commit = $2 WHERE id = $1")
        .bind(lease.run_id.as_uuid())
        .bind(sha)
        .execute(owner)
        .await
        .unwrap();

    if let Some(pr) = pr_number {
        let mut conn = app.acquire().await.unwrap();
        let fp = format!("github:pr:{repo}#{pr}");
        issues::link_fingerprint(&mut conn, lease.run_id, WORKER, &fp, "publish_pr")
            .await
            .unwrap();
    }

    (issue_id, lease.run_id)
}

/// Avanza un issue ya `queued` (p. ej. tras una vuelta de revisión) hasta `verifying` con una
/// nueva corrida que publica `sha` en `repo` y opcionalmente vincula otro PR.
async fn next_round_to_verifying(
    owner: &PgPool,
    app: &PgPool,
    sched: &Scheduler,
    issue_id: IssueId,
    repo: &str,
    pr_number: Option<i64>,
    sha: &str,
) -> RunId {
    sched.schedule_actionable().await.unwrap();
    let worker = WorkerId::new(WORKER);
    let lease = sched.checkout(&worker).await.unwrap().unwrap();
    assert_eq!(lease.issue_id, issue_id);
    sched.start_run(&lease).await.unwrap();

    sqlx::query("UPDATE runs SET workspace_repo = $2, saved_commit = $3 WHERE id = $1")
        .bind(lease.run_id.as_uuid())
        .bind(repo)
        .bind(sha)
        .execute(owner)
        .await
        .unwrap();

    let finished = sched.finish(&lease, JobOutcome::Completed).await.unwrap();
    assert_eq!(finished.issue, IssueState::Verifying);

    sqlx::query("UPDATE runs SET published_commit = $2 WHERE id = $1")
        .bind(lease.run_id.as_uuid())
        .bind(sha)
        .execute(owner)
        .await
        .unwrap();

    if let Some(pr) = pr_number {
        let mut conn = app.acquire().await.unwrap();
        let fp = format!("github:pr:{repo}#{pr}");
        issues::link_fingerprint(&mut conn, lease.run_id, WORKER, &fp, "publish_pr")
            .await
            .unwrap();
    }

    lease.run_id
}

/// Adjunta un evento de revisión pendiente (`action = update`, `job_id = NULL`) al issue.
async fn attach_review_comment(
    app: &PgPool,
    tenant_id: TenantId,
    issue_id: IssueId,
    repo: &str,
    pr: i64,
) -> EventId {
    let mut conn = app.acquire().await.unwrap();
    let mut ev = event(tenant_id, "pr_comment.created");
    ev.subject = Subject {
        repo: Some(repo.to_owned()),
        pr: Some(u64::try_from(pr).unwrap()),
        ..Subject::default()
    };
    ev.payload = json!({
        "author": "revisora",
        "author_trusted": true,
        "body": "por favor ajustá el manejo de errores"
    });
    let appended = events::append(&mut conn, &ev).await.unwrap();
    issue_events::attach(
        &mut conn,
        &Attach {
            issue_id,
            event_id: appended.id(),
            action: Action::Update,
            rule: "pr-review-comment".into(),
            coalesce_key: None,
            window_secs: 0,
            summary: json!({ "body": "ajustar errores" }),
            severity: Severity::Normal,
            human_mention: true,
        },
    )
    .await
    .unwrap();
    appended.id()
}

#[allow(clippy::too_many_arguments)]
async fn append_github_pr_event(
    owner: &PgPool,
    tenant_id: TenantId,
    kind: &str,
    repo: &str,
    pr: i64,
    merged: Option<bool>,
    head_sha: Option<&str>,
    self_actor: bool,
) -> EventId {
    let id = EventId::from_uuid(Uuid::new_v4());
    let mut payload = json!({});
    if let Some(m) = merged {
        payload["merged"] = json!(m);
    }
    if let Some(sha) = head_sha {
        payload["head_sha"] = json!(sha);
    }
    let ev = CanonicalEvent {
        id,
        tenant_id,
        source: EventSource::Github,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("github:test:{id}")),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: common::start(),
        subject: Subject {
            repo: Some(repo.to_owned()),
            pr: Some(u64::try_from(pr).unwrap()),
            self_actor,
            ..Subject::default()
        },
        payload,
        raw_ref: RawRef::new(format!("sha256:{id}")),
    };
    let mut conn = owner.acquire().await.unwrap();
    events::append(&mut conn, &ev).await.unwrap();
    id
}

async fn events_of_kind(pool: &PgPool, kind: &str) -> Vec<(String, serde_json::Value)> {
    sqlx::query_as("SELECT dedupe_key, payload FROM events WHERE kind = $1 ORDER BY seq ASC")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// 1. Abrir la espera (`record_verification_awaiting_pr`): camino feliz, con trabajo pendiente,
/// sin lease y sin PR vinculado (rechazo de la base).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn open_watch_happy_pending_lost_lease_and_unlinked_pr(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();

    // Camino feliz.
    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(42), SHA_A).await;
    let state = sched
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({ "passed": true, "checks": [] }),
            REPO,
            42,
            SHA_A,
        )
        .await
        .unwrap();
    assert_eq!(state, IssueState::AwaitingPr);

    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(watch.state, PrWatchState::Waiting);
    assert_eq!(watch.repo, REPO);
    assert_eq!(watch.pr_number, 42);
    assert_eq!(watch.head_sha, SHA_A);
    assert_eq!(watch.run_id, run_id);

    let run = runs::get(&mut conn, run_id).await.unwrap().unwrap();
    assert_eq!(run.progressed, Some(true));

    let waiting_events = events_of_kind(&pool, "pr_watch.waiting").await;
    assert_eq!(waiting_events.len(), 1);
    assert_eq!(
        waiting_events[0].0,
        format!("pr_watch.waiting:{}", watch.id)
    );
    assert_eq!(waiting_events[0].1["repo"], REPO);
    assert_eq!(waiting_events[0].1["pr"], 42);
    assert_eq!(waiting_events[0].1["head_sha"], SHA_A);
    assert_eq!(waiting_events[0].1["issue_id"], issue_id.to_string());

    // Aparece en `due_pr_watches` al avanzar el reloj más allá de `watch.next_check_at`.
    advance_to(&clock, watch.next_check_at + TimeDelta::seconds(1));
    let due = sched.due_pr_watches(10).await.unwrap();
    assert_eq!(due, vec![watch.id]);

    // Sin lease de verificación: devuelve `VerificationLost`.
    let (issue_lost, run_lost) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(44), SHA_A).await;
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(run_lost.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let err = sched
        .record_verification_awaiting_pr(
            run_lost,
            issue_lost,
            &json!({ "passed": true, "checks": [] }),
            REPO,
            44,
            SHA_A,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SchedulerError::VerificationLost { run_id } if run_id == run_lost));
    assert_eq!(
        issues::get(&mut conn, issue_lost)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Verifying
    );

    // Sin PR vinculado en `issue_fingerprints`: la base rechaza el INSERT y revierte todo.
    let (issue_unlinked, run_unlinked) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, None, SHA_A).await;
    let err = sched
        .record_verification_awaiting_pr(
            run_unlinked,
            issue_unlinked,
            &json!({ "passed": true, "checks": [] }),
            REPO,
            45,
            SHA_A,
        )
        .await
        .unwrap_err();
    match err {
        SchedulerError::Store(StoreError::Db(db_err)) => {
            assert_eq!(
                db_err.as_database_error().and_then(|d| d.code()).as_deref(),
                Some("23514"),
                "{db_err}"
            );
        }
        other => panic!("esperaba rechazo SQL 23514, llegó: {other:?}"),
    }
    assert_eq!(
        issues::get(&mut conn, issue_unlinked)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Verifying
    );
    assert!(
        pr_watches::last_for_issue(&mut conn, issue_unlinked)
            .await
            .unwrap()
            .is_none()
    );

    // Con trabajo pendiente durante la corrida: NO entra en `awaiting_pr` (vuelve a `queued`).
    let (issue_pending, run_pending) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(43), SHA_A).await;
    attach_review_comment(&app, t, issue_pending, REPO, 43).await;
    let state = sched
        .record_verification_awaiting_pr(
            run_pending,
            issue_pending,
            &json!({ "passed": true, "checks": [] }),
            REPO,
            43,
            SHA_A,
        )
        .await
        .unwrap();
    assert_eq!(state, IssueState::Queued);
    assert!(
        pr_watches::last_for_issue(&mut conn, issue_pending)
            .await
            .unwrap()
            .is_none()
    );
}

/// 2. Cierre mergeado por humano (mismo commit y otro commit, verificando ambos en `pr_watch.merged`),
/// mergeado por identidad propia (`self_actor` → `blocked`), y cerrado sin mergear (`blocked`/`pr_closed`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn closure_human_merge_same_and_other_head_self_actor_and_closed_without_merge(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched = scheduler_with_clock(app.clone(), clock);
    let t = tenant();
    let timing = PrWatchTiming::default();

    // Caso A: merge humano con el mismo commit (`SHA_A`).
    let (issue_a, run_a) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(101), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_a,
            issue_a,
            &json!({"passed": true, "checks": []}),
            REPO,
            101,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch_a = pr_watches::last_for_issue(&mut conn, issue_a)
        .await
        .unwrap()
        .unwrap();

    let ev_a = append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        101,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let step = sched.pr_watch_step(watch_a.id, timing).await.unwrap();
    assert_eq!(step, PrWatchStep::Settled(issue_a, IssueState::Done));
    let watch_a = pr_watches::get(&mut conn, watch_a.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(watch_a.state, PrWatchState::Merged);
    assert_eq!(watch_a.confirm_event_id, Some(ev_a));
    // Huella liberada al pasar a `done`.
    assert!(
        issues::find_active_by_fingerprint(&mut conn, t, &format!("github:pr:{REPO}#101"))
            .await
            .unwrap()
            .is_none()
    );

    // Caso B: merge humano con OTRO commit (`SHA_B`) y mayúsculas distintas en repo.
    let (issue_b, run_b) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(102), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_b,
            issue_b,
            &json!({"passed": true, "checks": []}),
            REPO,
            102,
            SHA_A,
        )
        .await
        .unwrap();
    let watch_b = pr_watches::last_for_issue(&mut conn, issue_b)
        .await
        .unwrap()
        .unwrap();

    let ev_b = append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        "acme/limceron",
        102,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let step = sched.pr_watch_step(watch_b.id, timing).await.unwrap();
    assert_eq!(step, PrWatchStep::Settled(issue_b, IssueState::Done));

    let merged_events = events_of_kind(&pool, "pr_watch.merged").await;
    assert_eq!(merged_events.len(), 2);
    assert_eq!(merged_events[0].1["head_sha"], SHA_A);
    assert_eq!(merged_events[0].1["merged_head_sha"], SHA_A);
    assert_eq!(merged_events[0].1["confirm_event_id"], ev_a.to_string());
    assert_eq!(merged_events[1].1["head_sha"], SHA_A);
    assert_eq!(merged_events[1].1["merged_head_sha"], SHA_B);
    assert_eq!(merged_events[1].1["confirm_event_id"], ev_b.to_string());

    // Caso C: merge con `self_actor = true` → bloqueado con `merged_outside_platform`.
    let (issue_c, run_c) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(103), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_c,
            issue_c,
            &json!({"passed": true, "checks": []}),
            REPO,
            103,
            SHA_A,
        )
        .await
        .unwrap();
    let watch_c = pr_watches::last_for_issue(&mut conn, issue_c)
        .await
        .unwrap()
        .unwrap();

    let ev_c = append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        103,
        Some(true),
        Some(SHA_A),
        true,
    )
    .await;
    let step = sched.pr_watch_step(watch_c.id, timing).await.unwrap();
    assert_eq!(step, PrWatchStep::Settled(issue_c, IssueState::Blocked));
    let watch_c = pr_watches::get(&mut conn, watch_c.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(watch_c.state, PrWatchState::Blocked);
    assert_eq!(watch_c.reason.as_deref(), Some("merged_outside_platform"));
    let rec_c = issues::get(&mut conn, issue_c).await.unwrap().unwrap();
    assert_eq!(rec_c.block_reason, Some(BlockReason::PrClosed));
    let blocked_events = events_of_kind(&pool, "pr_watch.blocked").await;
    assert_eq!(blocked_events.len(), 1);
    assert_eq!(blocked_events[0].1["reason"], "merged_outside_platform");
    assert_eq!(blocked_events[0].1["event_id"], ev_c.to_string());

    // Caso D: cerrado sin mergear → `closed` + issue `blocked`/`pr_closed`.
    let (issue_d, run_d) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(104), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_d,
            issue_d,
            &json!({"passed": true, "checks": []}),
            REPO,
            104,
            SHA_A,
        )
        .await
        .unwrap();
    let watch_d = pr_watches::last_for_issue(&mut conn, issue_d)
        .await
        .unwrap()
        .unwrap();

    let ev_d = append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        104,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let step = sched.pr_watch_step(watch_d.id, timing).await.unwrap();
    assert_eq!(step, PrWatchStep::Settled(issue_d, IssueState::Blocked));
    let watch_d = pr_watches::get(&mut conn, watch_d.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(watch_d.state, PrWatchState::Closed);
    assert_eq!(watch_d.close_event_id, Some(ev_d));
    assert_eq!(watch_d.reason.as_deref(), Some("pr_closed"));
    let rec_d = issues::get(&mut conn, issue_d).await.unwrap().unwrap();
    assert_eq!(rec_d.block_reason, Some(BlockReason::PrClosed));
    let closed_events = events_of_kind(&pool, "pr_watch.closed").await;
    assert_eq!(closed_events.len(), 1);
    assert_eq!(closed_events[0].1["close_event_id"], ev_d.to_string());

    let candidates = sched.due_blocked_pr_closed(10).await.unwrap();
    assert!(candidates.contains(&issue_d));
}

/// 3. `pr.reopened` antes de procesar el cierre (sigue esperando) y después de bloquear (no saca
/// del bloqueo); `blocked`/`pr_closed` → `done` solo ante merge humano posterior sin `pr.reopened`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn reopened_before_and_after_blocking_and_late_human_merge(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(201), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            201,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();

    // `pr.closed` seguido de `pr.reopened` antes del paso: no hay cierre vigente.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        201,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 201, None, None, false).await;
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::AwaitingPr
    );

    // También registramos un `pr.closed` mergeado viejo seguido de `pr.reopened` antes del cierre
    // que bloquea, para verificar que no se reutiliza desde `blocked`.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        201,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 201, None, None, false).await;

    // Ahora cierra sin mergear → `blocked`/`pr_closed`.
    clock.advance(Duration::from_secs(20));
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        201,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Blocked)
    );

    // `pr.reopened` después de bloquear no saca de `blocked`.
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 201, None, None, false).await;
    assert_eq!(
        sched.settle_pr_closure_if_closed(issue_id).await.unwrap(),
        PrClosureSettlement::Open
    );
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Blocked
    );

    // Merge humano seguido de `pr.reopened` posterior: sigue rechazado (`Open`).
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        201,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 201, None, None, false).await;
    assert_eq!(
        sched.settle_pr_closure_if_closed(issue_id).await.unwrap(),
        PrClosureSettlement::Open
    );

    // Merge por `self_actor = true` desde `blocked`/`pr_closed`: no cierra (`Open`).
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        201,
        Some(true),
        Some(SHA_B),
        true,
    )
    .await;
    assert_eq!(
        sched.settle_pr_closure_if_closed(issue_id).await.unwrap(),
        PrClosureSettlement::Open
    );

    // Merge humano posterior sin `pr.reopened`: `blocked`/`pr_closed` → `done`.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        "acme/limceron",
        201,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let settled = sched.settle_pr_closure_if_closed(issue_id).await.unwrap();
    match settled {
        PrClosureSettlement::Settled {
            watch_state,
            issue_state,
            ..
        } => {
            assert_eq!(watch_state, PrWatchState::Merged);
            assert_eq!(issue_state, IssueState::Done);
        }
        PrClosureSettlement::Open => panic!("esperaba cierre tardío a done"),
    }
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Done
    );
}

/// 4. Intervalo mínimo (`GREATEST(created_at, first_pending_event_at) + min_interval`):
/// no despierta antes, despierta después, y un PR que recibe un comentario posterior espera el
/// intervalo completo desde el primer evento pendiente.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn min_review_interval_measured_from_first_pending_event(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(301), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            301,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();

    // Aseguramos que `attached_at` del comentario sea estrictamente posterior a `watch.created_at`
    // en el reloj real de Postgres (L-280).
    sqlx::query("SELECT pg_sleep(0.05)")
        .execute(&pool)
        .await
        .unwrap();
    attach_review_comment(&app, t, issue_id, REPO, 301).await;
    let first_pending = issue_events::first_pending_attached_at(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        first_pending > watch.created_at,
        "attached_at ({first_pending}) debe ser > created_at ({})",
        watch.created_at
    );

    let min_delta = TimeDelta::from_std(DEFAULT_PR_REVIEW_MIN_INTERVAL).unwrap();

    // En `created_at + min_interval` (ya pasó el intervalo desde `created_at`, pero NO desde
    // `first_pending`): NO despierta. Si se quitara `first_pending_event_at`, este test fallaría.
    advance_to(&clock, watch.created_at + min_delta);
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::AwaitingPr
    );

    // Tras superar `first_pending + min_interval` y el poll reprogramado: despierta.
    advance_to(&clock, first_pending + min_delta + TimeDelta::seconds(16));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Queued)
    );
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.pr_review_rounds, 1);
    let watch = pr_watches::get(&mut conn, watch.id).await.unwrap().unwrap();
    assert_eq!(watch.state, PrWatchState::Superseded);
    assert_eq!(watch.reason.as_deref(), Some("pending_events"));
}

/// 5. Tope de vueltas de revisión: al alcanzar `max_pr_review_rounds`, bloquea con
/// `pr_review_limit`; reabrir reinicia `pr_review_rounds` a 0.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn review_limit_blocks_and_reopen_resets_rounds(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let admin = admin_pool(&pool).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming {
        poll: Duration::from_secs(15),
        min_review_interval: Duration::from_secs(60),
        stale_after: None,
    };

    let (issue_id, run_1) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(401), SHA_A).await;
    // Fijamos tope en 2 vueltas (dueño).
    sqlx::query("UPDATE issues SET max_pr_review_rounds = 2 WHERE id = $1")
        .bind(issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    let mut conn = app.acquire().await.unwrap();

    // Vuelta 1 y vuelta 2: ambas despiertan (`0 → 1 → 2`).
    let mut current_run = run_1;
    for expected_round in 1..=2 {
        sched
            .record_verification_awaiting_pr(
                current_run,
                issue_id,
                &json!({"passed": true, "checks": []}),
                REPO,
                401,
                SHA_A,
            )
            .await
            .unwrap();
        let watch = pr_watches::last_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap();
        attach_review_comment(&app, t, issue_id, REPO, 401).await;
        advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(120));
        assert_eq!(
            sched.pr_watch_step(watch.id, timing).await.unwrap(),
            PrWatchStep::Settled(issue_id, IssueState::Queued)
        );
        assert_eq!(
            issues::get(&mut conn, issue_id)
                .await
                .unwrap()
                .unwrap()
                .pr_review_rounds,
            expected_round
        );
        current_run =
            next_round_to_verifying(&pool, &app, &sched, issue_id, REPO, None, SHA_A).await;
    }

    // Vuelta 3 (ya en 2 == max_pr_review_rounds): bloquea con `pr_review_limit`.
    sched
        .record_verification_awaiting_pr(
            current_run,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            401,
            SHA_A,
        )
        .await
        .unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    attach_review_comment(&app, t, issue_id, REPO, 401).await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(120));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Blocked)
    );
    let rec = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(rec.state, IssueState::Blocked);
    assert_eq!(rec.block_reason, Some(BlockReason::PrReviewLimit));
    assert_eq!(rec.pr_review_rounds, 2);
    let watch = pr_watches::get(&mut conn, watch.id).await.unwrap().unwrap();
    assert_eq!(watch.state, PrWatchState::Blocked);
    assert_eq!(watch.reason.as_deref(), Some("review_limit"));

    // Reabrir con key `operate` reinicia `pr_review_rounds` a 0.
    let prefix = "1122334455667788";
    let secret = "secreto-reopen-pr-watch-123";
    let secret_sha256: String =
        sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
            .bind(secret)
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut admin_conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut admin_conn,
        &api_keys::NewApiKey {
            tenant_id: t,
            prefix: prefix.to_owned(),
            secret_sha256,
            owner: "ana".to_owned(),
            label: "op".to_owned(),
            scopes: vec!["operate".to_owned()],
        },
    )
    .await
    .unwrap();
    let reopened = issues::reopen_with_key(&mut conn, issue_id, prefix, secret, None)
        .await
        .unwrap();
    assert_eq!(reopened, IssueState::Queued);
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .pr_review_rounds,
        0
    );
}

/// 6. Aviso de espera larga (`pr_watch.stale`): uno solo con dedupe estable; no se emite con la
/// plataforma parada y sí al reanudar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn stale_notification_once_with_stable_dedupe_and_suppressed_while_halted(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let op = operator_pool(&pool).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(501), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            501,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();

    let stale_delta = TimeDelta::from_std(DEFAULT_PR_STALE_NOTIFY).unwrap();

    // Antes de los 3 días: no emite.
    advance_to(
        &clock,
        watch.created_at + stale_delta - TimeDelta::seconds(1),
    );
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    assert!(events_of_kind(&pool, "pr_watch.stale").await.is_empty());

    // Con la plataforma parada a los 3 días + 1 minuto: NO emite.
    let mut op_conn = op.acquire().await.unwrap();
    let ana = HumanId::new("ana");
    platform_halts::halt(&mut op_conn, t, &ana, "mantenimiento", &json!({}))
        .await
        .unwrap();
    advance_to(
        &clock,
        watch.created_at + stale_delta + TimeDelta::seconds(60),
    );
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    assert!(events_of_kind(&pool, "pr_watch.stale").await.is_empty());

    // Al reanudar: emite una sola vez con clave estable `pr_watch.stale:<watch.id>`.
    platform_halts::resume(&mut op_conn, t, &ana, Some("listo"), &json!({}))
        .await
        .unwrap();
    clock.advance(Duration::from_secs(30));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::StaleNotified(issue_id)
    );
    let stale_events = events_of_kind(&pool, "pr_watch.stale").await;
    assert_eq!(stale_events.len(), 1);
    assert_eq!(stale_events[0].0, format!("pr_watch.stale:{}", watch.id));
    assert_eq!(stale_events[0].1["pr_watch_id"], watch.id.to_string());
    assert_eq!(stale_events[0].1["issue_id"], issue_id.to_string());
    assert_eq!(stale_events[0].1["repo"], REPO);
    assert_eq!(stale_events[0].1["pr"], 501);
    assert!(stale_events[0].1["waiting_since"].is_string());

    // Reintento posterior: sigue en `waiting`, no repite el aviso.
    clock.advance(Duration::from_secs(2 * 86_400));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    assert_eq!(events_of_kind(&pool, "pr_watch.stale").await.len(), 1);
}

/// 7. Parada de emergencia: el cierre sigue funcionando; el wake se retiene sin sumar vueltas y
/// se procesa al reanudar.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn platform_halt_allows_closure_but_retains_wake_until_resume(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let op = operator_pool(&pool).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_wake, run_wake) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(601), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_wake,
            issue_wake,
            &json!({"passed": true, "checks": []}),
            REPO,
            601,
            SHA_A,
        )
        .await
        .unwrap();
    let (issue_close, run_close) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(602), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_close,
            issue_close,
            &json!({"passed": true, "checks": []}),
            REPO,
            602,
            SHA_A,
        )
        .await
        .unwrap();

    let mut conn = app.acquire().await.unwrap();
    let watch_wake = pr_watches::last_for_issue(&mut conn, issue_wake)
        .await
        .unwrap()
        .unwrap();
    let watch_close = pr_watches::last_for_issue(&mut conn, issue_close)
        .await
        .unwrap()
        .unwrap();

    attach_review_comment(&app, t, issue_wake, REPO, 601).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        602,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // Paramos la plataforma y avanzamos 10 minutos (supera el intervalo mínimo de 5 min).
    let mut op_conn = op.acquire().await.unwrap();
    let ana = HumanId::new("ana");
    platform_halts::halt(&mut op_conn, t, &ana, "incidente", &json!({}))
        .await
        .unwrap();
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(600));

    // El cierre SIGUE funcionando durante la parada.
    assert_eq!(
        sched.pr_watch_step(watch_close.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_close, IssueState::Done)
    );

    // El wake SE RETIENE sin sumar vueltas ni cambiar `pr_watches.state`.
    assert_eq!(
        sched.pr_watch_step(watch_wake.id, timing).await.unwrap(),
        PrWatchStep::Idle
    );
    let rec_wake = issues::get(&mut conn, issue_wake).await.unwrap().unwrap();
    assert_eq!(rec_wake.state, IssueState::AwaitingPr);
    assert_eq!(rec_wake.pr_review_rounds, 0);
    assert_eq!(
        pr_watches::get(&mut conn, watch_wake.id)
            .await
            .unwrap()
            .unwrap()
            .state,
        PrWatchState::Waiting
    );

    // Al reanudar, el siguiente paso procesa el trabajo pendiente y despierta el issue.
    platform_halts::resume(&mut op_conn, t, &ana, None, &json!({}))
        .await
        .unwrap();
    clock.advance(Duration::from_secs(30));
    assert_eq!(
        sched.pr_watch_step(watch_wake.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_wake, IssueState::Queued)
    );
    assert_eq!(
        issues::get(&mut conn, issue_wake)
            .await
            .unwrap()
            .unwrap()
            .pr_review_rounds,
        1
    );
}

/// 8. Cierre en `leased` y `verifying` (incluido sin veredicto en verde), solo vale el último PR
/// vinculado y se ignoran cierres ya asentados tras reabrir.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn settle_closure_in_leased_and_verifying_and_latest_linked_pr_only(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming {
        poll: Duration::from_secs(1),
        min_review_interval: Duration::from_secs(0),
        stale_after: None,
    };

    // Caso A: cierre mergeado en `verifying` SIN veredicto en verde (simula parada tras push/PR).
    let (issue_ver, _run_ver) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(701), SHA_A).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        701,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let settled = sched.settle_pr_closure_if_closed(issue_ver).await.unwrap();
    assert!(matches!(
        settled,
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Merged,
            issue_state: IssueState::Done,
            ..
        }
    ));

    // Caso B: en `leased` (vuelta de revisión) solo vale el último PR vinculado.
    let (issue_leased, run_1) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(702), SHA_A).await;
    // Vinculamos un segundo PR #703 más reciente al mismo issue.
    {
        let mut conn = app.acquire().await.unwrap();
        issues::link_fingerprint(
            &mut conn,
            run_1,
            WORKER,
            &format!("github:pr:{REPO}#703"),
            "publish_pr",
        )
        .await
        .unwrap();
    }
    sched
        .record_verification_awaiting_pr(
            run_1,
            issue_leased,
            &json!({"passed": true, "checks": []}),
            REPO,
            703,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_leased)
        .await
        .unwrap()
        .unwrap();
    attach_review_comment(&app, t, issue_leased, REPO, 703).await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(5));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_leased, IssueState::Queued)
    );
    sched.schedule_actionable().await.unwrap();
    let lease = sched
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.issue_id, issue_leased);
    assert_eq!(
        issues::get(&mut conn, issue_leased)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Leased
    );

    // Mergear el PR viejo #702 NO cierra el issue en `leased`.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        702,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    assert_eq!(
        sched
            .settle_pr_closure_if_closed(issue_leased)
            .await
            .unwrap(),
        PrClosureSettlement::Open
    );

    // Mergear el último PR #703 SÍ cierra el issue en `leased` → `done`, y corta la corrida con
    // `driver_outcome = 'pr_settled'`.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        703,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let settled = sched
        .settle_pr_closure_if_closed(issue_leased)
        .await
        .unwrap();
    assert!(matches!(
        settled,
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Merged,
            issue_state: IssueState::Done,
            ..
        }
    ));
    let driver_outcome: Option<String> =
        sqlx::query_scalar("SELECT driver_outcome FROM runs WHERE id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(driver_outcome.as_deref(), Some("pr_settled"));

    // Caso C: cierre ya asentado tras `pr_closed` + reapertura humana NO vuelve a bloquear en
    // `leased`.
    let (issue_reop, run_reop) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(704), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_reop,
            issue_reop,
            &json!({"passed": true, "checks": []}),
            REPO,
            704,
            SHA_A,
        )
        .await
        .unwrap();
    let watch_reop = pr_watches::last_for_issue(&mut conn, issue_reop)
        .await
        .unwrap()
        .unwrap();
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        704,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(5));
    assert_eq!(
        sched.pr_watch_step(watch_reop.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_reop, IssueState::Blocked)
    );
    // Reabrimos como dueño y arrendamos.
    sqlx::query("SELECT reopen_issue($1, 'ana')")
        .bind(issue_reop.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    sched.schedule_actionable().await.unwrap();
    let _lease_reop = sched
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sched.settle_pr_closure_if_closed(issue_reop).await.unwrap(),
        PrClosureSettlement::Open
    );
}

/// 9. Dos pasos concurrentes sobre la misma espera: uno solo la procesa, disparado desde un hito
/// de la base (bloqueo `FOR UPDATE` sobre `issues` liberado al confirmar, sin temporizador).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_pr_watch_steps_only_one_settles(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched_a = Arc::new(scheduler_with_clock(app.clone(), clock.clone()));
    let sched_b = Arc::new(scheduler_with_clock(app.clone(), clock));
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched_a, t, REPO, Some(801), SHA_A).await;
    sched_a
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            801,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    drop(conn);

    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        801,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // Retenemos el candado del issue en una transacción aparte para que ambos pasos concurrentes
    // queden encolados exactamente en `issues::get_for_update` y arranquen a la vez al soltarlo.
    let mut hold_tx = app.begin().await.unwrap();
    issues::get_for_update(&mut hold_tx, issue_id)
        .await
        .unwrap();

    let started_a = Arc::new(Notify::new());
    let started_b = Arc::new(Notify::new());

    let sa = sched_a.clone();
    let na = started_a.clone();
    let watch_id = watch.id;
    let task_a = tokio::spawn(async move {
        na.notify_one();
        sa.pr_watch_step(watch_id, timing).await.unwrap()
    });

    let sb = sched_b.clone();
    let nb = started_b.clone();
    let task_b = tokio::spawn(async move {
        nb.notify_one();
        sb.pr_watch_step(watch_id, timing).await.unwrap()
    });

    started_a.notified().await;
    started_b.notified().await;

    // Esperamos al hito de la base: ambas consultas bloqueadas esperando el candado de `issues`.
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database()
               AND wait_event_type = 'Lock'
               AND state = 'active'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Soltamos el hito: ambos pasos compiten por el mismo candado.
    hold_tx.commit().await.unwrap();

    let (res_a, res_b) = tokio::join!(task_a, task_b);
    let outcomes = [res_a.unwrap(), res_b.unwrap()];
    let settled_count = outcomes
        .iter()
        .filter(|o| **o == PrWatchStep::Settled(issue_id, IssueState::Done))
        .count();
    let idle_count = outcomes.iter().filter(|o| **o == PrWatchStep::Idle).count();
    assert_eq!(settled_count, 1, "outcomes={outcomes:?}");
    assert_eq!(idle_count, 1, "outcomes={outcomes:?}");
    assert_eq!(events_of_kind(&pool, "pr_watch.merged").await.len(), 1);
}

/// 10. Cero wakes ociosos: mientras está en `awaiting_pr` sin trabajo pendiente, ni `pr_watch_step`
/// ni `schedule_actionable` despiertan al issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn no_idle_wakes_while_awaiting_pr(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(901), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            901,
            SHA_A,
        )
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();

    for _ in 0..3 {
        clock.advance(Duration::from_secs(600));
        assert_eq!(
            sched.pr_watch_step(watch.id, timing).await.unwrap(),
            PrWatchStep::Idle
        );
        assert!(sched.schedule_actionable().await.unwrap().is_empty());
        assert!(
            sched
                .checkout(&WorkerId::new(WORKER))
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::AwaitingPr
    );
}

/// 11. Comprobación de planes (`EXPLAIN`): las consultas sobre `events` usan `events_github_pr_ci`,
/// las de esperas vencidas usan `pr_watches_due` y las de `blocked`/`pr_closed` usan
/// `issues_blocked_pr_closed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn queries_use_partial_indexes(pool: PgPool) {
    // En una base recién creada con 0 filas Postgres puede preferir Seq Scan por costo mínimo;
    // `SET LOCAL enable_seqscan = off` dentro de una transacción comprueba que cada predicado
    // satisface exactamente las condiciones de su índice parcial y que el índice es elegible.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL enable_seqscan = off")
        .execute(&mut *tx)
        .await
        .unwrap();

    let t = tenant();
    let plan_events: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT)
         SELECT e.id, e.seq, e.kind,
                (e.payload -> 'merged') = 'true'::jsonb,
                e.payload ->> 'head_sha',
                (e.subject -> 'self_actor') = 'true'::jsonb
         FROM events e
         WHERE e.tenant_id = $1
           AND e.source = 'github'
           AND e.kind IN ('pr.closed', 'pr.reopened')
           AND lower(e.subject ->> 'repo') = lower($2)
           AND e.subject -> 'pr' = to_jsonb($3::bigint)
         ORDER BY e.seq DESC
         LIMIT 1",
    )
    .bind(t.as_uuid())
    .bind(REPO)
    .bind(42_i64)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan_events_text = plan_events.join("\n");
    assert!(
        plan_events_text.contains("events_github_pr_ci"),
        "la consulta de pr_closure no usó events_github_pr_ci:\n{plan_events_text}"
    );

    let plan_due: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT)
         SELECT id FROM pr_watches
         WHERE state = 'waiting' AND next_check_at <= $1
         ORDER BY next_check_at, id
         LIMIT $2",
    )
    .bind(common::start())
    .bind(50_i64)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan_due_text = plan_due.join("\n");
    assert!(
        plan_due_text.contains("pr_watches_due"),
        "la consulta de due_ids no usó pr_watches_due:\n{plan_due_text}"
    );

    let plan_blocked: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT)
         SELECT id FROM issues
         WHERE state = 'blocked' AND block_reason = 'pr_closed'
         ORDER BY updated_at ASC, id ASC
         LIMIT $1",
    )
    .bind(50_i64)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    let plan_blocked_text = plan_blocked.join("\n");
    assert!(
        plan_blocked_text.contains("issues_blocked_pr_closed"),
        "la consulta de blocked_pr_closed_issue_ids no usó issues_blocked_pr_closed:\n{plan_blocked_text}"
    );

    tx.rollback().await.unwrap();
}
