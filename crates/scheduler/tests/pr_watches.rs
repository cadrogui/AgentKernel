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

    // Sin un merge humano posterior, un issue `blocked`/`pr_closed` no ocupa lugar en el lote (H1).
    let candidates = sched.due_blocked_pr_closed(10).await.unwrap();
    assert!(!candidates.contains(&issue_d));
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
    assert_eq!(sched.metrics().wakes_idle_total.get(), 0);

    // H5: tras un wake real (`awaiting_pr → queued → schedule_actionable → checkout`), la métrica
    // de wakes ociosos sigue en cero.
    attach_review_comment(&app, t, issue_id, REPO, 901).await;
    let wake_target = (db_now(&pool).await
        + TimeDelta::from_std(DEFAULT_PR_REVIEW_MIN_INTERVAL).unwrap()
        + TimeDelta::seconds(30))
    .max(clock.now() + TimeDelta::seconds(30));
    advance_to(&clock, wake_target);
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Queued)
    );
    let scheduled = sched.schedule_actionable().await.unwrap();
    assert_eq!(scheduled.len(), 1);
    let lease = sched
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(lease.issue_id, issue_id);
    assert_eq!(sched.metrics().wakes_idle_total.get(), 0);
}

/// 11. Comprobación de planes (`EXPLAIN`) sobre las consultas reales del store (H1):
/// `pr_closure` usa `events_github_pr_ci`, `due_ids` usa `pr_watches_due` y
/// `blocked_pr_closed_issue_ids` usa `issues_blocked_pr_closed` y `events_github_pr_ci`.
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
    let explain_events = format!("EXPLAIN (FORMAT TEXT)\n{}", pr_watches::PR_CLOSURE_SQL);
    let plan_events: Vec<String> = sqlx::query_scalar(&explain_events)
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

    let explain_due = format!("EXPLAIN (FORMAT TEXT)\n{}", pr_watches::DUE_IDS_SQL);
    let plan_due: Vec<String> = sqlx::query_scalar(&explain_due)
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

    let explain_blocked = format!(
        "EXPLAIN (FORMAT TEXT)\n{}",
        pr_watches::BLOCKED_PR_CLOSED_ISSUE_IDS_SQL
    );
    let plan_blocked: Vec<String> = sqlx::query_scalar(&explain_blocked)
        .bind(50_i64)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    let plan_blocked_text = plan_blocked.join("\n");
    assert!(
        plan_blocked_text.contains("issues_blocked_pr_closed"),
        "la consulta de blocked_pr_closed_issue_ids no usó issues_blocked_pr_closed:\n{plan_blocked_text}"
    );
    assert!(
        plan_blocked_text.contains("events_github_pr_ci"),
        "la consulta de blocked_pr_closed_issue_ids no usó events_github_pr_ci:\n{plan_blocked_text}"
    );

    tx.rollback().await.unwrap();
}

/// 12. H1: `due_blocked_pr_closed` devuelve solo los issues `blocked`/`pr_closed` con un merge
/// humano sin asentar; los bloqueados sin novedad no tapan a los nuevos aunque superen el `LIMIT`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn due_blocked_pr_closed_filters_to_unsettled_human_merges_only(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();
    let mut conn = app.acquire().await.unwrap();

    // Creamos 3 issues `blocked`/`pr_closed` en orden creciente de `updated_at`.
    let mut blocked_issues = Vec::new();
    for (idx, pr_num) in [(0, 1101_i64), (1, 1102_i64), (2, 1103_i64)] {
        if idx > 0 {
            sqlx::query("SELECT pg_sleep(0.02)")
                .execute(&pool)
                .await
                .unwrap();
        }
        let (issue_id, run_id) =
            drive_to_verifying(&pool, &app, &sched, t, REPO, Some(pr_num), SHA_A).await;
        sched
            .record_verification_awaiting_pr(
                run_id,
                issue_id,
                &json!({"passed": true, "checks": []}),
                REPO,
                pr_num,
                SHA_A,
            )
            .await
            .unwrap();
        let watch = pr_watches::last_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap();
        append_github_pr_event(
            &pool,
            t,
            "pr.closed",
            REPO,
            pr_num,
            Some(false),
            Some(SHA_A),
            false,
        )
        .await;
        advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(30));
        assert_eq!(
            sched.pr_watch_step(watch.id, timing).await.unwrap(),
            PrWatchStep::Settled(issue_id, IssueState::Blocked)
        );
        blocked_issues.push(issue_id);
    }
    let [issue_1, issue_2, issue_3] = [blocked_issues[0], blocked_issues[1], blocked_issues[2]];

    // Ninguno tiene merge humano pendiente: la lista con lote 2 está vacía.
    assert!(sched.due_blocked_pr_closed(2).await.unwrap().is_empty());

    // Issue 1: su último evento es `pr.reopened` → no aparece.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1101,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 1101, None, None, false).await;

    // Issue 2: merge de la identidad propia (`self_actor = true`) → no aparece.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1102,
        Some(true),
        Some(SHA_A),
        true,
    )
    .await;

    // Issue 3 (el de `updated_at` más nuevo, más allá del lote de 2): merge humano → aparece solo
    // él y cierra.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        "acme/limceron",
        1103,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;

    let due = sched.due_blocked_pr_closed(2).await.unwrap();
    assert_eq!(due, vec![issue_3]);
    assert!(!due.contains(&issue_1));
    assert!(!due.contains(&issue_2));

    let settled = sched.settle_pr_closure_if_closed(issue_3).await.unwrap();
    assert!(matches!(
        settled,
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Merged,
            issue_state: IssueState::Done,
            ..
        }
    ));
    // Una vez cerrado, sale solo de la lista.
    assert!(sched.due_blocked_pr_closed(2).await.unwrap().is_empty());
}

/// 13. H2a: dos llamadas concurrentes a `settle_pr_closure_if_closed` sobre un issue
/// `blocked`/`pr_closed` con merge humano pendiente → una devuelve `Settled`, la otra `Open`,
/// ninguna `Err`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_settle_pr_closure_on_blocked_only_one_settles(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched_a = Arc::new(scheduler_with_clock(app.clone(), clock.clone()));
    let sched_b = Arc::new(scheduler_with_clock(app.clone(), clock));
    let t = tenant();
    let timing = PrWatchTiming::default();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched_a, t, REPO, Some(1201), SHA_A).await;
    sched_a
        .record_verification_awaiting_pr(
            run_id,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            1201,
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

    // Cerrar sin merge → `blocked`/`pr_closed`, luego merge humano tardío.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1201,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    assert_eq!(
        sched_a.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Blocked)
    );
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1201,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;

    // Retenemos el candado del issue para que ambas llamadas se encolen y compitan a la vez.
    let mut hold_tx = app.begin().await.unwrap();
    issues::get_for_update(&mut hold_tx, issue_id)
        .await
        .unwrap();

    let started_a = Arc::new(Notify::new());
    let started_b = Arc::new(Notify::new());

    let sa = sched_a.clone();
    let na = started_a.clone();
    let task_a = tokio::spawn(async move {
        na.notify_one();
        sa.settle_pr_closure_if_closed(issue_id).await
    });

    let sb = sched_b.clone();
    let nb = started_b.clone();
    let task_b = tokio::spawn(async move {
        nb.notify_one();
        sb.settle_pr_closure_if_closed(issue_id).await
    });

    started_a.notified().await;
    started_b.notified().await;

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

    hold_tx.commit().await.unwrap();

    let (res_a, res_b) = tokio::join!(task_a, task_b);
    let outcomes = [res_a.unwrap().unwrap(), res_b.unwrap().unwrap()];
    let settled = outcomes
        .iter()
        .filter(|o| {
            matches!(
                o,
                PrClosureSettlement::Settled {
                    watch_state: PrWatchState::Merged,
                    issue_state: IssueState::Done,
                    ..
                }
            )
        })
        .count();
    let open = outcomes
        .iter()
        .filter(|o| matches!(o, PrClosureSettlement::Open))
        .count();
    assert_eq!(settled, 1, "outcomes={outcomes:?}");
    assert_eq!(open, 1, "outcomes={outcomes:?}");
}

/// 14. H2b: issue en `verifying` con un job en cola y un `pr.closed`: una transacción toma el
/// issue (como el router) y después toca el job en cola mientras `settle_pr_closure_if_closed`
/// corre → termina sin interbloqueo (`40P01` no aparece) y el cierre queda asentado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn settle_pr_closure_does_not_deadlock_with_router_on_queued_job(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = Arc::new(scheduler_with_clock(app.clone(), clock));
    let t = tenant();

    let (issue_id, _run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1202), SHA_A).await;

    // Creamos un job en cola sobre el issue en `verifying` (escenario de evento llegado en medio).
    let mut setup_conn = app.acquire().await.unwrap();
    let issue_rec = issues::get(&mut setup_conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    let queued_job = ak_store::jobs::insert(
        &mut setup_conn,
        &ak_store::jobs::NewJob {
            tenant_id: t,
            issue_id,
            role: issue_rec.role.clone(),
            priority: issue_rec.priority,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .expect("debe crearse un job en cola");
    assert_eq!(queued_job.state, ak_domain::JobState::Queued);
    drop(setup_conn);

    // Preparamos el evento que el router adjuntará bajo el candado del issue.
    let router_ev_id = {
        let mut c = app.acquire().await.unwrap();
        let ev = event(t, "pr_comment.created");
        events::append(&mut c, &ev).await.unwrap().id()
    };

    // Llega el `pr.closed` mergeado por humano.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1202,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // El router toma primero `issues FOR UPDATE`.
    let mut router_tx = app.begin().await.unwrap();
    issues::get_for_update(&mut router_tx, issue_id)
        .await
        .unwrap();

    let started = Arc::new(Notify::new());
    let s = sched.clone();
    let n = started.clone();
    let settle_task = tokio::spawn(async move {
        n.notify_one();
        s.settle_pr_closure_if_closed(issue_id).await
    });
    started.notified().await;

    // Hito de la base: `settle_pr_closure_if_closed` bloqueado esperando el candado de `issues`.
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
        if waiting >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Ahora el router actualiza el job en cola (`issue_events::attach`), tomando el candado sobre
    // `jobs (state = 'queued')` DESPUÉS de `issues`. Sin el orden de candados de H2, esto dispara
    // un interbloqueo `40P01`.
    let attached = issue_events::attach(
        &mut router_tx,
        &Attach {
            issue_id,
            event_id: router_ev_id,
            action: Action::Update,
            rule: "pr-review-comment".into(),
            coalesce_key: None,
            window_secs: 0,
            summary: json!({ "body": "comentario concurrente" }),
            severity: Severity::Normal,
            human_mention: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(attached, issue_events::Attached::Coalesced { .. }));
    router_tx.commit().await.unwrap();

    let settled = settle_task.await.unwrap().unwrap();
    assert!(matches!(
        settled,
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Merged,
            issue_state: IssueState::Done,
            ..
        }
    ));
}

/// 15. H2c: un `pr.reopened` que entra entre la elección del candidato y la llamada SQL hace que
/// `settle_pr_closure_if_closed` deshaga el savepoint, revalide y devuelva `Open` sin error.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn settle_pr_closure_returns_open_when_pr_reopened_races_before_sql_call(pool: PgPool) {
    let app = app_pool(&pool, 6).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now);
    let sched = Arc::new(scheduler_with_clock(app.clone(), clock));
    let t = tenant();

    let (issue_id, run_id) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1203), SHA_A).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1203,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // Retenemos solo el candado de la corrida (`runs` con `progressed IS NULL`), sin tocar
    // `issues`: `settle_pr_closure_if_closed` tomará `issues`, elegirá el candidato `pr.closed`,
    // abrirá el savepoint y se detendrá dentro de `settle_pr_closure_for_issue` antes de verificar
    // `pr.reopened`.
    let mut hold_run_tx = app.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM runs WHERE id = $1 FOR UPDATE")
        .bind(run_id.as_uuid())
        .execute(&mut *hold_run_tx)
        .await
        .unwrap();

    let started = Arc::new(Notify::new());
    let s = sched.clone();
    let n = started.clone();
    let settle_task = tokio::spawn(async move {
        n.notify_one();
        s.settle_pr_closure_if_closed(issue_id).await
    });
    started.notified().await;

    // Hito de la base: la llamada SQL ya arrancó y espera el candado de `runs`.
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database()
               AND wait_event_type = 'Lock'
               AND state = 'active'
               AND query LIKE '%settle_pr_closure_for_issue%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Entra `pr.reopened` desde ingress mientras el savepoint ya tiene el candidato elegido.
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 1203, None, None, false).await;

    // Soltamos el candado de `runs`: la función SQL rechaza con 23514, Rust deshace el savepoint,
    // revalida y devuelve `Open`.
    hold_run_tx.commit().await.unwrap();

    let res = settle_task.await.unwrap().unwrap();
    assert_eq!(res, PrClosureSettlement::Open);

    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        issues::get(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        IssueState::Verifying
    );
}

/// 16. H3: desde `blocked`/`pr_closed`, si el issue tuvo dos PR (#10 con `run_1`/`SHA_A` y #11 con
/// `run_2`/`SHA_B`) y una persona reabre y mergea el #10, el registro y el evento `pr_watch.merged`
/// llevan la corrida y el commit del #10 (`run_1`, `SHA_A`), no los del #11.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn late_merge_of_earlier_pr_attributes_its_own_run_and_commit(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now = db_now(&pool).await;
    let clock = ManualClock::new(now + TimeDelta::seconds(5));
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let t = tenant();
    let timing = PrWatchTiming::default();
    let mut conn = app.acquire().await.unwrap();

    // PR #10 publicado en `run_1` con `SHA_A`, cerrado sin merge → `blocked`/`pr_closed`.
    let (issue_id, run_1) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(10), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run_1,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            10,
            SHA_A,
        )
        .await
        .unwrap();
    let watch_1 = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        10,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    assert_eq!(
        sched.pr_watch_step(watch_1.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Blocked)
    );

    // Reabrimos el issue y en `run_2` publicamos `SHA_B` en un segundo PR #11, también cerrado sin
    // mergear → `blocked`/`pr_closed`.
    sqlx::query("SELECT reopen_issue($1, 'ana')")
        .bind(issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let run_2 = next_round_to_verifying(&pool, &app, &sched, issue_id, REPO, Some(11), SHA_B).await;
    sched
        .record_verification_awaiting_pr(
            run_2,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            11,
            SHA_B,
        )
        .await
        .unwrap();
    let watch_2 = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        11,
        Some(false),
        Some(SHA_B),
        false,
    )
    .await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(30));
    assert_eq!(
        sched.pr_watch_step(watch_2.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Blocked)
    );

    // Una persona reabre y mergea el PR #10 (con commit mergeado `SHA_A`).
    append_github_pr_event(&pool, t, "pr.reopened", REPO, 10, None, None, false).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        10,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    let settled = sched.settle_pr_closure_if_closed(issue_id).await.unwrap();
    let watch_id = match settled {
        PrClosureSettlement::Settled {
            watch_id,
            watch_state: PrWatchState::Merged,
            issue_state: IssueState::Done,
        } => watch_id,
        other => panic!("esperaba cierre a done del PR #10, llegó {other:?}"),
    };

    let settled_watch = pr_watches::get(&mut conn, watch_id).await.unwrap().unwrap();
    assert_eq!(settled_watch.pr_number, 10);
    assert_eq!(settled_watch.run_id, run_1);
    assert_eq!(settled_watch.head_sha, SHA_A);

    let merged_events = events_of_kind(&pool, "pr_watch.merged").await;
    assert_eq!(merged_events.len(), 1);
    assert_eq!(merged_events[0].1["pr"], 10);
    assert_eq!(merged_events[0].1["run_id"], run_1.to_string());
    assert_eq!(merged_events[0].1["head_sha"], SHA_A);
}

/// 17. H4: una corrida cortada con `driver_outcome = 'pr_settled'` queda excluida de
/// `previous_for_issue`, `previous_driver_outcome`, `retry_profile_for_issue` y
/// `recovery_candidates`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pr_settled_run_excluded_from_previous_and_recovery_candidates(pool: PgPool) {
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
    let mut conn = app.acquire().await.unwrap();

    // Corrida 1 real: deja handoff (con `retry.profile`) y `driver_outcome = 'completed'`.
    let (issue_id, run_1) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1301), SHA_A).await;
    let handoff_1 = json!({
        "summary": "implementación completa del endpoint",
        "next_step": "atender comentarios de revisión",
        "retry": { "profile": "sonnet-fallback" }
    });
    sqlx::query("UPDATE runs SET handoff = $2, driver_outcome = 'completed' WHERE id = $1")
        .bind(run_1.as_uuid())
        .bind(&handoff_1)
        .execute(&pool)
        .await
        .unwrap();

    sched
        .record_verification_awaiting_pr(
            run_1,
            issue_id,
            &json!({"passed": true, "checks": []}),
            REPO,
            1301,
            SHA_A,
        )
        .await
        .unwrap();
    let watch = pr_watches::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .unwrap();

    // Comentario de revisión despierta al issue → corrida 2 en `leased` con `spool_ref`.
    attach_review_comment(&app, t, issue_id, REPO, 1301).await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(5));
    assert_eq!(
        sched.pr_watch_step(watch.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue_id, IssueState::Queued)
    );
    sched.schedule_actionable().await.unwrap();
    let lease_2 = sched
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .unwrap();
    let run_2 = lease_2.run_id;
    let spool_ref = "host-h4:/tmp/spool-h4";
    runs::set_spool_ref(&mut conn, run_2, spool_ref)
        .await
        .unwrap();

    // Se cierra el PR sin mergear en `leased`: `run_2` queda cortada con `pr_settled`.
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1301,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let settled = sched.settle_pr_closure_if_closed(issue_id).await.unwrap();
    assert!(matches!(
        settled,
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Closed,
            issue_state: IssueState::Blocked,
            ..
        }
    ));

    // `run_2` tiene `spool_ref` y no tiene asiento en `ledger_entries`, pero NO aparece en
    // `recovery_candidates`.
    let candidates = runs::recovery_candidates(&mut conn, spool_ref, 10)
        .await
        .unwrap();
    assert!(
        candidates.is_empty(),
        "la corrida pr_settled no debe aparecer en recovery_candidates: {candidates:?}"
    );

    // Reabrimos el issue y arrancamos corrida 3: la "anterior" sigue siendo `run_1` con su
    // handoff, su `driver_outcome` y su `retry_profile`.
    sqlx::query("SELECT reopen_issue($1, 'ana')")
        .bind(issue_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    sched.schedule_actionable().await.unwrap();
    let lease_3 = sched
        .checkout(&WorkerId::new(WORKER))
        .await
        .unwrap()
        .unwrap();
    let run_3 = lease_3.run_id;

    let prev = runs::previous_for_issue(&mut conn, issue_id, run_3)
        .await
        .unwrap()
        .expect("debe encontrar run_1 como corrida anterior");
    assert_eq!(prev.id, run_1);
    assert_eq!(prev.handoff, Some(handoff_1));

    let prev_outcome = runs::previous_driver_outcome(&mut conn, issue_id, run_3)
        .await
        .unwrap();
    assert_eq!(prev_outcome.as_deref(), Some("completed"));

    let retry_profile = runs::retry_profile_for_issue(&mut conn, issue_id)
        .await
        .unwrap();
    assert_eq!(retry_profile.as_deref(), Some("sonnet-fallback"));
}

/// 18. H5: cierre sin merge y merge por identidad propia (`self_actor = true`) durante `leased` y
/// durante `verifying`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn settle_closure_without_merge_and_self_actor_in_leased_and_verifying(pool: PgPool) {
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
    let mut conn = app.acquire().await.unwrap();

    // Caso 1: `verifying` + cierre sin merge → `watch: Closed`, `issue: Blocked/pr_closed`.
    let (issue_ver_closed, _) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1401), SHA_A).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1401,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    assert!(matches!(
        sched
            .settle_pr_closure_if_closed(issue_ver_closed)
            .await
            .unwrap(),
        PrClosureSettlement::Settled {
            watch_state: PrWatchState::Closed,
            issue_state: IssueState::Blocked,
            ..
        }
    ));
    assert_eq!(
        issues::get(&mut conn, issue_ver_closed)
            .await
            .unwrap()
            .unwrap()
            .block_reason,
        Some(BlockReason::PrClosed)
    );

    // Caso 2: `verifying` + merge por identidad propia (`self_actor = true`) → `watch: Blocked`
    // (`merged_outside_platform`), `issue: Blocked/pr_closed`.
    let (issue_ver_self, _) =
        drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1402), SHA_A).await;
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1402,
        Some(true),
        Some(SHA_A),
        true,
    )
    .await;
    let watch_ver_self = match sched
        .settle_pr_closure_if_closed(issue_ver_self)
        .await
        .unwrap()
    {
        PrClosureSettlement::Settled {
            watch_id,
            watch_state: PrWatchState::Blocked,
            issue_state: IssueState::Blocked,
        } => watch_id,
        other => panic!("esperaba bloqueo por self_actor en verifying, llegó {other:?}"),
    };
    assert_eq!(
        pr_watches::get(&mut conn, watch_ver_self)
            .await
            .unwrap()
            .unwrap()
            .reason
            .as_deref(),
        Some("merged_outside_platform")
    );

    // Casos 3 y 4: en `leased` (vuelta de revisión), cierre sin merge y merge por identidad propia.
    for (pr_num, merged, self_actor, expected_watch_state, expected_reason) in [
        (1403_i64, false, false, PrWatchState::Closed, "pr_closed"),
        (
            1404_i64,
            true,
            true,
            PrWatchState::Blocked,
            "merged_outside_platform",
        ),
    ] {
        let (issue_id, run_1) =
            drive_to_verifying(&pool, &app, &sched, t, REPO, Some(pr_num), SHA_A).await;
        sched
            .record_verification_awaiting_pr(
                run_1,
                issue_id,
                &json!({"passed": true, "checks": []}),
                REPO,
                pr_num,
                SHA_A,
            )
            .await
            .unwrap();
        let watch = pr_watches::last_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .unwrap();
        attach_review_comment(&app, t, issue_id, REPO, pr_num).await;
        advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(5));
        assert_eq!(
            sched.pr_watch_step(watch.id, timing).await.unwrap(),
            PrWatchStep::Settled(issue_id, IssueState::Queued)
        );
        sched.schedule_actionable().await.unwrap();
        let lease = sched
            .checkout(&WorkerId::new(WORKER))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.issue_id, issue_id);

        append_github_pr_event(
            &pool,
            t,
            "pr.closed",
            REPO,
            pr_num,
            Some(merged),
            Some(SHA_A),
            self_actor,
        )
        .await;
        let settled_watch_id = match sched.settle_pr_closure_if_closed(issue_id).await.unwrap() {
            PrClosureSettlement::Settled {
                watch_id,
                watch_state,
                issue_state: IssueState::Blocked,
            } if watch_state == expected_watch_state => watch_id,
            other => panic!("caso leased PR #{pr_num}: resultado inesperado {other:?}"),
        };
        assert_eq!(
            pr_watches::get(&mut conn, settled_watch_id)
                .await
                .unwrap()
                .unwrap()
                .reason
                .as_deref(),
            Some(expected_reason)
        );
        assert_eq!(
            issues::get(&mut conn, issue_id)
                .await
                .unwrap()
                .unwrap()
                .block_reason,
            Some(BlockReason::PrClosed)
        );
        let driver_outcome: Option<String> =
            sqlx::query_scalar("SELECT driver_outcome FROM runs WHERE id = $1")
                .bind(lease.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(driver_outcome.as_deref(), Some("pr_settled"));
    }
}

/// H1 (T-18c-4 r2, L-190): un error en `pr_watch_step` después de tomar candados (`issues FOR
/// UPDATE` y `pr_watches FOR UPDATE SKIP LOCKED`) debe ejecutar `rollback().await` explícito y
/// soltar los candados de inmediato; sin él, la conexión devuelta ociosa al pool retiene los
/// candados hasta ser reutilizada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pr_watch_step_error_releases_locks_explicitly(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let t = tenant();
    let clock = ManualClock::new(db_now(&pool).await);
    let sched = scheduler_with_clock(app.clone(), clock.clone());
    let timing = PrWatchTiming::default();

    // Issue 0 abre PR #1 y lo cierra en `done` con un evento `pr.closed` mergeado.
    let (issue0, run0) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1), SHA_A).await;
    sched
        .record_verification_awaiting_pr(
            run0,
            issue0,
            &json!({"passed": true, "checks": []}),
            REPO,
            1,
            SHA_A,
        )
        .await
        .unwrap();
    let watch0 = {
        let mut conn = pool.acquire().await.unwrap();
        pr_watches::last_for_issue(&mut conn, issue0)
            .await
            .unwrap()
            .unwrap()
    };
    append_github_pr_event(
        &pool,
        t,
        "pr.closed",
        REPO,
        1,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(20));
    assert_eq!(
        sched.pr_watch_step(watch0.id, timing).await.unwrap(),
        PrWatchStep::Settled(issue0, IssueState::Done)
    );

    // Issue 1 reutiliza el número de PR #1 (ya libre en `issue_active_fingerprints`) para fabricar
    // un choque de unicidad (`23505` en `pr_watches_unique_confirm_event`) en `pr_watch_step`.
    let (issue1, run1) = drive_to_verifying(&pool, &app, &sched, t, REPO, Some(1), SHA_B).await;
    sched
        .record_verification_awaiting_pr(
            run1,
            issue1,
            &json!({"passed": true, "checks": []}),
            REPO,
            1,
            SHA_B,
        )
        .await
        .unwrap();
    let watch1 = {
        let mut conn = pool.acquire().await.unwrap();
        pr_watches::last_for_issue(&mut conn, issue1)
            .await
            .unwrap()
            .unwrap()
    };
    advance_to(&clock, db_now(&pool).await + TimeDelta::seconds(40));

    // Caso A: error SQL (`23505` en `pr_watches_unique_confirm_event`) tras tomar los candados.
    // Corremos el paso en un runtime `current_thread` dedicado: al volver `block_on`, ningún
    // `ROLLBACK` diferido del `Drop` de sqlx puede correr en segundo plano. Sin `rollback().await`
    // explícito, la conexión queda en `idle in transaction (aborted)`.
    //
    // Caso B: error en Rust (`Duration::MAX` en `self.delta(...)`) tras tomar `issues FOR UPDATE`
    // y `pr_watches FOR UPDATE SKIP LOCKED`, con la transacción todavía viva (`idle in
    // transaction`). Sin `rollback().await` explícito, el candado sobre la fila del issue sigue
    // tomado y `FOR UPDATE NOWAIT` desde otra conexión falla con `55P03`.
    let app_opts = ak_store::app_options_for(&pool.connect_options()).unwrap();
    let probe_opts = (*pool.connect_options()).clone();
    let target_issue = issue1.as_uuid();
    let watch1_id = watch1.id;
    let clock_clone = clock.clone();

    std::thread::spawn(move || {
        // Caso A: error 23505 de la base.
        {
            let rt_sched = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (_app_single, err) = rt_sched.block_on({
                let app_opts = app_opts.clone();
                let clock_clone = clock_clone.clone();
                async move {
                    let app_single = ak_store::connect_with(app_opts, 1).await.unwrap();
                    let sched_single = scheduler_with_clock(app_single.clone(), clock_clone);
                    let err = sched_single
                        .pr_watch_step(watch1_id, timing)
                        .await
                        .expect_err("esperaba error 23505 por confirm_event_id repetido");
                    (app_single, err)
                }
            });
            let is_unique = matches!(
                err,
                SchedulerError::Store(StoreError::Db(ref db_err))
                    if db_err.as_database_error().and_then(|d| d.code()).as_deref() == Some("23505")
            );
            assert!(is_unique, "esperaba 23505, llegó: {err:?}");

            let rt_probe = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt_probe.block_on({
                let probe_opts = probe_opts.clone();
                async move {
                    use sqlx::Connection;
                    let mut conn = sqlx::PgConnection::connect_with(&probe_opts).await.unwrap();
                    let in_tx: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM pg_stat_activity \
                         WHERE datname = current_database() AND pid <> pg_backend_pid() \
                           AND state LIKE 'idle in transaction%'",
                    )
                    .fetch_one(&mut conn)
                    .await
                    .unwrap();
                    assert_eq!(
                        in_tx, 0,
                        "quedó una transacción abierta (idle in transaction) tras el error 23505"
                    );
                }
            });
        }

        // Caso B: error en Rust tras tomar `issues FOR UPDATE` y `pr_watches FOR UPDATE SKIP LOCKED`.
        {
            let bad_timing = PrWatchTiming {
                min_review_interval: Duration::MAX,
                ..timing
            };
            let rt_sched = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (_app_single, err) = rt_sched.block_on(async move {
                let app_single = ak_store::connect_with(app_opts, 1).await.unwrap();
                let sched_single = scheduler_with_clock(app_single.clone(), clock_clone);
                let err = sched_single
                    .pr_watch_step(watch1_id, bad_timing)
                    .await
                    .expect_err("esperaba error de intervalo fuera de rango");
                (app_single, err)
            });
            assert!(
                matches!(err, SchedulerError::DurationOutOfRange(_)),
                "esperaba DurationOutOfRange, llegó: {err:?}"
            );

            let rt_probe = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let locked_id: Uuid = rt_probe.block_on(async move {
                use sqlx::Connection;
                let mut conn = sqlx::PgConnection::connect_with(&probe_opts).await.unwrap();
                let mut probe = conn.begin().await.unwrap();
                let id: Uuid = sqlx::query_scalar(
                    "SELECT id FROM issues WHERE id = $1 FOR UPDATE NOWAIT",
                )
                .bind(target_issue)
                .fetch_one(&mut *probe)
                .await
                .expect(
                    "el candado de la fila del issue quedó tomado tras el error de pr_watch_step",
                );
                probe.rollback().await.unwrap();
                id
            });
            assert_eq!(locked_id, target_issue);
        }
    })
    .join()
    .unwrap();
}
