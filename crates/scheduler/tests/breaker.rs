#![forbid(unsafe_code)]
//! E5-S3: circuit breaker por issue y por rol. Todo entra como la aplicación; el reset lleva
//! la identidad de un humano.

mod common;

use std::time::Duration;

use ak_domain::{HumanId, IssueId, IssueState, RunId, TenantId};
use ak_scheduler::{BreakerConfig, JobOutcome, Scheduler, WorkerId};
use ak_store::PgPool;
use ak_store::issues::{self, PauseReason, RequeueReason};
use ak_store::pauses::{self, RolePauseReason};
use common::{ROLE, app_pool, config, issue_from_event, tenant};

fn sqlstate(err: &ak_store::StoreError) -> Option<String> {
    match err {
        ak_store::StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

fn scheduler(app: &PgPool, breaker: BreakerConfig) -> Scheduler {
    // Leases holgados: tres vencimientos no agotan el job (el breaker corta antes).
    let mut config = config(Duration::from_secs(60), Duration::from_secs(10), 10);
    config.default_breaker = breaker;
    common::scheduler(app.clone(), config)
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

/// Una corrida del issue que termina por infraestructura: vuelve a `queued` sin avanzar.
async fn run_without_progress(scheduler: &Scheduler) -> ak_scheduler::Finished {
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("hay un job listo");
    scheduler.start_run(&lease).await.unwrap();
    scheduler
        .finish(&lease, JobOutcome::InfraFailure)
        .await
        .unwrap()
}

/// Criterio 1: tres corridas seguidas sin cambio de estado (N=3) → al terminar la tercera, el
/// issue pasa a `paused` con motivo `no_progress` y se notifica (`breaker.tripped`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn three_runs_without_progress_pause_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app, BreakerConfig::default());
    let id = issue_from_event(&app, tenant()).await;

    for _ in 0..2 {
        let finished = run_without_progress(&scheduler).await;
        assert_eq!(finished.issue, IssueState::Queued);
        assert_eq!(finished.paused_by_breaker, None);
    }
    let third = run_without_progress(&scheduler).await;

    assert_eq!(third.issue, IssueState::Paused);
    assert_eq!(third.paused_by_breaker, Some(PauseReason::NoProgress));
    let paused = issue(&app, id).await;
    assert_eq!(
        (paused.state, paused.pause_reason),
        (IssueState::Paused, Some(PauseReason::NoProgress))
    );
    let tripped = events_of(&pool, "breaker.tripped").await;
    assert_eq!(tripped.len(), 1);
    assert_eq!(tripped[0]["scope"], "issue");
    assert_eq!(tripped[0]["reason"], "no_progress");
    assert_eq!(scheduler.metrics().breaker_trips_total.get(), 1);
    assert!(
        scheduler
            .metrics()
            .render()
            .unwrap()
            .contains("breaker_trips_total 1")
    );
    // Pausado no gasta: ni job nuevo ni checkout del job que quedó en la cola.
    assert!(scheduler.schedule_actionable().await.unwrap().is_empty());
    assert!(
        scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);
}

/// El mismo disparador por el camino de la verificación: la corrida termina, la verificación
/// la rechaza y el issue vuelve a `queued` (el progreso se decide al verificar).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn failed_verifications_count_as_runs_without_progress(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app, BreakerConfig::default());
    let t = tenant();
    let id = issue_from_event(&app, t).await;
    // Topes del issue holgados: corta el breaker, no `max_attempts`.
    sqlx::query("UPDATE issues SET max_attempts = 10 WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let mut last = IssueState::Queued;
    for _ in 0..3 {
        scheduler.schedule_actionable().await.unwrap();
        let lease = scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .unwrap();
        scheduler.start_run(&lease).await.unwrap();
        scheduler
            .finish(&lease, JobOutcome::Completed)
            .await
            .unwrap();
        last = scheduler.verification_failed(id).await.unwrap();
    }
    assert_eq!(last, IssueState::Paused);
    assert_eq!(
        issue(&app, id).await.pause_reason,
        Some(PauseReason::NoProgress)
    );
}

/// N fallos consecutivos del issue, con el disparador de progreso apagado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn consecutive_failures_pause_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let breaker = BreakerConfig {
        issue_no_progress_runs: None,
        issue_consecutive_failures: Some(2),
        ..BreakerConfig::disabled()
    };
    let scheduler = scheduler(&app, breaker);
    let id = issue_from_event(&app, tenant()).await;
    run_without_progress(&scheduler).await;
    let second = run_without_progress(&scheduler).await;
    assert_eq!(
        second.paused_by_breaker,
        Some(PauseReason::ConsecutiveFailures)
    );
    assert_eq!(issue(&app, id).await.state, IssueState::Paused);
}

/// Criterio 3: el reset manual deja `breaker.reset` con el actor y el issue vuelve a `queued`.
/// Sin humano no hay reset, y la aplicación no lo puede hacer con un UPDATE.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn manual_reset_records_the_actor_and_requeues_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = scheduler(&app, BreakerConfig::default());
    let id = issue_from_event(&app, tenant()).await;
    for _ in 0..3 {
        run_without_progress(&scheduler).await;
    }
    assert_eq!(issue(&app, id).await.state, IssueState::Paused);
    let mut conn = app.acquire().await.unwrap();

    let err = sqlx::query("UPDATE issues SET state = 'queued', pause_reason = NULL WHERE id = $1")
        .bind(id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("42501")
    );
    // El reset es poder humano: la aplicación no lo tiene, ni con un "humano" inventado (D4).
    let err = issues::reset_breaker(&mut conn, id, &HumanId::new("bot"))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    // El operador (en los tests, el dueño, que lo tiene) sí, y siempre con un humano.
    let mut operator = pool.acquire().await.unwrap();
    assert!(
        issues::reset_breaker(&mut operator, id, &HumanId::new("  "))
            .await
            .is_err()
    );

    let state = issues::reset_breaker(&mut operator, id, &HumanId::new("ana"))
        .await
        .unwrap();

    assert_eq!(state, IssueState::Queued);
    let reset = issue(&app, id).await;
    assert_eq!(reset.state, IssueState::Queued);
    assert_eq!(reset.pause_reason, None);
    assert_eq!(reset.requeue_reason, Some(RequeueReason::Reset));
    assert!(reset.breaker_reset_at.is_some());
    let events = events_of(&pool, "breaker.reset").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["human"], "ana");
    assert_eq!(events[0]["scope"], "issue");
    assert_eq!(events[0]["reason"], "no_progress");
    drop(conn);

    // Vuelve a correr; las corridas anteriores al reset ya no cuentan.
    let finished = run_without_progress(&scheduler).await;
    assert_eq!(finished.issue, IssueState::Queued);
    // Un issue que no está pausado por el breaker no se "resetea".
    let mut operator = pool.acquire().await.unwrap();
    assert!(
        issues::reset_breaker(&mut operator, id, &HumanId::new("ana"))
            .await
            .is_err()
    );
}

/// Criterio 2: una corrida con 4× el p95 del rol → el rol pasa a `paused` con motivo
/// `token_spike` y nadie toma sus jobs hasta un reset humano.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn token_spike_pauses_the_role_until_a_human_resets_it(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let breaker = BreakerConfig {
        token_spike_factor: Some(3),
        p95_window: 50,
        p95_min_samples: 5,
        ..BreakerConfig::disabled()
    };
    let scheduler = scheduler(&app, breaker);
    let t = tenant();
    let worker = WorkerId::new("w");
    let run = |weighted: i64| {
        let scheduler = scheduler.clone();
        let app = app.clone();
        let worker = worker.clone();
        async move {
            issue_from_event(&app, t).await;
            scheduler.schedule_actionable().await.unwrap();
            let lease = scheduler.checkout(&worker).await.unwrap().unwrap();
            scheduler.start_run(&lease).await.unwrap();
            spend(&app, t, lease.run_id, weighted).await;
            scheduler
                .finish(&lease, JobOutcome::Completed)
                .await
                .unwrap();
            scheduler.verification_passed(lease.issue_id).await.unwrap();
        }
    };
    for w in [900, 1_000, 1_000, 1_100, 1_000, 950] {
        run(w).await;
    }
    assert!(events_of(&pool, "breaker.tripped").await.is_empty());

    run(4_200).await;

    let tripped = events_of(&pool, "breaker.tripped").await;
    assert_eq!(tripped.len(), 1, "{tripped:?}");
    assert_eq!(tripped[0]["scope"], "role");
    assert_eq!(tripped[0]["reason"], "token_spike");
    assert_eq!(tripped[0]["details"]["run_weighted"], 4_200);
    let mut conn = app.acquire().await.unwrap();
    let now = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let active = pauses::active(&mut conn, t, now).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(
        (active[0].role.as_str(), active[0].reason),
        (ROLE, RolePauseReason::TokenSpike)
    );
    assert_eq!(scheduler.metrics().breaker_trips_total.get(), 1);
    drop(conn);

    // Trabajo nuevo del rol: el job se crea pero el checkout (SQL) no lo toma.
    issue_from_event(&app, t).await;
    assert_eq!(scheduler.schedule_actionable().await.unwrap().len(), 1);
    assert!(scheduler.checkout(&worker).await.unwrap().is_none());
    assert_eq!(scheduler.metrics().wakes_idle_total.get(), 0);

    // La aplicación no levanta la pausa sola: ni UPDATE ni DELETE.
    for sql in [
        "UPDATE role_pauses SET cleared_at = now(), cleared_by = 'app'",
        "DELETE FROM role_pauses",
    ] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("42501"),
            "{sql}"
        );
    }
    let err = sqlx::query(
        "INSERT INTO role_pauses (tenant_id, role, reason, cleared_at, cleared_by)
         VALUES ($1, 'x', 'token_spike', now(), 'app')",
    )
    .bind(t.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("23514")
    );

    let mut conn = app.acquire().await.unwrap();
    let err = pauses::reset_breaker(&mut conn, t, ROLE, &HumanId::new("bot"))
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    let mut conn = pool.acquire().await.unwrap();
    let cleared = pauses::reset_breaker(&mut conn, t, ROLE, &HumanId::new("ana"))
        .await
        .unwrap();
    assert_eq!(cleared, 1);
    let reset = events_of(&pool, "breaker.reset").await;
    assert_eq!(reset.len(), 1);
    assert_eq!(
        (reset[0]["scope"].as_str(), reset[0]["human"].as_str()),
        (Some("role"), Some("ana"))
    );
    assert!(scheduler.checkout(&worker).await.unwrap().is_some());
}

/// N corridas fallidas seguidas del rol (de issues distintos) pausan el rol.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn consecutive_role_failures_pause_the_role(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let breaker = BreakerConfig {
        role_consecutive_failures: Some(2),
        ..BreakerConfig::disabled()
    };
    let scheduler = scheduler(&app, breaker);
    let t = tenant();
    for _ in 0..2 {
        issue_from_event(&app, t).await;
        scheduler.schedule_actionable().await.unwrap();
        let lease = scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .unwrap();
        scheduler.start_run(&lease).await.unwrap();
        scheduler.finish(&lease, JobOutcome::Failed).await.unwrap();
    }
    let tripped = events_of(&pool, "breaker.tripped").await;
    assert_eq!(tripped.len(), 1);
    assert_eq!(tripped[0]["reason"], "consecutive_failures");
    let mut conn = app.acquire().await.unwrap();
    let now = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert!(pauses::is_paused(&mut conn, t, ROLE, now).await.unwrap());
}

/// T-08 (ADR-0074 §3, H37): `JobOutcome::RepoUnavailable` no cuenta para el breaker, programa
/// `jobs.not_before = ahora + retry_after` y, al agotar los intentos, bloquea el issue con
/// `repo_unavailable` y emite `job.failed` con `reason = "repo_unavailable"`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repo_unavailable_skips_breaker_sets_not_before_and_blocks_on_exhaustion(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let clock = ak_scheduler::ManualClock::new(now);
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 2);
    // Breaker más estricto que `max_attempts`: si contara, pausaría antes de agotar.
    cfg.default_breaker = BreakerConfig {
        issue_no_progress_runs: Some(1),
        role_consecutive_failures: Some(1),
        ..BreakerConfig::disabled()
    };
    let scheduler =
        common::scheduler(app.clone(), cfg).with_clock(ak_scheduler::Clock::Manual(clock.clone()));
    let id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    // Intentos 0 y 1: vuelven a la cola con `not_before`, sin disparar breaker.
    for _ in 0..2 {
        let lease = scheduler
            .checkout(&WorkerId::new("w"))
            .await
            .unwrap()
            .expect("job listo");
        scheduler.start_run(&lease).await.unwrap();
        let finished = scheduler
            .finish(
                &lease,
                JobOutcome::RepoUnavailable {
                    retry_after: Duration::from_secs(45),
                },
            )
            .await
            .unwrap();
        assert_eq!(finished.issue, IssueState::Queued);
        assert_eq!(finished.paused_by_breaker, None);
        // Antes de vencer `not_before`, el checkout no devuelve el job.
        assert!(
            scheduler
                .checkout(&WorkerId::new("w"))
                .await
                .unwrap()
                .is_none()
        );
        clock.advance(Duration::from_secs(46));
    }

    // Intento 2 (tercera corrida con `max_attempts = 2`): agota y bloquea con `repo_unavailable`.
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo tras backoff");
    scheduler.start_run(&lease).await.unwrap();
    let finished = scheduler
        .finish(
            &lease,
            JobOutcome::RepoUnavailable {
                retry_after: Duration::from_secs(120),
            },
        )
        .await
        .unwrap();
    assert_eq!(finished.issue, IssueState::Blocked);
    assert_eq!(finished.paused_by_breaker, None);

    let blocked = issue(&app, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (
            IssueState::Blocked,
            Some(ak_store::issues::BlockReason::RepoUnavailable)
        )
    );
    assert!(events_of(&pool, "breaker.tripped").await.is_empty());
    let failed = events_of(&pool, "job.failed").await;
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0]["reason"], "repo_unavailable");
}

/// T-09b (ADR-0074 §4): `finish_repo_save_failed` valida argumentos antes de tocar la base,
/// rechaza `finish(JobOutcome::RepoSaveFailed)`, cierra job/corrida/issue en una transacción,
/// emite `repo.save_failed` con el payload exacto (sin texto de git), cuenta para el breaker y
/// rechaza un lease perdido con `LeaseLost`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn finish_repo_save_failed_validates_closes_emits_and_counts_for_breaker(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.default_breaker = BreakerConfig {
        role_consecutive_failures: Some(1),
        ..BreakerConfig::disabled()
    };
    let scheduler = common::scheduler(app.clone(), cfg);
    let id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();

    // `finish(JobOutcome::RepoSaveFailed)` se rechaza sin cerrar la corrida.
    let err = scheduler
        .finish(&lease, JobOutcome::RepoSaveFailed)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ak_scheduler::SchedulerError::RepoSaveFailedDedicated { .. }
        ),
        "{err:?}"
    );

    // Argumentos inválidos rechazados sin tocar la base.
    let too_long_repo = "a".repeat(201);
    for bad_repo in [
        "",
        "acme/#evil",
        "repo con espacios",
        "a\nb",
        too_long_repo.as_str(),
    ] {
        let err = scheduler
            .finish_repo_save_failed(&lease, bad_repo, "unrelated_history")
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ak_scheduler::SchedulerError::InvalidArgument { field: "repo", .. }
            ),
            "repo={bad_repo:?} devolvió {err:?}"
        );
    }
    let too_long_code = "a".repeat(41);
    for bad_code in [
        "",
        "BadCase",
        "1digit",
        "with-dash",
        "with space",
        too_long_code.as_str(),
    ] {
        let err = scheduler
            .finish_repo_save_failed(&lease, "acme/demo", bad_code)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ak_scheduler::SchedulerError::InvalidArgument { field: "code", .. }
            ),
            "code={bad_code:?} devolvió {err:?}"
        );
    }
    assert_eq!(issue(&app, id).await.state, IssueState::Leased);
    assert!(events_of(&pool, "repo.save_failed").await.is_empty());

    // Cierre válido: job failed, corrida failed, issue blocked/repo_save_failed, evento y breaker.
    let finished = scheduler
        .finish_repo_save_failed(&lease, "acme/demo", "unrelated_history")
        .await
        .unwrap();
    assert_eq!(finished.job, ak_domain::JobState::Failed);
    assert_eq!(finished.issue, IssueState::Blocked);
    let role_paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_pauses WHERE role = $1 AND cleared_at IS NULL)",
    )
    .bind(&lease.role)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        role_paused,
        "debe contar para el breaker del rol igual que CredentialDenied"
    );

    let blocked = issue(&app, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (
            IssueState::Blocked,
            Some(ak_store::issues::BlockReason::RepoSaveFailed)
        )
    );
    let mut conn = app.acquire().await.unwrap();
    let run = ak_store::runs::get(&mut conn, lease.run_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, ak_domain::RunState::Failed);
    assert_eq!(run.outcome, Some(ak_store::runs::RunOutcome::Failed));

    // Evento `repo.save_failed` con payload exacto y dedupe `repo.save_failed:<run_id>`.
    let rows: Vec<(String, uuid::Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT dedupe_key, correlation_id, payload FROM events WHERE kind = 'repo.save_failed'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, format!("repo.save_failed:{}", lease.run_id));
    assert_eq!(rows[0].1, blocked.correlation_id.as_uuid());
    let obj = rows[0].2.as_object().unwrap();
    assert_eq!(obj.len(), 6, "payload no debe tener campos extra: {obj:?}");
    assert_eq!(obj["issue_id"], serde_json::json!(id));
    assert_eq!(obj["run_id"], serde_json::json!(lease.run_id));
    assert_eq!(obj["job_id"], serde_json::json!(lease.job_id));
    assert_eq!(obj["role"], serde_json::json!(lease.role));
    assert_eq!(obj["repo"], serde_json::json!("acme/demo"));
    assert_eq!(obj["reason"], serde_json::json!("unrelated_history"));
    assert!(!events_of(&pool, "breaker.tripped").await.is_empty());

    // Con el lease ya cerrado, un segundo cierre devuelve `LeaseLost`.
    let err = scheduler
        .finish_repo_save_failed(&lease, "acme/demo", "unrelated_history")
        .await
        .unwrap_err();
    assert!(
        matches!(err, ak_scheduler::SchedulerError::LeaseLost { .. }),
        "{err:?}"
    );
}

/// T-09b (ADR-0074 §4): las columnas `runs.workspace_repo` y `runs.saved_commit` nacen vacías,
/// son de escritura única y la sesión de la aplicación (`app_options_for`, nunca `SET ROLE`)
/// puede escribirlas una sola vez y recibe `check_violation` al intentar alterarlas o insertar
/// con valor inicial.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runs_workspace_repo_and_saved_commit_are_write_once_for_app(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let scheduler = common::scheduler(
        app.clone(),
        config(Duration::from_secs(60), Duration::from_secs(10), 3),
    );
    let _id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();

    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        ak_store::runs::workspace_repo(&mut conn, lease.run_id)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        ak_store::runs::saved_commit(&mut conn, lease.run_id)
            .await
            .unwrap(),
        None
    );

    // `workspace_repo` vacío o > 100 caracteres falla el CHECK.
    assert!(
        ak_store::runs::set_workspace_repo(&mut conn, lease.run_id, "")
            .await
            .is_err()
    );
    assert!(
        ak_store::runs::set_workspace_repo(&mut conn, lease.run_id, &"a".repeat(101))
            .await
            .is_err()
    );
    // Primera escritura pasa; reescritura con otro valor falla.
    ak_store::runs::set_workspace_repo(&mut conn, lease.run_id, "acme/demo")
        .await
        .unwrap();
    assert_eq!(
        ak_store::runs::workspace_repo(&mut conn, lease.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some("acme/demo")
    );
    assert!(
        ak_store::runs::set_workspace_repo(&mut conn, lease.run_id, "acme/other")
            .await
            .is_err()
    );

    // `saved_commit` exige 40 hex minúscula; primera escritura pasa; reescritura falla.
    assert!(
        ak_store::runs::set_saved_commit(&mut conn, lease.run_id, "not-a-sha")
            .await
            .is_err()
    );
    let sha1 = "a".repeat(40);
    let sha2 = "b".repeat(40);
    ak_store::runs::set_saved_commit(&mut conn, lease.run_id, &sha1)
        .await
        .unwrap();
    assert_eq!(
        ak_store::runs::saved_commit(&mut conn, lease.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(sha1.as_str())
    );
    assert!(
        ak_store::runs::set_saved_commit(&mut conn, lease.run_id, &sha2)
            .await
            .is_err()
    );

    // INSERT directo con `workspace_repo` o `saved_commit` no nulo falla el trigger.
    let ins_err = sqlx::query(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
            started_at, workspace_repo)
         VALUES ($1, $2, $3, $4, 'w', 'leased'::issue_state, now(), 'acme/demo')",
    )
    .bind(lease.tenant_id.as_uuid())
    .bind(lease.job_id.as_uuid())
    .bind(lease.issue_id.as_uuid())
    .bind(&lease.role)
    .execute(&mut *conn)
    .await
    .unwrap_err();
    let db_err = ins_err.as_database_error().expect("error de Postgres");
    assert_eq!(db_err.code().as_deref(), Some("23514"));
}

/// T-09d (ADR-0074 §4): un `repo_save_failed` tras una herramienta larga bloquea el issue sin
/// disparar el breaker del rol: la corrida dueña ya cerró `finished`/`awaiting_tool` y el issue
/// bloqueado no vuelve a despertar ni a gastar tokens.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn complete_tool_job_save_failed_does_not_trip_role_breaker(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.default_breaker = BreakerConfig {
        role_consecutive_failures: Some(1),
        ..BreakerConfig::disabled()
    };
    let scheduler = common::scheduler(app.clone(), cfg);
    let id = issue_from_event(&app, tenant()).await;
    scheduler.schedule_actionable().await.unwrap();

    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    {
        let mut conn = app.acquire().await.unwrap();
        ak_store::runs::set_handoff(
            &mut conn,
            lease.run_id,
            &serde_json::json!({ "next_step": "esperar" }),
        )
        .await
        .unwrap();
    }
    let ak_scheduler::tools::ToolFinish::Requested { tool_job, .. } = scheduler
        .finish_awaiting_tool(
            &lease,
            &ak_scheduler::tools::ToolRequest {
                job_ref: "lt-0123456789abcdef".into(),
                name: "suite".into(),
                command: "echo ok".into(),
                artifact_hash: "0".repeat(64),
                rtk_filter: None,
                spool_ref: "host:/ws".into(),
                timeout: Duration::from_secs(60),
                grace: Duration::from_secs(60),
            },
        )
        .await
        .unwrap()
    else {
        panic!("tope inesperado")
    };
    assert!(scheduler.start_tool_job(tool_job, "w").await.unwrap());
    let outcome = ak_store::tool_jobs::ToolOutcome {
        state: ak_store::tool_jobs::ToolJobState::Completed,
        exit_code: Some(0),
        summary: Some("ok\n".into()),
        summary_lines: Some(1),
        log_ref: None,
        log_bytes: Some(3),
        log_truncated: Some(false),
        recall_hash: None,
        detail: None,
        saved_commit: None,
    };
    assert!(
        scheduler
            .complete_tool_job_save_failed(
                tool_job,
                "w",
                &outcome,
                "acme/demo",
                "unsafe_git_layout"
            )
            .await
            .unwrap()
    );

    let blocked = issue(&app, id).await;
    assert_eq!(
        (blocked.state, blocked.block_reason),
        (
            IssueState::Blocked,
            Some(ak_store::issues::BlockReason::RepoSaveFailed)
        )
    );
    let role_paused: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_pauses WHERE role = $1 AND cleared_at IS NULL)",
    )
    .bind(&lease.role)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !role_paused,
        "fallar el guardado tras una herramienta no dispara el breaker del rol"
    );
    assert!(events_of(&pool, "breaker.tripped").await.is_empty());
    assert_eq!(events_of(&pool, "repo.save_failed").await.len(), 1);
}
