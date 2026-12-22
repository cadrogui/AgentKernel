#![forbid(unsafe_code)]
//! Contrato SQL y del scheduler para `runs.published_commit` y `block_verification_push_failed`
//! (T-16b, ADR-0074 §5.3): columna de escritura única, bloqueo atómico desde `verifying`
//! (`push_failed`), guarda que impide a la app fijar `push_failed` por fuera, revocación de
//! credenciales de publicación vigentes al borrarse el lease, no cuenta para el breaker y evento
//! `repo.push_failed`.

mod common;

use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueEvent, IssueId, IssueState, TenantId};
use ak_scheduler::{JobOutcome, Scheduler, SchedulerError, WorkerId};
use ak_store::issues::{self, BlockReason};
use ak_store::{PgPool, api_keys, events, runs, verifications};
use common::{app_pool, config};
use uuid::Uuid;

fn scheduler_with_tight_breaker(pool: PgPool) -> Scheduler {
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    cfg.default_breaker.issue_no_progress_runs = Some(1);
    cfg.default_breaker.issue_consecutive_failures = Some(1);
    cfg.default_breaker.role_consecutive_failures = Some(1);
    common::scheduler(pool, cfg)
}

async fn setup_verifying_issue(app: &PgPool, sched: &Scheduler) -> (IssueId, ak_domain::RunId) {
    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: "dev".into(),
        title: "issue en verifying para push_failed".into(),
        body: "cuerpo".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some("acme/api".into()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::request(&mut conn, &req).await.unwrap();
    drop(conn);

    sched.schedule_actionable().await.unwrap();
    let lease = sched
        .checkout(&WorkerId::new("w1"))
        .await
        .unwrap()
        .expect("lease");
    assert_eq!(lease.issue_id, issue.id);
    sched.start_run(&lease).await.unwrap();

    let mut conn = app.acquire().await.unwrap();
    runs::set_workspace_repo(&mut conn, lease.run_id, "acme/api")
        .await
        .unwrap();
    drop(conn);

    let finished = sched.finish(&lease, JobOutcome::Completed).await.unwrap();
    assert_eq!(finished.issue, IssueState::Verifying);
    (issue.id, lease.run_id)
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn published_commit_is_write_once_lease_bound_and_validates_sha1(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let sched = scheduler_with_tight_breaker(app.clone());
    let (_issue_id, run_id) = setup_verifying_issue(&app, &sched).await;

    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::published_commit(&mut conn, run_id).await.unwrap(),
        None
    );

    let sha1 = "a".repeat(40);
    let sha2 = "b".repeat(40);

    // H9: la app NO puede hacer UPDATE directo sobre `runs.published_commit` (42501).
    let direct_err = sqlx::query("UPDATE runs SET published_commit = $2 WHERE id = $1")
        .bind(run_id.as_uuid())
        .bind(&sha1)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(
        direct_err
            .as_database_error()
            .and_then(|d| d.code())
            .as_deref(),
        Some("42501"),
        "{direct_err}"
    );

    // Formato inválido rechazado por `record_published_commit`.
    let err = runs::record_published_commit(&mut conn, run_id, "w1", "no-es-sha")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("commit inválido"), "{err}");

    // H9: otro worker (sin lease propio) recibe `false` y no escribe nada.
    assert!(
        !runs::record_published_commit(&mut conn, run_id, "otro-worker", &sha1)
            .await
            .unwrap()
    );
    assert_eq!(
        runs::published_commit(&mut conn, run_id).await.unwrap(),
        None
    );

    // Con lease vivo de `w1`: escribe `sha1` y repetir el mismo SHA es idempotente.
    assert!(
        runs::record_published_commit(&mut conn, run_id, "w1", &sha1)
            .await
            .unwrap()
    );
    assert!(
        runs::record_published_commit(&mut conn, run_id, "w1", &sha1)
            .await
            .unwrap()
    );
    assert_eq!(
        runs::published_commit(&mut conn, run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(sha1.as_str())
    );
    let rec = runs::get(&mut conn, run_id).await.unwrap().unwrap();
    assert_eq!(rec.published_commit.as_deref(), Some(sha1.as_str()));

    // Escritura única: cambiar a otro SHA falla.
    let err = runs::record_published_commit(&mut conn, run_id, "w1", &sha2)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("escritura única"), "{err}");

    // H9: con lease vencido o borrado, `record_published_commit` devuelve `false` sin escribir.
    let (_issue2, run2) = setup_verifying_issue(&app, &sched).await;
    sqlx::query(
        "UPDATE verification_leases SET lease_until = now() - interval '5 seconds' WHERE run_id = $1",
    )
    .bind(run2.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    assert!(
        !runs::record_published_commit(&mut conn, run2, "w1", &sha1)
            .await
            .unwrap()
    );
    assert_eq!(runs::published_commit(&mut conn, run2).await.unwrap(), None);

    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(run2.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !runs::record_published_commit(&mut conn, run2, "w1", &sha1)
            .await
            .unwrap()
    );
    assert_eq!(runs::published_commit(&mut conn, run2).await.unwrap(), None);

    // INSERT directo con `published_commit` no nulo falla el trigger.
    let err = sqlx::query(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id,
            issue_state_at_start, started_at, published_commit)
         SELECT tenant_id, job_id, issue_id, role, worker_id,
            issue_state_at_start, now(), $2
         FROM runs WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .bind(&sha1)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("published_commit nace vacío"),
        "{err}"
    );
}

/// H8: `block_verification_push_failed` rechaza bloquear si `p_repo` no coincide con
/// `runs.workspace_repo` o si la corrida ya tiene `published_commit` registrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn block_verification_push_failed_rejects_repo_mismatch_and_already_published(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let sched = scheduler_with_tight_breaker(app.clone());
    let (issue_id, run_id) = setup_verifying_issue(&app, &sched).await;
    let commit = "1234567890abcdef1234567890abcdef12345678";
    let fail_verdict = serde_json::json!({
        "passed": false,
        "checks": [{
            "name": "publish",
            "kind": "publish",
            "passed": false,
            "reason": "push_failed",
            "evidence": { "error": "non_fast_forward" }
        }]
    });

    // 1. `p_repo` distinto de `runs.workspace_repo` (`acme/api`) → error, sin bloquear el issue.
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/otro",
            commit,
            "non_fast_forward",
            1,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("workspace_repo"), "{err}");

    // 2. Una vez registrado `published_commit`, `block_verification_push_failed` se rechaza para
    //    motivos que no empiezan con `pr_`.
    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            runs::record_published_commit(&mut conn, run_id, "w1", commit)
                .await
                .unwrap()
        );
    }
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "non_fast_forward",
            1,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("published_commit"), "{err}");

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Verifying);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn block_verification_push_failed_contract_guards_breaker_and_reopen(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let sched = scheduler_with_tight_breaker(app.clone());
    let (issue_id, run_id) = setup_verifying_issue(&app, &sched).await;
    let commit = "1234567890abcdef1234567890abcdef12345678";

    // 1. La app NO puede fijar `block_reason = 'push_failed'` directamente en SQL (42501).
    let direct_err = sqlx::query(
        "UPDATE issues SET state = 'blocked', block_reason = 'push_failed' WHERE id = $1",
    )
    .bind(issue_id.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        direct_err
            .as_database_error()
            .and_then(|d| d.code())
            .as_deref(),
        Some("42501"),
        "{direct_err}"
    );

    // 2. `issues::apply(Block)` desde `verifying` sigue rechazado por la app.
    let mut conn = app.acquire().await.unwrap();
    let apply_err = issues::apply(&mut conn, issue_id, IssueEvent::Block)
        .await
        .unwrap_err();
    assert!(
        apply_err.to_string().contains("block_for_secret_detected"),
        "{apply_err}"
    );
    drop(conn);

    // 3. Validaciones de argumentos antes de tocar SQL.
    let bad_verdict = serde_json::json!({ "passed": true, "checks": [] });
    assert!(
        sched
            .block_verification_push_failed(
                run_id,
                issue_id,
                &bad_verdict,
                "acme/api",
                commit,
                "non_fast_forward",
                1,
                None,
            )
            .await
            .is_err()
    );
    let fail_verdict = serde_json::json!({
        "passed": false,
        "checks": [{
            "name": "publish",
            "kind": "publish",
            "passed": false,
            "reason": "push_failed",
            "evidence": {
                "repo": "acme/api",
                "branch": format!("ak/issue-{issue_id}"),
                "commit": commit,
                "error": "non_fast_forward",
                "attempts": 1
            }
        }]
    });
    assert!(matches!(
        sched
            .block_verification_push_failed(
                run_id,
                issue_id,
                &fail_verdict,
                "acme/api",
                "bad-sha",
                "non_fast_forward",
                1,
                None,
            )
            .await,
        Err(SchedulerError::InvalidArgument {
            field: "commit",
            ..
        })
    ));
    assert!(matches!(
        sched
            .block_verification_push_failed(
                run_id,
                issue_id,
                &fail_verdict,
                "acme/api",
                commit,
                "BAD REASON!",
                1,
                None,
            )
            .await,
        Err(SchedulerError::InvalidArgument {
            field: "reason",
            ..
        })
    ));

    // 4. Camino feliz: consume lease, guarda veredicto, bloquea `push_failed`, fija
    //    `runs.progressed = false` sin breaker y emite `repo.push_failed`.
    let state = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "non_fast_forward",
            1,
            None,
        )
        .await
        .unwrap();
    assert_eq!(state, IssueState::Blocked);

    // 5. Segunda llamada sin lease → VerificationLost.
    assert!(matches!(
        sched
            .block_verification_push_failed(
                run_id,
                issue_id,
                &fail_verdict,
                "acme/api",
                commit,
                "non_fast_forward",
                1,
                None,
            )
            .await,
        Err(SchedulerError::VerificationLost { .. })
    ));

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
    assert_eq!(stored.requeue_reason, None);

    let lease_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verification_leases WHERE run_id = $1")
            .bind(run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(lease_count, 0);

    let ver = verifications::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .expect("veredicto");
    assert!(!ver.passed);
    assert_eq!(ver.verdict["checks"][0]["reason"], "push_failed");

    let run = runs::get(&mut conn, run_id).await.unwrap().unwrap();
    assert_eq!(run.progressed, Some(false));
    assert_eq!(run.published_commit, None);

    // Breaker NO disparó pausa del rol.
    let role_pauses: i64 = sqlx::query_scalar("SELECT count(*) FROM role_pauses")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role_pauses, 0);

    // Evento `repo.push_failed` emitido con los campos exactos.
    let evs = events::read_after(&mut conn, 0, 100).await.unwrap();
    let ev = evs
        .iter()
        .find(|e| e.event.kind.as_str() == "repo.push_failed")
        .expect("evento repo.push_failed");
    assert_eq!(ev.event.payload["repo"], "acme/api");
    assert_eq!(ev.event.payload["branch"], format!("ak/issue-{issue_id}"));
    assert_eq!(ev.event.payload["commit"], commit);
    assert_eq!(ev.event.payload["reason"], "non_fast_forward");
    assert_eq!(ev.event.payload["attempts"], 1);
    assert_eq!(ev.event.payload["role"], "dev");

    // Reapertura humana con key `operate` funciona.
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let key_secret = "secreto-reopen-push-failed-001";
    let prefix = "a1b2c3d4e5f60002";
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(key_secret)
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut aconn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut aconn,
        &api_keys::NewApiKey {
            tenant_id: TenantId::INTERNAL,
            prefix: prefix.into(),
            secret_sha256: sha,
            owner: "ana".into(),
            label: "ops".into(),
            scopes: vec!["operate".into()],
        },
    )
    .await
    .unwrap();
    drop(aconn);

    let reopened = issues::reopen_with_key(
        &mut conn,
        issue_id,
        prefix,
        key_secret,
        Some("rebaseado el remoto"),
    )
    .await
    .unwrap();
    assert_eq!(reopened, IssueState::Queued);
}

/// T-17b: la redefinición de `block_verification_push_failed` admite bloquear con
/// `runs.published_commit` ya registrado únicamente cuando el motivo empieza con `pr_` y el
/// commit coincide, incluyendo `pr` en el payload de `repo.push_failed` si se conoce.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn block_verification_push_failed_allows_pr_reason_after_published_commit(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let sched = scheduler_with_tight_breaker(app.clone());
    let (issue_id, run_id) = setup_verifying_issue(&app, &sched).await;
    let commit = "1234567890abcdef1234567890abcdef12345678";
    let other_commit = "fedcba9876543210fedcba9876543210fedcba98";
    let fail_verdict = serde_json::json!({
        "passed": false,
        "checks": [{
            "name": "publish",
            "kind": "publish",
            "passed": false,
            "reason": "push_failed",
            "evidence": {
                "repo": "acme/api",
                "branch": format!("ak/issue-{issue_id}"),
                "commit": commit,
                "error": "pr_fingerprint_in_use",
                "pr": 42,
                "attempts": 1
            }
        }]
    });

    // 0. H6: sin `published_commit` registrado, un motivo `pr_*` (con o sin `pr_number`) es
    //    rechazado y el issue permanece en `verifying`.
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "pr_open_failed",
            1,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("published_commit"), "{err}");
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "pr_fingerprint_in_use",
            1,
            Some(42),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("published_commit"), "{err}");
    {
        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(stored.state, IssueState::Verifying);
    }

    // Registrar `published_commit` primero (simula un `push` ya exitoso).
    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            runs::record_published_commit(&mut conn, run_id, "w1", commit)
                .await
                .unwrap()
        );
    }

    // 1. Motivo que NO empieza con `pr_` (aunque empiece con `pr`) sigue rechazado.
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "prx_fake",
            1,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("published_commit"), "{err}");

    // 2. Motivo `pr_*` con commit distinto a `published_commit` se rechaza.
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            other_commit,
            "pr_open_failed",
            1,
            None,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("published_commit"), "{err}");

    // 3. `pr_number = Some(0)` se rechaza en Rust; `pr_number` con motivo no `pr_*` en SQL.
    assert!(matches!(
        sched
            .block_verification_push_failed(
                run_id,
                issue_id,
                &fail_verdict,
                "acme/api",
                commit,
                "pr_open_failed",
                1,
                Some(0),
            )
            .await,
        Err(SchedulerError::InvalidArgument {
            field: "pr_number",
            ..
        })
    ));
    let err = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "non_fast_forward",
            1,
            Some(42),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("pr_number"), "{err}");

    // 4. Motivo `pr_*` con commit coincidente y `pr_number = Some(42)` bloquea y emite evento.
    let state = sched
        .block_verification_push_failed(
            run_id,
            issue_id,
            &fail_verdict,
            "acme/api",
            commit,
            "pr_fingerprint_in_use",
            1,
            Some(42),
        )
        .await
        .unwrap();
    assert_eq!(state, IssueState::Blocked);

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));

    let payload: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'repo.push_failed' AND dedupe_key = $1",
    )
    .bind(format!("repo.push_failed:{run_id}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(payload["reason"], "pr_fingerprint_in_use");
    assert_eq!(payload["pr"], 42);
    assert_eq!(payload["commit"], commit);
}
