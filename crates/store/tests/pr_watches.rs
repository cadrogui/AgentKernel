#![forbid(unsafe_code)]
//! T-18c-1 (ADR-0077 §4.2, §4.5 y §6): pruebas SQL de las guardas de `pr_watches`,
//! `issues` (`awaiting_pr`, `pr_review_rounds`, `blocked/pr_closed -> done`) y
//! `settle_pr_closure_for_issue`. Las pruebas de permisos inician sesión como `agentkernel_app`
//! o `agentkernel_admin` (nunca `SET ROLE`).

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent, IssueId,
    IssueState, RawRef, Subject, TenantId,
};
use ak_store::{
    PgPool, StoreError, api_keys, events, experiments, issues, model_routing, reports, runs,
};
use chrono::TimeDelta;
use serde_json::json;
use uuid::Uuid;

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

fn constraint(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.constraint())
        .map(|c| c.to_owned())
}

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

async fn admin_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::admin_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

struct IssueFixture {
    issue_id: Uuid,
    job_id: Uuid,
    run_id: Uuid,
}

/// Crea un issue en `verifying` con una corrida terminada que publicó `SHA_A` en `repo`,
/// un veredicto (pasado o fallido según `passed`) y opcionalmente la huella del PR vinculada.
async fn setup_verifying_issue(
    owner: &PgPool,
    tenant: TenantId,
    repo: &str,
    pr_number: Option<i64>,
    passed: Option<bool>,
) -> IssueFixture {
    let issue_id: Uuid = sqlx::query_scalar(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, state)
         VALUES ($1, 'pr watch test', 'R1', 'dev', gen_random_uuid(), 'open')
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .fetch_one(owner)
    .await
    .unwrap();

    for next in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue_id)
            .bind(next)
            .execute(owner)
            .await
            .unwrap();
    }

    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed', 3)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(issue_id)
    .fetch_one(owner)
    .await
    .unwrap();

    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased', now())
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(job_id)
    .bind(issue_id)
    .fetch_one(owner)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE runs
         SET state = 'finished', outcome = 'completed', ended_at = now(),
             workspace_repo = $2, saved_commit = $3, published_commit = $3
         WHERE id = $1",
    )
    .bind(run_id)
    .bind(repo)
    .bind(SHA_A)
    .execute(owner)
    .await
    .unwrap();

    if let Some(pr) = pr_number {
        // Reclama y vincula la huella del PR respetando `issue_fingerprints_require_claim`.
        let fp = format!("github:pr:{repo}#{pr}");
        sqlx::query(
            "INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             VALUES ($1, $2, $3)",
        )
        .bind(tenant.as_uuid())
        .bind(&fp)
        .bind(issue_id)
        .execute(owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by, run_id)
             VALUES ($1, $2, $3, 'publish_pr', $4)",
        )
        .bind(tenant.as_uuid())
        .bind(issue_id)
        .bind(&fp)
        .bind(run_id)
        .execute(owner)
        .await
        .unwrap();
    }

    if let Some(is_passed) = passed {
        sqlx::query(
            "INSERT INTO verifications (run_id, issue_id, passed, verdict)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(run_id)
        .bind(issue_id)
        .bind(is_passed)
        .bind(json!({ "passed": is_passed, "checks": [] }))
        .execute(owner)
        .await
        .unwrap();
    }

    IssueFixture {
        issue_id,
        job_id,
        run_id,
    }
}

#[allow(clippy::too_many_arguments)]
async fn append_github_pr_event(
    owner: &PgPool,
    tenant: TenantId,
    kind: &str,
    repo: &str,
    pr: i64,
    merged: Option<bool>,
    head_sha: Option<&str>,
    self_actor: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut payload = json!({});
    if let Some(m) = merged {
        payload["merged"] = json!(m);
    }
    if let Some(sha) = head_sha {
        payload["head_sha"] = json!(sha);
    }
    let event = CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: tenant,
        source: EventSource::Github,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("github:test:{id}")),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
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
    events::append(&mut conn, &event).await.unwrap();
    id
}

/// Guardas de INSERT en `pr_watches`: sustitución de PR (repo distinto al de la corrida,
/// huella no vinculada en `issue_fingerprints`), `head_sha` distinto, issue fuera de `awaiting_pr`,
/// INSERT directo no-`waiting` por la app y unicidad de espera activa por issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pr_watches_insert_and_pr_substitution_guards(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fx = setup_verifying_issue(&pool, tenant, "Acme/Limceron", Some(42), Some(true)).await;

    // Issue todavía en `verifying`: no se puede insertar `pr_watches`.
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Limceron', 42, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Transición válida `verifying -> awaiting_pr`.
    {
        let mut conn = app.acquire().await.unwrap();
        let next = issues::apply(
            &mut conn,
            IssueId::from_uuid(fx.issue_id),
            IssueEvent::PrPublished,
        )
        .await
        .unwrap();
        assert_eq!(next, IssueState::AwaitingPr);
    }

    // Sustitución de PR 1: repo distinto al `workspace_repo` de la corrida.
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'otro/repo', 42, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Sustitución de PR 2: mismo repo, pero otro número de PR no vinculado en `issue_fingerprints`.
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Limceron', 99, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // `head_sha` distinto de `runs.published_commit` rechazado.
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Limceron', 42, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_B)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // La app no puede insertar directamente una fila en estado terminal.
    let merge_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/limceron",
        42,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha,
             state, confirm_event_id)
         VALUES ($1, $2, $3, 'Acme/Limceron', 42, $4, 'merged', $5)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .bind(merge_ev)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Camino feliz: INSERT `waiting` como la app, aceptando diferencia de mayúsculas en `repo`.
    let watch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'acme/limceron', 42, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_ne!(watch_id, Uuid::nil());

    // Segunda espera `waiting` para el mismo issue: rechazada por índice único parcial.
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'acme/limceron', 42, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"), "{err}");
    assert_eq!(
        constraint(&err).as_deref(),
        Some("pr_watches_one_active_per_issue")
    );
}

/// Guardas de UPDATE/DELETE/TRUNCATE en `pr_watches`: confirmación humana con `head_sha` distinto
/// aceptada, `self_actor = true` rechazado, `pr.closed` seguido de `pr.reopened` rechazado,
/// unicidad de `confirm_event_id`, `stale_notified_at` escritura única, identidad y terminales
/// inmutables, sin borrado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn pr_watches_update_confirmation_closure_and_immutability_guards(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fx = setup_verifying_issue(&pool, tenant, "Acme/App", Some(10), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();

    let watch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/App', 10, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();

    // `stale_notified_at` de escritura única.
    sqlx::query("UPDATE pr_watches SET stale_notified_at = now() WHERE id = $1")
        .bind(watch_id)
        .execute(&app)
        .await
        .unwrap();
    let err = sqlx::query(
        "UPDATE pr_watches SET stale_notified_at = now() + interval '1 hour' WHERE id = $1",
    )
    .bind(watch_id)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{err}");

    // Identidad inmutable (para el dueño también; la app además no tiene GRANT UPDATE).
    let err = sqlx::query("UPDATE pr_watches SET pr_number = 11 WHERE id = $1")
        .bind(watch_id)
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{err}");
    let err = sqlx::query("UPDATE pr_watches SET pr_number = 11 WHERE id = $1")
        .bind(watch_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // `pr.closed` con `self_actor = true` rechazado para `merged`.
    let self_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/app",
        10,
        Some(true),
        Some(SHA_A),
        true,
    )
    .await;
    let err =
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(self_merge)
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // `pr.closed` (sin mergear y mergeado) seguidos de `pr.reopened`: ambos rechazados.
    let old_closed = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/app",
        10,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let old_merged = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/app",
        10,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let _reopened = append_github_pr_event(
        &pool,
        tenant,
        "pr.reopened",
        "ACME/APP",
        10,
        None,
        None,
        false,
    )
    .await;

    let err = sqlx::query(
        "UPDATE pr_watches SET state = 'closed', reason = 'pr_closed', close_event_id = $2
         WHERE id = $1",
    )
    .bind(watch_id)
    .bind(old_closed)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let err =
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(old_merged)
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Merge humano posterior con `head_sha` DISTINTO (`SHA_B` != `SHA_A`) y mayúsculas distintas:
    // aceptado si el issue pasa a `done` en la misma transacción (trigger diferido H1).
    let human_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/app",
        10,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(human_merge)
            .execute(&mut *tx)
            .await
            .unwrap();
        issues::apply(
            &mut tx,
            IssueId::from_uuid(fx.issue_id),
            IssueEvent::PrMerged,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Terminal inmutable (ni siquiera cambiar `next_check_at`).
    let err = sqlx::query("UPDATE pr_watches SET next_check_at = now() WHERE id = $1")
        .bind(watch_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{err}");

    // Sin DELETE ni TRUNCATE (app recibe 42501; dueño recibe 23001 del trigger).
    for sql in ["DELETE FROM pr_watches", "TRUNCATE pr_watches"] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{sql}");
        let err = sqlx::query(sql).execute(&pool).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23001"), "{sql}");
    }

    // Unicidad de `confirm_event_id`: un segundo issue con el mismo PR no puede reutilizar el
    // mismo evento de confirmación.
    let fx2 = setup_verifying_issue(&pool, tenant, "Acme/App", Some(10), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx2.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let watch2: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/App', 10, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx2.issue_id)
    .bind(fx2.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();
    let err =
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch2)
            .bind(human_merge)
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"), "{err}");
    assert_eq!(
        constraint(&err).as_deref(),
        Some("pr_watches_unique_confirm_event")
    );
}

/// Guardas sobre `issues`: `verifying -> awaiting_pr` exige verificación en verde;
/// `awaiting_pr -> done` exige espera confirmada (también para el dueño); `awaiting_pr -> queued`
/// exige exactamente `+1`, sin superar `max_pr_review_rounds` y sin esperas vivas; contador
/// inmutable en otras transiciones; reinicio al cerrar y al reabrir (`reopen_issue` y
/// `reopen_issue_with_key`); `blocked -> done` exige `pr_closed` y merge confirmado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issues_awaiting_pr_and_review_rounds_guards(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());

    // `issues_insert_guard`: `pr_review_rounds` nace en 0.
    let err = sqlx::query(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, pr_review_rounds)
         VALUES ($1, 'bad', 'R1', 'dev', gen_random_uuid(), 1)",
    )
    .bind(tenant.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // `verifying -> awaiting_pr` rechazado si el último veredicto no es verde.
    let fx_fail = setup_verifying_issue(&pool, tenant, "acme/repo", Some(1), Some(false)).await;
    let err = sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx_fail.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Issue con veredicto en verde y tope `max_pr_review_rounds = 2` (fijado por el dueño; la app
    // no tiene GRANT UPDATE sobre `max_pr_review_rounds`).
    let fx = setup_verifying_issue(&pool, tenant, "acme/repo", Some(2), Some(true)).await;
    let err = sqlx::query("UPDATE issues SET max_pr_review_rounds = 10 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    sqlx::query("UPDATE issues SET max_pr_review_rounds = 2 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();

    let watch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'acme/repo', 2, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();

    // `awaiting_pr -> done` sin `pr_watches.state = 'merged'` rechazado para app Y dueño.
    for (label, target) in [("app", &app), ("owner", &pool)] {
        let err = sqlx::query("UPDATE issues SET state = 'done' WHERE id = $1")
            .bind(fx.issue_id)
            .execute(target)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{label}: {err}");
    }

    // `awaiting_pr -> queued` con una espera `waiting` todavía abierta: rechazado.
    let err = sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Cerrar la espera como `superseded`.
    sqlx::query(
        "UPDATE pr_watches SET state = 'superseded', reason = 'pending_events' WHERE id = $1",
    )
    .bind(watch_id)
    .execute(&app)
    .await
    .unwrap();

    // `awaiting_pr -> queued` con incremento distinto de +1 (0 o +2): rechazado.
    for bad_rounds in [0_i32, 2_i32] {
        let err =
            sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = $2 WHERE id = $1")
                .bind(fx.issue_id)
                .bind(bad_rounds)
                .execute(&app)
                .await
                .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "rounds={bad_rounds}: {err}"
        );
    }

    // `awaiting_pr -> queued` con +1 (0 -> 1 <= 2): pasa.
    {
        let mut conn = app.acquire().await.unwrap();
        let next = issues::apply(
            &mut conn,
            IssueId::from_uuid(fx.issue_id),
            IssueEvent::PrReviewRequested,
        )
        .await
        .unwrap();
        assert_eq!(next, IssueState::Queued);
        let rec = issues::get(&mut conn, IssueId::from_uuid(fx.issue_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.pr_review_rounds, 1);
    }

    // `pr_review_rounds` no puede cambiar en otras transiciones (`queued -> leased` ni mismo estado).
    let err = sqlx::query("UPDATE issues SET pr_review_rounds = 2 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    let err = sqlx::query("UPDATE issues SET state = 'leased', pr_review_rounds = 0 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Segunda vuelta: `queued -> leased -> verifying -> awaiting_pr -> queued` (1 -> 2 <= 2).
    for next in ["leased", "verifying", "awaiting_pr"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(fx.issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 2 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();

    // Tercera vuelta superaría `max_pr_review_rounds = 2`: rechazada en SQL.
    for next in ["leased", "verifying", "awaiting_pr"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(fx.issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    let err = sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 3 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // `issues::apply` con `PrReviewRequested` al tope se convierte en `PrReviewLimitExhausted`
    // -> `blocked` con `block_reason = 'pr_review_limit'`.
    {
        let mut conn = app.acquire().await.unwrap();
        let next = issues::apply(
            &mut conn,
            IssueId::from_uuid(fx.issue_id),
            IssueEvent::PrReviewRequested,
        )
        .await
        .unwrap();
        assert_eq!(next, IssueState::Blocked);
        let rec = issues::get(&mut conn, IssueId::from_uuid(fx.issue_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.block_reason, Some(issues::BlockReason::PrReviewLimit));
        assert_eq!(rec.pr_review_rounds, 2);
    }

    // `blocked -> done` con `block_reason = pr_review_limit` rechazado incluso para el dueño.
    let err = sqlx::query("UPDATE issues SET state = 'done', block_reason = NULL WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // `reopen_issue_with_key` reinicia `pr_review_rounds` a 0.
    let prefix = "0123456789abcdef";
    let secret = "secreto-reopen-test-12345";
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
            tenant_id: tenant,
            prefix: prefix.to_owned(),
            secret_sha256,
            owner: "ana".to_owned(),
            label: "op".to_owned(),
            scopes: vec!["operate".to_owned()],
        },
    )
    .await
    .unwrap();
    {
        let mut conn = app.acquire().await.unwrap();
        let next = issues::reopen_with_key(
            &mut conn,
            IssueId::from_uuid(fx.issue_id),
            prefix,
            secret,
            None,
        )
        .await
        .unwrap();
        assert_eq!(next, IssueState::Queued);
        let rec = issues::get(&mut conn, IssueId::from_uuid(fx.issue_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.pr_review_rounds, 0);
    }

    // `reopen_issue` (lado dueño) también reinicia `pr_review_rounds` a 0.
    for next in ["leased", "verifying", "awaiting_pr"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(fx.issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();
    for next in ["leased", "verifying", "awaiting_pr"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(fx.issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();
    // `blocked -> done` con `pr_closed` pero SIN `pr_watches` en `merged`: rechazado para dueño.
    let err = sqlx::query("UPDATE issues SET state = 'done', block_reason = NULL WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let reopened: String = sqlx::query_scalar("SELECT reopen_issue($1, 'mikel')::text")
        .bind(fx.issue_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reopened, "queued");
    let rounds: i32 = sqlx::query_scalar("SELECT pr_review_rounds FROM issues WHERE id = $1")
        .bind(fx.issue_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rounds, 0);
}

/// `settle_pr_closure_for_issue`: permisos (`agentkernel_app` sí, `agentkernel_admin` no),
/// caminos válidos (`blocked/pr_closed -> done`, `leased -> done|blocked`, `verifying -> done|blocked`
/// incluida corrida sin veredicto en verde tras parada) y rechazos.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn settle_pr_closure_for_issue_all_paths_and_permissions(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());

    // 1. Camino `blocked/pr_closed -> done` tras cierre + reapertura + merge humano posterior.
    let fx1 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(7), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx1.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let w1: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 7, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();

    // Un evento viejo anterior al cierre que bloqueó.
    let earlier_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let close_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    sqlx::query(
        "UPDATE pr_watches SET state = 'closed', reason = 'pr_closed', close_event_id = $2
         WHERE id = $1",
    )
    .bind(w1)
    .bind(close_ev)
    .execute(&app)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(fx1.issue_id)
        .execute(&app)
        .await
        .unwrap();

    // `agentkernel_admin` NO puede ejecutar `settle_pr_closure_for_issue`.
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(earlier_merge)
    .execute(&admin)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // Rechazos desde `blocked/pr_closed`:
    // a) evento anterior al cierre previo (`e.seq <= max_prev_close_seq`)
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(earlier_merge)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // b) `self_actor = true` posterior al cierre: rechazado (42501).
    let self_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(true),
        Some(SHA_B),
        true,
    )
    .await;
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(self_merge)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    // c) cierre sin mergear posterior: rechazado (23514).
    let another_close = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(another_close)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // d) merge humano posterior seguido de `pr.reopened`: rechazado.
    let reopened_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let _reopen = append_github_pr_event(
        &pool,
        tenant,
        "pr.reopened",
        "acme/repo",
        7,
        None,
        None,
        false,
    )
    .await;
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(reopened_merge)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // e) merge humano posterior vigente (con `head_sha` distinto): pasa `blocked -> done`.
    let final_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        7,
        Some(true),
        Some(SHA_B),
        false,
    )
    .await;
    let (wid, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'acme/repo', 7, $3, $4)",
    )
    .bind(fx1.issue_id)
    .bind(fx1.run_id)
    .bind(SHA_A)
    .bind(final_merge)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_ne!(wid, Uuid::nil());
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");

    // 2. Camino `leased -> done` en vuelta de revisión (cancela job y corrida abierta).
    let fx2 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(8), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx2.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx2.issue_id)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
        .bind(fx2.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let active_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, worker_id, lease_until, max_attempts)
         VALUES ($1, $2, 'dev', 'leased', 'w-1', now() + interval '5 min', 3)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx2.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let open_run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased', now())
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(active_job)
    .bind(fx2.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let merge_ev2 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        8,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 8, $3, $4)",
    )
    .bind(fx2.issue_id)
    .bind(fx2.run_id)
    .bind(SHA_A)
    .bind(merge_ev2)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");
    let job_state: String = sqlx::query_scalar("SELECT state::text FROM jobs WHERE id = $1")
        .bind(active_job)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(job_state, "cancelled");
    let run_ended: bool = sqlx::query_scalar("SELECT ended_at IS NOT NULL FROM runs WHERE id = $1")
        .bind(open_run)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(run_ended);
    let rounds_after: i32 = sqlx::query_scalar("SELECT pr_review_rounds FROM issues WHERE id = $1")
        .bind(fx2.issue_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rounds_after, 0);

    // 3. Camino `verifying -> done` SIN veredicto en verde (parada tras `pre_publish_push`,
    // ADR-0077 §4.2.4) y consumo del lease de verificación.
    let fx3 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(9), None).await;
    sqlx::query(
        "INSERT INTO verification_leases (run_id, issue_id, worker_id, lease_until)
         VALUES ($1, $2, 'w-1', now() + interval '5 min')",
    )
    .bind(fx3.run_id)
    .bind(fx3.issue_id)
    .execute(&pool)
    .await
    .unwrap();
    let merge_ev3 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        9,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 9, $3, $4)",
    )
    .bind(fx3.issue_id)
    .bind(fx3.run_id)
    .bind(SHA_A)
    .bind(merge_ev3)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");
    let leases_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verification_leases WHERE issue_id = $1")
            .bind(fx3.issue_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leases_left, 0);

    // 4. Camino `verifying -> blocked/pr_closed` por cierre sin mergear y por `self_actor = true`.
    let fx4 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(12), None).await;
    let close_ev4 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        12,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 12, $3, $4)",
    )
    .bind(fx4.issue_id)
    .bind(fx4.run_id)
    .bind(SHA_A)
    .bind(close_ev4)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "closed");
    assert_eq!(istate, "blocked");

    let fx5 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(13), None).await;
    let self_ev5 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        13,
        Some(true),
        Some(SHA_A),
        true,
    )
    .await;
    let (w5, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 13, $3, $4)",
    )
    .bind(fx5.issue_id)
    .bind(fx5.run_id)
    .bind(SHA_A)
    .bind(self_ev5)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "blocked");
    assert_eq!(istate, "blocked");
    let reason: Option<String> = sqlx::query_scalar("SELECT reason FROM pr_watches WHERE id = $1")
        .bind(w5)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("merged_outside_platform"));
    let _ = fx5.job_id;
}

/// H1: cierra todos los caminos por los que un issue podía llegar a `done` sin el merge vigente:
/// - trigger diferido `pr_watches_merged_requires_done`: `waiting -> merged` sin cerrar el issue
///   en `done` en la misma transacción falla al confirmar;
/// - `leased -> done` y `blocked -> done` directos por la app rechazados incluso con `merged`
///   en la transacción;
/// - toda salida de `awaiting_pr` (`blocked`, `done`, `queued`) con espera en `waiting` rechazada;
/// - `issues::apply(PrMerged | PrClosed)` fuera de `AwaitingPr` devuelve `StoreError::Invalid`;
/// - el camino legítimo (`waiting -> merged` + `awaiting_pr -> done` en la misma tx) pasa.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn h1_prevents_closing_issue_without_live_merge_and_rejects_apply_outside_awaiting_pr(
    pool: PgPool,
) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fx = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(50), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();
    let watch_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 50, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();

    // Toda salida de `awaiting_pr` con espera en `waiting` queda rechazada (`blocked` y `done`).
    let err = sqlx::query(
        "UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1",
    )
    .bind(fx.issue_id)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let err = sqlx::query("UPDATE issues SET state = 'done' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let merge_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        50,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // Ataque 1: pasar la espera a `merged` sin cerrar el issue → falla al confirmar (23514).
    let err =
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(merge_ev)
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Ataque 2: en una tx, `waiting -> merged` y `awaiting_pr -> queued` → falla al COMMIT (23514).
    {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(merge_ev)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = tx.commit().await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    }

    // Ataque 3: en una tx como app, con `merged` ya presente, `leased -> done` → rechazado (42501).
    {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(merge_ev)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        let err =
            sqlx::query("UPDATE issues SET state = 'done', pr_review_rounds = 0 WHERE id = $1")
                .bind(fx.issue_id)
                .execute(&mut *tx)
                .await
                .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
        tx.rollback().await.unwrap();
    }

    // Ataque 4: en una tx como app, con `merged` ya presente, `blocked/pr_closed -> done` → 42501.
    {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(merge_ev)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1",
        )
        .bind(fx.issue_id)
        .execute(&mut *tx)
        .await
        .unwrap();
        let err =
            sqlx::query("UPDATE issues SET state = 'done', block_reason = NULL WHERE id = $1")
                .bind(fx.issue_id)
                .execute(&mut *tx)
                .await
                .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
        tx.rollback().await.unwrap();
    }

    // Camino legítimo: espera a `merged` e issue a `done` en la misma transacción → pasa.
    {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
            .bind(watch_id)
            .bind(merge_ev)
            .execute(&mut *tx)
            .await
            .unwrap();
        let next = issues::apply(
            &mut tx,
            IssueId::from_uuid(fx.issue_id),
            IssueEvent::PrMerged,
        )
        .await
        .unwrap();
        assert_eq!(next, IssueState::Done);
        tx.commit().await.unwrap();
    }

    // `issues::apply(PrMerged | PrClosed)` fuera de `AwaitingPr` devuelve `StoreError::Invalid`.
    for (pr_num, state) in [
        (51_i64, "leased"),
        (52_i64, "verifying"),
        (53_i64, "blocked"),
    ] {
        let fx_other =
            setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(pr_num), Some(true)).await;
        if state == "leased" {
            sqlx::query("UPDATE issues SET state = 'queued' WHERE id = $1")
                .bind(fx_other.issue_id)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
                .bind(fx_other.issue_id)
                .execute(&pool)
                .await
                .unwrap();
        } else if state == "blocked" {
            sqlx::query(
                "UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1",
            )
            .bind(fx_other.issue_id)
            .execute(&pool)
            .await
            .unwrap();
        }
        let mut conn = app.acquire().await.unwrap();
        for ev in [IssueEvent::PrMerged, IssueEvent::PrClosed] {
            let err = issues::apply(&mut conn, IssueId::from_uuid(fx_other.issue_id), ev)
                .await
                .unwrap_err();
            assert!(
                matches!(err, StoreError::Invalid(_)),
                "estado={state}, evento={ev:?}: {err}"
            );
        }
    }
}

/// H2: la corrida abierta cortada por `settle_pr_closure_for_issue` en `leased` (con merge y sin
/// merge) lleva `driver_outcome = 'pr_settled'` y queda excluida de `count_started_since`,
/// `recent_for_issue`, `recent_for_role`, `model_routing::{failure_traces, profile_success}`,
/// `role_efficiency` (`runs` y `runs_without_progress`) y `experiment_issues` (`runs_outside`).
/// Además, una corrida ya terminada con `progressed IS NULL` en `verifying` usa
/// `issue_state_at_start <> estado_final`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn h2_pr_settled_excluded_from_metrics_breaker_router_and_experiments(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let since: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT now() - interval '5 minutes'")
            .fetch_one(&pool)
            .await
            .unwrap();

    // Helper: crea un issue que corrió en un experimento, pasó a `awaiting_pr`, volvió a `leased`
    // con una corrida abierta (sin experimento asignado aún), y luego cierra por PR en `leased`.
    for (pr_num, merged) in [(61_i64, true), (62_i64, false)] {
        let fx = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(pr_num), Some(true)).await;
        sqlx::query(
            "UPDATE runs SET experiment = 'exp_pr', experiment_arm = 'control', progressed = true
             WHERE id = $1",
        )
        .bind(fx.run_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&app)
            .await
            .unwrap();
        sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
            .bind(fx.issue_id)
            .execute(&pool)
            .await
            .unwrap();

        let job2: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (tenant_id, issue_id, role, state, worker_id, lease_until, max_attempts)
             VALUES ($1, $2, 'dev', 'leased', 'w-1', now() + interval '5 min', 3)
             RETURNING id",
        )
        .bind(tenant.as_uuid())
        .bind(fx.issue_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let open_run: Uuid = sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
                 started_at, profile)
             VALUES ($1, $2, $3, 'dev', 'w-1', 'queued', now(), '{\"name\": \"sonnet\"}'::jsonb)
             RETURNING id",
        )
        .bind(tenant.as_uuid())
        .bind(job2)
        .bind(fx.issue_id)
        .fetch_one(&pool)
        .await
        .unwrap();

        let ev = append_github_pr_event(
            &pool,
            tenant,
            "pr.closed",
            "acme/repo",
            pr_num,
            Some(merged),
            Some(SHA_A),
            false,
        )
        .await;

        let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
            "SELECT watch_id, watch_state::text, issue_state::text
             FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', $3, $4, $5)",
        )
        .bind(fx.issue_id)
        .bind(fx.run_id)
        .bind(pr_num)
        .bind(SHA_A)
        .bind(ev)
        .fetch_one(&app)
        .await
        .unwrap();
        assert_eq!(wstate, if merged { "merged" } else { "closed" });
        assert_eq!(istate, if merged { "done" } else { "blocked" });

        // La corrida cortada lleva `driver_outcome = 'pr_settled'`, `progressed = false`.
        let (driver_outcome, progressed): (Option<String>, Option<bool>) =
            sqlx::query_as("SELECT driver_outcome, progressed FROM runs WHERE id = $1")
                .bind(open_run)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(driver_outcome.as_deref(), Some("pr_settled"));
        assert_eq!(progressed, Some(false));

        // Exclusiones para este issue: solo cuenta la primera corrida (`fx.run_id`), nunca `open_run`.
        let mut conn = app.acquire().await.unwrap();
        let traces = runs::recent_for_issue(&mut conn, IssueId::from_uuid(fx.issue_id), None, 10)
            .await
            .unwrap();
        assert_eq!(traces.len(), 1, "pr_settled no aparece en recent_for_issue");
        let fail_traces =
            model_routing::failure_traces(&mut conn, IssueId::from_uuid(fx.issue_id), None)
                .await
                .unwrap();
        assert_eq!(
            fail_traces.len(),
            1,
            "pr_settled no aparece en failure_traces"
        );
    }

    // Agregados del tenant: solo las 2 corridas originales (no las 2 `pr_settled`).
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::count_started_since(&mut conn, since).await.unwrap(),
        2,
        "count_started_since excluye pr_settled"
    );
    assert_eq!(
        runs::recent_for_role(&mut conn, tenant, "dev", None, 10)
            .await
            .unwrap()
            .len(),
        2,
        "recent_for_role excluye pr_settled"
    );
    let (samples, _) = model_routing::profile_success(&mut conn, tenant, "dev", "sonnet", 10)
        .await
        .unwrap();
    assert_eq!(samples, 0, "profile_success excluye pr_settled");

    let until = since + TimeDelta::hours(1);
    let eff = reports::role_efficiency(&mut conn, tenant, Some(since), until)
        .await
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].runs, 2, "role_efficiency.runs excluye pr_settled");
    assert_eq!(
        eff[0].runs_without_progress, 0,
        "role_efficiency.runs_without_progress excluye pr_settled"
    );

    let exp = experiments::issue_facts(&mut conn, tenant, "exp_pr", Some(since), until)
        .await
        .unwrap();
    assert_eq!(exp.len(), 2);
    for fact in &exp {
        assert_eq!(
            fact.runs_outside, 0,
            "pr_settled no saca al issue de su experimento (issue {})",
            fact.issue
        );
    }

    // En `verifying`, una corrida ya terminada con `progressed IS NULL` aplica
    // `issue_state_at_start <> estado_final` (como `runs::settle_progress`):
    // - `issue_state_at_start = 'queued'` y cierre en `blocked` → `progressed = true`.
    let fx_v = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(63), None).await;
    let close_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        63,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 63, $3, $4)",
    )
    .bind(fx_v.issue_id)
    .bind(fx_v.run_id)
    .bind(SHA_A)
    .bind(close_ev)
    .execute(&app)
    .await
    .unwrap();
    let v_progressed: Option<bool> =
        sqlx::query_scalar("SELECT progressed FROM runs WHERE id = $1")
            .bind(fx_v.run_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        v_progressed,
        Some(true),
        "issue_state_at_start ('leased') <> 'blocked' da progressed = true"
    );
}

/// H3: carrera determinista con el orden de candados de `Scheduler::finish` (`jobs -> issues`):
/// tx1 toma el job `FOR UPDATE`, tx2 invoca `settle_pr_closure_for_issue` y queda esperando el
/// candado del job (comprobado en `pg_stat_activity`, sin temporizador); recién entonces tx1 toma
/// el candado del issue y hace rollback. Con el orden correcto (`jobs -> issue`), nunca hay 40P01
/// y tx2 termina bien.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn h3_settle_pr_closure_respects_job_before_issue_lock_order(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fx = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(70), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let active_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, worker_id, lease_until, max_attempts)
         VALUES ($1, $2, 'dev', 'leased', 'w-1', now() + interval '5 min', 3)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let _open_run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'queued', now())
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(active_job)
    .bind(fx.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let merge_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        70,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;

    // Tx1 toma primero el candado del job (igual que `jobs::lock_leased` / `Scheduler::finish`).
    let mut tx1 = app.begin().await.unwrap();
    let tx1_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx1)
        .await
        .unwrap();
    let locked_job: Uuid = sqlx::query_scalar("SELECT id FROM jobs WHERE id = $1 FOR UPDATE")
        .bind(active_job)
        .fetch_one(&mut *tx1)
        .await
        .unwrap();
    assert_eq!(locked_job, active_job);

    // Tx2 llama a `settle_pr_closure_for_issue` en paralelo.
    let app2 = app.clone();
    let issue_id = fx.issue_id;
    let run_id = fx.run_id;
    let handle = tokio::spawn(async move {
        let result: Result<(Uuid, String, String), sqlx::Error> = sqlx::query_as(
            "SELECT watch_id, watch_state::text, issue_state::text
             FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 70, $3, $4)",
        )
        .bind(issue_id)
        .bind(run_id)
        .bind(SHA_A)
        .bind(merge_ev)
        .fetch_one(&app2)
        .await;
        result
    });

    // Hito real en la base (sin temporizador): esperar hasta que tx2 quede bloqueada esperando a
    // tx1 (`pg_blocking_pids(pid)` contiene `tx1_pid`).
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM pg_stat_activity
                WHERE datname = current_database()
                  AND wait_event_type = 'Lock'
                  AND $1 = ANY (pg_blocking_pids(pid))
            )",
        )
        .bind(tx1_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
        if waiting {
            break;
        }
        tokio::task::yield_now().await;
    }

    // Ahora tx1 toma el candado del issue (orden `jobs -> issues`): si `settle_pr_closure_for_issue`
    // hubiese tomado `issues` primero, esto dispararía un deadlock (40P01).
    let locked_issue: Uuid = sqlx::query_scalar("SELECT id FROM issues WHERE id = $1 FOR UPDATE")
        .bind(fx.issue_id)
        .fetch_one(&mut *tx1)
        .await
        .unwrap();
    assert_eq!(locked_issue, fx.issue_id);

    // Al soltar tx1, tx2 completa el cierre sin error.
    tx1.rollback().await.unwrap();
    let (_, wstate, istate) = handle.await.unwrap().expect("sin deadlock 40P01");
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");
}

/// H5: en `leased` y `verifying`, `settle_pr_closure_for_issue` solo acepta el cierre del último
/// PR vinculado al issue en `issue_fingerprints` (por `seq DESC`); en `blocked/pr_closed` acepta
/// cualquier PR vinculado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn h5_leased_and_verifying_require_latest_linked_pr(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());

    // Helper para vincular un segundo PR más nuevo al mismo issue.
    async fn link_second_pr(
        owner: &PgPool,
        tenant: TenantId,
        issue_id: Uuid,
        run_id: Uuid,
        repo: &str,
        pr: i64,
    ) {
        let fp = format!("github:pr:{repo}#{pr}");
        sqlx::query(
            "INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             VALUES ($1, $2, $3)",
        )
        .bind(tenant.as_uuid())
        .bind(&fp)
        .bind(issue_id)
        .execute(owner)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by, run_id)
             VALUES ($1, $2, $3, 'publish_pr', $4)",
        )
        .bind(tenant.as_uuid())
        .bind(issue_id)
        .bind(&fp)
        .bind(run_id)
        .execute(owner)
        .await
        .unwrap();
    }

    // 1. En `leased`: PR #101 viejo rechazado, PR #102 más nuevo aceptado.
    let fx = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(101), Some(true)).await;
    link_second_pr(&pool, tenant, fx.issue_id, fx.run_id, "Acme/Repo", 102).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&app)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();

    let close_old = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        101,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 101, $3, $4)",
    )
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .bind(close_old)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let merge_new = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        102,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 102, $3, $4)",
    )
    .bind(fx.issue_id)
    .bind(fx.run_id)
    .bind(SHA_A)
    .bind(merge_new)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");

    // 2. En `verifying`: PR #201 viejo rechazado, PR #202 más nuevo aceptado.
    let fx2 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(201), None).await;
    link_second_pr(&pool, tenant, fx2.issue_id, fx2.run_id, "Acme/Repo", 202).await;
    let close_old2 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        201,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 201, $3, $4)",
    )
    .bind(fx2.issue_id)
    .bind(fx2.run_id)
    .bind(SHA_A)
    .bind(close_old2)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let merge_new2 = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        202,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 202, $3, $4)",
    )
    .bind(fx2.issue_id)
    .bind(fx2.run_id)
    .bind(SHA_A)
    .bind(merge_new2)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");

    // 3. En `blocked/pr_closed`: vale cualquier PR vinculado (incluso el primero, #301).
    let fx3 = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(301), Some(true)).await;
    link_second_pr(&pool, tenant, fx3.issue_id, fx3.run_id, "Acme/Repo", 302).await;
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(fx3.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let merge_first = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        301,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let (_, wstate, istate): (Uuid, String, String) = sqlx::query_as(
        "SELECT watch_id, watch_state::text, issue_state::text
         FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 301, $3, $4)",
    )
    .bind(fx3.issue_id)
    .bind(fx3.run_id)
    .bind(SHA_A)
    .bind(merge_first)
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(wstate, "merged");
    assert_eq!(istate, "done");
}

/// H7: `pr_watches_terminal_reason` simétrico, índice único `pr_watches_unique_close_event`,
/// UUID único en `issue.blocked`, y casos negativos faltantes en `pr_watches`, `issues` y
/// `settle_pr_closure_for_issue`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn h7_negative_cases_constraints_unique_close_event_and_settle_rejections(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let other_tenant = TenantId::from_uuid(Uuid::new_v4());

    // 1. `max_pr_review_rounds` fuera de 1..20 (0 y 21) rechazado por CHECK.
    for bad_max in [0_i32, 21_i32] {
        let err = sqlx::query(
            "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, max_pr_review_rounds)
             VALUES ($1, 'bad max', 'R1', 'dev', gen_random_uuid(), $2)",
        )
        .bind(tenant.as_uuid())
        .bind(bad_max)
        .execute(&pool)
        .await
        .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "max={bad_max}: {err}"
        );
    }

    // 2. `INSERT waiting` con corrida abierta o sin veredicto en verde → rechazado.
    let fx_no_verdict =
        setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(80), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx_no_verdict.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    // Corrida abierta (sin ended_at) del mismo issue.
    let open_job: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, worker_id, lease_until, max_attempts)
         VALUES ($1, $2, 'dev', 'leased', 'w-1', now() + interval '5 min', 3) RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx_no_verdict.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let open_run: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, started_at)
         VALUES ($1, $2, $3, 'dev', 'w-1', 'leased', now()) RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(open_job)
    .bind(fx_no_verdict.issue_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE runs SET workspace_repo = 'Acme/Repo', saved_commit = $2, published_commit = $2 WHERE id = $1")
        .bind(open_run)
        .bind(SHA_A)
        .execute(&pool)
        .await
        .unwrap();
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx_no_verdict.issue_id)
    .bind(open_run)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(&err).as_deref(),
        Some("23514"),
        "corrida abierta: {err}"
    );

    // Corrida terminada pero sin veredicto en verde.
    sqlx::query(
        "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now() WHERE id = $1",
    )
    .bind(open_run)
    .execute(&pool)
    .await
    .unwrap();
    let err = sqlx::query(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4)",
    )
    .bind(tenant.as_uuid())
    .bind(fx_no_verdict.issue_id)
    .bind(open_run)
    .bind(SHA_A)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(&err).as_deref(),
        Some("23514"),
        "sin veredicto verde: {err}"
    );

    // 3. `INSERT waiting` con campos no nulos (`reason`, `stale_notified_at`, `confirm_event_id`,
    // `close_event_id`) → rechazados.
    let dummy_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        80,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;
    for sql in [
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha, reason)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4, 'bad')",
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha, stale_notified_at)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4, now())",
    ] {
        let err = sqlx::query(sql)
            .bind(tenant.as_uuid())
            .bind(fx_no_verdict.issue_id)
            .bind(fx_no_verdict.run_id)
            .bind(SHA_A)
            .execute(&app)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{sql}: {err}");
    }
    for sql in [
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha, confirm_event_id)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4, $5)",
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha, close_event_id)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4, $5)",
    ] {
        let err = sqlx::query(sql)
            .bind(tenant.as_uuid())
            .bind(fx_no_verdict.issue_id)
            .bind(fx_no_verdict.run_id)
            .bind(SHA_A)
            .bind(dummy_ev)
            .execute(&app)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{sql}: {err}");
    }

    // Creamos una espera `waiting` válida para probar restricciones en UPDATE.
    let w_id: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx_no_verdict.issue_id)
    .bind(fx_no_verdict.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();

    // 4. `pr_watches_terminal_reason` simétrico:
    // - `reason` no nulo en `waiting` o `merged` → rechazado (23514).
    let err = sqlx::query("UPDATE pr_watches SET reason = 'extra' WHERE id = $1")
        .bind(w_id)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let valid_merge = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        80,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let err = sqlx::query(
        "UPDATE pr_watches SET state = 'merged', confirm_event_id = $2, reason = 'extra' WHERE id = $1",
    )
    .bind(w_id)
    .bind(valid_merge)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // - `reason` nulo en `blocked`, `superseded`, `closed` → rechazado (23514).
    for state in ["blocked", "superseded"] {
        let err = sqlx::query("UPDATE pr_watches SET state = $2::pr_watch_state WHERE id = $1")
            .bind(w_id)
            .bind(state)
            .execute(&app)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("23514"),
            "state={state}: {err}"
        );
    }
    let err =
        sqlx::query("UPDATE pr_watches SET state = 'closed', close_event_id = $2 WHERE id = $1")
            .bind(w_id)
            .bind(dummy_ev)
            .execute(&app)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // - `confirm_event_id` fuera de `merged` y `close_event_id` fuera de `closed` → rechazado.
    let err = sqlx::query(
        "UPDATE pr_watches SET state = 'superseded', reason = 'pending_events', confirm_event_id = $2 WHERE id = $1",
    )
    .bind(w_id)
    .bind(valid_merge)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    let err = sqlx::query(
        "UPDATE pr_watches SET state = 'superseded', reason = 'pending_events', close_event_id = $2 WHERE id = $1",
    )
    .bind(w_id)
    .bind(dummy_ev)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // 5. `waiting -> merged|closed` con evento de otro tenant, otro repo, otro PR u otra fuente.
    let wrong_tenant_ev = append_github_pr_event(
        &pool,
        other_tenant,
        "pr.closed",
        "acme/repo",
        80,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let wrong_repo_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "otro/repo",
        80,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    let wrong_pr_ev = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        999,
        Some(true),
        Some(SHA_A),
        false,
    )
    .await;
    // Evento con fuente distinta (`gitlab`).
    let wrong_source_ev = Uuid::new_v4();
    {
        let ev = CanonicalEvent {
            id: EventId::from_uuid(wrong_source_ev),
            tenant_id: tenant,
            source: EventSource::Gitlab,
            kind: EventKind::new("pr.closed"),
            dedupe_key: DedupeKey::new(format!("gitlab:test:{wrong_source_ev}")),
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
            subject: Subject {
                repo: Some("acme/repo".to_owned()),
                pr: Some(80),
                ..Subject::default()
            },
            payload: json!({ "merged": true, "head_sha": SHA_A }),
            raw_ref: RawRef::new(format!("sha256:{wrong_source_ev}")),
        };
        let mut conn = pool.acquire().await.unwrap();
        events::append(&mut conn, &ev).await.unwrap();
    }
    for (label, bad_ev) in [
        ("tenant", wrong_tenant_ev),
        ("repo", wrong_repo_ev),
        ("pr", wrong_pr_ev),
        ("source", wrong_source_ev),
    ] {
        let err = sqlx::query(
            "UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1",
        )
        .bind(w_id)
        .bind(bad_ev)
        .execute(&app)
        .await
        .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "merged/{label}: {err}"
        );

        let err = sqlx::query(
            "UPDATE pr_watches SET state = 'closed', reason = 'pr_closed', close_event_id = $2 WHERE id = $1",
        )
        .bind(w_id)
        .bind(bad_ev)
        .execute(&app)
        .await
        .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "closed/{label}: {err}"
        );
    }

    // 6. Índice único parcial `pr_watches_unique_close_event`: un segundo issue no puede usar el
    // mismo `close_event_id`.
    sqlx::query(
        "UPDATE pr_watches SET state = 'closed', reason = 'pr_closed', close_event_id = $2 WHERE id = $1",
    )
    .bind(w_id)
    .bind(dummy_ev)
    .execute(&app)
    .await
    .unwrap();
    sqlx::query("UPDATE issues SET state = 'blocked', block_reason = 'pr_closed' WHERE id = $1")
        .bind(fx_no_verdict.issue_id)
        .execute(&app)
        .await
        .unwrap();

    // Para el segundo issue con el mismo PR #80, primero cerramos el issue 1 o usamos otro PR
    // vinculado; usamos `settle_pr_closure_for_issue` en otro issue tras liberar huella (o cerrando
    // issue 1 con `valid_merge`, que es posterior a `dummy_ev`).
    sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 80, $3, $4)",
    )
    .bind(fx_no_verdict.issue_id)
    .bind(fx_no_verdict.run_id)
    .bind(SHA_A)
    .bind(valid_merge)
    .execute(&app)
    .await
    .unwrap();

    let fx_dup = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(80), Some(true)).await;
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx_dup.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let w_dup: Uuid = sqlx::query_scalar(
        "INSERT INTO pr_watches (tenant_id, issue_id, run_id, repo, pr_number, head_sha)
         VALUES ($1, $2, $3, 'Acme/Repo', 80, $4)
         RETURNING id",
    )
    .bind(tenant.as_uuid())
    .bind(fx_dup.issue_id)
    .bind(fx_dup.run_id)
    .bind(SHA_A)
    .fetch_one(&app)
    .await
    .unwrap();
    let err = sqlx::query(
        "UPDATE pr_watches SET state = 'closed', reason = 'pr_closed', close_event_id = $2 WHERE id = $1",
    )
    .bind(w_dup)
    .bind(dummy_ev)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23505"), "{err}");
    assert_eq!(
        constraint(&err).as_deref(),
        Some("pr_watches_unique_close_event")
    );

    // 7. Rechazos de `settle_pr_closure_for_issue` (repo, PR, `head_sha`, estado, evento ya
    // asentado) y UUID único en `issue.blocked`.
    let fx_s = setup_verifying_issue(&pool, tenant, "Acme/Repo", Some(85), Some(true)).await;
    let close_s = append_github_pr_event(
        &pool,
        tenant,
        "pr.closed",
        "acme/repo",
        85,
        Some(false),
        Some(SHA_A),
        false,
    )
    .await;

    // Repo distinto:
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'otro/repo', 85, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_A)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "repo: {err}");

    // PR distinto:
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 86, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_A)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "pr: {err}");

    // `head_sha` distinto:
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 85, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_B)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "head_sha: {err}");

    // Estado del issue no admitido (`awaiting_pr`):
    sqlx::query("UPDATE issues SET state = 'awaiting_pr' WHERE id = $1")
        .bind(fx_s.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 85, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_A)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(&err).as_deref(),
        Some("23514"),
        "awaiting_pr: {err}"
    );

    // Volvemos a `verifying` y cerramos con `close_s` → `blocked/pr_closed`, verificando que
    // `issue.blocked` usa el mismo UUID en `id` y en `dedupe_key`.
    sqlx::query("UPDATE issues SET state = 'queued', pr_review_rounds = 1 WHERE id = $1")
        .bind(fx_s.issue_id)
        .execute(&app)
        .await
        .unwrap();
    for next in ["leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(fx_s.issue_id)
            .bind(next)
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 85, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_A)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap();

    let (ev_id, dedupe_key): (Uuid, String) = sqlx::query_as(
        "SELECT id, dedupe_key FROM events
         WHERE tenant_id = $1 AND kind = 'issue.blocked'
           AND payload ->> 'issue_id' = $2
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(tenant.as_uuid())
    .bind(fx_s.issue_id.to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        dedupe_key,
        format!("issue.blocked:{}:{ev_id}", fx_s.issue_id),
        "issue.blocked usa el mismo UUID en id y dedupe_key"
    );

    // Evento ya asentado (`close_s`): reabrimos y volvemos a `leased`, el mismo `close_s` se rechaza.
    sqlx::query("SELECT reopen_issue($1, 'mikel')")
        .bind(fx_s.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE issues SET state = 'leased' WHERE id = $1")
        .bind(fx_s.issue_id)
        .execute(&pool)
        .await
        .unwrap();
    let err = sqlx::query(
        "SELECT * FROM settle_pr_closure_for_issue($1, $2, 'github', 'Acme/Repo', 85, $3, $4)",
    )
    .bind(fx_s.issue_id)
    .bind(fx_s.run_id)
    .bind(SHA_A)
    .bind(close_s)
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(&err).as_deref(),
        Some("23514"),
        "evento ya asentado: {err}"
    );
}
