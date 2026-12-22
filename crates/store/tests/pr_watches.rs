#![forbid(unsafe_code)]
//! T-18c-1 (ADR-0077 §4.2, §4.5 y §6): pruebas SQL de las guardas de `pr_watches`,
//! `issues` (`awaiting_pr`, `pr_review_rounds`, `blocked/pr_closed -> done`) y
//! `settle_pr_closure_for_issue`. Las pruebas de permisos inician sesión como `agentkernel_app`
//! o `agentkernel_admin` (nunca `SET ROLE`).

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent, IssueId,
    IssueState, RawRef, Subject, TenantId,
};
use ak_store::{PgPool, api_keys, events, issues};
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
    // aceptado.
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
    sqlx::query("UPDATE pr_watches SET state = 'merged', confirm_event_id = $2 WHERE id = $1")
        .bind(watch_id)
        .bind(human_merge)
        .execute(&app)
        .await
        .unwrap();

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
    sqlx::query("UPDATE issues SET state = 'done', pr_review_rounds = 0 WHERE id = $1")
        .bind(fx.issue_id)
        .execute(&pool)
        .await
        .unwrap();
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
