#![forbid(unsafe_code)]
//! T-17a (ADR-0074 §5.4): tabla `issue_fingerprints`, unicidad global de huellas activas entre
//! `issues.fingerprint` y huellas adicionales, función SECURITY DEFINER `link_issue_fingerprint`
//! atada a la corrida en verificación y a huellas de PR de su `workspace_repo`, `linked_by` como
//! identificador, savepoint en `issues::link_fingerprint`, permisos de la aplicación, guardas
//! append-only/TRUNCATE/INSERT/inmutabilidad para el dueño, kind reservado
//! `issue.fingerprint_linked`, búsqueda con índice en ambas fuentes y carreras deterministas.

use std::sync::Arc;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, IssueState,
    RawRef, RiskClass, RunId, Subject, TenantId,
};
use ak_store::issues::{
    self, LinkFingerprintError, MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE, MAX_FINGERPRINT_LEN,
    NewIssue,
};
use ak_store::{PgPool, StoreError, events};
use chrono::Utc;
use uuid::Uuid;

async fn app_pool(owner: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

fn db_sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

fn store_sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db_sqlstate(db),
        _ => None,
    }
}

fn new_issue(tenant_id: TenantId, fingerprint: Option<&str>) -> NewIssue {
    NewIssue {
        tenant_id,
        objective_id: None,
        title: "issue de prueba".into(),
        body: String::new(),
        priority: 10,
        risk_class: RiskClass::R1,
        fingerprint: fingerprint.map(str::to_owned),
        role: "dev".into(),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        created_from_event: None,
        max_attempts: 3,
        max_pending_reentries: 3,
    }
}

async fn create_issue(app: &PgPool, tenant_id: TenantId, fingerprint: Option<&str>) -> IssueId {
    let mut conn = app.acquire().await.unwrap();
    issues::create(&mut conn, &new_issue(tenant_id, fingerprint))
        .await
        .unwrap()
        .id
}

/// Deja un issue `open` en estado `verifying` con una corrida terminada (`workspace_repo` opcional)
/// y un lease de verificación vivo para `worker_id`.
async fn enter_verifying(
    owner: &PgPool,
    tenant_id: TenantId,
    issue_id: IssueId,
    worker_id: &str,
    workspace_repo: Option<&str>,
) -> RunId {
    let mut tx = owner.begin().await.unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(issue_id.as_uuid())
            .bind(state)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let job_id: Uuid = sqlx::query_scalar(
        "INSERT INTO jobs (tenant_id, issue_id, role, state, max_attempts)
         VALUES ($1, $2, 'dev', 'completed'::job_state, 3) RETURNING id",
    )
    .bind(tenant_id.as_uuid())
    .bind(issue_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (
             tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, started_at
         )
         VALUES ($1, $2, $3, 'dev', $4, 'leased'::issue_state, now() - interval '10 seconds')
         RETURNING id",
    )
    .bind(tenant_id.as_uuid())
    .bind(job_id)
    .bind(issue_id.as_uuid())
    .bind(worker_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    if let Some(repo) = workspace_repo {
        sqlx::query("UPDATE runs SET workspace_repo = $2 WHERE id = $1")
            .bind(run_id)
            .bind(repo)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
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
         VALUES ($1, $2, $3, $4, now() + interval '5 minutes')",
    )
    .bind(run_id)
    .bind(issue_id.as_uuid())
    .bind(tenant_id.as_uuid())
    .bind(worker_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    RunId::from_uuid(run_id)
}

async fn close_verifying_issue(owner: &PgPool, id: IssueId, run_id: RunId, terminal: IssueState) {
    assert!(matches!(terminal, IssueState::Done | IssueState::Failed));
    let mut tx = owner.begin().await.unwrap();
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(run_id.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
    let final_state = match terminal {
        IssueState::Done => "done",
        IssueState::Failed => "failed",
        _ => unreachable!(),
    };
    sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
        .bind(id.as_uuid())
        .bind(final_state)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn wait_for_lock(owner: &PgPool, backend_pid: i32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let wait_type: Option<String> =
            sqlx::query_scalar("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1")
                .bind(backend_pid)
                .fetch_optional(owner)
                .await
                .unwrap()
                .flatten();
        if wait_type.as_deref() == Some("Lock") {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "el backend {backend_pid} nunca entró en espera de Lock (último estado: {wait_type:?})"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn uniqueness_invariant_rejects_all_three_cross_source_collisions_and_releases_on_close(
    pool: PgPool,
) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    let other_tenant = TenantId::from_uuid(Uuid::new_v4());

    let issue_a = create_issue(&app, tenant, Some("github:pr:acme/api#100")).await;
    let issue_b = create_issue(&app, tenant, Some("orig:b")).await;
    let run_a = enter_verifying(&pool, tenant, issue_a, "w-1", Some("acme/api")).await;
    let run_b = enter_verifying(&pool, tenant, issue_b, "w-1", Some("acme/api")).await;

    let mut conn = app.acquire().await.unwrap();

    // Rechazo 1: vincular a B la `issues.fingerprint` de otro issue activo (A).
    let err = issues::link_fingerprint(
        &mut conn,
        run_b,
        "w-1",
        "github:pr:acme/api#100",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");

    // Vincular una huella adicional de PR a A funciona y la búsqueda la resuelve.
    let linked = issues::link_fingerprint(
        &mut conn,
        run_a,
        "w-1",
        "github:pr:acme/api#1",
        "publish_pr",
    )
    .await
    .unwrap();
    assert!(linked.changed);
    assert!(linked.fingerprint_id.is_some());
    assert!(linked.linked_at.is_some());

    // Rechazo 2: vincular a B una huella que ya es adicional de otro issue activo (A).
    let err = issues::link_fingerprint(
        &mut conn,
        run_b,
        "w-1",
        "github:pr:acme/api#1",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");

    // Rechazo 3a: crear un issue con `issues.fingerprint` igual a una huella adicional activa (23505).
    let err = issues::create(&mut conn, &new_issue(tenant, Some("github:pr:acme/api#1")))
        .await
        .unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("23505"), "{err}");

    // Rechazo 3b: `create_unless_fingerprint_active` devuelve None sin abortar la transacción.
    let mut tx = app.begin().await.unwrap();
    let created = issues::create_unless_fingerprint_active(
        &mut tx,
        &new_issue(tenant, Some("github:pr:acme/api#1")),
    )
    .await
    .unwrap();
    assert!(created.is_none());
    let found = issues::find_active_by_fingerprint(&mut tx, tenant, "github:pr:acme/api#1")
        .await
        .unwrap()
        .expect("sigue encontrando al issue dueño tras el savepoint");
    assert_eq!(found.id, issue_a);
    tx.commit().await.unwrap();

    // Aislamiento entre tenants: otro tenant puede usar la misma huella simultáneamente.
    let foreign_issue = create_issue(&app, other_tenant, Some("github:pr:acme/api#1")).await;
    assert_eq!(
        issues::find_active_by_fingerprint(&mut conn, other_tenant, "github:pr:acme/api#1")
            .await
            .unwrap()
            .unwrap()
            .id,
        foreign_issue
    );
    drop(conn);

    // Cerrar A en `done` libera la huella adicional y conserva el histórico en `issue_fingerprints`.
    close_verifying_issue(&pool, issue_a, run_a, IssueState::Done).await;
    let mut conn = app.acquire().await.unwrap();
    assert!(
        issues::find_active_by_fingerprint(&mut conn, tenant, "github:pr:acme/api#1")
            .await
            .unwrap()
            .is_none()
    );
    let history_a = issues::list_fingerprints(&mut conn, issue_a).await.unwrap();
    assert_eq!(history_a.len(), 1);
    assert_eq!(history_a[0].fingerprint, "github:pr:acme/api#1");

    // Reutilización 1: otro issue activo (B) puede tomarla como huella adicional.
    let reused = issues::link_fingerprint(
        &mut conn,
        run_b,
        "w-1",
        "github:pr:acme/api#1",
        "publish_pr",
    )
    .await
    .unwrap();
    assert!(reused.changed);
    assert_eq!(
        issues::find_active_by_fingerprint(&mut conn, tenant, "github:pr:acme/api#1")
            .await
            .unwrap()
            .unwrap()
            .id,
        issue_b
    );
    drop(conn);

    // Cerrar B en `failed` también libera la huella para que un issue nuevo la tome como propia.
    close_verifying_issue(&pool, issue_b, run_b, IssueState::Failed).await;
    let issue_c = create_issue(&app, tenant, Some("github:pr:acme/api#1")).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        issues::find_active_by_fingerprint(&mut conn, tenant, "github:pr:acme/api#1")
            .await
            .unwrap()
            .unwrap()
            .id,
        issue_c
    );
    assert_eq!(
        issues::list_fingerprints(&mut conn, issue_b)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn idempotency_own_fingerprint_noop_cap_and_run_trigger_audit(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    let issue = create_issue(&app, tenant, Some("github:pr:acme/api#100")).await;
    let run_id = enter_verifying(&pool, tenant, issue, "w-1", Some("acme/api")).await;

    let mut conn = app.acquire().await.unwrap();

    // Vincular la propia `issues.fingerprint`: no-op, sin fila ni evento.
    let own = issues::link_fingerprint(
        &mut conn,
        run_id,
        "w-1",
        "github:pr:acme/api#100",
        "publish_pr",
    )
    .await
    .unwrap();
    assert!(!own.changed);
    assert_eq!(own.fingerprint_id, None);
    assert!(
        issues::list_fingerprints(&mut conn, issue)
            .await
            .unwrap()
            .is_empty()
    );

    // Primera vinculación real (GitHub) y también se admite GitLab.
    let first = issues::link_fingerprint(
        &mut conn,
        run_id,
        "w-1",
        "github:pr:acme/api#10",
        "publish.pr-v1:auto",
    )
    .await
    .unwrap();
    assert!(first.changed);

    // Repetir la misma huella en el mismo issue: idempotente, no duplica ni emite otro evento.
    let second = issues::link_fingerprint(
        &mut conn,
        run_id,
        "w-1",
        "github:pr:acme/api#10",
        "publish.pr-v1:auto",
    )
    .await
    .unwrap();
    assert!(!second.changed);
    assert_eq!(second.fingerprint_id, first.fingerprint_id);
    assert_eq!(second.linked_at, first.linked_at);

    let list = issues::list_fingerprints(&mut conn, issue).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].fingerprint, "github:pr:acme/api#10");
    assert_eq!(list[0].linked_by, "publish.pr-v1:auto");
    assert_eq!(list[0].run_id, Some(run_id));

    let payloads: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'issue.fingerprint_linked' ORDER BY seq",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0]["issue_id"], issue.to_string());
    assert_eq!(payloads[0]["fingerprint"], "github:pr:acme/api#10");
    assert_eq!(payloads[0]["linked_by"], "publish.pr-v1:auto");
    assert_eq!(payloads[0]["run_id"], run_id.to_string());

    // Llenamos hasta el tope duro (`MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE`), mezclando GitLab.
    for idx in 1..MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE {
        let forge = if idx == 1 { "gitlab" } else { "github" };
        let out = issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            &format!("{forge}:pr:acme/api#{}", 10 + idx),
            "publish_pr",
        )
        .await
        .unwrap();
        assert!(out.changed);
    }
    assert_eq!(
        issues::list_fingerprints(&mut conn, issue)
            .await
            .unwrap()
            .len(),
        MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE
    );

    // En el tope, una huella nueva falla con `LimitExceeded`...
    let err = issues::link_fingerprint(
        &mut conn,
        run_id,
        "w-1",
        "github:pr:acme/api#999",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LimitExceeded), "{err}");

    // ...pero re-vincular una ya existente o la propia sigue siendo no-op.
    assert!(
        !issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#10",
            "publish_pr",
        )
        .await
        .unwrap()
        .changed
    );
    assert!(
        !issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#100",
            "publish_pr",
        )
        .await
        .unwrap()
        .changed
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rejects_lease_violations_non_verifying_repo_mismatch_and_invalid_inputs(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;

    let issue = create_issue(&app, tenant, None).await;
    let run_id = enter_verifying(&pool, tenant, issue, "w-1", Some("acme/api")).await;

    let mut conn = app.acquire().await.unwrap();

    // 1. H1: corrida inexistente → LeaseLost.
    let err = issues::link_fingerprint(
        &mut conn,
        RunId::from_uuid(Uuid::new_v4()),
        "w-1",
        "github:pr:acme/api#1",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LeaseLost), "{err}");

    // 2. H1: lease de otro worker → LeaseLost.
    let err = issues::link_fingerprint(
        &mut conn,
        run_id,
        "otro-worker",
        "github:pr:acme/api#1",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LeaseLost), "{err}");

    // 3. H1: lease vencido → LeaseLost.
    let issue_expired = create_issue(&app, tenant, None).await;
    let run_expired = enter_verifying(&pool, tenant, issue_expired, "w-1", Some("acme/api")).await;
    sqlx::query(
        "UPDATE verification_leases SET lease_until = now() - interval '5 seconds' WHERE run_id = $1",
    )
    .bind(run_expired.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let err = issues::link_fingerprint(
        &mut conn,
        run_expired,
        "w-1",
        "github:pr:acme/api#2",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LeaseLost), "{err}");

    // 4. H1: sin lease (borrado) → LeaseLost.
    sqlx::query("DELETE FROM verification_leases WHERE run_id = $1")
        .bind(run_expired.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let err = issues::link_fingerprint(
        &mut conn,
        run_expired,
        "w-1",
        "github:pr:acme/api#2",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LeaseLost), "{err}");

    // 5. H1: issue fuera de `verifying` (con lease aún vivo) → IssueNotVerifying (distinto de LeaseLost).
    let issue_non_verifying = create_issue(&app, tenant, None).await;
    let run_non_verifying =
        enter_verifying(&pool, tenant, issue_non_verifying, "w-1", Some("acme/api")).await;
    sqlx::query("UPDATE issues SET state = 'done'::issue_state WHERE id = $1")
        .bind(issue_non_verifying.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let err = issues::link_fingerprint(
        &mut conn,
        run_non_verifying,
        "w-1",
        "github:pr:acme/api#3",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, LinkFingerprintError::IssueNotVerifying),
        "{err}"
    );

    // 6. H1: corrida sin `workspace_repo` → InvalidInput.
    let issue_no_repo = create_issue(&app, tenant, None).await;
    let run_no_repo = enter_verifying(&pool, tenant, issue_no_repo, "w-1", None).await;
    let err = issues::link_fingerprint(
        &mut conn,
        run_no_repo,
        "w-1",
        "github:pr:acme/api#4",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, LinkFingerprintError::InvalidInput(ref msg) if msg.contains("workspace_repo")),
        "{err}"
    );

    // 7. H1: repo distinto al `workspace_repo` de la corrida → InvalidInput.
    let err = issues::link_fingerprint(
        &mut conn,
        run_id,
        "w-1",
        "github:pr:acme/otro#1",
        "publish_pr",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, LinkFingerprintError::InvalidInput(ref msg) if msg.contains("workspace_repo")),
        "{err}"
    );

    // 8. H1: huellas no-PR (`plan:…`, `alert:…`, texto libre) y formas inválidas de PR → InvalidInput.
    let too_long_pr = format!("github:pr:acme/api#{}", "1".repeat(MAX_FINGERPRINT_LEN));
    for bad_fp in [
        "",
        "   ",
        "plan:obj-1",
        "plan:obj-1:slug",
        "alert:abc",
        "texto-libre",
        "bitbucket:pr:acme/api#1",
        "github:issue:acme/api#1",
        "github:pr:acme/api",
        "github:pr:acme/api#",
        "github:pr:acme/api#0",
        "github:pr:acme/api#01",
        "github:pr:acme/api#-1",
        "github:pr:acme/api#abc",
        "github:pr:acme/api#1#2",
        "github:pr:#1",
        "github:pr:acme/api#1 ",
        " github:pr:acme/api#1",
        "github:pr:acme/api#1\n",
        "github:pr:acme/api#1\x07",
        too_long_pr.as_str(),
    ] {
        let err = issues::link_fingerprint(&mut conn, run_id, "w-1", bad_fp, "publish_pr")
            .await
            .unwrap_err();
        assert!(
            matches!(err, LinkFingerprintError::InvalidInput(_)),
            "huella {bad_fp:?}: {err}"
        );
    }

    // 9. H2: `linked_by` inválido (espacios, bidi Unicode, mayúsculas, dígito inicial, >64) → InvalidInput.
    let too_long_trigger = "a".repeat(65);
    for bad_trigger in [
        "",
        "   ",
        "publish pr",
        " publish_pr",
        "publish_pr ",
        "publish\u{202E}pr",
        "\u{202E}publish_pr",
        "publish\u{2028}pr",
        "Publish_pr",
        "1publish",
        "_publish",
        "a\nb",
        too_long_trigger.as_str(),
    ] {
        let err = issues::link_fingerprint(
            &mut conn,
            run_id,
            "w-1",
            "github:pr:acme/api#55",
            bad_trigger,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, LinkFingerprintError::InvalidInput(_)),
            "disparador {bad_trigger:?}: {err}"
        );
    }

    // H2 también en el CHECK de la tabla (incluso para el dueño con reclamo previo).
    for bad_trigger in ["publish pr", "publish\u{202E}pr"] {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             VALUES ($1, 'github:pr:acme/api#77', $2)",
        )
        .bind(tenant.as_uuid())
        .bind(issue.as_uuid())
        .execute(&mut *tx)
        .await
        .unwrap();
        let err = sqlx::query(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
             VALUES ($1, $2, 'github:pr:acme/api#77', $3)",
        )
        .bind(tenant.as_uuid())
        .bind(issue.as_uuid())
        .bind(bad_trigger)
        .execute(&mut *tx)
        .await
        .unwrap_err();
        assert_eq!(
            db_sqlstate(&err).as_deref(),
            Some("23514"),
            "CHECK linked_by {bad_trigger:?}: {err}"
        );
        tx.rollback().await.unwrap();
    }
}

/// H3: tras un error tipado (`AlreadyActive`) dentro de una transacción abierta del llamador,
/// el savepoint interno de `issues::link_fingerprint` deja la transacción sana (sin `25P02`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn savepoint_keeps_caller_transaction_usable_after_already_active(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;

    let issue_a = create_issue(&app, tenant, None).await;
    let issue_b = create_issue(&app, tenant, None).await;
    let run_a = enter_verifying(&pool, tenant, issue_a, "w-1", Some("acme/api")).await;
    let run_b = enter_verifying(&pool, tenant, issue_b, "w-1", Some("acme/api")).await;

    {
        let mut conn = app.acquire().await.unwrap();
        assert!(
            issues::link_fingerprint(
                &mut conn,
                run_a,
                "w-1",
                "github:pr:acme/api#42",
                "publish_pr"
            )
            .await
            .unwrap()
            .changed
        );
    }

    let mut tx = app.begin().await.unwrap();
    let err =
        issues::link_fingerprint(&mut tx, run_b, "w-1", "github:pr:acme/api#42", "publish_pr")
            .await
            .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");

    // La transacción del llamador sigue usable: consultas posteriores y commit funcionan.
    let owner = issues::find_active_by_fingerprint(&mut tx, tenant, "github:pr:acme/api#42")
        .await
        .unwrap()
        .expect("la transacción sigue sana tras AlreadyActive");
    assert_eq!(owner.id, issue_a);
    assert_eq!(
        issues::list_fingerprints(&mut tx, issue_a)
            .await
            .unwrap()
            .len(),
        1
    );
    tx.commit().await.unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn permissions_append_only_owner_guards_and_reserved_event_kind(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    let issue = create_issue(&app, tenant, None).await;
    let run_id = enter_verifying(&pool, tenant, issue, "w-1", Some("acme/api")).await;

    let mut app_conn = app.acquire().await.unwrap();
    let linked = issues::link_fingerprint(
        &mut app_conn,
        run_id,
        "w-1",
        "github:pr:acme/api#7",
        "publish_pr",
    )
    .await
    .unwrap();
    assert!(linked.changed);

    // Sesión real de la app: INSERT / UPDATE / DELETE / TRUNCATE sobre `issue_fingerprints`
    // y cualquier acceso a `issue_active_fingerprints` → 42501.
    for sql in [
        format!(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
             VALUES ('{}', '{}', 'github:pr:acme/api#8', 'publish_pr')",
            tenant.as_uuid(),
            issue.as_uuid()
        ),
        format!(
            "UPDATE issue_fingerprints SET fingerprint = 'github:pr:acme/api#99' WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
        format!(
            "DELETE FROM issue_fingerprints WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
        "TRUNCATE issue_fingerprints".into(),
        "SELECT count(*) FROM issue_active_fingerprints".into(),
        format!(
            "INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             VALUES ('{}', 'github:pr:acme/api#8', '{}')",
            tenant.as_uuid(),
            issue.as_uuid()
        ),
        "TRUNCATE issue_active_fingerprints".into(),
    ] {
        let err = sqlx::query(&sql).execute(&mut *app_conn).await.unwrap_err();
        assert_eq!(db_sqlstate(&err).as_deref(), Some("42501"), "{sql}: {err}");
    }

    // Dueño (H4): append-only (UPDATE, DELETE, TRUNCATE en `issue_fingerprints`) y
    // `BEFORE TRUNCATE` en `issue_active_fingerprints` → 42501.
    for sql in [
        format!(
            "UPDATE issue_fingerprints SET linked_by = 'owner' WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
        format!(
            "DELETE FROM issue_fingerprints WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
        "TRUNCATE issue_fingerprints".into(),
        "TRUNCATE issue_active_fingerprints".into(),
    ] {
        let err = sqlx::query(&sql).execute(&pool).await.unwrap_err();
        assert_eq!(db_sqlstate(&err).as_deref(), Some("42501"), "{sql}: {err}");
    }

    // Dueño (H4): un INSERT directo en `issue_fingerprints` sin reclamo previo en
    // `issue_active_fingerprints` se rechaza (23514) para no dejar huellas visibles sin reclamo.
    let err = sqlx::query(
        "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
         VALUES ($1, $2, 'github:pr:acme/api#88', 'owner_seed')",
    )
    .bind(tenant.as_uuid())
    .bind(issue.as_uuid())
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(db_sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // Dueño (H4): cambiar `tenant_id` o `id` de un issue con reclamos se rechaza (23514).
    let err = sqlx::query("UPDATE issues SET tenant_id = $2 WHERE id = $1")
        .bind(issue.as_uuid())
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(db_sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let err = sqlx::query("UPDATE issues SET id = $2 WHERE id = $1")
        .bind(issue.as_uuid())
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        matches!(db_sqlstate(&err).as_deref(), Some("23503" | "23514")),
        "{err}"
    );
    // Incluso en un issue sin jobs ni huellas, mutar `id` se rechaza en el trigger (23514).
    let bare_issue = create_issue(&app, tenant, None).await;
    let err = sqlx::query("UPDATE issues SET id = $2 WHERE id = $1")
        .bind(bare_issue.as_uuid())
        .bind(Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(db_sqlstate(&err).as_deref(), Some("23514"), "{err}");

    // La app no puede emitir `issue.fingerprint_linked` ni ocupar su dedupe con `append_event`,
    // pero sí puede emitir `issue.requested`.
    for (kind, dedupe) in [
        (
            "issue.fingerprint_linked",
            format!("custom:{}", Uuid::new_v4()),
        ),
        (
            "issue.requested",
            format!("issue.fingerprint_linked:{}", Uuid::new_v4()),
        ),
    ] {
        let ev = CanonicalEvent {
            id: EventId::from_uuid(Uuid::new_v4()),
            tenant_id: tenant,
            source: EventSource::Internal,
            kind: EventKind::new(kind),
            dedupe_key: DedupeKey::new(dedupe.clone()),
            correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
            occurred_at: Utc::now(),
            subject: Subject::default(),
            payload: serde_json::json!({}),
            raw_ref: RawRef::new("internal:test"),
        };
        let err = events::append(&mut app_conn, &ev).await.unwrap_err();
        assert_eq!(
            store_sqlstate(&err).as_deref(),
            Some("42501"),
            "{kind}/{dedupe}: {err}"
        );
    }
    let allowed = CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new("issue.requested"),
        dedupe_key: DedupeKey::new(format!("test:issue:{}", Uuid::new_v4())),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: Utc::now(),
        subject: Subject::default(),
        payload: serde_json::json!({"role": "dev"}),
        raw_ref: RawRef::new("internal:test"),
    };
    assert!(matches!(
        events::append(&mut app_conn, &allowed).await.unwrap(),
        events::AppendOutcome::Inserted { .. }
    ));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn find_active_by_fingerprint_uses_indexes_on_both_sources(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    // Sembramos suficientes filas en bloque para que el planificador elija índices de forma
    // natural (sin desactivar `enable_seqscan`), insertando primero los reclamos activos (H4).
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "WITH seeded AS (
             INSERT INTO issues (
                 tenant_id, title, body, priority, risk_class, fingerprint, role,
                 correlation_id, max_attempts, max_pending_reentries
             )
             SELECT $1, 'seed-' || g, '', 0, 'R1'::risk_class, 'orig:' || g, 'dev',
                    gen_random_uuid(), 3, 3
             FROM generate_series(1, 1500) g
             RETURNING id, fingerprint
         ),
         claimed AS (
             INSERT INTO issue_active_fingerprints (tenant_id, fingerprint, issue_id)
             SELECT $1, 'github:pr:acme/api#' || substring(fingerprint FROM 6), id
             FROM seeded
             RETURNING tenant_id, issue_id, fingerprint
         )
         INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
         SELECT tenant_id, issue_id, fingerprint, 'seed'
         FROM claimed",
    )
    .bind(tenant.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    sqlx::query("ANALYZE issues").execute(&pool).await.unwrap();
    sqlx::query("ANALYZE issue_fingerprints")
        .execute(&pool)
        .await
        .unwrap();

    let mut conn = app.acquire().await.unwrap();
    let plan_lines: Vec<String> = sqlx::query_scalar(
        "EXPLAIN (FORMAT TEXT)
         SELECT id FROM issues
         WHERE id IN (
             SELECT id FROM issues
             WHERE tenant_id = $1 AND fingerprint = $2 AND state NOT IN ('done', 'failed')
             UNION
             SELECT f.issue_id FROM issue_fingerprints f
             WHERE f.tenant_id = $1 AND f.fingerprint = $2
         )
           AND tenant_id = $1
           AND state NOT IN ('done', 'failed')
         ORDER BY created_at, id
         LIMIT 1
         FOR UPDATE",
    )
    .bind(tenant.as_uuid())
    .bind("github:pr:acme/api#42")
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    let plan = plan_lines.join("\n");
    assert!(
        plan.contains("issues_one_active_per_fingerprint"),
        "falta índice de issues.fingerprint en el plan:\n{plan}"
    );
    assert!(
        plan.contains("issue_fingerprints_lookup"),
        "falta índice de issue_fingerprints en el plan:\n{plan}"
    );
    assert!(
        !plan.contains("Seq Scan"),
        "hay un Seq Scan inesperado en el plan:\n{plan}"
    );
}

/// Carreras deterministas (sin temporizadores) entre dos conexiones reales de la app:
/// 1) `link_issue_fingerprint` vs `issues::create` sobre la misma huella;
/// 2) `link_issue_fingerprint` vs `issues::create_unless_fingerprint_active`;
/// 3) `issues::create` vs `link_issue_fingerprint`;
/// 4) dos `link_issue_fingerprint` en paralelo sobre issues distintos;
/// 5) tormenta sincronizada por barrera (mitad creando, mitad vinculando): gana exactamente uno.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concurrent_claims_across_paths_allow_only_one_winner(pool: PgPool) {
    let app = app_pool(&pool, 16).await;
    let tenant = TenantId::INTERNAL;
    let issue_a = create_issue(&app, tenant, None).await;
    let issue_b = create_issue(&app, tenant, None).await;
    let run_a = enter_verifying(&pool, tenant, issue_a, "w-1", Some("acme/api")).await;
    let run_b = enter_verifying(&pool, tenant, issue_b, "w-1", Some("acme/api")).await;

    // 1) Tx1 vincula `github:pr:acme/api#1` a A (sin commitear); Tx2 intenta `issues::create`.
    {
        let mut tx1 = app.begin().await.unwrap();
        let linked =
            issues::link_fingerprint(&mut tx1, run_a, "w-1", "github:pr:acme/api#1", "publish_pr")
                .await
                .unwrap();
        assert!(linked.changed);

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::create(&mut conn2, &new_issue(tenant, Some("github:pr:acme/api#1"))).await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert_eq!(store_sqlstate(&err).as_deref(), Some("23505"), "{err}");
    }

    // 2) Tx1 vincula `github:pr:acme/api#2` a A (sin commitear); Tx2 corre
    //    `create_unless_fingerprint_active` dentro de una tx abierta (camino del router).
    {
        let mut tx1 = app.begin().await.unwrap();
        issues::link_fingerprint(&mut tx1, run_a, "w-1", "github:pr:acme/api#2", "publish_pr")
            .await
            .unwrap();

        let mut tx2 = app.begin().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            let created = issues::create_unless_fingerprint_active(
                &mut tx2,
                &new_issue(tenant, Some("github:pr:acme/api#2")),
            )
            .await
            .unwrap();
            let winner =
                issues::find_active_by_fingerprint(&mut tx2, tenant, "github:pr:acme/api#2")
                    .await
                    .unwrap()
                    .map(|i| i.id);
            tx2.commit().await.unwrap();
            (created, winner)
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let (created, winner) = handle.await.unwrap();
        assert!(created.is_none());
        assert_eq!(winner, Some(issue_a));
    }

    // 3) Tx1 crea un issue con `github:pr:acme/api#3` (sin commitear); Tx2 intenta `link_fingerprint`.
    {
        let mut tx1 = app.begin().await.unwrap();
        let created = issues::create(&mut tx1, &new_issue(tenant, Some("github:pr:acme/api#3")))
            .await
            .unwrap();

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::link_fingerprint(
                &mut conn2,
                run_a,
                "w-1",
                "github:pr:acme/api#3",
                "publish_pr",
            )
            .await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");
        let mut conn = app.acquire().await.unwrap();
        assert_eq!(
            issues::find_active_by_fingerprint(&mut conn, tenant, "github:pr:acme/api#3")
                .await
                .unwrap()
                .unwrap()
                .id,
            created.id
        );
    }

    // 4) Dos `link_issue_fingerprint` simultáneos sobre issues distintos (A y B) por `#4`.
    {
        let mut tx1 = app.begin().await.unwrap();
        issues::link_fingerprint(&mut tx1, run_a, "w-1", "github:pr:acme/api#4", "publish_pr")
            .await
            .unwrap();

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::link_fingerprint(
                &mut conn2,
                run_b,
                "w-1",
                "github:pr:acme/api#4",
                "publish_pr",
            )
            .await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");
    }

    // 5) Tormenta sincronizada por barrera: 5 creando + 5 vinculando sobre `#5`.
    {
        let mut runs = Vec::new();
        for _ in 0..5 {
            let target = create_issue(&app, tenant, None).await;
            let run = enter_verifying(&pool, tenant, target, "w-1", Some("acme/api")).await;
            runs.push(run);
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut tasks = Vec::new();
        for run in runs {
            let app = app.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut conn = app.acquire().await.unwrap();
                match issues::link_fingerprint(
                    &mut conn,
                    run,
                    "w-1",
                    "github:pr:acme/api#5",
                    "storm",
                )
                .await
                {
                    Ok(out) => out.changed,
                    Err(LinkFingerprintError::AlreadyActive) => false,
                    Err(other) => panic!("error inesperado al vincular: {other}"),
                }
            }));
        }
        for _ in 0..5 {
            let app = app.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut conn = app.acquire().await.unwrap();
                issues::create_unless_fingerprint_active(
                    &mut conn,
                    &new_issue(tenant, Some("github:pr:acme/api#5")),
                )
                .await
                .unwrap()
                .is_some()
            }));
        }
        let mut winners = 0usize;
        for t in tasks {
            if t.await.unwrap() {
                winners += 1;
            }
        }
        assert_eq!(winners, 1, "solo una transacción puede tomar `#5`");
        let active_claims: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM issue_active_fingerprints
             WHERE tenant_id = $1 AND fingerprint = 'github:pr:acme/api#5'",
        )
        .bind(tenant.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_claims, 1);
    }
}
