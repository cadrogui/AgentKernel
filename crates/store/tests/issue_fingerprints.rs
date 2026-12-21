#![forbid(unsafe_code)]
//! T-17a (ADR-0074 §5.4): tabla `issue_fingerprints`, unicidad global de huellas activas entre
//! `issues.fingerprint` y huellas adicionales, función SECURITY DEFINER `link_issue_fingerprint`,
//! permisos de la aplicación, append-only para el dueño, kind reservado `issue.fingerprint_linked`,
//! búsqueda con índice en ambas fuentes y carreras deterministas entre conexiones reales.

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

async fn close_issue(owner: &PgPool, id: IssueId, terminal: IssueState) {
    assert!(matches!(terminal, IssueState::Done | IssueState::Failed));
    // Camino válido del grafo de estados: open → queued → leased → verifying → done|failed.
    let mut tx = owner.begin().await.unwrap();
    for state in ["queued", "leased", "verifying"] {
        sqlx::query("UPDATE issues SET state = $2::issue_state WHERE id = $1")
            .bind(id.as_uuid())
            .bind(state)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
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

    let issue_a = create_issue(&app, tenant, Some("orig:a")).await;
    let issue_b = create_issue(&app, tenant, Some("orig:b")).await;

    let mut conn = app.acquire().await.unwrap();

    // Rechazo 1: vincular a B la `issues.fingerprint` de otro issue activo (A).
    let err = issues::link_fingerprint(&mut conn, tenant, issue_b, "orig:a", "publish_pr", None)
        .await
        .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");

    // Vincular una huella adicional a A funciona y la búsqueda la resuelve.
    let linked = issues::link_fingerprint(
        &mut conn,
        tenant,
        issue_a,
        "github:pr:acme/api#1",
        "publish_pr",
        None,
    )
    .await
    .unwrap();
    assert!(linked.changed);
    assert!(linked.fingerprint_id.is_some());
    assert!(linked.linked_at.is_some());

    // Rechazo 2: vincular a B una huella que ya es adicional de otro issue activo (A).
    let err = issues::link_fingerprint(
        &mut conn,
        tenant,
        issue_b,
        "github:pr:acme/api#1",
        "publish_pr",
        None,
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
    close_issue(&pool, issue_a, IssueState::Done).await;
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
        tenant,
        issue_b,
        "github:pr:acme/api#1",
        "publish_pr",
        None,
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
    close_issue(&pool, issue_b, IssueState::Failed).await;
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
    let issue = create_issue(&app, tenant, Some("orig:own")).await;

    // Creamos un job y una corrida reales para verificar el registro de `run_id`.
    let run_id: RunId = {
        let mut conn = app.acquire().await.unwrap();
        let job_id: Uuid = sqlx::query_scalar(
            "INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
             VALUES ($1, $2, 'dev', 3) RETURNING id",
        )
        .bind(tenant.as_uuid())
        .bind(issue.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        let r: Uuid = sqlx::query_scalar(
            "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start, started_at)
             VALUES ($1, $2, $3, 'dev', 'w-1', 'open'::issue_state, now()) RETURNING id",
        )
        .bind(tenant.as_uuid())
        .bind(job_id)
        .bind(issue.as_uuid())
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        RunId::from_uuid(r)
    };

    let mut conn = app.acquire().await.unwrap();

    // Vincular la propia `issues.fingerprint`: no-op, sin fila ni evento.
    let own = issues::link_fingerprint(
        &mut conn,
        tenant,
        issue,
        "orig:own",
        "publish_pr",
        Some(run_id),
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

    // Primera vinculación real con `run_id`.
    let first = issues::link_fingerprint(
        &mut conn,
        tenant,
        issue,
        "github:pr:acme/api#10",
        "publish_pr",
        Some(run_id),
    )
    .await
    .unwrap();
    assert!(first.changed);

    // Repetir la misma huella en el mismo issue: idempotente, no duplica ni emite otro evento.
    let second = issues::link_fingerprint(
        &mut conn,
        tenant,
        issue,
        "github:pr:acme/api#10",
        "publish_pr",
        Some(run_id),
    )
    .await
    .unwrap();
    assert!(!second.changed);
    assert_eq!(second.fingerprint_id, first.fingerprint_id);
    assert_eq!(second.linked_at, first.linked_at);

    let list = issues::list_fingerprints(&mut conn, issue).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].fingerprint, "github:pr:acme/api#10");
    assert_eq!(list[0].linked_by, "publish_pr");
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
    assert_eq!(payloads[0]["linked_by"], "publish_pr");
    assert_eq!(payloads[0]["run_id"], run_id.to_string());

    // `run_id` ajeno al issue se rechaza.
    let other_issue = create_issue(&app, tenant, None).await;
    let err = issues::link_fingerprint(
        &mut conn,
        tenant,
        other_issue,
        "github:pr:acme/api#99",
        "publish_pr",
        Some(run_id),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, LinkFingerprintError::InvalidInput(_)),
        "{err}"
    );

    // Llenamos hasta el tope duro (`MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE`).
    for idx in 1..MAX_ADDITIONAL_FINGERPRINTS_PER_ISSUE {
        let out = issues::link_fingerprint(
            &mut conn,
            tenant,
            issue,
            &format!("github:pr:acme/api#{}", 10 + idx),
            "publish_pr",
            None,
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
        tenant,
        issue,
        "github:pr:acme/api#over",
        "publish_pr",
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::LimitExceeded), "{err}");

    // ...pero re-vincular una ya existente o la propia sigue siendo no-op.
    assert!(
        !issues::link_fingerprint(
            &mut conn,
            tenant,
            issue,
            "github:pr:acme/api#10",
            "publish_pr",
            None
        )
        .await
        .unwrap()
        .changed
    );
    assert!(
        !issues::link_fingerprint(&mut conn, tenant, issue, "orig:own", "publish_pr", None)
            .await
            .unwrap()
            .changed
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rejects_invalid_format_inactive_issue_and_wrong_tenant(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    let other_tenant = TenantId::from_uuid(Uuid::new_v4());
    let issue = create_issue(&app, tenant, None).await;

    let mut conn = app.acquire().await.unwrap();

    let too_long = "a".repeat(MAX_FINGERPRINT_LEN + 1);
    let multibyte_over = "é".repeat(129); // 258 bytes > 256
    for bad in [
        "",
        "   ",
        " lead",
        "trail ",
        "con espacio",
        "linea\nnueva",
        "tab\taqui",
        "cr\raqui",
        "bell\x07",
        "del\x7f",
        too_long.as_str(),
        multibyte_over.as_str(),
    ] {
        let err = issues::link_fingerprint(&mut conn, tenant, issue, bad, "publish_pr", None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, LinkFingerprintError::InvalidInput(_)),
            "huella {bad:?}: {err}"
        );
    }

    // Disparador inválido.
    let long_trigger = "t".repeat(201);
    for bad_trigger in ["", "   ", "a\nb", long_trigger.as_str()] {
        let err = issues::link_fingerprint(&mut conn, tenant, issue, "ok:fp", bad_trigger, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, LinkFingerprintError::InvalidInput(_)),
            "disparador {bad_trigger:?}: {err}"
        );
    }

    // Tenant distinto o issue inexistente → IssueNotFound.
    let err = issues::link_fingerprint(&mut conn, other_tenant, issue, "ok:fp", "publish_pr", None)
        .await
        .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::IssueNotFound), "{err}");
    let err = issues::link_fingerprint(
        &mut conn,
        tenant,
        IssueId::from_uuid(Uuid::new_v4()),
        "ok:fp",
        "publish_pr",
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, LinkFingerprintError::IssueNotFound), "{err}");
    drop(conn);

    // Issue cerrado (`done` y `failed`) → IssueInactive.
    close_issue(&pool, issue, IssueState::Done).await;
    let failed_issue = create_issue(&app, tenant, None).await;
    close_issue(&pool, failed_issue, IssueState::Failed).await;
    let mut conn = app.acquire().await.unwrap();
    for closed in [issue, failed_issue] {
        let err = issues::link_fingerprint(&mut conn, tenant, closed, "ok:fp", "publish_pr", None)
            .await
            .unwrap_err();
        assert!(matches!(err, LinkFingerprintError::IssueInactive), "{err}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn permissions_append_only_and_reserved_event_kind(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let tenant = TenantId::INTERNAL;
    let issue = create_issue(&app, tenant, None).await;

    let mut app_conn = app.acquire().await.unwrap();
    let linked = issues::link_fingerprint(
        &mut app_conn,
        tenant,
        issue,
        "github:pr:acme/api#7",
        "publish_pr",
        None,
    )
    .await
    .unwrap();
    assert!(linked.changed);

    // Sesión real de la app: INSERT / UPDATE / DELETE / TRUNCATE sobre `issue_fingerprints` → 42501.
    for sql in [
        format!(
            "INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
             VALUES ('{}', '{}', 'direct:fp', 'app')",
            tenant.as_uuid(),
            issue.as_uuid()
        ),
        format!(
            "UPDATE issue_fingerprints SET fingerprint = 'tampered' WHERE issue_id = '{}'",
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
             VALUES ('{}', 'direct:fp', '{}')",
            tenant.as_uuid(),
            issue.as_uuid()
        ),
    ] {
        let err = sqlx::query(&sql).execute(&mut *app_conn).await.unwrap_err();
        assert_eq!(db_sqlstate(&err).as_deref(), Some("42501"), "{sql}: {err}");
    }

    // Dueño: también append-only (UPDATE y DELETE → 42501).
    for sql in [
        format!(
            "UPDATE issue_fingerprints SET linked_by = 'owner' WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
        format!(
            "DELETE FROM issue_fingerprints WHERE issue_id = '{}'",
            issue.as_uuid()
        ),
    ] {
        let err = sqlx::query(&sql).execute(&pool).await.unwrap_err();
        assert_eq!(db_sqlstate(&err).as_deref(), Some("42501"), "{sql}: {err}");
    }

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
    // natural (sin desactivar `enable_seqscan`).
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
         )
         INSERT INTO issue_fingerprints (tenant_id, issue_id, fingerprint, linked_by)
         SELECT $1, id, 'extra:' || substring(fingerprint FROM 6), 'seed'
         FROM seeded",
    )
    .bind(tenant.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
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
    .bind("extra:42")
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

    // 1) Tx1 vincula `race:1` a A (sin commitear); Tx2 intenta `issues::create` con `race:1`.
    {
        let mut tx1 = app.begin().await.unwrap();
        let linked =
            issues::link_fingerprint(&mut tx1, tenant, issue_a, "race:1", "publish_pr", None)
                .await
                .unwrap();
        assert!(linked.changed);

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::create(&mut conn2, &new_issue(tenant, Some("race:1"))).await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert_eq!(store_sqlstate(&err).as_deref(), Some("23505"), "{err}");
    }

    // 2) Tx1 vincula `race:2` a A (sin commitear); Tx2 corre `create_unless_fingerprint_active`
    //    dentro de una tx abierta (camino del router): espera, devuelve None y ve a A.
    {
        let mut tx1 = app.begin().await.unwrap();
        issues::link_fingerprint(&mut tx1, tenant, issue_a, "race:2", "publish_pr", None)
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
                &new_issue(tenant, Some("race:2")),
            )
            .await
            .unwrap();
            let winner = issues::find_active_by_fingerprint(&mut tx2, tenant, "race:2")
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

    // 3) Tx1 crea un issue con `race:3` (sin commitear); Tx2 intenta `link_issue_fingerprint`.
    {
        let mut tx1 = app.begin().await.unwrap();
        let created = issues::create(&mut tx1, &new_issue(tenant, Some("race:3")))
            .await
            .unwrap();

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::link_fingerprint(&mut conn2, tenant, issue_a, "race:3", "publish_pr", None)
                .await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");
        let mut conn = app.acquire().await.unwrap();
        assert_eq!(
            issues::find_active_by_fingerprint(&mut conn, tenant, "race:3")
                .await
                .unwrap()
                .unwrap()
                .id,
            created.id
        );
    }

    // 4) Dos `link_issue_fingerprint` simultáneos sobre issues distintos (A y B) por `race:4`.
    {
        let mut tx1 = app.begin().await.unwrap();
        issues::link_fingerprint(&mut tx1, tenant, issue_a, "race:4", "publish_pr", None)
            .await
            .unwrap();

        let mut conn2 = app.acquire().await.unwrap();
        let pid2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *conn2)
            .await
            .unwrap();
        let handle = tokio::spawn(async move {
            issues::link_fingerprint(&mut conn2, tenant, issue_b, "race:4", "publish_pr", None)
                .await
        });

        wait_for_lock(&pool, pid2).await;
        tx1.commit().await.unwrap();

        let err = handle.await.unwrap().unwrap_err();
        assert!(matches!(err, LinkFingerprintError::AlreadyActive), "{err}");
    }

    // 5) Tormenta sincronizada por barrera: 5 creando + 5 vinculando sobre `race:storm`.
    {
        let mut targets = Vec::new();
        for _ in 0..5 {
            targets.push(create_issue(&app, tenant, None).await);
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(10));
        let mut tasks = Vec::new();
        for target in targets {
            let app = app.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut conn = app.acquire().await.unwrap();
                match issues::link_fingerprint(
                    &mut conn,
                    tenant,
                    target,
                    "race:storm",
                    "storm",
                    None,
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
                    &new_issue(tenant, Some("race:storm")),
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
        assert_eq!(winners, 1, "solo una transacción puede tomar `race:storm`");
        let active_claims: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM issue_active_fingerprints WHERE tenant_id = $1 AND fingerprint = 'race:storm'",
        )
        .bind(tenant.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(active_claims, 1);
    }
}
