#![forbid(unsafe_code)]
//! Frontera de `objectives` y `key_results` (E8-S3, ADR-0026; L-045, L-067, L-077): definir y
//! cerrar objetivos es humano (funciones sin GRANT a la aplicación); la aplicación solo mide y
//! la base rechaza `done` sin KR cumplidos, un `met` que miente y la historia fabricada. Los
//! tests de permisos inician sesión como la aplicación; el pool del test es el dueño, que hace
//! de operador hasta que exista `agentkernel_operator`.

use ak_domain::{
    CanonicalEvent, Comparator, CorrelationId, DedupeKey, EventId, EventKind, EventSource,
    MetricSource, ObjectiveStatus, RawRef, RiskClass, Subject, TenantId,
};
use ak_store::issues::{self, NewIssue};
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use ak_store::{PgConnection, PgPool, events};
use chrono::{DateTime, Utc};
use uuid::Uuid;

async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

fn sqlstate(err: &sqlx::Error) -> String {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
        .unwrap_or_else(|| panic!("no es un error de la base: {err}"))
}

fn store_sqlstate(err: &ak_store::StoreError) -> String {
    match err {
        ak_store::StoreError::Db(db) => sqlstate(db),
        other => panic!("se esperaba un error de la base: {other}"),
    }
}

fn new_objective(tenant: TenantId) -> NewObjective {
    NewObjective {
        tenant_id: tenant,
        title: "Latencia p95 bajo 300 ms".into(),
        description: "API pública".into(),
        owner_role: "dev".into(),
        deadline: None,
        stall_after_runs: 5,
        stall_after_days: 7,
        created_by: "ana".into(),
    }
}

fn latency_kr(objective_id: Uuid) -> NewKeyResult {
    NewKeyResult {
        objective_id,
        metric: "p95_latency_ms".into(),
        comparator: Comparator::Lt,
        target: 300.0,
        source: MetricSource::Prometheus,
        query: "histogram_quantile(0.95, rate(http_seconds_bucket[5m])) * 1000".into(),
        added_by: "ana".into(),
    }
}

/// Objetivo con un KR, creado por el operador (el dueño en los tests).
async fn objective_with_kr(pool: &PgPool, tenant: TenantId) -> (Uuid, Uuid) {
    let mut conn = pool.acquire().await.unwrap();
    let id = objectives::create(&mut conn, &new_objective(tenant))
        .await
        .unwrap();
    let kr = objectives::add_key_result(&mut conn, &latency_kr(id))
        .await
        .unwrap();
    (id, kr)
}

async fn linked_issue(
    conn: &mut PgConnection,
    tenant: TenantId,
    objective: Option<Uuid>,
) -> Result<issues::IssueRecord, ak_store::StoreError> {
    let event = CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new("issue.requested"),
        dedupe_key: DedupeKey::new(Uuid::new_v4().to_string()),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: DateTime::<Utc>::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload: serde_json::json!({}),
        raw_ref: RawRef::new("internal:test"),
    };
    let appended = events::append(conn, &event).await?;
    issues::create(
        conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: objective,
            title: "bajar la latencia".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: "dev".into(),
            correlation_id: event.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn operator_defines_objectives_and_each_step_is_audited(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let (id, kr) = objective_with_kr(&pool, tenant).await;
    let mut conn = pool.acquire().await.unwrap();
    let objective = objectives::get(&mut conn, tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(objective.status, ObjectiveStatus::Active);
    assert_eq!(objective.created_by, "ana");
    assert_eq!(objective.runs_without_progress, 0);
    let krs = objectives::key_results(&mut conn, id).await.unwrap();
    assert_eq!(krs.len(), 1);
    assert_eq!(krs[0].id, kr);
    assert_eq!((krs[0].current, krs[0].met), (None, false));
    assert!(
        objectives::get(&mut conn, TenantId::from_uuid(Uuid::new_v4()), id)
            .await
            .unwrap()
            .is_none(),
        "otro tenant no lo ve"
    );

    assert!(objectives::close(&mut conn, id, "beto").await.unwrap());
    assert!(!objectives::close(&mut conn, id, "beto").await.unwrap());
    let closed = objectives::get(&mut conn, tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(closed.status, ObjectiveStatus::Closed);
    assert_eq!(closed.closed_by.as_deref(), Some("beto"));
    assert!(closed.ended_at.is_some());

    let kinds: Vec<(String, serde_json::Value)> =
        sqlx::query_as("SELECT kind, payload FROM events WHERE correlation_id = $1 ORDER BY seq")
            .bind(id)
            .fetch_all(&mut *conn)
            .await
            .unwrap();
    let names: Vec<&str> = kinds.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        names,
        ["objective.created", "key_result.added", "objective.closed"]
    );
    assert_eq!(kinds[0].1["human"], "ana");
    assert_eq!(kinds[2].1["human"], "beto");

    let err = objectives::add_key_result(&mut conn, &latency_kr(id))
        .await
        .unwrap_err();
    assert_eq!(
        store_sqlstate(&err),
        "23514",
        "un objetivo cerrado no suma KR"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_cannot_define_close_or_rewrite_objectives(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let (id, kr) = objective_with_kr(&pool, tenant).await;
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();

    // Las funciones humanas no están concedidas a la aplicación (L-077).
    let err = objectives::create(&mut conn, &new_objective(tenant))
        .await
        .unwrap_err();
    assert_eq!(store_sqlstate(&err), "42501");
    let err = objectives::add_key_result(&mut conn, &latency_kr(id))
        .await
        .unwrap_err();
    assert_eq!(store_sqlstate(&err), "42501");
    let err = objectives::close(&mut conn, id, "agente")
        .await
        .unwrap_err();
    assert_eq!(store_sqlstate(&err), "42501");
    // Las tres son del rol de operador y de nadie más.
    let grants: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT p.oid::regprocedure::text,
            has_function_privilege('agentkernel_operator', p.oid, 'EXECUTE'),
            has_function_privilege('agentkernel_app', p.oid, 'EXECUTE')
         FROM pg_proc p
         WHERE p.proname IN ('create_objective', 'add_key_result', 'close_objective')
         ORDER BY 1",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(grants.len(), 3);
    assert!(grants.iter().all(|(_, op, app)| *op && !*app), "{grants:?}");

    let denied = [
        format!(
            "INSERT INTO objectives (tenant_id, title, owner_role, created_by)
             VALUES ('{}', 't', 'dev', 'agente')",
            tenant.as_uuid()
        ),
        format!(
            "INSERT INTO objectives (id, tenant_id, title, owner_role, created_by)
             VALUES ('{id}', '{}', 't', 'dev', 'agente') ON CONFLICT (id) DO NOTHING",
            tenant.as_uuid()
        ),
        format!(
            "INSERT INTO key_results (tenant_id, objective_id, metric, comparator, target,
                source, query)
             VALUES ('{}', '{id}', 'm', '<', 1, 'verifier', 'issues_done')",
            tenant.as_uuid()
        ),
        format!("UPDATE objectives SET title = 'otro' WHERE id = '{id}'"),
        format!("UPDATE objectives SET closed_by = 'agente' WHERE id = '{id}'"),
        format!("UPDATE objectives SET stall_after_runs = 100 WHERE id = '{id}'"),
        format!("UPDATE key_results SET target = 1e9 WHERE id = '{kr}'"),
        format!("UPDATE key_results SET comparator = '>' WHERE id = '{kr}'"),
        format!("DELETE FROM objectives WHERE id = '{id}'"),
        format!("DELETE FROM key_results WHERE id = '{kr}'"),
        "TRUNCATE objectives CASCADE".to_owned(),
        "TRUNCATE key_results".to_owned(),
        "ALTER TABLE objectives DISABLE TRIGGER objectives_guard".to_owned(),
    ];
    for sql in &denied {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err), "42501", "{sql}");
    }

    // Cerrar es humano: ni con UPDATE de la columna permitida.
    let err =
        sqlx::query("UPDATE objectives SET status = 'closed', ended_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await
            .unwrap_err();
    assert_eq!(sqlstate(&err), "42501", "{err}");

    let rejected = [
        // done sin el KR cumplido.
        format!("UPDATE objectives SET status = 'done', ended_at = now() WHERE id = '{id}'"),
        // met que no coincide con current.
        format!("UPDATE key_results SET current = 350, met = true WHERE id = '{kr}'"),
        format!("UPDATE key_results SET current = 'NaN', met = false WHERE id = '{kr}'"),
        // el contador de estancamiento no se reinicia sin progreso.
        format!(
            "UPDATE objectives SET last_progress_at = last_progress_at - interval '1 day' WHERE id = '{id}'"
        ),
    ];
    for sql in &rejected {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{sql}");
    }
    sqlx::query("UPDATE objectives SET runs_without_progress = 3 WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .unwrap();
    let err = sqlx::query("UPDATE objectives SET runs_without_progress = 0 WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "23514", "reinicio sin progreso");
    sqlx::query(
        "UPDATE objectives SET runs_without_progress = 0,
            last_progress_at = last_progress_at + interval '1 second' WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *conn)
    .await
    .unwrap();

    // D1 de QA: nada de fechas en el futuro (reiniciarían el estancamiento o congelarían el
    // objetivo); un margen de 5 s tolera relojes desparejos.
    for sql in [
        format!(
            "UPDATE objectives SET runs_without_progress = 0,
                last_progress_at = now() + interval '1 day' WHERE id = '{id}'"
        ),
        format!("UPDATE objectives SET stalled_at = now() + interval '1 hour' WHERE id = '{id}'"),
        format!(
            "UPDATE key_results SET current = 350, met = false,
                measured_at = now() + interval '1 hour' WHERE id = '{kr}'"
        ),
    ] {
        let err = sqlx::query(&sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{sql}");
    }

    // La medición sí es de la aplicación; con el KR cumplido, done pasa y después nada cambia.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    objectives::record_measurement(&mut conn, kr, 250.0, true, now)
        .await
        .unwrap();
    sqlx::query("UPDATE objectives SET status = 'done', ended_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await
        .unwrap();
    for sql in [
        format!("UPDATE objectives SET runs_without_progress = 9 WHERE id = '{id}'"),
        format!("UPDATE objectives SET status = 'active', ended_at = NULL WHERE id = '{id}'"),
        format!("UPDATE key_results SET current = 999, met = false WHERE id = '{kr}'"),
    ] {
        let err = sqlx::query(&sql).execute(&mut *conn).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{sql}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rows_are_born_without_history_even_for_the_owner(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let (id, _) = objective_with_kr(&pool, tenant).await;
    let t = tenant.as_uuid();
    for sql in [
        format!(
            "INSERT INTO objectives (tenant_id, title, owner_role, created_by, status, ended_at)
             VALUES ('{t}', 't', 'dev', 'x', 'done', now())"
        ),
        format!(
            "INSERT INTO objectives (tenant_id, title, owner_role, created_by, runs_without_progress)
             VALUES ('{t}', 't', 'dev', 'x', 4)"
        ),
        format!(
            "INSERT INTO key_results (tenant_id, objective_id, metric, comparator, target, source,
                query, current, met)
             VALUES ('{t}', '{id}', 'm', '<', 300, 'prometheus', 'q', 250, true)"
        ),
        format!(
            "INSERT INTO key_results (tenant_id, objective_id, metric, comparator, target, source,
                query)
             VALUES ('{t}', '{id}', 'm', '<', 300, 'verifier', 'cualquier_cosa')"
        ),
    ] {
        let err = sqlx::query(&sql).execute(&pool).await.unwrap_err();
        assert_eq!(sqlstate(&err), "23514", "{sql}");
    }
    let other = Uuid::new_v4();
    let err = sqlx::query(&format!(
        "INSERT INTO key_results (tenant_id, objective_id, metric, comparator, target, source,
            query)
         VALUES ('{other}', '{id}', 'm', '<', 300, 'prometheus', 'q')"
    ))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err), "23503", "KR de otro tenant");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn issues_link_only_to_active_objectives_of_their_tenant(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let (id, _) = objective_with_kr(&pool, tenant).await;
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();

    let issue = linked_issue(&mut conn, tenant, Some(id)).await.unwrap();
    assert_eq!(issue.objective_id, Some(id));
    assert_eq!(
        objectives::objective_of_issue(&mut conn, issue.id)
            .await
            .unwrap(),
        Some(id)
    );

    let other = TenantId::from_uuid(Uuid::new_v4());
    let err = linked_issue(&mut conn, other, Some(id)).await.unwrap_err();
    assert_eq!(store_sqlstate(&err), "23503", "objetivo de otro tenant");
    let err = linked_issue(&mut conn, tenant, Some(Uuid::new_v4()))
        .await
        .unwrap_err();
    assert_eq!(store_sqlstate(&err), "23503", "objetivo inexistente");

    // La aplicación no re-vincula un issue existente.
    let err = sqlx::query("UPDATE issues SET objective_id = NULL WHERE id = $1")
        .bind(issue.id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err), "42501");

    let mut owner = pool.acquire().await.unwrap();
    objectives::close(&mut owner, id, "ana").await.unwrap();
    let err = linked_issue(&mut conn, tenant, Some(id)).await.unwrap_err();
    assert_eq!(store_sqlstate(&err), "23503", "objetivo cerrado");
}
