#![forbid(unsafe_code)]
//! E7-S5: espejo SQL del estado visible y guardas de las tablas nuevas (L-067): cada una se
//! prueba como la aplicación con INSERT, UPDATE, DELETE y TRUNCATE.

use ak_domain::{
    AgentState, CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource,
    IssueState, PauseCause, RawRef, Subject, TenantId,
};
use ak_store::{PgPool, events, runs, workers};
use uuid::Uuid;

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

fn store_sqlstate(err: &ak_store::StoreError) -> Option<String> {
    match err {
        ak_store::StoreError::Db(db) => sqlstate(db),
        _ => None,
    }
}

async fn app(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

const STATES: [(IssueState, &str); 12] = [
    (IssueState::Open, "open"),
    (IssueState::Queued, "queued"),
    (IssueState::Leased, "leased"),
    (IssueState::Verifying, "verifying"),
    (IssueState::WaitingApproval, "waiting_approval"),
    (IssueState::Blocked, "blocked"),
    (IssueState::Paused, "paused"),
    (IssueState::Merging, "merging"),
    (IssueState::AwaitingTool, "awaiting_tool"),
    (IssueState::AwaitingPr, "awaiting_pr"),
    (IssueState::Done, "done"),
    (IssueState::Failed, "failed"),
];

/// `agent_visible_state` (SQL, la usa el trigger) es el espejo de `AgentState::derive`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn sql_visible_state_mirrors_the_domain(pool: PgPool) {
    let pauses = [
        (None, None),
        (Some("budget_hard"), Some(PauseCause::Budget)),
        (Some("no_progress"), Some(PauseCause::Breaker)),
        (Some("consecutive_failures"), Some(PauseCause::Breaker)),
        (Some("manual"), Some(PauseCause::Manual)),
    ];
    for (state, db_state) in STATES {
        for (db_pause, pause) in pauses {
            let (sql_state, sql_reason): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT agent_state, agent_reason
                 FROM agent_visible_state($1::issue_state, $2::issue_pause_reason)",
            )
            .bind(db_state)
            .bind(db_pause)
            .fetch_one(&pool)
            .await
            .unwrap();
            let derived = AgentState::derive(state, pause);
            assert_eq!(
                sql_state.as_deref(),
                derived.map(AgentState::state_str),
                "{db_state} {db_pause:?}"
            );
            assert_eq!(
                sql_reason.as_deref(),
                derived.and_then(AgentState::reason).map(|r| r.as_str()),
                "{db_state} {db_pause:?}"
            );
        }
    }
}

fn internal(tenant: TenantId, kind: &str, dedupe: &str) -> CanonicalEvent {
    let id = Uuid::new_v4();
    CanonicalEvent {
        id: EventId::from_uuid(id),
        tenant_id: tenant,
        source: EventSource::Internal,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(dedupe),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject::default(),
        payload: serde_json::json!({}),
        raw_ref: RawRef::new(format!("internal:test/{id}")),
    }
}

/// `agent.*` lo emite solo la base: la app no puede fabricar un cambio de estado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_app_cannot_forge_agent_events(pool: PgPool) {
    let app = app(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let mut conn = app.acquire().await.unwrap();
    for (kind, dedupe) in [
        ("agent.state_changed", "x:1"),
        ("issue.blocked", "agent.state_changed:x"),
    ] {
        let err = events::append(&mut conn, &internal(tenant, kind, dedupe))
            .await
            .unwrap_err();
        assert_eq!(store_sqlstate(&err).as_deref(), Some("42501"), "{kind}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn notification_fatigue_is_read_only_for_the_app(pool: PgPool) {
    let app = app(&pool).await;
    let tenant = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO notification_fatigue (tenant_id, role, failure_class) VALUES ($1, 'dev', 'oom')",
    )
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap();
    for sql in [
        "INSERT INTO notification_fatigue (tenant_id, role, failure_class) VALUES (gen_random_uuid(), 'dev', 'x')",
        "INSERT INTO notification_fatigue (tenant_id, role, failure_class) VALUES (gen_random_uuid(), 'dev', 'x') ON CONFLICT DO NOTHING",
        "UPDATE notification_fatigue SET repeats = repeats + 1",
        "DELETE FROM notification_fatigue",
        "TRUNCATE notification_fatigue",
    ] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{sql}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM notification_fatigue")
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(rows, 1, "la app sí la lee");
    // Ni el dueño rompe la guarda: una clave nace sin repeticiones y sube de a una.
    for sql in [
        "INSERT INTO notification_fatigue (tenant_id, role, failure_class, repeats) VALUES (gen_random_uuid(), 'dev', 'oom', 4)",
        "UPDATE notification_fatigue SET repeats = repeats + 2",
        "UPDATE notification_fatigue SET failure_class = 'timeout'",
        "UPDATE notification_fatigue SET repeats = repeats + 1, first_at = now() - interval '1 day'",
    ] {
        let err = sqlx::query(sql).execute(&pool).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{sql}");
    }
    let err = sqlx::query(
        "INSERT INTO notification_fatigue (tenant_id, role, failure_class) VALUES ($1, 'dev', 'Texto libre')",
    )
    .bind(tenant)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        sqlstate(&err).as_deref(),
        Some("23514"),
        "la clase no es texto libre"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_heartbeats_are_dated_by_the_database(pool: PgPool) {
    let app = app(&pool).await;
    let future = chrono::Utc::now() + chrono::TimeDelta::days(30);
    {
        let mut conn = app.acquire().await.unwrap();
        workers::beat(&mut conn, "w-1", "h", "0.0.0", future)
            .await
            .unwrap();
        workers::beat(&mut conn, "w-1", "h", "0.0.1", future)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE worker_heartbeats SET last_seen_at = now() + interval '1 day'")
        .execute(&app)
        .await
        .unwrap();
    let (started, seen, db_now): (
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as("SELECT started_at, last_seen_at, now() FROM worker_heartbeats")
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(
        started <= db_now && seen <= db_now,
        "nadie se declara vivo en el futuro"
    );
    let err = sqlx::query("UPDATE worker_heartbeats SET worker_id = 'otro'")
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
    for sql in [
        "DELETE FROM worker_heartbeats",
        "TRUNCATE worker_heartbeats",
    ] {
        let err = sqlx::query(sql).execute(&app).await.unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{sql}");
    }
}

/// E7-S7: la clave de fatiga de un aviso declarado la decide la base con la corrida (rol y
/// tenant de `runs`), solo para los dos kinds y una vez por corrida.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn declared_notice_fatigue_is_bound_to_the_run(pool: PgPool) {
    let app = app(&pool).await;
    let run = open_run(&pool).await;
    let id = ak_domain::RunId::from_uuid(run);
    let mut conn = app.acquire().await.unwrap();
    let first = runs::declared_notice_fatigue(&mut conn, id, "run.concerns")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first["role"], "dev");
    assert_eq!(first["failure_class"], "run_concerns");
    assert_eq!(first["fatigue"]["repeats"], 0);
    for kind in ["run.failed", "agent.state_changed", "run_concerns"] {
        let err = runs::declared_notice_fatigue(&mut conn, id, kind)
            .await
            .unwrap_err();
        assert_eq!(store_sqlstate(&err).as_deref(), Some("22023"), "{kind}");
    }
    let err = runs::declared_notice_fatigue(
        &mut conn,
        ak_domain::RunId::from_uuid(Uuid::new_v4()),
        "run.concerns",
    )
    .await
    .unwrap_err();
    assert_eq!(store_sqlstate(&err).as_deref(), Some("P0002"));
    // Con el aviso ya emitido, no vuelve a subir.
    let tenant: Uuid = sqlx::query_scalar("SELECT tenant_id FROM runs WHERE id = $1")
        .bind(run)
        .fetch_one(&pool)
        .await
        .unwrap();
    events::append(
        &mut conn,
        &internal(
            TenantId::from_uuid(tenant),
            "run.concerns",
            &format!("run.concerns:{run}"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        runs::declared_notice_fatigue(&mut conn, id, "run.concerns")
            .await
            .unwrap(),
        None
    );
    let repeats: i32 = sqlx::query_scalar(
        "SELECT repeats FROM notification_fatigue WHERE failure_class = 'run_concerns'",
    )
    .fetch_one(&app)
    .await
    .unwrap();
    assert_eq!(repeats, 0);
}

/// Corrida mínima (como dueño) para probar las guardas de la señal de vida.
async fn open_run(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "WITH i AS (
             INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, state)
             VALUES (gen_random_uuid(), 't', 'R1', 'dev', gen_random_uuid(), 'open')
             RETURNING id, tenant_id),
         j AS (
             INSERT INTO jobs (tenant_id, issue_id, role, max_attempts)
             SELECT tenant_id, id, 'dev', 3 FROM i RETURNING id, issue_id, tenant_id)
         INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         SELECT tenant_id, id, issue_id, 'dev', 'w', 'leased', now() FROM j
         RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Criterio 5: `current_tool` guarda solo un nombre; la entrada de la herramienta no entra.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn current_tool_holds_only_a_tool_name(pool: PgPool) {
    let app = app(&pool).await;
    let run = ak_domain::RunId::from_uuid(open_run(&pool).await);
    let mut conn = app.acquire().await.unwrap();
    assert!(
        runs::record_activity(&mut conn, run, Some("mcp__repo__read"))
            .await
            .unwrap()
    );
    // Un nombre inválido (con la entrada pegada) no se guarda; la actividad sí.
    assert!(
        runs::record_activity(
            &mut conn,
            run,
            Some("Bash {\"command\":\"cat /etc/passwd\"}")
        )
        .await
        .unwrap()
    );
    let stored = runs::get(&mut conn, run).await.unwrap().unwrap();
    assert_eq!(stored.current_tool.as_deref(), Some("mcp__repo__read"));
    assert!(stored.last_activity_at.is_some());
    let err = sqlx::query("UPDATE runs SET current_tool = 'Bash rm -rf' WHERE id = $1")
        .bind(run.as_uuid())
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
    // `stalled_at` se fija una vez; la actividad nunca retrocede.
    sqlx::query("UPDATE runs SET stalled_at = now() WHERE id = $1")
        .bind(run.as_uuid())
        .execute(&app)
        .await
        .unwrap();
    let err = sqlx::query("UPDATE runs SET stalled_at = now() + interval '1 s' WHERE id = $1")
        .bind(run.as_uuid())
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
    sqlx::query("UPDATE runs SET last_activity_at = '2000-01-01' WHERE id = $1")
        .bind(run.as_uuid())
        .execute(&app)
        .await
        .unwrap();
    let again = runs::get(&mut conn, run).await.unwrap().unwrap();
    assert!(again.last_activity_at >= stored.last_activity_at);
}

/// La pregunta solo se fija al bloquear con `needs_human`; la respuesta, nunca la app.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn needs_human_columns_are_guarded(pool: PgPool) {
    let app = app(&pool).await;
    let issue: Uuid = sqlx::query_scalar("SELECT issue_id FROM runs WHERE id = $1")
        .bind(open_run(&pool).await)
        .fetch_one(&pool)
        .await
        .unwrap();
    let err = sqlx::query("UPDATE issues SET needs_human_question = '¿x?' WHERE id = $1")
        .bind(issue)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
    let err = sqlx::query("UPDATE issues SET human_answer = 'sí' WHERE id = $1")
        .bind(issue)
        .execute(&app)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"));
    let err = sqlx::query(
        "INSERT INTO issues (tenant_id, title, risk_class, role, correlation_id, needs_human_question)
         VALUES (gen_random_uuid(), 't', 'R1', 'dev', gen_random_uuid(), '¿x?')",
    )
    .execute(&app)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
}
