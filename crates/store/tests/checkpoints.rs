#![forbid(unsafe_code)]
//! E7-S7: guardas de `run_checkpoints` y del estado declarado de `runs`, probadas como la
//! aplicación (L-045, L-067): la base acota lo que el driver ya acotó y no deja reescribir.

use ak_domain::RunId;
use ak_store::{PgPool, StoreError, checkpoints, runs};
use uuid::Uuid;

fn sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

fn raw_sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

async fn app(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

/// Corrida abierta mínima (como dueño), en `running`.
async fn open_run(pool: &PgPool) -> RunId {
    let id: Uuid = sqlx::query_scalar(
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
    .unwrap();
    sqlx::query("UPDATE runs SET state = 'running' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    RunId::from_uuid(id)
}

async fn close(pool: &PgPool, run: RunId) {
    sqlx::query(
        "UPDATE runs SET state = 'finished', outcome = 'completed', ended_at = now() WHERE id = $1",
    )
    .bind(run.as_uuid())
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn checkpoints_are_bounded_ordered_and_append_only(pool: PgPool) {
    let app = app(&pool).await;
    let run = open_run(&pool).await;
    let mut conn = app.acquire().await.unwrap();

    let row = checkpoints::insert(&mut conn, run, 1, "leí el repo")
        .await
        .unwrap();
    assert_eq!(row.seq, 1);
    // Tenant e issue los copia la base desde la corrida.
    let (tenant, issue): (Uuid, Uuid) =
        sqlx::query_as("SELECT tenant_id, issue_id FROM runs WHERE id = $1")
            .bind(run.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (row.tenant_id.as_uuid(), row.issue_id.as_uuid()),
        (tenant, issue)
    );

    for (seq, text) in [
        (2, "x".repeat(201)),
        (2, String::new()),
        (2, "con\ncontrol".to_owned()),
        (2, " con borde ".to_owned()),
        // Fuera de orden: el siguiente es el 2.
        (3, "salto".to_owned()),
        (1, "repetido".to_owned()),
        (21, "fuera de rango".to_owned()),
    ] {
        let err = checkpoints::insert(&mut conn, run, seq, &text)
            .await
            .unwrap_err();
        assert!(
            matches!(sqlstate(&err).as_deref(), Some("23514" | "23505")),
            "{seq} {text:?}: {err}"
        );
    }
    checkpoints::insert(&mut conn, run, 2, &"ñ".repeat(200))
        .await
        .unwrap();

    for sql in [
        "UPDATE run_checkpoints SET text = 'otro'",
        "DELETE FROM run_checkpoints",
        "TRUNCATE run_checkpoints",
    ] {
        let err = sqlx::query(sql).execute(&mut *conn).await.unwrap_err();
        assert!(
            matches!(raw_sqlstate(&err).as_deref(), Some("42501" | "23001")),
            "{sql}: {err}"
        );
    }
    // Ni el dueño reescribe la historia.
    let err = sqlx::query("UPDATE run_checkpoints SET text = 'otro'")
        .execute(&pool)
        .await
        .unwrap_err();
    assert_eq!(raw_sqlstate(&err).as_deref(), Some("23001"), "{err}");

    // Con la corrida cerrada no entra ninguno más.
    close(&pool, run).await;
    let err = checkpoints::insert(&mut conn, run, 3, "tarde")
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
    let all = checkpoints::for_run(&mut conn, run).await.unwrap();
    assert_eq!(all.len(), 2);
}

/// Hasta 20 por corrida, también si alguien saltea el driver.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn at_most_twenty_checkpoints_per_run(pool: PgPool) {
    let app = app(&pool).await;
    let run = open_run(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    for seq in 1..=20 {
        checkpoints::insert(&mut conn, run, seq, &format!("paso {seq}"))
            .await
            .unwrap();
    }
    let err = checkpoints::insert(&mut conn, run, 21, "uno más")
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
}

/// El último checkpoint de la corrida anterior es el rastro del wake siguiente; una corrida
/// anterior sin checkpoints no muestra uno más viejo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_trail_is_the_last_checkpoint_of_the_previous_run(pool: PgPool) {
    let app = app(&pool).await;
    let first = open_run(&pool).await;
    let issue: Uuid = sqlx::query_scalar("SELECT issue_id FROM runs WHERE id = $1")
        .bind(first.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    let issue = ak_domain::IssueId::from_uuid(issue);
    let mut conn = app.acquire().await.unwrap();
    checkpoints::insert(&mut conn, first, 1, "uno")
        .await
        .unwrap();
    checkpoints::insert(&mut conn, first, 2, "dos")
        .await
        .unwrap();
    let current = RunId::from_uuid(Uuid::new_v4());
    assert_eq!(
        checkpoints::last_for_issue(&mut conn, issue, current)
            .await
            .unwrap(),
        None,
        "una corrida abierta no deja rastro"
    );
    close(&pool, first).await;
    assert_eq!(
        checkpoints::last_for_issue(&mut conn, issue, current)
            .await
            .unwrap()
            .as_deref(),
        Some("dos")
    );
    // Otra corrida del mismo issue, terminada y sin checkpoints, tapa el rastro viejo.
    let second: Uuid = sqlx::query_scalar(
        "INSERT INTO runs (tenant_id, job_id, issue_id, role, worker_id, issue_state_at_start,
             started_at)
         SELECT tenant_id, job_id, issue_id, role, 'w', 'leased', now() + interval '1 second'
         FROM runs WHERE id = $1
         RETURNING id",
    )
    .bind(first.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    close(&pool, RunId::from_uuid(second)).await;
    assert_eq!(
        checkpoints::last_for_issue(&mut conn, issue, current)
            .await
            .unwrap(),
        None
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_declared_status_is_written_once_on_an_open_run(pool: PgPool) {
    let app = app(&pool).await;
    let run = open_run(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    for (status, reason) in [
        ("finished", "ok"),
        ("done", "con\tcontrol"),
        ("done", &*"x".repeat(301)),
    ] {
        let err = runs::set_declared_status(&mut conn, run, status, reason)
            .await
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{status}: {err}");
    }
    runs::set_declared_status(&mut conn, run, "blocked", "falta el token")
        .await
        .unwrap();
    let err = runs::set_declared_status(&mut conn, run, "done", "ahora sí")
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");

    let other = open_run(&pool).await;
    close(&pool, other).await;
    let err = runs::set_declared_status(&mut conn, other, "done", "tarde")
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err}");
}
