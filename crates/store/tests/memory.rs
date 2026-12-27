#![forbid(unsafe_code)]
//! RH-23 · Memoria del rol: la purga vacía `body` (también en `search` y al leer con
//! `include_inactive=true`), el trigger rechaza purgar sin vaciar `body` y `memory_entries_guard`
//! cruza `project` con `subject.repo` del evento de origen del issue y con `runs.workspace_repo`.

use ak_domain::memory::{MemoryDraft, MemoryKind, MemoryProvenance};
use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueEvent,
    IssueState, RawRef, RiskClass, RunId, Subject, TenantId,
};
use ak_store::api_keys::{self, NewApiKey};
use ak_store::issues::{self, NewIssue};
use ak_store::jobs::{self, NewJob};
use ak_store::memory::{self, ListFilter, NewEntry};
use ak_store::runs::{self, NewRun};
use ak_store::{PgPool, StoreError, events};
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

fn db_sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|d| d.code())
        .map(|c| c.into_owned())
}

async fn app_pool(owner: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

async fn admin_pool(owner: &PgPool) -> PgPool {
    let options = ak_store::admin_options_for(&owner.connect_options()).unwrap();
    ak_store::connect_with(options, 2).await.unwrap()
}

async fn create_key(
    admin: &PgPool,
    tenant_id: TenantId,
    prefix: &str,
    secret: &str,
    owner: &str,
    scopes: &[&str],
) {
    let secret_sha256: String =
        sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
            .bind(secret)
            .fetch_one(admin)
            .await
            .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &NewApiKey {
            tenant_id,
            prefix: prefix.to_owned(),
            secret_sha256,
            owner: owner.to_owned(),
            label: format!("test-{prefix}"),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        },
    )
    .await
    .unwrap();
}

async fn run_for_issue_with_repo(pool: &PgPool, tenant: TenantId, repo: Option<&str>) -> RunId {
    run_for_issue_with_origin(pool, tenant, repo.map(|r| (EventSource::Github, r))).await
}

async fn run_for_issue_with_origin(
    pool: &PgPool,
    tenant: TenantId,
    origin: Option<(EventSource, &str)>,
) -> RunId {
    let mut tx = pool.begin().await.unwrap();
    let correlation_id = CorrelationId::from_uuid(Uuid::new_v4());
    let created_from_event = if let Some((source, repo)) = origin {
        let id = Uuid::new_v4();
        let origin = events::append(
            &mut tx,
            &CanonicalEvent {
                id: EventId::from_uuid(id),
                tenant_id: tenant,
                source,
                kind: EventKind::new("issues.opened"),
                dedupe_key: DedupeKey::new(format!("test:{id}")),
                correlation_id,
                occurred_at: chrono::Utc::now(),
                subject: Subject {
                    repo: Some(repo.to_owned()),
                    ..Subject::default()
                },
                payload: serde_json::json!({ "number": 1 }),
                raw_ref: RawRef::new(format!("test:{id}")),
            },
        )
        .await
        .unwrap();
        Some(origin.id())
    } else {
        None
    };
    let issue = issues::create(
        &mut tx,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: "issue de prueba".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: "dev".into(),
            correlation_id,
            created_from_event,
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap();
    issues::apply(&mut tx, issue.id, IssueEvent::MarkActionable)
        .await
        .unwrap();
    let job = jobs::insert(
        &mut tx,
        &NewJob {
            tenant_id: tenant,
            issue_id: issue.id,
            role: "dev".into(),
            priority: 0,
            max_attempts: 3,
            not_before: None,
            coalesce_key: None,
        },
    )
    .await
    .unwrap()
    .unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    jobs::lease(&mut tx, job.id, "w1", now + chrono::Duration::minutes(5))
        .await
        .unwrap();
    let run = runs::insert(
        &mut tx,
        &NewRun {
            tenant_id: tenant,
            job_id: job.id,
            issue_id: issue.id,
            role: "dev".into(),
            worker_id: "w1".into(),
            issue_state_at_start: IssueState::Leased,
            started_at: now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    run.id
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn purge_scrubs_body_and_search_vector_and_trigger_enforces_it(pool: PgPool) {
    let app = app_pool(&pool).await;
    let admin = admin_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    create_key(
        &admin,
        tenant,
        "a1b2c3d4e5f60001",
        "secreto-op-rh23",
        "ana",
        &["operate"],
    )
    .await;

    let run = run_for_issue_with_repo(&pool, tenant, Some("org/repo-a")).await;
    let secret_body = "SECRETO-FILTRADO-RH23-ABC987 en cuerpo";
    let draft = MemoryDraft {
        kind: MemoryKind::Decision,
        provenance: MemoryProvenance::Agent,
        title: "nota sensible".to_owned(),
        body: secret_body.to_owned(),
    };
    let id = Uuid::new_v4();
    let mut app_conn = app.acquire().await.unwrap();
    assert!(
        memory::insert(
            &mut app_conn,
            &NewEntry {
                id,
                run_id: run,
                project: "org/repo-a",
                draft: &draft,
                source_event_id: None,
                slot: "note:1",
            },
        )
        .await
        .unwrap()
    );

    // El trigger rechaza marcar purgada sin vaciar `body` (incluso para el dueño).
    let err = sqlx::query(
        "UPDATE memory_entries SET purged_at = now(), purged_by = 'ana', purged_key_id = id
         WHERE id = $1",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(db_sqlstate(&err).as_deref(), Some("23001"));

    // La purga humana vacía `body` y deja la metadata de auditoría.
    let purged = memory::purge_with_key(
        &mut app_conn,
        "a1b2c3d4e5f60001",
        "secreto-op-rh23",
        "dev",
        "org/repo-a",
        Some(id),
    )
    .await
    .unwrap();
    assert_eq!(purged, vec![id]);

    let (db_body, db_purged_by, db_purged_at): (
        String,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as("SELECT body, purged_by, purged_at FROM memory_entries WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(db_body, "");
    assert_eq!(db_purged_by.as_deref(), Some("ana"));
    assert!(db_purged_at.is_some());

    // `list(include_inactive: true)` y `get` no devuelven el cuerpo.
    let listed = memory::list(
        &mut app_conn,
        tenant,
        &ListFilter {
            role: Some("dev"),
            project: Some("org/repo-a"),
            include_inactive: true,
            ..ListFilter::default()
        },
        None,
        50,
    )
    .await
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].body, "");
    assert_eq!(listed[0].purged_by.as_deref(), Some("ana"));
    assert!(listed[0].purged_at.is_some());

    let fetched = memory::get(&mut app_conn, tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.body, "");

    // El índice `search` (`tsvector`) también se recalculó: buscar el secreto no devuelve la fila.
    let by_secret = memory::list(
        &mut app_conn,
        tenant,
        &ListFilter {
            query: Some("ABC987"),
            include_inactive: true,
            ..ListFilter::default()
        },
        None,
        50,
    )
    .await
    .unwrap();
    assert!(by_secret.is_empty(), "{by_secret:?}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn insert_cross_checks_project_against_issue_repo_and_workspace_repo(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let draft = MemoryDraft {
        kind: MemoryKind::Note,
        provenance: MemoryProvenance::Agent,
        title: "titulo".to_owned(),
        body: "cuerpo".to_owned(),
    };
    let mut app_conn = app.acquire().await.unwrap();

    // Issue con `subject.repo = org/repo-a`: mismo repo OK, otro repo rechazado con 23514.
    let run_a = run_for_issue_with_repo(&pool, tenant, Some("org/repo-a")).await;
    assert!(
        memory::insert(
            &mut app_conn,
            &NewEntry {
                id: Uuid::new_v4(),
                run_id: run_a,
                project: "org/repo-a",
                draft: &draft,
                source_event_id: None,
                slot: "note:1",
            },
        )
        .await
        .unwrap()
    );
    let err = memory::insert(
        &mut app_conn,
        &NewEntry {
            id: Uuid::new_v4(),
            run_id: run_a,
            project: "org/repo-b",
            draft: &draft,
            source_event_id: None,
            slot: "note:2",
        },
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));

    // Issue sin `subject.repo` pero corrida con `workspace_repo`: otro proyecto rechazado con 23514.
    let run_ws = run_for_issue_with_repo(&pool, tenant, None).await;
    let mut owner_conn = pool.acquire().await.unwrap();
    runs::set_workspace_repo(&mut owner_conn, run_ws, "org/repo-ws")
        .await
        .unwrap();
    let err = memory::insert(
        &mut app_conn,
        &NewEntry {
            id: Uuid::new_v4(),
            run_id: run_ws,
            project: "org/ajeno",
            draft: &draft,
            source_event_id: None,
            slot: "note:1",
        },
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
    assert!(
        memory::insert(
            &mut app_conn,
            &NewEntry {
                id: Uuid::new_v4(),
                run_id: run_ws,
                project: "org/repo-ws",
                draft: &draft,
                source_event_id: None,
                slot: "note:2",
            },
        )
        .await
        .unwrap()
    );

    // Fuente no confiable (`hook`) con `subject.repo` forjado: rechazado con 23514.
    let run_hook =
        run_for_issue_with_origin(&pool, tenant, Some((EventSource::Hook, "org/victima"))).await;
    let err = memory::insert(
        &mut app_conn,
        &NewEntry {
            id: Uuid::new_v4(),
            run_id: run_hook,
            project: "org/victima",
            draft: &draft,
            source_event_id: None,
            slot: "note:1",
        },
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));

    // Corrida sin repo confiable (`v_issue_repo IS NULL AND workspace_repo IS NULL`):
    // falla cerrado con 23514.
    let run_no_repo = run_for_issue_with_repo(&pool, tenant, None).await;
    let err = memory::insert(
        &mut app_conn,
        &NewEntry {
            id: Uuid::new_v4(),
            run_id: run_no_repo,
            project: "org/otro",
            draft: &draft,
            source_event_id: None,
            slot: "note:1",
        },
    )
    .await
    .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"));
}
