#![forbid(unsafe_code)]
//! E1-S1: event log append-only con idempotencia, contra Postgres real (ADR-0016).

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::events::{self, AppendOutcome};
use ak_store::{APP_USER, PgPool, StoreError};
use chrono::{DateTime, Utc};
use uuid::Uuid;

fn event(tenant: TenantId, dedupe_key: &str) -> CanonicalEvent {
    CanonicalEvent {
        id: EventId::from_uuid(Uuid::new_v4()),
        tenant_id: tenant,
        source: EventSource::Github,
        kind: EventKind::new("pr.opened"),
        dedupe_key: DedupeKey::new(dedupe_key),
        correlation_id: CorrelationId::from_uuid(Uuid::new_v4()),
        occurred_at: DateTime::<Utc>::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: Subject {
            repo: Some("acme/api".into()),
            pr: Some(42),
            ..Subject::default()
        },
        payload: serde_json::json!({"title": "fix: timeout"}),
        raw_ref: RawRef::new("s3://raw/1"),
    }
}

fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::new_v4())
}

/// Pool que inicia sesión como el usuario de la aplicación (LOGIN propio, no `SET ROLE`).
async fn app_pool(pool: &PgPool, max: u32) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, max).await.unwrap()
}

fn sqlstate(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.into_owned())
}

async fn count_events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn same_dedupe_key_twice_keeps_one_row_and_reports_duplicate(pool: PgPool) {
    let app = app_pool(&pool, 2).await;
    let mut conn = app.acquire().await.unwrap();
    let tenant = tenant();
    let first = event(tenant, "delivery-1");
    let mut resend = event(tenant, "delivery-1");
    resend.payload = serde_json::json!({"otro": "payload"});

    let inserted = events::append(&mut conn, &first).await.unwrap();
    let duplicate = events::append(&mut conn, &resend).await.unwrap();

    assert_eq!(
        inserted,
        AppendOutcome::Inserted {
            id: first.id,
            seq: 1
        }
    );
    assert_eq!(
        duplicate,
        AppendOutcome::Duplicate {
            id: first.id,
            seq: 1
        }
    );
    assert_eq!(count_events(&pool).await, 1);
    let stored = events::get(&mut conn, first.id).await.unwrap().unwrap();
    assert_eq!(stored.event, first, "el reenvío no pisa el evento original");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn dedupe_key_is_unique_per_tenant_only(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let a = events::append(&mut conn, &event(tenant(), "k"))
        .await
        .unwrap();
    let b = events::append(&mut conn, &event(tenant(), "k"))
        .await
        .unwrap();
    assert!(matches!(a, AppendOutcome::Inserted { seq: 1, .. }));
    assert!(matches!(b, AppendOutcome::Inserted { seq: 2, .. }));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn read_after_roundtrips_the_canonical_event(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    let tenant = tenant();
    let sent: Vec<_> = (0..3).map(|n| event(tenant, &format!("d-{n}"))).collect();
    for e in &sent {
        events::append(&mut conn, e).await.unwrap();
    }
    let read = events::read_after(&mut conn, 1, 10).await.unwrap();
    assert_eq!(read.iter().map(|e| e.seq).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(read[0].event, sent[1]);
    assert_eq!(read[1].event, sent[2]);
}

/// Defecto 1 de QA: con la sesión del usuario de la aplicación no hay forma de volver al dueño
/// ni de escribir `events` o `event_seq` por fuera de `append_event`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn app_user_cannot_escape_or_write_the_log_directly(pool: PgPool) {
    let app = app_pool(&pool, 1).await;
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &event(tenant(), "k"))
        .await
        .unwrap();

    let (session, current): (String, String) =
        sqlx::query_as("SELECT session_user::text, current_user::text")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!((session.as_str(), current.as_str()), (APP_USER, APP_USER));

    // RESET ROLE no cambia nada: la sesión ya es del usuario de la aplicación.
    sqlx::query("RESET ROLE").execute(&mut *conn).await.unwrap();
    let attacks = [
        "SET ROLE agentkernel",
        "SET SESSION AUTHORIZATION agentkernel",
        "ALTER TABLE events DISABLE TRIGGER USER",
        "UPDATE events SET kind = 'reescrito'",
        "DELETE FROM events",
        "TRUNCATE events",
        "INSERT INTO events (id, tenant_id, seq, source, kind, dedupe_key, correlation_id,
            occurred_at, payload, raw_ref)
         VALUES (gen_random_uuid(), gen_random_uuid(), 502, 'hook', 'x', 'x',
            gen_random_uuid(), now(), '{}', 'x')",
        "UPDATE event_seq SET last_seq = 0",
        "CREATE TABLE public.event_seq_shadow (last_seq bigint)",
    ];
    for statement in attacks {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert_eq!(
            sqlstate(&err).as_deref(),
            Some("42501"),
            "{statement}: {err}"
        );
    }

    let next = events::append(&mut conn, &event(tenant(), "k2"))
        .await
        .unwrap();
    assert_eq!(
        next,
        AppendOutcome::Inserted {
            id: next.id(),
            seq: 2
        }
    );
    let (count, kind): (i64, String) = sqlx::query_as("SELECT count(*), min(kind) FROM events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((count, kind.as_str()), (2, "pr.opened"));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn startup_guard_rejects_the_owner_and_accepts_the_app_user(pool: PgPool) {
    let err = ak_store::verify_app_privileges(&pool).await.unwrap_err();
    assert!(matches!(err, StoreError::PrivilegedAppUser(_)), "{err}");
    let app = app_pool(&pool, 1).await;
    ak_store::verify_app_privileges(&app).await.unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn owner_is_also_stopped_by_the_append_only_trigger(pool: PgPool) {
    let mut conn = pool.acquire().await.unwrap();
    events::append(&mut conn, &event(tenant(), "k"))
        .await
        .unwrap();
    for statement in ["UPDATE events SET kind = 'x'", "DELETE FROM events"] {
        let err = sqlx::query(statement)
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("append-only"),
            "{statement}: {err}"
        );
    }
    assert_eq!(count_events(&pool).await, 1);
}

/// 10.000 appends desde 20 tareas concurrentes mientras un lector avanza por `seq`: el lector
/// nunca ve un hueco (si ve N+1, ya vio N) y al final `seq` es exactamente 1..=10.000.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn ten_thousand_concurrent_appends_leave_no_visible_gaps(pool: PgPool) {
    const WRITERS: usize = 20;
    const PER_WRITER: usize = 500;
    const TOTAL: i64 = (WRITERS * PER_WRITER) as i64;

    let app = app_pool(&pool, WRITERS as u32 + 1).await;
    let tenant = tenant();

    let reader = {
        let app = app.clone();
        tokio::spawn(async move {
            let mut conn = app.acquire().await.unwrap();
            let mut last = 0_i64;
            let mut reads = 0_u32;
            while last < TOTAL {
                for stored in events::read_after(&mut conn, last, 1_000).await.unwrap() {
                    assert_eq!(stored.seq, last + 1, "hueco visible después de {last}");
                    last = stored.seq;
                }
                reads += 1;
                tokio::task::yield_now().await;
            }
            reads
        })
    };

    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let app = app.clone();
            tokio::spawn(async move {
                let mut conn = app.acquire().await.unwrap();
                for n in 0..PER_WRITER {
                    let outcome = events::append(&mut conn, &event(tenant, &format!("{w}-{n}")))
                        .await
                        .unwrap();
                    assert!(matches!(outcome, AppendOutcome::Inserted { .. }));
                }
            })
        })
        .collect();
    for writer in writers {
        writer.await.unwrap();
    }
    let reads = reader.await.unwrap();
    assert!(
        reads > 1,
        "el lector tiene que haber leído en paralelo a los escritores"
    );

    let (count, min, max): (i64, i64, i64) =
        sqlx::query_as("SELECT count(*), min(seq), max(seq) FROM events")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((count, min, max), (TOTAL, 1, TOTAL));
}
