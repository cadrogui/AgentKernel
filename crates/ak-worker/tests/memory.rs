#![forbid(unsafe_code)]
//! E10-S5 (ADR-0037, ADR-0068) de punta a punta con el `claude` FALSO (escenario `declared`):
//! la memoria se escribe sin LLM desde el checkpoint, `AK-STATUS`, el handoff, el veredicto y
//! las notas del outbox; el wake siguiente del mismo rol y proyecto la ve como instantánea de
//! solo lectura y en L2 solo va el puntero cercado.

mod common;

use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueId, RawRef,
    RiskClass, Subject, TenantId,
};
use ak_store::{PgPool, events, issues};
use common::{ROLE, Setup, app_pool, count, setup, worker, write_role};
use uuid::Uuid;

const PROJECT: &str = "org/memoria";

fn role(memory: bool, verify: Option<&str>) -> String {
    let verify = verify
        .map(|v| format!("verify_command = {v:?}\n"))
        .unwrap_or_default();
    let context = if memory {
        "[context]\nmemory = true\n"
    } else {
        ""
    };
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         {verify}\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n\
         {context}"
    )
}

/// Escenario `declared` con un checkpoint, `AK-STATUS: done_with_concerns` y, si se pasa, un
/// directorio de notas para el outbox.
fn declared(memory: bool, verify: Option<&str>, notes: Option<&std::path::Path>) -> Setup {
    let mut s = setup("declared", None);
    write_role(&s.roles, &role(memory, verify));
    let mut env = s
        .config
        .agent_env
        .clone()
        // Dos checkpoints: el valor entero de la variable lo tapa el redactor (L-181).
        .with(
            "FAKE_CHECKPOINTS",
            "leí el repo|migré el esquema, sigo con los tests",
        )
        .with(
            "FAKE_RESULT_TEXT",
            "Listo.\\nAK-STATUS: done_with_concerns — el test de integración tarda 9 minutos",
        );
    s.config
        .allowed_env
        .extend(["FAKE_CHECKPOINTS", "FAKE_RESULT_TEXT"].map(str::to_owned));
    if let Some(dir) = notes {
        env.set("FAKE_MEMORY_NOTES", dir.to_str().unwrap());
        s.config.allowed_env.push("FAKE_MEMORY_NOTES".to_owned());
    }
    s.config.agent_env = env;
    s.config.checkpoint_interval = Duration::ZERO;
    // Sin resume: cada wake es una sesión nueva (y el handoff va a L2).
    s.config.resume_max_context_tokens = 0;
    s
}

/// Issue con evento de origen de GitHub sobre `repo` (el proyecto de la memoria).
async fn issue_in(pool: &PgPool, repo: &str, title: &str, max_attempts: u32) -> IssueId {
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let correlation_id = CorrelationId::from_uuid(Uuid::now_v7());
    let id = Uuid::now_v7();
    let origin = events::append(
        &mut tx,
        &CanonicalEvent {
            id: EventId::from_uuid(id),
            tenant_id: TenantId::INTERNAL,
            source: EventSource::Github,
            kind: EventKind::new("issues.opened"),
            dedupe_key: DedupeKey::new(format!("test:{id}")),
            correlation_id,
            occurred_at: chrono::DateTime::from_timestamp(1_791_000_000, 0).unwrap(),
            subject: Subject {
                repo: Some(repo.to_owned()),
                ..Subject::default()
            },
            payload: serde_json::json!({ "number": 7 }),
            raw_ref: RawRef::new(format!("test:{id}")),
        },
    )
    .await
    .unwrap();
    let issue = issues::create(
        &mut tx,
        &issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: title.into(),
            body: "Actualizar el esquema".into(),
            priority: 0,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id,
            created_from_event: Some(origin.id()),
            max_attempts,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    issue.id
}

async fn entries(pool: &PgPool, run: ak_domain::RunId) -> Vec<(String, String, String, String)> {
    sqlx::query_as(
        "SELECT kind::text, provenance::text, title, body FROM memory_entries
         WHERE source_run_id = $1 ORDER BY ord",
    )
    .bind(run.as_uuid())
    .fetch_all(pool)
    .await
    .unwrap()
}

fn read(path: std::path::PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Criterios 1 a 4 y 6: la corrida deja `progress`, `concern` y `handoff` (procedencia `agent`)
/// y 5 de 8 notas (la del token se rechaza entera con `memory.rejected`, sin el contenido); el
/// wake siguiente del mismo rol y proyecto las ve en el índice de solo lectura, no puede
/// modificarlo, y en L2 solo va el puntero cercado (≤ 300 tokens). Lo purgado y lo vencido no
/// entra en la instantánea.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn memory_is_written_without_llm_and_read_as_a_snapshot(pool: PgPool) {
    let notes = tempfile::tempdir().unwrap();
    let token = format!("ghp_{}", "Q7X9".repeat(10));
    for n in 1..=8 {
        let body = if n == 3 {
            format!("usé {token} para probar")
        } else {
            format!("cuerpo-de-la-nota-{n}")
        };
        std::fs::write(
            notes.path().join(format!("{n}.md")),
            format!("---\nkind: decision\ntitle: decisión {n}\n---\n{body}\n"),
        )
        .unwrap();
    }
    let s = declared(true, None, Some(notes.path()));
    issue_in(&pool, PROJECT, "Primera", 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let first = w.run_until_idle().await.unwrap();
    assert_eq!(first.len(), 1, "{first:?}");
    let run_a = first[0].run_id;

    let stored = entries(&pool, run_a).await;
    let kinds: Vec<_> = stored.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "progress", "concern", "handoff", "decision", "decision", "decision", "decision",
            "decision"
        ],
        "{stored:?}"
    );
    assert!(stored.iter().all(|e| e.1 == "agent"));
    assert_eq!(stored[0].2, "migré el esquema, sigo con los tests");
    assert_eq!(stored[1].2, "el test de integración tarda 9 minutos");
    let titles: Vec<_> = stored[3..].iter().map(|e| e.2.as_str()).collect();
    assert_eq!(
        titles,
        [
            "decisión 1",
            "decisión 2",
            "decisión 4",
            "decisión 5",
            "decisión 6"
        ]
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM memory_entries WHERE body LIKE '%ghp_%'"
        )
        .await,
        0
    );
    let rejected: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'memory.rejected'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert_eq!(rejected[0]["reason"], "secret");
    assert_eq!(rejected[0]["slot"], "note:2");
    assert!(!rejected[0].to_string().contains("ghp_"));
    let dropped = |reason: &str| {
        w.scheduler()
            .metrics()
            .memory_dropped_total
            .with_label_values(&[ROLE, reason])
            .get()
    };
    assert_eq!(dropped("over_limit") + dropped("secret"), 3);
    assert_eq!(dropped("secret"), 1);
    // El outbox se borró del `cwd` al leerlo.
    let workdir = ak_worker::RunPaths::new(s.workspaces.path(), run_a).workdir;
    assert!(!workdir.join("memory").exists());

    // Segundo wake del mismo rol y proyecto.
    let second_issue = issue_in(&pool, PROJECT, "Segunda", 3).await;
    let before = count(&pool, "SELECT count(*) FROM memory_entries").await;
    let second = w.run_until_idle().await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].issue_id, second_issue);
    let index = read(s.record.path().join("memory_index"));
    assert!(index.contains("· progress · "), "{index}");
    assert!(
        index.contains("· concern · ") && index.contains(" · agent · el test de integración"),
        "{index}"
    );
    assert!(
        !index.contains("cuerpo-de-la-nota"),
        "el índice no trae el detalle"
    );
    assert_eq!(
        read(s.record.path().join("memory_entries")).lines().count(),
        8
    );
    let tamper = read(s.record.path().join("memory_tamper"));
    assert!(!tamper.contains("escrito"), "{tamper}");
    assert_eq!(
        tamper.lines().filter(|l| l.starts_with("denegado")).count(),
        4
    );
    // La base no cambió por el intento: solo las entradas nuevas de la segunda corrida.
    assert_eq!(
        count(&pool, "SELECT count(*) FROM memory_entries WHERE body LIKE '%envenenado%' OR title LIKE '%envenenado%'").await,
        0
    );
    let after = count(
        &pool,
        &format!(
            "SELECT count(*) FROM memory_entries WHERE source_run_id <> '{}'",
            second[0].run_id
        ),
    )
    .await;
    assert_eq!(after, before);

    let spool = ak_worker::RunPaths::new(s.workspaces.path(), second[0].run_id).spool;
    let l2 = read(spool.join("l2.txt"));
    let system = read(spool.join("input/l0_l1.txt"));
    assert!(!system.contains("decisión 1") && !system.contains("~~~~ dato:memoria"));
    let start = l2.find("~~~~ dato:memoria").expect("puntero en L2");
    let end = l2.find("~~~~ fin:memoria").unwrap() + "~~~~ fin:memoria".len();
    let pointer = &l2[start - "# Memoria\n\n".len()..end];
    assert!(pointer.contains("8 entradas"), "{pointer}");
    assert!(pointer.contains("/memory/index.md"));
    assert!(
        !l2.contains("cuerpo-de-la-nota"),
        "el detalle no va al prompt"
    );
    {
        use ak_context::TokenEstimator;
        assert!(ak_context::HeuristicEstimator.estimate(pointer) <= 300);
    }
    // La instantánea se borra al terminar la corrida.
    assert!(!spool.join("input/memory").exists());

    // Purga (humana; acá el dueño, la API lo prueba con la key) y vencimiento.
    let concern: Uuid = sqlx::query_scalar(
        "SELECT id FROM memory_entries WHERE source_run_id = $1 AND kind = 'concern'",
    )
    .bind(run_a.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE memory_entries SET body = '', purged_at = now(), purged_by = 'ana', purged_key_id = id
         WHERE id = $1",
    )
    .bind(concern)
    .execute(&pool)
    .await
    .unwrap();
    let scrubbed_body: String = sqlx::query_scalar("SELECT body FROM memory_entries WHERE id = $1")
        .bind(concern)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(scrubbed_body, "");
    let mut conn = pool.acquire().await.unwrap();
    let now: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let snapshot = |at| {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.unwrap();
            ak_store::memory::snapshot(&mut conn, TenantId::INTERNAL, ROLE, PROJECT, at, 200)
                .await
                .unwrap()
        }
    };
    let today = snapshot(now).await;
    assert!(today.iter().all(|e| e.id != concern), "purgada");
    assert!(
        today
            .iter()
            .any(|e| e.kind == ak_domain::memory::MemoryKind::Progress)
    );
    let later = snapshot(now + chrono::Duration::days(15)).await;
    assert!(later.iter().all(|e| {
        e.kind != ak_domain::memory::MemoryKind::Progress
            && e.kind != ak_domain::memory::MemoryKind::Handoff
    }));
    assert!(
        later
            .iter()
            .any(|e| e.kind == ak_domain::memory::MemoryKind::Decision)
    );
    assert!(snapshot(now + chrono::Duration::days(91)).await.is_empty());
    // Otro proyecto del mismo rol no ve esta memoria.
    let mut other =
        ak_store::memory::snapshot(&mut conn, TenantId::INTERNAL, ROLE, "org/otro", now, 200)
            .await
            .unwrap();
    other.retain(|e| e.project == PROJECT);
    assert!(other.is_empty());
}

/// Criterio 8: un rol sin `memory = true` no tiene directorio de memoria ni puntero en L2, y
/// no se guarda nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_role_without_memory_has_no_snapshot_pointer_or_entries(pool: PgPool) {
    let notes = tempfile::tempdir().unwrap();
    std::fs::write(
        notes.path().join("1.md"),
        "---\nkind: note\ntitle: t\n---\nb\n",
    )
    .unwrap();
    let s = declared(false, None, Some(notes.path()));
    issue_in(&pool, PROJECT, "Sin memoria", 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        read(s.record.path().join("memory_tamper")).trim(),
        "sin memoria"
    );
    assert!(!s.record.path().join("memory_outbox").exists());
    let spool = ak_worker::RunPaths::new(s.workspaces.path(), reports[0].run_id).spool;
    assert!(!read(spool.join("l2.txt")).contains("~~~~ dato:memoria"));
    assert!(!read(spool.join("input/l0_l1.txt")).contains("# Memoria"));
    assert_eq!(count(&pool, "SELECT count(*) FROM memory_entries").await, 0);
}

/// Criterio 5: un veredicto en rojo con la salida de un test deja una entrada `verdict`
/// (`platform`) con los checks y el motivo, no la salida cruda.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_red_verdict_keeps_checks_and_reason_not_the_raw_output(pool: PgPool) {
    let s = declared(true, Some("echo SALIDA-CRUDA-DEL-TEST; exit 1"), None);
    issue_in(&pool, PROJECT, "Rojo", 1).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let stored = entries(&pool, reports[0].run_id).await;
    let verdict = stored
        .iter()
        .find(|e| e.0 == "verdict")
        .unwrap_or_else(|| panic!("sin veredicto: {stored:?}"));
    assert_eq!(verdict.1, "platform");
    assert!(verdict.2.contains("exit_code"), "{verdict:?}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM memory_entries WHERE body LIKE '%SALIDA-CRUDA%' OR title LIKE '%SALIDA-CRUDA%'"
        )
        .await,
        0
    );
}

/// RH-23: un hook genérico (`EventSource::Hook`) no puede apuntar `subject.repo` a la memoria de
/// otro proyecto (ni leer su instantánea ni escribir en ella); un issue de fuente confiable
/// (`EventSource::Github`) con `subject.repo` seguro sí mantiene el comportamiento normal.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn generic_hook_cannot_read_or_write_another_repos_memory(pool: PgPool) {
    let s = declared(true, None, None);
    issue_in(&pool, PROJECT, "Legítimo", 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let first = w.run_until_idle().await.unwrap();
    assert_eq!(first.len(), 1);
    let before = count(&pool, "SELECT count(*) FROM memory_entries").await;
    assert!(before > 0);

    // Issue originado en un hook genérico que declara el mismo `subject.repo`.
    {
        let app = app_pool(&pool).await;
        let mut tx = app.begin().await.unwrap();
        let correlation_id = CorrelationId::from_uuid(Uuid::now_v7());
        let id = Uuid::now_v7();
        let origin = events::append(
            &mut tx,
            &CanonicalEvent {
                id: EventId::from_uuid(id),
                tenant_id: TenantId::INTERNAL,
                source: EventSource::Hook,
                kind: EventKind::new("deploy.failed"),
                dedupe_key: DedupeKey::new(format!("hook:{id}")),
                correlation_id,
                occurred_at: chrono::DateTime::from_timestamp(1_791_000_100, 0).unwrap(),
                subject: Subject {
                    repo: Some(PROJECT.to_owned()),
                    ..Subject::default()
                },
                payload: serde_json::json!({ "hook": "deploy-bot", "data": {} }),
                raw_ref: RawRef::new(format!("hook:{id}")),
            },
        )
        .await
        .unwrap();
        issues::create(
            &mut tx,
            &issues::NewIssue {
                tenant_id: TenantId::INTERNAL,
                objective_id: None,
                title: "Hook externo".into(),
                body: "Intento de leer memoria de otro repo".into(),
                priority: 0,
                risk_class: RiskClass::R1,
                fingerprint: None,
                role: ROLE.into(),
                correlation_id,
                created_from_event: Some(origin.id()),
                max_attempts: 3,
                max_pending_reentries: 3,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let hook_runs = w.run_until_idle().await.unwrap();
    assert_eq!(hook_runs.len(), 1);
    assert_eq!(
        read(s.record.path().join("memory_tamper")).trim(),
        "sin memoria"
    );
    let spool = ak_worker::RunPaths::new(s.workspaces.path(), hook_runs[0].run_id).spool;
    assert!(!read(spool.join("l2.txt")).contains("~~~~ dato:memoria"));
    assert_eq!(
        count(&pool, "SELECT count(*) FROM memory_entries").await,
        before,
        "un hook genérico no debe escribir memoria"
    );
}
