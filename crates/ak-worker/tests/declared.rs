#![forbid(unsafe_code)]
//! E7-S7 de punta a punta con el `claude` FALSO (escenario `declared`): checkpoints guardados y
//! publicados mientras corre, con topes y redacción, y el estado final `AK-STATUS` con sus
//! efectos (sin verificar si es `blocked`, aviso si hay reparos, métricas de calidad del rol).

mod common;

use std::time::Duration;

use ak_domain::IssueState;
use ak_store::PgPool;
use ak_store::issues::BlockReason;
use common::{ROLE, Setup, count, issue, new_issue, setup, worker, write_role};

const SECRET: &str = "s3cr3t-del-entorno-e7s7";

/// Escenario `declared` con sus variables en el entorno del agente.
fn declared(checkpoints: &str, result_text: &str) -> Setup {
    let mut s = setup("declared", None);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_CHECKPOINTS", checkpoints)
        .with("FAKE_RESULT_TEXT", result_text)
        .with("FAKE_CHECKPOINT_PAUSE", "0.05")
        .with("AK_TEST_SECRET", SECRET);
    s.config.allowed_env.extend(
        [
            "FAKE_CHECKPOINTS",
            "FAKE_RESULT_TEXT",
            "FAKE_CHECKPOINT_PAUSE",
            "AK_TEST_SECRET",
        ]
        .map(str::to_owned),
    );
    s
}

fn metric(w: &ak_worker::Worker, name: &str) -> u64 {
    let m = w.scheduler().metrics();
    let counter = match name {
        "checkpoints" => &m.checkpoints_total,
        "dropped" => &m.checkpoints_dropped_total,
        "missing" => &m.missing_status_total,
        "mismatch" => &m.status_mismatch_total,
        "blocked" => &m.agent_blocked_total,
        "concerns" => &m.run_concerns_total,
        other => panic!("métrica desconocida {other}"),
    };
    counter.with_label_values(&[ROLE]).get()
}

async fn texts(pool: &PgPool, run: ak_domain::RunId) -> Vec<(i16, String)> {
    sqlx::query_as("SELECT seq, text FROM run_checkpoints WHERE run_id = $1 ORDER BY seq")
        .bind(run.as_uuid())
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Criterios 1 y 7: tres checkpoints separados por más que el intervalo dejan 3 filas y 3
/// `run.checkpoint`; el último va en el handoff y entra cercado en L2 del wake siguiente. `AK-STATUS: done` con un
/// verificador que rechaza suma `status_mismatch`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn checkpoints_are_stored_published_and_ride_the_handoff(pool: PgPool) {
    let mut s = declared(
        "leí el repo|cambié el título en README.md, sigo con tests|tests verdes, cierro",
        "Listo.\\nAK-STATUS: done — título actualizado",
    );
    // El intervalo de 60 s se prueba en el driver; acá cada checkpoint llega separado.
    s.config.checkpoint_interval = Duration::ZERO;
    // Sin resume (ADR-0051): el wake siguiente arranca de cero y recibe el handoff en L2.
    s.config.resume_max_context_tokens = 0;
    let id = new_issue(&pool, "Título", Some("exit 1"), 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");
    let first = reports[0].run_id;
    assert_eq!(
        texts(&pool, first).await,
        [
            (1, "leí el repo".to_owned()),
            (
                2,
                "cambié el título en README.md, sigo con tests".to_owned()
            ),
            (3, "tests verdes, cierro".to_owned()),
        ]
    );
    let events: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'run.checkpoint' AND payload->>'run_id' = $1
         ORDER BY seq",
    )
    .bind(first.as_uuid().to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["text"], "tests verdes, cierro");
    assert_eq!(events[2]["seq"], 3);
    assert_eq!(events[2]["issue_id"], id.as_uuid().to_string());
    assert_eq!(metric(&w, "checkpoints"), 6);
    assert_eq!(metric(&w, "dropped"), 0);

    let (status, reason): (String, String) =
        sqlx::query_as("SELECT declared_status, declared_reason FROM runs WHERE id = $1")
            .bind(first.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("done", "título actualizado")
    );
    assert_eq!(metric(&w, "mismatch"), 2, "dos `done` rechazados");
    assert_eq!(metric(&w, "missing"), 0);

    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), reports[1].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    // El último checkpoint viaja en el handoff de la corrida (E4-S4) y entra cercado.
    let handoff: serde_json::Value = sqlx::query_scalar("SELECT handoff FROM runs WHERE id = $1")
        .bind(first.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(handoff["last_checkpoint"], "tests verdes, cierro");
    let fenced = l2
        .split("~~~~ dato:handoff\n")
        .nth(1)
        .and_then(|rest| rest.split("\n~~~~ fin:handoff").next())
        .unwrap_or_else(|| panic!("sin handoff en L2: {l2}"));
    assert!(
        fenced.contains(r#""last_checkpoint":"tests verdes, cierro""#),
        "{l2}"
    );
    // La línea `AK-STATUS` no se copia al resumen del handoff (L-491).
    assert!(!fenced.contains("AK-STATUS"), "{l2}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Failed);
}

/// Criterios 2 y 3: dos checkpoints seguidos con el intervalo real (60 s) dejan uno y el
/// descarte se cuenta; un valor del entorno del sandbox sale redactado en la fila y el evento.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_burst_keeps_one_checkpoint_and_secrets_are_redacted(pool: PgPool) {
    let s = declared(
        "uso @SECRET@ para el deploy|segundo enseguida",
        "Listo.\\nAK-STATUS: done — ok",
    );
    new_issue(&pool, "Ráfaga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let stored = texts(&pool, reports[0].run_id).await;
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert!(stored[0].1.starts_with("uso "), "{stored:?}");
    assert!(!stored[0].1.contains(SECRET), "{stored:?}");
    assert_eq!(metric(&w, "dropped"), 1);
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM events WHERE payload::text LIKE '%{SECRET}%'")
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            &format!("SELECT count(*) FROM run_checkpoints WHERE text LIKE '%{SECRET}%'")
        )
        .await,
        0
    );
}

/// Criterio 5: `AK-STATUS: blocked` no corre el verificador; la corrida queda `agent_blocked`,
/// cuenta un intento y para el breaker (tres seguidas pausan el issue) y sale un aviso.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn blocked_skips_the_verifier_counts_attempts_and_trips_the_breaker(pool: PgPool) {
    let s = declared(
        "",
        "No puedo seguir.\\nAK-STATUS: blocked — falta el token de deploy",
    );
    let marker = s.record.path().join("verified");
    let id = new_issue(
        &pool,
        "Deploy",
        Some(&format!("touch {}", marker.display())),
        5,
    )
    .await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(
        reports.len(),
        3,
        "el breaker corta en la tercera: {reports:?}"
    );
    assert!(!marker.exists(), "el verificador no corrió");
    for r in &reports {
        assert_eq!(r.outcome, "agent_blocked");
        let verdict = r.verdict.as_ref().unwrap();
        assert_eq!(
            verdict.reasons(),
            vec![ak_verifiers::FailReason::AgentBlocked]
        );
        assert_eq!(
            verdict.checks[0].evidence["reason"],
            "falta el token de deploy"
        );
    }
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT state::text, outcome::text, declared_status FROM runs WHERE issue_id = $1",
    )
    .bind(id.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        rows.iter()
            .all(|(state, outcome, declared)| state == "failed"
                && outcome == "failed"
                && declared == "blocked"),
        "{rows:?}"
    );
    let issue = issue(&pool, id).await;
    assert_eq!(issue.attempts, 3);
    assert_eq!(issue.state, IssueState::Paused);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'run.agent_blocked'
             AND payload->>'reason' = 'falta el token de deploy'"
        )
        .await,
        3
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'breaker.tripped'"
        )
        .await,
        1
    );
    assert_eq!(metric(&w, "blocked"), 3);
    // Clave de fatiga (E7-S7): el primero en tiempo real, los repetidos al digest.
    let repeats: Vec<(i64, String)> = sqlx::query_as(
        "SELECT (payload->'fatigue'->>'repeats')::int8, payload->>'failure_class' FROM events
         WHERE kind = 'run.agent_blocked' ORDER BY seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        repeats,
        [0, 1, 2].map(|n| (n, "run_agent_blocked".to_owned()))
    );
    // El motivo vuelve al agente como dato en el wake siguiente.
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), reports[1].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(
        l2.contains("- declared_status (declared_status): agent_blocked"),
        "{l2}"
    );
}

/// Criterio 6: `done_with_concerns` pasa por el verificador; si aprueba, el issue queda `done`
/// y además sale `run.concerns` con el motivo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn concerns_are_announced_and_the_verifier_still_decides(pool: PgPool) {
    let s = declared(
        "",
        "Hecho.\\nAK-STATUS: done_with_concerns — sin tests de carga",
    );
    let id = new_issue(&pool, "Con reparos", Some("true"), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let notice: serde_json::Value =
        sqlx::query_scalar("SELECT payload FROM events WHERE kind = 'run.concerns'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(notice["reason"], "sin tests de carga");
    assert_eq!(notice["declared"], "done_with_concerns");
    assert_eq!(notice["run_id"], reports[0].run_id.as_uuid().to_string());
    assert_eq!(metric(&w, "concerns"), 1);
    assert_eq!(metric(&w, "mismatch"), 0);
}

/// Criterio 8: sin línea `AK-STATUS`, la corrida pasa al verificador y suma
/// `missing_status_total{role}`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_run_without_status_is_verified_and_counted(pool: PgPool) {
    let s = declared("", "Listo, sin estado.");
    let id = new_issue(&pool, "Sin estado", Some("true"), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert!(reports[0].verdict.as_ref().unwrap().passed);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    assert_eq!(metric(&w, "missing"), 1);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM runs WHERE declared_status IS NOT NULL"
        )
        .await,
        0
    );
}

/// ADR-0036 §1: `needs_context` sin `allow_needs_human` es `blocked`; con la opción, es
/// `AK-NEEDS-HUMAN` con el motivo como pregunta.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn needs_context_follows_allow_needs_human(pool: PgPool) {
    let s = declared("", "AK-STATUS: needs_context — ¿qué región uso?");
    let plain = new_issue(&pool, "Sin opción", Some("true"), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 3, "{reports:?}");
    assert!(reports.iter().all(|r| r.outcome == "agent_blocked"));
    let exhausted = issue(&pool, plain).await;
    assert_eq!(
        (exhausted.state, exhausted.attempts),
        (IssueState::Failed, 3)
    );
    drop(w);

    write_role(
        &s.roles,
        &format!(
            "name = \"{ROLE}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [agent]\nallow_needs_human = true\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n"
        ),
    );
    let allowed = new_issue(&pool, "Con opción", Some("true"), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    let asked = reports
        .iter()
        .find(|r| r.issue_id == allowed)
        .expect("corrió el issue con la opción");
    assert_eq!(asked.outcome, "needs_human");
    let blocked = issue(&pool, allowed).await;
    assert_eq!(blocked.state, IssueState::Blocked);
    assert_eq!(blocked.block_reason, Some(BlockReason::NeedsHuman));
    assert_eq!(
        blocked.needs_human_question.as_deref(),
        Some("¿qué región uso?")
    );
}

/// H20: tras un reset humano del breaker, el wake empieza de cero: el handoff de la corrida en
/// bucle no entra en L2. Con la reanudación apagada (el motivo de la sesión es `disabled`, no
/// `reset`), para probar que la decisión sale de la causa del wake.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_breaker_reset_starts_without_the_previous_handoff(pool: PgPool) {
    let mut s = declared(
        "",
        "No puedo seguir.\\nAK-STATUS: blocked — falta el token de deploy",
    );
    s.config.resume_max_context_tokens = 0;
    let id = new_issue(&pool, "Deploy en bucle", None, 10).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 3, "el breaker corta en la tercera");
    assert_eq!(issue(&pool, id).await.state, IssueState::Paused);
    let l2 = |run: ak_domain::RunId| {
        std::fs::read_to_string(
            ak_worker::RunPaths::new(s.workspaces.path(), run)
                .spool
                .join("l2.txt"),
        )
        .unwrap()
    };
    assert!(
        l2(reports[1].run_id).contains("~~~~ dato:handoff"),
        "sin reset, el wake siguiente lleva el handoff"
    );

    let mut owner = pool.acquire().await.unwrap();
    ak_store::issues::reset_breaker(&mut owner, id, &ak_domain::HumanId::new("ana"))
        .await
        .unwrap();
    drop(owner);
    let after = w.tick().await.unwrap();
    assert_eq!(after.runs.len(), 1, "{after:?}");
    let run = after.runs[0].run_id;
    let reason: Option<String> = sqlx::query_scalar("SELECT wake_reason FROM runs WHERE id = $1")
        .bind(run.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(reason.as_deref(), Some("disabled"));
    let text = l2(run);
    assert!(!text.contains("~~~~ dato:handoff"), "{text}");
}

/// E7-S7: los reparos repetidos del rol llevan clave de fatiga. El `done` que aprueba un reparo
/// no la libera (si no, nunca habría repetición); un `done` sin reparos, sí.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repeated_concerns_are_fatigued_until_a_clean_done(pool: PgPool) {
    let concerns = declared(
        "",
        "Hecho.\\nAK-STATUS: done_with_concerns — sin tests de carga",
    );
    let clean = declared("", "Hecho.\\nAK-STATUS: done");
    let mut with_concerns = worker(&pool, concerns.config.clone()).await;
    let mut without = worker(&pool, clean.config.clone()).await;
    let fatigue = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT (payload->'fatigue'->>'repeats')::int8 FROM events
             WHERE kind = 'run.concerns' ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    for (title, expected) in [("Uno", 0), ("Dos", 1)] {
        let id = new_issue(&pool, title, Some("true"), 3).await;
        assert_eq!(with_concerns.run_until_idle().await.unwrap().len(), 1);
        assert_eq!(issue(&pool, id).await.state, IssueState::Done);
        assert_eq!(fatigue().await, expected, "{title}");
    }
    let id = new_issue(&pool, "Sin reparos", Some("true"), 3).await;
    assert_eq!(without.run_until_idle().await.unwrap().len(), 1);
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    new_issue(&pool, "Tres", Some("true"), 3).await;
    assert_eq!(with_concerns.run_until_idle().await.unwrap().len(), 1);
    assert_eq!(fatigue().await, 0, "un done limpio liberó la clave");
    let class: String = sqlx::query_scalar(
        "SELECT payload->>'failure_class' FROM events WHERE kind = 'run.concerns' LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(class, "run_concerns");
}
