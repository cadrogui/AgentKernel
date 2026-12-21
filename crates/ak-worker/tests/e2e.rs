//! Esqueleto vertical de punta a punta (ADR-0018): `akctl` crea el issue, el worker lo toma,
//! corre el driver con el `claude` FALSO, asienta, cierra y verifica. Postgres real
//! (`#[sqlx::test]`); el worker y `akctl` entran como el usuario de la aplicación.
//! Ningún test invoca un modelo real.

mod common;

use std::time::{Duration, Instant};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, HumanId, IssueId,
    IssueState, RawRef, RiskClass, Subject, TenantId,
};
use ak_ledger::LedgerRepository;
use ak_ledger::budgets::{self, BudgetPeriod, BudgetScope, BudgetSpec};
use ak_scheduler::JobOutcome;
use ak_store::issues::PauseReason;
use ak_store::reports::StatsPeriod;
use ak_store::{PgPool, events, issues, runs};
use common::{ROLE, USER_HOME, app_pool, check_metered, count, issue, new_issue, setup, worker};
use uuid::Uuid;

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn happy_path_create_run_verify_close(pool: PgPool) {
    let s = setup("success", None);
    let first = new_issue(&pool, "Título del README", None, 3).await;
    let second = new_issue(&pool, "Otro título", Some("test -d ."), 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    for id in [first, second] {
        let issue = issue(&pool, id).await;
        assert_eq!(issue.state, IssueState::Done);
        assert_eq!(issue.attempts, 0);
    }
    let ledger = LedgerRepository::new(pool.clone());
    for report in &reports {
        assert_eq!(report.outcome, "completed");
        assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
        assert_eq!(report.verdict.as_ref().map(|v| v.passed), Some(true));
        let run: (String, Option<String>) =
            sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
                .bind(report.run_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(run, ("finished".into(), Some("completed".into())));
        // Invariante 3 (la prueba de mutación usa el mismo chequeo).
        check_metered(&pool, s.workspaces.path(), report)
            .await
            .unwrap();
        // La suma de los asientos del modelo principal cuadra con `result.usage` del stream.
        let entries = ledger.entries_for_run(report.run_id).await.unwrap();
        let main: Vec<_> = entries
            .iter()
            .filter(|e| e.model == "claude-sonnet-5-5")
            .collect();
        let sum = |f: fn(&ak_ledger::LedgerEntry) -> u64| main.iter().map(|e| f(e)).sum::<u64>();
        assert_eq!(sum(|e| e.usage.input_tokens), 58);
        assert_eq!(sum(|e| e.usage.cache_write_tokens), 9_300);
        assert_eq!(sum(|e| e.usage.cache_read_tokens), 18_300);
        assert_eq!(sum(|e| e.usage.output_tokens), 285);
        assert!(entries.iter().all(|e| e.price_version == "fixture-prices"));
        // Directorio propio de la corrida: solo el `HOME` aislado (vacío: sin `~/.claude` del
        // usuario). El spool vive fuera del cwd, con modo 0700.
        let workdir = s.workspaces.path().join(report.run_id.to_string());
        let mut names: Vec<String> = std::fs::read_dir(&workdir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, [".home"]);
        // En `.home` solo queda la sesión que guardó la propia CLI (E4-S4), nada del usuario.
        let ls = |p: std::path::PathBuf| -> Vec<String> {
            std::fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(ls(workdir.join(".home")), [".claude"]);
        assert_eq!(ls(workdir.join(".home/.claude")), ["projects"]);
        let spool = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).spool;
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&spool).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        for file in [
            "stream.jsonl",
            "usage.json",
            "input/l0_l1.txt",
            "input/settings.json",
            "l2.txt",
            "context.json",
        ] {
            assert!(spool.join(file).is_file(), "{file}");
        }
    }
    // Invariante 4: el L0 del rol es idéntico byte a byte entre corridas.
    let l0 = |run: &ak_worker::RunReport| {
        std::fs::read(
            ak_worker::RunPaths::new(s.workspaces.path(), run.run_id)
                .input
                .join("l0_l1.txt"),
        )
        .unwrap()
    };
    assert_eq!(l0(&reports[0]), l0(&reports[1]));
    // E10-S1: cada corrida registra `runs.l0_hash`; el mismo rol da el mismo hash, que es el
    // SHA-256 de los bytes de L0 compilados desde el rol (prefijo exacto del system prompt).
    let role = ak_context::RoleContext::load_file(&s.roles.path().join("dev.toml")).unwrap();
    let pinned = ak_context::ContextCompiler::standard()
        .pin_l0(&role)
        .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    for report in &reports {
        let hash = ak_store::runs::l0_hash(&mut conn, report.run_id)
            .await
            .unwrap()
            .expect("la corrida registró l0_hash");
        assert_eq!(hash, pinned.hash.as_str());
        assert!(l0(report).starts_with(pinned.layer.text.as_bytes()));
        let spool = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).spool;
        let context: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(spool.join("context.json")).unwrap())
                .unwrap();
        assert_eq!(context["l0_hash"], hash.as_str());
        assert!(
            context["l0"]["tokens"].as_u64().unwrap() <= context["l0"]["budget"].as_u64().unwrap()
        );
    }
    // Escritura única: el hash de una corrida no se puede cambiar después.
    let other = "0".repeat(64);
    assert!(
        ak_store::runs::set_l0_hash(&mut conn, reports[0].run_id, &other)
            .await
            .is_err()
    );
    drop(conn);
    // La tarea viaja por stdin y el agente corre en el directorio de la corrida.
    let stdin = std::fs::read_to_string(s.record.path().join("stdin")).unwrap();
    assert!(stdin.contains("Actualizar el título del README"), "{stdin}");
    // L2 por stdin: empieza con la tarea compilada.
    assert!(stdin.starts_with("# Tarea\n\n"), "{stdin}");
    // D3: el agente recibió el `HOME` aislado de su corrida, nunca el del usuario.
    let home = std::fs::read_to_string(s.record.path().join("home")).unwrap();
    let last = &reports[1];
    let expected = s
        .workspaces
        .path()
        .join(last.run_id.to_string())
        .join(".home");
    assert_eq!(home.trim(), expected.to_str().unwrap());
    assert_ne!(home.trim(), USER_HOME);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);

    // Lo que muestra `akctl status` (vía `GET /v1/stats`), leído como la aplicación.
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let report = ak_store::reports::stats(&mut conn, TenantId::INTERNAL, StatsPeriod::All)
        .await
        .unwrap();
    assert_eq!(report.issues_by_state.len(), 1);
    assert_eq!(report.issues_by_state[0].state, "done");
    assert_eq!(report.issues_by_state[0].count, 2);
    assert_eq!(report.delivered_issues, 2);
    assert_eq!(
        report.runs_by_outcome.iter().map(|c| c.count).sum::<i64>(),
        2
    );
    assert!(report.weighted_tokens > 0);
    assert_eq!(report.unpriced_entries, 0);
}

/// Issue con evento de origen de GitHub sobre `repo` (L1) y, si se pide, un comentario posterior
/// asociado al issue en `issue_events` (`update`), que el job cubre (L2).
async fn issue_in_project(pool: &PgPool, repo: &str, comment: Option<&str>) -> IssueId {
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let correlation_id = CorrelationId::from_uuid(Uuid::now_v7());
    let event = |kind: &str, payload: serde_json::Value| {
        let id = Uuid::now_v7();
        CanonicalEvent {
            id: EventId::from_uuid(id),
            tenant_id: TenantId::INTERNAL,
            source: EventSource::Github,
            kind: EventKind::new(kind),
            dedupe_key: DedupeKey::new(format!("test:{id}")),
            correlation_id,
            occurred_at: chrono::DateTime::from_timestamp(1_791_000_000, 0).unwrap(),
            subject: Subject {
                repo: Some(repo.to_owned()),
                ..Subject::default()
            },
            payload,
            raw_ref: RawRef::new(format!("test:{id}")),
        }
    };
    let origin = events::append(
        &mut tx,
        &event("issues.opened", serde_json::json!({ "number": 7 })),
    )
    .await
    .unwrap();
    let issue = issues::create(
        &mut tx,
        &issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            objective_id: None,
            title: format!("Arreglar {repo}"),
            body: "Actualizar el título del README".into(),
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
    if let Some(text) = comment {
        // Como lo haría el router: el evento queda asociado al issue en `issue_events`.
        let comment = events::append(
            &mut tx,
            &event(
                "issue_comment.created",
                serde_json::json!({ "comment": text }),
            ),
        )
        .await
        .unwrap();
        issues::get_for_update(&mut tx, issue.id).await.unwrap();
        ak_store::issue_events::attach(
            &mut tx,
            &ak_store::issue_events::Attach {
                issue_id: issue.id,
                event_id: comment.id(),
                action: ak_store::issue_events::Action::Update,
                rule: "test".into(),
                coalesce_key: None,
                window_secs: 0,
                summary: serde_json::json!({ "comment": text }),
                severity: ak_store::issue_events::Severity::Normal,
                human_mention: false,
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    issue.id
}

/// E10-S1: dos agentes del mismo rol en proyectos distintos comparten L0 byte a byte (mismo
/// `runs.l0_hash`); L1 lleva el proyecto y L2 los eventos que cubre el job.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn same_role_in_different_projects_shares_l0_hash(pool: PgPool) {
    let s = setup("success", None);
    issue_in_project(&pool, "org/alfa", None).await;
    issue_in_project(&pool, "org/beta", Some("También el CHANGELOG, por favor")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    let spool =
        |r: &ak_worker::RunReport| ak_worker::RunPaths::new(s.workspaces.path(), r.run_id).spool;
    let read =
        |r: &ak_worker::RunReport, f: &str| std::fs::read_to_string(spool(r).join(f)).unwrap();
    let mut conn = pool.acquire().await.unwrap();
    let mut hashes = Vec::new();
    for report in &reports {
        hashes.push(
            ak_store::runs::l0_hash(&mut conn, report.run_id)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(hashes[0], hashes[1]);
    let systems: Vec<String> = reports.iter().map(|r| read(r, "input/l0_l1.txt")).collect();
    assert_ne!(systems[0], systems[1], "L1 cambia con el proyecto");
    let role = ak_context::RoleContext::load_file(&s.roles.path().join("dev.toml")).unwrap();
    let l0 = ak_context::ContextCompiler::standard()
        .pin_l0(&role)
        .unwrap()
        .layer
        .text;
    for system in &systems {
        assert!(system.starts_with(&l0));
        assert!(!l0.contains("org/"));
    }
    let all_systems = systems.join("\n");
    assert!(all_systems.contains("Repositorio: org/alfa"));
    assert!(all_systems.contains("Repositorio: org/beta"));
    // L2: el comentario cubierto por el job entra; el evento de origen no se repite.
    let l2: Vec<String> = reports.iter().map(|r| read(r, "l2.txt")).collect();
    let beta = l2.iter().find(|t| t.contains("Arreglar org/beta")).unwrap();
    let alfa = l2.iter().find(|t| t.contains("Arreglar org/alfa")).unwrap();
    assert!(beta.contains("También el CHANGELOG"), "{beta}");
    assert!(beta.contains("issue_comment.created"));
    assert!(!beta.contains("issues.opened"));
    assert!(!alfa.contains("# Eventos nuevos"), "{alfa}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn verifier_failing_exhausts_attempts_and_fails_the_issue(pool: PgPool) {
    let s = setup("success", None);
    let id = new_issue(&pool, "Nunca verifica", Some("exit 1"), 2).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 2, "{reports:?}");
    for r in &reports {
        let verdict = r.verdict.as_ref().unwrap();
        assert_eq!(verdict.reasons(), vec![ak_verifiers::FailReason::ExitCode]);
        assert_eq!(verdict.checks[0].name, "verify_cmd");
        assert_eq!(verdict.checks[0].evidence["exit_code"], 1);
    }
    // El veredicto queda en `verifications` y el segundo wake lo recibe en L2 (E8-S1).
    let stored: Vec<(bool, serde_json::Value)> = sqlx::query_as(
        "SELECT passed, verdict FROM verifications WHERE issue_id = $1 ORDER BY created_at",
    )
    .bind(id.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .all(|(passed, v)| !passed && v["checks"][0]["reason"] == "exit_code")
    );
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), reports[1].run_id)
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(
        l2.contains("~~~~ dato:veredicto\n- verify_cmd (command): exit_code"),
        "{l2}"
    );
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Failed);
    assert_eq!(issue.attempts, 2);
    assert_eq!(issue.attempts, issue.max_attempts);
    assert_eq!(
        count(&pool, "SELECT count(DISTINCT run_id) FROM ledger_entries").await,
        2
    );
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

/// E4-S6 (ADR-0033 §1): un `UsageLimit` deja un hold persistido del rol (no una pausa en
/// memoria ni en `role_pauses`), el job vuelve a la cola sin intento, la corrida no cuenta
/// para el tope diario ni para el breaker, un worker reiniciado respeta el hold y, al vencer,
/// la sonda corre sola y la primera observación `allowed` emite `role.resumed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn usage_limit_holds_the_role_and_resumes_by_itself(pool: PgPool) {
    let s = setup("usage_limit_future", None);
    new_issue(&pool, "Primero", None, 3).await;
    new_issue(&pool, "Segundo", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap();

    assert_eq!(report.runs.len(), 1, "{report:?}");
    assert_eq!(report.runs[0].outcome, "usage_limit");
    assert_eq!(report.runs[0].job_outcome, Some(JobOutcome::QuotaDeferred));
    assert!(
        report.runs[0].ledger_entries >= 1,
        "asiento aunque sea en cero"
    );
    assert_eq!(w.held_roles().await.unwrap(), [ROLE]);
    assert!(
        w.paused_roles().await.unwrap().is_empty(),
        "sin role_pauses"
    );
    let (role, reason, until): (String, String, Option<String>) = sqlx::query_as(
        "SELECT payload->>'role', payload->>'reason', payload->>'until' FROM events
         WHERE kind = 'role.paused'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        (role.as_str(), reason.as_str()),
        (ROLE, "subscription_quota")
    );
    assert!(until.is_some(), "role.paused lleva until");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jobs WHERE state = 'queued' AND attempts = 0"
        )
        .await,
        2
    );
    let day_start: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT date_trunc('day', now())")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        runs::count_started_since(&mut conn, day_start)
            .await
            .unwrap(),
        0
    );
    drop(conn);

    for _ in 0..3 {
        let again = w.tick().await.unwrap();
        assert!(again.runs.is_empty(), "{again:?}");
    }
    let mut other = s.config.clone();
    other.worker_id = "worker-reiniciado".into();
    let mut restarted = worker(&pool, other.clone()).await;
    assert_eq!(restarted.held_roles().await.unwrap(), [ROLE]);
    assert!(restarted.tick().await.unwrap().runs.is_empty());
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);

    // Pasa `resets_at` + margen (el dueño adelanta el vencimiento) y la cuota volvió.
    sqlx::query(
        "UPDATE role_holds SET until = (SELECT max(observed_at) FROM provider_quota)
             + interval '1 microsecond'",
    )
    .execute(&pool)
    .await
    .unwrap();
    other.agent_env.set("FAKE_CLAUDE_SCENARIO", "quota_allowed");
    let mut resumed = worker(&pool, other).await;
    let reports = resumed.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(
        reports.iter().all(|r| r.outcome == "completed"),
        "{reports:?}"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'role.resumed'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM issues WHERE state = 'done' AND attempts = 0"
        )
        .await,
        2
    );
    assert!(resumed.held_roles().await.unwrap().is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM role_pauses").await,
        0,
        "sin breaker"
    );
    // La corrida exitosa dejó su delta de utilización como EWMA estimada del rol.
    let ewma: f64 = sqlx::query_scalar(
        "SELECT (cost_ewma->>$1)::float8 FROM provider_quota WHERE limit_type = 'five_hour'",
    )
    .bind(ROLE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((ewma - 0.02).abs() < 1e-6, "{ewma}");
}

/// T-C05a: una corrida con el `claude` falso en el formato real (`unifiedWindows`) persiste
/// `provider_quota.utilization` para cada ventana observada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn quota_utilization_from_unified_windows_is_persisted_in_provider_quota(pool: PgPool) {
    let s = setup("quota_weekly", None);
    new_issue(&pool, "Verificar cuota semanal", None, 3).await;
    let mut w = worker(&pool, s.config).await;

    let report = w.tick().await.unwrap();
    assert_eq!(report.runs.len(), 1, "{report:?}");
    assert_eq!(report.runs[0].outcome, "completed");

    let rows: Vec<(String, Option<f64>, bool)> = sqlx::query_as(
        "SELECT limit_type, utilization::float8, resets_at IS NOT NULL
         FROM provider_quota
         WHERE profile = 'subscription'
         ORDER BY limit_type",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, "five_hour");
    assert!((rows[0].1.unwrap() - 0.10).abs() < 1e-6, "{:?}", rows[0]);
    assert!(rows[0].2);
    assert_eq!(rows[1].0, "seven_day");
    assert!((rows[1].1.unwrap() - 0.92).abs() < 1e-6, "{:?}", rows[1]);
    assert!(rows[1].2);
}

/// E5-S2 en el worker: con el presupuesto del rol agotado, el job no se toma (no es un wake)
/// y el issue queda `paused` con motivo `budget_hard`; `akctl budget` muestra remanente 0.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn exhausted_budget_stops_the_worker_without_idle_wakes(pool: PgPool) {
    let s = setup("success", None);
    {
        let mut owner = pool.acquire().await.unwrap();
        budgets::set(
            &mut owner,
            &BudgetSpec {
                tenant_id: TenantId::INTERNAL,
                scope: BudgetScope::Role,
                scope_id: ROLE.into(),
                period: BudgetPeriod::Day,
                limit_weighted: 1,
                limit_cost_micros: None,
                soft_pct: 80,
                hard_pct: 100,
            },
            &HumanId::new("operadora"),
        )
        .await
        .unwrap();
    }
    let first = new_issue(&pool, "Primero", None, 3).await;
    let second = new_issue(&pool, "Segundo", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    // Lo que se prueba es la exclusión del checkout (SQL). Con la guarda real, el turno único
    // de la primera corrida ya cruza el tope de 1 y el corte a mitad de corrida competía con la
    // salida del proceso: a veces la corrida quedaba cortada y el issue `paused` (L-723). El
    // corte en vivo tiene su test en `decorators.rs`.
    w.set_budget_gate(std::sync::Arc::new(ak_drivers::Unlimited));

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(reports.len(), 1, "{reports:?}");
    let ran = reports[0].issue_id;
    let waiting = if ran == first { second } else { first };
    assert_eq!(issue(&pool, ran).await.state, IssueState::Done);
    let waiting = issue(&pool, waiting).await;
    assert_eq!(waiting.state, IssueState::Paused);
    assert_eq!(waiting.pause_reason, Some(PauseReason::BudgetHard));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'budget.exhausted'"
        )
        .await,
        1
    );
    for _ in 0..3 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
    // Lo que muestra `akctl budget`, leído como la aplicación (solo SELECT sobre `budgets`).
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let now = sqlx::query_scalar("SELECT now()")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    let report = budgets::statuses(&mut conn, Some(TenantId::INTERNAL), now)
        .await
        .unwrap();
    assert_eq!(report.len(), 1);
    assert_eq!(
        (report[0].level, report[0].remaining_weighted()),
        (ak_ledger::BudgetLevel::Hard, 0)
    );
    assert!(report[0].spent_weighted >= 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn timeout_keeps_partial_usage_and_requeues_by_infra_path(pool: PgPool) {
    let s = setup("hang", Some(2));
    let id = new_issue(&pool, "Se cuelga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let started = Instant::now();
    let report = w.tick().await.unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(report.runs.len(), 1, "{report:?}");
    let run = &report.runs[0];
    assert_eq!(run.outcome, "timeout");
    assert_eq!(run.job_outcome, Some(JobOutcome::InfraFailure));
    assert_eq!(run.verdict, None);
    // Uso parcial asentado: el turno que alcanzó a emitir antes de colgarse.
    let entries = LedgerRepository::new(pool.clone())
        .entries_for_run(run.run_id)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].usage.cache_write_tokens, 8_600);
    assert_eq!(entries[0].usage.output_tokens, 44);
    // Camino de infraestructura: job de vuelta en la cola con un lease gastado, issue en
    // `queued` sin contar intento verificado, corrida `failed` con `infra_failure`.
    let job: (String, i32) =
        sqlx::query_as("SELECT state::text, attempts FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("queued".into(), 1));
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Queued);
    assert_eq!(issue.attempts, 0);
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
            .bind(run.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(row, ("failed".into(), Some("infra_failure".into())));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lost_lease_aborts_the_run_without_closing_the_job(pool: PgPool) {
    let mut s = setup("hang", Some(30));
    s.config.lease_ttl = Duration::from_secs(3);
    let id = new_issue(&pool, "Lease robado", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Otro worker "se queda" con el lease mientras la corrida está colgada.
    let thief = common::steal_lease_once_running(&pool, s.record.path(), id);
    let started = Instant::now();
    let report = w.tick().await.unwrap();
    thief.await.unwrap();

    assert!(
        started.elapsed() < Duration::from_secs(15),
        "{:?}",
        started.elapsed()
    );
    let run = &report.runs[0];
    assert!(run.lease_lost, "{run:?}");
    assert_eq!(run.outcome, "cancelled");
    assert_eq!(run.job_outcome, None);
    assert_eq!(run.ledger_entries, 1);
    let job: (String, String) =
        sqlx::query_as("SELECT state::text, worker_id FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("leased".into(), "intruso".into()));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn daily_cap_stops_taking_jobs_and_records_it(pool: PgPool) {
    let mut s = setup("success", None);
    s.config.max_runs_per_day = 1;
    new_issue(&pool, "Uno", None, 3).await;
    new_issue(&pool, "Dos", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    let again = w.tick().await.unwrap();

    assert_eq!(reports.len(), 1);
    assert!(again.daily_cap_reached);
    assert!(again.runs.is_empty());
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM issues WHERE state = 'queued'").await,
        1
    );
    // Se registra una sola vez por día y worker (dedupe del event log).
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'worker.daily_cap_reached'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_events_the_worker_creates_no_runs(pool: PgPool) {
    let s = setup("success", None);
    let mut w = worker(&pool, s.config.clone()).await;
    for _ in 0..5 {
        let report = w.tick().await.unwrap();
        assert_eq!(report.scheduled, 0);
        assert!(report.runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 0);

    // Un issue cerrado tampoco despierta a nadie.
    new_issue(&pool, "Una vez", None, 3).await;
    assert_eq!(w.run_until_idle().await.unwrap().len(), 1);
    for _ in 0..5 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 1);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

/// E3-S5: al terminar la corrida, la traza (stream redactado) queda en el object store y su
/// clave en `runs.trace_ref`. El escenario filtra el secreto en ids y modelo: no llega a la
/// traza guardada. En modo host los settings no llevan hooks (RTK solo en docker).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn trace_is_stored_redacted_and_referenced_from_the_run(pool: PgPool) {
    use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
    const SECRET: &str = "sk-test-SECRETO-de-traza-0123456789";
    let mut s = setup("leaky_ids", None);
    s.config.agent_env.set("AK_TEST_SECRET", SECRET);
    s.config.allowed_env.push("AK_TEST_SECRET".into());
    new_issue(&pool, "Con traza", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap().runs[0].clone();

    let trace_ref = report.trace_ref.clone().expect("trace_ref");
    let stored: Option<String> = sqlx::query_scalar("SELECT trace_ref FROM runs WHERE id = $1")
        .bind(report.run_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored.as_deref(), Some(trace_ref.as_str()));
    assert!(trace_ref.starts_with("traces/"), "{trace_ref}");
    assert!(trace_ref.ends_with(&format!("{}.jsonl", report.run_id)));
    let store = FsObjectStore::open(&s.config.traces_dir).unwrap();
    let bytes = store
        .get(&ObjectKey::parse(&trace_ref).unwrap())
        .unwrap()
        .expect("traza en el object store");
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains("\"type\":\"result\""), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    assert!(text.contains("***"));
    let settings = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), report.run_id)
            .input
            .join("settings.json"),
    )
    .unwrap();
    assert_eq!(settings.trim(), "{}");
    // Sin `rtk gain` (modo host): el asiento no lleva ahorro.
    let saved: Option<i64> = sqlx::query_scalar(
        "SELECT sum(rtk_bytes_saved)::bigint FROM ledger_entries WHERE run_id = $1",
    )
    .bind(report.run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved, None);
}

/// ADR-0024: el worker nunca recibe la URL administrativa (crear keys es poder humano).
#[test]
fn worker_binary_refuses_the_admin_url_in_its_environment() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env(
            "AK_ADMIN_DATABASE_URL",
            "postgres://agentkernel_admin:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_ADMIN_DATABASE_URL"), "{stderr}");
    assert!(!stderr.contains("agentkernel_admin:x"), "{stderr}");
}

/// ADR-0075 §3: el worker nunca recibe la URL del operador (parada, pausas, presupuestos).
#[test]
fn worker_binary_refuses_the_operator_url_in_its_environment() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env(
            "AK_OPERATOR_DATABASE_URL",
            "postgres://agentkernel_op:secreto@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_OPERATOR_DATABASE_URL"), "{stderr}");
    assert!(!stderr.contains("agentkernel_op:secreto"), "{stderr}");
}

#[test]
fn worker_binary_refuses_to_start_without_claude_bin() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_ROLES_DIR", "/nonexistent")
        .env("AK_PRICE_VERSION", "x")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_CLAUDE_BIN"), "{stderr}");
}

#[test]
fn worker_binary_refuses_to_start_without_sandbox() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ak-worker"))
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AK_CLAUDE_BIN", "/opt/fake-claude")
        .env("AK_ROLES_DIR", "/nonexistent")
        .env("AK_PRICE_VERSION", "x")
        .env("AK_ENV", "dev")
        .env(
            "AK_APP_DATABASE_URL",
            "postgres://agentkernel_app:x@127.0.0.1:1/nada",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("AK_SANDBOX"), "{stderr}");
}

/// Re-QA de E10-S1: un contexto que no compila no se reintenta. Rol con un L2 que alcanza para
/// una tarea vacía (pasa `check_role` al cargar) pero no para recortar una tarea larga.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn context_error_blocks_the_issue_without_retrying(pool: PgPool) {
    let s = setup("success", None);
    let role_file = s.roles.path().join("dev.toml");
    let base = std::fs::read_to_string(&role_file).unwrap();
    let title = "Título largo ".repeat(200);
    let compiler = ak_context::ContextCompiler::standard();
    let l2 = (1..500)
        .find(|l2| {
            let src = format!("{base}\n[context.budgets]\nl2 = {l2}\n");
            let role = ak_context::RoleContext::parse(&src, "t").unwrap();
            compiler.check_role(&role).is_ok()
        })
        .unwrap();
    let src = format!("{base}\n[context.budgets]\nl2 = {l2}\n");
    let role = ak_context::RoleContext::parse(&src, "t").unwrap();
    let pinned = compiler.pin_l0(&role).unwrap();
    let long_wake = ak_context::WakeContext {
        title: title.clone(),
        ..ak_context::WakeContext::default()
    };
    assert!(
        compiler
            .compile(
                &role,
                &pinned,
                &ak_context::ProjectContext::default(),
                &long_wake
            )
            .is_err(),
        "el escenario necesita que la tarea larga no compile con l2 = {l2}"
    );
    std::fs::write(&role_file, src).unwrap();
    let id = new_issue(&pool, &title, None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();

    assert_eq!(
        reports.len(),
        1,
        "una sola corrida, sin reintentos: {reports:?}"
    );
    assert_eq!(reports[0].job_outcome, Some(JobOutcome::ContextError));
    let issue = issue(&pool, id).await;
    assert_eq!(issue.state, IssueState::Blocked);
    assert_eq!(
        issue.block_reason,
        Some(ak_store::issues::BlockReason::ContextError)
    );
    let job: (String, i32) =
        sqlx::query_as("SELECT state::text, attempts FROM jobs WHERE issue_id = $1")
            .bind(id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(job, ("failed".into(), 0));
    // El agente no llegó a correr y la corrida queda asentada (en cero) y cerrada como fallida.
    assert!(!s.record.path().join("stdin").exists());
    let run: (String, Option<String>) =
        sqlx::query_as("SELECT state::text, outcome::text FROM runs WHERE id = $1")
            .bind(reports[0].run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(run.1.as_deref(), Some("failed"));
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

fn internal_event(kind: &str, payload: serde_json::Value) -> ak_domain::CanonicalEvent {
    let id = uuid::Uuid::now_v7();
    ak_domain::CanonicalEvent {
        id: ak_domain::EventId::from_uuid(id),
        tenant_id: ak_domain::TenantId::INTERNAL,
        source: ak_domain::EventSource::Internal,
        kind: ak_domain::EventKind::new(kind),
        dedupe_key: ak_domain::DedupeKey::new(format!("test:{id}")),
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
        occurred_at: chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap(),
        subject: ak_domain::Subject::default(),
        payload,
        raw_ref: ak_domain::RawRef::new("internal:test"),
    }
}

/// E1-S5 + E2-S1 en el worker: un evento que otro escritor dejó en el log (no `akctl`) lo
/// publica el relay y lo enruta el router en la vuelta; el issue se crea y se corre. Un evento
/// sin regla queda como `rules.unmatched` y no crea trabajo.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_routes_events_from_the_log(pool: PgPool) {
    let s = setup("success", None);
    let app = app_pool(&pool).await;
    let request = internal_event(
        "issue.requested",
        serde_json::json!({"role": ROLE, "title": "Desde el log", "body": "b",
            "priority": 0, "max_attempts": 3}),
    );
    let unknown = internal_event("inventado.algo", serde_json::json!({}));
    {
        let mut conn = app.acquire().await.unwrap();
        ak_store::events::append(&mut conn, &request).await.unwrap();
        ak_store::events::append(&mut conn, &unknown).await.unwrap();
    }
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(
        issue(&pool, reports[0].issue_id).await.state,
        IssueState::Done
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM outbox WHERE published_at IS NULL"
        )
        .await,
        0
    );
    let decisions: Vec<String> = sqlx::query_scalar(
        "SELECT outcome->>'decision' FROM event_consumptions c JOIN events e ON e.id = c.event_id
         WHERE c.consumer = 'router' AND e.kind NOT LIKE 'agent.%' ORDER BY e.seq",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    // pedido, desconocido, el `rules.unmatched` del desconocido y el `issue.done` del cierre
    // (E8-S1), los dos ignorados.
    assert_eq!(decisions, ["create_issue", "unmatched", "ignore", "ignore"]);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM issues").await,
        1,
        "el pedido no se enrutó dos veces"
    );
}

/// E2-S2 en el worker: la corrida recibe en su tarea el resumen de los eventos que cubre el job
/// (el contenido agregado de la ventana).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn run_task_includes_the_coalesced_updates(pool: PgPool) {
    let s = setup("success", None);
    let app = app_pool(&pool).await;
    let issue_id = {
        let mut conn = app.acquire().await.unwrap();
        ak_store::issues::create(
            &mut conn,
            &ak_store::issues::NewIssue {
                tenant_id: ak_domain::TenantId::INTERNAL,
                objective_id: None,
                title: "PR del agente".into(),
                body: "cuerpo".into(),
                priority: 0,
                risk_class: ak_domain::RiskClass::R1,
                fingerprint: Some("github:pr:acme/api#12".into()),
                role: ROLE.into(),
                correlation_id: ak_domain::CorrelationId::from_uuid(uuid::Uuid::now_v7()),
                created_from_event: None,
                max_attempts: 3,
                max_pending_reentries: 3,
            },
        )
        .await
        .unwrap()
        .id
    };
    for n in 0..3 {
        let mut e = internal_event(
            "check_run.completed",
            serde_json::json!({"conclusion": "failure", "failed": true, "check_suite_id": 1,
                "name": format!("check-{n}"), "html_url": format!("https://ci/{n}")}),
        );
        e.source = ak_domain::EventSource::Github;
        e.subject = ak_domain::Subject {
            repo: Some("acme/api".into()),
            pr: Some(12),
            ..ak_domain::Subject::default()
        };
        let mut conn = app.acquire().await.unwrap();
        ak_store::events::append(&mut conn, &e).await.unwrap();
    }
    let mut w = worker(&pool, s.config.clone()).await;
    let first = w.tick().await.unwrap();
    assert_eq!((first.routed, first.scheduled, first.runs.len()), (3, 1, 0));
    // La ventana de CI (5 min) se cierra a mano: el reloj del worker es el de la base.
    sqlx::query("UPDATE jobs SET not_before = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(issue(&pool, issue_id).await.state, IssueState::Done);
    let stdin = std::fs::read_to_string(s.record.path().join("stdin")).unwrap();
    // La tarea sale del compilador (E10-S1): L2 con la tarea cercada y los resúmenes de los
    // eventos del job (`issue_events`), cada uno en su bloque.
    assert!(
        stdin.starts_with("# Tarea\n\n~~~~ dato:tarea\nPR del agente\n\ncuerpo"),
        "{stdin}"
    );
    assert!(stdin.contains("# Eventos nuevos"), "{stdin}");
    assert_eq!(stdin.matches("~~~~ dato:evento").count(), 3, "{stdin}");
    for n in 0..3 {
        assert!(stdin.contains(&format!("https://ci/{n}")), "{stdin}");
    }
}
