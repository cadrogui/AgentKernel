#![forbid(unsafe_code)]
//! E8-S4 de punta a punta con el `claude` FALSO (escenario `plan`): un objetivo nuevo se
//! planifica una vez, el plan validado crea ≤ N issues que corren en orden de dependencias, el
//! ledger atribuye la corrida del planner al objetivo, y una salida fuera del schema se reintenta
//! una vez con el error en L2 y termina en `planning.failed`.

mod common;

use std::path::Path;

use ak_domain::{Comparator, MetricSource, ObjectiveStatus, PlanningLimits, TenantId};
use ak_scheduler::PlanningConfig;
use ak_store::PgPool;
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use common::{Setup, count, setup, worker};
use serde_json::{Value, json};
use uuid::Uuid;

const PLANNER: &str = "planner";

/// Rol planner del test, con la planificación activada (tope de 3 issues por objetivo).
fn planning_setup() -> (Setup, tempfile::TempDir) {
    let mut s = setup("plan", None);
    std::fs::write(
        s.roles.path().join("planner.toml"),
        "# Rol FIXTURE del planner.\n\
         name = \"planner\"\n\
         tools = [\"Read\"]\n\
         [planning]\n\
         target_roles = [\"dev\"]\n\
         [[profiles]]\n\
         name = \"planner-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 10\n",
    )
    .unwrap();
    let plans = tempfile::tempdir().unwrap();
    s.config
        .agent_env
        .set("FAKE_PLAN_DIR", plans.path().to_str().unwrap());
    s.config.allowed_env.push("FAKE_PLAN_DIR".into());
    s.config.planning = Some(PlanningConfig {
        role: PLANNER.into(),
        limits: PlanningLimits::new(3600, 5, 3).unwrap(),
    });
    (s, plans)
}

/// Stream del `claude` falso cuyo texto final es `text` (sobre `success.jsonl`).
fn write_plan(dir: &Path, n: u32, text: &str) {
    let base =
        std::fs::read_to_string(common::drivers_fixtures().join("stream/success.jsonl")).unwrap();
    let mut lines: Vec<String> = base.lines().map(str::to_owned).collect();
    let last = lines.pop().unwrap();
    let mut result: Value = serde_json::from_str(&last).unwrap();
    result["result"] = json!(text);
    lines.push(result.to_string());
    std::fs::write(dir.join(format!("{n}.jsonl")), lines.join("\n") + "\n").unwrap();
}

async fn objective(pool: &PgPool, target_pct: f64) -> Uuid {
    // El dueño hace de operador humano (ADR-0026).
    let mut owner = pool.acquire().await.unwrap();
    let id = objectives::create(
        &mut owner,
        &NewObjective {
            tenant_id: TenantId::INTERNAL,
            title: "README al día".into(),
            description: "Que el README explique cómo correr la demo".into(),
            owner_role: "dev".into(),
            deadline: None,
            stall_after_runs: 5,
            stall_after_days: 7,
            created_by: "ana".into(),
        },
    )
    .await
    .unwrap();
    objectives::add_key_result(
        &mut owner,
        &NewKeyResult {
            objective_id: id,
            metric: "issues_cerrados_pct".into(),
            comparator: Comparator::Ge,
            target: target_pct,
            source: MetricSource::Verifier,
            query: "issues_done_pct".into(),
            added_by: "ana".into(),
        },
    )
    .await
    .unwrap();
    id
}

fn plan_json(issues: Value) -> String {
    format!(
        "Plan del objetivo:\n```json\n{}\n```",
        json!({ "issues": issues })
    )
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_new_objective_is_planned_once_and_its_issues_run_in_order(pool: PgPool) {
    let (s, plans) = planning_setup();
    write_plan(
        plans.path(),
        1,
        &plan_json(json!([
            {"title": "Sección de instalación", "body": "Agregar la sección",
             "acceptance": ["el README tiene la sección Instalación"], "role": "dev"},
            {"title": "Sección de la demo", "body": "Explicar just demo",
             "acceptance": ["el README explica just demo"], "role": "dev",
             "risk_hint": "R0", "depends_on": [0]}
        ])),
    );
    let objective = objective(&pool, 100.0).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    let roles: Vec<&str> = reports.iter().map(|r| r.role.as_str()).collect();
    // La planificación primero; el segundo issue espera a que el primero quede `done`.
    assert_eq!(roles, vec![PLANNER, "dev", "dev"], "{reports:?}");

    let mut conn = pool.acquire().await.unwrap();
    let plan: (i32, String, Option<i32>, String) = sqlx::query_as(
        "SELECT seq, status::text, issues_created, trigger FROM objective_plans
         WHERE objective_id = $1",
    )
    .bind(objective)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        plan,
        (1, "planned".into(), Some(2), "objective_created".into())
    );
    let planned: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT i.title, i.state::text, i.risk_class::text FROM planned_issues p
         JOIN issues i ON i.id = p.issue_id ORDER BY p.position",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(planned.len(), 2);
    assert!(
        planned.iter().all(|(_, state, _)| state == "done"),
        "{planned:?}"
    );
    // Un `risk_hint` R0 nunca baja de R1 (L-113).
    assert_eq!(planned[1].2, "R1");
    let second_body: String = sqlx::query_scalar(
        "SELECT i.body FROM planned_issues p JOIN issues i ON i.id = p.issue_id
         WHERE p.position = 1",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert!(second_body.contains("Criterios de aceptación:\n- el README explica just demo"));

    // El ledger atribuye la corrida del planner al objetivo (run → issue → objective_id).
    let planner_run = reports.iter().find(|r| r.role == PLANNER).unwrap();
    let attributed: Option<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT i.objective_id FROM ledger_entries l JOIN runs r ON r.id = l.run_id
         JOIN issues i ON i.id = r.issue_id WHERE l.run_id = $1",
    )
    .bind(planner_run.run_id.as_uuid())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(attributed, Some(objective));
    let (entries, _weighted) = ak_store::planning::objective_usage(&mut conn, objective)
        .await
        .unwrap();
    assert!(entries >= 3, "{entries}");

    // La planificación no cuenta para el KR: con los dos issues `done`, 100 %.
    let o = objectives::get(&mut conn, TenantId::INTERNAL, objective)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(o.status, ObjectiveStatus::Done);
    // Las corridas del planner no suman al estancamiento.
    assert_eq!(o.runs_without_progress, 0);

    // El disparador y la profundidad quedan en los eventos.
    let scheduled: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'planning.scheduled' AND correlation_id = $1",
    )
    .bind(objective)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(scheduled["trigger"], "objective_created");
    assert_eq!(scheduled["depth"], 0);
    assert_eq!(scheduled["limits"]["max_issues"], 3);
    let depths: Vec<Value> = sqlx::query_scalar(
        "SELECT payload->'depth' FROM events WHERE kind = 'issue.planned' ORDER BY seq",
    )
    .fetch_all(&mut *conn)
    .await
    .unwrap();
    assert_eq!(depths, vec![json!(1), json!(1)]);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'planning.issue_ready'"
        )
        .await,
        1
    );

    // Un solo plan: el objetivo cerrado no vuelve a planificar ni despierta a nadie.
    for _ in 0..3 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM objective_plans").await,
        1
    );
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_invalid_plan_is_retried_once_with_the_error_in_l2_then_fails(pool: PgPool) {
    let (s, plans) = planning_setup();
    // Primera salida: rol del planner (profundidad) y sin criterios; la segunda, sin JSON.
    write_plan(
        plans.path(),
        1,
        &plan_json(json!([
            {"title": "Replanificar", "body": "b", "acceptance": [], "role": "planner"}
        ])),
    );
    write_plan(plans.path(), 2, "No sé qué planificar.");
    let objective = objective(&pool, 100.0).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");
    assert!(reports.iter().all(|r| r.role == PLANNER));

    let first = std::fs::read_to_string(plans.path().join("stdin-1")).unwrap();
    let second = std::fs::read_to_string(plans.path().join("stdin-2")).unwrap();
    assert!(!first.contains("invalid_plan"), "{first}");
    // El error de la primera validación llega a L2 del reintento, cercado como dato.
    assert!(second.contains("invalid_plan"), "{second}");
    assert!(
        second.contains("issues[0].role: un issue planificado no puede ser del rol planner"),
        "{second}"
    );

    let mut conn = pool.acquire().await.unwrap();
    let state: String = sqlx::query_scalar(
        "SELECT i.state::text FROM objective_plans p JOIN issues i ON i.id = p.issue_id",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(state, "failed");
    let status: String = sqlx::query_scalar("SELECT status::text FROM objective_plans")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(status, "failed");
    let failed: Value = sqlx::query_scalar(
        "SELECT payload FROM events WHERE kind = 'planning.failed' AND correlation_id = $1",
    )
    .bind(objective)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(failed["attempts"], 2);
    assert_eq!(failed["reasons"], json!(["invalid_plan"]));
    assert_eq!(failed["notification"]["kind"], "planning_failed");
    // Ningún issue planificado.
    assert_eq!(count(&pool, "SELECT count(*) FROM planned_issues").await, 0);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM issues WHERE role = 'dev'").await,
        0
    );
    for _ in 0..3 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_plan_over_the_cap_is_rejected_and_the_retry_can_fit(pool: PgPool) {
    let (s, plans) = planning_setup();
    let issue =
        |title: &str| json!({"title": title, "body": "b", "acceptance": ["c"], "role": "dev"});
    // Cuatro issues contra un tope de 3; el reintento propone uno.
    write_plan(
        plans.path(),
        1,
        &plan_json(json!([issue("a1"), issue("a2"), issue("a3"), issue("a4")])),
    );
    write_plan(plans.path(), 2, &plan_json(json!([issue("Uno solo")])));
    let objective = objective(&pool, 100.0).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    let roles: Vec<&str> = reports.iter().map(|r| r.role.as_str()).collect();
    assert_eq!(roles, vec![PLANNER, PLANNER, "dev"], "{reports:?}");
    let second = std::fs::read_to_string(plans.path().join("stdin-2")).unwrap();
    assert!(
        second.contains("el plan propone 4 issues y el cupo de este objetivo es 3"),
        "{second}"
    );
    let mut conn = pool.acquire().await.unwrap();
    let created: Option<i32> =
        sqlx::query_scalar("SELECT issues_created FROM objective_plans WHERE objective_id = $1")
            .bind(objective)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(created, Some(1));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn planner_without_target_roles_fails_closed_at_startup(pool: PgPool) {
    for toml_body in [
        // Falta `[planning]`.
        "name = \"planner\"\n\
         tools = [\"Read\"]\n\
         [[profiles]]\n\
         name = \"planner-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 10\n",
        // `[planning].target_roles` vacío.
        "name = \"planner\"\n\
         tools = [\"Read\"]\n\
         [planning]\n\
         target_roles = []\n\
         [[profiles]]\n\
         name = \"planner-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 10\n",
    ] {
        let (s, _plans) = planning_setup();
        std::fs::write(s.roles.path().join("planner.toml"), toml_body).unwrap();
        let err = ak_worker::Worker::new(
            s.config.clone(),
            common::app_pool(&pool).await,
            ak_scheduler::Metrics::new().unwrap(),
        )
        .await
        .err()
        .expect("un planner sin target_roles debe fallar cerrado al arrancar");
        assert!(
            err.to_string().contains("target_roles"),
            "error inesperado: {err}"
        );
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn plan_assigning_role_outside_target_roles_is_rejected(pool: PgPool) {
    let (s, plans) = planning_setup();
    // Cargamos un segundo rol (`sre`) en `roles_dir`, pero `planner.toml` solo habilita `dev`
    // en `[planning].target_roles`.
    std::fs::write(
        s.roles.path().join("sre.toml"),
        "name = \"sre\"\n\
         tools = [\"Read\"]\n\
         [[profiles]]\n\
         name = \"sre-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 10\n",
    )
    .unwrap();
    // Intento 1: asigna a `sre` (cargado, pero fuera de `target_roles`) → rechazado.
    // Intento 2: corrige a `dev` (en `target_roles`) → aceptado.
    write_plan(
        plans.path(),
        1,
        &plan_json(json!([
            {"title": "Tocar infra", "body": "b", "acceptance": ["ok"], "role": "sre"}
        ])),
    );
    write_plan(
        plans.path(),
        2,
        &plan_json(json!([
            {"title": "Ajustar código", "body": "b", "acceptance": ["ok"], "role": "dev"}
        ])),
    );
    let objective = objective(&pool, 100.0).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    let roles: Vec<&str> = reports.iter().map(|r| r.role.as_str()).collect();
    assert_eq!(roles, vec![PLANNER, PLANNER, "dev"], "{reports:?}");

    let first = std::fs::read_to_string(plans.path().join("stdin-1")).unwrap();
    assert!(
        first.contains("Roles válidos: dev."),
        "el brief solo debe ofrecer target_roles: {first}"
    );
    assert!(
        !first.contains("Roles válidos: dev, sre"),
        "sre no está en target_roles: {first}"
    );
    let second = std::fs::read_to_string(plans.path().join("stdin-2")).unwrap();
    assert!(
        second.contains(r#"\"sre\" no es un rol válido (válidos: dev)"#),
        "el rechazo por rol fuera de target_roles debe llegar a L2: {second}"
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM issues WHERE role = 'sre'").await,
        0
    );
    let mut conn = pool.acquire().await.unwrap();
    let created: Option<i32> =
        sqlx::query_scalar("SELECT issues_created FROM objective_plans WHERE objective_id = $1")
            .bind(objective)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    assert_eq!(created, Some(1));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn planner_missing_from_roles_fails_closed_at_startup(pool: PgPool) {
    let (mut s, _plans) = planning_setup();
    s.config.planning = Some(PlanningConfig {
        role: "planner_inexistente".into(),
        limits: PlanningLimits::new(3600, 5, 3).unwrap(),
    });
    let err = ak_worker::Worker::new(
        s.config.clone(),
        common::app_pool(&pool).await,
        ak_scheduler::Metrics::new().unwrap(),
    )
    .await
    .err()
    .expect("un AK_PLANNING_ROLE que no existe en roles debe fallar cerrado al arrancar");
    assert!(
        err.to_string().contains("planner_inexistente"),
        "error inesperado: {err}"
    );
}
