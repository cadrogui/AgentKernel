//! E10-S2 (ADR-0065) de punta a punta con el `claude` FALSO (escenario `skill_load`): el índice
//! va en L0, el cuerpo cercado en `input/skills/`, el agente lo lee con `Read` y la corrida
//! queda en `run_skill_loads`, que alimenta la regla de promoción.

mod common;

use std::path::Path;

use ak_domain::{IssueState, TenantId};
use ak_store::PgPool;
use common::{app_pool, issue, new_issue, setup, worker};

fn copy_skill(name: &str, roles: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../context/tests/fixtures/roles/skills")
        .join(name);
    let to = roles.join("skills").join(name);
    std::fs::create_dir_all(&to).unwrap();
    std::fs::copy(from.join("SKILL.md"), to.join("SKILL.md")).unwrap();
}

fn skilled_setup() -> common::Setup {
    let s = setup("skill_load", None);
    let role_file = s.roles.path().join("dev.toml");
    let role = std::fs::read_to_string(&role_file).unwrap().replace(
        "[[profiles]]",
        "[context]\nskills = [\"git-commits\", \"cargo-tests\"]\n\n[[profiles]]",
    );
    std::fs::write(&role_file, role).unwrap();
    copy_skill("git-commits", s.roles.path());
    copy_skill("cargo-tests", s.roles.path());
    std::fs::write(s.record.path().join("skill_name"), "git-commits").unwrap();
    s
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn agent_sees_the_index_loads_the_body_and_the_load_is_recorded(pool: PgPool) {
    let s = skilled_setup();
    let id = new_issue(&pool, "Commitear el cambio", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);
    let run_id = reports[0].run_id;

    let record = s.record.path();
    let system_prompt = std::fs::read_to_string(record.join("system_prompt")).unwrap();
    assert!(system_prompt.contains("# Skills\n\n"));
    assert!(system_prompt.contains("- `git-commits`: "));
    assert!(system_prompt.contains("- `cargo-tests`: "));
    assert!(!system_prompt.contains("## Errores frecuentes"));
    assert!(!system_prompt.contains("dato:skill\n"));

    let paths = ak_worker::RunPaths::new(s.workspaces.path(), run_id);
    let dir = paths.input.join("skills");
    let l2 = std::fs::read_to_string(paths.spool.join("l2.txt")).unwrap();
    assert!(l2.contains(&format!(
        "Directorio de skills de esta corrida: `{}`.",
        dir.display()
    )));
    let body = std::fs::read_to_string(record.join("skill_body")).unwrap();
    assert!(body.starts_with("# Skill `git-commits`\n\n~~~~ dato:skill\n"));
    assert!(body.contains("## Errores frecuentes"));
    assert!(body.ends_with("\n~~~~ fin:skill\n"));
    assert!(dir.join("cargo-tests.md").is_file());
    // El cuerpo nunca va al cwd del agente.
    assert!(!paths.workdir.join("skills").exists());

    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        ak_store::skills::loads_for_run(&mut conn, run_id)
            .await
            .unwrap(),
        ["git-commits"]
    );
    let usage = ak_store::skills::usage(&mut conn, TenantId::INTERNAL, Some("dev"), 30)
        .await
        .unwrap();
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].measured_runs, 1);
    assert_eq!(usage[0].skills[0].skill, "git-commits");
    assert_eq!(usage[0].skills[0].runs, 1);

    // Append-only también para la aplicación; rol y tenant los pone la base.
    let app = app_pool(&pool).await;
    assert!(
        sqlx::query("DELETE FROM run_skill_loads")
            .execute(&app)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("UPDATE run_skill_loads SET role = 'otro'")
            .execute(&app)
            .await
            .is_err()
    );
    let role: (String,) = sqlx::query_as("SELECT role FROM run_skill_loads WHERE run_id = $1")
        .bind(run_id.as_uuid())
        .fetch_one(&app)
        .await
        .unwrap();
    assert_eq!(role.0, "dev");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_skill_used_in_every_measured_run_meets_the_promotion_rule(pool: PgPool) {
    let s = skilled_setup();
    let runs = ak_store::skills::PROMOTION_MIN_RUNS;
    for i in 0..runs {
        new_issue(&pool, &format!("Issue {i}"), None, 3).await;
    }
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len() as i64, runs);

    let mut conn = pool.acquire().await.unwrap();
    let usage = ak_store::skills::usage(&mut conn, TenantId::INTERNAL, None, 30)
        .await
        .unwrap();
    let dev = usage.iter().find(|r| r.role == "dev").unwrap();
    assert_eq!(dev.measured_runs, runs);
    let git = dev
        .skills
        .iter()
        .find(|s| s.skill == "git-commits")
        .unwrap();
    assert!(ak_store::skills::should_promote(
        git.runs,
        dev.measured_runs
    ));
    // `cargo-tests` nunca se leyó: no aparece.
    assert!(dev.skills.iter().all(|s| s.skill != "cargo-tests"));
    assert!(!ak_store::skills::should_promote(
        runs * 8 / 10,
        dev.measured_runs
    ));
    assert!(!ak_store::skills::should_promote(5, 5));
}

/// QA de E10-S2 con E10-S3: con `[context.tools]` la CLI recibe solo el subconjunto fijo, y
/// `Read` (obligatorio en `subset` si hay skills bajo demanda) llega en `--tools` y
/// `--allowedTools`, así que el cuerpo se sigue leyendo y registrando.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn skills_on_demand_coexist_with_the_fixed_tool_subset(pool: PgPool) {
    let s = skilled_setup();
    let role_file = s.roles.path().join("dev.toml");
    let role = std::fs::read_to_string(&role_file).unwrap().replacen(
        "\n\n[[profiles]]",
        "\n\n[context.tools]\nloaded = [\"Bash\"]\nsubset = [\"Bash\", \"Read\"]\n\n[[profiles]]",
        1,
    );
    assert!(role.contains("[context.tools]"), "{role}");
    std::fs::write(&role_file, role).unwrap();
    new_issue(&pool, "Commitear con subconjunto", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let argv = std::fs::read_to_string(s.record.path().join("argv")).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    let pair = |flag: &str| {
        let i = args.iter().position(|a| *a == flag).unwrap();
        args[i + 1].to_owned()
    };
    assert_eq!(pair("--tools"), "Bash,Read");
    assert!(pair("--allowedTools").contains("Read"));
    let mut conn = pool.acquire().await.unwrap();
    assert_eq!(
        ak_store::skills::loads_for_run(&mut conn, reports[0].run_id)
            .await
            .unwrap(),
        ["git-commits"]
    );
}
