#![forbid(unsafe_code)]
//! E13-S2 (ADR-0073) de punta a punta con el `claude` FALSO: con `AK_EXPERIMENTS_FILE`, cada
//! corrida del rol registra el brazo que sale del hash de su issue, el brazo que cambia L0 corre
//! con otra L0 (declarada), el que no la cambia corre con la del rol, y el análisis lee lo
//! registrado. Una definición que esconde un cambio de L0 (o lo declara sin hacerlo) no arranca.

mod common;

use ak_domain::IssueId;
use ak_domain::experiment::CONTROL_ARM;
use ak_ledger::experiments::{Decision, Params, Verdict, analyze};
use ak_scheduler::Metrics;
use ak_store::PgPool;
use ak_worker::Worker;
use ak_worker::experiments::Experiments;
use common::{Setup, app_pool, new_issue, setup, worker};
use uuid::Uuid;

const EXPERIMENT: &str = r#"
[[experiments]]
id = "world-dev"
role = "dev"
enabled = true
hypothesis = "El extracto del mundo no cambia el éxito del rol dev."

[[experiments.arms]]
name = "control"

[[experiments.arms]]
name = "world"
changes_l0 = true
overrides = { context = { world = true } }

[[experiments.arms]]
name = "noguard"
overrides = { max_read_lines = 0 }
"#;

fn with_experiments(text: &str) -> Setup {
    let mut s = setup("success", None);
    s.config.experiments = Experiments::parse(text).unwrap();
    s
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn each_run_records_the_arm_of_its_issue(pool: PgPool) {
    let s = with_experiments(EXPERIMENT);
    let spec = s.config.experiments.active_for("dev").unwrap().clone();
    let mut issues = Vec::new();
    let mut seen_arms = std::collections::BTreeSet::new();
    // `new_issue` genera UUIDs v7 con bits aleatorios; creamos al menos 12 issues y seguimos
    // hasta cubrir los tres brazos con la misma función de asignación del dominio.
    const MAX_ATTEMPTS: usize = 48;
    for n in 0..MAX_ATTEMPTS {
        let issue = new_issue(&pool, &format!("Issue {n}"), Some("true"), 1).await;
        seen_arms.insert(spec.assignment.assign(issue));
        issues.push(issue);
        if issues.len() >= 12 && seen_arms.len() == 3 {
            break;
        }
    }
    assert_eq!(
        seen_arms.len(),
        3,
        "no se cubrieron los tres brazos tras {MAX_ATTEMPTS} issues: {seen_arms:?}"
    );
    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), issues.len(), "{reports:?}");

    type Row = (Uuid, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT issue_id, experiment, experiment_arm, l0_hash FROM runs ORDER BY started_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), issues.len());
    let mut l0_by_arm = std::collections::BTreeMap::<String, Vec<String>>::new();
    for (issue, experiment, arm, l0) in &rows {
        let expected = spec.assignment.assign(IssueId::from_uuid(*issue));
        assert_eq!(experiment.as_deref(), Some("world-dev"));
        assert_eq!(arm.as_deref(), Some(expected), "issue {issue}");
        l0_by_arm
            .entry(expected.to_owned())
            .or_default()
            .push(l0.clone().unwrap());
    }
    assert_eq!(l0_by_arm.len(), 3, "{l0_by_arm:?}");
    let one = |arm: &str| {
        let hashes = &l0_by_arm[arm];
        assert!(hashes.windows(2).all(|w| w[0] == w[1]), "{arm}: {hashes:?}");
        hashes[0].clone()
    };
    // `world` cambia L0 (la regla del bloque del mundo); `noguard` no.
    assert_ne!(one("world"), one(CONTROL_ARM));
    assert_eq!(one("noguard"), one(CONTROL_ARM));

    // El análisis lee lo registrado: todos entregados, sin muestra suficiente para decidir.
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let facts = ak_store::experiments::issue_facts(
        &mut conn,
        ak_domain::TenantId::INTERNAL,
        "world-dev",
        None,
        chrono::Utc::now() + chrono::Duration::minutes(1),
    )
    .await
    .unwrap();
    assert_eq!(facts.len(), issues.len());
    let analysis = analyze("world-dev", &facts, Params::default());
    let settled: u64 = analysis.arms.iter().map(|a| a.settled_issues).sum();
    assert_eq!(settled, issues.len() as u64);
    assert!(analysis.arms.iter().all(|a| a.success_rate == Some(1.0)));
    assert!(
        analysis
            .comparisons
            .iter()
            .all(|c| c.verdict == Verdict::InsufficientSample)
    );
    assert_eq!(analysis.decision, Decision::KeepControl);
    let world = analysis.arms.iter().find(|a| a.arm == "world").unwrap();
    assert_eq!(world.l0_hashes, vec![one("world")]);
    assert!(world.weighted_tokens > 0);

    let listed = ak_store::experiments::list(&mut conn, ak_domain::TenantId::INTERNAL)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].experiment, "world-dev");
    assert_eq!(listed[0].role, "dev");
    assert_eq!(listed[0].runs, issues.len() as i64);

    // El brazo de una corrida no se reescribe (trigger).
    let err = sqlx::query("UPDATE runs SET experiment_arm = 'otro' WHERE experiment IS NOT NULL")
        .execute(&app)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("escritura única"), "{err}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_issue_that_started_before_the_experiment_is_left_out(pool: PgPool) {
    // Primera corrida sin experimento (tope diario de 1), segunda con él.
    let mut first = setup("success", None);
    first.config.max_runs_per_day = 1;
    let issue = new_issue(&pool, "Antes", Some("false"), 2).await;
    worker(&pool, first.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    let s = with_experiments(EXPERIMENT);
    worker(&pool, s.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    let facts = ak_store::experiments::issue_facts(
        &mut conn,
        ak_domain::TenantId::INTERNAL,
        "world-dev",
        None,
        chrono::Utc::now() + chrono::Duration::minutes(1),
    )
    .await
    .unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0].issue, issue);
    assert_eq!(facts[0].runs_outside, 1);
    let analysis = analyze("world-dev", &facts, Params::default());
    assert_eq!(analysis.excluded_mixed_issues, 1);
    assert!(analysis.arms.iter().all(|a| a.settled_issues == 0));
}

async fn refused(pool: &PgPool, text: &str) -> String {
    let s = with_experiments(text);
    match Worker::new(s.config, app_pool(pool).await, Metrics::new().unwrap()).await {
        Ok(_) => panic!("el worker arrancó con {text}"),
        Err(e) => e.to_string(),
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_hidden_or_false_l0_change_does_not_start(pool: PgPool) {
    let hidden = EXPERIMENT.replace("changes_l0 = true\n", "");
    let err = refused(&pool, &hidden).await;
    assert!(
        err.contains("\"world\" cambia L0") && err.contains("changes_l0 = false"),
        "{err}"
    );
    let false_claim = EXPERIMENT.replace(
        "overrides = { max_read_lines = 0 }",
        "changes_l0 = true\noverrides = { max_read_lines = 0 }",
    );
    let err = refused(&pool, &false_claim).await;
    assert!(err.contains("\"noguard\" no cambia L0"), "{err}");
    let missing_role = EXPERIMENT.replace("role = \"dev\"", "role = \"sre\"");
    let err = refused(&pool, &missing_role).await;
    assert!(err.contains("el rol \"sre\" no está cargado"), "{err}");
    // Un brazo inválido para la fábrica (perfiles vacíos) tampoco arranca.
    let broken = EXPERIMENT.replace(
        "overrides = { max_read_lines = 0 }",
        "overrides = { profiles = [] }",
    );
    let err = refused(&pool, &broken).await;
    assert!(err.contains("no declara perfiles"), "{err}");
}

// QA E13-S2: un brazo acota lo que el rol revisado ya tiene; nunca suma herramientas ni
// credenciales (tampoco una clave de la API por un perfil nuevo).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_arm_cannot_grant_more_than_the_role(pool: PgPool) {
    let more_tools = EXPERIMENT.replace(
        "overrides = { max_read_lines = 0 }",
        "overrides = { tools = [\"Bash\", \"Read\", \"Edit\", \"WebFetch\"] }",
    );
    let err = refused(&pool, &more_tools).await;
    assert!(err.contains("agrega la herramienta \"WebFetch\""), "{err}");
    let api_key = EXPERIMENT.replace(
        "overrides = { max_read_lines = 0 }",
        "overrides = { profiles = [\
         { name = \"sub\", harness = \"claude_code_cli\", provider = \"subscription\", \
           model = \"claude-sonnet-5-5\", max_turns = 30 }, \
         { name = \"api\", harness = \"claude_code_cli\", provider = \"anthropic_api\", \
           model = \"claude-sonnet-5-5\", max_turns = 30, api_key_credential = \"anthropic-key\" }] }",
    );
    let err = refused(&pool, &api_key).await;
    assert!(
        err.contains("pide la credencial \"anthropic-key\""),
        "{err}"
    );
    // Quitar herramientas sí vale (y cambia L0: la lista de herramientas está en ella).
    let fewer = EXPERIMENT.replace(
        "overrides = { max_read_lines = 0 }",
        "changes_l0 = true\noverrides = { tools = [\"Read\"] }",
    );
    let s = with_experiments(&fewer);
    Worker::new(s.config, app_pool(&pool).await, Metrics::new().unwrap())
        .await
        .unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_the_file_nothing_is_recorded(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "Sin experimento", Some("true"), 1).await;
    worker(&pool, s.config.clone())
        .await
        .run_until_idle()
        .await
        .unwrap();
    let with_arm: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE experiment IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(with_arm, 0);
}
