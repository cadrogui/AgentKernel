//! Tools diferidas (E10-S3, ADR-0066) de punta a punta con el `claude` FALSO: el perfil CLI no
//! tiene búsqueda de herramientas, así que la corrida declara solo el subconjunto fijo del rol;
//! el falso cobra cada definición declarada y el ledger muestra el ahorro.

mod common;

use ak_context::TOOL_DEFINITION_TOKENS_ESTIMATE;
use ak_domain::IssueState;
use ak_ledger::LedgerRepository;
use ak_ledger::cache::{CacheMissReason, diagnose, run_facts};
use ak_store::PgPool;
use common::{ROLE, issue, new_issue, setup, worker, write_role};

const BASE_TOKENS: u64 = 1000;

fn role(table: &str) -> String {
    format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\", \"Write\", \"Grep\", \"Glob\"]\n\
         {table}\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n"
    )
}

struct Measured {
    run_id: ak_domain::RunId,
    input_tokens: u64,
    tools_arg: String,
    allowed_arg: String,
    context: serde_json::Value,
    system: String,
    prefix_hash: String,
}

async fn run_once(pool: &PgPool, table: &str, title: &str) -> Measured {
    let mut s = setup("tool_defs", None);
    write_role(&s.roles, &role(table));
    s.config
        .agent_env
        .set("FAKE_BASE_TOKENS", BASE_TOKENS.to_string());
    s.config.agent_env.set(
        "FAKE_TOOL_DEF_TOKENS",
        TOOL_DEFINITION_TOKENS_ESTIMATE.to_string(),
    );
    s.config
        .allowed_env
        .extend(["FAKE_BASE_TOKENS".into(), "FAKE_TOOL_DEF_TOKENS".into()]);
    let id = new_issue(pool, title, None, 3).await;
    let mut w = worker(pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(issue(pool, id).await.state, IssueState::Done);
    let report = &reports[0];
    let entries = LedgerRepository::new(pool.clone())
        .entries_for_run(report.run_id)
        .await
        .unwrap();
    let input_tokens = entries.iter().map(|e| e.usage.input_tokens).sum();
    let argv = std::fs::read_to_string(s.record.path().join("argv")).unwrap();
    let args: Vec<&str> = argv.lines().collect();
    let pair = |flag: &str| {
        let i = args.iter().position(|a| *a == flag).unwrap();
        args[i + 1].to_owned()
    };
    let spool = ak_worker::RunPaths::new(s.workspaces.path(), report.run_id).spool;
    let context: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(spool.join("context.json")).unwrap())
            .unwrap();
    let system = std::fs::read_to_string(spool.join("input/l0_l1.txt")).unwrap();
    // Prefijo que registra el diagnóstico de cache (E10-S4, ADR-0064).
    let (prefix_hash,): (String,) = sqlx::query_as("SELECT prefix_hash FROM runs WHERE id = $1")
        .bind(report.run_id.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap();
    Measured {
        run_id: report.run_id,
        prefix_hash,
        input_tokens,
        tools_arg: pair("--tools"),
        allowed_arg: pair("--allowedTools"),
        context,
        system,
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn cli_profile_declares_only_the_fixed_subset_and_the_ledger_shows_the_saving(pool: PgPool) {
    let all = run_once(&pool, "", "Todas las herramientas").await;
    let table = "[context.tools]\n\
                 loaded = [\"Bash\", \"Read\"]\n\
                 subset = [\"Bash\", \"Read\", \"Edit\"]\n";
    let subset = run_once(&pool, table, "Subconjunto fijo").await;
    let again = run_once(&pool, table, "Otra vez el subconjunto").await;

    // La lista visible es estable por rol y perfil: otra corrida declara lo mismo, con la misma
    // huella del plan y el mismo prefijo (no se rompe el cache entre corridas).
    assert_eq!(again.tools_arg, subset.tools_arg);
    assert_eq!(
        again.context["tools"]["fingerprint"],
        subset.context["tools"]["fingerprint"]
    );
    assert_eq!(again.prefix_hash, subset.prefix_hash);
    assert_eq!(again.input_tokens, subset.input_tokens);

    // Sin `[context.tools]` (Null Object) viaja todo, como antes de E10-S3.
    assert_eq!(all.tools_arg, "Bash,Edit,Glob,Grep,Read,Write");
    assert_eq!(all.allowed_arg, all.tools_arg);
    assert_eq!(all.context["tools"]["mode"], "all_loaded");
    assert_eq!(all.context["tools"]["saved_tokens"], 0);

    // Perfil sin búsqueda: solo el subconjunto se declara y se permite.
    assert_eq!(subset.tools_arg, "Bash,Edit,Read");
    assert_eq!(subset.allowed_arg, subset.tools_arg);
    let plan = &subset.context["tools"];
    assert_eq!(plan["mode"], "fixed_subset");
    assert_eq!(
        plan["excluded"],
        serde_json::json!(["Glob", "Grep", "Write"])
    );
    let estimate = u64::from(TOOL_DEFINITION_TOKENS_ESTIMATE);
    assert_eq!(plan["saved_tokens"], 3 * estimate);

    // Medición con el falso: cada definición declarada cuesta en el prompt.
    let per_tool = u64::from(TOOL_DEFINITION_TOKENS_ESTIMATE);
    assert_eq!(all.input_tokens, BASE_TOKENS + 6 * per_tool);
    assert_eq!(subset.input_tokens, BASE_TOKENS + 3 * per_tool);
    assert_eq!(
        all.input_tokens - subset.input_tokens,
        plan["saved_tokens"].as_u64().unwrap(),
        "el ahorro registrado es el que mide el ledger"
    );

    // L0 nombra solo las cargadas de inicio.
    assert!(
        subset
            .system
            .contains("Herramientas principales: Bash, Read.")
    );
    assert!(
        all.system
            .contains("Herramientas disponibles: Bash, Edit, Glob, Grep, Read, Write.")
    );
}

/// H28: un cambio de `subset` con las mismas cargadas no cambia L0 ni el prefijo, pero sí las
/// definiciones que viajan (`--tools`): el diagnóstico de cache lo explica como `tools_changed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_subset_change_is_diagnosed_as_tools_changed(pool: PgPool) {
    let edit = "[context.tools]\n\
                loaded = [\"Bash\", \"Read\"]\n\
                subset = [\"Bash\", \"Read\", \"Edit\"]\n";
    let write = "[context.tools]\n\
                 loaded = [\"Bash\", \"Read\"]\n\
                 subset = [\"Bash\", \"Read\", \"Write\"]\n";
    let first = run_once(&pool, edit, "Subconjunto con Edit").await;
    let same = run_once(&pool, edit, "Otra vez con Edit").await;
    let second = run_once(&pool, write, "Subconjunto con Write").await;
    assert_eq!(second.prefix_hash, first.prefix_hash, "L0 y L1 no cambian");
    assert_ne!(second.tools_arg, first.tools_arg);

    let mut conn = pool.acquire().await.unwrap();
    let fingerprint = |run: ak_domain::RunId| {
        sqlx::query_scalar::<_, Option<String>>("SELECT tools_fingerprint FROM runs WHERE id = $1")
            .bind(run.as_uuid())
    };
    let stored = fingerprint(second.run_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        stored.as_deref(),
        second.context["tools"]["fingerprint"].as_str(),
        "la huella del plan queda en la corrida"
    );

    let tenant = ak_domain::TenantId::INTERNAL;
    let unchanged = run_facts(&mut conn, tenant, same.run_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !diagnose(&unchanged)
            .reasons
            .iter()
            .any(|r| matches!(r, CacheMissReason::ToolsChanged { .. })),
        "misma huella: sin tools_changed"
    );
    let facts = run_facts(&mut conn, tenant, second.run_id)
        .await
        .unwrap()
        .unwrap();
    let reasons = diagnose(&facts).reasons;
    assert!(
        reasons.contains(&CacheMissReason::ToolsChanged {
            previous_run: same.run_id
        }),
        "{reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| matches!(
            r,
            CacheMissReason::L0Changed { .. } | CacheMissReason::PrefixChanged { .. }
        )),
        "{reasons:?}"
    );
}
