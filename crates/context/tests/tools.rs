//! Criterios de aceptación de E10-S3 (tools diferidas) sobre el compilador, sin base ni modelo.

use ak_context::{
    ContextCompiler, MAX_LOADED_TOOLS, RoleContext, TOOL_DEFINITION_TOKENS_ESTIMATE, ToolPlanMode,
    ToolSearch,
};

/// 30 herramientas: 10 de la CLI y 20 de MCP.
fn thirty_tools() -> Vec<String> {
    let mut tools: Vec<String> = [
        "Bash",
        "Read",
        "Edit",
        "Write",
        "Grep",
        "Glob",
        "WebFetch",
        "WebSearch",
        "NotebookEdit",
        "TodoWrite",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    tools.extend((0..20).map(|i| format!("mcp__forge__op_{i:02}")));
    tools
}

fn toml_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|t| format!("{t:?}")).collect();
    format!("[{}]", quoted.join(", "))
}

fn role_src(tools: &[String], table: &str) -> String {
    format!(
        "name = \"dev\"\ntools = {}\n[context]\ncharter = \"Cambios chicos.\"\n{table}",
        toml_list(tools)
    )
}

const TABLE: &str = "[context.tools]\n\
                     loaded = [\"Bash\", \"Read\", \"Edit\", \"Grep\", \"Glob\"]\n\
                     subset = [\"Bash\", \"Read\", \"Edit\", \"Write\", \"Grep\", \"Glob\"]\n";

fn role() -> RoleContext {
    RoleContext::parse(&role_src(&thirty_tools(), TABLE), "test").unwrap()
}

#[test]
fn with_tool_search_at_most_five_are_loaded_and_the_rest_are_deferred() {
    let role = role();
    let plan = role.tool_plan(ToolSearch::Supported);
    assert_eq!(plan.mode, ToolPlanMode::Deferred);
    assert!(plan.loaded.len() <= MAX_LOADED_TOOLS);
    assert_eq!(plan.loaded, ["Bash", "Edit", "Glob", "Grep", "Read"]);
    assert_eq!(plan.deferred.len(), 25);
    assert!(plan.excluded.is_empty());
    // Diferida no es prohibida: todas siguen habilitadas (y pasan por el PEP al usarse).
    assert_eq!(plan.enabled().len(), 30);
    assert_eq!(plan.loaded_tokens, 5 * TOOL_DEFINITION_TOKENS_ESTIMATE);
    assert_eq!(plan.available_tokens, 30 * TOOL_DEFINITION_TOKENS_ESTIMATE);
    assert_eq!(plan.saved_tokens, 25 * TOOL_DEFINITION_TOKENS_ESTIMATE);
}

#[test]
fn without_tool_search_the_fixed_subset_applies_and_the_difference_is_recorded() {
    let plan = role().tool_plan(ToolSearch::Unsupported);
    assert_eq!(plan.mode, ToolPlanMode::FixedSubset);
    assert_eq!(
        plan.loaded,
        ["Bash", "Edit", "Glob", "Grep", "Read", "Write"]
    );
    assert!(plan.deferred.is_empty());
    assert_eq!(plan.excluded.len(), 24);
    assert_eq!(plan.enabled(), plan.loaded);
    assert_eq!(plan.saved_tokens, 24 * TOOL_DEFINITION_TOKENS_ESTIMATE);
    let report = plan.report_json();
    assert_eq!(report["mode"], "fixed_subset");
    assert_eq!(
        report["saved_tokens"],
        u64::from(24 * TOOL_DEFINITION_TOKENS_ESTIMATE)
    );
    assert_eq!(report["excluded"].as_array().unwrap().len(), 24);
}

#[test]
fn the_visible_list_is_stable_per_role_and_l0_does_not_depend_on_the_profile() {
    let a = role();
    let mut shuffled = thirty_tools();
    shuffled.reverse();
    let table = TABLE.replace(
        "[\"Bash\", \"Read\", \"Edit\", \"Grep\", \"Glob\"]",
        "[\"Glob\", \"Grep\", \"Edit\", \"Read\", \"Bash\", \"Bash\"]",
    );
    assert_ne!(table, TABLE);
    let b = RoleContext::parse(&role_src(&shuffled, &table), "test").unwrap();
    for search in [ToolSearch::Supported, ToolSearch::Unsupported] {
        assert_eq!(a.tool_plan(search), b.tool_plan(search));
        assert_eq!(
            a.tool_plan(search).fingerprint,
            a.tool_plan(search).fingerprint
        );
    }
    assert_ne!(
        a.tool_plan(ToolSearch::Supported).fingerprint,
        a.tool_plan(ToolSearch::Unsupported).fingerprint
    );
    let compiler = ContextCompiler::standard();
    let l0 = compiler.pin_l0(&a).unwrap();
    assert_eq!(l0.hash, compiler.pin_l0(&b).unwrap().hash);
    // L0 nombra solo las cargadas: ni diferidas ni excluidas viajan en el texto.
    assert!(
        l0.layer
            .text
            .contains("Herramientas principales: Bash, Edit, Glob, Grep, Read.")
    );
    assert!(!l0.layer.text.contains("mcp__forge"));
    assert!(!l0.layer.text.contains("WebFetch"));
    assert!(!l0.layer.text.contains("Write"));
}

#[test]
fn a_role_without_the_table_is_the_null_object() {
    let src = "name = \"dev\"\ntools = [\"Read\", \"Bash\"]\n";
    let role = RoleContext::parse(src, "t").unwrap();
    for search in [ToolSearch::Supported, ToolSearch::Unsupported] {
        let plan = role.tool_plan(search);
        assert_eq!(plan.mode, ToolPlanMode::AllLoaded);
        assert_eq!(plan.loaded, ["Bash", "Read"]);
        assert!(plan.deferred.is_empty() && plan.excluded.is_empty());
        assert_eq!(plan.saved_tokens, 0);
    }
    let l0 = ContextCompiler::standard().pin_l0(&role).unwrap();
    assert!(
        l0.layer
            .text
            .contains("Herramientas disponibles: Bash, Read.")
    );
}

#[test]
fn many_tools_without_a_selection_exceed_the_definition_budget() {
    let err = RoleContext::parse(&role_src(&thirty_tools(), ""), "t").unwrap_err();
    assert!(err.to_string().contains("max_definition_tokens"), "{err}");
    // Con el tope subido, carga (y todas viajan de inicio).
    let raised = role_src(
        &thirty_tools(),
        "[context.tools]\nmax_definition_tokens = 15000\n",
    );
    // 30 × 600 = 18000 > 15000: sigue sin cargar.
    assert!(RoleContext::parse(&raised, "t").is_err());
}

#[test]
fn the_subset_counts_against_the_role_definition_budget() {
    let tight = format!("{TABLE}max_definition_tokens = 3000\n");
    let err = RoleContext::parse(&role_src(&thirty_tools(), &tight), "t").unwrap_err();
    assert!(err.to_string().contains("3000"), "{err}");
    let enough = format!("{TABLE}max_definition_tokens = 3600\n");
    let role = RoleContext::parse(&role_src(&thirty_tools(), &enough), "t").unwrap();
    assert_eq!(role.max_tool_definition_tokens, 3600);
}

#[test]
fn invalid_selections_do_not_load() {
    let tools = thirty_tools();
    let cases = [
        // Más de 5 cargadas.
        "[context.tools]\nloaded = [\"Bash\", \"Read\", \"Edit\", \"Write\", \"Grep\", \"Glob\"]\n",
        // Una que no está en tools.
        "[context.tools]\nloaded = [\"Bash\", \"Task\"]\n",
        "[context.tools]\nloaded = [\"Bash\"]\nsubset = [\"Bash\", \"Task\"]\n",
        // Cargada fuera del subconjunto.
        "[context.tools]\nloaded = [\"Bash\", \"Read\"]\nsubset = [\"Bash\"]\n",
        // Subconjunto sin cargadas.
        "[context.tools]\nsubset = [\"Bash\"]\n",
        // Topes fuera de rango.
        "[context.tools]\nloaded = [\"Bash\"]\nmax_definition_tokens = 0\n",
        "[context.tools]\nloaded = [\"Bash\"]\nmax_definition_tokens = 15001\n",
        // Clave desconocida.
        "[context.tools]\nloaded = [\"Bash\"]\ndeferred = [\"Read\"]\n",
    ];
    for table in cases {
        assert!(
            RoleContext::parse(&role_src(&tools, table), "t").is_err(),
            "debería fallar: {table}"
        );
    }
    // Un nombre con coma partiría `--tools`.
    let comma = vec!["Bash".to_owned(), "Read,Write".to_owned()];
    assert!(RoleContext::parse(&role_src(&comma, ""), "t").is_err());
    let space = vec!["Bash".to_owned(), "Read Write".to_owned()];
    assert!(RoleContext::parse(&role_src(&space, ""), "t").is_err());
    // Un `-` inicial quedaría primero en la lista ordenada y la CLI lo leería como opción.
    let flag = vec![
        "Bash".to_owned(),
        "--dangerously-skip-permissions".to_owned(),
    ];
    assert!(RoleContext::parse(&role_src(&flag, ""), "t").is_err());
    let empty = vec!["Bash".to_owned(), String::new()];
    assert!(RoleContext::parse(&role_src(&empty, ""), "t").is_err());
    // El válido de referencia carga.
    assert!(RoleContext::parse(&role_src(&tools, TABLE), "t").is_ok());
}
