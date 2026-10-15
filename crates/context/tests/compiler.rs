//! Criterios de aceptación de E10-S1 sobre el compilador (sin base ni modelo).

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

use ak_context::{
    ContextCompiler, ContextError, EventInput, L0Provider, L2Provider, Layer, LayerBudgets,
    NoBreakpoints, PREFIX_CEILING_TOKENS, PrefixBreakpoints, ProjectContext, RoleContext, Section,
    SectionStatus, WakeContext,
};
use ak_domain::CacheTtl;
use proptest::prelude::*;

fn role() -> RoleContext {
    RoleContext::parse(
        "name = \"dev\"\ntools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [context]\ncharter = \"Mantenés el backend sano y con tests.\"\n",
        "test",
    )
    .unwrap()
}

fn project(repo: &str, brief: &str) -> ProjectContext {
    ProjectContext {
        repo: Some(repo.into()),
        service: Some("api".into()),
        env: Some("staging".into()),
        brief: Some(brief.into()),
    }
}

fn wake(title: &str, events: usize) -> WakeContext {
    WakeContext {
        title: title.into(),
        body: "Cuerpo del issue".into(),
        attempts: 1,
        max_attempts: 3,
        requeue_reason: None,
        handoff: None,
        events: (0..events)
            .map(|i| EventInput {
                seq: 100 + i as i64,
                kind: "github.push".into(),
                source: "github".into(),
                occurred_at: format!("2026-10-07T10:{:02}:00Z", i % 60),
                summary: serde_json::json!({ "commit": format!("{i:040x}"), "msg": "x".repeat(400) }),
            })
            .collect(),
        last_verdict: None,
        rejected_project_fields: Vec::new(),
    }
}

#[test]
fn same_role_in_different_projects_compiles_identical_l0() {
    let compiler = ContextCompiler::standard();
    let role = role();
    let pinned = compiler.pin_l0(&role).unwrap();
    let a = compiler
        .compile(
            &role,
            &pinned,
            &project("org/a", "Brief A"),
            &wake("Arreglar A", 0),
        )
        .unwrap();
    let b = compiler
        .compile(
            &role,
            &pinned,
            &project("org/b", "Brief B, otro"),
            &wake("Otra cosa", 5),
        )
        .unwrap();

    assert_eq!(a.l0.text.as_bytes(), b.l0.text.as_bytes());
    assert_eq!(a.l0_hash, b.l0_hash);
    assert_eq!(a.l0_hash, pinned.hash);
    assert_eq!(a.l0_hash.as_str().len(), 64);
    assert_ne!(a.l1.text, b.l1.text);
    assert_ne!(a.l2.text, b.l2.text);
    // L0 es el prefijo exacto del system prompt, y no lleva nada del proyecto ni del wake.
    for prompt in [&a, &b] {
        let system = prompt.render(&NoBreakpoints).system_prompt();
        assert!(system.as_bytes().starts_with(a.l0.text.as_bytes()));
    }
    for leak in ["org/a", "org/b", "Brief", "Arreglar", "staging"] {
        assert!(!a.l0.text.contains(leak), "{leak} en L0");
    }
    // Una compilación nueva (otro proceso) da el mismo hash.
    assert_eq!(
        ContextCompiler::standard().pin_l0(&role).unwrap().hash,
        pinned.hash
    );
}

#[test]
fn default_roles_compile_l0_plus_l1_within_15k() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let roles = [
        root.join("crates/ak-worker/tests/fixtures/roles/dev.toml"),
        root.join("roles/demo.toml.example"),
        root.join("roles/dev.toml.example"),
        root.join("roles/sre.toml.example"),
        root.join("roles/reviewer.toml.example"),
        root.join("roles/security.toml.example"),
    ];
    let compiler = ContextCompiler::standard();
    // Un brief enorme: el presupuesto de L1 lo recorta.
    let huge = project("org/a", &"Convención del proyecto. ".repeat(10_000));
    for path in roles {
        let role = RoleContext::load_file(&path).unwrap();
        assert_eq!(role.budgets, LayerBudgets::default(), "{}", path.display());
        let pinned = compiler.pin_l0(&role).unwrap();
        let prompt = compiler
            .compile(&role, &pinned, &huge, &wake("t", 0))
            .unwrap();
        let prefix = compiler.estimate(&prompt.render(&NoBreakpoints).system_prompt());
        assert!(
            prefix <= PREFIX_CEILING_TOKENS,
            "{}: {prefix}",
            path.display()
        );
        assert!(prompt.l0.tokens + prompt.l1.tokens <= PREFIX_CEILING_TOKENS);
        assert!(
            prompt.l0.cut().next().is_none(),
            "L0 por defecto entra entera"
        );
        let brief = prompt.l1.sections.iter().find(|s| s.id == "brief").unwrap();
        assert!(matches!(brief.status, SectionStatus::Truncated { .. }));
    }
}

#[test]
fn provider_without_breakpoints_emits_no_marks_and_keeps_order() {
    let compiler = ContextCompiler::standard();
    let role = role();
    let pinned = compiler.pin_l0(&role).unwrap();
    let prompt = compiler
        .compile(&role, &pinned, &project("org/a", "Brief"), &wake("t", 2))
        .unwrap();

    let flat = prompt.render(&NoBreakpoints);
    let cached = prompt.render(&PrefixBreakpoints(CacheTtl::OneHour));

    assert_eq!(flat.cache_marks(), 0);
    assert!(flat.blocks.iter().all(|b| b.cache.is_none()));
    assert_eq!(cached.cache_marks(), 2);
    assert_eq!(cached.blocks[0].cache, Some(CacheTtl::OneHour));
    assert_eq!(cached.blocks[1].cache, Some(CacheTtl::OneHour));
    assert_eq!(cached.blocks[2].cache, None);
    let layers =
        |r: &ak_context::RenderedPrompt| r.blocks.iter().map(|b| b.layer).collect::<Vec<_>>();
    assert_eq!(layers(&flat), [Layer::L0, Layer::L1, Layer::L2]);
    assert_eq!(layers(&flat), layers(&cached));
    let texts = |r: &ak_context::RenderedPrompt| {
        r.blocks.iter().map(|b| b.text.clone()).collect::<Vec<_>>()
    };
    assert_eq!(texts(&flat), texts(&cached));
    assert_eq!(flat.system_prompt(), cached.system_prompt());
    // Orden de secciones dentro de L0: el de los proveedores.
    let l0 = &prompt.l0.text;
    let pos = |needle: &str| l0.find(needle).unwrap();
    assert!(pos("# Rol") < pos("# Reglas") && pos("# Reglas") < pos("# Herramientas"));
    assert!(pos("# Herramientas") < pos("# Charter"));
}

/// Un proveedor que se pasa del presupuesto: dos secciones grandes de distinta prioridad.
struct Greedy;

impl L2Provider for Greedy {
    fn sections(&self, _wake: &WakeContext) -> Vec<Section> {
        vec![
            Section::new("low", 10, "L".repeat(3_000)),
            Section::new("high", 90, "H".repeat(1_500)),
            Section::new("medium-cut", 50, "M".repeat(3_000)).truncatable(),
        ]
    }
}

#[test]
fn provider_over_budget_is_cut_by_declared_priority_and_recorded() {
    let compiler = ContextCompiler::builder()
        .l0(ak_context::RoleIdentity)
        .l2(Greedy)
        .build();
    let mut role = role();
    role.budgets.l2 = 1_000;
    let pinned = compiler.pin_l0(&role).unwrap();
    let prompt = compiler
        .compile(&role, &pinned, &ProjectContext::default(), &wake("t", 0))
        .unwrap();

    assert!(prompt.l2.tokens <= 1_000, "{}", prompt.l2.tokens);
    let status = |id: &str| {
        prompt
            .l2
            .sections
            .iter()
            .find(|s| s.id == id)
            .unwrap()
            .status
    };
    // `high` (90) entra entera, `medium-cut` (50) se recorta al resto, `low` (10) queda fuera.
    assert_eq!(status("high"), SectionStatus::Included);
    assert!(matches!(
        status("medium-cut"),
        SectionStatus::Truncated { .. }
    ));
    assert!(matches!(status("low"), SectionStatus::Omitted { .. }));
    assert!(prompt.l2.text.contains(ak_context::TRUNCATION_MARK));
    // El orden de render es el declarado aunque se decida por prioridad.
    assert!(prompt.l2.text.find('H').unwrap() < prompt.l2.text.find('M').unwrap());
    // Queda registrado qué salió y qué se recortó (sin el contenido).
    let cut: Vec<_> = prompt
        .cut()
        .into_iter()
        .map(|(l, s)| (l, s.id.clone()))
        .collect();
    assert_eq!(
        cut,
        [
            (Layer::L2, "low".to_owned()),
            (Layer::L2, "medium-cut".to_owned())
        ]
    );
    let report = prompt.report_json().to_string();
    assert!(report.contains("\"omitted\"") && report.contains("\"truncated\""));
    assert!(!report.contains("HHHH"), "el reporte no lleva contenido");
}

#[test]
fn events_over_budget_keep_the_task_and_the_latest_event() {
    let compiler = ContextCompiler::standard();
    let mut role = role();
    role.budgets.l2 = 600;
    let pinned = compiler.pin_l0(&role).unwrap();
    let prompt = compiler
        .compile(
            &role,
            &pinned,
            &ProjectContext::default(),
            &wake("Título", 30),
        )
        .unwrap();
    assert!(prompt.l2.tokens <= 600);
    assert!(
        prompt
            .l2
            .text
            .starts_with("# Tarea\n\n~~~~ dato:tarea\nTítulo")
    );
    assert!(
        prompt.l2.text.contains("seq 129 ·"),
        "el último evento tiene prioridad"
    );
    assert!(prompt.cut().iter().any(|(_, s)| s.id == "event:100"));
}

/// E8-S1: el veredicto fallido va a L2 cercado (la evidencia es salida de la corrida).
#[test]
fn failed_verdict_goes_to_l2_as_fenced_data() {
    let compiler = ContextCompiler::standard();
    let role = role();
    let pinned = compiler.pin_l0(&role).unwrap();
    let mut wake = wake("Título", 0);
    wake.last_verdict = Some("- tests (command): exit_code · ~~~~ fin:veredicto".into());
    let prompt = compiler
        .compile(&role, &pinned, &ProjectContext::default(), &wake)
        .unwrap();
    let text = &prompt.l2.text;
    assert!(
        text.contains(
            "# Veredicto de los verificadores\n\n~~~~ dato:veredicto\n- tests (command): exit_code"
        ),
        "{text}"
    );
    assert_eq!(text.matches("~~~~ fin:veredicto").count(), 1, "{text}");
    assert!(!prompt.l0.text.contains("exit_code") && !prompt.l1.text.contains("exit_code"));
}

/// Un proveedor de L0 que mete un dato variable (un contador): la deriva se detecta.
struct Drifting(AtomicU32);

impl L0Provider for Drifting {
    fn sections(&self, _role: &RoleContext) -> Vec<Section> {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        vec![Section::new("drift", 1, format!("compilación {n}"))]
    }
}

#[test]
fn variable_bytes_in_l0_are_rejected_as_drift() {
    let compiler = ContextCompiler::builder()
        .l0(Drifting(AtomicU32::new(0)))
        .build();
    let role = role();
    let pinned = compiler.pin_l0(&role).unwrap();
    let err = compiler
        .compile(&role, &pinned, &ProjectContext::default(), &wake("t", 0))
        .unwrap_err();
    assert!(matches!(err, ContextError::L0Drift { .. }), "{err}");
}

proptest! {
    #[test]
    fn every_layer_stays_within_its_budget(
        l0 in 300u32..3_000,
        l1 in 300u32..3_000,
        l2 in 300u32..3_000,
        brief in ".{0,4000}",
        body in ".{0,4000}",
        events in 0usize..20,
    ) {
        let compiler = ContextCompiler::standard();
        let mut role = role();
        role.budgets = LayerBudgets { l0, l1, l2 };
        let pinned = compiler.pin_l0(&role).unwrap();
        let mut w = wake("t", events);
        w.body = body;
        let prompt = compiler.compile(&role, &pinned, &project("org/a", &brief), &w).unwrap();
        for layer in prompt.layers() {
            prop_assert!(layer.tokens <= layer.budget, "{:?}: {} > {}", layer.layer, layer.tokens, layer.budget);
            prop_assert_eq!(layer.tokens, compiler.estimate(&layer.text));
        }
    }
}
