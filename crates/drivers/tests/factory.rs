//! E4-S1: fábrica de perfiles, matriz arnés × proveedor y capacidades.

mod common;

use ak_domain::TenantId;
use ak_drivers::{
    ExecutionPort, FactoryError, HarnessKind, ProfileSpec, PromptLayer, ProviderKind,
};
use common::{factory_for, fixtures, internal_tenant, own_loop_factory};
use uuid::Uuid;

fn spec(name: &str, harness: HarnessKind, provider: ProviderKind) -> ProfileSpec {
    ProfileSpec {
        api_key_credential: (provider == ProviderKind::AnthropicApi)
            .then(|| "anthropic-api".to_owned()),
        name: name.to_owned(),
        role: "dev".to_owned(),
        harness,
        provider,
        model: "claude-sonnet-5-5".to_owned(),
        max_turns: 10,
        tools: vec!["Read".to_owned()],
    }
}

#[test]
fn subscription_with_own_loop_fails_at_load_naming_the_profile() {
    let path = fixtures().join("roles/subscription_own_loop.toml");
    let err = factory_for(internal_tenant(), "subscription")
        .load_role_file(&path)
        .unwrap_err();
    assert!(
        matches!(&err, FactoryError::InvalidCombination { profile, .. } if profile == "ops-loop-sub"),
        "{err:?}"
    );
    let msg = err.to_string();
    assert!(msg.contains("ops-loop-sub"), "{msg}");
    assert!(msg.contains("subscription_own_loop.toml"), "{msg}");
}

#[test]
fn subscription_outside_internal_tenant_is_rejected() {
    let external = TenantId::from_uuid(Uuid::from_u128(0xBEEF));
    let err = factory_for(external, "subscription")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap_err();
    assert!(
        matches!(&err, FactoryError::SubscriptionOutsideInternalTenant { profile, .. } if profile == "dev-subscription"),
        "{err:?}"
    );
}

#[test]
fn subscription_in_internal_tenant_loads() {
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    assert_eq!(role.name, "dev");
    let profile = &role.profiles[0];
    assert_eq!(profile.spec().name, "dev-subscription");
    assert_eq!(profile.spec().tools.len(), 6);
}

#[test]
fn cli_with_non_claude_providers_is_invalid() {
    let factory = factory_for(internal_tenant(), "subscription");
    for provider in [ProviderKind::Local, ProviderKind::OpenaiCompat] {
        let err = factory
            .build(spec("p", HarnessKind::ClaudeCodeCli, provider), "test")
            .unwrap_err();
        assert!(
            matches!(err, FactoryError::InvalidCombination { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn valid_but_unimplemented_combinations_fail_explicitly() {
    let factory = factory_for(internal_tenant(), "subscription");
    let err = factory
        .build(
            spec("p", HarnessKind::ClaudeCodeCli, ProviderKind::Bedrock),
            "test",
        )
        .unwrap_err();
    assert!(
        matches!(err, FactoryError::NotImplemented { .. }),
        "{err:?}"
    );
    // Loop propio apagado (por defecto): no carga, con cualquier proveedor (ADR-0069).
    let err = factory
        .build(
            spec("p", HarnessKind::OwnLoop, ProviderKind::AnthropicApi),
            "test",
        )
        .unwrap_err();
    assert!(
        matches!(err, FactoryError::OwnLoopDisabled { .. }),
        "{err:?}"
    );
    let on = own_loop_factory("http://127.0.0.1:9");
    for provider in [
        ProviderKind::Local,
        ProviderKind::Bedrock,
        ProviderKind::OpenaiCompat,
    ] {
        let err = on
            .build(spec("p", HarnessKind::OwnLoop, provider), "test")
            .unwrap_err();
        assert!(
            matches!(err, FactoryError::NotImplemented { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn own_loop_with_the_api_controls_cache_and_tool_search_and_can_be_primary() {
    let factory = own_loop_factory("http://127.0.0.1:9");
    let profile = factory
        .build(
            spec("loop", HarnessKind::OwnLoop, ProviderKind::AnthropicApi),
            "test",
        )
        .unwrap();
    let caps = profile.capabilities();
    assert!(caps.tool_search && caps.prompt_cache_breakpoints && caps.cache_ttl_1h);
    assert!(!profile.spec().is_failover_api());
    // La CLI con la API sigue sin controlar nada (los decide la CLI).
    let cli = factory
        .build(
            spec(
                "cli",
                HarnessKind::ClaudeCodeCli,
                ProviderKind::AnthropicApi,
            ),
            "test",
        )
        .unwrap();
    assert_eq!(cli.capabilities(), ak_drivers::Capabilities::NONE);
    // Principal: el loop propio sí (lo habilitó un humano); la CLI por la API no (ADR-0059).
    let role = |harness: &str| {
        format!(
            "name = \"dev\"\ntools = [\"Read\"]\n[[profiles]]\nname = \"p\"\nharness = \"{harness}\"\nprovider = \"anthropic_api\"\nmodel = \"claude-opus-5-5\"\nmax_turns = 5\napi_key_credential = \"anthropic-api\"\n"
        )
    };
    let loaded = factory.load_role_str(&role("own_loop"), "r.toml").unwrap();
    assert!(loaded.api_profile().is_none());
    assert!(matches!(
        factory.load_role_str(&role("claude_code_cli"), "r.toml"),
        Err(FactoryError::Parse { .. })
    ));
}

#[test]
fn unknown_fields_and_bad_values_are_rejected() {
    let factory = factory_for(internal_tenant(), "subscription");
    let typo = "name = \"x\"\ntools = []\n[[profiles]]\nname = \"p\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m\"\nmax_turns = 1\nmax_turn = 2\n";
    assert!(matches!(
        factory.load_role_str(typo, "typo.toml"),
        Err(FactoryError::Parse { .. })
    ));
    let zero = "name = \"x\"\ntools = []\n[[profiles]]\nname = \"p\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m\"\nmax_turns = 0\n";
    assert!(matches!(
        factory.load_role_str(zero, "zero.toml"),
        Err(FactoryError::InvalidProfile { .. })
    ));
}

#[test]
fn provider_without_1h_ttl_reports_false_and_marks_no_breakpoints() {
    let profile = common::dev_profile();
    let caps = profile.capabilities();
    assert!(!caps.cache_ttl_1h);
    for layer in [PromptLayer::L0, PromptLayer::L1, PromptLayer::L2] {
        assert_eq!(caps.cache_breakpoints().breakpoint(layer), None);
    }
}

#[test]
fn role_example_documents_a_loadable_format() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles/demo.toml.example");
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&path)
        .unwrap();
    assert_eq!(role.name, "demo");
    assert_eq!(role.run_timeout, Some(std::time::Duration::from_secs(900)));
    assert!(role.verify_command.is_some());
    assert_eq!(role.profiles.len(), 1);
}

#[test]
fn role_drafts_from_agency_agents_are_loadable() {
    let roles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles");
    // `planner` es el rol de E8-S4 (ADR-0054), no viene de agency-agents.
    for name in ["dev", "sre", "reviewer", "security", "planner"] {
        let role = factory_for(internal_tenant(), "subscription")
            .load_role_file(&roles.join(format!("{name}.toml.example")))
            .unwrap();
        assert_eq!(role.name, name);
        assert_eq!(role.verify_command, None, "{name}: lo decide el humano");
        assert_eq!(role.profiles.len(), 1);
    }
}

#[test]
fn real_dev_role_is_loadable_with_decided_settings() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles/dev.toml");
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&path)
        .unwrap();
    assert_eq!(role.name, "dev");
    assert_eq!(role.run_timeout, Some(std::time::Duration::from_secs(1800)));
    assert_eq!(role.verify_command.as_deref(), Some("make test"));
    assert!(role.credentials.is_empty());
    assert!(!role.agent.allow_needs_human);
    assert_eq!(role.profiles.len(), 1);
    let profile = role.profiles[0].spec();
    assert_eq!(profile.name, "dev-subscription");
    assert_eq!(profile.harness, HarnessKind::ClaudeCodeCli);
    assert_eq!(profile.provider, ProviderKind::Subscription);
    assert_eq!(profile.model, "claude-sonnet-5-5");
    assert_eq!(profile.max_turns, 30);
    assert_eq!(
        profile.tools,
        vec!["Bash", "Read", "Edit", "Write", "Grep", "Glob"]
    );
    assert!(profile.api_key_credential.is_none());
}

#[test]
fn real_auditor_role_is_loadable_with_decided_settings() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles/auditor.toml");
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&path)
        .unwrap();
    assert_eq!(role.name, "auditor");
    assert_eq!(role.run_timeout, Some(std::time::Duration::from_secs(3600)));
    assert_eq!(role.verify_command, None);
    assert!(role.credentials.is_empty());
    assert!(!role.agent.allow_needs_human);
    assert_eq!(role.profiles.len(), 1);
    let profile = role.profiles[0].spec();
    assert_eq!(profile.name, "auditor-subscription");
    assert_eq!(profile.harness, HarnessKind::ClaudeCodeCli);
    assert_eq!(profile.provider, ProviderKind::Subscription);
    assert_eq!(profile.model, "claude-sonnet-5-5");
    assert_eq!(profile.max_turns, 60);
    assert_eq!(profile.tools, vec!["Read", "Grep", "Glob", "Bash", "Write"]);
    assert!(profile.api_key_credential.is_none());
}

#[test]
fn role_without_worker_fields_keeps_defaults_and_zero_timeout_is_rejected() {
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    assert_eq!(role.run_timeout, None);
    assert_eq!(role.verify_command, None);
    let src = "name = \"dev\"\ntools = []\nrun_timeout_secs = 0\n[[profiles]]\nname = \"p\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m\"\nmax_turns = 1\n";
    let err = factory_for(internal_tenant(), "subscription")
        .load_role_str(src, "inline")
        .unwrap_err();
    assert!(matches!(err, FactoryError::Parse { .. }), "{err:?}");
}

#[test]
fn fallback_profile_must_be_another_declared_profile() {
    let role = |fallback: &str| {
        format!(
            "name = \"dev\"\ntools = []\nfallback_profile = \"{fallback}\"\n\
             [[profiles]]\nname = \"main\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m\"\nmax_turns = 1\n\
             [[profiles]]\nname = \"alt\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m2\"\nmax_turns = 1\n"
        )
    };
    let factory = factory_for(internal_tenant(), "subscription");
    let ok = factory.load_role_str(&role("alt"), "inline").unwrap();
    assert_eq!(ok.fallback_profile.as_deref(), Some("alt"));
    for bad in ["main", "missing"] {
        let err = factory.load_role_str(&role(bad), "inline").unwrap_err();
        assert!(matches!(err, FactoryError::Parse { .. }), "{bad}: {err:?}");
    }
}

#[test]
fn max_read_lines_defaults_to_400_and_zero_turns_the_guard_off() {
    let role = |extra: &str| {
        format!(
            "name = \"dev\"\ntools = []\n{extra}\
             [[profiles]]\nname = \"main\"\nharness = \"claude_code_cli\"\nprovider = \"subscription\"\nmodel = \"m\"\nmax_turns = 1\n"
        )
    };
    let factory = factory_for(internal_tenant(), "subscription");
    let load = |extra: &str| factory.load_role_str(&role(extra), "inline").unwrap();
    assert_eq!(load("").max_read_lines, ak_drivers::DEFAULT_MAX_READ_LINES);
    assert_eq!(load("max_read_lines = 120\n").max_read_lines, 120);
    assert_eq!(load("max_read_lines = 0\n").max_read_lines, 0);
}

/// E4-S7 (ADR-0059): el perfil API se arma con la CLI, exige su credencial del broker y es el
/// perfil del failover; la credencial no va en otros proveedores.
#[test]
fn api_profile_requires_its_broker_credential_and_is_the_failover_profile() {
    let factory = factory_for(internal_tenant(), "subscription");
    let role = |api: &str| {
        format!(
            "name = \"sre\"\ntools = [\"Read\"]\n\
             [[profiles]]\nname = \"sre-sub\"\nharness = \"claude_code_cli\"\n\
             provider = \"subscription\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 5\n\
             [[profiles]]\nname = \"sre-api\"\nharness = \"claude_code_cli\"\n\
             provider = \"anthropic_api\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 5\n{api}"
        )
    };
    let loaded = factory
        .load_role_str(
            &role("api_key_credential = \"anthropic-api\"\n"),
            "sre.toml",
        )
        .unwrap();
    let api = loaded.api_profile().expect("perfil API");
    assert_eq!(api.spec().name, "sre-api");
    assert_eq!(
        api.spec().api_key_credential.as_deref(),
        Some("anthropic-api")
    );
    assert!(api.health_check().is_ok(), "sin red ni clave al arrancar");
    assert_eq!(
        api.ledger_context(internal_tenant(), ak_domain::RunId::from_uuid(Uuid::nil()))
            .provider_cost_micros,
        None
    );

    let err = factory.load_role_str(&role(""), "sre.toml").unwrap_err();
    assert!(err.to_string().contains("api_key_credential"), "{err}");
    let err = factory
        .load_role_str(&role("api_key_credential = \"Mal Nombre\"\n"), "sre.toml")
        .unwrap_err();
    assert!(err.to_string().contains("inválida"), "{err}");
    let mut sub = spec("p", HarnessKind::ClaudeCodeCli, ProviderKind::Subscription);
    sub.api_key_credential = Some("anthropic-api".into());
    let err = factory.build(sub, "test").unwrap_err();
    assert!(
        matches!(err, FactoryError::InvalidProfile { .. }),
        "{err:?}"
    );

    let only_sub = factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    assert!(only_sub.api_profile().is_none());
}

/// QA E4-S7: la API factura por token y solo corre por failover; nunca es el perfil por defecto
/// ni el `fallback_profile`, y su credencial no se repite en `credentials`.
#[test]
fn api_profile_is_never_the_default_nor_the_fallback() {
    let factory = factory_for(internal_tenant(), "subscription");
    let sub = "[[profiles]]\nname = \"sre-sub\"\nharness = \"claude_code_cli\"\n\
               provider = \"subscription\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 5\n";
    let api = "[[profiles]]\nname = \"sre-api\"\nharness = \"claude_code_cli\"\n\
               provider = \"anthropic_api\"\nmodel = \"claude-sonnet-5-5\"\nmax_turns = 5\n\
               api_key_credential = \"anthropic-api\"\n";
    let head = "name = \"sre\"\ntools = [\"Read\"]\n";
    for text in [
        format!("{head}{api}{sub}"),
        format!("{head}fallback_profile = \"sre-api\"\n{sub}{api}"),
        format!("{head}credentials = [\"anthropic-api\"]\n{sub}{api}"),
    ] {
        assert!(factory.load_role_str(&text, "sre.toml").is_err(), "{text}");
    }
    assert!(
        factory
            .load_role_str(&format!("{head}{sub}{api}"), "sre.toml")
            .is_ok()
    );
}
