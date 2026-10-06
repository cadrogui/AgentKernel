//! E4-S2 y E4-S5 con el `claude` falso: flags, aislamiento del entorno, uso por turno,
//! errores y suscripción. Ningún test invoca un modelo real.

mod common;

use ak_domain::{RunId, RunState, TenantId};
use ak_drivers::{
    ClaudeCodeCli, ExecutionPort, FailureKind, HealthError, PauseReason, RoleDirective, RunOutcome,
    SandboxEnv, ledger_drafts,
};
use common::{API_KEY, SECRET, base_env, dev_profile, factory_for, fixtures, internal_tenant};
use uuid::Uuid;

const PREFIX_TARGET: u64 = 15_000;

#[test]
fn success_turn_sum_matches_result_totals() {
    let s = common::scenario("success");
    let result = dev_profile().run(&s.request);

    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(result.terminal_state(), (RunState::Finished, "completed"));
    assert_eq!(
        result.session_id.as_deref(),
        Some("3f2b6c1e-8a4d-4b7e-9c21-5d0e7a9f1b42")
    );
    assert_eq!(result.num_turns, Some(3));
    // Tres mensajes aunque el primero llegó en dos eventos (un bloque por evento).
    assert_eq!(result.usage.turns.len(), 3);
    assert_eq!(result.usage.matches_reported(), Some(true));

    let total = result.usage.turn_total();
    assert_eq!(
        (
            total.input,
            total.cache_write(),
            total.cache_read,
            total.output
        ),
        (58, 9_300, 18_300, 285)
    );
    assert!(result.directive.is_none());
}

#[test]
fn first_turn_prefix_is_under_role_target() {
    let s = common::scenario("success");
    let result = dev_profile().run(&s.request);
    let first = result.usage.first_turn().unwrap();
    assert!(first.counts.uncached_prefix() <= PREFIX_TARGET);
}

#[test]
fn every_turn_and_auxiliary_call_becomes_a_ledger_draft() {
    let s = common::scenario("success");
    let profile = dev_profile();
    let result = profile.run(&s.request);
    let ctx = profile.ledger_context(internal_tenant(), s.request.run_id);
    let drafts = ledger_drafts(&ctx, &result.usage);

    let models: Vec<&str> = drafts.iter().map(|d| d.model.as_str()).collect();
    assert_eq!(models, ["claude-haiku-4-5-20251001", "claude-sonnet-5-5"]);
    let sonnet = &drafts[1];
    assert_eq!(sonnet.usage.input_tokens, 58);
    assert_eq!(sonnet.usage.output_tokens, 285);
    assert_eq!(sonnet.usage.cache_write_tokens, 9_300);
    // Suscripción: tarifa plana, costo 0; los tokens ponderados se calculan igual.
    assert!(
        drafts
            .iter()
            .all(|d| d.usage.provider_cost_micros == Some(0))
    );
    assert!(drafts.iter().all(|d| d.provider == "subscription"));
}

#[test]
fn args_use_verified_flags_and_task_goes_by_stdin() {
    let s = common::scenario("success");
    dev_profile().run(&s.request);
    let argv = common::read(&s.record, "argv");
    let args: Vec<&str> = argv.lines().collect();

    for flag in [
        "-p",
        "--verbose",
        "--setting-sources=",
        "--strict-mcp-config",
    ] {
        assert!(args.contains(&flag), "falta {flag}: {args:?}");
    }
    let pair = |flag: &str| {
        let i = args.iter().position(|a| *a == flag).unwrap();
        args[i + 1]
    };
    assert_eq!(pair("--output-format"), "stream-json");
    assert_eq!(pair("--permission-mode"), "dontAsk");
    assert_eq!(pair("--model"), "claude-sonnet-5-5");
    assert_eq!(pair("--max-turns"), "30");
    assert_eq!(pair("--tools"), "Bash,Read,Edit,Write,Grep,Glob");
    assert_eq!(pair("--allowedTools"), "Bash,Read,Edit,Write,Grep,Glob");
    assert_eq!(pair("--system-prompt-file"), "/ak/prompt/l0_l1.txt");
    assert_eq!(pair("--append-system-prompt-file"), "/ak/prompt/l2.txt");
    assert_eq!(pair("--settings"), "/ak/settings.json");
    assert_eq!(pair("--mcp-config"), "/ak/mcp.json");
    assert!(!args.contains(&"--resume"));

    assert_eq!(common::read(&s.record, "stdin"), s.request.task);
    assert!(!argv.contains(&s.request.task));
    let cwd = common::read(&s.record, "cwd");
    let expected = s.workdir.path().canonicalize().unwrap();
    assert_eq!(
        std::path::Path::new(cwd.trim()).canonicalize().unwrap(),
        expected
    );
}

#[test]
fn resume_passes_session_id() {
    let mut s = common::scenario("success");
    s.request.resume_session = Some("3f2b6c1e-8a4d-4b7e-9c21-5d0e7a9f1b42".into());
    dev_profile().run(&s.request);
    let argv = common::read(&s.record, "argv");
    let args: Vec<&str> = argv.lines().collect();
    let i = args.iter().position(|a| *a == "--resume").unwrap();
    assert_eq!(args[i + 1], "3f2b6c1e-8a4d-4b7e-9c21-5d0e7a9f1b42");
}

#[test]
fn credentials_never_in_args_and_env_is_isolated() {
    let s = common::scenario("success");
    dev_profile().run(&s.request);
    let argv = common::read(&s.record, "argv");
    assert!(!argv.contains(SECRET));
    assert!(!argv.contains(API_KEY));

    let keys = common::read(&s.record, "env_keys");
    let keys: Vec<&str> = keys.lines().collect();
    // Llega lo que el pedido declara...
    assert!(keys.contains(&"AK_TEST_SECRET"));
    // ...menos lo que el proveedor suscripción quita...
    assert!(!keys.contains(&"ANTHROPIC_API_KEY"));
    // ...y nada heredado del proceso del worker (cargo exporta CARGO_* a los tests).
    assert!(!keys.iter().any(|k| k.starts_with("CARGO")), "{keys:?}");

    // El pedido se puede loguear con Debug sin filtrar valores.
    let debug = format!("{:?}", s.request);
    assert!(!debug.contains(SECRET));
    assert!(!debug.contains(API_KEY));
}

#[test]
fn max_turns_finishes_with_reason() {
    let s = common::scenario("max_turns");
    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::MaxTurns);
    assert_eq!(result.terminal_state(), (RunState::Finished, "max_turns"));
    assert_eq!(result.usage.matches_reported(), Some(true));
    assert_eq!(result.num_turns, Some(2));
}

#[test]
fn usage_limit_pauses_role_with_notification() {
    let s = common::scenario("usage_limit");
    let result = dev_profile().run(&s.request);
    let RunOutcome::Failed(FailureKind::UsageLimit {
        resets_at,
        limit_type,
        ..
    }) = &result.outcome
    else {
        panic!("{:?}", result.outcome);
    };
    assert_eq!(*resets_at, Some(1_791_306_000));
    assert_eq!(limit_type.as_deref(), Some("five_hour"));
    assert_eq!(result.terminal_state(), (RunState::Failed, "usage_limit"));

    let Some(RoleDirective::Pause {
        role,
        reason,
        notification,
        ..
    }) = &result.directive
    else {
        panic!("sin directiva: {:?}", result.directive);
    };
    assert_eq!(role, "dev");
    assert_eq!(*reason, PauseReason::SubscriptionQuota);
    assert_eq!(reason.as_str(), "subscription_quota");
    assert!(notification.text.contains("dev"));

    // El turno que sí corrió queda medido; el mensaje sintético no.
    assert_eq!(result.usage.turns.len(), 1);
    assert_eq!(result.usage.matches_reported(), Some(true));
}

#[test]
fn corrupt_output_fails_but_keeps_measured_usage() {
    let s = common::scenario("corrupt");
    let result = dev_profile().run(&s.request);
    let RunOutcome::Failed(FailureKind::CorruptOutput { line, .. }) = &result.outcome else {
        panic!("{:?}", result.outcome);
    };
    assert_eq!(*line, 3);
    assert_eq!(
        result.terminal_state(),
        (RunState::Failed, "corrupt_output")
    );
    assert_eq!(result.usage.turns.len(), 1);
    assert_eq!(result.usage.matches_reported(), None);
    let profile = dev_profile();
    let drafts = ledger_drafts(
        &profile.ledger_context(internal_tenant(), s.request.run_id),
        &result.usage,
    );
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].usage.output_tokens, 33);
}

#[test]
fn not_logged_in_run_is_classified() {
    let s = common::scenario("not_logged_in");
    let result = dev_profile().run(&s.request);
    assert!(
        matches!(&result.outcome, RunOutcome::Failed(FailureKind::NotLoggedIn { message }) if message.contains("Not logged in")),
        "{:?}",
        result.outcome
    );
    assert!(result.directive.is_none());
    // Sin uso medido, igual hay un asiento (en cero) para la corrida.
    let profile = dev_profile();
    let drafts = ledger_drafts(
        &profile.ledger_context(internal_tenant(), s.request.run_id),
        &result.usage,
    );
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].model, "claude-sonnet-5-5");
}

#[test]
fn missing_binary_is_a_failed_run_not_a_panic() {
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: fixtures().join("no-existe"),
        probe_env: base_env(),
    });
    let role = factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    let s = common::scenario("success");
    let result = role.profiles[0].run(&s.request);
    assert!(matches!(
        result.outcome,
        RunOutcome::Failed(FailureKind::Spawn { .. })
    ));
    let ctx = role.profiles[0].ledger_context(
        TenantId::from_uuid(Uuid::from_u128(1)),
        RunId::from_uuid(Uuid::from_u128(2)),
    );
    assert_eq!(ledger_drafts(&ctx, &result.usage).len(), 1);
}

#[test]
fn health_check_passes_with_subscription_login() {
    let role = factory_for(internal_tenant(), "subscription")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    role.health_check().unwrap();
}

#[test]
fn health_check_fails_without_login_with_clear_reason() {
    let role = factory_for(internal_tenant(), "none")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    let err = role.health_check().unwrap_err();
    assert!(
        matches!(&err, HealthError::NotLoggedIn { profile } if profile == "dev-subscription"),
        "{err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("dev-subscription") && msg.contains("login"),
        "{msg}"
    );
}

#[test]
fn health_check_rejects_api_key_login_for_subscription() {
    let role = factory_for(internal_tenant(), "api_key")
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    let err = role.health_check().unwrap_err();
    assert!(
        matches!(&err, HealthError::NotSubscription { auth_method, .. } if auth_method == "api_key"),
        "{err:?}"
    );
}

#[test]
fn version_matches_pinned() {
    let cli = ClaudeCodeCli::new(common::fake_claude());
    let env: SandboxEnv = base_env();
    assert_eq!(cli.version(&env).unwrap(), "2.1.285");
}
