//! E4-S2 y E4-S5 con el `claude` falso: flags, aislamiento del entorno, uso por turno,
//! errores y suscripción. Ningún test invoca un modelo real.

mod common;

use ak_domain::{RunId, RunState, TenantId};
use ak_drivers::{
    ClaudeCodeCli, ExecutionPort, FailureKind, GitIdentity, HealthError, PauseReason,
    RoleDirective, RunOutcome, SandboxEnv, ledger_drafts,
};
use common::{API_KEY, SECRET, base_env, dev_profile, factory_for, fixtures, internal_tenant};
use std::time::{Duration, Instant};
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

/// E10-S3: la corrida declara y permite el plan de herramientas del pedido, no la lista del rol,
/// y la CLI no difiere nada por su cuenta aunque el entorno del agente lo pida.
#[test]
fn args_declare_the_run_tool_plan_and_cli_tool_search_is_off() {
    let mut s = common::scenario("success");
    s.request.tools = vec!["Bash".into(), "Read".into()];
    s.request.env.set(ak_drivers::TOOL_SEARCH_ENV, "true");
    // Tampoco una credencial del broker con ese nombre (entran después del filtro).
    s.request
        .credentials
        .set(ak_drivers::TOOL_SEARCH_ENV, "auto:1");
    dev_profile().run(&s.request);
    let argv = common::read(&s.record, "argv");
    let args: Vec<&str> = argv.lines().collect();
    let pair = |flag: &str| {
        let i = args.iter().position(|a| *a == flag).unwrap();
        args[i + 1]
    };
    assert_eq!(pair("--tools"), "Bash,Read");
    assert_eq!(pair("--allowedTools"), "Bash,Read");
    assert_eq!(common::read(&s.record, "tool_search").trim(), "false");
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
    // ...menos lo que el proveedor suscripción quita (lista blanca + prefijos bloqueados)...
    for var in common::PROVIDER_SWITCHES {
        assert!(!keys.contains(&var), "{var} llegó a la CLI");
    }
    assert!(!keys.contains(&"DATABASE_URL"));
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

    // E4-S6: la observación del rechazo también queda, con su `utilization`.
    assert_eq!(result.usage.quota.len(), 1);
    let q = &result.usage.quota[0];
    assert_eq!(q.status, ak_domain::QuotaStatus::Rejected);
    assert_eq!(q.utilization.map(ak_domain::Utilization::get), Some(1.0));
    assert_eq!(q.resets_at.map(|t| t.timestamp()), Some(1_791_306_000));
}

/// E4-S6 (ADR-0033 §1): el parser conserva todas las `rate_limit_event` de la corrida, con
/// `utilization` y sin ella, y una corrida exitosa no se vuelve falla por traerlas.
#[test]
fn rate_limit_events_are_all_kept_with_and_without_utilization() {
    use ak_domain::{QuotaStatus, Utilization};
    let result = dev_profile().run(&common::scenario("quota_allowed").request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    let seen: Vec<_> = result
        .usage
        .quota
        .iter()
        .map(|q| {
            (
                q.limit_type.as_str(),
                q.status,
                q.utilization.map(Utilization::get),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("five_hour", QuotaStatus::Allowed, Some(0.10)),
            ("five_hour", QuotaStatus::Allowed, Some(0.12)),
        ]
    );
    assert!(result.usage.quota.iter().all(|q| q.resets_at.is_some()));

    let result = dev_profile().run(&common::scenario("quota_warning_no_util").request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(result.usage.quota.len(), 1);
    assert_eq!(result.usage.quota[0].status, QuotaStatus::AllowedWarning);
    assert_eq!(result.usage.quota[0].utilization, None);

    let result = dev_profile().run(&common::scenario("quota_warning").request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(
        result.usage.quota[0].utilization.map(Utilization::get),
        Some(0.85)
    );

    let result = dev_profile().run(&common::scenario("quota_weekly").request);
    let types: Vec<_> = result
        .usage
        .quota
        .iter()
        .map(|q| q.limit_type.as_str())
        .collect();
    assert_eq!(types, ["five_hour", "seven_day"]);

    let result = dev_profile().run(&common::scenario("usage_limit_no_reset").request);
    let RunOutcome::Failed(FailureKind::UsageLimit { resets_at, .. }) = &result.outcome else {
        panic!("{:?}", result.outcome);
    };
    assert_eq!(*resets_at, None);
    assert_eq!(result.usage.quota[0].resets_at, None);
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
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env(),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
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
fn health_check_accepts_the_setup_token_login() {
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env().with("FAKE_CLAUDE_AUTH", "oauth_token").with(
            ak_drivers::OAUTH_TOKEN_ENV,
            "ak-test-oauth-probe-0123456789",
        ),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let role = factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap();
    role.health_check().unwrap();
}

#[test]
fn spawn_notice_and_redacted_stream_that_replays_to_the_same_usage() {
    let mut s = common::scenario("success");
    let spool = tempfile::tempdir().unwrap();
    s.request.spool_dir = Some(spool.path().to_path_buf());
    let (tx, rx) = std::sync::mpsc::channel();
    s.request.on_spawn = Some(tx);
    let result = dev_profile().run(&s.request);
    // El grupo de procesos llega por el aviso (va a `runs`), no a un archivo del spool.
    let handle = rx.try_recv().unwrap();
    assert!(matches!(handle, ak_drivers::SandboxHandle::ProcessGroup(pgid) if pgid > 1));
    assert!(!spool.path().join("pgid").exists());
    let stream = common::read(&spool, "stream.jsonl");
    let replayed = ak_drivers::usage_from_stream(&stream, &SandboxEnv::new());
    assert_eq!(replayed, result.usage);

    let mut leaky = common::scenario("leaky_ids");
    let spool = tempfile::tempdir().unwrap();
    leaky.request.spool_dir = Some(spool.path().to_path_buf());
    dev_profile().run(&leaky.request);
    let stream = common::read(&spool, "stream.jsonl");
    assert!(!stream.is_empty());
    assert!(!stream.contains(SECRET), "{stream}");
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

fn pid_alive(pid_file: &str) -> bool {
    let pid: i32 = pid_file.trim().parse().unwrap();
    let pid = rustix::process::Pid::from_raw(pid).unwrap();
    // El nieto queda huérfano y lo recoge init; se le da un momento.
    for _ in 0..100 {
        if rustix::process::test_kill_process(pid).is_err() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

#[test]
fn hung_cli_times_out_kills_group_and_keeps_partial_usage() {
    let mut s = common::scenario("hang");
    s.request.timeout = Duration::from_secs(3);
    let started = Instant::now();
    let result = dev_profile().run(&s.request);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Timeout { .. })
        ),
        "{:?}",
        result.outcome
    );
    assert_eq!(result.terminal_state(), (RunState::Failed, "timeout"));
    assert_eq!(result.usage.turns.len(), 1);
    assert_eq!(result.usage.turn_total().output, 44);
    let profile = dev_profile();
    let drafts = ledger_drafts(
        &profile.ledger_context(internal_tenant(), s.request.run_id),
        &result.usage,
    );
    assert_eq!(drafts[0].usage.cache_write_tokens, 8_600);
    assert!(!pid_alive(&common::read(&s.record, "grandchild_pid")));
}

#[test]
fn background_grandchild_with_inherited_stdout_does_not_hold_the_run() {
    let mut s = common::scenario("background");
    s.request.timeout = Duration::from_secs(30);
    let started = Instant::now();
    let result = dev_profile().run(&s.request);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(result.usage.matches_reported(), Some(true));
    assert!(!pid_alive(&common::read(&s.record, "grandchild_pid")));
}

/// L-725: un nieto fuera del grupo (`setsid`) que retiene stdout no estira la corrida hasta el
/// timeout: tras la salida de la CLI la espera del pipe tiene tope y la corrida termina bien.
#[test]
fn a_grandchild_outside_the_group_holding_stdout_does_not_hold_the_run() {
    let mut s = common::scenario("escaped_background");
    s.request.timeout = Duration::from_secs(30);
    let started = Instant::now();
    let result = dev_profile().run(&s.request);
    let elapsed = started.elapsed();
    let pid = common::read(&s.record, "grandchild_pid");
    // Fuera del grupo: lo mata el test (el driver no puede).
    let _ = std::process::Command::new("/bin/kill")
        .args(["-9", pid.trim()])
        .status();
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(result.usage.matches_reported(), Some(true));
}

/// Ningún fragmento de 6 o más caracteres del secreto aparece en `shown`.
fn leaks_fragment(shown: &str) -> Option<String> {
    let chars: Vec<char> = SECRET.chars().collect();
    (0..=chars.len() - 6)
        .map(|i| chars[i..i + 6].iter().collect::<String>())
        .find(|frag| shown.contains(frag.as_str()))
}

#[test]
fn truncation_never_leaves_secret_fragments() {
    for scenario in ["leaky_corrupt", "leaky_stderr"] {
        let s = common::scenario(scenario);
        let result = dev_profile().run(&s.request);
        let shown = format!("{result:?}");
        assert_eq!(leaks_fragment(&shown), None, "{scenario}: {shown}");
    }
}

#[test]
fn session_id_and_model_are_redacted() {
    let s = common::scenario("leaky_ids");
    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    let shown = format!("{result:?}");
    assert_eq!(leaks_fragment(&shown), None, "{shown}");
    assert_eq!(result.session_id.as_deref(), Some("***"));
    assert_eq!(result.usage.turns[0].model, "m-***");
}

#[test]
fn cancel_flag_kills_the_group_and_keeps_partial_usage() {
    let mut s = common::scenario("hang");
    s.request.timeout = Duration::from_secs(30);
    let cancel = s.request.cancel.clone();
    // Se cancela desde un hito del flujo (L-962): el falso deja `grandchild_pid` después de
    // emitir su turno. Un temporizador fijo cancelaba antes del turno con la máquina cargada.
    let marker = s.record.path().join("grandchild_pid");
    let canceller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !marker.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(200));
        cancel.cancel();
    });
    let started = Instant::now();
    let result = dev_profile().run(&s.request);
    canceller.join().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::Cancelled { .. })
        ),
        "{:?}",
        result.outcome
    );
    assert_eq!(result.terminal_state(), (RunState::Failed, "cancelled"));
    assert_eq!(result.usage.turns.len(), 1);
    assert!(!pid_alive(&common::read(&s.record, "grandchild_pid")));
}

#[test]
fn usage_limit_before_timeout_keeps_quota_and_pause() {
    let mut s = common::scenario("limit_hang");
    s.request.timeout = Duration::from_secs(3);
    let result = dev_profile().run(&s.request);
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::UsageLimit {
                resets_at: Some(1_791_306_000),
                ..
            })
        ),
        "{:?}",
        result.outcome
    );
    assert!(matches!(
        result.directive,
        Some(RoleDirective::Pause {
            reason: PauseReason::SubscriptionQuota,
            ..
        })
    ));
    assert_eq!(result.usage.turns.len(), 1);
}

#[test]
fn process_text_is_redacted_before_it_reaches_the_result() {
    for scenario in ["leaky_errors", "leaky_corrupt"] {
        let s = common::scenario(scenario);
        let result = dev_profile().run(&s.request);
        assert!(
            matches!(
                result.outcome,
                RunOutcome::Failed(
                    FailureKind::Execution { .. } | FailureKind::CorruptOutput { .. }
                )
            ),
            "{scenario}: {:?}",
            result.outcome
        );
        let shown = format!("{result:?}");
        assert!(!shown.contains(SECRET), "{scenario}: {shown}");
        assert!(shown.contains("***"), "{scenario}: {shown}");
    }
}

fn git_in(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .args(args)
        .output()
        .unwrap()
}

fn init_test_repo(dir: &std::path::Path) -> String {
    assert!(git_in(dir, &["init", "-q"]).status.success());
    std::fs::write(dir.join("README.md"), "base\n").unwrap();
    assert!(git_in(dir, &["add", "README.md"]).status.success());
    assert!(
        git_in(
            dir,
            &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"]
        )
        .status
        .success()
    );
    String::from_utf8(git_in(dir, &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn fake_claude_git_action_refuses_non_clone_inside_parent_repo() {
    let parent = tempfile::tempdir().unwrap();
    let head_before = init_test_repo(parent.path());
    let nested = parent.path().join("nested");
    std::fs::create_dir(&nested).unwrap();

    let out = std::process::Command::new(common::fake_claude())
        .current_dir(&nested)
        .stdin(std::process::Stdio::null())
        .env("FAKE_GIT_ACTION", "unrelated_history")
        .env_remove("FAKE_TOUCH_PATH")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(".git"), "stderr: {stderr}");

    // También rechaza un enlace simbólico `.git` apuntando al repo padre.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(parent.path().join(".git"), nested.join(".git")).unwrap();
        let sym_out = std::process::Command::new(common::fake_claude())
            .current_dir(&nested)
            .stdin(std::process::Stdio::null())
            .env("FAKE_GIT_ACTION", "unrelated_history")
            .env_remove("FAKE_TOUCH_PATH")
            .output()
            .unwrap();
        assert_eq!(sym_out.status.code(), Some(2), "{sym_out:?}");
        std::fs::remove_file(nested.join(".git")).unwrap();
    }

    let head_after = String::from_utf8(git_in(parent.path(), &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(head_after, head_before);
    assert_eq!(
        std::fs::read_to_string(parent.path().join("README.md")).unwrap(),
        "base\n"
    );
    let status =
        String::from_utf8(git_in(parent.path(), &["status", "--porcelain"]).stdout).unwrap();
    assert!(status.is_empty(), "árbol de trabajo alterado: {status}");
    assert!(
        !git_in(
            parent.path(),
            &["rev-parse", "--verify", "refs/heads/ak-unrelated"]
        )
        .status
        .success(),
        "no debe crearse la rama ak-unrelated en el repo padre"
    );
}

#[test]
fn fake_claude_git_action_commit_requires_touch_path() {
    let repo = tempfile::tempdir().unwrap();
    let head_before = init_test_repo(repo.path());
    std::fs::write(repo.path().join("extra.txt"), "sin registrar\n").unwrap();

    let out = std::process::Command::new(common::fake_claude())
        .current_dir(repo.path())
        .stdin(std::process::Stdio::null())
        .env("FAKE_GIT_ACTION", "commit")
        .env_remove("FAKE_TOUCH_PATH")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("FAKE_TOUCH_PATH"), "stderr: {stderr}");

    let head_after = String::from_utf8(git_in(repo.path(), &["rev-parse", "HEAD"]).stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(head_after, head_before);
}

#[test]
fn git_identity_reaches_process_and_overrides_env_and_credentials() {
    let mut allowed = common::test_allowed_env();
    allowed.extend(
        [
            "FAKE_GIT_ACTION",
            "FAKE_GIT_IDENTITY",
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "GIT_AUTHOR_NAME",
            "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME",
            "GIT_COMMITTER_EMAIL",
        ]
        .map(str::to_owned),
    );
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env().with("FAKE_CLAUDE_AUTH", "subscription"),
        allowed_env: allowed,
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let profile = factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap()
        .profiles
        .into_iter()
        .next()
        .unwrap();

    let mut s = common::scenario("success");
    init_test_repo(s.workdir.path());
    s.request
        .env
        .set("FAKE_GIT_ACTION", "commit")
        .set("FAKE_GIT_IDENTITY", "inherit")
        .set("FAKE_TOUCH_PATH", "ident.txt")
        .set("FAKE_TOUCH_TEXT", "hola\n")
        .set("GIT_AUTHOR_NAME", "Env Override Name")
        .set("GIT_AUTHOR_EMAIL", "env-override@example.invalid");
    s.request
        .credentials
        .set("GIT_COMMITTER_NAME", "Cred Override Name")
        .set("GIT_COMMITTER_EMAIL", "cred-override@example.invalid");
    s.request.git_identity = GitIdentity::for_role("dev");

    let result = profile.run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");

    let keys = common::read(&s.record, "env_keys");
    let keys: Vec<&str> = keys.lines().collect();
    for var in [
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ] {
        assert!(keys.contains(&var), "falta {var} en {keys:?}");
    }

    let meta = String::from_utf8(
        git_in(
            s.workdir.path(),
            &["show", "-s", "--format=%an|%ae|%cn|%ce", "HEAD"],
        )
        .stdout,
    )
    .unwrap();
    assert_eq!(
        meta.trim(),
        "AgentKernel (dev)|dev@agents.agentkernel.local|AgentKernel (dev)|dev@agents.agentkernel.local"
    );
}

#[test]
fn without_git_identity_git_vars_are_absent() {
    let s = common::scenario("success");
    assert!(s.request.git_identity.is_none());
    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");

    let keys = common::read(&s.record, "env_keys");
    let keys: Vec<&str> = keys.lines().collect();
    for var in [
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
    ] {
        assert!(!keys.contains(&var), "{var} no debería estar en {keys:?}");
    }
}

#[test]
fn git_identity_is_not_redacted_in_trace_or_result() {
    let spool = tempfile::tempdir().unwrap();
    let mut s = common::scenario("declared");
    s.request.spool_dir = Some(spool.path().to_path_buf());
    s.request.git_identity = GitIdentity::for_role("dev");
    let text = "Commit de AgentKernel (dev) <dev@agents.agentkernel.local>";
    std::fs::write(s.record.path().join("result_text"), text).unwrap();

    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    assert_eq!(result.final_text.as_deref(), Some(text));
    let handoff = serde_json::to_string(result.handoff.as_ref().expect("handoff")).unwrap();
    assert!(
        handoff.contains("AgentKernel (dev)") && handoff.contains("dev@agents.agentkernel.local"),
        "handoff redactado: {handoff}"
    );
    let stream = std::fs::read_to_string(spool.path().join("stream.jsonl")).unwrap();
    assert!(
        stream.contains("AgentKernel (dev)") && stream.contains("dev@agents.agentkernel.local"),
        "traza redactada: {stream}"
    );
    assert!(!stream.contains("***"), "no debía redactar nada: {stream}");
}

// --- ADR-0078 (T-21d): entrega del token OAuth por descriptor FD 3 ---

fn subscription_profile_allowing(extra: &[&str]) -> ak_drivers::Profile {
    let mut allowed = common::test_allowed_env();
    allowed.extend(extra.iter().map(|s| (*s).to_owned()));
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env().with("FAKE_CLAUDE_AUTH", "subscription"),
        allowed_env: allowed,
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    factory
        .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
        .unwrap()
        .profiles
        .into_iter()
        .next()
        .unwrap()
}

/// Criterio de aceptación de T-21 (ADR-0078): el token de la suscripción llega por FD 3
/// (socket) y no aparece ni por valor ni por nombre en el subproceso hijo (`env`, `printenv`,
/// `set`, `export -p`).
#[test]
fn oauth_token_delivered_by_fd_is_absent_from_env_printenv_set_export() {
    const OAUTH_VAL: &str = "ak-test-oauth-fd3-token-0123456789";
    let profile = subscription_profile_allowing(&[
        ak_drivers::OAUTH_TOKEN_ENV,
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        ak_drivers::OAUTH_RELAY_ENV,
    ]);
    let spool = tempfile::tempdir().unwrap();
    let mut s = common::scenario("oauth_tool_env");
    s.request.spool_dir = Some(spool.path().to_path_buf());
    s.request.env.set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL);

    let result = profile.run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed, "{result:?}");
    assert_eq!(
        common::read(&s.record, "oauth_fd").trim(),
        "received socket"
    );

    let env_keys = common::read(&s.record, "env_keys");
    let tool_env = common::read(&s.record, "tool_env");
    let stream = common::read(&spool, "stream.jsonl");
    assert!(tool_env.contains("PATH="), "salida vacía: {tool_env}");

    for forbidden in [
        OAUTH_VAL,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(
            !env_keys.contains(forbidden),
            "{forbidden} apareció en env_keys: {env_keys}"
        );
        assert!(
            !tool_env.contains(forbidden),
            "{forbidden} apareció en env/printenv/set/export del hijo"
        );
        assert!(
            !stream.contains(forbidden),
            "{forbidden} apareció en stream.jsonl"
        );
    }
}

/// ADR-0078 §6: aunque el token viaje por FD 3 y no en `invocation.env`, el redactor se arma
/// antes de extraerlo y sigue tapando el valor en `stream.jsonl`, `stderr_tail` y `RunOutcome`.
#[test]
fn oauth_token_remains_redacted_in_trace_stderr_and_errors_when_delivered_by_fd() {
    const OAUTH_VAL: &str = "ak-test-oauth-redact-fd3-9876543210";
    let profile = subscription_profile_allowing(&[ak_drivers::OAUTH_TOKEN_ENV, "FAKE_LEAK_FAIL"]);

    // 1. Corrida exitosa con el falso filtrando el token en stdout y resultado.
    let spool = tempfile::tempdir().unwrap();
    let mut s = common::scenario("leaky_oauth_fd");
    s.request.spool_dir = Some(spool.path().to_path_buf());
    s.request.env.set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL);
    let ok_res = profile.run(&s.request);
    assert_eq!(ok_res.outcome, RunOutcome::Completed, "{ok_res:?}");
    assert_eq!(
        common::read(&s.record, "oauth_fd").trim(),
        "received socket"
    );
    let stream = common::read(&spool, "stream.jsonl");
    assert!(!stream.contains(OAUTH_VAL), "token en traza: {stream}");
    assert!(stream.contains("***"), "faltó redacción en traza: {stream}");
    let rendered = format!("{ok_res:?}");
    assert!(
        !rendered.contains(OAUTH_VAL),
        "token en resultado: {rendered}"
    );
    assert!(
        rendered.contains("***"),
        "faltó redacción en resultado: {rendered}"
    );

    // 2. Corrida fallida con error de resultado que incluye el token.
    let mut s_err = common::scenario("leaky_oauth_fd");
    s_err
        .request
        .env
        .set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL)
        .set("FAKE_LEAK_FAIL", "1");
    let err_res = profile.run(&s_err.request);
    let err_dbg = format!("{:?}", err_res.outcome);
    assert!(
        !err_dbg.contains(OAUTH_VAL),
        "token en RunOutcome: {err_dbg}"
    );
    assert!(
        err_dbg.contains("***"),
        "faltó redacción en RunOutcome: {err_dbg}"
    );

    // 3. Salida sin `result` donde `stderr_tail` trae el token.
    let mut s_stderr = common::scenario("leaky_oauth_fd");
    s_stderr
        .request
        .env
        .set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL)
        .set("FAKE_LEAK_FAIL", "missing");
    let stderr_res = profile.run(&s_stderr.request);
    let RunOutcome::Failed(FailureKind::MissingResult { stderr_tail, .. }) = &stderr_res.outcome
    else {
        panic!("se esperaba MissingResult, llegó {:?}", stderr_res.outcome);
    };
    assert!(
        !stderr_tail.contains(OAUTH_VAL),
        "token en stderr_tail: {stderr_tail}"
    );
    assert!(
        stderr_tail.contains("***"),
        "faltó redacción en stderr_tail: {stderr_tail}"
    );
}

/// Lanzador de prueba que simula un defecto que pierde `Invocation::oauth_token` antes de lanzar
/// el proceso, sin volver a inyectar `CLAUDE_CODE_OAUTH_TOKEN` en el entorno.
#[derive(Debug)]
struct DroppingOAuthLauncher;

impl ak_drivers::Launcher for DroppingOAuthLauncher {
    fn command(
        &self,
        invocation: &ak_drivers::Invocation<'_>,
    ) -> std::io::Result<std::process::Command> {
        let stripped = ak_drivers::Invocation {
            program: invocation.program,
            args: invocation.args.clone(),
            env: invocation.env,
            cwd: invocation.cwd,
            mounts: invocation.mounts,
            run_id: invocation.run_id,
            verifier: invocation.verifier,
            tool_job: invocation.tool_job,
            oauth_token: None,
            api_key: None,
            network: invocation.network,
        };
        ak_drivers::HostLauncher.command(&stripped)
    }

    fn handle(
        &self,
        invocation: &ak_drivers::Invocation<'_>,
        child: &std::process::Child,
    ) -> ak_drivers::SandboxHandle {
        ak_drivers::HostLauncher.handle(invocation, child)
    }

    fn kill(&self, handle: &ak_drivers::SandboxHandle) {
        ak_drivers::HostLauncher.kill(handle);
    }

    fn finish(&self, handle: &ak_drivers::SandboxHandle) -> ak_drivers::SandboxExit {
        ak_drivers::HostLauncher.finish(handle)
    }
}

/// ADR-0078 §8: falla cerrada sin caer jamás en `CLAUDE_CODE_OAUTH_TOKEN` por entorno.
#[test]
fn oauth_token_fd_failure_fails_closed_without_env_fallback() {
    let profile = subscription_profile_allowing(&[ak_drivers::OAUTH_TOKEN_ENV]);

    // 1. Token > 4096 bytes o con carácter de control: el trampolín sale con 126 sin ejecutar el
    // binario ni dejar la variable en el entorno.
    for (label, bad_token) in [
        (
            "4097 bytes",
            "x".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1),
        ),
        ("control ASCII", "ak-test-con\nsalto-0123456789".to_owned()),
    ] {
        let mut s = common::scenario("success");
        s.request.env.set(ak_drivers::OAUTH_TOKEN_ENV, bad_token);
        let result = profile.run(&s.request);
        assert!(
            matches!(
                result.outcome,
                RunOutcome::Failed(FailureKind::MissingResult {
                    exit_code: Some(126),
                    ..
                })
            ),
            "{label}: se esperaba MissingResult(126), llegó {:?}",
            result.outcome
        );
        assert!(
            !s.record.path().join("env_keys").exists(),
            "{label}: el binario no debía ejecutarse"
        );
    }

    // 2. Si el falso exige FD 3 (`FAKE_CLAUDE_AUTH=oauth_token`) y no llegó token, la corrida
    // falla como `NotLoggedIn` y `CLAUDE_CODE_OAUTH_TOKEN` nunca aparece en el entorno.
    let mut s = common::scenario("success");
    s.request.env.set("FAKE_CLAUDE_AUTH", "oauth_token");
    let result = profile.run(&s.request);
    assert!(
        matches!(
            result.outcome,
            RunOutcome::Failed(FailureKind::NotLoggedIn { .. })
        ),
        "se esperaba NotLoggedIn, llegó {:?}",
        result.outcome
    );
    let keys = common::read(&s.record, "env_keys");
    assert!(
        !keys.lines().any(|k| k == "CLAUDE_CODE_OAUTH_TOKEN"),
        "{keys}"
    );
    assert_eq!(common::read(&s.record, "oauth_fd").trim(), "absent none");

    // 3. Con el token presente en el pedido pero un lanzador defectuoso que pierde el descriptor
    // (`DroppingOAuthLauncher`), la corrida falla cerrada (`NotLoggedIn`), sin volver a
    // `CLAUDE_CODE_OAUTH_TOKEN` en el entorno.
    const DROPPED_VAL: &str = "ak-test-oauth-dropped-fd-0123456789";
    let mut allowed = common::test_allowed_env();
    allowed.push(ak_drivers::OAUTH_TOKEN_ENV.into());
    let dropping_profile = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(DroppingOAuthLauncher),
        probe_env: base_env(),
        allowed_env: allowed,
        own_loop: ak_drivers::OwnLoopConfig::default(),
    })
    .load_role_file(&fixtures().join("roles/dev_subscription.toml"))
    .unwrap()
    .profiles
    .into_iter()
    .next()
    .unwrap();

    let mut s_drop = common::scenario("success");
    s_drop
        .request
        .env
        .set("FAKE_CLAUDE_AUTH", "oauth_token")
        .set(ak_drivers::OAUTH_TOKEN_ENV, DROPPED_VAL);
    let drop_result = dropping_profile.run(&s_drop.request);
    assert!(
        matches!(
            drop_result.outcome,
            RunOutcome::Failed(FailureKind::NotLoggedIn { .. })
        ),
        "se esperaba NotLoggedIn con DroppingOAuthLauncher, llegó {:?}",
        drop_result.outcome
    );
    let drop_keys = common::read(&s_drop.record, "env_keys");
    assert!(
        !drop_keys.lines().any(|k| k == "CLAUDE_CODE_OAUTH_TOKEN"),
        "CLAUDE_CODE_OAUTH_TOKEN cayó al entorno: {drop_keys}"
    );
    assert_eq!(
        common::read(&s_drop.record, "oauth_fd").trim(),
        "absent none"
    );
}

/// ADR-0078 §6/§11: la sonda `health_check` (`claude auth status --json`) entrega el token por
/// FD 3 y falla cerrado si el descriptor no llega.
#[test]
fn auth_status_probe_delivers_oauth_token_by_fd() {
    const OAUTH_VAL: &str = "ak-test-auth-probe-fd3-0123456789";
    let role_path = fixtures().join("roles/dev_subscription.toml");

    // Camino feliz: con token en `probe_env`, la sonda entrega por FD 3 y autentica.
    let ok_factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env()
            .with("FAKE_CLAUDE_AUTH", "oauth_token")
            .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    ok_factory
        .load_role_file(&role_path)
        .unwrap()
        .health_check()
        .unwrap();

    // Control negativo (defecto simulado que pierde `oauth_token`): la sonda falla con NotLoggedIn.
    let broken_factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(DroppingOAuthLauncher),
        probe_env: base_env()
            .with("FAKE_CLAUDE_AUTH", "oauth_token")
            .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let err = broken_factory
        .load_role_file(&role_path)
        .unwrap()
        .health_check()
        .unwrap_err();
    assert!(
        matches!(err, HealthError::NotLoggedIn { .. }),
        "se esperaba NotLoggedIn, llegó {err:?}"
    );
}

/// ADR-0078 §6 (H3): si `claude auth status --json` sale con 0 pero devuelve JSON inválido o un
/// `authMethod` que contenga el token, `HealthError` lo redacta y nunca expone el valor.
#[test]
fn auth_status_probe_redacts_oauth_token_in_invalid_json_and_auth_method() {
    const OAUTH_VAL: &str = "ak-test-auth-probe-leak-0123456789";
    let role_path = fixtures().join("roles/dev_subscription.toml");

    // 1. JSON inválido con el token embebido (error de `serde_json` en `HealthError::Probe`).
    let corrupt_factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env()
            .with("FAKE_CLAUDE_AUTH", "oauth_corrupt_leak")
            .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let err = corrupt_factory
        .load_role_file(&role_path)
        .unwrap()
        .health_check()
        .unwrap_err();
    let HealthError::Probe { message, .. } = &err else {
        panic!("se esperaba HealthError::Probe, llegó {err:?}");
    };
    assert!(
        !message.contains(OAUTH_VAL),
        "HealthError::Probe filtró el token: {message}"
    );
    assert!(
        message.contains("***"),
        "HealthError::Probe debía contener el marcador de redacción: {message}"
    );

    // 2. `authMethod` inesperado con el token embebido (`HealthError::NotSubscription`).
    let method_factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env()
            .with("FAKE_CLAUDE_AUTH", "oauth_method_leak")
            .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL),
        allowed_env: common::test_allowed_env(),
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let err = method_factory
        .load_role_file(&role_path)
        .unwrap()
        .health_check()
        .unwrap_err();
    let HealthError::NotSubscription { auth_method, .. } = &err else {
        panic!("se esperaba HealthError::NotSubscription, llegó {err:?}");
    };
    assert!(
        !auth_method.contains(OAUTH_VAL),
        "HealthError::NotSubscription filtró el token: {auth_method}"
    );
    assert!(
        auth_method.contains("***"),
        "HealthError::NotSubscription debía contener el marcador de redacción: {auth_method}"
    );
}

/// ADR-0078 §7: con `CLAUDE_CODE_OAUTH_TOKEN` presente en el entorno, un perfil `claude_cli` con
/// `anthropic_api`, `own_loop` con `anthropic_api` y la sonda `--version` nunca reciben ni FD 3
/// ni las variables del token.
#[test]
fn non_subscription_profiles_and_version_probe_never_receive_oauth_fd_or_env() {
    const OAUTH_VAL: &str = "ak-test-oauth-non-sub-0123456789";

    // 1. Perfil `claude_cli` + `anthropic_api` (perfil secundario de failover, ADR-0059).
    let api_role_toml = r#"
name = "api-only"
tools = ["Bash"]
[[profiles]]
name = "sub-cli"
harness = "claude_code_cli"
provider = "subscription"
model = "claude-sonnet-5-5"
max_turns = 5
[[profiles]]
name = "api-cli"
harness = "claude_code_cli"
provider = "anthropic_api"
api_key_credential = "anthropic-api"
model = "claude-sonnet-5-5"
max_turns = 5
"#;
    let mut allowed = common::test_allowed_env();
    allowed.push(ak_drivers::OAUTH_TOKEN_ENV.into());
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env(),
        allowed_env: allowed,
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    let api_profile = factory
        .load_role_str(api_role_toml, "api-only.toml")
        .unwrap()
        .profiles
        .into_iter()
        .nth(1)
        .unwrap();
    let mut s = common::scenario("oauth_tool_env");
    s.request.env.set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL);
    let res = api_profile.run(&s.request);
    assert_eq!(res.outcome, RunOutcome::Completed, "{res:?}");
    assert_eq!(common::read(&s.record, "oauth_fd").trim(), "absent none");
    let tool_env = common::read(&s.record, "tool_env");
    for forbidden in [
        OAUTH_VAL,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(!tool_env.contains(forbidden), "api_cli filtró {forbidden}");
    }

    // 2. Perfil `own_loop` + `anthropic_api`: con las tres variables OAuth/descriptor/relay en la
    // lista permitida (`AK_AGENT_ENV`) y en el entorno del pedido, solo `is_blocked` las frena.
    // La herramienta vuelca su entorno crudo a disco (sin pasar por el redactor) y comprueba que
    // FD 3 esté cerrado; además el pedido a la API falsa no debe contener `***` (señal de que algo
    // se habría redactado por haber llegado a la herramienta).
    const FAKE_API_KEY: &str = "ak-test-api-key-0123456789";
    const RELAY_VAL: &str = "ak-test-relay-non-sub-0123456789";
    const OWN_DUMP_FILE: &str = "own_env_dump.txt";
    let bash_cmd = format!(
        "{{ env; printenv; set; export -p; if (true <&3) 2>/dev/null; then echo OWN_FD3_OPEN; else echo OWN_FD3_CLOSED; fi; }} > {OWN_DUMP_FILE} && env | grep -v '^PATH='"
    );
    let api =
        common::fake_anthropic::FakeAnthropic::start(FAKE_API_KEY, move |turn, _| match turn {
            0 => common::fake_anthropic::Reply::tool(
                "t1",
                "Bash",
                serde_json::json!({ "command": bash_cmd }),
            ),
            _ => common::fake_anthropic::Reply::text("Listo."),
        });
    let own_role_toml = r#"
name = "own-only"
tools = ["Bash"]
[[profiles]]
name = "own-api"
harness = "own_loop"
provider = "anthropic_api"
api_key_credential = "anthropic-api"
model = "claude-sonnet-5-5"
max_turns = 5
"#;
    let mut own_allowed = common::test_allowed_env();
    own_allowed.extend([
        ak_drivers::OAUTH_TOKEN_ENV.into(),
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR".into(),
        ak_drivers::OAUTH_RELAY_ENV.into(),
    ]);
    let own_factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher: std::sync::Arc::new(ak_drivers::HostLauncher),
        probe_env: base_env(),
        allowed_env: own_allowed,
        own_loop: ak_drivers::OwnLoopConfig {
            enabled: true,
            api_url: api.url.clone(),
            tool_timeout_secs: 20,
            ..ak_drivers::OwnLoopConfig::default()
        },
    });
    let own_profile = own_factory
        .load_role_str(own_role_toml, "own-only.toml")
        .unwrap()
        .profiles
        .into_iter()
        .next()
        .unwrap();
    let l0 = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(l0.path(), "Sistema de prueba").unwrap();
    let own_spool = tempfile::tempdir().unwrap();
    std::fs::create_dir(own_spool.path().join("pep")).unwrap();
    let mut s_own = common::scenario("success");
    let own_cwd = std::fs::canonicalize(s_own.workdir.path()).unwrap();
    s_own.request.cwd = own_cwd.clone();
    s_own.request.system_prompt_file = l0.path().to_path_buf();
    s_own.request.tools = vec!["Bash".into()];
    s_own.request.pep = Some(ak_policy::pep::PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: internal_tenant().to_string(),
        policies_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../policies")
            .display()
            .to_string(),
        cwd: own_cwd.display().to_string(),
        log_file: own_spool
            .path()
            .join("pep/decisions.jsonl")
            .display()
            .to_string(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    });
    s_own.request.env = base_env()
        .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL)
        .with("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3")
        .with(ak_drivers::OAUTH_RELAY_ENV, RELAY_VAL);
    s_own
        .request
        .credentials
        .set(ak_drivers::API_KEY_ENV, FAKE_API_KEY);
    let own_res = own_profile.run(&s_own.request);
    assert_eq!(own_res.outcome, RunOutcome::Completed, "{own_res:?}");

    let raw_dump = std::fs::read_to_string(own_cwd.join(OWN_DUMP_FILE))
        .expect("la herramienta Bash debía dejar own_env_dump.txt en el cwd");
    assert!(
        raw_dump.contains("PATH="),
        "volcado crudo vacío: {raw_dump}"
    );
    assert!(
        raw_dump.lines().any(|l| l == "OWN_FD3_CLOSED")
            && !raw_dump.lines().any(|l| l == "OWN_FD3_OPEN"),
        "FD 3 no debía estar abierto en la herramienta: {raw_dump}"
    );
    for forbidden in [
        OAUTH_VAL,
        RELAY_VAL,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(
            !raw_dump.contains(forbidden),
            "own_loop filtró {forbidden} en volcado crudo"
        );
    }

    let seen = api.seen();
    assert_eq!(seen.bodies.len(), 2, "{:?}", seen.bodies);
    let second_body = serde_json::to_string(&seen.bodies[1]).unwrap();
    assert!(
        !second_body.contains("***"),
        "own_loop redactó un secreto en tool_result (llegó a la herramienta): {second_body}"
    );
    for forbidden in [
        OAUTH_VAL,
        RELAY_VAL,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(
            !second_body.contains(forbidden),
            "own_loop filtró {forbidden} en tool_result"
        );
    }

    // 3. Sonda `--version`: tampoco recibe FD 3 ni variables OAuth/API aunque estén en `env`.
    let ver_record = tempfile::tempdir().unwrap();
    let ver_env = base_env()
        .with("FAKE_CLAUDE_RECORD", ver_record.path().to_str().unwrap())
        .with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL)
        .with("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3")
        .with(ak_drivers::OAUTH_RELAY_ENV, OAUTH_VAL)
        .with(ak_drivers::API_KEY_ENV, FAKE_API_KEY)
        .with("CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR", "3")
        .with(ak_drivers::API_KEY_RELAY_ENV, FAKE_API_KEY);
    let cli = ClaudeCodeCli::new(common::fake_claude());
    let version = cli.version(&ver_env).unwrap();
    assert_eq!(version, "2.1.285");
    let ver_keys = common::read(&ver_record, "version_env_keys");
    for forbidden in [
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
        "AK_RELAY_API_KEY",
    ] {
        assert!(
            !ver_keys.lines().any(|k| k == forbidden),
            "--version recibió {forbidden}: {ver_keys}"
        );
    }
    assert_eq!(
        common::read(&ver_record, "version_oauth_fd").trim(),
        "unset"
    );
    assert_eq!(
        common::read(&ver_record, "version_api_key_fd").trim(),
        "unset"
    );
}

// --- RH-31 (ADR-0078 §7): entrega de ANTHROPIC_API_KEY del failover por descriptor FD 3 ---

fn failover_api_profile_with(
    launcher: std::sync::Arc<dyn ak_drivers::Launcher>,
    extra: &[&str],
) -> ak_drivers::Profile {
    let api_role_toml = r#"
name = "sre-failover"
tools = ["Bash", "Read"]
[[profiles]]
name = "sre-subscription"
harness = "claude_code_cli"
provider = "subscription"
model = "claude-sonnet-5-5"
max_turns = 5
[[profiles]]
name = "sre-api"
harness = "claude_code_cli"
provider = "anthropic_api"
api_key_credential = "anthropic-api"
model = "claude-sonnet-5-5"
max_turns = 5
"#;
    let mut allowed = common::test_allowed_env();
    allowed.extend(extra.iter().map(|s| (*s).to_owned()));
    let factory = ak_drivers::ProfileFactory::new(ak_drivers::FactoryConfig {
        tenant: internal_tenant(),
        internal_tenant: internal_tenant(),
        claude_bin: common::fake_claude(),
        launcher,
        probe_env: base_env(),
        allowed_env: allowed,
        own_loop: ak_drivers::OwnLoopConfig::default(),
    });
    factory
        .load_role_str(api_role_toml, "sre-failover.toml")
        .unwrap()
        .profiles
        .into_iter()
        .nth(1)
        .unwrap()
}

/// Criterio de aceptación de RH-31 (ADR-0078 §7): en el perfil de failover a la API,
/// `ANTHROPIC_API_KEY` llega por FD 3 (socket) y no aparece ni por valor ni por nombre en el
/// subproceso hijo (`env`, `printenv`, `set`, `export -p`).
#[test]
fn api_key_delivered_by_fd_in_failover_profile_is_absent_from_env_printenv_set_export() {
    const FAILOVER_KEY: &str = "sk-ant-api03-rh31-failover-fd3-0123456789";
    const OAUTH_VAL: &str = "ak-test-oauth-never-in-failover-0123456789";
    let profile = failover_api_profile_with(
        std::sync::Arc::new(ak_drivers::HostLauncher),
        &[
            ak_drivers::API_KEY_ENV,
            "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
            ak_drivers::API_KEY_RELAY_ENV,
            ak_drivers::OAUTH_TOKEN_ENV,
        ],
    );

    for scenario in ["oauth_tool_env", "api_call"] {
        let spool = tempfile::tempdir().unwrap();
        let mut s = common::scenario(scenario);
        s.request.spool_dir = Some(spool.path().to_path_buf());
        s.request.env.set(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_VAL);
        s.request
            .credentials
            .set(ak_drivers::API_KEY_ENV, FAILOVER_KEY);

        let result = profile.run(&s.request);
        assert_eq!(
            result.outcome,
            RunOutcome::Completed,
            "{scenario}: {result:?}"
        );
        assert_eq!(
            common::read(&s.record, "api_key_fd").trim(),
            "received socket",
            "{scenario}"
        );
        assert_eq!(
            common::read(&s.record, "oauth_fd").trim(),
            "absent none",
            "{scenario}"
        );
        if scenario == "api_call" {
            assert_eq!(common::read(&s.record, "api_key").trim(), "set");
            assert_eq!(common::read(&s.record, "oauth").trim(), "unset");
        }

        let env_keys = common::read(&s.record, "env_keys");
        let tool_env = common::read(&s.record, "tool_env");
        let stream = common::read(&spool, "stream.jsonl");
        assert!(
            tool_env.contains("PATH="),
            "{scenario}: salida vacía: {tool_env}"
        );

        for forbidden in [
            FAILOVER_KEY,
            "ANTHROPIC_API_KEY",
            "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
            "AK_RELAY_API_KEY",
            OAUTH_VAL,
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
            "AK_RELAY_OAUTH_TOKEN",
        ] {
            assert!(
                !env_keys.contains(forbidden),
                "{scenario}: {forbidden} apareció en env_keys: {env_keys}"
            );
            assert!(
                !tool_env.contains(forbidden),
                "{scenario}: {forbidden} apareció en env/printenv/set/export del hijo"
            );
            assert!(
                !stream.contains(forbidden),
                "{scenario}: {forbidden} apareció en stream.jsonl"
            );
        }
    }
}

/// RH-31: aunque la clave de la API viaje por FD 3, el redactor sigue tapando su valor en
/// `stream.jsonl`, `stderr_tail` y `RunOutcome`.
#[test]
fn api_key_remains_redacted_in_trace_stderr_and_errors_when_delivered_by_fd() {
    const FAILOVER_KEY: &str = "sk-ant-api03-rh31-redact-fd3-9876543210";
    let profile = failover_api_profile_with(
        std::sync::Arc::new(ak_drivers::HostLauncher),
        &["FAKE_LEAK_FAIL"],
    );

    let spool = tempfile::tempdir().unwrap();
    let mut s = common::scenario("leaky_oauth_fd");
    s.request.spool_dir = Some(spool.path().to_path_buf());
    s.request
        .credentials
        .set(ak_drivers::API_KEY_ENV, FAILOVER_KEY);
    let ok_res = profile.run(&s.request);
    assert_eq!(ok_res.outcome, RunOutcome::Completed, "{ok_res:?}");
    assert_eq!(
        common::read(&s.record, "api_key_fd").trim(),
        "received socket"
    );
    let stream = common::read(&spool, "stream.jsonl");
    assert!(!stream.contains(FAILOVER_KEY), "clave en traza: {stream}");
    assert!(stream.contains("***"), "faltó redacción en traza: {stream}");
    let rendered = format!("{ok_res:?}");
    assert!(
        !rendered.contains(FAILOVER_KEY),
        "clave en resultado: {rendered}"
    );
    assert!(rendered.contains("***"), "faltó redacción en resultado");

    let mut s_stderr = common::scenario("leaky_oauth_fd");
    s_stderr
        .request
        .credentials
        .set(ak_drivers::API_KEY_ENV, FAILOVER_KEY);
    s_stderr.request.env.set("FAKE_LEAK_FAIL", "missing");
    let stderr_res = profile.run(&s_stderr.request);
    let RunOutcome::Failed(FailureKind::MissingResult { stderr_tail, .. }) = &stderr_res.outcome
    else {
        panic!("se esperaba MissingResult, llegó {:?}", stderr_res.outcome);
    };
    assert!(
        !stderr_tail.contains(FAILOVER_KEY),
        "clave en stderr_tail: {stderr_tail}"
    );
    assert!(
        stderr_tail.contains("***"),
        "faltó redacción en stderr_tail: {stderr_tail}"
    );
}

/// RH-31: falla cerrada (código 126 ante clave inválida, `NotLoggedIn` si se pierde FD 3) sin
/// caer jamás en `ANTHROPIC_API_KEY` por entorno.
#[test]
fn api_key_fd_failure_fails_closed_without_env_fallback() {
    let profile = failover_api_profile_with(std::sync::Arc::new(ak_drivers::HostLauncher), &[]);

    for (label, bad_key) in [
        ("4097 bytes", "k".repeat(ak_drivers::API_KEY_MAX_BYTES + 1)),
        (
            "control ASCII",
            "sk-ant-api03-con\nsalto-0123456789".to_owned(),
        ),
    ] {
        let mut s = common::scenario("success");
        s.request.credentials.set(ak_drivers::API_KEY_ENV, bad_key);
        let result = profile.run(&s.request);
        assert!(
            matches!(
                result.outcome,
                RunOutcome::Failed(FailureKind::MissingResult {
                    exit_code: Some(126),
                    ..
                })
            ),
            "{label}: se esperaba MissingResult(126), llegó {:?}",
            result.outcome
        );
        assert!(
            !s.record.path().join("env_keys").exists(),
            "{label}: el binario no debía ejecutarse"
        );
    }

    let dropping_profile =
        failover_api_profile_with(std::sync::Arc::new(DroppingOAuthLauncher), &[]);
    let mut s_drop = common::scenario("success");
    s_drop.request.env.set("FAKE_CLAUDE_AUTH", "api_key_fd");
    s_drop
        .request
        .credentials
        .set(ak_drivers::API_KEY_ENV, "sk-ant-api03-dropped-0123456789");
    let drop_result = dropping_profile.run(&s_drop.request);
    assert!(
        matches!(
            drop_result.outcome,
            RunOutcome::Failed(FailureKind::NotLoggedIn { .. })
        ),
        "se esperaba NotLoggedIn con DroppingOAuthLauncher, llegó {:?}",
        drop_result.outcome
    );
    let drop_keys = common::read(&s_drop.record, "env_keys");
    assert!(
        !drop_keys.lines().any(|k| k == "ANTHROPIC_API_KEY"),
        "ANTHROPIC_API_KEY cayó al entorno: {drop_keys}"
    );
    assert_eq!(
        common::read(&s_drop.record, "api_key_fd").trim(),
        "absent none"
    );
}
