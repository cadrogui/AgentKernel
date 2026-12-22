#![forbid(unsafe_code)]
//! ADR-0078 (T-21d): entrega del token OAuth por FD 3 en el worker (modo host), validación al
//! arrancar, rechazo en memoria del rol y escaneo previo a publicar.

mod common;

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Duration;

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, IssueState, RawRef,
    RiskClass, Subject, TenantId,
};
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_store::{PgPool, events, issues};
use ak_telemetry::Metrics;
use ak_worker::{
    ConfigError, Worker, WorkerConfig, WorkerError,
    secret_scan::{FindingKind, ScanLimits, ScanOutcome, ScanRequest, scan_branch},
};
use common::{ROLE, app_pool, count, new_issue, setup, worker, write_role};
use uuid::Uuid;

const OAUTH_TOKEN: &str = "ak-test-host-worker-oauth-0123456789";

fn run_git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} falló: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// ADR-0078 §6/§8: `Worker::new` rechaza arrancar si `CLAUDE_CODE_OAUTH_TOKEN` no es redactable
/// o supera `4096` bytes, sin filtrar el valor ni su largo en el error.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn non_redactable_oauth_token_rejects_worker_startup(pool: PgPool) {
    let oversized = "z".repeat(ak_drivers::OAUTH_TOKEN_MAX_BYTES + 1);
    let cases: [(&str, &str); 5] = [
        ("corto (< 8 bytes)", "corto77"),
        ("con comilla doble", "ak-test-\"comilla-0123"),
        ("con barra invertida", "ak-test-\\barra-0123"),
        ("con salto de línea", "ak-test-\nsalto-0123"),
        ("supera 4096 bytes", &oversized),
    ];

    for (label, bad_token) in cases {
        let s = setup("success", None);
        let mut config = s.config.clone();
        config.agent_env.set(ak_drivers::OAUTH_TOKEN_ENV, bad_token);
        config
            .allowed_env
            .push(ak_drivers::OAUTH_TOKEN_ENV.to_owned());
        let err = match Worker::new(config, app_pool(&pool).await, Metrics::new().unwrap()).await {
            Ok(_) => panic!("{label}: el worker no debía arrancar"),
            Err(err) => err,
        };
        assert!(
            matches!(err, WorkerError::Config(ConfigError::InvalidOAuthToken)),
            "{label}: se esperaba ConfigError::InvalidOAuthToken, llegó {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains(bad_token),
            "{label}: el error filtró el valor del token: {msg}"
        );
        assert!(
            !msg.contains(&bad_token.len().to_string()),
            "{label}: el error filtró el largo del token: {msg}"
        );
    }
}

/// ADR-0078 (T-21d): configuración real del operador (`WorkerConfig::from_lookup` con
/// `AK_AGENT_ENV` incluyendo `CLAUDE_CODE_OAUTH_TOKEN`) en modo host:
/// 1. `fake-claude` recibe el token por FD 3 (socket) y el subproceso hijo (`env; printenv; set;
///    export -p`) y el verificador no ven el token ni las variables del descriptor/relay.
/// 2. La memoria del rol rechaza una nota que incluya el valor del token (`memory.rejected`).
/// 3. El escaneo previo a publicar (`secret_scan`) sigue reconociendo el valor del token como
///    secreto (`FindingKind::EnvironmentValue`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_host_with_ak_agent_env_oauth_token_scrubs_env_and_keeps_secret_scan(pool: PgPool) {
    let s = setup("oauth_tool_env", None);
    let path_val = std::env::var("PATH").unwrap_or_default();
    let roles_str = s.roles.path().to_string_lossy().into_owned();
    let ws_str = s.workspaces.path().to_string_lossy().into_owned();
    let traces_dir = tempfile::tempdir().unwrap();
    let traces_str = traces_dir.path().to_string_lossy().into_owned();
    let prices_str = s.config.prices_file.to_string_lossy().into_owned();
    let policies_str = s.config.policies_dir.to_string_lossy().into_owned();
    let claude_str = s.config.claude_bin.to_string_lossy().into_owned();
    let record_str = s.record.path().to_string_lossy().into_owned();

    // Rol de suscripción con memoria activada y un verificador que comprueba que tampoco él
    // recibe variables OAuth ni descriptor 3 abierto.
    let role_toml = format!(
        "name = \"{ROLE}\"\n\
         tools = [\"Bash\", \"Read\", \"Edit\"]\n\
         [[verifiers]]\n\
         name = \"no_oauth_in_verifier\"\n\
         kind = \"command\"\n\
         run = \"! env | grep -qE 'CLAUDE_CODE_OAUTH_TOKEN|AK_RELAY_OAUTH_TOKEN' && ! (true <&3) 2>/dev/null\"\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n\
         [context]\n\
         memory = true\n"
    );
    write_role(&s.roles, &role_toml);

    let mut env_map: BTreeMap<&str, String> = BTreeMap::new();
    env_map.insert("PATH", path_val);
    env_map.insert("AK_CLAUDE_BIN", claude_str);
    env_map.insert("AK_ROLES_DIR", roles_str);
    env_map.insert("AK_WORKSPACES_DIR", ws_str);
    env_map.insert("AK_TRACES_DIR", traces_str);
    env_map.insert("AK_PRICES_FILE", prices_str);
    env_map.insert("AK_PRICE_VERSION", "fixture-prices".into());
    env_map.insert("AK_POLICIES_DIR", policies_str);
    env_map.insert("AK_ENV", "dev".into());
    env_map.insert("AK_SANDBOX", "host".into());
    env_map.insert("AK_MAX_RUNS_PER_DAY", "50".into());
    env_map.insert(
        "AK_AGENT_ENV",
        "FAKE_CLAUDE_SCENARIO,FAKE_CLAUDE_RECORD,FAKE_CLAUDE_AUTH,FAKE_MEMORY_NOTES,CLAUDE_CODE_OAUTH_TOKEN".into(),
    );
    env_map.insert("FAKE_CLAUDE_SCENARIO", "oauth_tool_env".into());
    env_map.insert("FAKE_CLAUDE_RECORD", record_str);
    env_map.insert("FAKE_CLAUDE_AUTH", "oauth_token".into());
    env_map.insert("CLAUDE_CODE_OAUTH_TOKEN", OAUTH_TOKEN.into());

    let mut config = WorkerConfig::from_lookup(|k| env_map.get(k).cloned()).unwrap();
    config.routing_file = None;

    // 1. Corrida normal con `oauth_tool_env` + verificador.
    let id1 = new_issue(&pool, "Probar FD 3 en host", None, 3).await;
    let mut w = worker(&pool, config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    assert_eq!(reports[0].outcome, "completed", "{reports:?}");
    assert_eq!(
        reports[0].issue_state,
        Some(IssueState::Done),
        "el verificador debió pasar: {:?}",
        reports[0].verdict
    );

    assert_eq!(
        std::fs::read_to_string(s.record.path().join("oauth_fd"))
            .unwrap()
            .trim(),
        "received socket"
    );
    let env_keys = std::fs::read_to_string(s.record.path().join("env_keys")).unwrap();
    let tool_env = std::fs::read_to_string(s.record.path().join("tool_env")).unwrap();
    assert!(tool_env.contains("PATH="), "tool_env vacío");
    for forbidden in [
        OAUTH_TOKEN,
        "CLAUDE_CODE_OAUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
        "AK_RELAY_OAUTH_TOKEN",
    ] {
        assert!(!env_keys.contains(forbidden), "{forbidden} en env_keys");
        assert!(!tool_env.contains(forbidden), "{forbidden} en tool_env");
    }
    let _ = id1;

    // 2. Memoria del rol: una nota en `memory/outbox/` con el valor del token debe rechazarse
    // (`memory.rejected`), probando que `secret_values` sigue conociendo `CLAUDE_CODE_OAUTH_TOKEN`.
    let notes_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        notes_dir.path().join("leaked.md"),
        format!("---\nkind: decision\ntitle: nota filtrada\n---\nnota con valor {OAUTH_TOKEN}\n"),
    )
    .unwrap();
    let mut mem_config = config.clone();
    mem_config
        .agent_env
        .set("FAKE_CLAUDE_SCENARIO", "declared")
        .set(
            "FAKE_MEMORY_NOTES",
            notes_dir.path().to_string_lossy().into_owned(),
        );
    let ev_id = EventId::from_uuid(Uuid::now_v7());
    let mut conn = pool.acquire().await.unwrap();
    events::append(
        &mut conn,
        &CanonicalEvent {
            id: ev_id,
            source: EventSource::Internal,
            kind: EventKind::new("issue.requested"),
            occurred_at: chrono::Utc::now(),
            tenant_id: TenantId::INTERNAL,
            subject: Subject {
                repo: Some("org/oauth-mem".into()),
                ..Subject::default()
            },
            payload: serde_json::json!({}),
            dedupe_key: DedupeKey::new(format!("oauth-mem-{ev_id}")),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            raw_ref: RawRef::new("test"),
        },
    )
    .await
    .unwrap();
    issues::create(
        &mut conn,
        &issues::NewIssue {
            tenant_id: TenantId::INTERNAL,
            title: "Memoria con token OAuth".into(),
            body: "Probar rechazo de memoria".into(),
            risk_class: RiskClass::R1,
            role: ROLE.into(),
            priority: 0,
            created_from_event: Some(ev_id),
            fingerprint: None,
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
            max_attempts: 3,
            max_pending_reentries: 3,
            objective_id: None,
        },
    )
    .await
    .unwrap();
    drop(conn);

    let mut w_mem = worker(&pool, mem_config).await;
    let mem_reports = w_mem.run_until_idle().await.unwrap();
    assert_eq!(mem_reports.len(), 1, "{mem_reports:?}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'memory.rejected'"
        )
        .await,
        1,
        "la nota con el token OAuth debía rechazarse en memoria"
    );

    // 3. Escaneo previo a publicar (`secret_scan`): `config.agent_env` sigue conservando
    // `CLAUDE_CODE_OAUTH_TOKEN` (y su nombre termina en `_TOKEN`, reconocido por `is_secret_name`
    // como probó el rechazo de memoria arriba), así que un commit con el valor del token se
    // rechaza como `FindingKind::EnvironmentValue`.
    assert_eq!(
        config.agent_env.get(ak_drivers::OAUTH_TOKEN_ENV),
        Some(OAUTH_TOKEN),
        "CLAUDE_CODE_OAUTH_TOKEN debe seguir en config.agent_env"
    );
    let secret_values =
        ak_drivers::SandboxEnv::new().with(ak_drivers::OAUTH_TOKEN_ENV, OAUTH_TOKEN);

    let repos_dir = tempfile::tempdir().unwrap();
    let issue_id = ak_domain::IssueId::from_uuid(Uuid::now_v7());
    let branch = ak_worker::repo::issue_branch_name(issue_id);
    let work = tempfile::tempdir().unwrap();
    run_git(work.path(), &["init", "-q", "-b", "main"]);
    run_git(work.path(), &["config", "user.name", "Test"]);
    run_git(
        work.path(),
        &["config", "user.email", "test@example.invalid"],
    );
    std::fs::write(work.path().join("README.md"), "base\n").unwrap();
    run_git(work.path(), &["add", "README.md"]);
    run_git(
        work.path(),
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "base"],
    );
    run_git(work.path(), &["checkout", "-q", "-b", &branch]);
    std::fs::write(
        work.path().join("leak.txt"),
        format!("valor accidental: {OAUTH_TOKEN}\n"),
    )
    .unwrap();
    run_git(work.path(), &["add", "leak.txt"]);
    run_git(
        work.path(),
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "leak"],
    );

    let mirror = repos_dir.path().join("org").join("oauth-scan.git");
    std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
    run_git(
        work.path(),
        &[
            "clone",
            "--bare",
            "-q",
            work.path().to_str().unwrap(),
            mirror.to_str().unwrap(),
        ],
    );
    let entry = RepoEntry {
        name: "org/oauth-scan".into(),
        origin: RepoOrigin::Local(mirror.clone()),
        default_branch: "main".into(),
        publish_credential: None,
    };
    let outcome = scan_branch(&ScanRequest {
        repos_dir: repos_dir.path(),
        entry: &entry,
        issue_id,
        expected_commit: None,
        secrets: &secret_values,
        timeout: Duration::from_secs(30),
        limits: ScanLimits::default(),
        cancel: None,
    })
    .unwrap();
    match outcome {
        ScanOutcome::Found(report) => {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.class == FindingKind::EnvironmentValue),
                "esperaba FindingKind::EnvironmentValue, llegó {report:?}"
            );
        }
        other => panic!("secret_scan debía rechazar el valor del token: {other:?}"),
    }
}
