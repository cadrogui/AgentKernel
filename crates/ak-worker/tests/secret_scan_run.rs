#![forbid(unsafe_code)]
//! Punta a punta del escaneo de secretos previo a publicar en el worker (T-14, ADR-0074 §5.2,
//! H53): modo host con el `claude` FALSO, repos locales armados desde Rust y Postgres real.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_store::issues::{self, BlockReason};
use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
use ak_store::{PgPool, api_keys, events, verifications};
use ak_verifiers::FailReason;
use ak_worker::SecretScanSummary;
use common::{ROLE, app_pool, setup, worker};
use uuid::Uuid;

fn fake_token(prefix: &str, n: usize) -> String {
    format!("{prefix}{}", &"Q7X9".repeat(n / 4 + 1)[..n])
}

fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "user.name=ak-test",
            "-c",
            "user.email=ak-test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null());
    cmd
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, args).output().expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_origin_repo(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "repo inicial\n").unwrap();
    git_ok(dir, &["add", "README.md"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn registry_for(
    name: &str,
    origin: &Path,
    default_branch: &str,
    publish_credential: Option<&str>,
) -> RepoRegistry {
    let mut toml = format!(
        "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"{default_branch}\"\n",
        origin.display()
    );
    if let Some(cred) = publish_credential {
        toml.push_str(&format!("publish_credential = \"{cred}\"\n"));
    }
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, repo: &str) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea sobre repositorio".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some(repo.to_owned()),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let mut conn = pool.acquire().await.unwrap();
    issues::request(&mut conn, &request).await.unwrap().id
}

async fn assert_secret_absent_from_artifacts(
    app: &PgPool,
    traces_dir: &Path,
    issue_id: IssueId,
    report: &ak_worker::RunReport,
    secret: &str,
) {
    let mut conn = app.acquire().await.unwrap();
    let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
    for ev in &evs {
        let s = serde_json::to_string(&ev.event).unwrap();
        assert!(
            !s.contains(secret),
            "el secreto apareció en el evento {}: {s}",
            ev.event.kind.as_str()
        );
    }
    let ver = verifications::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .expect("veredicto");
    let vs = serde_json::to_string(&ver.verdict).unwrap();
    assert!(
        !vs.contains(secret),
        "el secreto apareció en el veredicto: {vs}"
    );
    let rs = format!("{report:?}");
    assert!(
        !rs.contains(secret),
        "el secreto apareció en RunReport: {rs}"
    );
    if let Some(key) = &report.trace_ref {
        let store = FsObjectStore::open(traces_dir.to_path_buf()).unwrap();
        let obj_key = ObjectKey::parse(key).unwrap();
        let bytes = store.get(&obj_key).unwrap().expect("traza presente");
        let trace = String::from_utf8_lossy(&bytes);
        assert!(
            !trace.contains(secret),
            "el secreto apareció en la traza {key}"
        );
    }
}

/// 1. Con `publish_credential` y un secreto en el diff (commit del agente) → bloquea con
///    `secret_detected`, registra veredicto y evento `repo.secret_detected`, no filtra el texto
///    del secreto en ningún artefacto y permite reapertura humana.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_secret_in_diff_blocks_without_leaking_and_reopens(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    let base_sha = init_origin_repo(&origin);

    let secret = fake_token("ghp_", 34);
    s.config.repos = registry_for("acme/api", &origin, "main", Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "src/secret.txt");
    s.config
        .agent_env
        .set("FAKE_TOUCH_TEXT", format!("token = {secret}\n"));
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .agent_env
        .set("FAKE_GIT_COMMIT_MSG", "cambio con secreto");
    s.config.allowed_env.extend(
        [
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let traces_dir = s.config.traces_dir.clone();
    let issue_id = new_issue_with_repo(&app, "secreto en diff", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    let saved_sha = report.saved_commit.clone().expect("saved_commit presente");
    assert_eq!(
        report.secret_scan,
        Some(SecretScanSummary::Detected {
            commit: saved_sha.clone(),
            base_commit: base_sha.clone(),
            classes: vec!["github_token".to_owned()],
            total_findings: 1,
        })
    );
    let verdict = report.verdict.as_ref().unwrap();
    assert_eq!(verdict.reasons(), vec![FailReason::SecretDetected]);
    let scan_check = verdict
        .checks
        .iter()
        .find(|c| c.name == "secret_scan")
        .expect("check secret_scan en veredicto");
    assert_eq!(scan_check.evidence["commit"], serde_json::json!(saved_sha));
    assert_eq!(
        scan_check.evidence["base_commit"],
        serde_json::json!(base_sha)
    );

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::SecretDetected));

    let evs = events::read_after(&mut conn, 0, 100).await.unwrap();
    let ev = evs
        .iter()
        .find(|e| e.event.kind.as_str() == "repo.secret_detected")
        .expect("evento repo.secret_detected");
    assert_eq!(
        ev.event.payload["classes"],
        serde_json::json!(["github_token"])
    );
    assert_eq!(ev.event.payload["total_findings"], serde_json::json!(1));
    assert_eq!(ev.event.payload["repo"], serde_json::json!("acme/api"));

    assert_secret_absent_from_artifacts(&app, &traces_dir, issue_id, report, &secret).await;

    // Reapertura humana con key `operate`.
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let prefix = "b1c2d3e4f5a60001".to_owned();
    let key_secret = "abcdef0123456789abcdef0123456789";
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(key_secret)
        .fetch_one(&pool)
        .await
        .unwrap();
    {
        let mut aconn = admin.acquire().await.unwrap();
        api_keys::create(
            &mut aconn,
            &api_keys::NewApiKey {
                tenant_id: TenantId::INTERNAL,
                prefix: prefix.clone(),
                secret_sha256: sha,
                owner: "ana".into(),
                label: "ops".into(),
                scopes: vec!["operate".into()],
            },
        )
        .await
        .unwrap();
    }
    let reopened = issues::reopen_with_key(
        &mut conn,
        issue_id,
        &prefix,
        key_secret,
        Some("limpiar rama"),
    )
    .await
    .unwrap();
    assert_eq!(reopened, IssueState::Queued);
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
    assert_eq!(stored.block_reason, None);
}

/// 2. Sin `publish_credential`, el escaneo NO corre y la corrida cierra en `Done` como hoy.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn repo_without_publish_credential_skips_secret_scan(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    init_origin_repo(&origin);

    let secret = fake_token("ghp_", 34);
    s.config.repos = registry_for("acme/api", &origin, "main", None);
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "notes.txt");
    s.config
        .agent_env
        .set("FAKE_TOUCH_TEXT", format!("token = {secret}\n"));
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .agent_env
        .set("FAKE_GIT_COMMIT_MSG", "cambio sin publicar");
    s.config.allowed_env.extend(
        [
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let issue_id = new_issue_with_repo(&app, "sin publish_credential", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    assert_eq!(tick.runs[0].issue_state, Some(IssueState::Done));
    assert_eq!(tick.runs[0].secret_scan, None);

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Done);
}

/// 3. Con `publish_credential` y rama limpia → escaneo en verde (`Clean`), publica y cierra en
///    `Done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_clean_branch_completes_done(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    let base_sha = init_origin_repo(&origin);

    // Copia temporal de policies/ concediendo `gh-publish` al rol `dev`.
    let policies_dir = tmp.path().join("policies");
    std::fs::create_dir_all(&policies_dir).unwrap();
    let repo_policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), policies_dir.join(entry.file_name())).unwrap();
        }
    }
    let cedar_path = policies_dir.join("credentials.cedar");
    let cedar = std::fs::read_to_string(&cedar_path).unwrap();
    std::fs::write(
        &cedar_path,
        cedar.replace(
            r#"["credential:github-dev"].contains(resource.tool)"#,
            r#"["credential:github-dev", "credential:gh-publish"].contains(resource.tool)"#,
        ),
    )
    .unwrap();
    {
        let admin = ak_store::connect_with(
            ak_store::admin_options_for(&pool.connect_options()).unwrap(),
            1,
        )
        .await
        .unwrap();
        let mut conn = admin.acquire().await.unwrap();
        ak_store::credentials::catalog_set(
            &mut conn,
            &ak_store::credentials::CatalogEntry {
                name: "gh-publish".to_owned(),
                kind: "github_installation_token".to_owned(),
                provider: "static".to_owned(),
                risk: 1,
                reason: "reversible".to_owned(),
                ttl_secs: 600,
                env_var: "GH_TOKEN".to_owned(),
                scope: serde_json::json!({ "repositories": ["acme/api"] }),
            },
            "ana",
        )
        .await
        .unwrap();
    }

    s.config.policies_dir = policies_dir;
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_test_clean_pub_token_99".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &origin, "main", Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "src/ok.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "cambio limpio\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .agent_env
        .set("FAKE_GIT_COMMIT_MSG", "cambio limpio");
    s.config.allowed_env.extend(
        [
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let issue_id = new_issue_with_repo(&app, "rama limpia", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Done));
    let saved_sha = report.saved_commit.clone().expect("saved_commit presente");
    assert_eq!(
        report.secret_scan,
        Some(SecretScanSummary::Clean {
            commit: saved_sha.clone(),
            base_commit: base_sha.clone(),
        })
    );
    let verdict = report.verdict.as_ref().expect("veredicto presente");
    let scan_check = verdict
        .checks
        .iter()
        .find(|c| c.name == "secret_scan")
        .expect("check secret_scan en veredicto limpio");
    assert!(scan_check.passed);
    assert_eq!(scan_check.evidence["commit"], serde_json::json!(saved_sha));
    assert_eq!(
        scan_check.evidence["base_commit"],
        serde_json::json!(base_sha)
    );

    let mut conn = app.acquire().await.unwrap();
    let stored_ver = verifications::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .expect("veredicto persistido");
    let checks = stored_ver.verdict["checks"].as_array().unwrap();
    let persisted = checks
        .iter()
        .find(|c| c["name"] == "secret_scan")
        .expect("check secret_scan persistido");
    assert_eq!(persisted["passed"], serde_json::json!(true));
    assert_eq!(
        persisted["evidence"]["commit"],
        serde_json::json!(saved_sha)
    );
    assert_eq!(
        persisted["evidence"]["base_commit"],
        serde_json::json!(base_sha)
    );
}

/// 4. Secreto de `secret_values` en archivo sin seguimiento (commit de foto) → bloquea con
///    `secret_detected` (`environment_value`) sin filtrar el secreto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_detects_snapshot_and_secret_values(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    init_origin_repo(&origin);

    let env_secret = "mi-secreto-de-entorno-88776655";
    s.config.repos = registry_for("acme/api", &origin, "main", Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("APP_DEPLOY_SECRET", env_secret);
    // Sin `FAKE_GIT_ACTION=commit`: el archivo queda sin seguimiento y entra por el commit de foto.
    s.config.agent_env.set("FAKE_TOUCH_PATH", "leak.txt");
    s.config
        .agent_env
        .set("FAKE_TOUCH_TEXT", format!("valor={env_secret}\n"));
    s.config
        .allowed_env
        .extend(["APP_DEPLOY_SECRET", "FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT"].map(str::to_owned));

    let traces_dir = s.config.traces_dir.clone();
    let issue_id = new_issue_with_repo(&app, "foto con secret_values", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert!(matches!(
        &report.secret_scan,
        Some(SecretScanSummary::Detected {
            classes,
            total_findings: 1,
            commit,
            base_commit,
        }) if classes == &vec!["environment_value".to_owned()]
            && commit.len() == 40
            && base_commit.len() == 40
    ));
    assert_secret_absent_from_artifacts(&app, &traces_dir, issue_id, report, env_secret).await;
}

/// 5. Archivo binario agregado en la rama con `publish_credential` → falla cerrado con
///    `SecretScanFailed` (`binary_file`), no cierra en `Done` y vuelve a `Queued`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn publish_credential_binary_file_fails_closed_recoverable(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("repos");
    init_origin_repo(&origin);

    let copy_dir = tmp.path().join("copy");
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::write(
        copy_dir.join("blob.bin"),
        [0x89u8, b'P', b'N', b'G', 0x00, 0x01, 0x02, 0x03],
    )
    .unwrap();

    s.config.repos = registry_for("acme/api", &origin, "main", Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config
        .agent_env
        .set("FAKE_COPY_DIR", copy_dir.display().to_string());
    s.config.allowed_env.push("FAKE_COPY_DIR".to_owned());

    let issue_id = new_issue_with_repo(&app, "binario no escaneable", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Queued));
    assert_eq!(
        report.secret_scan,
        Some(SecretScanSummary::Failed {
            reason: "binary_file".to_owned(),
        })
    );
    assert_eq!(
        report.verdict.as_ref().unwrap().reasons(),
        vec![FailReason::SecretScanFailed]
    );

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
}
