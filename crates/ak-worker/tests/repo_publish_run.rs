#![forbid(unsafe_code)]
//! Punta a punta de la publicación de la rama del issue desde `Worker::run_job` (T-16b,
//! ADR-0074 §5.3, ADR-0075 §5): modo host con el `claude` FALSO, remotos bare locales creados
//! desde Rust y Postgres real.
//!
//! Las carreras (parada de emergencia durante `push`, lease perdido durante `push`) se disparan
//! siempre desde un archivo hito que deja el `git` sustituto, nunca con un temporizador.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, HumanId, IssueId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_store::issues::{self, BlockReason, RequeueReason};
use ak_store::objects::{FsObjectStore, ObjectKey, ObjectStore};
use ak_store::{PgPool, credentials, events, platform_halts, runs, verifications};
use ak_verifiers::FailReason;
use ak_worker::repo::issue_branch_name;
use common::{ROLE, app_pool, setup, worker};
use tempfile::TempDir;
use uuid::Uuid;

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

fn init_bare_remote(dir: &Path) -> (PathBuf, String) {
    let bare = dir.join("remote.git");
    std::fs::create_dir_all(&bare).unwrap();
    git_ok(
        &bare,
        &["init", "--bare", "--quiet", "--initial-branch=main"],
    );
    let seed = dir.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "--quiet", "-b", "main"]);
    std::fs::write(seed.join("README.md"), "base\n").unwrap();
    git_ok(&seed, &["add", "README.md"]);
    git_ok(&seed, &["commit", "--quiet", "-m", "inicial"]);
    let base_sha = git_ok(&seed, &["rev-parse", "HEAD"]);
    git_ok(
        &seed,
        &["push", "--quiet", bare.to_str().unwrap(), "main:main"],
    );
    (bare, base_sha)
}

fn temp_policies_granting(cred: Option<&str>) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let repo_policies = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies");
    for entry in std::fs::read_dir(&repo_policies).unwrap() {
        let entry = entry.unwrap();
        if entry.path().is_file() {
            std::fs::copy(entry.path(), tmp.path().join(entry.file_name())).unwrap();
        }
    }
    if let Some(name) = cred {
        let cedar_path = tmp.path().join("credentials.cedar");
        let cedar = std::fs::read_to_string(&cedar_path).unwrap();
        let updated = cedar.replace(
            r#"["credential:github-dev"].contains(resource.tool)"#,
            &format!(r#"["credential:github-dev", "credential:{name}"].contains(resource.tool)"#),
        );
        assert_ne!(cedar, updated);
        std::fs::write(&cedar_path, updated).unwrap();
    }
    tmp
}

async fn register_publish_catalog(owner: &PgPool, name: &str, repo: &str) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&owner.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    credentials::catalog_set(
        &mut conn,
        &credentials::CatalogEntry {
            name: name.to_owned(),
            kind: "github_installation_token".to_owned(),
            provider: "static".to_owned(),
            risk: 1,
            reason: "reversible".to_owned(),
            ttl_secs: 600,
            env_var: "GH_TOKEN".to_owned(),
            scope: serde_json::json!({
                "repositories": [repo],
                "permissions": { "contents": "write" }
            }),
        },
        "ana",
    )
    .await
    .unwrap();
}

fn registry_for(repo: &str, remote: &Path, cred: Option<&str>) -> RepoRegistry {
    let mut toml = format!(
        "[repos.\"{repo}\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        remote.display()
    );
    if let Some(c) = cred {
        toml.push_str(&format!("publish_credential = \"{c}\"\n"));
    }
    RepoRegistry::parse(&toml).unwrap()
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, repo: &str) -> IssueId {
    let req = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea de publicación".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some(repo.to_owned()),
        channel: "akctl",
        requested_by: "test".into(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let mut conn = pool.acquire().await.unwrap();
    issues::request(&mut conn, &req).await.unwrap().id
}

fn write_executable(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

async fn assert_token_absent_everywhere(
    owner: &PgPool,
    workspaces_dir: &Path,
    traces_dir: &Path,
    repos_dir: &Path,
    report: &ak_worker::RunReport,
    token: &str,
) {
    // 1. Base entera: events, verifications, runs, credentials_issued.
    let dump: String = sqlx::query_scalar(
        "SELECT coalesce((SELECT string_agg(row_to_json(e)::text, '') FROM events e), '')
             || coalesce((SELECT string_agg(row_to_json(v)::text, '') FROM verifications v), '')
             || coalesce((SELECT string_agg(row_to_json(r)::text, '') FROM runs r), '')
             || coalesce((SELECT string_agg(row_to_json(c)::text, '') FROM credentials_issued c), '')",
    )
    .fetch_one(owner)
    .await
    .unwrap();
    assert!(
        !dump.contains(token),
        "el token apareció en la base de datos"
    );

    // 2. Traza.
    if let Some(key) = &report.trace_ref {
        let store = FsObjectStore::open(traces_dir.to_path_buf()).unwrap();
        let bytes = store.get(&ObjectKey::parse(key).unwrap()).unwrap().unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(token),
            "el token apareció en la traza"
        );
    }

    // 3. Spool, directorio de la corrida y espejo.
    for root in [workspaces_dir, repos_dir] {
        if !root.exists() {
            continue;
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                if meta.file_type().is_dir() {
                    stack.push(path);
                } else if meta.file_type().is_file() {
                    let bytes = std::fs::read(&path).unwrap();
                    assert!(
                        !String::from_utf8_lossy(&bytes).contains(token),
                        "el token apareció en {}",
                        path.display()
                    );
                }
            }
        }
    }
}

/// 1. Camino feliz: rol SIN `credentials` propias (demuestra que `build_broker` se arma igual por
///    `publish_credential` del repo), credencial emitida con `publish = true` y revocada con
///    `publish_done`, `runs.published_commit` con el SHA exacto, remoto actualizado, check
///    `publish` en el veredicto, issue `done`, y el token no se filtra en ningún lado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn happy_path_publishes_exact_commit_revokes_credential_and_never_leaks_token(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let token_val = "ghs_PUBLISH_HAPPY_SECRET_99887766";
    s.config.policies_dir = policies.path().to_path_buf();
    s.config
        .static_credentials
        .set("AK_CRED_GH_PUBLISH".to_owned(), token_val.to_owned());
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.agent_env.set("FAKE_TOUCH_PATH", "feature.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "cambio limpio\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .agent_env
        .set("FAKE_GIT_COMMIT_MSG", "feat: cambio limpio");
    s.config.allowed_env.extend(
        [
            "FAKE_TOUCH_PATH",
            "FAKE_TOUCH_TEXT",
            "FAKE_GIT_ACTION",
            "FAKE_GIT_COMMIT_MSG",
        ]
        .map(str::to_owned),
    );

    let workspaces_dir = s.config.workspaces_dir.clone();
    let traces_dir = s.config.traces_dir.clone();
    let issue_id = new_issue_with_repo(&app, "publicar feliz", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Done));
    let saved = report.saved_commit.as_deref().expect("saved_commit");
    let published = report
        .published_commit
        .as_deref()
        .expect("published_commit");
    assert_eq!(published, saved);

    // Remoto tiene `refs/heads/ak/issue-<id>` exactamente en ese SHA.
    let full_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), published);

    // `runs.published_commit` en la base.
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::published_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(published)
    );

    // Check `publish` en el veredicto.
    let verdict = report.verdict.as_ref().unwrap();
    let pub_check = verdict
        .checks
        .iter()
        .find(|c| c.name == "publish")
        .expect("check publish");
    assert!(pub_check.passed);
    assert_eq!(pub_check.evidence["repo"], "acme/api");
    assert_eq!(pub_check.evidence["commit"], published);
    assert_eq!(pub_check.evidence["branch"], issue_branch_name(issue_id));

    // Credencial emitida con `publish = true` y revocada explícitamente con `publish_done`.
    let creds: Vec<(bool, Option<String>)> =
        sqlx::query_as("SELECT publish, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(creds, vec![(true, Some("publish_done".to_owned()))]);

    assert_token_absent_everywhere(
        &pool,
        &workspaces_dir,
        &traces_dir,
        &repos_dir,
        report,
        token_val,
    )
    .await;
}

/// 2. Sin `publish_credential`: no pide credencial ni publica; cierra `done` como hoy.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_publish_credential_skips_broker_and_push(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");

    s.config.repos = registry_for("acme/api", &remote, None);
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "ok.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "sin publicar\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let issue_id = new_issue_with_repo(&app, "no publicar", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Done));
    assert_eq!(report.published_commit, None);
    assert!(
        report
            .verdict
            .as_ref()
            .unwrap()
            .checks
            .iter()
            .all(|c| c.name != "publish")
    );

    let full_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    assert!(
        !git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
            .status()
            .unwrap()
            .success()
    );
    let cred_count: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials_issued")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cred_count, 0);
}

/// 3. Hallazgo de secreto en el diff y árbol con `.home` en la raíz (H53): nunca se pide
///    credencial al broker ni se publica en el remoto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn secret_or_dot_home_never_requests_credential_or_publishes(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    // Caso A: secreto en el diff del agente.
    {
        let mut s = setup("success", None);
        let repos_dir = tmp.path().join("repos-secret");
        s.config.policies_dir = policies.path().to_path_buf();
        s.config.static_credentials.set(
            "AK_CRED_GH_PUBLISH".to_owned(),
            "ghs_NEVER_ISSUED_TOKEN_1122".to_owned(),
        );
        s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
        s.config.repos_dir = Some(repos_dir);
        let leaked = format!("ghp_{}", "A9B8".repeat(9));
        s.config.agent_env.set("FAKE_TOUCH_PATH", "leak.txt");
        s.config
            .agent_env
            .set("FAKE_TOUCH_TEXT", format!("token={leaked}\n"));
        s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
        s.config
            .allowed_env
            .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

        let issue_id = new_issue_with_repo(&app, "secreto en diff", "acme/api").await;
        let mut w = worker(&app, s.config).await;
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::Blocked));
        assert_eq!(tick.runs[0].published_commit, None);

        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(stored.block_reason, Some(BlockReason::SecretDetected));
        let full_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
        assert!(
            !git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
                .status()
                .unwrap()
                .success()
        );
    }

    // Caso B: árbol con `.home` en la raíz en la punta del espejo (H53).
    // `repo_save` ya excluye `.home` al armar fotos, así que inyectamos un commit con `.home` en
    // el espejo justo cuando el verificador deja su hito (antes de `pre_publish_secret_scan`)
    // para probar la defensa en profundidad de H53 sin publicar ni pedir credencial.
    {
        let mut s = setup("success", None);
        let repos_dir = tmp.path().join("repos-home");
        s.config.policies_dir = policies.path().to_path_buf();
        s.config.static_credentials.set(
            "AK_CRED_GH_PUBLISH".to_owned(),
            "ghs_NEVER_ISSUED_HOME_3344".to_owned(),
        );
        s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
        s.config.repos_dir = Some(repos_dir.clone());
        s.config.agent_env.set("FAKE_TOUCH_PATH", "ok.txt");
        s.config.agent_env.set("FAKE_TOUCH_TEXT", "cambio\n");
        s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
        s.config
            .allowed_env
            .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

        let ready = tmp.path().join("verify-ready");
        let proceed = tmp.path().join("verify-go");
        let verify_cmd = format!(
            ": > '{}' && while [ ! -f '{}' ]; do sleep 0.02; done",
            ready.display(),
            proceed.display()
        );
        let req = issues::IssueRequest {
            tenant_id: TenantId::INTERNAL,
            role: ROLE.into(),
            title: "h53 home en espejo".into(),
            body: "cuerpo".into(),
            verify_cmd: Some(verify_cmd),
            max_attempts: 3,
            max_pending_reentries: 3,
            priority: 0,
            objective_id: None,
            repo: Some("acme/api".into()),
            channel: "akctl",
            requested_by: "test".into(),
            event_id: EventId::from_uuid(Uuid::now_v7()),
            correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        };
        let issue_id = {
            let mut conn = app.acquire().await.unwrap();
            issues::request(&mut conn, &req).await.unwrap().id
        };

        let mut w = worker(&app, s.config).await;
        let mirror = repos_dir.join("acme/api.git");
        let scratch = tmp.path().join("inject-home");
        let branch = issue_branch_name(issue_id);
        let full_ref = format!("refs/heads/{branch}");
        let injector = tokio::spawn(async move {
            while !ready.exists() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            git_ok(
                mirror.parent().unwrap(),
                &[
                    "clone",
                    "--quiet",
                    mirror.to_str().unwrap(),
                    scratch.to_str().unwrap(),
                ],
            );
            git_ok(&scratch, &["checkout", "--quiet", &branch]);
            std::fs::create_dir_all(scratch.join(".home")).unwrap();
            std::fs::write(scratch.join(".home/session.txt"), "dato\n").unwrap();
            git_ok(&scratch, &["add", ".home/session.txt"]);
            git_ok(&scratch, &["commit", "--quiet", "-m", "commit con .home"]);
            git_ok(
                &scratch,
                &[
                    "push",
                    "--quiet",
                    mirror.to_str().unwrap(),
                    &format!("HEAD:{full_ref}"),
                ],
            );
            std::fs::write(&proceed, "ok").unwrap();
        });

        let tick = w.tick().await.unwrap();
        injector.await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::Blocked));
        assert_eq!(tick.runs[0].published_commit, None);
        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        // Con H6, inyectar `.home` en el espejo durante la verificación ya lo corta antes de
        // escanear (`branch_moved_since_save` → `PushFailed`), sin pedir credencial ni publicar;
        // y si el escaneo corre directamente sobre ese commit con `expected_commit = tip`, H53 lo
        // detecta como `ForbiddenHome` y nunca produce `CleanScan`.
        assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
        let full_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
        let dot_home_sha = git_ok(&repos_dir.join("acme/api.git"), &["rev-parse", &full_ref]);
        let scan_out = ak_worker::secret_scan::scan_branch(&ak_worker::secret_scan::ScanRequest {
            repos_dir: &repos_dir,
            entry: registry_for("acme/api", &remote, Some("gh-publish"))
                .get("acme/api")
                .unwrap(),
            issue_id,
            expected_commit: Some(&dot_home_sha),
            secrets: &ak_drivers::SandboxEnv::new(),
            timeout: Duration::from_secs(30),
            limits: ak_worker::secret_scan::ScanLimits::default(),
            cancel: None,
        })
        .unwrap();
        assert!(matches!(
            scan_out,
            ak_worker::secret_scan::ScanOutcome::Found(ref r)
                if r.classes.contains(&ak_worker::secret_scan::FindingKind::ForbiddenHome)
        ));
        assert!(
            !git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
                .status()
                .unwrap()
                .success()
        );
    }

    // Ni una sola credencial emitida ni denegada en ninguno de los dos casos.
    let cred_count: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials_issued")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cred_count, 0);
}

/// 4. Falla permanente (remoto divergente) → `blocked`/`push_failed`, evento `repo.push_failed`,
///    lease consumido, credencial revocada con `publish_done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn permanent_push_failure_blocks_issue_with_push_failed(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_PERM_FAIL_TOKEN_4455".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "local.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "local\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let issue_id = new_issue_with_repo(&app, "divergente", "acme/api").await;
    // Sembramos una rama divergente en el remoto para ese issue.
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");
    let diverged = tmp.path().join("diverged");
    git_ok(
        tmp.path(),
        &[
            "clone",
            "--quiet",
            remote.to_str().unwrap(),
            diverged.to_str().unwrap(),
        ],
    );
    git_ok(&diverged, &["checkout", "--quiet", "-b", &branch]);
    std::fs::write(diverged.join("other.txt"), "remoto\n").unwrap();
    git_ok(&diverged, &["add", "other.txt"]);
    git_ok(&diverged, &["commit", "--quiet", "-m", "remoto"]);
    let remote_sha = git_ok(&diverged, &["rev-parse", "HEAD"]);
    git_ok(
        &diverged,
        &[
            "push",
            "--quiet",
            remote.to_str().unwrap(),
            &format!("{remote_sha}:{full_ref}"),
        ],
    );

    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert_eq!(report.published_commit, None);
    assert_eq!(
        report.verdict.as_ref().unwrap().reasons(),
        vec![FailReason::PushFailed]
    );

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));

    let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
    let ev = evs
        .iter()
        .find(|e| e.event.kind.as_str() == "repo.push_failed")
        .expect("evento");
    assert_eq!(ev.event.payload["reason"], "non_fast_forward");
    assert_eq!(ev.event.payload["attempts"], 1);
    assert_eq!(ev.event.payload["repo"], "acme/api");

    let creds: Vec<(bool, Option<String>)> =
        sqlx::query_as("SELECT publish, revoke_reason FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(creds, vec![(true, Some("publish_done".to_owned()))]);
}

/// 5. Reintentos agotados (503 simulado) y credencial denegada por Cedar → ambos bloquean con
///    `push_failed` y dejan su código en `repo.push_failed`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn retries_exhausted_and_credential_denied_both_block_with_push_failed(pool: PgPool) {
    let app = app_pool(&pool).await;
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());

    // Caso A: reintentos agotados (503).
    {
        let mut s = setup("success", None);
        let repos_dir = tmp.path().join("repos-a");
        let policies = temp_policies_granting(Some("gh-publish"));
        register_publish_catalog(&pool, "gh-publish", "acme/api").await;

        let fake_git = tmp.path().join("fail-503.sh");
        write_executable(
            &fake_git,
            "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = push ] && { echo 'fatal: The requested URL returned error: 503' >&2; exit 128; }; done\nexec \"$(command -v git)\" \"$@\"\n",
        );

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.static_credentials.set(
            "AK_CRED_GH_PUBLISH".to_owned(),
            "ghs_RETRY_503_TOKEN_1122".to_owned(),
        );
        s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
        s.config.repos_dir = Some(repos_dir);
        s.config.agent_env.set("FAKE_TOUCH_PATH", "retry.txt");
        s.config.agent_env.set("FAKE_TOUCH_TEXT", "x\n");
        s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
        s.config
            .allowed_env
            .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

        let issue_id = new_issue_with_repo(&app, "503 agotado", "acme/api").await;
        let mut w = worker(&app, s.config).await;
        w.set_publish_git_bin(fake_git);
        w.set_publish_retry_backoff(Duration::from_millis(10));
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::Blocked));

        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
        let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
        let ev = evs
            .iter()
            .find(|e| {
                e.event.kind.as_str() == "repo.push_failed"
                    && e.event.payload["issue_id"] == issue_id.as_uuid().to_string()
            })
            .unwrap();
        assert_eq!(ev.event.payload["reason"], "remote_server_error");
        assert_eq!(ev.event.payload["attempts"], 3);
    }

    // Caso B: credencial denegada por Cedar (`gh-ungranted` no está en `credentials.cedar`).
    {
        let mut s = setup("success", None);
        let repos_dir = tmp.path().join("repos-b");
        let policies = temp_policies_granting(None);
        register_publish_catalog(&pool, "gh-ungranted", "acme/api").await;

        s.config.policies_dir = policies.path().to_path_buf();
        s.config.static_credentials.set(
            "AK_CRED_GH_UNGRANTED".to_owned(),
            "ghs_DENIED_TOKEN_3344".to_owned(),
        );
        s.config.repos = registry_for("acme/api", &remote, Some("gh-ungranted"));
        s.config.repos_dir = Some(repos_dir);
        s.config.agent_env.set("FAKE_TOUCH_PATH", "denied.txt");
        s.config.agent_env.set("FAKE_TOUCH_TEXT", "y\n");
        s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
        s.config
            .allowed_env
            .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

        let issue_id = new_issue_with_repo(&app, "credencial denegada", "acme/api").await;
        let mut w = worker(&app, s.config).await;
        let tick = w.tick().await.unwrap();
        assert_eq!(tick.runs[0].issue_state, Some(IssueState::Blocked));

        let mut conn = app.acquire().await.unwrap();
        let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
        assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
        let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
        let ev = evs
            .iter()
            .find(|e| {
                e.event.kind.as_str() == "repo.push_failed"
                    && e.event.payload["issue_id"] == issue_id.as_uuid().to_string()
            })
            .unwrap();
        assert_eq!(ev.event.payload["reason"], "credential_not_granted");
        assert_eq!(ev.event.payload["attempts"], 0);
    }
}

/// 6. Parada de emergencia durante el `push` (disparada desde archivo hito del `git` sustituto):
///    cierra por `finish_verification_halted` (`verifying → queued`, `platform_halted`, nunca
///    `push_failed`), revoca la credencial; al reanudar, republica el mismo commit de forma
///    idempotente y cierra en `done`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn emergency_halt_during_push_uses_halted_path_and_resumes_idempotently(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let marker = tmp.path().join("push-started");
    let fake_git = tmp.path().join("halt-git.sh");
    // En el primer push: empuja al remoto y luego deja el hito y espera para que la parada lo
    // corte (probando además idempotencia real al reanudar cuando el remoto ya tiene el commit).
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for a in "$@"; do [ "$a" = "push" ] && IS_PUSH=1; done
if [ "$IS_PUSH" -eq 0 ]; then
  exec "$REAL_GIT" "$@"
fi
"$REAL_GIT" "$@"
: > "{marker}"
exec sleep 30
"#,
        marker = marker.display()
    );
    write_executable(&fake_git, &script);

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_HALT_PUSH_TOKEN_5566".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.halt_poll_interval = Duration::from_millis(50);
    // Sin `FAKE_GIT_ACTION=commit`: `repo_save` crea el commit de foto en el wake 1 y, al
    // reanudar con `--resume`, el árbol coincide con `HEAD` (conserva exactamente el mismo SHA).
    s.config.agent_env.set("FAKE_TOUCH_PATH", "halt.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "cambio halt\n");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT"].map(str::to_owned));

    let issue_id = new_issue_with_repo(&app, "parada en push", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_publish_git_bin(fake_git);

    let owner_for_halt = pool.clone();
    let marker_watch = marker.clone();
    let halter = tokio::spawn(async move {
        while !marker_watch.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let mut conn = owner_for_halt.acquire().await.unwrap();
        let out = platform_halts::halt(
            &mut conn,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            "emergencia en push",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    });

    let tick1 = w.tick().await.unwrap();
    halter.await.unwrap();
    assert_eq!(tick1.runs.len(), 1);
    assert_eq!(tick1.runs[0].issue_state, Some(IssueState::Queued));
    assert_eq!(tick1.runs[0].published_commit, None);

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
    assert_eq!(stored.block_reason, None);
    assert_eq!(stored.requeue_reason, Some(RequeueReason::PlatformHalted));
    // Credencial revocada (explicit `publish_done` o safety net).
    let unrevoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials_issued WHERE run_id = $1 AND revoked_at IS NULL",
    )
    .bind(tick1.runs[0].run_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unrevoked, 0);

    // Reanudamos y restauramos `git` normal: el segundo wake publica el mismo commit (idempotente)
    // y cierra en `Done`.
    {
        let mut oconn = pool.acquire().await.unwrap();
        let out = platform_halts::resume(
            &mut oconn,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            None,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
    }
    w.set_publish_git_bin(PathBuf::from("git"));
    let tick2 = w.tick().await.unwrap();
    assert_eq!(tick2.runs.len(), 1);
    assert_eq!(tick2.runs[0].issue_state, Some(IssueState::Done));
    let published = tick2.runs[0]
        .published_commit
        .as_deref()
        .expect("published_commit al reanudar");
    let full_ref = format!("refs/heads/{}", issue_branch_name(issue_id));
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), published);
}

/// 7. Lease perdido durante el `push` (disparado desde archivo hito): se corta, `lease_lost = true`
///    y no escribe `published_commit` ni veredicto en nombre del lease perdido.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lease_lost_during_push_cancels_without_writing_as_lost_owner(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let marker = tmp.path().join("lease-push-started");
    let fake_git = tmp.path().join("lease-git.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for a in "$@"; do [ "$a" = "push" ] && IS_PUSH=1; done
if [ "$IS_PUSH" -eq 0 ]; then
  exec "$REAL_GIT" "$@"
fi
: > "{marker}"
exec sleep 30
"#,
        marker = marker.display()
    );
    write_executable(&fake_git, &script);

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_LEASE_LOST_TOKEN_7788".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    // TTL corto para que el heartbeat detecte la pérdida rápido tras borrar el lease.
    s.config.lease_ttl = Duration::from_secs(1);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "lease.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "cambio\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let issue_id = new_issue_with_repo(&app, "lease perdido en push", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_publish_git_bin(fake_git);

    let owner_for_delete = pool.clone();
    let marker_watch = marker.clone();
    let killer = tokio::spawn(async move {
        while !marker_watch.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let deleted = sqlx::query("DELETE FROM verification_leases WHERE issue_id = $1")
            .bind(issue_id.as_uuid())
            .execute(&owner_for_delete)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(
            deleted, 1,
            "debía existir el lease de verificación al arrancar el push"
        );
    });

    let tick = w.tick().await.unwrap();
    killer.await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert!(report.lease_lost, "debe informar lease_lost");
    assert_eq!(report.published_commit, None);

    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::published_commit(&mut conn, report.run_id)
            .await
            .unwrap(),
        None
    );
    assert!(
        verifications::last_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .is_none()
    );
}

/// H6: si un commit limpio se inyecta en la rama del espejo durante la verificación (disparado
/// desde un hito del verificador, nunca con un temporizador), no se pide credencial ni se
/// publica: el remoto queda intacto y el issue queda `blocked` con `push_failed` y código
/// `branch_moved_since_save`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn mirror_branch_advanced_during_verification_blocks_without_publishing(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let verify_started = tmp.path().join("verify-started");
    let verify_continue = tmp.path().join("verify-continue");
    let verify_script = tmp.path().join("verify-hook.sh");
    write_executable(
        &verify_script,
        &format!(
            "#!/bin/sh\nset -eu\n: > \"{}\"\nwhile [ ! -f \"{}\" ]; do sleep 0.02; done\nexit 0\n",
            verify_started.display(),
            verify_continue.display(),
        ),
    );
    common::write_role(
        &s.roles,
        &format!(
            "name = \"{}\"\n\
             tools = [\"Bash\", \"Read\", \"Edit\"]\n\
             [[profiles]]\n\
             name = \"dev-subscription\"\n\
             harness = \"claude_code_cli\"\n\
             provider = \"subscription\"\n\
             model = \"claude-sonnet-5-5\"\n\
             max_turns = 30\n\
             [[verifiers]]\n\
             name = \"gate\"\n\
             kind = \"command\"\n\
             run = {:?}\n",
            common::ROLE,
            verify_script.to_str().unwrap(),
        ),
    );

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_H6_MOVED_TOKEN_1122".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.agent_env.set("FAKE_TOUCH_PATH", "legit.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "verificado\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let issue_id = new_issue_with_repo(&app, "rama movida en verificacion", "acme/api").await;
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");

    let mirror = repos_dir.join("acme/api.git");
    let inject_work = tmp.path().join("injected-work");
    let started_watch = verify_started.clone();
    let continue_flag = verify_continue.clone();
    let full_ref_c = full_ref.clone();
    let injector = tokio::spawn(async move {
        while !started_watch.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        // Inyectar un commit limpio adicional en la rama del espejo mientras corre la verificación.
        git_ok(
            inject_work.parent().unwrap(),
            &[
                "clone",
                "--quiet",
                mirror.to_str().unwrap(),
                inject_work.to_str().unwrap(),
            ],
        );
        git_ok(&inject_work, &["checkout", "--quiet", &branch]);
        std::fs::write(inject_work.join("extra.txt"), "no verificado\n").unwrap();
        git_ok(&inject_work, &["add", "extra.txt"]);
        git_ok(&inject_work, &["commit", "--quiet", "-m", "commit ajeno"]);
        let new_sha = git_ok(&inject_work, &["rev-parse", "HEAD"]);
        git_ok(
            &inject_work,
            &[
                "push",
                "--quiet",
                mirror.to_str().unwrap(),
                &format!("{new_sha}:{full_ref_c}"),
            ],
        );
        std::fs::write(&continue_flag, "go").unwrap();
    });

    let mut w = worker(&app, s.config).await;
    let tick = w.tick().await.unwrap();
    injector.await.unwrap();

    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert_eq!(report.issue_state, Some(IssueState::Blocked));
    assert_eq!(report.published_commit, None);

    // No se pidió ninguna credencial al broker.
    let issued_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM credentials_issued WHERE run_id = $1")
            .bind(report.run_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(issued_count, 0);

    // El remoto quedó intacto (sin rama del issue).
    let remote_status = git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
        .status()
        .unwrap();
    assert!(!remote_status.success());

    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::PushFailed));
    let evs = events::read_after(&mut conn, 0, 200).await.unwrap();
    let ev = evs
        .iter()
        .find(|e| {
            e.event.kind.as_str() == "repo.push_failed"
                && e.event.payload["issue_id"] == issue_id.as_uuid().to_string()
        })
        .expect("evento repo.push_failed");
    assert_eq!(ev.event.payload["reason"], "branch_moved_since_save");
    assert_eq!(ev.event.payload["attempts"], 0);
}

/// H8: si la parada de emergencia se activa cuando el `push` ya terminó con éxito (y el lease
/// sigue vivo), el worker registra `runs.published_commit` **antes** de devolver el corte por
/// parada (`finish_verification_halted`).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn halt_after_successful_push_records_published_commit_before_halted_return(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let pushed_marker = tmp.path().join("pushed-ok");
    let finish_go = tmp.path().join("finish-go");
    let fake_git = tmp.path().join("halt-after-push.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for a in "$@"; do [ "$a" = "push" ] && IS_PUSH=1; done
if [ "$IS_PUSH" -eq 0 ]; then
  exec "$REAL_GIT" "$@"
fi
"$REAL_GIT" "$@"
: > "{marker}"
while [ ! -f "{go}" ]; do sleep 0.02; done
exit 0
"#,
        marker = pushed_marker.display(),
        go = finish_go.display(),
    );
    write_executable(&fake_git, &script);

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_H8_HALT_AFTER_PUSH_11".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir);
    s.config.halt_poll_interval = Duration::from_millis(200);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "h8.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "h8\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    let _issue_id = new_issue_with_repo(&app, "parada tras push exitoso", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    w.set_publish_git_bin(fake_git);

    let owner_for_halt = pool.clone();
    let marker_watch = pushed_marker.clone();
    let go_flag = finish_go.clone();
    let halter = tokio::spawn(async move {
        while !marker_watch.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let mut conn = owner_for_halt.acquire().await.unwrap();
        let out = platform_halts::halt(
            &mut conn,
            TenantId::INTERNAL,
            &HumanId::new("ana"),
            "parada post push",
            &serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(out.changed);
        // Dejamos salir el `git push` con éxito antes de que `halt_watch` mate el grupo.
        std::fs::write(&go_flag, "ok").unwrap();
    });

    let tick = w.tick().await.unwrap();
    halter.await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    let saved = report.saved_commit.as_deref().expect("saved_commit");
    assert_eq!(report.published_commit.as_deref(), Some(saved));
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::published_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved)
    );
}

/// H9: si el lease de verificación se borra mientras `git push` termina con éxito (y antes de que
/// el latido en memoria active `lost`), `record_published_commit` en SQL devuelve `false` y el
/// worker trata el cierre como `lease_lost` sin escribir `published_commit` ni veredicto.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn lease_deleted_during_successful_push_does_not_write_published_commit(pool: PgPool) {
    let app = app_pool(&pool).await;
    let mut s = setup("success", None);
    let tmp = TempDir::new().unwrap();
    let (remote, _) = init_bare_remote(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let policies = temp_policies_granting(Some("gh-publish"));
    register_publish_catalog(&pool, "gh-publish", "acme/api").await;

    let pushed_marker = tmp.path().join("h9-pushed");
    let finish_go = tmp.path().join("h9-go");
    let fake_git = tmp.path().join("h9-lease-git.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for a in "$@"; do [ "$a" = "push" ] && IS_PUSH=1; done
if [ "$IS_PUSH" -eq 0 ]; then
  exec "$REAL_GIT" "$@"
fi
"$REAL_GIT" "$@"
: > "{marker}"
while [ ! -f "{go}" ]; do sleep 0.02; done
exit 0
"#,
        marker = pushed_marker.display(),
        go = finish_go.display(),
    );
    write_executable(&fake_git, &script);

    s.config.policies_dir = policies.path().to_path_buf();
    s.config.static_credentials.set(
        "AK_CRED_GH_PUBLISH".to_owned(),
        "ghs_H9_LEASE_TOKEN_9900".to_owned(),
    );
    s.config.repos = registry_for("acme/api", &remote, Some("gh-publish"));
    s.config.repos_dir = Some(repos_dir.clone());
    // TTL largo para que el latido en memoria NO se entere antes de `record_published_commit`.
    s.config.lease_ttl = Duration::from_secs(60);
    s.config.agent_env.set("FAKE_TOUCH_PATH", "h9.txt");
    s.config.agent_env.set("FAKE_TOUCH_TEXT", "h9\n");
    s.config.agent_env.set("FAKE_GIT_ACTION", "commit");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT", "FAKE_GIT_ACTION"].map(str::to_owned));

    // H3: aprovechamos para dejar un `.askpass-api` huérfano antes de arrancar el worker y
    // comprobar que el barrido de arranque lo limpia bajo `<repo>.lock`.
    let orphan_askpass = ak_worker::repo::askpass_temp_dir(&repos_dir.join("acme"), "api");
    std::fs::create_dir_all(&orphan_askpass).unwrap();
    std::fs::write(orphan_askpass.join("askpass.sh"), "stale").unwrap();

    let issue_id = new_issue_with_repo(&app, "lease borrado tras push", "acme/api").await;
    let mut w = worker(&app, s.config).await;
    assert_eq!(w.startup_repo_maintenance().askpass_temps_removed, 1);
    assert!(!orphan_askpass.exists());
    w.set_publish_git_bin(fake_git);

    let owner_for_delete = pool.clone();
    let marker_watch = pushed_marker.clone();
    let go_flag = finish_go.clone();
    let killer = tokio::spawn(async move {
        while !marker_watch.exists() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let deleted = sqlx::query("DELETE FROM verification_leases WHERE issue_id = $1")
            .bind(issue_id.as_uuid())
            .execute(&owner_for_delete)
            .await
            .unwrap()
            .rows_affected();
        assert_eq!(deleted, 1);
        std::fs::write(&go_flag, "ok").unwrap();
    });

    let tick = w.tick().await.unwrap();
    killer.await.unwrap();
    assert_eq!(tick.runs.len(), 1);
    let report = &tick.runs[0];
    assert!(report.lease_lost, "debe detectar lease perdido en SQL");
    assert_eq!(report.published_commit, None);

    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::published_commit(&mut conn, report.run_id)
            .await
            .unwrap(),
        None
    );
    assert!(
        verifications::last_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .is_none()
    );
}
