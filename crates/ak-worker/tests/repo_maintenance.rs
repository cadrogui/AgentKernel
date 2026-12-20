//! Tests del barrido de temporales `.save-*` huérfanos y del mantenimiento conservador del
//! espejo bare al arrancar el worker (T-09f, ADR-0074 §2 y §4).
//!
//! Todos los repos se arman desde Rust en directorios temporales con `git` real del host (o un
//! `git` falso en los casos de falla/plazo), sin salir a la red y sin tocar ningún directorio real.

mod common;

use std::collections::BTreeSet;
use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, RunId, TenantId};
use ak_policy::repos::{RepoEntry, RepoOrigin, RepoRegistry};
use ak_scheduler::{JobOutcome, LeaseConfig, Scheduler, SchedulerConfig, WorkerId};
use ak_store::{PgPool, issues, runs};
use ak_worker::repo::{
    MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD, MirrorMaintenanceOutcome, RepoMirrorError,
    ensure_mirror, issue_branch_name, maintain_mirror, maintain_mirror_with_git,
    parse_save_temp_run_id, sweep_save_temps,
};
use common::{ROLE, app_pool, issue, setup, worker};
use uuid::Uuid;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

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
    git_ok(dir, &["tag", "v0.1.0"]);
    git_ok(dir, &["rev-parse", "HEAD"])
}

fn local_entry(name: &str, origin: &Path, default_branch: &str) -> RepoEntry {
    RepoEntry {
        name: name.to_owned(),
        origin: RepoOrigin::Local(origin.to_path_buf()),
        default_branch: default_branch.to_owned(),
        publish_credential: None,
    }
}

fn registry_from(entries: &[(&str, &Path, &str)]) -> RepoRegistry {
    let mut toml = String::new();
    for (name, origin, branch) in entries {
        toml.push_str(&format!(
            "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"{branch}\"\n",
            origin.display()
        ));
    }
    RepoRegistry::parse(&toml).unwrap()
}

fn write_executable_script(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

/// Crea `count` blobs sueltos alcanzables desde `refs/heads/<branch>` en el espejo bare para
/// superar el umbral de compactación en una sola pasada rápida.
fn populate_loose_objects_on_branch(
    mirror_path: &Path,
    parent_commit: &str,
    branch: &str,
    blob_count: usize,
) -> String {
    let scratch = tempfile::tempdir().unwrap();
    let mut paths_input = String::new();
    for i in 0..blob_count {
        let file = scratch.path().join(format!("blob-{i:04}.txt"));
        std::fs::write(&file, format!("contenido único del objeto {i}\n")).unwrap();
        paths_input.push_str(&file.display().to_string());
        paths_input.push('\n');
    }

    let mut hash_cmd = Command::new("git");
    hash_cmd
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(path) = std::env::var_os("PATH") {
        hash_cmd.env("PATH", path);
    }
    hash_cmd
        .arg(format!("--git-dir={}", mirror_path.display()))
        .args(["hash-object", "-w", "--stdin-paths"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = hash_cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(paths_input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hash-object falló: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hashes: Vec<&str> = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(hashes.len(), blob_count);

    let mut tree_input = String::new();
    for (i, sha) in hashes.iter().enumerate() {
        tree_input.push_str(&format!("100644 blob {sha}\tfile-{i:04}.txt\n"));
    }
    let mut mktree_cmd = git_cmd(
        mirror_path,
        &[&format!("--git-dir={}", mirror_path.display()), "mktree"],
    );
    mktree_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = mktree_cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(tree_input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let tree_sha = String::from_utf8(out.stdout).unwrap().trim().to_owned();

    let commit_sha = git_ok(
        mirror_path,
        &[
            &format!("--git-dir={}", mirror_path.display()),
            "commit-tree",
            &tree_sha,
            "-p",
            parent_commit,
            "-m",
            "muchos objetos sueltos",
        ],
    );
    git_ok(
        mirror_path,
        &[
            &format!("--git-dir={}", mirror_path.display()),
            "update-ref",
            &format!("refs/heads/{branch}"),
            &commit_sha,
        ],
    );
    commit_sha
}

fn count_objects_field(mirror_path: &Path, field: &str) -> u64 {
    let out = git_ok(
        mirror_path,
        &[
            &format!("--git-dir={}", mirror_path.display()),
            "count-objects",
            "-v",
        ],
    );
    for line in out.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim() == field
        {
            return v.trim().parse().unwrap();
        }
    }
    panic!("campo {field} ausente en:\n{out}");
}

fn list_pack_entries(mirror_path: &Path) -> BTreeSet<String> {
    let pack_dir = mirror_path.join("objects/pack");
    if !pack_dir.exists() {
        return BTreeSet::new();
    }
    std::fs::read_dir(&pack_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn all_refs(mirror_path: &Path) -> String {
    git_ok(
        mirror_path,
        &[
            &format!("--git-dir={}", mirror_path.display()),
            "for-each-ref",
            "--format=%(refname) %(objectname)",
        ],
    )
}

async fn new_issue_with_repo(pool: &PgPool, title: &str, repo: Option<&str>) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: ROLE.into(),
        title: title.into(),
        body: "Tarea de prueba de mantenimiento".into(),
        verify_cmd: None,
        max_attempts: 3,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: repo.map(str::to_owned),
        channel: "akctl",
        requested_by: "test".to_owned(),
        event_id: EventId::from_uuid(Uuid::now_v7()),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
    };
    let app = app_pool(pool).await;
    let mut tx = app.begin().await.unwrap();
    let issue = issues::request(&mut tx, &request).await.unwrap();
    tx.commit().await.unwrap();
    issue.id
}

#[test]
fn parse_save_temp_run_id_matches_only_exact_repo_and_canonical_uuid() {
    let id = Uuid::now_v7();
    let id_str = id.hyphenated().to_string();

    assert_eq!(
        parse_save_temp_run_id("a", &format!(".save-a-{id_str}")),
        Some(RunId::from_uuid(id))
    );
    assert_eq!(
        parse_save_temp_run_id("a-b", &format!(".save-a-b-{id_str}")),
        Some(RunId::from_uuid(id))
    );

    // Un repo `a` nunca coincide con temporales de `a-b`, ni al revés.
    assert_eq!(
        parse_save_temp_run_id("a", &format!(".save-a-b-{id_str}")),
        None
    );
    assert_eq!(
        parse_save_temp_run_id("a-b", &format!(".save-a-{id_str}")),
        None
    );

    // Formatos no canónicos o nombres ajenos.
    assert_eq!(parse_save_temp_run_id("a", "a.git"), None);
    assert_eq!(parse_save_temp_run_id("a", "a.lock"), None);
    assert_eq!(parse_save_temp_run_id("a", ".save-a-"), None);
    assert_eq!(parse_save_temp_run_id("a", ".save-a-no-es-uuid"), None);
    assert_eq!(
        parse_save_temp_run_id("a", &format!(".save-a-{id_str}-extra")),
        None
    );
    assert_eq!(
        parse_save_temp_run_id("a", &format!("save-a-{id_str}")),
        None
    );
    assert_eq!(
        parse_save_temp_run_id("a", &format!(".save-a-{}", id_str.to_uppercase())),
        None
    );
    assert_eq!(
        parse_save_temp_run_id("a", &format!(".save-a-{}", id.simple())),
        None
    );
}

#[test]
fn sweep_save_temps_removes_symlinks_without_touching_targets_and_ignores_other_repos() {
    let tmp = tempfile::tempdir().unwrap();
    let origin_a = tmp.path().join("origin-a");
    let repos_dir = tmp.path().join("mirrors");
    let external_target = tmp.path().join("external-target");
    let inner_target = tmp.path().join("inner-target");
    init_origin_repo(&origin_a);

    let entry_a = local_entry("acme/a", &origin_a, "main");
    let mirror_a = ensure_mirror(&repos_dir, &entry_a, DEFAULT_TIMEOUT).unwrap();
    let owner_dir = repos_dir.join("acme");

    // Destino externo de un `.save-a-<uuid>` que es enlace simbólico.
    std::fs::create_dir_all(&external_target).unwrap();
    std::fs::write(external_target.join("precious.txt"), "no borrar\n").unwrap();
    let symlink_run = RunId::from_uuid(Uuid::now_v7());
    let symlink_save = owner_dir.join(format!(".save-a-{symlink_run}"));
    symlink(&external_target, &symlink_save).unwrap();

    // Directorio real con enlace simbólico adentro y subdirectorio 0500 con archivo 0444.
    std::fs::create_dir_all(&inner_target).unwrap();
    std::fs::write(inner_target.join("keep.txt"), "intacto\n").unwrap();
    let real_run = RunId::from_uuid(Uuid::now_v7());
    let real_save = owner_dir.join(format!(".save-a-{real_run}"));
    let ro_sub = real_save.join("q/objects");
    std::fs::create_dir_all(&ro_sub).unwrap();
    let ro_file = ro_sub.join("pack-readonly");
    std::fs::write(&ro_file, "pack").unwrap();
    std::fs::set_permissions(&ro_file, Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&ro_sub, Permissions::from_mode(0o500)).unwrap();
    symlink(&inner_target, real_save.join("link-out")).unwrap();

    // Entradas que NO deben tocarse: otro repo con prefijo parecido (`a-b`) y nombre inválido.
    let other_repo_run = RunId::from_uuid(Uuid::now_v7());
    let other_repo_save = owner_dir.join(format!(".save-a-b-{other_repo_run}"));
    std::fs::create_dir_all(&other_repo_save).unwrap();
    let bad_name = owner_dir.join(".save-a-not-a-uuid");
    std::fs::create_dir_all(&bad_name).unwrap();

    let report = sweep_save_temps(&repos_dir, &entry_a, DEFAULT_TIMEOUT, |_| true).unwrap();
    assert_eq!(report.errors, 0);
    assert_eq!(report.kept, 0);
    assert_eq!(report.removed.len(), 2);
    assert!(report.removed.contains(&symlink_run));
    assert!(report.removed.contains(&real_run));

    // El enlace se quitó y su destino sigue intacto.
    assert!(std::fs::symlink_metadata(&symlink_save).is_err());
    assert_eq!(
        std::fs::read_to_string(external_target.join("precious.txt")).unwrap(),
        "no borrar\n"
    );
    // El directorio real se borró y el destino del enlace interno sigue intacto.
    assert!(!real_save.exists());
    assert_eq!(
        std::fs::read_to_string(inner_target.join("keep.txt")).unwrap(),
        "intacto\n"
    );
    // Lo demás quedó intacto.
    assert!(other_repo_save.is_dir());
    assert!(bad_name.is_dir());
    assert!(mirror_a.path.join("HEAD").is_file());
    assert!(owner_dir.join("a.lock").is_file());
}

#[test]
fn sweep_save_temps_skips_when_repo_lock_is_held() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let owner_dir = repos_dir.join("acme");

    let run_id = RunId::from_uuid(Uuid::now_v7());
    let save_dir = owner_dir.join(format!(".save-demo-{run_id}"));
    std::fs::create_dir_all(&save_dir).unwrap();

    // Otro proceso/hilo tiene el candado tomado.
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(owner_dir.join("demo.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();

    let err =
        sweep_save_temps(&repos_dir, &entry, Duration::from_millis(120), |_| true).unwrap_err();
    assert!(
        matches!(err, RepoMirrorError::LockTimeout { ref repo, .. } if repo == "acme/demo"),
        "{err:?}"
    );
    assert!(
        save_dir.is_dir(),
        "con el candado tomado no se debe borrar nada"
    );
    drop(lock_file);
}

#[test]
fn maintain_mirror_compacts_loose_objects_and_preserves_all_refs_including_ak() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();

    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let ak_branch = issue_branch_name(issue_id);
    let loose_to_create = usize::try_from(MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD).unwrap() + 8;
    let ak_commit =
        populate_loose_objects_on_branch(&mirror.path, &main_sha, &ak_branch, loose_to_create);

    let loose_before = count_objects_field(&mirror.path, "count");
    assert!(
        loose_before >= MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD,
        "loose_before = {loose_before}"
    );
    let refs_before = all_refs(&mirror.path);
    assert!(refs_before.contains(&format!("refs/heads/{ak_branch} {ak_commit}")));

    let outcome = maintain_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert!(
        matches!(outcome, MirrorMaintenanceOutcome::Compacted { before } if before.loose_objects >= MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD),
        "{outcome:?}"
    );

    // Objetos empaquetados y todas las refs intactas.
    assert_eq!(count_objects_field(&mirror.path, "count"), 0);
    assert!(count_objects_field(&mirror.path, "packs") >= 1);
    assert_eq!(all_refs(&mirror.path), refs_before);
    git_ok(
        &mirror.path,
        &[
            &format!("--git-dir={}", mirror.path.display()),
            "fsck",
            "--full",
        ],
    );
}

#[test]
fn maintain_mirror_skips_when_below_threshold_without_touching_pack_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();

    let packs_before = list_pack_entries(&mirror.path);
    let loose_before = count_objects_field(&mirror.path, "count");
    assert!(loose_before < MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD);

    let outcome = maintain_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert!(
        matches!(outcome, MirrorMaintenanceOutcome::Skipped(stats) if stats.loose_objects == loose_before),
        "{outcome:?}"
    );
    assert_eq!(list_pack_entries(&mirror.path), packs_before);
    assert_eq!(count_objects_field(&mirror.path, "count"), loose_before);
}

#[test]
fn maintain_mirror_with_fake_git_handles_failure_timeout_and_hardening() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();

    // 1. `git` falso que comprueba endurecimiento y devuelve falla.
    let probe_git = tmp.path().join("probe-git");
    let env_dump = tmp.path().join("env.txt");
    write_executable_script(
        &probe_git,
        &format!(
            "#!/bin/sh\nprintf 'ARGS=%s\\nNOSYS=%s\\nGLOBAL=%s\\nNOREPL=%s\\nPROTO=%s\\n' \"$*\" \"$GIT_CONFIG_NOSYSTEM\" \"$GIT_CONFIG_GLOBAL\" \"$GIT_NO_REPLACE_OBJECTS\" \"$GIT_ALLOW_PROTOCOL\" > '{}'\necho 'falla simulada' >&2\nexit 1\n",
            env_dump.display()
        ),
    );
    let err =
        maintain_mirror_with_git(&repos_dir, &entry, DEFAULT_TIMEOUT, &probe_git).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "count-objects",
                exit_code: Some(1),
                ..
            }
        ),
        "{err:?}"
    );
    let recorded = std::fs::read_to_string(&env_dump).unwrap();
    assert!(recorded.contains("NOSYS=1"), "{recorded}");
    assert!(recorded.contains("GLOBAL=/dev/null"), "{recorded}");
    assert!(recorded.contains("NOREPL=1"), "{recorded}");
    assert!(recorded.contains("core.hooksPath=/dev/null"), "{recorded}");
    assert!(recorded.contains("core.fsmonitor=false"), "{recorded}");
    assert!(recorded.contains("gc.auto=0"), "{recorded}");
    assert!(recorded.contains("maintenance.auto=false"), "{recorded}");
    assert!(recorded.contains("--git-dir="), "{recorded}");

    // 2. `git` falso que se cuelga → vence el plazo.
    let slow_git = tmp.path().join("slow-git");
    write_executable_script(&slow_git, "#!/bin/sh\nsleep 30\n");
    let err = maintain_mirror_with_git(&repos_dir, &entry, Duration::from_millis(150), &slow_git)
        .unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::Timeout {
                operation: "count-objects",
                ..
            }
        ),
        "{err:?}"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_startup_sweeps_ended_missing_and_own_orphan_temps_and_keeps_live_other_worker(
    pool: PgPool,
) {
    let tmp = tempfile::tempdir().unwrap();
    let origin_a = tmp.path().join("origin-a");
    let origin_ab = tmp.path().join("origin-ab");
    let repos_dir = tmp.path().join("mirrors");
    let symlink_target = tmp.path().join("symlink-target");
    init_origin_repo(&origin_a);
    init_origin_repo(&origin_ab);

    let entry_a = local_entry("acme/a", &origin_a, "main");
    let entry_ab = local_entry("acme/a-b", &origin_ab, "main");
    ensure_mirror(&repos_dir, &entry_a, DEFAULT_TIMEOUT).unwrap();
    ensure_mirror(&repos_dir, &entry_ab, DEFAULT_TIMEOUT).unwrap();

    let app = app_pool(&pool).await;
    let scheduler = Scheduler::new(
        app.clone(),
        SchedulerConfig::new(LeaseConfig {
            ttl: Duration::from_secs(60),
            grace: Duration::from_secs(10),
        }),
        ak_telemetry::Metrics::new().unwrap(),
    );

    let mut s = setup("success", None);
    s.config.repos = registry_from(&[
        ("acme/a", &origin_a, "main"),
        ("acme/a-b", &origin_ab, "main"),
    ]);
    s.config.repos_dir = Some(repos_dir.clone());
    let this_worker_id = WorkerId::new(s.config.worker_id.clone());
    let other_worker_id = WorkerId::new("otro-worker-activo");

    // 1. Corrida terminada (`ended_at IS NOT NULL`) → debe borrarse.
    let issue_ended = new_issue_with_repo(&pool, "Corrida terminada", Some("acme/a")).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease_ended = scheduler
        .checkout(&this_worker_id)
        .await
        .unwrap()
        .expect("lease ended");
    assert_eq!(lease_ended.issue_id, issue_ended);
    scheduler.start_run(&lease_ended).await.unwrap();
    scheduler
        .finish(&lease_ended, JobOutcome::Completed)
        .await
        .unwrap();

    // 2. Corrida huérfana abierta de ESTE mismo worker → `recover(true)` la cierra y el barrido la borra.
    let issue_own = new_issue_with_repo(&pool, "Huérfana propia", Some("acme/a")).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease_own = scheduler
        .checkout(&this_worker_id)
        .await
        .unwrap()
        .expect("lease own");
    assert_eq!(lease_own.issue_id, issue_own);
    scheduler.start_run(&lease_own).await.unwrap();
    {
        // `recover(true)` busca candidatos por `spool_ref` (`<nodename>:<canonical workspaces_dir>`).
        let host: String = rustix::system::uname()
            .nodename()
            .to_string_lossy()
            .chars()
            .take(255)
            .collect();
        let canonical = std::fs::canonicalize(&s.config.workspaces_dir)
            .unwrap_or_else(|_| s.config.workspaces_dir.clone());
        let spool_ref = format!("{host}:{}", canonical.display());
        let mut conn = app.acquire().await.unwrap();
        runs::set_spool_ref(&mut conn, lease_own.run_id, &spool_ref)
            .await
            .unwrap();
    }

    // 3. Corrida viva de OTRO worker (`ended_at IS NULL`) → NO debe borrarse.
    let issue_other = new_issue_with_repo(&pool, "Corrida viva ajena", Some("acme/a")).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease_other = scheduler
        .checkout(&other_worker_id)
        .await
        .unwrap()
        .expect("lease other");
    assert_eq!(lease_other.issue_id, issue_other);

    // 4. Corrida viva de otro worker en `acme/a-b` → NO debe tocarla ni `acme/a` ni `acme/a-b`.
    let issue_ab = new_issue_with_repo(&pool, "Corrida viva a-b", Some("acme/a-b")).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease_ab = scheduler
        .checkout(&other_worker_id)
        .await
        .unwrap()
        .expect("lease ab");
    assert_eq!(lease_ab.issue_id, issue_ab);

    let owner_dir = repos_dir.join("acme");
    let temp_ended = owner_dir.join(format!(".save-a-{}", lease_ended.run_id));
    let temp_own = owner_dir.join(format!(".save-a-{}", lease_own.run_id));
    let temp_missing = owner_dir.join(format!(".save-a-{}", RunId::from_uuid(Uuid::now_v7())));
    let temp_other = owner_dir.join(format!(".save-a-{}", lease_other.run_id));
    let temp_ab = owner_dir.join(format!(".save-a-b-{}", lease_ab.run_id));
    let temp_bad = owner_dir.join(".save-a-invalido");

    for dir in [
        &temp_ended,
        &temp_own,
        &temp_missing,
        &temp_other,
        &temp_ab,
        &temp_bad,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), "x").unwrap();
    }

    // 5. Enlace simbólico `.save-a-<uuid inexistente>` → se quita el enlace, destino intacto.
    std::fs::create_dir_all(&symlink_target).unwrap();
    std::fs::write(symlink_target.join("safe.txt"), "intacto\n").unwrap();
    let temp_symlink = owner_dir.join(format!(".save-a-{}", RunId::from_uuid(Uuid::now_v7())));
    symlink(&symlink_target, &temp_symlink).unwrap();

    let w = worker(&pool, s.config.clone()).await;

    assert!(
        w.startup_recovery().closed.contains(&lease_own.run_id),
        "recover(true) debió cerrar la huérfana propia: {:?}",
        w.startup_recovery()
    );
    assert_eq!(w.startup_repo_maintenance().save_temps_removed, 4);
    assert_eq!(w.startup_repo_maintenance().errors, 0);

    assert!(!temp_ended.exists(), "temporal de corrida terminada");
    assert!(!temp_own.exists(), "temporal de huérfana propia cerrada");
    assert!(!temp_missing.exists(), "temporal de corrida inexistente");
    assert!(
        std::fs::symlink_metadata(&temp_symlink).is_err(),
        "enlace simbólico debía quitarse"
    );
    assert_eq!(
        std::fs::read_to_string(symlink_target.join("safe.txt")).unwrap(),
        "intacto\n"
    );

    assert!(temp_other.is_dir(), "corrida viva de otro worker intacta");
    assert!(temp_ab.is_dir(), "temporal de a-b intacto");
    assert!(temp_bad.is_dir(), "nombre fuera del patrón intacto");
    assert!(owner_dir.join("a.git/HEAD").is_file());
    assert!(owner_dir.join("a-b.git/HEAD").is_file());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_startup_lock_held_skips_locked_repo_and_continues_with_next_repo(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin_a = tmp.path().join("origin-a");
    let origin_b = tmp.path().join("origin-b");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin_a);
    init_origin_repo(&origin_b);

    ensure_mirror(
        &repos_dir,
        &local_entry("acme/a", &origin_a, "main"),
        DEFAULT_TIMEOUT,
    )
    .unwrap();
    ensure_mirror(
        &repos_dir,
        &local_entry("acme/b", &origin_b, "main"),
        DEFAULT_TIMEOUT,
    )
    .unwrap();

    let owner_dir = repos_dir.join("acme");
    let temp_a = owner_dir.join(format!(".save-a-{}", RunId::from_uuid(Uuid::now_v7())));
    let temp_b = owner_dir.join(format!(".save-b-{}", RunId::from_uuid(Uuid::now_v7())));
    std::fs::create_dir_all(&temp_a).unwrap();
    std::fs::create_dir_all(&temp_b).unwrap();

    // Tomamos el candado de `acme/a` antes de arrancar el worker.
    let lock_a = OpenOptions::new()
        .read(true)
        .write(true)
        .open(owner_dir.join("a.lock"))
        .unwrap();
    lock_a.try_lock().unwrap();

    let mut s = setup("success", None);
    s.config.repos = registry_from(&[("acme/a", &origin_a, "main"), ("acme/b", &origin_b, "main")]);
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.repo_git_timeout = Duration::from_millis(150);

    let w = worker(&pool, s.config.clone()).await;
    drop(lock_a);

    assert!(temp_a.is_dir(), "repo con candado ocupado no se toca");
    assert!(!temp_b.exists(), "repo siguiente sí se barre");
    assert_eq!(w.startup_repo_maintenance().save_temps_removed, 1);
    assert!(w.startup_repo_maintenance().errors >= 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_startup_maintains_mirror_above_threshold_and_ignores_git_failure_or_timeout(
    pool: PgPool,
) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let ak_branch = issue_branch_name(issue_id);
    let loose_to_create = usize::try_from(MIRROR_MAINTENANCE_LOOSE_OBJECTS_THRESHOLD).unwrap() + 5;
    populate_loose_objects_on_branch(&mirror.path, &main_sha, &ak_branch, loose_to_create);
    let refs_before = all_refs(&mirror.path);

    // 1. Arranque por encima del umbral → compacta y conserva todas las refs.
    let mut s = setup("success", None);
    s.config.repos = registry_from(&[("acme/demo", &origin, "main")]);
    s.config.repos_dir = Some(repos_dir.clone());
    let w1 = worker(&pool, s.config.clone()).await;
    assert_eq!(
        w1.startup_repo_maintenance().mirrors_compacted,
        vec!["acme/demo".to_owned()]
    );
    assert_eq!(w1.startup_repo_maintenance().errors, 0);
    assert_eq!(count_objects_field(&mirror.path, "count"), 0);
    assert_eq!(all_refs(&mirror.path), refs_before);

    // 2. Segundo arranque (ya por debajo del umbral) → no vuelve a tocar `objects/pack`.
    let packs_before = list_pack_entries(&mirror.path);
    let w2 = worker(&pool, s.config.clone()).await;
    assert!(w2.startup_repo_maintenance().mirrors_compacted.is_empty());
    assert_eq!(w2.startup_repo_maintenance().errors, 0);
    assert_eq!(list_pack_entries(&mirror.path), packs_before);

    // 3. `git` falso que falla → el worker arranca igual.
    let failing_git = tmp.path().join("failing-git");
    write_executable_script(&failing_git, "#!/bin/sh\necho 'boom' >&2\nexit 1\n");
    s.config.repo_git_bin = failing_git;
    let w3 = worker(&pool, s.config.clone()).await;
    assert!(w3.startup_repo_maintenance().mirrors_compacted.is_empty());
    assert!(w3.startup_repo_maintenance().errors >= 1);

    // 4. `git` falso que excede el plazo → el worker arranca igual.
    let slow_git = tmp.path().join("slow-git");
    write_executable_script(&slow_git, "#!/bin/sh\nsleep 30\n");
    s.config.repo_git_bin = slow_git;
    s.config.repo_git_timeout = Duration::from_millis(150);
    let w4 = worker(&pool, s.config.clone()).await;
    assert!(w4.startup_repo_maintenance().mirrors_compacted.is_empty());
    assert!(w4.startup_repo_maintenance().errors >= 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_e2e_starts_with_orphan_save_temp_sweeps_it_and_next_run_saves_cleanly(
    pool: PgPool,
) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let orphan_temp = repos_dir
        .join("acme")
        .join(format!(".save-demo-{}", RunId::from_uuid(Uuid::now_v7())));
    std::fs::create_dir_all(orphan_temp.join("q")).unwrap();
    std::fs::write(orphan_temp.join("q/leftover"), "guardado interrumpido\n").unwrap();

    let mut s = setup("success", None);
    s.config.repos = registry_from(&[("acme/demo", &origin, "main")]);
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_TOUCH_PATH", "work.txt")
        .with("FAKE_TOUCH_TEXT", "guardado limpio tras barrido\n");
    s.config
        .allowed_env
        .extend(["FAKE_TOUCH_PATH", "FAKE_TOUCH_TEXT"].map(str::to_owned));

    let id = new_issue_with_repo(&pool, "Guardar tras barrido", Some("acme/demo")).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Al arrancar, el temporal huérfano ya desapareció.
    assert!(!orphan_temp.exists());
    assert_eq!(w.startup_repo_maintenance().save_temps_removed, 1);

    // La corrida siguiente clona, trabaja y guarda bien en el espejo.
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    let saved = report
        .saved_commit
        .as_deref()
        .expect("saved_commit registrado");
    let branch = issue_branch_name(id);
    assert_eq!(
        git_ok(
            &mirror.path,
            &["rev-parse", &format!("refs/heads/{branch}")]
        ),
        saved
    );
    assert_eq!(
        git_ok(&mirror.path, &["show", &format!("{saved}:work.txt")]),
        "guardado limpio tras barrido"
    );
    for entry in std::fs::read_dir(repos_dir.join("acme")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".save-"), "quedó un temporal: {name}");
    }
}
