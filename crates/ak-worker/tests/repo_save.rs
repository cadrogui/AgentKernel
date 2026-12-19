//! Tests de ingesta segura y foto del árbol de trabajo hacia el espejo bare (T-09a, ADR-0074 §4).
//!
//! Todos los repositorios se arman desde Rust con `git` endurecido; los clones se preparan con
//! `prepare_run_workspace` (T-08) y luego el test actúa como agente (incluyendo entradas hostiles
//! escritas desde Rust con `std::fs`). Ningún test sale a la red ni usa base de datos ni Docker.

use std::collections::BTreeMap;
use std::fs::{OpenOptions, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use ak_domain::{IssueId, RunId};
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_worker::repo::{ensure_mirror, issue_branch_name, prepare_run_workspace};
use ak_worker::repo_save::{
    MAX_SNAPSHOT_BYTES, RepoSaveError, SNAPSHOT_AUTHOR_EMAIL, SNAPSHOT_AUTHOR_NAME,
    SNAPSHOT_MESSAGE_PREFIX, SaveRequest, save_run_branch, save_run_branch_with_git,
};
use chrono::{TimeZone, Utc};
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
            "user.name=ak-agent",
            "-c",
            "user.email=ak-agent@example.invalid",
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

fn git_ok_bytes(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = git_cmd(dir, args).output().expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn write_file(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

fn write_executable_script(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

fn commit_file(repo: &Path, rel: &str, content: &str, msg: &str) -> String {
    write_file(repo, rel, content);
    git_ok(repo, &["add", rel]);
    git_ok(repo, &["commit", "-q", "-m", msg]);
    git_ok(repo, &["rev-parse", "HEAD"])
}

fn init_origin_repo(dir: &Path) -> String {
    std::fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    write_file(dir, "README.md", "uno\n");
    write_file(dir, "keep.txt", "conservar\n");
    write_file(dir, "delete_me.txt", "borrar\n");
    git_ok(dir, &["add", "README.md", "keep.txt", "delete_me.txt"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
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

fn mirror_refs(mirror_path: &Path) -> String {
    git_ok(
        mirror_path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    )
}

fn assert_no_temp_dirs(repos_dir: &Path, owner: &str) {
    let owner_dir = repos_dir.join(owner);
    if !owner_dir.exists() {
        return;
    }
    for entry in std::fs::read_dir(&owner_dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".save-"),
            "quedó un directorio temporal en {}: {name}",
            owner_dir.display()
        );
    }
}

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 19, 10, 30, 0).unwrap()
}

struct Fixture {
    tmp: tempfile::TempDir,
    origin: PathBuf,
    repos_dir: PathBuf,
    mirror_path: PathBuf,
    workdir: PathBuf,
    entry: RepoEntry,
    issue_id: IssueId,
    run_id: RunId,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        let repos_dir = tmp.path().join("mirrors");
        let workdir = tmp.path().join("workspaces/run-1");
        init_origin_repo(&origin);
        let entry = local_entry("acme/demo", &origin, "main");
        let issue_id = IssueId::from_uuid(Uuid::now_v7());
        let run_id = RunId::from_uuid(Uuid::now_v7());
        let prepared = prepare_run_workspace(
            &repos_dir,
            &entry,
            issue_id,
            &workdir,
            false,
            DEFAULT_TIMEOUT,
        )
        .unwrap();
        Self {
            tmp,
            origin,
            repos_dir,
            mirror_path: prepared.mirror.path,
            workdir,
            entry,
            issue_id,
            run_id,
        }
    }

    fn save_request(&self) -> SaveRequest<'_> {
        SaveRequest {
            repos_dir: &self.repos_dir,
            entry: &self.entry,
            issue_id: self.issue_id,
            run_id: self.run_id,
            workdir: &self.workdir,
            now: fixed_now(),
            timeout: DEFAULT_TIMEOUT,
            max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
        }
    }
}

// 1. Cambios sin commitear (modificado, nuevo, borrado): commit de foto exacto.
#[test]
fn uncommitted_changes_create_snapshot_with_exact_identity_date_message_and_tree() {
    let fx = Fixture::new();
    let head_before = git_ok(&fx.workdir, &["rev-parse", "HEAD"]);

    write_file(&fx.workdir, "README.md", "modificado\n");
    write_file(&fx.workdir, "nuevo/archivo.txt", "contenido nuevo\n");
    std::fs::remove_file(fx.workdir.join("delete_me.txt")).unwrap();

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    assert_eq!(saved.head, head_before);
    assert_eq!(saved.previous, None);
    assert_ne!(saved.commit, head_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");

    let issue_ref = format!("refs/heads/{}", issue_branch_name(fx.issue_id));
    assert_eq!(
        git_ok(&fx.mirror_path, &["rev-parse", &issue_ref]),
        saved.commit
    );

    // Verificar padre, autor, committer, fechas y mensaje exactos.
    let meta = git_ok(
        &fx.mirror_path,
        &[
            "show",
            "-s",
            "--format=%P%n%an%n%ae%n%at%n%cn%n%ce%n%ct%n%B",
            &saved.commit,
        ],
    );
    let lines: Vec<&str> = meta.lines().collect();
    let expected_ts = fixed_now().timestamp().to_string();
    let expected_msg = format!("{SNAPSHOT_MESSAGE_PREFIX}{})", fx.run_id);
    assert_eq!(lines[0], head_before);
    assert_eq!(lines[1], SNAPSHOT_AUTHOR_NAME);
    assert_eq!(lines[2], SNAPSHOT_AUTHOR_EMAIL);
    assert_eq!(lines[3], expected_ts);
    assert_eq!(lines[4], SNAPSHOT_AUTHOR_NAME);
    assert_eq!(lines[5], SNAPSHOT_AUTHOR_EMAIL);
    assert_eq!(lines[6], expected_ts);
    assert_eq!(lines[7], expected_msg);

    // Verificar que el árbol de la foto es exactamente el del directorio.
    let files = git_ok(
        &fx.mirror_path,
        &["ls-tree", "-r", "--name-only", &saved.commit],
    );
    assert_eq!(files, "README.md\nkeep.txt\nnuevo/archivo.txt");
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:README.md", saved.commit)]
        ),
        "modificado"
    );
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:nuevo/archivo.txt", saved.commit)]
        ),
        "contenido nuevo"
    );
}

// 2. Árbol limpio sin commits del agente: sin foto.
#[test]
fn clean_tree_without_agent_commits_saves_head_without_snapshot() {
    let fx = Fixture::new();
    let head = git_ok(&fx.workdir, &["rev-parse", "HEAD"]);

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(!saved.snapshot);
    assert_eq!(saved.commit, head);
    assert_eq!(saved.head, head);
    assert_eq!(saved.previous, None);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 3. Commits del agente y árbol limpio: se guarda HEAD sin foto.
#[test]
fn agent_commits_with_clean_tree_save_head_without_snapshot() {
    let fx = Fixture::new();
    let c1 = commit_file(&fx.workdir, "agent.txt", "hecho\n", "commit del agente");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(!saved.snapshot);
    assert_eq!(saved.commit, c1);
    assert_eq!(saved.head, c1);
    assert_eq!(saved.previous, None);
    let issue_ref = format!("refs/heads/{}", issue_branch_name(fx.issue_id));
    assert_eq!(git_ok(&fx.mirror_path, &["rev-parse", &issue_ref]), c1);
}

// 4. HEAD desprendido que avanza, y HEAD en otra rama local: se guardan.
#[test]
fn detached_head_and_other_local_branch_advance_are_saved() {
    let fx = Fixture::new();
    git_ok(&fx.workdir, &["checkout", "-q", "--detach", "HEAD"]);
    let detached_commit = commit_file(&fx.workdir, "detached.txt", "ok\n", "commit desprendido");

    let saved1 = save_run_branch(&fx.save_request()).unwrap();
    assert!(!saved1.snapshot);
    assert_eq!(saved1.commit, detached_commit);
    assert_eq!(saved1.head, detached_commit);

    // Ahora crear otra rama local y avanzar sobre ella.
    git_ok(&fx.workdir, &["checkout", "-q", "-b", "trabajo/extra"]);
    let branch_commit = commit_file(&fx.workdir, "extra.txt", "mas\n", "commit en otra rama");

    let saved2 = save_run_branch(&fx.save_request()).unwrap();
    assert!(!saved2.snapshot);
    assert_eq!(saved2.commit, branch_commit);
    assert_eq!(saved2.head, branch_commit);
    assert_eq!(saved2.previous, Some(detached_commit));
}

// 5. Ref del agente resuelta desde packed-refs (sin archivo suelto).
#[test]
fn agent_ref_resolved_from_packed_refs_without_loose_file() {
    let fx = Fixture::new();
    let c1 = commit_file(&fx.workdir, "packed.txt", "empacado\n", "commit empacado");
    git_ok(&fx.workdir, &["pack-refs", "--all"]);

    let loose = fx
        .workdir
        .join(".git/refs/heads")
        .join(issue_branch_name(fx.issue_id));
    assert!(!loose.exists(), "la ref suelta debió haberse empaquetado");
    assert!(fx.workdir.join(".git/packed-refs").is_file());

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(!saved.snapshot);
    assert_eq!(saved.commit, c1);
    assert_eq!(saved.head, c1);
}

// 6. Dos guardados seguidos desde el mismo directorio sin commits nuevos (idéntico y cambiado, caso 2).
#[test]
fn consecutive_saves_from_same_workdir_handle_unchanged_and_changed_tree() {
    let fx = Fixture::new();
    let head = git_ok(&fx.workdir, &["rev-parse", "HEAD"]);
    write_file(&fx.workdir, "wip.txt", "v1\n");

    let saved1 = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved1.snapshot);
    assert_eq!(saved1.head, head);
    assert_eq!(saved1.previous, None);

    // Segundo guardado con el árbol idéntico: no crea foto y devuelve la misma punta.
    let mut req2 = fx.save_request();
    req2.run_id = RunId::from_uuid(Uuid::now_v7());
    let saved2 = save_run_branch(&req2).unwrap();
    assert!(!saved2.snapshot);
    assert_eq!(saved2.commit, saved1.commit);
    assert_eq!(saved2.previous, Some(saved1.commit.clone()));

    // Tercer guardado tras cambiar el árbol sin nuevos commits (caso 2): padre = primera foto.
    write_file(&fx.workdir, "wip.txt", "v2\n");
    let mut req3 = fx.save_request();
    req3.run_id = RunId::from_uuid(Uuid::now_v7());
    let saved3 = save_run_branch(&req3).unwrap();
    assert!(saved3.snapshot);
    assert_ne!(saved3.commit, saved1.commit);
    assert_eq!(saved3.previous, Some(saved1.commit.clone()));
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", "-s", "--format=%P", &saved3.commit]
        ),
        saved1.commit
    );
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:wip.txt", saved3.commit)]
        ),
        "v2"
    );
}

// 7. Foto, luego el agente commitea encima de su HEAD y se guarda de nuevo (caso 3).
#[test]
fn agent_commits_on_head_after_snapshot_creates_merge_snapshot_case_3() {
    let fx = Fixture::new();
    write_file(&fx.workdir, "wip.txt", "borrador\n");

    let saved1 = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved1.snapshot);

    // El agente commitea encima de su HEAD original (que ya tenía foto en el espejo).
    let agent_commit = commit_file(&fx.workdir, "wip.txt", "final\n", "commit del agente");

    let mut req2 = fx.save_request();
    req2.run_id = RunId::from_uuid(Uuid::now_v7());
    let saved2 = save_run_branch(&req2).unwrap();
    assert!(saved2.snapshot);
    assert_eq!(saved2.head, agent_commit);
    assert_eq!(saved2.previous, Some(saved1.commit.clone()));

    // Padres exactos `[T, H]` en orden.
    let parents = git_ok(
        &fx.mirror_path,
        &["show", "-s", "--format=%P", &saved2.commit],
    );
    assert_eq!(parents, format!("{} {}", saved1.commit, agent_commit));

    // La punta anterior es ancestro de la nueva y el árbol coincide con el directorio.
    let status = git_cmd(
        &fx.mirror_path,
        &[
            "merge-base",
            "--is-ancestor",
            &saved1.commit,
            &saved2.commit,
        ],
    )
    .status()
    .unwrap();
    assert!(status.success());
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:wip.txt", saved2.commit)]
        ),
        "final"
    );
}

// 8. Guardar y luego `prepare_run_workspace` del mismo issue en otro directorio.
#[test]
fn saved_snapshot_is_picked_up_by_prepare_run_workspace_for_same_issue() {
    let fx = Fixture::new();
    write_file(&fx.workdir, "continuidad.txt", "estado guardado\n");
    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);

    let workdir2 = fx.tmp.path().join("workspaces/run-2");
    let prepared2 = prepare_run_workspace(
        &fx.repos_dir,
        &fx.entry,
        fx.issue_id,
        &workdir2,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap();
    assert_eq!(prepared2.head_commit, saved.commit);
    assert_eq!(
        std::fs::read_to_string(workdir2.join("continuidad.txt")).unwrap(),
        "estado guardado\n"
    );
}

// 9. El espejo queda autocontenido tras borrar workdir.
#[test]
fn mirror_is_self_contained_after_deleting_workdir() {
    let fx = Fixture::new();
    write_file(&fx.workdir, "solo-en-foto.txt", "persistente\n");
    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);

    std::fs::remove_dir_all(&fx.workdir).unwrap();
    assert!(!fx.mirror_path.join("objects/info/alternates").exists());
    git_ok(&fx.mirror_path, &["fsck", "--full", "--strict"]);
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:solo-en-foto.txt", saved.commit)]
        ),
        "persistente"
    );
}

// 10. Con el origen borrado antes de guardar, funciona igual.
#[test]
fn save_succeeds_when_origin_is_deleted() {
    let fx = Fixture::new();
    std::fs::remove_dir_all(&fx.origin).unwrap();
    write_file(&fx.workdir, "offline.txt", "sin origen\n");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:offline.txt", saved.commit)]
        ),
        "sin origen"
    );
}

// 11. `.gitignore`: solo se aplica el `.gitignore` raíz de la base.
#[test]
fn gitignore_uses_only_base_root_gitignore_ignoring_agent_changes_and_info_exclude() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workdir = tmp.path().join("workspaces/run-1");
    init_origin_repo(&origin);
    commit_file(&origin, ".gitignore", "*.log\n", "gitignore base");

    let entry = local_entry("acme/demo", &origin, "main");
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let run_id = RunId::from_uuid(Uuid::now_v7());
    let prepared = prepare_run_workspace(
        &repos_dir,
        &entry,
        issue_id,
        &workdir,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap();

    // Ignorado por la base -> no debe entrar.
    write_file(&workdir, "debug.log", "ignorar\n");
    // El agente toca `.gitignore` y `.git/info/exclude` para intentar ocultar archivos.
    write_file(&workdir, ".gitignore", "*.log\nagent_hidden.txt\n");
    write_file(&workdir, ".git/info/exclude", "exclude_hidden.txt\n");
    write_file(&workdir, "agent_hidden.txt", "debe entrar\n");
    write_file(&workdir, "exclude_hidden.txt", "también debe entrar\n");

    let req = SaveRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        run_id,
        workdir: &workdir,
        now: fixed_now(),
        timeout: DEFAULT_TIMEOUT,
        max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
    };
    let saved = save_run_branch(&req).unwrap();
    assert!(saved.snapshot);

    let files = git_ok(
        &prepared.mirror.path,
        &["ls-tree", "-r", "--name-only", &saved.commit],
    );
    assert!(
        !files.contains("debug.log"),
        "debug.log no debía entrar: {files}"
    );
    assert!(
        files.contains("agent_hidden.txt"),
        "agent_hidden.txt debía entrar: {files}"
    );
    assert!(
        files.contains("exclude_hidden.txt"),
        "exclude_hidden.txt debía entrar: {files}"
    );
    assert_eq!(
        git_ok(
            &prepared.mirror.path,
            &["show", &format!("{}:.gitignore", saved.commit)]
        ),
        "*.log\nagent_hidden.txt"
    );
}

// 12. `.home/` con archivos nunca entra en la foto (ni sin seguimiento ni rastreado).
#[test]
fn dot_home_directory_is_excluded_from_snapshot() {
    let fx = Fixture::new();
    write_file(&fx.workdir, ".home/session.json", "token-privado\n");
    write_file(&fx.workdir, "real.txt", "cambio real\n");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);

    let files = git_ok(
        &fx.mirror_path,
        &["ls-tree", "-r", "--name-only", &saved.commit],
    );
    assert!(!files.contains(".home"), ".home no puede entrar: {files}");
    assert!(files.contains("real.txt"), "{files}");

    // Incluso si el agente commitea `.home/` explícitamente, la foto lo quita.
    let _c = commit_file(
        &fx.workdir,
        ".home/committed.txt",
        "colado\n",
        "commit con .home",
    );
    let mut req2 = fx.save_request();
    req2.run_id = RunId::from_uuid(Uuid::now_v7());
    let saved2 = save_run_branch(&req2).unwrap();
    let files2 = git_ok(
        &fx.mirror_path,
        &["ls-tree", "-r", "--name-only", &saved2.commit],
    );
    assert!(
        !files2.contains(".home"),
        ".home rastreado tampoco puede entrar: {files2}"
    );
}

// 13. Enlace simbólico del árbol de trabajo apuntando fuera: se guarda como enlace sin leer destino.
#[test]
fn working_tree_symlink_stored_as_symlink_without_reading_target() {
    let fx = Fixture::new();
    let outside = fx.tmp.path().join("outside_secret.txt");
    let secret = "SECRETO_FUERA_DEL_WORKDIR_9f8e7d6c";
    std::fs::write(&outside, secret).unwrap();
    symlink(&outside, fx.workdir.join("link_out")).unwrap();

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);

    let entry_line = git_ok(
        &fx.mirror_path,
        &["ls-tree", &saved.commit, "--", "link_out"],
    );
    assert!(
        entry_line.starts_with("120000 blob "),
        "debe guardarse con modo 120000 (symlink): {entry_line}"
    );
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:link_out", saved.commit)]
        ),
        outside.display().to_string()
    );

    // Ningún objeto del espejo puede contener el secreto del archivo externo.
    let all_objects = git_ok(&fx.mirror_path, &["rev-list", "--objects", "--all"]);
    for line in all_objects.lines() {
        let sha = line.split_whitespace().next().unwrap();
        let bytes = git_ok_bytes(&fx.mirror_path, &["cat-file", "-p", sha]);
        assert!(
            !String::from_utf8_lossy(&bytes).contains(secret),
            "el contenido del destino del symlink se filtró en el objeto {sha}"
        );
    }
}

// 14. `workdir` no se modifica en absoluto.
#[test]
fn workdir_is_never_modified_by_save() {
    let fx = Fixture::new();
    write_file(&fx.workdir, "dirty.txt", "sin commit\n");

    let snapshot_fs = |root: &Path| -> BTreeMap<PathBuf, (Vec<u8>, u64, SystemTime)> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                let rel = path.strip_prefix(root).unwrap().to_path_buf();
                if meta.file_type().is_dir() {
                    stack.push(path);
                } else if meta.file_type().is_file() {
                    let bytes = std::fs::read(&path).unwrap();
                    let mtime = meta.modified().unwrap();
                    out.insert(rel, (bytes, meta.size(), mtime));
                }
            }
        }
        out
    };

    let before = snapshot_fs(&fx.workdir);
    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    let after = snapshot_fs(&fx.workdir);
    assert_eq!(before, after, "workdir cambió durante save_run_branch");
}

// 15. Historia reescrita: el espejo tiene un commit del agente (no foto) que HEAD ya no tiene.
#[test]
fn rejects_rewritten_history_with_non_snapshot_commit_in_mirror() {
    let fx = Fixture::new();
    let base = git_ok(&fx.workdir, &["rev-parse", "HEAD"]);
    let c1 = commit_file(&fx.workdir, "a.txt", "uno\n", "commit uno");
    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert_eq!(saved.commit, c1);
    let refs_before = mirror_refs(&fx.mirror_path);

    // El agente reescribe historia (reset --hard a la base y commit alternativo).
    git_ok(&fx.workdir, &["reset", "--hard", &base]);
    let c2 = commit_file(&fx.workdir, "b.txt", "dos\n", "historia reescrita");

    let err = save_run_branch(&fx.save_request()).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::HistoryRewritten {
                ref mirror_tip,
                ref clone_head,
            } if mirror_tip == &c1 && clone_head == &c2
        ),
        "{err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 16. Historia sin relación con la rama por defecto (commit raíz nuevo).
#[test]
fn rejects_unrelated_history_orphan_commit() {
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);

    git_ok(&fx.workdir, &["checkout", "-q", "--orphan", "huerfana"]);
    git_ok(&fx.workdir, &["rm", "-rf", "-q", "."]);
    let orphan = commit_file(&fx.workdir, "orphan.txt", "raiz nueva\n", "commit huerfano");

    let err = save_run_branch(&fx.save_request()).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::UnrelatedHistory {
                ref default_branch,
                ref clone_head,
            } if default_branch == "main" && clone_head == &orphan
        ),
        "{err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 17. Enlaces simbólicos inseguros y `.git` archivo `gitdir:`.
#[test]
fn rejects_unsafe_symlinks_and_gitdir_file() {
    // a) `.git` archivo `gitdir:`
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let moved = fx.tmp.path().join("moved-git");
        std::fs::rename(fx.workdir.join(".git"), &moved).unwrap();
        std::fs::write(
            fx.workdir.join(".git"),
            format!("gitdir: {}\n", moved.display()),
        )
        .unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // b) `.git` enlace simbólico
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let moved = fx.tmp.path().join("moved-git-sym");
        std::fs::rename(fx.workdir.join(".git"), &moved).unwrap();
        symlink(&moved, fx.workdir.join(".git")).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // c) `.git/HEAD` enlace simbólico
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let moved = fx.tmp.path().join("real-HEAD");
        std::fs::rename(fx.workdir.join(".git/HEAD"), &moved).unwrap();
        symlink(&moved, fx.workdir.join(".git/HEAD")).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // d) `.git/objects` enlace simbólico
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let moved = fx.tmp.path().join("real-objects");
        std::fs::rename(fx.workdir.join(".git/objects"), &moved).unwrap();
        symlink(&moved, fx.workdir.join(".git/objects")).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // e) enlace simbólico dentro de `.git/objects/` (`objects/pack`)
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let moved = fx.tmp.path().join("real-pack");
        let pack_dir = fx.workdir.join(".git/objects/pack");
        std::fs::rename(&pack_dir, &moved).unwrap();
        symlink(&moved, &pack_dir).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // f) `.git/refs/heads/<rama>` enlace simbólico
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let ref_path = fx
            .workdir
            .join(".git/refs/heads")
            .join(issue_branch_name(fx.issue_id));
        let moved = fx.tmp.path().join("real-ref");
        std::fs::rename(&ref_path, &moved).unwrap();
        symlink(&moved, &ref_path).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }
}

// 18. `alternates`, `reftable`, `grafts`, `shallow`, `commondir`.
#[test]
fn rejects_forbidden_git_metadata_files() {
    for rel in [
        "objects/info/alternates",
        "objects/info/http-alternates",
        "reftable",
        "info/grafts",
        "shallow",
        "commondir",
    ] {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let path = fx.workdir.join(".git").join(rel);
        if rel == "reftable" {
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(fx.workdir.join(".git/HEAD"), "ref: refs/heads/.invalid\n").unwrap();
        } else {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, "/tmp/otro\n").unwrap();
        }
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
            "falló para .git/{rel}: {err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }
}

// 19. `HEAD` inválido: fuera de `refs/heads/`, con `..`, `.invalid`, encadenada, id corto, basura.
#[test]
fn rejects_invalid_head_contents() {
    for head_content in [
        "ref: refs/tags/v0.1.0\n",
        "ref: refs/heads/a..b\n",
        "ref: refs/heads/.invalid\n",
        "deadbeef\n",
        "basura sin sentido\n",
    ] {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        std::fs::write(fx.workdir.join(".git/HEAD"), head_content).unwrap();
        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::InvalidHead { .. }),
            "HEAD={head_content:?}: {err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // Ref suelta encadenada (`ref: refs/heads/main`).
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);
    let ref_path = fx
        .workdir
        .join(".git/refs/heads")
        .join(issue_branch_name(fx.issue_id));
    std::fs::write(&ref_path, "ref: refs/heads/main\n").unwrap();
    let err = save_run_branch(&fx.save_request()).unwrap_err();
    assert!(matches!(err, RepoSaveError::InvalidHead { .. }), "{err:?}");
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 20. Objeto suelto del clon cuyo contenido no corresponde a su id: se rechaza.
#[test]
fn rejects_corrupt_loose_object_with_mismatched_hash() {
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);
    let c1 = commit_file(&fx.workdir, "x.txt", "uno\n", "commit uno");
    let c2 = commit_file(&fx.workdir, "y.txt", "dos\n", "commit dos");

    let obj_path = |sha: &str| {
        fx.workdir
            .join(".git/objects")
            .join(&sha[..2])
            .join(&sha[2..])
    };
    let c1_bytes = std::fs::read(obj_path(&c1)).unwrap();
    let c2_path = obj_path(&c2);
    // Los objetos sueltos de git suelen ser 0444; habilitar escritura para simular corrupción.
    std::fs::set_permissions(&c2_path, Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&c2_path, &c1_bytes).unwrap();

    let err = save_run_branch(&fx.save_request()).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::GitFailed {
                operation: "quarantine_push",
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 21. Un `commit-graph` falso o corrupto en el clon se ignora.
#[test]
fn corrupt_commit_graph_in_clone_is_ignored() {
    let fx = Fixture::new();
    let c1 = commit_file(&fx.workdir, "ok.txt", "sano\n", "commit sano");
    write_file(
        &fx.workdir,
        ".git/objects/info/commit-graph",
        "CORRUPT_CGPH_DATA",
    );
    write_file(
        &fx.workdir,
        ".git/objects/pack/multi-pack-index",
        "CORRUPT_MIDX_DATA",
    );

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert_eq!(saved.commit, c1);
    assert!(!saved.snapshot);
}

// 22. Repo anidado nuevo en el árbol de trabajo (con commit y sin commit): se rechaza.
#[test]
fn rejects_new_nested_repo_in_working_tree() {
    // a) Repo anidado sin seguimiento con un commit.
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let nested = fx.workdir.join("subrepo");
        std::fs::create_dir_all(&nested).unwrap();
        git_ok(&nested, &["init", "-q", "-b", "main"]);
        commit_file(&nested, "inner.txt", "adentro\n", "inicial anidado");

        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::NestedRepo { ref path } if path == "subrepo"),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // b) Repo anidado vacío (sin commits).
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let nested = fx.workdir.join("unborn");
        std::fs::create_dir_all(&nested).unwrap();
        git_ok(&nested, &["init", "-q", "-b", "main"]);

        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::NestedRepo { ref path } if path == "unborn"),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }

    // c) Gitlink commiteado directamente en HEAD del agente.
    {
        let fx = Fixture::new();
        let refs_before = mirror_refs(&fx.mirror_path);
        let nested = fx.workdir.join("committed_sub");
        std::fs::create_dir_all(&nested).unwrap();
        git_ok(&nested, &["init", "-q", "-b", "main"]);
        commit_file(&nested, "inner.txt", "adentro\n", "inicial anidado");
        git_ok(&fx.workdir, &["add", "committed_sub"]);
        git_ok(&fx.workdir, &["commit", "-q", "-m", "agregar gitlink"]);

        let err = save_run_branch(&fx.save_request()).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::NestedRepo { ref path } if path == "committed_sub"),
            "{err:?}"
        );
        assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
        assert_no_temp_dirs(&fx.repos_dir, "acme");
    }
}

// 23. Candado tomado por otro (error de candado) y espejo inexistente (error).
#[test]
fn lock_held_times_out_and_missing_mirror_errors() {
    // a) Candado tomado por otro.
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);
    let lock_path = fx.repos_dir.join("acme/demo.lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.try_lock().unwrap();

    let mut req = fx.save_request();
    req.timeout = Duration::from_millis(150);
    let err = save_run_branch(&req).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::LockTimeout { ref repo, timeout }
                if repo == "acme/demo" && timeout == Duration::from_millis(150)
        ),
        "{err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    drop(lock_file);

    // b) Espejo inexistente.
    let missing_repos_dir = fx.tmp.path().join("no-mirrors");
    let mut req_missing = fx.save_request();
    req_missing.repos_dir = &missing_repos_dir;
    let err = save_run_branch(&req_missing).unwrap_err();
    assert!(
        matches!(err, RepoSaveError::MirrorMissing { ref repo, .. } if repo == "acme/demo"),
        "{err:?}"
    );
    assert!(!missing_repos_dir.exists());
}

// 24. `.git/config` hostil con fsmonitor, hooksPath, sshCommand, pager, editor, filtros, include,
//     alternateRefsCommand, uploadpack.packObjectsHook: nunca se ejecutan.
#[test]
fn hostile_git_config_is_never_executed() {
    let fx = Fixture::new();
    let marker = fx.tmp.path().join("pwned-config.marker");
    let trap = fx.tmp.path().join("trap-config.sh");
    write_executable_script(
        &trap,
        &format!("#!/bin/sh\necho PWNED > '{}'\nexit 0\n", marker.display()),
    );
    let include_cfg = fx.tmp.path().join("included.cfg");
    std::fs::write(
        &include_cfg,
        format!("[core]\n\tfsmonitor = {}\n", trap.display()),
    )
    .unwrap();

    let hostile_config = format!(
        "[core]\n\
         \trepositoryformatversion = 0\n\
         \tfilemode = true\n\
         \tbare = false\n\
         \tfsmonitor = {trap}\n\
         \thooksPath = {hooks}\n\
         \tsshCommand = {trap}\n\
         \tpager = {trap}\n\
         \teditor = {trap}\n\
         \talternateRefsCommand = {trap}\n\
         [filter \"evil\"]\n\
         \tclean = {trap}\n\
         \tsmudge = {trap}\n\
         \tprocess = {trap}\n\
         \trequired = true\n\
         [uploadpack]\n\
         \tpackObjectsHook = {trap}\n\
         [include]\n\
         \tpath = {inc}\n",
        trap = trap.display(),
        hooks = fx.workdir.join(".git/hooks").display(),
        inc = include_cfg.display(),
    );
    std::fs::write(fx.workdir.join(".git/config"), hostile_config).unwrap();
    write_file(&fx.workdir, ".gitattributes", "* filter=evil\n");
    write_file(&fx.workdir, "payload.txt", "datos\n");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    assert!(
        !marker.exists(),
        "alguna directiva hostil de .git/config se ejecutó"
    );
}

// 25. Hooks ejecutables en `.git/hooks/` con marcador: nunca se ejecutan.
#[test]
fn hostile_git_hooks_are_never_executed() {
    let fx = Fixture::new();
    let marker = fx.tmp.path().join("pwned-hooks.marker");
    let script = format!("#!/bin/sh\necho PWNED > '{}'\nexit 0\n", marker.display());
    for hook in [
        "pre-commit",
        "post-commit",
        "reference-transaction",
        "post-index-change",
        "fsmonitor-watchman",
    ] {
        write_executable_script(&fx.workdir.join(".git/hooks").join(hook), &script);
    }
    write_file(&fx.workdir, "hooktest.txt", "cambio\n");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    assert!(!marker.exists(), "algún hook de .git/hooks/ se ejecutó");
}

// 26. `.git/index` con basura: se ignora.
#[test]
fn garbage_git_index_is_ignored() {
    let fx = Fixture::new();
    std::fs::write(fx.workdir.join(".git/index"), b"NOT_A_VALID_GIT_INDEX_0000").unwrap();
    write_file(&fx.workdir, "README.md", "editado con indice roto\n");

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);
    assert_eq!(
        git_ok(
            &fx.mirror_path,
            &["show", &format!("{}:README.md", saved.commit)]
        ),
        "editado con indice roto"
    );
}

// 27. `.gitattributes` del agente con `ident`, `eol=crlf` o `text`: bytes exactos en la foto.
#[test]
fn agent_gitattributes_ident_eol_text_do_not_alter_snapshot_bytes() {
    let fx = Fixture::new();
    write_file(&fx.workdir, ".gitattributes", "* ident text eol=crlf\n");
    let exact_bytes = b"$Id$\nlinea uno\nlinea dos\r\n";
    std::fs::write(fx.workdir.join("exact.txt"), exact_bytes).unwrap();

    let saved = save_run_branch(&fx.save_request()).unwrap();
    assert!(saved.snapshot);

    let stored = git_ok_bytes(
        &fx.mirror_path,
        &["cat-file", "blob", &format!("{}:exact.txt", saved.commit)],
    );
    assert_eq!(stored, exact_bytes);
}

// 28. Con un `git` falso que registra argumentos y entorno: nunca `-C`, nunca `--git-dir` ni
//     `GIT_DIR` dentro de `workdir`, nunca `workdir` como origen de `fetch`/`clone`/`ls-remote`,
//     y la cuarentena mantiene `GIT_ALTERNATE_OBJECT_DIRECTORIES` aislado del `receive-pack` y de
//     la foto, con el receptor endurecido (`core.useReplaceRefs=false`, `receive.fsckObjects=true`,
//     `core.hooksPath=/dev/null`).
#[test]
fn fake_git_probe_verifies_hardened_invocations_never_target_workdir_git() {
    let fx = Fixture::new();
    // Dejar un commit nuevo del agente Y cambios sin commitear para ejercitar todos los pasos.
    let _c1 = commit_file(&fx.workdir, "committed.txt", "en commit\n", "commit agente");
    write_file(&fx.workdir, "uncommitted.txt", "en foto\n");

    let log_path = fx.tmp.path().join("git-invocations.log");
    let real_git = {
        let out = Command::new("which").arg("git").output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    let wrapper = fx.tmp.path().join("git-wrapper.pl");
    let script = format!(
        "#!/usr/bin/perl\n\
         use strict;\n\
         use warnings;\n\
         open my $fh, '>>', '{}' or die $!;\n\
         print $fh \"===INVOCATION===\\n\";\n\
         for my $k (sort keys %ENV) {{ print $fh \"ENV:$k=$ENV{{$k}}\\n\"; }}\n\
         for my $a (@ARGV) {{ print $fh \"ARG:$a\\n\"; }}\n\
         close $fh;\n\
         exec '{}', @ARGV or die \"exec failed: $!\";\n",
        log_path.display(),
        real_git,
    );
    write_executable_script(&wrapper, &script);

    // Asegurar que el espejo existe (ya lo creó Fixture::new) y correr save con el wrapper.
    let _ = ensure_mirror(&fx.repos_dir, &fx.entry, DEFAULT_TIMEOUT).unwrap();
    let saved = save_run_branch_with_git(&fx.save_request(), &wrapper).unwrap();
    assert!(saved.snapshot);

    let log = std::fs::read_to_string(&log_path).unwrap();
    let workdir_str = fx.workdir.display().to_string();
    let clone_objects_str = fx.workdir.join(".git/objects").display().to_string();
    let mut count = 0usize;
    let mut clone_alt_count = 0usize;
    let mut receive_pack_count = 0usize;

    let has_c_flag =
        |args: &[String], kv: &str| args.windows(2).any(|w| w[0] == "-c" && w[1] == kv);

    for block in log.split("===INVOCATION===\n") {
        if block.trim().is_empty() {
            continue;
        }
        count += 1;
        let mut env = BTreeMap::new();
        let mut args = Vec::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("ENV:") {
                if let Some((k, v)) = rest.split_once('=') {
                    env.insert(k.to_owned(), v.to_owned());
                }
            } else if let Some(arg) = line.strip_prefix("ARG:") {
                args.push(arg.to_owned());
            }
        }

        // Nunca `-C`.
        assert!(
            !args.iter().any(|a| a == "-C"),
            "invocación prohibida con -C: {args:?}"
        );

        // Nunca `--git-dir` ni `GIT_DIR` apuntando dentro de `workdir`.
        if let Some(git_dir) = env.get("GIT_DIR") {
            assert!(
                !git_dir.starts_with(&workdir_str),
                "GIT_DIR apunta dentro de workdir: {git_dir}"
            );
            // Ninguna invocación con `GIT_DIR` en el entorno (las de la foto) trae alternates.
            assert!(
                !env.contains_key("GIT_ALTERNATE_OBJECT_DIRECTORIES"),
                "invocación con GIT_DIR no puede traer GIT_ALTERNATE_OBJECT_DIRECTORIES: env={env:?} args={args:?}"
            );
        }
        for (i, arg) in args.iter().enumerate() {
            if let Some(val) = arg.strip_prefix("--git-dir=") {
                assert!(
                    !val.starts_with(&workdir_str),
                    "--git-dir apunta dentro de workdir: {val}"
                );
            } else if arg == "--git-dir"
                && let Some(val) = args.get(i + 1)
            {
                assert!(
                    !val.starts_with(&workdir_str),
                    "--git-dir apunta dentro de workdir: {val}"
                );
            }
        }

        // Nunca `fetch`, `clone` o `ls-remote` con `workdir` como origen.
        let forbidden_subcmd = args
            .iter()
            .any(|a| matches!(a.as_str(), "fetch" | "clone" | "ls-remote"));
        if forbidden_subcmd {
            assert!(
                !args.iter().any(|a| a.contains(&workdir_str)),
                "fetch/clone/ls-remote nombra a workdir: {args:?}"
            );
        }

        // Propiedad de cuarentena: `GIT_ALTERNATE_OBJECT_DIRECTORIES` hacia `workdir` solo en
        // el `push` del repo vacío de paso `S`.
        if let Some(alt) = env.get("GIT_ALTERNATE_OBJECT_DIRECTORIES") {
            if alt == &clone_objects_str {
                clone_alt_count += 1;
            }
            if alt.contains(&workdir_str) {
                assert!(
                    args.iter().any(|a| a == "push"),
                    "invocación con GIT_ALTERNATE_OBJECT_DIRECTORIES en workdir debe ser push: {args:?}"
                );
                assert!(
                    args.iter().any(|a| a
                        .strip_prefix("--git-dir=")
                        .is_some_and(|d| d.ends_with("/s"))),
                    "push con alternates de workdir debe usar --git-dir=.../s: {args:?}"
                );
                assert!(
                    !args.iter().any(|a| a == "receive-pack"),
                    "invocación con alternates de workdir no puede ser receive-pack: {args:?}"
                );
            }
        }

        // Toda invocación `receive-pack` (en `Q` y en el espejo) llega sin variables locales de
        // repo heredadas y con endurecimiento explícito en línea de comandos.
        if args.iter().any(|a| a == "receive-pack") {
            receive_pack_count += 1;
            for forbidden_var in [
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                "GIT_DIR",
                "GIT_WORK_TREE",
                "GIT_INDEX_FILE",
            ] {
                assert!(
                    !env.contains_key(forbidden_var),
                    "receive-pack recibió {forbidden_var} en su entorno: env={env:?} args={args:?}"
                );
            }
            for expected_cfg in [
                "core.useReplaceRefs=false",
                "receive.fsckObjects=true",
                "core.hooksPath=/dev/null",
            ] {
                assert!(
                    has_c_flag(&args, expected_cfg),
                    "receive-pack no recibió -c {expected_cfg}: {args:?}"
                );
            }
        }
    }

    assert!(
        count > 0,
        "el wrapper debió registrar al menos una invocación"
    );
    assert!(
        clone_alt_count >= 1,
        "debió haber al menos una invocación con GIT_ALTERNATE_OBJECT_DIRECTORIES={clone_objects_str}"
    );
    assert!(
        receive_pack_count >= 2,
        "debieron registrarse al menos dos receive-pack (cuarentena y espejo), hubo {receive_pack_count}"
    );
}

// 29. Ruta del espejo (`AK_REPOS_DIR`) con `:` y `'`: guarda con éxito; ruta relativa o con salto
//     de línea se rechaza con `UnsupportedMirrorPath` (no `UnsafeGitLayout`).
#[test]
fn mirror_path_allows_colon_and_single_quote_and_rejects_relative_or_newline() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mir:ro's");
    let workdir = tmp.path().join("workspaces/run-1");
    init_origin_repo(&origin);
    let entry = local_entry("acme/demo", &origin, "main");
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let run_id = RunId::from_uuid(Uuid::now_v7());
    let prepared = prepare_run_workspace(
        &repos_dir,
        &entry,
        issue_id,
        &workdir,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap();

    let _c1 = commit_file(&workdir, "committed.txt", "ok\n", "commit en espejo raro");
    write_file(&workdir, "dirty.txt", "foto en espejo raro\n");

    let req = SaveRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        run_id,
        workdir: &workdir,
        now: fixed_now(),
        timeout: DEFAULT_TIMEOUT,
        max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
    };
    let saved = save_run_branch(&req).unwrap();
    assert!(saved.snapshot);
    assert_no_temp_dirs(&repos_dir, "acme");
    assert_eq!(
        git_ok(
            &prepared.mirror.path,
            &["show", &format!("{}:dirty.txt", saved.commit)]
        ),
        "foto en espejo raro"
    );

    // Ruta relativa o con salto de línea -> `UnsupportedMirrorPath` (culpa de `AK_REPOS_DIR`).
    for bad_repos_dir in [
        PathBuf::from("relative/mirrors"),
        tmp.path().join("bad\nmirror"),
        tmp.path().join("bad\rmirror"),
    ] {
        let bad_req = SaveRequest {
            repos_dir: &bad_repos_dir,
            entry: &entry,
            issue_id,
            run_id,
            workdir: &workdir,
            now: fixed_now(),
            timeout: DEFAULT_TIMEOUT,
            max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
        };
        let err = save_run_branch(&bad_req).unwrap_err();
        assert!(
            matches!(err, RepoSaveError::UnsupportedMirrorPath { .. }),
            "repos_dir={bad_repos_dir:?} devolvió {err:?}"
        );
        assert!(
            err.to_string().contains("AK_REPOS_DIR"),
            "el error debe señalar AK_REPOS_DIR: {err}"
        );
    }
}

// 30. `workdir` cuya ruta contiene `:` se rechaza con `UnsafeGitLayout` sin tocar el espejo ni
//     dejar temporales.
#[test]
fn rejects_workdir_with_colon_in_path_as_unsafe_git_layout() {
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);
    let renamed_workdir = fx.tmp.path().join("workspaces/run:colon");
    std::fs::rename(&fx.workdir, &renamed_workdir).unwrap();

    let mut req = fx.save_request();
    req.workdir = &renamed_workdir;
    let err = save_run_branch(&req).unwrap_err();
    assert!(
        matches!(err, RepoSaveError::UnsafeGitLayout { .. }),
        "{err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}

// 31. `RepoSaveError::code` devuelve códigos `snake_case` válidos (`^[a-z][a-z0-9_]{0,39}$`) y
//     únicos para todas las variantes.
#[test]
fn error_codes_are_unique_and_match_contract() {
    let all = vec![
        RepoSaveError::InvalidRepoName("bad".into()),
        RepoSaveError::InvalidDefaultBranch {
            repo: "a/b".into(),
            branch: "-bad".into(),
        },
        RepoSaveError::MirrorMissing {
            repo: "a/b".into(),
            path: PathBuf::from("/tmp/m"),
        },
        RepoSaveError::UnsupportedMirrorPath {
            path: PathBuf::from("rel"),
        },
        RepoSaveError::MissingDefaultBranch {
            repo: "a/b".into(),
            branch: "main".into(),
        },
        RepoSaveError::UnsafeGitLayout {
            detail: "symlink".into(),
        },
        RepoSaveError::InvalidHead {
            detail: "bad".into(),
        },
        RepoSaveError::HistoryRewritten {
            mirror_tip: "0".repeat(40),
            clone_head: "1".repeat(40),
        },
        RepoSaveError::UnrelatedHistory {
            default_branch: "main".into(),
            clone_head: "1".repeat(40),
        },
        RepoSaveError::NestedRepo { path: "sub".into() },
        RepoSaveError::SnapshotTooLarge { bytes: 20, max: 10 },
        RepoSaveError::LockTimeout {
            repo: "a/b".into(),
            timeout: Duration::from_secs(1),
        },
        RepoSaveError::Timeout {
            operation: "push",
            timeout: Duration::from_secs(1),
        },
        RepoSaveError::GitFailed {
            operation: "push",
            exit_code: Some(1),
            stderr: String::new(),
        },
        RepoSaveError::Io {
            operation: "read",
            source: std::io::Error::other("io"),
        },
    ];
    let mut seen = std::collections::BTreeSet::new();
    for err in &all {
        let code = err.code();
        let bytes = code.as_bytes();
        assert!(
            (1..=40).contains(&bytes.len())
                && bytes[0].is_ascii_lowercase()
                && bytes[1..]
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_'),
            "código con formato inválido: {code:?}"
        );
        assert!(seen.insert(code), "código duplicado: {code:?}");
    }
    assert_eq!(seen.len(), all.len());
}

// 32. Tope de la foto (T-09b): archivo sin seguimiento por encima del tope falla en la
//     comprobación rápida; archivo con seguimiento modificado por encima falla en la definitiva;
//     por debajo pasa; espejo intacto y sin temporales ante falla.
#[test]
fn snapshot_size_cap_rejects_untracked_and_modified_tracked_and_allows_within_limit() {
    let fx = Fixture::new();
    let refs_before = mirror_refs(&fx.mirror_path);

    // 1) Archivo sin seguimiento > tope (comprobación rápida antes de `git add`).
    write_file(&fx.workdir, "big_untracked.bin", &"x".repeat(256));
    let mut req = fx.save_request();
    req.max_snapshot_bytes = 128;
    let err = save_run_branch(&req).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::SnapshotTooLarge {
                bytes: 256,
                max: 128
            }
        ),
        "esperaba SnapshotTooLarge rápido, llegó {err:?}"
    );
    assert_eq!(err.code(), "snapshot_too_large");
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
    std::fs::remove_file(fx.workdir.join("big_untracked.bin")).unwrap();

    // 2) Archivo con seguimiento modificado > tope (comprobación definitiva sobre `Q`).
    write_file(&fx.workdir, "README.md", &"y".repeat(200));
    let mut req = fx.save_request();
    req.max_snapshot_bytes = 128;
    let err = save_run_branch(&req).unwrap_err();
    assert!(
        matches!(
            err,
            RepoSaveError::SnapshotTooLarge {
                bytes: 200,
                max: 128
            }
        ),
        "esperaba SnapshotTooLarge definitivo, llegó {err:?}"
    );
    assert_eq!(mirror_refs(&fx.mirror_path), refs_before);
    assert_no_temp_dirs(&fx.repos_dir, "acme");

    // 3) Si el árbol coincide con `HEAD`, la suma es 0 y pasa incluso con tope 0.
    write_file(&fx.workdir, "README.md", "uno\n");
    let mut req = fx.save_request();
    req.max_snapshot_bytes = 0;
    let saved_clean = save_run_branch(&req).unwrap();
    assert!(!saved_clean.snapshot);

    // 4) Cambio por debajo del tope pasa y deja la foto en el espejo.
    write_file(&fx.workdir, "README.md", &"z".repeat(64));
    write_file(&fx.workdir, "small.txt", &"a".repeat(32));
    let mut req = fx.save_request();
    req.max_snapshot_bytes = 128;
    let saved = save_run_branch(&req).unwrap();
    assert!(saved.snapshot);
    assert_no_temp_dirs(&fx.repos_dir, "acme");
}
