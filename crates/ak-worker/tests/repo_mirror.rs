//! Tests del espejo bare de repositorios en el host (T-07, ADR-0074 §2).
//!
//! Todos los repos de origen se arman desde Rust en un directorio temporal con `git` real
//! del host y entorno endurecido (sin depender de `~/.gitconfig` ni salir a la red).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::Permissions;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ak_domain::{IssueId, RunId};
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_worker::RunPaths;
use ak_worker::repo::{
    MAX_STDERR_BYTES, RepoMirrorError, apply_docker_permissions, ensure_mirror,
    ensure_mirror_with_git, issue_branch_name, prepare_run_workspace,
    prepare_run_workspace_with_git,
};
use rustix::process::{Pid, test_kill_process};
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

fn write_file(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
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
    let main_sha = commit_file(dir, "README.md", "uno\n", "inicial");
    git_ok(dir, &["tag", "v0.1.0"]);
    git_ok(dir, &["checkout", "-q", "-b", "feature/demo"]);
    commit_file(dir, "feature.txt", "demo\n", "rama feature");
    git_ok(dir, &["checkout", "-q", "main"]);
    main_sha
}

fn local_entry(name: &str, origin: &Path, default_branch: &str) -> RepoEntry {
    RepoEntry {
        name: name.to_owned(),
        origin: RepoOrigin::Local(origin.to_path_buf()),
        default_branch: default_branch.to_owned(),
        publish_credential: None,
    }
}

fn write_executable_script(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn first_sync_creates_bare_mirror_with_refs_tags_head_no_remote_and_0700() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();

    let expected_path = repos_dir.join("acme").join("demo.git");
    assert_eq!(mirror.path, expected_path);
    assert_eq!(mirror.default_commit, main_sha);

    // Es bare.
    assert_eq!(
        git_ok(&mirror.path, &["rev-parse", "--is-bare-repository"]),
        "true"
    );
    // HEAD apunta a la rama por defecto.
    assert_eq!(
        git_ok(&mirror.path, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    // Trajo ramas y tags.
    let refs = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert!(
        refs.contains(&format!("refs/heads/main {main_sha}")),
        "{refs}"
    );
    assert!(refs.contains("refs/heads/feature/demo "), "{refs}");
    assert!(
        refs.contains(&format!("refs/tags/v0.1.0 {main_sha}")),
        "{refs}"
    );
    // Sin remoto configurado.
    assert_eq!(git_ok(&mirror.path, &["remote"]), "");
    // Permisos 0700 en el espejo y su directorio padre.
    let mirror_mode = std::fs::metadata(&mirror.path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let owner_mode = std::fs::metadata(repos_dir.join("acme"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mirror_mode, 0o700, "modo del espejo: {mirror_mode:o}");
    assert_eq!(owner_mode, 0o700, "modo del dueño: {owner_mode:o}");
}

#[test]
fn update_advances_prunes_preserves_ak_refs_and_ignores_origin_ak_branches() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_v1 = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(mirror.default_commit, main_v1);

    // La plataforma crea refs/heads/ak/issue-1 en el espejo (T-09).
    git_ok(
        &mirror.path,
        &["update-ref", "refs/heads/ak/issue-1", &main_v1],
    );

    // En el origen: nuevo commit en main, se borra feature/demo, y aparece una rama ak/x.
    let main_v2 = commit_file(&origin, "README.md", "dos\n", "segundo commit");
    git_ok(&origin, &["branch", "-D", "feature/demo"]);
    git_ok(&origin, &["checkout", "-q", "-b", "ak/x"]);
    commit_file(&origin, "hostile.txt", "no traer\n", "rama ak en origen");
    git_ok(&origin, &["checkout", "-q", "main"]);

    let updated = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(updated.default_commit, main_v2);

    let refs = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert!(
        refs.contains(&format!("refs/heads/main {main_v2}")),
        "{refs}"
    );
    assert!(!refs.contains("refs/heads/feature/demo"), "{refs}");
    assert!(
        refs.contains(&format!("refs/heads/ak/issue-1 {main_v1}")),
        "refs/heads/ak/issue-1 debe sobrevivir intacta: {refs}"
    );
    assert!(
        !refs.contains("refs/heads/ak/x"),
        "ak/x del origen no debe traerse al espejo: {refs}"
    );
}

#[test]
fn first_sync_failure_leaves_no_half_mirror_and_recovers_once_origin_is_back() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let entry = local_entry("acme/demo", &origin, "main");

    // Origen inexistente en la primera llamada.
    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                exit_code: Some(_),
                ref stderr,
            } if !stderr.is_empty() && stderr.len() <= MAX_STDERR_BYTES
        ),
        "{err:?}"
    );
    let mirror_path = repos_dir.join("acme").join("demo.git");
    assert!(
        !mirror_path.exists(),
        "no debe quedar espejo a medias tras fallar la primera vez"
    );

    // Con el origen ya creado, la llamada siguiente funciona.
    let main_sha = init_origin_repo(&origin);
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(mirror.path, mirror_path);
    assert_eq!(mirror.default_commit, main_sha);
}

#[test]
fn update_failure_keeps_existing_mirror_refs_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let refs_before = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );

    // Origen caído (borrado del disco).
    std::fs::remove_dir_all(&origin).unwrap();
    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                ..
            }
        ),
        "{err:?}"
    );

    let refs_after = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(refs_before, refs_after);
}

#[test]
fn missing_default_branch_returns_dedicated_error_and_leaves_no_mirror() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "no-existe");
    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::MissingDefaultBranch { ref repo, ref branch }
                if repo == "acme/demo" && branch == "no-existe"
        ),
        "{err:?}"
    );
    assert!(!repos_dir.join("acme").join("demo.git").exists());
}

#[test]
fn hardened_git_invocation_passes_only_allowed_env_and_required_config_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let dump_local = tmp.path().join("dump-local.txt");
    let dump_https = tmp.path().join("dump-https.txt");

    // Usamos perl porque no agrega variables propias (`PWD`, `SHLVL`, `LC_CTYPE`, etc.) a `%ENV`.
    let make_probe = |dump_path: &Path| {
        format!(
            "#!/usr/bin/perl\n\
             use strict;\n\
             use warnings;\n\
             open my $fh, '>', '{}' or die $!;\n\
             for my $k (sort keys %ENV) {{ print $fh \"ENV:$k=$ENV{{$k}}\\n\"; }}\n\
             for my $a (@ARGV) {{ print $fh \"ARG:$a\\n\"; }}\n\
             close $fh;\n\
             print STDERR 'x' x 4096;\n\
             print STDERR 'FINAL_MARKER';\n\
             exit 17;\n",
            dump_path.display()
        )
    };

    let probe_local = tmp.path().join("probe-local.pl");
    write_executable_script(&probe_local, &make_probe(&dump_local));

    let entry_local = local_entry("acme/demo", &origin, "main");
    let err = ensure_mirror_with_git(&repos_dir, &entry_local, DEFAULT_TIMEOUT, &probe_local)
        .unwrap_err();
    match err {
        RepoMirrorError::GitFailed {
            operation: "init",
            exit_code: Some(17),
            stderr,
        } => {
            assert!(stderr.len() <= MAX_STDERR_BYTES, "len={}", stderr.len());
            assert!(stderr.ends_with("FINAL_MARKER"), "{stderr}");
        }
        other => panic!("esperaba GitFailed(17), obtuve {other:?}"),
    }

    let (env_local, args_local) = parse_probe_dump(&dump_local);
    let mut expected_keys: BTreeSet<String> = [
        "GIT_ALLOW_PROTOCOL",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_TERMINAL_PROMPT",
        "HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if std::env::var_os("PATH").is_some() {
        expected_keys.insert("PATH".to_owned());
    }
    let actual_keys: BTreeSet<String> = env_local.keys().cloned().collect();
    assert_eq!(actual_keys, expected_keys);
    assert_eq!(env_local.get("HOME").map(String::as_str), Some("/dev/null"));
    assert_eq!(
        env_local.get("XDG_CONFIG_HOME").map(String::as_str),
        Some("/dev/null")
    );
    assert_eq!(
        env_local.get("XDG_CACHE_HOME").map(String::as_str),
        Some("/dev/null")
    );
    assert_eq!(
        env_local.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        env_local.get("GIT_CONFIG_GLOBAL").map(String::as_str),
        Some("/dev/null")
    );
    assert_eq!(
        env_local.get("GIT_NO_REPLACE_OBJECTS").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        env_local.get("GIT_TERMINAL_PROMPT").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        env_local.get("GIT_ALLOW_PROTOCOL").map(String::as_str),
        Some("file")
    );

    assert_has_config_pair(&args_local, "core.hooksPath=/dev/null");
    assert_has_config_pair(&args_local, "core.fsmonitor=false");
    assert_has_config_pair(&args_local, "credential.helper=");

    // Verificar también GIT_ALLOW_PROTOCOL=https y los flags de `fetch` sin salir a la red:
    // el probe sale con 0 en `init` (sin crear `HEAD`) y vuelca y falla en `fetch`.
    let probe_https = tmp.path().join("probe-https.pl");
    let https_script = format!(
        "#!/usr/bin/perl\n\
         use strict;\n\
         use warnings;\n\
         if (grep {{ $_ eq 'init' }} @ARGV) {{ exit 0; }}\n\
         open my $fh, '>', '{}' or die $!;\n\
         for my $k (sort keys %ENV) {{ print $fh \"ENV:$k=$ENV{{$k}}\\n\"; }}\n\
         for my $a (@ARGV) {{ print $fh \"ARG:$a\\n\"; }}\n\
         close $fh;\n\
         print STDERR 'fetch_probe_err';\n\
         exit 17;\n",
        dump_https.display()
    );
    write_executable_script(&probe_https, &https_script);
    let entry_https = RepoEntry {
        name: "acme/remote".to_owned(),
        origin: RepoOrigin::Https("https://example.invalid/acme/remote.git".to_owned()),
        default_branch: "main".to_owned(),
        publish_credential: None,
    };
    let err = ensure_mirror_with_git(&repos_dir, &entry_https, DEFAULT_TIMEOUT, &probe_https)
        .unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                exit_code: Some(17),
                ..
            }
        ),
        "{err:?}"
    );
    let expected_remote_mirror = repos_dir.join("acme").join("remote.git");
    assert!(
        !expected_remote_mirror.exists(),
        "si falla fetch en la primera vez, el espejo a medias se limpia"
    );

    let (env_https, args_https) = parse_probe_dump(&dump_https);
    assert_eq!(
        env_https.keys().cloned().collect::<BTreeSet<_>>(),
        expected_keys
    );
    assert_eq!(
        env_https.get("GIT_ALLOW_PROTOCOL").map(String::as_str),
        Some("https")
    );
    assert_has_config_pair(&args_https, "core.hooksPath=/dev/null");
    assert_has_config_pair(&args_https, "core.fsmonitor=false");
    assert_has_config_pair(&args_https, "credential.helper=");
    let expected_git_dir = format!("--git-dir={}", expected_remote_mirror.display());
    assert!(
        args_https.iter().any(|a| a == &expected_git_dir),
        "{args_https:?}"
    );
    assert!(
        !args_https.iter().any(|a| a == "-C"),
        "nunca debe invocar git con -C: {args_https:?}"
    );
    assert!(args_https.iter().any(|a| a == "fetch"), "{args_https:?}");
    assert!(args_https.iter().any(|a| a == "--atomic"), "{args_https:?}");
    assert!(args_https.iter().any(|a| a == "--prune"), "{args_https:?}");
    assert!(
        args_https.iter().any(|a| a == "--no-tags"),
        "{args_https:?}"
    );
    assert!(
        args_https.iter().any(|a| a == "--no-recurse-submodules"),
        "{args_https:?}"
    );
    assert!(
        args_https.iter().any(|a| a == "^refs/heads/ak"),
        "{args_https:?}"
    );
    assert!(
        args_https.iter().any(|a| a == "^refs/heads/ak/*"),
        "{args_https:?}"
    );
}

fn parse_probe_dump(path: &Path) -> (BTreeMap<String, String>, Vec<String>) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut env = BTreeMap::new();
    let mut args = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("ENV:") {
            let (k, v) = rest.split_once('=').unwrap();
            env.insert(k.to_owned(), v.to_owned());
        } else if let Some(arg) = line.strip_prefix("ARG:") {
            args.push(arg.to_owned());
        }
    }
    (env, args)
}

fn assert_has_config_pair(args: &[String], expected: &str) {
    let found = args.windows(2).any(|w| w[0] == "-c" && w[1] == expected);
    assert!(found, "falta -c {expected} en {args:?}");
}

#[test]
fn timeout_kills_process_and_descendants_in_process_group() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let pids_file = tmp.path().join("pids.txt");
    let pids_tmp = tmp.path().join("pids.tmp");

    // Lanza un hijo (`sleep 300`), publica ambos PIDs de forma atómica y espera.
    let hang_script = tmp.path().join("hang-git.sh");
    write_executable_script(
        &hang_script,
        &format!(
            "#!/bin/sh\n\
             sleep 300 &\n\
             child=$!\n\
             printf '%s %s\\n' \"$$\" \"$child\" > '{}'\n\
             mv '{}' '{}'\n\
             wait\n",
            pids_tmp.display(),
            pids_tmp.display(),
            pids_file.display()
        ),
    );

    let entry = local_entry("acme/hang", &origin, "main");
    let repos_dir_bg = repos_dir.clone();
    let hang_script_bg = hang_script.clone();
    let handle = thread::spawn(move || {
        ensure_mirror_with_git(
            &repos_dir_bg,
            &entry,
            Duration::from_secs(1),
            &hang_script_bg,
        )
    });

    // Esperamos el hito (el archivo de PIDs) antes de chequear la muerte tras el plazo.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !pids_file.exists() {
        assert!(
            Instant::now() < wait_deadline,
            "el script de prueba no escribió su archivo de PIDs a tiempo"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let content = std::fs::read_to_string(&pids_file).unwrap();
    let mut parts = content.split_whitespace();
    let parent_pid: i32 = parts.next().unwrap().parse().unwrap();
    let child_pid: i32 = parts.next().unwrap().parse().unwrap();

    let err = handle.join().unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::Timeout {
                operation: "init",
                timeout,
            } if timeout == Duration::from_secs(1)
        ),
        "{err:?}"
    );

    // Ni el proceso ni su hijo pueden quedar vivos.
    let p1 = Pid::from_raw(parent_pid).unwrap();
    let p2 = Pid::from_raw(child_pid).unwrap();
    assert!(
        test_kill_process(p1).is_err(),
        "el proceso padre {parent_pid} siguió vivo tras el timeout"
    );
    assert!(
        test_kill_process(p2).is_err(),
        "el proceso hijo {child_pid} siguió vivo tras el timeout"
    );
    // Sin espejo a medias.
    assert!(!repos_dir.join("acme").join("hang.git").exists());
}

#[test]
fn per_repo_lock_serializes_concurrent_calls_and_times_out_when_held() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    let entry = Arc::new(local_entry("acme/demo", &origin, "main"));

    // Dos llamadas concurrentes sobre el mismo repo terminan bien las dos.
    let r1 = repos_dir.clone();
    let e1 = Arc::clone(&entry);
    let t1 = thread::spawn(move || ensure_mirror(&r1, &e1, DEFAULT_TIMEOUT));

    let r2 = repos_dir.clone();
    let e2 = Arc::clone(&entry);
    let t2 = thread::spawn(move || ensure_mirror(&r2, &e2, DEFAULT_TIMEOUT));

    let m1 = t1.join().unwrap().unwrap();
    let m2 = t2.join().unwrap().unwrap();
    assert_eq!(m1.default_commit, main_sha);
    assert_eq!(m2.default_commit, main_sha);
    assert_eq!(m1.path, m2.path);

    // Nuevo commit en el origen, pero el test toma el candado antes de llamar a ensure_mirror.
    let _main_v2 = commit_file(&origin, "README.md", "bloqueado\n", "commit bajo candado");
    let refs_before = git_ok(
        &m1.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );

    let lock_path = repos_dir.join("acme").join("demo.lock");
    let lock_file = common::acquire_repo_lock_for_test(&lock_path, DEFAULT_TIMEOUT);

    let err = ensure_mirror(&repos_dir, &entry, Duration::from_millis(150)).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::LockTimeout { ref repo, timeout }
                if repo == "acme/demo" && timeout == Duration::from_millis(150)
        ),
        "{err:?}"
    );

    // El espejo no se tocó mientras el candado estuvo tomado.
    let refs_after = git_ok(
        &m1.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(refs_before, refs_after);

    drop(lock_file);
}

#[test]
fn empty_existing_mirror_dir_is_initialized_as_valid_bare_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_sha = init_origin_repo(&origin);

    // Directorio del espejo ya creado pero vacío (sin `HEAD`, p. ej. worker muerto antes de init).
    let mirror_path = repos_dir.join("acme").join("demo.git");
    std::fs::create_dir_all(&mirror_path).unwrap();

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(mirror.path, mirror_path);
    assert_eq!(mirror.default_commit, main_sha);
    assert!(mirror.path.join("HEAD").is_file());
    assert_eq!(
        git_ok(&mirror.path, &["rev-parse", "--is-bare-repository"]),
        "true"
    );
    assert_eq!(
        git_ok(&mirror.path, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
}

#[test]
fn nested_repos_dir_inside_git_repo_never_touches_parent_refs() {
    let tmp = tempfile::tempdir().unwrap();
    let parent_repo = tmp.path().join("parent-checkout");
    init_origin_repo(&parent_repo);
    let parent_refs_before = git_ok(
        &parent_repo,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );

    let origin = tmp.path().join("origin");
    init_origin_repo(&origin);
    let origin_main = commit_file(&origin, "README.md", "desde origen\n", "commit origen");
    git_ok(&origin, &["checkout", "-q", "-b", "only-in-origin"]);
    commit_file(&origin, "extra.txt", "extra\n", "rama extra");
    git_ok(&origin, &["checkout", "-q", "main"]);

    // AK_REPOS_DIR cuelga de un checkout de git y el directorio del espejo ya existe vacío.
    let repos_dir = parent_repo.join("nested-mirrors");
    let mirror_path = repos_dir.join("acme").join("demo.git");
    std::fs::create_dir_all(&mirror_path).unwrap();

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(mirror.path, mirror_path);
    assert_eq!(mirror.default_commit, origin_main);

    let parent_refs_after = git_ok(
        &parent_repo,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(
        parent_refs_before, parent_refs_after,
        "ensure_mirror nunca debe descubrir ni tocar el repo padre"
    );

    // Incluso si el espejo está corrupto pero tiene un archivo `HEAD` (no dispara `init`),
    // `--git-dir` impide que `fetch` suba al repo padre.
    let broken_path = repos_dir.join("acme").join("broken.git");
    std::fs::create_dir_all(&broken_path).unwrap();
    std::fs::write(broken_path.join("HEAD"), "not a valid repo\n").unwrap();
    let broken_entry = local_entry("acme/broken", &origin, "main");
    let err = ensure_mirror(&repos_dir, &broken_entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                ..
            }
        ),
        "{err:?}"
    );
    let parent_refs_after_broken = git_ok(
        &parent_repo,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(parent_refs_before, parent_refs_after_broken);
}

#[test]
fn update_ignores_exact_ak_branch_and_preserves_ak_namespace() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_v1 = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    git_ok(
        &mirror.path,
        &["update-ref", "refs/heads/ak/issue-1", &main_v1],
    );

    // El origen avanza `main` y crea una rama llamada exactamente `ak`.
    let main_v2 = commit_file(&origin, "README.md", "dos\n", "segundo commit");
    git_ok(&origin, &["checkout", "-q", "-b", "ak"]);
    commit_file(&origin, "ak.txt", "rama ak exacta\n", "commit en rama ak");
    git_ok(&origin, &["checkout", "-q", "main"]);

    let updated = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(updated.default_commit, main_v2);

    let refs = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert!(
        refs.contains(&format!("refs/heads/main {main_v2}")),
        "{refs}"
    );
    assert!(
        refs.contains(&format!("refs/heads/ak/issue-1 {main_v1}")),
        "refs/heads/ak/issue-1 debe quedar intacta: {refs}"
    );
    assert!(
        !refs.lines().any(|line| line.starts_with("refs/heads/ak ")),
        "refs/heads/ak no debe importarse al espejo: {refs}"
    );
}

#[test]
fn atomic_fetch_rolls_back_all_ref_updates_and_prunes_on_ref_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    init_origin_repo(&origin);
    git_ok(&origin, &["checkout", "-q", "-b", "other"]);
    commit_file(&origin, "other.txt", "v1\n", "other v1");
    git_ok(&origin, &["checkout", "-q", "main"]);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let refs_before = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );

    // Origen sano con tres cambios simultáneos: avanza `main`, avanza `other` y borra `feature/demo`.
    let main_v2 = commit_file(&origin, "README.md", "v2\n", "main v2");
    git_ok(&origin, &["checkout", "-q", "other"]);
    commit_file(&origin, "other.txt", "v2\n", "other v2");
    git_ok(&origin, &["checkout", "-q", "main"]);
    git_ok(&origin, &["branch", "-D", "feature/demo"]);

    // Conflicto determinista de bloqueo sobre `refs/heads/other` en el espejo: sin `--atomic`,
    // `main` avanzaría y `feature/demo` se podaría pese al error.
    let ref_lock = mirror.path.join("refs/heads/other.lock");
    std::fs::write(&ref_lock, "").unwrap();

    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                ..
            }
        ),
        "{err:?}"
    );

    let refs_after = git_ok(
        &mirror.path,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    assert_eq!(
        refs_before, refs_after,
        "con --atomic, una falla al actualizar una ref no puede mover ni podar ninguna otra"
    );

    // Al desaparecer el conflicto, la siguiente llamada completa toda la sincronización.
    std::fs::remove_file(&ref_lock).unwrap();
    let recovered = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(recovered.default_commit, main_v2);
}

#[test]
fn populated_mirror_missing_head_survives_failed_sync_with_ak_refs_intact() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_v1 = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    git_ok(
        &mirror.path,
        &["update-ref", "refs/heads/ak/issue-1", &main_v1],
    );

    // El espejo ya poblado pierde `HEAD` y el origen cae (borrado del disco).
    std::fs::remove_file(mirror.path.join("HEAD")).unwrap();
    std::fs::remove_dir_all(&origin).unwrap();

    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                ..
            }
        ),
        "{err:?}"
    );

    // El directorio del espejo nunca se borra si ya tenía contenido al entrar.
    assert!(
        mirror.path.is_dir(),
        "un espejo poblado sin HEAD no puede borrarse tras una falla"
    );
    // Comprobamos la ref suelta directamente en disco (sin depender de `HEAD`) y también
    // resolviendo el commit con `--git-dir`.
    let ref_file = mirror.path.join("refs/heads/ak/issue-1");
    assert_eq!(
        std::fs::read_to_string(&ref_file).unwrap().trim(),
        main_v1,
        "refs/heads/ak/issue-1 debe conservar su commit en disco"
    );
    let git_dir_arg = format!("--git-dir={}", mirror.path.display());
    assert_eq!(
        git_ok(
            tmp.path(),
            &[
                &git_dir_arg,
                "rev-parse",
                "--verify",
                "refs/heads/ak/issue-1^{commit}"
            ],
        ),
        main_v1
    );
}

#[test]
fn populated_mirror_missing_head_recovers_head_and_preserves_ak_refs_when_origin_is_healthy() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let main_v1 = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    git_ok(
        &mirror.path,
        &["update-ref", "refs/heads/ak/issue-1", &main_v1],
    );

    let main_v2 = commit_file(&origin, "README.md", "dos\n", "segundo commit");
    std::fs::remove_file(mirror.path.join("HEAD")).unwrap();

    let recovered = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    assert_eq!(recovered.path, mirror.path);
    assert_eq!(recovered.default_commit, main_v2);
    assert_eq!(
        git_ok(&mirror.path, &["symbolic-ref", "HEAD"]),
        "refs/heads/main"
    );
    assert_eq!(
        git_ok(
            &mirror.path,
            &["rev-parse", "--verify", "refs/heads/ak/issue-1^{commit}"]
        ),
        main_v1
    );
}

#[test]
fn empty_existing_mirror_dir_is_removed_on_sync_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin-ausente");
    let repos_dir = tmp.path().join("mirrors");
    let mirror_path = repos_dir.join("acme").join("demo.git");
    std::fs::create_dir_all(&mirror_path).unwrap();

    let entry = local_entry("acme/demo", &origin, "main");
    let err = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "fetch",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(
        !mirror_path.exists(),
        "un directorio encontrado vacío al entrar debe limpiarse tras una falla"
    );
}

fn collect_object_files(objects_dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                out.push(path);
            }
        }
    }
    out
}

#[test]
fn prepare_run_workspace_clones_self_contained_issue_branch_without_remotes_or_hardlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workspaces = tmp.path().join("workspaces");
    let main_v1 = init_origin_repo(&origin);
    let main_v2 = commit_file(&origin, "README.md", "dos\n", "segundo commit");

    let entry = local_entry("acme/demo", &origin, "main");
    let issue_id = IssueId::from_uuid(Uuid::from_u128(0x1111_2222_3333_4444));
    let workdir = workspaces.join("run-1");

    let prepared = prepare_run_workspace(
        &repos_dir,
        &entry,
        issue_id,
        &workdir,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap();

    let expected_branch = issue_branch_name(issue_id);
    assert_eq!(prepared.branch, expected_branch);
    assert_eq!(prepared.head_commit, main_v2);
    assert_eq!(prepared.mirror.default_commit, main_v2);

    // HEAD apunta a `ak/issue-<id>` y el árbol de trabajo tiene el contenido de `default_branch`.
    assert_eq!(
        git_ok(&workdir, &["symbolic-ref", "HEAD"]),
        format!("refs/heads/{expected_branch}")
    );
    assert_eq!(git_ok(&workdir, &["rev-parse", "HEAD"]), main_v2);
    assert_eq!(
        std::fs::read_to_string(workdir.join("README.md")).unwrap(),
        "dos\n"
    );

    // Historia completa (dos commits en `main`), nunca shallow.
    assert_eq!(
        git_ok(&workdir, &["rev-parse", "--is-shallow-repository"]),
        "false"
    );
    assert!(!workdir.join(".git/shallow").exists());
    let log = git_ok(&workdir, &["rev-list", "HEAD"]);
    let commits: Vec<&str> = log.lines().collect();
    assert_eq!(commits, vec![main_v2.as_str(), main_v1.as_str()]);

    // Solo las dos ramas esperadas; sin tags, sin remotos ni `refs/remotes/*`.
    let refs = git_ok(
        &workdir,
        &["for-each-ref", "--format=%(refname) %(objectname)"],
    );
    let ref_map: BTreeMap<&str, &str> = refs
        .lines()
        .filter_map(|line| line.split_once(' '))
        .collect();
    assert_eq!(
        ref_map,
        BTreeMap::from([
            (
                format!("refs/heads/{expected_branch}").as_str(),
                main_v2.as_str()
            ),
            ("refs/heads/main", main_v2.as_str()),
        ])
    );
    assert_eq!(git_ok(&workdir, &["remote"]), "");
    assert!(!workdir.join(".git/FETCH_HEAD").exists());

    // Autocontenido: sin alternates ni hardlinks a objetos del espejo.
    assert!(!workdir.join(".git/objects/info/alternates").exists());
    let object_files = collect_object_files(&workdir.join(".git/objects"));
    assert!(
        !object_files.is_empty(),
        "el clon debe tener sus propios objetos"
    );
    for file in object_files {
        let nlink = std::fs::symlink_metadata(&file).unwrap().nlink();
        assert_eq!(
            nlink,
            1,
            "objeto con hardlink al espejo ({} enlaces): {}",
            nlink,
            file.display()
        );
    }
}

#[test]
fn prepare_run_workspace_resumes_existing_issue_branch_from_mirror() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workspaces = tmp.path().join("workspaces");
    let main_v1 = init_origin_repo(&origin);

    let entry = local_entry("acme/demo", &origin, "main");
    let mirror = ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
    let issue_id = IssueId::from_uuid(Uuid::from_u128(0xaaaa_bbbb_cccc_dddd));
    let branch = issue_branch_name(issue_id);

    // Creamos un commit previo de la rama del issue en un repo auxiliar y lo subimos al espejo.
    let scratch = tmp.path().join("scratch");
    git_ok(
        tmp.path(),
        &[
            "clone",
            "-q",
            mirror.path.to_str().unwrap(),
            scratch.to_str().unwrap(),
        ],
    );
    git_ok(&scratch, &["checkout", "-q", "-b", &branch, &main_v1]);
    let issue_sha = commit_file(&scratch, "wip.txt", "en progreso\n", "trabajo previo");
    git_ok(
        &scratch,
        &[
            "push",
            "-q",
            mirror.path.to_str().unwrap(),
            &format!("refs/heads/{branch}:refs/heads/{branch}"),
        ],
    );

    // Mientras tanto, `main` avanza en el origen.
    let main_v2 = commit_file(&origin, "README.md", "main nuevo\n", "avance de main");

    let workdir = workspaces.join("run-2");
    let prepared = prepare_run_workspace(
        &repos_dir,
        &entry,
        issue_id,
        &workdir,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap();

    assert_eq!(prepared.branch, branch);
    assert_eq!(prepared.head_commit, issue_sha);
    assert_eq!(prepared.mirror.default_commit, main_v2);
    assert_eq!(git_ok(&workdir, &["rev-parse", "HEAD"]), issue_sha);
    assert_eq!(git_ok(&workdir, &["rev-parse", "refs/heads/main"]), main_v2);
    assert_eq!(
        std::fs::read_to_string(workdir.join("wip.txt")).unwrap(),
        "en progreso\n"
    );
    assert_eq!(
        std::fs::read_to_string(workdir.join("README.md")).unwrap(),
        "uno\n"
    );
}

#[test]
fn prepare_run_workspace_cleans_partial_workdir_on_failure_without_damaging_mirror() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let workspaces = tmp.path().join("workspaces");
    let main_sha = init_origin_repo(&origin);
    let entry = local_entry("acme/demo", &origin, "main");
    let issue_id = IssueId::from_uuid(Uuid::from_u128(0x5555));

    // Script `git` falso que deja pasar el sync del espejo y falla en el `checkout` del clon.
    let fail_checkout = tmp.path().join("fake-git-fail-checkout");
    write_executable_script(
        &fail_checkout,
        "#!/bin/sh\n\
         for arg in \"$@\"; do\n\
             if [ \"$arg\" = \"checkout\" ]; then\n\
                 echo \"fallo simulado en checkout\" >&2\n\
                 exit 17\n\
             fi\n\
         done\n\
         exec git \"$@\"\n",
    );

    let run_id = RunId::from_uuid(Uuid::from_u128(0x9001));
    let paths = RunPaths::new(&workspaces, run_id);
    let err = prepare_run_workspace_with_git(
        &repos_dir,
        &entry,
        issue_id,
        &paths.workdir,
        false,
        DEFAULT_TIMEOUT,
        &fail_checkout,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::GitFailed {
                operation: "checkout",
                exit_code: Some(17),
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!paths.workdir.exists(), "no debe quedar workdir a medias");
    assert!(!RunPaths::workdir_available(&workspaces, run_id));

    // El espejo sigue sano.
    let mirror_path = repos_dir.join("acme").join("demo.git");
    assert_eq!(
        git_ok(&mirror_path, &["rev-parse", "refs/heads/main"]),
        main_sha
    );

    // Si `workdir` ya existía antes de llamar, falla sin borrarlo (L-1007).
    let existing = workspaces.join("existing-run");
    std::fs::create_dir_all(&existing).unwrap();
    std::fs::write(existing.join("keep.txt"), "intacto\n").unwrap();
    let err = prepare_run_workspace(
        &repos_dir,
        &entry,
        issue_id,
        &existing,
        false,
        DEFAULT_TIMEOUT,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RepoMirrorError::Io {
                operation: "create_workdir",
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(existing.join("keep.txt")).unwrap(),
        "intacto\n"
    );
}

#[test]
fn apply_docker_permissions_sets_modes_without_following_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside-secret.txt");
    std::fs::write(&outside, "afuera\n").unwrap();
    std::fs::set_permissions(&outside, Permissions::from_mode(0o600)).unwrap();

    let tree = tmp.path().join("workspace");
    let sub = tree.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::set_permissions(&sub, Permissions::from_mode(0o700)).unwrap();

    let normal = sub.join("plain.txt");
    std::fs::write(&normal, "hola\n").unwrap();
    std::fs::set_permissions(&normal, Permissions::from_mode(0o600)).unwrap();

    let exec_file = sub.join("run.sh");
    std::fs::write(&exec_file, "#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(&exec_file, Permissions::from_mode(0o700)).unwrap();

    let link = sub.join("escape");
    symlink(&outside, &link).unwrap();

    apply_docker_permissions(&tree).unwrap();

    let mode = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&tree), 0o777);
    assert_eq!(mode(&sub), 0o777);
    assert_eq!(mode(&normal), 0o666);
    assert_eq!(mode(&exec_file), 0o777);
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        mode(&outside),
        0o600,
        "el destino del enlace simbólico fuera del árbol no debe cambiar de permisos"
    );
}
