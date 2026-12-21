#![forbid(unsafe_code)]
//! Tests del módulo de publicación (`ak_worker::repo_publish`, T-16b, ADR-0074 §5.3).
//!
//! Todos los remotos son repositorios bare locales creados por el propio test en directorios
//! temporales: nunca salen a la red ni tocan ninguna forja real.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ak_domain::{IssueId, RunId};
use ak_drivers::CancelFlag;
use ak_policy::repos::RepoRegistry;
use ak_telemetry::Secret;
use ak_worker::repo::{ensure_mirror, issue_branch_name, prepare_run_workspace};
use ak_worker::repo_publish::{
    ASKPASS_TOKEN_ENV, ASKPASS_USER_ENV, MAX_PUSH_ATTEMPTS, PublishError, PublishRequest,
    publish_commit, publish_commit_with_git,
};
use ak_worker::repo_save::{MAX_SNAPSHOT_BYTES, SaveRequest, save_run_branch};
use chrono::Utc;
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

fn init_bare_remote_with_main(dir: &Path) -> (PathBuf, String) {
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

fn entry_for(remote: &Path) -> ak_policy::repos::RepoEntry {
    let toml = format!(
        "[repos.\"acme/api\"]\norigin = \"{}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-pub\"\n",
        remote.display()
    );
    RepoRegistry::parse(&toml)
        .unwrap()
        .get("acme/api")
        .unwrap()
        .clone()
}

fn prepare_and_save_commit(
    repos_dir: &Path,
    entry: &ak_policy::repos::RepoEntry,
    issue_id: IssueId,
    workdir: &Path,
    file: &str,
    content: &str,
    msg: &str,
) -> String {
    prepare_run_workspace(
        repos_dir,
        entry,
        issue_id,
        workdir,
        false,
        Duration::from_secs(30),
    )
    .unwrap();
    std::fs::write(workdir.join(file), content).unwrap();
    git_ok(workdir, &["add", file]);
    git_ok(workdir, &["commit", "--quiet", "-m", msg]);
    let saved = save_run_branch(&SaveRequest {
        repos_dir,
        entry,
        issue_id,
        run_id: RunId::from_uuid(Uuid::now_v7()),
        workdir,
        timeout: Duration::from_secs(30),
        max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
        now: Utc::now(),
    })
    .unwrap();
    saved.commit
}

fn write_executable(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn publishes_exact_sha_fast_forwards_and_is_idempotent_without_leaving_remotes() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");

    // 1. Rama remota inexistente → se crea exactamente en sha1.
    let sha1 = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work1"),
        "a.txt",
        "v1\n",
        "primer cambio",
    );
    let token = Secret::new("ghs_fake_publish_token_123456".to_owned());
    let out1 = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha1,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap();
    assert_eq!(out1.commit, sha1);
    assert_eq!(out1.branch, branch);
    assert_eq!(out1.attempts, 1);
    assert!(!out1.already_up_to_date);
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), sha1);

    // 2. Volver a empujar el mismo SHA → éxito idempotente (`already_up_to_date`).
    let out_idem = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha1,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap();
    assert!(out_idem.already_up_to_date);
    assert_eq!(out_idem.attempts, 1);
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), sha1);

    // 3. Rama remota es ancestro → avanza (fast-forward) a sha2.
    let sha2 = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work2"),
        "b.txt",
        "v2\n",
        "segundo cambio",
    );
    assert_ne!(sha1, sha2);
    let out2 = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha2,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap();
    assert!(!out2.already_up_to_date);
    assert_eq!(out2.commit, sha2);
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), sha2);

    // 4. El espejo no tiene remotos ni credenciales en su `config`.
    let mirror = repos_dir.join("acme/api.git");
    let config = std::fs::read_to_string(mirror.join("config")).unwrap();
    assert!(
        !config.contains("[remote"),
        "el espejo no debe guardar remotos: {config}"
    );
    assert!(
        !config.contains(token.expose()),
        "el token no debe quedar en config"
    );
    assert!(git_ok(&mirror, &["remote"]).is_empty());
}

#[test]
fn divergent_remote_fails_permanently_without_modifying_remote() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");

    // Creamos un commit divergente en el remoto bajo `refs/heads/ak/issue-<id>`.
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
    std::fs::write(diverged.join("conflict.txt"), "remoto\n").unwrap();
    git_ok(&diverged, &["add", "conflict.txt"]);
    git_ok(&diverged, &["commit", "--quiet", "-m", "remoto divergente"]);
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

    // En el espejo creamos una historia distinta desde `main` (el espejo ignora `refs/heads/ak/*`).
    let local_sha = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work"),
        "local.txt",
        "local\n",
        "cambio local",
    );
    assert_ne!(local_sha, remote_sha);

    let token = Secret::new("ghs_fake_diverge_token_999".to_owned());
    let err = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &local_sha,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap_err();
    assert_eq!(
        err,
        PublishError::Permanent {
            code: "non_fast_forward",
            attempts: 1
        }
    );
    assert_eq!(err.code(), "non_fast_forward");
    assert_eq!(err.attempts(), 1);
    assert!(!err.to_string().contains(remote.to_str().unwrap()));
    assert!(!err.to_string().contains(token.expose()));
    // El remoto no se tocó.
    assert_eq!(git_ok(&remote, &["rev-parse", &full_ref]), remote_sha);
}

#[test]
fn rejects_when_mirror_branch_moved_since_scan() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");

    let sha1 = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work1"),
        "a.txt",
        "v1\n",
        "escaneado",
    );
    // La rama del espejo avanza a sha2 después del escaneo de sha1.
    let sha2 = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work2"),
        "b.txt",
        "v2\n",
        "posterior al escaneo",
    );
    assert_ne!(sha1, sha2);

    let token = Secret::new("ghs_fake_moved_token_1234".to_owned());
    let err = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha1,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap_err();
    assert_eq!(err, PublishError::BranchMovedSinceScan);
    assert_eq!(err.code(), "branch_moved_since_scan");
    // Nada llegó al remoto.
    let status = git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
        .status()
        .unwrap();
    assert!(!status.success());
}

#[test]
fn fake_git_verifies_askpass_isolation_no_token_in_argv_and_retry_classification() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let sha = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work"),
        "a.txt",
        "hola\n",
        "cambio",
    );

    let token_val = "ghs_SUPER_SECRET_PUBLISH_TOKEN_778899";
    let token = Secret::new(token_val.to_owned());
    let record_dir = tmp.path().join("record");
    std::fs::create_dir_all(&record_dir).unwrap();
    let fake_git = tmp.path().join("fake-git.sh");

    // Script `git` sustituto: delega `rev-parse` al `git` real; en `push` registra argv, entorno,
    // permisos y contenido del script `GIT_ASKPASS`, y simula modos vía `mode.txt`.
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for arg in "$@"; do
  if [ "$arg" = "push" ]; then
    IS_PUSH=1
    break
  fi
done
if [ "$IS_PUSH" -eq 0 ]; then
  if [ -n "${{{token_env}:-}}" ]; then
    printf 'LEAK_IN_REV_PARSE\n' >> "{rec}/rev_parse_leak.txt"
  fi
  exec "$REAL_GIT" "$@"
fi
COUNT_FILE="{rec}/count.txt"
COUNT=0
if [ -f "$COUNT_FILE" ]; then COUNT="$(cat "$COUNT_FILE")"; fi
COUNT=$((COUNT + 1))
printf '%s' "$COUNT" > "$COUNT_FILE"
printf '%s\n' "$@" > "{rec}/argv-$COUNT.txt"
printf '%s' "${{GIT_ASKPASS:-}}" > "{rec}/askpass-path-$COUNT.txt"
if [ -n "${{GIT_ASKPASS:-}}" ] && [ -f "${{GIT_ASKPASS}}" ]; then
  cp "${{GIT_ASKPASS}}" "{rec}/askpass-body-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Username for 'https://example.test': " > "{rec}/askpass-user-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Password for 'https://example.test': " > "{rec}/askpass-pass-$COUNT.txt"
fi
printf '%s' "${{{token_env}:-}}" > "{rec}/env-token-$COUNT.txt"
printf '%s' "${{{user_env}:-}}" > "{rec}/env-user-$COUNT.txt"
MODE="$(cat "{rec}/mode.txt")"
case "$MODE" in
  ok)
    exec "$REAL_GIT" "$@"
    ;;
  transient_then_ok)
    if [ "$COUNT" -lt 3 ]; then
      printf 'fatal: unable to access https://example.test/acme/api.git: The requested URL returned error: 503\n' >&2
      exit 128
    fi
    exec "$REAL_GIT" "$@"
    ;;
  transient_always)
    printf 'fatal: unable to access https://example.test/acme/api.git: The requested URL returned error: 429\n' >&2
    exit 128
    ;;
  permanent_auth)
    printf 'remote: Invalid username or token.\nfatal: Authentication failed for https://example.test/acme/api.git\n' >&2
    exit 128
    ;;
  unknown_always)
    printf 'error rarísimo sin patrón conocido\n' >&2
    exit 1
    ;;
esac
"#,
        token_env = ASKPASS_TOKEN_ENV,
        user_env = ASKPASS_USER_ENV,
        rec = record_dir.display(),
    );
    write_executable(&fake_git, &script);

    // 1. Transitorio 503 dos veces y éxito al tercero.
    std::fs::write(record_dir.join("mode.txt"), "transient_then_ok").unwrap();
    let out = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap();
    assert_eq!(out.attempts, 3);
    assert!(
        !record_dir.join("rev_parse_leak.txt").exists(),
        "el token no debe pasar a rev-parse"
    );

    // Verificar aislamiento del token y borrado del temporal de GIT_ASKPASS.
    let argv = std::fs::read_to_string(record_dir.join("argv-1.txt")).unwrap();
    assert!(!argv.contains(token_val), "el token nunca debe ir en argv");
    let askpass_body = std::fs::read_to_string(record_dir.join("askpass-body-1.txt")).unwrap();
    assert!(
        !askpass_body.contains(token_val),
        "el script GIT_ASKPASS no debe contener el token"
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("askpass-user-1.txt"))
            .unwrap()
            .trim(),
        "x-access-token"
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("askpass-pass-1.txt"))
            .unwrap()
            .trim(),
        token_val
    );
    let askpass_path =
        PathBuf::from(std::fs::read_to_string(record_dir.join("askpass-path-1.txt")).unwrap());
    assert!(
        !askpass_path.exists(),
        "el temporal de GIT_ASKPASS debe haberse borrado al terminar"
    );
    assert!(
        std::env::var_os(ASKPASS_TOKEN_ENV).is_none(),
        "el token no debe existir en el proceso padre"
    );

    // 2. Transitorio 429 agota 3 intentos.
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "transient_always").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PublishError::TransientExhausted {
            code: "rate_limited",
            attempts: 3
        }
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("count.txt")).unwrap(),
        "3"
    );

    // 3. Permanente (401 auth_failed) NO se reintenta (1 intento).
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "permanent_auth").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PublishError::Permanent {
            code: "auth_failed",
            attempts: 1
        }
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("count.txt")).unwrap(),
        "1"
    );
    assert!(!err.to_string().contains("example.test"));

    // 4. Error sin patrón conocido → transitorio hasta agotar el máximo (`transient_unknown`).
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "unknown_always").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap_err();
    assert_eq!(
        err,
        PublishError::TransientExhausted {
            code: "transient_unknown",
            attempts: 3
        }
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("count.txt")).unwrap(),
        "3"
    );
}

#[test]
fn timeout_and_cancel_kill_git_group_and_delete_askpass_temp() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let sha = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work"),
        "a.txt",
        "hola\n",
        "cambio",
    );

    let marker = tmp.path().join("started");
    let askpass_record = tmp.path().join("askpass.path");
    let fake_git = tmp.path().join("hang-git.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
REAL_GIT="$(command -v git)"
IS_PUSH=0
for arg in "$@"; do
  if [ "$arg" = "push" ]; then
    IS_PUSH=1
    break
  fi
done
if [ "$IS_PUSH" -eq 0 ]; then
  exec "$REAL_GIT" "$@"
fi
printf '%s' "${{GIT_ASKPASS:-}}" > "{askpass}"
: > "{marker}"
exec sleep 30
"#,
        askpass = askpass_record.display(),
        marker = marker.display(),
    );
    write_executable(&fake_git, &script);
    let token = Secret::new("ghs_fake_cancel_token_999".to_owned());

    // 1. Cancelación disparada al ver el archivo hito `started`.
    let cancel = CancelFlag::new();
    let cancel_trigger = cancel.clone();
    let marker_watch = marker.clone();
    let trigger = thread::spawn(move || {
        while !marker_watch.exists() {
            thread::sleep(Duration::from_millis(10));
        }
        cancel_trigger.cancel();
    });
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: Some(&cancel),
        },
        &fake_git,
    )
    .unwrap_err();
    trigger.join().unwrap();
    assert_eq!(err, PublishError::Cancelled);
    let recorded_path = PathBuf::from(std::fs::read_to_string(&askpass_record).unwrap());
    assert!(
        !recorded_path.exists(),
        "el temporal debe borrarse ante cancelación"
    );

    // 2. Plazo vencido mata al proceso y borra el temporal.
    let _ = std::fs::remove_file(&marker);
    let _ = std::fs::remove_file(&askpass_record);
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_millis(250),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap_err();
    assert_eq!(err, PublishError::Timeout { attempts: 1 });
    if let Ok(path_str) = std::fs::read_to_string(&askpass_record) {
        assert!(
            !PathBuf::from(path_str).exists(),
            "el temporal debe borrarse ante timeout"
        );
    }

    // 3. Credencial vencida o sin margen → CredentialExpired sin lanzar git.
    let _ = ensure_mirror(&repos_dir, &entry, Duration::from_secs(30)).unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::seconds(5),
            timeout: Duration::from_secs(30),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        },
        &fake_git,
    )
    .unwrap_err();
    assert_eq!(err, PublishError::CredentialExpired);
}
