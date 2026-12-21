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
use ak_worker::repo::{askpass_temp_dir, ensure_mirror, issue_branch_name, prepare_run_workspace};
use ak_worker::repo_publish::{
    ASKPASS_AUTHORITY_ENV, ASKPASS_TOKEN_ENV, ASKPASS_USER_ENV, MAX_PUSH_ATTEMPTS, PublishError,
    PublishRequest, publish_commit, publish_commit_with_git,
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

fn https_entry_for(url: &str) -> ak_policy::repos::RepoEntry {
    let toml = format!(
        "[repos.\"acme/api\"]\norigin = \"{url}\"\ndefault_branch = \"main\"\npublish_credential = \"gh-pub\"\n"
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

/// H1: con origen local (`RepoOrigin::Local`), no se crea `GIT_ASKPASS` ni se exponen las
/// variables del token al proceso `git push`, por lo que un hook `pre-receive` del repo destino
/// nunca ve ninguna de ellas.
#[test]
fn local_origin_pre_receive_hook_never_sees_token_or_askpass() {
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
        "local\n",
        "cambio local",
    );

    let hook_report = tmp.path().join("hook-report.txt");
    let pre_receive = remote.join("hooks/pre-receive");
    std::fs::create_dir_all(pre_receive.parent().unwrap()).unwrap();
    let hook_script = format!(
        concat!(
            "#!/bin/sh\n",
            "set -eu\n",
            "cat > /dev/null\n",
            "printf 'RAN=1\\n' > \"{out}\"\n",
            "printf 'GIT_ASKPASS=%s\\n' \"${{GIT_ASKPASS:-}}\" >> \"{out}\"\n",
            "printf '{tok}=%s\\n' \"${{{tok}:-}}\" >> \"{out}\"\n",
            "printf '{usr}=%s\\n' \"${{{usr}:-}}\" >> \"{out}\"\n",
            "printf '{auth}=%s\\n' \"${{{auth}:-}}\" >> \"{out}\"\n",
        ),
        out = hook_report.display(),
        tok = ASKPASS_TOKEN_ENV,
        usr = ASKPASS_USER_ENV,
        auth = ASKPASS_AUTHORITY_ENV,
    );
    write_executable(&pre_receive, &hook_script);

    let token = Secret::new("ghs_LOCAL_HOOK_SECRET_998877".to_owned());
    let out = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap();
    assert_eq!(out.commit, sha);

    let report = std::fs::read_to_string(&hook_report).expect("el hook pre-receive debe correr");
    assert!(report.contains("RAN=1\n"), "{report}");
    assert!(report.contains("GIT_ASKPASS=\n"), "{report}");
    assert!(
        report.contains(&format!("{ASKPASS_TOKEN_ENV}=\n")),
        "{report}"
    );
    assert!(
        report.contains(&format!("{ASKPASS_USER_ENV}=\n")),
        "{report}"
    );
    assert!(
        report.contains(&format!("{ASKPASS_AUTHORITY_ENV}=\n")),
        "{report}"
    );
    assert!(
        !report.contains(token.expose()),
        "el token nunca debe llegar al hook: {report}"
    );
    assert!(
        !askpass_temp_dir(&repos_dir.join("acme"), "api").exists(),
        "con origen local no se crea el temporal de askpass"
    );
}

#[test]
fn fake_git_verifies_askpass_isolation_exact_prompts_hardened_env_and_retry_classification() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let local_entry = entry_for(&remote);
    let https_entry = https_entry_for("https://forge.test/acme/api.git");
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let sha = prepare_and_save_commit(
        &repos_dir,
        &local_entry,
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

    // Script `git` sustituto: delega `rev-parse` al `git` real; en `push` (origen `https://`)
    // registra argv, entorno endurecido (`HOME`/`XDG_*`), ubicación y cuerpo de `GIT_ASKPASS`,
    // prueba los dos pedidos exactos y tres pedidos indebidos (H2), y simula fallas (H3, H10).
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
printf '%s' "${{HOME:-}}" > "{rec}/env-home-$COUNT.txt"
printf '%s' "${{XDG_CONFIG_HOME:-}}" > "{rec}/env-xdg-config-$COUNT.txt"
printf '%s' "${{XDG_CACHE_HOME:-}}" > "{rec}/env-xdg-cache-$COUNT.txt"
printf '%s' "${{GIT_ASKPASS:-}}" > "{rec}/askpass-path-$COUNT.txt"
if [ -n "${{GIT_ASKPASS:-}}" ] && [ -f "${{GIT_ASKPASS}}" ]; then
  cp "${{GIT_ASKPASS}}" "{rec}/askpass-body-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Username for 'https://forge.test': " > "{rec}/askpass-user-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Password for 'https://x-access-token@forge.test': " > "{rec}/askpass-pass-$COUNT.txt"
  set +e
  "${{GIT_ASKPASS}}" "Password for 'https://x-access-token@evil.test': " > "{rec}/askpass-other-host-$COUNT.txt"
  printf '%s' "$?" > "{rec}/askpass-other-host-rc-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Password for 'http://proxy.test:8080': " > "{rec}/askpass-proxy-$COUNT.txt"
  printf '%s' "$?" > "{rec}/askpass-proxy-rc-$COUNT.txt"
  "${{GIT_ASKPASS}}" "Passphrase for key: " > "{rec}/askpass-unexpected-$COUNT.txt"
  printf '%s' "$?" > "{rec}/askpass-unexpected-rc-$COUNT.txt"
  set -e
fi
printf '%s' "${{{token_env}:-}}" > "{rec}/env-token-$COUNT.txt"
printf '%s' "${{{user_env}:-}}" > "{rec}/env-user-$COUNT.txt"
printf '%s' "${{{auth_env}:-}}" > "{rec}/env-auth-$COUNT.txt"
MODE="$(cat "{rec}/mode.txt")"
case "$MODE" in
  ok)
    exit 0
    ;;
  transient_then_ok)
    if [ "$COUNT" -lt 3 ]; then
      printf 'fatal: unable to access https://forge.test/acme/api.git: The requested URL returned error: 503\n' >&2
      exit 128
    fi
    exit 0
    ;;
  transient_always)
    printf 'fatal: unable to access https://forge.test/acme/api.git: The requested URL returned error: 429\n' >&2
    exit 128
    ;;
  permanent_auth)
    printf 'remote: Invalid username or token.\nfatal: Authentication failed for https://forge.test/acme/api.git\n' >&2
    exit 128
    ;;
  askpass_exec_failed)
    printf 'error: cannot run %s: Permission denied\nfatal: could not read Username for https://forge.test: terminal prompts disabled\n' "${{GIT_ASKPASS:-}}" >&2
    exit 128
    ;;
  remote_redirect_then_hangup)
    printf 'remote: warning: see redirect guide or permission denied FAQ\nfatal: the remote end hung up unexpectedly\n' >&2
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
        auth_env = ASKPASS_AUTHORITY_ENV,
        rec = record_dir.display(),
    );
    write_executable(&fake_git, &script);

    // 1. Transitorio 503 dos veces y éxito al tercero.
    std::fs::write(record_dir.join("mode.txt"), "transient_then_ok").unwrap();
    let out = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &https_entry,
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

    // Verificar H4 (`HOME` y `XDG_*` = `/dev/null`).
    assert_eq!(
        std::fs::read_to_string(record_dir.join("env-home-1.txt")).unwrap(),
        "/dev/null"
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("env-xdg-config-1.txt")).unwrap(),
        "/dev/null"
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("env-xdg-cache-1.txt")).unwrap(),
        "/dev/null"
    );

    // Verificar H2 y H5 en argv y aislamiento del token.
    let argv = std::fs::read_to_string(record_dir.join("argv-1.txt")).unwrap();
    assert!(!argv.contains(token_val), "el token nunca debe ir en argv");
    assert!(argv.contains("credential.useHttpPath=false"), "{argv}");
    assert!(argv.contains("push.pushOption="), "{argv}");
    assert!(argv.contains("http.sslVerify=true"), "{argv}");
    assert!(argv.contains("http.proxy="), "{argv}");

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
    // H2: pedidos para otro host, proxy http:// o texto inesperado → sin salida y código != 0.
    for case in ["other-host", "proxy", "unexpected"] {
        let out_txt =
            std::fs::read_to_string(record_dir.join(format!("askpass-{case}-1.txt"))).unwrap();
        let rc =
            std::fs::read_to_string(record_dir.join(format!("askpass-{case}-rc-1.txt"))).unwrap();
        assert!(
            out_txt.is_empty(),
            "caso {case}: no debe devolver nada, obtuvo {out_txt:?}"
        );
        assert_ne!(rc, "0", "caso {case}: debe salir con error");
    }

    // H3: el ejecutable temporal vivió bajo `<repos_dir>/acme/.askpass-api/` y se borró al salir.
    let askpass_path =
        PathBuf::from(std::fs::read_to_string(record_dir.join("askpass-path-1.txt")).unwrap());
    let expected_dir = askpass_temp_dir(&repos_dir.join("acme"), "api");
    assert_eq!(askpass_path, expected_dir.join("askpass.sh"));
    assert!(
        !expected_dir.exists(),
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
            entry: &https_entry,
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
            entry: &https_entry,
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
    assert!(!err.to_string().contains("forge.test"));

    // 4. H3: `cannot run ...` se clasifica como `askpass_exec_failed` permanente (1 intento).
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "askpass_exec_failed").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &https_entry,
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
            code: "askpass_exec_failed",
            attempts: 1
        }
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("count.txt")).unwrap(),
        "1"
    );

    // 5. H10: `remote: ... redirect ...` + `the remote end hung up unexpectedly` → transitoria.
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "remote_redirect_then_hangup").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &https_entry,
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
            code: "network_error",
            attempts: 3
        }
    );
    assert_eq!(
        std::fs::read_to_string(record_dir.join("count.txt")).unwrap(),
        "3"
    );

    // 6. Error sin patrón conocido → transitorio hasta agotar el máximo (`transient_unknown`).
    let _ = std::fs::remove_file(record_dir.join("count.txt"));
    std::fs::write(record_dir.join("mode.txt"), "unknown_always").unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &https_entry,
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

/// H5 y H3: `<espejo>/config` con `url.*.pushInsteadOf`, sección `http "<url>"`, `include.path` o
/// enlace simbólico se rechaza con `mirror_config_untrusted` sin publicar; un enlace en el
/// componente del espejo se rechaza con `mirror_missing`.
#[test]
fn untrusted_mirror_config_and_symlinked_mirror_are_rejected_without_publishing() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let entry = entry_for(&remote);
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let branch = issue_branch_name(issue_id);
    let full_ref = format!("refs/heads/{branch}");
    let sha = prepare_and_save_commit(
        &repos_dir,
        &entry,
        issue_id,
        &tmp.path().join("work"),
        "a.txt",
        "v1\n",
        "cambio",
    );

    let mirror = repos_dir.join("acme/api.git");
    let config_path = mirror.join("config");
    let original_config = std::fs::read_to_string(&config_path).unwrap();
    let token = Secret::new("ghs_CONFIG_GUARD_TOKEN_4455".to_owned());

    let malicious_additions = [
        "[url \"https://evil.test/\"]\n\tpushInsteadOf = https://forge.test/\n",
        "[http \"https://forge.test\"]\n\tsslVerify = false\n",
        "[include]\n\tpath = /tmp/nonexistent\n",
    ];
    for extra in malicious_additions {
        std::fs::write(&config_path, format!("{original_config}\n{extra}")).unwrap();
        let err = publish_commit(&PublishRequest {
            repos_dir: &repos_dir,
            entry: &entry,
            issue_id,
            commit: &sha,
            token: &token,
            token_expires_at: Utc::now() + chrono::Duration::minutes(5),
            timeout: Duration::from_secs(30),
            max_attempts: MAX_PUSH_ATTEMPTS,
            initial_backoff: Duration::from_millis(10),
            cancel: None,
        })
        .unwrap_err();
        assert_eq!(err, PublishError::MirrorConfigUntrusted, "extra: {extra}");
        assert_eq!(err.code(), "mirror_config_untrusted");
    }

    // `config` como enlace simbólico → `mirror_config_untrusted`.
    let external_cfg = tmp.path().join("external-config");
    std::fs::write(&external_cfg, &original_config).unwrap();
    std::fs::remove_file(&config_path).unwrap();
    std::os::unix::fs::symlink(&external_cfg, &config_path).unwrap();
    let err = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap_err();
    assert_eq!(err, PublishError::MirrorConfigUntrusted);
    std::fs::remove_file(&config_path).unwrap();
    std::fs::write(&config_path, &original_config).unwrap();

    // H3: componente `<espejo>` como enlace simbólico → `mirror_missing`.
    let real_mirror_moved = tmp.path().join("moved-mirror.git");
    std::fs::rename(&mirror, &real_mirror_moved).unwrap();
    std::os::unix::fs::symlink(&real_mirror_moved, &mirror).unwrap();
    let err = publish_commit(&PublishRequest {
        repos_dir: &repos_dir,
        entry: &entry,
        issue_id,
        commit: &sha,
        token: &token,
        token_expires_at: Utc::now() + chrono::Duration::minutes(5),
        timeout: Duration::from_secs(30),
        max_attempts: MAX_PUSH_ATTEMPTS,
        initial_backoff: Duration::from_millis(10),
        cancel: None,
    })
    .unwrap_err();
    assert_eq!(err, PublishError::MirrorMissing);

    // El remoto permaneció intacto tras todos los intentos rechazados.
    let status = git_cmd(&remote, &["rev-parse", "--verify", "--quiet", &full_ref])
        .status()
        .unwrap();
    assert!(!status.success());
}

#[test]
fn timeout_and_cancel_kill_git_group_and_delete_askpass_temp() {
    let tmp = TempDir::new().unwrap();
    let (remote, _base_sha) = init_bare_remote_with_main(tmp.path());
    let repos_dir = tmp.path().join("repos");
    let local_entry = entry_for(&remote);
    let https_entry = https_entry_for("https://forge.test/acme/api.git");
    let issue_id = IssueId::from_uuid(Uuid::now_v7());
    let sha = prepare_and_save_commit(
        &repos_dir,
        &local_entry,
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
            entry: &https_entry,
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
        !recorded_path.as_os_str().is_empty(),
        "GIT_ASKPASS debía estar definido en origen HTTPS"
    );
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
            entry: &https_entry,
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
    let _ = ensure_mirror(&repos_dir, &local_entry, Duration::from_secs(30)).unwrap();
    let err = publish_commit_with_git(
        &PublishRequest {
            repos_dir: &repos_dir,
            entry: &https_entry,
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
