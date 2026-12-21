#![forbid(unsafe_code)]
//! Tests unitarios del escáner de secretos previo a publicar (T-14, ADR-0074 §5.2, H53).
//!
//! Todos los espejos y ramas se arman desde Rust con `git` endurecido (sin red, sin base de
//! datos, sin Docker). Las cadenas de prueba son falsas y se construyen por composición para no
//! disparar otros escáneres del repositorio.

mod common;

use std::fs::Permissions;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::{IssueId, RunId};
use ak_drivers::SandboxEnv;
use ak_policy::repos::{RepoEntry, RepoOrigin};
use ak_worker::repo::{ensure_mirror, prepare_run_workspace};
use ak_worker::repo_save::{MAX_SNAPSHOT_BYTES, SaveRequest, save_run_branch};
use ak_worker::secret_scan::{
    CleanScan, CommitHeaderField, FindingKind, FindingLocation, MAX_REPORTED_FINDINGS, ScanError,
    ScanLimits, ScanOutcome, ScanRequest, scan_branch, scan_branch_with_git,
};
use chrono::{TimeZone, Utc};
use uuid::Uuid;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const SHORT_TIMEOUT: Duration = Duration::from_millis(300);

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

fn write_file(dir: &Path, rel: &str, bytes: &[u8]) {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

fn commit_file(repo: &Path, rel: &str, bytes: &[u8], msg: &str) -> String {
    write_file(repo, rel, bytes);
    git_ok(repo, &["add", "--", rel]);
    git_ok(repo, &["commit", "-q", "-m", msg]);
    git_ok(repo, &["rev-parse", "HEAD"])
}

struct Fixture {
    _tmp: tempfile::TempDir,
    repos_dir: std::path::PathBuf,
    workdir: std::path::PathBuf,
    entry: RepoEntry,
    issue_id: IssueId,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        let repos_dir = tmp.path().join("repos");
        let workdir = tmp.path().join("work");
        std::fs::create_dir_all(&origin).unwrap();
        git_ok(&origin, &["init", "-q", "-b", "main"]);
        commit_file(&origin, "README.md", b"repositorio base\n", "inicial");

        let entry = RepoEntry {
            name: "acme/api".to_owned(),
            origin: RepoOrigin::Local(origin),
            default_branch: "main".to_owned(),
            publish_credential: Some("gh-publish".to_owned()),
        };
        let issue_id = IssueId::from_uuid(Uuid::now_v7());
        ensure_mirror(&repos_dir, &entry, DEFAULT_TIMEOUT).unwrap();
        prepare_run_workspace(
            &repos_dir,
            &entry,
            issue_id,
            &workdir,
            false,
            DEFAULT_TIMEOUT,
        )
        .unwrap();

        Self {
            _tmp: tmp,
            repos_dir,
            workdir,
            entry,
            issue_id,
        }
    }

    fn push_head_to_mirror(&self) {
        let mirror = self.repos_dir.join("acme").join("api.git");
        let refspec = format!("HEAD:refs/heads/ak/issue-{}", self.issue_id);
        git_ok(
            &self.workdir,
            &["push", "-q", mirror.to_str().unwrap(), &refspec],
        );
    }

    fn save(&self) {
        let now = Utc.with_ymd_and_hms(2026, 12, 21, 15, 0, 0).unwrap();
        let req = SaveRequest {
            repos_dir: &self.repos_dir,
            entry: &self.entry,
            issue_id: self.issue_id,
            run_id: RunId::from_uuid(Uuid::now_v7()),
            workdir: &self.workdir,
            now,
            timeout: DEFAULT_TIMEOUT,
            max_snapshot_bytes: MAX_SNAPSHOT_BYTES,
        };
        save_run_branch(&req).unwrap();
    }

    fn scan(&self, secrets: &SandboxEnv, limits: ScanLimits) -> Result<ScanOutcome, ScanError> {
        let req = ScanRequest {
            repos_dir: &self.repos_dir,
            entry: &self.entry,
            issue_id: self.issue_id,
            expected_commit: None,
            secrets,
            timeout: DEFAULT_TIMEOUT,
            limits,
            cancel: None,
        };
        scan_branch(&req)
    }
}

#[test]
fn clean_branch_passes_including_non_root_home_names() {
    let fx = Fixture::new();
    let base_sha = git_ok(&fx.workdir, &["rev-parse", "main"]);
    commit_file(
        &fx.workdir,
        "src/lib.rs",
        b"pub fn ok() -> u32 { 42 }\n",
        "agrega lib",
    );
    commit_file(&fx.workdir, "sub/.home/note.txt", b"ok\n", "sub home");
    let head_sha = commit_file(&fx.workdir, ".homework", b"ok\n", "homework");
    fx.save();

    let res = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap();
    assert_eq!(
        res,
        ScanOutcome::Clean(CleanScan {
            repo: "acme/api".to_owned(),
            branch: format!("ak/issue-{}", fx.issue_id),
            commit: head_sha,
            base_commit: base_sha,
        })
    );
}

#[test]
fn detects_secret_in_diff_without_leaking_text() {
    let fx = Fixture::new();
    let base_sha = git_ok(&fx.workdir, &["rev-parse", "main"]);
    let secret = fake_token("ghp_", 34);
    let body = format!("const TOKEN: &str = \"{secret}\";\n");
    let sha = commit_file(&fx.workdir, "src/auth.rs", body.as_bytes(), "agrega auth");
    fx.save();

    let outcome = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap();
    let ScanOutcome::Found(report) = outcome else {
        panic!("esperaba hallazgo, obtuvo {outcome:?}");
    };
    assert_eq!(report.commit, sha);
    assert_eq!(report.base_commit, base_sha);
    assert_eq!(report.total_findings, 1);
    assert!(!report.truncated);
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::DiffLine {
            commit: sha[..12].to_owned(),
            path: "src/auth.rs".to_owned(),
            line: 1,
        }
    );
    let serialized = serde_json::to_string(&report).unwrap();
    assert!(
        !serialized.contains(&secret),
        "el reporte nunca debe incluir el secreto: {serialized}"
    );
}

#[test]
fn detects_secret_added_then_deleted_in_later_commit() {
    let fx = Fixture::new();
    let secret = fake_token("AKIA", 16);
    let body = format!("aws_key = {secret}\n");
    let first_sha = commit_file(&fx.workdir, "creds.txt", body.as_bytes(), "agrega creds");
    git_ok(&fx.workdir, &["rm", "-q", "creds.txt"]);
    git_ok(&fx.workdir, &["commit", "-q", "-m", "borra creds"]);
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("un secreto borrado en un commit posterior sigue en la historia y debe detectarse");
    };
    assert_eq!(report.classes, vec![FindingKind::AwsAccessKey]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::DiffLine {
            commit: first_sha[..12].to_owned(),
            path: "creds.txt".to_owned(),
            line: 1,
        }
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn detects_secret_in_commit_message() {
    let fx = Fixture::new();
    let secret = fake_token("glpat-", 22);
    let msg = format!("fix auth\n\nprobado con {secret}");
    let sha = commit_file(&fx.workdir, "ok.txt", b"limpio\n", &msg);
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgo en mensaje de commit");
    };
    assert_eq!(report.classes, vec![FindingKind::GitlabToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::CommitMessage {
            commit: sha[..12].to_owned(),
            line: 3,
        }
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn detects_secret_in_snapshot_commit() {
    let fx = Fixture::new();
    let secret = fake_token("sk-", 24);
    // Archivo sin seguimiento: `save_run_branch` crea el commit de foto y lo mete en la rama.
    write_file(
        &fx.workdir,
        "untracked.env",
        format!("API={secret}\n").as_bytes(),
    );
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgo en el commit de foto");
    };
    assert_eq!(report.classes, vec![FindingKind::ApiKeySk]);
    assert!(matches!(
        &report.findings[0].location,
        FindingLocation::DiffLine { path, line: 1, .. } if path == "untracked.env"
    ));
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn detects_secret_values_in_diff_and_commit_message() {
    let fx = Fixture::new();
    let runtime_secret = "valor-secreto-de-corrida-99887766";
    let mut secrets = SandboxEnv::new();
    secrets.set("INTERNAL_AUTH_TOKEN", runtime_secret);

    let sha1 = commit_file(
        &fx.workdir,
        "notes.txt",
        format!("linea segura\nvalor={runtime_secret}\n").as_bytes(),
        "commit uno",
    );
    let sha2 = commit_file(
        &fx.workdir,
        "clean.txt",
        b"nada\n",
        &format!("mensaje con {runtime_secret}"),
    );
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&secrets, ScanLimits::default()).unwrap() else {
        panic!("esperaba hallazgos de secret_values");
    };
    assert_eq!(report.total_findings, 2);
    assert_eq!(report.classes, vec![FindingKind::EnvironmentValue]);
    assert!(report.findings.iter().any(|f| {
        f.location
            == FindingLocation::DiffLine {
                commit: sha1[..12].to_owned(),
                path: "notes.txt".to_owned(),
                line: 2,
            }
    }));
    assert!(report.findings.iter().any(|f| {
        f.location
            == FindingLocation::CommitMessage {
                commit: sha2[..12].to_owned(),
                line: 1,
            }
    }));
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains(runtime_secret)
    );
}

#[test]
fn detects_secret_in_filename_without_leaking_path() {
    let fx = Fixture::new();
    let secret = fake_token("ghp_", 34);
    let filename = format!("dump-{secret}.txt");
    let sha = commit_file(&fx.workdir, &filename, b"contenido inocuo\n", "archivo");
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgo por nombre de archivo");
    };
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::FilePath {
            commit: sha[..12].to_owned(),
        }
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn rejects_root_home_directory_file_and_symlink_h53() {
    // Empujamos directo al espejo para que `.home` quede en el árbol de la punta de la rama
    // (sin que `repo_save` la quite al armar la foto) y probar directamente la guarda H53.

    // 1. Directorio `.home/` en la punta de la rama.
    let fx_dir = Fixture::new();
    commit_file(
        &fx_dir.workdir,
        ".home/session.json",
        b"{}\n",
        "agrega home dir",
    );
    fx_dir.push_head_to_mirror();
    let ScanOutcome::Found(r) = fx_dir
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba rechazo por directorio .home/");
    };
    assert_eq!(r.classes, vec![FindingKind::ForbiddenHome]);
    assert!(matches!(
        &r.findings[0].location,
        FindingLocation::TreeEntry { path, .. } if path == ".home"
    ));

    // 2. Archivo regular `.home` en la punta de la rama.
    let fx_file = Fixture::new();
    commit_file(&fx_file.workdir, ".home", b"dato\n", "agrega home archivo");
    fx_file.push_head_to_mirror();
    let ScanOutcome::Found(r) = fx_file
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba rechazo por archivo .home");
    };
    assert_eq!(r.classes, vec![FindingKind::ForbiddenHome]);

    // 3. Enlace simbólico `.home` en la punta de la rama.
    let fx_link = Fixture::new();
    symlink("README.md", fx_link.workdir.join(".home")).unwrap();
    git_ok(&fx_link.workdir, &["add", "--", ".home"]);
    git_ok(
        &fx_link.workdir,
        &["commit", "-q", "-m", "agrega home symlink"],
    );
    fx_link.push_head_to_mirror();
    let ScanOutcome::Found(r) = fx_link
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba rechazo por symlink .home");
    };
    assert_eq!(r.classes, vec![FindingKind::ForbiddenHome]);
}

#[test]
fn fails_closed_when_diff_exceeds_byte_or_line_limit() {
    let fx = Fixture::new();
    let big = "a".repeat(4096) + "\n";
    commit_file(&fx.workdir, "big.txt", big.as_bytes(), "archivo grande");
    fx.save();

    let err = fx
        .scan(
            &SandboxEnv::new(),
            ScanLimits {
                max_total_bytes: 512,
                ..ScanLimits::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, ScanError::LimitExceeded { max: 512 }),
        "esperaba LimitExceeded, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "limit_exceeded");

    let err = fx
        .scan(
            &SandboxEnv::new(),
            ScanLimits {
                max_line_bytes: 256,
                ..ScanLimits::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, ScanError::LineTooLong { max: 256 }),
        "esperaba LineTooLong, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "line_too_long");
}

#[test]
fn fails_closed_on_added_binary_file() {
    let fx = Fixture::new();
    let bin = [
        0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x01,
    ];
    commit_file(&fx.workdir, "logo.png", &bin, "agrega binario");
    fx.save();

    let err = fx
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap_err();
    assert!(
        matches!(err, ScanError::BinaryFile),
        "esperaba BinaryFile, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "binary_file");
}

#[test]
fn fails_closed_on_missing_branch() {
    let fx = Fixture::new();
    let missing_issue = IssueId::from_uuid(Uuid::now_v7());
    let req = ScanRequest {
        repos_dir: &fx.repos_dir,
        entry: &fx.entry,
        issue_id: missing_issue,
        expected_commit: None,
        secrets: &SandboxEnv::new(),
        timeout: DEFAULT_TIMEOUT,
        limits: ScanLimits::default(),
        cancel: None,
    };
    let err = scan_branch(&req).unwrap_err();
    assert!(
        matches!(err, ScanError::MissingBranch { .. }),
        "esperaba MissingBranch, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "missing_branch");
}

#[test]
fn fails_closed_on_timeout_bounded_by_constant() {
    let fx = Fixture::new();
    commit_file(&fx.workdir, "ok.txt", b"ok\n", "commit");
    fx.save();

    let fake_git = fx._tmp.path().join("slow-git.sh");
    std::fs::write(&fake_git, "#!/bin/sh\nsleep 10\n").unwrap();
    std::fs::set_permissions(&fake_git, Permissions::from_mode(0o700)).unwrap();

    let req = ScanRequest {
        repos_dir: &fx.repos_dir,
        entry: &fx.entry,
        issue_id: fx.issue_id,
        expected_commit: None,
        secrets: &SandboxEnv::new(),
        timeout: SHORT_TIMEOUT,
        limits: ScanLimits::default(),
        cancel: None,
    };
    let started = Instant::now();
    let err = scan_branch_with_git(&req, &fake_git).unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(err, ScanError::Timeout { .. }),
        "esperaba Timeout, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "timeout");
    // Acotado contra `SHORT_TIMEOUT` (margen amplio para matar el grupo sin esperar los 10 s).
    assert!(
        elapsed < SHORT_TIMEOUT * 10,
        "el timeout tardó {elapsed:?} frente a {SHORT_TIMEOUT:?}"
    );
}

#[test]
fn caps_reported_findings_and_preserves_total_count() {
    let fx = Fixture::new();
    let mut lines = String::new();
    for i in 0..(MAX_REPORTED_FINDINGS + 5) {
        let tok = fake_token("ghp_", 34);
        lines.push_str(&format!("k{i} = \"{tok}\"\n"));
    }
    commit_file(&fx.workdir, "many.txt", lines.as_bytes(), "muchos secretos");
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgos");
    };
    assert_eq!(report.findings.len(), MAX_REPORTED_FINDINGS);
    assert_eq!(report.total_findings, MAX_REPORTED_FINDINGS + 5);
    assert!(report.truncated);
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
}

#[test]
fn detects_secret_in_quoted_filenames_with_quote_tab_and_backslash() {
    let secret = fake_token("ghp_", 34);
    let cases = [
        format!("dir/quote\"{secret}.txt"),
        format!("dir/tab\t{secret}.txt"),
        format!("dir/back\\{secret}.txt"),
    ];
    for filename in cases {
        let fx = Fixture::new();
        let sha = commit_file(&fx.workdir, &filename, b"contenido inocuo\n", "raro");
        fx.save();

        let ScanOutcome::Found(report) =
            fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
        else {
            panic!("esperaba hallazgo para nombre entrecomillado {filename:?}");
        };
        assert_eq!(report.classes, vec![FindingKind::GithubToken]);
        assert_eq!(
            report.findings[0].location,
            FindingLocation::FilePath {
                commit: sha[..12].to_owned(),
            }
        );
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(
            !serialized.contains(&secret),
            "el reporte nunca debe filtrar el secreto del nombre: {serialized}"
        );
    }
}

#[test]
fn detects_secret_in_quoted_binary_filename() {
    let fx = Fixture::new();
    let secret = fake_token("ghp_", 34);
    let filename = format!("bin/\"img\t{secret}.png");
    let bin = [0x89u8, b'P', b'N', b'G', 0x00, 0x01, 0x02];
    let sha = commit_file(&fx.workdir, &filename, &bin, "binario raro");
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgo por nombre de archivo binario entrecomillado");
    };
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::FilePath {
            commit: sha[..12].to_owned(),
        }
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn innocuous_quoted_filename_with_secret_content_reports_sanitized_nonempty_path() {
    let fx = Fixture::new();
    let secret = fake_token("ghp_", 34);
    let filename = "dir/a\"b\tc\\d.txt";
    let body = format!("token = \"{secret}\"\n");
    let sha = commit_file(&fx.workdir, filename, body.as_bytes(), "archivo raro");
    fx.save();

    let ScanOutcome::Found(report) = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap()
    else {
        panic!("esperaba hallazgo en contenido de archivo entrecomillado");
    };
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    let FindingLocation::DiffLine { commit, path, line } = &report.findings[0].location else {
        panic!(
            "esperaba DiffLine, obtuvo {:?}",
            report.findings[0].location
        );
    };
    assert_eq!(commit, &sha[..12]);
    assert_eq!(*line, 1);
    assert!(!path.is_empty(), "la ruta saneada no puede quedar vacía");
    assert!(
        !path.chars().any(char::is_control),
        "la ruta saneada no debe contener caracteres de control: {path:?}"
    );
    assert_eq!(path, "dir/a\"b c\\d.txt");
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));
}

#[test]
fn detects_secret_in_commit_author_name_and_committer_email() {
    // 1. Secreto en el nombre de autor.
    let fx_author = Fixture::new();
    let author_secret = fake_token("ghp_", 34);
    write_file(&fx_author.workdir, "a.txt", b"ok\n");
    git_ok(&fx_author.workdir, &["add", "--", "a.txt"]);
    let out = git_cmd(&fx_author.workdir, &["commit", "-q", "-m", "cambio limpio"])
        .env("GIT_AUTHOR_NAME", &author_secret)
        .env("GIT_AUTHOR_EMAIL", "dev@agents.agentkernel.local")
        .env("GIT_COMMITTER_NAME", "AgentKernel (dev)")
        .env("GIT_COMMITTER_EMAIL", "dev@agents.agentkernel.local")
        .output()
        .unwrap();
    assert!(out.status.success());
    let author_sha = git_ok(&fx_author.workdir, &["rev-parse", "HEAD"]);
    fx_author.save();

    let ScanOutcome::Found(report) = fx_author
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba hallazgo en nombre de autor");
    };
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::CommitHeader {
            commit: author_sha[..12].to_owned(),
            field: CommitHeaderField::AuthorName,
        }
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains(&author_secret)
    );

    // 2. Secreto en el correo del committer.
    let fx_committer = Fixture::new();
    let committer_secret = fake_token("glpat-", 22);
    let committer_email = format!("{committer_secret}@example.invalid");
    write_file(&fx_committer.workdir, "b.txt", b"ok\n");
    git_ok(&fx_committer.workdir, &["add", "--", "b.txt"]);
    let out = git_cmd(
        &fx_committer.workdir,
        &["commit", "-q", "-m", "cambio limpio"],
    )
    .env("GIT_AUTHOR_NAME", "AgentKernel (dev)")
    .env("GIT_AUTHOR_EMAIL", "dev@agents.agentkernel.local")
    .env("GIT_COMMITTER_NAME", "AgentKernel (dev)")
    .env("GIT_COMMITTER_EMAIL", &committer_email)
    .output()
    .unwrap();
    assert!(out.status.success());
    let committer_sha = git_ok(&fx_committer.workdir, &["rev-parse", "HEAD"]);
    fx_committer.save();

    let ScanOutcome::Found(report) = fx_committer
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba hallazgo en correo de committer");
    };
    assert_eq!(report.classes, vec![FindingKind::GitlabToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::CommitHeader {
            commit: committer_sha[..12].to_owned(),
            field: CommitHeaderField::CommitterEmail,
        }
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains(&committer_secret)
    );
}

#[test]
fn platform_commit_identity_and_snapshot_remain_clean() {
    let fx = Fixture::new();
    let base_sha = git_ok(&fx.workdir, &["rev-parse", "main"]);
    write_file(&fx.workdir, "src/app.rs", b"pub fn run() {}\n");
    git_ok(&fx.workdir, &["add", "--", "src/app.rs"]);
    let out = git_cmd(&fx.workdir, &["commit", "-q", "-m", "feat: agrega app"])
        .env("GIT_AUTHOR_NAME", "AgentKernel (dev)")
        .env("GIT_AUTHOR_EMAIL", "dev@agents.agentkernel.local")
        .env("GIT_COMMITTER_NAME", "AgentKernel (dev)")
        .env("GIT_COMMITTER_EMAIL", "dev@agents.agentkernel.local")
        .output()
        .unwrap();
    assert!(out.status.success());
    // Archivo sin seguimiento para que `fx.save()` también cree el commit de foto de la plataforma.
    write_file(&fx.workdir, "notes.txt", b"nota limpia\n");
    fx.save();

    let mirror = fx.repos_dir.join("acme").join("api.git");
    let expected_head = git_ok(
        &mirror,
        &["rev-parse", &format!("refs/heads/ak/issue-{}", fx.issue_id)],
    );
    let outcome = fx.scan(&SandboxEnv::new(), ScanLimits::default()).unwrap();
    assert_eq!(
        outcome,
        ScanOutcome::Clean(CleanScan {
            repo: "acme/api".to_owned(),
            branch: format!("ak/issue-{}", fx.issue_id),
            commit: expected_head,
            base_commit: base_sha,
        })
    );
}

#[test]
fn handles_extra_commit_headers_by_scanning_and_failing_closed() {
    // 1. Cabecera `encoding` con un secreto → hallazgo en ExtraHeader sin filtrar el texto.
    let fx_secret = Fixture::new();
    let secret = fake_token("ghp_", 34);
    write_file(&fx_secret.workdir, "a.txt", b"ok\n");
    git_ok(&fx_secret.workdir, &["add", "--", "a.txt"]);
    let sha = {
        git_ok(
            &fx_secret.workdir,
            &[
                "-c",
                &format!("i18n.commitEncoding={secret}"),
                "commit",
                "-q",
                "-m",
                "cambio",
            ],
        );
        git_ok(&fx_secret.workdir, &["rev-parse", "HEAD"])
    };
    fx_secret.save();

    let ScanOutcome::Found(report) = fx_secret
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap()
    else {
        panic!("esperaba hallazgo en cabecera extra");
    };
    assert_eq!(report.classes, vec![FindingKind::GithubToken]);
    assert_eq!(
        report.findings[0].location,
        FindingLocation::CommitHeader {
            commit: sha[..12].to_owned(),
            field: CommitHeaderField::ExtraHeader,
        }
    );
    assert!(!serde_json::to_string(&report).unwrap().contains(&secret));

    // 2. Cabecera `encoding` inocua (no estándar) → falla cerrado con UnexpectedCommitHeader.
    let fx_plain = Fixture::new();
    write_file(&fx_plain.workdir, "b.txt", b"ok\n");
    git_ok(&fx_plain.workdir, &["add", "--", "b.txt"]);
    git_ok(
        &fx_plain.workdir,
        &[
            "-c",
            "i18n.commitEncoding=ISO-8859-1",
            "commit",
            "-q",
            "-m",
            "cambio",
        ],
    );
    fx_plain.save();

    let err = fx_plain
        .scan(&SandboxEnv::new(), ScanLimits::default())
        .unwrap_err();
    assert!(
        matches!(err, ScanError::UnexpectedCommitHeader),
        "esperaba UnexpectedCommitHeader, obtuvo {err:?}"
    );
    assert_eq!(err.code(), "unexpected_commit_header");
}
