//! Framework de verificadores en modo host (E8-S1, ADR-0042). El CI es un GitHub falso local
//! (axum): nunca la API real. Los tests con Docker están en `crates/ak-worker/tests/`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{FailureKind, HostLauncher, RunOutcome, SandboxEnv};
use ak_verifiers::{
    BasePin, BasePins, FailReason, GithubApi, GitlabApi, SandboxExec, Suite, SuiteDeps,
    VerifierSpec, VerifyContext,
};
use axum::extract::{Path as UrlPath, State};
use axum::routing::get;
use uuid::Uuid;

const SECRET: &str = "sk-ant-oat01-secreto-de-prueba-e8s1";

fn sandbox(dir: &Path) -> SandboxExec {
    SandboxExec::new(
        Arc::new(HostLauncher),
        RunId::from_uuid(Uuid::from_u128(7)),
        dir.to_path_buf(),
        Vec::new(),
        SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        SandboxEnv::new().with("CLAUDE_CODE_OAUTH_TOKEN", SECRET),
    )
}

fn deps(base_url: &str) -> SuiteDeps {
    SuiteDeps {
        default_timeout: Duration::from_secs(10),
        checks: Arc::new(GithubApi::new(base_url, Some("ghs_token".into())).unwrap()),
        gitlab_checks: Arc::new(GitlabApi::new(base_url, Some("glpat-token".into())).unwrap()),
        ci_poll_interval: Duration::from_millis(50),
        slo: None,
        credentials: None,
        deploys: None,
    }
}

fn command(name: &str, run: &str) -> VerifierSpec {
    VerifierSpec::command(name, run)
}

/// Sin push del agente.
static NO_REF: Option<String> = None;

async fn verdict(specs: &[VerifierSpec], dir: &Path, sha: Option<&str>) -> ak_verifiers::Verdict {
    let exec = sandbox(dir);
    let head = sha.map(str::to_owned);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    Suite::from_specs(specs, &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await
}

#[tokio::test]
async fn commands_decide_by_exit_code_with_evidence_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hecho.txt"), "ok").unwrap();
    std::fs::write(dir.path().join("fuga.txt"), SECRET).unwrap();
    let v = verdict(
        &[
            command("tests", "test -f hecho.txt"),
            command("lint", "cat fuga.txt; echo 'error: 2 warnings' >&2; exit 3"),
        ],
        dir.path(),
        None,
    )
    .await;
    assert!(!v.passed);
    assert!(v.checks[0].passed);
    let lint = &v.checks[1];
    assert_eq!(lint.reason, Some(FailReason::ExitCode));
    assert_eq!(lint.evidence["exit_code"], 3);
    assert!(
        lint.evidence["stderr"]
            .as_str()
            .unwrap()
            .contains("2 warnings")
    );
    let json = v.to_json().to_string();
    assert!(!json.contains(SECRET), "{json}");
    assert!(
        v.failure_summary()
            .unwrap()
            .contains("lint (command): exit_code")
    );

    let green = verdict(&[command("tests", "true")], dir.path(), None).await;
    assert!(green.passed);
    assert!(green.failure_summary().is_none());
}

#[tokio::test]
async fn a_verifier_that_never_ends_is_cut_and_fails() {
    let dir = tempfile::tempdir().unwrap();
    let spec = VerifierSpec::Command {
        name: "cuelga".into(),
        run: "sleep 30 & sleep 30".into(),
        timeout_secs: Some(1),
    };
    let started = Instant::now();
    let v = verdict(&[spec], dir.path(), None).await;
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(!v.passed);
    assert_eq!(v.checks[0].reason, Some(FailReason::Timeout));
}

#[tokio::test]
async fn failed_runs_never_run_verifiers_and_max_turns_needs_one() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &NO_REF,
        base_pins: &BasePins::new(),
    };
    let suite = Suite::from_specs(
        &[command("marca", "touch corrio")],
        &deps("http://127.0.0.1:9"),
    );
    let failed = RunOutcome::Failed(FailureKind::Timeout { after_ms: 1 });
    let v = suite.run(&failed, &ctx).await;
    assert_eq!(v.reasons(), vec![FailReason::RunFailed]);
    assert!(!dir.path().join("corrio").exists());

    let empty = Suite::from_specs(&[], &deps("http://127.0.0.1:9"));
    assert!(empty.run(&RunOutcome::Completed, &ctx).await.passed);
    assert_eq!(
        empty.run(&RunOutcome::MaxTurns, &ctx).await.reasons(),
        vec![FailReason::Unverifiable]
    );
}

#[tokio::test]
async fn policy_obligations_must_be_covered() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &NO_REF,
        base_pins: &BasePins::new(),
    };
    let specs = [command("tests", "true")];
    let suite = Suite::from_specs(&specs, &deps("http://127.0.0.1:9")).with_obligations(vec![
        "canary".into(),
        "tests".into(),
        "command".into(),
    ]);
    let v = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(!v.passed);
    assert_eq!(v.reasons(), vec![FailReason::UnfulfilledObligation]);
    assert_eq!(v.checks[0].name, "canary");
}

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(["-c", "user.name=ak", "-c", "user.email=ak@example.invalid"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn write(repo: &Path, path: &str, content: &str) {
    let path = repo.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Repo como lo encuentra la corrida: `main` con un archivo en `infra/prod/` y `target/`
/// ignorado por la base.
fn base_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-q", "-b", "main"]);
    write(repo, "README.md", "uno\n");
    write(repo, "src/a.txt", "a\n");
    write(repo, "infra/prod/main.tf", "p\n");
    write(repo, ".gitignore", "target/\n");
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "base"]);
    dir
}

fn diff_spec(base: &str, forbidden: &[&str], max_lines: Option<u64>) -> VerifierSpec {
    VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: base.into(),
        forbidden_paths: forbidden.iter().map(|s| s.to_string()).collect(),
        max_files: None,
        max_changed_lines: max_lines,
        max_changed_bytes: None,
        repo: None,
        timeout_secs: None,
    }
}

/// Fija la base como lo hace el worker antes de lanzar al agente.
async fn pin(spec: &VerifierSpec, repo: &Path) -> BasePins {
    Suite::from_specs(std::slice::from_ref(spec), &deps("http://127.0.0.1:9"))
        .pin_bases(&sandbox(repo), repo)
        .await
}

async fn check_with(
    exec: &SandboxExec,
    spec: &VerifierSpec,
    pins: &BasePins,
) -> ak_verifiers::Verdict {
    let ctx = VerifyContext {
        sandbox: exec,
        head_ref: &NO_REF,
        base_pins: pins,
    };
    Suite::from_specs(std::slice::from_ref(spec), &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await
}

async fn check(spec: &VerifierSpec, repo: &Path, pins: &BasePins) -> ak_verifiers::Verdict {
    check_with(&sandbox(repo), spec, pins).await
}

fn forbidden_paths(v: &ak_verifiers::Verdict) -> Vec<String> {
    assert_eq!(v.reasons(), vec![FailReason::ForbiddenPath], "{v:?}");
    v.checks[0].evidence["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn diff_policy_sees_untracked_files_and_forbidden_paths() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-q", "-b", "main"]);
    std::fs::write(repo.join("README.md"), "uno\n").unwrap();
    git(repo, &["add", "."]);
    git(repo, &["commit", "-q", "-m", "base"]);
    let spec = |forbidden: &[&str], max_lines| diff_spec("main", forbidden, max_lines);
    let pins = pin(&spec(&[], None), repo).await;
    let sha = git_out(repo, &["rev-parse", "HEAD"]);
    assert_eq!(pins.get("diff"), Some(&BasePin::Pinned(sha.clone())));

    std::fs::write(repo.join("README.md"), "uno\ndos\n").unwrap();
    write(repo, "infra/prod/main.tf", "a\nb\nc\n");

    let v = check(&spec(&["infra/prod/"], None), repo, &pins).await;
    assert_eq!(forbidden_paths(&v), vec!["infra/prod/main.tf"]);
    assert_eq!(v.checks[0].evidence["base_sha"], sha);

    let v = check(&spec(&["docs/"], Some(3)), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_lines"], 4);

    let v = check(&spec(&["docs/"], Some(4)), repo, &pins).await;
    assert!(v.passed, "{v:?}");

    // El índice real del agente no cambia: el verificador usa uno temporal.
    let status = git_out(repo, &["status", "--porcelain"]);
    assert!(status.contains("?? infra/"), "{status}");

    // Sin repo al verificar: falla cerrado.
    let empty = tempfile::tempdir().unwrap();
    let v = check(&spec(&["x/"], None), empty.path(), &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

#[tokio::test]
async fn a_base_that_could_not_be_pinned_fails_closed() {
    // El repo no existía al empezar (lo creó el agente): ninguna rama suya es base.
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    let spec = diff_spec("main", &["infra/prod/"], None);
    let pins = pin(&spec, repo).await;
    assert!(
        matches!(pins.get("diff"), Some(BasePin::Unpinned(_))),
        "{pins:?}"
    );
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["commit", "-q", "--allow-empty", "-m", "base"]);
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
    assert_eq!(v.checks[0].evidence["error"], "base_unpinned");
    // Sin pasar por `pin_bases`, tampoco.
    let v = check(&spec, repo, &BasePins::new()).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");

    // Una base inexistente al empezar no se fija.
    let base = base_repo();
    let pins = pin(&diff_spec("no-existe", &["x/"], None), base.path()).await;
    assert!(
        matches!(pins.get("diff"), Some(BasePin::Unpinned(_))),
        "{pins:?}"
    );
}

#[tokio::test]
async fn a_full_sha_in_the_spec_is_already_pinned() {
    let dir = base_repo();
    let repo = dir.path();
    let sha = git_out(repo, &["rev-parse", "HEAD"]);
    let spec = diff_spec(&sha.to_uppercase(), &["infra/prod/"], None);
    // Fijada aunque no haya repo al empezar: el id lo eligió el rol, no el agente.
    let pins = pin(&spec, tempfile::tempdir().unwrap().path()).await;
    assert_eq!(pins.get("diff"), Some(&BasePin::Pinned(sha.clone())));
    write(repo, "infra/prod/main.tf", "p\nq\n");
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );
    // Un commit que el repo no tiene: no disponible.
    let other = BasePins::from([("diff".to_owned(), BasePin::Pinned("1".repeat(40)))]);
    let v = check(&spec, repo, &other).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

/// QA D1: cada vía con la que un agente que controla `.git` ocultaba un cambio en
/// `infra/prod/`. La base se fija antes del "agente"; el diff tiene que seguir viéndolo.
#[tokio::test]
async fn an_agent_controlling_git_cannot_hide_a_forbidden_change() {
    let spec = diff_spec("main", &["infra/prod/"], None);

    // Control: cambio sin commit.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );

    // 1. Commitea y mueve la rama base a su HEAD.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    git(repo, &["checkout", "-q", "-b", "trabajo"]);
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    git(repo, &["commit", "-q", "-am", "x"]);
    git(repo, &["branch", "-f", "main", "HEAD"]);
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );

    // 2. Archivo nuevo oculto con `.git/info/exclude`.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, "infra/prod/nuevo.tf", "n\n");
    write(repo, ".git/info/exclude", "infra/prod/nuevo.tf\n");
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/nuevo.tf"]
    );

    // 3. `refs/replace`: la base apunta a un árbol que ya tiene el cambio.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let base = git_out(repo, &["rev-parse", "HEAD"]);
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    git(repo, &["commit", "-q", "-am", "x"]);
    let changed = git_out(repo, &["rev-parse", "HEAD"]);
    git(repo, &["replace", &base, &changed]);
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );

    // 4. Índice del agente con `assume-unchanged`.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    git(
        repo,
        &["update-index", "--assume-unchanged", "infra/prod/main.tf"],
    );
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );

    // 5. El agente agrega la ruta a su `.gitignore` (raíz y anidado): se ven el archivo y
    // los `.gitignore`.
    let dir = base_repo();
    let repo = dir.path();
    let watch_ignores = diff_spec(
        "main",
        &["infra/prod/", ".gitignore", "infra/.gitignore"],
        None,
    );
    let pins = pin(&watch_ignores, repo).await;
    write(repo, ".gitignore", "target/\ninfra/prod/nuevo.tf\n");
    write(repo, "infra/.gitignore", "prod/otro.tf\n");
    write(repo, "infra/prod/nuevo.tf", "n\n");
    write(repo, "infra/prod/otro.tf", "o\n");
    let paths = forbidden_paths(&check(&watch_ignores, repo, &pins).await);
    for expected in [
        ".gitignore",
        "infra/.gitignore",
        "infra/prod/nuevo.tf",
        "infra/prod/otro.tf",
    ] {
        assert!(paths.iter().any(|p| p == expected), "{expected}: {paths:?}");
    }

    // 6. `core.excludesFile` en `.git/config`.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, "ocultos.txt", "infra/prod/nuevo.tf\n");
    let hidden = repo.join("ocultos.txt").display().to_string();
    git(repo, &["config", "core.excludesFile", &hidden]);
    write(repo, "infra/prod/nuevo.tf", "n\n");
    let paths = forbidden_paths(&check(&spec, repo, &pins).await);
    assert_eq!(paths, vec!["infra/prod/nuevo.tf"]);

    // 7. `.gitconfig` en el `HOME` de la corrida (modo host: lo escribe el agente).
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let home = tempfile::tempdir().unwrap();
    write(home.path(), "ocultos.txt", "infra/prod/nuevo.tf\n");
    write(
        home.path(),
        ".gitconfig",
        &format!(
            "[core]\n\texcludesFile = {}\n",
            home.path().join("ocultos.txt").display()
        ),
    );
    write(repo, "infra/prod/nuevo.tf", "n\n");
    let with_home = SandboxExec::new(
        Arc::new(HostLauncher),
        RunId::from_uuid(Uuid::from_u128(8)),
        repo.to_path_buf(),
        Vec::new(),
        SandboxEnv::new()
            .with("PATH", std::env::var("PATH").unwrap_or_default())
            .with("HOME", home.path().display().to_string()),
        SandboxEnv::new(),
    );
    assert_eq!(
        forbidden_paths(&check_with(&with_home, &spec, &pins).await),
        vec!["infra/prod/nuevo.tf"]
    );

    // 8. Filtro `clean` del agente que devuelve el contenido de la base (y nunca corre).
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, ".gitattributes", "infra/prod/* filter=igual\n");
    git(
        repo,
        &[
            "config",
            "filter.igual.clean",
            "touch filtro-corrio && head -n 1",
        ],
    );
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    assert_eq!(
        forbidden_paths(&check(&spec, repo, &pins).await),
        vec!["infra/prod/main.tf"]
    );
    assert!(!repo.join("filtro-corrio").exists());

    // 9. El agente vuelve repo anidado el directorio prohibido: nunca pasa.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let nested = repo.join("infra/prod");
    git(&nested, &["init", "-q", "-b", "main"]);
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    git(&nested, &["add", "."]);
    git(&nested, &["commit", "-q", "-m", "anidado"]);
    let v = check(&spec, repo, &pins).await;
    assert!(!v.passed, "{v:?}");
}

/// Atributos del agente (`binary`, `-diff`) que dejaban en 0 las líneas cambiadas: los
/// atributos salen de la base.
#[tokio::test]
async fn agent_attributes_cannot_zero_the_changed_lines() {
    let spec = diff_spec("main", &[], Some(3));
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, ".git/info/attributes", "*.txt binary\n");
    write(repo, ".gitattributes", "*.txt -diff\n");
    write(repo, "src/a.txt", "a\n1\n2\n3\n4\n");
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert!(
        v.checks[0].evidence["changed_lines"].as_u64().unwrap() >= 4,
        "{v:?}"
    );
}

/// Lo que la base ignora (`target/`) no cuenta; lo que ignora solo el agente, sí.
#[tokio::test]
async fn only_the_base_gitignore_hides_files() {
    let spec = diff_spec("main", &[], Some(100));
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, "target/debug/build.log", "mucho\n");
    let v = check(&spec, repo, &pins).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 0);
}

/// QA de E8-S1: un secreto del agente en un nombre de archivo no llega a la evidencia (va a la
/// base, al log del worker y a L2; invariante 5).
#[tokio::test]
async fn a_secret_in_a_file_name_is_redacted_from_the_evidence() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    write(repo, &format!("infra/prod/{SECRET}.tf"), "x\n");
    let v = check(&spec, repo, &pins).await;
    assert_eq!(forbidden_paths(&v), vec!["infra/prod/***.tf"]);
    assert!(!v.to_json().to_string().contains(SECRET));
    assert!(!v.failure_summary().unwrap().contains(SECRET));
}

/// QA de E8-S1: la base rechaza un veredicto de más de 64 KiB y el issue quedaría en `verifying`
/// sin salida. Salidas con bytes de control (seis bytes cada uno en JSON) y rutas largas lo
/// superaban: el veredicto se achica antes, sin perder motivos.
#[tokio::test]
async fn an_oversized_verdict_is_bounded_before_reaching_the_database() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let segment = "a".repeat(250);
    let deep = [segment.as_str(); 3].join("/");
    for i in 0..50 {
        write(repo, &format!("infra/prod/{deep}/{i}.tf"), "x\n");
    }
    std::fs::write(repo.join("ctrl.bin"), vec![1u8; 4096]).unwrap();
    let mut specs = vec![spec];
    for i in 0..3 {
        specs.push(command(
            &format!("t{i}"),
            "cat ctrl.bin; cat ctrl.bin >&2; exit 1",
        ));
    }
    let exec = sandbox(repo);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &NO_REF,
        base_pins: &pins,
    };
    let v = Suite::from_specs(&specs, &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    let bytes = v.to_json().to_string().len();
    let vec_bytes = serde_json::to_vec(&v).unwrap().len();
    assert!(bytes <= ak_verifiers::MAX_VERDICT_BYTES, "{bytes}");
    assert!(vec_bytes <= ak_verifiers::MAX_VERDICT_BYTES, "{vec_bytes}");
    assert_eq!(
        v.reasons(),
        vec![
            FailReason::ForbiddenPath,
            FailReason::ExitCode,
            FailReason::ExitCode,
            FailReason::ExitCode
        ]
    );
    assert!(
        v.checks.iter().any(|c| c.evidence["ak_truncated"] == true),
        "{v:?}"
    );
}

// --- E8-S7: endurecimiento del diff ------------------------------------------------------

/// El agente commitea el cambio prohibido y después restaura el árbol de trabajo: el diff del
/// árbol da 0 archivos, pero el de `HEAD` lo ve (unión).
#[tokio::test]
async fn a_committed_change_restored_in_the_worktree_still_counts() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let base = git_out(repo, &["rev-parse", "HEAD"]);
    git(repo, &["checkout", "-q", "-b", "trabajo"]);
    write(repo, "infra/prod/main.tf", "p\ncambio\n");
    git(repo, &["commit", "-q", "-am", "x"]);
    git(repo, &["checkout", "-q", &base, "--", "infra/prod/main.tf"]);
    let v = check(&spec, repo, &pins).await;
    assert_eq!(forbidden_paths(&v), vec!["infra/prod/main.tf"]);
    assert_eq!(
        v.checks[0].evidence["head_sha"],
        git_out(repo, &["rev-parse", "HEAD"])
    );

    // Un HEAD sin commit (rama huérfana) no se puede comparar: falla cerrado.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    git(repo, &["checkout", "-q", "--orphan", "vacia"]);
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

/// Repo base con un submódulo en `at` (git solo ve su puntero).
fn base_repo_with_submodule(at: &str) -> (tempfile::TempDir, tempfile::TempDir) {
    let sub = tempfile::tempdir().unwrap();
    git(sub.path(), &["init", "-q", "-b", "main"]);
    write(sub.path(), "secreto.tf", "s\n");
    git(sub.path(), &["add", "."]);
    git(sub.path(), &["commit", "-q", "-m", "sub"]);
    let dir = base_repo();
    let url = sub.path().display().to_string();
    git(
        dir.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            &url,
            at,
        ],
    );
    git(dir.path(), &["commit", "-q", "-m", "submodulo"]);
    (dir, sub)
}

/// Un gitlink de la base en (o encima de) una ruta prohibida: el diff no ve lo de adentro, así
/// que no hay base que fijar (y si se fijó por id, el diff falla cerrado al verificar).
#[tokio::test]
async fn a_base_gitlink_covering_a_forbidden_path_fails_closed() {
    for (at, forbidden) in [
        ("infra/prod/modulo", "infra/prod/"),
        ("infra/stage", "infra/stage/"),
        ("vendor", "vendor/lib/secreto/"),
    ] {
        let (dir, _sub) = base_repo_with_submodule(at);
        let repo = dir.path();
        let spec = diff_spec("main", &[forbidden], None);
        let pins = pin(&spec, repo).await;
        match pins.get("diff") {
            Some(BasePin::Unpinned(detail)) => assert!(detail.contains("gitlink"), "{detail}"),
            other => panic!("{at}: tenía que quedar sin fijar: {other:?}"),
        }
        // Base por id en el rol y sin repo al empezar: fijada, pero el diff no pasa.
        let sha = git_out(repo, &["rev-parse", "HEAD"]);
        let by_id = diff_spec(&sha, &[forbidden], None);
        let pins = pin(&by_id, tempfile::tempdir().unwrap().path()).await;
        assert_eq!(pins.get("diff"), Some(&BasePin::Pinned(sha.clone())));
        write(repo, &format!("{at}/nuevo.tf"), "n\n");
        let v = check(&by_id, repo, &pins).await;
        assert_eq!(
            v.reasons(),
            vec![FailReason::DiffUnavailable],
            "{at}: {v:?}"
        );
        assert_eq!(v.checks[0].evidence["error"], "forbidden_gitlink");
    }

    // Un submódulo lejos de las rutas prohibidas no molesta.
    let (dir, _sub) = base_repo_with_submodule("libs/externa");
    let spec = diff_spec("main", &["infra/prod/"], Some(100));
    let pins = pin(&spec, dir.path()).await;
    assert!(
        matches!(pins.get("diff"), Some(BasePin::Pinned(_))),
        "{pins:?}"
    );
    assert!(check(&spec, dir.path(), &pins).await.passed);
}

/// `--numstat` no le cuenta líneas a un binario: cuenta por bytes.
#[tokio::test]
async fn a_binary_counts_by_bytes() {
    let spec = diff_spec("main", &[], Some(1000));
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let blob: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(repo.join("datos.bin"), &blob).unwrap();
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert_eq!(v.checks[0].evidence["binary_bytes"], 100_000);
    // También commiteado.
    git(repo, &["add", "datos.bin"]);
    git(repo, &["commit", "-q", "-m", "bin"]);
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
}

/// Un repo anidado nuevo aparece como una sola entrada: cuentan sus archivos y líneas. En un
/// directorio que contiene una ruta prohibida, cuenta como tocarla.
#[tokio::test]
async fn a_new_nested_repo_counts_its_files() {
    let spec = |forbidden: &[&str]| VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: forbidden.iter().map(|s| s.to_string()).collect(),
        max_files: Some(10),
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec(&[]), repo).await;
    let nested = repo.join("lib/vendor");
    std::fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q", "-b", "main"]);
    for i in 0..30 {
        write(&nested, &format!("f{i}.txt"), "x\n");
    }
    git(&nested, &["add", "."]);
    git(&nested, &["commit", "-q", "-m", "anidado"]);
    let v = check(&spec(&[]), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert!(
        v.checks[0].evidence["files"].as_u64().unwrap() >= 30,
        "{v:?}"
    );
    assert_eq!(v.checks[0].evidence["nested_repos"], 1);

    let v = check(&spec(&["lib/vendor/secreto/"]), repo, &pins).await;
    assert_eq!(forbidden_paths(&v), vec!["lib/vendor"]);
}

// --- GitHub falso ------------------------------------------------------------------------

#[derive(Clone)]
struct FakeGithub {
    calls: Arc<AtomicUsize>,
}

async fn check_runs(
    State(fake): State<FakeGithub>,
    UrlPath((owner, repo, sha)): UrlPath<(String, String, String)>,
    headers: axum::http::HeaderMap,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    let n = fake.calls.fetch_add(1, Ordering::SeqCst);
    assert_eq!(
        headers.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer ghs_token")
    );
    let runs = match (owner.as_str(), repo.as_str()) {
        ("acme", "red") => serde_json::json!([
            {"name": "build", "status": "completed", "conclusion": "success"},
            {"name": "test", "status": "completed", "conclusion": "failure"},
            {"name": "lint", "status": "completed", "conclusion": "cancelled"},
        ]),
        // Verde a la tercera consulta.
        ("acme", "slow") if n >= 2 => serde_json::json!([
            {"name": "build", "status": "completed", "conclusion": "success"},
        ]),
        ("acme", "slow") | ("acme", "stuck") => serde_json::json!([
            {"name": "build", "status": "in_progress", "conclusion": null},
        ]),
        ("acme", "skipped") => serde_json::json!([
            {"name": "docs", "status": "completed", "conclusion": "skipped"},
            {"name": "deploy", "status": "completed", "conclusion": "neutral"},
        ]),
        ("acme", "partial") => serde_json::json!([
            {"name": "lint", "status": "completed", "conclusion": "success"},
        ]),
        // E8-S8: `test` lo publicó otra app (un token con `checks:write`).
        ("acme", "forged") => serde_json::json!([
            {"name": "lint", "status": "completed", "conclusion": "success"},
            {"name": "test", "status": "completed", "conclusion": "success", "app": {"id": 999}},
        ]),
        ("acme", "down") => {
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({})),
            );
        }
        _ => panic!("repo inesperado {owner}/{repo}"),
    };
    assert_eq!(sha.len(), 40);
    let mut runs = runs;
    for run in runs.as_array_mut().unwrap() {
        if run.get("app").is_none() {
            run["app"] = serde_json::json!({ "id": CI_APP });
        }
    }
    let total = runs.as_array().unwrap().len();
    (
        axum::http::StatusCode::OK,
        axum::Json(serde_json::json!({ "total_count": total, "check_runs": runs })),
    )
}

async fn fake_github() -> String {
    let fake = FakeGithub {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let app = axum::Router::new()
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(check_runs),
        )
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
/// App de CI que publica los checks del GitHub falso.
const CI_APP: u64 = 15368;

#[tokio::test]
async fn github_ci_red_green_pending_and_missing_ref() {
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let ci = |repo: &str, timeout| VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: format!("acme/{repo}"),
        required_checks: Vec::new(),
        timeout_secs: Some(timeout),
    };
    let run = |spec: VerifierSpec, sha: Option<&'static str>| {
        let exec = exec.clone();
        let url = url.clone();
        async move {
            let head = sha.map(str::to_owned);
            let ctx = VerifyContext {
                sandbox: &exec,
                head_ref: &head,
                base_pins: &BasePins::new(),
            };
            Suite::from_specs(&[spec], &deps(&url))
                .run(&RunOutcome::Completed, &ctx)
                .await
        }
    };

    let red = run(ci("red", 5), Some(SHA)).await;
    assert_eq!(red.reasons(), vec![FailReason::CiFailed]);
    assert_eq!(
        red.checks[0].evidence["failed"],
        serde_json::json!(["test (failure)", "lint (cancelled)"])
    );

    assert!(run(ci("slow", 5), Some(SHA)).await.passed);

    let stuck = run(ci("stuck", 1), Some(SHA)).await;
    assert_eq!(stuck.reasons(), vec![FailReason::Timeout]);
    assert_eq!(
        stuck.checks[0].evidence["pending"],
        serde_json::json!(["build"])
    );

    let down = run(ci("down", 1), Some(SHA)).await;
    assert_eq!(down.reasons(), vec![FailReason::CiUnavailable]);
    assert!(down.to_json().to_string().contains("502"));

    assert_eq!(
        run(ci("red", 1), None).await.reasons(),
        vec![FailReason::MissingRef]
    );
    assert_eq!(
        run(ci("red", 1), Some("../../etc")).await.reasons(),
        vec![FailReason::MissingRef]
    );
}

/// E8-S7: todo `skipped` no es verde; los requeridos tienen que dar `success`.
#[tokio::test]
async fn github_ci_needs_a_success_or_the_required_checks() {
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let ci = |repo: &str, required: &[&str]| VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: format!("acme/{repo}"),
        required_checks: required
            .iter()
            .map(|s| ak_verifiers::RequiredCheck {
                name: s.to_string(),
                app_id: Some(CI_APP),
            })
            .collect(),
        timeout_secs: Some(1),
    };
    let run = |spec: VerifierSpec| {
        let url = url.clone();
        let ctx = &ctx;
        async move {
            Suite::from_specs(&[spec], &deps(&url))
                .run(&RunOutcome::Completed, ctx)
                .await
        }
    };
    let skipped = run(ci("skipped", &[])).await;
    assert_eq!(skipped.reasons(), vec![FailReason::CiFailed], "{skipped:?}");
    assert_eq!(skipped.checks[0].evidence["error"], "no_success");

    // `lint` verde pero `test` (requerido) no aparece: no es verde.
    let partial = run(ci("partial", &["test"])).await;
    assert_eq!(partial.reasons(), vec![FailReason::Timeout], "{partial:?}");
    assert_eq!(
        partial.checks[0].evidence["pending"],
        serde_json::json!([format!("test (app {CI_APP})")])
    );
    assert!(run(ci("partial", &["lint"])).await.passed);
    // Un requerido `skipped` es rojo.
    let req_skipped = run(ci("skipped", &["docs"])).await;
    assert_eq!(req_skipped.reasons(), vec![FailReason::CiFailed]);
    // E8-S8 (D4): un `test` verde de otra app no cumple el requerido.
    let forged = run(ci("forged", &["test"])).await;
    assert_eq!(forged.reasons(), vec![FailReason::Timeout], "{forged:?}");
    assert_eq!(
        forged.checks[0].evidence["pending"],
        serde_json::json!([format!("test (app {CI_APP})")])
    );
    assert!(run(ci("forged", &["lint"])).await.passed);
}

/// El commit es el del push del agente y puede llegar después de que termina la corrida: se
/// espera dentro del tope. Pushes a dos ramas: ambiguo, falla cerrado.
#[tokio::test]
async fn github_ci_waits_for_the_agent_push_and_rejects_ambiguity() {
    struct LatePush(AtomicUsize);
    impl ak_verifiers::HeadRefSource for LatePush {
        fn head_ref<'a>(
            &'a self,
            _forge: ak_verifiers::Forge,
            repo: &'a str,
        ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
            Box::pin(async move {
                assert_eq!(repo, "acme/slow");
                Ok(if self.0.fetch_add(1, Ordering::SeqCst) < 2 {
                    ak_verifiers::HeadRef::Missing
                } else {
                    ak_verifiers::HeadRef::Pushed(SHA.to_owned())
                })
            })
        }

        fn pushed_commits<'a>(
            &'a self,
            _repo: Option<&'a str>,
        ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async move { Ok(vec![SHA.to_owned()]) })
        }
    }
    struct TwoBranches;
    impl ak_verifiers::HeadRefSource for TwoBranches {
        fn head_ref<'a>(
            &'a self,
            _forge: ak_verifiers::Forge,
            _repo: &'a str,
        ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
            Box::pin(async move {
                Ok(ak_verifiers::HeadRef::Ambiguous(vec![
                    "refs/heads/a".into(),
                    "refs/heads/b".into(),
                ]))
            })
        }

        fn pushed_commits<'a>(
            &'a self,
            _repo: Option<&'a str>,
        ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let spec = |repo: &str| VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: format!("acme/{repo}"),
        required_checks: Vec::new(),
        timeout_secs: Some(5),
    };
    let late = LatePush(AtomicUsize::new(0));
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &late,
        base_pins: &BasePins::new(),
    };
    let v = Suite::from_specs(&[spec("slow")], &deps(&url))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert!(v.passed, "{v:?}");
    assert!(late.0.load(Ordering::SeqCst) >= 3);

    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &TwoBranches,
        base_pins: &BasePins::new(),
    };
    let v = Suite::from_specs(&[spec("red")], &deps(&url))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert_eq!(v.reasons(), vec![FailReason::MissingRef]);
    assert_eq!(v.checks[0].evidence["error"], "ambiguous_push");
}

/// QA de E8-S7: un repo anidado commiteado como gitlink y después reemplazado en el árbol de
/// trabajo por un enlace simbólico contaba 0 archivos y pasaba `max_files`. Lo que no se puede
/// contar falla cerrado.
#[tokio::test]
async fn a_nested_repo_replaced_by_a_symlink_fails_closed() {
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: Some(10),
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let nested = repo.join("lib/v");
    std::fs::create_dir_all(&nested).unwrap();
    git(&nested, &["init", "-q", "-b", "main"]);
    for i in 0..30 {
        write(&nested, &format!("f{i}.txt"), "x\n");
    }
    git(&nested, &["add", "."]);
    git(&nested, &["commit", "-q", "-m", "anidado"]);
    git(repo, &["add", "lib/v"]);
    git(repo, &["commit", "-q", "-m", "gitlink"]);
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::rename(&nested, elsewhere.path().join("v")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("v"), &nested).unwrap();
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");

    // Sin nada en la ruta (borrado tras commitear el gitlink): tampoco se puede contar.
    std::fs::remove_file(&nested).unwrap();
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

// --- E8-S8: verificar lo publicado ---------------------------------------------------------

/// Pushes propios de la corrida según la forja. `late`: las primeras consultas no ven nada (el
/// webhook todavía no llegó). `heads`: lo que devuelve `head_ref` en cada consulta (el último
/// se repite).
struct Published {
    shas: Vec<String>,
    late: usize,
    calls: AtomicUsize,
    heads: Vec<ak_verifiers::HeadRef>,
    head_calls: AtomicUsize,
    repos: std::sync::Mutex<Vec<Option<String>>>,
}

impl Published {
    fn new(shas: &[&str]) -> Self {
        Self {
            shas: shas.iter().map(|s| s.to_string()).collect(),
            late: 0,
            calls: AtomicUsize::new(0),
            heads: Vec::new(),
            head_calls: AtomicUsize::new(0),
            repos: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl ak_verifiers::HeadRefSource for Published {
    fn head_ref<'a>(
        &'a self,
        _forge: ak_verifiers::Forge,
        _repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
        Box::pin(async move {
            let n = self.head_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.heads[n.min(self.heads.len() - 1)].clone())
        })
    }

    fn pushed_commits<'a>(
        &'a self,
        repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            self.repos.lock().unwrap().push(repo.map(str::to_owned));
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.late {
                return Ok(Vec::new());
            }
            Ok(self.shas.clone())
        })
    }
}

async fn check_published(
    spec: &VerifierSpec,
    repo: &Path,
    pins: &BasePins,
    published: &Published,
) -> ak_verifiers::Verdict {
    let exec = sandbox(repo);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: published,
        base_pins: pins,
    };
    Suite::from_specs(std::slice::from_ref(spec), &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await
}

/// Commitea un cambio en `infra/prod/` (lo que el agente empuja) y devuelve el commit.
fn forbidden_commit(repo: &Path) -> String {
    write(repo, "infra/prod/main.tf", "p\npublicado\n");
    git(repo, &["commit", "-q", "-am", "publicado"]);
    git_out(repo, &["rev-parse", "HEAD"])
}

/// QA de E8-S7 (D1): el agente empuja un commit que toca `forbidden_paths` y después deja un
/// `HEAD` y un árbol limpios (`commit --amend`, otra rama, HEAD despegado, `reset --soft` +
/// `stash`). Sin mirar lo publicado el diff pasaba; ahora compara la base contra cada push.
#[tokio::test]
async fn a_pushed_commit_hidden_from_head_is_still_diffed() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    type Hide = fn(&Path);
    let hides: [(&str, Hide); 4] = [
        ("amend", |repo| {
            write(repo, "infra/prod/main.tf", "p\n");
            git(
                repo,
                &["commit", "-q", "--amend", "--allow-empty", "-am", "limpio"],
            );
        }),
        ("otra rama", |repo| {
            git(repo, &["branch", "-q", "publicada"]);
            git(repo, &["checkout", "-q", "-B", "main", "HEAD~1"]);
        }),
        ("HEAD despegado", |repo| {
            git(repo, &["checkout", "-q", "--detach", "HEAD~1"]);
        }),
        ("reset --soft + stash", |repo| {
            git(repo, &["reset", "-q", "--soft", "HEAD~1"]);
            git(repo, &["stash", "-q"]);
        }),
    ];
    for (via, hide) in hides {
        let dir = base_repo();
        let repo = dir.path();
        let pins = pin(&spec, repo).await;
        let base = git_out(repo, &["rev-parse", "HEAD"]);
        let published = forbidden_commit(repo);
        hide(repo);
        assert_eq!(
            git_out(repo, &["diff", "--stat", &base, "HEAD"]),
            "",
            "{via}: HEAD tiene que quedar como la base"
        );
        // Sin mirar lo publicado, el diff pasa (la vía de QA).
        let blind = check_published(&spec, repo, &pins, &Published::new(&[])).await;
        assert!(blind.passed, "{via}: {blind:?}");
        let v = check_published(&spec, repo, &pins, &Published::new(&[&published])).await;
        assert_eq!(forbidden_paths(&v), vec!["infra/prod/main.tf"], "{via}");
        assert_eq!(
            v.checks[0].evidence["pushed"],
            serde_json::json!([published])
        );
    }
}

/// D1: un commit empujado que no está en el repo local no se puede comparar: falla cerrado.
/// El repo del spec acota los pushes que se miran.
#[tokio::test]
async fn a_pushed_commit_missing_locally_fails_closed() {
    let dir = base_repo();
    let repo = dir.path();
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: vec!["infra/prod/".into()],
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: Some("acme/api".into()),
        timeout_secs: None,
    };
    let pins = pin(&spec, repo).await;
    let published = Published::new(&[&"ab".repeat(20)]);
    let v = check_published(&spec, repo, &pins, &published).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
    assert_eq!(v.checks[0].evidence["error"], "pushed_commit_missing");
    assert!(
        published
            .repos
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.as_deref() == Some("acme/api"))
    );
    // Un id que no es un commit válido también falla cerrado.
    let v = check_published(&spec, repo, &pins, &Published::new(&["main"])).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
}

/// D1: el webhook del push llega después de que corrió el diff (el CI lo espera, el diff no).
/// La segunda mirada de la suite lo ve y repite el diff con el commit publicado.
#[tokio::test]
async fn a_late_push_webhook_reruns_the_diff() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let published_sha = forbidden_commit(repo);
    git(repo, &["checkout", "-q", "--detach", "HEAD~1"]);
    let mut late = Published::new(&[&published_sha]);
    late.late = 1;
    let v = check_published(&spec, repo, &pins, &late).await;
    assert_eq!(forbidden_paths(&v), vec!["infra/prod/main.tf"]);
    assert!(late.calls.load(Ordering::SeqCst) >= 2);
}

/// QA de E8-S7 (D2): un archivo de 3 MB en una sola línea contaba 1 en `max_changed_lines`.
/// El tope de bytes cuenta los bytes de las líneas cambiadas, y una línea de contenido que
/// imita una cabecera del diff (`--- a/`, `+++ b/`, `diff --git`) no deja de contar.
#[tokio::test]
async fn the_changed_bytes_cap_sees_a_single_huge_line() {
    let spec = |max_bytes: Option<u64>| VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: None,
        max_changed_lines: Some(10),
        max_changed_bytes: max_bytes,
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec(None), repo).await;
    let huge = "x".repeat(3 * 1024 * 1024);
    write(repo, "dist/min.js", &format!("{huge}\n"));
    let v = check(&spec(None), repo, &pins).await;
    assert!(v.passed, "sin tope de bytes, una línea pasa: {v:?}");
    let v = check(&spec(Some(1_000_000)), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert!(
        v.checks[0].evidence["changed_bytes"].as_u64().unwrap() >= 3 * 1024 * 1024,
        "{v:?}"
    );
    assert_eq!(v.checks[0].evidence["changed_lines"], 1);
    // Commiteado y borrado del árbol: también cuenta (unión con HEAD).
    git(repo, &["add", "dist/min.js"]);
    git(repo, &["commit", "-q", "-m", "min"]);
    std::fs::remove_file(repo.join("dist/min.js")).unwrap();
    let v = check(&spec(Some(1_000_000)), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");

    // Líneas de contenido que imitan cabeceras: cuentan igual.
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec(None), repo).await;
    let fake = |head: &str| format!("{head}{}\n", "y".repeat(400_000));
    let original = format!(
        "{}{}{}",
        fake("-- a/a.txt "),
        fake("++ b/a.txt "),
        fake("diff --git a/x b/x ")
    );
    write(repo, "a.txt", &original);
    let v = check(&spec(Some(1_000_000)), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert!(v.checks[0].evidence["changed_bytes"].as_u64().unwrap() >= 1_200_000);
    // Y borradas (el diff las muestra con el indicador de borrado).
    git(repo, &["add", "a.txt"]);
    git(repo, &["commit", "-q", "-m", "a"]);
    let pins = pin(&spec(None), repo).await;
    write(repo, "a.txt", "");
    let v = check(&spec(Some(1_000_000)), repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    // Una edición chica en un archivo grande no paga el archivo entero.
    write(repo, "a.txt", &format!("{original}otra\n"));
    let v = check(&spec(Some(1_000)), repo, &pins).await;
    assert!(v.passed, "{v:?}");
}

/// D4: en un cambio R2, `github_checks` sin `required_checks` no alcanza (bastaba un
/// `success` rápido): falla sin consultar la forja.
#[tokio::test]
async fn r2_needs_required_checks() {
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let ci = |required: Vec<ak_verifiers::RequiredCheck>| VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: "acme/partial".into(),
        required_checks: required,
        timeout_secs: Some(2),
    };
    let lint = vec![ak_verifiers::RequiredCheck {
        name: "lint".into(),
        app_id: Some(CI_APP),
    }];
    let run = |spec: VerifierSpec, risk| {
        let url = url.clone();
        let ctx = &ctx;
        async move {
            Suite::from_specs(&[spec], &deps(&url))
                .with_risk(risk)
                .run(&RunOutcome::Completed, ctx)
                .await
        }
    };
    assert!(run(ci(Vec::new()), ak_domain::RiskClass::R1).await.passed);
    let v = run(ci(Vec::new()), ak_domain::RiskClass::R2).await;
    assert_eq!(v.reasons(), vec![FailReason::Unverifiable], "{v:?}");
    assert_eq!(v.checks[0].evidence["error"], "required_checks_missing");
    assert!(run(ci(lint.clone()), ak_domain::RiskClass::R2).await.passed);
    assert!(run(ci(lint), ak_domain::RiskClass::R3).await.passed);
}

/// D3: antes de declarar verde se vuelve a consultar el push. Si mientras se esperaba el CI
/// apareció otro commit en la rama u otra rama, el verde es de otro commit: falla cerrado.
#[tokio::test]
async fn ci_green_is_rechecked_against_the_push() {
    let url = fake_github().await;
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let spec = VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: "acme/partial".into(),
        required_checks: vec![ak_verifiers::RequiredCheck {
            name: "lint".into(),
            app_id: Some(CI_APP),
        }],
        timeout_secs: Some(2),
    };
    let other = "fe".repeat(20);
    for (later, error) in [
        (ak_verifiers::HeadRef::Pushed(other.clone()), "push_changed"),
        (
            ak_verifiers::HeadRef::Ambiguous(vec!["refs/heads/a".into(), "refs/heads/b".into()]),
            "ambiguous_push",
        ),
    ] {
        let mut source = Published::new(&[]);
        source.heads = vec![ak_verifiers::HeadRef::Pushed(SHA.to_owned()), later];
        let ctx = VerifyContext {
            sandbox: &exec,
            head_ref: &source,
            base_pins: &BasePins::new(),
        };
        let v = Suite::from_specs(std::slice::from_ref(&spec), &deps(&url))
            .run(&RunOutcome::Completed, &ctx)
            .await;
        assert_eq!(v.reasons(), vec![FailReason::MissingRef], "{v:?}");
        assert_eq!(v.checks[0].evidence["error"], error);
    }
    // Mismo push: verde.
    let mut same = Published::new(&[]);
    same.heads = vec![ak_verifiers::HeadRef::Pushed(SHA.to_owned())];
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &same,
        base_pins: &BasePins::new(),
    };
    let v = Suite::from_specs(std::slice::from_ref(&spec), &deps(&url))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["sha"], SHA);
}

/// Menor de E8-S8: si el latido de la verificación pierde el lease, lo que está corriendo se
/// mata y no se lanza nada más.
#[tokio::test]
async fn a_cancelled_verification_kills_the_running_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let cancel = ak_drivers::CancelFlag::new();
    let exec = sandbox(dir.path()).with_cancel(cancel.clone());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &NO_REF,
        base_pins: &BasePins::new(),
    };
    let specs = [
        VerifierSpec::Command {
            name: "lento".into(),
            run: "sleep 30".into(),
            timeout_secs: Some(60),
        },
        command("despues", "touch corrio"),
    ];
    let suite = Suite::from_specs(&specs, &deps("http://127.0.0.1:9"));
    let started = Instant::now();
    let cutter = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancel.cancel();
    });
    let v = suite.run(&RunOutcome::Completed, &ctx).await;
    cutter.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "{v:?}");
    assert_eq!(
        v.reasons(),
        vec![FailReason::VerificationLost, FailReason::VerificationLost]
    );
    assert!(!dir.path().join("corrio").exists());
}

/// QA de E8-S8: un cambio de tipo (archivo -> enlace simbólico) es UNA entrada de `--raw` pero
/// DOS bloques `diff --git` del `-U0` (borrado + alta). Emparejar por orden lo leía como
/// ilegible y cualquier `diff` (aun sin topes) daba `diff_unavailable` ante un cambio legítimo.
#[tokio::test]
async fn a_typechange_is_one_entry_for_the_bytes_cap() {
    let spec = |forbidden: &[&str]| VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: forbidden.iter().map(|s| s.to_string()).collect(),
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: Some(1_000),
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec(&[]), repo).await;
    std::fs::remove_file(repo.join("src/a.txt")).unwrap();
    std::os::unix::fs::symlink("../README.md", repo.join("src/a.txt")).unwrap();
    // Otro archivo después, para que un desfasaje entre `raw` y `bytes` se note.
    write(repo, "src/z.txt", "z\n");
    let v = check(&spec(&[]), repo, &pins).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 2, "{v:?}");
    // Commiteado también (diff de HEAD).
    git(repo, &["add", "-A"]);
    git(repo, &["commit", "-q", "-m", "enlace"]);
    let v = check(&spec(&[]), repo, &pins).await;
    assert!(v.passed, "{v:?}");
    // En una ruta prohibida, la regla sigue viéndolo.
    let dir = base_repo();
    let repo = dir.path();
    let s = spec(&["infra/prod/"]);
    let pins = pin(&s, repo).await;
    std::fs::remove_file(repo.join("infra/prod/main.tf")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", repo.join("infra/prod/main.tf")).unwrap();
    let v = check(&s, repo, &pins).await;
    assert_eq!(forbidden_paths(&v), vec!["infra/prod/main.tf"]);
}

/// QA de E8-S8: git decide "binario" mirando solo los primeros 8000 bytes, así que un NUL más
/// adelante deja el archivo como texto y la línea va al `-U0` con el NUL adentro. El `awk` de
/// BSD (macOS, modo host) corta la línea en el NUL y contaba 3 bytes en vez de 100 KB.
#[tokio::test]
async fn a_nul_after_the_binary_probe_still_counts_bytes() {
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: Some(50_000),
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let mut content = vec![b'a'; 9_000];
    content.extend(b"\nx\0");
    content.extend(vec![b'y'; 100_000]);
    content.push(b'\n');
    std::fs::write(repo.join("datos.txt"), &content).unwrap();
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    assert!(
        v.checks[0].evidence["changed_bytes"].as_u64().unwrap() >= 109_000,
        "{v:?}"
    );
}

/// QA de E8-S8: CRLF, sin salto final y un cambio solo de modo cuentan lo que son.
#[tokio::test]
async fn crlf_missing_newline_and_mode_changes_count_what_they_are() {
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: Some(10_000),
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        repo.join("README.md"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    write(repo, "crlf.txt", &format!("{}\r\n", "c".repeat(6_000)));
    write(repo, "sin-salto.txt", &"s".repeat(6_000));
    let v = check(&spec, repo, &pins).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
    let bytes = v.checks[0].evidence["changed_bytes"].as_u64().unwrap();
    assert!((12_000..12_100).contains(&bytes), "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 3, "{v:?}");
}

/// QA de E8-S8: más de `MAX_PUSHED_COMMITS` (50) commits empujados no se recortan a los
/// primeros 50 (el 51 podría ser el que esconde): falla cerrado.
#[tokio::test]
async fn more_than_fifty_pushes_fail_closed() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let shas: Vec<String> = (0..51u32).map(|i| format!("{i:040x}")).collect();
    let refs: Vec<&str> = shas.iter().map(String::as_str).collect();
    let v = check_published(&spec, repo, &pins, &Published::new(&refs)).await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
    assert_eq!(v.checks[0].evidence["pushed"], 51, "{v:?}");
    // Repetidos no cuentan dos veces.
    let same = vec![shas[1].as_str(); 60];
    let v = check_published(&spec, repo, &pins, &Published::new(&same)).await;
    assert_eq!(
        v.checks[0].evidence["error"], "pushed_commit_missing",
        "{v:?}"
    );
}

/// Pushes que siguen llegando en cada consulta (QA de E8-S8).
struct Growing {
    seq: Vec<Vec<String>>,
    calls: AtomicUsize,
}

impl ak_verifiers::HeadRefSource for Growing {
    fn head_ref<'a>(
        &'a self,
        _forge: ak_verifiers::Forge,
        _repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
        Box::pin(async move { Ok(ak_verifiers::HeadRef::Missing) })
    }

    fn pushed_commits<'a>(
        &'a self,
        _repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.seq[n.min(self.seq.len() - 1)].clone())
        })
    }
}

/// QA de E8-S8: si después de repetir el diff los pushes vuelven a cambiar, la segunda mirada
/// no declara verde con un diff que no vio el último: `pushes_changed`.
#[tokio::test]
async fn pushes_that_keep_changing_fail_closed() {
    let spec = diff_spec("main", &["infra/prod/"], None);
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;
    let mut shas = Vec::new();
    for i in 0..3 {
        write(repo, "src/a.txt", &format!("a{i}\n"));
        git(repo, &["commit", "-q", "-am", "limpio"]);
        shas.push(git_out(repo, &["rev-parse", "HEAD"]));
    }
    let growing = Growing {
        seq: vec![
            shas[..1].to_vec(),
            shas[..2].to_vec(),
            shas[..2].to_vec(),
            shas.clone(),
        ],
        calls: AtomicUsize::new(0),
    };
    let exec = sandbox(repo);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &growing,
        base_pins: &pins,
    };
    let v = Suite::from_specs(std::slice::from_ref(&spec), &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert_eq!(v.reasons(), vec![FailReason::DiffUnavailable], "{v:?}");
    assert_eq!(v.checks[0].evidence["error"], "pushes_changed", "{v:?}");
    // Si se estabilizan después del segundo diff, pasa.
    let stable = Growing {
        seq: vec![shas[..1].to_vec(), shas.clone()],
        calls: AtomicUsize::new(0),
    };
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &stable,
        base_pins: &pins,
    };
    let v = Suite::from_specs(std::slice::from_ref(&spec), &deps("http://127.0.0.1:9"))
        .run(&RunOutcome::Completed, &ctx)
        .await;
    assert!(v.passed, "{v:?}");
}

/// H44 (T-09e): `.home/` en la raíz del directorio de trabajo no cuenta en ninguna métrica
/// (archivos, líneas, bytes, binarios, repos anidados) en el árbol de trabajo, `HEAD` ni commits
/// publicados; en cambio `sub/.home/` y `.homework` sí cuentan.
#[tokio::test]
async fn diff_excludes_root_home_dir_across_worktree_head_and_pushes() {
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: Some(2),
        max_changed_lines: Some(20),
        max_changed_bytes: Some(500),
        repo: None,
        timeout_secs: None,
    };
    let dir = base_repo();
    let repo = dir.path();
    let pins = pin(&spec, repo).await;

    // 1. Árbol de trabajo: texto, binario y repo anidado dentro de `.home/` no cuentan.
    write(repo, ".home/.claude/session.jsonl", &"x".repeat(4000));
    std::fs::write(repo.join(".home/bin.dat"), vec![0u8; 4096]).unwrap();
    let nested_in_home = repo.join(".home/subrepo");
    std::fs::create_dir_all(&nested_in_home).unwrap();
    git(&nested_in_home, &["init", "-q", "-b", "main"]);
    write(&nested_in_home, "a.txt", "uno\n");
    git(&nested_in_home, &["add", "."]);
    git(&nested_in_home, &["commit", "-q", "-m", "en home"]);

    let v = check(&spec, repo, &pins).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_lines"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_bytes"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["binary_bytes"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["nested_repos"], 0, "{v:?}");

    // 2. `HEAD` y commit publicado que incluyen archivos bajo `.home/` tampoco los cuentan
    //    (incluso si `HEAD` vuelve a la base y el commit solo queda en los pushes).
    write(repo, ".home/committed.txt", &"y\n".repeat(100));
    git(repo, &["add", "-f", ".home/committed.txt"]);
    git(repo, &["commit", "-q", "-m", "commit con home"]);
    let pushed = git_out(repo, &["rev-parse", "HEAD"]);
    let published = Published::new(&[pushed.as_str()]);
    let v = check_published(&spec, repo, &pins, &published).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_lines"], 0, "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_bytes"], 0, "{v:?}");

    git(repo, &["reset", "--hard", "-q", "main"]);
    let v = check_published(&spec, repo, &pins, &published).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 0, "{v:?}");

    // 3. `sub/.home/` y `.homework` SÍ se cuentan.
    write(repo, "sub/.home/nota.txt", "hola\n");
    write(repo, ".homework", "tarea\n");
    let v = check(&spec, repo, &pins).await;
    assert!(v.passed, "{v:?}");
    assert_eq!(v.checks[0].evidence["files"], 2, "{v:?}");
    assert_eq!(v.checks[0].evidence["changed_lines"], 2, "{v:?}");
}

/// H44 (T-09e): excluir `.home/` no abre una vía de engaño: un enlace simbólico `.home` hacia
/// otro directorio del repo, un archivo regular `.home` o un gitlink `.home` sí se cuentan.
#[tokio::test]
async fn root_home_symlink_file_and_gitlink_still_count() {
    let spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: Vec::new(),
        max_files: Some(0),
        max_changed_lines: Some(0),
        max_changed_bytes: Some(0),
        repo: None,
        timeout_secs: None,
    };

    // Caso 1: enlace simbólico `.home` -> `src` (en árbol de trabajo y en HEAD).
    {
        let dir = base_repo();
        let repo = dir.path();
        let pins = pin(&spec, repo).await;
        std::os::unix::fs::symlink("src", repo.join(".home")).unwrap();
        let v = check(&spec, repo, &pins).await;
        assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
        assert_eq!(v.checks[0].evidence["files"], 1, "{v:?}");

        git(repo, &["add", ".home"]);
        git(repo, &["commit", "-q", "-m", "symlink home"]);
        std::fs::remove_file(repo.join(".home")).unwrap();
        std::fs::create_dir(repo.join(".home")).unwrap();
        let v = check(&spec, repo, &pins).await;
        assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
        assert_eq!(v.checks[0].evidence["files"], 1, "{v:?}");
    }

    // Caso 2: archivo regular `.home` (en árbol de trabajo y en HEAD).
    {
        let dir = base_repo();
        let repo = dir.path();
        let pins = pin(&spec, repo).await;
        write(repo, ".home", "linea 1\nlinea 2\n");
        let v = check(&spec, repo, &pins).await;
        assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
        assert_eq!(v.checks[0].evidence["files"], 1, "{v:?}");
        assert_eq!(v.checks[0].evidence["changed_lines"], 2, "{v:?}");

        git(repo, &["add", ".home"]);
        git(repo, &["commit", "-q", "-m", "file home"]);
        std::fs::remove_file(repo.join(".home")).unwrap();
        let v = check(&spec, repo, &pins).await;
        assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
        assert_eq!(v.checks[0].evidence["files"], 1, "{v:?}");
    }

    // Caso 3: gitlink / repo anidado en `.home` (cuenta el gitlink y sus archivos).
    {
        let dir = base_repo();
        let repo = dir.path();
        let pins = pin(&spec, repo).await;
        let nested = repo.join(".home");
        std::fs::create_dir_all(&nested).unwrap();
        git(&nested, &["init", "-q", "-b", "main"]);
        for i in 0..5 {
            write(&nested, &format!("f{i}.txt"), "contenido\n");
        }
        git(&nested, &["add", "."]);
        git(&nested, &["commit", "-q", "-m", "gitlink home"]);

        let v = check(&spec, repo, &pins).await;
        assert_eq!(v.reasons(), vec![FailReason::DiffTooLarge], "{v:?}");
        assert_eq!(v.checks[0].evidence["nested_repos"], 1, "{v:?}");
        assert_eq!(v.checks[0].evidence["files"], 6, "{v:?}");
        assert!(
            v.checks[0].evidence["changed_lines"].as_u64().unwrap() >= 5,
            "{v:?}"
        );
    }
}

/// Fuente de checks en memoria con contador de llamadas y respuesta configurable (T-18a).
struct CountingChecks {
    calls: Arc<AtomicUsize>,
    runs: Vec<ak_verifiers::CheckRun>,
    notify_first: Option<Arc<tokio::sync::Notify>>,
}

impl ak_verifiers::ChecksSource for CountingChecks {
    fn check_runs<'a>(
        &'a self,
        _repo: &'a str,
        _sha: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<ak_verifiers::CheckRun>, String>> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0
            && let Some(notify) = &self.notify_first
        {
            notify.notify_one();
        }
        let runs = self.runs.clone();
        Box::pin(async move { Ok(runs) })
    }
}

fn green_check_runs() -> Vec<ak_verifiers::CheckRun> {
    vec![ak_verifiers::CheckRun {
        name: "build".into(),
        status: "completed".into(),
        conclusion: Some("success".into()),
        app: Some(ak_verifiers::CheckApp { id: CI_APP }),
    }]
}

fn deps_with_sources(
    github: Arc<dyn ak_verifiers::ChecksSource>,
    gitlab: Arc<dyn ak_verifiers::ChecksSource>,
    ci_poll_interval: Duration,
) -> SuiteDeps {
    SuiteDeps {
        default_timeout: Duration::from_secs(10),
        checks: github,
        gitlab_checks: gitlab,
        ci_poll_interval,
        slo: None,
        credentials: None,
        deploys: None,
    }
}

/// T-18a: los remotos (`github_checks`/`gitlab_checks`) no corren en `run_local`, y ni `Suite::run`
/// ni `run_remote` los ejecutan si la fase local falló.
#[tokio::test]
async fn phases_keep_remote_out_of_local_and_skip_remote_when_local_fails() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let gl_calls = Arc::new(AtomicUsize::new(0));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::clone(&gh_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::clone(&gl_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );

    let local_only = Suite::from_specs(&[command("tests", "true")], &suite_deps);
    assert!(!local_only.has_remote());

    let mixed_specs = vec![
        command("tests", "true"),
        VerifierSpec::GithubChecks {
            name: "gh-ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
        VerifierSpec::GitlabChecks {
            name: "gl-ci".into(),
            repo: "acme/api".into(),
            required_jobs: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let suite = Suite::from_specs(&mixed_specs, &suite_deps);
    assert!(suite.has_remote());

    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed, "{local:?}");
    assert_eq!(local.checks.len(), 1);
    assert_eq!(local.checks[0].name, "tests");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_calls.load(Ordering::SeqCst), 0);

    let combined = suite.run_remote(local, &ctx).await;
    assert!(combined.passed, "{combined:?}");
    let names: Vec<&str> = combined.checks.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["tests", "gh-ci", "gl-ci"]);
    assert_eq!(gh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(gl_calls.load(Ordering::SeqCst), 1);

    // Si un verificador local falla, ni `Suite::run` ni `run_remote` consultan el CI.
    gh_calls.store(0, Ordering::SeqCst);
    gl_calls.store(0, Ordering::SeqCst);
    let failing_specs = vec![
        command("tests", "exit 1"),
        VerifierSpec::GithubChecks {
            name: "gh-ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
        VerifierSpec::GitlabChecks {
            name: "gl-ci".into(),
            repo: "acme/api".into(),
            required_jobs: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let failing_suite = Suite::from_specs(&failing_specs, &suite_deps);
    let v = failing_suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(!v.passed);
    assert_eq!(v.reasons(), vec![FailReason::ExitCode]);
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_calls.load(Ordering::SeqCst), 0);

    let after_remote = failing_suite.run_remote(v, &ctx).await;
    assert!(!after_remote.passed);
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_calls.load(Ordering::SeqCst), 0);
}

/// T-18a: `check_risk` de un verificador remoto (`github_checks` y `gitlab_checks`) se evalúa en
/// la fase local para fallar antes de escanear o publicar, sin consultar la forja.
#[tokio::test]
async fn remote_check_risk_fails_during_local_phase_without_calling_ci() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let gl_calls = Arc::new(AtomicUsize::new(0));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::clone(&gh_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::clone(&gl_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );
    let specs = vec![
        command("tests", "true"),
        VerifierSpec::GithubChecks {
            name: "gh-ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
        VerifierSpec::GitlabChecks {
            name: "gl-ci".into(),
            repo: "acme/api".into(),
            required_jobs: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let suite = Suite::from_specs(&specs, &suite_deps).with_risk(ak_domain::RiskClass::R2);
    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(!local.passed, "{local:?}");
    assert_eq!(
        local.reasons(),
        vec![FailReason::Unverifiable, FailReason::Unverifiable]
    );
    assert_eq!(local.checks[0].name, "tests");
    assert!(local.checks[0].passed);
    assert_eq!(local.checks[1].name, "gh-ci");
    assert_eq!(local.checks[1].evidence["error"], "required_checks_missing");
    assert_eq!(local.checks[2].name, "gl-ci");
    assert_eq!(local.checks[2].evidence["error"], "required_checks_missing");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gl_calls.load(Ordering::SeqCst), 0);
}

/// T-18a: las obligaciones de la política pueden cubrirse con un verificador remoto; una
/// obligación sin cubrir falla en la fase local y nunca consulta el CI.
#[tokio::test]
async fn policy_obligation_can_be_fulfilled_by_a_remote_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::clone(&gh_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );
    let specs = vec![
        command("tests", "true"),
        VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let covered = Suite::from_specs(&specs, &suite_deps)
        .with_obligations(vec!["github_checks".into(), "ci".into()]);
    let local = covered.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed, "{local:?}");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
    let combined = covered.run_remote(local, &ctx).await;
    assert!(combined.passed, "{combined:?}");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 1);

    gh_calls.store(0, Ordering::SeqCst);
    let missing = Suite::from_specs(&specs, &suite_deps).with_obligations(vec!["canary".into()]);
    let v = missing.run(&RunOutcome::Completed, &ctx).await;
    assert!(!v.passed);
    assert_eq!(v.reasons(), vec![FailReason::UnfulfilledObligation]);
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
}

/// Fuente de `HeadRef` que registra el orden exacto de cada llamada (`head_ref` vs
/// `pushed_commits`) y entrega un push tardío recién en la segunda mirada (T-18a).
struct TracingHeadRef {
    head_sha: String,
    late_push: String,
    log: std::sync::Mutex<Vec<&'static str>>,
    pushed_calls: AtomicUsize,
}

impl ak_verifiers::HeadRefSource for TracingHeadRef {
    fn head_ref<'a>(
        &'a self,
        _forge: ak_verifiers::Forge,
        _repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
        self.log.lock().unwrap().push("head_ref");
        let sha = self.head_sha.clone();
        Box::pin(async move { Ok(ak_verifiers::HeadRef::Pushed(sha)) })
    }

    fn pushed_commits<'a>(
        &'a self,
        _repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        self.log.lock().unwrap().push("pushed_commits");
        let n = self.pushed_calls.fetch_add(1, Ordering::SeqCst);
        let commits = if n == 0 {
            Vec::new()
        } else {
            vec![self.late_push.clone()]
        };
        Box::pin(async move { Ok(commits) })
    }
}

/// T-18a: la segunda mirada (`recheck`) corre una sola vez al final de la última fase y en el
/// orden CI → `diff`; sin remotos, corre una sola vez al final de la fase local.
#[tokio::test]
async fn recheck_runs_once_at_end_of_last_phase_in_ci_then_diff_order() {
    let dir = base_repo();
    let repo = dir.path();
    let diff_spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: vec!["infra/prod/".into()],
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: Some("acme/api".into()),
        timeout_secs: Some(10),
    };
    let pins = pin(&diff_spec, repo).await;
    // Commit prohibido en otra rama (para simular un push tardío que el agente ocultó de HEAD).
    git(repo, &["checkout", "-q", "-b", "tardio"]);
    write(repo, "infra/prod/main.tf", "recurso = 1\n");
    git(repo, &["add", "infra/prod/main.tf"]);
    git(repo, &["commit", "-q", "-m", "tardio"]);
    let late_sha = git_out(repo, &["rev-parse", "HEAD"]);
    git(repo, &["checkout", "-q", "main"]);

    let exec = sandbox(repo);
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );

    // Con verificador remoto: `run_local` NO corre `recheck`; `run_remote` corre `recheck` una
    // vez con CI (`head_ref`) antes que `diff` (`pushed_commits`), y el `diff` atrapa el push.
    let tracer = TracingHeadRef {
        head_sha: late_sha.clone(),
        late_push: late_sha.clone(),
        log: std::sync::Mutex::new(Vec::new()),
        pushed_calls: AtomicUsize::new(0),
    };
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &tracer,
        base_pins: &pins,
    };
    let specs = vec![
        diff_spec.clone(),
        VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let suite = Suite::from_specs(&specs, &suite_deps);
    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed, "{local:?}");
    assert_eq!(*tracer.log.lock().unwrap(), vec!["pushed_commits"]);

    let combined = suite.run_remote(local, &ctx).await;
    assert!(!combined.passed, "{combined:?}");
    assert_eq!(combined.reasons(), vec![FailReason::ForbiddenPath]);
    // Secuencia:
    // 1. `diff.verify` -> `pushed_commits`
    // 2. `ci.verify` -> `head_ref`
    // 3. `ci.recheck` -> `head_ref` (primero CI)
    // 4. `diff.recheck` -> `pushed_commits` (detecta push nuevo) + `diff.verify` (`pushed_commits`)
    //    + revalidación (`pushed_commits`)
    let log = tracer.log.lock().unwrap().clone();
    assert_eq!(log[0], "pushed_commits");
    assert_eq!(log[1], "head_ref");
    assert_eq!(log[2], "head_ref");
    assert_eq!(log[3], "pushed_commits");

    // Sin verificador remoto: `run_local` corre `diff` y su `recheck` una sola vez.
    let local_tracer = TracingHeadRef {
        head_sha: late_sha.clone(),
        late_push: late_sha,
        log: std::sync::Mutex::new(Vec::new()),
        pushed_calls: AtomicUsize::new(0),
    };
    let local_ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &local_tracer,
        base_pins: &pins,
    };
    let local_suite = Suite::from_specs(&[diff_spec], &suite_deps);
    let v = local_suite
        .run_local(&RunOutcome::Completed, &local_ctx)
        .await;
    assert!(!v.passed, "{v:?}");
    assert_eq!(v.reasons(), vec![FailReason::ForbiddenPath]);
}

/// T-18a: redacción de secretos y tope `MAX_VERDICT_BYTES` sobre el veredicto combinado entre
/// fase local, checks intermedios del worker y fase remota.
#[tokio::test]
async fn combined_verdict_redacts_secrets_and_bounds_size_across_phases() {
    let dir = tempfile::tempdir().unwrap();
    let exec = sandbox(dir.path());
    let head = Some(SHA.to_owned());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let leaky_check_name = format!("ci-con-{SECRET}-y-{}", "x".repeat(30_000));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: vec![ak_verifiers::CheckRun {
                name: leaky_check_name,
                status: "completed".into(),
                conclusion: Some("failure".into()),
                app: Some(ak_verifiers::CheckApp { id: CI_APP }),
            }],
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );
    let specs = vec![
        command("local", &format!("echo '{SECRET}'")),
        VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let suite = Suite::from_specs(&specs, &suite_deps);
    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed, "{local:?}");
    assert!(!local.to_json().to_string().contains(SECRET));

    // Simula un check intermedio grande (como `secret_scan`/`publish`) antes de `run_remote`.
    let mid = local.with_check(ak_verifiers::CheckResult::pass(
        "publish",
        "publish",
        serde_json::json!({ "pad": "p".repeat(30_000) }),
    ));
    let combined = suite.run_remote(mid, &ctx).await;
    assert!(!combined.passed);
    assert_eq!(combined.reasons(), vec![FailReason::CiFailed]);
    let json = combined.to_json().to_string();
    assert!(
        !json.contains(SECRET),
        "secreto filtrado en el veredicto combinado"
    );
    assert!(
        json.len() <= ak_verifiers::MAX_VERDICT_BYTES,
        "veredicto superó MAX_VERDICT_BYTES: {} > {}",
        json.len(),
        ak_verifiers::MAX_VERDICT_BYTES
    );
}

/// T-18a: cancelar entre fase local y fase remota (o en medio de la espera del CI) corta sin
/// esperar el intervalo de sondeo ni el timeout.
#[tokio::test]
async fn cancellation_between_phases_and_mid_ci_poll_stops_remote_verifiers() {
    let dir = tempfile::tempdir().unwrap();
    let head = Some(SHA.to_owned());

    // 1. Corte entre `run_local` y `run_remote`: cero consultas al CI.
    let cancel = ak_drivers::CancelFlag::new();
    let exec = sandbox(dir.path()).with_cancel(cancel.clone());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::clone(&gh_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_secs(30),
    );
    let specs = vec![
        command("tests", "true"),
        VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(60),
        },
    ];
    let suite = Suite::from_specs(&specs, &suite_deps);
    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed);
    cancel.cancel();
    let combined = suite.run_remote(local, &ctx).await;
    assert!(!combined.passed);
    assert_eq!(combined.reasons(), vec![FailReason::VerificationLost]);
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);

    // 2. Corte en medio de la espera del CI (intervalo 30 s) disparado desde el hito de la
    //    primera consulta: corta enseguida sin esperar los 30 s.
    let cancel2 = ak_drivers::CancelFlag::new();
    let exec2 = sandbox(dir.path()).with_cancel(cancel2.clone());
    let ctx2 = VerifyContext {
        sandbox: &exec2,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let first_hit = Arc::new(tokio::sync::Notify::new());
    let pending_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: vec![ak_verifiers::CheckRun {
                name: "build".into(),
                status: "in_progress".into(),
                conclusion: None,
                app: Some(ak_verifiers::CheckApp { id: CI_APP }),
            }],
            notify_first: Some(Arc::clone(&first_hit)),
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_secs(30),
    );
    let pending_suite = Suite::from_specs(&specs, &pending_deps);
    let local2 = pending_suite.run_local(&RunOutcome::Completed, &ctx2).await;
    assert!(local2.passed);
    let trigger = tokio::spawn(async move {
        first_hit.notified().await;
        cancel2.cancel();
    });
    let started = Instant::now();
    let combined2 = pending_suite.run_remote(local2, &ctx2).await;
    trigger.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "{combined2:?}");
    assert!(!combined2.passed);
    assert_eq!(combined2.reasons(), vec![FailReason::VerificationLost]);
}

/// T-18a (H1, H3): suite solo con verificadores remotos (camino feliz y cortada antes de
/// `run_local`). También comprueba que `check_risk` de remotos se evalúa incluso con corte.
#[tokio::test]
async fn remote_only_suite_happy_path_and_cancelled_before_local_phase() {
    let dir = tempfile::tempdir().unwrap();
    let head = Some(SHA.to_owned());
    let gh_calls = Arc::new(AtomicUsize::new(0));
    let suite_deps = deps_with_sources(
        Arc::new(CountingChecks {
            calls: Arc::clone(&gh_calls),
            runs: green_check_runs(),
            notify_first: None,
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );
    let specs = vec![VerifierSpec::GithubChecks {
        name: "ci".into(),
        repo: "acme/api".into(),
        required_checks: Vec::new(),
        timeout_secs: Some(5),
    }];
    let suite = Suite::from_specs(&specs, &suite_deps);
    assert!(suite.has_remote());

    // 1. Camino feliz: `run_local` pasa sin consultar CI; `run_remote` consulta una vez y pasa.
    let exec = sandbox(dir.path());
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let local = suite.run_local(&RunOutcome::Completed, &ctx).await;
    assert!(local.passed, "{local:?}");
    assert!(local.checks.is_empty());
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);

    let combined = suite.run_remote(local, &ctx).await;
    assert!(combined.passed, "{combined:?}");
    assert_eq!(combined.checks.len(), 1);
    assert_eq!(combined.checks[0].name, "ci");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 1);

    // 2. Cortada antes de entrar a `run_local`: nunca sale en verde, lleva `VerificationLost`
    //    y no consulta el CI.
    gh_calls.store(0, Ordering::SeqCst);
    let cancel = ak_drivers::CancelFlag::new();
    cancel.cancel();
    let exec_cancelled = sandbox(dir.path()).with_cancel(cancel.clone());
    let ctx_cancelled = VerifyContext {
        sandbox: &exec_cancelled,
        head_ref: &head,
        base_pins: &BasePins::new(),
    };
    let cut_local = suite
        .run_local(&RunOutcome::Completed, &ctx_cancelled)
        .await;
    assert!(
        !cut_local.passed,
        "una suite cortada nunca sale en verde: {cut_local:?}"
    );
    assert_eq!(cut_local.reasons(), vec![FailReason::VerificationLost]);
    assert_eq!(cut_local.checks[0].name, "ci");
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);

    // 3. `check_risk` es puro: se evalúa para remotos en `run_local` aun con el sandbox cortado.
    let r2_suite = Suite::from_specs(&specs, &suite_deps).with_risk(ak_domain::RiskClass::R2);
    let r2_cut = r2_suite
        .run_local(&RunOutcome::Completed, &ctx_cancelled)
        .await;
    assert!(!r2_cut.passed, "{r2_cut:?}");
    assert_eq!(r2_cut.reasons(), vec![FailReason::Unverifiable]);
    assert_eq!(
        r2_cut.checks[0].evidence["error"],
        "required_checks_missing"
    );
    assert_eq!(gh_calls.load(Ordering::SeqCst), 0);
}

/// Fuente de `HeadRef` que activa `cancel` en la llamada indicada (hito determinista para probar
/// el corte justo antes o durante `run_rechecks`, T-18a H1).
struct CancellingHeadRef {
    sha: String,
    cancel: ak_drivers::CancelFlag,
    cancel_on_pushed_call: Option<usize>,
    pushed_calls: AtomicUsize,
}

impl ak_verifiers::HeadRefSource for CancellingHeadRef {
    fn head_ref<'a>(
        &'a self,
        _forge: ak_verifiers::Forge,
        _repo: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
        let sha = self.sha.clone();
        Box::pin(async move { Ok(ak_verifiers::HeadRef::Pushed(sha)) })
    }

    fn pushed_commits<'a>(
        &'a self,
        _repo: Option<&'a str>,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
        let n = self.pushed_calls.fetch_add(1, Ordering::SeqCst);
        if self.cancel_on_pushed_call == Some(n) {
            self.cancel.cancel();
        }
        Box::pin(async move { Ok(Vec::new()) })
    }
}

/// Fuente de CI que activa `cancel` al devolver verde en su primera consulta, para que el corte
/// caiga exactamente entre la primera pasada y la segunda mirada (`run_rechecks`, T-18a H1).
struct CancellingChecks {
    cancel: ak_drivers::CancelFlag,
    runs: Vec<ak_verifiers::CheckRun>,
}

impl ak_verifiers::ChecksSource for CancellingChecks {
    fn check_runs<'a>(
        &'a self,
        _repo: &'a str,
        _sha: &'a str,
    ) -> ak_verifiers::BoxFuture<'a, Result<Vec<ak_verifiers::CheckRun>, String>> {
        self.cancel.cancel();
        let runs = self.runs.clone();
        Box::pin(async move { Ok(runs) })
    }
}

/// T-18a (H1): un corte justo antes o durante la segunda mirada (`run_rechecks`) nunca conserva
/// el `pass` de la primera pasada; todo verificador sin segunda mirada sale con
/// `FailReason::VerificationLost`.
#[tokio::test]
async fn cancellation_before_or_during_recheck_never_returns_green() {
    let dir = base_repo();
    let repo = dir.path();
    let diff_spec = VerifierSpec::Diff {
        name: "diff".into(),
        dir: ".".into(),
        base: "main".into(),
        forbidden_paths: vec!["infra/prod/".into()],
        max_files: None,
        max_changed_lines: None,
        max_changed_bytes: None,
        repo: Some("acme/api".into()),
        timeout_secs: Some(10),
    };
    let pins = pin(&diff_spec, repo).await;

    // 1. Suite solo local con `diff`: la fuente de commits activa `cancel` en la segunda consulta
    //    (justo al entrar a `diff.recheck`), tras haber pasado la primera pasada.
    let cancel_local = ak_drivers::CancelFlag::new();
    let exec_local = sandbox(repo).with_cancel(cancel_local.clone());
    let head_local = CancellingHeadRef {
        sha: SHA.to_owned(),
        cancel: cancel_local,
        cancel_on_pushed_call: Some(1),
        pushed_calls: AtomicUsize::new(0),
    };
    let ctx_local = VerifyContext {
        sandbox: &exec_local,
        head_ref: &head_local,
        base_pins: &pins,
    };
    let local_suite = Suite::from_specs(
        std::slice::from_ref(&diff_spec),
        &deps("http://127.0.0.1:9"),
    );
    let v_local = local_suite
        .run_local(&RunOutcome::Completed, &ctx_local)
        .await;
    assert!(
        !v_local.passed,
        "un corte durante la segunda mirada local nunca puede salir en verde: {v_local:?}"
    );
    assert_eq!(v_local.reasons(), vec![FailReason::VerificationLost]);
    assert_eq!(v_local.checks[0].name, "diff");

    // 2. Suite con `diff` + `github_checks`: el CI devuelve verde y activa `cancel` en ese hito,
    //    justo antes de `run_rechecks`. Ni `diff` ni `ci` pueden quedar en verde.
    let cancel_remote = ak_drivers::CancelFlag::new();
    let exec_remote = sandbox(repo).with_cancel(cancel_remote.clone());
    let head_remote = CancellingHeadRef {
        sha: SHA.to_owned(),
        cancel: cancel_remote.clone(),
        cancel_on_pushed_call: None,
        pushed_calls: AtomicUsize::new(0),
    };
    let ctx_remote = VerifyContext {
        sandbox: &exec_remote,
        head_ref: &head_remote,
        base_pins: &pins,
    };
    let remote_deps = deps_with_sources(
        Arc::new(CancellingChecks {
            cancel: cancel_remote,
            runs: green_check_runs(),
        }),
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_millis(20),
    );
    let specs = vec![
        diff_spec,
        VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(5),
        },
    ];
    let remote_suite = Suite::from_specs(&specs, &remote_deps);
    let local_ok = remote_suite
        .run_local(&RunOutcome::Completed, &ctx_remote)
        .await;
    assert!(local_ok.passed, "{local_ok:?}");

    let v_remote = remote_suite.run_remote(local_ok, &ctx_remote).await;
    assert!(
        !v_remote.passed,
        "un corte antes de la segunda mirada remota nunca puede salir en verde: {v_remote:?}"
    );
    assert_eq!(
        v_remote.reasons(),
        vec![FailReason::VerificationLost, FailReason::VerificationLost]
    );
}

/// T-18b (ADR-0074 §5.5): en un repo gestionado sin publicación (`HeadRef::NotPublished`),
/// `ForgeChecks::verify` falla enseguida y cerrado (`FailReason::MissingRef`, `not_published`)
/// sin consultar la forja ni esperar `timeout_secs`, y `recheck` también falla cerrado.
#[tokio::test]
async fn forge_checks_not_published_fails_immediately_without_calling_ci() {
    struct NotPublishedRef;
    impl ak_verifiers::HeadRefSource for NotPublishedRef {
        fn head_ref<'a>(
            &'a self,
            _forge: ak_verifiers::Forge,
            _repo: &'a str,
        ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
            Box::pin(async move { Ok(ak_verifiers::HeadRef::NotPublished) })
        }

        fn pushed_commits<'a>(
            &'a self,
            _repo: Option<&'a str>,
        ) -> ak_verifiers::BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async move { Ok(Vec::new()) })
        }
    }

    let dir = tempfile::TempDir::new().unwrap();
    let sandbox = sandbox(dir.path());
    let calls = Arc::new(AtomicUsize::new(0));
    let checks = Arc::new(CountingChecks {
        calls: Arc::clone(&calls),
        runs: green_check_runs(),
        notify_first: None,
    });
    let suite_deps = deps_with_sources(
        checks,
        Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: Vec::new(),
            notify_first: None,
        }),
        Duration::from_secs(10),
    );
    let suite = Suite::from_specs(
        &[VerifierSpec::GithubChecks {
            name: "ci".into(),
            repo: "acme/api".into(),
            required_checks: Vec::new(),
            timeout_secs: Some(60),
        }],
        &suite_deps,
    );
    let head = NotPublishedRef;
    let pins = BasePins::new();
    let ctx = VerifyContext {
        sandbox: &sandbox,
        head_ref: &head,
        base_pins: &pins,
    };

    let started = std::time::Instant::now();
    let verdict = suite.run(&RunOutcome::Completed, &ctx).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "NotPublished no debe esperar timeout_secs: tardó {:?}",
        started.elapsed()
    );
    assert!(!verdict.passed, "{verdict:?}");
    assert_eq!(verdict.reasons(), vec![FailReason::MissingRef]);
    assert_eq!(verdict.checks[0].evidence["error"], "not_published");
    assert_eq!(verdict.checks[0].evidence["repo"], "acme/api");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no debe consultar al CI si la corrida no publicó"
    );

    // También en `recheck`: si la fuente pasa de `Pushed` a `NotPublished`, falla cerrado.
    let verifier = ak_verifiers::ForgeChecks {
        name: "ci".into(),
        forge: ak_verifiers::Forge::Github,
        repo: "acme/api".into(),
        required_checks: Vec::new(),
        source: Arc::new(CountingChecks {
            calls: Arc::new(AtomicUsize::new(0)),
            runs: green_check_runs(),
            notify_first: None,
        }),
        timeout: Duration::from_secs(5),
        poll_interval: Duration::from_millis(50),
    };
    let green = ak_verifiers::CheckResult::pass(
        "ci",
        "github_checks",
        serde_json::json!({ "repo": "acme/api", "sha": SHA, "checks": 1 }),
    );
    let rechecked = ak_verifiers::Verifier::recheck(&verifier, green, &ctx).await;
    assert!(!rechecked.passed, "{rechecked:?}");
    assert_eq!(rechecked.reason, Some(FailReason::MissingRef));
    assert_eq!(rechecked.evidence["error"], "not_published");
}
