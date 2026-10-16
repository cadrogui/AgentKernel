//! Framework de verificadores en modo host (E8-S1, ADR-0042). El CI es un GitHub falso local
//! (axum): nunca la API real. Los tests con Docker están en `crates/ak-worker/tests/`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ak_domain::RunId;
use ak_drivers::{FailureKind, HostLauncher, RunOutcome, SandboxEnv};
use ak_verifiers::{
    BasePin, BasePins, FailReason, GithubApi, SandboxExec, Suite, SuiteDeps, VerifierSpec,
    VerifyContext,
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
        ci_poll_interval: Duration::from_millis(50),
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
    assert!(bytes <= ak_verifiers::MAX_VERDICT_BYTES, "{bytes}");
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
        ("acme", "down") => {
            return (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({})),
            );
        }
        _ => panic!("repo inesperado {owner}/{repo}"),
    };
    assert_eq!(sha.len(), 40);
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
        required_checks: required.iter().map(|s| s.to_string()).collect(),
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
        serde_json::json!(["test"])
    );
    assert!(run(ci("partial", &["lint"])).await.passed);
    // Un requerido `skipped` es rojo.
    let req_skipped = run(ci("skipped", &["docs"])).await;
    assert_eq!(req_skipped.reasons(), vec![FailReason::CiFailed]);
}

/// El commit es el del push del agente y puede llegar después de que termina la corrida: se
/// espera dentro del tope. Pushes a dos ramas: ambiguo, falla cerrado.
#[tokio::test]
async fn github_ci_waits_for_the_agent_push_and_rejects_ambiguity() {
    struct LatePush(AtomicUsize);
    impl ak_verifiers::HeadRefSource for LatePush {
        fn head_ref<'a>(
            &'a self,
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
    }
    struct TwoBranches;
    impl ak_verifiers::HeadRefSource for TwoBranches {
        fn head_ref<'a>(
            &'a self,
            _repo: &'a str,
        ) -> ak_verifiers::BoxFuture<'a, Result<ak_verifiers::HeadRef, String>> {
            Box::pin(async move {
                Ok(ak_verifiers::HeadRef::Ambiguous(vec![
                    "refs/heads/a".into(),
                    "refs/heads/b".into(),
                ]))
            })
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
