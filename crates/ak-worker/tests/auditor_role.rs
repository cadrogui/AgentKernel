//! Tests del rol real `roles/auditor.toml` y sus cinco skills reales en `roles/skills/` (T-10b)
//! en modo host con `claude` FALSO, repo local armado desde Rust y Postgres real.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ak_domain::{CorrelationId, EventId, IssueId, IssueState, TenantId};
use ak_policy::repos::RepoRegistry;
use ak_scheduler::JobOutcome;
use ak_store::{PgPool, issues, runs};
use ak_verifiers::FailReason;
use ak_worker::RunPaths;
use ak_worker::repo::issue_branch_name;
use common::{app_pool, issue, setup, worker};
use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;

const AUDITOR_ROLE: &str = "auditor";
const EXPECTED_SKILLS: [&str; 5] = [
    "architecture-review",
    "code-review",
    "security-review",
    "tech-debt",
    "test-strategy",
];

fn repo_roles_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles")
}

/// Copia los archivos reales `roles/auditor.toml` (y opcionalmente `roles/dev.toml`) junto con
/// `roles/skills/<nombre>/SKILL.md` a un tempdir aislado.
fn copy_real_auditor_roles(include_dev: bool) -> TempDir {
    let dst = tempfile::tempdir().unwrap();
    let src = repo_roles_dir();
    std::fs::copy(src.join("auditor.toml"), dst.path().join("auditor.toml")).unwrap();
    if include_dev {
        std::fs::copy(src.join("dev.toml"), dst.path().join("dev.toml")).unwrap();
    }
    let dst_skills = dst.path().join("skills");
    for skill in EXPECTED_SKILLS {
        let skill_dst = dst_skills.join(skill);
        std::fs::create_dir_all(&skill_dst).unwrap();
        std::fs::copy(
            src.join("skills").join(skill).join("SKILL.md"),
            skill_dst.join("SKILL.md"),
        )
        .unwrap();
    }
    dst
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    let out = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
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
        .stdin(Stdio::null())
        .output()
        .expect("ejecutar git");
    assert!(
        out.status.success(),
        "git {args:?} falló (código {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_c_origin_repo(dir: &Path) {
    std::fs::create_dir_all(dir.join("src")).unwrap();
    git_ok(dir, &["init", "-q", "-b", "main"]);
    // En modo host `HOME` es `<workdir>/.home` y `fake-claude` guarda la sesión ahí; `DiffCheck`
    // no excluye `.home/` (a diferencia de `repo_save`), así que lo ignoramos en el commit base
    // del repo de prueba para que `solo-entregables` (`max_files = 2`) cuente solo los entregables.
    std::fs::write(dir.join(".gitignore"), ".home/\n").unwrap();
    std::fs::write(
        dir.join("src/parser.c"),
        "int parse(const char *s) {\n    return s != 0;\n}\n",
    )
    .unwrap();
    git_ok(dir, &["add", ".gitignore", "src/parser.c"]);
    git_ok(dir, &["commit", "-q", "-m", "inicial"]);
}

fn registry_for(name: &str, origin: &Path) -> RepoRegistry {
    let toml = format!(
        "[repos.\"{name}\"]\norigin = \"{}\"\ndefault_branch = \"main\"\n",
        origin.display()
    );
    RepoRegistry::parse(&toml).unwrap()
}

fn write_deliverables(dir: &Path, file: &str, line: u64) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("AUDITORIA.md"),
        "# Auditoría\n\n## Hallazgos\n\n- H-001 en src/parser.c\n",
    )
    .unwrap();
    let payload = json!({
        "version": 1,
        "findings": [{
            "id": "H-001",
            "title": "Falta validar largo de entrada en parse",
            "severity": "high",
            "category": "correctness",
            "file": file,
            "line": line,
            "evidence": "En src/parser.c:2 la función solo verifica no nulo sin validar contenido.",
            "proposed_issue": {
                "title": "Validar entrada vacía en parse",
                "body": "Rechazar cadena vacía en parse. Criterio de aceptación: parse(\"\") devuelve 0.",
                "verify_cmd": "make test"
            }
        }]
    });
    std::fs::write(
        dir.join("hallazgos.json"),
        serde_json::to_vec_pretty(&payload).unwrap(),
    )
    .unwrap();
}

async fn new_auditor_issue(pool: &PgPool, title: &str, max_attempts: u32, repo: &str) -> IssueId {
    let request = issues::IssueRequest {
        tenant_id: TenantId::INTERNAL,
        role: AUDITOR_ROLE.into(),
        title: title.into(),
        body: "Auditar src/parser.c".into(),
        verify_cmd: None,
        max_attempts,
        max_pending_reentries: 3,
        priority: 0,
        objective_id: None,
        repo: Some(repo.into()),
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

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn worker_boots_with_real_auditor_alone_and_with_real_dev(pool: PgPool) {
    let only_auditor = copy_real_auditor_roles(false);
    let mut s1 = setup("success", None);
    s1.config.roles_dir = only_auditor.path().to_path_buf();
    let _w1 = worker(&pool, s1.config).await;

    let both = copy_real_auditor_roles(true);
    let mut s2 = setup("success", None);
    s2.config.roles_dir = both.path().to_path_buf();
    let _w2 = worker(&pool, s2.config).await;
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn real_auditor_writes_skills_passes_valid_deliverables_and_saves_both_files(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let copy_dir = tmp.path().join("deliverables");
    init_c_origin_repo(&origin);
    write_deliverables(&copy_dir, "src/parser.c", 2);

    let roles = copy_real_auditor_roles(false);
    let mut s = setup("success", None);
    s.config.roles_dir = roles.path().to_path_buf();
    s.config.repos = registry_for("acme/c-proj", &origin);
    s.config.repos_dir = Some(repos_dir.clone());
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", copy_dir.to_str().unwrap());
    s.config.allowed_env.push("FAKE_COPY_DIR".into());

    let id = new_auditor_issue(&pool, "Auditar parser", 2, "acme/c-proj").await;
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let report = &reports[0];
    assert_eq!(report.job_outcome, Some(JobOutcome::Completed));
    let verdict = report.verdict.as_ref().expect("veredicto");
    assert!(verdict.passed, "{verdict:?}");
    assert_eq!(issue(&pool, id).await.state, IssueState::Done);

    // La corrida escribió las cinco skills reales en `input/skills/`.
    let skills_in_spool = RunPaths::new(&s.config.workspaces_dir, report.run_id)
        .input
        .join("skills");
    for skill in EXPECTED_SKILLS {
        let file = skills_in_spool.join(format!("{skill}.md"));
        assert!(
            file.is_file(),
            "falta skill en el spool: {}",
            file.display()
        );
    }

    // `runs.saved_commit` contiene ambos entregables en el espejo.
    let saved = report
        .saved_commit
        .as_deref()
        .expect("saved_commit en RunReport");
    let app = app_pool(&pool).await;
    let mut conn = app.acquire().await.unwrap();
    assert_eq!(
        runs::saved_commit(&mut conn, report.run_id)
            .await
            .unwrap()
            .as_deref(),
        Some(saved)
    );
    let mirror = repos_dir.join("acme/c-proj.git");
    let branch = issue_branch_name(id);
    assert_eq!(
        git_ok(&mirror, &["rev-parse", &format!("refs/heads/{branch}")]),
        saved
    );
    let audit_md = git_ok(&mirror, &["show", &format!("{saved}:AUDITORIA.md")]);
    assert!(audit_md.contains("# Auditoría"), "{audit_md}");
    let findings_json = git_ok(&mirror, &["show", &format!("{saved}:hallazgos.json")]);
    assert!(findings_json.contains("\"H-001\""), "{findings_json}");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn real_auditor_touching_third_file_fails_solo_entregables_and_requeues(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let copy_dir = tmp.path().join("deliverables");
    init_c_origin_repo(&origin);
    write_deliverables(&copy_dir, "src/parser.c", 2);
    // Tercer archivo fuera de los dos entregables.
    std::fs::write(copy_dir.join("extra.txt"), "cambio indebido\n").unwrap();

    let roles = copy_real_auditor_roles(false);
    let mut s = setup("success", None);
    s.config.roles_dir = roles.path().to_path_buf();
    s.config.repos = registry_for("acme/c-proj", &origin);
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", copy_dir.to_str().unwrap());
    s.config.allowed_env.push("FAKE_COPY_DIR".into());

    let id = new_auditor_issue(&pool, "Auditar tocando extra", 2, "acme/c-proj").await;
    let mut w = worker(&pool, s.config).await;

    let tick = w.tick().await.unwrap();
    assert_eq!(tick.runs.len(), 1, "{:?}", tick.runs);
    let report = &tick.runs[0];
    let verdict = report.verdict.as_ref().expect("veredicto");
    assert!(!verdict.passed, "{verdict:?}");
    let diff_check = verdict
        .checks
        .iter()
        .find(|c| c.name == "solo-entregables")
        .expect("check solo-entregables");
    assert!(!diff_check.passed, "{diff_check:?}");
    assert_eq!(diff_check.reason, Some(FailReason::DiffTooLarge));
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn real_auditor_citing_nonexistent_line_fails_with_invalid_findings(pool: PgPool) {
    let tmp = tempfile::tempdir().unwrap();
    let origin = tmp.path().join("origin");
    let repos_dir = tmp.path().join("mirrors");
    let copy_dir = tmp.path().join("deliverables");
    init_c_origin_repo(&origin);
    write_deliverables(&copy_dir, "src/parser.c", 999);

    let roles = copy_real_auditor_roles(false);
    let mut s = setup("success", None);
    s.config.roles_dir = roles.path().to_path_buf();
    s.config.repos = registry_for("acme/c-proj", &origin);
    s.config.repos_dir = Some(repos_dir);
    s.config.agent_env = s
        .config
        .agent_env
        .clone()
        .with("FAKE_COPY_DIR", copy_dir.to_str().unwrap());
    s.config.allowed_env.push("FAKE_COPY_DIR".into());

    let id = new_auditor_issue(&pool, "Auditar línea inexistente", 1, "acme/c-proj").await;
    let mut w = worker(&pool, s.config).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");
    let verdict = reports[0].verdict.as_ref().expect("veredicto");
    assert!(!verdict.passed, "{verdict:?}");
    assert_eq!(verdict.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        verdict.checks[0].evidence["problems"][0]["problem"],
        "line_out_of_range"
    );
    assert_ne!(issue(&pool, id).await.state, IssueState::Done);
}
