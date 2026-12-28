#![forbid(unsafe_code)]
//! E6-S2: PDP con Cedar. Fixtures de `policies/tests/*.toml` contra las políticas reales del
//! repo, criterios de aceptación y rechazo de políticas inválidas al cargar.

use std::path::{Path, PathBuf};

use ak_domain::RiskClass;
use ak_policy::{
    PolicyEngine, PolicyError, PolicyFiles, PolicyRequest, RiskReason, ToolCaller, Verdict,
};
use serde::Deserialize;

fn policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")
}

fn engine() -> PolicyEngine {
    PolicyEngine::load_dir(&policies_dir()).expect("las políticas del repo cargan")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    #[serde(default)]
    case: Vec<Case>,
    /// Casos de `action = merge` (E8-S5, ADR-0052).
    #[serde(default)]
    merge: Vec<MergeCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MergeCase {
    name: String,
    role: String,
    env: String,
    repo: String,
    risk: String,
    human_review: bool,
    human_approved: bool,
    expect: String,
    /// Motivo esperado de un deny.
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    role: String,
    env: String,
    tool: String,
    tenant: Option<String>,
    cwd: Option<String>,
    input: Option<serde_json::Value>,
    risk: Option<String>,
    reason: Option<String>,
    approval_id: Option<String>,
    expect: String,
    verifiers: Option<Vec<String>>,
    class: Option<String>,
}

fn risk_class(value: &str) -> RiskClass {
    match value {
        "R0" => RiskClass::R0,
        "R1" => RiskClass::R1,
        "R2" => RiskClass::R2,
        "R3" => RiskClass::R3,
        other => panic!("clase inválida {other}"),
    }
}

#[test]
fn every_fixture_in_policies_tests_decides_as_expected() {
    let engine = engine();
    let dir = policies_dir().join("tests");
    let mut total = 0;
    let mut merges = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        let fixture: Fixture = toml::from_str(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for case in fixture.case {
            let (risk, reason) = match (&case.input, &case.risk) {
                (Some(input), None) => {
                    let c = engine
                        .classify_tool(
                            &case.tool,
                            input,
                            Some(case.cwd.as_deref().unwrap_or("/work/repo")),
                        )
                        .unwrap();
                    (c.class, c.reason)
                }
                (None, Some(risk)) => (
                    risk_class(risk),
                    RiskReason::parse(case.reason.as_deref().expect("reason con risk")).unwrap(),
                ),
                _ => panic!("{}: input o risk, uno de los dos", case.name),
            };
            let decision = engine.decide(&PolicyRequest {
                role: &case.role,
                env: &case.env,
                tenant: case.tenant.as_deref().unwrap_or("internal"),
                tool: &case.tool,
                risk,
                reason,
                approval_id: case.approval_id.as_deref(),
            });
            if let Some(class) = &case.class {
                assert_eq!(risk, risk_class(class), "{}: clase", case.name);
            }
            assert_eq!(
                decision.decision.as_str(),
                case.expect,
                "{}: {decision:?}",
                case.name
            );
            if let Some(verifiers) = &case.verifiers {
                assert_eq!(&decision.verifiers, verifiers, "{}", case.name);
            }
            total += 1;
        }
        for case in fixture.merge {
            let decision = engine.decide_merge(&ak_policy::MergeRequest {
                role: &case.role,
                env: &case.env,
                tenant: "internal",
                repo: &case.repo,
                risk: risk_class(&case.risk),
                human_review: case.human_review,
                human_approved: case.human_approved,
            });
            assert_eq!(
                decision.decision.as_str(),
                case.expect,
                "{}: {decision:?}",
                case.name
            );
            if let Some(reason) = &case.reason {
                assert_eq!(&decision.reason, reason, "{}", case.name);
            }
            merges += 1;
        }
    }
    assert!(total >= 10, "muy pocos fixtures: {total}");
    assert!(merges >= 6, "muy pocos casos de merge: {merges}");
}

fn request(role: &'static str, env: &'static str, risk: RiskClass) -> PolicyRequest<'static> {
    PolicyRequest {
        role,
        env,
        tenant: "internal",
        tool: "Bash",
        risk,
        reason: RiskReason::Unknown,
        approval_id: None,
    }
}

#[test]
fn r3_without_approval_is_denied_with_reason_approval_required() {
    let d = engine().decide(&request("sre", "prod", RiskClass::R3));
    assert_eq!(d.decision, Verdict::ApprovalRequired);
    assert_eq!(d.reason, "approval_required");
    assert_eq!(d.policies, ["base/r3-requires-approval"]);
}

#[test]
fn r3_for_auditor_is_denied_directly_with_or_without_approval() {
    let engine = engine();
    for approval_id in [None, Some("01890000-0000-7000-8000-000000000001")] {
        let mut req = request("auditor", "dev", RiskClass::R3);
        req.approval_id = approval_id;
        let d = engine.decide(&req);
        assert_eq!(d.decision, Verdict::Deny, "approval_id={approval_id:?}");
        assert_eq!(d.reason, "r3_not_allowed", "approval_id={approval_id:?}");
        assert_eq!(
            d.policies,
            ["base/r3-denied-auditor"],
            "approval_id={approval_id:?}"
        );
    }
}

#[test]
fn r2_in_prod_by_permitted_role_allows_with_canary() {
    let d = engine().decide(&request("sre", "prod", RiskClass::R2));
    assert_eq!(d.decision, Verdict::Allow);
    assert_eq!(d.verifiers, ["canary"]);
    let d = engine().decide(&request("dev", "prod", RiskClass::R2));
    assert_eq!(
        (d.decision, d.reason.as_str()),
        (Verdict::Deny, "no_permit")
    );
}

fn files_with(extra: &str) -> PolicyFiles {
    let mut files = PolicyFiles::read_dir(&policies_dir()).unwrap();
    files
        .policies
        .push(("extra.cedar".to_owned(), extra.to_owned()));
    files
}

fn load_error(extra: &str) -> String {
    match PolicyEngine::from_files(&files_with(extra)) {
        Err(PolicyError::InvalidPolicy(msg)) => msg,
        other => panic!("debía fallar: {other:?}"),
    }
}

#[test]
fn invalid_policies_do_not_load() {
    // Sintaxis.
    load_error("@id(\"x\") permit (principal, action, resource) when { ");
    // Atributo que el schema no tiene: falla la validación estricta.
    let msg = load_error(
        "@id(\"x\") permit (principal, action, resource) when { context.nonexistent == 1 };",
    );
    assert!(msg.contains("nonexistent"), "{msg}");
    // Tipo de entidad desconocido.
    load_error("@id(\"x\") permit (principal == AgentKernel::User::\"a\", action, resource);");
    // Sin @id no hay forma de rastrear la decisión.
    let msg = load_error("permit (principal, action, resource);");
    assert!(msg.contains("@id"), "{msg}");
    // @id repetido dentro del mismo archivo.
    load_error(
        "@id(\"x\") permit (principal, action, resource);\n@id(\"x\") permit (principal, action, resource);",
    );
    // Template.
    load_error("@id(\"x\") permit (principal == ?principal, action, resource);");
}

#[test]
fn invalid_schema_or_no_policies_do_not_load() {
    let mut files = PolicyFiles::read_dir(&policies_dir()).unwrap();
    files.policies.clear();
    assert!(matches!(
        PolicyEngine::from_files(&files),
        Err(PolicyError::InvalidPolicy(_))
    ));
    let mut files = PolicyFiles::read_dir(&policies_dir()).unwrap();
    files.schema.push_str("namespace {");
    assert!(matches!(
        PolicyEngine::from_files(&files),
        Err(PolicyError::InvalidPolicy(_))
    ));
}

#[test]
fn forbid_adds_a_named_reason_and_beats_permits() {
    let files = files_with(
        "@id(\"no-prod-for-demo\") @reason(\"env_closed\")\n\
         forbid (principal == AgentKernel::Role::\"demo\", action, resource)\n\
         when { resource.env == AgentKernel::Env::\"prod\" };",
    );
    let engine = PolicyEngine::from_files(&files).unwrap();
    let d = engine.decide(&request("demo", "prod", RiskClass::R0));
    assert_eq!(
        (d.decision, d.reason.as_str()),
        (Verdict::Deny, "env_closed")
    );
    assert_eq!(d.policies, ["extra/no-prod-for-demo"]);
}

#[test]
fn digest_changes_with_any_file() {
    let a = PolicyFiles::read_dir(&policies_dir()).unwrap();
    let b = files_with("@id(\"y\") permit (principal, action, resource) when { false };");
    assert_eq!(a.digest().len(), 64);
    assert_ne!(a.digest(), b.digest());
    assert_eq!(engine().digest(), a.digest());
}

#[test]
fn corrupt_risk_toml_gives_a_clear_error() {
    let mut files = PolicyFiles::read_dir(&policies_dir()).unwrap();
    files.risk = "[terraform\nstateful_resources = [".to_owned();
    match PolicyEngine::from_files(&files) {
        Err(PolicyError::InvalidPolicy(msg)) => {
            assert!(msg.starts_with("risk.toml no es válido"), "{msg}");
            assert!(!msg.contains('\n'), "{msg}");
        }
        other => panic!("debía fallar: {other:?}"),
    }
}

/// Re-QA R1: la ruta se clasifica por su `realpath`. Los symlinks se crean en un tempdir.
#[test]
fn symlinks_are_classified_by_their_real_path() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let hooks = repo.join(".git").join("hooks");
    let ssh = tmp.path().join("home").join(".ssh");
    let other = tmp.path().join("other");
    for dir in [&hooks, &ssh, &other] {
        std::fs::create_dir_all(dir).unwrap();
    }
    symlink(&hooks, repo.join("hooklink")).unwrap();
    symlink(&ssh, repo.join("sshlink")).unwrap();
    symlink(&other, repo.join("outlink")).unwrap();
    symlink(tmp.path().join("nada"), repo.join("dangling")).unwrap();
    std::fs::write(repo.join("ok.txt"), "x").unwrap();
    let engine = engine();
    let cwd = repo.to_str().unwrap();
    let class = |tool: &str, path: &str| {
        engine
            .classify_tool(tool, &serde_json::json!({"file_path": path}), Some(cwd))
            .unwrap()
            .class
    };
    assert_eq!(class("Write", "hooklink/pre-commit"), RiskClass::R3);
    assert_eq!(class("Write", "sshlink/authorized_keys"), RiskClass::R3);
    assert_eq!(class("Read", "sshlink/config"), RiskClass::R3);
    assert_eq!(class("Write", "outlink/x.txt"), RiskClass::R2);
    assert_eq!(class("Write", "dangling"), RiskClass::R2);
    assert_eq!(class("Write", "ok.txt"), RiskClass::R1);
    assert_eq!(class("Write", "nuevo/archivo.txt"), RiskClass::R1);
}

/// E10-S3 (ADR-0066): diferir una herramienta o traerla de MCP no la saca del PDP. El plan de
/// herramientas no llega al PEP: toda llamada, cargada de inicio o habilitada por la búsqueda,
/// se clasifica (lo desconocido es R2 `unknown`) y la decide Cedar igual que cualquier otra.
#[test]
fn deferred_and_mcp_tools_still_go_through_the_pdp() {
    let engine = engine();
    for env in ["dev", "prod"] {
        for tool in ["mcp__forge__create_pr", "WebFetch", "ToolSearch"] {
            let who = ToolCaller {
                role: "dev",
                env,
                tenant: "internal",
                approval_id: None,
            };
            let (class, decision) = engine
                .evaluate_tool(tool, &serde_json::json!({}), Some("/workspace"), who)
                .unwrap();
            assert_eq!(class.class, RiskClass::R2, "{tool}");
            assert_eq!(class.reason, RiskReason::Unknown, "{tool}");
            let direct = engine.decide(&PolicyRequest {
                role: "dev",
                env,
                tenant: "internal",
                tool,
                risk: class.class,
                reason: class.reason,
                approval_id: None,
            });
            assert_eq!(decision, direct, "{tool} en {env}");
            assert!(!decision.policies.is_empty() || decision.reason == "no_permit");
        }
    }
}

/// RH-17 (criterio 4): clasificación R3 por contenido real del PR (archivos y diff).
#[test]
fn pr_content_classifier_elevates_r3_and_fails_closed() {
    let engine = engine();
    let files = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let clean_diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n";

    // Limpio -> R1.
    let c = engine.classify_pr_content(Some(&files(&["src/lib.rs"])), Some(clean_diff));
    assert_eq!(c.class, RiskClass::R1);
    assert_eq!(c.detail, "pr_content_clean");

    // Falla cerrado si faltan archivos o diff o el diff viene vacío con archivos tocados.
    let c = engine.classify_pr_content(None, Some(clean_diff));
    assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_files_truncated"));
    let c = engine.classify_pr_content(Some(&files(&["src/lib.rs"])), None);
    assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_diff_unavailable"));
    let c = engine.classify_pr_content(Some(&files(&["src/lib.rs"])), Some("   \n"));
    assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_diff_empty"));

    // Rutas sensibles -> R3 aunque el diff parezca inocente.
    for path in [
        ".env.production",
        "certs/server.pem",
        ".github/workflows/ci.yml",
    ] {
        let c = engine.classify_pr_content(Some(&files(&[path])), Some(clean_diff));
        assert_eq!(c.class, RiskClass::R3, "{path}");
        assert_eq!(c.detail, "pr_sensitive_path", "{path}");
    }

    // Diff con llave privada -> R3 Secrets.
    let pem_diff =
        "--- /dev/null\n+++ b/src/key.txt\n@@ -0,0 +1 @@\n+-----BEGIN RSA PRIVATE KEY-----\n";
    let c = engine.classify_pr_content(Some(&files(&["src/key.txt"])), Some(pem_diff));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (RiskClass::R3, RiskReason::Secrets, "pr_diff_private_key")
    );

    // Diff con token secreto -> R3 Secrets.
    let tok_diff = "--- /dev/null\n+++ b/src/cfg.rs\n@@ -0,0 +1 @@\n+const T: &str = \"ghp_0123456789abcdef0123456789abcdef0123\";\n";
    let c = engine.classify_pr_content(Some(&files(&["src/cfg.rs"])), Some(tok_diff));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (RiskClass::R3, RiskReason::Secrets, "pr_diff_secret_token")
    );

    // Diff Terraform IAM / Secrets / borrado stateful -> R3.
    let tf_iam = "--- /dev/null\n+++ b/infra/main.tf\n@@ -0,0 +1 @@\n+resource \"aws_iam_policy\" \"p\" {}\n";
    let c = engine.classify_pr_content(Some(&files(&["infra/main.tf"])), Some(tf_iam));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (RiskClass::R3, RiskReason::Iam, "pr_diff_terraform_iam")
    );
    let tf_sec = "--- /dev/null\n+++ b/infra/main.tf\n@@ -0,0 +1 @@\n+resource \"aws_secretsmanager_secret\" \"s\" {}\n";
    let c = engine.classify_pr_content(Some(&files(&["infra/main.tf"])), Some(tf_sec));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_terraform_secret"
        )
    );
    let tf_del = "--- a/infra/main.tf\n+++ /dev/null\n@@ -1 +0,0 @@\n-resource \"aws_db_instance\" \"prod\" {\n";
    let c = engine.classify_pr_content(Some(&files(&["infra/main.tf"])), Some(tf_del));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (
            RiskClass::R3,
            RiskReason::DataDestruction,
            "pr_diff_terraform_stateful_delete"
        )
    );

    // Diff Kubernetes RBAC / Secret -> R3.
    let k8s_rbac = "--- /dev/null\n+++ b/k8s/rbac.yaml\n@@ -0,0 +1 @@\n+kind: ClusterRoleBinding\n";
    let c = engine.classify_pr_content(Some(&files(&["k8s/rbac.yaml"])), Some(k8s_rbac));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (RiskClass::R3, RiskReason::Iam, "pr_diff_k8s_rbac")
    );

    // Diff SQL destructivo -> R3 DataDestruction.
    let sql_drop = "--- /dev/null\n+++ b/migrations/01.sql\n@@ -0,0 +1 @@\n+DROP TABLE users;\n";
    let c = engine.classify_pr_content(Some(&files(&["migrations/01.sql"])), Some(sql_drop));
    assert_eq!(
        (c.class, c.reason, c.detail),
        (
            RiskClass::R3,
            RiskReason::DataDestruction,
            "pr_diff_destructive_sql"
        )
    );
}
