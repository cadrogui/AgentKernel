//! Tests del verificador `findings` en modo host (ADR-0042). Los árboles de prueba se arman
//! desde Rust y los casos hostiles se escriben como datos (L-078), nunca por shell.

use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ak_domain::RunId;
use ak_drivers::{HostLauncher, RunOutcome, SandboxEnv};
use ak_verifiers::{
    BasePins, FailReason, GithubApi, GitlabApi, MAX_FINDINGS_FILE_BYTES, MAX_REPORT_FILE_BYTES,
    MAX_REPORTED_PROBLEMS, SandboxExec, Suite, SuiteDeps, VerifierSpec, VerifyContext,
};
use serde_json::{Value, json};
use uuid::Uuid;

/// Secreto con formato válido de `id` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`) para probar redacción.
const SECRET_ID: &str = "AK_SECRET_TOKEN_9876543210";

static NO_REF: Option<String> = None;

fn sandbox(dir: &Path) -> SandboxExec {
    SandboxExec::new(
        Arc::new(HostLauncher),
        RunId::from_uuid(Uuid::from_u128(10)),
        dir.to_path_buf(),
        Vec::new(),
        SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default()),
        SandboxEnv::new().with("AK_TEST_SECRET", SECRET_ID),
    )
}

fn deps() -> SuiteDeps {
    SuiteDeps {
        default_timeout: Duration::from_secs(10),
        checks: Arc::new(GithubApi::new("http://127.0.0.1:9", None).unwrap()),
        gitlab_checks: Arc::new(GitlabApi::new("http://127.0.0.1:9", None).unwrap()),
        ci_poll_interval: Duration::from_millis(50),
        slo: None,
        credentials: None,
        deploys: None,
        canary_locks: None,
    }
}

fn findings_spec(report: Option<&str>, min: usize, max: usize) -> VerifierSpec {
    VerifierSpec::Findings {
        name: "auditoria".into(),
        file: "hallazgos.json".into(),
        report: report.map(str::to_owned),
        min_findings: min,
        max_findings: max,
        timeout_secs: Some(10),
    }
}

async fn run_check(spec: VerifierSpec, dir: &Path) -> ak_verifiers::Verdict {
    let exec = sandbox(dir);
    let ctx = VerifyContext {
        sandbox: &exec,
        head_ref: &NO_REF,
        base_pins: &BasePins::new(),
    };
    Suite::from_specs(&[spec], &deps())
        .run(&RunOutcome::Completed, &ctx)
        .await
}

fn sample_finding(id: &str, severity: &str, category: &str, file: &str, line: u64) -> Value {
    json!({
        "id": id,
        "title": "Desbordamiento potencial en el lexer",
        "severity": severity,
        "category": category,
        "file": file,
        "line": line,
        "evidence": "Se indexa sin comprobar el largo del buffer en la línea citada.",
        "proposed_issue": {
            "title": "Validar límites en el lexer",
            "body": "Agregar comprobación de largo antes de leer el siguiente byte.",
            "verify_cmd": "make test"
        }
    })
}

fn write_json(dir: &Path, value: &Value) {
    std::fs::write(
        dir.join("hallazgos.json"),
        serde_json::to_vec_pretty(value).unwrap(),
    )
    .unwrap();
}

fn write_source(dir: &Path, rel: &str, content: &str) {
    let full = dir.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(full, content).unwrap();
}

fn problems_of(v: &ak_verifiers::Verdict) -> Vec<(Option<usize>, Option<String>, String, String)> {
    v.checks[0].evidence["problems"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p.get("index").and_then(Value::as_u64).map(|n| n as usize),
                p.get("id").and_then(Value::as_str).map(str::to_owned),
                p["field"].as_str().unwrap().to_owned(),
                p["problem"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn valid_findings_pass_with_counts_and_tolerate_unknown_fields() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/lexer.c", "l1\nl2\nl3\nl4\nl5\n");
    write_source(dir.path(), "src/parser.c", "a\nb\nc");
    let mut f2 = sample_finding("H-002", "high", "security", "src/parser.c", 3);
    f2["proposed_issue"]
        .as_object_mut()
        .unwrap()
        .remove("verify_cmd");
    f2["extra_finding_field"] = json!("ignorado");
    f2["proposed_issue"]["extra_issue_field"] = json!(42);
    let doc = json!({
        "version": 1,
        "extra_root_field": true,
        "findings": [
            sample_finding("H-001", "critical", "correctness", "src/lexer.c", 5),
            f2,
            sample_finding("H-003", "low", "tech_debt", "src/lexer.c", 1),
        ]
    });
    write_json(dir.path(), &doc);
    std::fs::write(dir.path().join("AUDITORIA.md"), "# Auditoría\n").unwrap();

    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert!(v.passed, "{v:?}");
    let ev = &v.checks[0].evidence;
    assert_eq!(ev["findings"], 3);
    assert_eq!(
        ev["by_severity"],
        json!({ "critical": 1, "high": 1, "medium": 0, "low": 1 })
    );
    assert_eq!(
        ev["by_category"],
        json!({ "correctness": 1, "security": 1, "tests": 0, "tech_debt": 1, "architecture": 0 })
    );
}

#[tokio::test]
async fn file_read_errors_and_invalid_json_and_version() {
    // Falta el archivo.
    let dir = tempfile::tempdir().unwrap();
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "file".into(), "missing_file".into())]
    );

    // Enlace simbólico.
    std::fs::write(dir.path().join("real.json"), "{}").unwrap();
    symlink(
        dir.path().join("real.json"),
        dir.path().join("hallazgos.json"),
    )
    .unwrap();
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "file".into(), "not_regular_file".into())]
    );
    std::fs::remove_file(dir.path().join("hallazgos.json")).unwrap();

    // Archivo vacío.
    std::fs::write(dir.path().join("hallazgos.json"), "").unwrap();
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "file".into(), "empty_file".into())]
    );

    // Por encima de 512 KiB.
    std::fs::write(
        dir.path().join("hallazgos.json"),
        vec![b' '; MAX_FINDINGS_FILE_BYTES + 1],
    )
    .unwrap();
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "file".into(), "too_large".into())]
    );

    // JSON inválido.
    std::fs::write(dir.path().join("hallazgos.json"), "{ no es json").unwrap();
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "file".into(), "invalid_json".into())]
    );

    // `version` distinta de 1.
    for bad_ver in [json!(0), json!(2), json!("1"), json!(1.0)] {
        write_json(
            dir.path(),
            &json!({ "version": bad_ver, "findings": [sample_finding("H-001", "low", "tests", "a.c", 1)] }),
        );
        let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
        assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
        assert!(
            problems_of(&v)
                .iter()
                .any(|p| p.2 == "version" && p.3 == "unsupported_version"),
            "{bad_ver}: {v:?}"
        );
    }
}

#[tokio::test]
async fn missing_each_required_field_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/a.c", "linea 1\n");

    // Falta `version` en raíz.
    write_json(
        dir.path(),
        &json!({ "findings": [sample_finding("H-001", "high", "correctness", "src/a.c", 1)] }),
    );
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "version".into(), "missing_field".into())]
    );

    // Falta `findings` en raíz.
    write_json(dir.path(), &json!({ "version": 1 }));
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "findings".into(), "missing_field".into())]
    );

    // Falta cada campo obligatorio de un hallazgo.
    for field in [
        "id",
        "title",
        "severity",
        "category",
        "file",
        "line",
        "evidence",
        "proposed_issue",
    ] {
        let mut f = sample_finding("H-001", "high", "correctness", "src/a.c", 1);
        f.as_object_mut().unwrap().remove(field);
        write_json(dir.path(), &json!({ "version": 1, "findings": [f] }));
        let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
        assert_eq!(v.reasons(), vec![FailReason::InvalidFindings], "{field}");
        let expected_id = if field == "id" {
            None
        } else {
            Some("H-001".into())
        };
        assert_eq!(
            problems_of(&v),
            vec![(Some(0), expected_id, field.into(), "missing_field".into())],
            "{field}"
        );
    }

    // Falta cada campo obligatorio dentro de `proposed_issue`.
    for sub in ["title", "body"] {
        let mut f = sample_finding("H-001", "high", "correctness", "src/a.c", 1);
        f["proposed_issue"].as_object_mut().unwrap().remove(sub);
        write_json(dir.path(), &json!({ "version": 1, "findings": [f] }));
        let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
        assert_eq!(
            problems_of(&v),
            vec![(
                Some(0),
                Some("H-001".into()),
                format!("proposed_issue.{sub}"),
                "missing_field".into()
            )],
            "{sub}"
        );
    }
}

#[tokio::test]
async fn invalid_enums_lines_ids_and_text_lengths() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/a.c", "linea 1\n");

    // `severity` y `category` fuera de enum.
    let mut f = sample_finding("H-001", "blocker", "performance", "src/a.c", 1);
    write_json(dir.path(), &json!({ "version": 1, "findings": [f] }));
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![
            (
                Some(0),
                Some("H-001".into()),
                "severity".into(),
                "invalid_value".into()
            ),
            (
                Some(0),
                Some("H-001".into()),
                "category".into(),
                "invalid_value".into()
            ),
        ]
    );

    // `line` 0, negativo, flotante, string y sobre 1_000_000.
    for bad_line in [
        json!(0),
        json!(-3),
        json!(1.5),
        json!("1"),
        json!(1_000_001),
    ] {
        f = sample_finding("H-001", "high", "correctness", "src/a.c", 1);
        f["line"] = bad_line.clone();
        write_json(dir.path(), &json!({ "version": 1, "findings": [f] }));
        let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
        assert_eq!(
            problems_of(&v),
            vec![(
                Some(0),
                Some("H-001".into()),
                "line".into(),
                "invalid_value".into()
            )],
            "{bad_line}"
        );
    }

    // `id` duplicado e `id` con formato inválido.
    let mut bad_id = sample_finding("H-002", "low", "tests", "src/a.c", 1);
    bad_id["id"] = json!("-invalido con espacio");
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [
                sample_finding("H-001", "low", "tests", "src/a.c", 1),
                sample_finding("H-001", "low", "tests", "src/a.c", 1),
                bad_id,
            ]
        }),
    );
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![
            (
                Some(1),
                Some("H-001".into()),
                "id".into(),
                "duplicate_id".into()
            ),
            (Some(2), None, "id".into(), "invalid_value".into()),
        ]
    );
    assert!(
        !v.to_json().to_string().contains("-invalido con espacio"),
        "un id inválido no se copia a la evidencia"
    );

    // Textos vacíos y por encima del tope.
    let mut empties = sample_finding("H-001", "medium", "architecture", "src/a.c", 1);
    empties["title"] = json!("   ");
    empties["evidence"] = json!("");
    empties["proposed_issue"]["title"] = json!("\t\n");
    empties["proposed_issue"]["body"] = json!(" ");
    empties["proposed_issue"]["verify_cmd"] = json!("   ");
    write_json(dir.path(), &json!({ "version": 1, "findings": [empties] }));
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![
            (
                Some(0),
                Some("H-001".into()),
                "title".into(),
                "invalid_value".into()
            ),
            (
                Some(0),
                Some("H-001".into()),
                "evidence".into(),
                "invalid_value".into()
            ),
            (
                Some(0),
                Some("H-001".into()),
                "proposed_issue.title".into(),
                "invalid_value".into()
            ),
            (
                Some(0),
                Some("H-001".into()),
                "proposed_issue.body".into(),
                "invalid_value".into()
            ),
            (
                Some(0),
                Some("H-001".into()),
                "proposed_issue.verify_cmd".into(),
                "invalid_value".into()
            ),
        ]
    );

    let mut oversized = sample_finding("H-001", "medium", "architecture", "src/a.c", 1);
    oversized["title"] = json!("x".repeat(201));
    oversized["evidence"] = json!("x".repeat(2001));
    oversized["proposed_issue"]["title"] = json!("x".repeat(201));
    oversized["proposed_issue"]["body"] = json!("x".repeat(4001));
    oversized["proposed_issue"]["verify_cmd"] = json!("x".repeat(501));
    write_json(
        dir.path(),
        &json!({ "version": 1, "findings": [oversized] }),
    );
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(problems_of(&v).len(), 5);
}

#[tokio::test]
async fn unsafe_paths_are_rejected_and_never_executed() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("pwned.marker");
    let injection = format!("a'; touch '{}'; echo 'b", marker.display());
    let unsafe_cases = [
        "/etc/passwd",
        "../secreto.txt",
        "src/../secreto.txt",
        "src/con espacio.c",
        "src/con'comilla.c",
        "src/$HOME.c",
        "-flag.c",
        "src/-flag.c",
        ".git/config",
        ".home/env",
        injection.as_str(),
    ];

    for bad_path in unsafe_cases {
        write_json(
            dir.path(),
            &json!({
                "version": 1,
                "findings": [sample_finding("H-001", "high", "security", bad_path, 1)]
            }),
        );
        let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
        assert_eq!(v.reasons(), vec![FailReason::InvalidFindings], "{bad_path}");
        assert_eq!(
            problems_of(&v),
            vec![(
                Some(0),
                Some("H-001".into()),
                "file".into(),
                "unsafe_path".into()
            )],
            "{bad_path}"
        );
    }
    assert!(
        !marker.exists(),
        "ninguna ruta insegura puede llegar a un script del sandbox"
    );
}

#[tokio::test]
async fn references_check_missing_symlink_line_range_and_no_trailing_newline() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/real.c", "uno\ndos\ntres");
    symlink(dir.path().join("src/real.c"), dir.path().join("src/link.c")).unwrap();

    // Línea igual a la última sin salto de línea final -> pass.
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [sample_finding("H-001", "medium", "correctness", "src/real.c", 3)]
        }),
    );
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert!(v.passed, "{v:?}");

    // Archivo inexistente, enlace simbólico y línea fuera de rango en el mismo entregable.
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [
                sample_finding("H-001", "high", "correctness", "src/no_existe.c", 1),
                sample_finding("H-002", "high", "security", "src/link.c", 1),
                sample_finding("H-003", "low", "tests", "src/real.c", 4),
            ]
        }),
    );
    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    assert_eq!(
        problems_of(&v),
        vec![
            (
                Some(0),
                Some("H-001".into()),
                "file".into(),
                "file_not_found".into()
            ),
            (
                Some(1),
                Some("H-002".into()),
                "file".into(),
                "not_regular_file".into()
            ),
            (
                Some(2),
                Some("H-003".into()),
                "line".into(),
                "line_out_of_range".into()
            ),
        ]
    );
}

#[tokio::test]
async fn min_and_max_findings_bounds() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/a.c", "linea\n");

    // Menos que min_findings (2).
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [sample_finding("H-001", "low", "tests", "src/a.c", 1)]
        }),
    );
    let v = run_check(findings_spec(None, 2, 5), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "findings".into(), "too_few".into())]
    );

    // Más que max_findings (2).
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [
                sample_finding("H-001", "low", "tests", "src/a.c", 1),
                sample_finding("H-002", "low", "tests", "src/a.c", 1),
                sample_finding("H-003", "low", "tests", "src/a.c", 1),
            ]
        }),
    );
    let v = run_check(findings_spec(None, 1, 2), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "findings".into(), "too_many".into())]
    );
}

#[tokio::test]
async fn report_file_validation() {
    let dir = tempfile::tempdir().unwrap();
    write_source(dir.path(), "src/a.c", "linea\n");
    write_json(
        dir.path(),
        &json!({
            "version": 1,
            "findings": [sample_finding("H-001", "low", "tests", "src/a.c", 1)]
        }),
    );

    // Report ausente.
    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "report".into(), "report_missing".into())]
    );

    // Report vacío.
    std::fs::write(dir.path().join("AUDITORIA.md"), "").unwrap();
    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "report".into(), "report_empty".into())]
    );

    // Report enlace simbólico.
    std::fs::remove_file(dir.path().join("AUDITORIA.md")).unwrap();
    std::fs::write(dir.path().join("otro.md"), "# ok\n").unwrap();
    symlink(dir.path().join("otro.md"), dir.path().join("AUDITORIA.md")).unwrap();
    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(
            None,
            None,
            "report".into(),
            "report_not_regular_file".into()
        )]
    );

    // Report por encima de 256 KiB.
    std::fs::remove_file(dir.path().join("AUDITORIA.md")).unwrap();
    std::fs::write(
        dir.path().join("AUDITORIA.md"),
        vec![b'a'; MAX_REPORT_FILE_BYTES + 1],
    )
    .unwrap();
    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert_eq!(
        problems_of(&v),
        vec![(None, None, "report".into(), "report_too_large".into())]
    );

    // Report válido -> pass.
    std::fs::write(dir.path().join("AUDITORIA.md"), "# Informe válido\n").unwrap();
    let v = run_check(findings_spec(Some("AUDITORIA.md"), 1, 100), dir.path()).await;
    assert!(v.passed, "{v:?}");
}

#[tokio::test]
async fn caps_reported_problems_at_twenty_and_redacts_secrets_without_leaking_free_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut list = Vec::new();
    // 25 hallazgos con `file` inexistente: genera 25 problemas (> 20).
    for i in 0..25 {
        let id = if i == 0 {
            SECRET_ID.to_owned()
        } else {
            format!("H-{i:03}")
        };
        let mut f = sample_finding(&id, "high", "correctness", &format!("src/f{i}.c"), 1);
        f["title"] = json!("TEXTO_PRIVADO_TITULO_NO_COPIAR");
        f["evidence"] = json!("TEXTO_PRIVADO_EVIDENCIA_NO_COPIAR");
        f["proposed_issue"]["body"] = json!("TEXTO_PRIVADO_CUERPO_NO_COPIAR");
        list.push(f);
    }
    write_json(dir.path(), &json!({ "version": 1, "findings": list }));

    let v = run_check(findings_spec(None, 1, 100), dir.path()).await;
    assert_eq!(v.reasons(), vec![FailReason::InvalidFindings]);
    let ev = &v.checks[0].evidence;
    assert_eq!(ev["total_problems"], 25);
    assert_eq!(
        ev["problems"].as_array().unwrap().len(),
        MAX_REPORTED_PROBLEMS
    );

    let serialized = v.to_json().to_string();
    assert!(!serialized.contains("TEXTO_PRIVADO_TITULO_NO_COPIAR"));
    assert!(!serialized.contains("TEXTO_PRIVADO_EVIDENCIA_NO_COPIAR"));
    assert!(!serialized.contains("TEXTO_PRIVADO_CUERPO_NO_COPIAR"));
    assert!(
        !serialized.contains(SECRET_ID),
        "el secreto del entorno en un id válido tiene que salir redactado: {serialized}"
    );
    assert_eq!(ev["problems"][0]["id"], "***", "{}", ev["problems"][0]);
}

#[test]
fn real_auditor_role_declares_findings_and_diff_verifiers() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../roles/auditor.toml");
    let src = std::fs::read_to_string(&path).unwrap();
    let specs = ak_verifiers::parse_role(&src, "roles/auditor.toml").unwrap();
    assert_eq!(
        specs,
        vec![
            VerifierSpec::Findings {
                name: "hallazgos".into(),
                file: "hallazgos.json".into(),
                report: Some("AUDITORIA.md".into()),
                min_findings: 1,
                max_findings: 60,
                timeout_secs: None,
            },
            VerifierSpec::Diff {
                name: "solo-entregables".into(),
                base: "main".into(),
                dir: ".".into(),
                forbidden_paths: Vec::new(),
                max_files: Some(2),
                max_changed_lines: None,
                max_changed_bytes: None,
                repo: None,
                timeout_secs: None,
            },
        ]
    );
}
