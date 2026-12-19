//! Verificador `findings` para entregables de auditoría (ADR-0042).
//!
//! Comprueba, en orden:
//! 1. Lectura del archivo de hallazgos dentro del sandbox (archivo regular, no enlace, 1 B..=512 KiB).
//! 2. Parseo JSON y validación estructural completa en el worker (junta todos los problemas).
//! 3. Existencia y tamaño del informe opcional (`report`: archivo regular, no enlace, 1 B..=256 KiB).
//! 4. Solo si la estructura no tuvo problemas: existencia como archivo regular y rango de líneas de
//!    cada `file` distinto citado, mediante un único script armado por el worker con rutas ya
//!    validadas por [`is_safe_path`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sandbox::ExecStatus;
use crate::spec::is_safe_path;
use crate::{BoxFuture, CheckResult, FailReason, Verifier, VerifyContext};

/// Tope del archivo de hallazgos (512 KiB).
pub const MAX_FINDINGS_FILE_BYTES: usize = 512 * 1024;
/// Tope del archivo de informe opcional (256 KiB).
pub const MAX_REPORT_FILE_BYTES: usize = 256 * 1024;
/// Máximo de problemas incluidos en la evidencia del veredicto (el total real va en `total_problems`).
pub const MAX_REPORTED_PROBLEMS: usize = 20;

const EXPECTED_VERSION: u64 = 1;
const MIN_LINE: u64 = 1;
const MAX_LINE: u64 = 1_000_000;
const MAX_ID_BYTES: usize = 32;
const MAX_TITLE_CHARS: usize = 200;
const MAX_EVIDENCE_CHARS: usize = 2000;
const MAX_BODY_CHARS: usize = 4000;
const MAX_VERIFY_CMD_CHARS: usize = 500;
/// Salida máxima del script de referencias (report + hasta 200 rutas distintas, solo códigos por índice).
const MAX_REFS_STDOUT_BYTES: usize = 64 * 1024;

const EXIT_MISSING: i32 = 10;
const EXIT_NOT_REGULAR: i32 = 11;
const EXIT_EMPTY: i32 = 12;
const EXIT_TOO_LARGE: i32 = 13;

/// Severidad cerrada de un hallazgo de auditoría (formato versión 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub const ALL: [Self; 4] = [Self::Critical, Self::High, Self::Medium, Self::Low];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Categoría cerrada de un hallazgo de auditoría (formato versión 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Correctness,
    Security,
    Tests,
    TechDebt,
    Architecture,
}

impl Category {
    pub const ALL: [Self; 5] = [
        Self::Correctness,
        Self::Security,
        Self::Tests,
        Self::TechDebt,
        Self::Architecture,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Correctness => "correctness",
            Self::Security => "security",
            Self::Tests => "tests",
            Self::TechDebt => "tech_debt",
            Self::Architecture => "architecture",
        }
    }
}

/// Verificador de entregables de auditoría (`kind = "findings"`).
pub struct FindingsCheck {
    pub name: String,
    pub file: String,
    pub report: Option<String>,
    pub min_findings: usize,
    pub max_findings: usize,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Problem {
    #[serde(skip_serializing_if = "Option::is_none")]
    index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    field: &'static str,
    problem: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
}

struct ValidFinding {
    id: String,
    severity: Severity,
    category: Category,
    file: String,
    line: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefFileStatus {
    Ok(u64),
    Missing,
    NotRegular,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportStatus {
    Ok,
    Missing,
    NotRegular,
    Empty,
    TooLarge,
}

impl FindingsCheck {
    fn fail_problems(&self, problems: &[Problem]) -> CheckResult {
        let reported: Vec<&Problem> = problems.iter().take(MAX_REPORTED_PROBLEMS).collect();
        CheckResult::fail(
            &self.name,
            self.kind(),
            FailReason::InvalidFindings,
            serde_json::json!({
                "total_problems": problems.len(),
                "problems": reported,
            }),
        )
    }

    fn single_problem(&self, field: &'static str, problem: &'static str) -> CheckResult {
        self.fail_problems(&[Problem {
            index: None,
            id: None,
            field,
            problem,
            file: None,
        }])
    }

    fn sandbox_fail(&self, status: ExecStatus, stderr_tail: String) -> CheckResult {
        match status {
            ExecStatus::TimedOut => CheckResult::fail(
                &self.name,
                self.kind(),
                FailReason::Timeout,
                serde_json::json!({ "timeout_secs": self.timeout.as_secs() }),
            ),
            ExecStatus::Cancelled => crate::cancelled(&self.name, self.kind()),
            ExecStatus::Error(message) => CheckResult::fail(
                &self.name,
                self.kind(),
                FailReason::SandboxError,
                serde_json::json!({ "error": message }),
            ),
            ExecStatus::Exited(code) => CheckResult::fail(
                &self.name,
                self.kind(),
                FailReason::SandboxError,
                serde_json::json!({ "exit_code": code, "stderr": stderr_tail }),
            ),
        }
    }

    fn pass_evidence(&self, findings: &[ValidFinding]) -> CheckResult {
        let mut by_severity: BTreeMap<&'static str, usize> =
            Severity::ALL.into_iter().map(|s| (s.as_str(), 0)).collect();
        let mut by_category: BTreeMap<&'static str, usize> =
            Category::ALL.into_iter().map(|c| (c.as_str(), 0)).collect();
        for f in findings {
            *by_severity.entry(f.severity.as_str()).or_insert(0) += 1;
            *by_category.entry(f.category.as_str()).or_insert(0) += 1;
        }
        CheckResult::pass(
            &self.name,
            self.kind(),
            serde_json::json!({
                "findings": findings.len(),
                "by_severity": by_severity,
                "by_category": by_category,
            }),
        )
    }
}

impl Verifier for FindingsCheck {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "findings"
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            // Defensa en profundidad: nunca armar un script con una ruta fuera de la regla.
            if !is_safe_path(&self.file) {
                return self.single_problem("file", "unsafe_path");
            }
            if let Some(report) = &self.report
                && !is_safe_path(report)
            {
                return self.single_problem("report", "unsafe_path");
            }

            let deadline = Instant::now() + self.timeout;

            // Paso 1: lectura del archivo de hallazgos dentro del sandbox.
            let read_script = build_read_script(&self.file);
            let exec = ctx
                .sandbox
                .run(&read_script, self.timeout, MAX_FINDINGS_FILE_BYTES + 1)
                .await;
            match exec.status {
                ExecStatus::Exited(Some(0)) => {
                    if exec.stdout_truncated || exec.stdout.len() > MAX_FINDINGS_FILE_BYTES {
                        return self.single_problem("file", "too_large");
                    }
                    if exec.stdout.is_empty() {
                        return self.single_problem("file", "empty_file");
                    }
                }
                ExecStatus::Exited(Some(EXIT_MISSING)) => {
                    return self.single_problem("file", "missing_file");
                }
                ExecStatus::Exited(Some(EXIT_NOT_REGULAR)) => {
                    return self.single_problem("file", "not_regular_file");
                }
                ExecStatus::Exited(Some(EXIT_EMPTY)) => {
                    return self.single_problem("file", "empty_file");
                }
                ExecStatus::Exited(Some(EXIT_TOO_LARGE)) => {
                    return self.single_problem("file", "too_large");
                }
                status => return self.sandbox_fail(status, exec.stderr_tail),
            }

            // Paso 2: parseo y validación de estructura en el worker (junta todos los problemas).
            let (mut problems, valid_findings) =
                validate_structure(&exec.stdout, self.min_findings, self.max_findings);
            let structure_ok = problems.is_empty();

            // Paso 3 (informe) y Paso 4 (referencias, solo si la estructura no tuvo problemas) en
            // un único script del sandbox para no duplicar arranques de contenedor.
            let unique_files: Vec<&str> = if structure_ok {
                let mut seen = BTreeSet::new();
                let mut files = Vec::new();
                for f in &valid_findings {
                    if seen.insert(f.file.as_str()) {
                        files.push(f.file.as_str());
                    }
                }
                files
            } else {
                Vec::new()
            };

            if self.report.is_some() || !unique_files.is_empty() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return self.sandbox_fail(ExecStatus::TimedOut, String::new());
                }
                let check_script =
                    build_report_and_refs_script(self.report.as_deref(), &unique_files);
                let ref_exec = ctx
                    .sandbox
                    .run(&check_script, remaining, MAX_REFS_STDOUT_BYTES)
                    .await;
                match ref_exec.status {
                    ExecStatus::Exited(Some(0)) => {
                        if ref_exec.stdout_truncated {
                            return CheckResult::fail(
                                &self.name,
                                self.kind(),
                                FailReason::SandboxError,
                                serde_json::json!({ "error": "salida del script de referencias truncada" }),
                            );
                        }
                        let parsed = parse_report_and_refs(
                            &ref_exec.stdout,
                            self.report.is_some(),
                            unique_files.len(),
                        );
                        let Ok((report_status, file_statuses)) = parsed else {
                            return CheckResult::fail(
                                &self.name,
                                self.kind(),
                                FailReason::SandboxError,
                                serde_json::json!({ "error": "salida ilegible del script de referencias" }),
                            );
                        };
                        if let Some(status) = report_status {
                            match status {
                                ReportStatus::Ok => {}
                                ReportStatus::Missing => problems.push(Problem {
                                    index: None,
                                    id: None,
                                    field: "report",
                                    problem: "report_missing",
                                    file: None,
                                }),
                                ReportStatus::NotRegular => problems.push(Problem {
                                    index: None,
                                    id: None,
                                    field: "report",
                                    problem: "report_not_regular_file",
                                    file: None,
                                }),
                                ReportStatus::Empty => problems.push(Problem {
                                    index: None,
                                    id: None,
                                    field: "report",
                                    problem: "report_empty",
                                    file: None,
                                }),
                                ReportStatus::TooLarge => problems.push(Problem {
                                    index: None,
                                    id: None,
                                    field: "report",
                                    problem: "report_too_large",
                                    file: None,
                                }),
                            }
                        }
                        if structure_ok {
                            let file_index: BTreeMap<&str, RefFileStatus> =
                                unique_files.iter().copied().zip(file_statuses).collect();
                            for (idx, f) in valid_findings.iter().enumerate() {
                                match file_index.get(f.file.as_str()).copied() {
                                    Some(RefFileStatus::Missing) => problems.push(Problem {
                                        index: Some(idx),
                                        id: Some(f.id.clone()),
                                        field: "file",
                                        problem: "file_not_found",
                                        file: Some(f.file.clone()),
                                    }),
                                    Some(RefFileStatus::NotRegular) => problems.push(Problem {
                                        index: Some(idx),
                                        id: Some(f.id.clone()),
                                        field: "file",
                                        problem: "not_regular_file",
                                        file: Some(f.file.clone()),
                                    }),
                                    Some(RefFileStatus::Ok(lines)) => {
                                        if f.line > lines {
                                            problems.push(Problem {
                                                index: Some(idx),
                                                id: Some(f.id.clone()),
                                                field: "line",
                                                problem: "line_out_of_range",
                                                file: Some(f.file.clone()),
                                            });
                                        }
                                    }
                                    None => {
                                        return CheckResult::fail(
                                            &self.name,
                                            self.kind(),
                                            FailReason::SandboxError,
                                            serde_json::json!({ "error": "índice de referencia ausente" }),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    status => return self.sandbox_fail(status, ref_exec.stderr_tail),
                }
            }

            if !problems.is_empty() {
                return self.fail_problems(&problems);
            }
            self.pass_evidence(&valid_findings)
        })
    }
}

/// Script fijo del paso 1: valida que ningún componente sea enlace simbólico, que sea archivo
/// regular de 1 B a 512 KiB y lo imprime en stdout. `file` ya pasó [`is_safe_path`].
fn build_read_script(file: &str) -> String {
    debug_assert!(is_safe_path(file));
    format!(
        "set -u\n\
         f='{file}'\n\
         p=\"$f\"\n\
         if [ -L \"$p\" ]; then exit {EXIT_NOT_REGULAR}; fi\n\
         while [ \"$p\" != \"${{p%/*}}\" ]; do\n\
             p=\"${{p%/*}}\"\n\
             if [ -L \"$p\" ]; then exit {EXIT_NOT_REGULAR}; fi\n\
         done\n\
         if [ ! -e \"$f\" ]; then exit {EXIT_MISSING}; fi\n\
         if [ ! -f \"$f\" ] || [ ! -r \"$f\" ]; then exit {EXIT_NOT_REGULAR}; fi\n\
         sz=$(LC_ALL=C wc -c < \"$f\" | tr -d '[:space:]') || exit 14\n\
         if [ \"$sz\" -eq 0 ]; then exit {EXIT_EMPTY}; fi\n\
         if [ \"$sz\" -gt {MAX_FINDINGS_FILE_BYTES} ]; then exit {EXIT_TOO_LARGE}; fi\n\
         exec cat -- \"$f\"\n"
    )
}

/// Script de los pasos 3 y 4: comprueba `report` (si se pidió) y cada ruta distinta por índice sin
/// imprimir nunca nombres de archivo. Todas las rutas pasaron [`is_safe_path`].
fn build_report_and_refs_script(report: Option<&str>, unique_files: &[&str]) -> String {
    let mut script = String::from(
        "set -u\n\
         has_symlink() {\n\
             p=\"$1\"\n\
             if [ -L \"$p\" ]; then return 0; fi\n\
             while [ \"$p\" != \"${p%/*}\" ]; do\n\
                 p=\"${p%/*}\"\n\
                 if [ -L \"$p\" ]; then return 0; fi\n\
             done\n\
             return 1\n\
         }\n\
         check_ref() {\n\
             idx=\"$1\"\n\
             f=\"$2\"\n\
             if has_symlink \"$f\"; then printf 'F %s not_regular\\n' \"$idx\"; return; fi\n\
             if [ ! -e \"$f\" ]; then printf 'F %s missing\\n' \"$idx\"; return; fi\n\
             if [ ! -f \"$f\" ] || [ ! -r \"$f\" ]; then printf 'F %s not_regular\\n' \"$idx\"; return; fi\n\
             sz=$(LC_ALL=C wc -c < \"$f\" | tr -d '[:space:]') || exit 14\n\
             if [ \"$sz\" -eq 0 ]; then printf 'F %s ok 0\\n' \"$idx\"; return; fi\n\
             nl=$(LC_ALL=C wc -l < \"$f\" | tr -d '[:space:]') || exit 14\n\
             has_nl=$(LC_ALL=C tail -c 1 \"$f\" | LC_ALL=C wc -l | tr -d '[:space:]') || exit 14\n\
             if [ \"$has_nl\" -eq 0 ]; then lines=$((nl + 1)); else lines=\"$nl\"; fi\n\
             printf 'F %s ok %s\\n' \"$idx\" \"$lines\"\n\
         }\n",
    );
    if let Some(report) = report {
        debug_assert!(is_safe_path(report));
        script.push_str(&format!(
            "r='{report}'\n\
             if has_symlink \"$r\"; then\n\
                 printf 'R not_regular\\n'\n\
             elif [ ! -e \"$r\" ]; then\n\
                 printf 'R missing\\n'\n\
             elif [ ! -f \"$r\" ] || [ ! -r \"$r\" ]; then\n\
                 printf 'R not_regular\\n'\n\
             else\n\
                 rsz=$(LC_ALL=C wc -c < \"$r\" | tr -d '[:space:]') || exit 14\n\
                 if [ \"$rsz\" -eq 0 ]; then\n\
                     printf 'R empty\\n'\n\
                 elif [ \"$rsz\" -gt {MAX_REPORT_FILE_BYTES} ]; then\n\
                     printf 'R too_large\\n'\n\
                 else\n\
                     printf 'R ok\\n'\n\
                 fi\n\
             fi\n"
        ));
    }
    for (idx, file) in unique_files.iter().enumerate() {
        debug_assert!(is_safe_path(file));
        script.push_str(&format!("check_ref {idx} '{file}'\n"));
    }
    script
}

fn parse_report_and_refs(
    stdout: &[u8],
    expect_report: bool,
    expected_files: usize,
) -> Result<(Option<ReportStatus>, Vec<RefFileStatus>), ()> {
    let text = std::str::from_utf8(stdout).map_err(|_| ())?;
    let mut report_status = None;
    let mut files: Vec<Option<RefFileStatus>> = vec![None; expected_files];
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("R") => {
                if !expect_report || report_status.is_some() {
                    return Err(());
                }
                let status = match parts.next() {
                    Some("ok") => ReportStatus::Ok,
                    Some("missing") => ReportStatus::Missing,
                    Some("not_regular") => ReportStatus::NotRegular,
                    Some("empty") => ReportStatus::Empty,
                    Some("too_large") => ReportStatus::TooLarge,
                    _ => return Err(()),
                };
                if parts.next().is_some() {
                    return Err(());
                }
                report_status = Some(status);
            }
            Some("F") => {
                let idx: usize = parts.next().ok_or(())?.parse().map_err(|_| ())?;
                if idx >= expected_files || files[idx].is_some() {
                    return Err(());
                }
                let status = match parts.next() {
                    Some("missing") => {
                        if parts.next().is_some() {
                            return Err(());
                        }
                        RefFileStatus::Missing
                    }
                    Some("not_regular") => {
                        if parts.next().is_some() {
                            return Err(());
                        }
                        RefFileStatus::NotRegular
                    }
                    Some("ok") => {
                        let lines: u64 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
                        if parts.next().is_some() {
                            return Err(());
                        }
                        RefFileStatus::Ok(lines)
                    }
                    _ => return Err(()),
                };
                files[idx] = Some(status);
            }
            _ => return Err(()),
        }
    }
    if expect_report && report_status.is_none() {
        return Err(());
    }
    let resolved: Option<Vec<RefFileStatus>> = files.into_iter().collect();
    Ok((report_status, resolved.ok_or(())?))
}

fn is_valid_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=MAX_ID_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
}

fn is_trimmed_text(val: &serde_json::Value, max_chars: usize) -> bool {
    val.as_str()
        .is_some_and(|s| (1..=max_chars).contains(&s.trim().chars().count()))
}

fn validate_structure(
    bytes: &[u8],
    min_findings: usize,
    max_findings: usize,
) -> (Vec<Problem>, Vec<ValidFinding>) {
    let mut problems = Vec::new();
    let root: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(_) => {
            problems.push(Problem {
                index: None,
                id: None,
                field: "file",
                problem: "invalid_json",
                file: None,
            });
            return (problems, Vec::new());
        }
    };
    let Some(root_obj) = root.as_object() else {
        problems.push(Problem {
            index: None,
            id: None,
            field: "file",
            problem: "invalid_json",
            file: None,
        });
        return (problems, Vec::new());
    };

    match root_obj.get("version") {
        None => problems.push(Problem {
            index: None,
            id: None,
            field: "version",
            problem: "missing_field",
            file: None,
        }),
        Some(v) if v.as_u64() == Some(EXPECTED_VERSION) => {}
        Some(_) => problems.push(Problem {
            index: None,
            id: None,
            field: "version",
            problem: "unsupported_version",
            file: None,
        }),
    }

    let items = match root_obj.get("findings") {
        None => {
            problems.push(Problem {
                index: None,
                id: None,
                field: "findings",
                problem: "missing_field",
                file: None,
            });
            return (problems, Vec::new());
        }
        Some(v) => match v.as_array() {
            Some(arr) => arr,
            None => {
                problems.push(Problem {
                    index: None,
                    id: None,
                    field: "findings",
                    problem: "invalid_value",
                    file: None,
                });
                return (problems, Vec::new());
            }
        },
    };

    if items.len() < min_findings {
        problems.push(Problem {
            index: None,
            id: None,
            field: "findings",
            problem: "too_few",
            file: None,
        });
    }
    if items.len() > max_findings {
        problems.push(Problem {
            index: None,
            id: None,
            field: "findings",
            problem: "too_many",
            file: None,
        });
    }

    let mut seen_ids = BTreeSet::new();
    let mut valid_findings = Vec::with_capacity(items.len());

    for (idx, item) in items.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            problems.push(Problem {
                index: Some(idx),
                id: None,
                field: "findings",
                problem: "invalid_value",
                file: None,
            });
            continue;
        };

        let mut item_ok = true;
        let mut push = |id: &Option<String>, field: &'static str, problem: &'static str| {
            item_ok = false;
            problems.push(Problem {
                index: Some(idx),
                id: id.clone(),
                field,
                problem,
                file: None,
            });
        };

        // `id` primero para acompañar el resto de los problemas del mismo hallazgo solo si es válido.
        let valid_id = match obj.get("id") {
            None => {
                push(&None, "id", "missing_field");
                None
            }
            Some(v) => match v.as_str() {
                Some(s) if is_valid_id(s) => {
                    let owned = s.to_owned();
                    if !seen_ids.insert(owned.clone()) {
                        push(&Some(owned.clone()), "id", "duplicate_id");
                    }
                    Some(owned)
                }
                _ => {
                    push(&None, "id", "invalid_value");
                    None
                }
            },
        };

        match obj.get("title") {
            None => push(&valid_id, "title", "missing_field"),
            Some(v) if is_trimmed_text(v, MAX_TITLE_CHARS) => {}
            Some(_) => push(&valid_id, "title", "invalid_value"),
        }

        let severity = match obj.get("severity") {
            None => {
                push(&valid_id, "severity", "missing_field");
                None
            }
            Some(v) => match serde_json::from_value::<Severity>(v.clone()) {
                Ok(s) => Some(s),
                Err(_) => {
                    push(&valid_id, "severity", "invalid_value");
                    None
                }
            },
        };

        let category = match obj.get("category") {
            None => {
                push(&valid_id, "category", "missing_field");
                None
            }
            Some(v) => match serde_json::from_value::<Category>(v.clone()) {
                Ok(c) => Some(c),
                Err(_) => {
                    push(&valid_id, "category", "invalid_value");
                    None
                }
            },
        };

        let file = match obj.get("file") {
            None => {
                push(&valid_id, "file", "missing_field");
                None
            }
            Some(v) => match v.as_str() {
                None => {
                    push(&valid_id, "file", "invalid_value");
                    None
                }
                Some(s) if is_safe_path(s) => Some(s.to_owned()),
                Some(_) => {
                    push(&valid_id, "file", "unsafe_path");
                    None
                }
            },
        };

        let line = match obj.get("line") {
            None => {
                push(&valid_id, "line", "missing_field");
                None
            }
            Some(v) => match v.as_u64() {
                Some(n) if (MIN_LINE..=MAX_LINE).contains(&n) => Some(n),
                _ => {
                    push(&valid_id, "line", "invalid_value");
                    None
                }
            },
        };

        match obj.get("evidence") {
            None => push(&valid_id, "evidence", "missing_field"),
            Some(v) if is_trimmed_text(v, MAX_EVIDENCE_CHARS) => {}
            Some(_) => push(&valid_id, "evidence", "invalid_value"),
        }

        match obj.get("proposed_issue") {
            None => push(&valid_id, "proposed_issue", "missing_field"),
            Some(v) => match v.as_object() {
                None => push(&valid_id, "proposed_issue", "invalid_value"),
                Some(pi) => {
                    match pi.get("title") {
                        None => push(&valid_id, "proposed_issue.title", "missing_field"),
                        Some(t) if is_trimmed_text(t, MAX_TITLE_CHARS) => {}
                        Some(_) => push(&valid_id, "proposed_issue.title", "invalid_value"),
                    }
                    match pi.get("body") {
                        None => push(&valid_id, "proposed_issue.body", "missing_field"),
                        Some(b) if is_trimmed_text(b, MAX_BODY_CHARS) => {}
                        Some(_) => push(&valid_id, "proposed_issue.body", "invalid_value"),
                    }
                    if let Some(cmd) = pi.get("verify_cmd")
                        && !cmd.is_null()
                        && !is_trimmed_text(cmd, MAX_VERIFY_CMD_CHARS)
                    {
                        push(&valid_id, "proposed_issue.verify_cmd", "invalid_value");
                    }
                }
            },
        }

        if item_ok
            && let (Some(id), Some(severity), Some(category), Some(file), Some(line)) =
                (valid_id, severity, category, file, line)
        {
            valid_findings.push(ValidFinding {
                id,
                severity,
                category,
                file,
                line,
            });
        }
    }

    (problems, valid_findings)
}
