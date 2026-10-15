//! Verificadores que corren en el sandbox: comandos (tests, lint, plan) y política de diff.

use std::time::Duration;

use crate::sandbox::ExecStatus;
use crate::{BoxFuture, CheckResult, FailReason, Verifier, VerifyContext};

/// Tope de la salida de `git diff --numstat` que se parsea; más es `diff_unavailable`.
const MAX_DIFF_BYTES: usize = 4 * 1024 * 1024;
/// Tope de rutas listadas en la evidencia.
const MAX_LISTED_PATHS: usize = 50;

/// `run` con `/bin/sh -c` en el directorio de la corrida; exit 0 es `pass`.
pub struct CommandCheck {
    name: String,
    run: String,
    timeout: Duration,
}

impl CommandCheck {
    pub fn new(name: &str, run: &str, timeout: Duration) -> Self {
        Self {
            name: name.to_owned(),
            run: run.to_owned(),
            timeout,
        }
    }
}

impl Verifier for CommandCheck {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "command"
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            let exec = ctx.sandbox.run(&self.run, self.timeout, 0).await;
            let mut evidence = exec.evidence();
            match exec.status {
                ExecStatus::Exited(Some(0)) => CheckResult::pass(&self.name, self.kind(), evidence),
                ExecStatus::Exited(code) => {
                    evidence["exit_code"] = serde_json::json!(code);
                    CheckResult::fail(&self.name, self.kind(), FailReason::ExitCode, evidence)
                }
                ExecStatus::TimedOut => {
                    evidence["timeout_secs"] = serde_json::json!(self.timeout.as_secs());
                    CheckResult::fail(&self.name, self.kind(), FailReason::Timeout, evidence)
                }
                ExecStatus::Error(message) => CheckResult::fail(
                    &self.name,
                    self.kind(),
                    FailReason::SandboxError,
                    serde_json::json!({ "error": message }),
                ),
            }
        })
    }
}

/// Diff entre `base` y el árbol de trabajo (incluye archivos nuevos sin commit): `git` corre en
/// el sandbox con un índice temporal; las reglas se evalúan acá sobre `--numstat -z`.
pub struct DiffCheck {
    pub name: String,
    pub dir: String,
    pub base: String,
    pub forbidden_paths: Vec<String>,
    pub max_files: Option<u64>,
    pub max_changed_lines: Option<u64>,
    pub timeout: Duration,
}

impl DiffCheck {
    /// `dir` y `base` vienen validados del spec (caracteres que no necesitan escape).
    fn script(&self) -> String {
        format!(
            "set -e\n\
             cd -- '{dir}'\n\
             d=$(mktemp -d)\n\
             trap 'rm -rf \"$d\"' EXIT\n\
             export GIT_INDEX_FILE=\"$d/index\"\n\
             g() {{ git -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null \"$@\"; }}\n\
             g read-tree '{base}'\n\
             g add -A -- .\n\
             g diff --cached --numstat -z --no-renames --no-ext-diff --no-textconv '{base}' --\n",
            dir = self.dir,
            base = self.base,
        )
    }

    fn evaluate(&self, numstat: &[u8]) -> CheckResult {
        let changes = parse_numstat(numstat);
        let forbidden: Vec<&str> = changes
            .iter()
            .map(|c| c.path.as_str())
            .filter(|path| self.forbidden_paths.iter().any(|f| path_matches(path, f)))
            .collect();
        if !forbidden.is_empty() {
            return CheckResult::fail(
                &self.name,
                self.kind(),
                FailReason::ForbiddenPath,
                serde_json::json!({
                    "paths": forbidden.iter().take(MAX_LISTED_PATHS).collect::<Vec<_>>(),
                    "count": forbidden.len(),
                }),
            );
        }
        let files = changes.len() as u64;
        let lines: u64 = changes.iter().map(|c| c.lines).sum();
        let evidence = serde_json::json!({
            "files": files,
            "changed_lines": lines,
            "max_files": self.max_files,
            "max_changed_lines": self.max_changed_lines,
        });
        let too_many_files = self.max_files.is_some_and(|max| files > max);
        let too_many_lines = self.max_changed_lines.is_some_and(|max| lines > max);
        if too_many_files || too_many_lines {
            CheckResult::fail(&self.name, self.kind(), FailReason::DiffTooLarge, evidence)
        } else {
            CheckResult::pass(&self.name, self.kind(), evidence)
        }
    }
}

impl Verifier for DiffCheck {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "diff"
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            let exec = ctx
                .sandbox
                .run(&self.script(), self.timeout, MAX_DIFF_BYTES)
                .await;
            let unavailable = |evidence| {
                CheckResult::fail(
                    &self.name,
                    self.kind(),
                    FailReason::DiffUnavailable,
                    evidence,
                )
            };
            match &exec.status {
                ExecStatus::Exited(Some(0)) if exec.stdout_truncated => unavailable(
                    serde_json::json!({ "error": format!("salida de más de {MAX_DIFF_BYTES} bytes") }),
                ),
                ExecStatus::Exited(Some(0)) => self.evaluate(&exec.stdout),
                ExecStatus::Exited(code) => unavailable(
                    serde_json::json!({ "exit_code": code, "stderr": exec.stderr_tail }),
                ),
                ExecStatus::TimedOut => CheckResult::fail(
                    &self.name,
                    self.kind(),
                    FailReason::Timeout,
                    serde_json::json!({ "timeout_secs": self.timeout.as_secs() }),
                ),
                ExecStatus::Error(message) => CheckResult::fail(
                    &self.name,
                    self.kind(),
                    FailReason::SandboxError,
                    serde_json::json!({ "error": message }),
                ),
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Change {
    path: String,
    /// Agregadas + borradas; 0 en un binario.
    lines: u64,
}

/// `added\tdeleted\tpath\0` por archivo (`-\t-\t` en binarios).
fn parse_numstat(raw: &[u8]) -> Vec<Change> {
    raw.split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .filter_map(|record| {
            let text = String::from_utf8_lossy(record);
            let mut parts = text.splitn(3, '\t');
            let added = parts.next()?.trim();
            let deleted = parts.next()?;
            let path = parts.next()?;
            let count = |s: &str| s.parse::<u64>().unwrap_or(0);
            Some(Change {
                path: path.to_owned(),
                lines: count(added).saturating_add(count(deleted)),
            })
        })
        .collect()
}

/// `infra/prod/` cubre todo lo de adentro; `infra/prod` además el archivo con ese nombre.
fn path_matches(path: &str, forbidden: &str) -> bool {
    let path = path.trim_start_matches("./");
    let forbidden = forbidden.trim_start_matches("./");
    if let Some(dir) = forbidden.strip_suffix('/') {
        path.starts_with(&format!("{dir}/"))
    } else {
        path == forbidden || path.starts_with(&format!("{forbidden}/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(forbidden: &[&str], max_files: Option<u64>, max_lines: Option<u64>) -> DiffCheck {
        DiffCheck {
            name: "diff".into(),
            dir: ".".into(),
            base: "main".into(),
            forbidden_paths: forbidden.iter().map(|s| s.to_string()).collect(),
            max_files,
            max_changed_lines: max_lines,
            timeout: Duration::from_secs(1),
        }
    }

    const NUMSTAT: &[u8] = b"3\t1\tsrc/lib.rs\x00-\t-\tlogo.png\x0010\t0\tinfra/prod/main.tf\x00";

    #[test]
    fn forbidden_paths_and_size() {
        let r = diff(&["infra/prod/"], None, None).evaluate(NUMSTAT);
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath));
        assert_eq!(
            r.evidence["paths"],
            serde_json::json!(["infra/prod/main.tf"])
        );
        assert!(
            diff(&["infra/production/"], None, None)
                .evaluate(NUMSTAT)
                .passed
        );
        assert!(!diff(&["infra/prod"], None, None).evaluate(NUMSTAT).passed);
        assert!(!diff(&["infra"], None, None).evaluate(NUMSTAT).passed);
        assert!(diff(&["infr"], None, None).evaluate(NUMSTAT).passed);
        let big = diff(&[], Some(2), None).evaluate(NUMSTAT);
        assert_eq!(big.reason, Some(FailReason::DiffTooLarge));
        assert_eq!(big.evidence["files"], 3);
        assert_eq!(big.evidence["changed_lines"], 14);
        assert!(diff(&[], Some(3), Some(14)).evaluate(NUMSTAT).passed);
        assert!(!diff(&[], None, Some(13)).evaluate(NUMSTAT).passed);
    }

    #[test]
    fn paths_with_tabs_survive_numstat() {
        let changes = parse_numstat(b"1\t2\ta\tb.txt\x00");
        assert_eq!(
            changes,
            vec![Change {
                path: "a\tb.txt".into(),
                lines: 3
            }]
        );
    }
}
