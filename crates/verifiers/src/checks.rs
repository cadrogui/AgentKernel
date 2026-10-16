//! Verificadores que corren en el sandbox: comandos (tests, lint, plan) y política de diff.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use crate::sandbox::{ExecStatus, SandboxExec};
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

/// Base de un verificador `diff` fijada al empezar la corrida, antes de que el agente toque el
/// repo (ADR-0042). Nunca se resuelve al verificar: para entonces el agente controla las ramas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasePin {
    /// Id del commit (40 o 64 hex, en minúsculas).
    Pinned(String),
    /// No se pudo fijar (sin repo al empezar, base inexistente): el diff falla cerrado.
    Unpinned(String),
}

/// Bases fijadas, por nombre de verificador.
pub type BasePins = BTreeMap<String, BasePin>;

pub(crate) fn is_object_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// git sin configuración del sistema ni del `HOME` (en modo host el `HOME` de la corrida lo
/// escribe el agente), sin `refs/replace` y sin variables heredadas que cambien el repo.
const GIT_ENV: &str = "export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1\n\
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES \
GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_ATTR_SOURCE GIT_NAMESPACE GIT_COMMON_DIR\n";

/// Diff entre la base fijada y el árbol de trabajo (incluye archivos nuevos sin commit).
///
/// `git` corre en el sandbox con un `GIT_DIR` propio y vacío que solo toma prestados los
/// objetos del repo (direccionados por contenido): la configuración, `info/exclude`,
/// `info/attributes`, `refs/replace`, hooks, filtros y `textconv` del agente no participan.
/// Los atributos salen del árbol base (`--attr-source`) y los ignorados, solo del
/// `.gitignore` raíz de la base: un `.gitignore` o `.gitattributes` que escribió el agente es
/// un cambio más. Las reglas se evalúan acá sobre `--numstat -z`.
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
    /// Resuelve `base` en el repo tal como está antes de la corrida. `dir` y `base` vienen
    /// validados del spec (caracteres que no necesitan escape).
    fn pin_script(&self) -> String {
        format!(
            "set -e\n\
             cd -- '{dir}'\n\
             {GIT_ENV}\
             git -c safe.directory='*' -c core.fsmonitor=false -c core.hooksPath=/dev/null \
             rev-parse --verify --quiet --end-of-options '{base}^{{commit}}'\n",
            dir = self.dir,
            base = self.base,
        )
    }

    /// `sha` es un id de objeto validado ([`is_object_id`]).
    fn script(&self, sha: &str) -> String {
        let format = if sha.len() == 64 { "sha256" } else { "sha1" };
        format!(
            "set -e\n\
             cd -- '{dir}'\n\
             {GIT_ENV}\
             top=$(pwd -P)\n\
             [ -d \"$top/.git/objects\" ] || {{ echo 'sin .git/objects' >&2; exit 3; }}\n\
             d=$(mktemp -d)\n\
             trap 'rm -rf \"$d\"' EXIT\n\
             git init -q --bare --template= --object-format={format} \"$d/git\"\n\
             export GIT_DIR=\"$d/git\" GIT_WORK_TREE=\"$top\" GIT_INDEX_FILE=\"$d/index\" \
             GIT_ALTERNATE_OBJECT_DIRECTORIES=\"$top/.git/objects\" GIT_LITERAL_PATHSPECS=1\n\
             g() {{ git --no-replace-objects --attr-source={sha} -c safe.directory='*' \
             -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.excludesFile=/dev/null \
             -c core.attributesFile=/dev/null -c core.commitGraph=false \"$@\"; }}\n\
             g cat-file -e '{sha}^{{commit}}'\n\
             : > \"$d/exclude\"\n\
             if g cat-file -e '{sha}:.gitignore' 2>/dev/null; then \
             g cat-file blob '{sha}:.gitignore' > \"$d/exclude\"; fi\n\
             g read-tree '{sha}'\n\
             g add -u\n\
             g ls-files -z --others --exclude-from=\"$d/exclude\" > \"$d/new\"\n\
             if [ -s \"$d/new\" ]; then \
             g add --force --pathspec-from-file=\"$d/new\" --pathspec-file-nul; fi\n\
             g diff --cached --numstat -z --no-renames --no-ext-diff --no-textconv '{sha}' --\n",
            dir = self.dir,
        )
    }

    fn unavailable(&self, evidence: serde_json::Value) -> CheckResult {
        CheckResult::fail(
            &self.name,
            self.kind(),
            FailReason::DiffUnavailable,
            evidence,
        )
    }

    fn evaluate(&self, numstat: &[u8], sha: &str) -> CheckResult {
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
                    "base_sha": sha,
                    "paths": forbidden.iter().take(MAX_LISTED_PATHS).collect::<Vec<_>>(),
                    "count": forbidden.len(),
                }),
            );
        }
        let files = changes.len() as u64;
        let lines: u64 = changes.iter().map(|c| c.lines).sum();
        let evidence = serde_json::json!({
            "base_sha": sha,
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

    fn pin_base<'a>(
        &'a self,
        sandbox: &'a SandboxExec,
        host_root: &'a Path,
    ) -> Option<BoxFuture<'a, BasePin>> {
        Some(Box::pin(async move {
            if is_object_id(&self.base) {
                return BasePin::Pinned(self.base.to_ascii_lowercase());
            }
            if !host_root.join(&self.dir).join(".git").is_dir() {
                return BasePin::Unpinned("sin repositorio al empezar la corrida".into());
            }
            let exec = sandbox.run(&self.pin_script(), self.timeout, 256).await;
            let out = String::from_utf8_lossy(&exec.stdout).trim().to_owned();
            match exec.status {
                ExecStatus::Exited(Some(0)) if is_object_id(&out) => {
                    BasePin::Pinned(out.to_ascii_lowercase())
                }
                ExecStatus::Exited(code) => BasePin::Unpinned(format!(
                    "no se pudo resolver la base (exit {code:?}): {}",
                    exec.stderr_tail
                )),
                ExecStatus::TimedOut => BasePin::Unpinned("tope vencido al fijar la base".into()),
                ExecStatus::Error(message) => BasePin::Unpinned(message),
            }
        }))
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            let sha = match ctx.base_pins.get(&self.name) {
                Some(BasePin::Pinned(sha)) if is_object_id(sha) => sha,
                Some(BasePin::Unpinned(detail)) => {
                    return self.unavailable(serde_json::json!({
                        "error": "base_unpinned",
                        "base": self.base,
                        "detail": detail,
                    }));
                }
                _ => {
                    return self.unavailable(serde_json::json!({
                        "error": "base_unpinned",
                        "base": self.base,
                    }));
                }
            };
            let exec = ctx
                .sandbox
                .run(&self.script(sha), self.timeout, MAX_DIFF_BYTES)
                .await;
            match &exec.status {
                ExecStatus::Exited(Some(0)) if exec.stdout_truncated => {
                    self.unavailable(serde_json::json!({
                        "base_sha": sha,
                        "error": format!("salida de más de {MAX_DIFF_BYTES} bytes"),
                    }))
                }
                ExecStatus::Exited(Some(0)) => self.evaluate(&exec.stdout, sha),
                ExecStatus::Exited(code) => self.unavailable(serde_json::json!({
                    "base_sha": sha,
                    "exit_code": code,
                    "stderr": exec.stderr_tail,
                })),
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

/// `infra/prod/` cubre todo lo de adentro y la ruta misma (un repo anidado ahí aparece como una
/// sola entrada `infra/prod`); `infra/prod` además el archivo con ese nombre.
fn path_matches(path: &str, forbidden: &str) -> bool {
    let path = path.trim_start_matches("./");
    let forbidden = forbidden.trim_start_matches("./");
    if let Some(dir) = forbidden.strip_suffix('/') {
        path == dir || path.starts_with(&format!("{dir}/"))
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

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const NUMSTAT: &[u8] = b"3\t1\tsrc/lib.rs\x00-\t-\tlogo.png\x0010\t0\tinfra/prod/main.tf\x00";

    #[test]
    fn forbidden_paths_and_size() {
        let r = diff(&["infra/prod/"], None, None).evaluate(NUMSTAT, SHA);
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath));
        assert_eq!(
            r.evidence["paths"],
            serde_json::json!(["infra/prod/main.tf"])
        );
        assert_eq!(r.evidence["base_sha"], SHA);
        assert!(
            diff(&["infra/production/"], None, None)
                .evaluate(NUMSTAT, SHA)
                .passed
        );
        assert!(
            !diff(&["infra/prod"], None, None)
                .evaluate(NUMSTAT, SHA)
                .passed
        );
        assert!(!diff(&["infra"], None, None).evaluate(NUMSTAT, SHA).passed);
        assert!(diff(&["infr"], None, None).evaluate(NUMSTAT, SHA).passed);
        let big = diff(&[], Some(2), None).evaluate(NUMSTAT, SHA);
        assert_eq!(big.reason, Some(FailReason::DiffTooLarge));
        assert_eq!(big.evidence["files"], 3);
        assert_eq!(big.evidence["changed_lines"], 14);
        assert!(diff(&[], Some(3), Some(14)).evaluate(NUMSTAT, SHA).passed);
        assert!(!diff(&[], None, Some(13)).evaluate(NUMSTAT, SHA).passed);
    }

    #[test]
    fn a_nested_repo_at_a_forbidden_dir_matches_the_dir_itself() {
        let r = diff(&["infra/prod/"], None, None).evaluate(b"1\t0\tinfra/prod\x00", SHA);
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath));
    }

    #[test]
    fn object_ids() {
        assert!(is_object_id(SHA));
        assert!(is_object_id(&"a".repeat(64)));
        assert!(!is_object_id("main"));
        assert!(!is_object_id(&"g".repeat(40)));
        assert!(!is_object_id(&"a".repeat(41)));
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
