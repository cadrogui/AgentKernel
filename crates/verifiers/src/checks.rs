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
const GIT_ENV: &str = "export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
GIT_LITERAL_PATHSPECS=1\n\
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES \
GIT_CONFIG GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT GIT_ATTR_SOURCE GIT_NAMESPACE GIT_COMMON_DIR\n";

/// Un binario cuenta como una línea cambiada cada `BINARY_BYTES_PER_LINE` bytes (blob viejo +
/// nuevo): `--numstat` no le cuenta líneas y un binario de cualquier tamaño pasaba el tope
/// (E8-S7).
pub const BINARY_BYTES_PER_LINE: u64 = 64;
/// Modo de un gitlink (submódulo o repo anidado) en un árbol de git.
const GITLINK_MODE: &str = "160000";
/// Tope de repos anidados nuevos que se cuentan; más es `diff_unavailable`.
const MAX_NESTED_REPOS: usize = 20;

/// Entre comillas simples para `sh`, con cualquier contenido (una ruta no lleva NUL).
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Diff entre la base fijada y lo que dejó el agente: el árbol de trabajo (incluye archivos
/// nuevos sin commit) UNIDO al árbol de su `HEAD` (un cambio commiteado y después restaurado
/// en el árbol de trabajo también cuenta, E8-S7).
///
/// `git` corre en el sandbox con un `GIT_DIR` propio y vacío que solo toma prestados los
/// objetos del repo (direccionados por contenido): la configuración, `info/exclude`,
/// `info/attributes`, `refs/replace`, hooks, filtros y `textconv` del agente no participan.
/// Los atributos salen del árbol base (`--attr-source`) y los ignorados, solo del
/// `.gitignore` raíz de la base: un `.gitignore` o `.gitattributes` que escribió el agente es
/// un cambio más. Las reglas se evalúan acá sobre `--numstat -z` y `--raw -z`.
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
    /// Rutas literales donde un gitlink de la base ocultaría un cambio prohibido: cada ruta
    /// prohibida (y lo que tenga adentro) y cada directorio que la contiene.
    fn gitlink_pathspecs(&self) -> (Vec<String>, Vec<String>) {
        let mut paths = std::collections::BTreeSet::new();
        let mut ancestors = std::collections::BTreeSet::new();
        for forbidden in &self.forbidden_paths {
            let path = forbidden.trim_start_matches("./").trim_end_matches('/');
            if path.is_empty() {
                continue;
            }
            for (i, b) in path.bytes().enumerate() {
                if b == b'/' && i > 0 {
                    ancestors.insert(path[..i].to_owned());
                }
            }
            paths.insert(path.to_owned());
        }
        (paths.into_iter().collect(), ancestors.into_iter().collect())
    }

    /// Lista en `$out` los gitlinks de `sha` que cubren una ruta prohibida (líneas de
    /// `ls-tree` con modo 160000). Las rutas son del árbol base, no del agente: una línea
    /// forjada con un salto de línea solo podría dar un falso positivo (falla cerrado).
    fn gitlink_probe(&self, git: &str, sha: &str, out: &str) -> String {
        let (paths, ancestors) = self.gitlink_pathspecs();
        if paths.is_empty() {
            return format!(": > {out}\n");
        }
        let quote = |list: &[String]| list.iter().map(|p| sh_quote(p)).collect::<Vec<_>>();
        let mut script = format!(
            "{git} ls-tree -r -z {sha} -- {} > {out}.lt\n",
            quote(&paths).join(" ")
        );
        if !ancestors.is_empty() {
            script.push_str(&format!(
                "{git} ls-tree -z {sha} -- {} >> {out}.lt\n",
                quote(&ancestors).join(" ")
            ));
        }
        script.push_str(&format!(
            "tr '\\0' '\\n' < {out}.lt | grep '^{GITLINK_MODE} ' > {out} || true\n"
        ));
        script
    }

    /// Resuelve `base` en el repo tal como está antes de la corrida y lista los gitlinks de la
    /// base que cubren `forbidden_paths`. `dir` y `base` vienen validados del spec (caracteres
    /// que no necesitan escape).
    fn pin_script(&self) -> String {
        format!(
            "set -e\n\
             cd -- '{dir}'\n\
             {GIT_ENV}\
             d=$(mktemp -d)\n\
             trap 'rm -rf \"$d\"' EXIT\n\
             gp() {{ git --no-replace-objects -c safe.directory='*' -c core.fsmonitor=false \
             -c core.hooksPath=/dev/null \"$@\"; }}\n\
             b=$(gp rev-parse --verify --quiet --end-of-options '{base}^{{commit}}') || b=''\n\
             printf '%s\\n' \"$b\"\n\
             [ -n \"$b\" ] || exit 0\n\
             {probe}\
             cat \"$d/links\"\n",
            dir = self.dir,
            base = self.base,
            probe = self.gitlink_probe("gp", "\"$b\"", "\"$d/links\""),
        )
    }

    /// `sha` es un id de objeto validado ([`is_object_id`]). La salida son partes
    /// `ak-part <nombre> <bytes>\n<bytes>`: el contenido nunca se confunde con un separador.
    fn script(&self, sha: &str) -> String {
        let format = if sha.len() == 64 { "sha256" } else { "sha1" };
        let diff = "--no-renames --no-ext-diff --no-textconv";
        format!(
            "set -e\n\
             cd -- '{dir}'\n\
             {GIT_ENV}\
             top=$(pwd -P)\n\
             [ -d \"$top/.git/objects\" ] || {{ echo 'sin .git/objects' >&2; exit 3; }}\n\
             d=$(mktemp -d)\n\
             trap 'rm -rf \"$d\"' EXIT\n\
             head=$(GIT_DIR=\"$top/.git\" git --no-replace-objects -c safe.directory='*' \
             -c core.fsmonitor=false -c core.hooksPath=/dev/null \
             rev-parse --verify --quiet --end-of-options 'HEAD^{{commit}}') \
             || {{ echo 'HEAD del agente sin commit' >&2; exit 4; }}\n\
             git init -q --bare --template= --object-format={format} \"$d/git\"\n\
             export GIT_DIR=\"$d/git\" GIT_WORK_TREE=\"$top\" GIT_INDEX_FILE=\"$d/index\" \
             GIT_ALTERNATE_OBJECT_DIRECTORIES=\"$top/.git/objects\"\n\
             g() {{ git --no-replace-objects --attr-source={sha} -c safe.directory='*' \
             -c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.excludesFile=/dev/null \
             -c core.attributesFile=/dev/null -c core.commitGraph=false \"$@\"; }}\n\
             g cat-file -e '{sha}^{{commit}}'\n\
             g cat-file -e \"$head^{{commit}}\"\n\
             : > \"$d/exclude\"\n\
             if g cat-file -e '{sha}:.gitignore' 2>/dev/null; then \
             g cat-file blob '{sha}:.gitignore' > \"$d/exclude\"; fi\n\
             g read-tree '{sha}'\n\
             g add -u\n\
             g ls-files -z --others --exclude-from=\"$d/exclude\" > \"$d/new\"\n\
             if [ -s \"$d/new\" ]; then \
             g add --force --pathspec-from-file=\"$d/new\" --pathspec-file-nul; fi\n\
             g diff --cached --numstat -z {diff} '{sha}' -- > \"$d/numstat\"\n\
             g diff --numstat -z {diff} '{sha}' \"$head\" -- >> \"$d/numstat\"\n\
             g diff --cached --raw -z --no-abbrev {diff} '{sha}' -- > \"$d/raw\"\n\
             g diff --raw -z --no-abbrev {diff} '{sha}' \"$head\" -- >> \"$d/raw\"\n\
             tr '\\0' '\\n' < \"$d/raw\" | grep '^:' | cut -d' ' -f3,4 | tr ' ' '\\n' | sort -u \
             | g cat-file --batch-check='%(objectname) %(objectsize)' > \"$d/sizes\"\n\
             {probe}\
             for part in head numstat raw sizes links; do \
             if [ \"$part\" = head ]; then printf '%s' \"$head\" > \"$d/head\"; fi; \
             printf 'ak-part %s %s\\n' \"$part\" \"$(wc -c < \"$d/$part\" | tr -d ' ')\"; \
             cat \"$d/$part\"; done\n",
            dir = self.dir,
            probe = self.gitlink_probe("g", &format!("'{sha}'"), "\"$d/links\""),
        )
    }

    /// Cuenta archivos, líneas y bytes de cada repo anidado nuevo (git solo ve su gitlink).
    /// `find` sin `-L`: no sigue enlaces simbólicos; los `.git` anidados no cuentan. Un gitlink
    /// cuya ruta en el árbol de trabajo es un enlace o no existe (commiteado y después
    /// reemplazado) no se puede contar: `parse_nested` lo rechaza y el diff falla cerrado (QA
    /// de E8-S7; antes contaba 0).
    fn nested_script(&self, paths: &[&str]) -> String {
        let mut script = format!("set -e\ncd -- '{dir}'\n", dir = self.dir);
        for path in paths {
            let p = sh_quote(path);
            script.push_str(&format!(
                "if [ -d {p} ] && [ ! -L {p} ]; then \
                 f=$(find {p} -name .git -prune -o -type f -print0 | tr -dc '\\0' | wc -c); \
                 l=$(find {p} -name .git -prune -o -type f -exec cat {{}} + | wc -l); \
                 c=$(find {p} -name .git -prune -o -type f -exec cat {{}} + | wc -c); \
                 echo $f $l $c; else echo sin-contar; fi\n"
            ));
        }
        script
    }

    fn unavailable(&self, evidence: serde_json::Value) -> CheckResult {
        CheckResult::fail(
            &self.name,
            self.kind(),
            FailReason::DiffUnavailable,
            evidence,
        )
    }

    fn has_size_caps(&self) -> bool {
        self.max_files.is_some() || self.max_changed_lines.is_some()
    }

    fn evaluate(&self, diff: &DiffOutput, nested: &[NestedCount], sha: &str) -> CheckResult {
        if !diff.base_gitlinks.is_empty() {
            return self.unavailable(serde_json::json!({
                "base_sha": sha,
                "error": "forbidden_gitlink",
                "paths": diff.base_gitlinks.iter().take(MAX_LISTED_PATHS).collect::<Vec<_>>(),
            }));
        }
        let forbidden: Vec<&str> = diff
            .changes
            .iter()
            .filter(|c| {
                self.forbidden_paths
                    .iter()
                    .any(|f| path_matches(&c.path, f) || (c.gitlink && gitlink_covers(&c.path, f)))
            })
            .map(|c| c.path.as_str())
            .collect();
        if !forbidden.is_empty() {
            return CheckResult::fail(
                &self.name,
                self.kind(),
                FailReason::ForbiddenPath,
                serde_json::json!({
                    "base_sha": sha,
                    "head_sha": diff.head,
                    "paths": forbidden.iter().take(MAX_LISTED_PATHS).collect::<Vec<_>>(),
                    "count": forbidden.len(),
                }),
            );
        }
        let binary_bytes: u64 = diff.changes.iter().map(|c| c.binary_bytes).sum();
        let nested_files: u64 = nested.iter().map(|n| n.files).sum();
        let nested_lines: u64 = nested.iter().map(|n| n.lines).sum();
        let files = (diff.changes.len() as u64).saturating_add(nested_files);
        let lines = diff
            .changes
            .iter()
            .map(|c| {
                c.lines
                    .saturating_add(c.binary_bytes.div_ceil(BINARY_BYTES_PER_LINE))
            })
            .fold(nested_lines, u64::saturating_add);
        let evidence = serde_json::json!({
            "base_sha": sha,
            "head_sha": diff.head,
            "files": files,
            "changed_lines": lines,
            "binary_bytes": binary_bytes,
            "nested_repos": nested.len(),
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

    async fn count_nested(
        &self,
        sandbox: &SandboxExec,
        diff: &DiffOutput,
        deadline: tokio::time::Instant,
        sha: &str,
    ) -> Result<Vec<NestedCount>, CheckResult> {
        let paths: Vec<&str> = diff
            .changes
            .iter()
            .filter(|c| c.new_gitlink)
            .map(|c| c.path.as_str())
            .collect();
        if paths.is_empty() || !self.has_size_caps() {
            return Ok(Vec::new());
        }
        if paths.len() > MAX_NESTED_REPOS {
            return Err(self.unavailable(serde_json::json!({
                "base_sha": sha,
                "error": format!("más de {MAX_NESTED_REPOS} repos anidados nuevos"),
            })));
        }
        let remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_secs(1));
        let exec = sandbox
            .run(&self.nested_script(&paths), remaining, 64 * 1024)
            .await;
        let counts = match &exec.status {
            ExecStatus::Exited(Some(0)) if !exec.stdout_truncated => {
                parse_nested(&exec.stdout, paths.len())
            }
            ExecStatus::TimedOut => {
                return Err(CheckResult::fail(
                    &self.name,
                    self.kind(),
                    FailReason::Timeout,
                    serde_json::json!({ "timeout_secs": self.timeout.as_secs() }),
                ));
            }
            _ => None,
        };
        counts.ok_or_else(|| {
            self.unavailable(serde_json::json!({
                "base_sha": sha,
                "error": "no se pudieron contar los repos anidados",
                "stderr": exec.stderr_tail,
            }))
        })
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
            let fixed = is_object_id(&self.base).then(|| self.base.to_ascii_lowercase());
            if !host_root.join(&self.dir).join(".git").is_dir() {
                // Un id del rol no depende del repo: los gitlinks se revisan al verificar.
                return match fixed {
                    Some(sha) => BasePin::Pinned(sha),
                    None => BasePin::Unpinned("sin repositorio al empezar la corrida".into()),
                };
            }
            let exec = sandbox
                .run(&self.pin_script(), self.timeout, MAX_DIFF_BYTES)
                .await;
            let unresolved = |detail: String| match &fixed {
                Some(sha) => BasePin::Pinned(sha.clone()),
                None => BasePin::Unpinned(detail),
            };
            match exec.status {
                ExecStatus::Exited(Some(0)) if !exec.stdout_truncated => {
                    let (first, links) = match exec.stdout.iter().position(|b| *b == b'\n') {
                        Some(i) => (&exec.stdout[..i], &exec.stdout[i + 1..]),
                        None => (&exec.stdout[..], &[][..]),
                    };
                    let out = String::from_utf8_lossy(first).trim().to_ascii_lowercase();
                    if !is_object_id(&out) {
                        return unresolved(format!(
                            "no se pudo resolver la base: {}",
                            exec.stderr_tail
                        ));
                    }
                    // E8-S7: el diff solo ve el puntero de un submódulo, nunca lo de adentro.
                    if let Some(link) = parse_gitlinks(links).first() {
                        return BasePin::Unpinned(format!(
                            "la base tiene un gitlink (submódulo) en {link:?} que cubre \
                             forbidden_paths: el diff no vería los cambios adentro"
                        ));
                    }
                    BasePin::Pinned(out)
                }
                ExecStatus::Exited(Some(0)) => {
                    unresolved("salida de la base demasiado grande".into())
                }
                ExecStatus::Exited(code) => unresolved(format!(
                    "no se pudo resolver la base (exit {code:?}): {}",
                    exec.stderr_tail
                )),
                ExecStatus::TimedOut => unresolved("tope vencido al fijar la base".into()),
                ExecStatus::Error(message) => unresolved(message),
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
            let deadline = tokio::time::Instant::now() + self.timeout;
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
                ExecStatus::Exited(Some(0)) => {
                    let Some(diff) = DiffOutput::parse(&exec.stdout) else {
                        return self.unavailable(serde_json::json!({
                            "base_sha": sha,
                            "error": "salida del diff ilegible",
                        }));
                    };
                    match self.count_nested(ctx.sandbox, &diff, deadline, sha).await {
                        Ok(nested) => self.evaluate(&diff, &nested, sha),
                        Err(result) => result,
                    }
                }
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

/// Un archivo cambiado en el árbol de trabajo o en `HEAD` (la unión de los dos diffs).
#[derive(Debug, Default, PartialEq, Eq)]
struct Change {
    path: String,
    /// Agregadas + borradas (el máximo entre los dos diffs, no la suma); 0 en un binario.
    lines: u64,
    /// `--numstat` lo marcó binario (`-\t-`).
    binary: bool,
    /// Bytes de un binario (blob viejo + nuevo), el máximo entre los dos diffs.
    binary_bytes: u64,
    /// La entrada es un gitlink (submódulo o repo anidado) en algún lado del diff.
    gitlink: bool,
    /// Gitlink que la base no tenía: un repo anidado nuevo.
    new_gitlink: bool,
}

#[derive(Debug, Default)]
struct DiffOutput {
    head: String,
    changes: Vec<Change>,
    /// Gitlinks de la base que cubren una ruta prohibida.
    base_gitlinks: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
struct NestedCount {
    files: u64,
    lines: u64,
}

impl DiffOutput {
    fn parse(raw: &[u8]) -> Option<Self> {
        let parts = split_parts(raw)?;
        let part = |name: &str| parts.iter().find(|(n, _)| n == name).map(|(_, b)| *b);
        let head = String::from_utf8_lossy(part("head")?).into_owned();
        let sizes = parse_sizes(part("sizes")?);
        let mut changes: BTreeMap<String, Change> = BTreeMap::new();
        for (path, lines, binary) in parse_numstat(part("numstat")?) {
            let change = changes.entry(path.clone()).or_insert_with(|| Change {
                path,
                ..Change::default()
            });
            change.lines = change.lines.max(lines);
            // El tamaño sale de los blobs del `--raw`.
            change.binary |= binary;
        }
        for entry in parse_raw(part("raw")?) {
            let Some(change) = changes.get_mut(&entry.path) else {
                continue;
            };
            let gitlink = |mode: &str| mode == GITLINK_MODE;
            change.gitlink |= gitlink(&entry.old_mode) || gitlink(&entry.new_mode);
            change.new_gitlink |= gitlink(&entry.new_mode) && !gitlink(&entry.old_mode);
            if change.binary && !change.gitlink {
                let size = |id: &str| sizes.get(id).copied().unwrap_or(0);
                let bytes = size(&entry.old_id).saturating_add(size(&entry.new_id));
                change.binary_bytes = change.binary_bytes.max(bytes);
            }
        }
        Some(Self {
            head,
            changes: changes.into_values().collect(),
            base_gitlinks: parse_gitlinks(part("links")?),
        })
    }
}

/// `ak-part <nombre> <bytes>\n` + exactamente `<bytes>` bytes, una tras otra.
fn split_parts(mut raw: &[u8]) -> Option<Vec<(String, &[u8])>> {
    let mut parts = Vec::new();
    while !raw.is_empty() {
        let newline = raw.iter().position(|b| *b == b'\n')?;
        let header = std::str::from_utf8(&raw[..newline]).ok()?;
        let mut fields = header.split(' ');
        if fields.next()? != "ak-part" {
            return None;
        }
        let name = fields.next()?.to_owned();
        let len: usize = fields.next()?.parse().ok()?;
        let body = raw.get(newline + 1..newline + 1 + len)?;
        parts.push((name, body));
        raw = &raw[newline + 1 + len..];
    }
    Some(parts)
}

/// `added\tdeleted\tpath\0` por archivo (`-\t-\t` en binarios): `(ruta, líneas, binario)`.
fn parse_numstat(raw: &[u8]) -> Vec<(String, u64, bool)> {
    raw.split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .filter_map(|record| {
            let text = String::from_utf8_lossy(record);
            let mut parts = text.splitn(3, '\t');
            let added = parts.next()?.trim();
            let deleted = parts.next()?;
            let path = parts.next()?;
            let count = |s: &str| s.parse::<u64>().unwrap_or(0);
            Some((
                path.to_owned(),
                count(added).saturating_add(count(deleted)),
                added == "-",
            ))
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct RawEntry {
    old_mode: String,
    new_mode: String,
    old_id: String,
    new_id: String,
    path: String,
}

/// `:<modo> <modo> <id> <id> <estado>\0<ruta>\0` por archivo (sin renombres: una ruta).
fn parse_raw(raw: &[u8]) -> Vec<RawEntry> {
    let mut entries = Vec::new();
    let mut records = raw.split(|b| *b == 0);
    while let Some(header) = records.next() {
        let Some(header) = header.strip_prefix(b":") else {
            continue;
        };
        let Some(path) = records.next() else {
            break;
        };
        let header = String::from_utf8_lossy(header);
        let fields: Vec<&str> = header.split(' ').collect();
        if fields.len() < 4 {
            continue;
        }
        entries.push(RawEntry {
            old_mode: fields[0].to_owned(),
            new_mode: fields[1].to_owned(),
            old_id: fields[2].to_ascii_lowercase(),
            new_id: fields[3].to_ascii_lowercase(),
            path: String::from_utf8_lossy(path).into_owned(),
        });
    }
    entries
}

/// `<id> <tamaño>` por línea (`<x> missing` se ignora).
fn parse_sizes(raw: &[u8]) -> BTreeMap<String, u64> {
    String::from_utf8_lossy(raw)
        .lines()
        .filter_map(|line| {
            let (id, size) = line.split_once(' ')?;
            Some((id.to_ascii_lowercase(), size.parse().ok()?))
        })
        .filter(|(id, _)| is_object_id(id))
        .collect()
}

/// Líneas `160000 commit <id>\t<ruta>` de `ls-tree`: las rutas.
fn parse_gitlinks(raw: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(raw)
        .lines()
        .filter(|line| line.starts_with(&format!("{GITLINK_MODE} ")))
        .filter_map(|line| line.split_once('\t').map(|(_, path)| path.to_owned()))
        .collect()
}

/// `archivos líneas bytes` por repo anidado, en orden.
fn parse_nested(raw: &[u8], expected: usize) -> Option<Vec<NestedCount>> {
    let counts: Vec<NestedCount> = String::from_utf8_lossy(raw)
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace().map(|f| f.parse::<u64>().ok());
            Some(NestedCount {
                files: fields.next()??,
                lines: fields.next()??,
            })
        })
        .collect::<Option<_>>()?;
    (counts.len() == expected).then_some(counts)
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

/// Un gitlink en un directorio que CONTIENE la ruta prohibida (`vendor` frente a
/// `vendor/lib/secreto/`): lo de adentro no se ve, así que cuenta como tocarla.
fn gitlink_covers(gitlink: &str, forbidden: &str) -> bool {
    let gitlink = gitlink.trim_start_matches("./").trim_end_matches('/');
    let forbidden = forbidden.trim_start_matches("./");
    !gitlink.is_empty() && forbidden.starts_with(&format!("{gitlink}/"))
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

    fn part(name: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("ak-part {name} {}\n", body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn output(numstat: &[u8], raw: &[u8], sizes: &[u8], links: &[u8]) -> DiffOutput {
        let mut all = part("head", SHA.as_bytes());
        for (name, body) in [
            ("numstat", numstat),
            ("raw", raw),
            ("sizes", sizes),
            ("links", links),
        ] {
            all.extend(part(name, body));
        }
        DiffOutput::parse(&all).unwrap()
    }

    fn eval(check: &DiffCheck, numstat: &[u8]) -> CheckResult {
        check.evaluate(&output(numstat, b"", b"", b""), &[], SHA)
    }

    #[test]
    fn forbidden_paths_and_size() {
        let r = eval(&diff(&["infra/prod/"], None, None), NUMSTAT);
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath));
        assert_eq!(
            r.evidence["paths"],
            serde_json::json!(["infra/prod/main.tf"])
        );
        assert_eq!(r.evidence["base_sha"], SHA);
        assert!(eval(&diff(&["infra/production/"], None, None), NUMSTAT).passed);
        assert!(!eval(&diff(&["infra/prod"], None, None), NUMSTAT).passed);
        assert!(!eval(&diff(&["infra"], None, None), NUMSTAT).passed);
        assert!(eval(&diff(&["infr"], None, None), NUMSTAT).passed);
        let big = eval(&diff(&[], Some(2), None), NUMSTAT);
        assert_eq!(big.reason, Some(FailReason::DiffTooLarge));
        assert_eq!(big.evidence["files"], 3);
        assert_eq!(big.evidence["changed_lines"], 14);
        assert!(eval(&diff(&[], Some(3), Some(14)), NUMSTAT).passed);
        assert!(!eval(&diff(&[], None, Some(13)), NUMSTAT).passed);
    }

    #[test]
    fn a_nested_repo_at_a_forbidden_dir_matches_the_dir_itself() {
        let r = eval(&diff(&["infra/prod/"], None, None), b"1\t0\tinfra/prod\x00");
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath));
    }

    /// La unión de los dos diffs (árbol de trabajo y `HEAD`) toma el máximo por ruta, no la
    /// suma: un cambio commiteado y presente en el árbol no cuenta doble.
    #[test]
    fn the_union_takes_the_max_per_path() {
        let numstat = b"3\t1\tsrc/lib.rs\x002\t0\tsrc/lib.rs\x001\t0\tsolo_head.rs\x00";
        let r = eval(&diff(&[], Some(10), Some(100)), numstat);
        assert_eq!(r.evidence["files"], 2, "{r:?}");
        assert_eq!(r.evidence["changed_lines"], 5, "{r:?}");
    }

    #[test]
    fn binaries_count_by_bytes_and_gitlinks_cover_their_contents() {
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        let raw = format!(":100644 100644 {old} {new} M\0logo.png\0");
        let sizes = format!("{old} 6400\n{new} 64000\nzzz missing\n");
        let out = output(b"-\t-\tlogo.png\x00", raw.as_bytes(), sizes.as_bytes(), b"");
        let r = diff(&[], None, Some(1000)).evaluate(&out, &[], SHA);
        assert_eq!(r.reason, Some(FailReason::DiffTooLarge), "{r:?}");
        assert_eq!(r.evidence["binary_bytes"], 70400);
        assert_eq!(r.evidence["changed_lines"], 1100);

        let zero = "0".repeat(40);
        let link = "c".repeat(40);
        let raw = format!(":000000 160000 {zero} {link} A\0vendor\0");
        let out = output(b"1\t0\tvendor\x00", raw.as_bytes(), b"", b"");
        assert!(out.changes[0].new_gitlink);
        let r = diff(&["vendor/lib/secreto/"], None, None).evaluate(&out, &[], SHA);
        assert_eq!(r.reason, Some(FailReason::ForbiddenPath), "{r:?}");
        let nested = [NestedCount {
            files: 500,
            lines: 9000,
        }];
        let r = diff(&[], Some(100), None).evaluate(&out, &nested, SHA);
        assert_eq!(r.reason, Some(FailReason::DiffTooLarge), "{r:?}");
        assert_eq!(r.evidence["files"], 501);
        assert_eq!(r.evidence["changed_lines"], 9001);
    }

    #[test]
    fn parts_are_length_prefixed_and_a_path_cannot_fake_a_separator() {
        let numstat = b"1\t0\tak-part links 3\nabc\x00";
        let out = output(numstat, b"", b"", b"");
        assert_eq!(out.changes.len(), 1);
        assert!(out.base_gitlinks.is_empty());
        assert!(DiffOutput::parse(b"ak-part head 99\nabc").is_none());
        assert!(DiffOutput::parse(b"otra cosa\n").is_none());
        let links = output(
            b"",
            b"",
            b"",
            format!("160000 commit {SHA}\tvendor/lib\n").as_bytes(),
        );
        assert_eq!(links.base_gitlinks, vec!["vendor/lib"]);
    }

    #[test]
    fn gitlink_pathspecs_include_every_ancestor() {
        let check = diff(&["./a/b/c/", "a/b", "x"], None, None);
        let (paths, ancestors) = check.gitlink_pathspecs();
        assert_eq!(paths, vec!["a/b", "a/b/c", "x"]);
        assert_eq!(ancestors, vec!["a", "a/b"]);
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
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
        assert_eq!(
            parse_numstat(b"1\t2\ta\tb.txt\x00"),
            vec![("a\tb.txt".to_owned(), 3, false)]
        );
    }
}
