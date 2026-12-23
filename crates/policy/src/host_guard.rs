//! Guarda del host (H0, incidente del 2026-10-06, L-078): decide si un comando `Bash` que un
//! agente que programa quiere correr en la máquina del desarrollador se bloquea. No es el PEP
//! del sandbox (allí decide Cedar con el rol y el entorno): acá no hay rol ni aprobación, solo
//! una lista negra que empuja lo peligroso a un contenedor desechable.
//!
//! Se bloquea:
//! - lo que el clasificador marca R3 (también en las líneas de un here-doc: `simple_commands`
//!   parte por salto de línea);
//! - `aws`, `gcloud`, `az` y `kubectl` (salvo consultar su versión o su ayuda): en el host
//!   llegan a recursos reales con las credenciales del usuario;
//! - descargar y ejecutar (`curl … | sh`, `bash <(curl …)`, `sh -c "$(wget …)"`).
//!
//! Excepción a R3: la limpieza de rutina (`docker compose … down -v` con subcomando `down` y
//! todos los proyectos nombrados explícitos y distintos del compartido, y `rm -rf …/target`
//! sin `/` final, `.` ni `..`), que CLAUDE.md exige a cada agente.
//!
//! Se permite sin más análisis un `docker run --rm --network none …` que sea el único comando
//! y no monte `~`, `/Users`, `/home`, `/root`, `/Volumes`, `/`, una ruta con `..` o con una
//! variable distinta de `$PWD`, ni el socket de Docker, ni pida privilegios.
//! Decide sobre `Bash` y `Monitor` (los dos corren un comando de shell).
//! Es una lista negra: reduce el riesgo, no lo elimina (p. ej. `x=aws; $x iam …`).

use crate::rules::{
    ClassifyCtx, EnvSplitReadings, Unwrapped, classify_command_ctx, normalize_env_split_readings,
    r3_pattern, strip_wrappers_detail, strip_wrappers_detail_readings, tar_exec_commands,
    words_byte_len,
};
use crate::shell::{
    self, LexMode, Parsed, Redirect, RedirectOp, SimpleCommand, TRUNCATED_SENTINEL, Terminator,
};
use ak_domain::RiskClass;

const ENV_SPLIT_EXHAUSTED_REASON: &str =
    "demasiados `env -S` anidados; la guarda falla cerrado en el host";
const LEXER_TRUNCATED_REASON: &str =
    "demasiadas sustituciones o anidaciones del shell; la guarda falla cerrado en el host";
const MAX_NESTED_DEPTH: usize = 6;
const NESTED_DEPTH_EXHAUSTED_REASON: &str =
    "demasiados comandos anidados; la guarda falla cerrado en el host";
const BUDGET_EXHAUSTED_REASON: &str =
    "presupuesto de análisis agotado; la guarda falla cerrado en el host";
const MIN_HOST_BUDGET: usize = 64 * 1024;
const MAX_HOST_BUDGET: usize = 48 * 1024 * 1024;
const HOST_BUDGET_MULTIPLIER: usize = 32;
const HOST_CALL_COST: usize = 2;

struct HostBudget {
    remaining: usize,
    lex_mode: LexMode,
    piped_stdin: bool,
    saw_piped_producer: bool,
}

impl HostBudget {
    fn new(input_bytes: usize, lex_mode: LexMode, piped_stdin: bool) -> Self {
        Self {
            remaining: input_bytes
                .saturating_mul(HOST_BUDGET_MULTIPLIER)
                .clamp(MIN_HOST_BUDGET, MAX_HOST_BUDGET),
            lex_mode,
            piped_stdin,
            saw_piped_producer: false,
        }
    }

    fn note_parsed(&mut self, parsed: &Parsed) {
        if !self.piped_stdin
            && self.lex_mode == LexMode::New
            && !self.saw_piped_producer
            && shell::has_piped_producer(&parsed.commands)
        {
            self.saw_piped_producer = true;
        }
    }

    fn consume(&mut self, units: usize) -> bool {
        let cost = units.max(1);
        if cost > self.remaining {
            self.remaining = 0;
            false
        } else {
            self.remaining -= cost;
            true
        }
    }
}

/// Herramientas de nube que en el host usan las credenciales reales del usuario.
const CLOUD_TOOLS: &[&str] = &["aws", "gcloud", "az", "kubectl"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];
/// Lo que ejecuta un texto que recibe por stdin o como argumento.
const PIPE_EXECUTORS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "python", "python3", "perl", "ruby", "node",
    "source", ".", "eval",
];
const DOWNLOADERS: &[&str] = &["curl", "wget"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVerdict {
    Allow,
    /// Motivo para el agente (va a stderr del hook, que la CLI le muestra).
    Deny(String),
}

/// Decide sobre un comando completo, tal como lo pidió el agente.
///
/// A.4 (red de seguridad con veto) y T-22c-2b-1 D1 (tercera lectura con entrada por tubería):
/// 1. evalúa con el lexer nuevo (`LexMode::New`, sin entrada por tubería); si bloquea o el texto
///    es equivalente en el heredado (`is_legacy_equivalent`), termina;
/// 2. evalúa con `LexMode::New` y entrada por tubería (`piped_stdin = true`) en contexto propio
///    (`HostBudget` y `ClassifyCtx` separados); si bloquea, termina;
/// 3. evalúa con el lexer heredado (`LexMode::Legacy`) en contexto propio y **solo si el heredado
///    bloquea vale el heredado**. Los atajos que conceden (`Container::Disposable`,
///    `routine_cleanup`) no conceden si alguna de las lecturas posteriores bloquea.
pub fn check_command(command: &str) -> HostVerdict {
    let (verdict_new, saw_piped_producer) =
        check_command_with_options_tracked(command, LexMode::New, false);
    if matches!(verdict_new, HostVerdict::Deny(_)) || shell::is_legacy_equivalent(command) {
        return verdict_new;
    }
    if saw_piped_producer {
        let verdict_piped = check_command_with_options(command, LexMode::New, true);
        if matches!(verdict_piped, HostVerdict::Deny(_)) {
            return verdict_piped;
        }
    }
    let verdict_legacy = check_command_with_options(command, LexMode::Legacy, false);
    if matches!(verdict_legacy, HostVerdict::Deny(_)) {
        verdict_legacy
    } else {
        verdict_new
    }
}

#[cfg(test)]
pub(crate) fn check_command_with_mode(command: &str, mode: LexMode) -> HostVerdict {
    check_command_with_options(command, mode, false)
}

pub(crate) fn check_command_with_options(
    command: &str,
    mode: LexMode,
    piped_stdin: bool,
) -> HostVerdict {
    check_command_with_options_tracked(command, mode, piped_stdin).0
}

fn check_command_with_options_tracked(
    command: &str,
    mode: LexMode,
    piped_stdin: bool,
) -> (HostVerdict, bool) {
    let mut budget = HostBudget::new(command.len(), mode, piped_stdin);
    let mut classify_ctx = ClassifyCtx::new_with_options(command.len(), mode, piped_stdin);
    let verdict = check_command_depth(command, 0, &mut budget, &mut classify_ctx);
    let saw = budget.saw_piped_producer || classify_ctx.saw_piped_producer();
    (verdict, saw)
}

fn check_command_depth(
    command: &str,
    depth: usize,
    budget: &mut HostBudget,
    classify_ctx: &mut ClassifyCtx,
) -> HostVerdict {
    if depth > MAX_NESTED_DEPTH {
        return HostVerdict::Deny(NESTED_DEPTH_EXHAUSTED_REASON.to_owned());
    }
    if classify_ctx.is_exhausted() || !budget.consume(HOST_CALL_COST.saturating_add(command.len()))
    {
        return HostVerdict::Deny(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mode = budget.lex_mode;
    let parsed = shell::parse_for_eval(command, mode, budget.piped_stdin);
    budget.note_parsed(&parsed);
    if parsed.truncated {
        return HostVerdict::Deny(LEXER_TRUNCATED_REASON.to_owned());
    }
    let norms: Vec<EnvSplitReadings> = parsed
        .commands
        .iter()
        .map(|cmd| normalize_env_split_readings(&cmd.words, false, mode))
        .collect();
    if norms.iter().any(|n| n.exhausted) {
        return HostVerdict::Deny(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
    }
    if !parsed.ambiguous
        && let [only] = parsed.commands.as_slice()
        && norms[0].expanded.is_empty()
        && container(&only.words, mode) == Some(Container::Disposable)
    {
        return HostVerdict::Allow;
    }
    let download_hit = match mode {
        LexMode::Legacy => download_and_execute_legacy(command),
        LexMode::New => download_and_execute(command, &parsed),
    };
    if let Some(reason) = download_hit {
        return HostVerdict::Deny(reason);
    }
    let mut unknown_text = Vec::new();
    for (cmd, norm) in parsed.commands.iter().zip(&norms) {
        let any_expanded = !norm.expanded.is_empty();
        if let Some(reason) = check_single_reading(
            &cmd.words,
            &cmd.redirects,
            any_expanded,
            parsed.ambiguous,
            depth,
            budget,
            classify_ctx,
            &mut unknown_text,
        ) {
            return HostVerdict::Deny(reason);
        }
        for exp in &norm.expanded {
            if let Some(reason) = check_single_reading(
                exp,
                &cmd.redirects,
                true,
                parsed.ambiguous,
                depth,
                budget,
                classify_ctx,
                &mut unknown_text,
            ) {
                return HostVerdict::Deny(reason);
            }
        }
    }
    // Como el clasificador: lo desconocido (y todo comando que tuvo `env -S`) se revisa además
    // con los patrones de texto R3.
    let unknown_text = unknown_text.join("\n");
    if let Some(hit) = r3_pattern(&unknown_text, unknown_text.trim()) {
        return HostVerdict::Deny(format!(
            "R3 ({}): {}",
            hit.reason.as_str(),
            short(&hit.subject)
        ));
    }
    HostVerdict::Allow
}

#[allow(clippy::too_many_arguments)]
fn check_single_reading(
    words: &[String],
    redirects: &[Redirect],
    force_unknown_text: bool,
    ambiguous: bool,
    depth: usize,
    budget: &mut HostBudget,
    classify_ctx: &mut ClassifyCtx,
    unknown_text: &mut Vec<String>,
) -> Option<String> {
    if words.first().map(String::as_str) == Some(TRUNCATED_SENTINEL) {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    if classify_ctx.is_exhausted()
        || !budget.consume(HOST_CALL_COST.saturating_add(words_byte_len(words)))
    {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mode = budget.lex_mode;
    let (u0, u1) = strip_wrappers_detail_readings(words, mode);
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        if u.words
            .first()
            .is_some_and(|w| w.contains(char::is_whitespace))
            && let HostVerdict::Deny(reason) =
                check_command_depth(&u.words.join(" "), depth + 1, budget, classify_ctx)
        {
            return Some(reason);
        }
        // T-22c-2b-1 D3 + B2: un here-string (real o sintético) hacia un shell o un envoltorio que
        // sin comando arranca un shell (`sudo -s|-i|--shell|--login`, `unshare`, `nsenter`) se
        // revisa como un comando a un nivel más de profundidad, compartiendo el presupuesto.
        let is_shell_or_empty_wrapper = match u.words.first() {
            Some(first) => {
                let prog = first.rsplit('/').next().unwrap_or(first);
                SHELLS.contains(&prog)
            }
            None => u.spawns_shell_when_empty,
        };
        if is_shell_or_empty_wrapper {
            for r in redirects {
                if r.op == RedirectOp::HereString
                    && let HostVerdict::Deny(reason) =
                        check_command_depth(&r.target, depth + 1, budget, classify_ctx)
                {
                    return Some(reason);
                }
            }
        }
        if let Some(reason) = xargs_recursive_rm(words, u.words) {
            return Some(reason);
        }
    }
    if let Some(Container::Escapes(reason)) = container(words, mode) {
        return Some(reason);
    }
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        if let Some(reason) = cloud_tool_unwrapped(u, redirects, depth, budget) {
            return Some(reason);
        }
    }
    // Un script entre comillas (`sh -c "curl … | sh"`, también dentro de un contenedor
    // con red, o en `--flag="curl … | sh"`) o en un destino/here-string real se revisa como texto
    // (D2.4; los here-strings sintéticos se ignoran aquí, T-22c-2b-1 D3).
    if let Some(reason) = words
        .iter()
        .chain(
            redirects
                .iter()
                .filter(|r| !r.synthetic && !r.is_fd_dup())
                .map(|r| &r.target),
        )
        .filter(|w| w.contains(char::is_whitespace))
        .find_map(|w| {
            download_and_execute_text(w, mode).or_else(|| {
                w.split_once('=')
                    .filter(|(lhs, rhs)| lhs.starts_with('-') && rhs.contains(char::is_whitespace))
                    .and_then(|(_, rhs)| download_and_execute_text(rhs, mode))
            })
        })
    {
        return Some(reason);
    }
    let class = classify_command_ctx(words, redirects, classify_ctx);
    if classify_ctx.is_exhausted() {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    if class.class == RiskClass::R3 && (ambiguous || !routine_cleanup(words, mode)) {
        return Some(format!(
            "R3 ({}): {}",
            class.reason.as_str(),
            short(&class.subject)
        ));
    }
    if class.unknown || force_unknown_text {
        unknown_text.push(words.join(" "));
        for r in redirects {
            if r.synthetic {
                continue;
            }
            if !r.is_fd_dup() && !r.target.is_empty() {
                unknown_text.push(r.target.clone());
            }
            if let Some(hd) = &r.heredoc
                && !hd.body.is_empty()
            {
                unknown_text.push(hd.body.clone());
            }
        }
    }
    None
}

/// `xargs … rm -r`: los destinos llegan por stdin (`echo ~ | xargs rm -rf`) y el clasificador
/// ve un `rm` sin rutas.
fn xargs_recursive_rm(words: &[String], unwrapped: &[String]) -> Option<String> {
    let prefix = &words[..words.len() - unwrapped.len()];
    let via_xargs = prefix.iter().any(|w| w.rsplit('/').next() == Some("xargs"));
    let (program, args) = unwrapped.split_first()?;
    let recursive = args.iter().any(|a| {
        a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains(['r', 'R']))
    });
    (via_xargs && program.rsplit('/').next() == Some("rm") && recursive).then(|| {
        "`xargs rm -r` borra rutas que llegan por stdin y no se pueden revisar; lista los \
         destinos explícitos"
            .to_owned()
    })
}

/// `aws`/`gcloud`/`az`/`kubectl` en posición de comando (también tras `sudo`, `env`, `xargs`,
/// dentro de `bash -c '…'` o en here-strings reales/sintéticos hacia un shell), salvo
/// `--version`/`version`/`help`/`--help`.
fn cloud_tool(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if depth > MAX_NESTED_DEPTH {
        return Some(NESTED_DEPTH_EXHAUSTED_REASON.to_owned());
    }
    if !budget.consume(HOST_CALL_COST.saturating_add(words_byte_len(words))) {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let norm = normalize_env_split_readings(words, false, budget.lex_mode);
    if norm.exhausted {
        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
    }
    if let Some(hit) = cloud_tool_single(words, redirects, depth, budget) {
        return Some(hit);
    }
    for exp in &norm.expanded {
        if let Some(hit) = cloud_tool_single(exp, redirects, depth, budget) {
            return Some(hit);
        }
    }
    None
}

fn cloud_tool_single(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    let (u0, u1) = strip_wrappers_detail_readings(words, budget.lex_mode);
    [Some(&u0), u1.as_ref()]
        .into_iter()
        .flatten()
        .find_map(|u| cloud_tool_unwrapped(u, redirects, depth, budget))
}

fn cloud_tool_in_text(
    text: &str,
    inherited_redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    let mut parsed = shell::parse_for_eval(text, budget.lex_mode, budget.piped_stdin);
    budget.note_parsed(&parsed);
    if parsed.truncated {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    if !inherited_redirects.is_empty() {
        if parsed.commands.is_empty() {
            parsed.commands.push(SimpleCommand {
                words: Vec::new(),
                redirects: inherited_redirects.to_vec(),
                terminator: Terminator::End,
                piped_to_next: false,
            });
        } else {
            for cmd in &mut parsed.commands {
                cmd.redirects.extend_from_slice(inherited_redirects);
            }
        }
    }
    parsed
        .commands
        .iter()
        .find_map(|inner| cloud_tool(&inner.words, &inner.redirects, depth + 1, budget))
}

fn cloud_tool_unwrapped(
    unwrapped: &Unwrapped<'_>,
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    let Some(first) = unwrapped.words.first() else {
        if unwrapped.spawns_shell_when_empty {
            for r in redirects {
                if r.op == RedirectOp::HereString
                    && let Some(hit) = cloud_tool_in_text(&r.target, &[], depth, budget)
                {
                    return Some(hit);
                }
            }
        }
        return None;
    };
    let program = first.rsplit('/').next().unwrap_or(first);
    let args: Vec<&str> = unwrapped.words[1..].iter().map(String::as_str).collect();
    if SHELLS.contains(&program) || program == "eval" {
        if program == "eval" {
            return cloud_tool_in_text(&args.join(" "), redirects, depth, budget);
        }
        let inline = args
            .iter()
            .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
            .and_then(|i| args.get(i + 1))
            .map(|s| (*s).to_owned());
        if let Some(text) = inline
            && let Some(hit) = cloud_tool_in_text(&text, &[], depth, budget)
        {
            return Some(hit);
        }
        for r in redirects {
            if r.op == RedirectOp::HereString
                && let Some(hit) = cloud_tool_in_text(&r.target, &[], depth, budget)
            {
                return Some(hit);
            }
        }
        return None;
    }
    if program == "tar" {
        return tar_exec_commands(&args)
            .into_iter()
            .find_map(|cmd| cloud_tool_in_text(cmd, &[], depth, budget));
    }
    if !CLOUD_TOOLS.contains(&program) {
        return None;
    }
    let harmless = match args.as_slice() {
        ["--version" | "--help" | "help" | "-h"] => true,
        ["version"] => program != "kubectl",
        ["version", "--client" | "--client=true"] | ["--client" | "--client=true", "version"] => {
            program == "kubectl"
        }
        _ => false,
    };
    if harmless {
        return None;
    }
    Some(format!(
        "`{program}` en el host usa tus credenciales reales; corre la herramienta en un contenedor \
         desechable (docker run --rm --network none …) o pídelo a un humano"
    ))
}

/// Limpieza que CLAUDE.md exige a cada agente y que el clasificador marca R3 porque borra
/// datos: bajar SU Postgres con `down -v` (proyecto explícito y distinto del compartido) y
/// borrar directorios `target` de compilación.
fn routine_cleanup(words: &[String], mode: LexMode) -> bool {
    let unwrapped = strip_wrappers_detail(words, mode);
    if unwrapped.saw_abbr_valued {
        return false;
    }
    let project_envs: Vec<&str> = unwrapped
        .env_assigns
        .iter()
        .filter_map(|&(k, v)| (k == "COMPOSE_PROJECT_NAME").then_some(v))
        .collect();
    let args: Vec<&str> = unwrapped.words.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["docker", "compose", rest @ ..] => compose_down_of_own_project(rest, &project_envs),
        ["rm", rest @ ..] => {
            let paths: Vec<&str> = rest
                .iter()
                .copied()
                .filter(|a| !a.starts_with('-'))
                .collect();
            // Sin `/` final ni `.`: `rm -rf x/target/` sigue un enlace simbólico llamado
            // `target` y borra el directorio al que apunta (QA H0).
            !paths.is_empty()
                && paths.iter().all(|p| {
                    (*p == "target" || p.ends_with("/target"))
                        && (!p.starts_with('/')
                            || p.split('/').filter(|c| !c.is_empty()).count() >= 2)
                        && !p
                            .split('/')
                            .any(|c| c == ".." || c == "." || c.starts_with('~'))
                        && !p.contains(['$', '*', '?', '`'])
                })
        }
        _ => false,
    }
}

/// `docker compose [opciones globales] down …` cuyo subcomando es `down` (no un argumento de
/// `exec`/`run`) y con todos los proyectos que se nombran (`-p X`, `-pX`, `-p=X`,
/// `--project-name[=]X` y el `COMPOSE_PROJECT_NAME=` de prefijo) explícitos y distintos del
/// compartido. Compose se queda con el último `-p`; acá se exige que ninguno sea el compartido.
fn compose_down_of_own_project(rest: &[&str], project_envs: &[&str]) -> bool {
    const VALUE_FLAGS: &[&str] = &[
        "-f",
        "--file",
        "--project-directory",
        "--env-file",
        "--profile",
        "--ansi",
        "--progress",
        "--parallel",
    ];
    let mut projects: Vec<&str> = project_envs.to_vec();
    let mut subcommand = None;
    let mut i = 0;
    // Recorre todo: `-p` es una opción persistente y vale también después de `down`.
    while let Some(arg) = rest.get(i).copied() {
        if matches!(arg, "-p" | "--project-name") {
            projects.push(rest.get(i + 1).copied().unwrap_or(""));
            i += 2;
        } else if let Some(p) = arg.strip_prefix("--project-name=") {
            projects.push(p);
            i += 1;
        } else if let Some(p) = arg.strip_prefix("-p") {
            projects.push(p.strip_prefix('=').unwrap_or(p));
            i += 1;
        } else if VALUE_FLAGS.contains(&arg) {
            i += 2;
        } else {
            if !arg.starts_with('-') && subcommand.is_none() {
                subcommand = Some(arg);
            }
            i += 1;
        }
    }
    subcommand == Some("down")
        && !projects.is_empty()
        && projects.iter().all(|p| {
            let name = normalized_project(p);
            !name.is_empty() && name != SHARED_COMPOSE_PROJECT
        })
}

/// Como compose: minúsculas, solo `[a-z0-9_-]` y sin `-`/`_` al principio (`AgentKernel.` es
/// `agentkernel`).
fn normalized_project(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect::<String>()
        .trim_start_matches(['-', '_'])
        .to_owned()
}

/// Proyecto de compose del Postgres compartido (5433): nunca se baja con `down -v`.
const SHARED_COMPOSE_PROJECT: &str = "agentkernel";

fn download_and_execute_text(command: &str, mode: LexMode) -> Option<String> {
    if mode == LexMode::Legacy {
        return download_and_execute_legacy(command);
    }
    let parsed = shell::parse_with_mode(command, LexMode::New);
    if parsed.truncated {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    download_and_execute(command, &parsed)
}

/// Descargar y ejecutar en modo heredado (A.3): idéntico al algoritmo de `main` (`3dac712`),
/// partiendo por líneas y por `|` con el lexer `Legacy` (fallando cerrado si trunca).
fn download_and_execute_legacy(command: &str) -> Option<String> {
    let reason = || {
        Some(
            "descargar y ejecutar (curl/wget hacia un shell o intérprete) está bloqueado en el \
             host; baja el archivo, revísalo y córrelo en un contenedor desechable"
                .to_owned(),
        )
    };
    for line in command.lines() {
        let stages: Vec<&str> = line.split('|').filter(|s| !s.is_empty()).collect();
        let mut stage_progs: Vec<Vec<String>> = Vec::with_capacity(stages.len());
        for s in &stages {
            match stage_programs_legacy(s) {
                Ok((progs, exhausted)) => {
                    if exhausted {
                        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
                    }
                    stage_progs.push(progs);
                }
                Err(trunc_reason) => return Some(trunc_reason),
            }
        }
        if let Some(first_download) = stage_progs
            .iter()
            .position(|progs| progs.iter().any(|p| DOWNLOADERS.contains(&p.as_str())))
            && stage_progs[first_download + 1..]
                .iter()
                .any(|progs| progs.iter().any(|p| PIPE_EXECUTORS.contains(&p.as_str())))
        {
            return reason();
        }
    }
    let lower = command.to_ascii_lowercase();
    for downloader in DOWNLOADERS {
        for opener in ["<(", "$(", "`"] {
            let needle = format!("{opener}{downloader}");
            let spaced = format!("{opener} {downloader}");
            if lower.contains(&needle) || lower.contains(&spaced) {
                let is_exec = |words: &[String]| {
                    let (u0, u1) = strip_wrappers_detail_readings(words, LexMode::Legacy);
                    [Some(&u0), u1.as_ref()].into_iter().flatten().any(|u| {
                        u.words.first().is_some_and(|w| {
                            let p = w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase();
                            PIPE_EXECUTORS.contains(&p.as_str())
                        }) && u.words.iter().any(|w| w.contains("$(...)"))
                    })
                };
                let parsed = shell::parse_with_mode(command, LexMode::Legacy);
                if parsed.truncated {
                    return Some(LEXER_TRUNCATED_REASON.to_owned());
                }
                let mut executes = false;
                for cmd in &parsed.commands {
                    let norm = normalize_env_split_readings(&cmd.words, false, LexMode::Legacy);
                    if norm.exhausted {
                        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
                    }
                    if is_exec(&cmd.words) || norm.expanded.iter().any(|exp| is_exec(exp)) {
                        executes = true;
                        break;
                    }
                }
                if !executes {
                    let parsed_lower = shell::parse_with_mode(&lower, LexMode::Legacy);
                    if parsed_lower.truncated {
                        return Some(LEXER_TRUNCATED_REASON.to_owned());
                    }
                    executes = parsed_lower.commands.iter().any(|cmd| is_exec(&cmd.words));
                }
                if executes || opener == "<(" {
                    return reason();
                }
            }
        }
    }
    None
}

fn stage_programs_legacy(stage: &str) -> Result<(Vec<String>, bool), String> {
    let parsed = shell::parse_with_mode(stage, LexMode::Legacy);
    if parsed.truncated {
        return Err(LEXER_TRUNCATED_REASON.to_owned());
    }
    let Some(first_cmd) = parsed.commands.first() else {
        return Ok((Vec::new(), false));
    };
    let words = &first_cmd.words;
    let norm = normalize_env_split_readings(words, false, LexMode::Legacy);
    if norm.exhausted {
        return Ok((Vec::new(), true));
    }
    let mut out = Vec::new();
    let mut push_first = |w: &[String]| {
        let (u0, u1) = strip_wrappers_detail_readings(w, LexMode::Legacy);
        for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
            if let Some(first) = u.words.first() {
                let prog = first
                    .rsplit('/')
                    .next()
                    .unwrap_or(first)
                    .to_ascii_lowercase();
                if !out.contains(&prog) {
                    out.push(prog);
                }
            }
        }
    };
    push_first(words);
    for exp in &norm.expanded {
        push_first(exp);
    }
    let lower_stage = stage.to_ascii_lowercase();
    let parsed_lower = shell::parse_with_mode(&lower_stage, LexMode::Legacy);
    if parsed_lower.truncated {
        return Err(LEXER_TRUNCATED_REASON.to_owned());
    }
    if let Some(lower_cmd) = parsed_lower.commands.first() {
        push_first(&lower_cmd.words);
    }
    Ok((out, false))
}

/// Descargar y ejecutar en un paso: `curl … | sh`, `sh <(curl …)`, `bash -c "$(wget …)"`.
/// Usa los tramos de tubería de [`shell::parse`] para respetar continuaciones de línea (D12.2)
/// y también revisa sustituciones dentro de redirecciones/here-strings (D2.4).
fn download_and_execute(command: &str, parsed: &Parsed) -> Option<String> {
    let reason = || {
        Some(
            "descargar y ejecutar (curl/wget hacia un shell o intérprete) está bloqueado en el \
             host; baja el archivo, revísalo y córrelo en un contenedor desechable"
                .to_owned(),
        )
    };
    let mut stage_progs: Vec<Vec<String>> = Vec::new();
    for cmd in &parsed.commands {
        let (progs, exhausted) = stage_programs(cmd);
        if exhausted {
            return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
        }
        stage_progs.push(progs);
        if !cmd.piped_to_next && !matches!(cmd.terminator, Terminator::Pipe | Terminator::PipeAnd) {
            if let Some(first_download) = stage_progs
                .iter()
                .position(|progs| progs.iter().any(|p| DOWNLOADERS.contains(&p.as_str())))
                && stage_progs[first_download + 1..]
                    .iter()
                    .any(|progs| progs.iter().any(|p| PIPE_EXECUTORS.contains(&p.as_str())))
            {
                return reason();
            }
            stage_progs.clear();
        }
    }
    if !stage_progs.is_empty()
        && let Some(first_download) = stage_progs
            .iter()
            .position(|progs| progs.iter().any(|p| DOWNLOADERS.contains(&p.as_str())))
        && stage_progs[first_download + 1..]
            .iter()
            .any(|progs| progs.iter().any(|p| PIPE_EXECUTORS.contains(&p.as_str())))
    {
        return reason();
    }
    let normalized = command.replace("\\\n", "");
    let lower = normalized.to_ascii_lowercase();
    for downloader in DOWNLOADERS {
        for opener in ["<(", "$(", "`"] {
            let needle = format!("{opener}{downloader}");
            let spaced = format!("{opener} {downloader}");
            if lower.contains(&needle) || lower.contains(&spaced) {
                // Una sustitución con la descarga como argumento o redirección de algo que ejecuta.
                let is_exec = |words: &[String], redirects: &[Redirect]| {
                    let has_sub_redirect = redirects
                        .iter()
                        .any(|r| !r.synthetic && r.target.contains("$(...)"));
                    let (u0, u1) = strip_wrappers_detail_readings(words, LexMode::New);
                    [Some(&u0), u1.as_ref()].into_iter().flatten().any(|u| {
                        u.words.first().is_some_and(|w| {
                            let p = w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase();
                            PIPE_EXECUTORS.contains(&p.as_str())
                        }) && (has_sub_redirect || u.words.iter().any(|w| w.contains("$(...)")))
                    })
                };
                let mut executes = false;
                for cmd in &parsed.commands {
                    let norm = normalize_env_split_readings(&cmd.words, false, LexMode::New);
                    if norm.exhausted {
                        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
                    }
                    if is_exec(&cmd.words, &cmd.redirects)
                        || norm.expanded.iter().any(|exp| is_exec(exp, &cmd.redirects))
                    {
                        executes = true;
                        break;
                    }
                }
                if !executes {
                    executes = parsed.commands.iter().any(|cmd| {
                        let lower_words: Vec<String> =
                            cmd.words.iter().map(|w| w.to_ascii_lowercase()).collect();
                        is_exec(&lower_words, &cmd.redirects)
                    });
                }
                if executes || opener == "<(" {
                    return reason();
                }
            }
        }
    }
    None
}

/// Programas candidatos de un tramo de tubería (lectura literal, normalizada tras `env -S` y en
/// minúsculas como en `main` para envoltorios en mayúsculas en macOS), más si se agotó el tope de
/// pasadas.
fn stage_programs(cmd: &SimpleCommand) -> (Vec<String>, bool) {
    if cmd.words.is_empty() {
        return (Vec::new(), false);
    }
    let words = &cmd.words;
    let norm = normalize_env_split_readings(words, false, LexMode::New);
    if norm.exhausted {
        return (Vec::new(), true);
    }
    let mut out = Vec::new();
    let mut push_first = |w: &[String]| {
        let (u0, u1) = strip_wrappers_detail_readings(w, LexMode::New);
        for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
            if let Some(first) = u.words.first() {
                let prog = first
                    .rsplit('/')
                    .next()
                    .unwrap_or(first)
                    .to_ascii_lowercase();
                if !out.contains(&prog) {
                    out.push(prog);
                }
            }
        }
    };
    push_first(words);
    for exp in &norm.expanded {
        push_first(exp);
    }
    let lower_words: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    push_first(&lower_words);
    (out, false)
}

#[derive(Debug, PartialEq, Eq)]
enum Container {
    /// `--rm`, `--network none`, sin privilegios ni montajes sensibles: se permite tal cual.
    Disposable,
    /// Privilegios o un montaje del host sensible: se bloquea aunque no tenga red.
    Escapes(String),
    /// Otro `docker run`: sigue el análisis normal.
    Other,
}

/// Clasifica un `docker run`. Revisa todas las palabras (también las del comando de adentro):
/// un falso positivo solo lleva el comando al análisis normal o lo bloquea, nunca lo deja pasar.
fn container(words: &[String], mode: LexMode) -> Option<Container> {
    let (u0, u1) = strip_wrappers_detail_readings(words, mode);
    if let Some(alt) = u1 {
        if let Some(c @ Container::Escapes(_)) = container_unwrapped(alt.words) {
            return Some(c);
        }
        return match container_unwrapped(u0.words) {
            Some(c @ Container::Escapes(_)) => Some(c),
            Some(Container::Disposable) => Some(Container::Other),
            other => other,
        };
    }
    container_unwrapped(u0.words)
}

fn container_unwrapped(words: &[String]) -> Option<Container> {
    let (docker, args) = match words {
        [docker, container, run, args @ ..] if container == "container" && run == "run" => {
            (docker, args)
        }
        [docker, run, args @ ..] if run == "run" => (docker, args),
        _ => return None,
    };
    let program = docker.rsplit('/').next().unwrap_or(docker);
    if !matches!(program, "docker" | "podman") {
        return None;
    }
    let escapes = |what: &str| {
        Some(Container::Escapes(format!(
            "un contenedor con {what} no es desechable: alcanza el host; usa --rm --network none \
             sin privilegios y monta solo un directorio temporal"
        )))
    };
    let mut rm = false;
    let mut network_none = false;
    let mut network_other = false;
    for (i, arg) in args.iter().enumerate() {
        // `--flag=valor`, y para `-v` también `-v=valor`, `-vvalor` e `-itv valor` (pflag
        // acepta cortos encadenados).
        let (flag, inline) = match (arg.split_once('='), short_volume(arg)) {
            (Some((f, v)), _) if f.starts_with("--") => (f, Some(v)),
            (_, Some(v)) => ("-v", (!v.is_empty()).then_some(v)),
            _ => (arg.as_str(), None),
        };
        let value = || {
            inline
                .map(str::to_owned)
                .or_else(|| args.get(i + 1).cloned())
        };
        match flag {
            "--rm" => rm = true,
            "--network" | "--net" => match value().as_deref() {
                Some("none") => network_none = true,
                _ => network_other = true,
            },
            "--privileged" | "--cap-add" | "--device" | "--volumes-from" => {
                return escapes(flag);
            }
            "--security-opt" if value().is_some_and(|v| v.contains("unconfined")) => {
                return escapes("--security-opt unconfined");
            }
            "--pid" | "--ipc" | "--uts" | "--userns" | "--cgroupns"
                if value().as_deref() == Some("host") =>
            {
                return escapes(&format!("{flag}=host"));
            }
            "-v" | "--volume" | "--mount" if value().is_some_and(|v| sensitive_mount(&v)) => {
                return escapes("un montaje de ~, /Users, /home, /root, / o el socket de Docker");
            }
            _ => {}
        }
    }
    Some(if rm && network_none && !network_other {
        Container::Disposable
    } else {
        Container::Other
    })
}

/// Valor de `-v` en un grupo de opciones cortas (`-v`, `-v=x`, `-vx`, `-itv x`, `-itvx`):
/// `Some("")` si el valor es el argumento siguiente, `None` si el grupo no tiene `-v`.
fn short_volume(arg: &str) -> Option<&str> {
    let group = arg.strip_prefix('-').filter(|g| !g.starts_with('-'))?;
    for (i, c) in group.char_indices() {
        match c {
            'i' | 't' | 'd' | 'P' => continue,
            'v' => {
                let rest = &group[i + 1..];
                return Some(rest.strip_prefix('=').unwrap_or(rest));
            }
            _ => return None,
        }
    }
    None
}

fn sensitive_mount(spec: &str) -> bool {
    let source = spec
        .split(',')
        .find_map(|part| {
            part.strip_prefix("source=")
                .or_else(|| part.strip_prefix("src="))
        })
        .unwrap_or_else(|| spec.split(':').next().unwrap_or(spec));
    if source.is_empty() {
        return true;
    }
    // Una variable o sustitución no se resuelve acá (`-v $D:/h`, `$(pwd)/../..`): solo vale
    // `$PWD` como prefijo. `~` y `$HOME` caen en la misma regla.
    let rest = source
        .strip_prefix("${PWD}")
        .or_else(|| source.strip_prefix("$PWD"))
        .unwrap_or(source);
    if rest.contains(['$', '`', '~']) || source.contains("docker.sock") {
        return true;
    }
    // `..` sale del directorio (`-v ../../..:/h`); `/./` y `//` se normalizan antes de
    // comparar (`-v /.:/h` es la raíz).
    let parts: Vec<&str> = source
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if parts.contains(&"..") {
        return true;
    }
    source.starts_with('/')
        && match parts.first() {
            None => true,
            Some(top) => matches!(*top, "Users" | "home" | "root" | "Volumes"),
        }
}

fn short(text: &str) -> String {
    const MAX: usize = 160;
    match text.char_indices().nth(MAX) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_owned(),
    }
}

/// Lo que responde el hook `PreToolUse` a un evento JSON: `Ok(())` deja seguir (código 0),
/// `Err(motivo)` bloquea (código 2, motivo por stderr). Todo lo que no se entiende bloquea.
pub fn decide_event(event: &[u8]) -> Result<(), String> {
    let value: serde_json::Value =
        serde_json::from_slice(event).map_err(|e| format!("evento ilegible ({e})"))?;
    let command = value
        .get("tool_input")
        .and_then(|i| i.get("command"))
        .and_then(serde_json::Value::as_str);
    // `Monitor` también corre un comando de shell (QA H0); sin `command` (WebSocket) no hay
    // shell.
    let command = match value.get("tool_name").and_then(serde_json::Value::as_str) {
        Some("Bash") => command.ok_or("evento de Bash sin tool_input.command")?,
        Some("Monitor") => match command {
            Some(command) => command,
            None => return Ok(()),
        },
        Some(_) => return Ok(()),
        None => return Err("evento sin tool_name".into()),
    };
    match check_command(command) {
        HostVerdict::Allow => Ok(()),
        HostVerdict::Deny(reason) => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T-22c-2b-1 ronda 2 (E.4): aislamiento de contextos en la guarda del host con un caso que no
    /// pasa por herramientas de nube ni por patrones R3 (`docker volume prune` solo lo detecta el
    /// clasificador). Con la caché compartida forzada entre la lectura 1 y la lectura 3, la
    /// lectura 3 recibe el R2 cacheado y devuelve `Allow`; con contextos aislados devuelve `Deny`.
    #[test]
    fn host_guard_piped_reading_requires_isolated_context() {
        let cmd = r#"bash -c "echo 'docker volume prune' | sh""#;
        assert_eq!(
            check_command_with_options(cmd, LexMode::New, false),
            HostVerdict::Allow
        );
        assert!(matches!(
            check_command_with_options(cmd, LexMode::New, true),
            HostVerdict::Deny(_)
        ));
        assert!(matches!(check_command(cmd), HostVerdict::Deny(_)));

        // Forzamos caché compartida entre la lectura 1 y la 3: se ve que falla (devuelve Allow).
        let mut shared_ctx = ClassifyCtx::new_with_options(cmd.len(), LexMode::New, false);
        let mut budget1 = HostBudget::new(cmd.len(), LexMode::New, false);
        assert_eq!(
            check_command_depth(cmd, 0, &mut budget1, &mut shared_ctx),
            HostVerdict::Allow
        );
        shared_ctx.set_piped_stdin(true);
        let mut budget3 = HostBudget::new(cmd.len(), LexMode::New, true);
        assert_eq!(
            check_command_depth(cmd, 0, &mut budget3, &mut shared_ctx),
            HostVerdict::Allow,
            "con la caché compartida la lectura 3 debe devolver el resultado cacheado de la lectura 1"
        );
    }
}
