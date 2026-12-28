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
//! - descargar y ejecutar (`curl … | sh`, `bash <(curl …)`, `sh -c "$(wget …)"`);
//! - variables o expansiones en posición de comando (`$CMD`, `${CMD}`, `cmd=rm; $cmd …`);
//! - enlaces simbólicos hacia rutas sensibles/absolutas seguidos de borrado recursivo
//!   (`ln -s ~ x && rm -rf x/`, `ln -sf $HOME x && rm -rf x`);
//! - destrucción de Postgres o contenedores/volúmenes compartidos (`docker rm -fv`,
//!   `docker volume rm`, `docker rm` sobre `postgres`/`agentkernel*`/`beria-*`/`valenthir-*`/
//!   `vdag-*`/`ak-smoke-*`, `dropdb`, `docker exec … dropdb` / `psql … DROP DATABASE`);
//! - `pkill` y `killall` por nombre/patrón (incidente 2026-12-26, L-1140; usar `kill <pid>`).
//!
//! Excepción a R3: la limpieza de rutina (`docker compose … down -v` con subcomando `down` y
//! todos los proyectos nombrados explícitos y distintos del compartido, y `rm -rf …/target`
//! sin `/` final, `.` ni `..`), que CLAUDE.md exige a cada agente.
//!
//! Se permite sin más análisis un `docker run --rm --network none …` que sea el único comando
//! y no monte `~`, `/Users`, `/home`, `/root`, `/Volumes`, `/`, una ruta con `..` o con una
//! variable distinta de `$PWD`, ni el socket de Docker, ni pida privilegios.
//! Decide sobre `Bash` y `Monitor` (los dos corren un comando de shell).

use crate::rules::{
    ClassifyCtx, EnvSplitReadings, FlockCommand, RtkCommand, Unwrapped, argv_secret_floor_words,
    classify_command_ctx_with_floor_and_assigns, dir_state_for_commands,
    normalize_env_split_readings, r3_pattern, redirect_floor, strip_wrappers_detail_readings,
    strip_wrappers_detail_readings_with_assigns, strip_wrappers_detail_with_assigns,
    tar_exec_commands, unwrap_flock, unwrap_rtk, words_byte_len,
};
use crate::shell::{
    self, AssignKind, LexMode, Parsed, Redirect, RedirectOp, SYNTHETIC_EVAL_BASE_COST,
    SimpleCommand, TRUNCATED_SENTINEL, Terminator,
};
use std::collections::{BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;
use std::time::Duration;

use ak_domain::RiskClass;

/// Plazo real de `ak-host-guard` (el binario falla cerrado si se vence).
pub const DEADLINE: Duration = Duration::from_secs(5);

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
/// Tope de CWDs alternativos retenidos ante prefijos inciertos (`command [-p…]`, `VAR[sub][+]=`,
/// `for`/`select <ident> do`) para cubrir `bash` y `zsh` sin explosión de memoria (RH-16 r11 B4).
const MAX_ALT_SYMLINK_CWDS: usize = 4;

#[derive(Clone, Default, PartialEq, Eq)]
struct SymlinkCwd {
    abs: bool,
    unknown: bool,
    parts: Rc<Vec<String>>,
    bytes: usize,
}

/// Si `raw` es `~+` o `~+/…` (expansión de `$PWD` en `bash`/`zsh`), devuelve la ruta relativa
/// equivalente respecto del `SymlinkCwd` actual (RH-16 r17 B4.2).
fn strip_tilde_pwd(raw: &str) -> Option<&str> {
    if raw == "~+" {
        Some(".")
    } else {
        raw.strip_prefix("~+/")
    }
}

/// Verdadero si `raw` es `~` o `~/…` (expansión de `$HOME` sin nombre de usuario).
#[inline]
fn is_plain_tilde_home(raw: &str) -> bool {
    raw == "~" || raw.starts_with("~/")
}

/// Verdadero si `raw` empieza por `~` y puede interpretarse como ruta relativa literal `./~…`
/// (por llevar comillas o ser `~usuario` distinto de `~`, `~/…`, `~+`, `~+/…`) (RH-16 r19 B4.2).
#[inline]
fn needs_dual_tilde_read(raw: &str, quoted: bool) -> bool {
    raw.starts_with('~')
        && (quoted || (!is_plain_tilde_home(raw) && strip_tilde_pwd(raw).is_none()))
}

/// Verdadero si `raw` es `~-`/`~-/…` (`$OLDPWD`) o `~+N`/`~-N` (pila de directorios), dependiente
/// del historial de `cd`/`pushd` (RH-16 r17 B4.2).
fn is_tilde_oldpwd_or_stack(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix('~') else {
        return false;
    };
    let seg = rest.split('/').next().unwrap_or("");
    if seg == "-" {
        return true;
    }
    if let Some(digits) = seg.strip_prefix('+').or_else(|| seg.strip_prefix('-')) {
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Detecta expansión de llaves `{a,b}` o `{a..b}` (con `,` o `..` dentro de llaves `{…}`;
/// si `allow_after_dollar` es verdadero —palabra con comillas como `'a$'{/..,/..}`— no omite
/// `{` tras `$`) en tiempo `O(|word|)` sin asignaciones (RH-16 r17/r18 B4.2).
fn has_brace_expansion_with_quoted(word: &str, allow_after_dollar: bool) -> bool {
    let bytes = word.as_bytes();
    let mut depth = 0usize;
    let mut has_sep_mask = 0u64;
    let mut dollar_mask = 0u64;
    let mut overflow_sep = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                let is_dollar = !allow_after_dollar && i > 0 && bytes[i - 1] == b'$';
                if depth < 64 {
                    let bit = 1u64 << depth;
                    has_sep_mask &= !bit;
                    if is_dollar {
                        dollar_mask |= bit;
                    } else {
                        dollar_mask &= !bit;
                    }
                }
                depth += 1;
            }
            b',' if depth > 0 => {
                let d = depth - 1;
                if d < 64 {
                    if (dollar_mask & (1u64 << d)) == 0 {
                        has_sep_mask |= 1u64 << d;
                    }
                } else {
                    overflow_sep = true;
                }
            }
            b'.' if depth > 0 && bytes.get(i + 1) == Some(&b'.') => {
                let d = depth - 1;
                if d < 64 {
                    if (dollar_mask & (1u64 << d)) == 0 {
                        has_sep_mask |= 1u64 << d;
                    }
                } else {
                    overflow_sep = true;
                }
                i += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth < 64 {
                    let bit = 1u64 << depth;
                    if (dollar_mask & bit) == 0 && (has_sep_mask & bit) != 0 {
                        return true;
                    }
                } else if overflow_sep {
                    return true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn has_brace_expansion(word: &str) -> bool {
    has_brace_expansion_with_quoted(word, false)
}

/// Verdadero si `word` depende de expansión de ruta del shell (`$VAR`/`$(…)`/`` `…` ``,
/// `~-`/`~+N`/`~-N` o `{a,b}`/`{a..b}`) en modo `LexMode::New` (RH-16 r17 B4.2).
fn has_path_expansion(word: &str, mode: LexMode) -> bool {
    mode == LexMode::New
        && (has_cmd_expansion(word) || is_tilde_oldpwd_or_stack(word) || has_brace_expansion(word))
}

fn is_cwd_relative_path(raw: &str, mode: LexMode) -> bool {
    if raw.is_empty() {
        return false;
    }
    if let Some(rel) = strip_tilde_pwd(raw) {
        return !has_path_expansion(rel, mode);
    }
    !raw.starts_with('/') && !raw.starts_with('~') && !has_path_expansion(raw, mode)
}

/// Directorio padre seguro anterior a la primera expansión de llaves `{…}` en `raw`.
/// Devuelve `None` (debe registrarse `"*"`) si la expansión comienza en `idx == 0` o si la cola
/// `after` contiene `.` (p. ej. `{..,..}`, `.{.,.}`) que podría subir niveles (RH-16 r18 B4.2).
fn brace_expansion_parent_dir(raw: &str, allow_after_dollar: bool) -> Option<&str> {
    let bytes = raw.as_bytes();
    let idx = bytes.iter().enumerate().find_map(|(i, &b)| {
        (b == b'{' && (allow_after_dollar || i == 0 || bytes[i - 1] != b'$')).then_some(i)
    })?;
    if idx == 0 {
        return None;
    }
    let before = &raw[..idx];
    let after = &raw[idx..];
    if after.contains('.') {
        return None;
    }
    if let Some((dir, _)) = before.rsplit_once('/') {
        Some(if dir.is_empty() { "/" } else { dir })
    } else {
        Some(".")
    }
}

impl SymlinkCwd {
    fn clear(&mut self) {
        self.abs = false;
        self.unknown = false;
        self.parts = Rc::new(Vec::new());
        self.bytes = 0;
    }

    fn apply_dir_budgeted(
        &mut self,
        raw: &str,
        mode: LexMode,
        remaining: &mut usize,
    ) -> Result<(), ()> {
        self.apply_dir_budgeted_with_tilde(raw, mode, true, true, remaining)
    }

    fn apply_dir_budgeted_with_tilde(
        &mut self,
        raw: &str,
        mode: LexMode,
        allow_tilde_pwd: bool,
        clear_unknown_tilde: bool,
        remaining: &mut usize,
    ) -> Result<(), ()> {
        if raw.is_empty() {
            return Ok(());
        }
        if raw == "-" {
            self.clear();
            if mode == LexMode::New {
                self.unknown = true;
            }
            return Ok(());
        }
        let raw = if allow_tilde_pwd {
            strip_tilde_pwd(raw).unwrap_or(raw)
        } else {
            raw
        };
        let is_tilde_home = allow_tilde_pwd && raw.starts_with('~');
        let has_exp = has_path_expansion(raw, mode);
        let has_glob = mode == LexMode::New && has_glob_meta(raw);
        if mode == LexMode::New && (has_exp || has_glob) {
            self.abs = raw.starts_with('/');
            self.unknown = true;
            self.parts = Rc::new(Vec::new());
            self.bytes = 0;
            return Ok(());
        }
        let reset = raw.starts_with('/') || is_tilde_home || has_exp;
        if reset {
            self.abs = raw.starts_with('/');
            if (raw.starts_with('/')
                || (allow_tilde_pwd && clear_unknown_tilde && is_plain_tilde_home(raw)))
                && !has_exp
                && !has_glob
            {
                self.unknown = false;
            }
            self.parts = Rc::new(Vec::new());
            self.bytes = 0;
        }
        if !raw.split('/').any(|seg| !matches!(seg, "" | ".")) {
            return Ok(());
        }
        if Rc::strong_count(&self.parts) > 1 {
            let copy_cost = self.bytes.saturating_add(self.parts.len()).max(1);
            if copy_cost > *remaining {
                *remaining = 0;
                return Err(());
            }
            *remaining -= copy_cost;
        }
        let parts = Rc::make_mut(&mut self.parts);
        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if !self.abs && parts.len() == 1 && parts[0].starts_with('~') {
                        if mode == LexMode::New {
                            self.unknown = true;
                        }
                        parts.clear();
                        self.bytes = 0;
                        return Ok(());
                    }
                    if self.abs || parts.last().is_some_and(|p| p != "..") {
                        if let Some(popped) = parts.pop() {
                            self.bytes = self.bytes.saturating_sub(popped.len());
                        }
                    } else {
                        parts.push("..".to_owned());
                        self.bytes = self.bytes.saturating_add(2);
                    }
                }
                other => {
                    parts.push(other.to_owned());
                    self.bytes = self.bytes.saturating_add(other.len());
                }
            }
        }
        Ok(())
    }

    fn resolve_cost(&self, raw: &str, mode: LexMode) -> usize {
        self.resolve_cost_with_tilde(raw, mode, true)
    }

    fn resolve_cost_with_tilde(&self, raw: &str, mode: LexMode, allow_tilde_pwd: bool) -> usize {
        if raw.is_empty() {
            return 0;
        }
        let raw = if allow_tilde_pwd {
            strip_tilde_pwd(raw).unwrap_or(raw)
        } else {
            raw
        };
        let is_tilde_home = allow_tilde_pwd && raw.starts_with('~');
        if raw.starts_with('/')
            || is_tilde_home
            || has_path_expansion(raw, mode)
            || (!self.abs && self.parts.is_empty())
        {
            return raw.len().max(1);
        }
        self.bytes
            .saturating_add(self.parts.len())
            .saturating_add(raw.len())
            .max(1)
    }

    fn resolve_budgeted(
        &self,
        raw: &str,
        mode: LexMode,
        budget: &mut HostBudget,
    ) -> Result<String, ()> {
        self.resolve_budgeted_with_tilde(raw, mode, true, budget)
    }

    fn resolve_budgeted_with_tilde(
        &self,
        raw: &str,
        mode: LexMode,
        allow_tilde_pwd: bool,
        budget: &mut HostBudget,
    ) -> Result<String, ()> {
        let cost = self.resolve_cost_with_tilde(raw, mode, allow_tilde_pwd);
        if cost > 0 && !budget.consume(cost) {
            return Err(());
        }
        Ok(self.resolve_with_tilde(raw, mode, allow_tilde_pwd))
    }

    fn resolve(&self, raw: &str, mode: LexMode) -> String {
        self.resolve_with_tilde(raw, mode, true)
    }

    fn resolve_with_tilde(&self, raw: &str, mode: LexMode, allow_tilde_pwd: bool) -> String {
        if raw.is_empty() {
            return String::new();
        }
        let raw = if allow_tilde_pwd {
            strip_tilde_pwd(raw).unwrap_or(raw)
        } else {
            raw
        };
        let is_tilde_home = allow_tilde_pwd && raw.starts_with('~');
        if raw.starts_with('/') || is_tilde_home || has_path_expansion(raw, mode) {
            return normalize_link_path(raw);
        }
        if !self.abs && self.parts.is_empty() {
            return normalize_link_path(raw);
        }
        let mut parts: Vec<&str> = self.parts.iter().map(String::as_str).collect();
        for seg in raw.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    let at_tilde_root = !self.abs && parts.len() == 1 && parts[0].starts_with('~');
                    if !at_tilde_root && (self.abs || parts.last().is_some_and(|p| *p != "..")) {
                        parts.pop();
                    } else {
                        parts.push("..");
                    }
                }
                other => parts.push(other),
            }
        }
        if self.abs {
            if parts.is_empty() {
                "/".to_owned()
            } else {
                format!("/{}", parts.join("/"))
            }
        } else if parts.is_empty() {
            ".".to_owned()
        } else {
            parts.join("/")
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct SymlinkCwdState {
    cwd: SymlinkCwd,
    dir_stack: Rc<Vec<SymlinkCwd>>,
}

type SavedCwdState = (SymlinkCwd, Rc<Vec<SymlinkCwd>>, Rc<Vec<SymlinkCwdState>>);

/// Tope de patrones glob distintos registrados en `HostBudget::dangerous_glob_links` (RH-16 r16
/// B4.2); al superarlo se falla cerrado para evitar trabajo cuadrático.
const MAX_DANGEROUS_GLOB_LINKS: usize = 64;

struct DangerousGlobLink {
    pattern: String,
    prefix_len: usize,
    suffix_len: usize,
}

struct HostBudget {
    input_bytes: usize,
    inherited_redirect_bytes: usize,
    synthetic_work: shell::SyntheticWork,
    synthetic_exact_work: shell::SyntheticWork,
    redirect_scan_left: usize,
    redirect_scan_exhausted: bool,
    remaining: usize,
    lex_mode: LexMode,
    piped_stdin: bool,
    piped_base_only: bool,
    in_exact_only: bool,
    in_find_exec: bool,
    saw_piped_producer: bool,
    dangerous_links: BTreeSet<String>,
    dangerous_glob_links: Vec<DangerousGlobLink>,
    max_dangerous_link_len: usize,
    has_relative_dangerous_link: bool,
    symlink_cwd: SymlinkCwd,
    symlink_dir_stack: Rc<Vec<SymlinkCwd>>,
    /// Estados `(cwd, dir_stack)` previos retenidos cuando un `cd`/`chdir`/`pushd`/`popd`/`eval`
    /// lleva un prefijo incierto entre `bash` y `zsh` (tope `MAX_ALT_SYMLINK_CWDS`, CoW con `Rc`,
    /// fallo cerrado al desbordar) (RH-16 r11/r12 B4).
    alt_symlink_cwds: Rc<Vec<SymlinkCwdState>>,
    symlink_state_version: u64,
    /// Memoización acotada por contenido de `(words, redirects, depth, in_exact_only,
    /// symlink_state_version)` que ya devolvieron `None` en `host_rule`, evitando explosión
    /// exponencial en lecturas duales `(env --u rtk rtk)xN` sin usar punteros de heap (B2a).
    host_rule_safe: HashSet<u64>,
}

impl HostBudget {
    fn new(input_bytes: usize, lex_mode: LexMode, piped_stdin: bool) -> Self {
        Self {
            input_bytes,
            inherited_redirect_bytes: 0,
            synthetic_work: shell::SyntheticWork::default(),
            synthetic_exact_work: shell::SyntheticWork::default(),
            redirect_scan_left: shell::redirect_scan_budget(input_bytes),
            redirect_scan_exhausted: false,
            remaining: input_bytes
                .saturating_mul(HOST_BUDGET_MULTIPLIER)
                .clamp(MIN_HOST_BUDGET, MAX_HOST_BUDGET),
            lex_mode,
            piped_stdin,
            piped_base_only: false,
            in_exact_only: false,
            in_find_exec: false,
            saw_piped_producer: false,
            dangerous_links: BTreeSet::new(),
            dangerous_glob_links: Vec::new(),
            max_dangerous_link_len: 0,
            has_relative_dangerous_link: false,
            symlink_cwd: SymlinkCwd::default(),
            symlink_dir_stack: Rc::new(Vec::new()),
            alt_symlink_cwds: Rc::new(Vec::new()),
            symlink_state_version: 0,
            host_rule_safe: HashSet::new(),
        }
    }

    fn bump_symlink_state(&mut self) {
        self.symlink_state_version = self.symlink_state_version.wrapping_add(1);
    }

    fn record_dangerous_link(&mut self, norm: String) -> Result<(), ()> {
        if norm.is_empty() {
            return Ok(());
        }
        let norm_len = norm.len();
        let is_rel = !norm.starts_with('/') && !norm.starts_with('~');
        if has_glob_meta(&norm) {
            if self.dangerous_links.insert(norm.clone()) {
                self.max_dangerous_link_len = self.max_dangerous_link_len.max(norm_len);
                self.has_relative_dangerous_link |= is_rel;
                if self.dangerous_glob_links.len() >= MAX_DANGEROUS_GLOB_LINKS {
                    return Err(());
                }
                let prefix_len = glob_literal_prefix(&norm).len();
                let suffix_len = glob_literal_suffix(&norm).len();
                self.dangerous_glob_links.push(DangerousGlobLink {
                    pattern: norm,
                    prefix_len,
                    suffix_len,
                });
                self.bump_symlink_state();
            }
        } else if self.dangerous_links.insert(norm) {
            self.max_dangerous_link_len = self.max_dangerous_link_len.max(norm_len);
            self.has_relative_dangerous_link |= is_rel;
            self.bump_symlink_state();
        }
        Ok(())
    }

    fn push_alt_symlink_cwd(&mut self, state: SymlinkCwdState) -> Result<(), ()> {
        if state.cwd == self.symlink_cwd && state.dir_stack == self.symlink_dir_stack {
            return Ok(());
        }
        if self.alt_symlink_cwds.contains(&state) {
            return Ok(());
        }
        if self.alt_symlink_cwds.len() >= MAX_ALT_SYMLINK_CWDS {
            return Err(());
        }
        if Rc::strong_count(&self.alt_symlink_cwds) > 1
            && !self.consume(self.alt_symlink_cwds.len().max(1))
        {
            return Err(());
        }
        Rc::make_mut(&mut self.alt_symlink_cwds).push(state);
        self.bump_symlink_state();
        Ok(())
    }

    fn dedup_alt_symlink_cwds(&mut self) {
        if self.alt_symlink_cwds.is_empty() {
            return;
        }
        let primary_cwd = &self.symlink_cwd;
        let primary_stack = &self.symlink_dir_stack;
        let mut unique: Vec<SymlinkCwdState> = Vec::with_capacity(self.alt_symlink_cwds.len());
        let mut changed = false;
        for alt in self.alt_symlink_cwds.iter() {
            if (&alt.cwd == primary_cwd && &alt.dir_stack == primary_stack) || unique.contains(alt)
            {
                changed = true;
                continue;
            }
            unique.push(alt.clone());
        }
        if changed {
            self.alt_symlink_cwds = Rc::new(unique);
            self.bump_symlink_state();
        }
    }

    fn apply_to_alt_cwds<F>(&mut self, mut f: F) -> Result<(), ()>
    where
        F: FnMut(&mut SymlinkCwdState, LexMode, &mut usize) -> Result<(), ()>,
    {
        if self.alt_symlink_cwds.is_empty() {
            return Ok(());
        }
        if Rc::strong_count(&self.alt_symlink_cwds) > 1
            && !self.consume(self.alt_symlink_cwds.len().max(1))
        {
            return Err(());
        }
        let mode = self.lex_mode;
        let remaining = &mut self.remaining;
        for alt in Rc::make_mut(&mut self.alt_symlink_cwds) {
            f(alt, mode, remaining)?;
        }
        self.dedup_alt_symlink_cwds();
        self.bump_symlink_state();
        Ok(())
    }

    fn apply_dir_to_alt_cwds(&mut self, dir: &str) -> Result<(), ()> {
        self.apply_to_alt_cwds(|alt, mode, remaining| {
            alt.cwd.apply_dir_budgeted(dir, mode, remaining)
        })
    }

    /// Aplica una transición `cd`/`pushd`/`popd` al conjunto de estados `(cwd, dir_stack)`:
    /// - si `certain == true`, calcula $T(S)$;
    /// - si `certain == false`, calcula $S' = S \cup T(S)$ aplicando $T$ tanto a `symlink_cwd`
    ///   como a copias de todos los estados previos en `alt_symlink_cwds` y reteniendo los
    ///   estados previos vía `push_alt_symlink_cwd` (fallo cerrado si supera
    ///   `MAX_ALT_SYMLINK_CWDS`) (RH-16 r13 B4.2).
    fn apply_symlink_transition<F>(&mut self, certain: bool, mut f: F) -> Result<bool, ()>
    where
        F: FnMut(
            &mut SymlinkCwd,
            &mut Rc<Vec<SymlinkCwd>>,
            LexMode,
            &mut usize,
        ) -> Result<bool, ()>,
    {
        let mode = self.lex_mode;
        if certain {
            let mut changed = f(
                &mut self.symlink_cwd,
                &mut self.symlink_dir_stack,
                mode,
                &mut self.remaining,
            )?;
            let mut alt_changed = false;
            self.apply_to_alt_cwds(|alt, mode, remaining| {
                if f(&mut alt.cwd, &mut alt.dir_stack, mode, remaining)? {
                    alt_changed = true;
                }
                Ok(())
            })?;
            changed |= alt_changed;
            if changed {
                self.bump_symlink_state();
            }
            return Ok(changed);
        }
        let prev_primary = SymlinkCwdState {
            cwd: self.symlink_cwd.clone(),
            dir_stack: Rc::clone(&self.symlink_dir_stack),
        };
        let prev_alts = Rc::clone(&self.alt_symlink_cwds);
        let primary_changed = f(
            &mut self.symlink_cwd,
            &mut self.symlink_dir_stack,
            mode,
            &mut self.remaining,
        )?;
        let mut transformed_alts: Vec<SymlinkCwdState> = Vec::new();
        for alt in prev_alts.iter() {
            let mut next = alt.clone();
            if f(
                &mut next.cwd,
                &mut next.dir_stack,
                mode,
                &mut self.remaining,
            )? {
                transformed_alts.push(next);
            }
        }
        let changed = primary_changed || !transformed_alts.is_empty();
        if changed {
            self.dedup_alt_symlink_cwds();
        }
        if primary_changed {
            self.push_alt_symlink_cwd(prev_primary)?;
        }
        for next in transformed_alts {
            self.push_alt_symlink_cwd(next)?;
        }
        if changed {
            self.dedup_alt_symlink_cwds();
            self.bump_symlink_state();
        }
        Ok(changed)
    }

    /// Aplica dos lecturas alternativas (p. ej. `~+` como `$PWD` y como literal `'~+'` cuando la
    /// palabra tuvo comillas) sobre el conjunto de estados previo `S`:
    /// `T1(S) ∪ T2(S)` si `certain`, o `S ∪ T1(S) ∪ T2(S)` si `!certain` (RH-16 r18 B4.2).
    fn apply_symlink_transition_dual<F1, F2>(
        &mut self,
        certain: bool,
        f1: F1,
        mut f2: F2,
    ) -> Result<bool, ()>
    where
        F1: FnMut(
            &mut SymlinkCwd,
            &mut Rc<Vec<SymlinkCwd>>,
            LexMode,
            &mut usize,
        ) -> Result<bool, ()>,
        F2: FnMut(
            &mut SymlinkCwd,
            &mut Rc<Vec<SymlinkCwd>>,
            LexMode,
            &mut usize,
        ) -> Result<bool, ()>,
    {
        let mode = self.lex_mode;
        let prev_primary = SymlinkCwdState {
            cwd: self.symlink_cwd.clone(),
            dir_stack: Rc::clone(&self.symlink_dir_stack),
        };
        let prev_alts = Rc::clone(&self.alt_symlink_cwds);
        let mut changed = self.apply_symlink_transition(certain, f1)?;
        let mut alt_results: Vec<SymlinkCwdState> = Vec::with_capacity(1 + prev_alts.len());
        let mut lit_primary = prev_primary;
        if f2(
            &mut lit_primary.cwd,
            &mut lit_primary.dir_stack,
            mode,
            &mut self.remaining,
        )? {
            alt_results.push(lit_primary);
        }
        for alt in prev_alts.iter() {
            let mut next = alt.clone();
            if f2(
                &mut next.cwd,
                &mut next.dir_stack,
                mode,
                &mut self.remaining,
            )? {
                alt_results.push(next);
            }
        }
        if !alt_results.is_empty() {
            changed = true;
            self.dedup_alt_symlink_cwds();
            for next in alt_results {
                self.push_alt_symlink_cwd(next)?;
            }
            self.dedup_alt_symlink_cwds();
            self.bump_symlink_state();
        }
        Ok(changed)
    }

    fn merge_saved_cwd_state(&mut self, saved: SavedCwdState) -> Result<(), ()> {
        let (prev_cwd, prev_stack, prev_alts) = saved;
        self.dedup_alt_symlink_cwds();
        self.push_alt_symlink_cwd(SymlinkCwdState {
            cwd: prev_cwd,
            dir_stack: prev_stack,
        })?;
        for alt in prev_alts.iter() {
            self.push_alt_symlink_cwd(alt.clone())?;
        }
        Ok(())
    }

    fn save_cwd_state(&self) -> SavedCwdState {
        (
            self.symlink_cwd.clone(),
            Rc::clone(&self.symlink_dir_stack),
            Rc::clone(&self.alt_symlink_cwds),
        )
    }

    fn restore_cwd_state(&mut self, saved: SavedCwdState) {
        let changed = self.symlink_cwd.abs != saved.0.abs
            || self.symlink_cwd.unknown != saved.0.unknown
            || !Rc::ptr_eq(&self.symlink_cwd.parts, &saved.0.parts)
            || !Rc::ptr_eq(&self.symlink_dir_stack, &saved.1)
            || !Rc::ptr_eq(&self.alt_symlink_cwds, &saved.2);
        self.symlink_cwd = saved.0;
        self.symlink_dir_stack = saved.1;
        self.alt_symlink_cwds = saved.2;
        if changed {
            self.bump_symlink_state();
        }
    }

    fn with_isolated_cwd<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let prev = self.save_cwd_state();
        let res = f(self);
        self.restore_cwd_state(prev);
        res
    }

    fn with_isolated_cwd_if<R>(&mut self, isolate: bool, f: impl FnOnce(&mut Self) -> R) -> R {
        if !isolate {
            return f(self);
        }
        self.with_isolated_cwd(f)
    }

    fn with_chdir_dirs<R>(
        &mut self,
        dirs: &[&str],
        f: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, ()> {
        if dirs.is_empty() {
            return Ok(f(self));
        }
        self.with_isolated_cwd(|budget| {
            for &dir in dirs {
                if dir.starts_with('~') {
                    budget.apply_symlink_transition_dual(
                        true,
                        |cwd, _dir_stack, mode, remaining| {
                            cwd.apply_dir_budgeted_with_tilde(dir, mode, true, false, remaining)?;
                            Ok(true)
                        },
                        |cwd, _dir_stack, mode, remaining| {
                            cwd.apply_dir_budgeted_with_tilde(dir, mode, false, false, remaining)?;
                            Ok(true)
                        },
                    )?;
                } else {
                    budget.symlink_cwd.apply_dir_budgeted(
                        dir,
                        budget.lex_mode,
                        &mut budget.remaining,
                    )?;
                    budget.apply_dir_to_alt_cwds(dir)?;
                }
            }
            budget.bump_symlink_state();
            Ok(f(budget))
        })
    }

    fn resolve_symlink_cwd(&mut self, raw: &str) -> Result<String, ()> {
        let cost = self.symlink_cwd.resolve_cost(raw, self.lex_mode);
        if cost > 0 && !self.consume(cost) {
            return Err(());
        }
        Ok(self.symlink_cwd.resolve(raw, self.lex_mode))
    }

    fn new_with_piped_base_only(input_bytes: usize, lex_mode: LexMode) -> Self {
        let mut budget = Self::new(input_bytes, lex_mode, true);
        budget.piped_base_only = true;
        budget
    }

    fn exact_work_used(&self) -> bool {
        self.synthetic_exact_work.is_used()
    }

    fn is_base_work_limited(&self) -> bool {
        self.synthetic_work.is_limited()
    }

    fn piped_eval_mode(&self) -> shell::PipedEvalMode {
        if !self.piped_stdin {
            shell::PipedEvalMode::Off
        } else if self.piped_base_only {
            shell::PipedEvalMode::BaseOnly
        } else if self.in_exact_only {
            shell::PipedEvalMode::ExactOnly
        } else {
            shell::PipedEvalMode::Both
        }
    }

    fn with_exact_only<R>(&mut self, exact_only: bool, f: impl FnOnce(&mut Self) -> R) -> R {
        let prev = self.in_exact_only;
        if exact_only {
            self.in_exact_only = true;
        }
        let res = f(self);
        self.in_exact_only = prev;
        res
    }

    fn with_find_exec<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        let prev = self.in_find_exec;
        self.in_find_exec = true;
        let res = f(self);
        self.in_find_exec = prev;
        res
    }

    fn is_redirect_scan_exhausted(&self) -> bool {
        self.redirect_scan_exhausted
    }

    fn charge_redirect_scan(&mut self, redirects: &[Redirect]) -> bool {
        if !self.piped_stdin {
            return true;
        }
        if self.redirect_scan_exhausted {
            return false;
        }
        if redirects.is_empty() {
            return true;
        }
        let cost = shell::redirect_scan_cost(redirects);
        if cost > self.redirect_scan_left {
            self.redirect_scan_left = 0;
            self.redirect_scan_exhausted = true;
            false
        } else {
            self.redirect_scan_left -= cost;
            true
        }
    }

    #[cfg(test)]
    fn set_redirect_scan_left(&mut self, left: usize) {
        self.redirect_scan_left = left;
        self.redirect_scan_exhausted = false;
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

#[cfg(test)]
std::thread_local! {
    static TEST_PIPED_READ_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static TEST_PIPED_LAST_FALLBACK_REASON: std::cell::Cell<(bool, bool)> =
        const { std::cell::Cell::new((false, false)) };
}

#[cfg(test)]
pub(crate) fn reset_test_piped_read_count() {
    TEST_PIPED_READ_COUNT.with(|c| c.set(0));
    TEST_PIPED_LAST_FALLBACK_REASON.with(|c| c.set((false, false)));
}

#[cfg(test)]
pub(crate) fn test_piped_read_count() -> usize {
    TEST_PIPED_READ_COUNT.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn test_piped_last_fallback_reason() -> (bool, bool) {
    TEST_PIPED_LAST_FALLBACK_REASON.with(std::cell::Cell::get)
}

struct CheckOutcome {
    verdict: HostVerdict,
    saw_piped_producer: bool,
    redirect_exhausted: bool,
    exact_work_used: bool,
    base_work_limited: bool,
}

/// Decide sobre un comando completo, tal como lo pidió el agente.
///
/// A.4 (red de seguridad con veto) y T-22c-2b-1 D1 (tercera lectura con entrada por tubería):
/// 1. evalúa con el lexer nuevo (`LexMode::New`, sin entrada por tubería); si bloquea o el texto
///    es equivalente en el heredado (`is_legacy_equivalent`), termina;
/// 2. evalúa con `LexMode::New` y entrada por tubería (`piped_stdin = true`) en contexto propio
///    (`HostBudget` y `ClassifyCtx` separados); si la pasada exacta trabajó y se agotó el
///    recorrido de redirecciones o la pasada base quedó `limited` en cualquiera de los dos
///    contextos, repite una vez en modo solo base (`main`) y toma el máximo entre el respaldo y la
///    lectura con dos pasadas (o solo el respaldo si se agotó el recorrido); si bloquea, termina;
/// 3. evalúa con el lexer heredado (`LexMode::Legacy`) en contexto propio y **solo si el heredado
///    bloquea vale el heredado**. Los atajos que conceden (`Container::Disposable`,
///    `routine_cleanup`) no conceden si alguna de las lecturas posteriores bloquea.
pub fn check_command(command: &str) -> HostVerdict {
    let first = check_command_with_options_full(command, LexMode::New, false, false);
    if matches!(first.verdict, HostVerdict::Deny(_)) || shell::is_legacy_equivalent(command) {
        return first.verdict;
    }
    if first.saw_piped_producer {
        #[cfg(test)]
        TEST_PIPED_READ_COUNT.with(|c| c.set(c.get() + 1));
        let piped = check_command_with_options_full(command, LexMode::New, true, false);
        if !piped.redirect_exhausted && matches!(piped.verdict, HostVerdict::Deny(_)) {
            return piped.verdict;
        }
        if piped.exact_work_used && (piped.redirect_exhausted || piped.base_work_limited) {
            #[cfg(test)]
            {
                TEST_PIPED_READ_COUNT.with(|c| c.set(c.get() + 1));
                TEST_PIPED_LAST_FALLBACK_REASON
                    .with(|c| c.set((piped.redirect_exhausted, piped.base_work_limited)));
            }
            let base = check_command_with_options_full(command, LexMode::New, true, true);
            if !base.redirect_exhausted && matches!(base.verdict, HostVerdict::Deny(_)) {
                return base.verdict;
            }
        }
    }
    let verdict_legacy = check_command_with_options(command, LexMode::Legacy, false);
    if matches!(verdict_legacy, HostVerdict::Deny(_)) {
        verdict_legacy
    } else {
        first.verdict
    }
}

/// Igual que [`check_command`], pero forzando la tercera lectura en modo solo base (`main`, solo tests).
#[cfg(test)]
pub(crate) fn check_command_base_only(command: &str) -> HostVerdict {
    let first = check_command_with_options_full(command, LexMode::New, false, false);
    if matches!(first.verdict, HostVerdict::Deny(_)) || shell::is_legacy_equivalent(command) {
        return first.verdict;
    }
    if first.saw_piped_producer {
        let base = check_command_with_options_full(command, LexMode::New, true, true);
        if !base.redirect_exhausted && matches!(base.verdict, HostVerdict::Deny(_)) {
            return base.verdict;
        }
    }
    let verdict_legacy = check_command_with_options(command, LexMode::Legacy, false);
    if matches!(verdict_legacy, HostVerdict::Deny(_)) {
        verdict_legacy
    } else {
        first.verdict
    }
}

#[cfg(test)]
pub(crate) fn check_command_with_mode(command: &str, mode: LexMode) -> HostVerdict {
    check_command_with_options(command, mode, false)
}

/// Evaluación completa de `host_guard` en un único modo léxico (`LexMode::New` incluyendo tercera
/// lectura y respaldo solo-base, o `LexMode::Legacy`), para tests de propiedades (T-22c-2b-3b-2 A4).
#[cfg(test)]
pub(crate) fn check_command_mode_full(command: &str, mode: LexMode) -> HostVerdict {
    if mode == LexMode::Legacy {
        return check_command_with_options(command, LexMode::Legacy, false);
    }
    let first = check_command_with_options_full(command, LexMode::New, false, false);
    if matches!(first.verdict, HostVerdict::Deny(_)) || !first.saw_piped_producer {
        return first.verdict;
    }
    let piped = check_command_with_options_full(command, LexMode::New, true, false);
    if !piped.redirect_exhausted && matches!(piped.verdict, HostVerdict::Deny(_)) {
        return piped.verdict;
    }
    if piped.exact_work_used && (piped.redirect_exhausted || piped.base_work_limited) {
        let base = check_command_with_options_full(command, LexMode::New, true, true);
        if !base.redirect_exhausted && matches!(base.verdict, HostVerdict::Deny(_)) {
            return base.verdict;
        }
    }
    first.verdict
}

pub(crate) fn check_command_with_options(
    command: &str,
    mode: LexMode,
    piped_stdin: bool,
) -> HostVerdict {
    check_command_with_options_full(command, mode, piped_stdin, false).verdict
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn check_command_with_options_tracked(
    command: &str,
    mode: LexMode,
    piped_stdin: bool,
) -> (HostVerdict, bool, bool) {
    let out = check_command_with_options_full(command, mode, piped_stdin, false);
    (out.verdict, out.saw_piped_producer, out.redirect_exhausted)
}

fn check_command_with_options_full(
    command: &str,
    mode: LexMode,
    piped_stdin: bool,
    piped_base_only: bool,
) -> CheckOutcome {
    let mut budget = if piped_stdin && piped_base_only {
        HostBudget::new_with_piped_base_only(command.len(), mode)
    } else {
        HostBudget::new(command.len(), mode, piped_stdin)
    };
    let mut classify_ctx = if piped_stdin && piped_base_only {
        ClassifyCtx::new_with_piped_base_only(command.len(), mode)
    } else {
        ClassifyCtx::new_with_options(command.len(), mode, piped_stdin)
    };
    let verdict = check_command_depth(command, 0, &mut budget, &mut classify_ctx);
    let saw_piped_producer = budget.saw_piped_producer || classify_ctx.saw_piped_producer();
    let redirect_exhausted =
        budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted();
    let exact_work_used = budget.exact_work_used() || classify_ctx.exact_work_used();
    let base_work_limited = budget.is_base_work_limited() || classify_ctx.is_base_work_limited();
    CheckOutcome {
        verdict,
        saw_piped_producer,
        redirect_exhausted,
        exact_work_used,
        base_work_limited,
    }
}

fn check_command_depth(
    command: &str,
    depth: usize,
    budget: &mut HostBudget,
    classify_ctx: &mut ClassifyCtx,
) -> HostVerdict {
    if budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted() {
        return HostVerdict::Allow;
    }
    if depth > MAX_NESTED_DEPTH {
        return HostVerdict::Deny(NESTED_DEPTH_EXHAUSTED_REASON.to_owned());
    }
    if classify_ctx.is_exhausted() || !budget.consume(HOST_CALL_COST.saturating_add(command.len()))
    {
        return HostVerdict::Deny(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mode = budget.lex_mode;
    let piped_mode = budget.piped_eval_mode();
    let parsed = shell::parse_for_eval(
        command,
        mode,
        piped_mode,
        budget.input_bytes,
        &mut budget.synthetic_work,
        &mut budget.synthetic_exact_work,
    );
    budget.note_parsed(&parsed);
    check_parsed_depth(command, &parsed, depth, budget, classify_ctx)
}

/// Evalúa un [`shell::Parsed`] ya armado en la guarda del host (solo tests, C2).
#[cfg(test)]
pub(crate) fn check_parsed_for_test(command: &str, parsed: &shell::Parsed) -> HostVerdict {
    let mut budget = HostBudget::new(command.len(), LexMode::New, true);
    let mut classify_ctx = ClassifyCtx::new_with_options(command.len(), LexMode::New, true);
    let verdict = check_parsed_depth(command, parsed, 0, &mut budget, &mut classify_ctx);
    assert!(
        !budget.is_redirect_scan_exhausted() && !classify_ctx.is_redirect_scan_exhausted(),
        "check_parsed_for_test agotó redirect_scan en {command:?}"
    );
    verdict
}

fn check_parsed_depth(
    command: &str,
    parsed: &shell::Parsed,
    depth: usize,
    budget: &mut HostBudget,
    classify_ctx: &mut ClassifyCtx,
) -> HostVerdict {
    let mode = budget.lex_mode;
    if parsed.truncated || parsed.redir_weak_overflow {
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
    let level_dir_state = dir_state_for_commands(&parsed.commands, &norms, classify_ctx);
    classify_ctx.with_dir_state(level_dir_state, |classify_ctx| {
        if !parsed.ambiguous
            && let [only] = parsed.commands.as_slice()
            && norms[0].expanded.is_empty()
            && container(
                &only.words,
                &only.words_assign_kind,
                &only.words_quoted,
                mode,
            ) == Some(Container::Disposable)
        {
            let rfloor = redirect_floor(&only.redirects, classify_ctx);
            let afloor = argv_secret_floor_words(&only.words, depth, classify_ctx);
            if classify_ctx.is_exhausted() {
                return HostVerdict::Deny(BUDGET_EXHAUSTED_REASON.to_owned());
            }
            for floor in [rfloor, afloor].into_iter().flatten() {
                if floor.class == RiskClass::R3 {
                    return HostVerdict::Deny(format!(
                        "R3 ({}): {}",
                        floor.reason.as_str(),
                        short(&floor.subject)
                    ));
                }
            }
            return HostVerdict::Allow;
        }
        let download_hit = match mode {
            LexMode::Legacy => download_and_execute_legacy(command),
            LexMode::New => download_and_execute(command, parsed, budget),
        };
        if budget.is_redirect_scan_exhausted() {
            return HostVerdict::Allow;
        }
        if let Some(reason) = download_hit {
            return HostVerdict::Deny(reason);
        }
        let mut unknown_text = Vec::new();
        if let Some(verdict) = visit_commands_in_exec_order(
            parsed,
            &norms,
            budget,
            &mut |idx, allow_cwd_update, budget| {
                let cmd = &parsed.commands[idx];
                let norm = &norms[idx];
                if !budget.charge_redirect_scan(&cmd.redirects)
                    || classify_ctx.is_redirect_scan_exhausted()
                {
                    return Some(HostVerdict::Allow);
                }
                if let Some(reason) = track_and_check_symlinks(
                    &cmd.words,
                    &cmd.words_assign_kind,
                    &cmd.words_quoted,
                    norm,
                    allow_cwd_update,
                    cmd.parent_builtin,
                    budget,
                ) {
                    return Some(HostVerdict::Deny(reason));
                }
                let allow_eval_cwd = allow_cwd_update
                    && (budget.lex_mode != LexMode::New
                        || cmd.parent_builtin.is_some_and(|pb| {
                            cmd.words.get(pb.idx as usize).map(String::as_str) == Some("eval")
                        }));
                let prev_eval_cwd = (budget.lex_mode == LexMode::New
                    && allow_cwd_update
                    && cmd.parent_builtin.is_some_and(|pb| {
                        !pb.certain
                            && cmd.words.get(pb.idx as usize).map(String::as_str) == Some("eval")
                    }))
                .then(|| budget.save_cwd_state());
                let any_expanded = !norm.expanded.is_empty();
                let res = budget.with_isolated_cwd_if(!allow_eval_cwd, |budget| {
                    if let Some(reason) = check_single_reading(
                        &cmd.words,
                        &cmd.words_assign_kind,
                        &cmd.words_quoted,
                        &cmd.redirects,
                        any_expanded,
                        parsed.ambiguous,
                        depth,
                        budget,
                        classify_ctx,
                        &mut unknown_text,
                    ) {
                        return Some(HostVerdict::Deny(reason));
                    }
                    if budget.is_redirect_scan_exhausted()
                        || classify_ctx.is_redirect_scan_exhausted()
                    {
                        return Some(HostVerdict::Allow);
                    }
                    for exp in &norm.expanded {
                        if let Some(reason) = check_single_reading(
                            exp,
                            &[],
                            &[],
                            &cmd.redirects,
                            true,
                            parsed.ambiguous,
                            depth,
                            budget,
                            classify_ctx,
                            &mut unknown_text,
                        ) {
                            return Some(HostVerdict::Deny(reason));
                        }
                        if budget.is_redirect_scan_exhausted()
                            || classify_ctx.is_redirect_scan_exhausted()
                        {
                            return Some(HostVerdict::Allow);
                        }
                    }
                    None
                });
                if res.is_none()
                    && let Some(prev) = prev_eval_cwd
                    && budget.merge_saved_cwd_state(prev).is_err()
                {
                    return Some(HostVerdict::Deny(BUDGET_EXHAUSTED_REASON.to_owned()));
                }
                res
            },
        ) {
            return verdict;
        }
        if budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted() {
            return HostVerdict::Allow;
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
    })
}

#[allow(clippy::too_many_arguments)]
fn check_single_reading(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    redirects: &[Redirect],
    force_unknown_text: bool,
    ambiguous: bool,
    depth: usize,
    budget: &mut HostBudget,
    classify_ctx: &mut ClassifyCtx,
    unknown_text: &mut Vec<String>,
) -> Option<String> {
    if !budget.charge_redirect_scan(redirects) || classify_ctx.is_redirect_scan_exhausted() {
        return None;
    }
    if words.first().map(String::as_str) == Some(TRUNCATED_SENTINEL) {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    if classify_ctx.is_exhausted()
        || !budget.consume(HOST_CALL_COST.saturating_add(words_byte_len(words)))
    {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mode = budget.lex_mode;
    let (u0, u1) =
        strip_wrappers_detail_readings_with_assigns(words, assign_kinds, words_quoted, mode);
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        if budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted() {
            return None;
        }
        if u.words
            .first()
            .is_some_and(|w| w.contains(char::is_whitespace))
            && let HostVerdict::Deny(reason) = budget.with_isolated_cwd(|budget| {
                check_command_depth(&u.words.join(" "), depth + 1, budget, classify_ctx)
            })
        {
            return Some(reason);
        }
        if budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted() {
            return None;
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
                if budget.is_redirect_scan_exhausted() || classify_ctx.is_redirect_scan_exhausted()
                {
                    return None;
                }
                if r.op == RedirectOp::HereString {
                    if r.synthetic
                        && !budget.consume(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST))
                    {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    let verdict = budget.with_isolated_cwd(|budget| {
                        budget.with_exact_only(r.exact_only, |budget| {
                            classify_ctx.with_exact_only(r.exact_only, |classify_ctx| {
                                check_command_depth(&r.target, depth + 1, budget, classify_ctx)
                            })
                        })
                    });
                    if let HostVerdict::Deny(reason) = verdict {
                        return Some(reason);
                    }
                }
            }
        }
        if let Some(reason) = xargs_recursive_rm(words, u.words) {
            return Some(reason);
        }
    }
    if let Some(Container::Escapes(reason)) = container(words, assign_kinds, words_quoted, mode) {
        return Some(reason);
    }
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        if let Some(reason) = host_rule_unwrapped(u, redirects, depth, budget) {
            return Some(reason);
        }
        if budget.is_redirect_scan_exhausted() {
            return None;
        }
    }
    // Un script entre comillas (`sh -c "curl … | sh"`, también dentro de un contenedor
    // con red, o en `--flag="curl … | sh"`) o en un destino/here-string real se revisa como texto
    // (D2.4; los here-strings sintéticos se ignoran aquí, T-22c-2b-1 D3).
    for w in words
        .iter()
        .chain(
            redirects
                .iter()
                .filter(|r| !r.synthetic && !r.is_fd_dup())
                .map(|r| &r.target),
        )
        .filter(|w| w.contains(char::is_whitespace))
    {
        if budget.is_redirect_scan_exhausted() {
            return None;
        }
        if let Some(reason) = download_and_execute_text(w, mode, budget).or_else(|| {
            w.split_once('=')
                .filter(|(lhs, rhs)| lhs.starts_with('-') && rhs.contains(char::is_whitespace))
                .and_then(|(_, rhs)| download_and_execute_text(rhs, mode, budget))
        }) {
            return Some(reason);
        }
    }
    if budget.is_redirect_scan_exhausted() {
        return None;
    }
    let (class, has_r3_floor) = classify_command_ctx_with_floor_and_assigns(
        words,
        assign_kinds,
        words_quoted,
        redirects,
        classify_ctx,
    );
    if classify_ctx.is_redirect_scan_exhausted() {
        return None;
    }
    if classify_ctx.is_exhausted() {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    if class.class == RiskClass::R3
        && (ambiguous
            || !routine_cleanup(words, assign_kinds, words_quoted, mode)
            || has_r3_floor
            || class.reason == crate::RiskReason::Secrets)
    {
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

/// Reglas propias de la guarda del host en posición de comando (también tras `sudo`, `env`,
/// `xargs`, `command`, `exec`, dentro de `bash -c '…'`, `eval`, `docker exec` o en here-strings
/// reales/sintéticos hacia un shell):
/// - variables o expansiones en posición de comando (`$CMD`, `${CMD}`, `$(…)`);
/// - `pkill` y `killall` por nombre/patrón (L-1140);
/// - destrucción de Postgres o contenedores/volúmenes compartidos (`dropdb`, `psql` con
///   `DROP DATABASE`, `docker rm -fv`, `docker volume rm`, `docker rm` sobre contenedores
///   protegidos, `docker exec …`);
/// - `aws`/`gcloud`/`az`/`kubectl` salvo `--version`/`version`/`help`/`--help`.
fn hash_redirect(r: &Redirect, h: &mut DefaultHasher) {
    r.fd.hash(h);
    r.op.as_str().hash(h);
    r.target.hash(h);
    if let Some(hd) = &r.heredoc {
        true.hash(h);
        hd.body.hash(h);
        hd.quoted.hash(h);
    } else {
        false.hash(h);
    }
    r.synthetic.hash(h);
    r.exact_only.hash(h);
    r.process_sub.hash(h);
}

fn host_rule_cache_key(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    budget: &HostBudget,
) -> u64 {
    let mut h = DefaultHasher::new();
    words.hash(&mut h);
    redirects.len().hash(&mut h);
    for r in redirects {
        hash_redirect(r, &mut h);
    }
    depth.hash(&mut h);
    budget.in_exact_only.hash(&mut h);
    budget.in_find_exec.hash(&mut h);
    budget.symlink_state_version.hash(&mut h);
    h.finish()
}

fn host_rule(
    words: &[String],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if !budget.charge_redirect_scan(redirects) {
        return None;
    }
    if depth > MAX_NESTED_DEPTH {
        return Some(NESTED_DEPTH_EXHAUSTED_REASON.to_owned());
    }
    let version_before = budget.symlink_state_version;
    let cache_key = host_rule_cache_key(words, redirects, depth, budget);
    if budget.host_rule_safe.contains(&cache_key) {
        return None;
    }
    if !budget.consume(HOST_CALL_COST.saturating_add(words_byte_len(words))) {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let norm = normalize_env_split_readings(words, false, budget.lex_mode);
    if norm.exhausted {
        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
    }
    // `host_rule` solo se invoca para comandos en subprocesos externos (`rtk`, `flock`,
    // `find -exec`, `watch`, `docker exec`/`run`): nunca mutan `$PWD` del padre (RH-16 r6 B4).
    let res = budget.with_isolated_cwd(|budget| {
        if let Some(reason) = track_and_check_symlinks(words, &[], &[], &norm, false, None, budget)
        {
            return Some(reason);
        }
        host_rule_with_norm(words, &[], &[], &norm, redirects, depth, budget)
    });
    if res.is_none()
        && !budget.is_redirect_scan_exhausted()
        && budget.symlink_state_version == version_before
        && budget.host_rule_safe.len() < 4096
    {
        budget.host_rule_safe.insert(cache_key);
    }
    res
}

fn host_rule_with_norm(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    norm: &EnvSplitReadings,
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if let Some(hit) = host_rule_single(words, assign_kinds, words_quoted, redirects, depth, budget)
    {
        return Some(hit);
    }
    if budget.is_redirect_scan_exhausted() {
        return None;
    }
    for exp in &norm.expanded {
        if let Some(hit) = host_rule_single(exp, &[], &[], redirects, depth, budget) {
            return Some(hit);
        }
        if budget.is_redirect_scan_exhausted() {
            return None;
        }
    }
    None
}

fn host_rule_single(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if !budget.charge_redirect_scan(redirects) {
        return None;
    }
    let (u0, u1) = strip_wrappers_detail_readings_with_assigns(
        words,
        assign_kinds,
        words_quoted,
        budget.lex_mode,
    );
    for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
        if let Some(hit) = host_rule_unwrapped(u, redirects, depth, budget) {
            return Some(hit);
        }
        if budget.is_redirect_scan_exhausted() {
            return None;
        }
    }
    None
}

fn host_rule_in_text(
    text: &str,
    inherited_redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if !budget.charge_redirect_scan(inherited_redirects) {
        return None;
    }
    if !budget.consume(HOST_CALL_COST.saturating_add(text.len())) {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let piped_mode = budget.piped_eval_mode();
    let mut parsed = shell::parse_for_eval(
        text,
        budget.lex_mode,
        piped_mode,
        budget.input_bytes,
        &mut budget.synthetic_work,
        &mut budget.synthetic_exact_work,
    );
    budget.note_parsed(&parsed);
    if parsed.truncated || parsed.redir_weak_overflow {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    if !inherited_redirects.is_empty() {
        if shell::inherited_redirects_exceed_cap(
            parsed.commands.len(),
            inherited_redirects,
            budget.input_bytes,
            &mut budget.inherited_redirect_bytes,
        ) {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        }
        if parsed.commands.is_empty() {
            parsed.commands.push(SimpleCommand {
                words: Vec::new(),
                redirects: inherited_redirects.to_vec(),
                terminator: Terminator::End,
                piped_to_next: false,
                piped_base: false,
                in_background: false,
                group: None,
                cwd_group: None,
                stage: None,
                deferred_scope: None,
                parent_builtin: None,
                words_assign_kind: Vec::new(),
                words_quoted: Vec::new(),
                pass_id: 0,
            });
        } else {
            for cmd in &mut parsed.commands {
                cmd.redirects.extend_from_slice(inherited_redirects);
            }
        }
    }
    let norms: Vec<EnvSplitReadings> = parsed
        .commands
        .iter()
        .map(|cmd| normalize_env_split_readings(&cmd.words, false, budget.lex_mode))
        .collect();
    if norms.iter().any(|n| n.exhausted) {
        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
    }
    visit_commands_in_exec_order(
        &parsed,
        &norms,
        budget,
        &mut |idx, allow_cwd_update, budget| {
            let inner = &parsed.commands[idx];
            let norm = &norms[idx];
            if budget.is_redirect_scan_exhausted() {
                return Some(None);
            }
            if let Some(reason) = track_and_check_symlinks(
                &inner.words,
                &inner.words_assign_kind,
                &inner.words_quoted,
                norm,
                allow_cwd_update,
                inner.parent_builtin,
                budget,
            ) {
                return Some(Some(reason));
            }
            if depth + 1 > MAX_NESTED_DEPTH {
                return Some(Some(NESTED_DEPTH_EXHAUSTED_REASON.to_owned()));
            }
            if !budget.consume(HOST_CALL_COST.saturating_add(words_byte_len(&inner.words))) {
                return Some(Some(BUDGET_EXHAUSTED_REASON.to_owned()));
            }
            let allow_eval_cwd = allow_cwd_update
                && (budget.lex_mode != LexMode::New
                    || inner.parent_builtin.is_some_and(|pb| {
                        inner.words.get(pb.idx as usize).map(String::as_str) == Some("eval")
                    }));
            let prev_eval_cwd = (budget.lex_mode == LexMode::New
                && allow_cwd_update
                && inner.parent_builtin.is_some_and(|pb| {
                    !pb.certain
                        && inner.words.get(pb.idx as usize).map(String::as_str) == Some("eval")
                }))
            .then(|| budget.save_cwd_state());
            let res = budget
                .with_isolated_cwd_if(!allow_eval_cwd, |budget| {
                    host_rule_with_norm(
                        &inner.words,
                        &inner.words_assign_kind,
                        &inner.words_quoted,
                        norm,
                        &inner.redirects,
                        depth + 1,
                        budget,
                    )
                })
                .map(Some);
            if res.is_none()
                && let Some(prev) = prev_eval_cwd
                && budget.merge_saved_cwd_state(prev).is_err()
            {
                return Some(Some(BUDGET_EXHAUSTED_REASON.to_owned()));
            }
            res
        },
    )
    .flatten()
}

fn host_rule_unwrapped(
    unwrapped: &Unwrapped<'_>,
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if !unwrapped.chdir_dirs.is_empty() {
        return match budget.with_chdir_dirs(&unwrapped.chdir_dirs, |budget| {
            host_rule_unwrapped_body(unwrapped, redirects, depth, budget)
        }) {
            Ok(res) => res,
            Err(()) => Some(BUDGET_EXHAUSTED_REASON.to_owned()),
        };
    }
    host_rule_unwrapped_body(unwrapped, redirects, depth, budget)
}

fn host_rule_unwrapped_body(
    unwrapped: &Unwrapped<'_>,
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if !budget.charge_redirect_scan(redirects) {
        return None;
    }
    let Some(first) = unwrapped.words.first() else {
        if unwrapped.spawns_shell_when_empty {
            for r in redirects {
                if budget.is_redirect_scan_exhausted() {
                    return None;
                }
                if r.op == RedirectOp::HereString {
                    if r.synthetic
                        && !budget.consume(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST))
                    {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    let prev_cwd = budget.save_cwd_state();
                    let hit = budget.with_exact_only(r.exact_only, |budget| {
                        host_rule_in_text(&r.target, &[], depth, budget)
                    });
                    budget.restore_cwd_state(prev_cwd);
                    if let Some(hit) = hit {
                        return Some(hit);
                    }
                }
            }
        }
        return None;
    };
    // Solo en `LexMode::New`: `parse_legacy` quita comillas de `$'…'`/`$"…"` y produce `"$claude"`,
    // rompiendo monotonía con redirecciones prefijas (B1). En `New`, toda expansión real conserva
    // `$`/`$(...)` y `$'…'` ya está desencapsulado.
    if budget.lex_mode == LexMode::New && has_cmd_expansion(first) {
        return Some(format!(
            "variable o expansión en posición de comando (`{}`) está bloqueada en el host; \
             usa un ejecutable literal",
            short(first)
        ));
    }
    if budget.in_find_exec && first.contains("{}") {
        return Some(format!(
            "`find -exec` con `{}` en posición de comando está bloqueado en el host; \
             usa un ejecutable literal",
            short(first)
        ));
    }
    let program = first.rsplit('/').next().unwrap_or(first);
    let program_lower = program.to_ascii_lowercase();
    let args: Vec<&str> = unwrapped.words[1..].iter().map(String::as_str).collect();
    if SHELLS.contains(&program_lower.as_str()) || program_lower == "eval" {
        if program_lower == "eval" {
            let has_bad_flag = args
                .first()
                .is_some_and(|a| a.starts_with('-') && a.len() > 1 && *a != "--");
            let eval_args = if args.first() == Some(&"--") {
                &args[1..]
            } else {
                &args[..]
            };
            let isolate_eval = unwrapped.external_wrapper || first != "eval" || has_bad_flag;
            return budget.with_isolated_cwd_if(isolate_eval, |budget| {
                host_rule_in_text(&eval_args.join(" "), redirects, depth, budget)
            });
        }
        let scripts = shell_inline_scripts(&program_lower, &args);
        if !scripts.is_empty() {
            let hit = budget.with_isolated_cwd(|budget| {
                for script in scripts {
                    if let Some(hit) = host_rule_in_text(script, &[], depth, budget) {
                        return Some(hit);
                    }
                    if budget.is_redirect_scan_exhausted() {
                        return None;
                    }
                }
                None
            });
            if hit.is_some() || budget.is_redirect_scan_exhausted() {
                return hit;
            }
        }
        for r in redirects {
            if budget.is_redirect_scan_exhausted() {
                return None;
            }
            if r.op == RedirectOp::HereString {
                if r.synthetic
                    && !budget.consume(r.target.len().saturating_add(SYNTHETIC_EVAL_BASE_COST))
                {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                let prev_cwd = budget.save_cwd_state();
                let hit = budget.with_exact_only(r.exact_only, |budget| {
                    host_rule_in_text(&r.target, &[], depth, budget)
                });
                budget.restore_cwd_state(prev_cwd);
                if let Some(hit) = hit {
                    return Some(hit);
                }
            }
        }
        return None;
    }
    if program_lower == "rtk" {
        let (rtk_cmd, _) = unwrap_rtk(&args);
        return match rtk_cmd {
            RtkCommand::Exec(inner) => unwrap_exec_chain(inner, redirects, depth, budget),
            RtkCommand::Shell(script) => {
                let prev_cwd = budget.save_cwd_state();
                let hit = host_rule_in_text(script, &[], depth, budget);
                budget.restore_cwd_state(prev_cwd);
                hit
            }
            RtkCommand::ReadOnly | RtkCommand::Other => None,
        };
    }
    if program_lower == "flock" {
        return match unwrap_flock(&args) {
            FlockCommand::Exec(inner) => unwrap_exec_chain(inner, redirects, depth, budget),
            FlockCommand::Shell(script) => {
                let prev_cwd = budget.save_cwd_state();
                let hit = host_rule_in_text(script, &[], depth, budget);
                budget.restore_cwd_state(prev_cwd);
                hit
            }
            FlockCommand::None => None,
        };
    }
    if program_lower == "find" {
        return find_exec_host_rule(&args, redirects, depth, budget);
    }
    if program_lower == "watch" {
        return watch_host_rule(&args, redirects, depth, budget);
    }
    if program_lower == "tar" {
        return tar_exec_commands(&args).into_iter().find_map(|cmd| {
            budget.with_isolated_cwd(|budget| host_rule_in_text(cmd, &[], depth, budget))
        });
    }
    if matches!(program_lower.as_str(), "pkill" | "killall") {
        return Some(format!(
            "`{program}` por nombre/patrón está bloqueado en el host (L-1140); usa `kill <pid>` \
             con el PID numérico explícito"
        ));
    }
    if program_lower == "dropdb" {
        return Some(
            "`dropdb` destruye bases de datos y está bloqueado en el host; usa un contenedor \
             desechable propio"
                .to_owned(),
        );
    }
    if program_lower == "psql" && has_drop_database(&args, redirects) {
        return Some(
            "`psql` con `DROP DATABASE` está bloqueado en el host; usa un contenedor desechable \
             propio"
                .to_owned(),
        );
    }
    if matches!(program_lower.as_str(), "docker-compose" | "podman-compose")
        && let Some(hit) =
            check_docker_compose(&args, &unwrapped.env_assigns, redirects, depth, budget)
    {
        return Some(hit);
    }
    if matches!(program_lower.as_str(), "docker" | "podman" | "nerdctl")
        && let Some(hit) = docker_destructive_or_exec(
            program_lower.as_str(),
            &args,
            &unwrapped.env_assigns,
            redirects,
            depth,
            budget,
        )
    {
        return Some(hit);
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

/// Desenvuelve cadenas planas de `rtk`/`flock` en un bucle acotado sin incrementar `depth`
/// por cada salto `Exec` (así `rtk rtk ×8 :` o `rtk proxy ×6 find -exec` no chocan con
/// `MAX_NESTED_DEPTH = 6`, mientras cadenas enormes fallan cerrado sin desbordar la pila).
fn unwrap_exec_chain<'a>(
    mut current: &'a [&'a str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const MAX_WRAPPER_HOPS: usize = 64;
    for _ in 0..MAX_WRAPPER_HOPS {
        let &first = current.first()?;
        if !budget.consume(HOST_CALL_COST) {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        }
        let prog = first.rsplit('/').next().unwrap_or(first);
        if prog.eq_ignore_ascii_case("rtk") {
            let (rtk_cmd, _) = unwrap_rtk(&current[1..]);
            match rtk_cmd {
                RtkCommand::Exec(next) => {
                    current = next;
                    continue;
                }
                RtkCommand::Shell(script) => {
                    let prev_cwd = budget.save_cwd_state();
                    let hit = host_rule_in_text(script, &[], depth, budget);
                    budget.restore_cwd_state(prev_cwd);
                    return hit;
                }
                RtkCommand::ReadOnly | RtkCommand::Other => return None,
            }
        }
        if prog.eq_ignore_ascii_case("flock") {
            match unwrap_flock(&current[1..]) {
                FlockCommand::Exec(next) => {
                    current = next;
                    continue;
                }
                FlockCommand::Shell(script) => {
                    let prev_cwd = budget.save_cwd_state();
                    let hit = host_rule_in_text(script, &[], depth, budget);
                    budget.restore_cwd_state(prev_cwd);
                    return hit;
                }
                FlockCommand::None => return None,
            }
        }
        let owned: Vec<String> = current.iter().map(|s| (*s).to_owned()).collect();
        return host_rule(&owned, redirects, depth, budget);
    }
    Some(NESTED_DEPTH_EXHAUSTED_REASON.to_owned())
}

/// Extrae scripts en línea de `sh`/`bash`/`zsh`/`dash`/`ksh`/`fish`:
/// - POSIX (`-c`, `-lc`, `-c --`, `-c -u`, `-o pipefail -c`, `-O extglob -c`, `+O extglob -c`, etc.):
///   primer posicional tras opciones;
/// - `fish`: `-c`/`--command[=]` y `-C`/`--init-command[=]` (pueden repetirse), saltando flags
///   con valor (`-d`/`--debug`, `-o`/`--debug-output`, `-f`/`--features`, `-p`/`--profile`).
fn shell_inline_scripts<'a>(program_lower: &str, args: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    if program_lower == "fish" {
        const FISH_VALUE_FLAGS: &[&str] = &[
            "-d",
            "--debug",
            "-o",
            "--debug-output",
            "-f",
            "--features",
            "-p",
            "--profile",
            "--profile-startup",
        ];
        let mut init_cmds = Vec::new();
        let mut run_cmds = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i];
            if arg == "--" {
                break;
            }
            if let Some(cmd) = arg.strip_prefix("--init-command=") {
                init_cmds.push(cmd);
                i += 1;
            } else if let Some(cmd) = arg.strip_prefix("--command=") {
                run_cmds.push(cmd);
                i += 1;
            } else if matches!(arg, "-c" | "--command" | "-C" | "--init-command") {
                let target = if matches!(arg, "-C" | "--init-command") {
                    &mut init_cmds
                } else {
                    &mut run_cmds
                };
                if let Some(&next) = args.get(i + 1) {
                    if next == "--" {
                        if let Some(&after) = args.get(i + 2) {
                            target.push(after);
                        }
                        i += 3;
                    } else {
                        target.push(next);
                        i += 2;
                    }
                } else {
                    i += 1;
                }
            } else if FISH_VALUE_FLAGS.contains(&arg) {
                i += 2;
            } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                let shorts = &arg[1..];
                let mut advance = 1usize;
                for (idx, ch) in shorts.char_indices() {
                    let rest = &shorts[idx + ch.len_utf8()..];
                    if matches!(ch, 'c' | 'C') {
                        let target = if ch == 'C' {
                            &mut init_cmds
                        } else {
                            &mut run_cmds
                        };
                        if !rest.is_empty() {
                            target.push(rest);
                        } else if let Some(&next) = args.get(i + 1) {
                            if next == "--" {
                                if let Some(&after) = args.get(i + 2) {
                                    target.push(after);
                                }
                                advance = 3;
                            } else {
                                target.push(next);
                                advance = 2;
                            }
                        }
                        break;
                    }
                    if matches!(ch, 'd' | 'o' | 'f' | 'p') {
                        if rest.is_empty() {
                            advance = 2;
                        }
                        break;
                    }
                }
                i += advance;
            } else if arg.starts_with("--") {
                i += 1;
            } else {
                break;
            }
        }
        init_cmds.extend(run_cmds);
        return init_cmds;
    }

    let mut i = 0;
    let mut saw_c = false;
    while i < args.len() {
        let arg = args[i];
        if arg == "--" {
            if saw_c && let Some(&next) = args.get(i + 1) {
                out.push(next);
            }
            break;
        }
        if matches!(arg, "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") {
            if arg[1..].contains('c') {
                saw_c = true;
            }
            let opt_args = arg[1..].bytes().filter(|&b| b == b'o' || b == b'O').count();
            i += 1 + opt_args;
            continue;
        }
        if arg.starts_with('+') && !arg.starts_with("++") {
            let opt_args = arg[1..].bytes().filter(|&b| b == b'o' || b == b'O').count();
            i += 1 + opt_args;
            continue;
        }
        if arg.starts_with("--") || arg.starts_with('+') {
            i += 1;
            continue;
        }
        if saw_c {
            out.push(arg);
        }
        break;
    }
    out
}

/// Inspecciona cada cláusula `-exec`/`-execdir`/`-ok`/`-okdir` de `find`.
fn find_exec_host_rule(
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i], "-exec" | "-execdir" | "-ok" | "-okdir") {
            let start = i + 1;
            let mut end = start;
            while end < args.len()
                && !matches!(args[end], ";" | "\\;")
                && !(args[end] == "+" && end > start && args[end - 1] == "{}")
            {
                end += 1;
            }
            let raw_owned: Vec<String> = args[start..end].iter().map(|a| (*a).to_owned()).collect();
            if !raw_owned.is_empty()
                && let Some(hit) = budget
                    .with_find_exec(|budget| host_rule(&raw_owned, redirects, depth + 1, budget))
            {
                return Some(hit);
            }
            if budget.is_redirect_scan_exhausted() {
                return None;
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    None
}

/// Desenvuelve `watch`: con `-x`/`--exec` ejecuta `argv` directo; sin ellos pasa el comando a `sh -c`.
fn watch_host_rule(
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const WATCH_VALUED: &[&str] = &["-n", "--interval"];
    let mut use_exec = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i];
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "--exec"
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('x'))
        {
            use_exec = true;
        }
        if WATCH_VALUED.contains(&arg) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let rest = &args[i..];
    if rest.is_empty() {
        return None;
    }
    let owned: Vec<String> = rest.iter().map(|s| (*s).to_owned()).collect();
    if let Some(hit) = host_rule(&owned, redirects, depth + 1, budget) {
        return Some(hit);
    }
    if budget.is_redirect_scan_exhausted() || use_exec {
        return None;
    }
    let prev_cwd = budget.save_cwd_state();
    let hit = host_rule_in_text(&rest.join(" "), &[], depth, budget);
    budget.restore_cwd_state(prev_cwd);
    hit
}

/// Detecta expansiones de variable/parámetro o sustituciones de comando (`$CMD`, `${CMD}`, `$(…)`,
/// `` `…` ``) en posición de comando (`argv[0]`).
fn has_cmd_expansion(word: &str) -> bool {
    has_var_expansion(word) || word.contains("$(") || word.contains('`')
}

/// Detecta expansiones de variable o parámetro (`$CMD`, `${CMD}`, `$1`, `$@`, etc.) dentro de una
/// palabra del shell.
fn has_var_expansion(word: &str) -> bool {
    let bytes = word.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'$'
            && let Some(&next) = bytes.get(i + 1)
            && (next.is_ascii_alphanumeric()
                || matches!(
                    next,
                    b'_' | b'{' | b'@' | b'*' | b'?' | b'#' | b'!' | b'-' | b'$'
                ))
        {
            return true;
        }
    }
    false
}

/// Detecta `DROP DATABASE` (sin distinguir mayúsculas, comentarios SQL `/*...*/`/`--...` ni
/// espacios repetidos) en argumentos o redirecciones/here-docs de `psql`.
fn has_drop_database(args: &[&str], redirects: &[Redirect]) -> bool {
    if args.iter().any(|a| contains_drop_database(a)) {
        return true;
    }
    redirects.iter().any(|r| {
        (!r.is_fd_dup() && contains_drop_database(&r.target))
            || r.heredoc
                .as_ref()
                .is_some_and(|hd| contains_drop_database(&hd.body))
    })
}

/// Reconoce un delimitador dollar-quote PostgreSQL (`$$` o `$tag$`) empezando en `start`.
/// Devuelve el índice inmediatamente posterior al `$` de cierre.
fn parse_dollar_quote_tag(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let mut j = start + 1;
    let first = *bytes.get(j)?;
    if first == b'$' {
        return Some(j + 1);
    }
    if !(first.is_ascii_alphabetic() || first == b'_' || first >= 0x80) {
        return None;
    }
    j += 1;
    while let Some(&b) = bytes.get(j) {
        if b == b'$' {
            return Some(j + 1);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80) {
            return None;
        }
        j += 1;
    }
    None
}

/// Reemplaza comentarios SQL (`/* ... */` anidados según PostgreSQL y `-- ... \n`) por un
/// espacio, respetando literales `'...'`, escape strings `E'...'` (`\'`), identificadores
/// `"..."` y bloques dollar-quoted `$$...$$`/`$tag$...$tag$` (RH-16 r3/r4 B5), para que ni
/// `DROP/*/*x*/*/DATABASE` ni `SELECT E'\'--'; DROP DATABASE` / `SELECT $$--$$; DROP DATABASE`
/// evadan la detección textual.
fn strip_sql_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            out.push(bytes[i] as char);
            out.push('\'');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push('\\');
                    i += 1;
                    if i < bytes.len() {
                        let ch = text[i..].chars().next().unwrap();
                        out.push(ch);
                        i += ch.len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    out.push('\'');
                    i += 1;
                    if bytes.get(i) == Some(&b'\'') {
                        out.push('\'');
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    let ch = text[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else if bytes[i] == b'\'' || bytes[i] == b'"' {
            let quote = bytes[i];
            out.push(quote as char);
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    out.push(quote as char);
                    i += 1;
                    if bytes.get(i) == Some(&quote) {
                        out.push(quote as char);
                        i += 1;
                    } else {
                        break;
                    }
                } else {
                    let ch = text[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else if bytes[i] == b'$'
            && let Some(tag_end) = parse_dollar_quote_tag(bytes, i)
        {
            let tag = &bytes[i..tag_end];
            out.push_str(&text[i..tag_end]);
            i = tag_end;
            while i < bytes.len() {
                if bytes[i..].starts_with(tag) {
                    out.push_str(&text[i..i + tag.len()]);
                    i += tag.len();
                    break;
                }
                let ch = text[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            out.push(' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn contains_drop_database(text: &str) -> bool {
    let cleaned = strip_sql_comments(text);
    let upper = cleaned.to_ascii_uppercase();
    let collapsed: String = upper.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.contains("DROP DATABASE")
}

fn flag_enables_volumes(arg: &str) -> bool {
    if arg == "--volumes" {
        return true;
    }
    if let Some(val) = arg.strip_prefix("--volumes=") {
        return !val.eq_ignore_ascii_case("false") && val != "0";
    }
    arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('v')
}

/// En `pflag` (`docker`/`compose`/`nerdctl`/`podman`), un grupo corto como `-itu`, `-Tu` o `-Dl`
/// consume el argumento siguiente cuando el primer flag con valor del grupo está al final.
fn pflag_short_takes_next(arg: &str, valued_shorts: &[char]) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return false;
    }
    let shorts = &arg[1..];
    if let Some((idx, ch)) = shorts
        .char_indices()
        .find(|&(_, c)| valued_shorts.contains(&c))
    {
        idx + ch.len_utf8() == shorts.len()
    } else {
        false
    }
}

/// Evalúa el comando interno de `docker run` / `docker compose run`, partiendo `--entrypoint` si
/// contiene espacios (como hace Compose con `shlex.Split`) y anteponiéndolo a `inner`.
fn check_container_entrypoint_and_inner(
    entrypoint: Option<&str>,
    inner: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    if depth >= MAX_NESTED_DEPTH {
        return None;
    }
    let mut inner_owned: Vec<String> = Vec::with_capacity(inner.len() + 1);
    if let Some(ep) = entrypoint
        && !ep.is_empty()
    {
        if ep.bytes().any(|b| b.is_ascii_whitespace()) {
            let ep_parsed = shell::parse_with_mode(ep, budget.lex_mode);
            if ep_parsed.truncated {
                return Some(LEXER_TRUNCATED_REASON.to_owned());
            }
            if ep_parsed.commands.len() > 1
                && let Some(hit) = budget
                    .with_isolated_cwd(|budget| host_rule_in_text(ep, redirects, depth, budget))
            {
                return Some(hit);
            }
            if let Some(first_cmd) = ep_parsed.commands.first() {
                inner_owned.extend(first_cmd.words.iter().cloned());
            } else {
                inner_owned.push(ep.to_owned());
            }
        } else {
            inner_owned.push(ep.to_owned());
        }
    }
    inner_owned.extend(inner.iter().map(|s| (*s).to_owned()));
    if inner_owned.is_empty() {
        return None;
    }
    host_rule(&inner_owned, redirects, depth + 1, budget)
}

/// Destrucción de Postgres o contenedores/volúmenes compartidos por `docker`/`podman`/`nerdctl`,
/// más inspección del comando interno de `docker exec` / `docker compose exec|run` / `docker run`
/// no desechable.
fn docker_destructive_or_exec(
    program_lower: &str,
    args: &[&str],
    env_assigns: &[(&str, &str)],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const GLOBAL_VALUE_FLAGS: &[&str] = &[
        "-H",
        "--host",
        "--context",
        "--config",
        "-l",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
        "-c",
        // nerdctl
        "-n",
        "--namespace",
        "--address",
        "--data-root",
        "--snapshotter",
        "--cgroup-manager",
        "--hosts-dir",
        // podman
        "--root",
        "--runroot",
        "--connection",
        "--url",
        "--storage-driver",
        "--storage-opt",
        "--tmpdir",
        "--identity",
    ];
    const GLOBAL_VALUED_SHORTS: &[char] = &['H', 'l', 'c', 'n'];
    let mut i = 0;
    while let Some(arg) = args.get(i).copied() {
        if arg == "--" {
            i += 1;
            break;
        }
        if GLOBAL_VALUE_FLAGS.contains(&arg) || pflag_short_takes_next(arg, GLOBAL_VALUED_SHORTS) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    let sub = args.get(i).copied()?.to_ascii_lowercase();
    let rest = &args[i + 1..];
    match sub.as_str() {
        "volume" => {
            let next = rest
                .iter()
                .copied()
                .find(|a| !a.starts_with('-'))
                .map(str::to_ascii_lowercase);
            // `docker volume rm`/`prune` sin opciones globales ya son R3 en el clasificador
            // (`rules::docker`); aquí cubrimos el alias `remove`, otros binarios (`podman`/
            // `nerdctl`) y opciones globales (`-c`, `--log-level`, etc.) que `rules::docker` no
            // salta.
            if next.as_deref() == Some("remove")
                || ((program_lower != "docker" || i > 0)
                    && matches!(next.as_deref(), Some("rm" | "prune")))
            {
                return Some(format!(
                    "borrar volúmenes de contenedores (`{program_lower} volume {}`) está bloqueado \
                     en el host",
                    next.as_deref().unwrap_or("rm")
                ));
            }
            None
        }
        "system" => {
            let next = rest
                .iter()
                .copied()
                .find(|a| !a.starts_with('-'))
                .map(str::to_ascii_lowercase);
            if next.as_deref() == Some("prune") && rest.iter().any(|a| flag_enables_volumes(a)) {
                return Some(format!(
                    "borrar volúmenes con `{program_lower} system prune --volumes` está bloqueado \
                     en el host"
                ));
            }
            None
        }
        "rm" | "remove" => check_docker_rm(rest),
        "container" => {
            let next_pos = rest.iter().position(|a| !a.starts_with('-'))?;
            let sub2 = rest[next_pos].to_ascii_lowercase();
            let rest2 = &rest[next_pos + 1..];
            match sub2.as_str() {
                "rm" | "remove" => check_docker_rm(rest2),
                "exec" => check_docker_exec(rest2, redirects, depth, budget),
                "run" => check_docker_run(program_lower, rest2, redirects, depth, budget),
                _ => None,
            }
        }
        "exec" => check_docker_exec(rest, redirects, depth, budget),
        "run" => check_docker_run(program_lower, rest, redirects, depth, budget),
        "compose" => check_docker_compose(rest, env_assigns, redirects, depth, budget),
        _ => None,
    }
}

fn check_docker_rm(args: &[&str]) -> Option<String> {
    let mut after_dd = false;
    let mut targets = Vec::new();
    for &arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            if flag_enables_volumes(arg) {
                return Some(
                    "borrar contenedores con volúmenes (`docker rm -v/-fv/--volumes`) está \
                     bloqueado en el host"
                        .to_owned(),
                );
            }
        } else {
            targets.push(arg);
        }
    }
    for target in targets {
        if is_protected_docker_target(target) {
            return Some(format!(
                "borrar el contenedor protegido `{}` está bloqueado en el host",
                short(target)
            ));
        }
    }
    None
}

/// Inspecciona el comando interno de `docker run` / `docker container run` cuando el contenedor
/// NO es desechable (`--rm --network none` sin escapes).
fn check_docker_run(
    program_lower: &str,
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    let mut full = Vec::with_capacity(args.len() + 2);
    full.push(program_lower.to_owned());
    full.push("run".to_owned());
    full.extend(args.iter().map(|s| (*s).to_owned()));
    if container_unwrapped(&full) == Some(Container::Disposable) {
        return None;
    }
    const RUN_VALUE_FLAGS: &[&str] = &[
        "-a",
        "--attach",
        "--add-host",
        "--annotation",
        "--blkio-weight",
        "--cap-add",
        "--cap-drop",
        "--cgroup-parent",
        "--cgroupns",
        "--cidfile",
        "--cpu-period",
        "--cpu-quota",
        "--cpu-rt-period",
        "--cpu-rt-runtime",
        "-c",
        "--cpu-shares",
        "--cpus",
        "--cpuset-cpus",
        "--cpuset-mems",
        "--detach-keys",
        "--device",
        "--device-cgroup-rule",
        "--device-read-bps",
        "--device-read-iops",
        "--device-write-bps",
        "--device-write-iops",
        "--dns",
        "--dns-option",
        "--dns-search",
        "--domainname",
        "--entrypoint",
        "-e",
        "--env",
        "--env-file",
        "--expose",
        "--gpus",
        "--group-add",
        "--health-cmd",
        "--health-interval",
        "--health-retries",
        "--health-start-interval",
        "--health-start-period",
        "--health-timeout",
        "-h",
        "--hostname",
        "--ip",
        "--ip6",
        "--ipc",
        "--isolation",
        "--kernel-memory",
        "-l",
        "--label",
        "--label-file",
        "--link",
        "--link-local-ip",
        "--log-driver",
        "--log-opt",
        "--mac-address",
        "-m",
        "--memory",
        "--memory-reservation",
        "--memory-swap",
        "--memory-swappiness",
        "--mount",
        "--name",
        "--net",
        "--network",
        "--network-alias",
        "--oom-score-adj",
        "--pid",
        "--pids-limit",
        "--platform",
        "-p",
        "--publish",
        "--pull",
        "--restart",
        "--runtime",
        "--security-opt",
        "--shm-size",
        "--stop-signal",
        "--stop-timeout",
        "--storage-opt",
        "--sysctl",
        "--tmpfs",
        "--ulimit",
        "-u",
        "--user",
        "--userns",
        "--uts",
        "-v",
        "--volume",
        "--volume-driver",
        "--volumes-from",
        "-w",
        "--workdir",
    ];
    const RUN_VALUED_SHORTS: &[char] = &['a', 'c', 'e', 'h', 'l', 'm', 'p', 'u', 'v', 'w'];
    let mut entrypoint: Option<&str> = None;
    let mut i = 0;
    while let Some(arg) = args.get(i).copied() {
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "--entrypoint" {
            entrypoint = args.get(i + 1).copied();
            i += 2;
        } else if let Some(ep) = arg.strip_prefix("--entrypoint=") {
            entrypoint = Some(ep);
            i += 1;
        } else if RUN_VALUE_FLAGS.contains(&arg) || pflag_short_takes_next(arg, RUN_VALUED_SHORTS) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    // `args[i]` es la imagen; lo que sigue es el comando interno (y `--entrypoint` precede como
    // `argv[0]` del contenedor).
    let inner = args.get(i + 1..).unwrap_or(&[]);
    check_container_entrypoint_and_inner(entrypoint, inner, redirects, depth, budget)
}

fn is_protected_docker_target(target: &str) -> bool {
    if has_cmd_expansion(target) {
        return true;
    }
    let t = target.trim_start_matches('/').to_ascii_lowercase();
    t.contains("postgres")
        || t.contains("pgdata")
        || t.contains("pg_data")
        || matches!(
            t.as_str(),
            "pg" | "db" | "agentkernel" | "beria" | "valenthir" | "vdag" | "ak-smoke"
        )
        || t.starts_with("pg-")
        || t.starts_with("pg_")
        || t.ends_with("-pg")
        || t.ends_with("_pg")
        || t.ends_with("-db")
        || t.ends_with("_db")
        || t.starts_with("agentkernel-")
        || t.starts_with("agentkernel_")
        || t.starts_with("beria-")
        || t.starts_with("beria_")
        || t.starts_with("valenthir-")
        || t.starts_with("valenthir_")
        || t.starts_with("vdag-")
        || t.starts_with("vdag_")
        || t.starts_with("ak-smoke-")
        || t.starts_with("ak-smoke_")
}

fn check_docker_exec(
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const EXEC_VALUE_FLAGS: &[&str] = &[
        "-u",
        "--user",
        "-w",
        "--workdir",
        "-e",
        "--env",
        "--env-file",
        "--detach-keys",
        "--index",
    ];
    const EXEC_VALUED_SHORTS: &[char] = &['u', 'w', 'e'];
    let mut i = 0;
    while let Some(arg) = args.get(i).copied() {
        if arg == "--" {
            i += 1;
            break;
        }
        if EXEC_VALUE_FLAGS.contains(&arg) || pflag_short_takes_next(arg, EXEC_VALUED_SHORTS) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    // `args[i]` es el contenedor/servicio; lo que sigue es el comando interno.
    let inner = args.get(i + 1..)?;
    if inner.is_empty() {
        return None;
    }
    let inner_owned: Vec<String> = inner.iter().map(|s| (*s).to_owned()).collect();
    host_rule(&inner_owned, redirects, depth + 1, budget)
}

fn check_docker_compose(
    args: &[&str],
    env_assigns: &[(&str, &str)],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const COMPOSE_VALUE_FLAGS: &[&str] = &[
        "-f",
        "--file",
        "--project-directory",
        "--env-file",
        "--profile",
        "--ansi",
        "--progress",
        "--parallel",
        "-c",
        "--context",
        "-H",
        "--host",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
    ];
    let mut projects: Vec<&str> = env_assigns
        .iter()
        .filter_map(|&(k, v)| (k == "COMPOSE_PROJECT_NAME").then_some(v))
        .collect();
    let mut sub_idx = None;
    let mut i = 0;
    while let Some(arg) = args.get(i).copied() {
        if arg == "--" {
            if sub_idx.is_none() && i + 1 < args.len() {
                sub_idx = Some(i + 1);
            }
            break;
        }
        if matches!(arg, "-p" | "--project-name") {
            projects.push(args.get(i + 1).copied().unwrap_or(""));
            i += 2;
        } else if let Some(p) = arg.strip_prefix("--project-name=") {
            projects.push(p);
            i += 1;
        } else if let Some(p) = arg.strip_prefix("-p") {
            projects.push(p.strip_prefix('=').unwrap_or(p));
            i += 1;
        } else if COMPOSE_VALUE_FLAGS.contains(&arg)
            || pflag_short_takes_next(arg, &['f', 'c', 'H'])
        {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            if sub_idx.is_none() {
                sub_idx = Some(i);
            }
            i += 1;
        }
    }
    let sub_pos = sub_idx?;
    let sub = args[sub_pos].to_ascii_lowercase();
    let sub_rest = &args[sub_pos + 1..];
    match sub.as_str() {
        "exec" => check_docker_exec(sub_rest, redirects, depth, budget),
        "run" => check_docker_compose_run(sub_rest, redirects, depth, budget),
        "down" => {
            if sub_rest.iter().any(|a| flag_enables_volumes(a)) {
                let own_ok = !projects.is_empty()
                    && projects.iter().all(|p| is_allowed_own_compose_project(p));
                if !own_ok {
                    return Some(
                        "`docker compose down -v` sobre un proyecto protegido, implícito o \
                         dinámico está bloqueado en el host; indica `-p <proyecto-propio>` literal"
                            .to_owned(),
                    );
                }
            }
            None
        }
        "rm" => check_docker_compose_rm(sub_rest, &projects),
        _ => None,
    }
}

fn check_docker_compose_run(
    args: &[&str],
    redirects: &[Redirect],
    depth: usize,
    budget: &mut HostBudget,
) -> Option<String> {
    const COMPOSE_RUN_VALUE_FLAGS: &[&str] = &[
        "-e",
        "--env",
        "--env-file",
        "-l",
        "--label",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--entrypoint",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--cap-add",
        "--cap-drop",
    ];
    const COMPOSE_RUN_VALUED_SHORTS: &[char] = &['e', 'l', 'u', 'w', 'v', 'p'];
    let mut entrypoint: Option<&str> = None;
    let mut i = 0;
    while let Some(arg) = args.get(i).copied() {
        if arg == "--" {
            i += 1;
            break;
        }
        if arg == "--entrypoint" {
            entrypoint = args.get(i + 1).copied();
            i += 2;
        } else if let Some(ep) = arg.strip_prefix("--entrypoint=") {
            entrypoint = Some(ep);
            i += 1;
        } else if COMPOSE_RUN_VALUE_FLAGS.contains(&arg)
            || pflag_short_takes_next(arg, COMPOSE_RUN_VALUED_SHORTS)
        {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    // `args[i]` es el servicio; lo que sigue es el comando interno (precedido por `--entrypoint`
    // si se especificó).
    let inner = args.get(i + 1..).unwrap_or(&[]);
    check_container_entrypoint_and_inner(entrypoint, inner, redirects, depth, budget)
}

fn check_docker_compose_rm(args: &[&str], projects: &[&str]) -> Option<String> {
    let mut after_dd = false;
    let mut services = Vec::new();
    for &arg in args {
        if !after_dd && arg == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            if flag_enables_volumes(arg) {
                return Some(
                    "borrar contenedores y volúmenes con `docker compose rm -v` está bloqueado en \
                     el host"
                        .to_owned(),
                );
            }
        } else {
            services.push(arg);
        }
    }
    if projects.iter().any(|p| !is_allowed_own_compose_project(p)) {
        return Some(
            "`docker compose rm` sobre un proyecto protegido o dinámico está bloqueado en el host"
                .to_owned(),
        );
    }
    if projects.is_empty() && services.is_empty() {
        return Some(
            "`docker compose rm` sin `-p <proyecto-propio>` ni servicios explícitos puede borrar \
             contenedores compartidos y está bloqueado en el host"
                .to_owned(),
        );
    }
    for svc in services {
        if is_protected_docker_target(svc) {
            return Some(format!(
                "`docker compose rm` sobre el servicio protegido `{}` está bloqueado en el host",
                short(svc)
            ));
        }
    }
    None
}

fn words_may_change_cwd(words: &[String]) -> bool {
    words.iter().any(|w| {
        let base = w.rsplit('/').next().unwrap_or(w);
        matches!(base, "cd" | "chdir" | "pushd" | "popd" | "eval")
    })
}

/// Índice de `coproc` al inicio de un comando (tras palabras de control de shell) y cantidad de
/// palabras que abren grupo compuesto antes de `coproc`.
fn coproc_prefix_info(words: &[String]) -> Option<(usize, usize)> {
    let mut openers_before = 0usize;
    for (idx, word) in words.iter().enumerate() {
        let w = word.as_str();
        if w == "coproc" {
            return Some((idx, openers_before));
        }
        if matches!(
            w,
            "{" | "if" | "while" | "until" | "for" | "select" | "case"
        ) {
            openers_before += 1;
            continue;
        }
        if matches!(w, "!" | "time" | "then" | "do" | "else" | "elif") {
            continue;
        }
        break;
    }
    None
}

fn cmd_has_simple_coproc(words: &[String]) -> bool {
    let Some((coproc_idx, _)) = coproc_prefix_info(words) else {
        return false;
    };
    let is_compound = |w: Option<&str>| {
        matches!(
            w,
            Some("{" | "if" | "while" | "until" | "for" | "select" | "case")
        )
    };
    !is_compound(words.get(coproc_idx + 1).map(String::as_str))
        && !is_compound(words.get(coproc_idx + 2).map(String::as_str))
}

/// Verdadero si un comando corre en subshell implícita (etapa de tubería, job en background `&` o
/// `coproc`), por lo que un `cd`/`pushd`/`popd` en él no modifica el directorio del padre
/// (RH-16 r4/r5/r6 B4).
fn cmd_isolates_cwd(
    cmd: &SimpleCommand,
    prev_piped: bool,
    pipe_stages: &[u32],
    lex_mode: LexMode,
) -> bool {
    cmd.in_background
        || matches!(
            cmd.terminator,
            Terminator::Pipe | Terminator::PipeAnd | Terminator::Amp
        )
        || cmd_has_simple_coproc(&cmd.words)
        || (lex_mode == LexMode::Legacy
            && (prev_piped
                || cmd.piped_to_next
                || coproc_prefix_info(&cmd.words).is_some()
                || cmd.stage.is_some_and(|st| {
                    pipe_stages.get(st.pipe_id as usize).copied().unwrap_or(0) > 1
                })))
}

/// Restaura `symlink_cwd`, `symlink_dir_stack` y `alt_symlink_cwds` al salir de subshells `(…)`,
/// funciones, `coproc`, grupos en tubería y grupos en background `&` sin perder los enlaces
/// creados en disco dentro del grupo (RH-16 r3–r12 B4). Solo se activa si el `Parsed` tiene al
/// menos un grupo aislado en `cwd_groups` y algún comando puede cambiar de directorio.
struct SubshellCwdTracker {
    active: bool,
    prev_group: Option<u32>,
    stack: Vec<(u32, SavedCwdState)>,
}

impl SubshellCwdTracker {
    fn is_active(parsed: &Parsed, norms: &[EnvSplitReadings]) -> bool {
        !parsed.cwd_groups.is_empty()
            && parsed.cwd_groups.iter().any(|g| g.isolated)
            && parsed.commands.iter().zip(norms).any(|(cmd, norm)| {
                words_may_change_cwd(&cmd.words)
                    || norm.expanded.iter().any(|e| words_may_change_cwd(e))
            })
    }

    fn new(active: bool) -> Self {
        Self {
            active,
            prev_group: None,
            stack: Vec::new(),
        }
    }

    fn sync(
        &mut self,
        group: Option<u32>,
        groups: &[shell::CwdGroupInfo],
        budget: &mut HostBudget,
    ) {
        if !self.active || group == self.prev_group {
            return;
        }
        self.prev_group = group;
        let mut target = Vec::new();
        let mut cur = group;
        while let Some(idx) = cur {
            let Some(info) = groups.get(idx as usize) else {
                break;
            };
            if info.isolated {
                target.push(idx);
            }
            cur = info.parent;
        }
        target.reverse();
        let common = self
            .stack
            .iter()
            .zip(&target)
            .take_while(|((sid, _), tid)| *sid == **tid)
            .count();
        if self.stack.len() > common {
            let (_, saved) = self.stack.drain(common..).next().unwrap();
            budget.restore_cwd_state(saved);
        }
        for &gid in &target[common..] {
            self.stack.push((gid, budget.save_cwd_state()));
        }
    }

    fn finish(&mut self, budget: &mut HostBudget) {
        if let Some((_, saved)) = self.stack.drain(..).next() {
            budget.restore_cwd_state(saved);
        }
    }
}

/// Recorre `parsed.commands` en el orden real de ejecución en `O(N)`, evaluando cada sustitución
/// diferida (`$(…)`, `` `…` ``, `<(…)`, `>(…)`, here-docs y `# $(…)`) antes de su comando padre
/// dentro de `with_isolated_cwd`, y manteniendo `SubshellCwdTracker` sincronizado (RH-16 r7 B4).
fn visit_commands_in_exec_order<R>(
    parsed: &Parsed,
    norms: &[EnvSplitReadings],
    budget: &mut HostBudget,
    visit: &mut impl FnMut(usize, bool, &mut HostBudget) -> Option<R>,
) -> Option<R> {
    let track_cwd = SubshellCwdTracker::is_active(parsed, norms);
    if parsed.deferred_scopes.is_empty() {
        let mut subshell_cwd = SubshellCwdTracker::new(track_cwd);
        let mut prev_piped = false;
        let has_multipass = parsed
            .commands
            .first()
            .zip(parsed.commands.last())
            .is_some_and(|(a, b)| a.pass_id != b.pass_id);
        let entry_cwd = has_multipass.then(|| budget.save_cwd_state());
        let mut cur_pass = parsed.commands.first().map_or(0, |c| c.pass_id);
        for (idx, cmd) in parsed.commands.iter().enumerate() {
            if let Some(ref saved) = entry_cwd
                && cmd.pass_id != cur_pass
            {
                subshell_cwd.finish(budget);
                budget.restore_cwd_state(saved.clone());
                prev_piped = false;
                cur_pass = cmd.pass_id;
            }
            let allow_cwd_update =
                !cmd_isolates_cwd(cmd, prev_piped, &parsed.pipe_stages, budget.lex_mode);
            prev_piped = matches!(cmd.terminator, Terminator::Pipe | Terminator::PipeAnd);
            subshell_cwd.sync(cmd.cwd_group, &parsed.cwd_groups, budget);
            if let Some(res) = visit(idx, allow_cwd_update, budget) {
                subshell_cwd.finish(budget);
                return Some(res);
            }
        }
        subshell_cwd.finish(budget);
        return None;
    }
    let n_scopes = parsed.deferred_scopes.len() + 1;
    let mut scope_cmds: Vec<Vec<usize>> = vec![Vec::new(); n_scopes];
    for (idx, cmd) in parsed.commands.iter().enumerate() {
        let slot = cmd.deferred_scope.map_or(0, |s| s as usize + 1);
        if let Some(bucket) = scope_cmds.get_mut(slot) {
            bucket.push(idx);
        }
    }
    let mut children: Vec<Vec<(u8, u32, i32, u32)>> = vec![Vec::new(); n_scopes];
    for (sid, info) in parsed.deferred_scopes.iter().enumerate() {
        let parent_slot = info.parent.map_or(0, |p| p as usize + 1);
        if let Some(bucket) = children.get_mut(parent_slot) {
            bucket.push((
                info.pass_id,
                info.before_cmd_idx,
                info.order_key,
                sid as u32,
            ));
        }
    }
    for bucket in &mut children {
        bucket.sort_by_key(|&(pass, before, order, _)| (pass, before, order));
    }
    visit_deferred_scope(
        0,
        false,
        parsed,
        track_cwd,
        &scope_cmds,
        &children,
        budget,
        visit,
    )
}

#[allow(clippy::too_many_arguments)]
fn visit_deferred_scope<R>(
    slot: usize,
    in_comment: bool,
    parsed: &Parsed,
    track_cwd: bool,
    scope_cmds: &[Vec<usize>],
    children: &[Vec<(u8, u32, i32, u32)>],
    budget: &mut HostBudget,
    visit: &mut impl FnMut(usize, bool, &mut HostBudget) -> Option<R>,
) -> Option<R> {
    let mut subshell_cwd = SubshellCwdTracker::new(track_cwd);
    let mut prev_piped = false;
    let cmds = &scope_cmds[slot];
    let child_list = &children[slot];
    let mut child_pos = 0usize;
    let first_cmd_pass = cmds.first().map(|&i| parsed.commands[i].pass_id);
    let last_cmd_pass = cmds.last().map(|&i| parsed.commands[i].pass_id);
    let first_child_pass = child_list.first().map(|c| c.0);
    let last_child_pass = child_list.last().map(|c| c.0);
    let min_pass = match (first_cmd_pass, first_child_pass) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => 0,
    };
    let max_pass = match (last_cmd_pass, last_child_pass) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => 0,
    };
    let has_multipass = min_pass != max_pass || (slot == 0 && parsed.ambiguous);
    let entry_cwd = has_multipass.then(|| budget.save_cwd_state());
    let mut cur_pass = min_pass;
    for (pos, &cmd_idx) in cmds.iter().enumerate() {
        let cmd = &parsed.commands[cmd_idx];
        if cmd.pass_id != cur_pass {
            subshell_cwd.finish(budget);
            while child_pos < child_list.len() && child_list[child_pos].0 < cmd.pass_id {
                let (child_pass, _, _, child_sid) = child_list[child_pos];
                if child_pass != cur_pass {
                    if let Some(ref saved) = entry_cwd {
                        budget.restore_cwd_state(saved.clone());
                    }
                    cur_pass = child_pass;
                }
                child_pos += 1;
                let child_comment = in_comment
                    || parsed
                        .deferred_scopes
                        .get(child_sid as usize)
                        .is_some_and(|s| s.from_comment);
                let hit = budget.with_isolated_cwd(|budget| {
                    visit_deferred_scope(
                        child_sid as usize + 1,
                        child_comment,
                        parsed,
                        track_cwd,
                        scope_cmds,
                        children,
                        budget,
                        visit,
                    )
                });
                if hit.is_some() {
                    return hit;
                }
            }
            if let Some(ref saved) = entry_cwd {
                budget.restore_cwd_state(saved.clone());
            }
            prev_piped = false;
            cur_pass = cmd.pass_id;
        }
        subshell_cwd.sync(cmd.cwd_group, &parsed.cwd_groups, budget);
        while child_pos < child_list.len()
            && child_list[child_pos].0 == cur_pass
            && (child_list[child_pos].1 as usize) <= pos
        {
            let child_sid = child_list[child_pos].3;
            child_pos += 1;
            let child_comment = in_comment
                || parsed
                    .deferred_scopes
                    .get(child_sid as usize)
                    .is_some_and(|s| s.from_comment);
            let hit = budget.with_isolated_cwd(|budget| {
                visit_deferred_scope(
                    child_sid as usize + 1,
                    child_comment,
                    parsed,
                    track_cwd,
                    scope_cmds,
                    children,
                    budget,
                    visit,
                )
            });
            if hit.is_some() {
                subshell_cwd.finish(budget);
                return hit;
            }
        }
        let allow_cwd_update =
            !in_comment && !cmd_isolates_cwd(cmd, prev_piped, &parsed.pipe_stages, budget.lex_mode);
        prev_piped = matches!(cmd.terminator, Terminator::Pipe | Terminator::PipeAnd);
        if let Some(res) = visit(cmd_idx, allow_cwd_update, budget) {
            subshell_cwd.finish(budget);
            return Some(res);
        }
    }
    subshell_cwd.finish(budget);
    while child_pos < child_list.len() {
        let (child_pass, _, _, child_sid) = child_list[child_pos];
        if let Some(ref saved) = entry_cwd
            && child_pass != cur_pass
        {
            budget.restore_cwd_state(saved.clone());
            cur_pass = child_pass;
        }
        child_pos += 1;
        let child_comment = in_comment
            || parsed
                .deferred_scopes
                .get(child_sid as usize)
                .is_some_and(|s| s.from_comment);
        let hit = budget.with_isolated_cwd(|budget| {
            visit_deferred_scope(
                child_sid as usize + 1,
                child_comment,
                parsed,
                track_cwd,
                scope_cmds,
                children,
                budget,
                visit,
            )
        });
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn words_may_touch_symlinks(words: &[String], has_links: bool) -> bool {
    words.iter().any(|w| {
        let base = w.rsplit('/').next().unwrap_or(w);
        base.eq_ignore_ascii_case("ln")
            || matches!(base, "cd" | "chdir" | "pushd" | "popd")
            || (has_links && base.eq_ignore_ascii_case("rm"))
    })
}

/// Rastrea `ln -s`, `cd`/`chdir`/`pushd`/`popd` y valida `rm` sobre enlaces simbólicos
/// peligrosos en el orden de ejecución, compartiendo estado en `HostBudget` (incluyendo fronteras
/// `sh -c`/`eval`, subshells `(…)`, tuberías/`&`, `env -C`/`sudo -D` y envoltorios
/// `rtk`/`find -exec`) con costo lineal (`BTreeSet` + prefijos) y cobro explícito a `HostBudget`.
fn track_and_check_symlinks(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    norm: &EnvSplitReadings,
    allow_cwd_update: bool,
    parent_builtin: Option<shell::ParentBuiltin>,
    budget: &mut HostBudget,
) -> Option<String> {
    let has_links = !budget.dangerous_links.is_empty();
    if !words_may_touch_symlinks(words, has_links)
        && !norm
            .expanded
            .iter()
            .any(|exp| words_may_touch_symlinks(exp, has_links))
    {
        return None;
    }
    let mode = budget.lex_mode;
    let mut readings: Vec<(&[String], &[AssignKind], &[bool])> =
        Vec::with_capacity(1 + norm.expanded.len());
    readings.push((words, assign_kinds, words_quoted));
    for exp in &norm.expanded {
        readings.push((exp, &[], &[]));
    }
    if has_links {
        for &(rwords, rassigns, rquoted) in &readings {
            let (u0, u1) =
                strip_wrappers_detail_readings_with_assigns(rwords, rassigns, rquoted, mode);
            for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
                let offset = rwords.len().saturating_sub(u.words.len());
                let u_quoted = rquoted.get(offset..).unwrap_or(&[]);
                match budget.with_chdir_dirs(&u.chdir_dirs, |budget| {
                    check_rm_on_links(u.words, u_quoted, budget)
                }) {
                    Ok(Some(hit)) => return Some(hit),
                    Ok(None) => {}
                    Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                }
            }
        }
    }
    let mut updated_cwd = !allow_cwd_update;
    for &(rwords, rassigns, rquoted) in &readings {
        let (u0, u1) = strip_wrappers_detail_readings_with_assigns(rwords, rassigns, rquoted, mode);
        for u in [Some(&u0), u1.as_ref()].into_iter().flatten() {
            let offset = rwords.len().saturating_sub(u.words.len());
            let u_quoted = rquoted.get(offset..).unwrap_or(&[]);
            match budget.with_chdir_dirs(&u.chdir_dirs, |budget| {
                collect_dangerous_symlinks(u.words, u_quoted, budget)
            }) {
                Ok(Some(err)) => return Some(err),
                Ok(None) => {}
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
            }
            if mode != LexMode::New && !updated_cwd && !u.external_wrapper {
                match update_symlink_cwd(u.words, u_quoted, true, budget) {
                    Ok(true) => updated_cwd = true,
                    Ok(false) => {}
                    Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                }
            }
        }
    }
    if mode == LexMode::New
        && allow_cwd_update
        && let Some(pb) = parent_builtin
        && let Some(slice) = words.get(pb.idx as usize..)
    {
        let q_slice = words_quoted.get(pb.idx as usize..).unwrap_or(&[]);
        if update_symlink_cwd(slice, q_slice, pb.certain, budget).is_err() {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        }
    }
    None
}

fn parse_stack_offset(s: &str) -> Option<(bool, usize)> {
    let (from_left, digits) = if let Some(d) = s.strip_prefix('+') {
        (true, d)
    } else if let Some(d) = s.strip_prefix('-') {
        (false, d)
    } else {
        return None;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok().map(|n| (from_left, n))
}

fn cow_charge_stack(stack: &Rc<Vec<SymlinkCwd>>, remaining: &mut usize) -> Result<(), ()> {
    if Rc::strong_count(stack) > 1 {
        let cost = stack.len().max(1);
        if cost > *remaining {
            *remaining = 0;
            return Err(());
        }
        *remaining -= cost;
    }
    Ok(())
}

fn apply_popd_state(
    cwd: &mut SymlinkCwd,
    dir_stack: &mut Rc<Vec<SymlinkCwd>>,
    offset: Option<(bool, usize)>,
    no_cd: bool,
    remaining: &mut usize,
) -> Result<bool, ()> {
    let stack_len = dir_stack.len();
    let total = 1 + stack_len;
    let pos = match offset {
        None => 0,
        Some((true, n)) if n < total => n,
        Some((false, n)) if n < total => total - 1 - n,
        Some(_) => return Ok(false),
    };
    if stack_len == 0 {
        return Ok(false);
    }
    cow_charge_stack(dir_stack, remaining)?;
    let stack = Rc::make_mut(dir_stack);
    if pos == 0 {
        if let Some(prev) = stack.pop()
            && !no_cd
        {
            *cwd = prev;
        }
    } else {
        stack.remove(stack_len - pos);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn apply_pushd_dir_state(
    cwd: &mut SymlinkCwd,
    dir_stack: &mut Rc<Vec<SymlinkCwd>>,
    dir: &str,
    no_cd: bool,
    mode: LexMode,
    allow_tilde_pwd: bool,
    clear_unknown_tilde: bool,
    remaining: &mut usize,
) -> Result<(), ()> {
    if no_cd {
        if dir_stack.len() < 256 {
            let mut pushed = cwd.clone();
            pushed.apply_dir_budgeted_with_tilde(
                dir,
                mode,
                allow_tilde_pwd,
                clear_unknown_tilde,
                remaining,
            )?;
            cow_charge_stack(dir_stack, remaining)?;
            Rc::make_mut(dir_stack).push(pushed);
        }
        return Ok(());
    }
    if dir_stack.len() < 256 {
        cow_charge_stack(dir_stack, remaining)?;
        let cur = cwd.clone();
        Rc::make_mut(dir_stack).push(cur);
    }
    cwd.apply_dir_budgeted_with_tilde(dir, mode, allow_tilde_pwd, clear_unknown_tilde, remaining)
}

fn apply_pushd_rotate_state(
    cwd: &mut SymlinkCwd,
    dir_stack: &mut Rc<Vec<SymlinkCwd>>,
    from_left: bool,
    n: usize,
    no_cd: bool,
    remaining: &mut usize,
) -> Result<bool, ()> {
    let total = 1 + dir_stack.len();
    let k = if from_left {
        if n >= total {
            return Ok(false);
        }
        n
    } else {
        if n >= total {
            return Ok(false);
        }
        total - 1 - n
    };
    if k == 0 {
        return Ok(true);
    }
    if Rc::strong_count(dir_stack) > 1 {
        if total > *remaining {
            *remaining = 0;
            return Err(());
        }
        *remaining -= total;
    }
    let mut dirs = Vec::with_capacity(total);
    dirs.push(cwd.clone());
    dirs.extend(dir_stack.iter().rev().cloned());
    dirs.rotate_left(k);
    let new_cwd = dirs.remove(0);
    if !no_cd {
        *cwd = new_cwd;
    }
    dirs.reverse();
    *Rc::make_mut(dir_stack) = dirs;
    Ok(true)
}

fn apply_pushd_swap_state(
    cwd: &mut SymlinkCwd,
    dir_stack: &mut Rc<Vec<SymlinkCwd>>,
    no_cd: bool,
    remaining: &mut usize,
) -> Result<bool, ()> {
    if dir_stack.is_empty() {
        return Ok(false);
    }
    if no_cd {
        return Ok(true);
    }
    cow_charge_stack(dir_stack, remaining)?;
    if let Some(top) = Rc::make_mut(dir_stack).last_mut() {
        std::mem::swap(cwd, top);
    }
    Ok(true)
}

fn update_symlink_cwd(
    words: &[String],
    words_quoted: &[bool],
    certain: bool,
    budget: &mut HostBudget,
) -> Result<bool, ()> {
    let Some((first, rest)) = words.split_first() else {
        return Ok(false);
    };
    let rest_quoted = words_quoted.get(1..).unwrap_or(&[]);
    // Solo builtins del shell padre (`cd`/`chdir`/`pushd`/`popd` sin `'/'`) mutan `$PWD`; un
    // binario externo como `/usr/bin/cd` sale en un subproceso sin alterar el padre (RH-16 r7 B4).
    if first.contains('/') {
        return Ok(false);
    }
    let prog = first.as_str();
    if prog == "popd" {
        let mut no_cd = false;
        let mut offset: Option<(bool, usize)> = None;
        let mut after_dd = false;
        for a in rest {
            if !after_dd && a == "--" {
                after_dd = true;
                continue;
            }
            if !after_dd
                && a.starts_with('-')
                && !a.starts_with("--")
                && a.len() > 1
                && a[1..].chars().all(|c| matches!(c, 'n' | 'q' | 's'))
            {
                if a[1..].contains('n') {
                    no_cd = true;
                }
                continue;
            }
            if let Some(parsed) = parse_stack_offset(a) {
                if offset.is_some() {
                    return Ok(false);
                }
                offset = Some(parsed);
                continue;
            }
            return Ok(false);
        }
        return budget.apply_symlink_transition(certain, |cwd, dir_stack, _mode, remaining| {
            apply_popd_state(cwd, dir_stack, offset, no_cd, remaining)
        });
    }
    if prog == "pushd" {
        enum PushdTarget<'a> {
            Dir(&'a str, bool),
            Rotate(bool, usize),
        }
        let mut no_cd = false;
        let mut target: Option<PushdTarget<'_>> = None;
        let mut after_dd = false;
        for (idx, a) in rest.iter().enumerate() {
            if !after_dd && a == "--" {
                after_dd = true;
                continue;
            }
            if !after_dd
                && a.starts_with('-')
                && !a.starts_with("--")
                && a.len() > 1
                && a[1..].chars().all(|c| matches!(c, 'n' | 'q' | 's'))
            {
                if a[1..].contains('n') {
                    no_cd = true;
                }
                continue;
            }
            if !after_dd && let Some((from_left, n)) = parse_stack_offset(a) {
                if target.is_some() {
                    return Ok(false);
                }
                target = Some(PushdTarget::Rotate(from_left, n));
                continue;
            }
            if !after_dd && a.starts_with('-') && a != "-" {
                return Ok(false);
            }
            if target.is_some() {
                return Ok(false);
            }
            let quoted = rest_quoted.get(idx).copied().unwrap_or(false);
            target = Some(PushdTarget::Dir(a.as_str(), quoted));
        }
        return match target {
            Some(PushdTarget::Dir(dir, quoted)) => {
                if needs_dual_tilde_read(dir, quoted) {
                    budget.apply_symlink_transition_dual(
                        certain,
                        |cwd, dir_stack, mode, remaining| {
                            apply_pushd_dir_state(
                                cwd, dir_stack, dir, no_cd, mode, true, false, remaining,
                            )?;
                            Ok(true)
                        },
                        |cwd, dir_stack, mode, remaining| {
                            apply_pushd_dir_state(
                                cwd, dir_stack, dir, no_cd, mode, false, false, remaining,
                            )?;
                            Ok(true)
                        },
                    )
                } else {
                    budget.apply_symlink_transition(certain, |cwd, dir_stack, mode, remaining| {
                        apply_pushd_dir_state(
                            cwd, dir_stack, dir, no_cd, mode, true, !quoted, remaining,
                        )?;
                        Ok(true)
                    })
                }
            }
            Some(PushdTarget::Rotate(from_left, n)) => {
                budget.apply_symlink_transition(certain, |cwd, dir_stack, _mode, remaining| {
                    apply_pushd_rotate_state(cwd, dir_stack, from_left, n, no_cd, remaining)
                })
            }
            None => budget.apply_symlink_transition(certain, |cwd, dir_stack, _mode, remaining| {
                apply_pushd_swap_state(cwd, dir_stack, no_cd, remaining)
            }),
        };
    }
    if !matches!(prog, "cd" | "chdir") {
        return Ok(false);
    }
    let mut target: Option<(&str, bool)> = None;
    let mut rotate: Option<(bool, usize)> = None;
    let mut after_dd = false;
    let mark_cd_unknown = |budget: &mut HostBudget| -> Result<bool, ()> {
        if budget.lex_mode == LexMode::New {
            budget.apply_symlink_transition(false, |cwd, _dir_stack, _mode, _remaining| {
                cwd.unknown = true;
                Ok(true)
            })
        } else {
            Ok(false)
        }
    };
    for (idx, a) in rest.iter().enumerate() {
        if !after_dd && a == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && let Some((from_left, n)) = parse_stack_offset(a) {
            if target.is_some() || rotate.is_some() {
                return mark_cd_unknown(budget);
            }
            rotate = Some((from_left, n));
            continue;
        }
        if !after_dd && a.starts_with('-') && a != "-" {
            let valid_cd_opt = !a.starts_with("--")
                && a.len() > 1
                && a[1..]
                    .chars()
                    .all(|c| matches!(c, 'L' | 'P' | 'e' | '@' | 'q' | 's'));
            if !valid_cd_opt {
                return mark_cd_unknown(budget);
            }
            continue;
        }
        if target.is_some() || rotate.is_some() {
            return mark_cd_unknown(budget);
        }
        let quoted = rest_quoted.get(idx).copied().unwrap_or(false);
        target = Some((a.as_str(), quoted));
    }
    if let Some((from_left, n)) = rotate {
        if budget.lex_mode == LexMode::New {
            return budget.apply_symlink_transition(false, |cwd, dir_stack, _mode, remaining| {
                apply_pushd_rotate_state(cwd, dir_stack, from_left, n, false, remaining)
            });
        }
        return Ok(false);
    }
    let (dir, dir_quoted) = target.unwrap_or(("~", false));
    if needs_dual_tilde_read(dir, dir_quoted) {
        budget.apply_symlink_transition_dual(
            certain,
            |cwd, _dir_stack, mode, remaining| {
                cwd.apply_dir_budgeted_with_tilde(dir, mode, true, false, remaining)?;
                Ok(true)
            },
            |cwd, _dir_stack, mode, remaining| {
                cwd.apply_dir_budgeted_with_tilde(dir, mode, false, false, remaining)?;
                Ok(true)
            },
        )
    } else {
        budget.apply_symlink_transition(certain, |cwd, _dir_stack, mode, remaining| {
            cwd.apply_dir_budgeted_with_tilde(dir, mode, true, !dir_quoted, remaining)?;
            Ok(true)
        })
    }
}

fn parent_cwd_for_link(
    cwd: &SymlinkCwd,
    link_path: &str,
    mode: LexMode,
    allow_tilde_pwd: bool,
    clear_unknown_tilde: bool,
    remaining: &mut usize,
) -> Result<SymlinkCwd, ()> {
    let mut parent = cwd.clone();
    let trimmed = link_path.trim_end_matches('/');
    if let Some((dir, _)) = trimmed.rsplit_once('/') {
        let dir = if dir.is_empty() { "/" } else { dir };
        parent.apply_dir_budgeted_with_tilde(
            dir,
            mode,
            allow_tilde_pwd,
            clear_unknown_tilde,
            remaining,
        )?;
    }
    Ok(parent)
}

fn collect_dangerous_symlinks(
    words: &[String],
    words_quoted: &[bool],
    budget: &mut HostBudget,
) -> Option<String> {
    let (first, rest) = words.split_first()?;
    let rest_quoted = words_quoted.get(1..).unwrap_or(&[]);
    let prog = first.rsplit('/').next().unwrap_or(first);
    if !prog.eq_ignore_ascii_case("ln") {
        return None;
    }
    if !budget.consume(HOST_CALL_COST.saturating_add(rest.len())) {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mut symbolic = false;
    let mut target_dir: Option<(&str, bool)> = None;
    let mut pos: Vec<(&str, bool)> = Vec::new();
    let mut i = 0;
    let mut after_dd = false;
    while let Some(arg) = rest.get(i).map(String::as_str) {
        let arg_quoted = rest_quoted.get(i).copied().unwrap_or(false);
        if !after_dd && arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if !after_dd && arg.starts_with('-') {
            if arg.starts_with("--sym") && "--symbolic".starts_with(arg) {
                symbolic = true;
                i += 1;
            } else if arg.starts_with("--target-dir") && "--target-directory".starts_with(arg) {
                target_dir = rest
                    .get(i + 1)
                    .map(|s| (s.as_str(), rest_quoted.get(i + 1).copied().unwrap_or(false)));
                i += 2;
            } else if let Some((opt, dir)) = arg.split_once('=')
                && opt.starts_with("--target-dir")
                && "--target-directory".starts_with(opt)
            {
                target_dir = Some((dir, arg_quoted));
                i += 1;
            } else if matches!(arg, "-S" | "--suffix") {
                i += 2;
            } else if !arg.starts_with("--") {
                let chars = &arg[1..];
                let mut consumed_next = false;
                for (idx, ch) in chars.char_indices() {
                    match ch {
                        's' => symbolic = true,
                        't' => {
                            let tail = &chars[idx + ch.len_utf8()..];
                            if tail.is_empty() {
                                target_dir = rest.get(i + 1).map(|s| {
                                    (s.as_str(), rest_quoted.get(i + 1).copied().unwrap_or(false))
                                });
                                consumed_next = true;
                            } else {
                                target_dir = Some((tail, arg_quoted));
                            }
                            break;
                        }
                        'S' => {
                            let tail = &chars[idx + ch.len_utf8()..];
                            if tail.is_empty() {
                                consumed_next = true;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
                i += if consumed_next { 2 } else { 1 };
            } else {
                i += 1;
            }
        } else {
            pos.push((arg, arg_quoted));
            i += 1;
        }
    }
    if !symbolic || pos.is_empty() {
        return None;
    }
    let cwd = budget.symlink_cwd.clone();
    let mode = budget.lex_mode;
    let any_cwd_unknown = cwd.unknown || budget.alt_symlink_cwds.iter().any(|alt| alt.cwd.unknown);
    let insert_norm = |raw: &str, quoted: bool, budget: &mut HostBudget| -> Option<String> {
        let dual_tilde = needs_dual_tilde_read(raw, quoted);
        let Ok(norm) = cwd.resolve_budgeted(raw, mode, budget) else {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        };
        let tilde_parent_escape = is_tilde_parent_escape(&norm);
        if budget.record_dangerous_link(norm).is_err() {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        }
        if dual_tilde {
            let Ok(lit_norm) = cwd.resolve_budgeted_with_tilde(raw, mode, false, budget) else {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            };
            if budget.record_dangerous_link(lit_norm).is_err() {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            }
        }
        if mode == LexMode::New
            && (is_tilde_oldpwd_or_stack(raw)
                || tilde_parent_escape
                || has_cmd_expansion(raw)
                || (any_cwd_unknown && (is_cwd_relative_path(raw, mode) || dual_tilde)))
        {
            if budget.record_dangerous_link("*".to_owned()).is_err() {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            }
            return None;
        }
        if mode == LexMode::New && has_brace_expansion_with_quoted(raw, quoted) {
            let eff = strip_tilde_pwd(raw).unwrap_or(raw);
            match brace_expansion_parent_dir(eff, quoted) {
                None => {
                    if budget.record_dangerous_link("*".to_owned()).is_err() {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    return None;
                }
                Some(parent) => {
                    let Ok(pnorm) = cwd.resolve_budgeted(parent, mode, budget) else {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    };
                    let pnorm_tilde_escape = is_tilde_parent_escape(&pnorm);
                    if budget.record_dangerous_link(pnorm).is_err() {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    if pnorm_tilde_escape {
                        if budget.record_dangerous_link("*".to_owned()).is_err() {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        return None;
                    }
                    if is_cwd_relative_path(parent, mode) && !budget.alt_symlink_cwds.is_empty() {
                        let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
                        for alt in alt_cwds.iter() {
                            if !budget.consume(1) {
                                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                            }
                            let Ok(alt_pnorm) = alt.cwd.resolve_budgeted(parent, mode, budget)
                            else {
                                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                            };
                            if budget.record_dangerous_link(alt_pnorm).is_err() {
                                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                            }
                        }
                    }
                }
            }
            if dual_tilde {
                match brace_expansion_parent_dir(raw, quoted) {
                    None => {
                        if budget.record_dangerous_link("*".to_owned()).is_err() {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        return None;
                    }
                    Some(lit_parent) => {
                        let Ok(lit_pnorm) =
                            cwd.resolve_budgeted_with_tilde(lit_parent, mode, false, budget)
                        else {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        };
                        if budget.record_dangerous_link(lit_pnorm).is_err() {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        if !budget.alt_symlink_cwds.is_empty() {
                            let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
                            for alt in alt_cwds.iter() {
                                if !budget.consume(1) {
                                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                                }
                                let Ok(alt_lit_pnorm) = alt
                                    .cwd
                                    .resolve_budgeted_with_tilde(lit_parent, mode, false, budget)
                                else {
                                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                                };
                                if budget.record_dangerous_link(alt_lit_pnorm).is_err() {
                                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
        if (is_cwd_relative_path(raw, mode) || dual_tilde) && !budget.alt_symlink_cwds.is_empty() {
            let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
            for alt in alt_cwds.iter() {
                if !budget.consume(1) {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                let Ok(alt_norm) = alt.cwd.resolve_budgeted(raw, mode, budget) else {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                };
                if budget.record_dangerous_link(alt_norm).is_err() {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                if dual_tilde {
                    let Ok(alt_lit) = alt
                        .cwd
                        .resolve_budgeted_with_tilde(raw, mode, false, budget)
                    else {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    };
                    if budget.record_dangerous_link(alt_lit).is_err() {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                }
            }
        }
        None
    };
    if let Some((dir, dir_quoted)) = target_dir {
        let mut dir_cwd: Option<SymlinkCwd> = None;
        let mut alt_dir_cwds: Option<Vec<SymlinkCwd>> = None;
        let dir_dual_tilde = needs_dual_tilde_read(dir, dir_quoted);
        for &(target, _target_quoted) in &pos {
            if !budget.dangerous_links.is_empty() && dir_cwd.is_none() {
                let mut d = cwd.clone();
                if d.apply_dir_budgeted_with_tilde(
                    dir,
                    mode,
                    true,
                    !dir_quoted,
                    &mut budget.remaining,
                )
                .is_err()
                {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                let mut dirs: Vec<SymlinkCwd> = Vec::new();
                if dir_dual_tilde {
                    let mut d_lit = cwd.clone();
                    if d_lit
                        .apply_dir_budgeted_with_tilde(
                            dir,
                            mode,
                            false,
                            false,
                            &mut budget.remaining,
                        )
                        .is_err()
                    {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    if d_lit != d {
                        dirs.push(d_lit);
                    }
                }
                if !budget.alt_symlink_cwds.is_empty()
                    && (is_cwd_relative_path(dir, mode) || dir_dual_tilde)
                {
                    let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
                    dirs.reserve(alt_cwds.len());
                    for alt in alt_cwds.iter() {
                        if !budget.consume(1) {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        let mut ad = alt.cwd.clone();
                        if ad
                            .apply_dir_budgeted_with_tilde(
                                dir,
                                mode,
                                true,
                                !dir_quoted,
                                &mut budget.remaining,
                            )
                            .is_err()
                        {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        if ad != d && !dirs.contains(&ad) {
                            dirs.push(ad);
                        }
                        if dir_dual_tilde {
                            let mut ad_lit = alt.cwd.clone();
                            if ad_lit
                                .apply_dir_budgeted_with_tilde(
                                    dir,
                                    mode,
                                    false,
                                    false,
                                    &mut budget.remaining,
                                )
                                .is_err()
                            {
                                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                            }
                            if ad_lit != d && !dirs.contains(&ad_lit) {
                                dirs.push(ad_lit);
                            }
                        }
                    }
                }
                dir_cwd = Some(d);
                if !dirs.is_empty() {
                    alt_dir_cwds = Some(dirs);
                }
            }
            match is_dangerous_symlink_target(
                target,
                dir_cwd.as_ref().unwrap_or(&cwd),
                alt_dir_cwds.as_deref().unwrap_or(&[]),
                &cwd,
                budget,
            ) {
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                Ok(true) => {
                    if let Some(err) = insert_norm(dir, dir_quoted, budget) {
                        return Some(err);
                    }
                    if let Some(base) = path_basename(target) {
                        let combined = format!("{dir}/{base}");
                        if let Some(err) = insert_norm(&combined, dir_quoted, budget) {
                            return Some(err);
                        }
                    }
                }
                Ok(false) => {}
            }
        }
    } else if pos.len() == 1 {
        let (target, target_quoted) = pos[0];
        match is_dangerous_symlink_target(target, &cwd, &[], &cwd, budget) {
            Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
            Ok(true) => {
                if has_expansion_dependent_basename(target, mode)
                    && let Some(err) = insert_norm(".", false, budget)
                {
                    return Some(err);
                }
                if let Some(base) = path_basename(target)
                    && let Some(err) = insert_norm(base, target_quoted, budget)
                {
                    return Some(err);
                }
            }
            Ok(false) => {}
        }
    } else {
        let (dest, dest_quoted) = pos[pos.len() - 1];
        let dest_dual_tilde = needs_dual_tilde_read(dest, dest_quoted);
        let targets = &pos[..pos.len() - 1];
        let mut alt_link_dir_cwds: Vec<SymlinkCwd> = Vec::new();
        let link_dir_cwd = if budget.dangerous_links.is_empty() {
            None
        } else if targets.len() > 1 {
            let mut d = cwd.clone();
            if d.apply_dir_budgeted_with_tilde(
                dest,
                mode,
                true,
                !dest_quoted,
                &mut budget.remaining,
            )
            .is_err()
            {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            }
            if dest_dual_tilde {
                let mut d_lit = cwd.clone();
                if d_lit
                    .apply_dir_budgeted_with_tilde(dest, mode, false, false, &mut budget.remaining)
                    .is_err()
                {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                if d_lit != d {
                    alt_link_dir_cwds.push(d_lit);
                }
            }
            if !budget.alt_symlink_cwds.is_empty()
                && (is_cwd_relative_path(dest, mode) || dest_dual_tilde)
            {
                let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
                alt_link_dir_cwds.reserve(alt_cwds.len());
                for alt in alt_cwds.iter() {
                    if !budget.consume(1) {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    let mut ad = alt.cwd.clone();
                    if ad
                        .apply_dir_budgeted_with_tilde(
                            dest,
                            mode,
                            true,
                            !dest_quoted,
                            &mut budget.remaining,
                        )
                        .is_err()
                    {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    if ad != d && !alt_link_dir_cwds.contains(&ad) {
                        alt_link_dir_cwds.push(ad);
                    }
                    if dest_dual_tilde {
                        let mut ad_lit = alt.cwd.clone();
                        if ad_lit
                            .apply_dir_budgeted_with_tilde(
                                dest,
                                mode,
                                false,
                                false,
                                &mut budget.remaining,
                            )
                            .is_err()
                        {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        if ad_lit != d && !alt_link_dir_cwds.contains(&ad_lit) {
                            alt_link_dir_cwds.push(ad_lit);
                        }
                    }
                }
            }
            Some(d)
        } else {
            let d = match parent_cwd_for_link(
                &cwd,
                dest,
                mode,
                true,
                !dest_quoted,
                &mut budget.remaining,
            ) {
                Ok(d) => d,
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
            };
            // Con 2 argumentos (`ln -s target dest`), si `dest` es un directorio existente
            // POSIX `ln` crea `dest/basename(target)` (padre `cwd + dest` y cada `alt.cwd + dest`).
            let mut dest_cwd = cwd.clone();
            if dest_cwd
                .apply_dir_budgeted_with_tilde(
                    dest,
                    mode,
                    true,
                    !dest_quoted,
                    &mut budget.remaining,
                )
                .is_err()
            {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            }
            if dest_cwd != d {
                alt_link_dir_cwds.push(dest_cwd);
            }
            if dest_dual_tilde {
                match parent_cwd_for_link(&cwd, dest, mode, false, false, &mut budget.remaining) {
                    Ok(d_lit) => {
                        if d_lit != d && !alt_link_dir_cwds.contains(&d_lit) {
                            alt_link_dir_cwds.push(d_lit);
                        }
                    }
                    Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                }
                let mut dest_lit = cwd.clone();
                if dest_lit
                    .apply_dir_budgeted_with_tilde(dest, mode, false, false, &mut budget.remaining)
                    .is_err()
                {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                }
                if dest_lit != d && !alt_link_dir_cwds.contains(&dest_lit) {
                    alt_link_dir_cwds.push(dest_lit);
                }
            }
            if !budget.alt_symlink_cwds.is_empty()
                && (is_cwd_relative_path(dest, mode) || dest_dual_tilde)
            {
                let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
                alt_link_dir_cwds.reserve(alt_cwds.len().saturating_mul(2));
                for alt in alt_cwds.iter() {
                    if !budget.consume(2) {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    match parent_cwd_for_link(
                        &alt.cwd,
                        dest,
                        mode,
                        true,
                        !dest_quoted,
                        &mut budget.remaining,
                    ) {
                        Ok(ad) => {
                            if ad != d && !alt_link_dir_cwds.contains(&ad) {
                                alt_link_dir_cwds.push(ad);
                            }
                        }
                        Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                    }
                    let mut ad_dest = alt.cwd.clone();
                    if ad_dest
                        .apply_dir_budgeted_with_tilde(
                            dest,
                            mode,
                            true,
                            !dest_quoted,
                            &mut budget.remaining,
                        )
                        .is_err()
                    {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    }
                    if ad_dest != d && !alt_link_dir_cwds.contains(&ad_dest) {
                        alt_link_dir_cwds.push(ad_dest);
                    }
                    if dest_dual_tilde {
                        match parent_cwd_for_link(
                            &alt.cwd,
                            dest,
                            mode,
                            false,
                            false,
                            &mut budget.remaining,
                        ) {
                            Ok(ad_lit) => {
                                if ad_lit != d && !alt_link_dir_cwds.contains(&ad_lit) {
                                    alt_link_dir_cwds.push(ad_lit);
                                }
                            }
                            Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                        }
                        let mut ad_dest_lit = alt.cwd.clone();
                        if ad_dest_lit
                            .apply_dir_budgeted_with_tilde(
                                dest,
                                mode,
                                false,
                                false,
                                &mut budget.remaining,
                            )
                            .is_err()
                        {
                            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                        }
                        if ad_dest_lit != d && !alt_link_dir_cwds.contains(&ad_dest_lit) {
                            alt_link_dir_cwds.push(ad_dest_lit);
                        }
                    }
                }
            }
            Some(d)
        };
        let mut any_dangerous = false;
        for &(t, _t_quoted) in targets {
            match is_dangerous_symlink_target(
                t,
                link_dir_cwd.as_ref().unwrap_or(&cwd),
                &alt_link_dir_cwds,
                &cwd,
                budget,
            ) {
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                Ok(true) => {
                    any_dangerous = true;
                    break;
                }
                Ok(false) => {}
            }
        }
        if any_dangerous {
            if let Some(err) = insert_norm(dest, dest_quoted, budget) {
                return Some(err);
            }
            for &(target, _t_quoted) in targets {
                if let Some(base) = path_basename(target) {
                    let combined = format!("{dest}/{base}");
                    if let Some(err) = insert_norm(&combined, dest_quoted, budget) {
                        return Some(err);
                    }
                }
            }
        }
    }
    None
}

fn is_dangerous_symlink_target(
    target: &str,
    link_dir_cwd: &SymlinkCwd,
    alt_link_dir_cwds: &[SymlinkCwd],
    cwd: &SymlinkCwd,
    budget: &mut HostBudget,
) -> Result<bool, ()> {
    let mode = budget.lex_mode;
    if target.starts_with('~')
        || target.starts_with('/')
        || has_path_expansion(target, mode)
        || target.split('/').any(|c| c == "..")
    {
        return Ok(true);
    }
    if budget.dangerous_links.is_empty() {
        return Ok(false);
    }
    if link_dir_cwd.unknown
        || cwd.unknown
        || alt_link_dir_cwds.iter().any(|d| d.unknown)
        || budget.alt_symlink_cwds.iter().any(|alt| alt.cwd.unknown)
    {
        return Ok(true);
    }
    let check_norm = |norm: &str, budget: &mut HostBudget| -> Result<bool, ()> {
        if (budget.has_relative_dangerous_link && (norm == ".." || norm.starts_with("../")))
            || (!budget.dangerous_links.is_empty() && is_tilde_parent_escape(norm))
        {
            return Ok(true);
        }
        links_contains_exact_or_prefix(norm, budget)
    };
    let resolved_rel = link_dir_cwd.resolve_budgeted(target, mode, budget)?;
    if check_norm(&resolved_rel, budget)? {
        return Ok(true);
    }
    for alt_dir in alt_link_dir_cwds {
        if !budget.consume(1) {
            return Err(());
        }
        let alt_rel = alt_dir.resolve_budgeted(target, mode, budget)?;
        if check_norm(&alt_rel, budget)? {
            return Ok(true);
        }
    }
    let resolved_cwd = cwd.resolve_budgeted(target, mode, budget)?;
    if check_norm(&resolved_cwd, budget)? {
        return Ok(true);
    }
    if !budget.alt_symlink_cwds.is_empty() {
        let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
        for alt in alt_cwds.iter() {
            if !budget.consume(1) {
                return Err(());
            }
            let alt_resolved = alt.cwd.resolve_budgeted(target, mode, budget)?;
            if check_norm(&alt_resolved, budget)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Tope de celdas `(|a|+1)*(|b|+1)` para la DP de intersección `glob × glob` (RH-16 r17 B4.2);
/// al superarlo se falla cerrado para evitar trabajo cuadrático en entradas adversarias.
const MAX_GLOB_OVERLAP_CELLS: usize = 16_384;

enum GlobAtom {
    Star,
    Any,
    Lit(u8),
    Class([u64; 4]),
}

#[inline]
fn glob_class_set(bits: &mut [u64; 4], ch: u8) {
    bits[(ch >> 6) as usize] |= 1u64 << (ch & 63);
}

#[inline]
fn glob_class_has(bits: &[u64; 4], ch: u8) -> bool {
    (bits[(ch >> 6) as usize] & (1u64 << (ch & 63))) != 0
}

#[inline]
fn glob_atom_nonempty(atom: &GlobAtom) -> bool {
    match atom {
        GlobAtom::Class(bits) => (bits[0] | bits[1] | bits[2] | bits[3]) != 0,
        _ => true,
    }
}

#[inline]
fn glob_atoms_intersect(a: &GlobAtom, b: &GlobAtom) -> bool {
    match (a, b) {
        (GlobAtom::Any, other) | (other, GlobAtom::Any) => glob_atom_nonempty(other),
        (GlobAtom::Lit(x), GlobAtom::Lit(y)) => x == y,
        (GlobAtom::Lit(x), GlobAtom::Class(bits)) | (GlobAtom::Class(bits), GlobAtom::Lit(x)) => {
            glob_class_has(bits, *x)
        }
        (GlobAtom::Class(x), GlobAtom::Class(y)) => {
            ((x[0] & y[0]) | (x[1] & y[1]) | (x[2] & y[2]) | (x[3] & y[3])) != 0
        }
        (GlobAtom::Star, _) | (_, GlobAtom::Star) => true,
    }
}

fn compile_glob_char_class(
    p: &[u8],
    start: usize,
    cache: &mut CharClassScanCache,
    remaining: &mut usize,
) -> Result<Option<([u64; 4], usize)>, ()> {
    let mut i = start + 1;
    if i >= p.len() {
        return Ok(None);
    }
    let negated = if p[i] == b'!' || p[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let content_start = i;
    if content_start + 1 >= cache.no_rbracket_from {
        return Ok(None);
    }
    let mut raw_scan_from = content_start + 1;
    let mut bits = [0u64; 4];
    while i < p.len() {
        if *remaining == 0 {
            return Err(());
        }
        *remaining -= 1;
        if p[i] == b']' && i > content_start {
            if negated {
                for word in &mut bits {
                    *word = !*word;
                }
            }
            return Ok(Some((bits, i + 1)));
        }
        if p[i] == b'[' && i + 2 < p.len() && matches!(p[i + 1], b':' | b'=' | b'.') {
            let delim = p[i + 1];
            let slot = match delim {
                b':' => 0,
                b'=' => 1,
                _ => 2,
            };
            if i + 2 < cache.no_close_from[slot] {
                let mut j = i + 2;
                while j + 1 < p.len() && !(p[j] == delim && p[j + 1] == b']') {
                    j += 1;
                }
                let scan_cost = j - (i + 2) + 1;
                if scan_cost > *remaining {
                    *remaining = 0;
                    return Err(());
                }
                *remaining -= scan_cost;
                if j + 1 < p.len() {
                    let spec = &p[i + 2..j];
                    match delim {
                        b':' => {
                            for ch in 0u8..=127 {
                                if match_posix_class(spec, ch) {
                                    glob_class_set(&mut bits, ch);
                                }
                            }
                        }
                        b'=' | b'.' => {
                            if spec.len() == 1 {
                                glob_class_set(&mut bits, spec[0]);
                            }
                        }
                        _ => {}
                    }
                    i = j + 2;
                    raw_scan_from = i;
                    continue;
                }
                cache.no_close_from[slot] = cache.no_close_from[slot].min(i + 2);
            }
        }
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            let (lo, hi) = (p[i], p[i + 2]);
            if lo <= hi {
                for ch in lo..=hi {
                    glob_class_set(&mut bits, ch);
                }
            }
            i += 3;
        } else {
            glob_class_set(&mut bits, p[i]);
            i += 1;
        }
    }
    cache.no_rbracket_from = cache.no_rbracket_from.min(raw_scan_from);
    Ok(None)
}

fn compile_glob_atoms_budgeted(pattern: &str, remaining: &mut usize) -> Result<Vec<GlobAtom>, ()> {
    let p = pattern.as_bytes();
    if p.len() > *remaining {
        *remaining = 0;
        return Err(());
    }
    *remaining -= p.len();
    let mut atoms = Vec::with_capacity(p.len().min(64));
    let mut cache = CharClassScanCache::default();
    let mut i = 0usize;
    while i < p.len() {
        match p[i] {
            b'*' => {
                if !matches!(atoms.last(), Some(GlobAtom::Star)) {
                    atoms.push(GlobAtom::Star);
                }
                i += 1;
            }
            b'?' => {
                atoms.push(GlobAtom::Any);
                i += 1;
            }
            b'[' => {
                if let Some((bits, next_i)) = compile_glob_char_class(p, i, &mut cache, remaining)?
                {
                    atoms.push(GlobAtom::Class(bits));
                    i = next_i;
                } else {
                    atoms.push(GlobAtom::Lit(b'['));
                    i += 1;
                }
            }
            b => {
                atoms.push(GlobAtom::Lit(b));
                i += 1;
            }
        }
    }
    Ok(atoms)
}

/// Programación dinámica iterativa `O(|a|*|b|)` con memoria `O(|b|)` y tope
/// `MAX_GLOB_OVERLAP_CELLS` cobrado en `remaining` (fallo cerrado al agotarse) que decide si dos
/// patrones glob comparten al menos una cadena testigo (RH-16 r17 B4.2).
fn glob_atoms_overlap_budgeted(
    a: &[GlobAtom],
    b: &[GlobAtom],
    remaining: &mut usize,
) -> Result<bool, ()> {
    let m = a.len();
    let n = b.len();
    let cells = (m + 1).saturating_mul(n + 1);
    if cells > MAX_GLOB_OVERLAP_CELLS || cells > *remaining {
        *remaining = 0;
        return Err(());
    }
    *remaining -= cells;
    let mut next_row = vec![false; n + 1];
    let mut cur_row = vec![false; n + 1];
    next_row[n] = true;
    for j in (0..n).rev() {
        next_row[j] = matches!(b[j], GlobAtom::Star) && next_row[j + 1];
    }
    for i in (0..m).rev() {
        cur_row[n] = matches!(a[i], GlobAtom::Star) && next_row[n];
        for j in (0..n).rev() {
            cur_row[j] = match (&a[i], &b[j]) {
                (GlobAtom::Star, GlobAtom::Star) => next_row[j] || cur_row[j + 1],
                (GlobAtom::Star, atom_b) => {
                    next_row[j] || (glob_atom_nonempty(atom_b) && cur_row[j + 1])
                }
                (atom_a, GlobAtom::Star) => {
                    cur_row[j + 1] || (glob_atom_nonempty(atom_a) && next_row[j])
                }
                (atom_a, atom_b) => glob_atoms_intersect(atom_a, atom_b) && next_row[j + 1],
            };
        }
        std::mem::swap(&mut next_row, &mut cur_row);
    }
    Ok(next_row[0])
}

fn glob_links_match(
    text: &str,
    glob_parts: Option<(&str, &str)>,
    budget: &mut HostBudget,
) -> Result<bool, ()> {
    let glob_links = &budget.dangerous_glob_links;
    if glob_links.is_empty() {
        return Ok(false);
    }
    let remaining = &mut budget.remaining;
    if let Some((text_prefix, text_suffix)) = glob_parts {
        let mut text_atoms: Option<Vec<GlobAtom>> = None;
        for entry in glob_links {
            if *remaining == 0 {
                return Err(());
            }
            *remaining -= 1;
            let pattern = entry.pattern.as_str();
            let ep = &pattern[..entry.prefix_len];
            let es = &pattern[pattern.len() - entry.suffix_len..];
            if !(ep.starts_with(text_prefix) || text_prefix.starts_with(ep)) {
                continue;
            }
            if !(es.ends_with(text_suffix) || text_suffix.ends_with(es)) {
                continue;
            }
            let a = match text_atoms {
                Some(ref compiled) => compiled,
                None => {
                    text_atoms = Some(compile_glob_atoms_budgeted(text, remaining)?);
                    text_atoms.as_ref().expect("compilado arriba")
                }
            };
            let b = compile_glob_atoms_budgeted(pattern, remaining)?;
            if glob_atoms_overlap_budgeted(a, &b, remaining)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    for entry in glob_links {
        if *remaining == 0 {
            return Err(());
        }
        *remaining -= 1;
        let pattern = entry.pattern.as_str();
        let prefix = &pattern[..entry.prefix_len];
        let suffix = &pattern[pattern.len() - entry.suffix_len..];
        let mut cache = CharClassScanCache::default();
        if glob_match_budgeted_with_prefix(
            pattern, prefix, suffix, false, text, remaining, &mut cache,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn links_contains_exact_or_prefix(norm: &str, budget: &mut HostBudget) -> Result<bool, ()> {
    if budget.dangerous_links.contains(norm) {
        return Ok(true);
    }
    let glob_parts =
        has_glob_meta(norm).then(|| (glob_literal_prefix(norm), glob_literal_suffix(norm)));
    if glob_links_match(norm, glob_parts, budget)? {
        return Ok(true);
    }
    if let Some((prefix, suffix)) = glob_parts {
        if !budget.consume(prefix.len().saturating_add(suffix.len()).saturating_add(1)) {
            return Err(());
        }
        if match_any_dangerous_link_with_parts(norm, prefix, suffix, budget)?.is_some() {
            return Ok(true);
        }
    }
    links_contains_strict_prefix(norm, budget)
}

fn links_contains_strict_prefix(norm: &str, budget: &mut HostBudget) -> Result<bool, ()> {
    let max_len = budget.max_dangerous_link_len;
    if max_len == 0 && budget.dangerous_glob_links.is_empty() {
        return Ok(false);
    }
    if norm.starts_with('/') && norm.len() > 1 && budget.dangerous_links.contains("/") {
        return Ok(true);
    }
    if !norm.is_empty()
        && norm != "."
        && !norm.starts_with('/')
        && !norm.starts_with('~')
        && norm != ".."
        && !norm.starts_with("../")
        && budget.dangerous_links.contains(".")
    {
        return Ok(true);
    }
    let limit = norm.len().min(max_len.saturating_add(1));
    if !budget.consume(limit) {
        return Err(());
    }
    for (idx, b) in norm.as_bytes()[..limit].iter().enumerate() {
        if *b == b'/' && idx > 0 {
            if !budget.consume(idx) {
                return Err(());
            }
            if budget.dangerous_links.contains(&norm[..idx]) {
                return Ok(true);
            }
        }
    }
    if !budget.dangerous_glob_links.is_empty() {
        if !budget.consume(norm.len()) {
            return Err(());
        }
        let first_meta = norm.find(['*', '?', '[']);
        let mut last_meta: Option<usize> = None;
        for (idx, &b) in norm.as_bytes().iter().enumerate() {
            if matches!(b, b'*' | b'?' | b'[' | b']') {
                last_meta = Some(idx);
            } else if b == b'/' && idx > 0 {
                let glob_parts = first_meta.filter(|&m| m < idx).map(|m| {
                    let prefix = &norm[..m];
                    let suffix = match last_meta {
                        Some(lm) => &norm[lm + 1..idx],
                        None => "",
                    };
                    (prefix, suffix)
                });
                if glob_links_match(&norm[..idx], glob_parts, budget)? {
                    return Ok(true);
                }
            }
        }
    }
    if let Some(first_meta) = norm.find(['*', '?', '['])
        && match_any_dangerous_link_strict_prefix(norm, first_meta, budget)?.is_some()
    {
        return Ok(true);
    }
    Ok(false)
}

fn has_expansion_dependent_basename(target: &str, mode: LexMode) -> bool {
    let trimmed = target.trim_end_matches('/');
    (trimmed.starts_with('~') && !trimmed.contains('/'))
        || has_path_expansion(target, mode)
        || path_basename(target).is_some_and(has_glob_meta)
}

fn path_basename(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    trimmed.rsplit('/').next().filter(|s| !s.is_empty())
}

fn is_tilde_parent_escape(norm: &str) -> bool {
    if !norm.starts_with('~') {
        return false;
    }
    match norm.split_once('/') {
        Some((_, rest)) => rest == ".." || rest.starts_with("../"),
        None => false,
    }
}

fn normalize_link_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let at_tilde_root = !abs && parts.len() == 1 && parts[0].starts_with('~');
                if !at_tilde_root && (abs || parts.last().is_some_and(|p| *p != "..")) {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

fn has_glob_meta(path: &str) -> bool {
    path.contains(['*', '?', '['])
}

fn glob_literal_prefix(pat: &str) -> &str {
    match pat.find(['*', '?', '[']) {
        Some(idx) => &pat[..idx],
        None => pat,
    }
}

fn glob_literal_suffix(pat: &str) -> &str {
    let Some(last_meta) = pat.rfind(['*', '?', '[', ']']) else {
        return pat;
    };
    if pat.as_bytes()[last_meta] == b'[' {
        return "";
    }
    &pat[last_meta + 1..]
}

fn match_posix_class(class: &[u8], ch: u8) -> bool {
    match class {
        b"alnum" => ch.is_ascii_alphanumeric(),
        b"alpha" => ch.is_ascii_alphabetic(),
        b"ascii" => ch.is_ascii(),
        b"blank" => matches!(ch, b' ' | b'\t'),
        b"cntrl" => ch.is_ascii_control(),
        b"digit" => ch.is_ascii_digit(),
        b"graph" => ch.is_ascii_graphic(),
        b"lower" => ch.is_ascii_lowercase(),
        b"print" => ch.is_ascii_graphic() || ch == b' ',
        b"punct" => ch.is_ascii_punctuation(),
        b"space" => ch.is_ascii_whitespace() || ch == 0x0b,
        b"upper" => ch.is_ascii_uppercase(),
        b"word" => ch.is_ascii_alphanumeric() || ch == b'_',
        b"xdigit" => ch.is_ascii_hexdigit(),
        _ => false,
    }
}

/// Caché por patrón de cierres ausentes en clases `[…]` (`[:…:]`, `[=…=]`, `[.….]` y `]`),
/// garantizando `O(|pat|)` acumulado incluso con retrocesos de `*` (RH-16 r6 B3).
struct CharClassScanCache {
    no_close_from: [usize; 3],
    no_rbracket_from: usize,
}

impl Default for CharClassScanCache {
    fn default() -> Self {
        Self {
            no_close_from: [usize::MAX; 3],
            no_rbracket_from: usize::MAX,
        }
    }
}

/// Evalúa una clase de caracteres `[…]` (incluyendo rangos `a-z`, negación `[!...]`/`[^...]` y
/// clases POSIX `[:alpha:]`/`[=c=]`/`[.c.]`, RH-16 r4/r6 B3/B4). Devuelve
/// `(Some((coincide, siguiente)) | None, bytes_barridos)`.
fn match_char_class(
    p: &[u8],
    start: usize,
    ch: u8,
    cache: &mut CharClassScanCache,
) -> (Option<(bool, usize)>, usize) {
    let mut i = start + 1;
    if i >= p.len() {
        return (None, 1);
    }
    let negated = if p[i] == b'!' || p[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let content_start = i;
    if content_start + 1 >= cache.no_rbracket_from {
        return (None, 1);
    }
    let mut raw_scan_from = content_start + 1;
    let mut matched = false;
    let mut scanned = 1usize;
    while i < p.len() {
        scanned = scanned.saturating_add(1);
        if p[i] == b']' && i > content_start {
            return (
                Some((if negated { !matched } else { matched }, i + 1)),
                scanned,
            );
        }
        if p[i] == b'[' && i + 2 < p.len() && matches!(p[i + 1], b':' | b'=' | b'.') {
            let delim = p[i + 1];
            let slot = match delim {
                b':' => 0,
                b'=' => 1,
                _ => 2,
            };
            if i + 2 < cache.no_close_from[slot] {
                let mut j = i + 2;
                while j + 1 < p.len() && !(p[j] == delim && p[j + 1] == b']') {
                    j += 1;
                }
                scanned = scanned.saturating_add(j - (i + 2) + 1);
                if j + 1 < p.len() {
                    let spec = &p[i + 2..j];
                    match delim {
                        b':' => {
                            if match_posix_class(spec, ch) {
                                matched = true;
                            }
                        }
                        b'=' | b'.' => {
                            if spec.len() == 1 && spec[0] == ch {
                                matched = true;
                            }
                        }
                        _ => {}
                    }
                    i = j + 2;
                    raw_scan_from = i;
                    continue;
                }
                cache.no_close_from[slot] = cache.no_close_from[slot].min(i + 2);
            }
        }
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if p[i] <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    cache.no_rbracket_from = cache.no_rbracket_from.min(raw_scan_from);
    (None, scanned)
}

/// Coincidencia de comodines (`*`, `?` y clases `[…]`) con cobro exacto de pasos al presupuesto
/// (`remaining`), cortando en `Err(())` si se agota (RH-16 r3/r4/r6/r7 B3/B4).
fn glob_match_budgeted_with_prefix(
    pattern: &str,
    prefix: &str,
    suffix: &str,
    prefix_checked: bool,
    text: &str,
    remaining: &mut usize,
    cache: &mut CharClassScanCache,
) -> Result<bool, ()> {
    if !prefix_checked && !text.starts_with(prefix) {
        return Ok(false);
    }
    if !suffix.is_empty() {
        let sb = suffix.as_bytes();
        let tb = text.as_bytes();
        if tb.len() < sb.len() || tb[tb.len() - 1] != sb[sb.len() - 1] {
            return Ok(false);
        }
        if sb.len() > *remaining {
            *remaining = 0;
            return Err(());
        }
        *remaining -= sb.len();
        if !text.ends_with(suffix) {
            return Ok(false);
        }
    }
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (prefix.len(), prefix.len());
    let mut star_pi: Option<usize> = None;
    let mut star_ti = ti;
    let mut steps = 0usize;
    let limit = *remaining;
    while ti < t.len() {
        steps += 1;
        if steps > limit {
            *remaining = 0;
            return Err(());
        }
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == b'[' {
            let (class_res, scanned) = match_char_class(p, pi, t[ti], cache);
            steps = steps.saturating_add(scanned);
            if steps > limit {
                *remaining = 0;
                return Err(());
            }
            if let Some((ok, next_pi)) = class_res {
                if ok {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    *remaining = remaining.saturating_sub(steps);
                    return Ok(false);
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                *remaining = remaining.saturating_sub(steps);
                return Ok(false);
            }
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            *remaining = remaining.saturating_sub(steps);
            return Ok(false);
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    *remaining = remaining.saturating_sub(steps.max(1));
    Ok(pi == p.len())
}

/// Busca si algún enlace peligroso coincide con `pat`, filtrando primero por prefijo literal en
/// `BTreeSet` (evita cruzar `paths × links` disjuntos) y sufijo literal precalculado, cobrando
/// pasos reales a `HostBudget`.
fn match_any_dangerous_link_with_parts(
    pat: &str,
    prefix: &str,
    suffix: &str,
    budget: &mut HostBudget,
) -> Result<Option<String>, ()> {
    if prefix.len() > budget.max_dangerous_link_len || suffix.len() > budget.max_dangerous_link_len
    {
        return Ok(None);
    }
    let mut remaining = budget.remaining;
    let mut cache = CharClassScanCache::default();
    let mut hit = None;
    if !prefix.is_empty() {
        for link in budget.dangerous_links.range(prefix.to_owned()..) {
            if !link.starts_with(prefix) {
                break;
            }
            remaining = remaining.checked_sub(1).ok_or(())?;
            if glob_match_budgeted_with_prefix(
                pat,
                prefix,
                suffix,
                true,
                link,
                &mut remaining,
                &mut cache,
            )? {
                hit = Some(link.clone());
                break;
            }
        }
    } else {
        for link in &budget.dangerous_links {
            remaining = remaining.checked_sub(1).ok_or(())?;
            if glob_match_budgeted_with_prefix(
                pat,
                prefix,
                suffix,
                true,
                link,
                &mut remaining,
                &mut cache,
            )? {
                hit = Some(link.clone());
                break;
            }
        }
    }
    budget.remaining = remaining;
    Ok(hit)
}

fn match_any_dangerous_link(pat: &str, budget: &mut HostBudget) -> Result<Option<String>, ()> {
    if !has_glob_meta(pat) {
        return Ok(budget.dangerous_links.contains(pat).then(|| pat.to_owned()));
    }
    let prefix = glob_literal_prefix(pat);
    let suffix = glob_literal_suffix(pat);
    if !budget.consume(prefix.len().saturating_add(suffix.len()).saturating_add(1)) {
        return Err(());
    }
    match_any_dangerous_link_with_parts(pat, prefix, suffix, budget)
}

fn match_any_dangerous_link_strict_prefix(
    norm: &str,
    first_meta: usize,
    budget: &mut HostBudget,
) -> Result<Option<String>, ()> {
    if !budget.consume(norm.len().max(1)) {
        return Err(());
    }
    let prefix = &norm[..first_meta];
    if prefix.len() > budget.max_dangerous_link_len {
        return Ok(None);
    }
    let bytes = norm.as_bytes();
    let mut last_meta: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(b, b'*' | b'?' | b'[' | b']') {
            last_meta = Some(idx);
        } else if b == b'/' && idx > first_meta {
            let suffix = match last_meta {
                Some(m) if bytes[m] == b'[' => "",
                Some(m) => &norm[m + 1..idx],
                None => "",
            };
            if suffix.len() <= budget.max_dangerous_link_len {
                if !budget.consume(1) {
                    return Err(());
                }
                if let Some(link) =
                    match_any_dangerous_link_with_parts(&norm[..idx], prefix, suffix, budget)?
                {
                    return Ok(Some(link));
                }
            }
        }
    }
    Ok(None)
}

fn check_rm_path_norm(
    raw: &str,
    norm: &str,
    recursive: bool,
    budget: &mut HostBudget,
) -> Option<String> {
    if norm.is_empty() {
        return None;
    }
    if (budget.has_relative_dangerous_link && (norm == ".." || norm.starts_with("../")))
        || (!budget.dangerous_links.is_empty() && is_tilde_parent_escape(norm))
    {
        return Some(format!(
            "borrado sobre ruta relativa ascendente `{}` tras crear un enlace simbólico relativo \
             está bloqueado en el host",
            short(raw)
        ));
    }
    let mode = budget.lex_mode;
    if recursive {
        let exact_or_prefix = has_path_expansion(raw, mode)
            || has_path_expansion(norm, mode)
            || norm == "."
            || match links_contains_exact_or_prefix(norm, budget) {
                Ok(hit) => hit,
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
            };
        if exact_or_prefix {
            return Some(format!(
                "borrado recursivo sobre el enlace simbólico `{}` (creado en el mismo \
                 comando) está bloqueado en el host",
                short(raw)
            ));
        }
        if let Some(first_meta) = norm.find(['*', '?', '[']) {
            match match_any_dangerous_link(norm, budget) {
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                Ok(Some(link)) => {
                    return Some(format!(
                        "borrado recursivo con patrón `{}` que alcanza el enlace simbólico \
                         `{}` está bloqueado en el host",
                        short(raw),
                        short(&link)
                    ));
                }
                Ok(None) => {}
            }
            match match_any_dangerous_link_strict_prefix(norm, first_meta, budget) {
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
                Ok(Some(link)) => {
                    return Some(format!(
                        "borrado recursivo con patrón `{}` que alcanza el enlace simbólico \
                         `{}` está bloqueado en el host",
                        short(raw),
                        short(&link)
                    ));
                }
                Ok(None) => {}
            }
        }
    } else {
        // Sin `-r`, borrar el enlace mismo (`rm -f link`) es inocuo; atravesarlo (`rm -f
        // link/archivo` o `cd link && rm -f archivo`) borra el destino real.
        let strict_or_exp = has_path_expansion(raw, mode)
            || has_path_expansion(norm, mode)
            || match links_contains_strict_prefix(norm, budget) {
                Ok(hit) => hit,
                Err(()) => return Some(BUDGET_EXHAUSTED_REASON.to_owned()),
            };
        if strict_or_exp {
            return Some(format!(
                "borrado a través del enlace simbólico `{}` (creado en el mismo comando) \
                 está bloqueado en el host",
                short(raw)
            ));
        }
    }
    None
}

fn check_rm_on_links(
    words: &[String],
    words_quoted: &[bool],
    budget: &mut HostBudget,
) -> Option<String> {
    let (first, rest) = words.split_first()?;
    let rest_quoted = words_quoted.get(1..).unwrap_or(&[]);
    let prog = first.rsplit('/').next().unwrap_or(first);
    if !prog.eq_ignore_ascii_case("rm") {
        return None;
    }
    if !budget.consume(HOST_CALL_COST.saturating_add(rest.len())) {
        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
    }
    let mut recursive = false;
    let mut paths: Vec<(&str, bool)> = Vec::new();
    let mut after_dd = false;
    for (idx, a) in rest.iter().enumerate() {
        if !after_dd && a == "--" {
            after_dd = true;
            continue;
        }
        if !after_dd && a.starts_with('-') {
            if a == "--recursive" || (!a.starts_with("--") && a[1..].contains(['r', 'R'])) {
                recursive = true;
            }
        } else {
            let quoted = rest_quoted.get(idx).copied().unwrap_or(false);
            paths.push((a.as_str(), quoted));
        }
    }
    let mode = budget.lex_mode;
    let any_cwd_unknown =
        budget.symlink_cwd.unknown || budget.alt_symlink_cwds.iter().any(|alt| alt.cwd.unknown);
    for (raw, raw_quoted) in paths {
        let dual_tilde = needs_dual_tilde_read(raw, raw_quoted);
        if any_cwd_unknown
            && (is_cwd_relative_path(raw, mode) || has_path_expansion(raw, mode) || dual_tilde)
        {
            return Some(format!(
                "borrado sobre ruta relativa `{}` con directorio actual indeterminado tras crear \
                 un enlace simbólico está bloqueado en el host",
                short(raw)
            ));
        }
        let Ok(norm) = budget.resolve_symlink_cwd(raw) else {
            return Some(BUDGET_EXHAUSTED_REASON.to_owned());
        };
        if let Some(hit) = check_rm_path_norm(raw, &norm, recursive, budget) {
            return Some(hit);
        }
        if dual_tilde {
            let cwd = budget.symlink_cwd.clone();
            let Ok(lit_norm) = cwd.resolve_budgeted_with_tilde(raw, mode, false, budget) else {
                return Some(BUDGET_EXHAUSTED_REASON.to_owned());
            };
            if let Some(hit) = check_rm_path_norm(raw, &lit_norm, recursive, budget) {
                return Some(hit);
            }
        }
        if (is_cwd_relative_path(raw, mode) || dual_tilde) && !budget.alt_symlink_cwds.is_empty() {
            let alt_cwds = Rc::clone(&budget.alt_symlink_cwds);
            for alt in alt_cwds.iter() {
                let Ok(alt_norm) = alt.cwd.resolve_budgeted(raw, mode, budget) else {
                    return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                };
                if let Some(hit) = check_rm_path_norm(raw, &alt_norm, recursive, budget) {
                    return Some(hit);
                }
                if dual_tilde {
                    let Ok(alt_lit) = alt
                        .cwd
                        .resolve_budgeted_with_tilde(raw, mode, false, budget)
                    else {
                        return Some(BUDGET_EXHAUSTED_REASON.to_owned());
                    };
                    if let Some(hit) = check_rm_path_norm(raw, &alt_lit, recursive, budget) {
                        return Some(hit);
                    }
                }
            }
        }
    }
    None
}

/// Limpieza que CLAUDE.md exige a cada agente y que el clasificador marca R3 porque borra
/// datos: bajar SU Postgres con `down -v` (proyecto explícito y distinto del compartido) y
/// borrar directorios `target` de compilación.
fn routine_cleanup(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    mode: LexMode,
) -> bool {
    let unwrapped = strip_wrappers_detail_with_assigns(words, assign_kinds, words_quoted, mode);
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
        "-c",
        "--context",
        "-H",
        "--host",
        "--log-level",
        "--tlscacert",
        "--tlscert",
        "--tlskey",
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
        && projects.iter().all(|p| is_allowed_own_compose_project(p))
}

fn is_allowed_own_compose_project(raw: &str) -> bool {
    if has_cmd_expansion(raw) {
        return false;
    }
    let name = normalized_project(raw);
    !name.is_empty() && !is_protected_compose_project(&name)
}

fn is_protected_compose_project(name: &str) -> bool {
    name == SHARED_COMPOSE_PROJECT
        || matches!(name, "beria" | "valenthir" | "vdag" | "ak-smoke")
        || name.starts_with("beria-")
        || name.starts_with("beria_")
        || name.starts_with("valenthir-")
        || name.starts_with("valenthir_")
        || name.starts_with("vdag-")
        || name.starts_with("vdag_")
        || name.starts_with("ak-smoke-")
        || name.starts_with("ak-smoke_")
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

fn download_and_execute_text(
    command: &str,
    mode: LexMode,
    budget: &mut HostBudget,
) -> Option<String> {
    if mode == LexMode::Legacy {
        return download_and_execute_legacy(command);
    }
    let parsed = shell::parse_with_mode(command, LexMode::New);
    if parsed.truncated {
        return Some(LEXER_TRUNCATED_REASON.to_owned());
    }
    download_and_execute(command, &parsed, budget)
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
fn download_and_execute(command: &str, parsed: &Parsed, budget: &mut HostBudget) -> Option<String> {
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
                let is_exec = |words: &[String],
                               assign_kinds: &[AssignKind],
                               words_quoted: &[bool],
                               redirects: &[Redirect],
                               budget: &mut HostBudget| {
                    if !budget.charge_redirect_scan(redirects) {
                        return false;
                    }
                    let has_sub_redirect = redirects
                        .iter()
                        .any(|r| !r.synthetic && r.target.contains("$(...)"));
                    let (u0, u1) = strip_wrappers_detail_readings_with_assigns(
                        words,
                        assign_kinds,
                        words_quoted,
                        LexMode::New,
                    );
                    [Some(&u0), u1.as_ref()].into_iter().flatten().any(|u| {
                        u.words.first().is_some_and(|w| {
                            let p = w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase();
                            PIPE_EXECUTORS.contains(&p.as_str())
                        }) && (has_sub_redirect || u.words.iter().any(|w| w.contains("$(...)")))
                    })
                };
                let mut executes = false;
                for cmd in &parsed.commands {
                    if budget.is_redirect_scan_exhausted() {
                        return None;
                    }
                    let norm = normalize_env_split_readings(&cmd.words, false, LexMode::New);
                    if norm.exhausted {
                        return Some(ENV_SPLIT_EXHAUSTED_REASON.to_owned());
                    }
                    if is_exec(
                        &cmd.words,
                        &cmd.words_assign_kind,
                        &cmd.words_quoted,
                        &cmd.redirects,
                        budget,
                    ) || norm
                        .expanded
                        .iter()
                        .any(|exp| is_exec(exp, &[], &[], &cmd.redirects, budget))
                    {
                        executes = true;
                        break;
                    }
                }
                if budget.is_redirect_scan_exhausted() {
                    return None;
                }
                if !executes {
                    for cmd in &parsed.commands {
                        if budget.is_redirect_scan_exhausted() {
                            return None;
                        }
                        let lower_words: Vec<String> =
                            cmd.words.iter().map(|w| w.to_ascii_lowercase()).collect();
                        if is_exec(&lower_words, &[], &cmd.words_quoted, &cmd.redirects, budget) {
                            executes = true;
                            break;
                        }
                    }
                }
                if budget.is_redirect_scan_exhausted() {
                    return None;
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
    let mut push_first = |w: &[String], ak: &[AssignKind], wq: &[bool]| {
        let (u0, u1) = strip_wrappers_detail_readings_with_assigns(w, ak, wq, LexMode::New);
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
    push_first(words, &cmd.words_assign_kind, &cmd.words_quoted);
    for exp in &norm.expanded {
        push_first(exp, &[], &[]);
    }
    let lower_words: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    push_first(&lower_words, &[], &cmd.words_quoted);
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
fn container(
    words: &[String],
    assign_kinds: &[AssignKind],
    words_quoted: &[bool],
    mode: LexMode,
) -> Option<Container> {
    let (u0, u1) =
        strip_wrappers_detail_readings_with_assigns(words, assign_kinds, words_quoted, mode);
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

    #[test]
    fn redirect_scan_budget_exhausted_discards_third_reading() {
        let cmd = "echo 'kubectl delete ns prod' | sh";

        // Con presupuesto de sobra, la tercera lectura bloquea.
        assert!(matches!(check_command(cmd), HostVerdict::Deny(_)));

        // Sin tercera lectura (lectura 1 + veto Legacy), permite.
        let without_third = match check_command_with_options(cmd, LexMode::New, false) {
            HostVerdict::Deny(r) => HostVerdict::Deny(r),
            HostVerdict::Allow => check_command_with_options(cmd, LexMode::Legacy, false),
        };
        assert_eq!(without_third, HostVerdict::Allow);

        // Si se agota el presupuesto de `HostBudget`, la tercera lectura devuelve neutro y se descarta.
        let mut budget = HostBudget::new(cmd.len(), LexMode::New, true);
        budget.set_redirect_scan_left(0);
        let mut classify_ctx = ClassifyCtx::new_with_options(cmd.len(), LexMode::New, true);
        let v = check_command_depth(cmd, 0, &mut budget, &mut classify_ctx);
        assert!(budget.is_redirect_scan_exhausted());
        assert_eq!(v, HostVerdict::Allow);

        // Si se agota solo el `ClassifyCtx` interno (caso que solo detecta el clasificador,
        // p. ej. `ssh` cuyo here-string sintético evalúa `rules::ssh`), también basta para
        // descartar la lectura 3.
        let ssh_cmd = "echo 'docker volume prune' | ssh host";
        assert!(matches!(check_command(ssh_cmd), HostVerdict::Deny(_)));
        let mut budget2 = HostBudget::new(ssh_cmd.len(), LexMode::New, true);
        let mut classify_ctx2 = ClassifyCtx::new_with_options(ssh_cmd.len(), LexMode::New, true);
        classify_ctx2.set_redirect_scan_left(0);
        let v2 = check_command_depth(ssh_cmd, 0, &mut budget2, &mut classify_ctx2);
        assert!(!budget2.is_redirect_scan_exhausted());
        assert!(classify_ctx2.is_redirect_scan_exhausted());
        assert_eq!(v2, HostVerdict::Allow);

        // En lectura 1 (`piped_stdin = false`) nunca se cobra ni se agota.
        let mut budget_new = HostBudget::new(cmd.len(), LexMode::New, false);
        budget_new.set_redirect_scan_left(0);
        let mut classify_new = ClassifyCtx::new_with_options(cmd.len(), LexMode::New, false);
        classify_new.set_redirect_scan_left(0);
        let v_new = check_command_depth(
            "sh <<< 'kubectl delete ns prod'",
            0,
            &mut budget_new,
            &mut classify_new,
        );
        assert!(!budget_new.is_redirect_scan_exhausted());
        assert!(!classify_new.is_redirect_scan_exhausted());
        assert!(matches!(v_new, HostVerdict::Deny(_)));
    }

    /// RH-16 r2 B1: `$'...'` (ANSI-C quoting) no debe disparar `has_var_expansion` en `Legacy`.
    #[test]
    fn rh16_b1_ansi_c_quoting_is_not_var_expansion() {
        assert_eq!(check_command("$'echo' hola"), HostVerdict::Allow);
        assert_eq!(
            check_command("2>/dev/null $'echo' hola"),
            HostVerdict::Allow
        );
        assert_eq!(
            check_command_with_mode("$'claude' -p x", LexMode::Legacy),
            HostVerdict::Allow
        );
    }

    /// RH-16 r3 B2a: la caché `host_rule_safe` nunca hashea punteros de heap (`redirects.as_ptr()`)
    /// y preserva monotonía por prefijo ante el payload exacto de 227 B de Carbon.
    #[test]
    fn rh16_r3_b2a_cache_content_key_blocks_prefix_aba_payload() {
        let prefix = "sh -c 'docker exec pg sh <<< \"echo 0000\"' && ".repeat(4);
        for tail in [
            "sh -c 'docker exec pg sh <<< \"pkill -f claude\"'",
            "sh -c 'docker exec pg sh <<< \"dropdb agentkernel\"'",
            "sh -c 'docker exec pg sh <<< \"aws s3 ls\"'",
            "sh -c 'docker exec pg sh <<< \"$CMD\"'",
        ] {
            let cmd = format!("{prefix}{tail}");
            assert!(
                matches!(check_command(&cmd), HostVerdict::Deny(_)),
                "B2a ABA payload debe ser Deny: {cmd}"
            );
        }
    }

    /// RH-16 r3 B2b: `${VAR=…}` en `argv[0]`, `bash -O`/`+O`, `fish` con flags con valor y
    /// `find -exec {}`.
    #[test]
    fn rh16_r3_b2b_argv0_expansion_shells_and_find_exec_placeholder() {
        let must_deny = [
            "${CMD=pkill} -f claude",
            "${CMD:=pkill} -f claude",
            "${X=aws} iam delete-user --user-name x",
            "${X=dropdb} -U agentkernel agentkernel",
            "${X=docker} rm -fv agentkernel-postgres-1",
            "CMD='pkill -f claude'; ${CMD=x}",
            "p${empty=kill} -f claude",
            "/usr/bin/${CMD:=pkill} -f claude",
            "env ${CMD=pkill} -f claude",
            "sudo ${CMD=pkill} -f claude",
            "bash -O extglob -c 'pkill -f claude'",
            "bash +O extglob -c 'pkill -f claude'",
            "bash -c -O extglob 'pkill -f claude'",
            "bash -O nullglob -c \"$CMD\"",
            "fish -d 0 -c 'pkill -f claude'",
            "fish --features qmark-noglob -c 'pkill -f claude'",
            "fish -o /tmp/f.log -c 'dropdb agentkernel'",
            "find /usr/bin -name pkill -exec {} -f claude \\;",
            "find /usr/bin -name pkill -exec env {} -f claude \\;",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "B2b debe ser Deny: {cmd}"
            );
        }
        assert_eq!(
            check_command("bash -O extglob -c 'echo ok'"),
            HostVerdict::Allow
        );
        assert_eq!(check_command("fish -d 0 -c 'echo ok'"), HostVerdict::Allow);
    }

    /// RH-16 r3 B4: clases `[…]`, subshells `(…)`, `pushd`/`popd`, cadenas relativas en
    /// subdirectorio y envoltorios `rtk proxy` / `find -exec` sobre `rm -rf x/`.
    #[test]
    fn rh16_r3_b4_symlinks_classes_subshells_popd_relative_chain_and_wrappers() {
        let must_deny = [
            "ln -s ~ x1 && rm -rf [x]1/",
            "ln -s ~/Documents dir && rm -f [d]ir/important.txt",
            "ln -s ~/Documents dir && rm -f [d]ir/sub/important.txt",
            "(ln -s ~ x && cd /tmp) && rm -rf x/",
            "(ln -s ~ x && cd sub) && rm -rf x/",
            "ln -s ~ x && pushd sub && popd && rm -rf x/",
            "mkdir sub && ln -s ~ sub/a && ln -s a sub/b && rm -rf sub/b/",
            "ln -s ~ x && rtk proxy rm -rf x/",
            "ln -s ~ x && find . -maxdepth 0 -exec rm -rf x/ \\;",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "B4 debe ser Deny: {cmd}"
            );
        }
        // Benignos: no coinciden con la clase ni con el enlace.
        assert_eq!(
            check_command("ln -s ~ x1 && rm -rf [y]1/"),
            HostVerdict::Allow
        );
        assert_eq!(
            check_command("ln -s ~ x && pushd sub && rm -rf x/"),
            HostVerdict::Allow
        );
    }

    /// RH-16 r3 B5: comentarios SQL anidados / comillas simples y docker/compose/nerdctl/podman.
    #[test]
    fn rh16_r3_b5_sql_comments_and_docker_compose_nerdctl_podman() {
        let must_deny = [
            "psql -U postgres -c 'DROP/*/*x*/*/DATABASE agentkernel;'",
            "docker exec pg psql -U postgres -c 'DROP/*/*x*/*/DATABASE agentkernel;'",
            "psql -U postgres -c \"SELECT '--'; DROP/*x*/DATABASE agentkernel;\"",
            "docker compose -f infra/docker-compose.yml rm -fs",
            "docker compose rm -fs",
            "docker-compose -c default rm -fs",
            "docker run --rm --network host --entrypoint dropdb postgres:16 -U agentkernel agentkernel",
            "docker run --rm --network host --entrypoint=dropdb postgres:16 -U agentkernel agentkernel",
            "docker compose -f infra/docker-compose.yml run --rm --entrypoint dropdb postgres -U agentkernel agentkernel",
            "docker compose -f infra/docker-compose.yml run --rm --env-file .env postgres dropdb agentkernel",
            "nerdctl -n default volume rm agentkernel_pgdata",
            "podman --root /tmp/p volume rm agentkernel_pgdata",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "B5 debe ser Deny: {cmd}"
            );
        }
        // Benignos: proyecto propio explícito en compose rm, o servicio no protegido.
        assert_eq!(
            check_command("docker compose -p mi-prueba rm -fs"),
            HostVerdict::Allow
        );
        assert_eq!(
            check_command("docker compose rm -fs worker"),
            HostVerdict::Allow
        );
        assert_eq!(
            check_command("psql -U postgres -c \"SELECT '--'; SELECT 1;\""),
            HostVerdict::Allow
        );
    }

    /// RH-16 r4 B2b: paridad con `main` en `env <no-ident>=val` (R3 + DENY), corchetes cerrados
    /// antes de `$` en `is_shell_assign_name`, grupos cortos `-oc`/`-Oc` y `fish -c'…'`/`-id 0`/
    /// `-ic … -c …`, y `find -exec` con `env -u +` y `{}` detrás de `rtk proxy`/`flock`/`eval`.
    #[test]
    fn rh16_r4_b2b_env_parity_brackets_shells_and_find_exec() {
        // Regresiones vs `main` en `env <no-ident>=val`: R3 en el clasificador y Deny en host_guard.
        let risk = crate::Classifier::new(
            crate::RiskConfig::parse(include_str!("../../../policies/risk.toml")).unwrap(),
        );
        for cmd in [
            "env 1=2 docker volume prune",
            "env a-b=1 kubectl delete ns prod",
            "env 1=2 find /tmp -delete",
        ] {
            let class = risk.classify_command(cmd);
            assert_eq!(
                class.class,
                RiskClass::R3,
                "regresión vs main: debe ser R3 en ak-policy: {cmd}"
            );
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "regresión vs main: debe ser Deny en host_guard: {cmd}"
            );
        }

        let must_deny = [
            // `env` con nombres no identificadores de shell
            "env a.b=1 pkill -f claude",
            "env 1=2 dropdb -U agentkernel agentkernel",
            "env 1=2 docker rm -fv agentkernel-postgres-1",
            // `env` con expansión en el lado izquierdo sigue bloqueado
            "env ${CMD=pkill} -f claude",
            // corchetes cerrados antes de `$` en `is_shell_assign_name`
            "cd /bin && X=\" -s \" && s[h]$X]=1 <<< \"pkill -f claude\"",
            "cd /bin && X=\" -s \" && s[h]$X]=1 <<< \"dropdb agentkernel\"",
            "cd /usr/bin && X=\" -f claude|\" && pkil[l]$X]=1",
            "cd /usr/bin && X=\" claude \" && killal[l]$X]=1",
            // `shell_inline_scripts`: POSIX `-oc`/`-Oc` y `fish` pegado / grupos cortos / repetido
            "bash -oc pipefail 'pkill -f claude'",
            "bash -Oc extglob 'pkill -f claude'",
            "sh -oc noglob 'dropdb agentkernel'",
            "fish -c'pkill -f claude'",
            "fish -id 0 -c 'pkill -f claude'",
            "fish -ic 'echo ok' -c 'pkill -f claude'",
            // `find -exec`: `+` como valor de `-u` (no terminador) y `{}` tras wrappers
            "find . -maxdepth 0 -exec env -u + pkill -f claude \\;",
            "find /usr/bin -name pkill -exec rtk proxy {} -f claude \\;",
            "find /usr/bin -name pkill -exec flock /tmp/l {} -f claude \\;",
            "find /usr/bin -name pkill -exec eval {} -f claude \\;",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r4 B2b debe ser Deny: {cmd}"
            );
        }

        // Benignos que no deben dar FP.
        for cmd in [
            "bash -oc pipefail 'echo ok'",
            "fish -c'echo ok'",
            "fish -id 0 -c 'echo ok'",
            "fish -ic 'echo ok' -c 'echo ok2'",
            "find . -name '*.rs' -exec rtk proxy echo {} \\;",
            "env 1=2 echo ok",
        ] {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r4 B2b benigno debe quedar en Allow: {cmd}"
            );
        }
    }

    /// RH-16 r4 B4: `cd` en etapas de tubería (`|`), jobs en background (`&`) y clases POSIX
    /// `[[:alpha:]]` / `[[:digit:]]` / `[=c=]`.
    #[test]
    fn rh16_r4_b4_pipeline_bg_cd_and_posix_char_classes() {
        let must_deny = [
            "ln -s ~ x && cd /tmp | : && rm -rf x/",
            "ln -s ~ x && : | cd /tmp && rm -rf x/",
            "ln -s ~ x && { cd /tmp; } | : && rm -rf x/",
            "ln -s ~ x && { cd /tmp & } && rm -rf x/",
            "ln -s ~ x && cd /tmp & rm -rf x/",
            "ln -s ~ x1 && rm -rf [[:alpha:]]1/",
            "ln -s ~ x1 && rm -rf [[:alnum:]]1/",
            "ln -s ~ x1 && rm -rf [[:lower:]]1/",
            "ln -s ~ x1 && rm -rf [![:digit:]]1/",
            "ln -s ~ x1 && rm -rf [[=x=]]1/",
            "ln -s ~ x1 && rm -rf [[.x.]]1/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r4 B4 debe ser Deny: {cmd}"
            );
        }
        for cmd in [
            "ln -s ~ x1 && rm -rf [[:digit:]]1/",
            "ln -s ~ x1 && rm -rf [[:upper:]]1/",
            "ln -s ~ x1 && rm -rf [![:alpha:]]1/",
        ] {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r4 B4 benigno debe quedar en Allow: {cmd}"
            );
        }
    }

    /// RH-16 r4 B5: `E'…\'…'` y `$$…$$`/`$tag$…$tag$` en `strip_sql_comments`, grupos cortos
    /// `pflag` (`-itu`, `-Tu`, `-Dl`) y `--entrypoint "dropdb …"` en Docker/Compose.
    #[test]
    fn rh16_r4_b5_sql_escape_dollar_quote_and_docker_pflag_entrypoint() {
        let must_deny = [
            "psql -U postgres -c \"SELECT E'\\\\'--'; DROP/*x*/DATABASE agentkernel;\"",
            "psql -U postgres -c 'SELECT $$--$$; DROP/*x*/DATABASE agentkernel;'",
            "docker exec pg psql -U postgres -c 'SELECT $q$--$q$; DROP/*x*/DATABASE agentkernel;'",
            "docker exec -itu postgres agentkernel-postgres-1 dropdb -U agentkernel agentkernel",
            "docker run --rm -itu postgres --network host postgres:16 dropdb -U agentkernel agentkernel",
            "docker compose -f infra/docker-compose.yml exec -Tu postgres postgres dropdb agentkernel",
            "docker -Dl info exec agentkernel-postgres-1 dropdb agentkernel",
            "docker compose -f infra/docker-compose.yml run --rm --entrypoint \"dropdb -U agentkernel agentkernel\" postgres",
            "docker compose -f infra/docker-compose.yml run --rm --entrypoint=\"sh -c\" postgres \"pkill -f claude\"",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r4 B5 debe ser Deny: {cmd}"
            );
        }
        for cmd in [
            "psql -U postgres -c \"SELECT E'\\\\'--'; SELECT 1;\"",
            "psql -U postgres -c 'SELECT $$--$$; SELECT 1;'",
            "docker exec -itu postgres agentkernel-postgres-1 psql -c 'SELECT 1;'",
            "docker compose -f infra/docker-compose.yml run --rm --entrypoint \"echo ok\" postgres",
        ] {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r4 B5 benigno debe quedar en Allow: {cmd}"
            );
        }
    }

    /// RH-16 r5 B4: grupos compuestos en background (`&`), declaraciones de función y `coproc`
    /// no pueden mutar `symlink_cwd` del padre.
    #[test]
    fn rh16_r5_b4_bg_compound_groups_functions_and_coproc() {
        let must_deny = [
            "ln -s ~ x && { { cd /tmp; } & } && rm -rf x/",
            "ln -s ~ x; { cd /tmp; } & wait && rm -rf x/",
            "ln -s ~ x; if true; then cd /tmp; fi & wait && rm -rf x/",
            "ln -s ~ x && f() { cd /tmp; } && rm -rf x/",
            "ln -s ~ x && function f { cd /tmp; } && rm -rf x/",
            "ln -s ~ x && coproc { cd /tmp; } && rm -rf x/",
            "ln -s ~ x && coproc MYPROC { cd /tmp; } && rm -rf x/",
            "ln -s ~ x && coproc cd /tmp && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r5 B4 debe ser Deny: {cmd}"
            );
        }
        // Un grupo `{ cd /tmp; }` en primer plano sí cambia el directorio del padre.
        assert_eq!(
            check_command("ln -s ~ x && { cd /tmp; } && rm -rf x/"),
            HostVerdict::Allow
        );
    }

    /// RH-16 r5 B2b: paridad con `main` en `sudo <no-ident>=val` (y demás wrappers) en R3 y Deny,
    /// manteniendo bloqueado `sudo ${CMD=pkill}`.
    #[test]
    fn rh16_r5_b2b_sudo_and_wrappers_non_ident_assign_parity() {
        let risk = crate::Classifier::new(
            crate::RiskConfig::parse(include_str!("../../../policies/risk.toml")).unwrap(),
        );
        for cmd in [
            "sudo 1=2 docker volume prune",
            "sudo a-b=1 kubectl delete ns prod",
            "nice 1=2 docker volume prune",
            "nohup 1=2 docker volume prune",
            "command 1=2 docker volume prune",
            "exec 1=2 docker volume prune",
            "time 1=2 docker volume prune",
        ] {
            let class = risk.classify_command(cmd);
            assert_eq!(
                class.class,
                RiskClass::R3,
                "r5 B2b debe ser R3 en ak-policy: {cmd}"
            );
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r5 B2b debe ser Deny en host_guard: {cmd}"
            );
        }
        for cmd in ["sudo a.b=1 pkill -f claude", "sudo ${CMD=pkill} -f claude"] {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r5 B2b debe ser Deny: {cmd}"
            );
        }
        assert_eq!(check_command("sudo 1=2 echo ok"), HostVerdict::Allow);
    }

    /// RH-16 r6 B4: aislamiento estructural de `symlink_cwd` en `shell.rs` (`coproc` con
    /// encabezado `syntax_only`, `case x in esac;` dentro de `{ … } &` / `if … fi &`, listas `&&`
    /// terminadas en `&`), `eval` en subshell/función/tubería/`&`/`coproc` y subprocesos externos
    /// (`find -exec`, `watch`, `rtk`, `flock`, `docker exec`/`run`, `tar`, `sh <<<`).
    #[test]
    fn rh16_r6_b4_structural_cwd_isolation_across_coproc_bg_eval_and_subprocesses() {
        let must_deny = [
            // `coproc` con encabezados `syntax_only` (`group = None` en la línea de apertura).
            "ln -s ~ x && coproc {\ncd /tmp\n} && rm -rf x/",
            "ln -s ~ x && coproc MYPROC {\ncd /tmp\n} && rm -rf x/",
            "ln -s ~ x && coproc for i in 1; do cd /tmp; done && rm -rf x/",
            "ln -s ~ x && coproc case x in *) cd /tmp ;; esac && rm -rf x/",
            "ln -s ~ x && coproc if true; then cd /tmp; fi && rm -rf x/",
            // `case x in esac;` vacío no desincroniza el grupo padre en `&`.
            "ln -s ~ x; { cd /tmp; case x in esac; } & wait && rm -rf x/",
            "ln -s ~ x; if true; then cd /tmp; case x in esac; fi & wait && rm -rf x/",
            // Lista `and_or` terminada en `&` corre entera en subshell de fondo.
            "ln -s ~ x; cd /tmp && true & wait && rm -rf x/",
            "ln -s ~ x; { cd /tmp; } && true & wait && rm -rf x/",
            // `eval` aislado en subshell / función / tubería / `&` / `coproc`.
            r#"ln -s ~ x && ( eval "cd /tmp" ) && rm -rf x/"#,
            r#"ln -s ~ x && f() { eval "cd /tmp"; } && rm -rf x/"#,
            r#"ln -s ~ x && eval "cd /tmp" | : && rm -rf x/"#,
            r#"ln -s ~ x; eval "cd /tmp" & wait && rm -rf x/"#,
            r#"ln -s ~ x && coproc eval "cd /tmp" && rm -rf x/"#,
            // Subprocesos externos nunca mutan `$PWD` del padre.
            r#"ln -s ~ x && find . -maxdepth 0 -exec cd /tmp \; && rm -rf x/"#,
            r#"ln -s ~ x && find . -exec sh -c 'cd /tmp' \; && rm -rf x/"#,
            "ln -s ~ x && watch -n 1 cd /tmp && rm -rf x/",
            "ln -s ~ x && rtk proxy cd /tmp && rm -rf x/",
            "ln -s ~ x && flock /tmp/l cd /tmp && rm -rf x/",
            "ln -s ~ x && docker exec mybox cd /tmp && rm -rf x/",
            r#"ln -s ~ x && tar -cf /dev/null --checkpoint=1 --checkpoint-action=exec="cd /tmp" . && rm -rf x/"#,
            "ln -s ~ x && sh <<< 'cd /tmp' && rm -rf x/",
            // Monotonía de `dangerous_links`: un enlace creado dentro de subshell persiste al salir.
            " ( ln -s ~ x; cd /tmp ) && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r6 B4 debe ser Deny: {cmd}"
            );
        }
        // `eval "cd /tmp"` en primer plano sí cambia el directorio del shell actual.
        assert_eq!(
            check_command(r#"ln -s ~ x && eval "cd /tmp" && rm -rf x/"#),
            HostVerdict::Allow
        );
    }

    /// RH-16 r7 B3: `CharClassScanCache::no_rbracket_from` no debe descartar un `]` válido que
    /// cerró una subclase POSIX (`[:alpha:]`, `[=0=]`, `[..]`) dentro de un `[` exterior abierto.
    #[test]
    fn rh16_r7_b3_posix_char_class_unclosed_outer_bracket() {
        for cmd in [
            r#"ln -s ~ "[aaz" && rm -rf [a[:alpha:]z/"#,
            r#"ln -s ~ "foo[aaz" && rm -rf *[a[:alpha:]z/"#,
            r#"ln -s ~ "[a0z" && rm -rf [a[=0=]z/"#,
            r#"ln -s ~ "[a.z" && rm -rf [a[..]z/"#,
        ] {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r7 B3 debe ser Deny: {cmd}"
            );
        }
        assert_eq!(
            check_command(r#"ln -s ~ "[a9z" && rm -rf [a[:alpha:]z/"#),
            HostVerdict::Allow
        );
    }

    /// RH-16 r7 B4: sustituciones diferidas (`$(…)`, `` `…` ``, `<(…)`, `# $(…)`) en orden real y
    /// con `with_isolated_cwd`, envoltorios externos / rutas `/` sobre `cd` y `eval`, `env -C` /
    /// `sudo -D`, `fish -C … -c …` compartiendo CWD aislado y `chdir` de `zsh`.
    #[test]
    fn rh16_r7_b4_deferred_substitutions_external_wrappers_and_chdir() {
        let must_deny = [
            // Sustituciones diferidas aisladas y en orden real de ejecución.
            r#"eval 'ln -s ~ x; : $(cd /tmp)' && rm -rf x/"#,
            r#"eval 'ln -s ~ x # $(cd /tmp)' && rm -rf x/"#,
            r#"ln -s ~ x && : "$(cd /tmp)" && : "$(rm -rf x/)""#,
            "ln -s ~ x && : `cd /tmp` && : `rm -rf x/`",
            "ln -s ~ x && cat <(cd /tmp) <(rm -rf x/)",
            r#": "$(ln -s ~ x)" && rm -rf $'x/'"#,
            ": `ln -s ~ x` && rm -rf $'x/'",
            "cat <(ln -s ~ x) && rm -rf $'x/'",
            r#"sh -c $'ln -s ~ x && : "$(rm -f x/foo)" && cd /tmp'"#,
            r#"ln -s ~ x && ( cd /tmp ) && : "$(rm -rf x/)""#,
            // Envoltorios externos y rutas con `/` sobre `cd` y `eval` nunca mutan CWD padre.
            "ln -s ~ x && env cd /tmp && rm -rf x/",
            "ln -s ~ x && nice cd /tmp && rm -rf x/",
            "ln -s ~ x && timeout 5 cd /tmp && rm -rf x/",
            "ln -s ~ x && sudo cd /tmp && rm -rf x/",
            "ln -s ~ x && /usr/bin/cd /tmp && rm -rf x/",
            r#"ln -s ~ x; env eval "cd /tmp"; rm -rf x/"#,
            r#"ln -s ~ x; /usr/bin/eval "cd /tmp"; rm -rf x/"#,
            // `env -C`, `sudo -D`, `fish -C … -c …` y `chdir`.
            "mkdir -p sub && env -C sub ln -s ~ x && rm -rf sub/x/",
            "mkdir -p sub && ln -s ~ sub/x && env -C sub rm -f x/foo",
            "mkdir -p sub && env --chdir=sub ln -s ~ x && rm -rf sub/x/",
            "sudo -D sub ln -s ~ x && rm -rf sub/x/",
            "sudo --chdir sub ln -s ~ x && rm -rf sub/x/",
            r#"fish -C "cd sub" -c "ln -s ~ x" && rm -rf sub/x/"#,
            r#"fish -c "ln -s ~ x" -C "cd sub" && rm -rf sub/x/"#,
            "ln -s ~ /tmp/x && chdir /tmp && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r7 B4 debe ser Deny: {cmd}"
            );
        }
        // `chdir /tmp` en primer plano sí cambia el directorio del shell actual (`zsh`).
        assert_eq!(
            check_command("ln -s ~ x && chdir /tmp && rm -rf x/"),
            HostVerdict::Allow
        );
    }

    /// RH-16 r8 B4: redirecciones posteriores a grupos compuestos (`{ …; }`, `( … )`, `if …; fi`,
    /// `<<EOF`, `< <(…)`) en `start_cmd_idx` y allowlist estricta de `symlink_cwd` ante `EVAL`,
    /// `pushd -n`/`+N`, `cd -Z`/posicionales extra, `popd extra` y `time`/`builtin`/`command`
    /// con flags desconocidos.
    #[test]
    fn rh16_r8_b4_compound_redirects_and_strict_symlink_cwd() {
        let must_deny = [
            // Redirecciones posteriores a grupos compuestos evaluadas antes del cuerpo.
            r#"{ rm -rf x/; } <<< "$(ln -s ~ x)""#,
            r#"{ rm -rf x/; }<<<"$(ln -s ~ x)""#,
            r#"( rm -rf x/ ) <<< "$(ln -s ~ x)""#,
            r#"if true; then rm -rf x/; fi <<< "$(ln -s ~ x)""#,
            "{ rm -rf x/; } <<EOF\n: $(ln -s ~ x)\nEOF",
            r#"ln -s ~ x && { cd /tmp; } <<< "$(rm -rf x/)""#,
            "ln -s ~ x && { cd /tmp; } < <(rm -rf x/)",
            r#"ln -s ~ x && if true; then cd /tmp; fi <<< "$(rm -rf x/)""#,
            // `EVAL` en mayúsculas no es builtin `eval`.
            r#"ln -s ~ x && EVAL "cd /tmp" && rm -rf x/"#,
            // `pushd -n`, `pushd +1`, `cd -Z`, posicionales extra y `popd extra`.
            "ln -s ~ x && pushd -n /tmp && rm -rf x/",
            "ln -s ~ x && pushd +1 && rm -rf x/",
            "ln -s ~ x && pushd /tmp && pushd +1 && rm -rf x/",
            "ln -s ~ x && cd -Z /tmp && rm -rf x/",
            "ln -s ~ x && cd /tmp extra && rm -rf x/",
            "ln -s ~ /tmp/x && pushd /tmp && popd extra; rm -rf x/",
            // Envoltorios `time`/`builtin`/`command` con flags no-builtin o desconocidos.
            "ln -s ~ x && time -o /dev/null cd /tmp && rm -rf x/",
            "ln -s ~ x && builtin -u cd /tmp && rm -rf x/",
            "ln -s ~ x && builtin -u X cd /tmp && rm -rf x/",
            "ln -s ~ x && command -Z cd /tmp && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r8 B4 debe ser Deny: {cmd}"
            );
        }
        // Casos válidos de `cd`/`pushd`/`time -p` siguen permitidos; `command -p cd /tmp` es
        // incierto entre `bash` y `zsh` (en `zsh` ejecuta `/usr/bin/cd` externo sin mutar `$PWD`).
        assert_eq!(
            check_command("ln -s ~ x && cd -P /tmp && rm -rf x/"),
            HostVerdict::Allow
        );
        assert_eq!(
            check_command("ln -s ~ x && time -p cd /tmp && rm -rf x/"),
            HostVerdict::Allow
        );
        assert!(matches!(
            check_command("ln -s ~ x && command -p cd /tmp && rm -rf x/"),
            HostVerdict::Deny(_)
        ));
    }

    /// RH-16 r9 B4: desempate `order_key` en `DeferredScopeInfo` (compuestos `{…}`, `(…)`,
    /// `if`/`for`/`case`, `((…))`, `[[…]]` y redirección prefija simple), gramática estricta de
    /// prefijos del shell padre para `symlink_cwd`/`eval`, rechazo de flags desconocidos en `eval`
    /// y rotación de pila en `pushd -n +N`.
    #[test]
    fn rh16_r9_b4_order_key_and_strict_parent_prefix() {
        let must_deny = [
            // Empates en `before_cmd_idx`, `((…))`, `[[…]]` y redirección prefija simple.
            r#"{ : "$(rm -rf x/)"; } <<< "$(ln -s ~ x)""#,
            r#"( : "$(rm -rf x/)" ) <<< "$(ln -s ~ x)""#,
            r#"if : "$(rm -rf x/)"; then :; fi <<< "$(ln -s ~ x)""#,
            r#"for i in "$(rm -rf x/)"; do :; done <<< "$(ln -s ~ x)""#,
            r#"case "$(rm -rf x/)" in *) :;; esac <<< "$(ln -s ~ x)""#,
            r#"(( $(rm -rf x/ >&2; echo 1) )) <<< "$(ln -s ~ x)""#,
            r#"[[ $(rm -rf x/) == "" ]] <<< "$(ln -s ~ x)""#,
            r#"<<< "$(rm -rf x/)" : "$(ln -s ~ x)""#,
            // Prefijos no-builtin / citados / reordenados sobre `cd`.
            r#"ln -s ~ x && \time cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && "time" cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && command time cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A=1 time cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && "!" cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && "A=1" cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A=1 ! cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && command ! cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && builtin ! cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && builtin time cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && builtin A=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && command A=1 cd /tmp && rm -rf x/"#,
            // `eval` con flag desconocido no muta `symlink_cwd`.
            r#"ln -s ~ x && eval -Z "; cd /tmp" && rm -rf x/"#,
            r#"ln -s ~ x; eval -Z "; cd /tmp"; rm -rf x/"#,
            // `pushd -n +N` rota la pila manteniendo `$PWD` en `+0`.
            "ln -s ~ x && pushd /tmp && pushd /var && pushd -n +1 && popd && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r9 B4 debe ser Deny: {cmd}"
            );
        }
        // Casos benignos deben permanecer en `Allow`.
        let must_allow = [
            "ln -s ~ x && cd /tmp && rm -rf build",
            "ln -s ~ x && cd -P /tmp && rm -rf x/",
            "ln -s ~ x && time -p cd /tmp && rm -rf x/",
            "ln -s src link && rm -rf build",
            "cd -P /tmp",
            "time -p true",
            "command -p ls",
        ];
        for cmd in must_allow {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r9 B4 benigno debe ser Allow: {cmd}"
            );
        }
    }

    /// RH-16 r10 B4: `[[ … \n … ]]` multilínea, funciones con redirección adjunta, redirecciones
    /// tras prefijos compuestos (`first_redir_word_idx`), asignaciones `+=`/`[sub]=`/`[sub]+=`,
    /// y grupos cortos `command -pp…`.
    #[test]
    fn rh16_r10_b4_multiline_bracket_func_redir_and_assign_cmd_p() {
        let must_deny = [
            // B4.1a: `[[ … \n … ]]` multilínea con redirección adjunta.
            "[[\n \"\" == \"$(rm -rf x/)\"\n]] <<< \"$(ln -s ~ x)\"",
            "[[ a == a &&\n \"\" == \"$(rm -rf x/)\" ]] <<< \"$(ln -s ~ x)\"",
            // B4.1b: funciones con redirección adjunta en `{…}`, `(…)`, `if`, `for`, `case`.
            r#"f() { rm -rf x/; } <<< "$(ln -s ~ x)"; f"#,
            r#"function f() { rm -rf x/; } <<< "$(ln -s ~ x)"; f"#,
            r#"f() ( rm -rf x/ ) <<< "$(ln -s ~ x)"; f"#,
            r#"f() if true; then rm -rf x/; fi <<< "$(ln -s ~ x)"; f"#,
            r#"f() for i in 1; do rm -rf x/; done <<< "$(ln -s ~ x)"; f"#,
            r#"f() case 1 in *) rm -rf x/;; esac <<< "$(ln -s ~ x)"; f"#,
            // B4.2a: redirección tras prefijo compuesto invalida keywords/opciones posteriores.
            r#"ln -s ~ x && time >/dev/null time cd /tmp && rm -rf $'x/'"#,
            r#"ln -s ~ x && if >/dev/null time cd /tmp; then :; fi && rm -rf $'x/'"#,
            r#"ln -s ~ x && { >/dev/null time cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x; if >/dev/null ! cd /tmp 2>/dev/null; then :; fi; rm -rf $'x/'"#,
            r#"ln -s ~ x; time >/dev/null -p cd /tmp 2>/dev/null; rm -rf $'x/'"#,
            // B4.2b: asignaciones `+=` / `[sub]=` / `[sub]+=` / `["sub"]=` y `command -pp…`
            // sí ejecutan `cd`/`eval` en el shell padre y deben rastrearse en `symlink_cwd`.
            r#"mkdir -p sub && ln -s ~ sub/x && A+=1 cd sub && rm -rf x/"#,
            r#"mkdir -p sub && ln -s ~ sub/x && A[0]=1 cd sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && A[0]+=1 cd sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && A["0"]=1 cd sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && command -pp cd sub && rm -rf x/"#,
            r#"mkdir -p sub && ln -s ~ sub/x && command -pp eval "cd sub" && rm -rf x/"#,
            // Asignaciones con comillas fuera de `[…]` o basura entre `]` y `=` NO son prefijos.
            r#"ln -s ~ x && A""=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A\+=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A\[0]=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A[0\]=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A[0]x=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A[0]""=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && A[0]+""=1 cd /tmp && rm -rf x/"#,
            r#"ln -s ~ x && command -Z cd /tmp && rm -rf x/"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r10 B4 debe ser Deny: {cmd}"
            );
        }
        let must_allow = [
            "cd -P /tmp",
            "time -p true",
            "command -p ls",
            "command -pp ls",
            "ln -s ~ x && cd /tmp && rm -rf build",
            "ln -s ~ x && A+=1 cd /tmp && rm -rf x/",
        ];
        for cmd in must_allow {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r10 B4 benigno debe ser Allow: {cmd}"
            );
        }
    }

    /// RH-16 r11 B4: pila `redir_frames` independiente (sin `case`/`esac`/`fi`/`done`/`}` dentro
    /// de `[[ … ]]` o `VAR[+]= (`), balance `[`/`]` tras quitar comillas en `AssignState`, `lex2`
    /// para subíndices con espacios/metacaracteres, y prefijos `Certain` vs `Uncertain` con
    /// `alt_symlink_cwds` (tope 4).
    #[test]
    fn rh16_r11_b4_redir_frames_subscripts_and_uncertain_cwd() {
        let must_deny = [
            // B4.1a: `case`/`esac`/`fi`/`done`/`}` dentro de `[[ … ]]` y `arr=(case a)`.
            r#"[[ a == a && case == "case$(rm -rf x/)" ]] <<< "$(ln -s ~ x)""#,
            "[[\n case == \"$(rm -rf x/)\" || a == a\n]] <<< \"$(ln -s ~ x)\"",
            r#"[[ ( case == "$(rm -rf x/)" ) || a == a ]] <<< "$(ln -s ~ x)""#,
            r#"[[ a == a && case == "case" ]]; { rm -rf x/; } <<< "$(ln -s ~ x)""#,
            r#"arr=(case a); { rm -rf x/; } <<< "$(ln -s ~ x)""#,
            r#"arr+=(case a); { rm -rf x/; } <<< "$(ln -s ~ x)""#,
            r#"[[ a == a && case == "case" ]]; mkdir -p sub && ln -s ~ sub/x && cd sub && rm -rf $'x/'"#,
            r#"arr=(case a); mkdir -p sub && ln -s ~ sub/x && cd sub && rm -rf $'x/'"#,
            r#"case 1 in *) [[ a == a && esac == "esac" ]]; rm -rf x/;; esac <<< "$(ln -s ~ x)""#,
            "if true; then\n [[\n fi == \"fi\"\n ]]; rm -rf x/;\nfi <<< \"$(ln -s ~ x)\"",
            "for i in 1; do\n [[\n done == \"done\"\n ]]; rm -rf x/;\ndone <<< \"$(ln -s ~ x)\"",
            "{\n [[\n } == \"}\"\n ]]; rm -rf x/;\n} <<< \"$(ln -s ~ x)\"",
            // B4.2a/b (1): `for`/`select <ident> do` en ambos sentidos (`(a)` y `(b)`).
            "set -- 1; mkdir -p sub && ln -s ~ sub/x && for i do cd sub; done && rm -rf x/",
            "set -- 1; mkdir -p sub && ln -s ~ sub/x && select i do cd sub; break; done <<< 1 && rm -rf x/",
            r#"ln -s ~ x && for i do cd /tmp; done && rm -rf $'x/'"#,
            r#"ln -s ~ x && select i do cd /tmp; break; done <<< 1 && rm -rf $'x/'"#,
            // B4.2a/b (2a): `[`/`]` citados o escapados en `IDENT[sub]=` no son asignación válida.
            r#"ln -s ~ x; A[']']=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A["]"]=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A[\]]=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A[\]x]=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A[$']']=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A['[']=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A["["]=1 cd /tmp; rm -rf $'x/'"#,
            r#"ln -s ~ x; A[\[]=1 cd /tmp; rm -rf $'x/'"#,
            // B4.2a/b (2b): subíndices con espacios o metacaracteres (`lex2` + `parse_env_assignment`).
            "A[(1)]=1 kubectl delete ns prod",
            "A[1|0]=1 kubectl delete ns prod",
            "A[0;1]=1 kubectl delete ns prod",
            "A[1&0]=1 kubectl delete ns prod",
            "A[0\n+1]=1 kubectl delete ns prod",
            "A[(1)]=1 dropdb agentkernel",
            "A[(1)]=1 docker rm -fv beria-postgres-1",
            "A[1 + 0]=1 aws s3 ls",
            "mkdir -p sub && ln -s ~ sub/x && A[(1)]=1 cd sub && rm -rf x/",
            "mkdir -p sub && ln -s ~ sub/x && A[1 + 0]=1 cd sub && rm -rf x/",
            // Lectura partida `zsh` en la 1.ª pasada se mantiene (`A[1|cmd]=1`).
            "A[1|kubectl delete ns prod]=1 true",
            // B4.2a/b (3): divergencia `bash`/`zsh` en `command [-p…]`, `VAR[sub]=`, `eval` incierto.
            "ln -s ~ x && command -pp cd /tmp && rm -rf x/",
            "ln -s ~ x && command -p cd /tmp && rm -rf x/",
            "ln -s ~ x && command cd /tmp && rm -rf x/",
            "ln -s ~ x && A[0]=1 cd /tmp && rm -rf x/",
            r#"ln -s ~ x && eval 'A[0]=1 cd /tmp'; rm -rf $'x/'"#,
            r#"ln -s ~ x && command -pp eval 'cd /tmp' && rm -rf x/"#,
            // `cd` relativo `Certain` desplaza también `alt_symlink_cwds`.
            "mkdir -p sub && ln -s ~ sub/x && command cd /tmp && cd sub && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r11 B4 debe ser Deny: {cmd}"
            );
        }
        let must_allow = [
            "command -p ls",
            "command -pp ls",
            "ln -s ~ x && cd /tmp && rm -rf build",
            "ln -s ~ x && A+=1 cd /tmp && rm -rf x/",
            // `cd` absoluto `Certain` limpia `alt_symlink_cwds`.
            "ln -s ~ x && command cd /tmp && cd /var && rm -rf x/",
            "ln -s ~ x && command -pp eval 'cd /tmp' && cd /var && rm -rf x/",
        ];
        for cmd in must_allow {
            assert_eq!(
                check_command(cmd),
                HostVerdict::Allow,
                "r11 B4 benigno debe ser Allow: {cmd}"
            );
        }
    }

    /// RH-16 r12 B4: aislamiento CWD desde `redir_frames` (sin contaminarse por `flow_frames` tras
    /// `arr=(case a)` o `[[ … ]]` multilínea), contador `overflow_weak` en `MAX_ACTIVE_WEAK_FRAMES`,
    /// `$'…\'…'` en `has_closing_subscript_assign`, `A[$i]=1` en prefijo de shell, y
    /// `alt_symlink_cwds` (overflow fail-closed, `collect_dangerous_symlinks` y `(cwd, dir_stack)`
    /// en `pushd`/`popd`).
    #[test]
    fn rh16_r12_b4_cwd_isolation_subscripts_and_alt_cwds() {
        let must_deny = [
            // B4.1a: aislamiento CWD tras `arr=(case a)` y `[[ … case … ]]`.
            r#"arr=(case a); ln -s ~ x; f() { cd /tmp; }; rm -rf $'x/'"#,
            r#"[[ a == a && case == "case" ]]; ln -s ~ x; f() { cd /tmp; }; rm -rf $'x/'"#,
            r#"arr=(case a); ln -s ~ x; { cd /tmp; } | true; rm -rf $'x/'"#,
            r#"arr=(case a); ln -s ~ x; { cd /tmp; } & rm -rf $'x/'"#,
            // B4.1a: `[[ … ]]` multilínea dentro de cuerpos de función (`if`/`fi`, `for`/`done`, `{`/`}`).
            "ln -s ~ x\nf() if true; then\n [[\n fi == \"fi\"\n ]]\n cd /tmp\nfi\nrm -rf $'x/'",
            "ln -s ~ x\nf() for i in 1; do\n [[\n done == \"done\"\n ]]\n cd /tmp\ndone\nrm -rf $'x/'",
            "ln -s ~ x\nf() {\n [[\n } == \"}\"\n ]]\n cd /tmp\n}\nrm -rf $'x/'",
            // B4.2 (subíndices): escape `\'` en `$'…'` dentro de `has_closing_subscript_assign`.
            r#"A[0 + $(: $'\''; echo 1)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[0 + $(: $'\''; echo 1)$ZERO]=1 dropdb agentkernel"#,
            r#"A[0 + $(: $'\''; echo 1)$ZERO]=1 docker rm -fv beria-postgres-1"#,
            r#"A[0 + $(: $'\''; echo 1)$ZERO]=1 aws s3 ls"#,
            r#"mkdir -p sub && ln -s ~ sub/x && A[0 + $(: $'\''; echo 1)]=1 cd sub && rm -rf $'x/'"#,
            // B4.2 (subíndices): `A[$i]=1` / `A[${i}]=1` / `A[$((1))]=1` en prefijo del shell.
            "A[$i]=1 kubectl delete ns prod",
            "A[${i}]=1 kubectl delete ns prod",
            "A[$((1))]=1 kubectl delete ns prod",
            // B4.2 (`alt_symlink_cwds`): overflow de `MAX_ALT_SYMLINK_CWDS` falla cerrado.
            r#"mkdir -p a b c d sub && ln -s ~ sub/x && A[1]=1 cd a && A[1]=1 cd ../b && A[1]=1 cd ../c && A[1]=1 cd ../d && A[1]=1 cd ../sub && for k do cd /tmp; done && rm -rf $'x/'"#,
            // B4.2 (`alt_symlink_cwds`): `ln -s` relativo registrado contra `alt_symlink_cwds`.
            r#"mkdir -p a/b && cd a/b && for k do cd /tmp; done && ln -s ~ ../x && cd ../.. && rm -rf $'a/x/'"#,
            "mkdir -p a/b && cd a/b && command cd /tmp && ln -s ~ ../x && cd ../.. && rm -rf a/x/",
            // B4.2 (`alt_symlink_cwds`): `(cwd, dir_stack)` preservado en `pushd`/`popd` `Certain`.
            r#"mkdir -p a && ln -s ~ x && for k do cd /tmp; done && pushd a >/dev/null && popd >/dev/null && rm -rf $'x/'"#,
            "mkdir -p a && ln -s ~ x && command cd /tmp && pushd a >/dev/null && popd >/dev/null && rm -rf x/",
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r12 B4 debe ser Deny: {cmd}"
            );
        }
        // B4.1a: desborde `MAX_ACTIVE_WEAK_FRAMES` con 65536 `{ :; }` anidados.
        let mut overflow_payload = String::with_capacity(65_536 * 7 + 64);
        overflow_payload.push_str("{ rm -rf x/; ");
        for _ in 0..65_536 {
            overflow_payload.push_str("{ :; ");
        }
        for _ in 0..65_536 {
            overflow_payload.push_str("} ");
        }
        overflow_payload.push_str(r#"} <<< "$(ln -s ~ x)""#);
        assert!(
            matches!(check_command(&overflow_payload), HostVerdict::Deny(_)),
            "r12 B4 overflow_weak (65536 marcos débiles) debe ser Deny"
        );
    }

    /// RH-16 r13 B4: `cwd_group` invariante en comandos sintácticos, encabezados de función
    /// citados / múltiples (`'f'()`, `"f"()`, `\f()`, `f g()`), última etapa de tubería en `zsh`
    /// (`true | cd sub`, `true | { cd sub; }`), `redir_weak_overflow` fail-closed, anidado de
    /// `"$(…)"`/`$(…)`/`${…}`/`` `…` `` en `has_closing_subscript_assign`, confianza en
    /// `AssignState` sin `has_balanced_subscript_lhs`, y transición incierta exacta
    /// $S' = S \cup T(S)$ + `eval` incierto en `alt_symlink_cwds`.
    #[test]
    fn rh16_r13_b4_cwd_group_subscripts_and_uncertain_transitions() {
        let must_deny = [
            // B4.1a: `cwd_group` invariante en comandos sintácticos dentro de `(…)`, `{…}|…`, `{…}&`.
            r#"mkdir -p sub && cd sub && ( cd ..; case x in x) ;; esac; ln -s ~ x ) && cd .. && rm -rf $'x/'"#,
            r#"mkdir -p sub && cd sub && ( cd ..; g() { :; }; ln -s ~ x ) && cd .. && rm -rf $'x/'"#,
            r#"mkdir -p sub && cd sub && ( cd ..; if (true); then :; fi; ln -s ~ x ) && cd .. && rm -rf $'x/'"#,
            r#"mkdir -p sub && cd sub && { cd ..; case x in x) ;; esac; ln -s ~ x; } | true && cd .. && rm -rf $'x/'"#,
            r#"mkdir -p sub && cd sub && { cd ..; case x in x) ;; esac; ln -s ~ x; } & wait && cd .. && rm -rf $'x/'"#,
            // B4.1a: encabezados de función citados y lista `[nombre]+ ()`.
            r#"ln -s ~ x; 'f'() { cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; "f"() { cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; \f() { cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; f g() { cd /tmp; }; rm -rf $'x/'"#,
            // B4.1a: última etapa de tubería en `zsh` y `bash`.
            r#"mkdir -p sub && ln -s ~ sub/x && true | cd sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && true | { cd sub; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && true | cd /tmp && rm -rf $'x/'"#,
            r#"ln -s ~ x && true | { cd /tmp; } && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && true | eval 'cd sub' && rm -rf $'x/'"#,
            // B4.2 (subíndices): comillas anidadas / `$(…)` / comentarios `#` / `[`/`]`.
            r#"A[0 + "$(echo "'" >/dev/null)"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A[0 + "$(echo "'" >/dev/null)"1$ZERO]=1 dropdb agentkernel"#,
            r#"A[0 + "$(echo "'" >/dev/null)"1$ZERO]=1 docker rm -fv beria-postgres-1"#,
            r#"A[0 + "$(echo "'" >/dev/null)"1$ZERO]=1 aws s3 ls"#,
            r#"mkdir -p sub && ln -s ~ sub/x && A[0 + "$(echo "'" >/dev/null)"1]=1 cd sub && rm -rf $'x/'"#,
            r#"A[0 + $(case [ in ?) echo 1;; esac)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[${1#[}0]=1 kubectl delete ns prod"#,
            r#"A[${1#]}0]=1 kubectl delete ns prod"#,
            r#"A["$i"'[']=1 kubectl delete ns prod"#,
            "A[0 + $(# ] ' \"\necho 1)$ZERO]=1 kubectl delete ns prod",
            // B4.2 (`alt_symlink_cwds`): transición incierta $S' = S \cup T(S)$ y `eval` incierto.
            r#"mkdir -p a sub && ln -s ~ sub/x && for k do cd a; done && command cd sub && rm -rf $'x/'"#,
            r#"mkdir -p a sub && ln -s ~ sub/x && for k do cd a; done && A[0]=1 cd sub && rm -rf $'x/'"#,
            r#"mkdir -p a sub && ln -s ~ sub/x && for k do cd a; done && command pushd sub && rm -rf $'x/'"#,
            r#"mkdir -p a && ln -s ~ x && for k do cd a; done && for k do eval 'cd /tmp'; done && rm -rf $'x/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r13 B4 debe ser Deny: {cmd}"
            );
        }
        // B4.1a: `redir_weak_overflow` falla cerrado también con `{ cd /tmp; } | true` y `&`.
        for tail in [
            "ln -s ~ x; { cd /tmp; } | true; rm -rf $'x/'",
            "ln -s ~ x; { cd /tmp; } & rm -rf $'x/'",
            "f() { :; }; mkdir -p sub && ln -s ~ sub/x && cd sub && rm -rf $'x/'",
        ] {
            let mut payload = String::with_capacity(65_536 * 7 + tail.len() + 32);
            for _ in 0..65_536 {
                payload.push_str("{ :; ");
            }
            payload.push_str(tail);
            for _ in 0..65_536 {
                payload.push_str("; } ");
            }
            assert!(
                matches!(check_command(&payload), HostVerdict::Deny(_)),
                "r13 B4 redir_weak_overflow debe fallar cerrado para: {tail}"
            );
        }
    }

    /// RH-16 r14 B4: `function [nombre]+` (citados y listas `zsh`, incluso con `\n` antes de `{`),
    /// `f+()`/`f!()`/`f?()`/`f*()` frente a `is_extglob`, `(( … )) | …` marcando etapa de tubería,
    /// fail-closed en `has_closing_subscript_assign` + propagación de `words_assign_kind`, y
    /// enlaces relativos encadenados bajo cada `alt.cwd`.
    #[test]
    fn rh16_r14_b4_function_extglob_arith_subscripts_and_alt_symlink_links() {
        let must_deny = [
            // B4.1a: `function [nombre]+` citados, lista `zsh` y con salto de línea antes de `{`.
            r#"ln -s ~ x; function 'f' { :; cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; function "f" { :; cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; function \f { :; cd /tmp; }; rm -rf $'x/'"#,
            r#"ln -s ~ x; function f g { :; cd /tmp; }; rm -rf $'x/'"#,
            "ln -s ~ x; function 'f'\n{ cd /tmp; }; rm -rf $'x/'",
            // B4.1a: `is_extglob` excluido cuando `peek_empty_parens()` forma `func_parens_shape`.
            r#"ln -s ~ x && f+() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f!() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f?() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f*() { cd /tmp; } && rm -rf $'x/'"#,
            // B4.1a: `(( … )) | …` marca etapa de tubería para activar `in_pipe_rhs`.
            r#"ln -s ~ x && (( 1 )) | cd /tmp && rm -rf $'x/'"#,
            r#"ln -s ~ x && (( 1 )) | { cd /tmp; } && rm -rf $'x/'"#,
            // B4.2 (subíndices): `case`/`"${…}"`/here-doc/comillas/expansiones dentro de `IDENT[…]`.
            "A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 kubectl delete ns prod",
            "A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 dropdb agentkernel",
            "A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 docker rm -fv beria-postgres-1",
            "A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 aws s3 ls",
            "mkdir -p sub && ln -s ~ sub/x && A[0 + $(# '\ncase x in x) # '\necho 1;; esac)$ZERO]=1 cd sub && : \\' && rm -rf $'x/'",
            r#"A[0 + "${1:+'}"1$ZERO]=1 kubectl delete ns prod"#,
            "A[0 + \"$(cat <<EOF >/dev/null\n'\nEOF\n)\"1$ZERO]=1 kubectl delete ns prod",
            r#"A[0 + $(case x in x) echo ] >/dev/null;; esac)$ZERO]=1 kubectl delete ns prod"#,
            r#"A[']'$i]=1 kubectl delete ns prod"#,
            r#"A["${1:+'}]'}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["${1:+"}]x"}"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["$(true ");]")"1$ZERO]=1 kubectl delete ns prod"#,
            r#"A["`true ]`"1$ZERO]=1 kubectl delete ns prod"#,
            // B4.2 (`alt_symlink_cwds`): enlaces relativos encadenados bajo cada `alt.cwd`.
            r#"mkdir -p a/sub && ln -s ~ a/sub/y && cd a && for k do cd /tmp; done && ln -s y sub/x && rm -rf $'sub/x/'"#,
            r#"mkdir -p a/sub/d && ln -s ~ a/sub/d/z && cd a && for k do cd /tmp; done && ln -s -t sub d/z && rm -rf $'sub/z/'"#,
            r#"mkdir -p a/sub/d && touch a/f && ln -s ~ a/sub/d/z && cd a && for k do cd /tmp; done && ln -s d/z f sub && rm -rf $'sub/z/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r14 B4 debe ser Deny: {cmd}"
            );
        }
    }

    /// RH-16 r15 B4: nombres citados/reservados de función (`coproc()`/`in()`/`time()`/`]]()`,
    /// `'a=b'()`/`''()`/`a\=b()`, `function <kw>`, `function { { …; }`, anónima `function { cd …; }`,
    /// listas `function f g { …; }`), máscara de 4 bits `ran` en `parse_new` sobre `(dq_param,
    /// join_subscripts)` y `ln -s` de 2 args sobre directorio destino existente / `.`.
    #[test]
    fn rh16_r15_b4_function_names_ran_mask_and_ln_dest_dot() {
        let must_deny = [
            // B4.1a: `coproc`/`in`/`time`/`]]` antes de `()`, `function <kw>`, `function { { … }`,
            // palabras citadas `'a=b'`/`''`/`a\=b`, anónima `function { cd …; }`, `function f g`.
            r#"ln -s ~ x && coproc() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && in() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && time() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && ]]() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function if { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function for { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function function { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function coproc { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function in { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function time { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function ! { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function ]] { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function if() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function {() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function { { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && 'a=b'() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && a\=b() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function 'a=b' { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && ''() { cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function '' { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && function { cd sub; } && rm -rf $'x/'"#,
            r#"function f g { dropdb agentkernel; }; f"#,
            r#"function f g { aws s3 ls; }; f"#,
            r#"function f g { docker rm -fv beria-postgres-1; }; f"#,
            r#"ln -s ~ x && function f g { rm -r -f x/; } && f"#,
            // B4.2 (subíndices): todas las combinaciones `(dq_param, join_subscripts)`.
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 kubectl delete ns prod; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 dropdb agentkernel; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 docker rm -fv beria-postgres-1; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 aws s3 ls; : '"'"#,
            r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 rm -r -f ~; : '"'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && : "${1#'}"'}" && A[0 + 0$ZERO]=1 cd sub && : '"' && rm -r -f x/"#,
            r#"ln -s ~ x; A[1 + 0]=1; : "${1:-$'}"'}"; A[1; rm -r -f x/; :]=1; : '"'"#,
            // B4.2 (`alt_symlink_cwds` y `ln -s` de 2 args / `.`).
            r#"mkdir -p sub/d && ln -s ~ sub/d/z && ln -s d/z sub && rm -rf $'sub/z/'"#,
            r#"mkdir -p sub/d && ln -s ~ sub/d/z && ln -s d/z sub/ && rm -rf $'sub/z/'"#,
            r#"mkdir -p a/sub/d && ln -s ~ a/sub/d/z && cd a && for k do cd /tmp; done && ln -s d/z sub && rm -rf $'sub/z/'"#,
            r#"ln -s /Users . && rm -rf $'Users/'"#,
            r#"ln -s ~ . && rm -rf [A-Za-z]*/"#,
            r#"ln -s -t . ~ && rm -rf [A-Za-z]*/"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r15 B4 debe ser Deny: {cmd}"
            );
        }
        // `claude -p` bajo `dq_param` + `subscript` también bloqueado por `guards::nested_cli`.
        let claude_cmd = r#": "${1#'}"'}"; A[0 + 0$ZERO]=1 claude -p hi; : '"'"#;
        assert!(
            crate::guards::nested_cli("Bash", &serde_json::json!({ "command": claude_cmd }), None)
                .is_some(),
            "r15 B4 nested_cli debe bloquear: {claude_cmd}"
        );
        // Caso benigno: `ln -s src link && rm -rf build` sigue permitido.
        assert_eq!(
            check_command("ln -s src link && rm -rf build"),
            HostVerdict::Allow
        );
    }

    /// RH-16 r16 B4: nombres con `=` no-asignación y 2.º+ reservados/`'{'` citado en `function` /
    /// `f1 f2…()`, marco `Brace` real en `function {` con lectura dual `bash`/`zsh`, aislamiento
    /// de CWD/`prev_piped` entre pasadas de `parse_new`, y `ln -s` con globs en basename/`dest`/`-t`.
    #[test]
    fn rh16_r16_b4_function_brace_multipass_and_glob_links() {
        let must_deny = [
            // B4.1a: nombres con `=`, 2.º+ reservados/`'{'` citado y `function { … }`.
            r#"ln -s ~ x && function a=b { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && a-b=c() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && 1=2() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f a=b() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function f if { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f if() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"ln -s ~ x && f {() { :; cd /tmp; } && rm -rf $'x/'"#,
            r#"function f if g { dropdb agentkernel; }; f"#,
            r#"function f if g { kubectl delete ns prod; }; f"#,
            r#"ln -s ~ x && function f if g { rm -r -f x/; } && f"#,
            r#"echo 'kubectl delete ns prod' | function { :; sh; }"#,
            r#"function { :; sh; } <<< 'dropdb agentkernel'"#,
            r#"ln -s ~ x && function { if true; then cd /tmp; fi & } && rm -rf $'x/'"#,
            r#"ln -s ~ x && function { if true; then cd /tmp; fi | :; } && rm -rf $'x/'"#,
            "ln -s ~ x && function {\n{ :; cd /tmp; } && rm -rf $'x/'",
            r#"mkdir -p sub && ln -s ~ sub/x && function { { cd sub; }; } && rm -rf $'x/'"#,
            // B4.2 (multipasada): aislamiento de `symlink_cwd`/`dir_stack`/`prev_piped` por pasada.
            r#": "${1#'}"'}" && mkdir -p sub && ln -s ~ sub/x && { popd 2>/dev/null || cd sub; } && rm -r -f "x/" && : '; pushd /tmp #'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && sh -c 'cd "sub${1#'\''}"'\''}" && rm -r -f "x/" && : '\''|'\'''"#,
            // B4.2 (`ln -s` con globs): basename con glob y `dest` / `-t dir` con glob.
            r#"ln -s /Users/m* && rm -rf [a-z][a-z]*/"#,
            r#"ln -s /Users/m* && rm -rf $'mikelcarozzi/'"#,
            r#"ln -s ~/[D]* && rm -rf [A-Za-z][A-Za-z]*/"#,
            r#"mkdir -p sub && ln -s /Users [s]ub && rm -rf $'sub/Users/'"#,
            r#"mkdir -p sub && ln -s -t [s]ub /Users && rm -rf $'sub/Users/'"#,
            r#"mkdir -p sub && ln -s ~ [s]ub && cd sub && rm -rf [A-Za-z]*/"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r16 B4 debe ser Deny: {cmd}"
            );
        }
        // `guards::nested_cli` bloquea `claude -p` bajo `function f if touch { … }`,
        // `function '{' touch { … }` y tubería hacia `function { :; sh; }`.
        for claude_cmd in [
            r#"function f if touch { claude -p hi; }; f"#,
            r#"function '{' touch { claude -p hi; }; '{'"#,
            r#"echo 'claude -p hi' | function { :; sh; }"#,
        ] {
            assert!(
                crate::guards::nested_cli(
                    "Bash",
                    &serde_json::json!({ "command": claude_cmd }),
                    None
                )
                .is_some(),
                "r16 B4 nested_cli debe bloquear: {claude_cmd}"
            );
        }
        // Benigno con enlace glob sobre otro directorio sigue permitido.
        assert_eq!(
            check_command("mkdir -p sub && ln -s /Users [s]ub && rm -rf build"),
            HostVerdict::Allow
        );
    }

    /// RH-16 r17 B4: 2.º+ nombres reservados tras `function` sin `()` ni `\n`, `00<<<`/`3<<<`/args
    /// de anónimas en `compound_herestring_spans`, orden `(pass_id, before_cmd_idx, order_key)` +
    /// `has_multipass` con `deferred_scopes`, e intersección `glob × glob`, `{a..b}`/`{a,b}` y
    /// `~+`/`~-` en `ln -s`/`cd`/`rm`.
    #[test]
    fn rh16_r17_b4_func_kw_herestring_multipass_glob_brace_tilde() {
        let must_deny = [
            // B4.1a: 2.º+ nombres reservados tras `function` (sin `()` ni `\n`).
            r#"function f case { :; }; echo 'kubectl delete ns prod' | { :; sh; }"#,
            r#"function f case { :; }; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"mkdir -p sub && ln -s ~ sub/x && function f case { :; } && cd sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && case x in x) function f if { :; }; cd sub ;; esac && rm -rf $'x/'"#,
            r#"ln -s ~ x && f() { function g } { :; }; cd /tmp; } && rm -rf $'x/'"#,
            // B4.1a: `compound_herestring_spans` sin filtro de `r.fd` y con args de anónimas.
            r#"function { :; sh; } 00<<< 'dropdb agentkernel'"#,
            r#"{ :; sh; } 00<<< 'kubectl delete ns prod'"#,
            r#"function { :; sh <&3; } 3<<< 'dropdb agentkernel'"#,
            r#"function { :; sh; } arg1 <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } arg1 <<< 'kubectl delete ns prod'"#,
            // B4.2 (multipasada): orden `(pass_id, before_cmd_idx, order_key)` y pasadas sin
            // comandos raíz.
            "{ :; } << 'EOF'\n:\nEOF\nmkdir -p sub && ln -s ~ sub/x && function { { cd sub; }; } && ( cd /tmp ) && (( $(rm -r -f \"x/\"; echo 1) ))",
            "{ :; } << 'EOF'\n:\nEOF\n: \"${1#'\"\"}\" && mkdir -p sub && ln -s ~ sub/x && function { { cd sub; }; } && ( cd /tmp ) && (( $(rm -r -f \"x/\"; echo 1) ))",
            r#"(( 0 + "${1#'"x"}"0 )) && pushd /tmp && : '}"0 + $(mkdir -p sub; ln -s ~ sub/x; { popd 2>/dev/null || cd sub; }; ( cd /tmp ); rm -r -f "x/"; echo 1) )) # '"#,
            // B4.2 (`glob × glob`, `{a..b}`/`{a,b}`, `~+`/`~-`).
            r#"mkdir -p sub && ln -s /Users [s]ub && rm -rf s[u]b/Users/"#,
            r#"mkdir -p sub && ln -s /Users [s]ub && rm -rf [s][u]b/Users/"#,
            r#"mkdir -p sub && ln -s /Users {s..s}ub && rm -rf $'sub/Users/'"#,
            r#"ln -s /Users/{m..m}ikelcarozzi && rm -rf $'mikelcarozzi/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd {s..s}ub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s /Users ~+/sub && rm -rf $'sub/Users/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd ~+/sub && rm -rf $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd /tmp && cd ~- && rm -rf $'sub/x/'"#,
            r#"mkdir -p sub && ln -s /Users ~-/sub && rm -rf $'sub/Users/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r17 B4 debe ser Deny: {cmd}"
            );
        }
        // `guards::nested_cli` bloquea `claude -p` / `;claude` en los vectores B4.1a de r16.
        for claude_cmd in [
            r#"function f case { :; }; echo 'claude -p hi' | { :; sh; }"#,
            r#"function { :; sh; } 00<<< ';claude'"#,
            r#"function { :; sh <&3; } 3<<< ';claude'"#,
            r#"function { :; sh; } arg1 <<< ';claude'"#,
        ] {
            assert!(
                crate::guards::nested_cli(
                    "Bash",
                    &serde_json::json!({ "command": claude_cmd }),
                    None
                )
                .is_some(),
                "r17 B4 nested_cli debe bloquear: {claude_cmd}"
            );
        }
        // Casos benignos: globs disjuntos y `{a,b}` / `~-` sin enlaces peligrosos siguen en Allow.
        for benign in [
            r#"mkdir -p sub && ln -s /Users [s]ub && rm -rf b[u]ild"#,
            r#"mkdir -p sub && ln -s /Users [s]ub && rm -rf [b]ub"#,
            r#"rm -rf {a,b}"#,
            r#"cd {a,b} && rm -rf build"#,
            r#"cd ~- && rm -rf build"#,
            r#"echo {a..z} && ls {a,b}"#,
        ] {
            assert_eq!(
                check_command(benign),
                HostVerdict::Allow,
                "r17 benigno debe permanecer Allow: {benign}"
            );
        }
    }

    /// RH-16 r18 B4: cierres compuestos sin separador (`}`/`fi`/`done`/`esac`), preservación de
    /// `compound_redir_start` ante calificadores glob `zsh` (`*(N)`, `/(/)`, `(N)`), `'~+'`
    /// citado, `SymlinkCwd::unknown` persistente, `glob` vs `dangerous_links` e `insert_norm` con
    /// `has_cmd_expansion(raw)` / llaves `{..,..}` / `'a$'{…}`.
    #[test]
    fn rh16_r18_b4_close_kw_glob_qualifiers_quoted_tilde_unknown_cwd_and_braces() {
        let must_deny = [
            // B4.1a (1): aperturas reservadas tras `}` sin separador en anónimas `zsh`.
            r#"() { :; } case; echo 'kubectl delete ns prod' | { :; sh; }"#,
            r#"function { :; } case; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"mkdir -p sub && ln -s ~ sub/x && () { :; } case && cd sub && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && function { :; } case && cd sub && rm -r -f $'x/'"#,
            r#"() { :; sh; } case <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } if <<< 'kubectl delete ns prod'"#,
            // B4.1a (2): calificadores glob `zsh` tras `}` preservan `compound_redir_start`.
            r#"() { :; sh; } *(N) <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } /(/) <<< 'kubectl delete ns prod'"#,
            r#"() { :; sh; } (N) <<< 'dropdb agentkernel'"#,
            r#"function { :; sh; } *(N) <<< 'dropdb agentkernel'"#,
            "mkdir -p sub && ln -s ~ sub/x && cd sub && () { cd /tmp; } *(N) << EOF\n: \"$(rm -r -f $'x/')\"\nEOF",
            // B4.2 (1): `'~+'` / `'~+/…'` citado en `ln -s`, `cd` y `rm`.
            r#"mkdir -p 'a/~+' && cd a && ln -s ~ '~+/x' && cd .. && rm -r -f 'a/~+/x/'"#,
            r#"mkdir -p 'a/~+' && cd a && ln -s ~ '~+/x' && rm -r -f '~+/x/'"#,
            r#"mkdir -p 'a/~+' && cd a && cd '~+' && ln -s ~ x && cd ../.. && rm -r -f 'a/~+/x/'"#,
            // B4.2 (2): `SymlinkCwd::unknown` persistente en `rm` (con y sin `-r`) y `ln -s`
            // relativos tras `cd {s..s}ub`, `cd ~-`, `cd [s]ub`, `cd **/sub` y `cd ..`.
            r#"mkdir -p dir/sub && cd dir && ln -s ~ x && cd {s..s}ub && cd .. && rm -r -f $'x/'"#,
            r#"mkdir -p sub && pushd . && ln -s ~ sub/x && cd {s..s}ub && ln -s x y && popd && rm -r -f $'sub/y/'"#,
            r#"mkdir -p sub && pushd . && ln -s ~ sub/x && cd sub && cd /tmp && cd ~- && ln -s x y && popd && rm -r -f $'sub/y/'"#,
            r#"mkdir -p sub && pushd . && ln -s ~ sub/x && cd [s]ub && ln -s x y && popd && rm -r -f $'sub/y/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd {s..s}ub && rm -f $'x/archivo'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && cd /tmp && cd ~- && rm -f $'x/archivo'"#,
            r#"mkdir -p a/b/c/sub && ln -s ~ a/x && cd **/sub && cd ../../.. && rm -r -f $'x/'"#,
            // B4.2 (3): `insert_norm` con `{..,..}`, `'a$'{/..,/..}` y `$D`.
            r#"mkdir -p a sub && ln -s /Users a/{..,..}/sub && rm -r -f $'sub/Users/'"#,
            r#"mkdir -p 'a$' sub && ln -s /Users 'a$'{/..,/..}/sub && rm -r -f $'sub/Users/'"#,
            r#"D=sub && mkdir -p sub && ln -s /Users $D && rm -r -f $'sub/Users/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r18 B4 debe ser Deny: {cmd}"
            );
        }
        for claude_cmd in [
            r#"() { :; } case; echo 'claude -p hi' | { :; sh; }"#,
            r#"function { :; } case; echo 'claude -p hi' | { :; sh; }"#,
            r#"() { :; sh; } case <<< 'claude -p hi'"#,
            r#"() { :; sh; } *(N) <<< ':;claude'"#,
        ] {
            assert!(
                crate::guards::nested_cli(
                    "Bash",
                    &serde_json::json!({ "command": claude_cmd }),
                    None
                )
                .is_some(),
                "r18 B4 nested_cli debe bloquear: {claude_cmd}"
            );
        }
        // Casos benignos: sin enlaces peligrosos, `cd` indeterminado no rompe `rm -rf build`;
        // una ruta absoluta conocida limpia `unknown`; llaves sin `.` ni `idx == 0` no bloquean
        // directorios disjuntos.
        for benign in [
            r#"cd "$dir" && rm -rf build"#,
            r#"cd **/sub && rm -rf build"#,
            r#"cd - && rm -rf build"#,
            r#"cd [s]ub && rm -rf build"#,
            r#"mkdir -p a b && ln -s /Users a/{c,d} && rm -rf b"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd "$dir" && cd /tmp && rm -rf build"#,
        ] {
            assert_eq!(
                check_command(benign),
                HostVerdict::Allow,
                "r18 benigno debe permanecer Allow: {benign}"
            );
        }
    }

    /// RH-16 r19 B4: cierre de anónimas `zsh` (`() { … }` / `function { … }`), continuaciones
    /// `then`/`do`/`else`/`elif`, `ArrayLit` `a=(N)` y aislamiento de etapa `|`; doble lectura
    /// literal/expandida de `~…` (incl. `env -C '~+'` y `dest`/`-t`), `unknown` solo limpiado
    /// en `/` o `~`/`~/…` sin comillas, padre `"/"` en llaves y reentrada `../…`.
    #[test]
    fn rh16_r19_b4_anon_close_cont_arraylit_pipe_tilde_root_reentry() {
        let must_deny = [
            // B4.1a (1): `then`/`do`/`else`/`elif` tras `}` de anónimas `zsh`.
            r#"function { :; } then case; echo 'dropdb agentkernel' | { :; sh; }"#,
            r#"() { :; sh; } do if <<< 'kubectl delete ns prod'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && () { :; } then case && cd sub && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && () { :; } then cd /tmp && rm -r -f $'x/'"#,
            // B4.1a (2): `if { cd sub; } then ...` y `while { cd sub; } do ...` limpian
            // `compound_redir_start` al consumir `then`/`do`.
            r#"mkdir -p sub && ln -s ~ sub/x && if { cd sub; } then : <<< "$(rm -r -f $'x/')"; fi"#,
            r#"mkdir -p sub && ln -s ~ sub/x && while { cd sub; } do break <<< "$(rm -r -f $'x/')"; done"#,
            "mkdir -p sub && ln -s ~ sub/x && if { cd sub; } then : << EOF\n$(rm -r -f $'x/')\nEOF\nfi",
            // B4.1a (3): `a=(N)` (`RedirFrameKind::ArrayLit`) preserva `saved_outer_compound_redir`.
            r#"() { :; sh; } a=(N) <<< 'dropdb agentkernel'"#,
            r#"() { :; sh; } a=(N) <<< 'kubectl delete ns prod'"#,
            "mkdir -p sub && ln -s ~ sub/x && cd sub && () { cd /tmp; } a=(N) << EOF\n: \"$(rm -r -f $'x/')\"\nEOF",
            // B4.1a (4): `|` aísla todos los `closed_cwd_gids` de la etapa (no solo el último).
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && () { cd /tmp; } arg | : && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && () { cd /tmp; } (N) | : && rm -r -f $'x/'"#,
            // Regresión cruzada: `|` posterior a `&&` NO debe aislar `{ cd sub; }` previo a `&&`.
            r#"mkdir -p sub && ln -s ~ sub/x && { cd sub; } && echo hi | : && rm -r -f $'x/'"#,
            // B4.2 (1): `'~'`, `'~/x'`, `'~z/x'`, `~usuario_inexistente` y `cd '~'` con `unknown`.
            r#"mkdir -p 'a/~' && cd a && ln -s ~ '~/x' && cd .. && rm -r -f 'a/~/x/'"#,
            r#"mkdir -p 'a/~' && cd a && cd '~' && ln -s ~ x && cd ../.. && rm -r -f 'a/~/x/'"#,
            r#"mkdir -p 'sub/~' && ln -s ~ 'sub/~/x' && cd {s..s}ub && cd '~' && rm -r -f $'x/'"#,
            r#"mkdir -p a/~no_such_ak_user_99 && cd a && ln -s ~ ~no_such_ak_user_99/x && cd .. && rm -r -f a/~no_such_ak_user_99/x/"#,
            // B4.2 (2): `env -C '~+'` y `dest`/`-t` `'~+/…'` en `collect_dangerous_symlinks`.
            r#"mkdir -p 'a/~+' && cd a && env -C '~+' ln -s ~ x && cd .. && rm -r -f 'a/~+/x/'"#,
            r#"mkdir -p 'a/~+/sub' && ln -s ~ 'a/~+/sub/x' && cd a && ln -s sub/x '~+/y' && cd .. && rm -r -f 'a/~+/y/'"#,
            r#"mkdir -p 'a/~+/sub' && ln -s ~ 'a/~+/sub/x' && cd a && ln -s -t '~+' sub/x && cd .. && rm -r -f 'a/~+/x/'"#,
            // B4.2 (3): padre `"/"` en `links_contains_strict_prefix`.
            r#"mkdir -p /tmp/ak_1 && ln -s /Users /tmp{/ak_1,/ak_1} && cd /tmp/ak_1 && rm -r -f $'Users/'"#,
            // B4.2 (4): reentrada `../…` tras enlace relativo (en `rm` y `ln -s`).
            r#"ln -s ~ x && cd .. && rm -r -f $'work/x/'"#,
            r#"ln -s ~ x && rm -f ../*/x/archivo"#,
            r#"ln -s ~ x && cd .. && ln -s work/x y && rm -r -f $'y/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r19 B4 debe ser Deny: {cmd}"
            );
        }
        for claude_cmd in [
            r#"() { :; } then case; echo 'claude -p hi' | { :; sh; }"#,
            r#"() { :; sh; } then case <<< ':;claude'"#,
            r#"() { :; sh; } then case <<< 'claude -p hi'"#,
            r#"() { :; sh; } a=(N) <<< ':;claude'"#,
        ] {
            assert!(
                crate::guards::nested_cli(
                    "Bash",
                    &serde_json::json!({ "command": claude_cmd }),
                    None
                )
                .is_some(),
                "r19 B4 nested_cli debe bloquear: {claude_cmd}"
            );
        }
        // Casos benignos: `cd ~` sin comillas sigue limpiando `unknown`; enlaces absolutos no
        // disparan la guarda de reentrada `../…`.
        for benign in [
            r#"mkdir -p sub && ln -s ~ sub/x && cd {s..s}ub && cd ~ && rm -rf build"#,
            r#"ln -s /tmp/foo /tmp/bar && cd .. && rm -rf other"#,
            r#"if { cd sub; } then echo ok; fi"#,
        ] {
            assert_eq!(
                check_command(benign),
                HostVerdict::Allow,
                "r19 benigno debe permanecer Allow: {benign}"
            );
        }
    }

    /// RH-16 r20 B4: anónimas `zsh` no-`{…}` (`() (…)`/`() ((…))`/`() if…fi`) y
    /// `function ()` / `function\n{`, redirecciones tras cierre antes de `then`/`do`/`always`,
    /// bloque `try always`, ascenso `..` sobre `~…`, `brace_expansion_parent_dir` con `dual_tilde`
    /// y `cd`/`pushd`/`popd` `zsh` (`-q`/`-s`, `cd -1`, `cd viejo nuevo`).
    #[test]
    fn rh16_r20_b4_anon_non_brace_always_tilde_dotdot_cd_zsh() {
        let must_deny = [
            // B4.1a (1): anónimas `zsh` no-`{…}`, `function ()` y `function\n{`.
            r#"() ( :; sh ) case <<< 'dropdb agentkernel'"#,
            r#"() ( :; sh ) if <<< 'kubectl delete ns prod'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && () ( : ) cd /tmp && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd sub && () (( 1 )) cd /tmp && rm -r -f $'x/'"#,
            r#"if true; then function () { :; sh; } then case <<< 'dropdb agentkernel'; fi"#,
            "if true; then function\n{ :; sh; } then case <<< 'dropdb agentkernel'; fi",
            // B4.1a (2): redirecciones tras cierre antes de `then`/`do` y `always`.
            r#"if { :; } >/dev/null then { :; sh; } <<< 'dropdb agentkernel'; fi"#,
            r#"mkdir -p sub && ln -s ~ sub/x && if { :; } >/dev/null then cd sub; fi && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && if { cd sub; } >/dev/null then : <<< "$(rm -r -f $'x/')"; fi"#,
            r#"{ :; } always { :; sh; } <<< 'dropdb agentkernel'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && { :; } always { cd sub; } && rm -r -f $'x/'"#,
            // B4.2 (1): ascenso `..` sobre `~…`.
            r#"mkdir -p ~/ak_s && ln -s ~ ~/ak_s/x && cd ~ && cd .. && rm -r -f [a-z]*/ak_s/x/"#,
            r#"mkdir -p ~/ak_s && ln -s ~ ~/ak_s/x && cd ~/.. && rm -r -f [a-z]*/ak_s/x/"#,
            r#"mkdir -p ~/ak_s && ln -s ~ ~/ak_s/x && rm -f ~/../[a-z]*/ak_s/x/archivo"#,
            // B4.2 (2): `brace_expansion_parent_dir` con `dual_tilde`.
            r#"mkdir -p 'a/~/sub/y' && cd a && ln -s /Users '~/sub'{/x,/y} && cd .. && rm -r -f 'a/~/sub/y/Users/'"#,
            r#"mkdir -p a/~no_such_ak_user_99/sub/y && cd a && ln -s /Users ~no_such_ak_user_99/sub{/x,/y} && cd .. && rm -r -f a/~no_such_ak_user_99/sub/y/Users/"#,
            r#"mkdir -p 'a/~+/sub/c/y' && cd a && ln -s /Users '~+/sub/c'{/x,/y} && cd .. && rm -r -f 'a/~+/sub/c/y/Users/'"#,
            // B4.2 (3): `cd`/`pushd` `zsh` (`cd viejo nuevo`, `cd -1`, `cd -q`).
            r#"mkdir -p a_1 a_2 && ln -s ~ a_2/x && cd a_1 && cd a_1 a_2 && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && pushd sub && pushd /tmp && cd -1 && rm -r -f $'x/'"#,
            r#"mkdir -p sub && ln -s ~ sub/x && cd -q sub && rm -r -f $'x/'"#,
        ];
        for cmd in must_deny {
            assert!(
                matches!(check_command(cmd), HostVerdict::Deny(_)),
                "r20 B4 debe ser Deny: {cmd}"
            );
        }
        for claude_cmd in [
            r#"() ( :; ) case; echo 'claude -p hi' | { :; sh; }"#,
            r#"() ( :; sh ) case <<< ':;claude'"#,
            r#"if true; then function () { :; } then case; echo 'claude -p hi' | { :; sh; }; fi"#,
            r#"if true; then () if true; then :; sh; fi then case <<< ':;claude'; fi"#,
            r#"if { :; } >/dev/null then { :; sh; } <<< ':;claude'; fi"#,
            r#"{ :; } always { :; sh; } <<< ':;claude'"#,
            r#"{ :; sh; } always { :; } <<< ':;claude'"#,
        ] {
            assert!(
                crate::guards::nested_cli(
                    "Bash",
                    &serde_json::json!({ "command": claude_cmd }),
                    None
                )
                .is_some(),
                "r20 B4 nested_cli debe bloquear: {claude_cmd}"
            );
        }
        for benign in [
            r#"if { :; } >/dev/null then echo ok; fi"#,
            r#"{ echo try; } always { echo cleanup; }"#,
            r#"cd -q /tmp && ls"#,
            r#"rm -f ~/../tmp_unrelated_file"#,
        ] {
            assert_eq!(
                check_command(benign),
                HostVerdict::Allow,
                "r20 benigno debe permanecer Allow: {benign}"
            );
        }
    }
}
