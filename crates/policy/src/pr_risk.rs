//! Clasificación R3 por contenido real del PR (RH-17, ADR-0052).
//!
//! Evalúa tanto las rutas tocadas (incluidas las anteriores de renombrados, de forma léxica pura
//! sin sondear el filesystem del host) como el diff unificado de la forja con estado estricto por
//! archivo y hunk (`old_rem`/`new_rem`). Falla cerrado a R3 ante archivos truncados, diff
//! ausente/vacío/malformado, binarios, symlinks (`mode 120000` o `index ... 120000`), submódulos
//! (`mode 160000`, `index ... 160000` o `.gitmodules`), secretos (`ak_domain::memory::find_secret`),
//! recursos Terraform/K8s sensibles (incluidas ediciones sobre recursos existentes) y SQL
//! destructivo/IAM. Preserva `R2` cuando una ruta es `R2` (nunca degrada `R2` a `R1`).
//! 100% seguro ante UTF-8 multibyte (sin indexar `&str` por índice de byte arbitrario) y
//! estrictamente O(N). Nunca expone rutas ni fragmentos del diff en el resultado (`&'static str`).

use std::borrow::Cow;
use std::collections::HashMap;

use ak_domain::RiskClass;
use ak_domain::memory::{SecretRule, find_secret};

use crate::{RiskReason, TerraformConfig};

/// Resultado de clasificar el contenido real de un PR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrContentRisk {
    pub class: RiskClass,
    pub reason: RiskReason,
    /// Código estático seguro para auditoría (sin rutas ni texto del diff).
    pub detail: &'static str,
}

impl PrContentRisk {
    const fn new(class: RiskClass, reason: RiskReason, detail: &'static str) -> Self {
        Self {
            class,
            reason,
            detail,
        }
    }
}

fn risk_rank(r: RiskClass) -> u8 {
    match r {
        RiskClass::R0 => 0,
        RiskClass::R1 => 1,
        RiskClass::R2 => 2,
        RiskClass::R3 => 3,
    }
}

#[derive(Default)]
struct HunkState {
    old_rem: usize,
    new_rem: usize,
    /// Archivo actual según `diff --git` / `---` / `+++`.
    current_file: Option<String>,
    /// Encabezado de contexto del hunk (`@@ ... @@ <ctx>`).
    hunk_ctx: String,
    /// Líneas agregadas (`+`) acumuladas del hunk actual (para SQL multilínea).
    added_lines: Vec<String>,
    /// Líneas de contexto (` `) y modificadas (`+`/`-`) del hunk actual (para HCL/JSON/K8s).
    all_hunk_lines: Vec<(LineKind, String)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Context,
    Added,
    Removed,
}

impl HunkState {
    fn in_hunk(&self) -> bool {
        self.old_rem > 0 || self.new_rem > 0
    }

    fn clear_hunk(&mut self) {
        self.hunk_ctx.clear();
        self.added_lines.clear();
        self.all_hunk_lines.clear();
    }

    fn is_terraform_file(&self) -> bool {
        self.current_file.as_deref().is_some_and(|f| {
            let lower = f.to_ascii_lowercase();
            lower.ends_with(".tf") || lower.ends_with(".tf.json")
        })
    }

    fn is_tf_json_file(&self) -> bool {
        self.current_file
            .as_deref()
            .is_some_and(|f| f.to_ascii_lowercase().ends_with(".tf.json"))
    }

    fn is_k8s_manifest_ext(&self) -> bool {
        self.current_file.as_deref().is_some_and(|f| {
            let lower = f.to_ascii_lowercase();
            lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json")
        })
    }

    fn is_sql_file(&self) -> bool {
        self.current_file
            .as_deref()
            .is_some_and(|f| f.to_ascii_lowercase().ends_with(".sql"))
    }
}

/// Clasifica el riesgo del contenido real de un PR a partir de la lista de archivos y del diff
/// unificado entregados por la forja. Falla cerrado a `R3` cuando falta cualquiera de los dos o
/// ante binarios, symlinks, submódulos o hunks/cabeceras malformados.
pub(crate) fn classify_pr_content(
    terraform: &TerraformConfig,
    files: Option<&[String]>,
    diff: Option<&str>,
) -> PrContentRisk {
    let Some(files) = files else {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_files_truncated");
    };
    let Some(diff) = diff else {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_diff_unavailable");
    };
    if !files.is_empty() && diff.trim().is_empty() {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_diff_empty");
    }

    // 1. Rutas del PR (resolución léxica pura, sin sondear el FS del host).
    let mut best = PrContentRisk::new(RiskClass::R1, RiskReason::Reversible, "pr_content_clean");
    for path in files {
        if is_unsafe_repo_path(path) {
            return PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_content_unsafe_path",
            );
        }
        if is_gitmodules_path(path) {
            return PrContentRisk::new(RiskClass::R3, RiskReason::Secrets, "pr_content_submodule");
        }
        let c = crate::tools::classify_repo_path_lexical(path);
        if c.class == RiskClass::R3 {
            return PrContentRisk::new(RiskClass::R3, c.reason, "pr_sensitive_path");
        }
        if risk_rank(c.class) > risk_rank(best.class) {
            best = PrContentRisk::new(c.class, c.reason, "pr_sensitive_write_path");
        }
    }

    // 2. Diff unificado con estado estricto por archivo y hunk (`old_rem`/`new_rem`).
    let mut state = HunkState::default();
    for line in diff.lines() {
        if !state.in_hunk() {
            if is_binary_marker(line) {
                return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_content_binary");
            }
            if is_symlink_mode_line(line) {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Secrets,
                    "pr_content_symlink",
                );
            }
            if is_submodule_mode_line(line) {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Secrets,
                    "pr_content_submodule",
                );
            }
            if let Some(rest) = line.strip_prefix("index ") {
                if let Some(hit) = check_index_mode(rest) {
                    return hit;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("diff --git ") {
                if let Some(hit) = evaluate_hunk(terraform, &state) {
                    return hit;
                }
                state.clear_hunk();
                let Some((a_path, b_path)) = parse_diff_git_paths(rest) else {
                    return PrContentRisk::new(
                        RiskClass::R3,
                        RiskReason::Unknown,
                        "pr_diff_malformed_header",
                    );
                };
                if is_gitmodules_path(&a_path) || is_gitmodules_path(&b_path) {
                    return PrContentRisk::new(
                        RiskClass::R3,
                        RiskReason::Secrets,
                        "pr_content_submodule",
                    );
                }
                state.current_file = Some(b_path);
                continue;
            }
            if let Some(path) = line.strip_prefix("--- ") {
                if let Some(clean) = normalize_diff_header_path(path, "a/") {
                    if is_gitmodules_path(&clean) {
                        return PrContentRisk::new(
                            RiskClass::R3,
                            RiskReason::Secrets,
                            "pr_content_submodule",
                        );
                    }
                    // Preserva el archivo borrado cuando luego viene `+++ /dev/null`.
                    state.current_file = Some(clean);
                }
                continue;
            }
            if let Some(path) = line.strip_prefix("+++ ") {
                if let Some(clean) = normalize_diff_header_path(path, "b/") {
                    if is_gitmodules_path(&clean) {
                        return PrContentRisk::new(
                            RiskClass::R3,
                            RiskReason::Secrets,
                            "pr_content_submodule",
                        );
                    }
                    state.current_file = Some(clean);
                }
                continue;
            }
            if line.starts_with("new file mode ")
                || line.starts_with("old mode ")
                || line.starts_with("new mode ")
                || line.starts_with("deleted file mode ")
                || line.starts_with("similarity index ")
                || line.starts_with("dissimilarity index ")
                || line.starts_with("rename from ")
                || line.starts_with("rename to ")
                || line.starts_with("copy from ")
                || line.starts_with("copy to ")
                || line.starts_with("\\ ")
            {
                continue;
            }
            if line.starts_with("@@") {
                if let Some(hit) = evaluate_hunk(terraform, &state) {
                    return hit;
                }
                state.clear_hunk();
                let Some((old_c, new_c, ctx)) = parse_hunk_header(line) else {
                    return PrContentRisk::new(
                        RiskClass::R3,
                        RiskReason::Unknown,
                        "pr_diff_malformed_hunk",
                    );
                };
                state.old_rem = old_c;
                state.new_rem = new_c;
                state.hunk_ctx = ctx.to_owned();
                if let Some(hit) = scan_k8s_line(ctx, false, false) {
                    return hit;
                }
                if let Some(hit) =
                    scan_terraform_text(terraform, ctx, false, state.is_tf_json_file())
                {
                    return hit;
                }
                continue;
            }
            if !line.is_empty() {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Unknown,
                    "pr_diff_malformed_hunk",
                );
            }
            continue;
        }

        // Dentro de un hunk (`old_rem > 0 || new_rem > 0`):
        if line.starts_with('\\') {
            continue;
        }
        if let Some(content) = line.strip_prefix('+') {
            if state.new_rem == 0 {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Unknown,
                    "pr_diff_malformed_hunk",
                );
            }
            state.new_rem -= 1;
            if let Some(hit) = scan_single_line(LineKind::Added, content) {
                return hit;
            }
            state.added_lines.push(content.to_owned());
            state
                .all_hunk_lines
                .push((LineKind::Added, content.to_owned()));
        } else if let Some(content) = line.strip_prefix('-') {
            if state.old_rem == 0 {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Unknown,
                    "pr_diff_malformed_hunk",
                );
            }
            state.old_rem -= 1;
            if let Some(hit) = scan_single_line(LineKind::Removed, content) {
                return hit;
            }
            state
                .all_hunk_lines
                .push((LineKind::Removed, content.to_owned()));
        } else if line.is_empty() || line.starts_with(' ') {
            if state.old_rem == 0 || state.new_rem == 0 {
                return PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Unknown,
                    "pr_diff_malformed_hunk",
                );
            }
            state.old_rem -= 1;
            state.new_rem -= 1;
            let content = line.strip_prefix(' ').unwrap_or("");
            if let Some(hit) = scan_single_line(LineKind::Context, content) {
                return hit;
            }
            state
                .all_hunk_lines
                .push((LineKind::Context, content.to_owned()));
        } else {
            return PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Unknown,
                "pr_diff_malformed_hunk",
            );
        }

        if !state.in_hunk() {
            if let Some(hit) = evaluate_hunk(terraform, &state) {
                return hit;
            }
            state.clear_hunk();
        }
    }

    if state.in_hunk() {
        return PrContentRisk::new(RiskClass::R3, RiskReason::Unknown, "pr_diff_malformed_hunk");
    }
    if let Some(hit) = evaluate_hunk(terraform, &state) {
        return hit;
    }

    best
}

fn is_unsafe_repo_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.starts_with('~')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.split('/').any(|seg| seg == "..")
}

fn is_gitmodules_path(path: &str) -> bool {
    let normalized = path.trim().trim_start_matches("./");
    normalized
        .split('/')
        .any(|seg| seg.eq_ignore_ascii_case(".gitmodules"))
}

fn is_binary_marker(line: &str) -> bool {
    (line.starts_with("Binary files ") && line.ends_with(" differ")) || line == "GIT binary patch"
}

fn is_symlink_mode_line(line: &str) -> bool {
    matches!(
        line,
        "new file mode 120000" | "old mode 120000" | "new mode 120000" | "deleted file mode 120000"
    )
}

fn is_submodule_mode_line(line: &str) -> bool {
    matches!(
        line,
        "new file mode 160000" | "old mode 160000" | "new mode 160000" | "deleted file mode 160000"
    )
}

/// Detecta `index <sha1>..<sha2> 120000` (symlink existente modificado) o `160000` (submódulo
/// existente modificado).
fn check_index_mode(rest: &str) -> Option<PrContentRisk> {
    let mut parts = rest.split_whitespace();
    let _range = parts.next()?;
    let mode = parts.next()?;
    match mode {
        "120000" => Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_content_symlink",
        )),
        "160000" => Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_content_submodule",
        )),
        _ => None,
    }
}

/// Decodifica una ruta C-quoted de `git diff` (con escapes `\t`, `\n`, `\r`, `\"`, `\\` y octales
/// `\ooo`). Devuelve `(ruta_decodificada, resto_después_de_la_comilla_de_cierre)`.
fn parse_c_quoted_path(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let decoded = String::from_utf8(out).ok()?;
                return Some((decoded, &s[i + 1..]));
            }
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i)?;
                match esc {
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    b'"' => {
                        out.push(b'"');
                        i += 1;
                    }
                    b'\\' => {
                        out.push(b'\\');
                        i += 1;
                    }
                    b'0'..=b'7' => {
                        let d1 = *bytes.get(i)?;
                        let d2 = *bytes.get(i + 1)?;
                        let d3 = *bytes.get(i + 2)?;
                        if !(b'0'..=b'7').contains(&d2) || !(b'0'..=b'7').contains(&d3) {
                            return None;
                        }
                        let val = ((d1 - b'0') as u16) * 64
                            + ((d2 - b'0') as u16) * 8
                            + ((d3 - b'0') as u16);
                        out.push(u8::try_from(val).ok()?);
                        i += 3;
                    }
                    _ => return None,
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    None
}

/// Parsea el resto de `diff --git <a_token> <b_token>` soportando rutas sin comillas y rutas
/// C-quoted (`"a/dir con espacio/db.tf.json" "b/dir con espacio/db.tf.json"`).
fn parse_diff_git_paths(rest: &str) -> Option<(String, String)> {
    let trimmed = rest.trim();
    if trimmed.starts_with('"') {
        let (a_raw, after_a) = parse_c_quoted_path(trimmed)?;
        let after_a = after_a.strip_prefix(' ')?.trim_start();
        let b_raw = if after_a.starts_with('"') {
            let (b, tail) = parse_c_quoted_path(after_a)?;
            if !tail.trim().is_empty() {
                return None;
            }
            b
        } else {
            after_a.to_owned()
        };
        let a = a_raw.strip_prefix("a/")?.to_owned();
        let b = b_raw.strip_prefix("b/")?.to_owned();
        if a.is_empty() || b.is_empty() {
            return None;
        }
        return Some((a, b));
    }
    // Primer token sin comillas; el segundo puede ser `"b/..."` o `b/...`.
    if let Some(idx) = trimmed.find(" \"b/") {
        let a_raw = &trimmed[..idx];
        let (b_raw, tail) = parse_c_quoted_path(&trimmed[idx + 1..])?;
        if !tail.trim().is_empty() {
            return None;
        }
        let a = a_raw.strip_prefix("a/")?.to_owned();
        let b = b_raw.strip_prefix("b/")?.to_owned();
        if a.is_empty() || b.is_empty() {
            return None;
        }
        return Some((a, b));
    }
    let b_idx = trimmed.rfind(" b/")?;
    let a = trimmed[..b_idx].strip_prefix("a/")?.to_owned();
    let b = trimmed[b_idx + 3..].to_owned();
    if a.is_empty() || b.is_empty() {
        return None;
    }
    Some((a, b))
}

fn normalize_diff_header_path(raw: &str, prefix: &str) -> Option<String> {
    let before_tab = raw.split('\t').next()?.trim();
    if before_tab == "/dev/null" {
        return None;
    }
    let decoded = if before_tab.starts_with('"') {
        let (p, _) = parse_c_quoted_path(before_tab)?;
        p
    } else {
        before_tab.to_owned()
    };
    let clean = decoded.strip_prefix(prefix).unwrap_or(&decoded);
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// Parsea `@@ -l[,s] +l[,s] @@[ ctx]`. Si falta `,s`, el conteo por defecto es 1.
fn parse_hunk_header(line: &str) -> Option<(usize, usize, &str)> {
    let rest = line.strip_prefix("@@ -")?;
    let close = rest.find(" @@")?;
    let ranges = &rest[..close];
    let ctx = rest[close + 3..].trim();
    let (old_part, new_part) = ranges.split_once(" +")?;
    let old_count = parse_range_count(old_part)?;
    let new_count = parse_range_count(new_part)?;
    Some((old_count, new_count, ctx))
}

fn parse_range_count(part: &str) -> Option<usize> {
    match part.split_once(',') {
        Some((start, count)) => {
            let _start: u64 = start.parse().ok()?;
            count.parse().ok()
        }
        None => {
            let _start: u64 = part.parse().ok()?;
            Some(1)
        }
    }
}

/// Escaneo por línea individual dentro de un hunk (secretos + K8s incondicional).
fn scan_single_line(kind: LineKind, content: &str) -> Option<PrContentRisk> {
    if kind == LineKind::Added {
        if let Some(rule) = find_secret(content) {
            let detail = match rule {
                SecretRule::PrivateKey => "pr_diff_private_key",
                _ => "pr_diff_secret_token",
            };
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Secrets,
                detail,
            ));
        }
        if has_pem_header(content) {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_diff_private_key",
            ));
        }
    } else if kind == LineKind::Removed && has_pem_header(content) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_private_key",
        ));
    }

    if let Some(hit) = scan_k8s_line(content, false, false) {
        return Some(hit);
    }

    None
}

fn has_pem_header(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    (upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----"))
        || upper.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
}

/// Evaluación acumulada por hunk: Terraform (multilínea + `.tf.json` + alcance estricto por
/// bloque de nivel superior), Kubernetes (manifiestos YAML/JSON) y SQL (multilínea + por línea).
fn evaluate_hunk(terraform: &TerraformConfig, state: &HunkState) -> Option<PrContentRisk> {
    if state.all_hunk_lines.is_empty() && state.hunk_ctx.is_empty() {
        return None;
    }

    // 1. Terraform sobre todas las líneas del hunk (contexto + agregadas + eliminadas) + ctx.
    let mut full_tf = String::new();
    if !state.hunk_ctx.is_empty() {
        full_tf.push_str(&state.hunk_ctx);
        full_tf.push('\n');
    }
    let mut removed_tf = String::new();
    for (kind, line) in &state.all_hunk_lines {
        full_tf.push_str(line);
        full_tf.push('\n');
        if *kind == LineKind::Removed {
            removed_tf.push_str(line);
            removed_tf.push('\n');
        }
    }
    let is_tf_json = state.is_tf_json_file();
    if let Some(hit) = scan_terraform_text(terraform, &full_tf, false, is_tf_json) {
        return Some(hit);
    }
    if !removed_tf.is_empty()
        && let Some(hit) = scan_terraform_text(terraform, &removed_tf, true, is_tf_json)
    {
        return Some(hit);
    }

    // Fail-closed estricto para archivos Terraform (`*.tf` y `*.tf.json`):
    if state.is_terraform_file() {
        if is_tf_json {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Unknown,
                "pr_content_terraform_json",
            ));
        } else if !all_tf_changes_in_safe_scope(terraform, &state.all_hunk_lines) {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Unknown,
                "pr_diff_terraform_unscoped_edit",
            ));
        }
    }

    // 2. Kubernetes: `kind:` multilínea en cualquier archivo y reglas contextuales en manifiestos
    //    (`*.yaml`, `*.yml`, `*.json`).
    if let Some(hit) = scan_k8s_multiline_kinds(&state.all_hunk_lines) {
        return Some(hit);
    }
    // Pre-escaneamos cada documento YAML (delimitado estrictamente por `---`/`...` en columna 0,
    // preservando cualquier contenido en la misma línea después de `--- `): `kind: ConfigMap` solo
    // suprime `data:` si aparece como línea de **contexto** (`Context`, nunca `+` ni `-`),
    // literal en columna 0, y NO aparece ningún otro `kind:` (ni `kind:` sin valor simple) en ese
    // documento.
    if state.is_k8s_manifest_ext() {
        if let Some(hit) = scan_k8s_line(&state.hunk_ctx, true, false) {
            return Some(hit);
        }
        let docs = split_yaml_documents(&state.all_hunk_lines);
        for (doc_idx, doc) in docs.iter().enumerate() {
            let is_first_doc = doc_idx == 0;
            let has_ctx_configmap = doc
                .iter()
                .any(|(k, l)| *k == LineKind::Context && is_literal_col0_configmap_kind(l));
            let has_other_kind = (is_first_doc
                && extract_k8s_kind_tokens(&state.hunk_ctx)
                    .into_iter()
                    .any(|t| !matches!(t, KindToken::Value(ref v) if v == "ConfigMap")))
                || doc.iter().any(|(_, l)| {
                    extract_k8s_kind_tokens(l)
                        .into_iter()
                        .any(|t| !matches!(t, KindToken::Value(ref v) if v == "ConfigMap"))
                });
            let suppress_data = has_ctx_configmap && !has_other_kind;
            for (_, line) in doc {
                if let Some(hit) = scan_k8s_line(line, true, suppress_data) {
                    return Some(hit);
                }
            }
        }
    }

    // 3. SQL destructivo / IAM sobre líneas agregadas (`+`): stream acumulado + línea por línea
    //    (para que un apóstrofo impar en otro lenguaje nunca oculte una sentencia posterior).
    if !state.added_lines.is_empty() {
        let is_sql = state.is_sql_file();
        let joined = state.added_lines.join("\n");
        if let Some(hit) = scan_sql_stream(&joined, is_sql) {
            return Some(hit);
        }
        for line in &state.added_lines {
            if let Some(hit) = scan_sql_stream(line, is_sql) {
                return Some(hit);
            }
        }
    }

    None
}

/// Elimina comentarios HCL (`/* ... */`, `# ...`, `// ...`) respetando strings `"..."` y
/// preservando bytes UTF-8 multibyte intactos.
fn strip_hcl_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let b = bytes[i];
            out.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push(b'"');
            i += 1;
        } else if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            out.push(b' ');
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopLevelScope {
    Safe,
    Unsafe,
}

/// Cuenta `{` y `}` fuera de strings `"..."` tras eliminar comentarios HCL.
fn hcl_brace_counts(line: &str) -> (usize, usize) {
    let clean = strip_hcl_comments(line);
    let bytes = clean.as_bytes();
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        } else {
            match bytes[i] {
                b'"' => in_str = true,
                b'{' => opens += 1,
                b'}' => closes += 1,
                _ => {}
            }
        }
        i += 1;
    }
    (opens, closes)
}

/// Detecta si una línea (incluso sangrada o después de `}`) introduce un bloque no-seguro
/// (`resource`, `module`, `removed`, `provider`, `terraform`, `import`, `moved`, `ephemeral`,
/// `check`), un comentario de bloque `/*`, un heredoc `<<` o una interpolación `${`.
fn line_introduces_unsafe_hcl(line: &str) -> bool {
    if line.contains("/*") || line.contains("<<") || line.contains("${") {
        return true;
    }
    let clean = strip_hcl_comments(line);
    let tokens = tokenize_hcl(clean.trim());
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(
            tok.as_str(),
            "resource"
                | "module"
                | "removed"
                | "provider"
                | "terraform"
                | "import"
                | "moved"
                | "ephemeral"
                | "check"
        ) && tokens.get(idx + 1).is_none_or(|t| t != "=")
        {
            return true;
        }
    }
    false
}

/// Evalúa si una línea en columna 0 (sin sangría) abre un bloque HCL seguro de nivel superior que
/// **permanece abierto** al final de la línea (`opens > 0 && closes == 0`). Un bloque que se
/// cierra en la misma línea (`data "aws_region" "current" {}`, `locals {}`) o contiene `/*`/`<<`/`${`
/// devuelve `Unsafe`.
fn classify_col0_hcl_header(terraform: &TerraformConfig, line: &str) -> Option<TopLevelScope> {
    if line.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    if line.contains("/*") || line.contains("<<") || line.contains("${") {
        return Some(TopLevelScope::Unsafe);
    }
    let clean = strip_hcl_comments(line);
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('}') {
        return Some(TopLevelScope::Unsafe);
    }
    let (opens, closes) = hcl_brace_counts(line);
    let stays_open = opens > 0 && closes == 0;
    let tokens = tokenize_hcl(trimmed);
    let first = tokens.first()?.as_str();
    match first {
        "variable" | "output" => {
            let has_name = tokens
                .get(1)
                .is_some_and(|t| t.starts_with('"') && t.ends_with('"') && t.len() >= 2);
            let has_brace = tokens.get(2).is_some_and(|t| t == "{");
            if has_name && has_brace && stays_open {
                Some(TopLevelScope::Safe)
            } else {
                Some(TopLevelScope::Unsafe)
            }
        }
        "locals" => {
            if tokens.get(1).is_some_and(|t| t == "{") && stays_open {
                Some(TopLevelScope::Safe)
            } else {
                Some(TopLevelScope::Unsafe)
            }
        }
        "resource" | "data" => {
            let Some(tf_type) = tokens
                .get(1)
                .and_then(|t| t.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            else {
                return Some(TopLevelScope::Unsafe);
            };
            let has_name = tokens
                .get(2)
                .is_some_and(|t| t.starts_with('"') && t.ends_with('"') && t.len() >= 2);
            let has_brace = tokens.get(3).is_some_and(|t| t == "{");
            if !has_name || !has_brace || !stays_open {
                return Some(TopLevelScope::Unsafe);
            }
            let lower = tf_type.to_ascii_lowercase();
            let is_sensitive = classify_tf_type(terraform, &lower, true).is_some();
            if is_sensitive {
                Some(TopLevelScope::Unsafe)
            } else {
                Some(TopLevelScope::Safe)
            }
        }
        "provider" | "removed" | "terraform" | "module" | "import" | "moved" | "ephemeral"
        | "check" => {
            if tokens.get(1).is_some_and(|t| t == "=") {
                None
            } else {
                Some(TopLevelScope::Unsafe)
            }
        }
        _ => None,
    }
}

/// Comprueba que **toda** línea modificada (`Added`/`Removed`) de un hunk `.tf` caiga dentro de un
/// bloque de nivel superior seguro abierto por una cabecera `Context` en columna 0 **dentro del
/// propio hunk** (nunca abre `Safe` desde `hunk_ctx`). Resetea a `Unsafe` ante cualquier bloque
/// no-seguro (en cualquier posición de la línea), heredoc `<<`, interpolación `${` o `}`.
fn all_tf_changes_in_safe_scope(terraform: &TerraformConfig, lines: &[(LineKind, String)]) -> bool {
    let mut scope = TopLevelScope::Unsafe;
    for (kind, line) in lines {
        if *kind == LineKind::Context
            && scope != TopLevelScope::Safe
            && let Some(next_scope) = classify_col0_hcl_header(terraform, line)
        {
            scope = next_scope;
            continue;
        }
        if line_introduces_unsafe_hcl(line) || hcl_brace_counts(line).1 > 0 {
            scope = TopLevelScope::Unsafe;
        }
        if *kind != LineKind::Context && scope != TopLevelScope::Safe {
            return false;
        }
    }
    true
}

/// Escanea texto HCL o `.tf.json` buscando `resource`/`data` IAM, secretos, borrado de recursos
/// con estado y bloques `removed { from = <tipo>.<nombre> }`.
fn scan_terraform_text(
    terraform: &TerraformConfig,
    text: &str,
    removed_only: bool,
    is_tf_json: bool,
) -> Option<PrContentRisk> {
    let clean = if is_tf_json {
        text.to_owned()
    } else {
        strip_hcl_comments(text)
    };

    if is_tf_json {
        let mut rest = clean.as_str();
        while let Some(open) = rest.find('"') {
            let after_open = &rest[open + 1..];
            let Some(close) = after_open.find('"') else {
                break;
            };
            let key = &after_open[..close];
            let after_key = after_open[close + 1..].trim_start();
            if after_key.starts_with(':') {
                let lower = key.to_ascii_lowercase();
                if let Some(hit) = classify_tf_type(terraform, &lower, removed_only) {
                    return Some(hit);
                }
            }
            rest = &after_open[close + 1..];
        }
    }

    let tokens = tokenize_hcl(&clean);
    for w in tokens.windows(2) {
        if matches!(w[0].as_str(), "resource" | "data" | "ephemeral")
            && let Some(tf_type) = w[1].strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        {
            let is_resource = w[0] == "resource";
            let lower = tf_type.to_ascii_lowercase();
            if let Some(hit) = classify_tf_type(terraform, &lower, removed_only && is_resource) {
                return Some(hit);
            }
        }
    }

    for i in 0..tokens.len() {
        if tokens[i] == "removed" {
            let end = (i + 12).min(tokens.len());
            for j in (i + 1)..end {
                if tokens[j] == "from" && j + 2 < end && tokens[j + 1] == "=" {
                    let target = tokens[j + 2].trim_matches('"');
                    let tf_type = target.split('.').next().unwrap_or("").to_ascii_lowercase();
                    if let Some(hit) = classify_tf_type(terraform, &tf_type, true) {
                        return Some(hit);
                    }
                }
            }
        }
    }

    None
}

fn classify_tf_type(
    terraform: &TerraformConfig,
    lower: &str,
    check_stateful_delete: bool,
) -> Option<PrContentRisk> {
    if terraform
        .iam_prefixes
        .iter()
        .any(|p| lower.starts_with(p.as_str()))
    {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Iam,
            "pr_diff_terraform_iam",
        ));
    }
    if terraform
        .secret_prefixes
        .iter()
        .any(|p| lower.starts_with(p.as_str()))
    {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_terraform_secret",
        ));
    }
    if check_stateful_delete && terraform.stateful_resources.iter().any(|s| s == lower) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::DataDestruction,
            "pr_diff_terraform_stateful_delete",
        ));
    }
    None
}

fn tokenize_hcl(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            // `start` y `i` siempre caen en bytes ASCII (`"` o fin de slice), frontera UTF-8 válida.
            out.push(input[start..i].to_owned());
        } else if matches!(bytes[i], b'=' | b'{' | b'}') {
            out.push((bytes[i] as char).to_string());
            i += 1;
        } else {
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'=' | b'{' | b'}')
            {
                i += 1;
            }
            out.push(input[start..i].to_owned());
        }
    }
    out
}

fn classify_k8s_kind_value(kind: &str) -> Option<PrContentRisk> {
    match kind {
        "ClusterRole" | "ClusterRoleBinding" | "Role" | "RoleBinding" | "ServiceAccount" => Some(
            PrContentRisk::new(RiskClass::R3, RiskReason::Iam, "pr_diff_k8s_rbac"),
        ),
        "Secret" => Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_k8s_secret",
        )),
        _ => None,
    }
}

/// Divide un hunk en documentos YAML usando estrictamente `---`/`...` en **columna 0** (sin
/// sangría, nunca `    ---` dentro de un bloque `note: |`), preservando en el nuevo documento
/// cualquier contenido que venga en la misma línea después de `--- ` (p. ej. `+--- {"data":...}`).
fn split_yaml_documents(lines: &[(LineKind, String)]) -> Vec<Vec<(LineKind, &str)>> {
    let mut docs: Vec<Vec<(LineKind, &str)>> = Vec::new();
    let mut current: Vec<(LineKind, &str)> = Vec::new();
    for (kind, line) in lines {
        if let Some(rest) = strip_col0_yaml_doc_marker(line) {
            if !current.is_empty() {
                docs.push(std::mem::take(&mut current));
            }
            if !rest.trim().is_empty() {
                current.push((*kind, rest));
            }
        } else {
            current.push((*kind, line.as_str()));
        }
    }
    if !current.is_empty() {
        docs.push(current);
    }
    docs
}

fn strip_col0_yaml_doc_marker(line: &str) -> Option<&str> {
    for marker in ["---", "..."] {
        if let Some(rest) = line.strip_prefix(marker)
            && (rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t'))
        {
            return Some(rest);
        }
    }
    None
}

/// Detecta `kind:` / `"kind":` seguido de salto de línea (`+kind:\n+  Secret`,
/// `+"kind":\n+  "Secret"`) recorriendo líneas consecutivas del hunk.
fn scan_k8s_multiline_kinds(lines: &[(LineKind, String)]) -> Option<PrContentRisk> {
    for i in 0..lines.len() {
        let tokens = extract_k8s_kind_tokens(&lines[i].1);
        if tokens.iter().any(|t| matches!(t, KindToken::BareKey)) {
            for (_, next_line) in lines.iter().skip(i + 1) {
                let trimmed = next_line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some(val) = extract_leading_scalar_value(next_line)
                    && let Some(hit) = classify_k8s_kind_value(&val)
                {
                    return Some(hit);
                }
                break;
            }
        }
    }
    None
}

fn extract_leading_scalar_value(line: &str) -> Option<String> {
    let decoded = unescape_json_ascii_u(line);
    let bytes = decoded.as_bytes();
    let mut i = 0;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i = skip_yaml_tags(bytes, i);
    if matches!(bytes.get(i), Some(b'"' | b'\'')) {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
        i += 1;
    }
    if i > start {
        std::str::from_utf8(&bytes[start..i])
            .ok()
            .map(str::to_owned)
    } else {
        None
    }
}

/// Decodifica escapes JSON `\u00XX` a bytes ASCII imprimibles (`0x20..=0x7E`) en O(N),
/// con fast-path sin asignación cuando la línea no contiene `\u`.
fn unescape_json_ascii_u(line: &str) -> Cow<'_, str> {
    let bytes = line.as_bytes();
    if !bytes.windows(2).any(|w| w == b"\\u") {
        return Cow::Borrowed(line);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 5 < bytes.len()
            && bytes[i] == b'\\'
            && bytes[i + 1] == b'u'
            && bytes[i + 2] == b'0'
            && bytes[i + 3] == b'0'
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 4]), hex_nibble(bytes[i + 5]))
        {
            let ch = (hi << 4) | lo;
            if (0x20..=0x7E).contains(&ch) {
                out.push(ch);
                i += 6;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8(out).unwrap_or_else(|_| line.to_owned()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn skip_yaml_tags(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i) == Some(&b'!') {
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
    }
    i
}

/// Detecta recursos sensibles de Kubernetes en YAML estándar, listas YAML (`- kind: ...`),
/// YAML flow (`{ kind: Secret }`), tags YAML (`kind: !!str Secret`), JSON (`"kind": "Secret"`),
/// claves explícitas (`? data`), escapes JSON (`\u0064ata`), anotaciones de identidad de carga de
/// trabajo y campos de RBAC/Secret.
fn scan_k8s_line(
    line: &str,
    is_manifest_ext: bool,
    has_explicit_configmap: bool,
) -> Option<PrContentRisk> {
    for tok in extract_k8s_kind_tokens(line) {
        if let KindToken::Value(kind) = tok
            && let Some(hit) = classify_k8s_kind_value(&kind)
        {
            return Some(hit);
        }
    }
    if line.contains("eks.amazonaws.com/role-arn")
        || line.contains("iam.gke.io/gcp-service-account")
        || line.contains("azure.workload.identity/client-id")
        || line.contains("automountServiceAccountToken")
        || line.contains("rbac.authorization.k8s.io")
    {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Iam,
            "pr_diff_k8s_rbac",
        ));
    }

    if contains_k8s_key(
        line,
        &["roleRef", "subjects", "apiGroups", "nonResourceURLs"],
    ) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Iam,
            "pr_diff_k8s_rbac",
        ));
    }
    if contains_k8s_key(line, &["stringData", "binaryData"]) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_k8s_secret",
        ));
    }
    if is_manifest_ext {
        if contains_k8s_key(line, &["rules", "verbs", "resources"]) {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Iam,
                "pr_diff_k8s_rbac",
            ));
        }
        if !has_explicit_configmap && contains_k8s_key(line, &["data"]) {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_diff_k8s_secret",
            ));
        }
    }
    None
}

/// Busca cualquiera de `keys` como clave YAML/JSON en **cualquier posición** de la línea
/// (soportando sin comillas, `'key'`, `"key"`, espacio/tab horizontal opcional antes de `:`,
/// clave explícita YAML `? key` y escapes JSON `\u00XX`), operando 100% sobre `&[u8]` (O(N) y
/// UTF-8 seguro).
fn contains_k8s_key(line: &str, keys: &[&str]) -> bool {
    let decoded = unescape_json_ascii_u(line);
    let bytes = decoded.as_bytes();

    // Caso 0: clave explícita YAML `? key` / `? "key"` / `? 'key'` / `? !!str key` (opcionalmente
    // precedida por `- `).
    let mut p = 0;
    while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
        p += 1;
    }
    if bytes.get(p) == Some(&b'-') && matches!(bytes.get(p + 1), Some(b' ' | b'\t')) {
        p += 2;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
    }
    if bytes.get(p) == Some(&b'?') && matches!(bytes.get(p + 1), Some(b' ' | b'\t')) {
        p += 2;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        p = skip_yaml_tags(bytes, p);
        let rest = &bytes[p..];
        for &key in keys {
            let kb = key.as_bytes();
            let end = if (rest.starts_with(b"\"") || rest.starts_with(b"'"))
                && rest.len() > kb.len() + 1
                && &rest[1..1 + kb.len()] == kb
                && rest[1 + kb.len()] == rest[0]
            {
                Some(p + 2 + kb.len())
            } else if rest.starts_with(kb) {
                Some(p + kb.len())
            } else {
                None
            };
            if let Some(e) = end
                && (e == bytes.len() || matches!(bytes[e], b' ' | b'\t' | b'#' | b':'))
            {
                return true;
            }
        }
    }

    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        for &key in keys {
            let kb = key.as_bytes();
            // Caso 1: `"key"` o `'key'` seguido de espacio/tab opcional y `:`.
            if (rest.starts_with(b"\"") || rest.starts_with(b"'"))
                && rest.len() > kb.len() + 1
                && &rest[1..1 + kb.len()] == kb
                && rest[1 + kb.len()] == rest[0]
            {
                let mut j = i + 2 + kb.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b':') {
                    return true;
                }
            }
            // Caso 2: `key` sin comillas en frontera izquierda válida, seguido de espacio/tab
            // opcional y `:`.
            if rest.starts_with(kb) {
                let boundary_ok =
                    i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'-' | b'{' | b',' | b'[');
                if boundary_ok {
                    let mut j = i + kb.len();
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b':') {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Solo devuelve `true` para una línea YAML literal en columna 0 `kind: ConfigMap` (o
/// `kind: "ConfigMap"` / `kind: 'ConfigMap'`), sin sangría, sin comentarios previos ni texto
/// extra; impide falsificar `ConfigMap` dentro de comentarios o strings.
fn is_literal_col0_configmap_kind(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("kind") else {
        return false;
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let Some(after_colon) = rest.strip_prefix(':') else {
        return false;
    };
    let val = after_colon
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(['"', '\'']);
    val == "ConfigMap"
}

enum KindToken {
    Value(String),
    BareKey,
}

/// Devuelve **todos** los tokens `kind:` / `kind :` / `"kind":` / `'kind':` presentes en la
/// línea (soportando tags YAML `!!str`/`!foo`, escapes JSON `\u00XX`, y `kind:` sin valor en la
/// misma línea como `KindToken::BareKey`), operando 100% sobre `&[u8]`.
fn extract_k8s_kind_tokens(line: &str) -> Vec<KindToken> {
    let decoded = unescape_json_ascii_u(line);
    let bytes = decoded.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let after_colon_offset = if rest.starts_with(b"\"kind\"") || rest.starts_with(b"'kind'") {
            let mut j = i + 6;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if bytes.get(j) == Some(&b':') {
                Some(j + 1)
            } else {
                None
            }
        } else if rest.starts_with(b"kind") {
            let boundary_ok =
                i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'-' | b'{' | b',' | b'[');
            if boundary_ok {
                let mut j = i + 4;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b':') {
                    Some(j + 1)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(mut val_start) = after_colon_offset {
            while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                val_start += 1;
            }
            val_start = skip_yaml_tags(bytes, val_start);
            if matches!(bytes.get(val_start), Some(b'"' | b'\'')) {
                val_start += 1;
            }
            let mut val_end = val_start;
            while val_end < bytes.len() && bytes[val_end].is_ascii_alphanumeric() {
                val_end += 1;
            }
            if val_end > val_start
                && let Ok(val) = std::str::from_utf8(&bytes[val_start..val_end])
            {
                out.push(KindToken::Value(val.to_owned()));
                i = val_end;
                continue;
            }
            out.push(KindToken::BareKey);
            i = val_start.max(i + 1);
            continue;
        }
        i += 1;
    }
    out
}

/// Limpia comentarios SQL (`/* /* ... */ */` anidados y `-- ...`), identificadores `"..."` (con
/// `""`), literales `E'...'`/`'...'`, y aísla pares `$$...$$` / `$tag$...$tag$` en **estricto
/// `O(N)`** mediante un mapa de posiciones con cursor por etiqueta:
/// - si `$tag$` tiene cierre posterior, emite `' '` en el stream externo (evitando que `--`, `/*`,
///   `"` o `'` internos fuguen hacia afuera) y devuelve el cuerpo interno para escanearlo por
///   separado (capturando `DO $$ BEGIN DROP TABLE users; END $$;`);
/// - si `$tag$` no tiene cierre (p. ej. cierre huérfano `$body$ LANGUAGE plpgsql;`), emite `' '`
///   solo por la etiqueta y sigue escaneando la cola normalmente.
fn sanitize_sql_with_dollar_isolation(input: &str) -> (String, Vec<String>) {
    let bytes = input.as_bytes();

    // Pase 1 O(N): recolectar todas las apariciones de `$$` / `$tag$`.
    let mut tag_positions: HashMap<&[u8], Vec<(usize, usize)>> = HashMap::new();
    let mut p = 0;
    while p < bytes.len() {
        if bytes[p] == b'$'
            && let Some(tag_end) = parse_dollar_tag(bytes, p)
        {
            tag_positions
                .entry(&bytes[p..=tag_end])
                .or_default()
                .push((p, tag_end));
            p = tag_end + 1;
            continue;
        }
        p += 1;
    }
    let mut cursors: HashMap<&[u8], usize> = HashMap::with_capacity(tag_positions.len());

    // Pase 2 O(N): sanitización con aislamiento de `$tag$...$tag$`.
    let mut out = Vec::with_capacity(bytes.len());
    let mut inner_bodies = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        // 1. Comentario de bloque anidado `/* /* ... */ */`.
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            out.push(b' ');
            continue;
        }
        // 2. Comentario de línea SQL `-- ...`.
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(b' ');
            continue;
        }
        // 3. Identificadores con comillas dobles `"..."` (con escape `""`).
        if bytes[i] == b'"' {
            out.extend_from_slice(b" _id ");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // 4. Dollar-quoting `$$...$$` / `$tag$...$tag$` en O(N) amortizado.
        if bytes[i] == b'$'
            && let Some(tag_end) = parse_dollar_tag(bytes, i)
        {
            let tag = &bytes[i..=tag_end];
            let closing = tag_positions.get(tag).and_then(|positions| {
                let cursor = cursors.entry(tag).or_insert(0);
                while *cursor < positions.len() && positions[*cursor].0 <= tag_end {
                    *cursor += 1;
                }
                if *cursor < positions.len() {
                    let pair = positions[*cursor];
                    *cursor += 1;
                    Some(pair)
                } else {
                    None
                }
            });
            out.push(b' ');
            if let Some((c_start, c_end)) = closing {
                if c_start > tag_end + 1
                    && let Ok(body) = std::str::from_utf8(&bytes[tag_end + 1..c_start])
                {
                    inner_bodies.push(body.to_owned());
                }
                i = c_end + 1;
            } else {
                i = tag_end + 1;
            }
            continue;
        }
        // 5. Literales `E'...'` y `'...'`.
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            out.push(b' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\'' {
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    (String::from_utf8(out).unwrap_or_default(), inner_bodies)
}

/// Elimina únicamente bloques `/* ... */` **cerrados** en O(N), dejando intacto cualquier `/*`
/// sin cierre posterior (para detectar `sqlx::query("DROP /* c */ TABLE users;");` en no-`.sql`
/// sin romper `let pat = "/*"; db.exec("DROP TABLE users;");`).
fn strip_closed_block_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let Some(last_close) = bytes.windows(2).rposition(|w| w == b"*/") else {
        return input.to_owned();
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' && last_close >= i + 2 {
            let start = i;
            let mut depth = 1usize;
            i += 2;
            while i <= last_close && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth == 0 {
                out.push(b' ');
                continue;
            }
            out.extend_from_slice(&bytes[start..]);
            break;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Prepara texto de código fuente no-`.sql` reemplazando secuencias escapadas `\n`, `\r`, `\t`
/// por espacios sin truncar nunca por `--`, `/*`, `//`, `#` ni `'`.
fn unescape_non_sql_whitespace(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'n' | b'r' | b't') {
            out.push(b' ');
            i += 2;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Si `bytes[start..]` comienza con `$$` o `$tag$` (`tag` = `[A-Za-z_][A-Za-z0-9_]*`), devuelve el
/// índice del `$` de cierre.
fn parse_dollar_tag(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'$') {
        return None;
    }
    let next = *bytes.get(start + 1)?;
    if next == b'$' {
        return Some(start + 1);
    }
    if !(next.is_ascii_alphabetic() || next == b'_') {
        return None;
    }
    let mut i = start + 2;
    let limit = (start + 64).min(bytes.len());
    while i < limit {
        if bytes[i] == b'$' {
            return Some(i);
        }
        if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            return None;
        }
        i += 1;
    }
    None
}

fn scan_sql_file_recursive(raw: &str, depth: u8) -> Option<PrContentRisk> {
    let (outer, inner_bodies) = sanitize_sql_with_dollar_isolation(raw);
    if let Some(hit) = scan_sql_statements(&outer) {
        return Some(hit);
    }
    if depth < 2 {
        for body in inner_bodies {
            if let Some(hit) = scan_sql_file_recursive(&body, depth + 1) {
                return Some(hit);
            }
        }
    }
    None
}

/// Detecta SQL destructivo o de permisos (IAM) sobre el stream de líneas agregadas de un hunk.
fn scan_sql_stream(raw: &str, is_sql_file: bool) -> Option<PrContentRisk> {
    if is_sql_file {
        scan_sql_file_recursive(raw, 0)
    } else {
        let expanded = unescape_non_sql_whitespace(raw);
        if let Some(hit) = scan_sql_statements(&expanded) {
            return Some(hit);
        }
        if expanded.contains("/*") {
            let stripped = strip_closed_block_comments(&expanded);
            return scan_sql_statements(&stripped);
        }
        None
    }
}

fn scan_sql_statements(clean: &str) -> Option<PrContentRisk> {
    for stmt in clean.split(';') {
        let tokens = tokenize_sql(stmt);
        if tokens.is_empty() {
            continue;
        }
        // `DROP OWNED BY`, `DROP TEMPORARY|TEMP|FOREIGN TABLE`, `DROP MATERIALIZED VIEW`
        for w in tokens.windows(3) {
            if w[0] == "DROP"
                && matches!(
                    (w[1].as_str(), w[2].as_str()),
                    ("OWNED", "BY")
                        | ("TEMPORARY", "TABLE")
                        | ("TEMP", "TABLE")
                        | ("FOREIGN", "TABLE")
                        | ("MATERIALIZED", "VIEW")
                )
            {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::DataDestruction,
                    "pr_diff_destructive_sql",
                ));
            }
        }
        // `DROP TABLE|DATABASE|SCHEMA|ROLE|USER|POLICY|INDEX|VIEW|FUNCTION|PROCEDURE|TRIGGER|SEQUENCE`
        for w in tokens.windows(2) {
            if w[0] == "DROP"
                && matches!(
                    w[1].as_str(),
                    "TABLE"
                        | "DATABASE"
                        | "SCHEMA"
                        | "ROLE"
                        | "USER"
                        | "POLICY"
                        | "INDEX"
                        | "VIEW"
                        | "FUNCTION"
                        | "PROCEDURE"
                        | "TRIGGER"
                        | "SEQUENCE"
                )
            {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::DataDestruction,
                    "pr_diff_destructive_sql",
                ));
            }
            if w[0] == "DELETE" && w[1] == "FROM" {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::DataDestruction,
                    "pr_diff_destructive_sql",
                ));
            }
            if matches!(w[0].as_str(), "ALTER" | "CREATE")
                && matches!(w[1].as_str(), "USER" | "ROLE")
            {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Iam,
                    "pr_diff_iam_sql",
                ));
            }
        }
        // `TRUNCATE [TABLE | ONLY] <ident>` (evitando falsos positivos como `.truncate(n)`).
        for i in 0..tokens.len() {
            if tokens[i] == "TRUNCATE" {
                let prev_is_dot = i > 0 && matches!(tokens[i - 1].as_str(), "." | "::");
                let next_ok = tokens.get(i + 1).is_some_and(|t| {
                    t != "(" && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                });
                let after_next_is_call = tokens.get(i + 1).is_some_and(|t| t == "(");
                if !prev_is_dot && next_ok && !after_next_is_call {
                    return Some(PrContentRisk::new(
                        RiskClass::R3,
                        RiskReason::DataDestruction,
                        "pr_diff_destructive_sql",
                    ));
                }
            }
        }
        // `ALTER TABLE ... DROP [COLUMN]`
        if tokens
            .windows(2)
            .any(|w| w[0] == "ALTER" && w[1] == "TABLE")
            && tokens.iter().any(|t| t == "DROP")
        {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::DataDestruction,
                "pr_diff_destructive_sql",
            ));
        }
        // `GRANT ... TO/ON` o `REVOKE ... FROM/ON`
        if (tokens.iter().any(|t| t == "GRANT") && tokens.iter().any(|t| t == "TO" || t == "ON"))
            || (tokens.iter().any(|t| t == "REVOKE")
                && tokens.iter().any(|t| t == "FROM" || t == "ON"))
        {
            return Some(PrContentRisk::new(
                RiskClass::R3,
                RiskReason::Iam,
                "pr_diff_iam_sql",
            ));
        }
    }
    None
}

fn tokenize_sql(stmt: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = stmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
        } else if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(stmt[start..i].to_ascii_uppercase());
        } else if b == b'.' || b == b'(' {
            out.push((b as char).to_string());
            i += 1;
        } else if i + 1 < bytes.len() && b == b':' && bytes[i + 1] == b':' {
            out.push("::".to_owned());
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tf_config() -> TerraformConfig {
        TerraformConfig {
            stateful_resources: vec!["aws_db_instance".into(), "aws_s3_bucket".into()],
            iam_prefixes: vec!["aws_iam_".into(), "kubernetes_cluster_role".into()],
            secret_prefixes: vec!["aws_secretsmanager_".into(), "kubernetes_secret".into()],
        }
    }

    #[test]
    fn utf8_multibyte_never_panics_and_kind_scan_continues_past_non_colon() {
        let tf = tf_config();
        let utf8_diff = "\
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,2 @@ // función ñ · — 🚀
 // contexto validación ñ · — 🚀
-// anterior ó í ú 🚀
+// validación ñ · — 🚀
";
        let c = classify_pr_content(&tf, Some(&["src/lib.rs".into()]), Some(utf8_diff));
        assert_eq!(c.class, RiskClass::R1);

        let kind_after = "\
diff --git a/k8s/x.json b/k8s/x.json
--- a/k8s/x.json
+++ b/k8s/x.json
@@ -0,0 +1 @@
+[\"kind\"]; {\"kind\":\"Secret\"}
";
        let c = classify_pr_content(&tf, Some(&["k8s/x.json".into()]), Some(kind_after));
        assert_eq!(
            (c.class, c.reason, c.detail),
            (RiskClass::R3, RiskReason::Secrets, "pr_diff_k8s_secret")
        );
    }

    #[test]
    fn hunk_plus_plus_plus_line_is_scanned_not_skipped() {
        let diff = "\
diff --git a/src/db.rs b/src/db.rs
--- a/src/db.rs
+++ b/src/db.rs
@@ -1,1 +1,2 @@
 fn run() {}
+++i; db.exec(\"DROP TABLE users\");
";
        let c = classify_pr_content(&tf_config(), Some(&["src/db.rs".into()]), Some(diff));
        assert_eq!(
            (c.class, c.reason, c.detail),
            (
                RiskClass::R3,
                RiskReason::DataDestruction,
                "pr_diff_destructive_sql"
            )
        );
    }

    #[test]
    fn binary_symlink_submodule_and_existing_index_modes_and_quoted_deletes_fail_closed() {
        let tf = tf_config();
        let bin = "diff --git a/a.bin b/a.bin\nBinary files /dev/null and b/a.bin differ\n";
        let c = classify_pr_content(&tf, Some(&["a.bin".into()]), Some(bin));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_binary"));

        // Symlink existente modificado (`index <sha1>..<sha2> 120000`).
        let mod_sym = "\
diff --git a/link b/link
index abc1234..def5678 120000
--- a/link
+++ b/link
@@ -1 +1 @@
-safe.txt
+../../etc/passwd
";
        let c = classify_pr_content(&tf, Some(&["link".into()]), Some(mod_sym));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_symlink"));

        // Submódulo existente modificado (`index <sha1>..<sha2> 160000`).
        let mod_sub = "\
diff --git a/sub b/sub
index abc1234..def5678 160000
--- a/sub
+++ b/sub
@@ -1 +1 @@
-Subproject commit 0123456789abcdef0123456789abcdef01234567
+Subproject commit fedcba9876543210fedcba9876543210fedcba98
";
        let c = classify_pr_content(&tf, Some(&["sub".into()]), Some(mod_sub));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_submodule"));

        // Borrado de archivo `.tf.json` con espacios y comillas C (`+++ /dev/null`).
        let del_quoted = "\
diff --git \"a/dir con espacio/db.tf.json\" \"b/dir con espacio/db.tf.json\"
deleted file mode 100644
--- \"a/dir con espacio/db.tf.json\"
+++ /dev/null
@@ -1,3 +0,0 @@
-{\"resource\": {\"aws_db_instance\": {
-  \"prod\": {}
-}}}
";
        let c = classify_pr_content(
            &tf,
            Some(&["dir con espacio/db.tf.json".into()]),
            Some(del_quoted),
        );
        assert_eq!(
            (c.class, c.reason, c.detail),
            (
                RiskClass::R3,
                RiskReason::DataDestruction,
                "pr_diff_terraform_stateful_delete"
            )
        );
    }

    #[test]
    fn unsafe_paths_and_r2_preservation_are_purely_lexical() {
        let tf = tf_config();
        let diff = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n";
        for bad in ["/etc/passwd", "../secret.txt", "a\\b.rs", "~/foo"] {
            let c = classify_pr_content(&tf, Some(&[bad.into()]), Some(diff));
            assert_eq!(
                (c.class, c.detail),
                (RiskClass::R3, "pr_content_unsafe_path"),
                "{bad}"
            );
        }
        let c = classify_pr_content(&tf, Some(&["policies/routing.toml".into()]), Some(diff));
        assert_eq!(c.class, RiskClass::R2);
    }

    #[test]
    fn terraform_carbon_r2_evasion_vectors_all_fail_closed_to_r3() {
        let tf = tf_config();
        // 1. Heredoc previo + `provider = aws.prod` sangrado dentro de un bloque IAM.
        let heredoc_provider = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -20,3 +20,3 @@ EOF
   provider = aws.prod
-  action = \"s3:GetObject\"
+  action = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(heredoc_provider));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        // 2. `resource` partido en dos líneas (`@@ ... @@ resource`).
        let split_res = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,2 +1,2 @@ resource
-  action = \"s3:GetObject\"
+  action = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(split_res));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        // 3. Cambio antes de un bloque vecino `data "aws_region" "current" {}`.
        let neighbor_data = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -15,3 +15,3 @@
-  action = \"s3:GetObject\"
+  action = \"*\"
 }
 data \"aws_region\" \"current\" {}
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(neighbor_data));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        // 4. `.tf.json` editando `"data": { ... }` dentro de un `kubernetes_secret` existente.
        let tf_json_data = "\
diff --git a/infra/s.tf.json b/infra/s.tf.json
--- a/infra/s.tf.json
+++ b/infra/s.tf.json
@@ -10,3 +10,3 @@
   \"data\": {
-    \"k\": \"old\"
+    \"k\": \"new\"
   }
";
        let c = classify_pr_content(&tf, Some(&["infra/s.tf.json".into()]), Some(tf_json_data));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_content_terraform_json")
        );
    }

    #[test]
    fn k8s_and_sql_carbon_r2_evasion_vectors_all_classify_r3() {
        let tf = tf_config();
        // K8s: Secret editando `data:`, ClusterRole editando `rules:`/`verbs:`/`resources:`,
        // `apiGroup: rbac.authorization.k8s.io`, ServiceAccount con role-arn / automount.
        for (name, line, expected_reason) in [
            (
                "secret_data",
                "+data:\n+  token: c2VjcmV0",
                RiskReason::Secrets,
            ),
            ("cr_rules", "+rules:\n+  - verbs: [\"*\"]", RiskReason::Iam),
            ("cr_verbs", "+  verbs: [\"get\", \"list\"]", RiskReason::Iam),
            (
                "cr_resources",
                "+  resources: [\"secrets\"]",
                RiskReason::Iam,
            ),
            (
                "rbac_apigroup",
                "+  apiGroup: rbac.authorization.k8s.io",
                RiskReason::Iam,
            ),
            (
                "eks_role_arn",
                "+    eks.amazonaws.com/role-arn: arn:aws:iam::123:role/admin",
                RiskReason::Iam,
            ),
            (
                "automount_sa",
                "+automountServiceAccountToken: true",
                RiskReason::Iam,
            ),
        ] {
            let n = line.lines().count();
            let diff = format!(
                "diff --git a/k8s/m.yaml b/k8s/m.yaml\n--- a/k8s/m.yaml\n+++ b/k8s/m.yaml\n@@ -0,0 +1,{n} @@\n{line}\n"
            );
            let c = classify_pr_content(&tf, Some(&["k8s/m.yaml".into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // SQL: apóstrofos impares en Rust/comentarios, dollar-quoting, E'...', comentarios
        // anidados y DROP OWNED BY / TEMPORARY TABLE / MATERIALIZED VIEW.
        for (name, file, body) in [
            (
                "rust_lifetime",
                "src/db.rs",
                "+const S: &'static str = \"DROP TABLE users;\";",
            ),
            (
                "slash_comment_apostrophe",
                "src/db.rs",
                "+// don't break\n+db.exec(\"DROP TABLE users;\");",
            ),
            (
                "hash_comment_apostrophe",
                "scripts/db.py",
                "+# let's run\n+cur.execute(\"DROP TABLE users;\")",
            ),
            (
                "dollar_quoting",
                "migrations/01.sql",
                "+SELECT $$don't$$; DROP TABLE users;",
            ),
            (
                "e_escape_string",
                "migrations/01.sql",
                "+SELECT E'a\\''; DROP TABLE users; SELECT 'b';",
            ),
            (
                "nested_block_comment",
                "migrations/01.sql",
                "+/* a /* b */ ' */ DROP TABLE users; -- '",
            ),
            ("drop_owned_by", "migrations/01.sql", "+DROP OWNED BY app;"),
            (
                "drop_temp_table",
                "migrations/01.sql",
                "+DROP TEMPORARY TABLE tmp_x;",
            ),
            (
                "drop_mat_view",
                "migrations/01.sql",
                "+DROP MATERIALIZED VIEW mv_sales;",
            ),
        ] {
            let n = body.lines().count();
            let diff = format!(
                "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{n} @@\n{body}\n"
            );
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, RiskReason::DataDestruction),
                "{name}"
            );
        }
    }

    #[test]
    fn carbon_r3_evasion_vectors_all_classify_r3() {
        let tf = tf_config();

        // K8s: spoofing de ConfigMap y múltiples `kind` en una sola línea.
        for (name, diff, expected_reason) in [
            (
                "comment_configmap_spoof",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,2 +1,3 @@\n data:\n+  # kind: ConfigMap\n   tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
            (
                "string_configmap_spoof",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,2 +1,3 @@\n data:\n+  note: \"see kind: ConfigMap\"\n   tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
            (
                "deleted_configmap_spoof",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,2 +1,2 @@\n-kind: ConfigMap\n+data:\n   tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
            (
                "neighbor_doc_configmap",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,4 +1,5 @@\n ---\n kind: ConfigMap\n ---\n data:\n+  tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
            (
                "second_kind_secret_json",
                "diff --git a/k8s/s.json b/k8s/s.json\n--- a/k8s/s.json\n+++ b/k8s/s.json\n@@ -0,0 +1 @@\n+{\"apiVersion\":\"v1\",\"metadata\":{\"name\":\"s\",\"labels\":{\"kind\":\"app\"}},\"kind\":\"Secret\",\"data\":{\"tok\":\"c2VjcmV0\"}}\n",
                RiskReason::Secrets,
            ),
            (
                "array_configmap_then_secret",
                "diff --git a/k8s/s.json b/k8s/s.json\n--- a/k8s/s.json\n+++ b/k8s/s.json\n@@ -0,0 +1 @@\n+[{\"kind\":\"ConfigMap\"},{\"kind\":\"Secret\"}]\n",
                RiskReason::Secrets,
            ),
        ] {
            let file = if name.contains("json") || name.contains("array") {
                "k8s/s.json"
            } else {
                "k8s/s.yaml"
            };
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // Terraform: .tf.json con `"Sid": "variable"`, `+locals {` dentro de heredoc, y
        // `@@ ... @@ output "ok"` sin `{`.
        let tf_json_sid = "diff --git a/infra/p.tf.json b/infra/p.tf.json\n--- a/infra/p.tf.json\n+++ b/infra/p.tf.json\n@@ -5,2 +5,2 @@\n   \"Sid\": \"variable\",\n-  \"Action\": \"s3:GetObject\"\n+  \"Action\": \"*\"\n";
        let c = classify_pr_content(&tf, Some(&["infra/p.tf.json".into()]), Some(tf_json_sid));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_content_terraform_json")
        );

        let tf_added_locals = "diff --git a/infra/s.tf b/infra/s.tf\n--- a/infra/s.tf\n+++ b/infra/s.tf\n@@ -10,1 +10,2 @@ EOF\n+locals {\n-  secret = \"old\"\n+  secret = \"new\"\n";
        let c = classify_pr_content(&tf, Some(&["infra/s.tf".into()]), Some(tf_added_locals));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        let tf_output_no_brace = "diff --git a/infra/s.tf b/infra/s.tf\n--- a/infra/s.tf\n+++ b/infra/s.tf\n@@ -10,1 +10,1 @@ output \"ok\"\n-  action = \"read\"\n+  action = \"*\"\n";
        let c = classify_pr_content(&tf, Some(&["infra/s.tf".into()]), Some(tf_output_no_brace));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        // SQL: comillas dobles en `.sql`, `$body$` de cierre sin abrir, raw string `r#"..."#`,
        // URL `postgres://...`, y DDL extra.
        for (name, file, body) in [
            (
                "dquote_apostrophe",
                "migrations/01.sql",
                "+SELECT 1 AS \"don't\"; DROP TABLE users; -- '",
            ),
            (
                "dquote_block_comment",
                "migrations/01.sql",
                "+SELECT 1 AS \"/*\"; DROP TABLE users;",
            ),
            (
                "closing_dollar_tag",
                "migrations/01.sql",
                "+$body$ LANGUAGE plpgsql;\n+DROP\n+  TABLE users;",
            ),
            (
                "drop_temp_table",
                "migrations/01.sql",
                "+DROP TEMP TABLE t;",
            ),
            ("drop_view", "migrations/01.sql", "+DROP VIEW v;"),
            ("drop_function", "migrations/01.sql", "+DROP FUNCTION f;"),
            ("drop_procedure", "migrations/01.sql", "+DROP PROCEDURE p;"),
            ("drop_trigger", "migrations/01.sql", "+DROP TRIGGER tr;"),
            ("drop_sequence", "migrations/01.sql", "+DROP SEQUENCE sq;"),
            (
                "rust_raw_string",
                "src/db.rs",
                "+sqlx::query(r#\"DROP TABLE users;\"#);",
            ),
            (
                "url_before_sql",
                "src/db.rs",
                "+connect(\"postgres://localhost/prod\"); db.exec(\"DROP TABLE users;\");",
            ),
        ] {
            let n = body.lines().count();
            let diff = format!(
                "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{n} @@\n{body}\n"
            );
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, RiskReason::DataDestruction),
                "{name}"
            );
        }
    }

    #[test]
    fn carbon_r4_evasion_vectors_and_dollar_tag_linearity() {
        let tf = tf_config();

        // 1. Linealidad O(N) con 20k tags `$t0$$t1$...` en `.sql`.
        let tags: String = (0..20_000).map(|i| format!("$t{i}$")).collect();
        let dollar_diff = format!(
            "diff --git a/migrations/01.sql b/migrations/01.sql\n--- a/migrations/01.sql\n+++ b/migrations/01.sql\n@@ -0,0 +1 @@\n+{tags}\n"
        );
        let t0 = std::time::Instant::now();
        let c = classify_pr_content(&tf, Some(&["migrations/01.sql".into()]), Some(&dollar_diff));
        let elapsed = t0.elapsed();
        assert_eq!(c.class, RiskClass::R1);
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed.as_millis() < 50,
            "20k dollar tags took {elapsed:?} in --release"
        );
        #[cfg(debug_assertions)]
        assert!(
            elapsed.as_millis() < 2_000,
            "20k dollar tags took {elapsed:?} in debug"
        );

        // 2. K8s: `+kind: ConfigMap` (Added) no suprime `data:`, otro `kind:` en el mismo doc,
        // espacio antes de `:`, comillas simples y claves en mitad de línea.
        for (name, file, diff, expected_reason) in [
            (
                "added_configmap_mid_hunk",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -8,2 +8,3 @@\n data:\n+kind: ConfigMap\n   tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
            (
                "added_configmap_with_sealed_secret",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,3 +1,4 @@\n+kind: ConfigMap\n data:\n   tok: c2VjcmV0\n kind: SealedSecret\n",
                RiskReason::Secrets,
            ),
            (
                "kind_space_before_colon",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+kind : Secret\n",
                RiskReason::Secrets,
            ),
            (
                "single_quoted_data_key",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+'data':\n",
                RiskReason::Secrets,
            ),
            (
                "single_quoted_stringdata_key",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+'stringData':\n",
                RiskReason::Secrets,
            ),
            (
                "data_space_before_colon",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+data :\n",
                RiskReason::Secrets,
            ),
            (
                "inline_rbac_flow_map",
                "k8s/r.yaml",
                "diff --git a/k8s/r.yaml b/k8s/r.yaml\n--- a/k8s/r.yaml\n+++ b/k8s/r.yaml\n@@ -0,0 +1 @@\n+  - { apiGroups: [\"*\"], resources: [\"secrets\"], verbs: [\"*\"] }\n",
                RiskReason::Iam,
            ),
            (
                "json_midline_data_key",
                "k8s/secret.json",
                "diff --git a/k8s/secret.json b/k8s/secret.json\n--- a/k8s/secret.json\n+++ b/k8s/secret.json\n@@ -0,0 +1 @@\n+  \"type\": \"Opaque\", \"data\": {\"k\": \"c2VjcmV0\"}\n",
                RiskReason::Secrets,
            ),
        ] {
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // 3. Terraform `.tf`: bloque cerrado en una línea en `@@ ... @@`, cierre `  }` y
        // `  resource` sangrado.
        let tf_closed_data = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -7,2 +7,2 @@ data \"aws_region\" \"current\" {}
-  Action = \"s3:GetObject\"
+  Action = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(tf_closed_data));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        let tf_comment_res = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -7,3 +7,3 @@ data \"aws_region\" \"current\" {}
 /* prod */ resource \"aws_iam_role_policy\" \"p\" {
-  Action = \"s3:GetObject\"
+  Action = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(tf_comment_res));
        assert_eq!(c.class, RiskClass::R3);

        let tf_indented_close = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,4 +1,4 @@ variable \"x\" {
   default = \"a\"
   }
   resource \"aws_iam_role_policy\" \"p\" {
-  action = \"read\"
+  action = \"*\"
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(tf_indented_close));
        assert_eq!(c.class, RiskClass::R3);

        // 4. SQL: `DO $$ ... $$`, `$body$` con otro `$body$` después, y no-`.sql` con `--`,
        // `retries--` y `"/*"`.
        for (name, file, body) in [
            (
                "do_dollar_drop",
                "migrations/01.sql",
                "+DO $$ BEGIN DROP TABLE users; END $$;",
            ),
            (
                "closing_body_then_new_body",
                "migrations/01.sql",
                "+$body$ LANGUAGE plpgsql;\n+DROP\n+  TABLE users;\n+CREATE FUNCTION f() AS $body$ SELECT 1; $body$;",
            ),
            (
                "rust_escaped_newline_comment",
                "src/db.rs",
                "+sqlx::query(\"-- hdr\\nDROP TABLE users;\");",
            ),
            (
                "rust_decrement_before_sql",
                "src/db.rs",
                "+retries--; db.exec(\"DROP TABLE users;\");",
            ),
            (
                "rust_slash_star_string_before_sql",
                "src/db.rs",
                "+let pat = \"/*\"; db.exec(\"DROP TABLE users;\");",
            ),
        ] {
            let n = body.lines().count();
            let diff = format!(
                "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{n} @@\n{body}\n"
            );
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, RiskReason::DataDestruction),
                "{name}"
            );
        }
    }

    #[test]
    fn carbon_r5_evasion_vectors_all_classify_r3() {
        let tf = tf_config();

        // 1. Terraform `.tf`: nunca abrir `Safe` desde `hunk_ctx`, ` } module "iam" {`,
        // `{` en interpolación/heredoc, `moved` y `ephemeral`.
        let tf_hunk_ctx_locals = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -9,3 +9,3 @@ locals {
   Effect = \"Allow\"
-  Action = \"s3:GetObject\"
+  Action = \"*\"
   Resource = \"*\"
";
        let c = classify_pr_content(
            &tf,
            Some(&["infra/iam.tf".into()]),
            Some(tf_hunk_ctx_locals),
        );
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        let tf_close_and_module = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,4 +1,4 @@
 locals {
   env = \"prod\"
  } module \"iam\" {
-  role = \"reader\"
+  role = \"admin\"
";
        let c = classify_pr_content(
            &tf,
            Some(&["infra/iam.tf".into()]),
            Some(tf_close_and_module),
        );
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        let tf_interp_brace = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,5 +1,5 @@
 locals {
   x = \"${coalesce(var.a, \"{\")}\"
 }
 moved {
-  from = aws_s3_bucket.a
+  from = aws_s3_bucket.b
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(tf_interp_brace));
        assert_eq!(c.class, RiskClass::R3);

        let tf_heredoc_brace = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,4 +1,4 @@
 locals {
   tpl = <<EOF
 {
-  a = 1
+  a = 2
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(tf_heredoc_brace));
        assert_eq!(c.class, RiskClass::R3);

        let tf_ephemeral = "\
diff --git a/infra/s.tf b/infra/s.tf
--- a/infra/s.tf
+++ b/infra/s.tf
@@ -0,0 +1,3 @@
+ephemeral \"aws_secretsmanager_secret_version\" \"db\" {
+  secret_id = \"prod/db\"
+}
";
        let c = classify_pr_content(&tf, Some(&["infra/s.tf".into()]), Some(tf_ephemeral));
        assert_eq!(
            (c.class, c.reason, c.detail),
            (
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_diff_terraform_secret"
            )
        );

        // 2. Kubernetes: `kind:` multilínea, tags YAML (`!!str`), `--- {...}` en una línea,
        // `    ---` sangrado dentro de `note: |`, `? data`, y `\u0064ata`.
        for (name, file, diff, expected_reason) in [
            (
                "multiline_kind_yaml",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1,2 @@\n+kind:\n+  Secret\n",
                RiskReason::Secrets,
            ),
            (
                "multiline_kind_json",
                "k8s/s.json",
                "diff --git a/k8s/s.json b/k8s/s.json\n--- a/k8s/s.json\n+++ b/k8s/s.json\n@@ -0,0 +1,2 @@\n+\"kind\":\n+  \"Secret\"\n",
                RiskReason::Secrets,
            ),
            (
                "kind_yaml_tag_str",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+kind: !!str Secret\n",
                RiskReason::Secrets,
            ),
            (
                "doc_marker_same_line_json",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1 @@\n+--- {\"apiVersion\":\"v1\",\"type\":\"Opaque\",\"data\":{\"tok\":\"c2VjcmV0\"}}\n",
                RiskReason::Secrets,
            ),
            (
                "indented_dashes_in_note_not_doc_split",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,5 +1,6 @@\n kind: ConfigMap\n data:\n   note: |\n     ---\n+  tok: c2VjcmV0\n kind: SealedSecret\n",
                RiskReason::Secrets,
            ),
            (
                "explicit_yaml_key_data",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -0,0 +1,2 @@\n+? data\n+: { tok: c2VjcmV0 }\n",
                RiskReason::Secrets,
            ),
            (
                "json_unicode_escape_data",
                "k8s/s.json",
                "diff --git a/k8s/s.json b/k8s/s.json\n--- a/k8s/s.json\n+++ b/k8s/s.json\n@@ -0,0 +1 @@\n+{\"\\u0064ata\": {\"tok\": \"c2VjcmV0\"}}\n",
                RiskReason::Secrets,
            ),
            (
                "bare_kind_breaks_configmap_suppression",
                "k8s/s.yaml",
                "diff --git a/k8s/s.yaml b/k8s/s.yaml\n--- a/k8s/s.yaml\n+++ b/k8s/s.yaml\n@@ -1,3 +1,4 @@\n kind: ConfigMap\n+kind:\n data:\n   tok: c2VjcmV0\n",
                RiskReason::Secrets,
            ),
        ] {
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // 3. SQL: aislamiento `$tag$...$tag$` en O(N), `DROP FOREIGN TABLE`, y `DROP /* c */ TABLE`
        // en no-`.sql`.
        for (name, file, body) in [
            (
                "dollar_dash_comment_leak",
                "migrations/01.sql",
                "+SELECT $$--$$; DROP TABLE users;",
            ),
            (
                "dollar_block_comment_leak",
                "migrations/01.sql",
                "+SELECT $$/*$$;\n+DROP\n+  TABLE users;",
            ),
            (
                "dollar_dquote_leak",
                "migrations/01.sql",
                "+SELECT $$x\"y$$; DROP TABLE users;",
            ),
            (
                "squote_slash_star_plus_dollar_apostrophe",
                "migrations/01.sql",
                "+SELECT '/*', $$don't$$;\n+DROP\n+  TABLE users;",
            ),
            (
                "do_dollar_drop_r5",
                "migrations/01.sql",
                "+DO $$ BEGIN DROP TABLE users; END $$;",
            ),
            (
                "stray_closing_body_r5",
                "migrations/01.sql",
                "+$body$ LANGUAGE plpgsql;\n+DROP\n+  TABLE users;",
            ),
            (
                "drop_foreign_table",
                "migrations/01.sql",
                "+DROP FOREIGN TABLE ext_users;",
            ),
            (
                "non_sql_block_comment_inside_drop",
                "src/db.rs",
                "+sqlx::query(\"DROP /* c */ TABLE users;\");",
            ),
        ] {
            let n = body.lines().count();
            let diff = format!(
                "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -0,0 +1,{n} @@\n{body}\n"
            );
            let c = classify_pr_content(&tf, Some(&[file.into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, RiskReason::DataDestruction),
                "{name}"
            );
        }
    }
}
