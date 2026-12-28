//! Clasificación R3 por contenido real del PR (RH-17, ADR-0052).
//!
//! Evalúa tanto las rutas tocadas (incluidas las anteriores de renombrados, de forma léxica pura
//! sin sondear el filesystem del host) como el diff unificado de la forja con estado estricto por
//! archivo y hunk (`old_rem`/`new_rem`). Falla cerrado a R3 ante archivos truncados, diff
//! ausente/vacío/malformado, binarios, symlinks (`mode 120000`), submódulos (`mode 160000` o
//! `.gitmodules`), secretos (`ak_domain::memory::find_secret`), recursos Terraform/K8s sensibles
//! (incluidas ediciones sobre recursos existentes) y SQL destructivo/IAM. Preserva `R2` cuando
//! una ruta es `R2` (nunca degrada `R2` a `R1`). Nunca expone rutas ni fragmentos del diff en
//! el resultado (solo códigos estáticos `&'static str`).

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
    /// Archivo actual según `diff --git` / `+++ b/...`.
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
}

/// Clasifica el riesgo del contenido real de un PR a partir de la lista de archivos y del diff
/// unificado entregados por la forja. Falla cerrado a `R3` cuando falta cualquiera de los dos o
/// ante binarios, symlinks, submódulos o hunks malformados.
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
            // Metadatos fuera de hunk.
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
            if let Some(rest) = line.strip_prefix("diff --git ") {
                if let Some(hit) = evaluate_hunk(terraform, &state) {
                    return hit;
                }
                state.clear_hunk();
                state.current_file = extract_diff_git_b_path(rest);
                if state
                    .current_file
                    .as_deref()
                    .is_some_and(is_gitmodules_path)
                {
                    return PrContentRisk::new(
                        RiskClass::R3,
                        RiskReason::Secrets,
                        "pr_content_submodule",
                    );
                }
                continue;
            }
            if let Some(path) = line.strip_prefix("+++ ") {
                if let Some(clean) = normalize_diff_header_path(path) {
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
            if line.starts_with("--- ")
                || line.starts_with("index ")
                || line.starts_with("new file mode ")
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
                if let Some(hit) = scan_k8s_line(ctx) {
                    return hit;
                }
                if let Some(hit) =
                    scan_terraform_text(terraform, ctx, false, state.is_tf_json_file())
                {
                    return hit;
                }
                continue;
            }
            // Cualquier otra línea fuera de hunk (p. ej. línea suelta en un diff corrupto):
            // si empieza con `+` o `-` sin `@@`, fallamos cerrado o escaneamos.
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
        // `\ No newline at end of file` no consume contadores.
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
            if let Some(hit) = scan_single_line(terraform, LineKind::Added, content) {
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
            if let Some(hit) = scan_single_line(terraform, LineKind::Removed, content) {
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
            if let Some(hit) = scan_single_line(terraform, LineKind::Context, content) {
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

    // Si quedó un hunk sin cerrar (`old_rem > 0 || new_rem > 0`), el diff vino truncado/corrupto.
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

fn extract_diff_git_b_path(rest: &str) -> Option<String> {
    // Formato estándar: `a/<path> b/<path>` (o con comillas si tiene espacios).
    let b_idx = rest.rfind(" b/")?;
    let path = rest[b_idx + 3..].trim().trim_matches('"');
    (!path.is_empty()).then(|| path.to_owned())
}

fn normalize_diff_header_path(raw: &str) -> Option<String> {
    let trimmed = raw.split('\t').next()?.trim().trim_matches('"');
    if trimmed == "/dev/null" {
        return None;
    }
    let clean = trimmed.strip_prefix("b/").unwrap_or(trimmed);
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

/// Escaneo por línea individual dentro de un hunk (secretos + K8s).
fn scan_single_line(
    _terraform: &TerraformConfig,
    kind: LineKind,
    content: &str,
) -> Option<PrContentRisk> {
    // Secretos: en líneas agregadas con `ak_domain::memory::find_secret`, y cabeceras PEM en
    // cualquier línea cambiada.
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

    // Kubernetes (`kind:` y campos RBAC/Secret en contexto y líneas cambiadas).
    if let Some(hit) = scan_k8s_line(content) {
        return Some(hit);
    }

    None
}

fn has_pem_header(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    (upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----"))
        || upper.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
}

/// Evaluación acumulada por hunk: Terraform (multilínea + `.tf.json` + ediciones sin cabecera de
/// bloque) y SQL (multilínea con limpieza de comentarios y literales `'...'`).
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

    // Fail-closed para ediciones en `*.tf` / `*.tf.json` donde el diff de 3 líneas de contexto no
    // deja ver ninguna cabecera de bloque de nivel superior (p. ej. edición profunda dentro de un
    // `aws_iam_role_policy` existente).
    if state.is_terraform_file() && !has_visible_terraform_top_level(&full_tf, is_tf_json) {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Unknown,
            "pr_diff_terraform_unscoped_edit",
        ));
    }

    // 2. SQL destructivo / IAM sobre el stream acumulado de líneas agregadas (`+`) del hunk.
    if !state.added_lines.is_empty() {
        let joined = state.added_lines.join("\n");
        if let Some(hit) = scan_sql_stream(&joined) {
            return Some(hit);
        }
    }

    None
}

/// Elimina comentarios HCL (`/* ... */`, `# ...`, `// ...`) respetando strings `"..."`.
fn strip_hcl_comments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            let b = bytes[i];
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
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
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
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

    // 1. `.tf.json`: claves JSON de tipos de recurso (`"aws_iam_role": { ... }`).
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

    // 2. HCL: `resource "<type>"` o `data "<type>"` (incluso multilínea tras limpiar comentarios).
    let tokens = tokenize_hcl(&clean);
    for w in tokens.windows(2) {
        if (w[0] == "resource" || w[0] == "data")
            && let Some(tf_type) = w[1].strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        {
            let is_resource = w[0] == "resource";
            let lower = tf_type.to_ascii_lowercase();
            if let Some(hit) = classify_tf_type(terraform, &lower, removed_only && is_resource) {
                return Some(hit);
            }
        }
    }

    // 3. Bloques `removed { from = <type>.<name> }`: siempre implica destrucción/desvinculación.
    for i in 0..tokens.len() {
        if tokens[i] == "removed" {
            // Buscar `from` `=` `<type>.<name>` en la ventana siguiente del bloque.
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

fn has_visible_terraform_top_level(text: &str, is_tf_json: bool) -> bool {
    if is_tf_json {
        return text.contains("\"resource\"")
            || text.contains("\"data\"")
            || text.contains("\"variable\"")
            || text.contains("\"output\"")
            || text.contains("\"locals\"")
            || text.contains("\"provider\"")
            || text.contains("\"module\"")
            || text.contains("\"terraform\"");
    }
    let clean = strip_hcl_comments(text);
    let tokens = tokenize_hcl(&clean);
    tokens.iter().any(|t| {
        matches!(
            t.as_str(),
            "resource"
                | "data"
                | "variable"
                | "output"
                | "locals"
                | "provider"
                | "module"
                | "terraform"
                | "removed"
                | "import"
        )
    })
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
            out.push(input[start..i].to_owned());
        } else if bytes[i] == b'=' || bytes[i] == b'{' || bytes[i] == b'}' {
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

/// Detecta recursos sensibles de Kubernetes en YAML estándar, listas YAML (`- kind: ...`),
/// YAML flow (`{ kind: Secret }`) y JSON (`"kind": "Secret"`), así como campos exclusivos de
/// RBAC/Secret cuando `kind:` queda fuera de las 3 líneas de contexto.
fn scan_k8s_line(line: &str) -> Option<PrContentRisk> {
    if let Some(kind) = extract_k8s_kind(line) {
        match kind {
            "ClusterRole" | "ClusterRoleBinding" | "Role" | "RoleBinding" | "ServiceAccount" => {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Iam,
                    "pr_diff_k8s_rbac",
                ));
            }
            "Secret" => {
                return Some(PrContentRisk::new(
                    RiskClass::R3,
                    RiskReason::Secrets,
                    "pr_diff_k8s_secret",
                ));
            }
            _ => {}
        }
    }
    let trimmed = line.trim();
    let without_dash = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim_start();
    if without_dash.starts_with("roleRef:")
        || without_dash.starts_with("\"roleRef\"")
        || without_dash.starts_with("apiGroups:")
        || without_dash.starts_with("\"apiGroups\"")
        || (without_dash.starts_with("subjects:") || without_dash.starts_with("\"subjects\""))
    {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Iam,
            "pr_diff_k8s_rbac",
        ));
    }
    if without_dash.starts_with("stringData:") || without_dash.starts_with("\"stringData\"") {
        return Some(PrContentRisk::new(
            RiskClass::R3,
            RiskReason::Secrets,
            "pr_diff_k8s_secret",
        ));
    }
    None
}

fn extract_k8s_kind(line: &str) -> Option<&str> {
    // Busca `kind:` o `"kind":` en cualquier posición con frontera izquierda válida
    // (soporta `kind: Secret`, `- kind: ClusterRoleBinding`, `{ kind: Secret }`, `"kind": "Secret"`).
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        let rest = &line[i..];
        let after_key = if let Some(r) = rest.strip_prefix("\"kind\"") {
            r.trim_start().strip_prefix(':')?
        } else if let Some(r) = rest.strip_prefix("'kind'") {
            r.trim_start().strip_prefix(':')?
        } else if let Some(r) = rest.strip_prefix("kind:") {
            let boundary_ok =
                i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'-' | b'{' | b',' | b'[');
            if !boundary_ok {
                continue;
            }
            r
        } else {
            continue;
        };
        let value = after_key
            .split(['#', ',', '}', ']'])
            .next()?
            .trim()
            .trim_matches(['"', '\'']);
        if !value.is_empty() {
            return Some(value);
        }
    }
    None
}

/// Limpia comentarios SQL (`/* ... */` y `-- ...`) y vacía literales `'...'` (con escape `''`)
/// para evitar tanto falsos positivos dentro de strings como evasiones por comentarios.
fn sanitize_sql(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            // Literal de string SQL: se reemplaza por espacio.
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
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
            out.push(' ');
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

/// Detecta SQL destructivo o de permisos (IAM) sobre el stream de líneas agregadas de un hunk.
fn scan_sql_stream(raw: &str) -> Option<PrContentRisk> {
    let clean = sanitize_sql(raw);
    for stmt in clean.split(';') {
        let tokens = tokenize_sql(stmt);
        if tokens.is_empty() {
            continue;
        }
        // `DROP TABLE|DATABASE|SCHEMA|ROLE|USER|POLICY|INDEX`
        for w in tokens.windows(2) {
            if w[0] == "DROP"
                && matches!(
                    w[1].as_str(),
                    "TABLE" | "DATABASE" | "SCHEMA" | "ROLE" | "USER" | "POLICY" | "INDEX"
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
    fn binary_symlink_and_submodule_fail_closed_to_r3() {
        let tf = tf_config();
        let bin = "diff --git a/a.bin b/a.bin\nBinary files /dev/null and b/a.bin differ\n";
        let c = classify_pr_content(&tf, Some(&["a.bin".into()]), Some(bin));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_binary"));

        let sym = "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+.github/workflows/ci.yml\n";
        let c = classify_pr_content(&tf, Some(&["link".into()]), Some(sym));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_symlink"));

        let sub = "diff --git a/sub b/sub\nnew file mode 160000\n--- /dev/null\n+++ b/sub\n@@ -0,0 +1 @@\n+Subproject commit 0123456789abcdef0123456789abcdef01234567\n";
        let c = classify_pr_content(&tf, Some(&["sub".into()]), Some(sub));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_submodule"));

        let clean = "diff --git a/.gitmodules b/.gitmodules\n--- /dev/null\n+++ b/.gitmodules\n@@ -0,0 +1 @@\n+[submodule \"x\"]\n";
        let c = classify_pr_content(&tf, Some(&[".gitmodules".into()]), Some(clean));
        assert_eq!((c.class, c.detail), (RiskClass::R3, "pr_content_submodule"));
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
        // Ruta R2 (`policies/routing.toml` es sensible para escritura) no se degrada a R1.
        let c = classify_pr_content(&tf, Some(&["policies/routing.toml".into()]), Some(diff));
        assert_eq!(c.class, RiskClass::R2);
    }

    #[test]
    fn terraform_existing_resource_edit_and_tf_json_and_removed_are_r3() {
        let tf = tf_config();
        // Edición en bloque IAM existente donde `resource` está en contexto `' '`.
        let ctx_iam = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -1,4 +1,4 @@
 resource \"aws_iam_role_policy\" \"p\" {
   name = \"p\"
-  policy = \"read\"
+  policy = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(ctx_iam));
        assert_eq!(
            (c.class, c.reason, c.detail),
            (RiskClass::R3, RiskReason::Iam, "pr_diff_terraform_iam")
        );

        // Edición profunda sin cabecera de bloque visible en `.tf`: falla cerrado a R3.
        let unscoped = "\
diff --git a/infra/iam.tf b/infra/iam.tf
--- a/infra/iam.tf
+++ b/infra/iam.tf
@@ -40,3 +40,3 @@
   effect = \"Allow\"
-  action = \"s3:GetObject\"
+  action = \"*\"
 }
";
        let c = classify_pr_content(&tf, Some(&["infra/iam.tf".into()]), Some(unscoped));
        assert_eq!(
            (c.class, c.detail),
            (RiskClass::R3, "pr_diff_terraform_unscoped_edit")
        );

        // `.tf.json` con secreto.
        let tf_json = "\
diff --git a/infra/s.tf.json b/infra/s.tf.json
--- a/infra/s.tf.json
+++ b/infra/s.tf.json
@@ -1,3 +1,3 @@
 {\"resource\": {\"aws_secretsmanager_secret\": {
-  \"a\": {}
+  \"b\": {}
 }}}
";
        let c = classify_pr_content(&tf, Some(&["infra/s.tf.json".into()]), Some(tf_json));
        assert_eq!(
            (c.class, c.reason, c.detail),
            (
                RiskClass::R3,
                RiskReason::Secrets,
                "pr_diff_terraform_secret"
            )
        );

        // Bloque `removed { from = aws_db_instance.prod }`.
        let removed = "\
diff --git a/infra/db.tf b/infra/db.tf
--- a/infra/db.tf
+++ b/infra/db.tf
@@ -0,0 +1,3 @@
+removed {
+  from = aws_db_instance.prod
+}
";
        let c = classify_pr_content(&tf, Some(&["infra/db.tf".into()]), Some(removed));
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
    fn k8s_variants_and_sql_evasions_and_secrets_are_r3() {
        let tf = tf_config();
        // K8s list item, JSON, flow, ServiceAccount.
        for (name, line, expected_reason) in [
            ("list", "+- kind: ClusterRoleBinding", RiskReason::Iam),
            ("json", "+  \"kind\": \"Secret\",", RiskReason::Secrets),
            (
                "flow",
                "+{ kind: ServiceAccount, metadata: {} }",
                RiskReason::Iam,
            ),
            ("rbac_field", "+roleRef:", RiskReason::Iam),
            ("secret_field", "+stringData:", RiskReason::Secrets),
        ] {
            let diff = format!(
                "diff --git a/k8s/a.yaml b/k8s/a.yaml\n--- a/k8s/a.yaml\n+++ b/k8s/a.yaml\n@@ -0,0 +1 @@\n{line}\n"
            );
            let c = classify_pr_content(&tf, Some(&["k8s/a.yaml".into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // SQL evasions: string with `--`, inline comment, multiline, TRUNCATE without TABLE,
        // ALTER TABLE DROP, DELETE FROM, GRANT.
        for (name, body, expected_reason) in [
            (
                "dash_in_str",
                "+SELECT '--'; DROP TABLE users;",
                RiskReason::DataDestruction,
            ),
            (
                "block_comment",
                "+DROP /* bypass */ TABLE users;",
                RiskReason::DataDestruction,
            ),
            (
                "multiline",
                "+DROP\n+TABLE users;",
                RiskReason::DataDestruction,
            ),
            (
                "truncate_pg",
                "+TRUNCATE ONLY users;",
                RiskReason::DataDestruction,
            ),
            (
                "alter_drop",
                "+ALTER TABLE users DROP COLUMN email;",
                RiskReason::DataDestruction,
            ),
            (
                "delete_from",
                "+DELETE FROM sessions;",
                RiskReason::DataDestruction,
            ),
            (
                "grant",
                "+GRANT ALL ON SCHEMA public TO bob;",
                RiskReason::Iam,
            ),
        ] {
            let lines = body.lines().count();
            let diff = format!(
                "diff --git a/m.sql b/m.sql\n--- a/m.sql\n+++ b/m.sql\n@@ -0,0 +1,{lines} @@\n{body}\n"
            );
            let c = classify_pr_content(&tf, Some(&["m.sql".into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, expected_reason),
                "{name}"
            );
        }

        // Secretos cubiertos por `ak_domain::memory::find_secret`: glpat-, ASIA..., JWT, URL cred.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456";
        for (name, line) in [
            ("glpat", "+const T = \"glpat-0123456789abcdefghij\";"),
            ("asia", "+const K = \"ASIAIOSFODNN7EXAMPLE\";"),
            ("jwt", &format!("+const J = \"{jwt}\";")),
            (
                "url_cred",
                "+const U = \"postgres://admin:supersecret@db.internal/app\";",
            ),
        ] {
            let diff = format!(
                "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -0,0 +1 @@\n{line}\n"
            );
            let c = classify_pr_content(&tf, Some(&["src/a.rs".into()]), Some(&diff));
            assert_eq!(
                (c.class, c.reason),
                (RiskClass::R3, RiskReason::Secrets),
                "{name}"
            );
        }
    }
}
