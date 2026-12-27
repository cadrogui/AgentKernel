//! PEP del sandbox (E6-S5, ADR-0045): el hook `PreToolUse` de la CLI. Recibe el evento del hook,
//! clasifica la llamada con E6-S1 y decide con el PDP de E6-S2, el mismo código que
//! `akctl policy check`. Corre dentro del contenedor (las rutas se resuelven con `realpath` ahí).
//!
//! Falla cerrado: un evento ilegible, una política que no carga o cualquier error de evaluación
//! bloquean. El bloqueo usa el código 2 de la CLI (bloqueante aunque no lea el JSON); el pedido
//! de aprobación usa JSON con `continue: false` para terminar la corrida (L-004).
//!
//! El `approval_id` nunca viene del agente: el worker escribe en `/ak/pep.json` (solo lectura) las
//! aprobaciones humanas vigentes del issue (E6-S3, ADR-0047) y el PEP lo pasa al PDP solo si el
//! hash de esta llamada es el aprobado. Con otro hash, sigue siendo `approval_required`.
//!
//! Cada llamada revisa además la ventana de uso (`use_by`, D3 de H21) y que la aprobación no se
//! haya usado ya en esta corrida (un solo uso, ADR-0062): un segundo intento con el mismo hash
//! vuelve a pedir aprobación. El uso se lee del propio log de decisiones, que escribe el uid del
//! agente: es una segunda capa; la que el agente no puede tocar es la de la base, que entrega
//! la aprobación a una sola corrida (`claim_approval_for_run`).

use std::collections::BTreeSet;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ak_domain::RiskClass;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{PolicyEngine, ToolCaller, Verdict};

/// Código de salida que la CLI trata como bloqueo de la herramienta.
pub const EXIT_BLOCK: i32 = 2;

/// Plazo total de `ak-pep` antes de abortar con código 2. Muy por debajo del `timeout` del hook
/// en los settings: si la CLI lo matara, fallaría abierto.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// Configuración del PEP de una corrida. La escribe el worker en `/ak` (solo lectura).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PepConfig {
    pub role: String,
    pub env: String,
    pub tenant: String,
    pub policies_dir: String,
    /// Directorio de trabajo del agente: escribir fuera de él sube el riesgo (ADR-0038 D1).
    pub cwd: String,
    /// Archivo JSONL donde el PEP deja cada decisión; el worker lo convierte en `policy.decided`.
    pub log_file: String,
    /// Aprobaciones humanas vigentes del issue (E6-S3): valen solo para su hash exacto.
    #[serde(default)]
    pub approvals: Vec<ApprovedArtifact>,
    /// Herramientas largas del rol (E3-S4, ADR-0057): una invocación permitida que coincide no
    /// corre en el turno; el PEP la convierte en un pedido y termina la corrida.
    #[serde(default)]
    pub long_tools: Vec<crate::long_tools::LongTool>,
    /// La corrida lleva al menos una credencial R3 en el entorno (RH-18, ADR-0062): el PEP
    /// niega todo `R2` `unknown` (fallo cerrado) para que un comando no reconocido no pueda
    /// usar esa credencial con otro fin.
    #[serde(default)]
    pub r3_credential: bool,
}

/// Encabezado JSONL que el host escribe al inicializar el log de una corrida nueva (RH-18).
/// Permite distinguir un log recién creado de uno truncado a 0 bytes o borrado.
pub const LOG_HEADER: &str = "{\"pep_log\":\"v1\"}\n";

/// Una aprobación entregada a esta corrida: el id, el hash del artefacto que vio el humano y el
/// fin de su ventana de uso (segundos Unix, redondeado hacia abajo: vence antes, nunca después).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedArtifact {
    pub approval_id: String,
    pub artifact_hash: String,
    pub use_by_epoch_secs: i64,
}

/// Tope del log que el PEP relee para saber qué aprobaciones ya usó la corrida.
pub const MAX_USAGE_LOG_BYTES: u64 = 8 << 20;

/// Tope de la entrada que viaja en el log para que el host revalide el pedido.
pub const MAX_LOGGED_INPUT_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
struct HookEvent {
    tool_name: String,
    tool_input: serde_json::Value,
    #[serde(default)]
    tool_use_id: Option<String>,
}

/// Una decisión del PEP, tal como la deja en el log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PepRecord {
    #[serde(default)]
    pub tool_use_id: Option<String>,
    pub tool: String,
    /// `allow`, `deny` o `approval_required`.
    pub decision: String,
    pub reason: String,
    #[serde(default)]
    pub risk: Option<String>,
    #[serde(default)]
    pub risk_reason: Option<String>,
    /// El comando simple o el recurso normalizado que decidió la clase.
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub unknown: bool,
    #[serde(default)]
    pub policies: Vec<String>,
    #[serde(default)]
    pub verifiers: Vec<String>,
    #[serde(default)]
    pub policy_digest: Option<String>,
    /// SHA-256 de la herramienta y su entrada canónica: a lo que se ata la aprobación (E6-S3).
    #[serde(default)]
    pub artifact_hash: Option<String>,
    /// Entrada de la herramienta, solo en `approval_required` y hasta 16 KiB: el worker la
    /// revalida en el host y recalcula el hash antes de pedir la aprobación.
    #[serde(default)]
    pub tool_input: Option<serde_json::Value>,
    /// Aprobación humana que permitió esta llamada (E6-S3).
    #[serde(default)]
    pub approval_id: Option<String>,
    /// Había una aprobación para este hash pero no se pudo usar (ADR-0062): `expired` (pasó
    /// `use_by`) o `used` (ya se usó en esta corrida, o el log no se pudo releer).
    #[serde(default)]
    pub approval_unusable: Option<String>,
    /// Herramienta larga que pidió (E3-S4): la entrada de `long_tools` que coincidió. El worker
    /// la revalida en el host con la entrada, el hash y el mismo PDP antes de correrla.
    #[serde(default)]
    pub long_tool: Option<String>,
    /// `job_ref` que recibió el agente (`lt-` + 16 hex del hash).
    #[serde(default)]
    pub job_ref: Option<String>,
    #[serde(default)]
    pub elapsed_us: u64,
}

/// Qué devuelve el hook a la CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub record: PepRecord,
}

impl HookResponse {
    /// Bloqueo por error del propio PEP (fallar cerrado).
    pub fn error(tool: &str, message: &str) -> Self {
        Self {
            exit_code: EXIT_BLOCK,
            stdout: String::new(),
            stderr: format!(
                "AgentKernel PEP: no se pudo evaluar la política ({message}); por seguridad la herramienta no se ejecuta.\n"
            ),
            record: PepRecord {
                tool_use_id: None,
                tool: tool.to_owned(),
                decision: Verdict::Deny.as_str().to_owned(),
                reason: "pep_error".to_owned(),
                risk: None,
                risk_reason: None,
                subject: None,
                unknown: false,
                policies: Vec::new(),
                verifiers: Vec::new(),
                policy_digest: None,
                artifact_hash: None,
                tool_input: None,
                approval_id: None,
                approval_unusable: None,
                long_tool: None,
                job_ref: None,
                elapsed_us: 0,
            },
        }
    }
}

fn now_epoch_secs() -> i64 {
    // Un reloj anterior a 1970 deja todo vencido.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(i64::MAX, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Inicializa el log del PEP de una corrida nueva (RH-18): crea un archivo regular nuevo (no
/// sigue enlaces simbólicos ni pisa uno existente), escribe [`LOG_HEADER`] y sincroniza a disco.
pub fn init_log(path: &Path) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(LOG_HEADER.as_bytes())?;
    file.sync_all()
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(_meta: &std::fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// Abre el log verificando antes y después que es un archivo regular (sin enlaces simbólicos,
/// FIFOs, sockets, directorios ni dispositivos) y que el inodo no cambió entre `lstat` y `open`.
fn open_verified_log(
    path: &Path,
    writable: bool,
) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    let lmeta = std::fs::symlink_metadata(path)?;
    if !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "el log del PEP no es un archivo regular",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    if writable {
        opts.append(true);
    }
    let file = opts.open(path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() || file_identity(&fmeta) != file_identity(&lmeta) {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "el log del PEP cambió al abrirlo",
        ));
    }
    Ok((file, fmeta))
}

fn parse_used_approvals(text: &str) -> Option<BTreeSet<String>> {
    let rest = text.strip_prefix(LOG_HEADER)?;
    if !text.ends_with('\n') {
        return None;
    }
    let mut used = BTreeSet::new();
    for line in rest.lines() {
        let value: serde_json::Value = serde_json::from_str(line).ok()?;
        if !value.is_object() {
            return None;
        }
        if value["decision"] == Verdict::Allow.as_str()
            && let Some(id) = value["approval_id"].as_str()
        {
            used.insert(id.to_owned());
        }
    }
    Some(used)
}

fn read_used_approvals(file: &mut std::fs::File) -> Option<BTreeSet<String>> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut text = String::new();
    file.take(MAX_USAGE_LOG_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_USAGE_LOG_BYTES {
        return None;
    }
    parse_used_approvals(&text)
}

/// Decide sobre un evento `PreToolUse` (bytes crudos de stdin), con el reloj del sistema y las
/// aprobaciones que el log ya registra como usadas.
pub fn decide_hook(config: &PepConfig, event: &[u8]) -> HookResponse {
    let now = now_epoch_secs();
    let used = used_approvals(Path::new(&config.log_file));
    decide_hook_at(config, event, now, used.as_ref())
}

/// Sección crítica atómica de `ak-pep` (RH-18): toma un candado exclusivo del SO (`flock(2)`)
/// sobre el log, verifica que sigue siendo el mismo archivo regular y que no fue borrado,
/// truncado ni corrompido, lee las aprobaciones ya usadas, evalúa la política, agrega la
/// decisión y sincroniza (`fsync`) antes de soltar el candado. Cualquier fallo del log falla
/// cerrado (`Deny`, código 2).
pub fn decide_and_record(config: &PepConfig, event: &[u8]) -> HookResponse {
    let tool_hint = serde_json::from_slice::<HookEvent>(event)
        .map(|e| crate::tools::canonical_tool(&e.tool_name))
        .unwrap_or_else(|_| "?".to_owned());
    let log_path = Path::new(&config.log_file);
    let (mut file, fmeta) = match open_verified_log(log_path, true) {
        Ok(opened) => opened,
        Err(e) => {
            return HookResponse::error(&tool_hint, &format!("log del PEP inaccesible ({e})"));
        }
    };
    if let Err(e) = file.lock() {
        return HookResponse::error(
            &tool_hint,
            &format!("no se pudo tomar el candado del log ({e})"),
        );
    }
    match std::fs::symlink_metadata(log_path) {
        Ok(after)
            if after.file_type().is_file() && file_identity(&after) == file_identity(&fmeta) => {}
        Ok(_) => {
            return HookResponse::error(
                &tool_hint,
                "el log del PEP fue reemplazado durante la evaluación",
            );
        }
        Err(e) => {
            return HookResponse::error(
                &tool_hint,
                &format!("el log del PEP desapareció durante la evaluación ({e})"),
            );
        }
    }
    let Some(used) = read_used_approvals(&mut file) else {
        return HookResponse::error(
            &tool_hint,
            "el log del PEP está corrupto, truncado o excede el límite",
        );
    };
    let start = Instant::now();
    let mut response = decide_hook_at(config, event, now_epoch_secs(), Some(&used));
    response.record.elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let mut line = match serde_json::to_string(&response.record) {
        Ok(s) => s,
        Err(e) => {
            return HookResponse::error(
                &response.record.tool,
                &format!("no se pudo serializar la decisión ({e})"),
            );
        }
    };
    line.push('\n');
    if let Err(e) = file
        .write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
    {
        return HookResponse::error(
            &response.record.tool,
            &format!("no se pudo registrar la decisión ({e})"),
        );
    }
    response
}

/// Como [`decide_hook`], con el reloj (segundos Unix) y las aprobaciones ya usadas explícitas.
/// `used = None` (el log no se pudo releer) deja toda aprobación sin efecto: falla cerrado.
pub fn decide_hook_at(
    config: &PepConfig,
    event: &[u8],
    now_epoch_secs: i64,
    used: Option<&BTreeSet<String>>,
) -> HookResponse {
    let event: HookEvent = match serde_json::from_slice(event) {
        Ok(e) => e,
        Err(e) => return HookResponse::error("?", &format!("evento ilegible: {e}")),
    };
    let tool = crate::tools::canonical_tool(&event.tool_name);
    let mut response = evaluate(config, &tool, &event.tool_input, now_epoch_secs, used);
    response.record.tool_use_id = event.tool_use_id;
    response
}

/// Aprobaciones que el log de la corrida ya registra como usadas (una línea `allow` con
/// `approval_id`). Falla cerrado (`None`) si el log falta, fue borrado, no es un archivo regular,
/// no tiene [`LOG_HEADER`], está truncado/corrupto o supera [`MAX_USAGE_LOG_BYTES`].
pub fn used_approvals(log: &Path) -> Option<BTreeSet<String>> {
    let (mut file, _) = open_verified_log(log, false).ok()?;
    read_used_approvals(&mut file)
}

fn evaluate(
    config: &PepConfig,
    tool: &str,
    input: &serde_json::Value,
    now_epoch_secs: i64,
    used: Option<&BTreeSet<String>>,
) -> HookResponse {
    let engine = match PolicyEngine::load_dir(std::path::Path::new(&config.policies_dir)) {
        Ok(engine) => engine,
        Err(e) => return HookResponse::error(tool, &e.to_string()),
    };
    if !input.is_object() {
        return HookResponse::error(tool, "tool_input no es un objeto");
    }
    let who = |approval_id| ToolCaller {
        role: &config.role,
        env: &config.env,
        tenant: &config.tenant,
        approval_id,
    };
    let (class, mut decision) =
        match engine.evaluate_tool(tool, input, Some(&config.cwd), who(None)) {
            Ok(v) => v,
            Err(e) => return HookResponse::error(tool, &e.to_string()),
        };
    // RH-18 (ADR-0062): en una corrida con credencial R3 en el entorno, todo R2 `unknown` se
    // niega (fallo cerrado) para que un comando no reconocido no pueda usar esa credencial.
    if config.r3_credential
        && class.class == RiskClass::R2
        && class.unknown
        && decision.decision != Verdict::Deny
    {
        decision.decision = Verdict::Deny;
        decision.reason = "r3_credential_r2_unknown".to_owned();
        decision.verifiers.clear();
        decision.policies = vec!["builtin/r3_credential_r2_unknown".to_owned()];
    }
    let risk = format!("{:?}", class.class);
    let hash = artifact_hash(tool, input);
    // Una aprobación vale solo para el hash que vio el humano (invariante 6), dentro de su
    // ventana de uso y una sola vez por corrida (ADR-0062).
    let candidate = (decision.decision == Verdict::ApprovalRequired)
        .then(|| config.approvals.iter().find(|a| a.artifact_hash == hash))
        .flatten();
    let unusable = candidate.and_then(|a| {
        if now_epoch_secs >= a.use_by_epoch_secs {
            Some("expired")
        } else if used.is_none_or(|u| u.contains(&a.approval_id)) {
            Some("used")
        } else {
            None
        }
    });
    let approved = candidate.filter(|_| unusable.is_none());
    if let Some(approval) = approved {
        match engine.evaluate_tool(
            tool,
            input,
            Some(&config.cwd),
            who(Some(&approval.approval_id)),
        ) {
            Ok((_, d)) => decision = d,
            Err(e) => return HookResponse::error(tool, &e.to_string()),
        }
    }
    let fits = input.to_string().len() <= MAX_LOGGED_INPUT_BYTES;
    // Herramienta larga (E3-S4): solo lo que la política ya permite y cuya entrada viaja entera
    // en el log (el host la revalida); el resto corre en el turno como siempre.
    let long_tool = (decision.decision == Verdict::Allow && fits)
        .then(|| crate::long_tools::matching(&config.long_tools, &config.role, tool, input))
        .flatten()
        .zip(crate::long_tools::job_ref(&hash));
    let logged_input = (decision.decision == Verdict::ApprovalRequired || long_tool.is_some())
        .then(|| input.clone())
        .filter(|_| fits);
    let record = PepRecord {
        tool_use_id: None,
        tool: tool.to_owned(),
        decision: decision.decision.as_str().to_owned(),
        reason: decision.reason.clone(),
        risk: Some(risk.clone()),
        risk_reason: Some(class.reason.as_str().to_owned()),
        subject: Some(class.subject.clone()),
        unknown: class.unknown,
        policies: decision.policies.clone(),
        verifiers: decision.verifiers.clone(),
        policy_digest: Some(engine.digest().to_owned()),
        artifact_hash: (decision.decision == Verdict::ApprovalRequired
            || approved.is_some()
            || long_tool.is_some())
        .then(|| hash.clone()),
        tool_input: logged_input,
        approval_id: approved
            .filter(|_| decision.decision == Verdict::Allow)
            .map(|a| a.approval_id.clone()),
        approval_unusable: unusable.map(str::to_owned),
        long_tool: long_tool.as_ref().map(|(t, _)| t.name.clone()),
        job_ref: long_tool.as_ref().map(|(_, r)| r.clone()),
        elapsed_us: 0,
    };
    let what = format!("riesgo {risk} {}: {}", class.reason.as_str(), class.subject);
    if let Some((t, job_ref)) = &long_tool {
        let message = format!(
            "AgentKernel: `{}` es una herramienta larga ({}): corre en background como {job_ref}, \
             fuera de esta sesión y sin credenciales, con un plazo de {} s. La corrida termina acá; \
             el resultado (código de salida y un resumen de la salida) llega en el próximo wake.",
            class.subject, t.name, t.timeout_secs
        );
        let stdout = serde_json::json!({
            "continue": false,
            "stopReason": message,
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": message,
            }
        });
        return HookResponse {
            exit_code: 0,
            stdout: format!("{stdout}\n"),
            stderr: String::new(),
            record,
        };
    }
    match decision.decision {
        Verdict::Allow => HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            record,
        },
        Verdict::Deny => HookResponse {
            exit_code: EXIT_BLOCK,
            stdout: String::new(),
            stderr: format!(
                "AgentKernel PEP: acción denegada por la política ({}; {what}). No la reintentes: buscá una alternativa permitida o explicá el bloqueo en tu resumen.\n",
                decision.reason
            ),
            record,
        },
        Verdict::ApprovalRequired => {
            let message = format!(
                "AgentKernel PEP: la acción requiere aprobación humana ({what}). Quedó registrado el pedido (artefacto {}); la corrida termina acá y se retoma cuando un humano decida.",
                &hash[..12]
            );
            let stdout = serde_json::json!({
                "continue": false,
                "stopReason": message,
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            });
            HookResponse {
                exit_code: 0,
                stdout: format!("{stdout}\n"),
                stderr: String::new(),
                record,
            }
        }
    }
}

/// SHA-256 en hex de `tool` y la entrada en JSON canónico (claves ordenadas).
pub fn artifact_hash(tool: &str, input: &serde_json::Value) -> String {
    let mut text = String::new();
    canonical(input, &mut text);
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

fn canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(key.clone()).to_string());
                out.push(':');
                canonical(&map[key], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(policies: &str) -> PepConfig {
        PepConfig {
            role: "dev".into(),
            env: "dev".into(),
            tenant: "internal".into(),
            policies_dir: policies.into(),
            cwd: std::env::temp_dir().display().to_string(),
            log_file: "/dev/null".into(),
            approvals: Vec::new(),
            long_tools: Vec::new(),
            r3_credential: false,
        }
    }

    fn policies() -> String {
        format!("{}/../../policies", env!("CARGO_MANIFEST_DIR"))
    }

    fn bash(command: &str) -> Vec<u8> {
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
            "tool_use_id": "toolu_1",
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn r1_is_allowed_silently() {
        let r = decide_hook(&config(&policies()), &bash("git status"));
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.is_empty() && r.stderr.is_empty());
        assert_eq!(r.record.decision, "allow");
        assert_eq!(r.record.tool_use_id.as_deref(), Some("toolu_1"));
        assert!(r.record.policy_digest.is_some());
    }

    #[test]
    fn r3_asks_for_approval_and_stops_the_run() {
        // Solo se clasifica como texto (L-078).
        let r = decide_hook(
            &config(&policies()),
            &bash("aws iam create-policy --policy-name x --policy-document file://p.json"),
        );
        assert_eq!(r.exit_code, 0);
        let out: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(out["continue"], false);
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(r.record.decision, "approval_required");
        assert_eq!(r.record.risk.as_deref(), Some("R3"));
        assert_eq!(r.record.risk_reason.as_deref(), Some("iam"));
        assert!(
            r.record
                .subject
                .as_deref()
                .unwrap()
                .starts_with("aws iam create-policy")
        );
        assert_eq!(r.record.artifact_hash.as_ref().unwrap().len(), 64);
    }

    #[test]
    fn r3_for_auditor_is_denied_with_exit_2_without_stopping_the_run() {
        // Solo se clasifica como texto (L-078).
        let mut cfg = config(&policies());
        cfg.role = "auditor".into();
        let r = decide_hook(
            &cfg,
            &bash("aws iam create-policy --policy-name x --policy-document file://p.json"),
        );
        assert_eq!(r.exit_code, 2);
        assert!(r.stdout.is_empty(), "stdout no vacío: {}", r.stdout);
        assert!(
            r.stderr.contains("r3_not_allowed"),
            "stderr sin r3_not_allowed: {}",
            r.stderr
        );
        assert_eq!(r.record.decision, "deny");
        assert_eq!(r.record.reason, "r3_not_allowed");
        assert_eq!(r.record.risk.as_deref(), Some("R3"));
    }

    /// E6-S3: una aprobación vale solo para el hash que vio el humano. Con ese hash, el PDP
    /// recibe el `approval_id` y permite; con otro (el plan cambió), sigue pidiendo aprobación.
    #[test]
    fn an_approval_allows_only_its_exact_artifact() {
        let command = "aws iam create-policy --policy-name x --policy-document file://p.json";
        let first = decide_hook(&config(&policies()), &bash(command));
        assert_eq!(first.record.decision, "approval_required");
        assert_eq!(
            first.record.tool_input,
            Some(serde_json::json!({ "command": command }))
        );
        let hash = first.record.artifact_hash.clone().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("decisions.jsonl");
        init_log(&log).unwrap();
        let mut cfg = config(&policies());
        cfg.log_file = log.display().to_string();
        cfg.approvals = vec![ApprovedArtifact {
            approval_id: "0193a000-0000-7000-8000-000000000001".into(),
            artifact_hash: hash.clone(),
            use_by_epoch_secs: i64::MAX,
        }];
        let allowed = decide_hook(&cfg, &bash(command));
        assert_eq!(allowed.exit_code, 0);
        assert!(allowed.stdout.is_empty() && allowed.stderr.is_empty());
        assert_eq!(allowed.record.decision, "allow");
        assert_eq!(
            allowed.record.approval_id.as_deref(),
            Some("0193a000-0000-7000-8000-000000000001")
        );
        assert_eq!(allowed.record.artifact_hash.as_deref(), Some(hash.as_str()));
        assert!(allowed.record.tool_input.is_none());

        let changed = decide_hook(&cfg, &bash(&format!("{command} --description otro")));
        assert_eq!(changed.record.decision, "approval_required");
        assert!(changed.record.approval_id.is_none());
        assert_ne!(changed.record.artifact_hash.as_deref(), Some(hash.as_str()));
    }

    /// H21 D2/D3 (ADR-0062): la aprobación vale una vez por corrida y solo antes de `use_by`;
    /// el vencimiento se revisa en cada llamada, no al armar `pep.json`.
    #[test]
    fn an_approval_is_single_use_and_checked_on_every_call() {
        let command = "aws iam create-policy --policy-name x --policy-document file://p.json";
        let hash = decide_hook(&config(&policies()), &bash(command))
            .record
            .artifact_hash
            .unwrap();
        let id = "0193a000-0000-7000-8000-000000000002";
        let mut cfg = config(&policies());
        cfg.approvals = vec![ApprovedArtifact {
            approval_id: id.into(),
            artifact_hash: hash,
            use_by_epoch_secs: 1_000,
        }];
        let fresh = BTreeSet::new();
        let ok = decide_hook_at(&cfg, &bash(command), 999, Some(&fresh));
        assert_eq!(ok.record.decision, "allow");
        assert_eq!(ok.record.approval_id.as_deref(), Some(id));

        // Vencida a mitad de la corrida: pide de nuevo.
        let late = decide_hook_at(&cfg, &bash(command), 1_000, Some(&fresh));
        assert_eq!(late.record.decision, "approval_required");
        assert_eq!(late.record.approval_unusable.as_deref(), Some("expired"));
        assert!(late.record.approval_id.is_none());

        // Ya usada en la corrida (o log ilegible): pide de nuevo.
        let used = BTreeSet::from([id.to_owned()]);
        for used in [Some(&used), None] {
            let again = decide_hook_at(&cfg, &bash(command), 10, used);
            assert_eq!(again.record.decision, "approval_required");
            assert_eq!(again.record.approval_unusable.as_deref(), Some("used"));
        }
    }

    #[test]
    fn the_log_tells_which_approvals_were_used() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("decisions.jsonl");
        // Log ausente o borrado falla cerrado (`None`).
        assert_eq!(used_approvals(&log), None);
        init_log(&log).unwrap();
        assert_eq!(used_approvals(&log), Some(BTreeSet::new()));
        std::fs::write(
            &log,
            format!(
                "{LOG_HEADER}{}",
                concat!(
                    "{\"decision\":\"allow\",\"approval_id\":\"a1\"}\n",
                    "{\"decision\":\"approval_required\",\"approval_id\":\"a2\"}\n",
                    "{\"decision\":\"allow\",\"approval_id\":null}\n",
                )
            ),
        )
        .unwrap();
        assert_eq!(
            used_approvals(&log),
            Some(BTreeSet::from(["a1".to_owned()]))
        );
        // Log con línea corrupta falla cerrado.
        std::fs::write(&log, format!("{LOG_HEADER}basura\n")).unwrap();
        assert_eq!(used_approvals(&log), None);
        // Log truncado a 0 bytes o sin salto de línea final falla cerrado.
        std::fs::write(&log, "").unwrap();
        assert_eq!(used_approvals(&log), None);
        std::fs::write(&log, format!("{LOG_HEADER}{{\"decision\":\"allow\"}}")).unwrap();
        assert_eq!(used_approvals(&log), None);
        // Un directorio no se puede leer como log: falla cerrado.
        assert_eq!(used_approvals(dir.path()), None);
    }

    /// RH-18: en una corrida con credencial R3, todo R2 `unknown` se niega (fallo cerrado),
    /// sin afectar a R2 conocido, R1 ni a corridas sin credencial R3.
    #[test]
    fn r3_credential_denies_r2_unknown_only() {
        let mut without = config(&policies());
        without.r3_credential = false;
        let unknown_cmd = "python3 -c 'print(1)'";
        let r_without = decide_hook(&without, &bash(unknown_cmd));
        assert_eq!(r_without.exit_code, 0);
        assert_eq!(r_without.record.decision, "allow");
        assert_eq!(r_without.record.risk.as_deref(), Some("R2"));
        assert!(r_without.record.unknown);

        let mut with_r3 = config(&policies());
        with_r3.r3_credential = true;
        // R2 unknown puro -> negado.
        let r_denied = decide_hook(&with_r3, &bash(unknown_cmd));
        assert_eq!(r_denied.exit_code, EXIT_BLOCK);
        assert!(r_denied.stdout.is_empty());
        assert!(r_denied.stderr.contains("r3_credential_r2_unknown"));
        assert_eq!(r_denied.record.decision, "deny");
        assert_eq!(r_denied.record.reason, "r3_credential_r2_unknown");
        assert_eq!(r_denied.record.risk.as_deref(), Some("R2"));
        assert!(r_denied.record.unknown);

        // Comando compuesto (R2 conocido + R2 unknown) -> también negado (`unknown` se propaga).
        let r_compound = decide_hook(
            &with_r3,
            &bash("kubectl apply -f deploy.yaml && python3 -c 'print(1)'"),
        );
        assert_eq!(r_compound.exit_code, EXIT_BLOCK);
        assert_eq!(r_compound.record.decision, "deny");
        assert_eq!(r_compound.record.reason, "r3_credential_r2_unknown");

        // R2 conocido sin `unknown` -> sigue permitido.
        let r_known_r2 = decide_hook(&with_r3, &bash("kubectl apply -f deploy.yaml"));
        assert_eq!(r_known_r2.exit_code, 0);
        assert_eq!(r_known_r2.record.decision, "allow");
        assert_eq!(r_known_r2.record.risk.as_deref(), Some("R2"));
        assert!(!r_known_r2.record.unknown);

        // R1 conocido -> sigue permitido.
        let r_r1 = decide_hook(&with_r3, &bash("git status"));
        assert_eq!(r_r1.exit_code, 0);
        assert_eq!(r_r1.record.decision, "allow");
    }

    /// RH-18: un log borrado, truncado, corrupto o reemplazado por symlink falla cerrado (`Deny`).
    #[test]
    fn deleted_or_tampered_log_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("decisions.jsonl");
        let mut cfg = config(&policies());
        cfg.log_file = log.display().to_string();

        // 1. Log ausente (borrado antes de llamar).
        let r = decide_and_record(&cfg, &bash("git status"));
        assert_eq!(r.exit_code, EXIT_BLOCK);
        assert_eq!(r.record.decision, "deny");
        assert_eq!(r.record.reason, "pep_error");
        assert!(!log.exists(), "no debe recrear un log borrado");

        // 2. Log inicializado legítimamente -> permite y registra.
        init_log(&log).unwrap();
        let r = decide_and_record(&cfg, &bash("git status"));
        assert_eq!(r.exit_code, 0);
        assert_eq!(r.record.decision, "allow");

        // 3. Log borrado a mitad de la corrida -> falla cerrado.
        std::fs::remove_file(&log).unwrap();
        let r = decide_and_record(&cfg, &bash("git status"));
        assert_eq!(r.exit_code, EXIT_BLOCK);
        assert_eq!(r.record.decision, "deny");

        // 4. Log truncado a 0 bytes -> falla cerrado.
        std::fs::write(&log, "").unwrap();
        let r = decide_and_record(&cfg, &bash("git status"));
        assert_eq!(r.exit_code, EXIT_BLOCK);
        assert_eq!(r.record.decision, "deny");

        // 5. Log corrupto -> falla cerrado.
        std::fs::write(&log, format!("{LOG_HEADER}no-es-json\n")).unwrap();
        let r = decide_and_record(&cfg, &bash("git status"));
        assert_eq!(r.exit_code, EXIT_BLOCK);
        assert_eq!(r.record.decision, "deny");

        // 6. Log reemplazado por symlink -> falla cerrado.
        #[cfg(unix)]
        {
            std::fs::remove_file(&log).unwrap();
            std::os::unix::fs::symlink("/dev/null", &log).unwrap();
            let r = decide_and_record(&cfg, &bash("git status"));
            assert_eq!(r.exit_code, EXIT_BLOCK);
            assert_eq!(r.record.decision, "deny");
        }
    }

    fn long(name: &str, command: &[&str]) -> crate::long_tools::LongTool {
        crate::long_tools::LongTool {
            name: name.into(),
            roles: vec!["dev".into()],
            command: command.iter().map(|w| (*w).to_owned()).collect(),
            timeout_secs: 900,
            rtk_filter: Some("cargo-test".into()),
        }
    }

    /// E3-S4: una invocación permitida que coincide con la tabla no corre en el turno: la corrida
    /// termina (`continue: false`) con el `job_ref`, y el registro lleva lo necesario para que el
    /// host la revalide (entrada, hash, nombre).
    #[test]
    fn an_allowed_long_tool_stops_the_run_with_a_job_ref() {
        let mut cfg = config(&policies());
        cfg.long_tools = vec![long("cargo-test", &["cargo", "test"])];
        let r = decide_hook(&cfg, &bash("cargo test --workspace"));
        assert_eq!(r.exit_code, 0);
        let out: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(out["continue"], false);
        assert_eq!(out["hookSpecificOutput"]["permissionDecision"], "deny");
        let hash = r.record.artifact_hash.clone().unwrap();
        let job_ref = format!("lt-{}", &hash[..16]);
        assert!(out["stopReason"].as_str().unwrap().contains(&job_ref));
        assert_eq!(r.record.decision, "allow");
        assert_eq!(r.record.long_tool.as_deref(), Some("cargo-test"));
        assert_eq!(r.record.job_ref.as_deref(), Some(job_ref.as_str()));
        assert_eq!(
            r.record.tool_input,
            Some(serde_json::json!({ "command": "cargo test --workspace" }))
        );
        assert_eq!(
            hash,
            artifact_hash("Bash", r.record.tool_input.as_ref().unwrap())
        );

        // Lo que no coincide corre en el turno, como siempre.
        let inline = decide_hook(&cfg, &bash("cargo test && echo listo"));
        assert!(inline.stdout.is_empty() && inline.record.long_tool.is_none());
        let mut other = cfg.clone();
        other.role = "reviewer".into();
        let r = decide_hook(&other, &bash("cargo test"));
        assert!(r.stdout.is_empty() && r.record.long_tool.is_none());
    }

    /// La política manda: un R3 que coincide con la tabla sigue pidiendo aprobación (texto, L-078).
    #[test]
    fn a_long_tool_never_skips_the_policy() {
        let mut cfg = config(&policies());
        cfg.long_tools = vec![long("aws-iam", &["aws", "iam"])];
        let r = decide_hook(
            &cfg,
            &bash("aws iam create-policy --policy-name x --policy-document file://p.json"),
        );
        assert_eq!(r.record.decision, "approval_required");
        assert!(r.record.long_tool.is_none() && r.record.job_ref.is_none());
    }

    #[test]
    fn a_huge_input_is_not_logged() {
        let command = format!(
            "aws iam create-policy --policy-name x --description {}",
            "y".repeat(MAX_LOGGED_INPUT_BYTES)
        );
        let r = decide_hook(&config(&policies()), &bash(&command));
        assert_eq!(r.record.decision, "approval_required");
        assert!(r.record.tool_input.is_none());
        assert!(r.record.artifact_hash.is_some());
    }

    #[test]
    fn errors_block_with_exit_2() {
        let cfg = config("/no/existe");
        let r = decide_hook(&cfg, &bash("ls"));
        assert_eq!((r.exit_code, r.record.reason.as_str()), (2, "pep_error"));
        for event in [
            &b"no json"[..],
            br#"{"tool_name":"Bash"}"#,
            br#"{"tool_name":"Bash","tool_input":"x"}"#,
        ] {
            let r = decide_hook(&config(&policies()), event);
            assert_eq!(r.exit_code, 2, "{}", String::from_utf8_lossy(event));
            assert_eq!(r.record.decision, "deny");
        }
    }

    #[test]
    fn the_hash_ignores_key_order() {
        let a: serde_json::Value =
            serde_json::from_str(r#"{"a":1,"b":[1,{"y":2,"x":1}]}"#).unwrap();
        let b: serde_json::Value =
            serde_json::from_str(r#"{"b":[1,{"x":1,"y":2}],"a":1}"#).unwrap();
        assert_eq!(artifact_hash("Bash", &a), artifact_hash("Bash", &b));
        assert_ne!(artifact_hash("Bash", &a), artifact_hash("Write", &a));
    }
}
