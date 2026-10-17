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

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{PolicyEngine, ToolCaller, Verdict};

/// Código de salida que la CLI trata como bloqueo de la herramienta.
pub const EXIT_BLOCK: i32 = 2;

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
}

/// Una aprobación concedida: el id y el hash del artefacto que vio el humano.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedArtifact {
    pub approval_id: String,
    pub artifact_hash: String,
}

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
                elapsed_us: 0,
            },
        }
    }
}

/// Decide sobre un evento `PreToolUse` (bytes crudos de stdin).
pub fn decide_hook(config: &PepConfig, event: &[u8]) -> HookResponse {
    let event: HookEvent = match serde_json::from_slice(event) {
        Ok(e) => e,
        Err(e) => return HookResponse::error("?", &format!("evento ilegible: {e}")),
    };
    let tool = crate::tools::canonical_tool(&event.tool_name);
    let mut response = evaluate(config, &tool, &event.tool_input);
    response.record.tool_use_id = event.tool_use_id;
    response
}

fn evaluate(config: &PepConfig, tool: &str, input: &serde_json::Value) -> HookResponse {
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
    let risk = format!("{:?}", class.class);
    let hash = artifact_hash(tool, input);
    // Una aprobación vale solo para el hash que vio el humano (invariante 6).
    let approved = (decision.decision == Verdict::ApprovalRequired)
        .then(|| config.approvals.iter().find(|a| a.artifact_hash == hash))
        .flatten();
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
    let logged_input = (decision.decision == Verdict::ApprovalRequired)
        .then(|| input.clone())
        .filter(|i| i.to_string().len() <= MAX_LOGGED_INPUT_BYTES);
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
        artifact_hash: (decision.decision == Verdict::ApprovalRequired || approved.is_some())
            .then(|| hash.clone()),
        tool_input: logged_input,
        approval_id: approved
            .filter(|_| decision.decision == Verdict::Allow)
            .map(|a| a.approval_id.clone()),
        elapsed_us: 0,
    };
    let what = format!("riesgo {risk} {}: {}", class.reason.as_str(), class.subject);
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
        let mut cfg = config(&policies());
        cfg.approvals = vec![ApprovedArtifact {
            approval_id: "0193a000-0000-7000-8000-000000000001".into(),
            artifact_hash: hash.clone(),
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
