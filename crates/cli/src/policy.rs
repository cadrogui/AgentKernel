//! `akctl policy check` (E6-S2, ADR-0038): el PEP del sandbox pregunta al PDP sin red. Lee
//! `policies/` del disco, clasifica la llamada con E6-S1 y decide con Cedar.
//!
//! Salida: 0 allow, 4 deny, 8 approval_required; una política inválida es error de
//! configuración (2), nunca allow.

use std::path::PathBuf;

use ak_policy::{PolicyEngine, PolicyRequest, Verdict};
use serde::Serialize;

use crate::{CliError, EXIT_FORBIDDEN, EXIT_OK};

pub const EXIT_APPROVAL_REQUIRED: u8 = 8;
pub const DEFAULT_POLICIES_DIR: &str = "policies";

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyCheck {
    pub tool: String,
    pub input: serde_json::Value,
    pub role: Option<String>,
    pub env: Option<String>,
    pub tenant: Option<String>,
    pub approval_id: Option<String>,
    pub policies: Option<PathBuf>,
    /// Directorio de trabajo del agente; por defecto, el del proceso.
    pub cwd: Option<String>,
}

pub(crate) fn parse(found: &[(&str, &str)]) -> Result<PolicyCheck, String> {
    let get = |name: &str| crate::one(found, name);
    let tool = get("--tool").ok_or("falta --tool")?;
    let input = get("--input").ok_or("falta --input")?;
    let input: serde_json::Value =
        serde_json::from_str(&input).map_err(|e| format!("--input no es JSON: {e}"))?;
    if !input.is_object() {
        return Err("--input debe ser un objeto JSON".to_owned());
    }
    Ok(PolicyCheck {
        tool,
        input,
        role: get("--role"),
        env: get("--env"),
        tenant: get("--tenant"),
        approval_id: get("--approval-id"),
        policies: get("--policies").map(PathBuf::from),
        cwd: get("--cwd"),
    })
}

pub const FLAGS: &[&str] = &[
    "--tool",
    "--input",
    "--role",
    "--env",
    "--tenant",
    "--approval-id",
    "--policies",
    "--cwd",
];

#[derive(Debug, Serialize)]
struct Output<'a> {
    decision: Verdict,
    reason: &'a str,
    risk: String,
    risk_reason: &'static str,
    unknown: bool,
    subject: &'a str,
    verifiers: &'a [String],
    policies: &'a [String],
    policy_digest: &'a str,
}

/// Decide y devuelve `(salida, código de salida)`. `var` resuelve lo que no vino por flag:
/// `AK_ROLE` (obligatorio), `AK_ENV` (`dev`), `AK_TENANT_ID` (`internal`) y `AK_POLICIES_DIR`.
pub fn run(
    check: &PolicyCheck,
    json: bool,
    var: impl Fn(&str) -> Option<String>,
) -> Result<(String, u8), CliError> {
    let pick = |flag: &Option<String>, name: &str| {
        flag.clone()
            .or_else(|| var(name).filter(|v| !v.trim().is_empty()))
    };
    let role = pick(&check.role, "AK_ROLE")
        .ok_or_else(|| CliError::Config("falta --role o AK_ROLE".to_owned()))?;
    let env = pick(&check.env, "AK_ENV").unwrap_or_else(|| "dev".to_owned());
    let tenant = pick(&check.tenant, "AK_TENANT_ID").unwrap_or_else(|| "internal".to_owned());
    let cwd = check.cwd.clone().or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|d| d.to_str().map(str::to_owned))
    });
    let dir = check
        .policies
        .clone()
        .or_else(|| {
            var("AK_POLICIES_DIR")
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICIES_DIR));
    let config = |e: ak_policy::PolicyError| CliError::Config(e.to_string());
    let engine = PolicyEngine::load_dir(&dir).map_err(config)?;
    let class = engine
        .classify_tool(&check.tool, &check.input, cwd.as_deref())
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let decision = engine.decide(&PolicyRequest {
        role: &role,
        env: &env,
        tenant: &tenant,
        tool: &check.tool,
        risk: class.class,
        reason: class.reason,
        approval_id: check.approval_id.as_deref(),
    });
    let risk = format!("{:?}", class.class);
    let text = if json {
        let out = Output {
            decision: decision.decision,
            reason: &decision.reason,
            risk,
            risk_reason: class.reason.as_str(),
            unknown: class.unknown,
            subject: &class.subject,
            verifiers: &decision.verifiers,
            policies: &decision.policies,
            policy_digest: engine.digest(),
        };
        format!("{}\n", serde_json::to_string(&out)?)
    } else {
        let mut line = format!(
            "{} ({}) · {risk} {} · {}",
            decision.decision,
            decision.reason,
            class.reason.as_str(),
            class.subject
        );
        if !decision.verifiers.is_empty() {
            line.push_str(&format!(" · verifiers={}", decision.verifiers.join(",")));
        }
        line.push('\n');
        line
    };
    let code = match decision.decision {
        Verdict::Allow => EXIT_OK,
        Verdict::Deny => EXIT_FORBIDDEN,
        Verdict::ApprovalRequired => EXIT_APPROVAL_REQUIRED,
    };
    Ok((text, code))
}
