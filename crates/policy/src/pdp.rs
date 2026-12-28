//! PDP con Cedar (E6-S2, ADR-0038): `policies/*.cedar` validadas en modo estricto contra
//! `policies/agentkernel.cedarschema`. Decide `allow`, `deny` o `approval_required` combinando la
//! clase de riesgo de E6-S1 con el rol, el entorno y el tenant.
//!
//! Cedar solo dice permit/forbid; las anotaciones dan el resto: `@reason` en un forbid es el
//! motivo (y `approval_required` lo convierte en pedido de aprobación), `@verifiers` en un permit
//! son las obligaciones del allow. Cedar ignora la política que falla al evaluarse, lo que en un
//! forbid sería abrir la puerta: cualquier error de evaluación es deny (`policy_error`).

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use ak_domain::RiskClass;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicyId,
    PolicySet, Request, Schema, ValidationMode, Validator,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Classification, Classifier, PolicyError, RiskConfig, RiskReason};

pub const SCHEMA_FILE: &str = "agentkernel.cedarschema";
pub const RISK_FILE: &str = "risk.toml";
const NAMESPACE: &str = "AgentKernel";

/// Archivos de entrada del PDP, leídos de un directorio. El orden es estable (por nombre) para
/// que el digest no dependa del sistema de archivos.
#[derive(Debug, Clone)]
pub struct PolicyFiles {
    pub schema: String,
    pub risk: String,
    /// `(nombre, texto)` de cada `*.cedar`.
    pub policies: Vec<(String, String)>,
}

impl PolicyFiles {
    /// Lee `agentkernel.cedarschema`, `risk.toml` y todos los `*.cedar` de `dir`.
    pub fn read_dir(dir: &Path) -> Result<Self, PolicyError> {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .map_err(|e| PolicyError::Io(format!("{}: {e}", dir.join(name).display())))
        };
        let mut policies = Vec::new();
        let entries = std::fs::read_dir(dir)
            .map_err(|e| PolicyError::Io(format!("{}: {e}", dir.display())))?;
        for entry in entries {
            let path = entry.map_err(|e| PolicyError::Io(e.to_string()))?.path();
            if path.extension().is_some_and(|ext| ext == "cedar") {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| PolicyError::Io(format!("nombre inválido: {}", path.display())))?
                    .to_owned();
                policies.push((name.clone(), read(&name)?));
            }
        }
        policies.sort();
        Ok(Self {
            schema: read(SCHEMA_FILE)?,
            risk: read(RISK_FILE)?,
            policies,
        })
    }

    /// SHA-256 en hex de todos los archivos (nombre y contenido): identifica lo cargado aunque
    /// el árbol tenga cambios sin commit.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        let mut feed = |name: &str, text: &str| {
            for part in [name.as_bytes(), &[0], text.as_bytes(), &[0]] {
                hasher.update(part);
            }
        };
        feed(SCHEMA_FILE, &self.schema);
        feed(RISK_FILE, &self.risk);
        for (name, text) in &self.policies {
            feed(name, text);
        }
        hex::encode(hasher.finalize())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    ApprovalRequired,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::ApprovalRequired => "approval_required",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lo que se evalúa: quién (rol), qué herramienta, dónde (entorno, tenant) y con qué riesgo.
#[derive(Debug, Clone)]
pub struct PolicyRequest<'a> {
    pub role: &'a str,
    pub env: &'a str,
    pub tenant: &'a str,
    pub tool: &'a str,
    pub risk: RiskClass,
    pub reason: RiskReason,
    pub approval_id: Option<&'a str>,
}

/// Un merge a decidir (E8-S5, ADR-0052). `human_review`: el PR toca rutas marcadas en
/// `policies/merge.toml` (o no se pudieron listar todas); `human_approved`: una persona que no es
/// la identidad del agente aprobó el PR en su commit cabeza. Lo calcula el worker con datos de
/// la forja, nunca del workspace.
#[derive(Debug, Clone)]
pub struct MergeRequest<'a> {
    pub role: &'a str,
    pub env: &'a str,
    pub tenant: &'a str,
    pub repo: &'a str,
    pub risk: RiskClass,
    pub human_review: bool,
    pub human_approved: bool,
}

/// Decisión del PDP; es el payload del evento `policy.decided`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyDecision {
    pub decision: Verdict,
    /// `allowed` en un allow; en un deny, el `@reason` del forbid, `no_permit` o `policy_error`.
    pub reason: String,
    /// Obligaciones del allow (`@verifiers`), p. ej. `canary`.
    pub verifiers: Vec<String>,
    /// Políticas que determinaron la decisión (`archivo/@id`).
    pub policies: Vec<String>,
}

/// Motor cargado: políticas validadas y clasificador de riesgo con su `risk.toml`.
#[derive(Debug)]
pub struct PolicyEngine {
    schema: Schema,
    set: PolicySet,
    classifier: Classifier,
    digest: String,
    authorizer: Authorizer,
}

impl PolicyEngine {
    pub fn load_dir(dir: &Path) -> Result<Self, PolicyError> {
        Self::from_files(&PolicyFiles::read_dir(dir)?)
    }

    /// Parsea y valida en modo estricto. Cualquier error (sintaxis, schema, `@id` faltante o
    /// repetido, templates, ningún `.cedar`) impide cargar: el binario no arranca.
    pub fn from_files(files: &PolicyFiles) -> Result<Self, PolicyError> {
        let invalid =
            |what: &str, e: &dyn fmt::Display| PolicyError::InvalidPolicy(format!("{what}: {e}"));
        let (schema, _warnings) =
            Schema::from_cedarschema_str(&files.schema).map_err(|e| invalid(SCHEMA_FILE, &e))?;
        if files.policies.is_empty() {
            return Err(PolicyError::InvalidPolicy(
                "no hay ningún *.cedar".to_owned(),
            ));
        }
        let mut set = PolicySet::new();
        for (name, text) in &files.policies {
            let parsed = PolicySet::from_str(text).map_err(|e| invalid(name, &e))?;
            if parsed.templates().next().is_some() {
                return Err(invalid(name, &"los templates no están permitidos"));
            }
            let stem = name.trim_end_matches(".cedar");
            for policy in parsed.policies() {
                let id = policy
                    .annotation("id")
                    .ok_or_else(|| invalid(name, &"toda política lleva @id(\"...\")"))?;
                let renamed = policy.new_id(PolicyId::new(format!("{stem}/{id}")));
                set.add(renamed).map_err(|e| invalid(name, &e))?;
            }
        }
        let result = Validator::new(schema.clone()).validate(&set, ValidationMode::Strict);
        if !result.validation_passed() {
            let errors: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
            return Err(PolicyError::InvalidPolicy(errors.join("; ")));
        }
        let risk = RiskConfig::parse(&files.risk).map_err(|e| {
            let detail = e.to_string().replace('\n', " ");
            PolicyError::InvalidPolicy(format!(
                "{RISK_FILE} no es válido ({detail}); el PDP no carga sin la configuración del clasificador"
            ))
        })?;
        let classifier = Classifier::new(risk);
        Ok(Self {
            schema,
            set,
            classifier,
            digest: files.digest(),
            authorizer: Authorizer::new(),
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn classifier(&self) -> &Classifier {
        &self.classifier
    }

    /// Clasifica el riesgo R3 a partir del contenido real del PR (archivos y diff de la forja;
    /// RH-17). Falla cerrado a R3 si no se pudo leer el diff completo o los archivos se truncaron.
    pub fn classify_pr_content(
        &self,
        files: Option<&[String]>,
        diff: Option<&str>,
    ) -> crate::PrContentRisk {
        self.classifier.classify_pr_content(files, diff)
    }

    /// Ids de las políticas cargadas, ordenados.
    pub fn policy_ids(&self) -> Vec<String> {
        let ids: BTreeSet<String> = self.set.policies().map(|p| p.id().to_string()).collect();
        ids.into_iter().collect()
    }

    pub fn decide(&self, req: &PolicyRequest<'_>) -> PolicyDecision {
        match self.evaluate(req) {
            Ok(decision) => decision,
            Err(err) => PolicyDecision {
                decision: Verdict::Deny,
                reason: "policy_error".to_owned(),
                verifiers: Vec::new(),
                policies: vec![err],
            },
        }
    }

    fn evaluate(&self, req: &PolicyRequest<'_>) -> Result<PolicyDecision, String> {
        let env = crate::tools::canonical_env(req.env);
        let tool = crate::tools::canonical_tool(req.tool);
        let req = &PolicyRequest {
            env,
            tool: &tool,
            ..req.clone()
        };
        let resource_id = format!("{}/{}", req.env, req.tool);
        let entities = serde_json::json!([
            {"uid": {"type": format!("{NAMESPACE}::Role"), "id": req.role}, "attrs": {}, "parents": []},
            {"uid": {"type": format!("{NAMESPACE}::Env"), "id": req.env}, "attrs": {}, "parents": []},
            {
                "uid": {"type": format!("{NAMESPACE}::Resource"), "id": resource_id},
                "attrs": {
                    "tool": req.tool,
                    "env": {"__entity": {"type": format!("{NAMESPACE}::Env"), "id": req.env}},
                },
                "parents": [],
            },
        ]);
        let mut context = serde_json::json!({
            "risk": risk_level(req.risk),
            "reason": req.reason.as_str(),
            "tenant": req.tenant,
        });
        if let Some(approval) = req.approval_id {
            context["approval_id"] = serde_json::Value::from(approval);
        }
        self.authorize(
            ("Role", req.role),
            "execute",
            ("Resource", &resource_id),
            entities,
            context,
        )
    }

    /// Decide un merge (E8-S5, ADR-0052): `action = merge`, `resource = Repo` con su nombre y el
    /// entorno de la plataforma. Las políticas de `execute` no aplican. Un error es deny.
    pub fn decide_merge(&self, req: &MergeRequest<'_>) -> PolicyDecision {
        let env = crate::tools::canonical_env(req.env);
        let entities = serde_json::json!([
            {"uid": {"type": format!("{NAMESPACE}::Role"), "id": req.role}, "attrs": {}, "parents": []},
            {"uid": {"type": format!("{NAMESPACE}::Env"), "id": env}, "attrs": {}, "parents": []},
            {
                "uid": {"type": format!("{NAMESPACE}::Repo"), "id": req.repo},
                "attrs": {
                    "name": req.repo,
                    "env": {"__entity": {"type": format!("{NAMESPACE}::Env"), "id": env}},
                },
                "parents": [],
            },
        ]);
        let context = serde_json::json!({
            "risk": risk_level(req.risk),
            "tenant": req.tenant,
            "human_review": req.human_review,
            "human_approved": req.human_approved,
        });
        match self.authorize(
            ("Role", req.role),
            "merge",
            ("Repo", req.repo),
            entities,
            context,
        ) {
            Ok(decision) => decision,
            Err(err) => PolicyDecision {
                decision: Verdict::Deny,
                reason: "policy_error".to_owned(),
                verifiers: Vec::new(),
                policies: vec![err],
            },
        }
    }

    fn authorize(
        &self,
        principal: (&str, &str),
        action: &str,
        resource: (&str, &str),
        entities: serde_json::Value,
        context: serde_json::Value,
    ) -> Result<PolicyDecision, String> {
        let uid = |kind: &str, id: &str| -> Result<EntityUid, String> {
            let name = EntityTypeName::from_str(&format!("{NAMESPACE}::{kind}"))
                .map_err(|e| e.to_string())?;
            Ok(EntityUid::from_type_name_and_id(name, EntityId::new(id)))
        };
        let principal = uid(principal.0, principal.1)?;
        let action = uid("Action", action)?;
        let resource = uid(resource.0, resource.1)?;
        let entities =
            Entities::from_json_value(entities, Some(&self.schema)).map_err(|e| e.to_string())?;
        let context = Context::from_json_value(context, Some((&self.schema, &action)))
            .map_err(|e| e.to_string())?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))
            .map_err(|e| e.to_string())?;
        let response = self
            .authorizer
            .is_authorized(&request, &self.set, &entities);
        let errors: Vec<String> = response
            .diagnostics()
            .errors()
            .map(|e| e.to_string())
            .collect();
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        let mut policies: Vec<String> = response
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        policies.sort();
        let annotation = |key: &str| -> BTreeSet<String> {
            response
                .diagnostics()
                .reason()
                .filter_map(|id| self.set.annotation(id, key))
                .flat_map(|v| v.split(',').map(|s| s.trim().to_owned()))
                .filter(|s| !s.is_empty())
                .collect()
        };
        Ok(match response.decision() {
            Decision::Allow => PolicyDecision {
                decision: Verdict::Allow,
                reason: "allowed".to_owned(),
                verifiers: annotation("verifiers").into_iter().collect(),
                policies,
            },
            Decision::Deny => {
                let reasons = annotation("reason");
                let (decision, reason) = if reasons.contains("approval_required") {
                    (Verdict::ApprovalRequired, "approval_required".to_owned())
                } else {
                    let reason = reasons
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| "no_permit".to_owned());
                    (Verdict::Deny, reason)
                };
                PolicyDecision {
                    decision,
                    reason,
                    verifiers: Vec::new(),
                    policies,
                }
            }
        })
    }

    /// Clasifica la llamada a una herramienta de Claude Code: `Bash` por su `command`; lectura y
    /// escritura de archivos por su ruta respecto de `cwd` (`tools`); el resto, R2 desconocido.
    pub fn classify_tool(
        &self,
        tool: &str,
        input: &serde_json::Value,
        cwd: Option<&str>,
    ) -> Result<Classification, PolicyError> {
        let tool = crate::tools::canonical_tool(tool);
        let field = |name: &str| input.get(name).and_then(serde_json::Value::as_str);
        Ok(match tool.as_str() {
            "Bash" => {
                let command = input
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        PolicyError::InvalidInput("Bash requiere {\"command\": \"...\"}".to_owned())
                    })?;
                self.classifier.classify_command_in(command, cwd)
            }
            "Read" | "Glob" | "Grep" | "LS" => {
                let targets: Vec<&str> = ["file_path", "path", "pattern", "glob"]
                    .iter()
                    .filter(|k| !(tool == "Grep" && **k == "pattern"))
                    .filter_map(|k| field(k))
                    .collect();
                let targets = if targets.is_empty() {
                    vec!["."]
                } else {
                    targets
                };
                let grep = if tool == "Grep" {
                    field("pattern")
                } else {
                    None
                };
                crate::tools::classify_read(&targets, grep, cwd)
            }
            "Edit" | "MultiEdit" | "Write" | "NotebookEdit" => crate::tools::classify_write(
                &tool,
                field("file_path").or_else(|| field("notebook_path")),
                cwd,
            ),
            _ => Classification::unknown(tool),
        })
    }

    /// Clasifica y decide una llamada a herramienta: lo que usan el PEP del sandbox y
    /// `akctl policy check`. Antes de Cedar van las denegaciones fijas de [`crate::guards`]
    /// (H15: `/proc/*/environ`; H17: CLI anidada), que ninguna política puede abrir.
    pub fn evaluate_tool(
        &self,
        tool: &str,
        input: &serde_json::Value,
        cwd: Option<&str>,
        who: ToolCaller<'_>,
    ) -> Result<(Classification, PolicyDecision), PolicyError> {
        if let Some(subject) = crate::guards::proc_environ(tool, input) {
            return Ok((
                Classification::new(RiskClass::R3, RiskReason::Secrets, subject),
                PolicyDecision {
                    decision: Verdict::Deny,
                    reason: crate::guards::PROC_ENVIRON.to_owned(),
                    verifiers: Vec::new(),
                    policies: vec![format!("builtin/{}", crate::guards::PROC_ENVIRON)],
                },
            ));
        }
        if let Some(subject) = crate::guards::nested_cli(tool, input, cwd) {
            return Ok((
                Classification::new(RiskClass::R3, RiskReason::Secrets, subject),
                PolicyDecision {
                    decision: Verdict::Deny,
                    reason: crate::guards::NESTED_CLI.to_owned(),
                    verifiers: Vec::new(),
                    policies: vec![format!("builtin/{}", crate::guards::NESTED_CLI)],
                },
            ));
        }
        let class = self.classify_tool(tool, input, cwd)?;
        let decision = self.decide(&PolicyRequest {
            role: who.role,
            env: who.env,
            tenant: who.tenant,
            tool,
            risk: class.class,
            reason: class.reason,
            approval_id: who.approval_id,
        });
        Ok((class, decision))
    }
}

/// Quién llama a la herramienta, para [`PolicyEngine::evaluate_tool`].
#[derive(Debug, Clone, Copy)]
pub struct ToolCaller<'a> {
    pub role: &'a str,
    pub env: &'a str,
    pub tenant: &'a str,
    pub approval_id: Option<&'a str>,
}

const fn risk_level(class: RiskClass) -> i64 {
    match class {
        RiskClass::R0 => 0,
        RiskClass::R1 => 1,
        RiskClass::R2 => 2,
        RiskClass::R3 => 3,
    }
}
