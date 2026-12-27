#![forbid(unsafe_code)]
//! E6-S3 (ADR-0047): el log del PEP lo escribe el agente, así que el worker revalida en el host
//! cada `approval_required` antes de pedir la aprobación. Sin red ni base. Los comandos son solo
//! texto que se clasifica (L-078).

use std::path::Path;
use std::time::Duration;

use ak_policy::PolicyEngine;
use ak_policy::pep::{PepConfig, PepRecord, decide_hook};
use ak_worker::approval_request_from;

fn engine() -> PolicyEngine {
    PolicyEngine::load_dir(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policies")).unwrap()
}

/// El registro tal como lo deja `ak-pep` para esa llamada.
fn record(command: &str) -> PepRecord {
    let config = PepConfig {
        role: "dev".into(),
        env: "prod".into(),
        tenant: "internal".into(),
        policies_dir: format!("{}/../../policies", env!("CARGO_MANIFEST_DIR")),
        cwd: "/workspace".into(),
        log_file: "/dev/null".into(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    };
    let event = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "toolu_1",
    });
    decide_hook(&config, event.to_string().as_bytes()).record
}

fn request(record: &PepRecord) -> Result<ak_scheduler::ApprovalRequest, &'static str> {
    approval_request_from(
        &engine(),
        record,
        "dev",
        "prod",
        "internal",
        Duration::from_secs(900),
    )
}

#[test]
fn a_genuine_request_is_rebuilt_from_the_host_evaluation() {
    let r = record("aws iam create-policy --policy-name ak --policy-document file://p.json");
    assert_eq!(r.decision, "approval_required");
    let req = request(&r).unwrap();
    assert_eq!(req.tool, "Bash");
    assert_eq!(req.risk_reason, "iam");
    assert_eq!(Some(req.artifact_hash.as_str()), r.artifact_hash.as_deref());
    assert!(req.subject.starts_with("aws iam create-policy"));
    assert_eq!(req.confirm_text, None);
    assert_eq!(req.env, "prod");
    assert_eq!(req.timeout, Duration::from_secs(900));
    assert_eq!(req.summary["tool_use_id"], "toolu_1");
}

/// E7-S2: la destrucción de un recurso con estado pide tipear el recurso.
#[test]
fn data_destruction_carries_the_resource_to_type() {
    let r = record("terraform destroy -target=aws_db_instance.orders -auto-approve");
    let req = request(&r).unwrap();
    assert_eq!(req.risk_reason, "data_destruction");
    assert_eq!(req.confirm_text.as_deref(), Some("aws_db_instance.orders"));
}

/// QA de E6-S3: un comando compuesto con dos acciones R3. Lo que ve el humano (`subject`, que la
/// tarjeta muestra como "Acción") tiene que ser el comando entero que el hash ata, y si alguna
/// parte destruye datos, aprobar exige tipear el recurso aunque la primera parte sea de IAM.
#[test]
fn qa_a_compound_command_shows_everything_it_approves() {
    let iam = "aws iam create-policy --policy-name ak";
    let destroy = "kubectl delete namespace prod";
    for command in [format!("{iam} && {destroy}"), format!("{destroy} && {iam}")] {
        let r = record(&command);
        assert_eq!(r.decision, "approval_required", "{command}");
        let req = request(&r).unwrap();
        assert!(
            req.subject.contains("kubectl delete namespace prod")
                && req.subject.contains("aws iam create-policy"),
            "{command}: el humano solo ve {:?}",
            req.subject
        );
        assert!(
            req.confirm_text.is_some(),
            "{command}: destrucción sin confirmación tipeada"
        );
    }
}

/// Una línea forjada o recortada no se convierte en pedido: sin entrada, con un hash que no es
/// el de la entrada, o con una entrada que el PDP no considera R3.
#[test]
fn forged_or_incomplete_lines_are_discarded() {
    let genuine = record("aws iam create-policy --policy-name ak");

    let mut no_input = genuine.clone();
    no_input.tool_input = None;
    assert_eq!(request(&no_input).unwrap_err(), "sin_entrada");

    // El agente reescribe la entrada para mostrar algo inocente con el hash de lo peligroso.
    let mut swapped = genuine.clone();
    swapped.tool_input = Some(serde_json::json!({ "command": "ls" }));
    assert_eq!(request(&swapped).unwrap_err(), "hash_distinto");

    // Una línea inventada para una acción que no pide aprobación, con su hash correcto.
    let mut harmless = genuine.clone();
    let input = serde_json::json!({ "command": "git status" });
    harmless.artifact_hash = Some(ak_policy::pep::artifact_hash("Bash", &input));
    harmless.tool_input = Some(input);
    assert_eq!(request(&harmless).unwrap_err(), "no_requiere_aprobacion");

    let mut not_object = genuine;
    not_object.tool_input = Some(serde_json::json!("aws iam create-policy"));
    assert_eq!(request(&not_object).unwrap_err(), "entrada_invalida");
}
