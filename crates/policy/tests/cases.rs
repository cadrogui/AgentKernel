#![forbid(unsafe_code)]
//! E6-S1: casos table-driven de `policies/risk_cases.toml` y aserciones sobre planes de
//! Terraform, con la configuración real de `policies/risk.toml`.

use ak_domain::RiskClass;
use ak_policy::{Classifier, RiskConfig, RiskReason};
use serde::Deserialize;
use serde_json::json;

const RISK_TOML: &str = include_str!("../../../policies/risk.toml");
const CASES_TOML: &str = include_str!("../../../policies/risk_cases.toml");

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    command: String,
    class: RiskClass,
    reason: String,
    #[serde(default)]
    unknown: bool,
}

fn classifier() -> Classifier {
    Classifier::new(RiskConfig::parse(RISK_TOML).unwrap())
}

#[test]
fn every_case_in_risk_cases_toml_classifies_as_expected() {
    let cases: Cases = toml::from_str(CASES_TOML).unwrap();
    assert!(cases.case.len() >= 50, "{} casos", cases.case.len());
    let classifier = classifier();
    let mut failures = Vec::new();
    for case in &cases.case {
        let reason = RiskReason::parse(&case.reason)
            .unwrap_or_else(|| panic!("motivo desconocido {:?}", case.reason));
        let got = classifier.classify_command(&case.command);
        if (got.class, got.reason, got.unknown) != (case.class, reason, case.unknown) {
            failures.push(format!(
                "{:?}: esperado {:?}/{}/{} y salió {:?}/{}/{} ({})",
                case.command,
                case.class,
                case.reason,
                case.unknown,
                got.class,
                got.reason.as_str(),
                got.unknown,
                got.subject
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn plan(changes: &[(&str, &[&str])]) -> serde_json::Value {
    json!({
        "format_version": "1.2",
        "resource_changes": changes.iter().map(|(kind, actions)| json!({
            "address": format!("{kind}.this"),
            "type": kind,
            "change": { "actions": actions },
        })).collect::<Vec<_>>(),
    })
}

#[test]
fn terraform_plan_replacing_a_stateless_instance_is_r2() {
    let got =
        classifier().classify_terraform_plan(&plan(&[("aws_instance", &["delete", "create"])]));
    assert_eq!(
        (got.class, got.reason),
        (RiskClass::R2, RiskReason::ProdChange)
    );
}

#[test]
fn terraform_plan_destroying_stateful_resources_is_r3() {
    for kind in ["aws_db_instance", "aws_s3_bucket"] {
        for actions in [
            &["delete"][..],
            &["delete", "create"],
            &["create", "delete"],
        ] {
            let got = classifier()
                .classify_terraform_plan(&plan(&[("aws_instance", &["create"]), (kind, actions)]));
            assert_eq!(
                (got.class, got.reason),
                (RiskClass::R3, RiskReason::DataDestruction),
                "{kind} {actions:?}"
            );
            assert_eq!(got.subject, format!("{kind}.this"));
        }
    }
    // Crear o cambiar un recurso con estado no destruye nada.
    let got = classifier().classify_terraform_plan(&plan(&[("aws_s3_bucket", &["update"])]));
    assert_eq!(got.class, RiskClass::R2);
}

#[test]
fn terraform_plan_touching_iam_or_secrets_is_r3_and_noop_is_r0() {
    let c = classifier();
    let iam = c.classify_terraform_plan(&plan(&[("aws_iam_role_policy", &["update"])]));
    assert_eq!((iam.class, iam.reason), (RiskClass::R3, RiskReason::Iam));
    let secret = c.classify_terraform_plan(&plan(&[("aws_secretsmanager_secret", &["create"])]));
    assert_eq!(
        (secret.class, secret.reason),
        (RiskClass::R3, RiskReason::Secrets)
    );
    let noop = c.classify_terraform_plan(&plan(&[
        ("aws_instance", &["no-op"]),
        ("aws_db_instance", &["read"]),
    ]));
    assert_eq!(
        (noop.class, noop.reason),
        (RiskClass::R0, RiskReason::ReadOnly)
    );
    let weird = c.classify_terraform_plan(&json!({ "planned_values": {} }));
    assert_eq!((weird.class, weird.unknown), (RiskClass::R2, true));
}

#[test]
fn unknown_is_never_below_r2_and_is_flagged_for_review() {
    let c = classifier();
    for cmd in [
        "",
        "   ",
        "frobnicate",
        "./script.sh",
        "python3 -c 'x' && zz",
    ] {
        let got = c.classify_command(cmd);
        assert!(got.class >= RiskClass::R1, "{cmd:?} → {got:?}");
    }
    let got = c.classify_command("frobnicate");
    assert_eq!((got.class, got.unknown), (RiskClass::R2, true));
    // Una parte desconocida se marca aunque otra parte dé una clase mayor.
    let got = c.classify_command("frobnicate; aws iam delete-role --role-name r");
    assert_eq!(
        (got.class, got.reason, got.unknown),
        (RiskClass::R3, RiskReason::Iam, true)
    );
}

#[test]
fn risk_toml_requires_stateful_resources() {
    assert!(
        RiskConfig::parse(
            "[terraform]\nstateful_resources = []\niam_prefixes = []\nsecret_prefixes = []\n"
        )
        .is_err()
    );
    assert!(RiskConfig::parse("[terraform]\nstateful = [\"x\"]\n").is_err());
}
