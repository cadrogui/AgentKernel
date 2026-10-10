//! Aserciones sobre un `terraform plan` en JSON (`terraform show -json <plan>`): mira
//! `resource_changes[].change.actions` y el tipo de cada recurso.

use ak_domain::RiskClass::{R0, R2, R3};

use crate::RiskReason::{DataDestruction, Iam, ProdChange, ReadOnly, Secrets};
use crate::{Classification, TerraformConfig};

pub(crate) fn classify_plan(config: &TerraformConfig, plan: &serde_json::Value) -> Classification {
    let Some(changes) = plan.get("resource_changes").and_then(|v| v.as_array()) else {
        // Sin `resource_changes` no es un plan que entendamos.
        return Classification::unknown("terraform plan sin resource_changes");
    };
    let mut worst = Classification::new(R0, ReadOnly, "terraform plan sin cambios");
    for change in changes {
        let kind = change.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let address = change
            .get("address")
            .and_then(|v| v.as_str())
            .unwrap_or(kind);
        let Some(actions) = change
            .get("change")
            .and_then(|c| c.get("actions"))
            .and_then(|a| a.as_array())
        else {
            worst = worst.max(Classification::unknown(address));
            continue;
        };
        let actions: Vec<&str> = actions.iter().filter_map(|a| a.as_str()).collect();
        let deletes = actions.contains(&"delete");
        let changes_something = actions
            .iter()
            .any(|a| matches!(*a, "create" | "update" | "delete"));
        if !changes_something {
            if actions.iter().any(|a| !matches!(*a, "no-op" | "read")) {
                worst = worst.max(Classification::unknown(address));
            }
            continue;
        }
        let prefixed = |prefixes: &[String]| prefixes.iter().any(|p| kind.starts_with(p.as_str()));
        let this = if deletes && config.stateful_resources.iter().any(|r| r == kind) {
            Classification::new(R3, DataDestruction, address)
        } else if prefixed(&config.iam_prefixes) {
            Classification::new(R3, Iam, address)
        } else if prefixed(&config.secret_prefixes) {
            Classification::new(R3, Secrets, address)
        } else {
            Classification::new(R2, ProdChange, address)
        };
        worst = worst.max(this);
    }
    worst
}
