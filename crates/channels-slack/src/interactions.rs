//! Interacciones que llegan por Socket Mode. Toda acción se autentica contra la identidad de
//! Slack (workspace + usuario) mapeada a un humano en `approvers.toml`; quien no está en la
//! lista recibe un efímero de no autorizado y nada cambia.
//!
//! Las decisiones R3 en sí (llamar a `POST /v1/approvals/{id}/approve|reject` con el hash del
//! artefacto y el humano) son de E7-S2 y E6-S3; el diseño está en ADR-0027. Hasta entonces un
//! aprobador autorizado recibe un efímero que lo dice y tampoco cambia nada.

use serde_json::Value;

use crate::approvers::Approvers;
use crate::socket::Envelope;
use crate::web::SlackWeb;

pub const ACTION_APPROVE: &str = "ak_approval_approve";
pub const ACTION_REJECT: &str = "ak_approval_reject";

pub const NOT_AUTHORIZED: &str =
    "No estás autorizado para decidir aprobaciones de AgentKernel. La aprobación no cambió.";
pub const NOT_YET: &str = "Las decisiones de aprobación desde Slack se habilitan con las tarjetas \
     R3 (E7-S2). No se registró ninguna decisión; usá la API o akctl.";

/// Qué hacer con un envelope, sin efectos (se prueba sin red).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Mandar un efímero a `user` en `channel`.
    Ephemeral {
        channel: String,
        user: String,
        text: &'static str,
    },
    Ignore(&'static str),
}

pub fn decide(envelope: &Envelope, approvers: &Approvers) -> Decision {
    if envelope.kind != "interactive" {
        // Comandos y texto libre: E7-S4.
        return Decision::Ignore("tipo de envelope sin manejo todavía (E7-S4)");
    }
    let p = &envelope.payload;
    if p["type"].as_str() != Some("block_actions") {
        return Decision::Ignore("interacción que no es block_actions");
    }
    let is_decision = p["actions"].as_array().is_some_and(|actions| {
        actions.iter().any(|a| {
            matches!(
                a["action_id"].as_str(),
                Some(ACTION_APPROVE | ACTION_REJECT)
            )
        })
    });
    if !is_decision {
        return Decision::Ignore("acción desconocida");
    }
    let user = p["user"]["id"].as_str();
    let team = p["user"]["team_id"]
        .as_str()
        .or_else(|| p["team"]["id"].as_str());
    let channel = p["channel"]["id"].as_str();
    let (Some(user), Some(channel)) = (user, channel) else {
        return Decision::Ignore("interacción sin usuario o canal");
    };
    let human = team.and_then(|team| approvers.human_for(team, user));
    let text = match human {
        Some(human) => {
            tracing::info!(
                slack_user = user,
                human,
                "aprobador autorizado; decisión pendiente de E7-S2"
            );
            NOT_YET
        }
        None => {
            tracing::warn!(slack_user = user, slack_team = ?team, "acción de aprobación de un usuario no autorizado");
            NOT_AUTHORIZED
        }
    };
    Decision::Ephemeral {
        channel: channel.to_owned(),
        user: user.to_owned(),
        text,
    }
}

pub async fn handle(envelope: &Envelope, approvers: &Approvers, web: &SlackWeb) {
    match decide(envelope, approvers) {
        Decision::Ephemeral {
            channel,
            user,
            text,
        } => {
            if let Err(err) = web.post_ephemeral(&channel, &user, text).await {
                tracing::warn!(error = %err, envelope_id = %envelope.envelope_id, "no se pudo mandar el efímero");
            }
        }
        Decision::Ignore(why) => {
            tracing::debug!(envelope_id = %envelope.envelope_id, kind = %envelope.kind, why, "envelope ignorado");
        }
    }
}

/// Para los tests: un `block_actions` de un botón de aprobación.
pub fn block_action(team: &str, user: &str, channel: &str, action_id: &str, value: &str) -> Value {
    serde_json::json!({
        "type": "block_actions",
        "team": { "id": team },
        "user": { "id": user, "team_id": team },
        "channel": { "id": channel },
        "actions": [{ "action_id": action_id, "value": value, "type": "button" }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approvers() -> Approvers {
        Approvers::parse(
            "[[approvers]]\nslack_team_id = \"T1\"\nslack_user_id = \"UOK\"\nhuman = \"mikel\"\n",
            "t",
        )
        .unwrap()
    }

    fn envelope(payload: Value) -> Envelope {
        Envelope {
            envelope_id: "e1".to_owned(),
            kind: "interactive".to_owned(),
            payload,
        }
    }

    #[test]
    fn outsider_gets_not_authorized() {
        let d = decide(
            &envelope(block_action("T1", "UBAD", "C1", ACTION_APPROVE, "x")),
            &approvers(),
        );
        assert_eq!(
            d,
            Decision::Ephemeral {
                channel: "C1".into(),
                user: "UBAD".into(),
                text: NOT_AUTHORIZED
            }
        );
        // Mismo user_id desde otro workspace: tampoco.
        let d = decide(
            &envelope(block_action("T2", "UOK", "C1", ACTION_REJECT, "x")),
            &approvers(),
        );
        assert!(matches!(d, Decision::Ephemeral { text, .. } if text == NOT_AUTHORIZED));
    }

    #[test]
    fn approver_gets_the_pending_notice_and_other_things_are_ignored() {
        let d = decide(
            &envelope(block_action("T1", "UOK", "C1", ACTION_APPROVE, "x")),
            &approvers(),
        );
        assert!(matches!(d, Decision::Ephemeral { text, .. } if text == NOT_YET));
        let d = decide(
            &envelope(block_action("T1", "UOK", "C1", "otra", "x")),
            &approvers(),
        );
        assert!(matches!(d, Decision::Ignore(_)));
        let mut slash = envelope(serde_json::json!({ "command": "/ak" }));
        slash.kind = "slash_commands".into();
        assert!(matches!(decide(&slash, &approvers()), Decision::Ignore(_)));
    }
}
