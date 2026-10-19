//! Interacciones que llegan por Socket Mode: los botones de la tarjeta de aprobación R3 y el modal
//! de confirmación tipeada (E7-S2, ADR-0047).
//!
//! La identidad de Slack (workspace + usuario) se mapea a un aprobador de `approvers.toml`, y la
//! decisión se manda a la API con la key `approve` PERSONAL de ese humano: la base prueba su
//! secreto y registra a su dueño (ADR-0024). La key del adaptador nunca aprueba. Quien no está
//! en la lista (o no tiene key delegada) recibe un efímero de no autorizado, y su intento se manda
//! con la key del adaptador para que la base lo rechace y lo deje en el log
//! (`approval.decision_denied`). El hash sale siempre de la API, nunca del botón.
//!
//! Las interacciones se procesan de a una (una sola tarea): dos clics no se cruzan, y la base
//! serializa además por aprobación (la segunda decisión es un 409).

use serde_json::Value;
use uuid::Uuid;

use crate::api::{AkApi, ApiError, ApprovalView, SlackDecision};
use crate::approvers::Approvers;
pub use crate::cards::{ACTION_APPROVE, ACTION_CHANGES, ACTION_REJECT};
use crate::cards::{
    CONFIRM_BLOCK, CONFIRM_CALLBACK, CONFIRM_INPUT, FinalState, confirm_modal, details_from_view,
    final_card,
};
use crate::socket::Envelope;
use crate::web::SlackWeb;

pub const NOT_AUTHORIZED: &str =
    "No estás autorizado para decidir aprobaciones de AgentKernel. La aprobación no cambió.";
pub const NO_KEY: &str = "Estás en la lista de aprobadores, pero el adaptador no tiene tu key \
     personal (key_env en approvers.toml). La aprobación no cambió: usá akctl.";
pub const GONE: &str = "Esa aprobación ya no está pendiente. No se registró nada.";
pub const MISSING: &str = "Esa aprobación no existe. No se registró nada.";
pub const BAD_CONFIRMATION: &str =
    "El nombre tipeado no coincide con el recurso. No se aprobó: volvé a pulsar Aprobar.";
pub const CHANGED: &str =
    "El artefacto cambió o la solicitud venció mientras decidías. No se registró nada.";
/// Hash del intento que solo se manda para auditar: nunca es el de un artefacto pedido.
const AUDIT_ONLY_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const FAILED: &str = "No se pudo registrar la decisión (error de AgentKernel). Reintentá.";

/// Qué pidió la interacción, sin efectos (se prueba sin red).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Un botón de la tarjeta.
    Decide {
        approval: Uuid,
        decision: SlackDecision,
        team: String,
        user: String,
        channel: String,
        message_ts: Option<String>,
        trigger_id: Option<String>,
    },
    /// El modal de confirmación tipeada.
    Confirm {
        approval: Uuid,
        typed: String,
        team: String,
        user: String,
        channel: String,
        message_ts: String,
    },
    Ignore(&'static str),
}

fn team_of(p: &Value) -> Option<&str> {
    p["user"]["team_id"]
        .as_str()
        .or_else(|| p["team"]["id"].as_str())
}

pub fn parse(envelope: &Envelope) -> Action {
    if envelope.kind != "interactive" {
        // Comandos y texto libre van por `commands` y `comments`.
        return Action::Ignore("envelope que no es una interacción");
    }
    let p = &envelope.payload;
    let (Some(user), Some(team)) = (p["user"]["id"].as_str(), team_of(p)) else {
        return Action::Ignore("interacción sin usuario o workspace");
    };
    match p["type"].as_str() {
        Some("block_actions") => {
            let Some(action) = p["actions"].as_array().and_then(|a| a.first()) else {
                return Action::Ignore("block_actions sin acciones");
            };
            let decision = match action["action_id"].as_str() {
                Some(ACTION_APPROVE) => SlackDecision::Approve,
                Some(ACTION_REJECT) => SlackDecision::Reject,
                Some(ACTION_CHANGES) => SlackDecision::ChangesRequested,
                _ => return Action::Ignore("acción desconocida"),
            };
            let Some(approval) = action["value"].as_str().and_then(|v| v.parse().ok()) else {
                return Action::Ignore("botón sin id de aprobación válido");
            };
            let Some(channel) = p["channel"]["id"]
                .as_str()
                .or_else(|| p["container"]["channel_id"].as_str())
            else {
                return Action::Ignore("interacción sin canal");
            };
            Action::Decide {
                approval,
                decision,
                team: team.to_owned(),
                user: user.to_owned(),
                channel: channel.to_owned(),
                message_ts: p["container"]["message_ts"]
                    .as_str()
                    .or_else(|| p["message"]["ts"].as_str())
                    .map(str::to_owned),
                trigger_id: p["trigger_id"].as_str().map(str::to_owned),
            }
        }
        Some("view_submission") if p["view"]["callback_id"] == CONFIRM_CALLBACK => {
            let meta: Value = p["view"]["private_metadata"]
                .as_str()
                .and_then(|m| serde_json::from_str(m).ok())
                .unwrap_or(Value::Null);
            let (Some(approval), Some(channel), Some(ts)) = (
                meta["approval_id"].as_str().and_then(|v| v.parse().ok()),
                meta["channel"].as_str(),
                meta["ts"].as_str(),
            ) else {
                return Action::Ignore("modal sin metadatos válidos");
            };
            let typed = p["view"]["state"]["values"][CONFIRM_BLOCK][CONFIRM_INPUT]["value"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            Action::Confirm {
                approval,
                typed,
                team: team.to_owned(),
                user: user.to_owned(),
                channel: channel.to_owned(),
                message_ts: ts.to_owned(),
            }
        }
        _ => Action::Ignore("interacción que no es de la tarjeta"),
    }
}

async fn ephemeral(web: &SlackWeb, channel: &str, user: &str, text: &str) {
    if let Err(err) = web.post_ephemeral(channel, user, text).await {
        tracing::warn!(error = %err, "no se pudo mandar el efímero");
    }
}

/// Lleva la tarjeta a su estado final con lo que dice la API.
async fn finalize(web: &SlackWeb, channel: &str, ts: Option<&str>, view: &ApprovalView) {
    let (Some(ts), Some(state)) = (ts, FinalState::of(&view.state, view.decision.as_deref()))
    else {
        return;
    };
    let (text, blocks) = final_card(state, &details_from_view(view), view.decided_by.as_deref());
    if let Err(err) = web.update_blocks(channel, ts, &text, &blocks).await {
        tracing::warn!(error = %err, approval_id = %view.id, "no se pudo actualizar la tarjeta");
    }
}

pub async fn handle(envelope: &Envelope, approvers: &Approvers, api: &AkApi, web: &SlackWeb) {
    match parse(envelope) {
        Action::Ignore(why) => {
            tracing::debug!(envelope_id = %envelope.envelope_id, kind = %envelope.kind, why, "envelope ignorado");
        }
        Action::Decide {
            approval,
            decision,
            team,
            user,
            channel,
            message_ts,
            trigger_id,
        } => {
            let ctx = Ctx {
                approvers,
                api,
                web,
                approval,
                team: &team,
                user: &user,
                channel: &channel,
                message_ts: message_ts.as_deref(),
            };
            ctx.decide(decision, None, trigger_id.as_deref()).await;
        }
        Action::Confirm {
            approval,
            typed,
            team,
            user,
            channel,
            message_ts,
        } => {
            let ctx = Ctx {
                approvers,
                api,
                web,
                approval,
                team: &team,
                user: &user,
                channel: &channel,
                message_ts: Some(&message_ts),
            };
            ctx.decide(SlackDecision::Approve, Some(&typed), None).await;
        }
    }
}

struct Ctx<'a> {
    approvers: &'a Approvers,
    api: &'a AkApi,
    web: &'a SlackWeb,
    approval: Uuid,
    team: &'a str,
    user: &'a str,
    channel: &'a str,
    message_ts: Option<&'a str>,
}

impl Ctx<'_> {
    async fn tell(&self, text: &str) {
        ephemeral(self.web, self.channel, self.user, text).await;
    }

    async fn decide(&self, decision: SlackDecision, typed: Option<&str>, trigger: Option<&str>) {
        let view = match self.api.approval(self.approval).await {
            Ok(Some(view)) => view,
            Ok(None) => return self.tell(MISSING).await,
            Err(err) => {
                tracing::warn!(error = %err, approval_id = %self.approval, "no se pudo leer la aprobación");
                return self.tell(FAILED).await;
            }
        };
        let approver = self.approvers.approver_for(self.team, self.user);
        let Some(key) = approver.and_then(|a| a.key.as_ref()) else {
            // Sin key delegada: el intento va con la key del adaptador (sin `approve`) para que
            // la base lo rechace y lo audite. Nada cambia. Con un hash que no es el del pedido
            // (QA de E6-S3): si la key del adaptador tuviera `approve` por error de
            // configuración, la base respondería 409 y tampoco aprobaría.
            tracing::warn!(slack_user = self.user, slack_team = self.team, approval_id = %self.approval, "decisión de aprobación sin autorización");
            let audited = self
                .api
                .decide(
                    self.api.own_key(),
                    self.approval,
                    decision,
                    AUDIT_ONLY_HASH,
                    None,
                    (self.team, self.user),
                )
                .await;
            if !matches!(audited, Err(ApiError::Status { status: 403, .. })) {
                tracing::error!(result = ?audited.map(|v| v.state), "la key del adaptador no debería poder decidir");
            }
            let text = if approver.is_some() {
                NO_KEY
            } else {
                NOT_AUTHORIZED
            };
            return self.tell(text).await;
        };
        if view.state != "requested" {
            finalize(self.web, self.channel, self.message_ts, &view).await;
            return self.tell(GONE).await;
        }
        if decision == SlackDecision::Approve && view.confirm_text.is_some() && typed.is_none() {
            let (Some(trigger), Some(ts)) = (trigger, self.message_ts) else {
                return self.tell(FAILED).await;
            };
            let modal = confirm_modal(self.approval, self.channel, ts);
            if let Err(err) = self.web.open_view(trigger, &modal).await {
                tracing::warn!(error = %err, "no se pudo abrir el modal de confirmación");
                self.tell(FAILED).await;
            }
            return;
        }
        let result = self
            .api
            .decide(
                key,
                self.approval,
                decision,
                &view.artifact_hash,
                typed,
                (self.team, self.user),
            )
            .await;
        match result {
            Ok(decided) => {
                tracing::info!(approval_id = %self.approval, state = %decided.state, slack_user = self.user, "decisión de aprobación registrada desde Slack");
                finalize(self.web, self.channel, self.message_ts, &decided).await;
            }
            Err(ApiError::Status { status: 422, .. }) => self.tell(BAD_CONFIRMATION).await,
            Err(ApiError::Status { status: 409, .. }) => {
                if let Ok(Some(now)) = self.api.approval(self.approval).await {
                    finalize(self.web, self.channel, self.message_ts, &now).await;
                }
                self.tell(CHANGED).await;
            }
            Err(ApiError::Status {
                status: 401 | 403, ..
            }) => self.tell(NOT_AUTHORIZED).await,
            Err(err) => {
                tracing::warn!(error = %err, approval_id = %self.approval, "no se pudo registrar la decisión");
                self.tell(FAILED).await;
            }
        }
    }
}

/// Para los tests: un `block_actions` de un botón de la tarjeta.
pub fn block_action(team: &str, user: &str, channel: &str, action_id: &str, value: &str) -> Value {
    serde_json::json!({
        "type": "block_actions",
        "team": { "id": team },
        "user": { "id": user, "team_id": team },
        "channel": { "id": channel },
        "container": { "type": "message", "channel_id": channel, "message_ts": "1700000000.000000" },
        "trigger_id": "trigger-1",
        "actions": [{ "action_id": action_id, "value": value, "type": "button" }],
    })
}

/// Para los tests: el envío del modal de confirmación.
pub fn view_submission(
    team: &str,
    user: &str,
    approval: Uuid,
    channel: &str,
    ts: &str,
    typed: &str,
) -> Value {
    serde_json::json!({
        "type": "view_submission",
        "team": { "id": team },
        "user": { "id": user, "team_id": team },
        "view": {
            "callback_id": CONFIRM_CALLBACK,
            "private_metadata": serde_json::json!({ "approval_id": approval, "channel": channel, "ts": ts }).to_string(),
            "state": { "values": { CONFIRM_BLOCK: { CONFIRM_INPUT: { "type": "plain_text_input", "value": typed } } } },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(payload: Value) -> Envelope {
        Envelope {
            envelope_id: "e1".to_owned(),
            kind: "interactive".to_owned(),
            payload,
        }
    }

    const ID: &str = "0193a000-0000-7000-8000-0000000000aa";

    #[test]
    fn buttons_and_the_modal_are_parsed_without_trusting_anything_else() {
        let a = parse(&envelope(block_action(
            "T1",
            "U1",
            "C1",
            ACTION_CHANGES,
            ID,
        )));
        assert!(matches!(
            a,
            Action::Decide { decision: SlackDecision::ChangesRequested, ref message_ts, ref trigger_id, .. }
                if message_ts.as_deref() == Some("1700000000.000000") && trigger_id.as_deref() == Some("trigger-1")
        ));
        let id: Uuid = ID.parse().unwrap();
        let c = parse(&envelope(view_submission(
            "T1", "U1", id, "C1", "1.2", "db",
        )));
        assert_eq!(
            c,
            Action::Confirm {
                approval: id,
                typed: "db".into(),
                team: "T1".into(),
                user: "U1".into(),
                channel: "C1".into(),
                message_ts: "1.2".into(),
            }
        );
        for bad in [
            block_action("T1", "U1", "C1", "otra", ID),
            block_action("T1", "U1", "C1", ACTION_APPROVE, "no-es-uuid"),
            serde_json::json!({ "type": "block_actions", "actions": [] }),
        ] {
            assert!(matches!(parse(&envelope(bad)), Action::Ignore(_)));
        }
        let mut slash = envelope(serde_json::json!({ "command": "/ak" }));
        slash.kind = "slash_commands".into();
        assert!(matches!(parse(&slash), Action::Ignore(_)));
    }
}
