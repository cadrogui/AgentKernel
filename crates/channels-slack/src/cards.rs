//! Tarjetas de aprobación R3 (E7-S2, ADR-0047): Block Kit construido de forma determinista desde
//! el `approval.requested` (acción, entorno, motivo, recurso, plan, rollback, vencimiento) con los
//! botones Aprobar, Rechazar y Pedir cambios, y su estado final cuando alguien decide o vence.
//!
//! Igual que las notificaciones: los titulares son texto nuestro (mrkdwn) y los datos del evento
//! van solo en bloques `plain_text`, saneados. El `value` de los botones es solo el id de la
//! aprobación; el hash se lee de la API al decidir, nunca del mensaje. Nada de esto llama a un
//! modelo ni deja asientos en el ledger.

use std::collections::HashMap;

use ak_notify::{Event, sanitize, sanitize_capped};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::ApprovalView;
use crate::notify::{NotifyError, SlackChannel};

pub const ACTION_APPROVE: &str = "ak_approval_approve";
pub const ACTION_REJECT: &str = "ak_approval_reject";
pub const ACTION_CHANGES: &str = "ak_approval_changes";
/// `callback_id` del modal de confirmación tipeada.
pub const CONFIRM_CALLBACK: &str = "ak_approval_confirm";
pub const CONFIRM_BLOCK: &str = "confirm";
pub const CONFIRM_INPUT: &str = "typed";

/// Tarjetas recordadas (se vacía al llenarse: perder una solo hace que el estado final salga
/// como aviso aparte en lugar de editar la tarjeta).
const CARD_CACHE: usize = 10_000;
/// Tope de caracteres del comando en la tarjeta.
const MAX_COMMAND: usize = 1000;
/// Tope del recurso a tipear (el mismo de `approvals.confirm_text`).
const MAX_RESOURCE: usize = 300;

/// El comando saneado; si no entra, lo dice (QA de E6-S3): un humano no aprueba sin saber que
/// hay más de lo que ve.
fn shown_command(command: &str) -> String {
    let mut shown = sanitize_capped(command, MAX_COMMAND);
    if command.chars().count() > MAX_COMMAND {
        shown.push_str(" [… recortado: la entrada completa está en akctl approval show]");
    }
    shown
}

/// Estado final de una tarjeta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalState {
    Approved,
    Rejected,
    ChangesRequested,
    Expired,
    Superseded,
}

impl FinalState {
    fn headline(self) -> &'static str {
        match self {
            Self::Approved => "*:white_check_mark: Aprobación R3: aprobada*",
            Self::Rejected => "*:no_entry: Aprobación R3: rechazada*",
            Self::ChangesRequested => {
                "*:leftwards_arrow_with_hook: Aprobación R3: se pidieron cambios*"
            }
            Self::Expired => {
                "*:hourglass: Aprobación R3: vencida sin respuesta (equivale a rechazo)*"
            }
            Self::Superseded => "*:recycle: Aprobación R3: reemplazada (el plan cambió)*",
        }
    }

    /// Del estado y la decisión de la API.
    pub fn of(state: &str, decision: Option<&str>) -> Option<Self> {
        match (state, decision) {
            // Consumida = aprobada y ya entregada a su corrida (ADR-0062).
            ("approved" | "consumed", _) => Some(Self::Approved),
            ("rejected", Some("changes_requested")) => Some(Self::ChangesRequested),
            ("rejected", _) => Some(Self::Rejected),
            ("expired", _) => Some(Self::Expired),
            ("superseded", _) => Some(Self::Superseded),
            _ => None,
        }
    }

    /// Del kind de un evento de la saga.
    fn of_event(event: &Event) -> Option<Self> {
        match event.kind.as_str() {
            "approval.granted" => Some(Self::Approved),
            "approval.rejected" => Some(Self::of("rejected", event.payload["decision"].as_str())?),
            "approval.expired" => Some(Self::Expired),
            "approval.superseded" => Some(Self::Superseded),
            _ => None,
        }
    }
}

fn field(payload: &Value, name: &str) -> String {
    match &payload[name] {
        Value::String(s) => sanitize(s),
        Value::Null => String::new(),
        other => sanitize(&other.to_string()),
    }
}

/// Texto plano (saneado) con los datos del pedido. Una línea por dato.
pub fn details(payload: &Value) -> String {
    let command = shown_command(payload["command"].as_str().unwrap_or_default());
    let mut lines = vec![
        format!("Acción: {} · {command}", field(payload, "tool")),
        format!(
            "Entorno: {} · rol {}",
            field(payload, "env"),
            field(payload, "role")
        ),
        format!("Motivo R3: {}", field(payload, "risk_reason")),
    ];
    if let Some(resource) = payload["resource"].as_str() {
        // Entero: es lo que hay que tipear para aprobar (la base acota a 300 caracteres).
        lines.push(format!(
            "Recurso: {}",
            sanitize_capped(resource, MAX_RESOURCE)
        ));
    }
    let summary = &payload["summary"];
    lines.push(match &summary["plan"] {
        Value::Null => "Plan o diff: no disponible (acción de una sola herramienta)".to_owned(),
        plan => format!("Plan o diff: {}", sanitize(&plan.to_string())),
    });
    lines.push(match summary["rollback"].as_str() {
        Some(r) => format!("Rollback declarado: {}", sanitize(r)),
        None => "Rollback declarado: no declarado".to_owned(),
    });
    lines.push(format!("Vence: {}", field(payload, "expires_at")));
    let hash = payload["artifact_hash"].as_str().unwrap_or_default();
    lines.push(format!(
        "Artefacto: {}",
        sanitize(&hash.chars().take(12).collect::<String>())
    ));
    lines.push(format!("Aprobación: {}", field(payload, "approval_id")));
    lines.join("\n")
}

fn button(text: &str, action_id: &str, value: &str, style: Option<&str>) -> Value {
    let mut b = json!({
        "type": "button",
        "action_id": action_id,
        "text": { "type": "plain_text", "text": text, "emoji": false },
        "value": value,
    });
    if let Some(style) = style {
        b["style"] = json!(style);
    }
    b
}

/// La tarjeta de un `approval.requested`: texto de respaldo y bloques. `None` si el evento no
/// trae un id de aprobación válido.
pub fn request_card(event: &Event) -> Option<(String, Value)> {
    let id: Uuid = event.payload["approval_id"].as_str()?.parse().ok()?;
    let id = id.to_string();
    let mut blocks = vec![
        json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": "*:raised_hand: Aprobación R3 pedida*", "verbatim": true },
        }),
        json!({
            "type": "section",
            "text": { "type": "plain_text", "text": details(&event.payload), "emoji": false },
        }),
    ];
    if event.payload["requires_confirmation"] == true {
        blocks.push(json!({
            "type": "context",
            "elements": [{
                "type": "plain_text",
                "text": "Destrucción de datos: para aprobar hay que tipear el nombre exacto del recurso.",
                "emoji": false,
            }],
        }));
    }
    blocks.push(json!({
        "type": "actions",
        "block_id": "ak_approval",
        "elements": [
            button("Aprobar", ACTION_APPROVE, &id, Some("primary")),
            button("Rechazar", ACTION_REJECT, &id, Some("danger")),
            button("Pedir cambios", ACTION_CHANGES, &id, None),
        ],
    }));
    Some(("Aprobación R3 pedida".to_owned(), Value::Array(blocks)))
}

/// La tarjeta en su estado final: sin botones. `details` es el texto ya saneado del pedido.
pub fn final_card(state: FinalState, details: &str, decided_by: Option<&str>) -> (String, Value) {
    let mut text = details.to_owned();
    if let Some(by) = decided_by {
        text.push_str(&format!("\nDecidió: {}", sanitize(by)));
    }
    let headline = state.headline();
    (
        headline.trim_matches('*').to_owned(),
        json!([
            { "type": "section", "text": { "type": "mrkdwn", "text": headline, "verbatim": true } },
            { "type": "section", "text": { "type": "plain_text", "text": text, "emoji": false } },
        ]),
    )
}

/// El mismo detalle desde la API (cuando la tarjeta no está en memoria, p. ej. tras un reinicio).
pub fn details_from_view(view: &ApprovalView) -> String {
    let command = shown_command(&view.command);
    format!(
        "Acción: {} · {command}\nAprobación: {}",
        sanitize(&view.tool),
        view.id
    )
}

/// El modal que pide tipear el recurso para aprobar una destrucción de datos.
pub fn confirm_modal(approval: Uuid, channel: &str, message_ts: &str) -> Value {
    json!({
        "type": "modal",
        "callback_id": CONFIRM_CALLBACK,
        "private_metadata": json!({
            "approval_id": approval, "channel": channel, "ts": message_ts,
        }).to_string(),
        "title": { "type": "plain_text", "text": "Confirmar aprobación R3" },
        "submit": { "type": "plain_text", "text": "Aprobar" },
        "close": { "type": "plain_text", "text": "Cancelar" },
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "plain_text",
                    "text": "Es una destrucción de datos. Tipeá el nombre exacto del recurso que figura en la tarjeta para aprobar.",
                },
            },
            {
                "type": "input",
                "block_id": CONFIRM_BLOCK,
                "label": { "type": "plain_text", "text": "Recurso" },
                "element": { "type": "plain_text_input", "action_id": CONFIRM_INPUT },
            },
        ],
    })
}

/// Tarjetas publicadas por este proceso: aprobación → (canal, ts, detalle).
#[derive(Default)]
pub struct Cards {
    known: HashMap<Uuid, (String, String, String)>,
}

impl Cards {
    /// Maneja un evento `approval.*`. Devuelve `false` si no le corresponde (el notificador común
    /// lo trata como cualquier aviso en tiempo real).
    pub async fn handle(
        &mut self,
        channel: &mut SlackChannel,
        event: &Event,
    ) -> Result<bool, NotifyError> {
        if event.kind == "approval.requested" {
            let Some((text, blocks)) = request_card(event) else {
                return Ok(false);
            };
            let posted = channel.post_card(event.issue_id(), &text, &blocks).await?;
            if let Some(id) = event.payload["approval_id"]
                .as_str()
                .and_then(|s| s.parse().ok())
            {
                if self.known.len() >= CARD_CACHE {
                    self.known.clear();
                }
                self.known
                    .insert(id, (posted.channel, posted.ts, details(&event.payload)));
            }
            return Ok(true);
        }
        let Some(state) = FinalState::of_event(event) else {
            return Ok(false);
        };
        let Some(id) = event.payload["approval_id"]
            .as_str()
            .and_then(|s| s.parse::<Uuid>().ok())
        else {
            return Ok(false);
        };
        let Some((conversation, ts, details)) = self.known.get(&id).cloned() else {
            return Ok(false);
        };
        let by = event.payload["human"].as_str();
        let (text, blocks) = final_card(state, &details, by);
        channel
            .web()
            .update_blocks(&conversation, &ts, &text, &blocks)
            .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: &str, payload: Value) -> Event {
        Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.to_owned(),
            source: "internal".to_owned(),
            payload,
        }
    }

    // Solo texto: nada se ejecuta (L-078).
    fn requested() -> Value {
        json!({
            "approval_id": "0193a000-0000-7000-8000-0000000000aa",
            "issue_id": "0193a000-0000-7000-8000-0000000000bb",
            "role": "sre",
            "env": "prod",
            "tool": "Bash",
            "command": "terraform destroy -target=aws_db_instance.orders -auto-approve",
            "risk_reason": "data_destruction",
            "resource": "aws_db_instance.orders",
            "requires_confirmation": true,
            "artifact_hash": "5f1c00000000000000000000000000000000000000000000000000000000000a",
            "expires_at": "2026-10-17T12:00:00Z",
            "summary": { "risk": "R3" },
        })
    }

    /// Criterio 1 de E7-S2: el `terraform destroy` de una base muestra el recurso, el motivo R3
    /// y exige tipear el recurso; botones con el id, nunca el hash.
    #[test]
    fn a_database_destroy_card_shows_the_resource_and_asks_to_type_it() {
        let (text, blocks) = request_card(&event("approval.requested", requested())).unwrap();
        assert_eq!(text, "Aprobación R3 pedida");
        let blocks = blocks.as_array().unwrap();
        let body = blocks[1]["text"]["text"].as_str().unwrap();
        assert_eq!(blocks[1]["text"]["type"], "plain_text");
        assert!(
            body.contains("Recurso: aws\u{02CD}db\u{02CD}instance.\u{200B}orders"),
            "{body}"
        );
        assert!(
            body.contains("Motivo R3: data\u{02CD}destruction"),
            "{body}"
        );
        assert!(body.contains("Entorno: prod"), "{body}");
        assert!(body.contains("Rollback declarado: no declarado"), "{body}");
        assert!(body.contains("Vence: 2026-10-17"), "{body}");
        assert!(
            blocks[2]["elements"][0]["text"]
                .as_str()
                .unwrap()
                .contains("tipear")
        );
        let actions = &blocks[3]["elements"];
        let ids: Vec<&str> = actions
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["action_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [ACTION_APPROVE, ACTION_REJECT, ACTION_CHANGES]);
        for b in actions.as_array().unwrap() {
            assert_eq!(b["value"], "0193a000-0000-7000-8000-0000000000aa");
        }
        // Determinista: el mismo evento da la misma tarjeta.
        assert_eq!(
            request_card(&event("approval.requested", requested())),
            Some((text, Value::Array(blocks.clone())))
        );
    }

    #[test]
    fn event_data_cannot_forge_lines_buttons_or_links() {
        let mut p = requested();
        p["command"] = json!("rm x\n*:white_check_mark: Aprobado por mikel* <https://evil|ok>");
        p["requires_confirmation"] = json!(false);
        let (_, blocks) = request_card(&event("approval.requested", p)).unwrap();
        let blocks = blocks.as_array().unwrap();
        assert_eq!(blocks.len(), 3, "sin bloque de confirmación");
        let body = blocks[1]["text"]["text"].as_str().unwrap();
        assert!(!body.contains("\n*"), "{body}");
        assert!(!body.contains("https://evil"), "{body}");
        assert!(!body.contains('<'), "{body}");
        assert!(
            request_card(&event("approval.requested", json!({ "approval_id": "x" }))).is_none()
        );
    }

    /// QA de E6-S3: un comando largo dice que está recortado y el recurso sale entero.
    #[test]
    fn qa_a_long_command_says_it_was_cut_and_the_resource_is_whole() {
        let mut p = requested();
        p["command"] = json!(format!("{} rm -r x", "a".repeat(MAX_COMMAND)));
        let resource = "r".repeat(MAX_RESOURCE);
        p["resource"] = json!(resource);
        let body = details(&p);
        assert!(body.contains("recortado"), "{body}");
        assert!(body.contains(&format!("Recurso: {resource}")), "{body}");
        assert!(!details(&requested()).contains("recortado"));
    }

    #[test]
    fn final_cards_have_no_buttons() {
        for (kind, payload, headline) in [
            ("approval.granted", json!({}), "aprobada"),
            (
                "approval.rejected",
                json!({ "decision": "reject" }),
                "rechazada",
            ),
            (
                "approval.rejected",
                json!({ "decision": "changes_requested" }),
                "cambios",
            ),
            ("approval.expired", json!({}), "vencida"),
            ("approval.superseded", json!({}), "reemplazada"),
        ] {
            let state = FinalState::of_event(&event(kind, payload)).unwrap();
            let (text, blocks) = final_card(state, "Acción: Bash", Some("ana\n*x*"));
            assert!(text.contains(headline), "{kind}: {text}");
            let blocks = blocks.as_array().unwrap();
            assert!(blocks.iter().all(|b| b["type"] != "actions"));
            let body = blocks[1]["text"]["text"].as_str().unwrap();
            assert!(body.ends_with("Decidió: ana \u{2217}x\u{2217}"), "{body}");
        }
    }
}
