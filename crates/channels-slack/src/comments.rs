//! Texto libre en el hilo de un issue → comentario humano (`comment.human`, E7-S4, ADR-0060).
//!
//! El texto no se interpreta (invariante 1): se manda tal cual a la API, que lo deja como evento;
//! el router lo suma al issue y llega a L2 cercado como dato con procedencia humana. Sin mención
//! directa al bot respeta la ventana del rol; con mención, despierta como una mención humana.
//!
//! Solo cuenta un mensaje de una persona (sin `subtype` ni `bot_id`), de alguien con `comment` en
//! `approvers.toml` (se mira antes de llamar a la API), respuesta dentro de un hilo que la API
//! tiene asociado a un issue. Lo demás se ignora y se registra en el log. Las menciones llegan también como `app_mention`: ese evento se
//! ignora para no duplicar el `message`.

use std::collections::HashMap;

use serde_json::Value;
use uuid::Uuid;

use crate::api::{AkApi, Via};
use crate::approvers::{Approvers, Permission};
use crate::socket::Envelope;

/// Tope del texto que se manda (el de la API).
pub const MAX_TEXT_CHARS: usize = 4000;
/// Hilos conocidos que se recuerdan (los que no tienen issue se vuelven a preguntar).
const THREAD_CACHE: usize = 10_000;

/// Un mensaje en un hilo, ya filtrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadMessage {
    pub team: String,
    pub user: String,
    pub channel: String,
    pub thread: String,
    pub ts: String,
    pub text: String,
    pub mention: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Message(ThreadMessage),
    Ignore(&'static str),
}

/// Qué trae un envelope `events_api` (sin efectos; se prueba sin red).
pub fn parse(envelope: &Envelope) -> Parsed {
    let p = &envelope.payload;
    let e = &p["event"];
    if e["type"].as_str() != Some("message") {
        return Parsed::Ignore("evento que no es un mensaje");
    }
    if !e["subtype"].is_null() || !e["bot_id"].is_null() {
        return Parsed::Ignore("mensaje de un bot o editado/borrado");
    }
    let (Some(team), Some(user), Some(channel), Some(ts), Some(text)) = (
        p["team_id"].as_str().or_else(|| e["team"].as_str()),
        e["user"].as_str(),
        e["channel"].as_str(),
        e["ts"].as_str(),
        e["text"].as_str(),
    ) else {
        return Parsed::Ignore("mensaje sin workspace, usuario, canal, ts o texto");
    };
    let Some(thread) = e["thread_ts"].as_str().filter(|t| *t != ts) else {
        return Parsed::Ignore("mensaje fuera de un hilo");
    };
    let bot = p["authorizations"]
        .as_array()
        .and_then(|a| a.iter().find(|a| a["is_bot"] == true))
        .and_then(|a| a["user_id"].as_str());
    if bot == Some(user) {
        return Parsed::Ignore("mensaje del propio bot");
    }
    let text = text.trim();
    if text.is_empty() {
        return Parsed::Ignore("mensaje vacío");
    }
    let mention = bot.is_some_and(|bot| text.contains(&format!("<@{bot}>")));
    Parsed::Message(ThreadMessage {
        team: team.to_owned(),
        user: user.to_owned(),
        channel: channel.to_owned(),
        thread: thread.to_owned(),
        ts: ts.to_owned(),
        text: text.chars().take(MAX_TEXT_CHARS).collect(),
        mention,
    })
}

/// Hilo → issue, recordado entre mensajes (el mapeo es inmutable, ADR-0027).
#[derive(Debug, Default)]
pub struct Threads(HashMap<(String, String), Uuid>);

impl Threads {
    async fn issue(
        &mut self,
        api: &AkApi,
        channel: &str,
        thread: &str,
    ) -> Result<Option<Uuid>, crate::api::ApiError> {
        let key = (channel.to_owned(), thread.to_owned());
        if let Some(id) = self.0.get(&key) {
            return Ok(Some(*id));
        }
        let found = api.issue_for_thread(channel, thread).await?;
        if let Some(id) = found {
            if self.0.len() >= THREAD_CACHE {
                self.0.clear();
            }
            self.0.insert(key, id);
        }
        Ok(found)
    }
}

pub async fn handle(
    envelope: &Envelope,
    approvers: &Approvers,
    api: &AkApi,
    threads: &mut Threads,
) {
    let message = match parse(envelope) {
        Parsed::Message(message) => message,
        Parsed::Ignore(why) => {
            tracing::debug!(envelope_id = %envelope.envelope_id, why, "evento ignorado");
            return;
        }
    };
    // El permiso primero: el texto de quien no puede comentar no cuesta ni una llamada a la API.
    let allowed = approvers
        .approver_for(&message.team, &message.user)
        .is_some_and(|a| a.may(Permission::Comment));
    if !allowed {
        tracing::info!(
            channel = %message.channel,
            thread = %message.thread,
            slack_team = %message.team,
            slack_user = %message.user,
            "texto libre de alguien sin permiso de comentar: se ignora"
        );
        return;
    }
    let issue = match threads.issue(api, &message.channel, &message.thread).await {
        Ok(Some(issue)) => issue,
        Ok(None) => {
            tracing::info!(
                channel = %message.channel,
                thread = %message.thread,
                slack_user = %message.user,
                "texto libre fuera de los hilos asociados a un issue: se ignora"
            );
            return;
        }
        Err(err) => {
            tracing::warn!(error = %err, "no se pudo buscar el issue del hilo; el mensaje se pierde");
            return;
        }
    };
    let via = Via {
        team: &message.team,
        user: &message.user,
        conversation: Some(&message.channel),
        message: Some(&message.ts),
    };
    match api
        .comment(issue, &message.text, message.mention, &via)
        .await
    {
        Ok(created) => {
            tracing::info!(issue_id = %issue, mention = message.mention, created, slack_user = %message.user, "comentario humano desde slack");
        }
        Err(err) => {
            tracing::warn!(error = %err, issue_id = %issue, "no se pudo registrar el comentario");
        }
    }
}

/// Para los tests: el payload `events_api` de un mensaje en un hilo.
pub fn thread_message(
    team: &str,
    user: &str,
    channel: &str,
    thread: &str,
    ts: &str,
    text: &str,
    bot_user: &str,
) -> Value {
    serde_json::json!({
        "team_id": team,
        "event_id": format!("Ev{}", ts.replace('.', "")),
        "type": "event_callback",
        "authorizations": [{ "team_id": team, "user_id": bot_user, "is_bot": true }],
        "event": {
            "type": "message",
            "channel": channel,
            "user": user,
            "text": text,
            "ts": ts,
            "thread_ts": thread,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(payload: Value) -> Envelope {
        Envelope {
            envelope_id: "e1".into(),
            kind: "events_api".into(),
            payload,
        }
    }

    #[test]
    fn only_human_replies_in_a_thread_count_and_mentions_are_detected() {
        let msg = thread_message("T1", "U1", "C1", "1.0", "1.1", " ojo <@UBOT> ", "UBOT");
        let Parsed::Message(m) = parse(&envelope(msg)) else {
            panic!("se esperaba un mensaje");
        };
        assert!(m.mention);
        assert_eq!(m.text, "ojo <@UBOT>");
        assert_eq!((m.thread.as_str(), m.ts.as_str()), ("1.0", "1.1"));

        let plain = thread_message("T1", "U1", "C1", "1.0", "1.2", "sin mención", "UBOT");
        assert!(matches!(
            parse(&envelope(plain)),
            Parsed::Message(ThreadMessage { mention: false, .. })
        ));

        let root = thread_message("T1", "U1", "C1", "1.0", "1.0", "raíz", "UBOT");
        let own = thread_message("T1", "UBOT", "C1", "1.0", "1.3", "eco", "UBOT");
        let mut edited = thread_message("T1", "U1", "C1", "1.0", "1.4", "x", "UBOT");
        edited["event"]["subtype"] = "message_changed".into();
        let mut bot = thread_message("T1", "U1", "C1", "1.0", "1.5", "x", "UBOT");
        bot["event"]["bot_id"] = "B1".into();
        let mut mention_event = thread_message("T1", "U1", "C1", "1.0", "1.6", "x", "UBOT");
        mention_event["event"]["type"] = "app_mention".into();
        let mut outside = thread_message("T1", "U1", "C1", "1.0", "1.7", "x", "UBOT");
        outside["event"]["thread_ts"] = Value::Null;
        let blank = thread_message("T1", "U1", "C1", "1.0", "1.8", "   ", "UBOT");
        for ignored in [root, own, edited, bot, mention_event, outside, blank] {
            assert!(matches!(parse(&envelope(ignored)), Parsed::Ignore(_)));
        }
    }

    #[test]
    fn long_text_is_capped() {
        let long = "a".repeat(MAX_TEXT_CHARS + 10);
        let Parsed::Message(m) = parse(&envelope(thread_message(
            "T1", "U1", "C1", "1.0", "1.1", &long, "UBOT",
        ))) else {
            panic!("se esperaba un mensaje");
        };
        assert_eq!(m.text.chars().count(), MAX_TEXT_CHARS);
    }
}
