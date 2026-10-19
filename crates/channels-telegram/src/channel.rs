//! Canal Telegram del notificador común (`ak-notify`, ADR-0044 §7). El ruteo, la fatiga, el
//! digest, las plantillas y el saneado son los mismos que en Slack; acá queda lo propio:
//!
//! - Un aviso sale a TODOS los chats de la allowlist y a ningún otro. Telegram no tiene un lugar
//!   silencioso (no hay hilos por issue), así que `Delivery::Quiet` devuelve `None` y el aviso
//!   va al digest.
//! - El mensaje es texto plano: tono (emoji fijo), titular y nota (texto nuestro) y el cuerpo
//!   con los datos ya saneados por `ak-notify`.
//! - Si un chat falla de forma transitoria después de que otros ya recibieron el aviso, el canal
//!   recuerda a cuáles llegó: el reintento del mismo mensaje no los repite (ADR-0061 §3).
//! - El `Sent` de un aviso lleva todos sus `(chat, mensaje)` para que el checkpoint edite cada
//!   copia.

use ak_notify::{Channel, Delivery, Message, Outgoing, Sent, Tone};

use crate::bot::{Bot, MAX_TEXT, TelegramError};

/// `Sent::conversation` de este canal; los pares van en `Sent::id`.
pub const CONVERSATION: &str = "telegram";

fn emoji(tone: Tone) -> &'static str {
    match tone {
        Tone::Alarm => "\u{1F6A8}",
        Tone::Breaker => "\u{1F50C}",
        Tone::Incident => "\u{1F525}",
        Tone::Approval => "\u{270B}",
        Tone::Blocked => "\u{26D4}",
        Tone::Issue => "\u{1F4DD}",
        Tone::Job => "\u{2699}\u{FE0F}",
        Tone::Queued => "\u{23F3}",
        Tone::Working => "\u{1F6E0}\u{FE0F}",
        Tone::Waiting => "\u{23F8}\u{FE0F}",
        Tone::Done => "\u{2705}",
        Tone::Failed => "\u{274C}",
        Tone::Stalled => "\u{1F4A4}",
        Tone::Worker => "\u{1F477}",
        Tone::Role => "\u{1F465}",
        Tone::Model => "\u{231B}",
        Tone::Digest => "\u{1F4F0}",
        Tone::Info => "\u{2139}\u{FE0F}",
    }
}

/// Texto plano del mensaje, acotado al tope de la Bot API (unidades UTF-16).
pub fn text(message: &Message) -> String {
    let mut out = format!("{} {}", emoji(message.tone), message.title);
    if !message.note.is_empty() {
        out.push_str(" · ");
        out.push_str(&message.note);
    }
    if !message.body.is_empty() {
        out.push('\n');
        out.push_str(&message.body);
    }
    let mut units = 0;
    let mut cut = String::with_capacity(out.len());
    for c in out.chars() {
        units += c.len_utf16();
        if units > MAX_TEXT {
            break;
        }
        cut.push(c);
    }
    cut
}

fn encode(delivered: &[(i64, i64)]) -> String {
    delivered
        .iter()
        .map(|(chat, message)| format!("{chat}:{message}"))
        .collect::<Vec<_>>()
        .join(";")
}

fn decode(id: &str) -> Vec<(i64, i64)> {
    id.split(';')
        .filter_map(|pair| {
            let (chat, message) = pair.split_once(':')?;
            Some((chat.parse().ok()?, message.parse().ok()?))
        })
        .collect()
}

pub struct TelegramChannel {
    bot: Bot,
    chats: Vec<i64>,
    /// Texto del aviso que quedó a medias y los chats que ya lo recibieron.
    pending: Option<(String, Vec<(i64, i64)>)>,
}

impl TelegramChannel {
    pub fn new(bot: Bot, chats: Vec<i64>) -> Self {
        Self {
            bot,
            chats,
            pending: None,
        }
    }
}

impl Channel for TelegramChannel {
    type Error = TelegramError;

    async fn send(&mut self, out: Outgoing<'_>) -> Result<Option<Sent>, TelegramError> {
        if out.delivery == Delivery::Quiet {
            return Ok(None);
        }
        let text = text(out.message);
        // El digest sale por otro camino (el tick de la ventana) y no se reintenta: no puede
        // tocar lo pendiente de un aviso, o el reintento de ese aviso repetiría los chats que
        // ya lo recibieron.
        let digest = out.message.tone == Tone::Digest;
        let mut delivered = match self.pending.take() {
            Some((pending, delivered)) if pending == text => delivered,
            Some(other) if digest => {
                self.pending = Some(other);
                Vec::new()
            }
            _ => Vec::new(),
        };
        let mut permanent = None;
        for &chat in &self.chats {
            if delivered.iter().any(|(c, _)| *c == chat) {
                continue;
            }
            match self.bot.send_message(chat, &text).await {
                Ok(message) => delivered.push((chat, message)),
                Err(err) if err.is_transient() => {
                    if !digest {
                        self.pending = Some((text, delivered));
                    }
                    return Err(err);
                }
                Err(err) => {
                    tracing::error!(error = %err, chat, "aviso no entregado a un chat de telegram");
                    permanent = Some(err);
                }
            }
        }
        if delivered.is_empty()
            && let Some(err) = permanent
        {
            return Err(err);
        }
        Ok(Some(Sent {
            conversation: CONVERSATION.to_owned(),
            id: encode(&delivered),
        }))
    }

    async fn edit(&mut self, sent: &Sent, message: &Message) -> Result<(), TelegramError> {
        if sent.conversation != CONVERSATION {
            return Ok(());
        }
        let text = text(message);
        for (chat, id) in decode(&sent.id) {
            // Solo chats de la allowlist, aunque el `Sent` venga de este mismo canal.
            if !self.chats.contains(&chat) {
                continue;
            }
            match self.bot.edit_message(chat, id, &text).await {
                Ok(()) => {}
                Err(err) if err.is_transient() => return Err(err),
                Err(err) => {
                    tracing::error!(error = %err, chat, "checkpoint no editado en un chat de telegram");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ak_notify::{Event, render};
    use serde_json::json;

    use super::*;

    #[test]
    fn text_is_ours_plus_the_sanitized_body_and_fits_the_api_limit() {
        let event = Event {
            id: Default::default(),
            seq: 7,
            kind: "breaker.tripped".to_owned(),
            source: String::new(),
            payload: json!({ "scope": "*negrita* <a href=\"https://x.io\">y</a>", "role": "dev" }),
        };
        let out = text(&render(&event));
        assert!(
            out.starts_with("\u{1F6A8} Breaker disparado · #7\n"),
            "{out}"
        );
        assert!(
            !out.contains('*') && !out.contains('<') && !out.contains("://"),
            "{out}"
        );

        let long = Message {
            tone: Tone::Info,
            title: "t".to_owned(),
            note: String::new(),
            body: "\u{1F600}".repeat(3000),
        };
        let cut = text(&long);
        assert!(cut.encode_utf16().count() <= MAX_TEXT);
        assert!(cut.chars().all(|c| c != '\u{FFFD}'));
    }

    #[test]
    fn sent_ids_round_trip_and_junk_is_ignored() {
        let pairs = vec![(111, 5), (-1002222, 9)];
        assert_eq!(decode(&encode(&pairs)), pairs);
        assert_eq!(decode("x:1;2:y;;3:4"), vec![(3, 4)]);
    }
}
