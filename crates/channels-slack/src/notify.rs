//! Canal Slack del notificador común (`ak-notify`, ADR-0033 §2). El ruteo, el digest, las
//! plantillas y el saneado viven en `ak-notify`; acá queda lo propio de Slack:
//!
//! 1. Si el aviso se refiere a un issue (`payload.issue_id`) que ya tiene hilo, va a ese hilo
//!    en el momento, también lo de baja prioridad: un hilo no avisa al canal, así que no es
//!    ruido. Uno de tiempo real va con `reply_broadcast`, para que también se vea en el canal.
//! 2. Uno de tiempo real sin hilo va al canal, y si se refiere a un issue ese mensaje pasa a
//!    ser el hilo del issue.
//! 3. Lo de baja prioridad sin hilo no tiene lugar silencioso: va al digest.
//!
//! Los datos del evento van solo en un bloque `plain_text` (Slack no interpreta mrkdwn,
//! menciones ni enlaces ahí); el titular es texto nuestro, de una tabla fija.

use std::collections::HashMap;

use ak_notify::{Channel, Delivery, Message, Outgoing, Sent, Tone};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::api::{AkApi, ApiError};
use crate::web::{SlackError, SlackWeb};

pub use ak_notify::{Digest, Event, Route, ZWSP, render, route, sanitize};

const THREAD_CACHE: usize = 10_000;

fn emoji(tone: Tone) -> &'static str {
    match tone {
        Tone::Alarm => ":rotating_light:",
        Tone::Breaker => ":electric_plug:",
        Tone::Incident => ":fire:",
        Tone::Approval => ":raised_hand:",
        Tone::Blocked => ":no_entry:",
        Tone::Issue => ":memo:",
        Tone::Job => ":gear:",
        Tone::Queued => ":hourglass_flowing_sand:",
        Tone::Working => ":hammer_and_wrench:",
        Tone::Waiting => ":double_vertical_bar:",
        Tone::Done => ":white_check_mark:",
        Tone::Failed => ":x:",
        Tone::Stalled => ":zzz:",
        Tone::Worker => ":construction_worker:",
        Tone::Role => ":busts_in_silhouette:",
        Tone::Model => ":hourglass:",
        Tone::Digest => ":newspaper:",
        Tone::Info => ":information_source:",
    }
}

/// Titular en mrkdwn: solo texto de la tabla y contadores, nunca datos del evento. Es también el
/// texto de la notificación (push, vista previa).
pub fn headline(message: &Message) -> String {
    let mut out = format!("*{} {}*", emoji(message.tone), message.title);
    if !message.note.is_empty() {
        out.push_str(" · ");
        out.push_str(&message.note);
    }
    out
}

pub fn blocks(message: &Message) -> Value {
    let mut blocks = vec![json!({
        "type": "section",
        "text": { "type": "mrkdwn", "text": headline(message), "verbatim": true },
    })];
    if !message.body.is_empty() {
        blocks.push(json!({
            "type": "section",
            "text": { "type": "plain_text", "text": message.body, "emoji": false },
        }));
    }
    Value::Array(blocks)
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Slack(#[from] SlackError),
    #[error(transparent)]
    Api(#[from] ApiError),
}

impl NotifyError {
    /// Un error transitorio deja el evento sin procesar para reintentarlo en la próxima vuelta;
    /// uno permanente (p. ej. `channel_not_found`) se loguea y el evento se da por manejado.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Slack(e) => e.is_transient(),
            Self::Api(ApiError::Status { status, .. }) => *status >= 500 || *status == 429,
            Self::Api(_) => true,
        }
    }
}

pub struct SlackChannel {
    api: AkApi,
    web: SlackWeb,
    channel: String,
    /// Issue → hilo (`(canal, ts)`) o `None` si se sabe que no tiene. Un solo adaptador por
    /// tenant: los hilos los crea este proceso, así que el caché negativo es correcto.
    threads: HashMap<Uuid, Option<(String, String)>>,
}

impl SlackChannel {
    pub fn new(api: AkApi, web: SlackWeb, channel: String) -> Self {
        Self {
            api,
            web,
            channel,
            threads: HashMap::new(),
        }
    }

    async fn thread_for(&mut self, issue: Uuid) -> Result<Option<(String, String)>, ApiError> {
        if let Some(cached) = self.threads.get(&issue) {
            return Ok(cached.clone());
        }
        let found = self
            .api
            .thread(issue)
            .await?
            .map(|t| (t.conversation, t.thread));
        self.remember(issue, found.clone());
        Ok(found)
    }

    pub fn web(&self) -> &SlackWeb {
        &self.web
    }

    /// Publica una tarjeta (E7-S2) con la misma regla que un aviso en tiempo real: al hilo del
    /// issue (con `reply_broadcast`) si tiene, o al canal, y entonces pasa a ser el hilo.
    pub async fn post_card(
        &mut self,
        issue: Option<Uuid>,
        text: &str,
        blocks: &Value,
    ) -> Result<crate::web::Posted, NotifyError> {
        if let Some(issue) = issue
            && let Some((conversation, ts)) = self.thread_for(issue).await?
        {
            return Ok(self
                .web
                .post_blocks(&conversation, Some(&ts), text, blocks, true)
                .await?);
        }
        let posted = self
            .web
            .post_blocks(&self.channel, None, text, blocks, false)
            .await?;
        if let Some(issue) = issue {
            let thread = match self
                .api
                .bind_thread(issue, &posted.channel, &posted.ts)
                .await
            {
                Ok(thread) => (thread.conversation, thread.thread),
                Err(err) => {
                    tracing::error!(error = %err, %issue, "no se pudo guardar el hilo del issue");
                    (posted.channel.clone(), posted.ts.clone())
                }
            };
            self.remember(issue, Some(thread));
        }
        Ok(posted)
    }

    fn remember(&mut self, issue: Uuid, thread: Option<(String, String)>) {
        if self.threads.len() >= THREAD_CACHE {
            self.threads.clear();
        }
        self.threads.insert(issue, thread);
    }
}

impl Channel for SlackChannel {
    type Error = NotifyError;

    async fn send(&mut self, out: Outgoing<'_>) -> Result<Option<Sent>, NotifyError> {
        let realtime = out.delivery == Delivery::Realtime;
        if let Some(issue) = out.issue_id
            && let Some((conversation, ts)) = self.thread_for(issue).await?
        {
            let posted = self
                .web
                .post_message(&conversation, Some(&ts), out.message, realtime)
                .await?;
            return Ok(Some(Sent {
                conversation: posted.channel,
                id: posted.ts,
            }));
        }
        if !realtime {
            return Ok(None);
        }
        let posted = self
            .web
            .post_message(&self.channel, None, out.message, false)
            .await?;
        if let Some(issue) = out.issue_id {
            // El mensaje ya salió: si persistir el hilo falla, no se devuelve error (el
            // reintento lo publicaría dos veces); se usa el hilo en memoria y se avisa.
            let thread = match self
                .api
                .bind_thread(issue, &posted.channel, &posted.ts)
                .await
            {
                Ok(thread) => (thread.conversation, thread.thread),
                Err(err) => {
                    tracing::error!(error = %err, %issue, "no se pudo guardar el hilo del issue");
                    (posted.channel.clone(), posted.ts.clone())
                }
            };
            self.remember(issue, Some(thread));
        }
        Ok(Some(Sent {
            conversation: posted.channel,
            id: posted.ts,
        }))
    }

    async fn edit(&mut self, sent: &Sent, message: &Message) -> Result<(), NotifyError> {
        self.web
            .update_message(&sent.conversation, &sent.id, message)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn event(seq: i64, kind: &str, payload: Value) -> Event {
        Event {
            id: Uuid::nil(),
            seq,
            kind: kind.to_owned(),
            source: String::new(),
            payload,
        }
    }

    #[test]
    fn headline_is_ours_and_event_data_stays_in_plain_text() {
        let message = render(&event(
            7,
            "breaker.tripped",
            json!({ "scope": "<!channel> & <https://x|y>", "role": "dev" }),
        ));
        assert_eq!(
            headline(&message),
            "*:rotating_light: Breaker disparado* · #7"
        );
        let blocks = blocks(&message);
        assert_eq!(blocks[0]["text"]["type"], "mrkdwn");
        assert_eq!(blocks[1]["text"]["type"], "plain_text");
        assert_eq!(blocks[1]["text"]["text"], message.body.as_str());
        assert!(!headline(&message).contains("role"));

        let forged = render(&event(
            9,
            "incident.opened\n*falso*",
            json!({ "role": "dev\n*:white_check_mark: Aprobado por mikel*" }),
        ));
        let line = headline(&forged);
        assert!(
            !line.contains("falso") && !line.contains("Aprobado"),
            "{line}"
        );
    }
}
