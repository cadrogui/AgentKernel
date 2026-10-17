//! Observer de eventos: rutea, arma el mensaje con la plantilla y lo entrega por el canal.
//! Un mensaje por cambio de estado; los checkpoints editan el último mensaje de estado de su
//! corrida en lugar de mandar uno nuevo.

use std::collections::HashMap;

use uuid::Uuid;

use crate::channel::{Channel, Delivery, Outgoing, Sent};
use crate::digest::Digest;
use crate::route::{Route, route};
use crate::template::{Message, render};
use crate::{Event, Tone};

/// Corridas con mensaje de estado recordado (se vacía al llenarse: perder uno solo hace que el
/// próximo checkpoint vaya al digest).
const STATUS_CACHE: usize = 10_000;

pub struct Notifier<C: Channel> {
    channel: C,
    realtime: Vec<String>,
    digest: Digest,
    status: HashMap<Uuid, (Sent, Message)>,
}

impl<C: Channel> Notifier<C> {
    pub fn new(channel: C, realtime: Vec<String>) -> Self {
        Self {
            channel,
            realtime,
            digest: Digest::default(),
            status: HashMap::new(),
        }
    }

    pub fn channel(&self) -> &C {
        &self.channel
    }

    /// El canal, para lo que no es una notificación (p. ej. la tarjeta de aprobación de Slack).
    pub fn channel_mut(&mut self) -> &mut C {
        &mut self.channel
    }

    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    pub async fn handle(&mut self, event: &Event) -> Result<(), C::Error> {
        match route(event, &self.realtime) {
            Route::Skip => Ok(()),
            Route::Fatigued => {
                self.digest.push_fatigued(event);
                Ok(())
            }
            Route::Edit => self.edit_status(event).await,
            Route::Realtime => self.deliver(event, Delivery::Realtime).await,
            Route::Digest => self.deliver(event, Delivery::Quiet).await,
        }
    }

    async fn deliver(&mut self, event: &Event, delivery: Delivery) -> Result<(), C::Error> {
        let message = render(event);
        let sent = self
            .channel
            .send(Outgoing {
                message: &message,
                issue_id: event.issue_id(),
                delivery,
            })
            .await?;
        match sent {
            Some(sent) => {
                if event.kind == "agent.state_changed"
                    && let Some(run) = event.run_id()
                {
                    if self.status.len() >= STATUS_CACHE {
                        self.status.clear();
                    }
                    self.status.insert(run, (sent, message));
                }
            }
            None => self.digest.push(event),
        }
        Ok(())
    }

    async fn edit_status(&mut self, event: &Event) -> Result<(), C::Error> {
        let text = event.payload["text"].as_str().unwrap_or_default();
        let known = event
            .run_id()
            .and_then(|run| self.status.get(&run).cloned());
        match known {
            Some((sent, base)) if !text.is_empty() => {
                let edited = base.with_checkpoint(text);
                self.channel.edit(&sent, &edited).await?;
                if let Some(run) = event.run_id() {
                    self.status.insert(run, (sent, edited));
                }
            }
            _ => self.digest.push(event),
        }
        Ok(())
    }

    /// Manda el digest de la ventana que cierra, si hubo algo.
    pub async fn flush_digest(&mut self) -> Result<(), C::Error> {
        if let Some(message) = self.digest.take() {
            debug_assert_eq!(message.tone, Tone::Digest);
            self.channel
                .send(Outgoing {
                    message: &message,
                    issue_id: None,
                    delivery: Delivery::Realtime,
                })
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use serde_json::{Value, json};

    use super::*;
    use crate::DEFAULT_REALTIME;

    /// Canal falso: anota lo que manda y edita; en silencio nunca tiene dónde.
    #[derive(Default)]
    struct Fake {
        sent: Vec<(Delivery, Message)>,
        edits: Vec<(Sent, Message)>,
    }

    impl Channel for Fake {
        type Error = Infallible;

        async fn send(&mut self, out: Outgoing<'_>) -> Result<Option<Sent>, Infallible> {
            if out.delivery == Delivery::Quiet {
                return Ok(None);
            }
            self.sent.push((out.delivery, out.message.clone()));
            Ok(Some(Sent {
                conversation: "c".to_owned(),
                id: self.sent.len().to_string(),
            }))
        }

        async fn edit(&mut self, sent: &Sent, message: &Message) -> Result<(), Infallible> {
            self.edits.push((sent.clone(), message.clone()));
            Ok(())
        }
    }

    fn notifier() -> Notifier<Fake> {
        Notifier::new(
            Fake::default(),
            DEFAULT_REALTIME.iter().map(|p| (*p).to_owned()).collect(),
        )
    }

    fn state(seq: i64, run: Uuid, to: &str, extra: Value) -> Event {
        let mut payload = json!({
            "issue_id": Uuid::from_u128(seq as u128), "run_id": run, "role": "dev", "to": to,
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Event {
            id: Uuid::nil(),
            seq,
            kind: "agent.state_changed".to_owned(),
            source: String::new(),
            payload,
        }
    }

    /// Criterio de E7-S5: 30 cambios a `working` van en un solo digest; `done` y `failed` salen
    /// en el momento.
    #[tokio::test]
    async fn thirty_working_changes_make_one_digest_and_done_failed_are_realtime() {
        let mut n = notifier();
        for seq in 1..=30 {
            n.handle(&state(
                seq,
                Uuid::from_u128(1000 + seq as u128),
                "working",
                json!({}),
            ))
            .await
            .unwrap();
        }
        assert!(n.channel().sent.is_empty());
        n.handle(&state(31, Uuid::from_u128(1), "done", json!({})))
            .await
            .unwrap();
        n.handle(&state(
            32,
            Uuid::from_u128(2),
            "failed",
            json!({ "fatigue": { "repeats": 0 } }),
        ))
        .await
        .unwrap();
        assert_eq!(n.channel().sent.len(), 2);
        n.flush_digest().await.unwrap();
        let sent = &n.channel().sent;
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[2].1.note, "30 eventos de baja prioridad");
        assert!(
            sent[2]
                .1
                .body
                .replace(crate::ZWSP, "")
                .contains("agent.state\u{02CD}changed: 30"),
            "{}",
            sent[2].1.body
        );
        n.flush_digest().await.unwrap();
        assert_eq!(n.channel().sent.len(), 3, "ventana vacía, sin mensaje");
    }

    /// Criterio de E7-S5 (fatiga): una falla en tiempo real, las cinco repetidas como contador.
    #[tokio::test]
    async fn repeated_failures_of_a_key_go_to_the_digest_as_a_counter() {
        let mut n = notifier();
        for (i, seq) in (1..=6).enumerate() {
            let fatigue = json!({ "repeats": i, "since": "2026-10-15T09:30:00+00:00" });
            n.handle(&state(
                seq,
                Uuid::from_u128(seq as u128),
                "failed",
                json!({ "failure_class": "execution_error", "fatigue": fatigue }),
            ))
            .await
            .unwrap();
        }
        assert_eq!(n.channel().sent.len(), 1, "un solo aviso en tiempo real");
        n.flush_digest().await.unwrap();
        let digest = &n.channel().sent[1].1;
        assert!(
            digest.body.contains("+5 fallas iguales desde 09:30 UTC"),
            "{}",
            digest.body
        );
    }

    #[tokio::test]
    async fn checkpoints_edit_the_status_message_of_their_run() {
        let mut n = notifier();
        let run = Uuid::from_u128(77);
        n.handle(&state(1, run, "waiting", json!({ "reason": "approval" })))
            .await
            .unwrap();
        let checkpoint = |seq: i64, run: Uuid, text: &str| Event {
            id: Uuid::nil(),
            seq,
            kind: "run.checkpoint".to_owned(),
            source: String::new(),
            payload: json!({ "run_id": run, "text": text }),
        };
        n.handle(&checkpoint(2, run, "plan listo")).await.unwrap();
        n.handle(&checkpoint(3, run, "tests verdes")).await.unwrap();
        n.handle(&checkpoint(4, Uuid::from_u128(5), "otra corrida"))
            .await
            .unwrap();
        let fake = n.channel();
        assert_eq!(
            fake.sent.len(),
            1,
            "los checkpoints no mandan mensajes nuevos"
        );
        assert_eq!(fake.edits.len(), 2);
        assert_eq!(fake.edits[1].0.id, "1");
        assert!(fake.edits[1].1.body.ends_with("• checkpoint: tests verdes"));
        assert_eq!(fake.edits[1].1.body.matches("checkpoint").count(), 1);
        assert!(
            !n.digest().is_empty(),
            "sin mensaje de estado, va al digest"
        );
    }
}
