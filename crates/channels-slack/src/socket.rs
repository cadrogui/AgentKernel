//! Cliente de Socket Mode. Slack exige el ack de cada envelope en menos de 3 s: el ack sale
//! apenas llega el envelope, antes de cualquier procesamiento, y el procesamiento corre en otra
//! tarea (`mpsc`). Un envelope repetido (mismo `envelope_id`) se ackea igual pero no se procesa
//! dos veces. Ante errores, reconexión con backoff exponencial; ante un `disconnect` de Slack
//! (rotación normal de la conexión), reconexión inmediata.

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::web::SlackWeb;

/// Un envelope que hay que procesar (ya ackeado).
#[derive(Debug, Clone, PartialEq)]
pub struct Envelope {
    pub envelope_id: String,
    /// `interactive`, `slash_commands` o `events_api`.
    pub kind: String,
    pub payload: Value,
}

/// Backoff exponencial con tope: `base * 2^intento`, como mucho `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    pub base: Duration,
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            base: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

impl Backoff {
    pub fn delay(&self, attempt: u32) -> Duration {
        self.base
            .checked_mul(1u32 << attempt.min(16))
            .map_or(self.max, |d| d.min(self.max))
    }
}

/// Ids ya vistos, con tope para no crecer sin límite. Vive en el proceso: sobrevive a las
/// reconexiones, no a un reinicio.
pub struct Seen {
    set: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl Seen {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    /// `true` la primera vez que ve el id.
    pub fn first_time(&mut self, id: &str) -> bool {
        if self.set.contains(id) {
            return false;
        }
        if self.order.len() == self.cap
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        self.set.insert(id.to_owned());
        self.order.push_back(id.to_owned());
        true
    }
}

enum Ended {
    /// Slack pidió reconectar o cerró una conexión que había funcionado.
    Rotate,
}

#[derive(Debug, thiserror::Error)]
enum SocketError {
    #[error(transparent)]
    Slack(#[from] crate::web::SlackError),
    #[error("websocket: {0}")]
    Ws(String),
}

/// Corre para siempre: conecta, recibe, ackea y reconecta.
pub async fn run(web: SlackWeb, backoff: Backoff, tx: mpsc::Sender<Envelope>) {
    let mut seen = Seen::new(10_000);
    let mut attempt: u32 = 0;
    loop {
        match connect_once(&web, &tx, &mut seen, &mut attempt).await {
            Ok(Ended::Rotate) => {
                tracing::info!("socket mode: reconectando");
            }
            Err(err) => {
                let delay = backoff.delay(attempt);
                attempt = attempt.saturating_add(1);
                tracing::warn!(error = %err, ?delay, attempt, "socket mode: fallo, reintento con backoff");
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn connect_once(
    web: &SlackWeb,
    tx: &mpsc::Sender<Envelope>,
    seen: &mut Seen,
    attempt: &mut u32,
) -> Result<Ended, SocketError> {
    let url = web.open_connection().await?;
    // La URL de Socket Mode lleva un ticket de un solo uso: no se loguea.
    let (mut ws, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .map_err(|e| SocketError::Ws(e.to_string()))?;
    let mut healthy = false;
    while let Some(frame) = ws.next().await {
        let frame = frame.map_err(|e| SocketError::Ws(e.to_string()))?;
        let text = match frame {
            Message::Text(text) => text,
            Message::Close(_) => break,
            // tungstenite contesta los ping solo; binario no se usa en Socket Mode.
            _ => continue,
        };
        let Ok(value) = serde_json::from_str::<Value>(text.as_str()) else {
            tracing::warn!("socket mode: frame que no es json; se ignora");
            continue;
        };
        if let Some(envelope_id) = value["envelope_id"].as_str() {
            ws.send(Message::Text(
                json!({ "envelope_id": envelope_id }).to_string().into(),
            ))
            .await
            .map_err(|e| SocketError::Ws(e.to_string()))?;
            let kind = value["type"].as_str().unwrap_or_default().to_owned();
            let mut fresh = seen.first_time(envelope_id);
            // Los reintentos de Events API pueden llegar en otro envelope con el mismo event_id.
            if let Some(event_id) = value["payload"]["event_id"].as_str() {
                fresh &= seen.first_time(&format!("event:{event_id}"));
            }
            if !fresh {
                tracing::info!(
                    envelope_id,
                    "socket mode: envelope repetido; ack sin reprocesar"
                );
                continue;
            }
            let envelope = Envelope {
                envelope_id: envelope_id.to_owned(),
                kind,
                payload: value["payload"].clone(),
            };
            if tx.try_send(envelope).is_err() {
                tracing::error!(
                    envelope_id,
                    "socket mode: cola de envelopes llena; se descarta"
                );
            }
            continue;
        }
        match value["type"].as_str() {
            Some("hello") => {
                healthy = true;
                *attempt = 0;
                tracing::info!("socket mode: conectado");
            }
            Some("disconnect") => {
                let reason = value["reason"].as_str().unwrap_or("desconocido");
                tracing::info!(reason, "socket mode: slack pide reconectar");
                if reason == "link_disabled" {
                    // Socket Mode deshabilitado en la app: reintentar inmediato no sirve.
                    return Err(SocketError::Ws(
                        "socket mode deshabilitado en la app".to_owned(),
                    ));
                }
                return Ok(Ended::Rotate);
            }
            other => tracing::debug!(?other, "socket mode: mensaje ignorado"),
        }
    }
    if healthy {
        Ok(Ended::Rotate)
    } else {
        Err(SocketError::Ws(
            "conexión cerrada antes del hello".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let b = Backoff {
            base: Duration::from_millis(100),
            max: Duration::from_secs(1),
        };
        assert_eq!(b.delay(0), Duration::from_millis(100));
        assert_eq!(b.delay(1), Duration::from_millis(200));
        assert_eq!(b.delay(3), Duration::from_millis(800));
        assert_eq!(b.delay(4), Duration::from_secs(1));
        assert_eq!(b.delay(u32::MAX), Duration::from_secs(1));
    }

    #[test]
    fn seen_is_bounded_and_remembers_recent_ids() {
        let mut seen = Seen::new(2);
        assert!(seen.first_time("a"));
        assert!(!seen.first_time("a"));
        assert!(seen.first_time("b"));
        assert!(seen.first_time("c"));
        assert!(seen.first_time("a"), "a salió por el tope");
        assert!(!seen.first_time("c"));
    }
}
