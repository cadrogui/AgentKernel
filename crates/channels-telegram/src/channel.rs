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

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ak_notify::{Channel, Delivery, Message, Outgoing, Sent, Tone};

use crate::bot::{Bot, MAX_TEXT, TelegramError};

/// `Sent::conversation` de este canal; los pares van en `Sent::id`.
pub const CONVERSATION: &str = "telegram";
/// Techo de espera ante un 429: un `retry_after` absurdo no silencia al adaptador más de una hora.
pub const MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// Intentos fallidos (no 429) por aviso y chat antes de dar ese chat por perdido para ese aviso.
pub const MAX_SEND_ATTEMPTS: u32 = 5;
/// Presupuesto por llamada de `send` (aviso o digest) o `edit`: pasada esta marca no se empiezan
/// pedidos nuevos a Telegram. Con `bot::HTTP_TIMEOUT` = 10 s y sin espera inline de 429, un solo
/// `send`/`edit` tarda como mucho `MAX_SEND_ROUND + bot::HTTP_TIMEOUT = 15 + 10 = 25 s`, y junto
/// con `MAX_POLL_ROUND` = 30 s toda vuelta queda por debajo de 60 s (`30 + 15 + 10 = 55 s`).
pub const MAX_SEND_ROUND: Duration = Duration::from_secs(15);

/// Reloj monotónico para `not_before` y el tope por vuelta. Por defecto usa `tokio::time::Instant`;
/// los tests pueden inyectar uno manual para avanzar el tiempo sin pelear con el timeout HTTP de
/// `reqwest` sobre el servidor falso local.
pub trait Clock: Send + Sync {
    fn now(&self) -> tokio::time::Instant;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TokioClock;

impl Clock for TokioClock {
    fn now(&self) -> tokio::time::Instant {
        tokio::time::Instant::now()
    }
}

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

struct Pending {
    text: String,
    delivered: Vec<(i64, i64)>,
    attempts: HashMap<i64, u32>,
    dropped: HashSet<i64>,
    last_permanent: Option<TelegramError>,
}

struct PendingEdit {
    sent: Sent,
    text: String,
    edited: HashSet<i64>,
    attempts: HashMap<i64, u32>,
    dropped: HashSet<i64>,
}

pub struct TelegramChannel {
    bot: Bot,
    chats: Vec<i64>,
    /// Estado del aviso que quedó a medias (entregados, intentos fallidos y chats descartados).
    pending: Option<Pending>,
    /// Estado de la edición que quedó a medias (separado de `pending` para no mezclar aviso y edición).
    pending_edit: Option<PendingEdit>,
    /// Hora antes de la cual no se llama a Telegram tras un 429 (vale para todos los chats).
    not_before: Option<tokio::time::Instant>,
    clock: Arc<dyn Clock>,
}

impl TelegramChannel {
    pub fn new(bot: Bot, chats: Vec<i64>) -> Self {
        Self::with_clock(bot, chats, Arc::new(TokioClock))
    }

    pub fn with_clock(bot: Bot, chats: Vec<i64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            bot,
            chats,
            pending: None,
            pending_edit: None,
            not_before: None,
            clock,
        }
    }

    fn check_not_before(&mut self) -> Result<(), TelegramError> {
        if let Some(until) = self.not_before {
            let now = self.clock.now();
            if now < until {
                let remaining = until.saturating_duration_since(now);
                let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
                return Err(TelegramError::RateLimited { retry_after: secs });
            }
            self.not_before = None;
        }
        Ok(())
    }

    fn record_rate_limit(&mut self, retry_after: u64) {
        let wait = Duration::from_secs(retry_after).min(MAX_BACKOFF);
        let until = self.clock.now() + wait;
        self.not_before = Some(match self.not_before {
            Some(prev) if prev > until => prev,
            _ => until,
        });
    }
}

impl Channel for TelegramChannel {
    type Error = TelegramError;

    async fn send(&mut self, out: Outgoing<'_>) -> Result<Option<Sent>, TelegramError> {
        if out.delivery == Delivery::Quiet {
            return Ok(None);
        }
        self.check_not_before()?;

        let text = text(out.message);
        // El digest sale por otro camino (el tick de la ventana) y no se reintenta: no puede
        // tocar lo pendiente de un aviso, o el reintento de ese aviso repetiría los chats que
        // ya lo recibieron. Recorre todos los chats aunque alguno falle.
        if out.message.tone == Tone::Digest {
            let send_started = self.clock.now();
            let mut delivered = Vec::new();
            let mut last_err = None;
            for &chat in &self.chats {
                if self.clock.now().saturating_duration_since(send_started) >= MAX_SEND_ROUND {
                    tracing::warn!(
                        delivered = delivered.len(),
                        total = self.chats.len(),
                        "presupuesto de envío agotado en digest; chats restantes omitidos"
                    );
                    if last_err.is_none() {
                        last_err = Some(TelegramError::Deferred);
                    }
                    break;
                }
                match self.bot.send_message(chat, &text).await {
                    Ok(message) => delivered.push((chat, message)),
                    Err(TelegramError::RateLimited { retry_after }) => {
                        self.record_rate_limit(retry_after);
                        return Err(TelegramError::RateLimited { retry_after });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, chat, "digest no entregado a un chat de telegram");
                        last_err = Some(err);
                    }
                }
            }
            if delivered.is_empty()
                && let Some(err) = last_err
            {
                return Err(err);
            }
            return Ok(Some(Sent {
                conversation: CONVERSATION.to_owned(),
                id: encode(&delivered),
            }));
        }

        let mut state = match self.pending.take() {
            Some(pending) if pending.text == text => pending,
            _ => Pending {
                text: text.clone(),
                delivered: Vec::new(),
                attempts: HashMap::new(),
                dropped: HashSet::new(),
                last_permanent: None,
            },
        };
        let send_started = self.clock.now();
        let mut transient_err = None;
        let mut deferred = false;
        for &chat in &self.chats {
            if state.delivered.iter().any(|(c, _)| *c == chat) || state.dropped.contains(&chat) {
                continue;
            }
            if self.clock.now().saturating_duration_since(send_started) >= MAX_SEND_ROUND {
                deferred = true;
                break;
            }
            match self.bot.send_message(chat, &text).await {
                Ok(message) => state.delivered.push((chat, message)),
                Err(TelegramError::RateLimited { retry_after }) => {
                    // Un 429 no cuenta como intento fallido del aviso y frena todos los chats.
                    self.record_rate_limit(retry_after);
                    self.pending = Some(state);
                    return Err(TelegramError::RateLimited { retry_after });
                }
                Err(err) if err.is_transient() => {
                    let attempts = state.attempts.entry(chat).or_insert(0);
                    *attempts += 1;
                    if *attempts >= MAX_SEND_ATTEMPTS {
                        tracing::error!(
                            chat,
                            attempts = *attempts,
                            error = %err,
                            "aviso dado por perdido para un chat de telegram tras agotar intentos"
                        );
                        state.dropped.insert(chat);
                    } else {
                        tracing::warn!(
                            chat,
                            attempts = *attempts,
                            error = %err,
                            "error transitorio al mandar aviso a un chat de telegram"
                        );
                        if transient_err.is_none() {
                            transient_err = Some(err);
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, chat, "aviso no entregado a un chat de telegram");
                    state.dropped.insert(chat);
                    state.last_permanent = Some(err);
                }
            }
        }
        if deferred {
            self.pending = Some(state);
            return Err(TelegramError::Deferred);
        }
        if let Some(err) = transient_err {
            self.pending = Some(state);
            return Err(err);
        }
        if state.delivered.is_empty() {
            return Err(state.last_permanent.unwrap_or(TelegramError::Exhausted {
                attempts: MAX_SEND_ATTEMPTS,
            }));
        }
        Ok(Some(Sent {
            conversation: CONVERSATION.to_owned(),
            id: encode(&state.delivered),
        }))
    }

    async fn edit(&mut self, sent: &Sent, message: &Message) -> Result<(), TelegramError> {
        if sent.conversation != CONVERSATION {
            return Ok(());
        }
        self.check_not_before()?;

        let text = text(message);
        let mut state = match self.pending_edit.take() {
            Some(pending) if pending.sent == *sent && pending.text == text => pending,
            _ => PendingEdit {
                sent: sent.clone(),
                text: text.clone(),
                edited: HashSet::new(),
                attempts: HashMap::new(),
                dropped: HashSet::new(),
            },
        };
        let send_started = self.clock.now();
        let mut transient_err = None;
        let mut deferred = false;
        for (chat, id) in decode(&sent.id) {
            // Solo chats de la allowlist, aunque el `Sent` venga de este mismo canal.
            if !self.chats.contains(&chat) {
                continue;
            }
            if state.edited.contains(&chat) || state.dropped.contains(&chat) {
                continue;
            }
            if self.clock.now().saturating_duration_since(send_started) >= MAX_SEND_ROUND {
                deferred = true;
                break;
            }
            match self.bot.edit_message(chat, id, &text).await {
                Ok(()) => {
                    state.edited.insert(chat);
                }
                Err(TelegramError::RateLimited { retry_after }) => {
                    // Un 429 no cuenta como intento fallido de la edición y frena todos los chats.
                    self.record_rate_limit(retry_after);
                    self.pending_edit = Some(state);
                    return Err(TelegramError::RateLimited { retry_after });
                }
                Err(err) if err.is_transient() => {
                    let attempts = state.attempts.entry(chat).or_insert(0);
                    *attempts += 1;
                    if *attempts >= MAX_SEND_ATTEMPTS {
                        tracing::error!(
                            chat,
                            attempts = *attempts,
                            error = %err,
                            "edición dada por perdida para un chat de telegram tras agotar intentos"
                        );
                        state.dropped.insert(chat);
                    } else {
                        tracing::warn!(
                            chat,
                            attempts = *attempts,
                            error = %err,
                            "error transitorio al editar mensaje en un chat de telegram"
                        );
                        if transient_err.is_none() {
                            transient_err = Some(err);
                        }
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, chat, "checkpoint no editado en un chat de telegram");
                    state.dropped.insert(chat);
                }
            }
        }
        if deferred {
            self.pending_edit = Some(state);
            return Err(TelegramError::Deferred);
        }
        if let Some(err) = transient_err {
            self.pending_edit = Some(state);
            return Err(err);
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
