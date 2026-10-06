//! Notificaciones (E7-S1 hilos, E7-S3 tiempo real y digest). Todo sale de plantillas sobre
//! datos estructurados del evento: sin LLM y sin tokens.
//!
//! Ruteo de un evento:
//! 1. Si se refiere a un issue (`payload.issue_id`) que ya tiene hilo, va a ese hilo en el
//!    momento: un hilo no avisa al canal, así que no es ruido.
//! 2. Si su `kind` es de tiempo real (incidentes, aprobaciones, breakers), va al canal en el
//!    momento; si se refiere a un issue, ese mensaje pasa a ser el hilo del issue.
//! 3. El resto se acumula y sale en un solo mensaje de digest al cerrar la ventana.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;
use uuid::Uuid;

use crate::api::{AkApi, ApiError, Event};
use crate::web::{SlackError, SlackWeb};

/// Campos del payload que se muestran, en este orden. El resto no sale: el mensaje es un aviso,
/// el detalle está en la API.
const FIELDS: &[&str] = &[
    "issue_id",
    "role",
    "title",
    "reason",
    "scope",
    "service",
    "env",
    "approval_id",
    "action",
];
const MAX_FIELD: usize = 200;
const DIGEST_LINES: usize = 10;
const THREAD_CACHE: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Realtime,
    Digest,
}

pub fn classify(kind: &str, realtime_prefixes: &[String]) -> Route {
    if realtime_prefixes
        .iter()
        .any(|p| kind.starts_with(p.as_str()))
    {
        Route::Realtime
    } else {
        Route::Digest
    }
}

/// Escapa lo que Slack interpreta en `mrkdwn` (`<!channel>`, `<@U…>`, enlaces): un dato del
/// evento nunca puede convertirse en una mención o un link.
pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn field(value: &Value) -> String {
    let raw = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let short: String = raw.chars().take(MAX_FIELD).collect();
    escape(&short)
}

fn headline(kind: &str) -> &'static str {
    if kind == "breaker.tripped" {
        ":rotating_light: Breaker disparado"
    } else if kind.starts_with("breaker.") {
        ":electric_plug: Breaker"
    } else if kind.starts_with("incident.") {
        ":fire: Incidente"
    } else if kind.starts_with("approval.") {
        ":raised_hand: Aprobación"
    } else if kind == "issue.blocked" {
        ":no_entry: Issue bloqueado"
    } else if kind.starts_with("issue.") {
        ":memo: Issue"
    } else if kind.starts_with("job.") {
        ":gear: Job"
    } else {
        ":information_source: Evento"
    }
}

/// Mensaje de un evento. Determinista: mismo evento, mismo texto.
pub fn render(event: &Event) -> String {
    let mut text = format!(
        "*{}* · `{}` · #{}",
        headline(&event.kind),
        escape(&event.kind),
        event.seq
    );
    for name in FIELDS {
        let value = &event.payload[*name];
        if !value.is_null() {
            text.push_str(&format!("\n• {name}: {}", field(value)));
        }
    }
    text
}

/// Acumulador del digest: cuenta por `kind` y guarda las primeras líneas.
#[derive(Debug, Default)]
pub struct Digest {
    counts: BTreeMap<String, usize>,
    lines: Vec<String>,
    total: usize,
}

impl Digest {
    pub fn push(&mut self, event: &Event) {
        *self.counts.entry(event.kind.clone()).or_default() += 1;
        self.total += 1;
        if self.lines.len() < DIGEST_LINES {
            let issue = event
                .issue_id()
                .map(|id| format!(" · issue {id}"))
                .unwrap_or_default();
            self.lines
                .push(format!("• #{} `{}`{issue}", event.seq, escape(&event.kind)));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// El mensaje de la ventana que cierra, o `None` si no hubo nada. Vacía el acumulador.
    pub fn take(&mut self) -> Option<String> {
        if self.total == 0 {
            return None;
        }
        let mut text = format!(
            "*:newspaper: Digest* · {} evento{} de baja prioridad",
            self.total,
            if self.total == 1 { "" } else { "s" }
        );
        for (kind, count) in &self.counts {
            text.push_str(&format!("\n• `{}`: {count}", escape(kind)));
        }
        text.push_str("\n*Primeros:*");
        for line in &self.lines {
            text.push('\n');
            text.push_str(line);
        }
        if self.total > self.lines.len() {
            text.push_str(&format!("\n… y {} más", self.total - self.lines.len()));
        }
        *self = Self::default();
        Some(text)
    }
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

pub struct Notifier {
    api: AkApi,
    web: SlackWeb,
    channel: String,
    realtime: Vec<String>,
    /// Issue → hilo (`(canal, ts)`) o `None` si se sabe que no tiene. Un solo adaptador por
    /// tenant: los hilos los crea este proceso, así que el caché negativo es correcto.
    threads: HashMap<Uuid, Option<(String, String)>>,
    pub digest: Digest,
}

impl Notifier {
    pub fn new(api: AkApi, web: SlackWeb, channel: String, realtime: Vec<String>) -> Self {
        Self {
            api,
            web,
            channel,
            realtime,
            threads: HashMap::new(),
            digest: Digest::default(),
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

    fn remember(&mut self, issue: Uuid, thread: Option<(String, String)>) {
        if self.threads.len() >= THREAD_CACHE {
            self.threads.clear();
        }
        self.threads.insert(issue, thread);
    }

    pub async fn handle(&mut self, event: &Event) -> Result<(), NotifyError> {
        let issue = event.issue_id();
        if let Some(issue) = issue
            && let Some((conversation, ts)) = self.thread_for(issue).await?
        {
            self.web
                .post_message(&conversation, Some(&ts), &render(event))
                .await?;
            return Ok(());
        }
        match classify(&event.kind, &self.realtime) {
            Route::Realtime => {
                let posted = self
                    .web
                    .post_message(&self.channel, None, &render(event))
                    .await?;
                if let Some(issue) = issue {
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
                            (posted.channel, posted.ts)
                        }
                    };
                    self.remember(issue, Some(thread));
                }
            }
            Route::Digest => self.digest.push(event),
        }
        Ok(())
    }

    pub async fn flush_digest(&mut self) -> Result<(), SlackError> {
        if let Some(text) = self.digest.take() {
            self.web.post_message(&self.channel, None, &text).await?;
        }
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
            payload,
        }
    }

    fn prefixes() -> Vec<String> {
        crate::config::DEFAULT_REALTIME
            .iter()
            .map(|p| (*p).to_owned())
            .collect()
    }

    #[test]
    fn only_incidents_approvals_and_breakers_are_realtime() {
        let p = prefixes();
        assert_eq!(classify("breaker.tripped", &p), Route::Realtime);
        assert_eq!(classify("incident.opened", &p), Route::Realtime);
        assert_eq!(classify("approval.requested", &p), Route::Realtime);
        assert_eq!(classify("issue.requested", &p), Route::Digest);
        assert_eq!(classify("job.failed", &p), Route::Digest);
        assert_eq!(classify("breakers", &p), Route::Digest);
    }

    #[test]
    fn forty_events_in_a_window_make_a_single_digest() {
        let mut digest = Digest::default();
        for seq in 1..=40 {
            let kind = if seq % 2 == 0 {
                "job.failed"
            } else {
                "issue.requested"
            };
            digest.push(&event(seq, kind, json!({})));
        }
        let text = digest.take().unwrap();
        assert!(text.contains("40 eventos"), "{text}");
        assert!(text.contains("`issue.requested`: 20") && text.contains("`job.failed`: 20"));
        assert!(text.contains("… y 30 más"), "{text}");
        assert!(
            digest.take().is_none(),
            "la ventana siguiente arranca vacía"
        );
    }

    #[test]
    fn templates_are_deterministic_and_escape_mentions() {
        let e = event(
            7,
            "breaker.tripped",
            json!({ "scope": "<!channel> & <https://x|y>", "ignored": "no sale", "role": "dev" }),
        );
        let text = render(&e);
        assert_eq!(text, render(&e));
        assert!(text.starts_with("*:rotating_light: Breaker disparado* · `breaker.tripped` · #7"));
        assert!(text.contains("• role: dev"));
        assert!(text.contains("&lt;!channel&gt; &amp; &lt;https://x|y&gt;"));
        assert!(!text.contains("<!channel>") && !text.contains("no sale"));
    }
}
