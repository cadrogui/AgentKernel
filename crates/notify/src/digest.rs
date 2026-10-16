//! Acumulador del digest (E7-S3) con el contador de fatiga (ADR-0034 §1): las fallas repetidas
//! de una clave `(rol, clase)` salen como "+N fallas iguales desde HH:MM".

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use crate::Event;
use crate::sanitize::sanitize;
use crate::template::{Message, Tone, body};

const DIGEST_LINES: usize = 10;

#[derive(Debug, Default)]
struct Repeats {
    count: usize,
    since: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
pub struct Digest {
    counts: BTreeMap<String, usize>,
    fatigue: BTreeMap<(String, String), Repeats>,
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
                .push(format!("• #{} {}{issue}", event.seq, sanitize(&event.kind)));
        }
    }

    /// Falla repetida de una clave de fatiga: solo suma al contador de su `(rol, clase)`.
    pub fn push_fatigued(&mut self, event: &Event) {
        let text = |name: &str| event.payload[name].as_str().unwrap_or("?").to_owned();
        let since = event.payload["fatigue"]["since"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc));
        let entry = self
            .fatigue
            .entry((text("role"), text("failure_class")))
            .or_default();
        entry.count += 1;
        entry.since = match (entry.since, since) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.total += 1;
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// El mensaje de la ventana que cierra, o `None` si no hubo nada. Vacía el acumulador.
    pub fn take(&mut self) -> Option<Message> {
        if self.total == 0 {
            return None;
        }
        let note = format!(
            "{} evento{} de baja prioridad",
            self.total,
            if self.total == 1 { "" } else { "s" }
        );
        let mut lines: Vec<String> = self
            .counts
            .iter()
            .map(|(kind, count)| format!("• {}: {count}", sanitize(kind)))
            .collect();
        for ((role, class), repeats) in &self.fatigue {
            let since = repeats
                .since
                .map(|d| format!(" desde {} UTC", d.format("%H:%M")))
                .unwrap_or_default();
            lines.push(format!(
                "• rol {} · {}: +{} falla{} igual{}{since}",
                sanitize(role),
                sanitize(class),
                repeats.count,
                if repeats.count == 1 { "" } else { "s" },
                if repeats.count == 1 { "" } else { "es" },
            ));
        }
        if !self.lines.is_empty() {
            lines.push("Primeros:".to_owned());
            lines.extend(self.lines.iter().cloned());
        }
        let listed = self.lines.len() + self.fatigue.values().map(|r| r.count).sum::<usize>();
        if self.total > listed {
            lines.push(format!("… y {} más", self.total - listed));
        }
        *self = Self::default();
        Some(Message {
            tone: Tone::Digest,
            title: "Digest".to_owned(),
            note,
            body: body(lines),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::*;
    use crate::ZWSP;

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
        let message = digest.take().unwrap();
        assert_eq!(message.note, "40 eventos de baja prioridad");
        let body = &message.body.replace(ZWSP, "");
        assert!(body.contains("• issue.requested: 20") && body.contains("• job.failed: 20"));
        assert!(body.contains("… y 30 más"), "{body}");
        assert!(
            digest.take().is_none(),
            "la ventana siguiente arranca vacía"
        );
    }

    #[test]
    fn repeated_failures_are_a_counter_per_role_and_class() {
        let mut digest = Digest::default();
        for seq in 1..=5 {
            digest.push_fatigued(&event(
                seq,
                "agent.state_changed",
                json!({
                    "to": "failed", "role": "dev", "failure_class": "execution_error",
                    "fatigue": { "repeats": seq, "since": "2026-10-15T14:03:09.5+00:00" },
                }),
            ));
        }
        let message = digest.take().unwrap();
        assert_eq!(message.note, "5 eventos de baja prioridad");
        assert!(
            message
                .body
                .contains("• rol dev · execution\u{02CD}error: +5 fallas iguales desde 14:03 UTC"),
            "{}",
            message.body
        );
        assert!(!message.body.contains("Primeros") && !message.body.contains("más"));
    }
}
