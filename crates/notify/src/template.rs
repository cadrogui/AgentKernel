//! Plantillas deterministas: mismo evento, mismo mensaje. Sin LLM y sin tokens.

use serde_json::Value;

use crate::Event;
use crate::sanitize::{sanitize, sanitize_capped};

/// Campos del payload que se muestran, en este orden. El resto no sale: el mensaje es un aviso,
/// el detalle está en la API.
const FIELDS: &[&str] = &[
    "issue_id",
    "run_id",
    "role",
    "title",
    "from",
    "to",
    "human",
    "reason",
    "declared",
    "block_reason",
    "failure_class",
    "scope",
    "service",
    "env",
    "approval_id",
    "model",
    "retires_on",
    "days_left",
    "roles",
    "action",
    "current_tool",
    "last_activity_at",
    "queued",
    "question",
    "repo",
    "pr",
    "waiting_since",
];
/// La pregunta de `AK-NEEDS-HUMAN` (ADR-0034 §4) y el motivo de `platform.halted`/`resumed`
/// (ADR-0075 §3) llegan hasta 500 caracteres.
const MAX_LONG_FIELD: usize = 500;

/// Tope del cuerpo en unidades UTF-16 (el de `plain_text` de Slack es 3000), con margen.
pub const MAX_BODY: usize = 2900;

/// Tono del mensaje: cada canal lo traduce a su marca visual (emoji en Slack).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Alarm,
    Breaker,
    Incident,
    Approval,
    Blocked,
    Issue,
    Job,
    Queued,
    Working,
    Waiting,
    Done,
    Failed,
    Stalled,
    Worker,
    Role,
    Model,
    Digest,
    Info,
}

/// Un mensaje listo para un canal. `title` y `note` son texto nuestro, de una tabla fija o
/// contadores, sin ningún dato del evento; los datos del evento van solo en `body`, saneados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub tone: Tone,
    pub title: String,
    pub note: String,
    pub body: String,
}

impl Message {
    /// El mismo mensaje con una línea de checkpoint al final (el texto viene del agente: dato).
    pub fn with_checkpoint(&self, checkpoint: &str) -> Self {
        let mut lines: Vec<String> = self.body.lines().map(str::to_owned).collect();
        lines.retain(|l| !l.starts_with("• checkpoint: "));
        lines.push(format!("• checkpoint: {}", sanitize(checkpoint)));
        Self {
            body: body(lines),
            ..self.clone()
        }
    }
}

pub(crate) fn body(lines: Vec<String>) -> String {
    // El tope cuenta unidades UTF-16 (un emoji fuera del BMP vale 2), no `char`s.
    let body = lines.join("\n");
    if body.encode_utf16().count() <= MAX_BODY {
        return body;
    }
    let mut cut = String::new();
    let mut units = 0;
    for c in body.chars() {
        units += c.len_utf16();
        if units > MAX_BODY {
            break;
        }
        cut.push(c);
    }
    cut + " …"
}

fn field(name: &str, value: &Value) -> String {
    let max = if matches!(name, "question" | "reason") {
        MAX_LONG_FIELD
    } else {
        crate::MAX_FIELD
    };
    match value {
        Value::String(s) => sanitize_capped(s, max),
        other => sanitize_capped(&other.to_string(), max),
    }
}

fn wait_title(reason: Option<&str>) -> &'static str {
    match reason {
        Some("approval") => "Agente esperando aprobación",
        Some("quota") => "Agente esperando cuota",
        Some("budget") => "Agente esperando presupuesto",
        Some("breaker") => "Agente frenado por el breaker",
        Some("human") => "Agente esperando a un humano",
        Some("no_worker") => "Agente sin worker",
        Some("merge") => "Agente esperando el merge",
        Some("review") => "Agente esperando revisión del PR",
        _ => "Agente esperando",
    }
}

fn title(event: &Event) -> (Tone, &'static str) {
    let kind = event.kind.as_str();
    if kind == "agent.state_changed" {
        return match event.payload["to"].as_str() {
            Some("queued") => (Tone::Queued, "Agente en cola"),
            Some("working") => (Tone::Working, "Agente trabajando"),
            Some("waiting") => (Tone::Waiting, wait_title(event.payload["reason"].as_str())),
            Some("done") => (Tone::Done, "Agente terminó"),
            Some("failed") => (Tone::Failed, "Agente falló"),
            _ => (Tone::Info, "Estado del agente"),
        };
    }
    match kind {
        "breaker.tripped" => (Tone::Alarm, "Breaker disparado"),
        "run.stalled" => (Tone::Stalled, "Corrida sin actividad"),
        "run.needs_human" => (Tone::Waiting, "La corrida pide criterio humano"),
        "run.checkpoint" => (Tone::Working, "Checkpoint"),
        "run.concerns" => (Tone::Waiting, "Terminó con reparos"),
        "run.agent_blocked" => (Tone::Blocked, "El agente se declaró bloqueado"),
        "worker.missing" => (Tone::Worker, "Sin workers vivos"),
        "worker.back" => (Tone::Worker, "Volvió un worker"),
        "role.paused" => (Tone::Role, "Rol en pausa"),
        "role.resumed" => (Tone::Role, "Rol reanudado"),
        "platform.halted" => (Tone::Alarm, "Plataforma parada"),
        "platform.resumed" => (Tone::Info, "Plataforma reanudada"),
        "issue.blocked" => (Tone::Blocked, "Issue bloqueado"),
        "cache.degraded" => (Tone::Alarm, "Cache del rol degradado"),
        "pr_watch.stale" => (Tone::Waiting, "PR esperando revisión"),
        "merge.review_timeout" => (Tone::Blocked, "Revisión de merge vencida"),
        _ if kind.starts_with("breaker.") => (Tone::Breaker, "Breaker"),
        _ if kind.starts_with("incident.") => (Tone::Incident, "Incidente"),
        _ if kind.starts_with("approval.") => (Tone::Approval, "Aprobación"),
        _ if kind.starts_with("issue.") => (Tone::Issue, "Issue"),
        _ if kind.starts_with("job.") => (Tone::Job, "Job"),
        _ if kind.starts_with("model.") => (Tone::Model, "Retiro de modelo"),
        _ => (Tone::Info, "Evento"),
    }
}

/// Mensaje de un evento.
pub fn render(event: &Event) -> Message {
    if crate::efficiency::is_daily_digest(event) {
        return crate::efficiency::render(event);
    }
    let mut lines = vec![format!("evento: {}", sanitize(&event.kind))];
    for name in FIELDS {
        let value = &event.payload[*name];
        if !value.is_null() {
            lines.push(format!("• {name}: {}", field(name, value)));
        }
    }
    let (tone, title) = title(event);
    Message {
        tone,
        title: title.to_owned(),
        note: format!("#{}", event.seq),
        body: body(lines),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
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
    fn templates_are_deterministic_and_titles_never_carry_event_data() {
        let e = event(
            7,
            "breaker.tripped",
            json!({ "scope": "<!channel> & <https://x|y>", "ignored": "no sale", "role": "dev" }),
        );
        let message = render(&e);
        assert_eq!(message, render(&e));
        assert_eq!(
            (message.tone, message.title.as_str(), message.note.as_str()),
            (Tone::Alarm, "Breaker disparado", "#7")
        );
        assert!(message.body.contains("• role: dev"));
        assert!(!message.body.contains("<!channel>") && !message.body.contains("no sale"));
        assert!(!message.body.contains("https://"), "{}", message.body);

        let waiting = render(&event(
            8,
            "agent.state_changed",
            json!({ "to": "waiting", "reason": "approval\n*forjado*", "role": "dev" }),
        ));
        assert_eq!(waiting.title, "Agente esperando");
        let approval = render(&event(
            9,
            "agent.state_changed",
            json!({ "to": "waiting", "reason": "approval", "from": "working" }),
        ));
        assert_eq!(approval.title, "Agente esperando aprobación");
        assert!(
            approval.body.contains("• from: working")
                && approval.body.contains("• reason: approval")
        );
    }

    /// D1 de QA: un dato con saltos de línea y marcado no puede forjar una línea propia.
    #[test]
    fn event_data_cannot_forge_lines_markup_or_links() {
        let forged =
            "dev\n*:white_check_mark: Aprobado por mikel*\r\u{2028}_x_ ~y~ `z` www.evil.com";
        let e = event(
            9,
            "incident.opened\n*falso*",
            json!({ "role": forged, "title": "a\tb", "question": format!("¿{}?\nok", "q".repeat(300)) }),
        );
        let message = render(&e);
        let lines: Vec<&str> = message.body.lines().collect();
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(
            lines
                .iter()
                .all(|l| l.starts_with("evento: ") || l.starts_with("• "))
        );
        for c in ['*', '_', '~', '`', '\r', '\t', '\u{2028}'] {
            assert!(!message.body.contains(c), "{c:?} en {:?}", message.body);
        }
        assert!(!message.body.contains("www.evil"), "{}", message.body);
        assert!(message.body.replace(ZWSP, "").contains("www.evil.com"));
        assert!(
            lines[1].contains("Aprobado por mikel"),
            "el dato se muestra, inerte"
        );
        assert!(
            lines[3].chars().count() > 300,
            "la pregunta llega hasta 500"
        );
    }

    #[test]
    fn body_is_capped_in_utf16_units() {
        let emoji = "\u{1F525}".repeat(150);
        let lines: Vec<String> = (0..40).map(|n| format!("• campo{n}: {emoji}")).collect();
        let text = body(lines);
        assert!(text.encode_utf16().count() <= 3000);
        assert!(text.ends_with(" …"));
    }

    #[test]
    fn a_checkpoint_replaces_the_previous_one_and_stays_inert() {
        let base = render(&event(3, "agent.state_changed", json!({ "to": "working" })));
        let one = base.with_checkpoint("leí el repo");
        let two = one.with_checkpoint("tests verdes\n*Aprobado*");
        assert_eq!(two.body.matches("• checkpoint: ").count(), 1);
        assert!(
            two.body
                .ends_with("• checkpoint: tests verdes \u{2217}Aprobado\u{2217}")
        );
        assert_eq!(
            (two.title.as_str(), two.note.as_str()),
            (base.title.as_str(), "#3")
        );
    }

    #[test]
    fn platform_halt_and_resume_templates_sanitize_human_and_reason() {
        let halted = render(&event(
            41,
            "platform.halted",
            json!({
                "human": "mikel\n*forjado*",
                "reason": "bucle en dev\r\n`rm -rf` <https://evil.example|link>",
            }),
        ));
        assert_eq!(halted.tone, Tone::Alarm);
        assert_eq!(halted.title, "Plataforma parada");
        assert_eq!(halted.note, "#41");
        assert!(
            halted
                .body
                .contains("• human: mikel \u{2217}forjado\u{2217}")
        );
        assert!(halted.body.contains("• reason: bucle en dev"));
        assert!(!halted.body.contains("https://"));
        assert!(!halted.body.contains('`'));

        let resumed = render(&event(
            42,
            "platform.resumed",
            json!({ "human": "ana", "reason": "incidente cerrado" }),
        ));
        assert_eq!(resumed.tone, Tone::Info);
        assert_eq!(resumed.title, "Plataforma reanudada");
        assert_eq!(resumed.note, "#42");
        assert!(resumed.body.contains("• human: ana"));
        assert!(resumed.body.contains("• reason: incidente cerrado"));

        let resumed_no_reason = render(&event(
            43,
            "platform.resumed",
            json!({ "human": "ana", "reason": null }),
        ));
        assert_eq!(resumed_no_reason.tone, Tone::Info);
        assert!(!resumed_no_reason.body.contains("• reason:"));
    }

    #[test]
    fn awaiting_pr_review_and_pr_watch_stale_templates() {
        let waiting_review = render(&event(
            50,
            "agent.state_changed",
            json!({ "to": "waiting", "reason": "review", "from": "working", "role": "dev" }),
        ));
        assert_eq!(waiting_review.tone, Tone::Waiting);
        assert_eq!(waiting_review.title, "Agente esperando revisión del PR");
        assert!(waiting_review.body.contains("• reason: review"));

        let stale = render(&event(
            51,
            "pr_watch.stale",
            json!({
                "issue_id": Uuid::nil(),
                "role": "dev",
                "repo": "acme/limceron\n*forjado*",
                "pr": 42,
                "waiting_since": "2026-12-19T00:00:00Z",
            }),
        ));
        assert_eq!(stale.tone, Tone::Waiting);
        assert_eq!(stale.title, "PR esperando revisión");
        assert_eq!(stale.note, "#51");
        assert!(
            stale
                .body
                .contains("• repo: acme/limceron \u{2217}forjado\u{2217}")
        );
        assert!(stale.body.contains("• pr: 42"));
        assert!(stale.body.contains("• waiting_since: 2026-12-19T00:00:00Z"));
    }
}
