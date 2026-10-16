//! Notificaciones (E7-S1 hilos, E7-S3 tiempo real y digest). Todo sale de plantillas sobre
//! datos estructurados del evento: sin LLM y sin tokens.
//!
//! Ruteo de un evento:
//! 1. Si se refiere a un issue (`payload.issue_id`) que ya tiene hilo, va a ese hilo en el
//!    momento: un hilo no avisa al canal, así que no es ruido.
//! 2. Si su `kind` es de tiempo real (incidentes, aprobaciones, breakers) o el emisor lo marca
//!    con `payload.notify = "realtime"` (retiro de modelos, E5-S5), va al canal en el momento; si se refiere a un issue, ese mensaje pasa a ser el hilo del issue.
//! 3. El resto se acumula y sale en un solo mensaje de digest al cerrar la ventana.
//!
//! Un aviso de tiempo real de un issue que ya tiene hilo va al hilo con `reply_broadcast`, para
//! que también se vea en el canal. Los `channel.*` (auditoría del propio mapeo) no se notifican.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};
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
    "model",
    "retires_on",
    "days_left",
    "roles",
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

/// Como [`classify`], salvo que la plataforma pida tiempo real con `payload.notify = "realtime"`.
/// Solo vale en eventos `internal` de `model.*` (E5-S5): un hook externo no se salta el digest.
pub fn route_of(event: &Event, realtime_prefixes: &[String]) -> Route {
    if event.source == "internal"
        && event.kind.starts_with("model.")
        && event.payload.get("notify").and_then(Value::as_str) == Some("realtime")
    {
        Route::Realtime
    } else {
        classify(&event.kind, realtime_prefixes)
    }
}

/// Un mensaje listo para Slack. Los datos del evento van solo en `body`, que se manda como
/// bloque `plain_text` (Slack no interpreta mrkdwn, menciones ni enlaces ahí); `headline` y
/// `fallback` son texto nuestro, de una tabla fija, sin ningún dato del evento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub headline: String,
    pub body: String,
}

/// Tope de un texto `plain_text` de Block Kit (3000 unidades UTF-16), con margen.
const MAX_BODY: usize = 2900;

impl Message {
    /// Texto de la notificación (push, vista previa): solo el titular.
    pub fn fallback(&self) -> &str {
        &self.headline
    }

    pub fn blocks(&self) -> Value {
        let mut blocks = vec![json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": self.headline, "verbatim": true },
        })];
        if !self.body.is_empty() {
            blocks.push(json!({
                "type": "section",
                "text": { "type": "plain_text", "text": self.body, "emoji": false },
            }));
        }
        Value::Array(blocks)
    }
}

/// Sanea un dato del evento para mostrarlo: los saltos de línea y demás caracteres de control
/// pasan a espacios (un dato no puede abrir una línea propia y forjar, p. ej., "Aprobado por…"),
/// el marcado de mrkdwn (`*_~` y backtick) se reemplaza por equivalentes visuales inertes, y
/// las URLs, `mailto:` y dominios sueltos se cortan (`defang`) para que Slack no los enlace.
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars().take(MAX_FIELD) {
        let c = match c {
            c if c.is_control() => ' ',
            '\u{2028}'
            | '\u{2029}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}' => ' ',
            '*' => '\u{2217}',
            '_' => '\u{02CD}',
            '~' => '\u{223C}',
            '`' => '\u{02CB}',
            '<' => '\u{2039}',
            '>' => '\u{203A}',
            other => other,
        };
        out.push(c);
    }
    defang(&out)
}

const ZWSP: char = '\u{200B}';

/// Corta todo lo que Slack enlaza solo, sin distinguir mayúsculas: `esquema://`, `mailto:` y
/// los dominios sueltos (`evil.example`, `WWW.X.COM`, `a@b.io`), metiendo un espacio de ancho
/// cero después de cada `:` de esquema y de cada `.` seguido de letra o dígito.
fn defang(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    for (i, &c) in chars.iter().enumerate() {
        out.push(c);
        let next = chars.get(i + 1).copied();
        let scheme_colon = c == ':'
            && (next == Some('/')
                || chars[..i]
                    .iter()
                    .rev()
                    .take(6)
                    .rev()
                    .collect::<String>()
                    .eq_ignore_ascii_case("mailto"));
        let domain_dot = c == '.' && next.is_some_and(char::is_alphanumeric);
        if scheme_colon || domain_dot {
            out.push(ZWSP);
        }
    }
    out
}

fn field(value: &Value) -> String {
    match value {
        Value::String(s) => sanitize(s),
        other => sanitize(&other.to_string()),
    }
}

fn body(lines: Vec<String>) -> String {
    // El tope de Slack cuenta unidades UTF-16 (un emoji fuera del BMP vale 2), no `char`s.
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
    } else if kind.starts_with("model.") {
        ":hourglass: Retiro de modelo"
    } else {
        ":information_source: Evento"
    }
}

/// Mensaje de un evento. Determinista: mismo evento, mismo mensaje.
pub fn render(event: &Event) -> Message {
    let mut lines = vec![format!("evento: {}", sanitize(&event.kind))];
    for name in FIELDS {
        let value = &event.payload[*name];
        if !value.is_null() {
            lines.push(format!("• {name}: {}", field(value)));
        }
    }
    Message {
        headline: format!("*{}* · #{}", headline(&event.kind), event.seq),
        body: body(lines),
    }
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
                .push(format!("• #{} {}{issue}", event.seq, sanitize(&event.kind)));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// El mensaje de la ventana que cierra, o `None` si no hubo nada. Vacía el acumulador.
    pub fn take(&mut self) -> Option<Message> {
        if self.total == 0 {
            return None;
        }
        let headline = format!(
            "*:newspaper: Digest* · {} evento{} de baja prioridad",
            self.total,
            if self.total == 1 { "" } else { "s" }
        );
        let mut lines: Vec<String> = self
            .counts
            .iter()
            .map(|(kind, count)| format!("• {}: {count}", sanitize(kind)))
            .collect();
        lines.push("Primeros:".to_owned());
        lines.extend(self.lines.iter().cloned());
        if self.total > self.lines.len() {
            lines.push(format!("… y {} más", self.total - self.lines.len()));
        }
        *self = Self::default();
        Some(Message {
            headline,
            body: body(lines),
        })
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
        if event.kind.starts_with("channel.") {
            return Ok(());
        }
        let route = route_of(event, &self.realtime);
        let issue = event.issue_id();
        if let Some(issue) = issue
            && let Some((conversation, ts)) = self.thread_for(issue).await?
        {
            let broadcast = route == Route::Realtime;
            self.web
                .post_message(&conversation, Some(&ts), &render(event), broadcast)
                .await?;
            return Ok(());
        }
        match route {
            Route::Realtime => {
                let posted = self
                    .web
                    .post_message(&self.channel, None, &render(event), false)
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
        if let Some(message) = self.digest.take() {
            self.web
                .post_message(&self.channel, None, &message, false)
                .await?;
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
            source: "internal".to_owned(),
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
    fn the_emitter_can_ask_for_real_time() {
        let event = |source: &str, kind: &str, notify: &str| Event {
            id: Uuid::nil(),
            seq: 1,
            kind: kind.into(),
            source: source.into(),
            payload: json!({"notify": notify, "model": "claude-haiku-4-5"}),
        };
        let model = "model.retirement_scheduled";
        assert_eq!(
            route_of(&event("internal", model, "realtime"), &prefixes()),
            Route::Realtime
        );
        assert_eq!(
            route_of(&event("internal", model, "digest"), &prefixes()),
            Route::Digest
        );
        assert!(
            render(&event("internal", model, "realtime"))
                .body
                .contains("claude-haiku-4-5")
        );
        // Un hook externo o un kind ajeno no pueden saltarse el digest.
        assert_eq!(
            route_of(&event("hook", model, "realtime"), &prefixes()),
            Route::Digest
        );
        assert_eq!(
            route_of(&event("", model, "realtime"), &prefixes()),
            Route::Digest
        );
        assert_eq!(
            route_of(&event("internal", "job.failed", "realtime"), &prefixes()),
            Route::Digest
        );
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
        assert!(message.headline.contains("40 eventos"), "{message:?}");
        // Los kinds también se cortan (un kind de un hook puede ser un dominio).
        let body = &message.body.replace(ZWSP, "");
        assert!(body.contains("• issue.requested: 20") && body.contains("• job.failed: 20"));
        assert!(body.contains("… y 30 más"), "{body}");
        assert!(
            digest.take().is_none(),
            "la ventana siguiente arranca vacía"
        );
    }

    #[test]
    fn templates_are_deterministic_and_keep_event_data_out_of_mrkdwn() {
        let e = event(
            7,
            "breaker.tripped",
            json!({ "scope": "<!channel> & <https://x|y>", "ignored": "no sale", "role": "dev" }),
        );
        let message = render(&e);
        assert_eq!(message, render(&e));
        assert_eq!(
            message.headline,
            "*:rotating_light: Breaker disparado* · #7"
        );
        assert_eq!(message.fallback(), message.headline);
        assert!(message.body.contains("• role: dev"));
        assert!(!message.body.contains("<!channel>") && !message.body.contains("no sale"));
        assert!(!message.body.contains("https://"), "{}", message.body);
        let blocks = message.blocks();
        assert_eq!(blocks[0]["text"]["type"], "mrkdwn");
        assert_eq!(blocks[1]["text"]["type"], "plain_text");
        assert_eq!(blocks[1]["text"]["text"], message.body.as_str());
    }

    /// D1 de QA: un dato con saltos de línea y mrkdwn no puede forjar una línea propia.
    #[test]
    fn event_data_cannot_forge_lines_markup_or_links() {
        let forged =
            "dev\n*:white_check_mark: Aprobado por mikel*\r\u{2028}_x_ ~y~ `z` www.evil.com";
        let e = event(
            9,
            "incident.opened\n*falso*",
            json!({ "role": forged, "title": "a\tb" }),
        );
        let message = render(&e);
        assert!(!message.headline.contains("falso") && !message.headline.contains("Aprobado"));
        let lines: Vec<&str> = message.body.lines().collect();
        // evento + role + title: ningún dato abrió una línea propia.
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines
                .iter()
                .all(|l| l.starts_with("evento: ") || l.starts_with("• "))
        );
        for c in ['*', '_', '~', '`', '\r', '\t', '\u{2028}'] {
            assert!(!message.body.contains(c), "{c:?} en {:?}", message.body);
        }
        assert!(!message.body.contains("www.evil"), "{}", message.body);
        assert!(
            lines[1].contains("Aprobado por mikel"),
            "el dato se muestra, inerte"
        );

        let mut digest = Digest::default();
        digest.push(&e);
        let message = digest.take().unwrap();
        assert!(
            message
                .body
                .lines()
                .all(|l| !l.contains('*') && !l.starts_with(":white"))
        );
    }

    /// R1 de QA: el corte de enlaces no distingue mayúsculas y cubre `mailto:` y dominios sueltos.
    #[test]
    fn links_are_cut_regardless_of_case_scheme_or_bare_domain() {
        for raw in [
            "HTTPS://Evil.Example/x",
            "hXXp://a.b",
            "MailTo:ceo@corp.io",
            "WWW.EVIL.COM",
            "evil.example",
            "ver Docs.Corp.Net/pago ya",
            "ftp://10.0.0.1/a",
        ] {
            let out = sanitize(raw);
            assert!(!out.contains("://"), "{raw} → {out:?}");
            let lower = out.to_lowercase();
            assert!(!lower.contains("mailto:c"), "{raw} → {out:?}");
            let chars: Vec<char> = out.chars().collect();
            for (i, c) in chars.iter().enumerate() {
                if *c == '.' {
                    assert!(
                        !chars.get(i + 1).is_some_and(|n| n.is_alphanumeric()),
                        "{raw} → {out:?}: dominio sin cortar"
                    );
                }
            }
            assert_eq!(
                out.replace(ZWSP, ""),
                raw,
                "solo se agregan espacios de ancho cero"
            );
        }
        assert_eq!(sanitize("fin. Otra"), "fin. Otra");
    }

    /// R2 de QA: el cuerpo nunca pasa el tope de Slack contado en UTF-16.
    #[test]
    fn body_is_capped_in_utf16_units() {
        let emoji = "\u{1F525}".repeat(150);
        let lines: Vec<String> = (0..40).map(|n| format!("• campo{n}: {emoji}")).collect();
        let text = body(lines);
        assert!(text.chars().count() < MAX_BODY, "por chars entraría");
        assert!(
            text.encode_utf16().count() <= 3000,
            "{}",
            text.encode_utf16().count()
        );
        assert!(text.ends_with(" …"));
    }
}
