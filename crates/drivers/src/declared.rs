//! Lo que el agente declara en su texto (E7-S7, ADR-0033 §4, ADR-0036 §1, ADR-0053): líneas
//! `AK-CHECKPOINT:` mientras trabaja y una línea `AK-STATUS:` al terminar. Todo es dato de
//! terceros: se redacta con el entorno antes de recortarlo, pierde los caracteres de control y
//! nunca decide nada por sí solo (la autoridad sigue siendo el verificador).

use std::time::{Duration, Instant};

use crate::env::SandboxEnv;

pub const CHECKPOINT_MARKER: &str = "AK-CHECKPOINT:";
/// Tope de un checkpoint, en caracteres.
pub const CHECKPOINT_MAX_CHARS: usize = 200;
/// Checkpoints aceptados por corrida; los demás se descartan y se cuentan.
pub const CHECKPOINT_MAX_PER_RUN: u32 = 20;
/// Separación mínima entre dos checkpoints aceptados de una corrida.
pub const CHECKPOINT_MIN_INTERVAL: Duration = Duration::from_secs(60);

pub const STATUS_MARKER: &str = "AK-STATUS:";
/// Tope del motivo del estado final, en caracteres.
pub const STATUS_MAX_CHARS: usize = 300;

/// Estado final que declara el agente (ADR-0036 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeclaredStatus {
    Done,
    DoneWithConcerns,
    Blocked,
    NeedsContext,
}

impl DeclaredStatus {
    pub const ALL: [Self; 4] = [
        Self::Done,
        Self::DoneWithConcerns,
        Self::Blocked,
        Self::NeedsContext,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::DoneWithConcerns => "done_with_concerns",
            Self::Blocked => "blocked",
            Self::NeedsContext => "needs_context",
        }
    }

    pub fn parse(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == token)
    }
}

/// Línea `AK-STATUS: <estado> — <motivo>` ya validada, redactada y acotada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusLine {
    pub status: DeclaredStatus,
    pub reason: String,
}

/// Checkpoint aceptado: `seq` va de 1 a [`CHECKPOINT_MAX_PER_RUN`] dentro de la corrida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub seq: u32,
    pub text: String,
}

/// Lo declarado en una corrida.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declared {
    pub status: Option<StatusLine>,
    pub checkpoints: Vec<Checkpoint>,
    /// Checkpoints descartados por el intervalo mínimo o el tope por corrida.
    pub checkpoints_dropped: u32,
}

impl Declared {
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        Self {
            status: self.status.map(|s| StatusLine {
                status: s.status,
                reason: env.redact(&s.reason),
            }),
            checkpoints: self
                .checkpoints
                .into_iter()
                .map(|c| Checkpoint {
                    seq: c.seq,
                    text: env.redact(&c.text),
                })
                .collect(),
            checkpoints_dropped: self.checkpoints_dropped,
        }
    }
}

/// Redacta, pasa los controles a espacios y recorta a `max` caracteres. Redactar primero: un
/// recorte podría partir un secreto y dejar un fragmento que ya no coincide. Los separadores de
/// línea y los controles de dirección Unicode también pasan a espacios: no son `Cc`, pero abren
/// una línea o invierten el texto en quien lo muestre crudo (`/v1/events`, hooks; QA de E7-S7).
pub(crate) fn clean(text: &str, redactor: &SandboxEnv, max: usize) -> String {
    let redacted = redactor.redact(text.trim());
    let flat: String = redacted
        .chars()
        .map(|c| if inert(c) { c } else { ' ' })
        .take(max)
        .collect();
    flat.trim().to_owned()
}

/// Falso para los controles `Cc`, los separadores de línea y los controles de dirección.
pub(crate) fn inert(c: char) -> bool {
    !(c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        ))
}

/// Contenido de cada línea `AK-CHECKPOINT:` de un texto, sin limpiar.
pub(crate) fn checkpoint_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix(CHECKPOINT_MARKER))
}

/// Última línea `AK-STATUS:` válida del texto final: un estado conocido seguido de nada o de un
/// separador (`—`, `–`, `-` o `:`) y el motivo. Una línea con un estado desconocido no cuenta.
pub(crate) fn status_line(text: &str, redactor: &SandboxEnv) -> Option<StatusLine> {
    text.lines().rev().find_map(|line| {
        let rest = line.trim_start().strip_prefix(STATUS_MARKER)?.trim_start();
        let end = rest
            .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
            .unwrap_or(rest.len());
        let status = DeclaredStatus::parse(&rest[..end])?;
        let tail = &rest[end..];
        let reason = if tail.trim().is_empty() {
            ""
        } else {
            let tail = tail.trim_start();
            let sep = tail.chars().next()?;
            if !matches!(sep, '—' | '–' | '-' | ':') {
                return None;
            }
            &tail[sep.len_utf8()..]
        };
        Some(StatusLine {
            status,
            reason: clean(reason, redactor, STATUS_MAX_CHARS),
        })
    })
}

/// Tope de checkpoints de una corrida: uno cada `min_interval` y [`CHECKPOINT_MAX_PER_RUN`] en
/// total. Se queda con el primero de cada ventana; el resto se descarta y se cuenta.
#[derive(Debug)]
pub(crate) struct CheckpointLimiter {
    min_interval: Duration,
    last: Option<Instant>,
    accepted: Vec<Checkpoint>,
    dropped: u32,
}

impl CheckpointLimiter {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last: None,
            accepted: Vec::new(),
            dropped: 0,
        }
    }

    pub fn offer(&mut self, now: Instant, text: String) -> Option<Checkpoint> {
        let too_soon = self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < self.min_interval);
        let full = self.accepted.len() >= CHECKPOINT_MAX_PER_RUN as usize;
        if too_soon || full {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        let checkpoint = Checkpoint {
            seq: u32::try_from(self.accepted.len()).unwrap_or(u32::MAX) + 1,
            text,
        };
        self.accepted.push(checkpoint.clone());
        Some(checkpoint)
    }

    pub fn finish(self) -> (Vec<Checkpoint>, u32) {
        (self.accepted, self.dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> SandboxEnv {
        SandboxEnv::new().with("GH_TOKEN", "s3cr3t-valor-largo")
    }

    #[test]
    fn status_is_the_last_valid_line() {
        let st = |t: &str| status_line(t, &env());
        let line = st("resumen\nAK-STATUS: blocked — falta el token de deploy\n").unwrap();
        assert_eq!(line.status, DeclaredStatus::Blocked);
        assert_eq!(line.reason, "falta el token de deploy");
        for (text, status, reason) in [
            ("AK-STATUS: done", DeclaredStatus::Done, ""),
            ("  AK-STATUS:done - listo", DeclaredStatus::Done, "listo"),
            (
                "AK-STATUS: done_with_concerns – sin tests de carga",
                DeclaredStatus::DoneWithConcerns,
                "sin tests de carga",
            ),
            (
                "AK-STATUS: needs_context: ¿qué entorno?",
                DeclaredStatus::NeedsContext,
                "¿qué entorno?",
            ),
        ] {
            let line = st(text).unwrap();
            assert_eq!(
                (line.status, line.reason.as_str()),
                (status, reason),
                "{text}"
            );
        }
        // La última válida gana; una inválida posterior no la tapa.
        let line = st("AK-STATUS: done — ok\nAK-STATUS: finished — x\nAK-STATUS: donex").unwrap();
        assert_eq!(line.status, DeclaredStatus::Done);
        assert_eq!(st("AK-STATUS: blocked motivo sin separador"), None);
        assert_eq!(st("AK-STATUS: Done — mayúscula"), None);
        assert_eq!(st("sin marcador"), None);
    }

    #[test]
    fn status_reason_is_redacted_before_the_cap() {
        let long = format!(
            "AK-STATUS: blocked — {}s3cr3t-valor-largo\tfin",
            "x".repeat(STATUS_MAX_CHARS - 5)
        );
        let line = status_line(&long, &env()).unwrap();
        assert!(!line.reason.contains("s3cr3t"), "{}", line.reason);
        assert_eq!(line.reason.chars().count(), STATUS_MAX_CHARS);
    }

    #[test]
    fn checkpoint_text_is_redacted_flattened_and_capped() {
        let text = format!(
            "{}\u{7}s3cr3t-valor-largo {}",
            "a".repeat(CHECKPOINT_MAX_CHARS - 10),
            "b".repeat(50)
        );
        let clean = clean(&text, &env(), CHECKPOINT_MAX_CHARS);
        assert!(
            !clean.contains("s3cr3t") && !clean.contains('\u{7}'),
            "{clean}"
        );
        assert_eq!(clean.chars().count(), CHECKPOINT_MAX_CHARS);
        let unicode = super::clean(
            "uno\u{2028}dos\u{202E}tres\u{2067}cuatro\u{200F}",
            &env(),
            CHECKPOINT_MAX_CHARS,
        );
        assert_eq!(unicode, "uno dos tres cuatro");
        let lines: Vec<&str> =
            checkpoint_lines("x\nAK-CHECKPOINT: uno\n  AK-CHECKPOINT:dos\nAK-CHECKPOINTtres")
                .collect();
        assert_eq!(lines, [" uno", "dos"]);
    }

    #[test]
    fn the_limiter_keeps_one_per_interval_and_twenty_per_run() {
        let t0 = Instant::now();
        let mut l = CheckpointLimiter::new(CHECKPOINT_MIN_INTERVAL);
        assert_eq!(l.offer(t0, "a".into()).map(|c| c.seq), Some(1));
        assert_eq!(l.offer(t0 + Duration::from_secs(10), "b".into()), None);
        assert_eq!(
            l.offer(t0 + Duration::from_secs(61), "c".into())
                .map(|c| c.seq),
            Some(2)
        );
        for i in 2..40u64 {
            l.offer(t0 + Duration::from_secs(61 * i), format!("{i}"));
        }
        let (accepted, dropped) = l.finish();
        assert_eq!(accepted.len(), CHECKPOINT_MAX_PER_RUN as usize);
        assert_eq!(accepted[1].text, "c");
        assert_eq!(dropped, 1 + 38 + 2 - CHECKPOINT_MAX_PER_RUN);
    }
}
