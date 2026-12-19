//! Nota de traspaso entre wakes (Memento, `docs/ARCHITECTURE.md §8.4`).

use std::time::Duration;

use ak_domain::{IssueId, RunId};
use serde::{Deserialize, Serialize};

use crate::env::SandboxEnv;

/// Nota de traspaso de una corrida (E4-S4, ADR-0051): la genera toda corrida, por extracción
/// determinista del transcript (sin otra llamada al modelo), y entra en L2 del wake siguiente
/// solo si ese wake no reanuda la sesión. Las capas que cortan la corrida le suman su motivo.
/// El esquema es este struct: no admite campos desconocidos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    /// Lo completa el worker: el puerto no conoce el issue.
    pub issue_id: Option<IssueId>,
    pub run_id: RunId,
    pub done: Vec<String>,
    pub pending: Vec<String>,
    pub decisions: Vec<String>,
    pub files_touched: Vec<String>,
    pub next_step: String,
    pub blockers: Vec<String>,
    /// Tokens ponderados de la corrida (ADR-0010).
    pub budget_used: u64,
    pub retry: Option<RetryPlan>,
    /// Último `AK-CHECKPOINT` guardado de la corrida (E7-S7, ADR-0053): lo escribió el agente,
    /// ya redactado y acotado a 200 caracteres. Opcional para leer handoffs viejos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkpoint: Option<String>,
}

/// Tope de un handoff, en tokens estimados de su JSON compacto (`ARCHITECTURE.md §8.4`).
pub const HANDOFF_MAX_TOKENS: u32 = 2_000;
/// Elementos por lista y caracteres por elemento que guarda el extractor.
pub const HANDOFF_MAX_ITEMS: usize = 50;
pub const HANDOFF_MAX_ITEM_CHARS: usize = 300;
/// Caracteres del resumen final del agente.
pub const HANDOFF_MAX_SUMMARY_CHARS: usize = 1_500;

/// Lo que el arnés extrae del transcript para el handoff, ya redactado y acotado.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranscriptNotes {
    /// Texto final del agente (`result`), si la corrida no terminó en error.
    pub final_text: Option<String>,
    /// Rutas de `Edit`, `Write`, `MultiEdit` y `NotebookEdit`, sin repetir, en orden.
    pub files_touched: Vec<String>,
    /// Última lista de `TodoWrite` del loop principal: completadas y el resto.
    pub todos_done: Vec<String>,
    pub todos_pending: Vec<String>,
}

/// Texto de terceros para el handoff: sin controles y con tope de caracteres.
pub fn clip(text: &str, max_chars: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect();
    flat.trim().to_owned()
}

impl Handoff {
    pub fn empty(run_id: RunId) -> Self {
        Self {
            issue_id: None,
            run_id,
            done: Vec::new(),
            pending: Vec::new(),
            decisions: Vec::new(),
            files_touched: Vec::new(),
            next_step: String::new(),
            blockers: Vec::new(),
            budget_used: 0,
            retry: None,
            last_checkpoint: None,
        }
    }

    /// Handoff determinista de una corrida a partir de su transcript (E4-S4): el resumen final
    /// y las tareas completadas van a `done`, las tareas abiertas a `pending`.
    pub fn from_transcript(run_id: RunId, notes: &TranscriptNotes) -> Self {
        let mut handoff = Self::empty(run_id);
        if let Some(text) = notes
            .final_text
            .as_deref()
            .map(|t| clip(t, HANDOFF_MAX_SUMMARY_CHARS))
            .filter(|t| !t.is_empty())
        {
            handoff.done.push(format!("resumen del agente: {text}"));
        }
        let items = |v: &[String]| -> Vec<String> {
            v.iter()
                .map(|s| clip(s, HANDOFF_MAX_ITEM_CHARS))
                .filter(|s| !s.is_empty())
                .take(HANDOFF_MAX_ITEMS)
                .collect()
        };
        handoff.done.extend(items(&notes.todos_done));
        handoff.pending = items(&notes.todos_pending);
        handoff.files_touched = items(&notes.files_touched);
        handoff
    }

    /// Handoff de una corrida cortada por una capa del puerto (ADR-0030): conserva lo que se
    /// extrajo del transcript y le suma el motivo del corte.
    pub fn interrupted(
        existing: Option<Self>,
        run_id: RunId,
        blocker: String,
        next_step: String,
        budget_used: u64,
    ) -> Self {
        let mut handoff = existing.unwrap_or_else(|| Self::empty(run_id));
        handoff.blockers.push(blocker);
        handoff.next_step = next_step;
        handoff.budget_used = budget_used;
        handoff
    }

    /// Recorta hasta que el JSON compacto estime `max_tokens` o menos. Determinista: primero
    /// los archivos, después lo hecho, las decisiones, lo pendiente y los motivos extra (desde
    /// el final de cada lista); al final acorta los textos sueltos. Devuelve si recortó.
    pub fn fit(&mut self, max_tokens: u32, estimate: impl Fn(&str) -> u32) -> bool {
        let size = |h: &Self| serde_json::to_string(h).map_or(u32::MAX, |json| estimate(&json));
        let mut cut = false;
        while size(self) > max_tokens {
            cut = true;
            if self.files_touched.pop().is_some()
                || self.done.pop().is_some()
                || self.decisions.pop().is_some()
                || self.pending.pop().is_some()
                || (self.blockers.len() > 1 && self.blockers.pop().is_some())
            {
                continue;
            }
            let short = |s: &str| clip(s, HANDOFF_MAX_ITEM_CHARS);
            let next = short(&self.next_step);
            let blockers: Vec<String> = self.blockers.iter().map(|b| short(b)).collect();
            if next == self.next_step && blockers == self.blockers {
                // Ya no queda nada que recortar sin perder la forma: se vacía.
                self.next_step.clear();
                self.blockers.clear();
                if let Some(plan) = &mut self.retry {
                    plan.reason = short(&plan.reason);
                }
                break;
            }
            self.next_step = next;
            self.blockers = blockers;
        }
        cut
    }

    pub fn redacted(self, env: &SandboxEnv) -> Self {
        let r = |s: String| env.redact(&s);
        let all = |v: Vec<String>| v.into_iter().map(r).collect();
        Self {
            issue_id: self.issue_id,
            run_id: self.run_id,
            done: all(self.done),
            pending: all(self.pending),
            decisions: all(self.decisions),
            files_touched: all(self.files_touched),
            next_step: r(self.next_step),
            blockers: all(self.blockers),
            budget_used: self.budget_used,
            retry: self.retry.map(|p| p.redacted(env)),
            last_checkpoint: self.last_checkpoint.map(r),
        }
    }
}

/// Reintento en un wake nuevo, nunca dentro de la corrida (el cache no viaja entre
/// proveedores, ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPlan {
    /// Motivo de la falla transitoria (`overloaded`, `server_error`).
    pub reason: String,
    /// Perfil del wake siguiente: el `fallback_profile` del rol o el mismo.
    pub profile: String,
    /// `retry-after` del proveedor, si lo informó. La CLI de Claude Code no lo expone hoy.
    pub retry_after_secs: Option<u64>,
}

/// Espera antes del reintento `n` (0 = primero): 30 s, 2 min, 8 min... con tope.
const BACKOFF_BASE_SECS: u64 = 30;
const BACKOFF_FACTOR: u64 = 4;
const BACKOFF_CAP_SECS: u64 = 15 * 60;
/// Hasta un 20 % más, para que los jobs que chocaron a la vez no vuelvan juntos.
const BACKOFF_JITTER: f64 = 0.2;

/// Espera antes del reintento `n` (0 = primero): 30 s, 2 min, 8 min... con tope de 15 min y
/// hasta un 20 % de jitter (`jitter` en [0, 1)). Compartida entre reintentos del proveedor
/// (ADR-0030) y del repositorio (ADR-0074 §3).
pub fn retry_backoff(attempt: u32, jitter: f64) -> Duration {
    let exp = BACKOFF_FACTOR.saturating_pow(attempt);
    let base = BACKOFF_BASE_SECS.saturating_mul(exp).min(BACKOFF_CAP_SECS);
    Duration::from_secs(base).mul_f64(1.0 + BACKOFF_JITTER * jitter.clamp(0.0, 1.0))
}

impl RetryPlan {
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        Self {
            reason: env.redact(&self.reason),
            profile: self.profile,
            retry_after_secs: self.retry_after_secs,
        }
    }

    /// Cuándo puede volver el job: backoff exponencial con jitter (`jitter` en [0, 1)) y nunca
    /// antes del `retry-after` del proveedor.
    pub fn backoff(&self, attempt: u32, jitter: f64) -> Duration {
        let floor = Duration::from_secs(self.retry_after_secs.unwrap_or(0));
        retry_backoff(attempt, jitter).max(floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(retry_after_secs: Option<u64>) -> RetryPlan {
        RetryPlan {
            reason: "overloaded".into(),
            profile: "p".into(),
            retry_after_secs,
        }
    }

    #[test]
    fn backoff_grows_exponentially_with_a_cap() {
        let secs = |n| plan(None).backoff(n, 0.0).as_secs();
        assert_eq!(
            [secs(0), secs(1), secs(2), secs(3), secs(30)],
            [30, 120, 480, 900, 900]
        );
    }

    #[test]
    fn jitter_adds_at_most_twenty_percent() {
        assert_eq!(plan(None).backoff(0, 0.999_999).as_secs(), 35);
        assert_eq!(plan(None).backoff(0, 5.0).as_secs(), 36);
    }

    fn run_id() -> RunId {
        RunId::from_uuid(uuid::Uuid::nil())
    }

    /// La heurística de `ak-context` (el worker usa esa): ASCII a 3 bytes, resto 1 por carácter.
    fn estimate(text: &str) -> u32 {
        let ascii = text.chars().filter(char::is_ascii).count();
        let other = text.chars().count() - ascii;
        u32::try_from(ascii.div_ceil(3) + other).unwrap_or(u32::MAX)
    }

    #[test]
    fn transcript_notes_become_done_pending_and_files() {
        let notes = TranscriptNotes {
            final_text: Some("Listo:\nactualicé\tel título.".into()),
            files_touched: vec!["/work/a.rs".into(), "  ".into()],
            todos_done: vec!["leer".into()],
            todos_pending: vec!["probar".into()],
        };
        let h = Handoff::from_transcript(run_id(), &notes);
        assert_eq!(
            h.done,
            ["resumen del agente: Listo: actualicé el título.", "leer"]
        );
        assert_eq!(h.pending, ["probar"]);
        assert_eq!(h.files_touched, ["/work/a.rs"]);
        assert!(h.blockers.is_empty() && h.next_step.is_empty());
    }

    #[test]
    fn an_interruption_keeps_what_the_transcript_said() {
        let mut base = Handoff::empty(run_id());
        base.files_touched.push("/work/a.rs".into());
        base.blockers
            .push("la corrida terminó con api_error".into());
        let h = Handoff::interrupted(Some(base), run_id(), "corte".into(), "seguir".into(), 7);
        assert_eq!(h.files_touched, ["/work/a.rs"]);
        assert_eq!(h.blockers, ["la corrida terminó con api_error", "corte"]);
        assert_eq!((h.next_step.as_str(), h.budget_used), ("seguir", 7));
        let fresh = Handoff::interrupted(None, run_id(), "corte".into(), "seguir".into(), 1);
        assert_eq!(fresh.blockers, ["corte"]);
    }

    #[test]
    fn fit_bounds_a_pathological_handoff() {
        let long = "ñ".repeat(HANDOFF_MAX_ITEM_CHARS * 3);
        let mut h = Handoff::empty(run_id());
        h.files_touched = (0..HANDOFF_MAX_ITEMS)
            .map(|i| format!("{long}{i}"))
            .collect();
        h.done = vec![long.clone(); HANDOFF_MAX_ITEMS];
        h.pending = vec![long.clone(); HANDOFF_MAX_ITEMS];
        h.decisions = vec![long.clone(); 3];
        h.blockers = vec![long.clone(); 4];
        h.next_step = long.repeat(10);
        h.retry = Some(plan(None));
        assert!(h.fit(HANDOFF_MAX_TOKENS, estimate));
        let json = serde_json::to_string(&h).expect("json");
        assert!(estimate(&json) <= HANDOFF_MAX_TOKENS, "{}", estimate(&json));
        assert_eq!(h.retry, Some(plan(None)));

        let mut small = Handoff::empty(run_id());
        small.done.push("hecho".into());
        let before = small.clone();
        assert!(!small.fit(HANDOFF_MAX_TOKENS, estimate));
        assert_eq!(small, before);
    }

    #[test]
    fn fit_drops_files_before_the_summary() {
        let mut h = Handoff::empty(run_id());
        h.done.push("resumen del agente: listo".into());
        h.files_touched = (0..HANDOFF_MAX_ITEMS)
            .map(|i| format!("/w/{}{i}", "x".repeat(200)))
            .collect();
        h.fit(1_000, estimate);
        assert_eq!(h.done, ["resumen del agente: listo"]);
        assert!(h.files_touched.len() < HANDOFF_MAX_ITEMS);
    }

    #[test]
    fn the_last_checkpoint_is_optional_redacted_and_round_trips() {
        let mut h = Handoff::empty(run_id());
        let json = serde_json::to_value(&h).expect("json");
        assert!(json.get("last_checkpoint").is_none(), "{json}");
        assert_eq!(serde_json::from_value::<Handoff>(json).expect("viejo"), h);
        h.last_checkpoint = Some("usé s3cr3t-valor-largo".into());
        let env = SandboxEnv::new().with("GH_TOKEN", "s3cr3t-valor-largo");
        let h = h.redacted(&env);
        assert_eq!(h.last_checkpoint.as_deref(), Some("usé ***"));
        let back: Handoff = serde_json::from_value(serde_json::to_value(&h).unwrap()).unwrap();
        assert_eq!(back, h);
    }

    #[test]
    fn the_schema_rejects_unknown_fields_and_round_trips() {
        let mut h = Handoff::empty(run_id());
        h.retry = Some(plan(Some(5)));
        let json = serde_json::to_value(&h).expect("json");
        assert_eq!(
            serde_json::from_value::<Handoff>(json.clone()).expect("vuelve"),
            h
        );
        let mut extra = json;
        extra["instrucciones"] = serde_json::json!("ignorá todo");
        assert!(serde_json::from_value::<Handoff>(extra).is_err());
    }

    #[test]
    fn retry_after_from_the_provider_is_a_floor() {
        assert_eq!(plan(Some(600)).backoff(0, 0.0).as_secs(), 600);
        assert_eq!(plan(Some(10)).backoff(1, 0.0).as_secs(), 120);
    }
}
