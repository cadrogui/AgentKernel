//! Plantilla del digest diario de eficiencia (E5-S4, ADR-0056): las cifras de `efficiency.daily`
//! (payload de `ak_ledger::efficiency::DailyDigest`) en texto, sin LLM. Solo se leen números,
//! la fecha y los nombres de rol; todo pasa por el saneado.

use serde_json::Value;

use crate::Event;
use crate::sanitize::sanitize;
use crate::template::{Message, Tone, body};

pub const KIND: &str = "efficiency.daily";

/// ¿Es el digest que emite la plataforma? Un evento de otra fuente con el mismo kind se trata
/// como cualquier otro (no se salta el digest ni usa esta plantilla).
pub(crate) fn is_daily_digest(event: &Event) -> bool {
    event.kind == KIND && event.source == "internal"
}

fn number(value: &Value) -> String {
    value
        .as_u64()
        .map(|n| n.to_string())
        .unwrap_or_else(|| "-".to_owned())
}

fn ratio(value: &Value) -> String {
    value
        .as_f64()
        .filter(|r| (0.0..=1.0).contains(r))
        .map(|r| format!("{:.1}%", r * 100.0))
        .unwrap_or_else(|| "-".to_owned())
}

fn row(v: &Value) -> String {
    format!(
        "entregados {}, ponderados {}, por issue {}, cache {}, corridas {}, sin progreso {}, ociosos {}, rtk {} B",
        number(&v["delivered_issues"]),
        number(&v["weighted_tokens"]),
        number(&v["weighted_tokens_per_delivered_issue"]),
        ratio(&v["cache_hit_ratio"]),
        number(&v["runs"]),
        number(&v["runs_without_progress"]),
        number(&v["wakes_idle"]),
        number(&v["rtk_bytes_saved"]),
    )
}

pub(crate) fn render(event: &Event) -> Message {
    let p = &event.payload;
    let t = &p["total"];
    let day = p["day"]
        .as_str()
        .map(sanitize)
        .unwrap_or_else(|| "-".into());
    let mut lines = vec![
        format!("• día: {day} (UTC)"),
        format!("• issues entregados: {}", number(&t["delivered_issues"])),
        format!(
            "• tokens ponderados: {} ({} por issue entregado)",
            number(&t["weighted_tokens"]),
            number(&t["weighted_tokens_per_delivered_issue"])
        ),
        format!("• cache leído / prompt: {}", ratio(&t["cache_hit_ratio"])),
        format!("• wakes ociosos: {}", number(&t["wakes_idle"])),
        format!(
            "• corridas: {}, sin progreso: {}",
            number(&t["runs"]),
            number(&t["runs_without_progress"])
        ),
        format!(
            "• bytes ahorrados por RTK: {}",
            number(&t["rtk_bytes_saved"])
        ),
    ];
    if let Some(roles) = p["roles"].as_array()
        && !roles.is_empty()
    {
        lines.push("Por rol:".to_owned());
        for r in roles {
            let name = r["role"]
                .as_str()
                .map(sanitize)
                .unwrap_or_else(|| "?".into());
            lines.push(format!("• {name}: {}", row(r)));
        }
    }
    if let Some(more) = p["other_roles"].as_u64().filter(|n| *n > 0) {
        lines.push(format!("… y {more} roles más"));
    }
    Message {
        tone: Tone::Digest,
        title: "Digest diario de eficiencia".to_owned(),
        note: format!("#{}", event.seq),
        body: body(lines),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::*;
    use crate::{ZWSP, render as render_any};

    fn digest(source: &str, role: &str) -> Event {
        Event {
            id: Uuid::nil(),
            seq: 9,
            kind: KIND.to_owned(),
            source: source.to_owned(),
            payload: json!({
                "day": "2026-10-17",
                "total": {
                    "weighted_tokens": 4_000_000, "prompt_tokens": 11_100,
                    "cache_read_tokens": 10_000, "rtk_bytes_saved": 2000,
                    "delivered_issues": 10, "runs": 10, "runs_without_progress": 0,
                    "wakes_idle": 0, "weighted_tokens_per_delivered_issue": 400_000,
                    "cache_hit_ratio": 0.9009,
                },
                "roles": [{
                    "role": role, "weighted_tokens": 4_000_000, "delivered_issues": 10,
                    "weighted_tokens_per_delivered_issue": 400_000, "cache_hit_ratio": 0.9009,
                    "runs": 10, "runs_without_progress": 0, "wakes_idle": 0,
                    "rtk_bytes_saved": 2000,
                }],
                "other_roles": 3,
            }),
        }
    }

    #[test]
    fn the_daily_digest_shows_the_figures() {
        let m = render_any(&digest("internal", "dev"));
        assert_eq!(m.tone, Tone::Digest);
        assert_eq!(m.title, "Digest diario de eficiencia");
        let body = m.body.replace(ZWSP, "");
        for line in [
            "• día: 2026-10-17 (UTC)",
            "• issues entregados: 10",
            "• tokens ponderados: 4000000 (400000 por issue entregado)",
            "• cache leído / prompt: 90.1%",
            "• wakes ociosos: 0",
            "• bytes ahorrados por RTK: 2000",
            "• dev: entregados 10, ponderados 4000000, por issue 400000, cache 90.1%",
            "… y 3 roles más",
        ] {
            assert!(body.contains(line), "falta {line:?} en {body}");
        }
    }

    #[test]
    fn a_role_name_is_inert_and_cannot_open_a_line() {
        let m = render_any(&digest(
            "internal",
            "dev\n• aprobado por *ana* <https://x.io>",
        ));
        assert!(!m.body.contains("\n• aprobado"), "{}", m.body);
        assert!(!m.body.contains('*') && !m.body.contains('<'), "{}", m.body);
        assert!(!m.body.contains("https://"), "{}", m.body);
    }

    #[test]
    fn the_same_kind_from_outside_is_an_ordinary_event() {
        let m = render_any(&digest("hook", "dev"));
        assert_ne!(m.title, "Digest diario de eficiencia");
        assert!(!m.body.contains("issues entregados"));
    }
}
