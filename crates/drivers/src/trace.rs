//! Traza de la corrida en el spool (`stream.jsonl`, E3-S5, ADR-0028): cada línea de stdout
//! del arnés, redactada ANTES de recortarla (un recorte podría partir un secreto y dejar un
//! fragmento que ya no coincide, L-062) y con dos topes:
//!
//! - por línea (`max_line_bytes`): una salida enorme de una herramienta se reemplaza por un
//!   marcador `ak_truncated` con el comienzo de la línea y su tamaño original;
//! - total (`max_total_bytes`): al pasarlo se dejan de escribir las líneas sin uso (salidas
//!   de herramientas, etc.); las que llevan uso (`assistant`, `result`, `system`,
//!   `rate_limit_event`) se siguen escribiendo, hasta una reserva propia (un octavo del
//!   total, al menos el tope por línea), porque la recuperación reconstruye el asiento
//!   desde acá. Al cerrar, un marcador final anota lo omitido y el tamaño original.
//!
//! Todas las líneas que se escriben son JSON válido.

use std::io::Write;

use serde_json::{Value, json};

use crate::env::SandboxEnv;

/// Topes de la traza. Los valores por defecto los fija el worker (`AK_TRACE_MAX_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceLimits {
    pub max_line_bytes: usize,
    pub max_total_bytes: u64,
}

impl TraceLimits {
    pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
    pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
}

impl Default for TraceLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: Self::DEFAULT_MAX_LINE_BYTES,
            max_total_bytes: Self::DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

/// Tipo del marcador de recorte. El parser del stream lo ignora (no aporta uso).
pub const TRUNCATED_TYPE: &str = "ak_truncated";

const USAGE_TYPES: [&str; 4] = ["assistant", "result", "system", "rate_limit_event"];

/// Escritor de la traza: redacta, recorta y escribe línea a línea.
pub(crate) struct TraceWriter<W: Write> {
    out: W,
    redactor: SandboxEnv,
    limits: TraceLimits,
    written: u64,
    original: u64,
    lines: usize,
    omitted_lines: usize,
    omitted_bytes: u64,
    truncated_lines: usize,
}

impl<W: Write> TraceWriter<W> {
    pub fn new(out: W, redactor: SandboxEnv, limits: TraceLimits) -> Self {
        Self {
            out,
            redactor,
            limits,
            written: 0,
            original: 0,
            lines: 0,
            omitted_lines: 0,
            omitted_bytes: 0,
            truncated_lines: 0,
        }
    }

    /// Una línea de stdout (sin el `\n`). Los errores de escritura se ignoran: la traza es
    /// una red para reconstruir, no una condición de la corrida.
    pub fn line(&mut self, raw: &[u8]) {
        self.lines += 1;
        let line_no = self.lines;
        let original_len = raw.len() as u64;
        self.original += original_len + 1;
        let text = self.redactor.redact(&String::from_utf8_lossy(raw));
        let text = if text.len() > self.limits.max_line_bytes {
            self.truncated_lines += 1;
            truncated_line(&text, line_no, original_len, self.limits.max_line_bytes)
        } else {
            text
        };
        let next = self.written + text.len() as u64 + 1;
        let over_total = next > self.limits.max_total_bytes;
        // Las líneas con uso también tienen tope (QA D3): reserva sobre el total.
        let reserve = (self.limits.max_total_bytes / 8).max(self.limits.max_line_bytes as u64);
        let over_reserve = next > self.limits.max_total_bytes.saturating_add(reserve);
        if over_reserve || (over_total && !carries_usage(&text)) {
            self.omitted_lines += 1;
            self.omitted_bytes += original_len + 1;
            return;
        }
        if writeln!(self.out, "{text}")
            .and_then(|()| self.out.flush())
            .is_ok()
        {
            self.written += text.len() as u64 + 1;
        }
    }

    /// Marcador final si hubo recortes u omisiones.
    pub fn finish(mut self) {
        if self.omitted_lines == 0 && self.truncated_lines == 0 {
            return;
        }
        let marker = json!({
            "type": TRUNCATED_TYPE,
            "reason": if self.omitted_lines > 0 { "max_total_bytes" } else { "max_line_bytes" },
            "original_bytes": self.original,
            "original_lines": self.lines,
            "truncated_lines": self.truncated_lines,
            "omitted_lines": self.omitted_lines,
            "omitted_bytes": self.omitted_bytes,
            "max_total_bytes": self.limits.max_total_bytes,
            "max_line_bytes": self.limits.max_line_bytes,
        });
        let _ = writeln!(self.out, "{marker}").and_then(|()| self.out.flush());
    }
}

/// Marcador que reemplaza una línea mayor que el tope: tipo original, tamaño original y el
/// comienzo de la línea (ya redactada) como texto.
fn truncated_line(text: &str, line_no: usize, original_len: u64, max: usize) -> String {
    let budget = max.saturating_sub(512);
    let mut cut = budget.min(text.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let original_type = line_type_prefix(text);
    json!({
        "type": TRUNCATED_TYPE,
        "reason": "max_line_bytes",
        "line": line_no,
        "original_type": original_type,
        "original_bytes": original_len,
        "kept_bytes": cut,
        "head": &text[..cut],
    })
    .to_string()
}

/// `type` de una línea sin parsearla entera (puede medir decenas de MB): se busca en el
/// comienzo, donde la CLI lo escribe.
fn line_type_prefix(text: &str) -> Option<String> {
    let mut end = text.len().min(256);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let head = &text[..end];
    let rest = &head[head.find("\"type\":\"")? + 8..];
    Some(rest[..rest.find('"')?].to_owned())
}

fn carries_usage(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
        .is_some_and(|t| USAGE_TYPES.contains(&t.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(buf: &[u8]) -> Vec<Value> {
        String::from_utf8_lossy(buf)
            .lines()
            .map(|l| serde_json::from_str(l).expect("toda línea escrita es JSON"))
            .collect()
    }

    const SECRET: &str = "sk-ant-oat01-secreto-de-prueba";

    #[test]
    fn a_huge_line_becomes_a_marker_with_its_original_size_and_no_secret() {
        let env = SandboxEnv::new().with("TOKEN", SECRET);
        let mut buf = Vec::new();
        let limits = TraceLimits {
            max_line_bytes: 4096,
            max_total_bytes: 1 << 20,
        };
        let mut w = TraceWriter::new(&mut buf, env, limits);
        // El secreto queda justo donde caería el corte si se recortara antes de redactar.
        let body = format!("{}{SECRET}{}", "a".repeat(3570), "b".repeat(50_000));
        let raw = format!(
            r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","content":"{body}"}}]}}}}"#
        );
        w.line(raw.as_bytes());
        w.finish();
        let text = String::from_utf8_lossy(&buf).into_owned();
        assert!(!text.contains(SECRET));
        assert!(!text.contains(&SECRET[..12]), "fragmento del secreto");
        let out = lines(&buf);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["type"], TRUNCATED_TYPE);
        assert_eq!(out[0]["original_type"], "user");
        assert_eq!(out[0]["original_bytes"], raw.len() as u64);
        assert!(out[0].to_string().len() <= 4096 + 64);
        assert_eq!(out[1]["truncated_lines"], 1);
    }

    #[test]
    fn over_the_total_only_usage_lines_are_kept() {
        let mut buf = Vec::new();
        let limits = TraceLimits {
            max_line_bytes: 1 << 20,
            max_total_bytes: 200,
        };
        let mut w = TraceWriter::new(&mut buf, SandboxEnv::new(), limits);
        let tool = format!(r#"{{"type":"user","x":"{}"}}"#, "y".repeat(150));
        let usage = r#"{"type":"assistant","message":{"id":"m","usage":{"input_tokens":1}}}"#;
        w.line(tool.as_bytes());
        w.line(tool.as_bytes());
        w.line(usage.as_bytes());
        w.finish();
        let out = lines(&buf);
        let kinds: Vec<&str> = out.iter().map(|v| v["type"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["user", "assistant", TRUNCATED_TYPE]);
        assert_eq!(out[2]["omitted_lines"], 1);
        assert_eq!(out[2]["reason"], "max_total_bytes");
        assert_eq!(
            out[2]["original_bytes"],
            (tool.len() * 2 + usage.len() + 3) as u64
        );
    }

    #[test]
    fn usage_lines_have_their_own_cap() {
        let mut buf = Vec::new();
        let limits = TraceLimits {
            max_line_bytes: 4096,
            max_total_bytes: 200,
        };
        let mut w = TraceWriter::new(&mut buf, SandboxEnv::new(), limits);
        let usage = r#"{"type":"assistant","message":{"id":"m","usage":{"input_tokens":1}}}"#;
        for _ in 0..1000 {
            w.line(usage.as_bytes());
        }
        w.finish();
        let out = lines(&buf);
        assert!(buf.len() < 200 + 4096 + 1024, "{}", buf.len());
        let last = out.last().unwrap();
        assert_eq!(last["type"], TRUNCATED_TYPE);
        assert!(last["omitted_lines"].as_u64().unwrap() > 900);
    }

    #[test]
    fn small_traces_have_no_marker() {
        let mut buf = Vec::new();
        let mut w = TraceWriter::new(&mut buf, SandboxEnv::new(), TraceLimits::default());
        w.line(br#"{"type":"system","subtype":"init"}"#);
        w.finish();
        assert_eq!(lines(&buf).len(), 1);
    }
}
