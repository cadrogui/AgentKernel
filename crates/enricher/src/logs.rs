//! Errores de log: cliente acotado de Loki (`query_range`) y deduplicación determinista.

use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

/// Líneas que se piden a Loki por paquete.
pub const LOKI_LIMIT: u32 = 500;
/// Tope del cuerpo de una respuesta (igual que Prometheus, ADR-0026).
pub const MAX_BODY: usize = 1024 * 1024;
/// Grupos que quedan después de deduplicar.
pub const MAX_GROUPS: usize = 50;
/// Caracteres por línea normalizada.
pub const MAX_LINE_CHARS: usize = 200;

/// Por qué falló una consulta externa. El texto nunca lleva la URL ni el cuerpo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SourceError(pub String);

/// Cliente de la API de Loki: sin redirecciones, con timeout y tope de cuerpo.
#[derive(Debug, Clone)]
pub struct Loki {
    base: String,
    client: reqwest::Client,
}

#[derive(Deserialize)]
struct LokiResponse {
    status: String,
    #[serde(default)]
    data: Option<LokiData>,
}

#[derive(Deserialize)]
struct LokiData {
    #[serde(rename = "resultType")]
    result_type: String,
    #[serde(default)]
    result: Vec<LokiStream>,
}

#[derive(Deserialize)]
struct LokiStream {
    #[serde(default)]
    values: Vec<(String, String)>,
}

impl Loki {
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            base: base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    /// Líneas de `query` entre `start` y `end` (segundos Unix), de la más nueva a la más vieja,
    /// hasta [`LOKI_LIMIT`].
    pub async fn query_range(
        &self,
        query: &str,
        start: i64,
        end: i64,
    ) -> Result<Vec<String>, SourceError> {
        let ns = |s: i64| format!("{s}000000000");
        let fail = |what: &str, e: reqwest::Error| {
            SourceError(if e.is_timeout() {
                "timeout".to_owned()
            } else {
                format!("{what}: {}", e.without_url())
            })
        };
        let mut response = self
            .client
            .get(format!("{}/loki/api/v1/query_range", self.base))
            .query(&[
                ("query", query),
                ("start", &ns(start)),
                ("end", &ns(end)),
                ("limit", &LOKI_LIMIT.to_string()),
                ("direction", "backward"),
            ])
            .send()
            .await
            .map_err(|e| fail("sin respuesta", e))?;
        let status = response.status();
        if !status.is_success() {
            return Err(SourceError(format!("HTTP {}", status.as_u16())));
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_BODY as u64)
        {
            return Err(SourceError("respuesta demasiado grande".into()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| fail("cuerpo ilegible", e))?
        {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(SourceError("respuesta demasiado grande".into()));
            }
            body.extend_from_slice(&chunk);
        }
        // El mensaje de serde puede citar la entrada (L-702): solo un código fijo.
        let parsed: LokiResponse =
            serde_json::from_slice(&body).map_err(|_| SourceError("respuesta inválida".into()))?;
        let data = match parsed.data {
            Some(d) if parsed.status == "success" && d.result_type == "streams" => d,
            _ => return Err(SourceError("respuesta inesperada".into())),
        };
        let mut lines: Vec<(u128, String)> = data
            .result
            .into_iter()
            .flat_map(|s| s.values)
            .map(|(ts, line)| (ts.parse().unwrap_or(0), line))
            .collect();
        lines.sort_by(|a, b| b.0.cmp(&a.0));
        lines.truncate(LOKI_LIMIT as usize);
        Ok(lines.into_iter().map(|(_, line)| line).collect())
    }
}

/// Un grupo de líneas iguales tras normalizar.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LogGroup {
    pub count: u32,
    pub line: String,
}

/// Normaliza una línea ya limpia: espacios colapsados, números → `#`, rachas hex o uuids de 8 o
/// más caracteres con algún dígito → `<hex>`, recortada a [`MAX_LINE_CHARS`].
pub fn normalize(line: &str) -> String {
    let mut out = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if word.is_empty() {
            return;
        }
        let hexish = word.len() >= 8
            && word.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
            && word.chars().any(|c| c.is_ascii_digit());
        if hexish {
            out.push_str("<hex>");
        } else {
            let mut in_digits = false;
            for c in word.chars() {
                if c.is_ascii_digit() {
                    if !in_digits {
                        out.push('#');
                    }
                    in_digits = true;
                } else {
                    out.push(c);
                    in_digits = false;
                }
            }
        }
        word.clear();
    };
    let mut space = false;
    for c in line.trim().chars() {
        if c.is_whitespace() {
            flush(&mut word, &mut out);
            space = true;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        if c.is_ascii_alphanumeric() || c == '-' {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    if out.chars().count() > MAX_LINE_CHARS {
        out = out.chars().take(MAX_LINE_CHARS - 1).collect();
        out.push('…');
    }
    out
}

/// Agrupa líneas ya normalizadas: más frecuentes primero (empate: la que apareció antes) y
/// hasta [`MAX_GROUPS`]. Devuelve también cuántos grupos quedaron afuera.
pub fn dedupe(lines: impl IntoIterator<Item = String>) -> (Vec<LogGroup>, u32) {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<LogGroup> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        match index.get(&line) {
            Some(&i) => groups[i].count += 1,
            None => {
                index.insert(line.clone(), groups.len());
                groups.push(LogGroup { count: 1, line });
            }
        }
    }
    // `sort_by` es estable: el empate conserva el orden de aparición.
    groups.sort_by(|a, b| b.count.cmp(&a.count));
    let dropped = groups.len().saturating_sub(MAX_GROUPS);
    groups.truncate(MAX_GROUPS);
    (groups, u32::try_from(dropped).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variable_parts_are_normalized() {
        assert_eq!(
            normalize("  2026-10-20T10:00:01Z ERROR  req 7f3a9c1e2b4d timeout after 3000ms  "),
            "#-#-#T#:#:#Z ERROR req <hex> timeout after #ms"
        );
        assert_eq!(
            normalize("id=123e4567-e89b-12d3-a456-426614174000 falló"),
            "id=<hex> falló"
        );
        assert!(normalize(&"x".repeat(500)).chars().count() <= MAX_LINE_CHARS);
    }

    /// Criterio 2: 500 líneas de error repetidas quedan en ≤ 50 grupos con contador.
    #[test]
    fn five_hundred_repeated_lines_become_at_most_fifty_groups() {
        let mut raw = Vec::new();
        for i in 0..500 {
            raw.push(match i % 4 {
                0 => format!("ERROR db timeout after {}ms (conn {})", 100 + i, i % 7),
                1 => format!("ERROR upstream 503 for request {:x}{:08x}", i, i * 7919),
                2 => format!("WARN retry {i} of 5"),
                _ => format!(
                    "ERROR distinto número {i} con texto propio {}",
                    "z".repeat(i % 80)
                ),
            });
        }
        let (groups, dropped) = dedupe(raw.iter().map(|l| normalize(l)));
        assert!(groups.len() <= MAX_GROUPS, "{}", groups.len());
        let total: u32 = groups.iter().map(|g| g.count).sum();
        assert!(dropped > 0 || total == 500);
        assert_eq!(groups[0].count, 125, "{groups:?}");
        assert!(groups[0].line.starts_with("ERROR db timeout after #ms"));
        assert!(groups.windows(2).all(|w| w[0].count >= w[1].count));

        let same = vec!["ERROR boom".to_owned(); 500];
        let (groups, dropped) = dedupe(same);
        assert_eq!(
            groups,
            vec![LogGroup {
                count: 500,
                line: "ERROR boom".into()
            }]
        );
        assert_eq!(dropped, 0);
    }
}
