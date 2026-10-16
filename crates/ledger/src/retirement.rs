//! Chequeo de retiro de modelos (E5-S5, ADR-0036 §3): lógica pura, sin red ni LLM. Parsea la
//! fuente oficial de deprecaciones y la cruza con los modelos en uso (tabla de precios y perfiles
//! de los roles). Nunca cambia modelos ni precios: solo produce hallazgos para avisar.

use std::collections::{BTreeMap, BTreeSet};

use chrono::NaiveDate;
use serde::Deserialize;

/// Con esta anticipación o menos el aviso es en tiempo real; con más, va al digest.
pub const REALTIME_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RetirementError {
    #[error("fuente de deprecaciones sin configurar: {0}")]
    NotConfigured(String),
    #[error("formato de la fuente desconocido: {0}")]
    UnknownFormat(String),
}

/// Formatos de fuente que se saben leer. Se fija en `infra/versions.toml` junto con la URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceFormat {
    /// Markdown de `model-deprecations.md` de Anthropic: tabla "Model status" con las columnas
    /// `API model name | Current state | Deprecated | Tentative retirement date`.
    AnthropicModelStatusMdV1,
}

impl SourceFormat {
    pub fn parse(value: &str) -> Result<Self, RetirementError> {
        match value {
            "anthropic-model-status-md-v1" => Ok(Self::AnthropicModelStatusMdV1),
            other => Err(RetirementError::NotConfigured(format!(
                "formato {other:?} no soportado"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceConfig {
    pub url: String,
    pub format: SourceFormat,
}

#[derive(Deserialize)]
struct VersionsFile {
    #[serde(rename = "model-deprecations")]
    model_deprecations: Option<RawSource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    url: String,
    format: String,
}

impl SourceConfig {
    /// Lee la sección `[model-deprecations]` (`url`, `format`) de `infra/versions.toml`.
    pub fn from_versions_toml(source: &str) -> Result<Self, RetirementError> {
        let file: VersionsFile = toml::from_str(source)
            .map_err(|e| RetirementError::NotConfigured(format!("versions.toml: {e}")))?;
        let raw = file.model_deprecations.ok_or_else(|| {
            RetirementError::NotConfigured("falta [model-deprecations] en versions.toml".into())
        })?;
        if raw.url.trim().is_empty() {
            return Err(RetirementError::NotConfigured("url vacía".into()));
        }
        Ok(Self {
            url: raw.url.trim().to_owned(),
            format: SourceFormat::parse(raw.format.trim())?,
        })
    }
}

/// Una fila de la fuente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub model: String,
    pub state: String,
    /// `None` si la fuente no da fecha ("N/A", "To be announced").
    pub retires_on: Option<NaiveDate>,
    /// "Not sooner than": la fecha es un piso, no un anuncio.
    pub tentative: bool,
}

const HEADER: [&str; 4] = [
    "api model name",
    "current state",
    "deprecated",
    "tentative retirement date",
];

pub fn parse_source(format: SourceFormat, text: &str) -> Result<Vec<SourceEntry>, RetirementError> {
    match format {
        SourceFormat::AnthropicModelStatusMdV1 => parse_model_status_md(text),
    }
}

fn cells(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    let inner = line.strip_prefix('|')?.strip_suffix('|')?;
    Some(
        inner
            .split('|')
            .map(|c| c.trim().trim_matches('`').trim().to_owned())
            .collect(),
    )
}

fn parse_model_status_md(text: &str) -> Result<Vec<SourceEntry>, RetirementError> {
    let unknown = |m: String| RetirementError::UnknownFormat(m);
    let mut lines = text.lines();
    lines
        .by_ref()
        .find(|l| {
            cells(l).is_some_and(|c| {
                c.len() == HEADER.len()
                    && c.iter().zip(HEADER).all(|(a, b)| a.eq_ignore_ascii_case(b))
            })
        })
        .ok_or_else(|| unknown("no está la tabla \"Model status\"".into()))?;
    let separator = lines.next().and_then(cells);
    if !separator.is_some_and(|c| {
        c.iter()
            .all(|s| !s.is_empty() && s.chars().all(|ch| matches!(ch, '-' | ':')))
    }) {
        return Err(unknown("la tabla no tiene fila separadora".into()));
    }
    let mut entries = Vec::new();
    for line in lines {
        let Some(row) = cells(line) else { break };
        let [model, state, _deprecated, date] = row.as_slice() else {
            return Err(unknown(format!("fila con {} columnas", row.len())));
        };
        if !model.starts_with("claude-") || model.contains(char::is_whitespace) {
            return Err(unknown(format!("id de modelo inesperado: {model:?}")));
        }
        let (retires_on, tentative) = parse_date_cell(date)
            .ok_or_else(|| unknown(format!("fecha ilegible para {model}: {date:?}")))?;
        entries.push(SourceEntry {
            model: model.clone(),
            state: state.clone(),
            retires_on,
            tentative,
        });
    }
    if entries.is_empty() {
        return Err(unknown("la tabla \"Model status\" está vacía".into()));
    }
    Ok(entries)
}

/// `Some((fecha, tentativa))` si la celda se entiende; `None` si no.
fn parse_date_cell(cell: &str) -> Option<(Option<NaiveDate>, bool)> {
    let lower = cell.to_ascii_lowercase();
    if matches!(lower.as_str(), "n/a" | "to be announced" | "tba") {
        return Some((None, false));
    }
    let (rest, tentative) = match lower.strip_prefix("not sooner than ") {
        Some(_) => (&cell["not sooner than ".len()..], true),
        None => (cell, false),
    };
    let date = NaiveDate::parse_from_str(rest.trim(), "%B %d, %Y")
        .or_else(|_| NaiveDate::parse_from_str(rest.trim(), "%Y-%m-%d"))
        .ok()?;
    Some((Some(date), tentative))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notify {
    Realtime,
    Digest,
}

impl Notify {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Realtime => "realtime",
            Self::Digest => "digest",
        }
    }
}

/// Un modelo en uso con retiro a la vista.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Como lo usa la plataforma (puede ser el alias sin fecha).
    pub model: String,
    /// Como figura en la fuente.
    pub source_model: String,
    pub state: String,
    pub retires_on: NaiveDate,
    pub tentative: bool,
    pub days_left: i64,
    /// `prices` y/o `role:<nombre>`, ordenados.
    pub used_by: Vec<String>,
    pub notify: Notify,
}

/// `model` de la fuente cubre al usado si es el mismo id o si es el alias + `-AAAAMMDD`.
fn covers(source_model: &str, used: &str) -> bool {
    source_model == used
        || source_model.strip_prefix(used).is_some_and(|rest| {
            rest.len() == 9
                && rest.starts_with('-')
                && rest[1..].bytes().all(|b| b.is_ascii_digit())
        })
}

/// Cruza los modelos en uso (`modelo → quién lo usa`) con la fuente. Hay hallazgo si el modelo
/// tiene fecha y además no está activo o faltan [`REALTIME_DAYS`] días o menos: el piso
/// "not sooner than" de un modelo activo y lejano no es un retiro anunciado.
pub fn assess(
    used: &BTreeMap<String, BTreeSet<String>>,
    source: &[SourceEntry],
    today: NaiveDate,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (model, users) in used {
        let Some(entry) = source.iter().find(|e| covers(&e.model, model)) else {
            continue;
        };
        let Some(retires_on) = entry.retires_on else {
            continue;
        };
        let days_left = (retires_on - today).num_days();
        let active = entry.state.eq_ignore_ascii_case("active");
        if active && days_left > REALTIME_DAYS {
            continue;
        }
        findings.push(Finding {
            model: model.clone(),
            source_model: entry.model.clone(),
            state: entry.state.clone(),
            retires_on,
            tentative: entry.tentative,
            days_left,
            used_by: users.iter().cloned().collect(),
            notify: if days_left <= REALTIME_DAYS {
                Notify::Realtime
            } else {
                Notify::Digest
            },
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "intro\n\n\
| API model name             | Current state | Deprecated         | Tentative retirement date          |\n\
| :------------------------- | :------------ | :----------------- | :--------------------------------- |\n\
| claude-opus-5-5            | Active        | N/A                | Not sooner than September 22, 2027 |\n\
| claude-sonnet-4-5-20250929 | Deprecated    | September 30, 2026 | November 30, 2026                  |\n\
| claude-mythos-preview      | Deprecated    | June 9, 2026       | To be announced                    |\n\
| claude-haiku-4-5-20251001  | Active        | N/A                | Not sooner than October 15, 2026   |\n\
\n| Retirement date | Deprecated model | Recommended replacement |\n";

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn used(pairs: &[(&str, &str)]) -> BTreeMap<String, BTreeSet<String>> {
        let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (m, u) in pairs {
            map.entry((*m).into()).or_default().insert((*u).into());
        }
        map
    }

    #[test]
    fn parses_the_model_status_table() {
        let entries = parse_source(SourceFormat::AnthropicModelStatusMdV1, SOURCE).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[3].retires_on, Some(day("2026-10-15")));
        assert!(entries[3].tentative);
        assert_eq!(entries[2].retires_on, None);
    }

    #[test]
    fn unknown_formats_are_errors_not_empty_results() {
        for text in [
            "",
            "<html>cambió todo</html>",
            "| API model name | Current state | Deprecated | Tentative retirement date |\n|---|---|---|---|\n",
            "| API model name | Current state | Deprecated | Tentative retirement date |\n|---|---|---|---|\n| claude-x | Active | N/A | pronto |\n",
        ] {
            assert!(matches!(
                parse_source(SourceFormat::AnthropicModelStatusMdV1, text),
                Err(RetirementError::UnknownFormat(_))
            ));
        }
    }

    #[test]
    fn alias_matches_dated_id_and_far_active_models_are_skipped() {
        let source = parse_source(SourceFormat::AnthropicModelStatusMdV1, SOURCE).unwrap();
        let used = used(&[
            ("claude-haiku-4-5", "prices"),
            ("claude-haiku-4-5", "role:dev"),
            ("claude-opus-5-5", "prices"),
            ("claude-sonnet-4-5-20250929", "role:sre"),
            ("claude-haiku-4-5-20251", "prices"),
        ]);
        let findings = assess(&used, &source, day("2026-10-01"));
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].model, "claude-haiku-4-5");
        assert_eq!(findings[0].source_model, "claude-haiku-4-5-20251001");
        assert_eq!(findings[0].days_left, 14);
        assert_eq!(findings[0].notify, Notify::Realtime);
        assert_eq!(findings[0].used_by, ["prices", "role:dev"]);
        assert_eq!(findings[1].notify, Notify::Digest);
    }

    #[test]
    fn source_config_comes_from_versions_toml() {
        let ok = "[tools]\nrtk = \"1\"\n[model-deprecations]\nurl = \"https://x/y.md\"\nformat = \"anthropic-model-status-md-v1\"\n";
        assert_eq!(
            SourceConfig::from_versions_toml(ok).unwrap().format,
            SourceFormat::AnthropicModelStatusMdV1
        );
        assert!(SourceConfig::from_versions_toml("[tools]\n").is_err());
        assert!(
            SourceConfig::from_versions_toml(
                "[model-deprecations]\nurl = \"u\"\nformat = \"html\"\n"
            )
            .is_err()
        );
    }

    /// D11: el `infra/versions.toml` del repo configura la fuente oficial.
    #[test]
    fn the_pinned_versions_file_configures_the_official_source() {
        let config =
            SourceConfig::from_versions_toml(include_str!("../../../infra/versions.toml")).unwrap();
        assert_eq!(config.format, SourceFormat::AnthropicModelStatusMdV1);
        assert_eq!(
            config.url,
            "https://platform.claude.com/docs/en/about-claude/model-deprecations.md"
        );
    }
}
