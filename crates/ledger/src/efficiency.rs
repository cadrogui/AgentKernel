//! Métricas de eficiencia (E5-S4, ADR-0056): derivados puros de los contadores por rol que da
//! la función SQL `role_efficiency`, y el payload del digest diario. Sin reloj, sin red y sin
//! LLM: la plantilla del canal arma el texto con estos números.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

/// Kind del evento del digest diario (fuente `internal`, uno por tenant y día UTC cerrado).
pub const DAILY_DIGEST_KIND: &str = "efficiency.daily";

/// Roles listados en el payload del digest; el resto se suma en `other_roles`.
pub const DIGEST_MAX_ROLES: usize = 20;

/// Tokens ponderados por issue entregado (división entera, ADR-0010). `None` sin entregas.
pub fn per_delivered_issue(weighted_tokens: u64, delivered_issues: u64) -> Option<u64> {
    weighted_tokens.checked_div(delivered_issues)
}

/// Lectura de cache sobre todo el prompt (entrada + escritura + lectura), la misma fórmula que
/// `cache_hit_ratio{role}` del decorador de telemetría. `None` sin prompt medido.
pub fn cache_hit_ratio(cache_read_tokens: u64, prompt_tokens: u64) -> Option<f64> {
    if prompt_tokens == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let ratio = cache_read_tokens.min(prompt_tokens) as f64 / prompt_tokens as f64;
    Some(ratio)
}

/// Contadores de un rol (o del total) en una ventana, ya validados como no negativos.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub weighted_tokens: u64,
    pub prompt_tokens: u64,
    pub cache_read_tokens: u64,
    pub rtk_bytes_saved: u64,
    pub delivered_issues: u64,
    pub runs: u64,
    pub runs_without_progress: u64,
    pub wakes_idle: u64,
}

impl Counters {
    pub fn add(&mut self, other: &Self) {
        self.weighted_tokens = self.weighted_tokens.saturating_add(other.weighted_tokens);
        self.prompt_tokens = self.prompt_tokens.saturating_add(other.prompt_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.rtk_bytes_saved = self.rtk_bytes_saved.saturating_add(other.rtk_bytes_saved);
        self.delivered_issues = self.delivered_issues.saturating_add(other.delivered_issues);
        self.runs = self.runs.saturating_add(other.runs);
        self.runs_without_progress = self
            .runs_without_progress
            .saturating_add(other.runs_without_progress);
        self.wakes_idle = self.wakes_idle.saturating_add(other.wakes_idle);
    }

    pub fn per_delivered_issue(&self) -> Option<u64> {
        per_delivered_issue(self.weighted_tokens, self.delivered_issues)
    }

    pub fn cache_hit_ratio(&self) -> Option<f64> {
        cache_hit_ratio(self.cache_read_tokens, self.prompt_tokens)
    }
}

/// Una fila del digest: contadores más los derivados, para que el canal no calcule nada.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DigestRow {
    #[serde(flatten)]
    pub counters: Counters,
    pub weighted_tokens_per_delivered_issue: Option<u64>,
    pub cache_hit_ratio: Option<f64>,
}

impl From<Counters> for DigestRow {
    fn from(counters: Counters) -> Self {
        Self {
            weighted_tokens_per_delivered_issue: counters.per_delivered_issue(),
            cache_hit_ratio: counters.cache_hit_ratio(),
            counters,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DigestRole {
    pub role: String,
    #[serde(flatten)]
    pub row: DigestRow,
}

/// Payload de `efficiency.daily`: el día UTC cerrado, el total y hasta [`DIGEST_MAX_ROLES`]
/// roles (los de más tokens ponderados primero; empate por nombre).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DailyDigest {
    pub day: NaiveDate,
    pub total: DigestRow,
    pub roles: Vec<DigestRole>,
    /// Roles con actividad que no entraron en `roles`.
    pub other_roles: u64,
}

impl DailyDigest {
    pub fn build(day: NaiveDate, roles: Vec<(String, Counters)>) -> Self {
        let mut total = Counters::default();
        for (_, c) in &roles {
            total.add(c);
        }
        let mut roles = roles;
        roles.sort_by(|a, b| {
            b.1.weighted_tokens
                .cmp(&a.1.weighted_tokens)
                .then_with(|| a.0.cmp(&b.0))
        });
        let other_roles = u64::try_from(roles.len().saturating_sub(DIGEST_MAX_ROLES)).unwrap_or(0);
        roles.truncate(DIGEST_MAX_ROLES);
        Self {
            day,
            total: total.into(),
            roles: roles
                .into_iter()
                .map(|(role, c)| DigestRole {
                    role,
                    row: c.into(),
                })
                .collect(),
            other_roles,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_delivered_issues_and_four_million_tokens_is_400k_per_issue() {
        assert_eq!(per_delivered_issue(4_000_000, 10), Some(400_000));
        assert_eq!(per_delivered_issue(4_000_000, 0), None);
        assert_eq!(per_delivered_issue(7, 2), Some(3));
    }

    #[test]
    fn cache_ratio_is_read_over_the_whole_prompt() {
        assert_eq!(cache_hit_ratio(0, 0), None);
        assert_eq!(cache_hit_ratio(750, 1000), Some(0.75));
        assert_eq!(cache_hit_ratio(5000, 1000), Some(1.0), "acotado a 1");
    }

    #[test]
    fn the_digest_sums_every_role_and_lists_the_heaviest_first() {
        let c = |weighted: u64, delivered: u64| Counters {
            weighted_tokens: weighted,
            prompt_tokens: 100,
            cache_read_tokens: 50,
            delivered_issues: delivered,
            runs: 1,
            ..Counters::default()
        };
        let mut roles: Vec<(String, Counters)> =
            (0..25).map(|i| (format!("r{i:02}"), c(i, 0))).collect();
        roles.push(("dev".into(), c(4_000_000, 10)));
        let digest = DailyDigest::build(NaiveDate::from_ymd_opt(2026, 10, 17).unwrap(), roles);
        assert_eq!(digest.roles.len(), DIGEST_MAX_ROLES);
        assert_eq!(digest.other_roles, 6);
        assert_eq!(digest.roles[0].role, "dev");
        assert_eq!(
            digest.roles[0].row.weighted_tokens_per_delivered_issue,
            Some(400_000)
        );
        assert_eq!(digest.total.counters.runs, 26);
        assert_eq!(digest.total.counters.delivered_issues, 10);
        assert_eq!(digest.total.cache_hit_ratio, Some(0.5));
        let json = serde_json::to_value(&digest).unwrap();
        assert_eq!(json["day"], "2026-10-17");
        assert_eq!(json["total"]["weighted_tokens"], 4_000_300);
        assert_eq!(json["roles"][0]["role"], "dev");
        assert_eq!(json["roles"][0]["wakes_idle"], 0);
    }
}
