//! Digest diario de eficiencia (E5-S4, ADR-0056). Una pasada SQL por tenant sobre el día UTC
//! cerrado (`role_efficiency`) y un evento `efficiency.daily` con las cifras; el canal lo
//! convierte en mensaje con una plantilla. Sin LLM (invariante 1): mandar el digest no deja
//! ningún asiento en el ledger. No despierta agentes (la tabla de ruteo lo ignora).

use ak_domain::TenantId;
use ak_ledger::efficiency::{Counters, DAILY_DIGEST_KIND, DailyDigest};
use ak_store::events::AppendOutcome;
use ak_store::reports::{self, RoleEfficiency};
use chrono::{DateTime, Days, NaiveDate, Utc};

use crate::{Scheduler, SchedulerError, emit_internal};

/// Lo que hizo una pasada del digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DigestReport {
    pub day: Option<NaiveDate>,
    /// Tenants con un `efficiency.daily` nuevo.
    pub emitted: Vec<TenantId>,
    /// Tenants que ya lo tenían (otro server, otra pasada del mismo día).
    pub duplicates: usize,
}

fn counters(r: &RoleEfficiency) -> Counters {
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    Counters {
        weighted_tokens: n(r.weighted_tokens),
        prompt_tokens: n(r.prompt_tokens),
        cache_read_tokens: n(r.cache_read_tokens),
        rtk_bytes_saved: n(r.rtk_bytes_saved),
        delivered_issues: n(r.delivered_issues),
        runs: n(r.runs),
        runs_without_progress: n(r.runs_without_progress),
        wakes_idle: n(r.wakes_idle),
    }
}

fn day_bounds(day: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let since = day.and_hms_opt(0, 0, 0)?.and_utc();
    let until = day
        .checked_add_days(Days::new(1))?
        .and_hms_opt(0, 0, 0)?
        .and_utc();
    Some((since, until))
}

impl Scheduler {
    /// Digest del último día UTC cerrado según el reloj del scheduler. Idempotente por
    /// `(tenant, día)`: se puede llamar en cada tick. Tras una caída solo cubre el día anterior;
    /// los perdidos no se recuperan (ADR-0034 §3).
    pub async fn emit_efficiency_digest(&self) -> Result<DigestReport, SchedulerError> {
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        drop(conn);
        match now.date_naive().checked_sub_days(Days::new(1)) {
            Some(day) => self.emit_efficiency_digest_for(day).await,
            None => Ok(DigestReport::default()),
        }
    }

    /// Un `efficiency.daily` por tenant con actividad en `day` (UTC). Los tenants sin actividad
    /// no reciben digest.
    pub async fn emit_efficiency_digest_for(
        &self,
        day: NaiveDate,
    ) -> Result<DigestReport, SchedulerError> {
        let mut report = DigestReport {
            day: Some(day),
            ..DigestReport::default()
        };
        let Some((since, until)) = day_bounds(day) else {
            return Ok(report);
        };
        let mut conn = self.pool.acquire().await?;
        let now = self.now(&mut conn).await?;
        for tenant in reports::tenants_with_activity(&mut conn, since, until).await? {
            let rows = reports::role_efficiency(&mut conn, tenant, Some(since), until).await?;
            if rows.is_empty() {
                continue;
            }
            let digest = DailyDigest::build(
                day,
                rows.iter().map(|r| (r.role.clone(), counters(r))).collect(),
            );
            let outcome = emit_internal(
                &mut conn,
                tenant,
                DAILY_DIGEST_KIND,
                Some(format!("{DAILY_DIGEST_KIND}:{day}")),
                None,
                now,
                serde_json::to_value(&digest)?,
                format!("internal:efficiency/{day}"),
            )
            .await?;
            match outcome {
                AppendOutcome::Inserted { .. } => report.emitted.push(tenant),
                AppendOutcome::Duplicate { .. } => report.duplicates += 1,
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_is_the_utc_calendar_day() {
        let day = NaiveDate::from_ymd_opt(2026, 12, 31).unwrap();
        let (since, until) = day_bounds(day).unwrap();
        assert_eq!(since.to_rfc3339(), "2026-12-31T00:00:00+00:00");
        assert_eq!(until.to_rfc3339(), "2027-01-01T00:00:00+00:00");
    }
}
