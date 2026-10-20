//! Diagnóstico de cache (E10-S4, ADR-0064): por qué una corrida no aprovechó el cache, con datos
//! del ledger y de `runs`, sin LLM (invariante 1). Los hechos salen de SQL
//! ([`run_facts`], [`recent_measured_runs`]); la decisión ([`diagnose`], [`degraded_streak`]) es
//! pura: sin base, sin reloj.

use ak_domain::{PrefixDivergence, PrefixSpan, RunId, TenantId, first_divergence};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Row};

use crate::LedgerError;
use crate::efficiency::cache_hit_ratio;

/// Kind del aviso de cache degradado de un rol (fuente `internal`).
pub const DEGRADED_KIND: &str = "cache.degraded";
/// Corridas medidas seguidas bajo el umbral que disparan el aviso.
pub const DEGRADED_WINDOW: usize = 3;
/// Corridas medidas que se miran hacia atrás: una racha de este largo o más ya no se evalúa
/// (tope duro, ADR-0034 §7; el aviso salió al llegar a [`DEGRADED_WINDOW`]).
pub const DEGRADED_LOOKBACK: usize = 10;
/// TTL que dura una escritura de cache sin `1h` (ADR-0051).
const WRITE_TTL_DEFAULT_SECS: u32 = 300;

/// Instantánea de un prefijo guardada en `context_prefixes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixRecord {
    pub hash: String,
    pub body: String,
    pub spans: Vec<PrefixSpan>,
}

/// Suma de los asientos de una corrida.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheUsage {
    pub entries: u64,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
}

impl CacheUsage {
    pub fn prompt_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.cache_read_tokens)
    }
}

/// La corrida inmediata anterior del mismo rol y tenant que registró su prefijo y llegó al
/// modelo (un asiento con prompt > 0): una que falló antes no escribió el cache (L-770).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousRoleRun {
    pub run_id: RunId,
    pub profile: Option<String>,
    pub l0_hash: Option<String>,
    pub prefix_hash: String,
    /// Huella del plan de herramientas (`runs.tools_fingerprint`, H28); `None` si es anterior.
    pub tools_fingerprint: Option<String>,
    /// Segundos entre su fin y el inicio de esta. `None` si seguía en curso o se solapó.
    pub gap_secs: Option<i64>,
    /// Asentó escritura de cache `1h` (el TTL efectivo es 1 h; si no, 5 min, ADR-0051).
    pub wrote_1h: bool,
    pub prefix: Option<PrefixRecord>,
}

/// Hechos de una corrida para el diagnóstico.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCacheFacts {
    pub run_id: RunId,
    pub role: String,
    pub profile: Option<String>,
    pub l0_hash: Option<String>,
    pub prefix_hash: Option<String>,
    pub tools_fingerprint: Option<String>,
    pub prefix: Option<PrefixRecord>,
    pub l0_drift: Option<PrefixDivergence>,
    pub wake_mode: Option<String>,
    pub wake_reason: Option<String>,
    pub usage: CacheUsage,
    /// `role_cache_ttl_secs(rol)` (ADR-0041).
    pub role_ttl_secs: u32,
    pub previous: Option<PreviousRoleRun>,
}

/// Una causa por la que el cache no pegó (o no se pudo medir).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CacheMissReason {
    /// Sin asientos o con prompt 0: no se midió (L-482).
    NotMeasured,
    /// La compilación detectó deriva de L0 y la corrida no llegó al modelo.
    L0Drift {
        offset: u32,
        section: Option<String>,
    },
    /// Ninguna corrida anterior del rol escribió el prefijo.
    RoleCold,
    /// La anterior terminó hace más que el TTL efectivo.
    TtlExpired { gap_secs: i64, ttl_secs: u32 },
    /// Otra huella del plan de herramientas que la anterior (`subset`, `loaded` o la capacidad de
    /// búsqueda del perfil): las definiciones van antes del system prompt, así que nada pega.
    ToolsChanged { previous_run: RunId },
    /// Otro L0 que la anterior; el diff si están las dos instantáneas.
    L0Changed {
        previous_run: RunId,
        divergence: Option<PrefixDivergence>,
    },
    /// Mismo L0, otro prefijo (cambió L1: otro proyecto).
    PrefixChanged {
        previous_run: RunId,
        divergence: Option<PrefixDivergence>,
    },
    /// La anterior usó otro perfil: el cache no viaja.
    ProfileChanged { previous: String, current: String },
    /// Sesión nueva (`wake_mode = fresh`): la conversación no se reanudó (ADR-0051).
    NewSession { wake_reason: String },
}

/// Resultado del diagnóstico de una corrida.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheDiagnosis {
    pub run_id: RunId,
    pub role: String,
    /// Lectura de cache sobre todo el prompt; `None` si no se midió.
    pub cache_hit_ratio: Option<f64>,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub previous_run: Option<RunId>,
    /// TTL efectivo contra la anterior (mínimo entre el del rol y el que escribió la anterior).
    pub ttl_secs: u32,
    /// Causas en orden fijo; vacío si con estos datos el prefijo debería haber pegado.
    pub reasons: Vec<CacheMissReason>,
}

/// Decide las causas a partir de los hechos. Lista todas las que aplican, en el orden de la
/// tabla de ADR-0064.
pub fn diagnose(facts: &RunCacheFacts) -> CacheDiagnosis {
    let usage = facts.usage;
    let ratio = cache_hit_ratio(usage.cache_read_tokens, usage.prompt_tokens());
    let ttl_secs = match &facts.previous {
        Some(p) if p.wrote_1h => facts.role_ttl_secs,
        _ => facts.role_ttl_secs.min(WRITE_TTL_DEFAULT_SECS),
    };
    let mut reasons = Vec::new();
    if usage.entries == 0 || ratio.is_none() {
        reasons.push(CacheMissReason::NotMeasured);
    }
    if let Some(drift) = &facts.l0_drift {
        reasons.push(CacheMissReason::L0Drift {
            offset: drift.offset,
            section: drift.section.clone(),
        });
    }
    match &facts.previous {
        None => reasons.push(CacheMissReason::RoleCold),
        Some(prev) => {
            if let Some(gap) = prev.gap_secs
                && gap > i64::from(ttl_secs)
            {
                reasons.push(CacheMissReason::TtlExpired {
                    gap_secs: gap,
                    ttl_secs,
                });
            }
            if let (Some(old), Some(new)) = (&prev.tools_fingerprint, &facts.tools_fingerprint)
                && old != new
            {
                reasons.push(CacheMissReason::ToolsChanged {
                    previous_run: prev.run_id,
                });
            }
            let divergence = || match (&prev.prefix, &facts.prefix) {
                (Some(old), Some(new)) => first_divergence(
                    old.body.as_bytes(),
                    &old.spans,
                    new.body.as_bytes(),
                    &new.spans,
                ),
                _ => None,
            };
            if let Some(l0) = &facts.l0_hash
                && prev.l0_hash.as_ref().is_some_and(|p| p != l0)
            {
                reasons.push(CacheMissReason::L0Changed {
                    previous_run: prev.run_id,
                    divergence: divergence(),
                });
            } else if let Some(prefix) = &facts.prefix_hash
                && *prefix != prev.prefix_hash
            {
                reasons.push(CacheMissReason::PrefixChanged {
                    previous_run: prev.run_id,
                    divergence: divergence(),
                });
            }
            if let (Some(old), Some(new)) = (&prev.profile, &facts.profile)
                && old != new
            {
                reasons.push(CacheMissReason::ProfileChanged {
                    previous: old.clone(),
                    current: new.clone(),
                });
            }
        }
    }
    if facts.wake_mode.as_deref() == Some("fresh") {
        reasons.push(CacheMissReason::NewSession {
            wake_reason: facts.wake_reason.clone().unwrap_or_default(),
        });
    }
    CacheDiagnosis {
        run_id: facts.run_id,
        role: facts.role.clone(),
        cache_hit_ratio: ratio,
        input_tokens: usage.input_tokens,
        cache_write_tokens: usage.cache_write_tokens,
        cache_read_tokens: usage.cache_read_tokens,
        previous_run: facts.previous.as_ref().map(|p| p.run_id),
        ttl_secs,
        reasons,
    }
}

/// Una corrida medida (prompt > 0) del rol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredRun {
    pub run_id: RunId,
    pub prompt_tokens: u64,
    pub cache_read_tokens: u64,
}

impl MeasuredRun {
    pub fn cache_hit_ratio(&self) -> Option<f64> {
        cache_hit_ratio(self.cache_read_tokens, self.prompt_tokens)
    }

    /// `lectura / prompt < pct / 100`, en enteros.
    pub fn below(&self, threshold_pct: u8) -> bool {
        u128::from(self.cache_read_tokens.min(self.prompt_tokens)) * 100
            < u128::from(threshold_pct) * u128::from(self.prompt_tokens)
    }
}

/// Largo de la racha de corridas bajo el umbral, desde la más reciente (`runs` va de la más
/// nueva a la más vieja), si merece aviso: entre [`DEGRADED_WINDOW`] y [`DEGRADED_LOOKBACK`]
/// (excluido). La racha se identifica por su corrida más vieja, que no cambia mientras crece.
pub fn degraded_streak(runs: &[MeasuredRun], threshold_pct: u8) -> Option<usize> {
    let streak = runs.iter().take_while(|r| r.below(threshold_pct)).count();
    (DEGRADED_WINDOW..DEGRADED_LOOKBACK)
        .contains(&streak)
        .then_some(streak)
}

/// Las últimas [`DEGRADED_LOOKBACK`] corridas medidas del `(tenant, rol)`, de la más nueva a la
/// más vieja (por `started_at`). Mira las últimas 50 terminadas: una corrida sin asiento (falla
/// de infraestructura) no cuenta.
pub async fn recent_measured_runs(
    conn: &mut PgConnection,
    tenant: TenantId,
    role: &str,
) -> Result<Vec<MeasuredRun>, LedgerError> {
    let rows = sqlx::query(
        "WITH recent AS (
             SELECT id, started_at FROM runs
             WHERE tenant_id = $1 AND role = $2 AND ended_at IS NOT NULL
             ORDER BY started_at DESC, id DESC LIMIT 50
         )
         SELECT r.id,
                sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens)::bigint AS prompt,
                sum(le.cache_read_tokens)::bigint AS cache_read
         FROM recent r JOIN ledger_entries le ON le.run_id = r.id
         GROUP BY r.id, r.started_at
         HAVING sum(le.input_tokens + le.cache_write_tokens + le.cache_read_tokens) > 0
         ORDER BY r.started_at DESC, r.id DESC
         LIMIT $3",
    )
    .bind(tenant.as_uuid())
    .bind(role)
    .bind(i64::try_from(DEGRADED_LOOKBACK).unwrap_or(10))
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(MeasuredRun {
                run_id: RunId::from_uuid(row.try_get("id")?),
                prompt_tokens: non_negative(row.try_get("prompt")?)?,
                cache_read_tokens: non_negative(row.try_get("cache_read")?)?,
            })
        })
        .collect()
}

fn non_negative(v: i64) -> Result<u64, LedgerError> {
    u64::try_from(v).map_err(|_| LedgerError::OutOfRange("tokens negativos"))
}

fn spans_from(text: &str) -> Result<Vec<PrefixSpan>, LedgerError> {
    serde_json::from_str(text).map_err(|_| LedgerError::OutOfRange("context_prefixes.spans"))
}

async fn prefix_record(
    conn: &mut PgConnection,
    tenant: TenantId,
    hash: &str,
) -> Result<Option<PrefixRecord>, LedgerError> {
    let row = sqlx::query(
        "SELECT body, spans::text AS spans FROM context_prefixes
         WHERE tenant_id = $1 AND hash = $2",
    )
    .bind(tenant.as_uuid())
    .bind(hash)
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        Ok(PrefixRecord {
            hash: hash.to_owned(),
            body: row.try_get("body")?,
            spans: spans_from(&row.try_get::<String, _>("spans")?)?,
        })
    })
    .transpose()
}

/// Hechos de una corrida del tenant; `None` si no existe o es de otro tenant.
pub async fn run_facts(
    conn: &mut PgConnection,
    tenant: TenantId,
    run: RunId,
) -> Result<Option<RunCacheFacts>, LedgerError> {
    let Some(row) = sqlx::query(
        "SELECT r.role, r.profile->>'name' AS profile, r.l0_hash, r.prefix_hash,
                r.tools_fingerprint,
                r.l0_drift::text AS l0_drift, r.wake_mode, r.wake_reason, r.started_at,
                role_cache_ttl_secs(r.role) AS ttl,
                (SELECT count(*) FROM ledger_entries le WHERE le.run_id = r.id) AS entries,
                (SELECT COALESCE(sum(le.input_tokens), 0)::bigint
                   FROM ledger_entries le WHERE le.run_id = r.id) AS input,
                (SELECT COALESCE(sum(le.cache_write_tokens), 0)::bigint
                   FROM ledger_entries le WHERE le.run_id = r.id) AS cache_write,
                (SELECT COALESCE(sum(le.cache_read_tokens), 0)::bigint
                   FROM ledger_entries le WHERE le.run_id = r.id) AS cache_read
         FROM runs r WHERE r.id = $1 AND r.tenant_id = $2",
    )
    .bind(run.as_uuid())
    .bind(tenant.as_uuid())
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let role: String = row.try_get("role")?;
    let started_at: chrono::DateTime<chrono::Utc> = row.try_get("started_at")?;
    let prefix_hash: Option<String> = row.try_get("prefix_hash")?;
    let l0_drift = row
        .try_get::<Option<String>, _>("l0_drift")?
        .map(|text| {
            serde_json::from_str::<PrefixDivergence>(&text)
                .map_err(|_| LedgerError::OutOfRange("runs.l0_drift"))
        })
        .transpose()?;
    let usage = CacheUsage {
        entries: non_negative(row.try_get("entries")?)?,
        input_tokens: non_negative(row.try_get("input")?)?,
        cache_write_tokens: non_negative(row.try_get("cache_write")?)?,
        cache_read_tokens: non_negative(row.try_get("cache_read")?)?,
    };
    let role_ttl_secs = u32::try_from(row.try_get::<i32, _>("ttl")?).unwrap_or(0);
    let previous = sqlx::query(
        "SELECT p.id, p.profile->>'name' AS profile, p.l0_hash, p.prefix_hash,
                p.tools_fingerprint,
                CASE WHEN p.ended_at IS NULL OR p.ended_at > $4 THEN NULL
                     ELSE floor(EXTRACT(EPOCH FROM ($4 - p.ended_at)))::bigint END AS gap,
                EXISTS (SELECT 1 FROM ledger_entries le
                        WHERE le.run_id = p.id AND le.cache_write_ttl = '1h') AS wrote_1h
         FROM runs p
         WHERE p.tenant_id = $1 AND p.role = $2 AND p.prefix_hash IS NOT NULL AND p.id <> $3
           AND (p.started_at, p.id) < ($4, $3)
           AND EXISTS (SELECT 1 FROM ledger_entries le WHERE le.run_id = p.id
                       AND le.input_tokens + le.cache_write_tokens + le.cache_read_tokens > 0)
         ORDER BY p.started_at DESC, p.id DESC
         LIMIT 1",
    )
    .bind(tenant.as_uuid())
    .bind(&role)
    .bind(run.as_uuid())
    .bind(started_at)
    .fetch_optional(&mut *conn)
    .await?;
    let mut previous = match previous {
        Some(p) => Some(PreviousRoleRun {
            run_id: RunId::from_uuid(p.try_get("id")?),
            profile: p.try_get("profile")?,
            l0_hash: p.try_get("l0_hash")?,
            prefix_hash: p.try_get("prefix_hash")?,
            tools_fingerprint: p.try_get("tools_fingerprint")?,
            gap_secs: p.try_get("gap")?,
            wrote_1h: p.try_get("wrote_1h")?,
            prefix: None,
        }),
        None => None,
    };
    // Las instantáneas solo hacen falta si los prefijos difieren.
    let mut prefix = None;
    if let (Some(prev), Some(hash)) = (previous.as_mut(), prefix_hash.as_deref())
        && prev.prefix_hash != hash
    {
        prefix = prefix_record(conn, tenant, hash).await?;
        prev.prefix = prefix_record(conn, tenant, &prev.prefix_hash.clone()).await?;
    }
    Ok(Some(RunCacheFacts {
        run_id: run,
        role,
        profile: row.try_get("profile")?,
        l0_hash: row.try_get("l0_hash")?,
        prefix_hash,
        tools_fingerprint: row.try_get("tools_fingerprint")?,
        prefix,
        l0_drift,
        wake_mode: row.try_get("wake_mode")?,
        wake_reason: row.try_get("wake_reason")?,
        usage,
        role_ttl_secs,
        previous,
    }))
}

#[cfg(test)]
mod tests {
    use ak_domain::PrefixLayer;
    use uuid::Uuid;

    use super::*;

    fn id(n: u128) -> RunId {
        RunId::from_uuid(Uuid::from_u128(n))
    }

    fn span(section: &str, start: u32, end: u32) -> PrefixSpan {
        PrefixSpan {
            layer: PrefixLayer::L0,
            section: section.to_owned(),
            start,
            end,
        }
    }

    fn record(hash: &str, body: &str) -> PrefixRecord {
        PrefixRecord {
            hash: hash.to_owned(),
            body: body.to_owned(),
            spans: vec![
                span("identity", 0, 4),
                span("charter", 6, body.len() as u32),
            ],
        }
    }

    fn previous() -> PreviousRoleRun {
        PreviousRoleRun {
            run_id: id(1),
            profile: Some("p".into()),
            l0_hash: Some("a".repeat(64)),
            prefix_hash: "c".repeat(64),
            tools_fingerprint: Some("e".repeat(64)),
            gap_secs: Some(10),
            wrote_1h: false,
            prefix: None,
        }
    }

    fn facts() -> RunCacheFacts {
        RunCacheFacts {
            run_id: id(2),
            role: "dev".into(),
            profile: Some("p".into()),
            l0_hash: Some("a".repeat(64)),
            prefix_hash: Some("c".repeat(64)),
            tools_fingerprint: Some("e".repeat(64)),
            prefix: None,
            l0_drift: None,
            wake_mode: Some("resume".into()),
            wake_reason: Some("warm_same_task".into()),
            usage: CacheUsage {
                entries: 1,
                input_tokens: 10,
                cache_write_tokens: 0,
                cache_read_tokens: 90,
            },
            role_ttl_secs: 3600,
            previous: Some(previous()),
        }
    }

    fn reasons(f: &RunCacheFacts) -> Vec<&'static str> {
        diagnose(f)
            .reasons
            .iter()
            .map(|r| match r {
                CacheMissReason::NotMeasured => "not_measured",
                CacheMissReason::L0Drift { .. } => "l0_drift",
                CacheMissReason::RoleCold => "role_cold",
                CacheMissReason::TtlExpired { .. } => "ttl_expired",
                CacheMissReason::ToolsChanged { .. } => "tools_changed",
                CacheMissReason::L0Changed { .. } => "l0_changed",
                CacheMissReason::PrefixChanged { .. } => "prefix_changed",
                CacheMissReason::ProfileChanged { .. } => "profile_changed",
                CacheMissReason::NewSession { .. } => "new_session",
            })
            .collect()
    }

    #[test]
    fn a_warm_resumed_run_with_the_same_prefix_has_no_reasons() {
        let d = diagnose(&facts());
        assert_eq!(d.reasons, []);
        assert_eq!(d.cache_hit_ratio, Some(0.9));
        assert_eq!(d.previous_run, Some(id(1)));
        assert_eq!(d.ttl_secs, 300, "sin escritura 1h el TTL efectivo es 5 min");
    }

    #[test]
    fn each_cause_is_reported_in_order() {
        let mut f = facts();
        f.usage = CacheUsage::default();
        f.previous = None;
        f.wake_mode = Some("fresh".into());
        f.wake_reason = Some("first_run".into());
        assert_eq!(reasons(&f), ["not_measured", "role_cold", "new_session"]);

        let mut f = facts();
        f.previous.as_mut().unwrap().gap_secs = Some(301);
        assert_eq!(reasons(&f), ["ttl_expired"]);
        f.previous.as_mut().unwrap().wrote_1h = true;
        assert_eq!(
            reasons(&f),
            Vec::<&str>::new(),
            "con escritura 1h el TTL es el del rol"
        );
        f.previous.as_mut().unwrap().gap_secs = None;
        assert_eq!(
            reasons(&f),
            Vec::<&str>::new(),
            "anterior en curso: caliente"
        );

        let mut f = facts();
        f.previous.as_mut().unwrap().profile = Some("q".into());
        f.prefix_hash = Some("d".repeat(64));
        assert_eq!(reasons(&f), ["prefix_changed", "profile_changed"]);
        f.l0_hash = Some("b".repeat(64));
        assert_eq!(reasons(&f), ["l0_changed", "profile_changed"]);

        let mut f = facts();
        f.tools_fingerprint = Some("f".repeat(64));
        f.l0_hash = Some("b".repeat(64));
        f.previous.as_mut().unwrap().gap_secs = Some(301);
        assert_eq!(reasons(&f), ["ttl_expired", "tools_changed", "l0_changed"]);
        f.previous.as_mut().unwrap().tools_fingerprint = None;
        assert_eq!(
            reasons(&f),
            ["ttl_expired", "l0_changed"],
            "una anterior sin huella no se compara"
        );

        let mut f = facts();
        f.l0_drift = Some(PrefixDivergence {
            offset: 7,
            layer: Some(PrefixLayer::L0),
            section: Some("charter".into()),
        });
        assert_eq!(reasons(&f), ["l0_drift"]);
    }

    #[test]
    fn l0_change_carries_the_offset_and_the_section() {
        let mut f = facts();
        f.l0_hash = Some("b".repeat(64));
        f.prefix_hash = Some("d".repeat(64));
        f.prefix = Some(record(&"d".repeat(64), "IDEN\n\ncharter 10:05"));
        f.previous.as_mut().unwrap().prefix =
            Some(record(&"c".repeat(64), "IDEN\n\ncharter 10:00"));
        let d = diagnose(&f);
        let CacheMissReason::L0Changed {
            previous_run,
            divergence: Some(div),
        } = &d.reasons[0]
        else {
            panic!("{:?}", d.reasons);
        };
        assert_eq!(*previous_run, id(1));
        assert_eq!(div.offset, 18);
        assert_eq!(div.section.as_deref(), Some("charter"));
    }

    fn measured(n: u128, read: u64) -> MeasuredRun {
        MeasuredRun {
            run_id: id(n),
            prompt_tokens: 100,
            cache_read_tokens: read,
        }
    }

    #[test]
    fn three_runs_below_the_threshold_open_a_streak_once() {
        let low = |n| measured(n, 10);
        let high = |n| measured(n, 90);
        assert_eq!(degraded_streak(&[low(3), low(2), high(1)], 50), None);
        assert_eq!(degraded_streak(&[low(3), low(2), low(1)], 50), Some(3));
        assert_eq!(
            degraded_streak(&[low(4), low(3), low(2), low(1)], 50),
            Some(4)
        );
        assert_eq!(
            degraded_streak(&[high(4), low(3), low(2), low(1)], 50),
            None
        );
        let ten: Vec<_> = (0..10).map(low).collect();
        assert_eq!(degraded_streak(&ten, 50), None, "tope duro de la racha");
        // Justo en el umbral no está bajo.
        assert!(!measured(1, 50).below(50));
        assert!(measured(1, 49).below(50));
        assert!(!measured(1, 0).below(0));
    }
}
