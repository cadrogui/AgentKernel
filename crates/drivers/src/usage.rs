use std::collections::BTreeMap;
use std::ops::Add;

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_ledger::EntryDraft;

use crate::env::SandboxEnv;

/// Conteo de tokens con la escritura de cache separada por TTL. Un turno puede escribir en
/// los dos TTL a la vez; el `Usage` canónico tiene uno solo, por eso la separación vive acá.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenCounts {
    pub input: u64,
    pub cache_write_5m: u64,
    pub cache_write_1h: u64,
    pub cache_read: u64,
    pub output: u64,
}

impl TokenCounts {
    pub fn cache_write(&self) -> u64 {
        self.cache_write_5m + self.cache_write_1h
    }

    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    /// Máximo campo a campo.
    pub fn max_each(&self, o: &Self) -> Self {
        Self {
            input: self.input.max(o.input),
            cache_write_5m: self.cache_write_5m.max(o.cache_write_5m),
            cache_write_1h: self.cache_write_1h.max(o.cache_write_1h),
            cache_read: self.cache_read.max(o.cache_read),
            output: self.output.max(o.output),
        }
    }

    /// Tokens del prefijo que entraron sin cache en el turno: `input + cache_creation`.
    pub fn uncached_prefix(&self) -> u64 {
        self.input + self.cache_write()
    }

    /// Lo que `other` informa por encima de `self`, campo a campo. La escritura de cache sin
    /// TTL conocido se asigna a 5m (el TTL por defecto de la CLI).
    fn excess_of(&self, other: &Self) -> Self {
        Self {
            input: other.input.saturating_sub(self.input),
            cache_write_5m: other.cache_write().saturating_sub(self.cache_write()),
            cache_write_1h: 0,
            cache_read: other.cache_read.saturating_sub(self.cache_read),
            output: other.output.saturating_sub(self.output),
        }
    }
}

impl Add for TokenCounts {
    type Output = Self;

    fn add(self, o: Self) -> Self {
        Self {
            input: self.input + o.input,
            cache_write_5m: self.cache_write_5m + o.cache_write_5m,
            cache_write_1h: self.cache_write_1h + o.cache_write_1h,
            cache_read: self.cache_read + o.cache_read,
            output: self.output + o.output,
        }
    }
}

/// Uso de un turno (un mensaje de la API) del loop principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnUsage {
    pub message_id: String,
    pub model: String,
    pub counts: TokenCounts,
}

/// Ahorro de RTK en la corrida (`rtk gain` dentro del sandbox al terminar, E3-S3, ADR-0029).
/// RTK no guarda bytes: estima tokens como `ceil(caracteres / 4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtkGain {
    pub commands: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub saved_tokens: u64,
}

/// Techo de `rtk_bytes_saved` por corrida (1 TiB). El valor sale de un archivo que el agente
/// puede escribir: uno mayor es absurdo y se descarta (QA D1, invariante 3).
pub const MAX_RTK_BYTES_SAVED: u64 = 1 << 40;

impl RtkGain {
    /// Bytes de salida de bash que no llegaron al modelo, aproximados desde la estimación de
    /// tokens de RTK (× 4). Es lo que va a `ledger_entries.rtk_bytes_saved` y a la métrica.
    /// `None` si es incoherente (ahorro mayor que la entrada) o pasa [`MAX_RTK_BYTES_SAVED`]:
    /// una métrica nunca puede impedir el asiento.
    pub fn bytes_saved(&self) -> Option<u64> {
        if self.saved_tokens > self.input_tokens {
            return None;
        }
        self.saved_tokens
            .checked_mul(4)
            .filter(|b| *b <= MAX_RTK_BYTES_SAVED)
    }
}

/// Uso de una corrida: por turno, y lo que informó el arnés al cerrar.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunUsage {
    pub turns: Vec<TurnUsage>,
    /// Totales del loop principal según el arnés (`result.usage` en la CLI).
    pub reported_main_loop: Option<TokenCounts>,
    /// Totales por modelo según el arnés, incluidas llamadas auxiliares y subagentes
    /// (`result.modelUsage` en la CLI). Sin separación de TTL.
    pub reported_by_model: BTreeMap<String, TokenCounts>,
    /// `None` si el sandbox no informó RTK (modo host, corrida cortada o RTK ausente).
    pub rtk: Option<RtkGain>,
    /// Lecturas que bloqueó la guarda de `Read` del sandbox (E3-S6, ADR-0046): `tool_result`
    /// con error de un `Read` cuyo texto lleva [`READ_GUARD_MARKER`].
    pub read_guard_blocks: u64,
    /// Todas las `rate_limit_event` de la corrida, en orden (E4-S6, ADR-0033 §1). No es uso
    /// facturable: alimenta el `QuotaGate`.
    pub quota: Vec<ak_domain::QuotaSample>,
}

/// Prefijo del motivo con que la guarda de `Read` deniega (`infra/sandbox/hook`).
pub const READ_GUARD_MARKER: &str = "ak-read-guard:";

impl RunUsage {
    pub fn turn_total(&self) -> TokenCounts {
        self.turns
            .iter()
            .fold(TokenCounts::default(), |acc, t| acc + t.counts)
    }

    /// `true` si la suma por turno concuerda con el total informado; `None` si no hubo
    /// total (corrida cortada). En la CLI real `usage.output_tokens` de cada `assistant` es
    /// parcial y el total final llega en `result`, así que la salida por turno es cota inferior.
    pub fn matches_reported(&self) -> Option<bool> {
        let reported = self.reported_main_loop?;
        let sum = self.turn_total();
        // La escritura se compara agregada: el total puede no traer la separación por TTL.
        Some(
            reported.input == sum.input
                && reported.cache_write() == sum.cache_write()
                && reported.cache_read == sum.cache_read
                && reported.output >= sum.output,
        )
    }

    /// Redacta los nombres de modelo (vienen del proceso).
    pub fn redacted(self, env: &SandboxEnv) -> Self {
        Self {
            turns: self
                .turns
                .into_iter()
                .map(|t| TurnUsage {
                    message_id: env.redact(&t.message_id),
                    model: env.redact(&t.model),
                    counts: t.counts,
                })
                .collect(),
            reported_main_loop: self.reported_main_loop,
            reported_by_model: self
                .reported_by_model
                .into_iter()
                .map(|(m, c)| (env.redact(&m), c))
                .collect(),
            rtk: self.rtk,
            read_guard_blocks: self.read_guard_blocks,
            // `limit_type` ya se acotó a `[a-z0-9_]` al parsear: no hay texto libre que redactar.
            quota: self.quota,
        }
    }

    pub fn first_turn(&self) -> Option<&TurnUsage> {
        self.turns.first()
    }

    /// Uso a facturar por modelo: los turnos medidos más lo que el total por modelo informe
    /// por encima de ellos (llamadas auxiliares de la CLI). Nada informado se pierde.
    pub fn billable_by_model(&self) -> BTreeMap<String, TokenCounts> {
        let mut by_model: BTreeMap<String, TokenCounts> = BTreeMap::new();
        for t in &self.turns {
            let e = by_model.entry(t.model.clone()).or_default();
            *e = *e + t.counts;
        }
        for (model, reported) in &self.reported_by_model {
            let measured = by_model.get(model).copied().unwrap_or_default();
            let extra = measured.excess_of(reported);
            if !extra.is_zero() {
                by_model.insert(model.clone(), measured + extra);
            }
        }
        by_model.retain(|_, c| !c.is_zero());
        by_model
    }
}

/// Datos del asiento que no salen del uso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerContext {
    pub tenant_id: TenantId,
    pub run_id: RunId,
    pub role: String,
    pub profile: String,
    pub provider: String,
    /// Modelo del perfil: se usa para el asiento en cero de una corrida sin uso medido.
    pub default_model: String,
    pub provider_cost_micros: Option<u64>,
}

/// Convierte el uso de una corrida en asientos (invariante 3). Un asiento por modelo y TTL
/// de escritura; una corrida sin uso medido produce igual un asiento en cero.
pub fn ledger_drafts(ctx: &LedgerContext, usage: &RunUsage) -> Vec<EntryDraft> {
    let draft = |model: &str, u: Usage| EntryDraft {
        tenant_id: ctx.tenant_id,
        run_id: ctx.run_id,
        role: ctx.role.clone(),
        profile: ctx.profile.clone(),
        provider: ctx.provider.clone(),
        model: model.to_owned(),
        usage: u,
        rtk_bytes_saved: None,
    };
    let canonical = |c: &TokenCounts, cache_write_tokens: u64, ttl: CacheTtl| Usage {
        input_tokens: c.input,
        cache_write_tokens,
        cache_write_ttl: ttl,
        cache_read_tokens: c.cache_read,
        output_tokens: c.output,
        provider_cost_micros: ctx.provider_cost_micros,
    };

    let mut drafts = Vec::new();
    for (model, c) in usage.billable_by_model() {
        match (c.cache_write_5m, c.cache_write_1h) {
            (0, 0) => drafts.push(draft(&model, canonical(&c, 0, CacheTtl::None))),
            (w, 0) => drafts.push(draft(&model, canonical(&c, w, CacheTtl::FiveMinutes))),
            (0, w) => drafts.push(draft(&model, canonical(&c, w, CacheTtl::OneHour))),
            (w5, w1h) => {
                drafts.push(draft(&model, canonical(&c, w5, CacheTtl::FiveMinutes)));
                let only_1h = TokenCounts::default();
                drafts.push(draft(&model, canonical(&only_1h, w1h, CacheTtl::OneHour)));
            }
        }
    }
    if drafts.is_empty() {
        let zero = TokenCounts::default();
        drafts.push(draft(
            &ctx.default_model,
            canonical(&zero, 0, CacheTtl::None),
        ));
    }
    // El ahorro es de la corrida, no de un modelo: va en el primer asiento (sumar la columna
    // por corrida da el total sin contarlo dos veces).
    if let Some(first) = drafts.first_mut() {
        first.rtk_bytes_saved = usage.rtk.and_then(|g| g.bytes_saved());
    }
    drafts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(input: u64, w5: u64, w1h: u64, read: u64, output: u64) -> TokenCounts {
        TokenCounts {
            input,
            cache_write_5m: w5,
            cache_write_1h: w1h,
            cache_read: read,
            output,
        }
    }

    fn ctx() -> LedgerContext {
        LedgerContext {
            tenant_id: TenantId::from_uuid(Default::default()),
            run_id: RunId::from_uuid(Default::default()),
            role: "dev".into(),
            profile: "p".into(),
            provider: "subscription".into(),
            default_model: "m".into(),
            provider_cost_micros: Some(0),
        }
    }

    #[test]
    fn mixed_ttl_turn_splits_into_two_entries_without_double_counting() {
        let usage = RunUsage {
            turns: vec![TurnUsage {
                message_id: "a".into(),
                model: "m".into(),
                counts: counts(10, 100, 200, 5, 7),
            }],
            ..Default::default()
        };
        let drafts = ledger_drafts(&ctx(), &usage);
        assert_eq!(drafts.len(), 2);
        let total_input: u64 = drafts.iter().map(|d| d.usage.input_tokens).sum();
        let total_write: u64 = drafts.iter().map(|d| d.usage.cache_write_tokens).sum();
        let total_output: u64 = drafts.iter().map(|d| d.usage.output_tokens).sum();
        assert_eq!((total_input, total_write, total_output), (10, 300, 7));
        assert_eq!(drafts[1].usage.cache_write_ttl, CacheTtl::OneHour);
    }

    #[test]
    fn empty_run_still_produces_one_zero_entry() {
        let drafts = ledger_drafts(&ctx(), &RunUsage::default());
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].model, "m");
        assert_eq!(drafts[0].usage.input_tokens, 0);
    }

    #[test]
    fn reported_excess_is_billed_once() {
        let mut by_model = BTreeMap::new();
        by_model.insert("m".to_owned(), counts(15, 100, 0, 5, 9));
        let usage = RunUsage {
            turns: vec![TurnUsage {
                message_id: "a".into(),
                model: "m".into(),
                counts: counts(10, 100, 0, 5, 7),
            }],
            reported_main_loop: None,
            reported_by_model: by_model,
            rtk: None,
            read_guard_blocks: 0,
            quota: Vec::new(),
        };
        assert_eq!(usage.billable_by_model()["m"], counts(15, 100, 0, 5, 9));
    }

    #[test]
    fn rtk_savings_go_only_in_the_first_entry() {
        let usage = RunUsage {
            turns: vec![TurnUsage {
                message_id: "a".into(),
                model: "m".into(),
                counts: counts(10, 100, 200, 5, 7),
            }],
            rtk: Some(RtkGain {
                commands: 2,
                input_tokens: 4092,
                output_tokens: 1519,
                saved_tokens: 2573,
            }),
            ..Default::default()
        };
        let drafts = ledger_drafts(&ctx(), &usage);
        assert_eq!(drafts.len(), 2);
        assert_eq!(drafts[0].rtk_bytes_saved, Some(2573 * 4));
        assert_eq!(drafts[1].rtk_bytes_saved, None);
        assert_eq!(
            ledger_drafts(&ctx(), &RunUsage::default())[0].rtk_bytes_saved,
            None
        );
    }

    #[test]
    fn absurd_rtk_savings_are_dropped_not_recorded() {
        let gain = |input: u64, saved: u64| RtkGain {
            commands: 1,
            input_tokens: input,
            output_tokens: 0,
            saved_tokens: saved,
        };
        for g in [
            gain(u64::MAX, u64::MAX),
            gain(u64::MAX, 1_000_000_000_000_000_000),
            gain(10, 11),
            gain(MAX_RTK_BYTES_SAVED, MAX_RTK_BYTES_SAVED / 4 + 1),
        ] {
            assert_eq!(g.bytes_saved(), None, "{g:?}");
            let usage = RunUsage {
                rtk: Some(g),
                ..Default::default()
            };
            assert_eq!(ledger_drafts(&ctx(), &usage)[0].rtk_bytes_saved, None);
        }
        assert_eq!(
            gain(MAX_RTK_BYTES_SAVED, MAX_RTK_BYTES_SAVED / 4).bytes_saved(),
            Some(MAX_RTK_BYTES_SAVED)
        );
    }

    #[test]
    fn matches_reported_treats_turn_output_as_lower_bound() {
        let with_reported = |reported: Option<TokenCounts>| RunUsage {
            turns: vec![
                TurnUsage {
                    message_id: "m1".into(),
                    model: "m".into(),
                    counts: counts(2, 0, 6_093, 0, 16),
                },
                TurnUsage {
                    message_id: "m2".into(),
                    model: "m".into(),
                    counts: counts(2, 0, 143, 6_093, 118),
                },
            ],
            reported_main_loop: reported,
            ..Default::default()
        };

        // Salida informada mayor que la suma por turno (caso real de la CLI).
        assert_eq!(
            with_reported(Some(counts(4, 6_236, 0, 6_093, 198))).matches_reported(),
            Some(true)
        );
        // Salida informada menor que la suma por turno: inconsistencia real.
        assert_eq!(
            with_reported(Some(counts(4, 6_236, 0, 6_093, 133))).matches_reported(),
            Some(false)
        );
        // Entrada distinta.
        assert_eq!(
            with_reported(Some(counts(5, 6_236, 0, 6_093, 198))).matches_reported(),
            Some(false)
        );
        // Lectura de cache distinta.
        assert_eq!(
            with_reported(Some(counts(4, 6_236, 0, 6_092, 198))).matches_reported(),
            Some(false)
        );
        // Escritura de cache distinta.
        assert_eq!(
            with_reported(Some(counts(4, 6_235, 0, 6_093, 198))).matches_reported(),
            Some(false)
        );
        // Sin total informado (corrida cortada).
        assert_eq!(with_reported(None).matches_reported(), None);
    }
}
