//! Análisis de un experimento A/B por rol (E13-S2, ADR-0073). Puro: sin base, sin reloj, sin
//! azar del sistema y sin LLM. Entra lo que da `ak_store::experiments::issue_facts` (`ak_domain::experiment::IssueFacts`); sale, por
//! brazo, la tasa de éxito con su intervalo de Wilson y los tokens ponderados por issue entregado,
//! y por cada brazo contra `control` un veredicto que exige muestra mínima e intervalos que no
//! crucen el umbral antes de declarar ganador. Sin ganador claro, la palanca queda apagada.

use std::collections::{BTreeMap, BTreeSet};

use ak_domain::experiment::{CONTROL_ARM, IssueFacts};
use serde::{Deserialize, Serialize};

use crate::efficiency::{cache_hit_ratio, per_delivered_issue};

/// Issues cerrados por brazo antes de comparar (por defecto).
pub const DEFAULT_MIN_ISSUES_PER_ARM: u32 = 100;
/// Piso y techo del mínimo que puede pedir quien consulta.
pub const MIN_ISSUES_FLOOR: u32 = 10;
pub const MIN_ISSUES_CEILING: u32 = 10_000;
/// Remuestreos del bootstrap del cociente de costo.
pub const BOOTSTRAP_RESAMPLES: u32 = 2000;
/// z de un intervalo del 95%.
const Z95: f64 = 1.959_964;

/// Parámetros del análisis. `Default` = los de ADR-0073.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Params {
    /// Issues cerrados (entregados o no) que necesita cada brazo.
    pub min_issues_per_arm: u32,
    /// No inferioridad del éxito: la variante puede perder a lo sumo esto (puntos de 0..1).
    pub success_margin: f64,
    /// No inferioridad del costo: la variante puede costar a lo sumo `1 + cost_margin` veces.
    pub cost_margin: f64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            min_issues_per_arm: DEFAULT_MIN_ISSUES_PER_ARM,
            success_margin: 0.05,
            cost_margin: 0.05,
        }
    }
}

/// Intervalo cerrado `[low, high]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Interval {
    pub low: f64,
    pub high: f64,
}

/// Cifras de un brazo. Solo cuentan los issues cerrados (`done`, `blocked`, `failed`): uno en
/// curso todavía no tiene su costo completo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArmStats {
    pub arm: String,
    pub settled_issues: u64,
    pub pending_issues: u64,
    pub delivered_issues: u64,
    pub success_rate: Option<f64>,
    pub success_interval: Option<Interval>,
    pub weighted_tokens: u64,
    pub weighted_tokens_per_delivered_issue: Option<u64>,
    pub cache_hit_ratio: Option<f64>,
    pub runs: u64,
    /// `l0_hash` distintos con que corrió el brazo: si difiere del de `control`, el brazo parte
    /// el cache del rol y ese costo ya está en sus tokens.
    pub l0_hashes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Algún brazo no llegó al mínimo de issues cerrados o ninguno entregó nada.
    InsufficientSample,
    /// Más barata con éxito no inferior, o mejor éxito con costo no inferior.
    Better,
    /// Más cara o con peor éxito, con confianza.
    Worse,
    /// Los intervalos no permiten decir nada: cuenta como "sin mejora medible".
    NoDifference,
}

/// Un brazo contra `control`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub arm: String,
    pub verdict: Verdict,
    /// Éxito del brazo menos el de control (Newcombe sobre los dos Wilson).
    pub success_diff: Option<Interval>,
    /// Tokens por issue entregado del brazo / los de control (bootstrap por issue, percentiles
    /// 2,5 y 97,5).
    pub cost_ratio: Option<Interval>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Decision {
    /// Ningún brazo mejora con confianza: la palanca queda apagada (el rol sigue como control).
    KeepControl,
    /// Activar el brazo por PR en `roles/` (la decisión la aplica una persona).
    Enable { arm: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Analysis {
    pub experiment: String,
    pub params: Params,
    pub arms: Vec<ArmStats>,
    /// Issues fuera de la muestra: corrieron con más de un brazo o también fuera del
    /// experimento (empezaron antes de activarlo).
    pub excluded_mixed_issues: u64,
    pub comparisons: Vec<Comparison>,
    pub decision: Decision,
}

#[derive(Default)]
struct ArmSample {
    /// (tokens ponderados, entregado) por issue cerrado, en el orden de entrada.
    settled: Vec<(u64, bool)>,
    pending: u64,
    prompt_tokens: u64,
    cache_read_tokens: u64,
    runs: u64,
    l0_hashes: BTreeSet<String>,
}

fn non_negative(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub fn analyze(experiment: &str, facts: &[IssueFacts], params: Params) -> Analysis {
    let mut samples: BTreeMap<String, ArmSample> = BTreeMap::new();
    let mut excluded = 0u64;
    for f in facts {
        let [arm] = f.arms.as_slice() else {
            excluded += 1;
            continue;
        };
        if f.runs_outside > 0 {
            excluded += 1;
            continue;
        }
        let s = samples.entry(arm.clone()).or_default();
        let weighted = non_negative(f.weighted_tokens);
        match f.state.as_str() {
            "done" => s.settled.push((weighted, true)),
            "blocked" | "failed" => s.settled.push((weighted, false)),
            _ => {
                s.pending += 1;
                continue;
            }
        }
        s.prompt_tokens = s
            .prompt_tokens
            .saturating_add(non_negative(f.prompt_tokens));
        s.cache_read_tokens = s
            .cache_read_tokens
            .saturating_add(non_negative(f.cache_read_tokens));
        s.runs = s.runs.saturating_add(non_negative(f.runs));
        s.l0_hashes.extend(f.l0_hashes.iter().cloned());
    }
    samples.entry(CONTROL_ARM.to_owned()).or_default();

    let arms: Vec<ArmStats> = samples.iter().map(|(name, s)| arm_stats(name, s)).collect();
    let control = &samples[CONTROL_ARM];
    let seed = seed_for(experiment);
    let comparisons: Vec<Comparison> = samples
        .iter()
        .filter(|(name, _)| name.as_str() != CONTROL_ARM)
        .map(|(name, s)| compare(name, control, s, &params, seed))
        .collect();
    let decision = comparisons
        .iter()
        .filter(|c| c.verdict == Verdict::Better)
        .min_by(|a, b| {
            let upper = |c: &Comparison| c.cost_ratio.map_or(f64::INFINITY, |r| r.high);
            upper(a)
                .total_cmp(&upper(b))
                .then_with(|| a.arm.cmp(&b.arm))
        })
        .map_or(Decision::KeepControl, |c| Decision::Enable {
            arm: c.arm.clone(),
        });
    Analysis {
        experiment: experiment.to_owned(),
        params,
        arms,
        excluded_mixed_issues: excluded,
        comparisons,
        decision,
    }
}

fn arm_stats(name: &str, s: &ArmSample) -> ArmStats {
    let n = s.settled.len() as u64;
    let delivered = s.settled.iter().filter(|(_, d)| *d).count() as u64;
    let weighted: u64 = s
        .settled
        .iter()
        .fold(0u64, |acc, (w, _)| acc.saturating_add(*w));
    ArmStats {
        arm: name.to_owned(),
        settled_issues: n,
        pending_issues: s.pending,
        delivered_issues: delivered,
        success_rate: (n > 0).then(|| ratio(delivered, n)),
        success_interval: wilson(delivered, n),
        weighted_tokens: weighted,
        weighted_tokens_per_delivered_issue: per_delivered_issue(weighted, delivered),
        cache_hit_ratio: cache_hit_ratio(s.cache_read_tokens, s.prompt_tokens),
        runs: s.runs,
        l0_hashes: s.l0_hashes.iter().cloned().collect(),
    }
}

fn compare(name: &str, control: &ArmSample, arm: &ArmSample, p: &Params, seed: u64) -> Comparison {
    let min = u64::from(p.min_issues_per_arm);
    let delivered = |s: &ArmSample| s.settled.iter().filter(|(_, d)| *d).count() as u64;
    let (nc, nt) = (control.settled.len() as u64, arm.settled.len() as u64);
    let (dc, dt) = (delivered(control), delivered(arm));
    if nc < min || nt < min || (dc == 0 && dt == 0) {
        return Comparison {
            arm: name.to_owned(),
            verdict: Verdict::InsufficientSample,
            success_diff: None,
            cost_ratio: None,
        };
    }
    let success_diff = newcombe(dt, nt, dc, nc);
    // Control sin entregas: su costo por issue entregado es infinito y cualquier cociente da 0,
    // un "más barata" que no dice nada (QA E13-S2). Decide solo el éxito.
    if dc == 0 {
        let verdict = match success_diff {
            Some(d) if d.low > 0.0 => Verdict::Better,
            Some(_) => Verdict::NoDifference,
            None => Verdict::InsufficientSample,
        };
        return Comparison {
            arm: name.to_owned(),
            verdict,
            success_diff,
            cost_ratio: None,
        };
    }
    let cost_ratio = bootstrap_cost_ratio(&control.settled, &arm.settled, seed);
    let verdict = match (success_diff, cost_ratio) {
        (Some(d), Some(r)) => {
            let cheaper = r.high < 1.0 && d.low > -p.success_margin;
            let more_successful = d.low > 0.0 && r.high <= 1.0 + p.cost_margin;
            if cheaper || more_successful {
                Verdict::Better
            } else if r.low > 1.0 || d.high < 0.0 {
                Verdict::Worse
            } else {
                Verdict::NoDifference
            }
        }
        _ => Verdict::InsufficientSample,
    };
    Comparison {
        arm: name.to_owned(),
        verdict,
        success_diff,
        cost_ratio,
    }
}

#[allow(clippy::cast_precision_loss)]
fn ratio(a: u64, b: u64) -> f64 {
    a as f64 / b as f64
}

/// Intervalo de Wilson del 95% para `x` éxitos en `n`.
#[allow(clippy::cast_precision_loss)]
pub fn wilson(x: u64, n: u64) -> Option<Interval> {
    if n == 0 {
        return None;
    }
    let n = n as f64;
    let p = x as f64 / n;
    let z2 = Z95 * Z95;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = Z95 * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt() / denom;
    Some(Interval {
        low: (center - half).max(0.0),
        high: (center + half).min(1.0),
    })
}

/// Diferencia de proporciones `a − b` (método 10 de Newcombe, sobre los Wilson de cada una).
#[allow(clippy::cast_precision_loss)]
fn newcombe(xa: u64, na: u64, xb: u64, nb: u64) -> Option<Interval> {
    let (wa, wb) = (wilson(xa, na)?, wilson(xb, nb)?);
    let (pa, pb) = (ratio(xa, na), ratio(xb, nb));
    let d = pa - pb;
    Some(Interval {
        low: d - ((pa - wa.low).powi(2) + (wb.high - pb).powi(2)).sqrt(),
        high: d + ((wa.high - pa).powi(2) + (pb - wb.low).powi(2)).sqrt(),
    })
}

/// Bootstrap del cociente de tokens por issue entregado (brazo / control), remuestreando issues
/// dentro de cada brazo con un generador determinista (splitmix64) sembrado con el id del
/// experimento: los mismos datos dan siempre el mismo intervalo.
#[allow(clippy::cast_precision_loss)]
fn bootstrap_cost_ratio(
    control: &[(u64, bool)],
    arm: &[(u64, bool)],
    seed: u64,
) -> Option<Interval> {
    let mut rng = SplitMix64(seed);
    let draw = |sample: &[(u64, bool)], rng: &mut SplitMix64| -> f64 {
        let n = sample.len() as u64;
        let (mut cost, mut delivered) = (0f64, 0u64);
        for _ in 0..n {
            let (w, d) = sample[(rng.next() % n) as usize];
            cost += w as f64;
            delivered += u64::from(d);
        }
        cost / delivered as f64
    };
    let mut ratios: Vec<f64> = (0..BOOTSTRAP_RESAMPLES)
        .map(|_| {
            let c = draw(control, &mut rng);
            let t = draw(arm, &mut rng);
            t / c
        })
        .filter(|r| !r.is_nan())
        .collect();
    // Más de un 5% de remuestreos sin cociente (los dos brazos sin entregas) no es un intervalo.
    if ratios.len() * 20 < (BOOTSTRAP_RESAMPLES as usize) * 19 {
        return None;
    }
    ratios.sort_by(f64::total_cmp);
    let last = ratios.len() - 1;
    let at = |q: f64| ratios[((last as f64) * q).round() as usize];
    Some(Interval {
        low: at(0.025),
        high: at(0.975),
    })
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

fn seed_for(experiment: &str) -> u64 {
    experiment.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ak_domain::IssueId;
    use uuid::Uuid;

    fn fact(n: u128, arm: &str, state: &str, tokens: i64) -> IssueFacts {
        IssueFacts {
            issue: IssueId::from_uuid(Uuid::from_u128(n)),
            arms: vec![arm.to_owned()],
            runs_outside: 0,
            state: state.to_owned(),
            runs: 1,
            weighted_tokens: tokens,
            prompt_tokens: tokens,
            cache_read_tokens: tokens / 2,
            l0_hashes: vec![format!("l0-{arm}")],
        }
    }

    /// `n` issues por brazo; éxito cada `fail_every` (0 = siempre) y costo `base ± ruido`.
    fn arm(arm: &str, from: u128, n: u128, base: i64, fail_every: u128) -> Vec<IssueFacts> {
        (0..n)
            .map(|i| {
                let failed = fail_every != 0 && i % fail_every == 0;
                let noise = i64::try_from(i % 7).unwrap() * base / 50;
                fact(
                    from + i,
                    arm,
                    if failed { "blocked" } else { "done" },
                    base + noise,
                )
            })
            .collect()
    }

    #[test]
    fn small_samples_never_declare_a_winner() {
        let mut facts = arm("control", 0, 99, 10_000, 0);
        facts.extend(arm("on", 1000, 99, 1_000, 0));
        let a = analyze("rtk", &facts, Params::default());
        assert_eq!(a.comparisons[0].verdict, Verdict::InsufficientSample);
        assert_eq!(a.comparisons[0].cost_ratio, None);
        assert_eq!(a.decision, Decision::KeepControl);
        // Con el mínimo cumplido, la misma diferencia sí alcanza.
        facts.push(fact(500, "control", "done", 10_000));
        facts.push(fact(1500, "on", "done", 1_000));
        assert_eq!(
            analyze("rtk", &facts, Params::default()).decision,
            Decision::Enable { arm: "on".into() }
        );
    }

    #[test]
    fn a_wide_success_interval_is_not_a_win_even_if_cheaper() {
        // 40 por brazo con 90% de éxito: el intervalo de la diferencia (±0,14) no descarta
        // perder más de 5 puntos, así que más barata no basta.
        let mut facts = arm("control", 0, 40, 10_000, 10);
        facts.extend(arm("on", 1000, 40, 7_000, 10));
        let p = Params {
            min_issues_per_arm: MIN_ISSUES_FLOOR,
            ..Params::default()
        };
        let c = &analyze("rtk", &facts, p).comparisons[0];
        assert!(c.cost_ratio.unwrap().high < 1.0);
        assert_eq!(c.verdict, Verdict::NoDifference, "{c:?}");
    }

    #[test]
    fn cheaper_with_the_same_success_wins() {
        let mut facts = arm("control", 0, 400, 10_000, 10);
        facts.extend(arm("on", 10_000, 400, 7_000, 10));
        let a = analyze("rtk", &facts, Params::default());
        let c = &a.comparisons[0];
        assert_eq!(c.verdict, Verdict::Better, "{c:?}");
        assert!(c.cost_ratio.unwrap().high < 1.0);
        assert_eq!(a.decision, Decision::Enable { arm: "on".into() });
    }

    #[test]
    fn a_control_without_deliveries_is_not_beaten_on_cost() {
        // Control 0/100, brazo 3/100: el cociente de costo contra un infinito no es un intervalo
        // y la diferencia de éxito no descarta cero.
        let mut facts = arm("control", 0, 100, 10_000, 1);
        let mut on = arm("on", 1000, 100, 10_000, 1);
        for f in on.iter_mut().take(3) {
            f.state = "done".into();
        }
        facts.extend(on);
        let a = analyze("edge", &facts, Params::default());
        let c = &a.comparisons[0];
        assert_eq!(c.verdict, Verdict::NoDifference, "{c:?}");
        assert_eq!(c.cost_ratio, None);
        assert_eq!(a.decision, Decision::KeepControl);
        // Nadie entrega: no hay nada que comparar.
        let mut none = arm("control", 0, 100, 10_000, 1);
        none.extend(arm("on", 1000, 100, 10_000, 1));
        let c = &analyze("edge", &none, Params::default()).comparisons[0];
        assert_eq!(c.verdict, Verdict::InsufficientSample);
        // El brazo sin entregas contra un control que entrega pierde.
        let mut lose = arm("control", 0, 100, 10_000, 0);
        lose.extend(arm("on", 1000, 100, 1_000, 1));
        let c = &analyze("edge", &lose, Params::default()).comparisons[0];
        assert_eq!(c.verdict, Verdict::Worse, "{c:?}");
    }

    #[test]
    fn no_measurable_improvement_keeps_the_lever_off() {
        let mut facts = arm("control", 0, 200, 10_000, 5);
        facts.extend(arm("on", 1000, 200, 10_000, 5));
        let a = analyze("ttl", &facts, Params::default());
        assert_eq!(a.comparisons[0].verdict, Verdict::NoDifference);
        assert_eq!(a.decision, Decision::KeepControl);
    }

    #[test]
    fn cheaper_but_failing_more_loses() {
        let mut facts = arm("control", 0, 120, 10_000, 0);
        facts.extend(arm("on", 1000, 120, 6_000, 2));
        let a = analyze("guard", &facts, Params::default());
        assert_eq!(
            a.comparisons[0].verdict,
            Verdict::Worse,
            "{:?}",
            a.comparisons[0]
        );
        assert_eq!(a.decision, Decision::KeepControl);
    }

    #[test]
    fn mixed_and_pending_issues_are_left_out() {
        let mut facts: Vec<IssueFacts> = (0..3).map(|n| fact(n, "control", "done", 100)).collect();
        let mut mixed = fact(50, "control", "done", 100);
        mixed.arms.push("on".into());
        let mut outside = fact(51, "on", "done", 100);
        outside.runs_outside = 2;
        facts.push(mixed);
        facts.push(outside);
        facts.push(fact(52, "on", "leased", 100));
        facts.push(fact(53, "on", "failed", 100));
        let a = analyze("x", &facts, Params::default());
        assert_eq!(a.excluded_mixed_issues, 2);
        let on = a.arms.iter().find(|s| s.arm == "on").unwrap();
        assert_eq!(
            (on.settled_issues, on.pending_issues, on.delivered_issues),
            (1, 1, 0)
        );
        assert_eq!(on.success_rate, Some(0.0));
        assert_eq!(on.weighted_tokens_per_delivered_issue, None);
        let control = a.arms.iter().find(|s| s.arm == "control").unwrap();
        assert_eq!(control.weighted_tokens_per_delivered_issue, Some(100));
        assert_eq!(control.cache_hit_ratio, Some(0.5));
    }

    #[test]
    fn analysis_is_deterministic() {
        let mut facts = arm("control", 0, 40, 10_000, 4);
        facts.extend(arm("on", 1000, 40, 9_000, 4));
        assert_eq!(
            analyze("memory", &facts, Params::default()),
            analyze("memory", &facts, Params::default())
        );
    }

    #[test]
    fn empty_experiment_reports_control_only() {
        let a = analyze("nada", &[], Params::default());
        assert_eq!(a.arms.len(), 1);
        assert_eq!(a.arms[0].arm, CONTROL_ARM);
        assert!(a.comparisons.is_empty());
        assert_eq!(a.decision, Decision::KeepControl);
    }

    #[test]
    fn wilson_matches_reference_values() {
        // 8/10: [0.4902, 0.9433] (Wilson, z = 1.96).
        let w = wilson(8, 10).unwrap();
        assert!(
            (w.low - 0.4902).abs() < 1e-3 && (w.high - 0.9433).abs() < 1e-3,
            "{w:?}"
        );
        let w = wilson(0, 20).unwrap();
        assert!(
            w.low.abs() < 1e-12 && (w.high - 0.1611).abs() < 1e-3,
            "{w:?}"
        );
        assert_eq!(wilson(0, 0), None);
    }
}
