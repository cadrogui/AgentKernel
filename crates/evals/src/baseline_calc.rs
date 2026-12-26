//! Cálculo puro y determinista del baseline (E0-S5, RH-15, ADR-0063) desde datos crudos.
//!
//! Pondera con la misma función (`ak_ledger::price`) y la misma tabla congelada (`FrozenPrices`)
//! que el harness; divide con `ak_ledger::efficiency::per_delivered_issue`. No lee reloj ni
//! escribe rutas absolutas: mismos datos crudos (incluso en distinto orden) producen los mismos
//! bytes en `baseline.toml` y `docs/evals/baseline.md`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use ak_domain::{CacheTtl, RunId, TenantId, Usage};
use ak_ledger::{EntryDraft, PriceTable};

use crate::EvalError;
use crate::baseline::{Baseline, RoleBaseline, TotalBaseline};
use crate::case::CaseSet;
use crate::raw::{ModelTokenUsage, ValidatedRawDataset};
use crate::runner::{FROZEN_PRICES, FrozenPrices, Tokens};

/// Ruta por defecto del documento de metodología en `baseline.toml`.
pub const DEFAULT_SOURCE_DOC: &str = "docs/evals/baseline.md";

/// Métricas agregadas de un rol con casos en el set.
#[derive(Debug, Clone, PartialEq)]
pub struct ComputedRole {
    pub role: String,
    pub cases: u64,
    pub delivered: u64,
    pub success_rate: f64,
    pub runs: u64,
    pub idle_wakes: u64,
    pub idle_weighted: u64,
    pub tokens: Tokens,
    pub weighted_per_delivered: u64,
}

/// Métricas de un rol que tuvo corridas/despertares pero ningún caso en el set (solo suma a `[total]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedOverheadRole {
    pub role: String,
    pub runs: u64,
    pub idle_wakes: u64,
    pub idle_weighted: u64,
    pub tokens: Tokens,
}

/// Resumen separado de los campos opcionales PR/merge/CI/revert-48h (`docs/evals/README.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pr48hSummary {
    pub outcomes_with_fields: u64,
    pub complete_outcomes: u64,
    pub delivered_pr_48h: u64,
    pub pr_opened: u64,
    pub pr_merged: u64,
    pub ci_passed: u64,
    pub reverted_within_48h: u64,
}

/// Resultado completo del cálculo reproducible del baseline.
#[derive(Debug, Clone, PartialEq)]
pub struct ComputedBaseline {
    pub baseline: Baseline,
    pub roles: Vec<ComputedRole>,
    pub overhead_roles: Vec<ComputedOverheadRole>,
    pub total_runs: u64,
    pub total_tokens: Tokens,
    pub no_case_runs: u64,
    pub no_case_weighted: u64,
    pub out_of_set_runs: u64,
    pub out_of_set_weighted: u64,
    pub unsplit_cache_write_runs: u64,
    pub unsplit_cache_write_tokens: u64,
    pub zero_usage_runs: u64,
    pub pr_48h: Option<Pr48hSummary>,
    pub raw_sha256: String,
    pub set_name: String,
    pub set_version: u32,
    pub set_sha256: String,
    pub prices_sha256: String,
    pub prices_version: String,
    pub tool: String,
    pub tool_version: String,
    pub started_at: String,
    pub finished_at: String,
    pub machine: String,
    pub flags: BTreeMap<String, String>,
    pub notes: Option<String>,
    pub limitations: Vec<String>,
}

/// Pondera un [`ModelTokenUsage`] usando exactamente `ak_ledger::price` y la misma separación
/// de TTL (`FiveMinutes` + `OneHour`) que `ak_drivers::ledger_drafts` y `runner.rs`.
pub fn price_model_usage(table: &PriceTable, model: &str, u: &ModelTokenUsage) -> Tokens {
    let draft = |input: u64, cw: u64, ttl: CacheTtl, read: u64, output: u64| EntryDraft {
        tenant_id: TenantId::INTERNAL,
        run_id: RunId::from_uuid(uuid::Uuid::nil()),
        role: String::new(),
        profile: String::new(),
        provider: String::new(),
        model: model.to_owned(),
        usage: Usage {
            input_tokens: input,
            cache_write_tokens: cw,
            cache_write_ttl: ttl,
            cache_read_tokens: read,
            output_tokens: output,
            provider_cost_micros: None,
        },
        rtk_bytes_saved: None,
    };

    let weighted = match (u.cache_write_5m, u.cache_write_1h) {
        (0, 0) => ak_ledger::price(
            table,
            draft(u.input, 0, CacheTtl::None, u.cache_read, u.output),
        )
        .weighted_tokens(),
        (w5, 0) => ak_ledger::price(
            table,
            draft(u.input, w5, CacheTtl::FiveMinutes, u.cache_read, u.output),
        )
        .weighted_tokens(),
        (0, w1h) => ak_ledger::price(
            table,
            draft(u.input, w1h, CacheTtl::OneHour, u.cache_read, u.output),
        )
        .weighted_tokens(),
        (w5, w1h) => {
            let p5 = ak_ledger::price(
                table,
                draft(u.input, w5, CacheTtl::FiveMinutes, u.cache_read, u.output),
            )
            .weighted_tokens();
            let p1h =
                ak_ledger::price(table, draft(0, w1h, CacheTtl::OneHour, 0, 0)).weighted_tokens();
            p5.saturating_add(p1h)
        }
    };

    Tokens {
        input: u.input,
        cache_write_5m: u.cache_write_5m,
        cache_write_1h: u.cache_write_1h,
        cache_read: u.cache_read,
        output: u.output,
        weighted,
    }
}

/// Calcula el baseline de forma pura y determinista.
pub fn compute_baseline(
    dataset: &ValidatedRawDataset,
    set: &CaseSet,
    prices: &FrozenPrices,
    source_doc: &str,
) -> Result<ComputedBaseline, EvalError> {
    let case_role: BTreeMap<&str, &str> = set
        .cases
        .iter()
        .map(|c| (c.id.as_str(), c.role.as_str()))
        .collect();

    // Resultados por rol (decididos exclusivamente por `verify_exit_code == 0`).
    let mut outcomes_by_role: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut pr_summary = Pr48hSummary {
        outcomes_with_fields: 0,
        complete_outcomes: 0,
        delivered_pr_48h: 0,
        pr_opened: 0,
        pr_merged: 0,
        ci_passed: 0,
        reverted_within_48h: 0,
    };
    let mut agent_overclaimed = 0u64;

    for o in &dataset.outcomes {
        let role = case_role
            .get(o.case_id.as_str())
            .ok_or_else(|| EvalError::Invalid(format!("caso {:?} no está en el set", o.case_id)))?;
        let entry = outcomes_by_role.entry((*role).to_owned()).or_default();
        entry.0 += 1;
        if o.delivered() {
            entry.1 += 1;
        }
        if o.agent_declared_done == Some(true) && !o.delivered() {
            agent_overclaimed += 1;
        }
        if o.has_pr_fields() {
            pr_summary.outcomes_with_fields += 1;
            if o.pr_opened == Some(true) {
                pr_summary.pr_opened += 1;
            }
            if o.pr_merged == Some(true) {
                pr_summary.pr_merged += 1;
            }
            if o.ci_passed == Some(true) {
                pr_summary.ci_passed += 1;
            }
            if o.reverted_within_48h == Some(true) {
                pr_summary.reverted_within_48h += 1;
            }
            if let Some(d48) = o.delivered_pr_48h() {
                pr_summary.complete_outcomes += 1;
                if d48 {
                    pr_summary.delivered_pr_48h += 1;
                }
            }
        }
    }

    // Corridas y tokens por rol (incluye casos no entregados y despertares sin caso).
    #[derive(Default)]
    struct RoleAcc {
        runs: u64,
        idle_wakes: u64,
        idle_weighted: u64,
        tokens: Tokens,
    }

    let mut runs_by_role: BTreeMap<String, RoleAcc> = BTreeMap::new();
    let mut total_tokens = Tokens::default();
    let mut total_runs = 0u64;
    let mut total_idle_wakes = 0u64;
    let mut total_idle_weighted = 0u64;
    let mut no_case_runs = 0u64;
    let mut no_case_weighted = 0u64;
    let mut out_of_set_runs = 0u64;
    let mut out_of_set_weighted = 0u64;
    let mut unsplit_cache_write_runs = 0u64;
    let mut unsplit_cache_write_tokens = 0u64;
    let mut zero_usage_runs = 0u64;

    for run in &dataset.runs {
        let mut run_tokens = Tokens::default();
        let mut run_unsplit_cw = 0u64;
        let mut run_is_zero = true;
        for (model, u) in &run.usage_by_model {
            if !u.is_zero() {
                run_is_zero = false;
            }
            let priced = price_model_usage(&prices.table, model, u);
            run_tokens.add(&priced);
            run_unsplit_cw = run_unsplit_cw.saturating_add(u.cache_write_unsplit_tokens);
        }
        if run_is_zero {
            zero_usage_runs += 1;
        }
        if run_unsplit_cw > 0 {
            unsplit_cache_write_runs += 1;
            unsplit_cache_write_tokens = unsplit_cache_write_tokens.saturating_add(run_unsplit_cw);
        }
        total_runs += 1;
        total_tokens.add(&run_tokens);
        if run.case_id.is_none() {
            no_case_runs += 1;
            no_case_weighted = no_case_weighted.saturating_add(run_tokens.weighted);
            if run.actionable_work {
                out_of_set_runs += 1;
                out_of_set_weighted = out_of_set_weighted.saturating_add(run_tokens.weighted);
            }
        }
        let acc = runs_by_role.entry(run.role.clone()).or_default();
        acc.runs += 1;
        acc.tokens.add(&run_tokens);
        if !run.actionable_work {
            acc.idle_wakes += 1;
            acc.idle_weighted = acc.idle_weighted.saturating_add(run_tokens.weighted);
            total_idle_wakes += 1;
            total_idle_weighted = total_idle_weighted.saturating_add(run_tokens.weighted);
        }
    }

    let mut computed_roles = Vec::new();
    let mut baseline_roles = BTreeMap::new();
    let mut total_cases = 0u64;
    let mut total_delivered = 0u64;

    for (role, (cases, delivered)) in &outcomes_by_role {
        total_cases += *cases;
        total_delivered += *delivered;
        let acc = runs_by_role.get(role);
        let tokens = acc.map_or_else(Tokens::default, |a| a.tokens);
        let runs = acc.map_or(0, |a| a.runs);
        let idle_wakes = acc.map_or(0, |a| a.idle_wakes);
        let idle_weighted = acc.map_or(0, |a| a.idle_weighted);

        let weighted_per_delivered =
            ak_ledger::efficiency::per_delivered_issue(tokens.weighted, *delivered).ok_or_else(
                || {
                    EvalError::Invalid(format!(
                        "rol {role:?} sin entregas (0/{cases} verificados en verde): no hay cociente que calcular"
                    ))
                },
            )?;
        if weighted_per_delivered == 0 {
            return Err(EvalError::Invalid(format!(
                "rol {role:?} con 0 tokens ponderados: no se puede producir un baseline válido"
            )));
        }
        #[allow(clippy::cast_precision_loss)]
        let success_rate = *delivered as f64 / *cases as f64;
        baseline_roles.insert(
            role.clone(),
            RoleBaseline {
                weighted_per_delivered,
                success_rate,
                cases: Some(*cases),
            },
        );
        computed_roles.push(ComputedRole {
            role: role.clone(),
            cases: *cases,
            delivered: *delivered,
            success_rate,
            runs,
            idle_wakes,
            idle_weighted,
            tokens,
            weighted_per_delivered,
        });
    }

    let mut overhead_roles = Vec::new();
    for (role, acc) in &runs_by_role {
        if !outcomes_by_role.contains_key(role) {
            overhead_roles.push(ComputedOverheadRole {
                role: role.clone(),
                runs: acc.runs,
                idle_wakes: acc.idle_wakes,
                idle_weighted: acc.idle_weighted,
                tokens: acc.tokens,
            });
        }
    }

    let total_wpd = ak_ledger::efficiency::per_delivered_issue(
        total_tokens.weighted,
        total_delivered,
    )
    .ok_or_else(|| {
        EvalError::Invalid(format!(
            "el baseline completo tiene 0 entregas (0/{total_cases}): no hay cociente que calcular"
        ))
    })?;
    if total_wpd == 0 {
        return Err(EvalError::Invalid(
            "el baseline completo tiene 0 tokens ponderados".to_owned(),
        ));
    }
    #[allow(clippy::cast_precision_loss)]
    let total_success_rate = total_delivered as f64 / total_cases as f64;

    let total = TotalBaseline {
        weighted_per_delivered: total_wpd,
        success_rate: total_success_rate,
        cases: total_cases,
        delivered: total_delivered,
        total_weighted: total_tokens.weighted,
        idle_wakes: total_idle_wakes,
        idle_weighted: total_idle_weighted,
    };

    let start_day = dataset.header.started_at.format("%Y-%m-%d").to_string();
    let end_day = dataset.header.finished_at.format("%Y-%m-%d").to_string();
    let measured = if start_day == end_day {
        start_day
    } else {
        format!("{start_day}..{end_day}")
    };

    let mut limitations = Vec::new();
    limitations.push(
        "Definición de entrega: en el baseline y en el harness `just evals`, entregado = `verify_cmd` \
         en verde (`verify_exit_code == 0`) sobre el árbol final. La definición aprobada en \
         `docs/evals/README.md` (PR mergeado con CI en verde y sin revert en 48 h) se informa por \
         separado cuando los registros crudos traen esos campos."
            .to_owned(),
    );
    if unsplit_cache_write_tokens > 0 {
        limitations.push(format!(
            "En {unsplit_cache_write_runs} corrida(s) llegaron {unsplit_cache_write_tokens} tokens \
             de escritura de cache sin desglose de TTL (`cache_write_unsplit_tokens`): se ponderaron \
             con el peso de 5 min (1,25×), igual que `ak_drivers::RunUsage::billable_by_model()` \
             (cota inferior frente a 1 h = 2,0×)."
        ));
    }
    if zero_usage_runs > 0 {
        limitations.push(format!(
            "En {zero_usage_runs} corrida(s) no se registró uso de tokens (`usage_by_model` vacío o \
             en cero): sumaron 0 al numerador; revisá si hubo fallos de captura o corridas abortadas \
             antes del primer turno."
        ));
    }
    if agent_overclaimed > 0 {
        limitations.push(format!(
            "En {agent_overclaimed} evaluación(es) el agente declaró éxito (`agent_declared_done = true`) \
             pero `verify_cmd` falló: contaron como NO entregadas."
        ));
    }
    if !overhead_roles.is_empty() {
        let names: Vec<&str> = overhead_roles.iter().map(|r| r.role.as_str()).collect();
        limitations.push(format!(
            "Roles sin casos asignados en el set ({}) no tienen fila propia en `[roles]`, pero sus \
             tokens ponderados se suman completos en `[total]`.",
            names.join(", ")
        ));
    }

    let baseline = Baseline {
        source: source_doc.to_owned(),
        measured: Some(measured),
        set_sha256: Some(set.sha256.clone()),
        prices_sha256: Some(prices.sha256.clone()),
        total: Some(total),
        roles: baseline_roles,
    };

    let pr_48h = (pr_summary.outcomes_with_fields > 0).then_some(pr_summary);

    Ok(ComputedBaseline {
        baseline,
        roles: computed_roles,
        overhead_roles,
        total_runs,
        total_tokens,
        no_case_runs,
        no_case_weighted,
        out_of_set_runs,
        out_of_set_weighted,
        unsplit_cache_write_runs,
        unsplit_cache_write_tokens,
        zero_usage_runs,
        pr_48h,
        raw_sha256: dataset.canonical_sha256.clone(),
        set_name: set.meta.name.clone(),
        set_version: set.meta.version,
        set_sha256: set.sha256.clone(),
        prices_sha256: prices.sha256.clone(),
        prices_version: prices.version.clone(),
        tool: dataset.header.tool.clone(),
        tool_version: dataset.header.tool_version.clone(),
        started_at: dataset.header.started_at.to_rfc3339(),
        finished_at: dataset.header.finished_at.to_rfc3339(),
        machine: dataset.header.machine.clone(),
        flags: dataset.header.flags.clone(),
        notes: dataset.header.notes.clone(),
        limitations,
    })
}

/// Serializa `baseline.toml` de forma determinista.
pub fn render_toml(computed: &ComputedBaseline) -> Result<String, EvalError> {
    let body = toml::to_string_pretty(&computed.baseline)
        .map_err(|e| EvalError::Invalid(format!("error al serializar baseline.toml: {e}")))?;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generado por `ak-evals baseline compute`. No editar a mano: recalcular desde datos crudos."
    );
    let _ = writeln!(out, "# raw_sha256 = \"{}\"\n", computed.raw_sha256);
    out.push_str(&body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Genera `docs/evals/baseline.md` de forma determinista (sin reloj ni rutas absolutas).
pub fn render_markdown(computed: &ComputedBaseline) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "# Baseline · {} ({})\n",
        computed.tool, computed.tool_version
    );
    let _ = writeln!(
        s,
        "Generado de forma determinista por `ak-evals baseline compute` a partir de datos crudos. \
         No editar a mano.\n"
    );

    let _ = writeln!(s, "## Metodología y huellas\n");
    let _ = writeln!(
        s,
        "- Herramienta: `{}` (`{}`)",
        computed.tool, computed.tool_version
    );
    let _ = writeln!(
        s,
        "- Ventana UTC: `{}` a `{}`",
        computed.started_at, computed.finished_at
    );
    let _ = writeln!(
        s,
        "- Set: `{}` v{} (`set_sha256 = {}`)",
        computed.set_name, computed.set_version, computed.set_sha256
    );
    let _ = writeln!(
        s,
        "- Tabla de precios congelada: `{FROZEN_PRICES}` (`{}`, `prices_sha256 = {}`)",
        computed.prices_version, computed.prices_sha256
    );
    let _ = writeln!(
        s,
        "- Huella canónica de datos crudos: `raw_sha256 = {}`",
        computed.raw_sha256
    );
    let _ = writeln!(s, "- Máquina: {}", computed.machine);
    if !computed.flags.is_empty() {
        let pairs: Vec<String> = computed
            .flags
            .iter()
            .map(|(k, v)| format!("`{k}={v}`"))
            .collect();
        let _ = writeln!(s, "- Flags: {}", pairs.join(", "));
    }
    if let Some(notes) = &computed.notes {
        let _ = writeln!(s, "- Notas: {notes}");
    }

    let _ = writeln!(s, "\n## Cifras del sistema (`[total]`)\n");
    if let Some(t) = &computed.baseline.total {
        let _ = writeln!(
            s,
            "| Métrica | Valor |\n|---|---:|\n\
             | Casos evaluados | {} |\n\
             | Entregados (`verify_cmd == 0`) | {} ({:.1}%) |\n\
             | Corridas totales | {} |\n\
             | Tokens ponderados totales | {} |\n\
             | **Tokens ponderados por issue entregado** | **{}** |\n\
             | Trabajo fuera del set (`case_id` ausente, `actionable_work = true`) | {} ({} tokens ponderados) |\n\
             | Despertares ociosos (`actionable_work = false`) | {} ({} tokens ponderados) |",
            t.cases,
            t.delivered,
            t.success_rate * 100.0,
            computed.total_runs,
            t.total_weighted,
            t.weighted_per_delivered,
            computed.out_of_set_runs,
            computed.out_of_set_weighted,
            t.idle_wakes,
            t.idle_weighted
        );
    }

    let _ = writeln!(s, "\n## Por rol\n");
    let _ = writeln!(
        s,
        "| Rol | Casos | Entregados | Éxito | Corridas | Tokens ponderados | Por issue entregado | Despertares ociosos | Tokens ociosos |"
    );
    let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in &computed.roles {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {:.1}% | {} | {} | {} | {} | {} |",
            r.role,
            r.cases,
            r.delivered,
            r.success_rate * 100.0,
            r.runs,
            r.tokens.weighted,
            r.weighted_per_delivered,
            r.idle_wakes,
            r.idle_weighted
        );
    }

    if !computed.overhead_roles.is_empty() {
        let _ = writeln!(
            s,
            "\n## Roles sin casos en el set (incluidos en `[total]`)\n"
        );
        let _ = writeln!(
            s,
            "| Rol | Corridas | Tokens ponderados | Despertares ociosos | Tokens ociosos |"
        );
        let _ = writeln!(s, "|---|---:|---:|---:|---:|");
        for r in &computed.overhead_roles {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} |",
                r.role, r.runs, r.tokens.weighted, r.idle_wakes, r.idle_weighted
            );
        }
    }

    let _ = writeln!(s, "\n## Desglose de tokens del sistema\n");
    let _ = writeln!(
        s,
        "| Contador | Tokens |\n|---|---:|\n\
         | `input` | {} |\n\
         | `cache_write_5m` | {} |\n\
         | `cache_write_1h` | {} |\n\
         | `cache_read` | {} |\n\
         | `output` | {} |\n\
         | **ponderados (ADR-0010)** | **{}** |",
        computed.total_tokens.input,
        computed.total_tokens.cache_write_5m,
        computed.total_tokens.cache_write_1h,
        computed.total_tokens.cache_read,
        computed.total_tokens.output,
        computed.total_tokens.weighted
    );

    if let Some(pr) = &computed.pr_48h {
        let _ = writeln!(
            s,
            "\n## Definición ampliada (PR mergeado + CI en verde + sin revert en 48 h)\n"
        );
        let _ = writeln!(
            s,
            "Los números canónicos de arriba usan `verify_cmd == 0` para ser comparables con \
             `just evals`. Por separado, sobre los registros que informaron campos de PR/CI/revert:"
        );
        let _ = writeln!(s);
        let _ = writeln!(
            s,
            "- Evaluaciones con campos de PR/CI/revert: {}",
            pr.outcomes_with_fields
        );
        let _ = writeln!(s, "- PR abiertos: {}", pr.pr_opened);
        let _ = writeln!(s, "- PR mergeados: {}", pr.pr_merged);
        let _ = writeln!(s, "- CI en verde: {}", pr.ci_passed);
        let _ = writeln!(s, "- Revertidos en 48 h: {}", pr.reverted_within_48h);
        let _ = writeln!(
            s,
            "- Entregados según `docs/evals/README.md` (sobre {} completos): {}",
            pr.complete_outcomes, pr.delivered_pr_48h
        );
    }

    let _ = writeln!(s, "\n## Definiciones y limitaciones\n");
    let _ = writeln!(
        s,
        "- Ponderación (ADR-0010): `input + 1,25·cache_write_5m + 2,0·cache_write_1h + 0,1·cache_read + r_out·output` \
         calculada con `ak_ledger::price` sobre `{FROZEN_PRICES}`."
    );
    let _ = writeln!(
        s,
        "- Numerador por rol: suma de todas las corridas del rol (entregadas, no entregadas y \
         despertares sin caso), dividida por los casos entregados del rol. `[total]` suma además \
         los roles sin casos asignados."
    );
    for lim in &computed.limitations {
        let _ = writeln!(s, "- {lim}");
    }
    s
}
