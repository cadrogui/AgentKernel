//! Tests del kit del baseline (T-28, RH-15, E0-S5, ADR-0063):
//! - cálculo contra cifras hechas a mano (dos modelos, 5 contadores, no entregado, ocioso, rol sin casos),
//! - equivalencia con la ponderación del harness,
//! - cada error del validador con archivo y línea,
//! - determinismo (incluyendo registros en otro orden),
//! - importador con fixtures `stream/*.jsonl` del `claude` falso y prueba de no fuga de texto,
//! - envoltorio `scripts/paperclip-claude-capture.sh` con el `claude` falso,
//! - validador de set (`validate_all`),
//! - punta a punta: datos crudos de ejemplo → `baseline.toml` → reporte con diferencia.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::{RunId, TenantId};
use ak_drivers::{LedgerContext, RunUsage, TokenCounts, TurnUsage, ledger_drafts};
use ak_evals::baseline_calc::{
    DEFAULT_SOURCE_DOC, compute_baseline, price_model_usage, render_markdown, render_toml,
};
use ak_evals::import::{ImportRunMeta, import_stream_file, import_stream_json, load_sidecar};
use ak_evals::raw::{
    ModelTokenUsage, RawRecord, RawRunOutcome, load_raw_records, parse_jsonl_str, validate_raw,
};
use ak_evals::runner::FROZEN_PRICES;
use ak_evals::{Baseline, CaseSet, FrozenPrices, LoadedBaseline};
use chrono::{DateTime, Utc};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn fixture_raw_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/example-baseline-raw.jsonl")
}

fn synthetic_set() -> CaseSet {
    CaseSet::load(&repo_root().join("evals/issues")).unwrap()
}

fn frozen_prices() -> FrozenPrices {
    FrozenPrices::load(&repo_root().join(FROZEN_PRICES)).unwrap()
}

fn ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

#[test]
fn baseline_calculation_matches_hand_arithmetic() {
    // Cuenta a mano sobre `evals/baseline/prices.toml`:
    //   claude-sonnet-5-5:       input=2.00, output=10.00 -> r_out = 5
    //   claude-haiku-4-5-20251001: input=1.00, output=5.00 -> r_out = 5
    //   weighted = input + 1.25*cw5 + 2.0*cw1h + 0.1*cache_read + r_out*output
    //
    // run-01 (dev, config-puerto, accionable):
    //   sonnet: 100 + 1.25*800 + 2*200 + 0.1*1000 + 5*50  = 100 + 1000 + 400 + 100 + 250 = 1850
    //   haiku:  200 + 1.25*400 + 2*100 + 0.1*500  + 5*20  = 200 + 500  + 200 + 50  + 100 = 1050
    //   subtotal run-01 = 2900
    // run-02 (dev, readme-titulo, accionable, cache_write_ttl_split=false):
    //   sonnet: 100 + 1.25*400 + 0 + 0.1*2000 + 5*60 = 100 + 500 + 0 + 200 + 300 = 1100
    // run-03 (dev, script-suma, accionable):
    //   sonnet: 50 + 0 + 2*300 + 0.1*1500 + 5*40 = 50 + 0 + 600 + 150 + 200 = 1000
    // run-04 (dev, version-semver, accionable, NO ENTREGADO: verify_exit_code=1, agent_declared_done=true):
    //   sonnet: 300 + 1.25*800 + 2*500 + 0.1*4000 + 5*100 = 300 + 1000 + 1000 + 400 + 500 = 3200
    // run-05 (dev, sin caso, despertar ocioso: actionable_work=false):
    //   sonnet: 50 + 1.25*400 + 0 + 0.1*1500 + 5*20 = 50 + 500 + 0 + 150 + 100 = 800
    // run-06 (planner, rol SIN casos en el set, despertar ocioso: actionable_work=false):
    //   sonnet: 100 + 1.25*800 + 2*200 + 0.1*2000 + 5*60 = 100 + 1000 + 400 + 200 + 300 = 2000
    //
    // Rol dev:
    //   casos = 4, entregados = 3 (verify_exit_code == 0; version-semver cuenta NO entregado)
    //   success_rate = 3/4 = 0.75
    //   tokens ponderados dev = 2900 + 1100 + 1000 + 3200 + 800 = 9000
    //   weighted_per_delivered dev = 9000 / 3 = 3000
    //   idle_wakes dev = 1, idle_weighted dev = 800
    //
    // Sistema [total]:
    //   casos = 4, entregados = 3, success_rate = 0.75
    //   tokens ponderados totales = 9000 + 2000 = 11000
    //   weighted_per_delivered total = 11000 / 3 = 3666 (división entera `per_delivered_issue`)
    //   idle_wakes total = 2, idle_weighted total = 800 + 2000 = 2800
    let set = synthetic_set();
    let prices = frozen_prices();
    let located = load_raw_records(&fixture_raw_path()).unwrap();
    let dataset = validate_raw(&located, &set, &prices).unwrap();
    let computed = compute_baseline(&dataset, &set, &prices, DEFAULT_SOURCE_DOC).unwrap();

    assert_eq!(computed.baseline.roles.len(), 1);
    let dev = &computed.baseline.roles["dev"];
    assert_eq!(dev.cases, Some(4));
    assert!((dev.success_rate - 0.75).abs() < 1e-12);
    assert_eq!(dev.weighted_per_delivered, 3000);

    let total = computed.baseline.total.as_ref().unwrap();
    assert_eq!(total.cases, 4);
    assert_eq!(total.delivered, 3);
    assert!((total.success_rate - 0.75).abs() < 1e-12);
    assert_eq!(total.total_weighted, 11_000);
    assert_eq!(total.weighted_per_delivered, 3666);
    assert_eq!(total.idle_wakes, 2);
    assert_eq!(total.idle_weighted, 2800);

    assert_eq!(computed.overhead_roles.len(), 1);
    assert_eq!(computed.overhead_roles[0].role, "planner");
    assert_eq!(computed.overhead_roles[0].tokens.weighted, 2000);
    assert_eq!(computed.unsplit_cache_write_runs, 1);

    // Definición ampliada PR/CI/48h informada aparte: script-suma tuvo revert en 48h -> 2/4.
    let pr = computed.pr_48h.as_ref().unwrap();
    assert_eq!(pr.outcomes_with_fields, 4);
    assert_eq!(pr.complete_outcomes, 4);
    assert_eq!(pr.delivered_pr_48h, 2);
    assert_eq!(pr.reverted_within_48h, 1);

    // El markdown incluye huellas, limitaciones (TTL sin desglose y declaración del agente).
    let md = render_markdown(&computed);
    assert!(md.contains(&set.sha256));
    assert!(md.contains(&prices.sha256));
    assert!(md.contains(&computed.raw_sha256));
    assert!(md.contains("cache_write_ttl_split = false"));
    assert!(md.contains("agent_declared_done = true"));
    assert!(md.contains("planner"));
}

#[test]
fn weighting_is_equivalent_to_harness_ledger_path() {
    let prices = frozen_prices();
    let cases = [
        ("claude-sonnet-5-5", 137, 913, 0, 18_307, 289),
        ("claude-sonnet-5-5", 41, 0, 6_236, 6_093, 198),
        ("claude-sonnet-5-5", 103, 811, 209, 1_007, 53),
        ("claude-haiku-4-5-20251001", 420, 333, 111, 777, 35),
    ];

    for (model, input, cw5, cw1h, read, output) in cases {
        let model_usage = ModelTokenUsage {
            input,
            cache_write_5m: cw5,
            cache_write_1h: cw1h,
            cache_read: read,
            output,
            cache_write_ttl_split: true,
        };
        let baseline_weighted = price_model_usage(&prices.table, model, &model_usage).weighted;

        // Camino del harness: `ak_drivers::ledger_drafts` + `ak_ledger::price`
        let run_usage = RunUsage {
            turns: vec![TurnUsage {
                message_id: "m1".to_owned(),
                model: model.to_owned(),
                counts: TokenCounts {
                    input,
                    cache_write_5m: cw5,
                    cache_write_1h: cw1h,
                    cache_read: read,
                    output,
                },
            }],
            ..Default::default()
        };
        let ctx = LedgerContext {
            tenant_id: TenantId::INTERNAL,
            run_id: RunId::from_uuid(uuid::Uuid::nil()),
            role: "dev".to_owned(),
            profile: "p".to_owned(),
            provider: "subscription".to_owned(),
            default_model: model.to_owned(),
            provider_cost_micros: Some(0),
        };
        let harness_weighted: u64 = ledger_drafts(&ctx, &run_usage)
            .into_iter()
            .map(|draft| ak_ledger::price(&prices.table, draft).weighted_tokens())
            .sum();

        assert_eq!(
            baseline_weighted, harness_weighted,
            "divergencia para {model} ({input}, {cw5}, {cw1h}, {read}, {output})"
        );
    }
}

#[test]
fn calculation_is_deterministic_across_runs_and_record_order() {
    let set = synthetic_set();
    let prices = frozen_prices();
    let raw_text = std::fs::read_to_string(fixture_raw_path()).unwrap();

    let loc1 = parse_jsonl_str(Path::new("a.jsonl"), &raw_text).unwrap();
    let ds1 = validate_raw(&loc1, &set, &prices).unwrap();
    let c1 = compute_baseline(&ds1, &set, &prices, DEFAULT_SOURCE_DOC).unwrap();
    let toml1 = render_toml(&c1).unwrap();
    let md1 = render_markdown(&c1);

    // Invertimos el orden de todas las líneas del NDJSON.
    let mut lines: Vec<&str> = raw_text.lines().collect();
    lines.reverse();
    let reversed = lines.join("\n") + "\n";

    let loc2 = parse_jsonl_str(Path::new("b.jsonl"), &reversed).unwrap();
    let ds2 = validate_raw(&loc2, &set, &prices).unwrap();
    let c2 = compute_baseline(&ds2, &set, &prices, DEFAULT_SOURCE_DOC).unwrap();
    let toml2 = render_toml(&c2).unwrap();
    let md2 = render_markdown(&c2);

    assert_eq!(toml1.as_bytes(), toml2.as_bytes());
    assert_eq!(md1.as_bytes(), md2.as_bytes());
    assert_eq!(ds1.canonical_sha256, ds2.canonical_sha256);

    // El TOML generado vuelve a parsear con `Baseline::parse` sin pérdidas.
    let parsed = Baseline::parse(Path::new("baseline.toml"), &toml1).unwrap();
    assert_eq!(parsed, c1.baseline);
}

#[test]
fn baseline_toml_without_total_still_loads() {
    let legacy = r#"
source = "docs/evals/baseline.md"
measured = "2026-10-20"

[roles.dev]
weighted_per_delivered = 120000
success_rate = 0.75
cases = 20
"#;
    let parsed = Baseline::parse(Path::new("legacy.toml"), legacy).unwrap();
    assert!(parsed.total.is_none());
    assert_eq!(parsed.roles["dev"].weighted_per_delivered, 120_000);
}

#[test]
fn validator_reports_every_error_with_file_and_line() {
    let set = synthetic_set();
    let prices = frozen_prices();
    let base_text = std::fs::read_to_string(fixture_raw_path()).unwrap();
    let base_lines: Vec<&str> = base_text.lines().collect();

    let check_parse_err = |text: &str, expected_loc: &str, expected_msg: &str| {
        let err = parse_jsonl_str(Path::new("datos.jsonl"), text)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(expected_loc),
            "esperaba {expected_loc} en: {err}"
        );
        assert!(
            err.contains(expected_msg),
            "esperaba {expected_msg} en: {err}"
        );
    };
    let check_val_err = |text: &str, expected_loc: &str, expected_msg: &str| {
        let loc = parse_jsonl_str(Path::new("datos.jsonl"), text).unwrap();
        let err = validate_raw(&loc, &set, &prices).unwrap_err().to_string();
        assert!(
            err.contains(expected_loc),
            "esperaba {expected_loc} en: {err}"
        );
        assert!(
            err.contains(expected_msg),
            "esperaba {expected_msg} en: {err}"
        );
    };

    // 1. Campo desconocido (deny_unknown_fields) en línea 1.
    let unknown_field = base_text.replacen("\"schema\":1", "\"schema\":1,\"extra\":true", 1);
    check_parse_err(&unknown_field, "datos.jsonl:1:", "JSON inválido");

    // 2. Schema distinto de 1 en línea 2.
    let bad_schema = format!(
        "{}\n{}\n",
        base_lines[0],
        base_lines[1].replace("\"schema\":1", "\"schema\":2")
    );
    check_parse_err(&bad_schema, "datos.jsonl:2:", "schema = 2");

    // 3. Cabecera duplicada en línea 2.
    let dup_header = format!("{}\n{}\n", base_lines[0], base_lines[0]);
    check_val_err(&dup_header, "datos.jsonl:2:", "cabecera duplicada");

    // 4. Sin cabecera.
    let no_header = base_lines[1..].join("\n") + "\n";
    let loc = parse_jsonl_str(Path::new("datos.jsonl"), &no_header).unwrap();
    let err = validate_raw(&loc, &set, &prices).unwrap_err().to_string();
    assert!(err.contains("cabecera"), "{err}");

    // 5. ID de corrida repetido (línea 3 repite `run-01`).
    let mut dup_run = base_lines.clone();
    let r2 = dup_run[2].replace("\"id\":\"run-02\"", "\"id\":\"run-01\"");
    dup_run[2] = &r2;
    check_val_err(
        &dup_run.join("\n"),
        "datos.jsonl:3:",
        "id de corrida repetido",
    );

    // 6. Caso que no está en el set (línea 2).
    let mut bad_case = base_lines.clone();
    let c1 = bad_case[1].replace("config-puerto", "caso-inexistente");
    bad_case[1] = &c1;
    check_val_err(&bad_case.join("\n"), "datos.jsonl:2:", "no está en el set");

    // 7. Caso del set sin resultado (quitamos la última línea = version-semver).
    let missing_outcome = base_lines[..base_lines.len() - 1].join("\n") + "\n";
    let loc = parse_jsonl_str(Path::new("datos.jsonl"), &missing_outcome).unwrap();
    let err = validate_raw(&loc, &set, &prices).unwrap_err().to_string();
    assert!(err.contains("version-semver"), "{err}");
    assert!(err.contains("sin registro de resultado"), "{err}");

    // 8. Modelo ausente de la tabla congelada (línea 3).
    let mut bad_model = base_lines.clone();
    let m2 = bad_model[2].replace("claude-sonnet-5-5", "modelo-fantasma-99");
    bad_model[2] = &m2;
    check_val_err(
        &bad_model.join("\n"),
        "datos.jsonl:3:",
        "ausente de la tabla congelada",
    );

    // 9. Fin anterior al inicio en corrida (línea 2).
    let mut inverted = base_lines.clone();
    let inv = inverted[1].replace(
        "\"finished_at\":\"2026-12-01T10:05:00Z\"",
        "\"finished_at\":\"2026-12-01T09:59:00Z\"",
    );
    inverted[1] = &inv;
    check_val_err(
        &inverted.join("\n"),
        "datos.jsonl:2:",
        "anterior a started_at",
    );

    // 10. Corrida fuera de las fechas de la cabecera (línea 2).
    let mut outside = base_lines.clone();
    let out_line = outside[1]
        .replace("2026-12-01T10:00:00Z", "2026-11-30T23:59:00Z")
        .replace("2026-12-01T10:05:00Z", "2026-12-01T00:01:00Z");
    outside[1] = &out_line;
    check_val_err(
        &outside.join("\n"),
        "datos.jsonl:2:",
        "fuera de las fechas de la cabecera",
    );

    // 11. Tokens que desbordan (línea 2).
    let mut overflow = base_lines.clone();
    let ov = overflow[1].replace("\"output\":50", &format!("\"output\":{}", u64::MAX / 2));
    overflow[1] = &ov;
    check_val_err(&overflow.join("\n"), "datos.jsonl:2:", "desborde");

    // 12. `cache_write_ttl_split = false` con `cache_write_1h > 0` (línea 2).
    let mut bad_split = base_lines.clone();
    let bs = bad_split[1].replacen(
        "\"cache_write_ttl_split\":true",
        "\"cache_write_ttl_split\":false",
        1,
    );
    bad_split[1] = &bs;
    check_val_err(
        &bad_split.join("\n"),
        "datos.jsonl:2:",
        "cache_write_ttl_split = false",
    );

    // 13. Rol sin entregas -> error claro al calcular.
    let zero_delivered = base_text.replace("\"verify_exit_code\":0", "\"verify_exit_code\":1");
    let loc = parse_jsonl_str(Path::new("datos.jsonl"), &zero_delivered).unwrap();
    let ds = validate_raw(&loc, &set, &prices).unwrap();
    let err = compute_baseline(&ds, &set, &prices, DEFAULT_SOURCE_DOC)
        .unwrap_err()
        .to_string();
    assert!(err.contains("sin entregas"), "{err}");
}

#[test]
fn importer_handles_duplicates_subagents_truncation_and_leaks_no_text() {
    let stream_dir = repo_root().join("crates/drivers/tests/fixtures/stream");
    let meta = |id: &str| ImportRunMeta {
        id: id.to_owned(),
        role: "dev".to_owned(),
        case_id: Some("readme-titulo".to_owned()),
        started_at: ts("2026-12-01T10:00:00Z"),
        finished_at: ts("2026-12-01T10:05:00Z"),
        actionable_work: true,
        outcome: None,
    };

    // `success.jsonl` repite `msg_01` dos veces (output 12 y 85, input 6, cw5 9000) y trae
    // modelo auxiliar `claude-haiku-4-5-20251001` en `modelUsage`.
    let rec = import_stream_file(&stream_dir.join("success.jsonl"), &meta("imp-1")).unwrap();
    assert_eq!(rec.outcome, RawRunOutcome::Completed);
    let sonnet = &rec.usage_by_model["claude-sonnet-5-5"];
    // Sin doble conteo de msg_01: input = 6 + 40 + 12 = 58, cw5 = 9000 + 300 = 9300, read = 9000 + 9300 = 18300, output = 85 + 140 + 60 = 285.
    assert_eq!(sonnet.input, 58);
    assert_eq!(sonnet.cache_write_5m, 9300);
    assert_eq!(sonnet.cache_write_1h, 0);
    assert_eq!(sonnet.cache_read, 18_300);
    assert_eq!(sonnet.output, 285);
    // Modelo auxiliar de `modelUsage` incluido:
    let haiku = &rec.usage_by_model["claude-haiku-4-5-20251001"];
    assert_eq!(haiku.input, 420);
    assert_eq!(haiku.output, 35);

    // `real_2_1_292_hola.jsonl`: conserva `cache_write_1h` (6093 + 143 = 6236).
    let real =
        import_stream_file(&stream_dir.join("real_2_1_292_hola.jsonl"), &meta("imp-2")).unwrap();
    let real_sonnet = &real.usage_by_model["claude-sonnet-5-5"];
    assert_eq!(real_sonnet.cache_write_1h, 6236);
    assert_eq!(real_sonnet.cache_write_5m, 0);
    assert!(real_sonnet.cache_write_ttl_split);

    // Corrida cortada sin evento `result`: conserva los turnos medidos y marca `Truncated`.
    let success_text = std::fs::read_to_string(stream_dir.join("success.jsonl")).unwrap();
    let truncated_stream: String = success_text
        .lines()
        .take(5)
        .map(|l| format!("{l}\n"))
        .collect();
    let trunc = import_stream_json(&truncated_stream, &meta("imp-3")).unwrap();
    assert_eq!(trunc.outcome, RawRunOutcome::Truncated);
    assert_eq!(trunc.usage_by_model["claude-sonnet-5-5"].input, 46); // 6 + 40
    assert_eq!(
        trunc.usage_by_model["claude-sonnet-5-5"].cache_write_5m,
        9300
    );

    // Prueba de no fuga: sembramos una marca única en texto, ruta, thinking y session_id.
    let sentinel = "MARCA_SECRETA_NO_DEBE_APARECER_9f8e7d6c";
    let tainted = success_text
        .replace("Listo: actualicé el título.", sentinel)
        .replace("/work/README.md", &format!("/privado/{sentinel}/README.md"))
        .replace("3f2b6c1e-8a4d-4b7e-9c21-5d0e7a9f1b42", sentinel);
    let clean = import_stream_json(&tainted, &meta("imp-4")).unwrap();
    let serialized = serde_json::to_string(&RawRecord::Run(clean)).unwrap();
    assert!(
        !serialized.contains(sentinel),
        "el registro importado filtró texto del stream: {serialized}"
    );
}

#[test]
fn wrapper_preserves_stdout_exit_code_signals_and_survives_capture_failure() {
    let root = repo_root();
    let wrapper = root.join("scripts/paperclip-claude-capture.sh");
    let fake_claude = root.join("crates/drivers/tests/fixtures/fake-claude");
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");

    // 1. Mismo stdout byte a byte y mismo código de salida 0 que `fake-claude` directo.
    let direct = Command::new(&fake_claude)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("FAKE_CLAUDE_SCENARIO", "success")
        .output()
        .unwrap();
    assert!(direct.status.success());

    let wrapped = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
        .env("AK_BASELINE_ROLE", "dev")
        .env("PAPERCLIP_RUN_ID", "pc-run-42")
        .env("FAKE_CLAUDE_SCENARIO", "success")
        .output()
        .unwrap();
    assert_eq!(wrapped.status.code(), direct.status.code());
    assert_eq!(wrapped.stdout, direct.stdout);

    // Debe haber dejado exactamente un `.jsonl` idéntico a stdout y un `.meta.json` parseable.
    let entries: Vec<PathBuf> = std::fs::read_dir(&cap_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let jsonl = entries
        .iter()
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .expect("falta archivo .jsonl capturado");
    let meta_path = entries
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta archivo .meta.json");
    assert_eq!(std::fs::read(jsonl).unwrap(), direct.stdout);
    let sidecar = load_sidecar(meta_path).unwrap();
    assert_eq!(sidecar.exit_code, 0);
    assert_eq!(sidecar.paperclip_run_id.as_deref(), Some("pc-run-42"));
    assert_eq!(sidecar.role.as_deref(), Some("dev"));

    // 2. Mismo código de salida distinto de cero (`not_logged_in`).
    let direct_fail = Command::new(&fake_claude)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("FAKE_CLAUDE_SCENARIO", "not_logged_in")
        .output()
        .unwrap();
    let wrapped_fail = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
        .env("FAKE_CLAUDE_SCENARIO", "not_logged_in")
        .output()
        .unwrap();
    assert!(!direct_fail.status.success());
    assert_eq!(wrapped_fail.status.code(), direct_fail.status.code());
    assert_eq!(wrapped_fail.stdout, direct_fail.stdout);

    // 3. Si no puede escribir el registro, la corrida sigue igual y avisa por stderr.
    let blocking_file = tmp.path().join("no-es-dir");
    std::fs::write(&blocking_file, b"x").unwrap();
    let unwritable = blocking_file.join("subdir");
    let fallback = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &unwritable)
        .env("FAKE_CLAUDE_SCENARIO", "success")
        .output()
        .unwrap();
    assert_eq!(fallback.status.code(), Some(0));
    assert_eq!(fallback.stdout, direct.stdout);
    let stderr_str = String::from_utf8_lossy(&fallback.stderr);
    assert!(
        stderr_str.contains("aviso"),
        "esperaba aviso en stderr, obtuvo: {stderr_str}"
    );

    // 4. Sonda `--version` pasa directo sin crear archivos de captura.
    let probe_dir = tmp.path().join("probe-cap");
    let probe = Command::new(&wrapper)
        .args(["--version"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &probe_dir)
        .output()
        .unwrap();
    assert!(probe.status.success());
    assert!(!probe_dir.exists());

    // 5. Propagación de señal (SIGTERM sobre `hang` termina pronto).
    let hang_dir = tmp.path().join("hang-cap");
    let mut child = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &hang_dir)
        .env("FAKE_CLAUDE_SCENARIO", "hang")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < deadline,
            "el envoltorio no propagó SIGTERM a tiempo"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
}

#[test]
fn validate_set_lists_all_errors_at_once() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("_set.toml"),
        r#"
name = "roto"
version = 1
description = "set con varios errores"

[provenance]
source = "test"
author = "test"
license = "CC0-1.0"
"#,
    )
    .unwrap();
    // Dos casos rotos distintos: ambos deben aparecer en los errores.
    std::fs::write(
        tmp.path().join("caso-uno.toml"),
        r#"
id = "otro-id"
role = "dev"
title = "t"
body = "b"
verify_cmd = "true"
[provenance]
source = "s"
author = "a"
license = "CC0-1.0"
"#,
    )
    .unwrap();
    std::fs::write(
        tmp.path().join("caso-dos.toml"),
        r#"
id = "caso-dos"
role = "dev"
title = "t"
body = "b"
verify_cmd = "   "
[provenance]
source = "s"
author = "a"
license = "CC0-1.0"
"#,
    )
    .unwrap();

    let errors = CaseSet::validate_all(tmp.path()).unwrap_err();
    assert_eq!(
        errors.len(),
        2,
        "debe listar todos los errores juntos: {errors:?}"
    );
    let joined: String = errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("caso-uno.toml"), "{joined}");
    assert!(joined.contains("caso-dos.toml"), "{joined}");
}

#[test]
fn end_to_end_cli_compute_feeds_report_delta() {
    let root = repo_root();
    let bin = env!("CARGO_BIN_EXE_ak-evals");
    let tmp = tempfile::tempdir().unwrap();
    let out_toml = tmp.path().join("baseline.toml");
    let out_md = tmp.path().join("baseline.md");

    let status = Command::new(bin)
        .current_dir(&root)
        .args([
            "baseline",
            "compute",
            "--raw",
            fixture_raw_path().to_str().unwrap(),
            "--set",
            root.join("evals/issues").to_str().unwrap(),
            "--prices",
            root.join(FROZEN_PRICES).to_str().unwrap(),
            "--out-toml",
            out_toml.to_str().unwrap(),
            "--out-md",
            out_md.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let loaded = LoadedBaseline::load(&out_toml).unwrap();
    let b = loaded.baseline.as_ref().unwrap();
    assert_eq!(b.roles["dev"].weighted_per_delivered, 3000);
    assert_eq!(b.total.as_ref().unwrap().weighted_per_delivered, 3666);

    // Reporte con diferencia porcentual contra el baseline calculado (sin Postgres).
    let profile = ak_evals::Profile::load(&root, "fake-host").unwrap();
    let set = synthetic_set();
    let prices = frozen_prices();
    let exec = ak_evals::Execution {
        started_at: ts("2026-12-10T00:00:00Z"),
        finished_at: ts("2026-12-10T00:01:00Z"),
        cases: vec![ak_evals::CaseResult {
            case_id: "readme-titulo".to_owned(),
            role: "dev".to_owned(),
            repetition: 0,
            issue_id: "i1".to_owned(),
            state: "done".to_owned(),
            delivered: true,
            timed_out: false,
            runs: 1,
            ledger_entries: 1,
            unpriced_entries: 0,
            tokens: ak_evals::runner::Tokens {
                input: 100,
                cache_write_5m: 0,
                cache_write_1h: 0,
                cache_read: 0,
                output: 280,
                weighted: 1500,
            },
            wall_ms: 100,
            run_ms: 80,
            price_versions: vec![prices.version.clone()],
        }],
        efficiency: Vec::new(),
    };
    let rep = ak_evals::report::build(
        &profile,
        &set,
        &prices,
        &loaded,
        &exec,
        &root,
        ts("2026-12-10T00:01:00Z"),
    );
    assert!(rep.baseline.found);
    assert!(
        rep.baseline.warnings.is_empty(),
        "{:?}",
        rep.baseline.warnings
    );
    assert_eq!(rep.roles[0].delta_weighted_per_delivered_pct, Some(-50.0));
    let rep_md = ak_evals::report::markdown(&rep);
    assert!(rep_md.contains("-50.0%"), "{rep_md}");
    // Confirmamos también que `evals/case.toml.example` existe y no altera los sets.
    assert!(root.join("evals/case.toml.example").is_file());
    let _ = BTreeMap::<String, String>::new();
}
