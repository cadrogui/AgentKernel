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
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ak_domain::{RunId, TenantId};
use ak_drivers::{
    LedgerContext, RunUsage, SandboxEnv, TokenCounts, TurnUsage, ledger_drafts, usage_from_stream,
};
use ak_evals::baseline_calc::{
    DEFAULT_SOURCE_DOC, compute_baseline, price_model_usage, render_markdown, render_toml,
};
use ak_evals::import::{
    ImportRunMeta, import_captures_dir, import_stream_file, import_stream_json, load_sidecar,
    load_task_map, merge_runs_into_jsonl,
};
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
    assert_eq!(computed.unsplit_cache_write_tokens, 400);
    assert_eq!(computed.zero_usage_runs, 0);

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
    assert!(md.contains("cache_write_unsplit_tokens"));
    assert!(md.contains("400 tokens"));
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
            cache_write_unsplit_tokens: 0,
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

    // 12. `cache_write_unsplit_tokens > cache_write_5m` (línea 2: cw5 = 800).
    let mut bad_split = base_lines.clone();
    let bs = bad_split[1].replacen(
        "\"cache_write_unsplit_tokens\":0",
        "\"cache_write_unsplit_tokens\":801",
        1,
    );
    bad_split[1] = &bs;
    check_val_err(
        &bad_split.join("\n"),
        "datos.jsonl:2:",
        "cache_write_unsplit_tokens",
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
    assert_eq!(real_sonnet.cache_write_unsplit_tokens, 0);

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

struct ProcessGroupGuard {
    pgid: rustix::process::Pid,
}

impl ProcessGroupGuard {
    fn new(child_pid: u32) -> Self {
        Self {
            pgid: rustix::process::Pid::from_raw(child_pid as i32).expect("pid válido"),
        }
    }

    fn kill_group(&self) {
        let _ = rustix::process::kill_process_group(self.pgid, rustix::process::Signal::KILL);
    }

    fn wait_empty(&self, timeout: Duration, context: &str) {
        let deadline = Instant::now() + timeout;
        loop {
            if rustix::process::test_kill_process_group(self.pgid).is_err() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "quedaron procesos vivos en el grupo {:?} ({context})",
                self.pgid
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_group();
    }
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
    assert_eq!(sidecar.exit_code, Some(0));
    assert!(sidecar.finished_at.is_some());
    assert_eq!(sidecar.paperclip_run_id.as_deref(), Some("pc-run-42"));
    assert_eq!(sidecar.role.as_deref(), Some("dev"));

    // Permisos estrictos: directorio 0700 y archivos 0600 (K3).
    assert_eq!(
        std::fs::metadata(&cap_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(jsonl).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(meta_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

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

    // 5. Propagación de señal (SIGTERM sobre `hang` termina pronto y no deja nietos huérfanos).
    let hang_dir = tmp.path().join("hang-cap");
    let hang_record = tmp.path().join("hang-record");
    let mut child = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &hang_dir)
        .env("FAKE_CLAUDE_SCENARIO", "hang")
        .env("FAKE_CLAUDE_RECORD", &hang_record)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let _hang_guard = ProcessGroupGuard::new(child.id());
    let grandchild_file = hang_record.join("grandchild_pid");
    let ready_deadline = Instant::now() + Duration::from_secs(3);
    let grandchild_pid: i32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&grandchild_file)
            && let Ok(parsed) = raw.trim().parse::<i32>()
            && parsed > 0
        {
            break parsed;
        }
        assert!(
            Instant::now() < ready_deadline,
            "el falso en escenario hang no escribió grandchild_pid a tiempo"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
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
    assert_eq!(
        status.signal(),
        Some(15),
        "el envoltorio debe terminar por SIGTERM (status={status:?})"
    );
    let gc_pid = rustix::process::Pid::from_raw(grandchild_pid).unwrap();
    let gc_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if rustix::process::test_kill_process(gc_pid).is_err() {
            break;
        }
        assert!(
            Instant::now() < gc_deadline,
            "quedó el proceso nieto huérfano vivo (pid={grandchild_pid}) tras SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // 6. Salida normal con nieto reteniendo stdout (`background`) no bloquea ni trunca stdout.
    let bg_dir = tmp.path().join("bg-cap");
    let bg_record = tmp.path().join("bg-record");
    let mut bg_child = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &bg_dir)
        .env("FAKE_CLAUDE_SCENARIO", "background")
        .env("FAKE_CLAUDE_RECORD", &bg_record)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let bg_guard = ProcessGroupGuard::new(bg_child.id());
    let bg_deadline = Instant::now() + Duration::from_secs(5);
    let bg_status = loop {
        if let Some(st) = bg_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < bg_deadline,
            "el envoltorio quedó colgado esperando a un nieto tras salida normal"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(bg_status.success());
    // Limpiar el grupo completo (subshell bash + bisnieto `sleep 60`) y comprobar que no sobreviven descendientes.
    bg_guard.kill_group();
    bg_guard.wait_empty(Duration::from_secs(2), "subtest background");
    let mut bg_stdout = Vec::new();
    bg_child
        .stdout
        .as_mut()
        .unwrap()
        .read_to_end(&mut bg_stdout)
        .unwrap();
    assert_eq!(bg_stdout, direct.stdout);

    // 7. Salida normal mayor que el buffer del pipe (~160 KiB) llega íntegra sin truncarse.
    let big_script = tmp.path().join("big-stdout.sh");
    std::fs::write(
        &big_script,
        "#!/bin/sh\nawk 'BEGIN { for (i = 0; i < 4096; i++) printf \"{\\\"i\\\":%04d,\\\"pad\\\":\\\"0123456789abcdef0123456789\\\"}\\n\", i }'\n",
    )
    .unwrap();
    let mut bp = std::fs::metadata(&big_script).unwrap().permissions();
    bp.set_mode(0o755);
    std::fs::set_permissions(&big_script, bp).unwrap();
    let big_direct = Command::new(&big_script)
        .args(["--output-format", "stream-json"])
        .output()
        .unwrap();
    assert!(big_direct.status.success());
    assert!(big_direct.stdout.len() > 131_072);
    let big_dir = tmp.path().join("big-cap");
    let big_wrapped = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &big_script)
        .env("AK_BASELINE_CAPTURE_DIR", &big_dir)
        .output()
        .unwrap();
    assert!(big_wrapped.status.success());
    assert_eq!(big_wrapped.stdout, big_direct.stdout);
    let big_jsonl = std::fs::read_dir(&big_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .expect("falta .jsonl de salida grande");
    assert_eq!(std::fs::read(big_jsonl).unwrap(), big_direct.stdout);

    // 8. Regresión B1.1: STDOUT con O_NONBLOCK y ráfaga > 64 KiB no trunca STDOUT ni `.jsonl`.
    let nb_dir = tmp.path().join("nonblock-cap");
    let mut nb_child = Command::new("perl")
        .args([
            "-e",
            "use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK); my $f = fcntl(STDOUT, F_GETFL, 0); die $! unless defined $f; fcntl(STDOUT, F_SETFL, $f | O_NONBLOCK) or die $!; exec @ARGV or exit 127;",
            "--",
        ])
        .arg(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &big_script)
        .env("AK_BASELINE_CAPTURE_DIR", &nb_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let _nb_guard = ProcessGroupGuard::new(nb_child.id());
    let mut nb_stdout = Vec::new();
    let mut nb_reader = nb_child.stdout.take().unwrap();
    let mut chunk = [0u8; 4096];
    loop {
        let n = nb_reader.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        nb_stdout.extend_from_slice(&chunk[..n]);
        // Pausa breve para forzar presión de escritura (EAGAIN) en STDOUT no bloqueante.
        std::thread::sleep(Duration::from_millis(2));
    }
    let nb_status = nb_child.wait().unwrap();
    assert!(nb_status.success());
    assert_eq!(
        nb_stdout, big_direct.stdout,
        "STDOUT no bloqueante truncó o alteró bytes"
    );
    let nb_jsonl = std::fs::read_dir(&nb_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .expect("falta .jsonl de STDOUT no bloqueante");
    assert_eq!(std::fs::read(nb_jsonl).unwrap(), big_direct.stdout);

    // 9. Regresión B1.2: SIGTERM con STDOUT bloqueante llena (> 64 KiB) sin lector se propaga a tiempo.
    let full_script = tmp.path().join("full-stdout.sh");
    std::fs::write(
        &full_script,
        "#!/bin/sh\nawk 'BEGIN { for (i = 0; i < 8192; i++) printf \"{\\\"i\\\":%04d,\\\"pad\\\":\\\"0123456789abcdef0123456789\\\"}\\n\", i }'\nsleep 60\n",
    )
    .unwrap();
    let mut fp = std::fs::metadata(&full_script).unwrap().permissions();
    fp.set_mode(0o755);
    std::fs::set_permissions(&full_script, fp).unwrap();
    let full_dir = tmp.path().join("full-cap");
    let mut full_child = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &full_script)
        .env("AK_BASELINE_CAPTURE_DIR", &full_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let full_guard = ProcessGroupGuard::new(full_child.id());
    // Esperar a que la captura supere 80 KiB (16 KiB de pipe en macOS + 64 KiB de buffer interno)
    // para garantizar que STDOUT esté realmente saturado antes de señalizar.
    let fill_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let filled = std::fs::read_dir(&full_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
            .and_then(|p| std::fs::metadata(p).ok())
            .is_some_and(|m| m.len() >= 81_920);
        if filled {
            break;
        }
        assert!(
            Instant::now() < fill_deadline,
            "full-stdout.sh no llenó el buffer de captura a tiempo"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let full_pid = rustix::process::Pid::from_raw(full_child.id() as i32).unwrap();
    rustix::process::kill_process(full_pid, rustix::process::Signal::TERM).unwrap();
    let full_deadline = Instant::now() + Duration::from_secs(5);
    let full_status = loop {
        if let Some(st) = full_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < full_deadline,
            "el envoltorio quedó colgado ante SIGTERM con STDOUT llena sin leerse"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(
        full_status.signal(),
        Some(15),
        "el envoltorio debía morir por SIGTERM con STDOUT llena (status={full_status:?})"
    );
    let full_meta = std::fs::read_dir(&full_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta .meta.json tras SIGTERM con STDOUT llena");
    let full_sidecar = load_sidecar(&full_meta).unwrap();
    assert_eq!(full_sidecar.exit_code, Some(143));
    assert!(full_sidecar.finished_at.is_some());
    full_guard.wait_empty(Duration::from_secs(2), "subtest full stdout SIGTERM");

    // 10. Regresión B1.3: cierre temprano del lector de STDOUT (EPIPE) no cuelga y conserva lo capturado.
    let epipe_dir = tmp.path().join("epipe-cap");
    let mut epipe_child = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &full_script)
        .env("AK_BASELINE_CAPTURE_DIR", &epipe_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let epipe_guard = ProcessGroupGuard::new(epipe_child.id());
    let mut epipe_head = [0u8; 64];
    let mut epipe_stdout = epipe_child.stdout.take().unwrap();
    let head_n = epipe_stdout.read(&mut epipe_head).unwrap();
    assert!(head_n > 0);
    drop(epipe_stdout);
    let epipe_deadline = Instant::now() + Duration::from_secs(5);
    let epipe_status = loop {
        if let Some(st) = epipe_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < epipe_deadline,
            "el envoltorio quedó colgado tras cierre temprano de STDOUT (EPIPE)"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(
        !epipe_status.success(),
        "esperaba salida por señal/error tras EPIPE, obtuvo {epipe_status:?}"
    );
    let epipe_meta = std::fs::read_dir(&epipe_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta .meta.json tras EPIPE");
    assert!(load_sidecar(&epipe_meta).unwrap().finished_at.is_some());
    let epipe_jsonl = std::fs::read_dir(&epipe_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .expect("falta .jsonl tras EPIPE");
    assert!(std::fs::metadata(epipe_jsonl).unwrap().len() >= head_n as u64);
    let mut epipe_stderr = String::new();
    epipe_child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut epipe_stderr)
        .unwrap();
    assert!(
        epipe_stderr.is_empty(),
        "no debía haber avisos de Perl en stderr tras EPIPE: {epipe_stderr:?}"
    );
    epipe_guard.wait_empty(Duration::from_secs(2), "subtest EPIPE");

    // 11. Regresión R5-B1(1): STDOUT como socketpair(AF_UNIX) bloqueante saturado y desalineado + SIGTERM.
    let sock_dir = tmp.path().join("sock-cap");
    let (mut sock_parent, sock_child_fd) = UnixStream::pair().unwrap();
    let mut sock_child = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &full_script)
        .env("AK_BASELINE_CAPTURE_DIR", &sock_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(sock_child_fd)))
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let sock_guard = ProcessGroupGuard::new(sock_child.id());
    // Leer 3_000 B al inicio (deja 3_000 B libres ∈ [SO_SNDLOWAT=2048, 8191] en macOS) para
    // ejercitar flush_stdout_once en el bucle principal; esperar >= 73_728 B (socket + $out_buf)
    // y leer otros 3_000 B antes de SIGTERM para ejercitar también el vaciado post-salida.
    let mut sock_head = [0u8; 3_000];
    sock_parent.read_exact(&mut sock_head).unwrap();
    let sock_fill_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let filled = std::fs::read_dir(&sock_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
            .and_then(|p| std::fs::metadata(p).ok())
            .is_some_and(|m| m.len() >= 73_728);
        if filled {
            break;
        }
        assert!(
            Instant::now() < sock_fill_deadline,
            "socketpair no llenó el buffer de captura a tiempo"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut sock_mid = [0u8; 3_000];
    sock_parent.read_exact(&mut sock_mid).unwrap();
    let sock_pid = rustix::process::Pid::from_raw(sock_child.id() as i32).unwrap();
    rustix::process::kill_process(sock_pid, rustix::process::Signal::TERM).unwrap();
    let sock_deadline = Instant::now() + Duration::from_secs(5);
    let sock_status = loop {
        if let Some(st) = sock_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < sock_deadline,
            "el envoltorio quedó colgado ante SIGTERM con STDOUT socketpair saturado"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    drop(sock_parent);
    assert_eq!(
        sock_status.signal(),
        Some(15),
        "el envoltorio debía morir por SIGTERM con socketpair saturado (status={sock_status:?})"
    );
    let sock_meta = std::fs::read_dir(&sock_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta .meta.json tras SIGTERM con socketpair");
    let sock_sidecar = load_sidecar(&sock_meta).unwrap();
    assert_eq!(sock_sidecar.exit_code, Some(143));
    assert!(sock_sidecar.finished_at.is_some());
    sock_guard.wait_empty(Duration::from_secs(2), "subtest socketpair SIGTERM");

    // 12. Regresión R5-B1(2): SIGTERM post-salida cuando el hijo terminó con 0 y STDOUT está lleno.
    let post_marker = tmp.path().join("post-exit-done");
    let post_script = tmp.path().join("fast-burst.sh");
    // 2227 líneas x 46 B = 102_442 B (~100 KiB): supera 16 KiB (pipe macOS) + 64 KiB ($out_buf),
    // pero cabe el resto (~20 KiB) en el pipe hijo->envoltorio para que el hijo salga con 0.
    std::fs::write(
        &post_script,
        format!(
            "#!/bin/sh\nawk 'BEGIN {{ for (i = 0; i < 2227; i++) printf \"{{\\\"i\\\":%04d,\\\"pad\\\":\\\"0123456789abcdef0123456789\\\"}}\\n\", i }}'\ntouch '{}'\nexit 0\n",
            post_marker.display()
        ),
    )
    .unwrap();
    let mut pp = std::fs::metadata(&post_script).unwrap().permissions();
    pp.set_mode(0o755);
    std::fs::set_permissions(&post_script, pp).unwrap();
    let post_dir = tmp.path().join("post-term-cap");
    let mut post_child = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &post_script)
        .env("AK_BASELINE_CAPTURE_DIR", &post_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let post_guard = ProcessGroupGuard::new(post_child.id());
    let post_stdout_hold = post_child.stdout.take().unwrap();
    let marker_deadline = Instant::now() + Duration::from_secs(3);
    while !post_marker.exists() {
        assert!(
            Instant::now() < marker_deadline,
            "fast-burst.sh no terminó a tiempo"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Dar margen breve para que el envoltorio coseche al hijo y entre al vaciado post-salida.
    std::thread::sleep(Duration::from_millis(80));
    let post_pid = rustix::process::Pid::from_raw(post_child.id() as i32).unwrap();
    rustix::process::kill_process(post_pid, rustix::process::Signal::TERM).unwrap();
    let post_deadline = Instant::now() + Duration::from_secs(5);
    let post_status = loop {
        if let Some(st) = post_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < post_deadline,
            "el envoltorio quedó colgado ante SIGTERM post-salida con STDOUT lleno"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    drop(post_stdout_hold);
    assert_eq!(
        post_status.signal(),
        Some(15),
        "el envoltorio debía morir por SIGTERM post-salida (status={post_status:?})"
    );
    let post_meta = std::fs::read_dir(&post_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta .meta.json tras SIGTERM post-salida");
    let post_sidecar = load_sidecar(&post_meta).unwrap();
    assert_eq!(post_sidecar.exit_code, Some(143));
    assert!(post_sidecar.finished_at.is_some());
    let post_jsonl = std::fs::read_dir(&post_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .expect("falta .jsonl tras SIGTERM post-salida");
    assert_eq!(
        std::fs::metadata(post_jsonl).unwrap().len(),
        2227 * 46,
        "el drenaje post-salida no debía truncar .jsonl ante SIGTERM"
    );
    post_guard.wait_empty(Duration::from_secs(2), "subtest post-exit SIGTERM");

    // 13. Regresión R6-B1: hijo que captura SIGTERM y sale con WIFEXITED (exit 143) con STDOUT saturado.
    let trap_script = tmp.path().join("trap-term-full.pl");
    std::fs::write(
        &trap_script,
        "#!/usr/bin/env perl\nuse strict;\nuse warnings;\n$SIG{TERM} = sub { exit 143; };\n$SIG{PIPE} = 'IGNORE';\nmy $line = '{\"i\":0,\"pad\":\"0123456789abcdef0123456789\"}' . \"\\n\";\nfor (1..4000) { syswrite(STDOUT, $line); }\nsleep 10;\n",
    )
    .unwrap();
    let mut tp = std::fs::metadata(&trap_script).unwrap().permissions();
    tp.set_mode(0o755);
    std::fs::set_permissions(&trap_script, tp).unwrap();
    let trap_dir = tmp.path().join("trap-term-cap");
    let mut trap_child = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &trap_script)
        .env("AK_BASELINE_CAPTURE_DIR", &trap_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let trap_guard = ProcessGroupGuard::new(trap_child.id());
    let trap_stdout_hold = trap_child.stdout.take().unwrap();
    let trap_fill_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let filled = std::fs::read_dir(&trap_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
            .and_then(|p| std::fs::metadata(p).ok())
            .is_some_and(|m| m.len() >= 81_920);
        if filled {
            break;
        }
        assert!(
            Instant::now() < trap_fill_deadline,
            "trap-term-full.pl no llenó el buffer de captura a tiempo"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let trap_pid = rustix::process::Pid::from_raw(trap_child.id() as i32).unwrap();
    rustix::process::kill_process(trap_pid, rustix::process::Signal::TERM).unwrap();
    let trap_deadline = Instant::now() + Duration::from_secs(5);
    let trap_status = loop {
        if let Some(st) = trap_child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < trap_deadline,
            "el envoltorio quedó colgado cuando el hijo capturó SIGTERM y salió con exit 143"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    drop(trap_stdout_hold);
    assert_eq!(
        trap_status.signal(),
        Some(15),
        "el envoltorio debía re-emitir SIGTERM aunque el hijo saliera con WIFEXITED(143) (status={trap_status:?})"
    );
    let mut trap_stderr = String::new();
    trap_child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut trap_stderr)
        .unwrap();
    assert!(
        trap_stderr.is_empty(),
        "no debía haber avisos en stderr tras SIGTERM con hijo WIFEXITED(143): {trap_stderr:?}"
    );
    let trap_meta = std::fs::read_dir(&trap_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
        })
        .expect("falta .meta.json tras SIGTERM con hijo WIFEXITED(143)");
    let trap_sidecar = load_sidecar(&trap_meta).unwrap();
    assert_eq!(trap_sidecar.exit_code, Some(143));
    assert!(trap_sidecar.finished_at.is_some());
    trap_guard.wait_empty(Duration::from_secs(2), "subtest trap SIGTERM WIFEXITED");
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

#[test]
fn stream_to_weighted_matches_harness_for_all_fixtures_mixed_and_subagent() {
    let prices = frozen_prices();
    let stream_dir = repo_root().join("crates/drivers/tests/fixtures/stream");
    let mut fixture_files: Vec<PathBuf> = std::fs::read_dir(&stream_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("jsonl"))
        .collect();
    fixture_files.sort();
    assert!(!fixture_files.is_empty());

    let check_equivalence = |label: &str, stream_text: &str| {
        let meta = ImportRunMeta {
            id: format!("eq-{label}"),
            role: "dev".to_owned(),
            case_id: Some("readme-titulo".to_owned()),
            started_at: ts("2026-12-01T10:00:00Z"),
            finished_at: ts("2026-12-01T10:05:00Z"),
            actionable_work: true,
            outcome: None,
        };
        let rec = import_stream_json(stream_text, &meta).unwrap();
        let import_weighted: u64 = rec
            .usage_by_model
            .iter()
            .map(|(m, u)| price_model_usage(&prices.table, m, u).weighted)
            .sum();

        let run_usage = usage_from_stream(stream_text, &SandboxEnv::new());
        let ctx = LedgerContext {
            tenant_id: TenantId::INTERNAL,
            run_id: RunId::from_uuid(uuid::Uuid::nil()),
            role: "dev".to_owned(),
            profile: "p".to_owned(),
            provider: "subscription".to_owned(),
            default_model: "claude-sonnet-5-5".to_owned(),
            provider_cost_micros: Some(0),
        };
        let harness_weighted: u64 = ledger_drafts(&ctx, &run_usage)
            .into_iter()
            .map(|draft| ak_ledger::price(&prices.table, draft).weighted_tokens())
            .sum();

        assert_eq!(
            import_weighted, harness_weighted,
            "divergencia desde stream para {label}: import={import_weighted}, harness={harness_weighted}"
        );
        rec
    };

    // 1. Todos los `stream/*.jsonl` del falso.
    for path in &fixture_files {
        let name = path.file_name().unwrap().to_str().unwrap();
        let text = std::fs::read_to_string(path).unwrap();
        check_equivalence(name, &text);
    }

    // 2. Caso mixto de K1: 100 000 tokens de escritura de cache de 1 h en el turno y `modelUsage`
    //    con 101 000 (exceso de 1 000 sin TTL por subagente del mismo modelo).
    //    `billable_by_model()` da `5m = 1000, 1h = 100 000` -> 201 285 ponderados (con input=10, output=5).
    let mixed_stream = concat!(
        r#"{"type":"assistant","message":{"id":"msg_mix_1","model":"claude-sonnet-5-5","usage":{"input_tokens":10,"cache_creation_input_tokens":100000,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":100000},"cache_read_input_tokens":0,"output_tokens":5}}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"modelUsage":{"claude-sonnet-5-5":{"inputTokens":10,"cacheCreationInputTokens":101000,"cacheReadInputTokens":0,"outputTokens":5}}}"#,
        "\n"
    );
    let mixed = check_equivalence("mixed-1h-plus-subagent-excess", mixed_stream);
    let u = &mixed.usage_by_model["claude-sonnet-5-5"];
    assert_eq!(u.cache_write_5m, 1_000);
    assert_eq!(u.cache_write_1h, 100_000);
    assert_eq!(u.cache_write_unsplit_tokens, 1_000);
    assert_eq!(
        price_model_usage(&prices.table, "claude-sonnet-5-5", u).weighted,
        201_285
    );

    // 3. Caso con subagente (`parent_tool_use_id` presente en evento hijo + uso acumulado en `modelUsage`
    //    en el mismo modelo y en un modelo auxiliar).
    let subagent_stream = concat!(
        r#"{"type":"assistant","message":{"id":"msg_parent_1","model":"claude-sonnet-5-5","usage":{"input_tokens":20,"cache_creation_input_tokens":4000,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":4000},"cache_read_input_tokens":1000,"output_tokens":30}}}"#,
        "\n",
        r#"{"type":"assistant","parent_tool_use_id":"toolu_sub_1","message":{"id":"msg_child_1","model":"claude-sonnet-5-5","usage":{"input_tokens":50,"cache_creation_input_tokens":500,"cache_read_input_tokens":200,"output_tokens":40}}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"modelUsage":{"claude-sonnet-5-5":{"inputTokens":70,"cacheCreationInputTokens":4500,"cacheReadInputTokens":1200,"outputTokens":70},"claude-haiku-4-5-20251001":{"inputTokens":300,"cacheCreationInputTokens":200,"cacheReadInputTokens":100,"outputTokens":25}}}"#,
        "\n"
    );
    let sub = check_equivalence("subagent-same-and-aux-model", subagent_stream);
    assert_eq!(sub.usage_by_model["claude-sonnet-5-5"].cache_write_1h, 4000);
    assert_eq!(sub.usage_by_model["claude-sonnet-5-5"].cache_write_5m, 500);
    assert_eq!(
        sub.usage_by_model["claude-sonnet-5-5"].cache_write_unsplit_tokens,
        500
    );
    assert_eq!(
        sub.usage_by_model["claude-haiku-4-5-20251001"].cache_write_unsplit_tokens,
        200
    );
}

#[test]
fn single_file_import_requires_actionable_flag() {
    let root = repo_root();
    let bin = env!("CARGO_BIN_EXE_ak-evals");
    let stream = root.join("crates/drivers/tests/fixtures/stream/success.jsonl");

    let out = Command::new(bin)
        .args([
            "baseline",
            "import",
            stream.to_str().unwrap(),
            "--id",
            "r1",
            "--role",
            "dev",
            "--started-at",
            "2026-12-01T10:00:00Z",
            "--finished-at",
            "2026-12-01T10:05:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "sin --actionable el modo de un archivo debe fallar"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--actionable"),
        "esperaba error nombrando --actionable, obtuvo: {stderr}"
    );
}

#[test]
fn batch_import_directory_is_idempotent_and_rejects_ambiguous_captures() {
    let root = repo_root();
    let bin = env!("CARGO_BIN_EXE_ak-evals");
    let success_stream =
        std::fs::read_to_string(root.join("crates/drivers/tests/fixtures/stream/success.jsonl"))
            .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");
    std::fs::create_dir_all(&cap_dir).unwrap();

    // 1. Captura de tarea mapeada (`actionable_work = true`).
    std::fs::write(cap_dir.join("01-task.jsonl"), &success_stream).unwrap();
    std::fs::write(
        cap_dir.join("01-task.meta.json"),
        r#"{"started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:05:00Z","exit_code":0,"paperclip_run_id":"pc-1","paperclip_task_id":"issue-aaa","role":"dev"}"#,
    )
    .unwrap();

    // 2. Despertar por timer sin tarea (`heartbeat_timer` -> `actionable_work = false`).
    std::fs::write(cap_dir.join("02-timer.jsonl"), &success_stream).unwrap();
    std::fs::write(
        cap_dir.join("02-timer.meta.json"),
        r#"{"started_at":"2026-12-01T11:00:00Z","finished_at":"2026-12-01T11:01:00Z","exit_code":0,"paperclip_run_id":"pc-2","paperclip_wake_reason":"heartbeat_timer","role":"dev"}"#,
    )
    .unwrap();

    // 3. Captura sin cierre (matada con SIGKILL: sin `finished_at` ni `exit_code`) -> `truncated`.
    let partial_stream: String = success_stream
        .lines()
        .take(4)
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(cap_dir.join("03-killed.jsonl"), &partial_stream).unwrap();
    std::fs::write(
        cap_dir.join("03-killed.meta.json"),
        r#"{"started_at":"2026-12-01T12:00:00Z","paperclip_run_id":"pc-3","paperclip_task_id":"issue-bbb","role":"dev"}"#,
    )
    .unwrap();

    // 4. Captura con uso en cero (abortada antes del primer turno) -> contada en `sin_uso`.
    std::fs::write(cap_dir.join("04-empty.jsonl"), "").unwrap();
    std::fs::write(
        cap_dir.join("04-empty.meta.json"),
        r#"{"started_at":"2026-12-01T13:00:00Z","finished_at":"2026-12-01T13:00:05Z","exit_code":1,"paperclip_run_id":"pc-4","paperclip_task_id":"issue-aaa","role":"dev"}"#,
    )
    .unwrap();

    let map_path = tmp.path().join("task-map.txt");
    std::fs::write(
        &map_path,
        "# mapa de ejemplo\nissue-aaa readme-titulo\nissue-bbb config-puerto\n",
    )
    .unwrap();
    let out_jsonl = tmp.path().join("raw.jsonl");

    // Primera importación: éxito + resumen completo.
    let run1 = Command::new(bin)
        .args([
            "baseline",
            "import",
            "--captures",
            cap_dir.to_str().unwrap(),
            "--map",
            map_path.to_str().unwrap(),
            "--out",
            out_jsonl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        run1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&run1.stdout);
    assert!(stdout1.contains("capturas=4"), "{stdout1}");
    assert!(stdout1.contains("importadas=4"), "{stdout1}");
    assert!(stdout1.contains("truncadas=2"), "{stdout1}");
    assert!(stdout1.contains("sin_cierre=1"), "{stdout1}");
    assert!(stdout1.contains("sin_uso=1"), "{stdout1}");

    let bytes1 = std::fs::read(&out_jsonl).unwrap();

    // Segunda importación (idempotente): exactamente los mismos bytes, sin líneas duplicadas.
    let run2 = Command::new(bin)
        .args([
            "baseline",
            "import",
            "--captures",
            cap_dir.to_str().unwrap(),
            "--map",
            map_path.to_str().unwrap(),
            "--out",
            out_jsonl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(run2.status.success());
    let bytes2 = std::fs::read(&out_jsonl).unwrap();
    assert_eq!(
        bytes1, bytes2,
        "reimportar el directorio debe ser idempotente"
    );

    let parsed = parse_jsonl_str(&out_jsonl, &String::from_utf8(bytes1).unwrap()).unwrap();
    assert_eq!(parsed.len(), 4);
    let by_id: BTreeMap<String, _> = parsed
        .into_iter()
        .filter_map(|item| match item.record {
            RawRecord::Run(r) => Some((r.id.clone(), r)),
            _ => None,
        })
        .collect();
    assert!(by_id["01-task"].actionable_work);
    assert_eq!(by_id["01-task"].case_id.as_deref(), Some("readme-titulo"));
    assert!(!by_id["02-timer"].actionable_work);
    assert_eq!(by_id["02-timer"].case_id, None);
    assert_eq!(by_id["03-killed"].outcome, RawRunOutcome::Truncated);
    assert!(by_id["04-empty"].usage_by_model.is_empty());

    // Errores que NUNCA se suponen: sin mapa, sin .meta.json, indecidible.
    let bad_dir = tmp.path().join("bad-captures");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(bad_dir.join("a-unmapped.jsonl"), &success_stream).unwrap();
    std::fs::write(
        bad_dir.join("a-unmapped.meta.json"),
        r#"{"started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:01:00Z","exit_code":0,"paperclip_task_id":"issue-desconocido","role":"dev"}"#,
    )
    .unwrap();
    std::fs::write(bad_dir.join("b-nometa.jsonl"), &success_stream).unwrap();
    std::fs::write(bad_dir.join("c-indecidible.jsonl"), &success_stream).unwrap();
    std::fs::write(
        bad_dir.join("c-indecidible.meta.json"),
        r#"{"started_at":"2026-12-01T10:00:00Z","finished_at":"2026-12-01T10:01:00Z","exit_code":0,"paperclip_wake_reason":"manual_ping","role":"dev"}"#,
    )
    .unwrap();

    let bad_out = tmp.path().join("bad.jsonl");
    let bad_run = Command::new(bin)
        .args([
            "baseline",
            "import",
            "--captures",
            bad_dir.to_str().unwrap(),
            "--map",
            map_path.to_str().unwrap(),
            "--out",
            bad_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_run.status.success());
    assert!(!bad_out.exists(), "si hay errores no debe escribir --out");
    let bad_stdout = String::from_utf8_lossy(&bad_run.stdout);
    let bad_stderr = String::from_utf8_lossy(&bad_run.stderr);
    assert!(bad_stdout.contains("sin_mapa=1"), "{bad_stdout}");
    assert!(bad_stdout.contains("sin_meta=1"), "{bad_stdout}");
    assert!(bad_stdout.contains("indecidibles=1"), "{bad_stdout}");
    assert!(bad_stderr.contains("issue-desconocido"), "{bad_stderr}");
    assert!(bad_stderr.contains("b-nometa.jsonl"), "{bad_stderr}");
    assert!(bad_stderr.contains("c-indecidible.jsonl"), "{bad_stderr}");
}

#[test]
fn wrapper_preserves_child_umask_and_survives_sigkill_as_truncated() {
    let root = repo_root();
    let wrapper = root.join("scripts/paperclip-claude-capture.sh");
    let tmp = tempfile::tempdir().unwrap();

    // 1. El envoltorio NO altera el `umask` del proceso hijo.
    let umask_probe = tmp.path().join("umask-probe.sh");
    std::fs::write(&umask_probe, "#!/bin/sh\numask\n").unwrap();
    let mut perms = std::fs::metadata(&umask_probe).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&umask_probe, perms).unwrap();

    let direct_umask = Command::new(&umask_probe)
        .args(["--output-format", "stream-json"])
        .output()
        .unwrap();
    let cap_dir = tmp.path().join("umask-cap");
    let wrapped_umask = Command::new(&wrapper)
        .args(["--output-format", "stream-json"])
        .env("AK_BASELINE_REAL_CLAUDE", &umask_probe)
        .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
        .env("AK_BASELINE_ROLE", "dev")
        .output()
        .unwrap();
    assert!(wrapped_umask.status.success());
    assert_eq!(
        wrapped_umask.stdout, direct_umask.stdout,
        "el envoltorio cambió el umask del hijo"
    );

    // 2. Supervivencia a SIGKILL: `.meta.json` se escribe al empezar y queda importable como `truncated`.
    let sleeper = tmp.path().join("short-sleep.sh");
    std::fs::write(&sleeper, "#!/bin/sh\nsleep 3\n").unwrap();
    let mut sp = std::fs::metadata(&sleeper).unwrap().permissions();
    sp.set_mode(0o755);
    std::fs::set_permissions(&sleeper, sp).unwrap();

    let kill_dir = tmp.path().join("sigkill-cap");
    let mut child = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &sleeper)
        .env("AK_BASELINE_CAPTURE_DIR", &kill_dir)
        .env("AK_BASELINE_ROLE", "dev")
        .env("PAPERCLIP_RUN_ID", "pc-sigkill-1")
        .env("PAPERCLIP_TASK_ID", "issue-kill")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let meta_path = loop {
        if let Ok(entries) = std::fs::read_dir(&kill_dir)
            && let Some(found) = entries.filter_map(Result::ok).map(|e| e.path()).find(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".meta.json"))
            })
        {
            break found;
        }
        assert!(
            Instant::now() < deadline,
            "el envoltorio no escribió .meta.json al empezar"
        );
        std::thread::sleep(Duration::from_millis(30));
    };

    let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    let _ = child.wait().unwrap();

    let sidecar = load_sidecar(&meta_path).unwrap();
    assert!(
        !sidecar.is_closed(),
        "tras SIGKILL el sidecar debe quedar sin finished_at"
    );
    assert_eq!(sidecar.paperclip_run_id.as_deref(), Some("pc-sigkill-1"));

    let mut task_map = BTreeMap::new();
    task_map.insert("issue-kill".to_owned(), Some("readme-titulo".to_owned()));
    let imported = import_captures_dir(&kill_dir, &task_map, None).unwrap();
    assert!(!imported.summary.has_errors());
    assert_eq!(imported.summary.unclosed, 1);
    assert_eq!(imported.summary.truncated, 1);
    assert_eq!(imported.records.len(), 1);
    assert_eq!(imported.records[0].outcome, RawRunOutcome::Truncated);
}

#[test]
fn verify_cases_script_reuses_checker_with_fake_docker() {
    let root = repo_root();
    let script = root.join("scripts/baseline-verify-cases.sh");
    let tmp = tempfile::tempdir().unwrap();

    // `docker` falso en PATH que valida las banderas de aislamiento y lee un marcador del árbol montado.
    let fake_bin = tmp.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).unwrap();
    let fake_docker = fake_bin.join("docker");
    std::fs::write(
        &fake_docker,
        r#"#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  exit 0
fi
if [ "$1" = "run" ]; then
  has_rm=0
  has_net_none=0
  src_dir=""
  prev=""
  for arg in "$@"; do
    [ "$arg" = "--rm" ] && has_rm=1
    if [ "$prev" = "--network" ] && [ "$arg" = "none" ]; then has_net_none=1; fi
    if [ "$prev" = "-v" ]; then
      case "$arg" in
        *:/src:ro) src_dir="${arg%:/src:ro}" ;;
      esac
    fi
    prev="$arg"
  done
  cat >/dev/null
  if [ "$has_rm" -ne 1 ] || [ "$has_net_none" -ne 1 ] || [ -z "$src_dir" ]; then
    echo "banderas de docker inválidas" >&2
    exit 125
  fi
  if [ -f "$src_dir/ERR" ]; then exit 125; fi
  if [ -f "$src_dir/PASS" ]; then exit 0; fi
  exit 1
fi
exit 2
"#,
    )
    .unwrap();
    let mut perms = std::fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_docker, perms).unwrap();

    let tree_pass = tmp.path().join("tree-tb001");
    let tree_fail = tmp.path().join("tree-tb002");
    std::fs::create_dir_all(&tree_pass).unwrap();
    std::fs::create_dir_all(&tree_fail).unwrap();
    std::fs::write(tree_pass.join("PASS"), b"ok").unwrap();

    let trees_map = tmp.path().join("trees.txt");
    std::fs::write(
        &trees_map,
        format!(
            "tb-001-build-gcc14 {}\ntb-002-test-stage0-dep {}\n",
            tree_pass.display(),
            tree_fail.display()
        ),
    )
    .unwrap();

    let out_jsonl = tmp.path().join("outcomes.jsonl");
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let run = Command::new(&script)
        .args([
            "--trees",
            trees_map.to_str().unwrap(),
            "--out",
            out_jsonl.to_str().unwrap(),
        ])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("verificados=2"), "{stdout}");
    assert!(stdout.contains("entregados=1"), "{stdout}");
    assert!(stdout.contains("fallados=1"), "{stdout}");

    let text = std::fs::read_to_string(&out_jsonl).unwrap();
    let parsed = parse_jsonl_str(&out_jsonl, &text).unwrap();
    assert_eq!(parsed.len(), 2);
    let by_case: BTreeMap<String, i32> = parsed
        .into_iter()
        .filter_map(|item| match item.record {
            RawRecord::CaseOutcome(o) => Some((o.case_id, o.verify_exit_code)),
            _ => None,
        })
        .collect();
    assert_eq!(by_case["tb-001-build-gcc14"], 0);
    assert_eq!(by_case["tb-002-test-stage0-dep"], 1);

    // Error de contenedor (rc=125) debe fallar sin escribir un resultado falso.
    let tree_err = tmp.path().join("tree-err");
    std::fs::create_dir_all(&tree_err).unwrap();
    std::fs::write(tree_err.join("ERR"), b"boom").unwrap();
    let err_map = tmp.path().join("trees-err.txt");
    std::fs::write(
        &err_map,
        format!("tb-001-build-gcc14 {}\n", tree_err.display()),
    )
    .unwrap();
    let err_out = tmp.path().join("err-outcomes.jsonl");
    let err_run = Command::new(&script)
        .args([
            "--trees",
            err_map.to_str().unwrap(),
            "--out",
            err_out.to_str().unwrap(),
        ])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert!(!err_run.status.success());
    assert!(!err_out.exists());
}

#[test]
fn full_guide_rehearsal_with_fake_claude_end_to_end() {
    let root = repo_root();
    let bin = env!("CARGO_BIN_EXE_ak-evals");
    let wrapper = root.join("scripts/paperclip-claude-capture.sh");
    let fake_claude = root.join("crates/drivers/tests/fixtures/fake-claude");
    let set = synthetic_set();
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");

    // 1. Generamos capturas con el envoltorio y el `claude` falso para los 4 casos + 1 timer ocioso.
    let mut map_lines = String::from("# mapa del ensayo\n");
    for (idx, case) in set.cases.iter().enumerate() {
        let pc_issue = format!("pc-issue-{}", idx + 1);
        let pc_run = format!("pc-run-{}", idx + 1);
        map_lines.push_str(&format!("{pc_issue} {}\n", case.id));
        let out = Command::new(&wrapper)
            .args(["--print", "--output-format", "stream-json", "--verbose"])
            .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
            .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
            .env("AK_BASELINE_ROLE", "dev")
            .env("PAPERCLIP_RUN_ID", &pc_run)
            .env("PAPERCLIP_TASK_ID", &pc_issue)
            .env("FAKE_CLAUDE_SCENARIO", "success")
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    // Despertar por timer sin tarea (`heartbeat_timer`).
    let idle_out = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
        .env("AK_BASELINE_ROLE", "dev")
        .env("PAPERCLIP_RUN_ID", "pc-run-idle")
        .env("PAPERCLIP_WAKE_REASON", "heartbeat_timer")
        .env("FAKE_CLAUDE_SCENARIO", "success")
        .output()
        .unwrap();
    assert!(idle_out.status.success());

    // Captura con uso cero (`not_logged_in`) para comprobar que aparece en limitaciones de baseline.md.
    let _ = Command::new(&wrapper)
        .args(["--print", "--output-format", "stream-json", "--verbose"])
        .env("AK_BASELINE_REAL_CLAUDE", &fake_claude)
        .env("AK_BASELINE_CAPTURE_DIR", &cap_dir)
        .env("AK_BASELINE_ROLE", "dev")
        .env("PAPERCLIP_RUN_ID", "pc-run-zero")
        .env("PAPERCLIP_TASK_ID", "pc-issue-1")
        .env("FAKE_CLAUDE_SCENARIO", "not_logged_in")
        .output()
        .unwrap();

    let map_path = tmp.path().join("task-map.txt");
    std::fs::write(&map_path, &map_lines).unwrap();
    assert_eq!(load_task_map(&map_path).unwrap().len(), set.cases.len());

    // 2. Cabecera + importación del directorio completo (sin pasos manuales por archivo).
    let raw_path = tmp.path().join("paperclip.jsonl");
    let now_year = Utc::now().format("%Y").to_string();
    let header_line = format!(
        r#"{{"kind":"header","schema":1,"tool":"paperclip","tool_version":"ensayo-falso","started_at":"2020-01-01T00:00:00Z","finished_at":"{next_year}-12-31T23:59:59Z","set_name":"{name}","set_sha256":"{sha}","flags":{{"engine":"cli","skipTimerWhenNoActionableWork":"true","workspaceStrategy":"git_worktree"}},"machine":"ensayo-sintetico"}}"#,
        next_year = now_year.parse::<u32>().unwrap() + 1,
        name = set.meta.name,
        sha = set.sha256
    );
    std::fs::write(&raw_path, format!("{header_line}\n")).unwrap();

    let imp = Command::new(bin)
        .args([
            "baseline",
            "import",
            "--captures",
            cap_dir.to_str().unwrap(),
            "--map",
            map_path.to_str().unwrap(),
            "--out",
            raw_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&imp.stderr)
    );

    // 3. Resultados de caso (3 entregados, 1 fallado).
    let mut raw_content = std::fs::read_to_string(&raw_path).unwrap();
    for (idx, case) in set.cases.iter().enumerate() {
        let rc = if idx == 0 { 1 } else { 0 };
        raw_content.push_str(&format!(
            r#"{{"kind":"case_outcome","schema":1,"case_id":"{}","repetition":1,"verify_exit_code":{rc},"verified_at":"2026-12-26T12:00:00Z"}}"#,
            case.id
        ));
        raw_content.push('\n');
    }
    std::fs::write(&raw_path, raw_content).unwrap();

    // 4. Cálculo final `baseline.toml` y `baseline.md`.
    let out_toml = tmp.path().join("baseline.toml");
    let out_md = tmp.path().join("baseline.md");
    let comp = Command::new(bin)
        .current_dir(&root)
        .args([
            "baseline",
            "compute",
            "--raw",
            raw_path.to_str().unwrap(),
            "--set",
            root.join("evals/issues").to_str().unwrap(),
            "--prices",
            root.join(FROZEN_PRICES).to_str().unwrap(),
            "--out-toml",
            out_toml.to_str().unwrap(),
            "--out-md",
            out_md.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        comp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&comp.stderr)
    );

    let loaded = LoadedBaseline::load(&out_toml).unwrap();
    let total = loaded.baseline.as_ref().unwrap().total.as_ref().unwrap();
    assert_eq!(total.cases, 4);
    assert_eq!(total.delivered, 3);
    assert_eq!(total.idle_wakes, 1);

    let md = std::fs::read_to_string(&out_md).unwrap();
    assert!(md.contains(&set.sha256));
    assert!(md.contains("no se registró uso de tokens"), "{md}");
}

fn synthetic_stream_line(msg_id: &str, input: u64, output: u64) -> String {
    format!(
        r#"{{"type":"assistant","message":{{"id":"{msg_id}","model":"claude-sonnet-5-5","usage":{{"input_tokens":{input},"output_tokens":{output}}}}}}}
{{"type":"result","subtype":"success","is_error":false,"modelUsage":{{"claude-sonnet-5-5":{{"inputTokens":{input},"outputTokens":{output}}}}}}}
"#
    )
}

#[test]
fn q1_same_paperclip_run_id_preserves_both_captures_and_rejects_conflict() {
    let bin = env!("CARGO_BIN_EXE_ak-evals");
    let set = synthetic_set();
    let prices = frozen_prices();
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");
    std::fs::create_dir_all(&cap_dir).unwrap();

    // Dos capturas con el mismo `paperclip_run_id` (caso real de `runAttempt(null)` tras fallar `--resume`).
    let s1 = "20261226T080000Z-pc-retry-101";
    let s2 = "20261226T080100Z-pc-retry-102";
    std::fs::write(
        cap_dir.join(format!("{s1}.jsonl")),
        synthetic_stream_line("msg_a1", 1000, 200),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join(format!("{s1}.meta.json")),
        r#"{"started_at":"2026-12-26T08:00:00Z","finished_at":"2026-12-26T08:00:30Z","exit_code":1,"paperclip_run_id":"pc-retry","paperclip_task_id":"pc-issue-1","role":"dev"}"#,
    )
    .unwrap();
    std::fs::write(
        cap_dir.join(format!("{s2}.jsonl")),
        synthetic_stream_line("msg_a2", 3000, 500),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join(format!("{s2}.meta.json")),
        r#"{"started_at":"2026-12-26T08:01:00Z","finished_at":"2026-12-26T08:01:45Z","exit_code":0,"paperclip_run_id":"pc-retry","paperclip_task_id":"pc-issue-1","role":"dev"}"#,
    )
    .unwrap();

    let map_path = tmp.path().join("map.txt");
    std::fs::write(&map_path, "pc-issue-1 readme-titulo\n").unwrap();
    let task_map = load_task_map(&map_path).unwrap();

    let imported = import_captures_dir(&cap_dir, &task_map, None).unwrap();
    assert!(!imported.summary.has_errors());
    assert_eq!(imported.summary.imported, 2);
    assert_eq!(imported.summary.multi_capture_runs, 1);
    assert_eq!(imported.records.len(), 2);
    assert_eq!(imported.records[0].id, s1);
    assert_eq!(imported.records[1].id, s2);

    // Fusión a JSONL vía CLI (`baseline import --captures`) + idempotencia + conteo multicaptura.
    let raw_path = tmp.path().join("raw.jsonl");
    let header = format!(
        r#"{{"kind":"header","schema":1,"tool":"paperclip","tool_version":"test","started_at":"2026-12-26T00:00:00Z","finished_at":"2026-12-26T23:59:59Z","set_name":"{}","set_sha256":"{}","flags":{{}},"machine":"test"}}"#,
        set.meta.name, set.sha256
    );
    std::fs::write(&raw_path, format!("{header}\n")).unwrap();

    let cli = Command::new(bin)
        .args([
            "baseline",
            "import",
            "--captures",
            cap_dir.to_str().unwrap(),
            "--map",
            map_path.to_str().unwrap(),
            "--out",
            raw_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let stdout = String::from_utf8_lossy(&cli.stdout);
    assert!(stdout.contains("importadas=2"), "{stdout}");
    assert!(stdout.contains("corridas_multicaptura=1"), "{stdout}");

    // Reimportar lo mismo es idempotente.
    let first_bytes = std::fs::read(&raw_path).unwrap();
    merge_runs_into_jsonl(&raw_path, &imported.records).unwrap();
    assert_eq!(std::fs::read(&raw_path).unwrap(), first_bytes);

    // En el archivo crudo quedaron 2 corridas y al calcular se suman los tokens de ambas.
    let mut raw_text = std::fs::read_to_string(&raw_path).unwrap();
    for case in &set.cases {
        raw_text.push_str(&format!(
            r#"{{"kind":"case_outcome","schema":1,"case_id":"{}","repetition":1,"verify_exit_code":0,"verified_at":"2026-12-26T12:00:00Z"}}"#,
            case.id
        ));
        raw_text.push('\n');
    }
    std::fs::write(&raw_path, &raw_text).unwrap();

    let located = load_raw_records(&raw_path).unwrap();
    let dataset = validate_raw(&located, &set, &prices).unwrap();
    assert_eq!(dataset.runs.len(), 2);
    let computed = compute_baseline(&dataset, &set, &prices, DEFAULT_SOURCE_DOC).unwrap();
    assert_eq!(computed.total_runs, 2);
    assert_eq!(computed.total_tokens.input, 4000);
    assert_eq!(computed.total_tokens.output, 700);
    // claude-sonnet-5-5: r_out = 5x -> 4000 + 5 * 700 = 7500.
    assert_eq!(computed.total_tokens.weighted, 7500);

    // Conflicto en `merge_runs_into_jsonl`: mismo `id` con distinto contenido -> error sin sobrescribir.
    let before_conflict = std::fs::read(&raw_path).unwrap();
    let mut modified = imported.records[0].clone();
    modified.actionable_work = false;
    let err = merge_runs_into_jsonl(&raw_path, &[modified]).unwrap_err();
    assert!(err.to_string().contains("contenido distinto"), "{err}");
    assert_eq!(std::fs::read(&raw_path).unwrap(), before_conflict);

    // Conflicto en modo archivo único vía CLI: mismo `id` con distinto contenido -> falla.
    let single_err = Command::new(bin)
        .args([
            "baseline",
            "import",
            cap_dir.join(format!("{s2}.jsonl")).to_str().unwrap(),
            "--sidecar",
            cap_dir.join(format!("{s2}.meta.json")).to_str().unwrap(),
            "--id",
            s1,
            "--role",
            "dev",
            "--case-id",
            "readme-titulo",
            "--actionable",
            "true",
            "--out",
            raw_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!single_err.status.success());
    assert_eq!(std::fs::read(&raw_path).unwrap(), before_conflict);
}

#[test]
fn q2_out_of_set_marker_and_no_task_wake_reasons() {
    let set = synthetic_set();
    let prices = frozen_prices();
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");
    std::fs::create_dir_all(&cap_dir).unwrap();

    // 1. Caso del set.
    std::fs::write(
        cap_dir.join("c1-set.jsonl"),
        synthetic_stream_line("m1", 1000, 100),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c1-set.meta.json"),
        r#"{"started_at":"2026-12-26T08:00:00Z","finished_at":"2026-12-26T08:01:00Z","exit_code":0,"paperclip_run_id":"r1","paperclip_task_id":"pc-1","role":"dev"}"#,
    )
    .unwrap();

    // 2. Sub-issue / tarea real fuera del set (`-` en el mapa).
    std::fs::write(
        cap_dir.join("c2-subissue.jsonl"),
        synthetic_stream_line("m2", 2000, 200),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c2-subissue.meta.json"),
        r#"{"started_at":"2026-12-26T08:02:00Z","finished_at":"2026-12-26T08:03:00Z","exit_code":0,"paperclip_run_id":"r2","paperclip_task_id":"pc-sub-99","role":"dev"}"#,
    )
    .unwrap();

    // 3. Despertar sin tarea por aprobación (`approval_approved` -> trabajo fuera del set).
    std::fs::write(
        cap_dir.join("c3-approval.jsonl"),
        synthetic_stream_line("m3", 500, 100),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c3-approval.meta.json"),
        r#"{"started_at":"2026-12-26T08:04:00Z","finished_at":"2026-12-26T08:05:00Z","exit_code":0,"paperclip_run_id":"r3","paperclip_wake_reason":"approval_approved","role":"dev"}"#,
    )
    .unwrap();

    // 4. Despertar ocioso por timer (`heartbeat_timer`).
    std::fs::write(
        cap_dir.join("c4-idle.jsonl"),
        synthetic_stream_line("m4", 400, 20),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c4-idle.meta.json"),
        r#"{"started_at":"2026-12-26T08:06:00Z","finished_at":"2026-12-26T08:07:00Z","exit_code":0,"paperclip_run_id":"r4","paperclip_wake_reason":"heartbeat_timer","role":"dev"}"#,
    )
    .unwrap();

    let map_path = tmp.path().join("map.txt");
    std::fs::write(&map_path, "pc-1 readme-titulo\npc-sub-99 -\n").unwrap();
    let task_map = load_task_map(&map_path).unwrap();
    assert_eq!(
        task_map.get("pc-1"),
        Some(&Some("readme-titulo".to_owned()))
    );
    assert_eq!(task_map.get("pc-sub-99"), Some(&None));

    let imported = import_captures_dir(&cap_dir, &task_map, None).unwrap();
    assert!(!imported.summary.has_errors());
    assert_eq!(imported.summary.imported, 4);
    assert_eq!(imported.summary.out_of_set, 2);

    let by_id: BTreeMap<_, _> = imported
        .records
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    assert_eq!(by_id["c2-subissue"].case_id, None);
    assert!(by_id["c2-subissue"].actionable_work);
    assert_eq!(by_id["c3-approval"].case_id, None);
    assert!(by_id["c3-approval"].actionable_work);
    assert_eq!(by_id["c4-idle"].case_id, None);
    assert!(!by_id["c4-idle"].actionable_work);

    // Cálculo: el trabajo fuera del set suma al rol y a `[total]` y se muestra separado de ociosos.
    let raw_path = tmp.path().join("raw.jsonl");
    let header = format!(
        r#"{{"kind":"header","schema":1,"tool":"paperclip","tool_version":"test","started_at":"2026-12-26T00:00:00Z","finished_at":"2026-12-26T23:59:59Z","set_name":"{}","set_sha256":"{}","flags":{{}},"machine":"test"}}"#,
        set.meta.name, set.sha256
    );
    std::fs::write(&raw_path, format!("{header}\n")).unwrap();
    merge_runs_into_jsonl(&raw_path, &imported.records).unwrap();
    let mut raw_text = std::fs::read_to_string(&raw_path).unwrap();
    for case in &set.cases {
        raw_text.push_str(&format!(
            r#"{{"kind":"case_outcome","schema":1,"case_id":"{}","repetition":1,"verify_exit_code":0,"verified_at":"2026-12-26T12:00:00Z"}}"#,
            case.id
        ));
        raw_text.push('\n');
    }
    std::fs::write(&raw_path, &raw_text).unwrap();

    let located = load_raw_records(&raw_path).unwrap();
    let dataset = validate_raw(&located, &set, &prices).unwrap();
    let computed = compute_baseline(&dataset, &set, &prices, DEFAULT_SOURCE_DOC).unwrap();

    // c1: 1000 + 5*100 = 1500
    // c2 (fuera del set): 2000 + 5*200 = 3000
    // c3 (fuera del set): 500 + 5*100 = 1000  -> out_of_set = 2 corridas, 4000 ponderados
    // c4 (ocioso): 400 + 5*20 = 500           -> idle = 1 corrida, 500 ponderados
    // total: 6000 ponderados (4 casos entregados -> 1500/issue)
    assert_eq!(computed.out_of_set_runs, 2);
    assert_eq!(computed.out_of_set_weighted, 4000);
    let total = computed.baseline.total.as_ref().unwrap();
    assert_eq!(total.idle_wakes, 1);
    assert_eq!(total.idle_weighted, 500);
    assert_eq!(total.total_weighted, 6000);
    assert_eq!(computed.roles[0].tokens.weighted, 6000);

    let md = render_markdown(&computed);
    assert!(
        md.contains("Trabajo fuera del set (`case_id` ausente, `actionable_work = true`) | 2 (4000 tokens ponderados)"),
        "{md}"
    );
    assert!(
        md.contains("Despertares ociosos (`actionable_work = false`) | 1 (500 tokens ponderados)"),
        "{md}"
    );

    // Un `paperclip_task_id` ausente del mapa sigue fallando, y un motivo ambiguo (`manual`) sigue fallando.
    std::fs::write(
        cap_dir.join("c5-unmapped.jsonl"),
        synthetic_stream_line("m5", 100, 10),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c5-unmapped.meta.json"),
        r#"{"started_at":"2026-12-26T08:08:00Z","finished_at":"2026-12-26T08:09:00Z","exit_code":0,"paperclip_run_id":"r5","paperclip_task_id":"pc-desconocido","role":"dev"}"#,
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c6-manual.jsonl"),
        synthetic_stream_line("m6", 100, 10),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c6-manual.meta.json"),
        r#"{"started_at":"2026-12-26T08:10:00Z","finished_at":"2026-12-26T08:11:00Z","exit_code":0,"paperclip_run_id":"r6","paperclip_wake_reason":"manual","role":"dev"}"#,
    )
    .unwrap();

    let bad = import_captures_dir(&cap_dir, &task_map, None).unwrap();
    assert!(bad.summary.has_errors());
    assert_eq!(bad.summary.unmapped.len(), 1);
    assert_eq!(bad.summary.unmapped[0].1, "pc-desconocido");
    assert_eq!(bad.summary.undecidable.len(), 1);
    assert!(bad.summary.undecidable[0].1.contains("manual"));
}

#[test]
fn unclosed_sidecar_forces_truncated_even_with_result_event() {
    let tmp = tempfile::tempdir().unwrap();
    let cap_dir = tmp.path().join("captures");
    std::fs::create_dir_all(&cap_dir).unwrap();

    // Stream con evento `result` exitoso, pero sidecar sin `finished_at` (captura no cerrada):
    // el importador debe marcar `outcome = RawRunOutcome::Truncated` y resolver `finished_at` por mtime.
    std::fs::write(
        cap_dir.join("c-unclosed.jsonl"),
        synthetic_stream_line("m-unclosed", 100, 20),
    )
    .unwrap();
    std::fs::write(
        cap_dir.join("c-unclosed.meta.json"),
        r#"{"started_at":"2026-12-26T08:00:00Z","paperclip_run_id":"r-unclosed","paperclip_task_id":"pc-1","role":"dev"}"#,
    )
    .unwrap();

    let mut task_map = BTreeMap::new();
    task_map.insert("pc-1".to_owned(), Some("readme-titulo".to_owned()));

    let imported = import_captures_dir(&cap_dir, &task_map, None).unwrap();
    assert!(!imported.summary.has_errors());
    assert_eq!(imported.summary.unclosed, 1);
    assert_eq!(imported.summary.truncated, 1);
    assert_eq!(imported.records.len(), 1);
    assert_eq!(imported.records[0].outcome, RawRunOutcome::Truncated);
    assert!(imported.records[0].finished_at >= imported.records[0].started_at);
}

#[test]
fn validator_rejects_run_finishing_after_header_window() {
    let set = synthetic_set();
    let prices = frozen_prices();
    let base_text = std::fs::read_to_string(fixture_raw_path()).unwrap();
    let mut lines: Vec<String> = base_text.lines().map(ToOwned::to_owned).collect();

    // `run-01` arranca dentro de la ventana de cabecera (`2026-12-01T10:00:00Z`),
    // pero termina después de `header.finished_at` (`2026-12-07T23:59:59Z`).
    assert!(lines[1].contains("\"finished_at\":\"2026-12-01T10:05:00Z\""));
    lines[1] = lines[1].replace(
        "\"finished_at\":\"2026-12-01T10:05:00Z\"",
        "\"finished_at\":\"2026-12-08T00:00:01Z\"",
    );

    let loc = parse_jsonl_str(Path::new("datos.jsonl"), &(lines.join("\n") + "\n")).unwrap();
    let err = validate_raw(&loc, &set, &prices).unwrap_err().to_string();
    assert!(err.contains("datos.jsonl:2:"), "{err}");
    assert!(err.contains("fuera de las fechas de la cabecera"), "{err}");
}

#[test]
fn validator_rejects_mismatched_set_sha256_in_header() {
    let set = synthetic_set();
    let prices = frozen_prices();
    let base_text = std::fs::read_to_string(fixture_raw_path()).unwrap();
    let mut lines: Vec<String> = base_text.lines().map(ToOwned::to_owned).collect();

    let wrong_sha = "0".repeat(64);
    assert_ne!(set.sha256, wrong_sha);
    assert!(lines[0].contains(&set.sha256));
    lines[0] = lines[0].replace(&set.sha256, &wrong_sha);

    let loc = parse_jsonl_str(Path::new("datos.jsonl"), &(lines.join("\n") + "\n")).unwrap();
    let err = validate_raw(&loc, &set, &prices).unwrap_err().to_string();
    assert!(err.contains("datos.jsonl:1:"), "{err}");
    assert!(err.contains("set_sha256"), "{err}");
}
