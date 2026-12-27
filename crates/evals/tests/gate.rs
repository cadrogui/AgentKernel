//! Tests de integración por CLI real para `ak-evals gate` (T-29, E9-S3):
//! - los tres veredictos (`Go`, `Go condicionado`, `No-go`) sin Postgres ni `evals/issues/`,
//! - bordes exactos (50 %, 50,01 %, 75 %, 75,01 %, `idle_wakes = 1`, `orphan_containers = 1`,
//!   `success_rate` levemente menor),
//! - advertencias de `set_sha256` y `prices_sha256` distintas o ausentes,
//! - múltiples roles y `[total]` (peor veredicto),
//! - errores de validación sin escribir `--out` ni `--json-out`,
//! - rutas por defecto (`evals/baseline/baseline.toml` y `docs/evals/mvp-gate.md`),
//! - no regresión de `ak-evals --help`, `baseline validate-set` y perfiles.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use ak_evals::{GateReport, GateVerdict};

fn ak_evals_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ak-evals"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn run_cli_offline(cwd: &Path, args: &[&str]) -> Output {
    Command::new(ak_evals_bin())
        .current_dir(cwd)
        .env_remove("DATABASE_URL")
        .env_remove("AK_APP_DATABASE_URL")
        .env_remove("AK_ADMIN_DATABASE_URL")
        .env_remove("AK_OPERATOR_DATABASE_URL")
        .args(args)
        .output()
        .expect("falló al lanzar ak-evals")
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
}

const SAMPLE_BASELINE: &str = r#"
source = "docs/evals/baseline.md"
measured = "2026-12-19..2026-12-26"
set_sha256 = "set-sha-expected"
prices_sha256 = "prices-sha-expected"

[total]
weighted_per_delivered = 100000
success_rate = 0.75
cases = 20
delivered = 15
total_weighted = 1500000
idle_wakes = 4
idle_weighted = 200000

[roles.dev]
weighted_per_delivered = 100000
success_rate = 0.75
cases = 20
"#;

fn dogfood_toml(
    wpd: u64,
    sr: f64,
    idle_wakes: u64,
    orphan_containers: u64,
    set_sha: Option<&str>,
    prices_sha: Option<&str>,
) -> String {
    let mut s = String::from(
        "source = \"docs/evals/dogfooding.md\"\n\
         period = \"2026-12-26..2027-01-09\"\n",
    );
    if let Some(sha) = set_sha {
        s.push_str(&format!("set_sha256 = \"{sha}\"\n"));
    }
    if let Some(sha) = prices_sha {
        s.push_str(&format!("prices_sha256 = \"{sha}\"\n"));
    }
    s.push_str(&format!(
        "idle_wakes = {idle_wakes}\n\
         orphan_containers = {orphan_containers}\n\
         \n\
         [total]\n\
         weighted_per_delivered = {wpd}\n\
         success_rate = {sr}\n\
         cases = 20\n\
         delivered = 15\n\
         \n\
         [roles.dev]\n\
         weighted_per_delivered = {wpd}\n\
         success_rate = {sr}\n\
         cases = 20\n\
         delivered = 15\n"
    ));
    s
}

#[test]
fn cli_produces_all_three_verdicts_offline() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let cases = [
        ("go", 45_000u64, 0.80f64, GateVerdict::Go, "Go"),
        (
            "cond",
            62_000,
            0.75,
            GateVerdict::GoCondicionado,
            "Go condicionado",
        ),
        ("nogo", 80_000, 0.80, GateVerdict::NoGo, "No-go"),
    ];

    for (slug, wpd, sr, expected_verdict, expected_label) in cases {
        let dogfood = dir.path().join(format!("dogfood-{slug}.toml"));
        let out_md = dir.path().join(format!("out-{slug}.md"));
        let out_json = dir.path().join(format!("out-{slug}.json"));
        write_file(
            &dogfood,
            &dogfood_toml(
                wpd,
                sr,
                0,
                0,
                Some("set-sha-expected"),
                Some("prices-sha-expected"),
            ),
        );

        let output = run_cli_offline(
            dir.path(),
            &[
                "gate",
                "--baseline",
                baseline.to_str().unwrap(),
                "--dogfood",
                dogfood.to_str().unwrap(),
                "--out",
                out_md.to_str().unwrap(),
                "--json-out",
                out_json.to_str().unwrap(),
            ],
        );
        assert!(
            output.status.success(),
            "caso {slug} falló: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let md = std::fs::read_to_string(&out_md).unwrap();
        assert!(
            md.contains(&format!("# Gate del MVP · Veredicto: {expected_label}")),
            "MD de {slug} no contiene el veredicto esperado:\n{md}"
        );
        assert!(md.contains("`idle_wakes`"));
        assert!(md.contains("`orphan_containers`"));
        assert!(md.contains("| [total] |"));
        assert!(md.contains("| dev |"));
        assert!(
            !md.contains("## Advertencias"),
            "no debería haber advertencias en {slug}:\n{md}"
        );

        let report: GateReport =
            serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
        assert_eq!(report.verdict, expected_verdict);
        assert_eq!(report.verdict_label, expected_label);
        assert!(report.warnings.is_empty());
        assert!(!report.reasons.is_empty());
    }
}

#[test]
fn cli_handles_exact_boundaries_and_operational_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let cases = [
        ("exact-50", 50_000u64, 0.75f64, 0u64, 0u64, GateVerdict::Go),
        (
            "over-50-01",
            50_010,
            0.75,
            0,
            0,
            GateVerdict::GoCondicionado,
        ),
        ("exact-75", 75_000, 0.75, 0, 0, GateVerdict::GoCondicionado),
        ("over-75-01", 75_010, 0.75, 0, 0, GateVerdict::NoGo),
        ("idle-wake", 20_000, 0.90, 1, 0, GateVerdict::NoGo),
        ("orphan-container", 20_000, 0.90, 0, 1, GateVerdict::NoGo),
        ("lower-success", 20_000, 0.7499, 0, 0, GateVerdict::NoGo),
    ];

    for (slug, wpd, sr, idle, orphans, expected) in cases {
        let dogfood = dir.path().join(format!("{slug}.toml"));
        let out_md = dir.path().join(format!("{slug}.md"));
        let out_json = dir.path().join(format!("{slug}.json"));
        write_file(
            &dogfood,
            &dogfood_toml(
                wpd,
                sr,
                idle,
                orphans,
                Some("set-sha-expected"),
                Some("prices-sha-expected"),
            ),
        );

        let output = run_cli_offline(
            dir.path(),
            &[
                "gate",
                "--baseline",
                baseline.to_str().unwrap(),
                "--dogfood",
                dogfood.to_str().unwrap(),
                "--out",
                out_md.to_str().unwrap(),
                "--json-out",
                out_json.to_str().unwrap(),
            ],
        );
        assert!(
            output.status.success(),
            "caso {slug} falló: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: GateReport =
            serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
        assert_eq!(report.verdict, expected, "veredicto incorrecto en {slug}");
    }
}

#[test]
fn cli_warns_on_mismatched_or_missing_fingerprints() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let dogfood = dir.path().join("dogfood-mismatch.toml");
    let out_md = dir.path().join("gate.md");
    let out_json = dir.path().join("gate.json");
    write_file(
        &dogfood,
        &dogfood_toml(
            40_000,
            0.80,
            0,
            0,
            Some("otro-set-sha"),
            Some("otro-prices-sha"),
        ),
    );

    let output = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            dogfood.to_str().unwrap(),
            "--out",
            out_md.to_str().unwrap(),
            "--json-out",
            out_json.to_str().unwrap(),
        ],
    );
    assert!(output.status.success());

    let md = std::fs::read_to_string(&out_md).unwrap();
    assert!(md.contains("## Advertencias"));
    assert!(md.contains("set_sha256"));
    assert!(md.contains("prices_sha256"));

    let report: GateReport =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(report.verdict, GateVerdict::Go);
    assert_eq!(report.warnings.len(), 2);
    assert!(report.warnings.iter().any(|w| w.contains("set_sha256")));
    assert!(report.warnings.iter().any(|w| w.contains("prices_sha256")));
}

#[test]
fn cli_rejects_invalid_inputs_without_writing_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let invalid_cases = [
        (
            "unknown-field",
            format!(
                "{}\nunknown_extra = true\n",
                dogfood_toml(40_000, 0.80, 0, 0, None, None)
            ),
        ),
        ("zero-cost", dogfood_toml(0, 0.80, 0, 0, None, None)),
        ("sr-above-1", dogfood_toml(40_000, 1.05, 0, 0, None, None)),
        ("sr-negative", dogfood_toml(40_000, -0.01, 0, 0, None, None)),
        (
            "sr-nan",
            dogfood_toml(40_000, 0.80, 0, 0, None, None).replace("success_rate = 0.8", "success_rate = nan"),
        ),
        (
            "sr-inf",
            dogfood_toml(40_000, 0.80, 0, 0, None, None).replace("success_rate = 0.8", "success_rate = inf"),
        ),
        (
            "delivered-gt-cases",
            dogfood_toml(40_000, 0.80, 0, 0, None, None).replace("delivered = 15", "delivered = 25"),
        ),
        (
            "cases-zero",
            dogfood_toml(40_000, 0.80, 0, 0, None, None)
                .replace("cases = 20", "cases = 0")
                .replace("delivered = 15", "delivered = 0"),
        ),
        (
            "empty-roles",
            "source = \"x\"\nperiod = \"2026-12-26\"\nidle_wakes = 0\norphan_containers = 0\n[roles]\n"
                .to_owned(),
        ),
        (
            "missing-baseline-role",
            "source = \"x\"\nperiod = \"2026-12-26\"\nidle_wakes = 0\norphan_containers = 0\n\
             [roles.qa]\nweighted_per_delivered = 40000\nsuccess_rate = 0.8\ncases = 10\ndelivered = 8\n"
                .to_owned(),
        ),
    ];

    for (slug, content) in invalid_cases {
        let dogfood = dir.path().join(format!("bad-{slug}.toml"));
        let out_md = dir.path().join(format!("should-not-exist-{slug}.md"));
        let out_json = dir.path().join(format!("should-not-exist-{slug}.json"));
        write_file(&dogfood, &content);

        let output = run_cli_offline(
            dir.path(),
            &[
                "gate",
                "--baseline",
                baseline.to_str().unwrap(),
                "--dogfood",
                dogfood.to_str().unwrap(),
                "--out",
                out_md.to_str().unwrap(),
                "--json-out",
                out_json.to_str().unwrap(),
            ],
        );
        assert!(
            !output.status.success(),
            "el caso inválido {slug} debería haber fallado"
        );
        assert!(
            !out_md.exists(),
            "no debió escribir {out_md:?} en caso inválido {slug}"
        );
        assert!(
            !out_json.exists(),
            "no debió escribir {out_json:?} en caso inválido {slug}"
        );
    }

    // Archivo inexistente
    let out_md = dir.path().join("missing-out.md");
    let output = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            dir.path().join("no-existe.toml").to_str().unwrap(),
            "--out",
            out_md.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert!(!out_md.exists());
}

#[test]
fn cli_uses_default_baseline_and_out_paths() {
    let dir = tempfile::tempdir().unwrap();
    write_file(
        &dir.path().join("evals/baseline/baseline.toml"),
        SAMPLE_BASELINE,
    );
    let dogfood = dir.path().join("dogfood.toml");
    write_file(
        &dogfood,
        &dogfood_toml(
            45_000,
            0.80,
            0,
            0,
            Some("set-sha-expected"),
            Some("prices-sha-expected"),
        ),
    );

    let output = run_cli_offline(
        dir.path(),
        &["gate", "--dogfood", dogfood.to_str().unwrap()],
    );
    assert!(
        output.status.success(),
        "falló con rutas por defecto: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let default_out = dir.path().join("docs/evals/mvp-gate.md");
    assert!(default_out.is_file());
    let md = std::fs::read_to_string(&default_out).unwrap();
    assert!(md.contains("# Gate del MVP · Veredicto: Go"));
}

#[test]
fn existing_cli_subcommands_and_help_still_work() {
    let root = repo_root();

    let help = run_cli_offline(&root, &["--help"]);
    assert!(!help.status.success()); // --help imprime uso por stderr y sale con 1, como siempre
    let stderr = String::from_utf8_lossy(&help.stderr);
    assert!(stderr.contains("ak-evals <perfil|ruta.toml>"));
    assert!(stderr.contains("ak-evals baseline validate-set"));
    assert!(stderr.contains("ak-evals gate"));

    let validate = run_cli_offline(&root, &["baseline", "validate-set", "evals/issues"]);
    assert!(
        validate.status.success(),
        "baseline validate-set falló: {}",
        String::from_utf8_lossy(&validate.stderr)
    );

    let fake_help = run_cli_offline(&root, &["fake-host", "--help"]);
    assert!(!fake_help.status.success());
    let fake_stderr = String::from_utf8_lossy(&fake_help.stderr);
    assert!(fake_stderr.contains("ak-evals <perfil|ruta.toml>"));
}
