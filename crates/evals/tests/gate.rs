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

#[allow(clippy::too_many_arguments)]
fn dogfood_toml(
    wpd: Option<u64>,
    cases: u64,
    delivered: u64,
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
    let wpd_line = wpd
        .map(|v| format!("weighted_per_delivered = {v}\n"))
        .unwrap_or_default();
    s.push_str(&format!(
        "idle_wakes = {idle_wakes}\n\
         orphan_containers = {orphan_containers}\n\
         \n\
         [total]\n\
         {wpd_line}\
         success_rate = {sr}\n\
         cases = {cases}\n\
         delivered = {delivered}\n\
         \n\
         [roles.dev]\n\
         {wpd_line}\
         success_rate = {sr}\n\
         cases = {cases}\n\
         delivered = {delivered}\n"
    ));
    s
}

#[test]
fn cli_produces_all_three_verdicts_offline() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let cases = [
        (
            "go",
            45_000u64,
            20u64,
            16u64,
            0.80f64,
            GateVerdict::Go,
            "Go",
        ),
        (
            "cond",
            62_000,
            20,
            15,
            0.75,
            GateVerdict::GoCondicionado,
            "Go condicionado",
        ),
        ("nogo", 80_000, 20, 16, 0.80, GateVerdict::NoGo, "No-go"),
    ];

    for (slug, wpd, total_cases, delivered, sr, expected_verdict, expected_label) in cases {
        let dogfood = dir.path().join(format!("dogfood-{slug}.toml"));
        let out_md = dir.path().join(format!("out-{slug}.md"));
        let out_json = dir.path().join(format!("out-{slug}.json"));
        write_file(
            &dogfood,
            &dogfood_toml(
                Some(wpd),
                total_cases,
                delivered,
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
        (
            "exact-50",
            50_000u64,
            20u64,
            15u64,
            0.75f64,
            0u64,
            0u64,
            GateVerdict::Go,
        ),
        (
            "over-50-01",
            50_010,
            20,
            15,
            0.75,
            0,
            0,
            GateVerdict::GoCondicionado,
        ),
        (
            "exact-75",
            75_000,
            20,
            15,
            0.75,
            0,
            0,
            GateVerdict::GoCondicionado,
        ),
        ("over-75-01", 75_010, 20, 15, 0.75, 0, 0, GateVerdict::NoGo),
        (
            "idle-wake-low",
            20_000,
            20,
            18,
            0.90,
            1,
            0,
            GateVerdict::NoGo,
        ),
        (
            "idle-wake-cond",
            60_000,
            20,
            18,
            0.90,
            1,
            0,
            GateVerdict::NoGo,
        ),
        ("orphan-low", 20_000, 20, 18, 0.90, 0, 1, GateVerdict::NoGo),
        ("orphan-cond", 60_000, 20, 18, 0.90, 0, 1, GateVerdict::NoGo),
        (
            "lower-success",
            20_000,
            10_000,
            7_499,
            0.7499,
            0,
            0,
            GateVerdict::NoGo,
        ),
    ];

    for (slug, wpd, total_cases, delivered, sr, idle, orphans, expected) in cases {
        let dogfood = dir.path().join(format!("{slug}.toml"));
        let out_md = dir.path().join(format!("{slug}.md"));
        let out_json = dir.path().join(format!("{slug}.json"));
        write_file(
            &dogfood,
            &dogfood_toml(
                Some(wpd),
                total_cases,
                delivered,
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

    for (slug, set_sha, prices_sha) in [
        ("mismatch", Some("otro-set-sha"), Some("otro-prices-sha")),
        ("missing", None, None),
    ] {
        let dogfood = dir.path().join(format!("dogfood-{slug}.toml"));
        let out_md = dir.path().join(format!("gate-{slug}.md"));
        let out_json = dir.path().join(format!("gate-{slug}.json"));
        write_file(
            &dogfood,
            &dogfood_toml(Some(40_000), 20, 16, 0.80, 0, 0, set_sha, prices_sha),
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
        assert!(output.status.success(), "falló {slug}");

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
}

#[test]
fn cli_multi_scope_severity_total_override_extra_roles_and_zero_delivered() {
    let dir = tempfile::tempdir().unwrap();
    let multi_baseline = r#"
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
idle_wakes = 0
idle_weighted = 0

[roles.dev]
weighted_per_delivered = 100000
success_rate = 0.75
cases = 10

[roles.qa]
weighted_per_delivered = 80000
success_rate = 0.80
cases = 10
"#;
    let baseline = dir.path().join("baseline-multi.toml");
    write_file(&baseline, multi_baseline);

    // 1. [total] = No-go while both roles are Go -> global verdict must be No-go
    let total_nogo = r#"
source = "docs/evals/dogfooding.md"
period = "2026-12-26..2027-01-09"
set_sha256 = "set-sha-expected"
prices_sha256 = "prices-sha-expected"
idle_wakes = 0
orphan_containers = 0

[total]
weighted_per_delivered = 85000
success_rate = 0.75
cases = 20
delivered = 15

[roles.dev]
weighted_per_delivered = 40000
success_rate = 0.80
cases = 10
delivered = 8

[roles.qa]
weighted_per_delivered = 35000
success_rate = 0.80
cases = 10
delivered = 8
"#;
    let df1 = dir.path().join("total-nogo.toml");
    let md1 = dir.path().join("total-nogo.md");
    let json1 = dir.path().join("total-nogo.json");
    write_file(&df1, total_nogo);
    let out1 = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            df1.to_str().unwrap(),
            "--out",
            md1.to_str().unwrap(),
            "--json-out",
            json1.to_str().unwrap(),
        ],
    );
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep1: GateReport = serde_json::from_str(&std::fs::read_to_string(&json1).unwrap()).unwrap();
    assert_eq!(rep1.verdict, GateVerdict::NoGo);

    // 2. dev = GoCondicionado, qa = NoGo + extra role ops -> global NoGo + extra_roles warning
    let cond_plus_nogo = r#"
source = "docs/evals/dogfooding.md"
period = "2026-12-26..2027-01-09"
set_sha256 = "set-sha-expected"
prices_sha256 = "prices-sha-expected"
idle_wakes = 0
orphan_containers = 0

[total]
weighted_per_delivered = 60000
success_rate = 0.75
cases = 20
delivered = 15

[roles.dev]
weighted_per_delivered = 60000
success_rate = 0.80
cases = 10
delivered = 8

[roles.qa]
weighted_per_delivered = 70000
success_rate = 0.80
cases = 10
delivered = 8

[roles.ops]
weighted_per_delivered = 30000
success_rate = 1.0
cases = 4
delivered = 4
"#;
    let df2 = dir.path().join("cond-nogo.toml");
    let md2 = dir.path().join("cond-nogo.md");
    let json2 = dir.path().join("cond-nogo.json");
    write_file(&df2, cond_plus_nogo);
    let out2 = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            df2.to_str().unwrap(),
            "--out",
            md2.to_str().unwrap(),
            "--json-out",
            json2.to_str().unwrap(),
        ],
    );
    assert!(
        out2.status.success(),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let rep2: GateReport = serde_json::from_str(&std::fs::read_to_string(&json2).unwrap()).unwrap();
    assert_eq!(rep2.verdict, GateVerdict::NoGo);
    assert_eq!(rep2.extra_roles.len(), 1);
    assert_eq!(rep2.extra_roles[0].role, "ops");
    assert!(rep2.warnings.iter().any(|w| w.contains("ops")));
    let md2_text = std::fs::read_to_string(&md2).unwrap();
    assert!(
        md2_text.contains("| ops | 4/4 | — | 30000 | — | — | — | 100.00% | — | Sin baseline |")
    );

    // 3. delivered == 0 with omitted weighted_per_delivered -> No-go (no error)
    let df3 = dir.path().join("zero-delivered.toml");
    let md3 = dir.path().join("zero-delivered.md");
    let json3 = dir.path().join("zero-delivered.json");
    let zero_toml = r#"
source = "docs/evals/dogfooding.md"
period = "2026-12-26..2027-01-09"
set_sha256 = "set-sha-expected"
prices_sha256 = "prices-sha-expected"
idle_wakes = 0
orphan_containers = 0

[total]
success_rate = 0.0
cases = 4
delivered = 0

[roles.dev]
success_rate = 0.0
cases = 4
delivered = 0

[roles.qa]
weighted_per_delivered = 30000
success_rate = 0.80
cases = 10
delivered = 8
"#;
    write_file(&df3, zero_toml);
    let out3 = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            df3.to_str().unwrap(),
            "--out",
            md3.to_str().unwrap(),
            "--json-out",
            json3.to_str().unwrap(),
        ],
    );
    assert!(
        out3.status.success(),
        "{}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let rep3: GateReport = serde_json::from_str(&std::fs::read_to_string(&json3).unwrap()).unwrap();
    assert_eq!(rep3.verdict, GateVerdict::NoGo);
    assert_eq!(
        rep3.total.as_ref().unwrap().dogfood_weighted_per_delivered,
        None
    );
    let md3_text = std::fs::read_to_string(&md3).unwrap();
    assert!(
        md3_text
            .contains("| dev | 0/4 | 100000 | — | — | — | 75.00% | 0.00% | -75.00 pts | No-go |")
    );
}

#[test]
fn cli_sanitizes_markdown_notes_and_fields() {
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("baseline.toml");
    write_file(&baseline, SAMPLE_BASELINE);

    let dogfood = dir.path().join("dogfood-md.toml");
    let out_md = dir.path().join("gate-md.md");
    let content = r#"
source = "docs/evals/dog|food`1.md"
period = "2026-12-26..2027-01-09`raw|"
set_sha256 = "set-sha-expected"
prices_sha256 = "prices-sha-expected"
idle_wakes = 0
orphan_containers = 0
notes = """
linea 1 | col
# injected heading
con `backticks`
"""

[total]
weighted_per_delivered = 40000
success_rate = 0.75
cases = 20
delivered = 15

[roles.dev]
weighted_per_delivered = 40000
success_rate = 0.75
cases = 20
delivered = 15
"#;
    write_file(&dogfood, content);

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
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let md = std::fs::read_to_string(&out_md).unwrap();
    assert!(
        !md.lines().any(|l| l.starts_with("# injected")),
        "no debe inyectar encabezados:\n{md}"
    );
    assert!(md.contains("Notas: linea 1 \\| col # injected heading con \\`backticks\\`"));
}

#[test]
fn cli_end_to_end_baseline_compute_to_gate() {
    let root = repo_root();
    let dir = tempfile::tempdir().unwrap();
    let raw_fixture = root.join("crates/evals/tests/fixtures/example-baseline-raw.jsonl");
    let set_dir = root.join("evals/issues");
    let base_toml = dir.path().join("baseline.toml");
    let base_md = dir.path().join("baseline.md");

    let compute = run_cli_offline(
        &root,
        &[
            "baseline",
            "compute",
            "--raw",
            raw_fixture.to_str().unwrap(),
            "--set",
            set_dir.to_str().unwrap(),
            "--out-toml",
            base_toml.to_str().unwrap(),
            "--out-md",
            base_md.to_str().unwrap(),
        ],
    );
    assert!(
        compute.status.success(),
        "baseline compute falló: {}",
        String::from_utf8_lossy(&compute.stderr)
    );

    let computed = ak_evals::gate::load_required_baseline(&base_toml).unwrap();
    let mut dogfood_body = format!(
        "source = \"docs/evals/dogfooding.md\"\n\
         period = \"2026-12-26..2027-01-09\"\n\
         set_sha256 = \"{}\"\n\
         prices_sha256 = \"{}\"\n\
         idle_wakes = 0\n\
         orphan_containers = 0\n",
        computed.set_sha256.as_deref().unwrap(),
        computed.prices_sha256.as_deref().unwrap(),
    );
    if let Some(t) = &computed.total {
        dogfood_body.push_str(&format!(
            "\n[total]\nweighted_per_delivered = {}\nsuccess_rate = {}\ncases = {}\ndelivered = {}\n",
            (t.weighted_per_delivered / 2).max(1),
            t.success_rate,
            t.cases,
            t.delivered,
        ));
    }
    for (role, r) in &computed.roles {
        let cases = r.cases.unwrap_or(10);
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let delivered = (r.success_rate * cases as f64).round() as u64;
        dogfood_body.push_str(&format!(
            "\n[roles.{role}]\nweighted_per_delivered = {}\nsuccess_rate = {}\ncases = {cases}\ndelivered = {delivered}\n",
            (r.weighted_per_delivered / 2).max(1),
            r.success_rate,
        ));
    }

    let dogfood_path = dir.path().join("dogfood.toml");
    let gate_md = dir.path().join("mvp-gate.md");
    let gate_json = dir.path().join("mvp-gate.json");
    write_file(&dogfood_path, &dogfood_body);

    let gate = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            base_toml.to_str().unwrap(),
            "--dogfood",
            dogfood_path.to_str().unwrap(),
            "--out",
            gate_md.to_str().unwrap(),
            "--json-out",
            gate_json.to_str().unwrap(),
        ],
    );
    assert!(
        gate.status.success(),
        "gate sobre baseline compute falló: {}",
        String::from_utf8_lossy(&gate.stderr)
    );
    let report: GateReport =
        serde_json::from_str(&std::fs::read_to_string(&gate_json).unwrap()).unwrap();
    assert_eq!(report.verdict, GateVerdict::Go);
    assert!(report.warnings.is_empty());
    assert!(report.total.is_some());
    assert_eq!(report.roles.len(), computed.roles.len());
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
                dogfood_toml(Some(40_000), 20, 16, 0.80, 0, 0, None, None)
            ),
        ),
        (
            "zero-cost",
            dogfood_toml(Some(0), 20, 16, 0.80, 0, 0, None, None),
        ),
        (
            "missing-cost-when-delivered",
            dogfood_toml(None, 20, 16, 0.80, 0, 0, None, None),
        ),
        (
            "cost-present-when-zero-delivered",
            dogfood_toml(Some(1000), 4, 0, 0.0, 0, 0, None, None),
        ),
        (
            "incoherent-zero-delivered-high-sr",
            dogfood_toml(Some(1000), 4, 0, 0.80, 0, 0, None, None),
        ),
        (
            "incoherent-ratio",
            dogfood_toml(Some(40_000), 20, 15, 0.80, 0, 0, None, None),
        ),
        (
            "sr-above-1",
            dogfood_toml(Some(40_000), 20, 20, 1.05, 0, 0, None, None),
        ),
        (
            "sr-negative",
            dogfood_toml(Some(40_000), 20, 0, -0.01, 0, 0, None, None),
        ),
        (
            "sr-nan",
            dogfood_toml(Some(40_000), 20, 16, 0.80, 0, 0, None, None)
                .replace("success_rate = 0.8", "success_rate = nan"),
        ),
        (
            "sr-inf",
            dogfood_toml(Some(40_000), 20, 16, 0.80, 0, 0, None, None)
                .replace("success_rate = 0.8", "success_rate = inf"),
        ),
        (
            "delivered-gt-cases",
            dogfood_toml(Some(40_000), 20, 25, 0.80, 0, 0, None, None),
        ),
        (
            "cases-zero",
            dogfood_toml(None, 0, 0, 0.0, 0, 0, None, None),
        ),
        (
            "invalid-role-slug",
            "source = \"x\"\nperiod = \"2026-12-26\"\nidle_wakes = 0\norphan_containers = 0\n\
             [roles.dev]\nweighted_per_delivered = 40000\nsuccess_rate = 0.8\ncases = 10\ndelivered = 8\n\
             [roles.\"bad|role\"]\nweighted_per_delivered = 40000\nsuccess_rate = 0.8\ncases = 10\ndelivered = 8\n"
                .to_owned(),
        ),
        (
            "newline-in-source",
            "source = \"ok\\n# injected\"\nperiod = \"2026-12-26\"\nidle_wakes = 0\norphan_containers = 0\n\
             [roles.dev]\nweighted_per_delivered = 40000\nsuccess_rate = 0.8\ncases = 10\ndelivered = 8\n"
                .to_owned(),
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

    // Colisión --out == --json-out (ruta exacta y ruta equivalente con ./ y ..)
    let valid_dogfood = dir.path().join("valid-for-collision.toml");
    write_file(
        &valid_dogfood,
        &dogfood_toml(Some(40_000), 20, 16, 0.80, 0, 0, None, None),
    );
    let colliding = dir.path().join("same-out.md");
    let colliding_equiv = dir.path().join("sub").join("..").join("same-out.md");
    let out_coll = run_cli_offline(
        dir.path(),
        &[
            "gate",
            "--baseline",
            baseline.to_str().unwrap(),
            "--dogfood",
            valid_dogfood.to_str().unwrap(),
            "--out",
            colliding.to_str().unwrap(),
            "--json-out",
            colliding_equiv.to_str().unwrap(),
        ],
    );
    assert!(
        !out_coll.status.success(),
        "--out == --json-out debería fallar"
    );
    assert!(
        !colliding.exists(),
        "no debió escribir al detectar colisión"
    );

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
            Some(45_000),
            20,
            16,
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
