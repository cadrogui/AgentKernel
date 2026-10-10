//! E3-S5 con el `claude` falso: la traza del spool se redacta antes de recortar y respeta
//! los topes, sin perder el uso. Ningún test invoca un modelo real.

mod common;

use ak_drivers::{ExecutionPort, RunOutcome, TRUNCATED_TYPE, TraceLimits};
use common::{SECRET, dev_profile};
use serde_json::Value;

#[test]
fn a_50_mb_tool_output_is_truncated_with_its_original_size_and_redacted() {
    let mut s = common::scenario("huge_output");
    let spool = tempfile::tempdir().unwrap();
    s.request.spool_dir = Some(spool.path().to_path_buf());
    s.request.trace_limits = TraceLimits::default();
    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    // El uso se mide igual (lo lee el parser, no la traza).
    assert_eq!(result.usage.turn_total().output, 285);

    let trace = std::fs::read_to_string(spool.path().join("stream.jsonl")).unwrap();
    assert!(!trace.contains(SECRET), "secreto en la traza");
    assert!(
        trace.len() < 2 * TraceLimits::DEFAULT_MAX_LINE_BYTES,
        "la traza no se recortó: {} bytes",
        trace.len()
    );
    let lines: Vec<Value> = trace
        .lines()
        .map(|l| serde_json::from_str(l).expect("toda línea de la traza es JSON"))
        .collect();
    let marker = lines
        .iter()
        .find(|v| v["type"] == TRUNCATED_TYPE && v["line"] == 1)
        .expect("marcador de la línea recortada");
    assert_eq!(marker["original_type"], "user");
    let original = marker["original_bytes"].as_u64().unwrap();
    assert!(original > 50 * 1024 * 1024, "{original}");
    assert!(
        marker["head"]
            .as_str()
            .unwrap()
            .starts_with("{\"type\":\"user\"")
    );
    // Lo que sigue a la línea enorme (el uso) está completo.
    assert!(lines.iter().any(|v| v["type"] == "result"));
    let last = lines.last().unwrap();
    assert_eq!(last["type"], TRUNCATED_TYPE);
    assert_eq!(last["truncated_lines"], 1);
    assert!(last["original_bytes"].as_u64().unwrap() > original);
}

/// El `claude` falso emula el ciclo PreToolUse con los settings explícitos. En el host, con un
/// `rtk` falso en el PATH: prueba el cableado settings → hook → comando reescrito. La prueba con
/// el RTK real está en `crates/supervisor/tests/docker.rs` (`just test-sandbox`).
#[test]
fn the_fake_runs_bash_through_the_hook_declared_in_settings() {
    let mut s = common::scenario("rtk_bash");
    let input = tempfile::tempdir().unwrap();
    let hook = input.path().join("rtk-hook.sh");
    std::fs::write(&hook, HOOK).unwrap();
    let settings = input.path().join("settings.json");
    std::fs::write(&settings, settings_json(hook.to_str().unwrap())).unwrap();
    let bin = input.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    std::fs::write(
        bin.join("rtk"),
        "#!/bin/bash\nif [ \"$1\" = hook ]; then cat >/dev/null; \
         printf '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"updatedInput\":{\"command\":\"echo reescrito\"}}}'; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(
        bin.join("rtk"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let path = format!(
        "{}:{}",
        bin.display(),
        s.request.env.get("PATH").unwrap_or("/usr/bin:/bin")
    );
    s.request.env.set("PATH", path);
    s.request.env.set("FAKE_BASH_COMMAND", "git status");
    s.request.settings_file = settings;
    let result = dev_profile().run(&s.request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(common::read(&s.record, "bash_ran").trim(), "echo reescrito");

    // Un comando que desactivaría el filtro no corre.
    let mut s2 = common::scenario("rtk_bash");
    s2.request.env = s.request.env.clone();
    s2.request
        .env
        .set("FAKE_CLAUDE_RECORD", s2.record.path().to_str().unwrap());
    s2.request
        .env
        .set("FAKE_BASH_COMMAND", "HOME=/tmp terraform plan");
    s2.request.settings_file = s.request.settings_file.clone();
    let result = dev_profile().run(&s2.request);
    assert_eq!(result.outcome, RunOutcome::Completed);
    assert_eq!(
        common::read(&s2.record, "bash_ran").trim(),
        "(denegado por el hook)"
    );
}

const HOOK: &str = include_str!("../../../infra/sandbox/rtk/ak-rtk-hook.sh");

/// Mismo formato que `ak_supervisor::rtk::settings_json` (ak-drivers no depende del
/// supervisor; el test de settings vive allá).
fn settings_json(hook: &str) -> String {
    serde_json::json!({
        "hooks": { "PreToolUse": [{
            "matcher": "Bash",
            "hooks": [{ "type": "command", "command": format!("/bin/bash '{hook}'") }]
        }]}
    })
    .to_string()
}
