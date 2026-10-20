//! E3-S6: el ejecutable `ak-sandbox-hook read-guard` tal como lo corre la CLI, con el entorno
//! recortado del sandbox (`PATH` vacío, `HOME` inexistente) y stdin que no siempre se cierra.

use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ak-sandbox-hook");

fn spawn(max_lines: &str) -> Child {
    // En macOS el primer exec de un binario recién compilado tarda ~1 s (escaneo del sistema):
    // se paga una vez antes de medir.
    static WARM: std::sync::Once = std::sync::Once::new();
    WARM.call_once(|| {
        Command::new(BIN).arg("version").output().unwrap();
    });
    Command::new(BIN)
        .args(["read-guard", "--max-lines", max_lines])
        .env_clear()
        .env("PATH", "")
        .env("HOME", "/no/existe/ak-home")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn event(file: &Path, extra: &str) -> String {
    format!(
        r#"{{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{{"file_path":{}{extra}}},"cwd":"/"}}"#,
        serde_json::Value::String(file.display().to_string())
    )
}

/// Corre el hook; con `close = false` deja stdin abierto (lo cierra recién al terminar).
fn run(payload: &str, close: bool) -> (String, i32, Duration) {
    let started = Instant::now();
    let mut child = spawn("400");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.as_bytes()).unwrap();
    stdin.flush().unwrap();
    let keep = if close {
        drop(stdin);
        None
    } else {
        Some(stdin)
    };
    let out = child.wait_with_output().unwrap();
    let elapsed = started.elapsed();
    drop(keep);
    (
        String::from_utf8(out.stdout).unwrap(),
        out.status.code().unwrap_or(-1),
        elapsed,
    )
}

/// Mínimo de hasta `MAX_SAMPLES` mediciones de `measure`, cortando en la primera bajo `limit`
/// (L-502, L-720): lo que se prueba es que el hook decide a tiempo, no que el host esté libre.
/// Cada medición hace sus propias aserciones de resultado.
fn fastest(limit: Duration, mut measure: impl FnMut() -> Duration) -> Duration {
    const MAX_SAMPLES: usize = 10;
    let mut best = Duration::MAX;
    for _ in 0..MAX_SAMPLES {
        best = best.min(measure());
        if best < limit {
            break;
        }
    }
    best
}

fn file_with(dir: &Path, lines: usize) -> std::path::PathBuf {
    let path = dir.join(format!("f{lines}.txt"));
    std::fs::write(&path, "una línea de texto\n".repeat(lines)).unwrap();
    path
}

fn reason(out: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(out).expect("salida JSON");
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_whole_read_of_2000_lines_is_denied_with_size_and_advice() {
    let dir = tempfile::tempdir().unwrap();
    let f = file_with(dir.path(), 2000);
    let (out, code, _) = run(&event(&f, ""), true);
    assert_eq!(code, 0);
    let r = reason(&out);
    assert!(r.starts_with(ak_drivers::READ_GUARD_MARKER), "{r}");
    assert!(r.contains("2000 líneas"), "{r}");
    assert!(
        r.contains(&format!("{} bytes", std::fs::metadata(&f).unwrap().len())),
        "{r}"
    );
    assert!(
        r.contains("offset") && r.contains("limit") && r.contains("rg -n"),
        "{r}"
    );
}

#[test]
fn bounded_or_small_reads_pass_in_under_50ms() {
    let dir = tempfile::tempdir().unwrap();
    let big = file_with(dir.path(), 2000);
    let small = file_with(dir.path(), 100);
    for payload in [
        event(&big, r#","offset":1,"limit":400"#),
        event(&big, r#","offset":800,"limit":200"#),
        event(&small, ""),
    ] {
        let limit = Duration::from_millis(50);
        let best = fastest(limit, || {
            let (out, code, t) = run(&payload, true);
            assert_eq!((out.as_str(), code), ("", 0), "{payload}");
            t
        });
        assert!(best < limit, "{best:?} para {payload}");
    }
}

#[test]
fn decides_without_path_or_home_and_with_stdin_left_open() {
    let dir = tempfile::tempdir().unwrap();
    let big = file_with(dir.path(), 2000);
    let small = file_with(dir.path(), 10);
    // Por debajo de la espera de stdin del hook (2 s): decide sin esperar el EOF.
    let limit = Duration::from_secs(1);
    let t = fastest(limit, || {
        let (out, _, t) = run(&event(&big, ""), false);
        assert!(reason(&out).contains("2000 líneas"));
        t
    });
    assert!(t < limit, "{t:?}");
    let t = fastest(limit, || {
        let (out, code, t) = run(&event(&small, ""), false);
        assert_eq!((out.as_str(), code), ("", 0));
        t
    });
    assert!(t < limit, "{t:?}");
}

#[test]
fn silence_on_stdin_or_garbage_is_a_deny_not_a_hang() {
    // Deniega al vencer la espera de stdin (2 s), antes del tope de la decisión (5 s).
    let limit = Duration::from_secs(4);
    let t = fastest(limit, || {
        let (out, code, t) = run("", false);
        assert_eq!(code, 0);
        assert!(reason(&out).contains("a tiempo"), "{out}");
        t
    });
    assert!(t < limit, "{t:?}");
    for bad in [
        "{\"tool_name\":\"Read\"",
        "no es json",
        "{\"tool_name\":\"Read\"}",
    ] {
        let (out, code, _) = run(bad, true);
        assert_eq!(code, 0, "{bad}");
        reason(&out);
    }
}

#[test]
fn a_fifo_or_a_missing_file_is_denied_without_blocking() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let ok = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(ok.success());
    let limit = Duration::from_secs(1);
    let t = fastest(limit, || {
        let (out, _, t) = run(&event(&fifo, ""), true);
        assert!(reason(&out).contains("no es un archivo regular"), "{out}");
        t
    });
    assert!(t < limit, "{t:?}");
    let (out, _, _) = run(&event(&dir.path().join("no-existe"), ""), true);
    assert!(reason(&out).contains("no se pudo medir"), "{out}");
}

#[test]
fn other_tools_pass_and_bad_usage_exits_2() {
    let (out, code, _) = run(
        r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        true,
    );
    assert_eq!((out.as_str(), code), ("", 0));
    for args in [
        &["read-guard"][..],
        &["read-guard", "--max-lines", "0"],
        &["otro"],
    ] {
        let st = Command::new(BIN)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(st.status.code(), Some(2), "{args:?}");
    }
    let v = Command::new(BIN)
        .arg("version")
        .env_clear()
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&v.stdout).starts_with("ak-sandbox-hook "));
}
