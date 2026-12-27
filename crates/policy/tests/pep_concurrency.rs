#![forbid(unsafe_code)]
//! Pruebas de integración del binario `ak-pep` para RH-18:
//! 1. Dos procesos `ak-pep` reales en paralelo con la misma aprobación R3 dejan pasar uno solo.
//! 2. Un log borrado, truncado, corrupto, symlink o FIFO falla cerrado (código 2, sin colgarse).
//! 3. Una corrida con credencial R3 niega todo R2 `unknown` y mantiene R2 conocido y R3 aprobado.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};

use ak_policy::pep::{
    ApprovedArtifact, EXIT_BLOCK, LOG_HEADER, PepConfig, PepRecord, artifact_hash, init_log,
};

const R3_CMD: &str = "aws iam create-policy --policy-name x --policy-document file://p.json";

fn policies_dir() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../policies")
        .display()
        .to_string()
}

fn pep_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ak-pep")
}

fn bash_event(command: &str) -> Vec<u8> {
    serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "tool_use_id": "toolu_test",
    })
    .to_string()
    .into_bytes()
}

fn run_ak_pep(config_path: &Path, event: &[u8]) -> Output {
    let mut child = Command::new(pep_bin())
        .args(["hook", "--config"])
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ak-pep");
    child.stdin.take().unwrap().write_all(event).unwrap();
    child.wait_with_output().expect("wait ak-pep")
}

fn write_config(dir: &Path, config: &PepConfig) -> std::path::PathBuf {
    let path = dir.join("pep.json");
    std::fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
    path
}

fn base_config(cwd: &Path, log_file: &Path) -> PepConfig {
    PepConfig {
        role: "dev".into(),
        env: "dev".into(),
        tenant: "internal".into(),
        policies_dir: policies_dir(),
        cwd: cwd.display().to_string(),
        log_file: log_file.display().to_string(),
        approvals: Vec::new(),
        long_tools: Vec::new(),
        r3_credential: false,
    }
}

/// Criterio 1 de RH-18: dos procesos reales `ak-pep` en paralelo compitiendo por la misma
/// aprobación R3 de un solo uso dejan pasar exactamente uno y niegan el otro.
#[test]
fn two_parallel_ak_pep_processes_allow_only_one_r3_approval() {
    let hash = artifact_hash("Bash", &serde_json::json!({ "command": R3_CMD }));
    let event = Arc::new(bash_event(R3_CMD));

    for round in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("decisions.jsonl");
        init_log(&log).unwrap();
        let approval_id = format!("0193a000-0000-7000-8000-0000000000{round:02}");
        let mut cfg = base_config(dir.path(), &log);
        cfg.approvals = vec![ApprovedArtifact {
            approval_id: approval_id.clone(),
            artifact_hash: hash.clone(),
            use_by_epoch_secs: i64::MAX,
        }];
        let cfg_path = Arc::new(write_config(dir.path(), &cfg));
        let barrier = Arc::new(Barrier::new(2));

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let cfg_path = Arc::clone(&cfg_path);
                let event = Arc::clone(&event);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    run_ak_pep(&cfg_path, &event)
                })
            })
            .collect();

        let outputs: Vec<Output> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let mut allowed = 0;
        let mut denied_used = 0;
        for out in &outputs {
            assert_eq!(
                out.status.code(),
                Some(0),
                "round {round}: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.trim().is_empty() {
                allowed += 1;
            } else {
                let json: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
                assert_eq!(json["continue"], false, "round {round}: {json}");
                assert_eq!(
                    json["hookSpecificOutput"]["permissionDecision"], "deny",
                    "round {round}: {json}"
                );
                denied_used += 1;
            }
        }
        assert_eq!(
            (allowed, denied_used),
            (1, 1),
            "round {round}: debía pasar exactamente 1 y negarse 1"
        );

        let raw = std::fs::read_to_string(&log).unwrap();
        let rest = raw.strip_prefix(LOG_HEADER).expect("encabezado intacto");
        let records: Vec<PepRecord> = rest
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(records.len(), 2, "round {round}: {records:?}");
        assert_eq!(records[0].decision, "allow");
        assert_eq!(
            records[0].approval_id.as_deref(),
            Some(approval_id.as_str())
        );
        assert_eq!(records[1].decision, "approval_required");
        assert_eq!(records[1].approval_unusable.as_deref(), Some("used"));
        assert!(records[1].approval_id.is_none());
    }
}

/// Criterio 2 de RH-18: un log borrado, truncado, corrupto o reemplazado por symlink/FIFO
/// falla cerrado con código 2 (`Deny`).
#[test]
fn deleted_truncated_corrupted_symlink_or_fifo_log_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("decisions.jsonl");
    let hash = artifact_hash("Bash", &serde_json::json!({ "command": R3_CMD }));
    let mut cfg = base_config(dir.path(), &log);
    cfg.approvals = vec![ApprovedArtifact {
        approval_id: "0193a000-0000-7000-8000-000000000099".into(),
        artifact_hash: hash,
        use_by_epoch_secs: i64::MAX,
    }];
    let cfg_path = write_config(dir.path(), &cfg);
    let event = bash_event(R3_CMD);

    // 1. Log ausente (nunca inicializado o borrado).
    let out = run_ak_pep(&cfg_path, &event);
    assert_eq!(out.status.code(), Some(EXIT_BLOCK));
    assert!(out.stdout.is_empty());
    assert!(!log.exists());

    // 2. Log truncado a 0 bytes.
    std::fs::write(&log, "").unwrap();
    let out = run_ak_pep(&cfg_path, &event);
    assert_eq!(out.status.code(), Some(EXIT_BLOCK));
    assert!(out.stdout.is_empty());

    // 3. Log truncado a mitad de línea (sin '\n').
    std::fs::write(&log, format!("{LOG_HEADER}{{\"decision\":\"allow\"")).unwrap();
    let out = run_ak_pep(&cfg_path, &event);
    assert_eq!(out.status.code(), Some(EXIT_BLOCK));
    assert!(out.stdout.is_empty());

    // 4. Log corrupto.
    std::fs::write(&log, format!("{LOG_HEADER}corrupto\n")).unwrap();
    let out = run_ak_pep(&cfg_path, &event);
    assert_eq!(out.status.code(), Some(EXIT_BLOCK));
    assert!(out.stdout.is_empty());

    // 5. Log reemplazado por symlink a /dev/null.
    #[cfg(unix)]
    {
        std::fs::remove_file(&log).unwrap();
        std::os::unix::fs::symlink("/dev/null", &log).unwrap();
        let out = run_ak_pep(&cfg_path, &event);
        assert_eq!(out.status.code(), Some(EXIT_BLOCK));
        assert!(out.stdout.is_empty());

        // 6. Log reemplazado por FIFO: debe fallar cerrado sin colgarse en `open()`.
        std::fs::remove_file(&log).unwrap();
        let status = Command::new("mkfifo").arg(&log).status().unwrap();
        assert!(status.success(), "mkfifo falló");
        let out = run_ak_pep(&cfg_path, &event);
        assert_eq!(out.status.code(), Some(EXIT_BLOCK));
        assert!(out.stdout.is_empty());
    }
}

/// Criterio 3 de RH-18 en `ak-pep`: con `r3_credential: true` niega R2 `unknown` (código 2)
/// y permite R2 conocido y el R3 aprobado (una sola vez).
#[test]
fn ak_pep_with_r3_credential_denies_r2_unknown_and_allows_known() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("decisions.jsonl");
    init_log(&log).unwrap();
    let hash = artifact_hash("Bash", &serde_json::json!({ "command": R3_CMD }));
    let mut cfg = base_config(dir.path(), &log);
    cfg.r3_credential = true;
    cfg.approvals = vec![ApprovedArtifact {
        approval_id: "0193a000-0000-7000-8000-0000000000aa".into(),
        artifact_hash: hash,
        use_by_epoch_secs: i64::MAX,
    }];
    let cfg_path = write_config(dir.path(), &cfg);

    // R2 unknown -> negado con código 2.
    let unknown = run_ak_pep(&cfg_path, &bash_event("python3 -c 'print(1)'"));
    assert_eq!(unknown.status.code(), Some(EXIT_BLOCK));
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("r3_credential_r2_unknown"),
        "stderr={}",
        String::from_utf8_lossy(&unknown.stderr)
    );

    // R2 conocido -> permitido.
    let known_r2 = run_ak_pep(&cfg_path, &bash_event("kubectl apply -f deploy.yaml"));
    assert_eq!(known_r2.status.code(), Some(0));
    assert!(known_r2.stdout.is_empty());

    // R3 aprobado -> permitido la primera vez.
    let r3 = run_ak_pep(&cfg_path, &bash_event(R3_CMD));
    assert_eq!(r3.status.code(), Some(0));
    assert!(r3.stdout.is_empty());
}
