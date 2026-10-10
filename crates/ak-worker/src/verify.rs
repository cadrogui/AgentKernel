//! Verificador mínimo, PROVISIONAL hasta E8 (verificadores reales: tests, diff, CI, plan).
//!
//! Regla (ADR-0018): si la corrida falló, no pasa. Si hay comando (el del issue manda sobre el
//! del rol), corre con `sh -c` en el directorio de la corrida, con entorno limpio y tope de
//! tiempo; exit 0 es pass. Sin comando, pasa solo una corrida `Completed`.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use ak_drivers::{RunOutcome, SandboxEnv};
use rustix::process::{Pid, Signal, kill_process_group};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Passed,
    /// La corrida no terminó bien; no se corre el comando.
    RunFailed {
        reason: String,
    },
    /// `MaxTurns` sin comando: no hay con qué comprobar que la tarea quedó hecha.
    Unverifiable,
    CommandFailed {
        exit_code: Option<i32>,
    },
    CommandTimedOut,
    CommandError {
        message: String,
    },
}

impl Verdict {
    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

pub async fn verify(
    outcome: &RunOutcome,
    command: Option<&str>,
    cwd: &Path,
    env: &SandboxEnv,
    timeout: Duration,
) -> Verdict {
    match (outcome, command) {
        (RunOutcome::Failed(kind), _) => Verdict::RunFailed {
            reason: kind.reason().to_owned(),
        },
        (RunOutcome::AbortedBudget, _) => Verdict::RunFailed {
            reason: "aborted_budget".to_owned(),
        },
        (RunOutcome::Completed, None) => Verdict::Passed,
        (RunOutcome::MaxTurns, None) => Verdict::Unverifiable,
        (RunOutcome::Completed | RunOutcome::MaxTurns, Some(cmd)) => {
            run_command(cmd, cwd, env, timeout).await
        }
    }
}

async fn run_command(cmd: &str, cwd: &Path, env: &SandboxEnv, timeout: Duration) -> Verdict {
    let mut command = tokio::process::Command::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .env_clear()
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for key in ["PATH", "HOME"] {
        if let Some(value) = env.get(key) {
            command.env(key, value);
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            return Verdict::CommandError {
                message: env.redact(&e.to_string()),
            };
        }
    };
    let group = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw);
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            if let Some(pgid) = group {
                // Lo que el comando haya dejado en segundo plano no sobrevive a la verificación.
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            if status.success() {
                Verdict::Passed
            } else {
                Verdict::CommandFailed {
                    exit_code: status.code(),
                }
            }
        }
        Ok(Err(e)) => Verdict::CommandError {
            message: env.redact(&e.to_string()),
        },
        Err(_) => {
            if let Some(pgid) = group {
                let _ = kill_process_group(pgid, Signal::KILL);
            }
            let _ = child.kill().await;
            Verdict::CommandTimedOut
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ak_drivers::FailureKind;

    fn env() -> SandboxEnv {
        SandboxEnv::new().with("PATH", std::env::var("PATH").unwrap_or_default())
    }

    #[tokio::test]
    async fn exit_code_decides_and_failed_runs_never_pass() {
        let dir = tempfile::tempdir().unwrap();
        let t = Duration::from_secs(10);
        let ok = RunOutcome::Completed;
        assert!(verify(&ok, None, dir.path(), &env(), t).await.passed());
        assert!(
            verify(&ok, Some("true"), dir.path(), &env(), t)
                .await
                .passed()
        );
        assert_eq!(
            verify(&ok, Some("exit 3"), dir.path(), &env(), t).await,
            Verdict::CommandFailed { exit_code: Some(3) }
        );
        assert_eq!(
            verify(&RunOutcome::MaxTurns, None, dir.path(), &env(), t).await,
            Verdict::Unverifiable
        );
        let failed = RunOutcome::Failed(FailureKind::Timeout { after_ms: 1 });
        assert!(
            !verify(&failed, Some("true"), dir.path(), &env(), t)
                .await
                .passed()
        );
    }

    #[tokio::test]
    async fn runs_in_the_run_directory_and_times_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hecho.txt"), "ok").unwrap();
        let ok = RunOutcome::Completed;
        let t = Duration::from_secs(10);
        assert!(
            verify(&ok, Some("test -f hecho.txt"), dir.path(), &env(), t)
                .await
                .passed()
        );
        let started = std::time::Instant::now();
        let verdict = verify(
            &ok,
            Some("sleep 30"),
            dir.path(),
            &env(),
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(verdict, Verdict::CommandTimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
