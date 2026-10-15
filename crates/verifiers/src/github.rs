//! Estado de CI en GitHub (`GET /repos/{repo}/commits/{sha}/check-runs`). El commit sale del
//! último evento de GitHub del issue (webhook firmado), nunca del agente. Mientras haya checks
//! sin terminar se vuelve a consultar hasta el tope; vencido, es `fail`.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::{BoxFuture, CheckResult, FailReason, Verifier, VerifyContext};

/// Tope del cuerpo de una respuesta (100 check runs entran holgados).
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_LISTED: usize = 50;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckRun {
    pub name: String,
    /// `queued`, `in_progress`, `completed`...
    pub status: String,
    pub conclusion: Option<String>,
}

/// Puerto de la forja: los tests usan un GitHub falso local, nunca el real.
pub trait ChecksSource: Send + Sync {
    fn check_runs<'a>(
        &'a self,
        repo: &'a str,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CheckRun>, String>>;
}

/// Cliente de la API REST de GitHub. El token es opcional (repos públicos) y nunca se loguea;
/// cuando exista el broker (E6-S4) llega de ahí, con `checks:read`.
pub struct GithubApi {
    base_url: String,
    token: Option<String>,
    client: reqwest::Client,
}

impl GithubApi {
    pub fn new(base_url: &str, token: Option<String>) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("agentkernel-verifiers")
            .build()
            .map_err(|e| e.without_url().to_string())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
            client,
        })
    }
}

#[derive(Deserialize)]
struct CheckRunsPage {
    total_count: u64,
    check_runs: Vec<CheckRun>,
}

impl ChecksSource for GithubApi {
    fn check_runs<'a>(
        &'a self,
        repo: &'a str,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CheckRun>, String>> {
        Box::pin(async move {
            let url = format!(
                "{}/repos/{repo}/commits/{sha}/check-runs?per_page=100",
                self.base_url
            );
            let mut request = self
                .client
                .get(url)
                .header("accept", "application/vnd.github+json")
                .header("x-github-api-version", "2022-11-28");
            if let Some(token) = &self.token {
                let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| "token de GitHub inválido".to_owned())?;
                value.set_sensitive(true);
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            let mut response = request
                .send()
                .await
                .map_err(|e| e.without_url().to_string())?;
            let status = response.status();
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| e.without_url().to_string())?
            {
                if body.len() + chunk.len() > MAX_BODY_BYTES {
                    return Err(format!("respuesta de más de {MAX_BODY_BYTES} bytes"));
                }
                body.extend_from_slice(&chunk);
            }
            if !status.is_success() {
                return Err(format!("GitHub respondió {}", status.as_u16()));
            }
            let page: CheckRunsPage =
                serde_json::from_slice(&body).map_err(|e| format!("respuesta inválida: {e}"))?;
            if page.total_count > page.check_runs.len() as u64 {
                return Err(format!(
                    "{} check runs: más de una página no está soportado",
                    page.total_count
                ));
            }
            Ok(page.check_runs)
        })
    }
}

pub struct GithubChecks {
    pub name: String,
    pub repo: String,
    pub source: Arc<dyn ChecksSource>,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

enum Ci {
    Green(usize),
    Red(Vec<String>),
    Pending(Vec<String>),
}

fn assess(runs: &[CheckRun]) -> Ci {
    let failed: Vec<String> = runs
        .iter()
        .filter(|r| r.status == "completed")
        .filter(|r| {
            !matches!(
                r.conclusion.as_deref(),
                Some("success" | "neutral" | "skipped")
            )
        })
        .map(|r| format!("{} ({})", r.name, r.conclusion.as_deref().unwrap_or("none")))
        .collect();
    if !failed.is_empty() {
        return Ci::Red(failed);
    }
    let pending: Vec<String> = runs
        .iter()
        .filter(|r| r.status != "completed")
        .map(|r| r.name.clone())
        .collect();
    // Sin checks todavía: el CI puede no haber arrancado.
    if runs.is_empty() || !pending.is_empty() {
        Ci::Pending(pending)
    } else {
        Ci::Green(runs.len())
    }
}

fn is_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Verifier for GithubChecks {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "github_checks"
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            let kind = self.kind();
            let Some(sha) = ctx.head_sha.filter(|s| is_sha(s)) else {
                return CheckResult::fail(
                    &self.name,
                    kind,
                    FailReason::MissingRef,
                    serde_json::json!({ "repo": self.repo }),
                );
            };
            let deadline = tokio::time::Instant::now() + self.timeout;
            let mut last_error = None;
            let mut pending = Vec::new();
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let polled =
                    tokio::time::timeout(remaining, self.source.check_runs(&self.repo, sha)).await;
                match polled {
                    Ok(Ok(runs)) => {
                        last_error = None;
                        match assess(&runs) {
                            Ci::Green(n) => {
                                return CheckResult::pass(
                                    &self.name,
                                    kind,
                                    serde_json::json!({ "repo": self.repo, "sha": sha, "checks": n }),
                                );
                            }
                            Ci::Red(failed) => {
                                return CheckResult::fail(
                                    &self.name,
                                    kind,
                                    FailReason::CiFailed,
                                    serde_json::json!({
                                        "repo": self.repo,
                                        "sha": sha,
                                        "failed": failed.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                                    }),
                                );
                            }
                            Ci::Pending(names) => pending = names,
                        }
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {}
                }
                if tokio::time::Instant::now() + self.poll_interval >= deadline {
                    break;
                }
                tokio::time::sleep(self.poll_interval).await;
            }
            match last_error {
                Some(error) => CheckResult::fail(
                    &self.name,
                    kind,
                    FailReason::CiUnavailable,
                    serde_json::json!({ "repo": self.repo, "sha": sha, "error": error }),
                ),
                None => CheckResult::fail(
                    &self.name,
                    kind,
                    FailReason::Timeout,
                    serde_json::json!({
                        "repo": self.repo,
                        "sha": sha,
                        "pending": pending.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                        "timeout_secs": self.timeout.as_secs(),
                    }),
                ),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(name: &str, status: &str, conclusion: Option<&str>) -> CheckRun {
        CheckRun {
            name: name.into(),
            status: status.into(),
            conclusion: conclusion.map(str::to_owned),
        }
    }

    #[test]
    fn red_wins_over_pending_and_empty_is_pending() {
        assert!(matches!(assess(&[]), Ci::Pending(_)));
        assert!(matches!(
            assess(&[
                run("a", "completed", Some("success")),
                run("b", "completed", Some("skipped"))
            ]),
            Ci::Green(2)
        ));
        match assess(&[
            run("a", "in_progress", None),
            run("b", "completed", Some("failure")),
            run("c", "completed", Some("timed_out")),
        ]) {
            Ci::Red(failed) => assert_eq!(failed, vec!["b (failure)", "c (timed_out)"]),
            _ => panic!("tenía que ser rojo"),
        }
        assert!(matches!(
            assess(&[run("a", "queued", None), run("b", "completed", Some("success"))]),
            Ci::Pending(p) if p == vec!["a".to_owned()]
        ));
        assert!(!is_sha("main"));
        assert!(!is_sha("../../x"));
        assert!(is_sha("0123abc"));
    }
}
