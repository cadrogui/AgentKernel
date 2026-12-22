//! Estado de CI de la forja: GitHub (`GET /repos/{repo}/commits/{sha}/check-runs`) o GitLab
//! (jobs del último pipeline del commit, [`crate::gitlab`]) detrás del mismo puerto
//! [`ChecksSource`] (E12-S1, ADR-0071). El commit sale del último push firmado del agente a esa
//! forja, nunca del agente. Mientras haya checks sin terminar se vuelve a consultar hasta el
//! tope; vencido, es `fail`.

use std::sync::Arc;
use std::time::Duration;

use ak_domain::RiskClass;
use serde::Deserialize;

use crate::spec::RequiredCheck;
use crate::{BoxFuture, CheckResult, FailReason, Forge, Verifier, VerifyContext, VerifyPhase};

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
    /// App de GitHub que publicó el check (E8-S8: un requerido se ata a su `app.id`).
    #[serde(default)]
    pub app: Option<CheckApp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CheckApp {
    pub id: u64,
}

impl CheckRun {
    fn app_id(&self) -> Option<u64> {
        self.app.as_ref().map(|a| a.id)
    }

    /// En GitLab no hay apps (`None` de los dos lados): los checks son los jobs del pipeline,
    /// que crea el CI y no un token (los commit statuses externos no se leen).
    fn is(&self, required: &RequiredCheck) -> bool {
        self.name == required.name && self.app_id() == required.app_id
    }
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
        crate::forge::validate_base_url(base_url)?;
        let client = reqwest::Client::builder()
            .no_proxy()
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

/// Commit a verificar en la forja para esta corrida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadRef {
    /// `after` del último `push` de la identidad del agente al repo desde que empezó la corrida,
    /// o `runs.published_commit` de la corrida en un repo gestionado (T-18b, ADR-0074 §5.5).
    Pushed(String),
    /// Todavía no llegó (o nunca hubo) un push propio: el webhook puede tardar.
    Missing,
    /// La corrida corre sobre un repo gestionado por la plataforma pero no publicó ningún commit
    /// (p. ej. sin `publish_credential`): falla enseguida y cerrado sin esperar `timeout_secs`
    /// (T-18b, ADR-0074 §5.5).
    NotPublished,
    /// Pushes propios a más de una rama desde que empezó la corrida (otra corrida concurrente
    /// en el mismo repo, por ejemplo): no se sabe cuál es el de esta corrida.
    Ambiguous(Vec<String>),
}

/// Fuente del commit a verificar. El worker la arma sobre el event log (webhooks firmados de
/// GitHub con `subject.self_actor`); los tests, con un valor fijo.
pub trait HeadRefSource: Send + Sync {
    fn head_ref<'a>(
        &'a self,
        forge: Forge,
        repo: &'a str,
    ) -> BoxFuture<'a, Result<HeadRef, String>>;

    /// `after` de CADA push propio de la corrida (todas las ramas, no solo el último de cada
    /// una), en `repo` o en cualquiera (`None`): lo publicado que el `diff` también compara
    /// contra la base (E8-S8). Un force-push no borra lo que ya se publicó.
    fn pushed_commits<'a>(
        &'a self,
        repo: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, String>>;
}

/// Commit fijo (o ninguno): para tests y verificaciones sin forja.
impl HeadRefSource for Option<String> {
    fn head_ref<'a>(
        &'a self,
        _forge: Forge,
        _repo: &'a str,
    ) -> BoxFuture<'a, Result<HeadRef, String>> {
        Box::pin(async move {
            Ok(match self {
                Some(sha) => HeadRef::Pushed(sha.clone()),
                None => HeadRef::Missing,
            })
        })
    }

    fn pushed_commits<'a>(
        &'a self,
        _repo: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move { Ok(self.iter().cloned().collect()) })
    }
}

/// Verificador `github_checks` / `gitlab_checks`: el mismo algoritmo con la fuente de su forja.
pub struct ForgeChecks {
    pub name: String,
    pub forge: Forge,
    pub repo: String,
    pub required_checks: Vec<RequiredCheck>,
    pub source: Arc<dyn ChecksSource>,
    pub timeout: Duration,
    pub poll_interval: Duration,
}

#[derive(Debug, PartialEq, Eq)]
enum Ci {
    Green(usize),
    Red(Vec<String>),
    /// Todo terminó sin ningún `success` (p. ej. todo `skipped`): no es verde (E8-S7).
    NoSuccess(usize),
    Pending(Vec<String>),
}

/// Un check terminado en algo distinto de `success`/`neutral`/`skipped` es rojo; un check
/// requerido tiene que terminar en `success` publicado por SU app (un requerido `skipped`
/// también es rojo; uno con el mismo nombre de otra app no lo cumple, E8-S8). Sin requeridos,
/// hace falta al menos un `success`.
fn assess(runs: &[CheckRun], required: &[RequiredCheck]) -> Ci {
    let success =
        |r: &CheckRun| r.status == "completed" && r.conclusion.as_deref() == Some("success");
    let is_required = |r: &CheckRun| required.iter().any(|q| r.is(q));
    let failed: Vec<String> = runs
        .iter()
        .filter(|r| r.status == "completed")
        .filter(|r| {
            !matches!(
                r.conclusion.as_deref(),
                Some("success" | "neutral" | "skipped")
            ) || (is_required(r) && !success(r))
        })
        .map(|r| format!("{} ({})", r.name, r.conclusion.as_deref().unwrap_or("none")))
        .collect();
    if !failed.is_empty() {
        return Ci::Red(failed);
    }
    let mut pending: Vec<String> = runs
        .iter()
        .filter(|r| r.status != "completed")
        .map(|r| r.name.clone())
        .collect();
    // Un requerido que todavía no aparece (con su app): el CI puede no haberlo creado aún.
    pending.extend(
        required
            .iter()
            .filter(|q| !runs.iter().any(|r| r.is(q)))
            .map(|q| match q.app_id {
                Some(app) => format!("{} (app {app})", q.name),
                None => format!("{} (job)", q.name),
            }),
    );
    // Sin checks todavía: el CI puede no haber arrancado.
    if runs.is_empty() || !pending.is_empty() {
        Ci::Pending(pending)
    } else if required.is_empty() && !runs.iter().any(success) {
        Ci::NoSuccess(runs.len())
    } else {
        Ci::Green(runs.len())
    }
}

fn is_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

impl ForgeChecks {
    fn fail(&self, reason: FailReason, evidence: serde_json::Value) -> CheckResult {
        CheckResult::fail(&self.name, self.kind(), reason, evidence)
    }
}

impl Verifier for ForgeChecks {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        self.forge.checks_kind()
    }

    fn phase(&self) -> VerifyPhase {
        VerifyPhase::Remote
    }

    /// E8-S8: para un cambio R2 o más, basta un `success` no alcanza (un check rápido verde
    /// antes de que el CI encole el resto daba verde): el rol tiene que declarar los requeridos.
    fn check_risk(&self, risk: RiskClass) -> Option<CheckResult> {
        (risk >= RiskClass::R2 && self.required_checks.is_empty()).then(|| {
            self.fail(
                FailReason::Unverifiable,
                serde_json::json!({
                    "repo": self.repo,
                    "error": "required_checks_missing",
                    "risk": format!("{risk:?}"),
                }),
            )
        })
    }

    fn needs_recheck(&self) -> bool {
        true
    }

    /// Antes de declarar verde se vuelve a consultar el push (E8-S8, D3): si cambió de commit o
    /// apareció otra rama mientras se esperaba el CI, el verde es de otro commit.
    fn recheck<'a>(
        &'a self,
        result: CheckResult,
        ctx: &'a VerifyContext<'a>,
    ) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            if !result.passed {
                return result;
            }
            let Some(sha) = result.evidence["sha"].as_str().map(str::to_owned) else {
                return self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({ "repo": self.repo, "error": "invalid_sha" }),
                );
            };
            match ctx.head_ref.head_ref(self.forge, &self.repo).await {
                Ok(HeadRef::Pushed(now)) if now.eq_ignore_ascii_case(&sha) => result,
                Ok(HeadRef::Ambiguous(refs)) => self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({
                        "repo": self.repo,
                        "sha": sha,
                        "error": "ambiguous_push",
                        "refs": refs.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                    }),
                ),
                Ok(HeadRef::Pushed(now)) => self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({
                        "repo": self.repo, "sha": sha, "error": "push_changed", "now": now,
                    }),
                ),
                Ok(HeadRef::Missing) => self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({ "repo": self.repo, "sha": sha, "error": "push_changed" }),
                ),
                Ok(HeadRef::NotPublished) => self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({ "repo": self.repo, "sha": sha, "error": "not_published" }),
                ),
                Err(error) => self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({ "repo": self.repo, "sha": sha, "error": error }),
                ),
            }
        })
    }

    fn verify<'a>(&'a self, ctx: &'a VerifyContext<'a>) -> BoxFuture<'a, CheckResult> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + self.timeout;
            let mut last_error = None;
            let mut pending = Vec::new();
            let mut sha: Option<String> = None;
            loop {
                if ctx.sandbox.is_cancelled() {
                    return crate::cancelled(&self.name, self.kind());
                }
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                // El commit se vuelve a consultar en cada vuelta: el webhook del push puede
                // llegar después de que termine la corrida, y un push nuevo reemplaza al viejo.
                match tokio::time::timeout(remaining, ctx.head_ref.head_ref(self.forge, &self.repo))
                    .await
                {
                    Ok(Ok(HeadRef::Pushed(found))) if is_sha(&found) => {
                        sha = Some(found.to_ascii_lowercase());
                    }
                    Ok(Ok(HeadRef::Pushed(found))) => {
                        return self.fail(
                            FailReason::MissingRef,
                            serde_json::json!({ "repo": self.repo, "error": "invalid_sha", "sha": found }),
                        );
                    }
                    Ok(Ok(HeadRef::Ambiguous(refs))) => {
                        return self.fail(
                            FailReason::MissingRef,
                            serde_json::json!({
                                "repo": self.repo,
                                "error": "ambiguous_push",
                                "refs": refs.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                            }),
                        );
                    }
                    Ok(Ok(HeadRef::Missing)) => {}
                    Ok(Ok(HeadRef::NotPublished)) => {
                        return self.fail(
                            FailReason::MissingRef,
                            serde_json::json!({ "repo": self.repo, "error": "not_published" }),
                        );
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {}
                }
                if let Some(sha) = &sha {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let polled =
                        tokio::time::timeout(remaining, self.source.check_runs(&self.repo, sha))
                            .await;
                    match polled {
                        Ok(Ok(runs)) => {
                            last_error = None;
                            match assess(&runs, &self.required_checks) {
                                Ci::Green(n) => {
                                    return CheckResult::pass(
                                        &self.name,
                                        self.kind(),
                                        serde_json::json!({ "repo": self.repo, "sha": sha, "checks": n }),
                                    );
                                }
                                Ci::Red(failed) => {
                                    return self.fail(
                                        FailReason::CiFailed,
                                        serde_json::json!({
                                            "repo": self.repo,
                                            "sha": sha,
                                            "failed": failed.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                                        }),
                                    );
                                }
                                Ci::NoSuccess(n) => {
                                    return self.fail(
                                        FailReason::CiFailed,
                                        serde_json::json!({
                                            "repo": self.repo,
                                            "sha": sha,
                                            "error": "no_success",
                                            "checks": n,
                                        }),
                                    );
                                }
                                Ci::Pending(names) => pending = names,
                            }
                        }
                        Ok(Err(error)) => last_error = Some(error),
                        Err(_) => {}
                    }
                }
                if tokio::time::Instant::now() + self.poll_interval >= deadline {
                    break;
                }
                // Espera cancelable en pasos cortos para cortar enseguida ante parada o pérdida de
                // lease aunque `AK_CI_POLL_SECS` sea largo (T-18a).
                let wake_at = tokio::time::Instant::now() + self.poll_interval;
                while tokio::time::Instant::now() < wake_at {
                    if ctx.sandbox.is_cancelled() {
                        return crate::cancelled(&self.name, self.kind());
                    }
                    let step = wake_at
                        .saturating_duration_since(tokio::time::Instant::now())
                        .min(Duration::from_millis(50));
                    tokio::time::sleep(step).await;
                }
            }
            let Some(sha) = sha else {
                return self.fail(
                    FailReason::MissingRef,
                    serde_json::json!({
                        "repo": self.repo,
                        "error": last_error.unwrap_or_else(|| "no_agent_push".to_owned()),
                        "timeout_secs": self.timeout.as_secs(),
                    }),
                );
            };
            match last_error {
                Some(error) => self.fail(
                    FailReason::CiUnavailable,
                    serde_json::json!({ "repo": self.repo, "sha": sha, "error": error }),
                ),
                None => self.fail(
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

    const APP: u64 = 15368;

    fn run(name: &str, status: &str, conclusion: Option<&str>) -> CheckRun {
        CheckRun {
            name: name.into(),
            status: status.into(),
            conclusion: conclusion.map(str::to_owned),
            app: Some(CheckApp { id: APP }),
        }
    }

    fn req(name: &str) -> Vec<RequiredCheck> {
        vec![RequiredCheck {
            name: name.into(),
            app_id: Some(APP),
        }]
    }

    #[test]
    fn red_wins_over_pending_and_empty_is_pending() {
        assert!(matches!(assess(&[], &[]), Ci::Pending(_)));
        assert!(matches!(
            assess(
                &[
                    run("a", "completed", Some("success")),
                    run("b", "completed", Some("skipped"))
                ],
                &[]
            ),
            Ci::Green(2)
        ));
        match assess(
            &[
                run("a", "in_progress", None),
                run("b", "completed", Some("failure")),
                run("c", "completed", Some("timed_out")),
            ],
            &[],
        ) {
            Ci::Red(failed) => assert_eq!(failed, vec!["b (failure)", "c (timed_out)"]),
            _ => panic!("tenía que ser rojo"),
        }
        assert!(matches!(
            assess(&[run("a", "queued", None), run("b", "completed", Some("success"))], &[]),
            Ci::Pending(p) if p == vec!["a".to_owned()]
        ));
        assert!(!is_sha("main"));
        assert!(!is_sha("../../x"));
        assert!(!is_sha("0123abc"));
        assert!(is_sha(&"0a".repeat(20)));
    }

    /// E8-S7: todo `skipped`/`neutral` no es verde; los requeridos tienen que dar `success`.
    #[test]
    fn green_needs_a_success_or_every_required_check() {
        let skipped = [
            run("a", "completed", Some("skipped")),
            run("b", "completed", Some("neutral")),
        ];
        assert_eq!(assess(&skipped, &[]), Ci::NoSuccess(2));
        let required = req("test");
        let lint_only = [run("lint", "completed", Some("success"))];
        assert_eq!(
            assess(&lint_only, &required),
            Ci::Pending(vec![format!("test (app {APP})")])
        );
        let test_skipped = [
            run("lint", "completed", Some("success")),
            run("test", "completed", Some("skipped")),
        ];
        assert_eq!(
            assess(&test_skipped, &required),
            Ci::Red(vec!["test (skipped)".to_owned()])
        );
        let both = [
            run("lint", "completed", Some("skipped")),
            run("test", "completed", Some("success")),
        ];
        assert_eq!(assess(&both, &required), Ci::Green(2));
    }

    /// E8-S8 (D4): un requerido lo cumple solo un `success` de SU app. Un check con el mismo
    /// nombre creado por otra app (un token con `checks:write`) no lo cumple; si falla, es rojo
    /// igual que cualquier check.
    #[test]
    fn a_required_check_only_counts_from_its_app() {
        let required = req("test");
        let mut forged = run("test", "completed", Some("success"));
        forged.app = Some(CheckApp { id: 999 });
        let lint = run("lint", "completed", Some("success"));
        assert_eq!(
            assess(&[forged.clone(), lint.clone()], &required),
            Ci::Pending(vec![format!("test (app {APP})")])
        );
        let mut anonymous = forged.clone();
        anonymous.app = None;
        assert!(matches!(
            assess(&[anonymous, lint.clone()], &required),
            Ci::Pending(_)
        ));
        let real = run("test", "completed", Some("success"));
        assert_eq!(
            assess(&[forged.clone(), real, lint], &required),
            Ci::Green(3)
        );
        let mut forged_red = forged;
        forged_red.conclusion = Some("failure".into());
        assert!(matches!(assess(&[forged_red], &required), Ci::Red(_)));
    }

    #[test]
    fn github_api_validates_base_url_without_leaking_credentials() {
        assert!(GithubApi::new("https://api.github.com", None).is_ok());
        assert!(GithubApi::new("http://127.0.0.1:8080", None).is_ok());
        assert!(GithubApi::new("http://api.github.com", None).is_err());
        let bad = "https://usuario-secreto:clave-secreta-123@api.github.com";
        let err = GithubApi::new(bad, None).err().unwrap();
        for leaked in [bad, "usuario-secreto", "clave-secreta-123"] {
            assert!(!err.contains(leaked), "error filtró {leaked}: {err}");
        }
    }
}
