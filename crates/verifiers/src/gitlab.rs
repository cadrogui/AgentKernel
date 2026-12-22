//! CI de GitLab detrás del puerto [`ChecksSource`] (E12-S1, ADR-0071): los jobs del último
//! pipeline del commit (`GET /projects/:id/pipelines?sha=` y `.../pipelines/:id/jobs`). Solo
//! jobs: los commit statuses externos (`/statuses`) los puede crear cualquier token con rol de
//! developer y no se leen, el equivalente a atar un check de GitHub a su app. Sin
//! redirecciones, cuerpo acotado, errores sin URL (L-201) y el token en un header sensible. Los
//! tests usan un GitLab falso local, nunca el real.

use std::time::Duration;

use reqwest::header::HeaderValue;
use serde::Deserialize;

use crate::BoxFuture;
use crate::github::{CheckRun, ChecksSource};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const JOBS_PER_PAGE: usize = 100;

/// `grupo/sub/proyecto` como id de la API (`grupo%2Fsub%2Fproyecto`). El spec ya validó que
/// solo lleva `[A-Za-z0-9._-]` y `/`.
pub fn project_id(path: &str) -> String {
    path.replace('/', "%2F")
}

pub(crate) struct Client {
    base_url: String,
    client: reqwest::Client,
}

impl Client {
    pub(crate) fn new(base_url: &str, user_agent: &str) -> Result<Self, String> {
        crate::forge::validate_base_url(base_url)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(user_agent)
            .build()
            .map_err(|e| e.without_url().to_string())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    pub(crate) fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client.request(method, self.url(path))
    }

    /// Manda el pedido con el token en `PRIVATE-TOKEN` (sensible: no aparece en `Debug`).
    pub(crate) async fn send(
        &self,
        request: reqwest::RequestBuilder,
        token: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut request = request;
        if let Some(token) = token {
            let mut value =
                HeaderValue::from_str(token).map_err(|_| "token de GitLab inválido".to_owned())?;
            value.set_sensitive(true);
            request = request.header("private-token", value);
        }
        let mut response = request
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = response.status().as_u16();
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
        Ok((status, body))
    }

    pub(crate) async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: Option<&str>,
    ) -> Result<T, String> {
        let (status, body) = self
            .send(self.request(reqwest::Method::GET, path), token)
            .await?;
        if !(200..300).contains(&status) {
            return Err(format!("GitLab respondió {status}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("respuesta inválida: {e}"))
    }
}

/// Cliente de la API v4 de GitLab (`AK_GITLAB_API_URL`, p. ej. `https://gitlab.com/api/v4`).
/// El token (`read_api`) es opcional para proyectos públicos y nunca se loguea.
pub struct GitlabApi {
    client: Client,
    token: Option<String>,
}

impl GitlabApi {
    pub fn new(base_url: &str, token: Option<String>) -> Result<Self, String> {
        Ok(Self {
            client: Client::new(base_url, "agentkernel-verifiers")?,
            token,
        })
    }
}

#[derive(Deserialize)]
struct Pipeline {
    id: u64,
    /// Obligatorio: sin el estado del pipeline no se sabe si un trigger falló (falla cerrado).
    status: String,
}

/// Nombre del check sintético con el estado del pipeline entero.
const PIPELINE_CHECK: &str = "(pipeline)";

#[derive(Deserialize)]
struct Job {
    name: String,
    status: String,
    #[serde(default)]
    allow_failure: bool,
}

/// Un job con el vocabulario de los check runs de GitHub. Un job manual que nadie corrió no
/// bloquea (como un check `skipped`); uno fallido con `allow_failure` es `neutral`.
fn check_run(job: Job) -> CheckRun {
    let (status, conclusion) = match job.status.as_str() {
        "success" => ("completed", Some("success")),
        "failed" if job.allow_failure => ("completed", Some("neutral")),
        "failed" => ("completed", Some("failure")),
        "canceled" => ("completed", Some("cancelled")),
        "skipped" | "manual" => ("completed", Some("skipped")),
        "running" => ("in_progress", None),
        _ => ("queued", None),
    };
    CheckRun {
        name: job.name,
        status: status.to_owned(),
        conclusion: conclusion.map(str::to_owned),
        app: None,
    }
}

impl ChecksSource for GitlabApi {
    fn check_runs<'a>(
        &'a self,
        repo: &'a str,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CheckRun>, String>> {
        Box::pin(async move {
            let project = project_id(repo);
            let token = self.token.as_deref();
            // El último pipeline del commit (un reintento o el del MR reemplaza al anterior).
            let pipelines: Vec<Pipeline> = self
                .client
                .get_json(
                    &format!(
                        "/projects/{project}/pipelines?sha={sha}&order_by=id&sort=desc&per_page=1"
                    ),
                    token,
                )
                .await?;
            let Some(pipeline) = pipelines.into_iter().next() else {
                return Ok(Vec::new());
            };
            let jobs: Vec<Job> = self
                .client
                .get_json(
                    &format!(
                        "/projects/{project}/pipelines/{}/jobs?per_page={JOBS_PER_PAGE}",
                        pipeline.id
                    ),
                    token,
                )
                .await?;
            if jobs.len() >= JOBS_PER_PAGE {
                return Err(format!(
                    "{} jobs o más: más de una página no está soportado",
                    jobs.len()
                ));
            }
            // Los trigger jobs (bridges a pipelines hijos o de otro proyecto) no salen en
            // `/jobs`: un hijo rojo solo se ve en el estado del pipeline padre, que entra como
            // un check más (rojo, pendiente o verde como cualquier job no requerido).
            let mut runs: Vec<CheckRun> = jobs.into_iter().map(check_run).collect();
            runs.push(check_run(Job {
                name: PIPELINE_CHECK.to_owned(),
                status: pipeline.status,
                allow_failure: false,
            }));
            Ok(runs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(status: &str, allow_failure: bool) -> CheckRun {
        check_run(Job {
            name: "t".into(),
            status: status.into(),
            allow_failure,
        })
    }

    #[test]
    fn jobs_use_check_run_vocabulary() {
        assert_eq!(job("success", false).conclusion.as_deref(), Some("success"));
        assert_eq!(job("failed", false).conclusion.as_deref(), Some("failure"));
        assert_eq!(job("failed", true).conclusion.as_deref(), Some("neutral"));
        assert_eq!(job("manual", false).conclusion.as_deref(), Some("skipped"));
        assert_eq!(job("running", false).status, "in_progress");
        assert_eq!(job("pending", false).status, "queued");
        assert_eq!(job("created", false).conclusion, None);
        assert!(job("success", false).app.is_none());
        assert_eq!(project_id("acme/payments/api"), "acme%2Fpayments%2Fapi");
    }

    #[test]
    fn gitlab_api_validates_base_url_without_leaking_credentials() {
        assert!(GitlabApi::new("https://gitlab.com/api/v4", None).is_ok());
        assert!(GitlabApi::new("http://127.0.0.1:8080/api/v4", None).is_ok());
        assert!(GitlabApi::new("http://gitlab.com/api/v4", None).is_err());
        let bad = "https://usuario-secreto:clave-secreta-123@gitlab.com/api/v4";
        let err = GitlabApi::new(bad, None).err().unwrap();
        for leaked in [bad, "usuario-secreto", "clave-secreta-123"] {
            assert!(!err.contains(leaked), "error filtró {leaked}: {err}");
        }
    }
}
