//! Cliente de la forja para el merge autónomo (E8-S5, ADR-0052): API REST de GitHub. Lecturas
//! (PR de un commit, archivos, revisiones) con el token de lectura del worker; el merge, con
//! la credencial del broker. Sin redirecciones, cuerpo acotado, errores sin URL (L-201) y el
//! token en un header sensible. Los tests usan una forja falsa local, nunca GitHub.

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;

use crate::merge::MergeMethod;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Páginas de 100 archivos que se listan como mucho (GitHub corta en 3000). Un PR más grande
/// cuenta como que toca rutas marcadas.
pub const MAX_FILE_PAGES: u32 = 10;
/// Páginas de 100 revisiones.
const MAX_REVIEW_PAGES: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgePr {
    pub number: u64,
    /// `open` o `closed`.
    pub state: String,
    #[serde(default)]
    pub merged: Option<bool>,
    pub head: ForgeRef,
    pub base: ForgeRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgeRepo {
    pub full_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ForgeRef {
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub sha: String,
    #[serde(default)]
    pub repo: Option<ForgeRepo>,
}

/// Errores tipados de las operaciones de PR en [`GithubForge`] (T-17b, ADR-0074 §5.4).
/// Nunca incluyen la URL, el token ni el cuerpo crudo de la respuesta.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForgeCallError {
    /// Falla de transporte, conexión o timeout (transitoria).
    #[error("error de red contra la forja")]
    Network,
    /// Límite de frecuencia HTTP 429 (transitoria).
    #[error("la forja respondió 429 (límite de frecuencia)")]
    RateLimited,
    /// Error 5xx del servidor de la forja (transitoria).
    #[error("la forja respondió {status}")]
    ServerError { status: u16 },
    /// Redirección HTTP 3xx rechazada (permanente).
    #[error("la forja respondió redirección ({status})")]
    Redirect { status: u16 },
    /// Autenticación rechazada HTTP 401 (permanente).
    #[error("la forja rechazó la autenticación (401)")]
    Unauthorized,
    /// Permiso denegado HTTP 403 (permanente).
    #[error("la forja denegó el permiso (403)")]
    Forbidden,
    /// Recurso no encontrado HTTP 404 (permanente).
    #[error("la forja respondió no encontrado (404)")]
    NotFound,
    /// `POST /pulls` respondió 422 indicando que ya existe un PR abierto para la rama.
    #[error("ya existe un pull request para esa rama (422)")]
    AlreadyExists,
    /// Error de validación u otro 4xx permanente.
    #[error("la forja rechazó la solicitud ({status})")]
    Rejected { status: u16 },
    /// La respuesta superó `MAX_BODY_BYTES` (permanente).
    #[error("la respuesta de la forja supera el tope de tamaño")]
    ResponseTooLarge,
    /// Respuesta JSON inválida o incompleta (permanente).
    #[error("respuesta inválida de la forja")]
    InvalidResponse,
    /// Parámetro inválido antes de llamar a la forja (permanente).
    #[error("parámetro inválido para la forja")]
    InvalidInput,
}

impl ForgeCallError {
    pub const fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Network | Self::RateLimited | Self::ServerError { .. }
        )
    }
}

/// Resultado del `PUT .../merge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// La forja aceptó: falta su webhook `pr.closed` con `merged`.
    Merged,
    /// La forja lo rechazó (405 no mergeable, 409 la cabeza cambió, 422, 403...): no se
    /// reintenta a ciegas.
    Rejected { status: u16 },
    /// Red, 5xx o 429: se reintenta con backoff.
    Unavailable(String),
}

#[derive(Clone)]
pub struct GithubForge {
    base_url: String,
    client: reqwest::Client,
}

#[derive(Deserialize)]
struct FileEntry {
    filename: String,
    /// Ruta anterior de un archivo renombrado o copiado: mover un archivo fuera de una ruta
    /// marcada también la toca (si no, renombrar `policies/x.cedar` esquivaría la revisión).
    #[serde(default)]
    previous_filename: Option<String>,
}

#[derive(Deserialize)]
struct ReviewEntry {
    #[serde(default)]
    user: Option<Login>,
    state: String,
    #[serde(default)]
    commit_id: Option<String>,
}

#[derive(Deserialize)]
struct Login {
    login: String,
}

#[derive(Deserialize)]
struct MergeReply {
    #[serde(default)]
    merged: bool,
}

#[derive(Deserialize)]
struct ValidationErrorBody {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    errors: Vec<ValidationErrorItem>,
}

#[derive(Deserialize)]
struct ValidationErrorItem {
    #[serde(default)]
    message: Option<String>,
}

fn split_repo(repo: &str) -> Result<(&str, &str), ForgeCallError> {
    let (owner, name) = repo.split_once('/').ok_or(ForgeCallError::InvalidInput)?;
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || repo
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '%'))
    {
        return Err(ForgeCallError::InvalidInput);
    }
    Ok((owner, name))
}

fn is_pr_already_exists_422(body: &[u8]) -> bool {
    let Ok(parsed) = serde_json::from_slice::<ValidationErrorBody>(body) else {
        return false;
    };
    let matches_msg = |msg: &str| {
        let lower = msg.to_ascii_lowercase();
        lower.contains("pull request already exists")
    };
    parsed.message.as_deref().is_some_and(matches_msg)
        || parsed
            .errors
            .iter()
            .filter_map(|e| e.message.as_deref())
            .any(matches_msg)
}

fn map_error_status(status: u16, body: &[u8], check_already_exists: bool) -> ForgeCallError {
    match status {
        300..=399 => ForgeCallError::Redirect { status },
        401 => ForgeCallError::Unauthorized,
        403 => ForgeCallError::Forbidden,
        404 => ForgeCallError::NotFound,
        422 if check_already_exists && is_pr_already_exists_422(body) => {
            ForgeCallError::AlreadyExists
        }
        429 => ForgeCallError::RateLimited,
        500..=599 => ForgeCallError::ServerError { status },
        _ => ForgeCallError::Rejected { status },
    }
}

fn auth(token: Option<&str>) -> Result<Option<HeaderValue>, String> {
    token
        .map(|t| {
            let mut value = HeaderValue::from_str(&format!("Bearer {t}"))
                .map_err(|_| "token de la forja inválido".to_owned())?;
            value.set_sensitive(true);
            Ok(value)
        })
        .transpose()
}

impl GithubForge {
    pub fn new(base_url: &str) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("agentkernel-merge")
            .build()
            .map_err(|e| e.without_url().to_string())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        token: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut request = request
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28");
        if let Some(value) = auth(token)? {
            request = request.header(AUTHORIZATION, value);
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

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: Option<&str>,
    ) -> Result<T, String> {
        let url = format!("{}{path}", self.base_url);
        let (status, body) = self.send(self.client.get(url), token).await?;
        if !(200..300).contains(&status) {
            return Err(format!("la forja respondió {status}"));
        }
        serde_json::from_slice(&body).map_err(|e| format!("respuesta inválida: {e}"))
    }

    /// PRs abiertos cuya cabeza es `sha` (`GET /repos/{repo}/commits/{sha}/pulls`).
    pub async fn open_prs_for_commit(
        &self,
        repo: &str,
        sha: &str,
        token: Option<&str>,
    ) -> Result<Vec<ForgePr>, String> {
        let prs: Vec<ForgePr> = self
            .get_json(
                &format!("/repos/{repo}/commits/{sha}/pulls?per_page=100"),
                token,
            )
            .await?;
        Ok(prs
            .into_iter()
            .filter(|p| p.state == "open" && p.head.sha == sha)
            .collect())
    }

    pub async fn pr(
        &self,
        repo: &str,
        number: u64,
        token: Option<&str>,
    ) -> Result<ForgePr, String> {
        self.get_json(&format!("/repos/{repo}/pulls/{number}"), token)
            .await
    }

    /// Archivos del PR, con la ruta anterior de los renombrados. `None` si hay más de los que
    /// se listan (falla hacia más estricto).
    pub async fn files(
        &self,
        repo: &str,
        number: u64,
        token: Option<&str>,
    ) -> Result<Option<Vec<String>>, String> {
        let mut files = Vec::new();
        for page in 1..=MAX_FILE_PAGES {
            let batch: Vec<FileEntry> = self
                .get_json(
                    &format!("/repos/{repo}/pulls/{number}/files?per_page=100&page={page}"),
                    token,
                )
                .await?;
            let n = batch.len();
            for f in batch {
                files.extend(f.previous_filename);
                files.push(f.filename);
            }
            if n < 100 {
                return Ok(Some(files));
            }
        }
        Ok(None)
    }

    /// ¿Aprobó el PR en `head_sha` una persona que no es la identidad del agente? Vale la
    /// última revisión de cada autor (una `changes_requested` posterior anula su aprobación).
    pub async fn human_approved(
        &self,
        repo: &str,
        number: u64,
        head_sha: &str,
        self_logins: &[String],
        token: Option<&str>,
    ) -> Result<bool, String> {
        let mut last: std::collections::BTreeMap<String, (String, Option<String>)> =
            std::collections::BTreeMap::new();
        for page in 1..=MAX_REVIEW_PAGES {
            let batch: Vec<ReviewEntry> = self
                .get_json(
                    &format!("/repos/{repo}/pulls/{number}/reviews?per_page=100&page={page}"),
                    token,
                )
                .await?;
            let n = batch.len();
            for r in batch {
                let Some(user) = r.user else { continue };
                if r.state == "COMMENTED" || r.state == "PENDING" {
                    continue;
                }
                last.insert(user.login.to_ascii_lowercase(), (r.state, r.commit_id));
            }
            if n < 100 {
                break;
            }
        }
        let own: Vec<String> = self_logins.iter().map(|l| l.to_ascii_lowercase()).collect();
        Ok(last.iter().any(|(login, (state, commit))| {
            !own.contains(login)
                && !login.ends_with("[bot]")
                && state == "APPROVED"
                && commit.as_deref() == Some(head_sha)
        }))
    }

    /// `PUT /repos/{repo}/pulls/{n}/merge` fijando `sha`: si la cabeza se movió, la forja
    /// rechaza (409) y no se mergea un commit que nadie verificó.
    pub async fn merge(
        &self,
        repo: &str,
        number: u64,
        sha: &str,
        method: MergeMethod,
        token: &str,
    ) -> MergeOutcome {
        let url = format!("{}/repos/{repo}/pulls/{number}/merge", self.base_url);
        let body = serde_json::json!({ "sha": sha, "merge_method": method.as_str() });
        match self
            .send(self.client.put(url).json(&body), Some(token))
            .await
        {
            Err(e) => MergeOutcome::Unavailable(e),
            Ok((status, body)) => match status {
                200..=299 => match serde_json::from_slice::<MergeReply>(&body) {
                    Ok(reply) if reply.merged => MergeOutcome::Merged,
                    Ok(_) => MergeOutcome::Rejected { status },
                    Err(e) => MergeOutcome::Unavailable(format!("respuesta inválida: {e}")),
                },
                429 | 500..=599 => {
                    MergeOutcome::Unavailable(format!("la forja respondió {status}"))
                }
                _ => MergeOutcome::Rejected { status },
            },
        }
    }

    async fn send_typed(
        &self,
        request: reqwest::RequestBuilder,
        token: &str,
    ) -> Result<(u16, Vec<u8>), ForgeCallError> {
        let auth_value = auth(Some(token))
            .map_err(|_| ForgeCallError::InvalidInput)?
            .ok_or(ForgeCallError::InvalidInput)?;
        let mut response = request
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header(AUTHORIZATION, auth_value)
            .send()
            .await
            .map_err(|_| ForgeCallError::Network)?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ForgeCallError::Network)?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(ForgeCallError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok((status, body))
    }

    /// Busca los PRs **abiertos** cuya rama de origen es `head_branch` del mismo `repo` y cuya
    /// base es `base_branch` (`GET /repos/{repo}/pulls?state=open&head={owner}:{head}&base={base}`).
    pub async fn open_prs_for_branch(
        &self,
        repo: &str,
        head_branch: &str,
        base_branch: &str,
        token: &str,
    ) -> Result<Vec<ForgePr>, ForgeCallError> {
        let (owner, _) = split_repo(repo)?;
        if head_branch.is_empty() || base_branch.is_empty() {
            return Err(ForgeCallError::InvalidInput);
        }
        let url = format!("{}/repos/{repo}/pulls", self.base_url);
        let head_filter = format!("{owner}:{head_branch}");
        let req = self.client.get(url).query(&[
            ("state", "open"),
            ("head", head_filter.as_str()),
            ("base", base_branch),
            ("per_page", "100"),
        ]);
        let (status, body) = self.send_typed(req, token).await?;
        if !(200..300).contains(&status) {
            return Err(map_error_status(status, &body, false));
        }
        let prs: Vec<ForgePr> =
            serde_json::from_slice(&body).map_err(|_| ForgeCallError::InvalidResponse)?;
        Ok(prs
            .into_iter()
            .filter(|p| {
                p.number > 0
                    && p.state == "open"
                    && p.head.git_ref == head_branch
                    && p.base.git_ref == base_branch
                    && p.head
                        .repo
                        .as_ref()
                        .is_none_or(|r| r.full_name.eq_ignore_ascii_case(repo))
            })
            .collect())
    }

    /// Crea un pull request en `repo` desde `head_branch` hacia `base_branch`
    /// (`POST /repos/{repo}/pulls`).
    pub async fn create_pr(
        &self,
        repo: &str,
        head_branch: &str,
        base_branch: &str,
        title: &str,
        body: &str,
        token: &str,
    ) -> Result<ForgePr, ForgeCallError> {
        let _ = split_repo(repo)?;
        if head_branch.is_empty() || base_branch.is_empty() || title.trim().is_empty() {
            return Err(ForgeCallError::InvalidInput);
        }
        let url = format!("{}/repos/{repo}/pulls", self.base_url);
        let payload = serde_json::json!({
            "title": title,
            "body": body,
            "head": head_branch,
            "base": base_branch,
        });
        let (status, resp_body) = self
            .send_typed(self.client.post(url).json(&payload), token)
            .await?;
        if !(200..300).contains(&status) {
            return Err(map_error_status(status, &resp_body, true));
        }
        let pr: ForgePr =
            serde_json::from_slice(&resp_body).map_err(|_| ForgeCallError::InvalidResponse)?;
        if pr.number == 0 {
            return Err(ForgeCallError::InvalidResponse);
        }
        Ok(pr)
    }
}
