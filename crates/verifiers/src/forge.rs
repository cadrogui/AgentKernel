//! Cliente de la forja para el merge autónomo (E8-S5, ADR-0052): API REST de GitHub. Lecturas
//! (PR de un commit, archivos, revisiones) con el token de lectura del worker; el merge, con
//! la credencial del broker. Sin redirecciones, cuerpo acotado, errores sin URL (L-201) y el
//! token en un header sensible. Los tests usan una forja falsa local, nunca GitHub.

use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER};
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
    /// Límite de frecuencia HTTP 429 o 403 de rate limit (transitoria).
    #[error("la forja respondió límite de frecuencia")]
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
    host: String,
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

/// Devuelve `true` si `host` (en minúsculas, sin puerto) es una dirección de loopback local.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    )
}

/// Valida la URL base de la API de la forja (H1): exige `https://<autoridad>[/ruta]` o `http://`
/// únicamente hacia loopback (`127.0.0.1`, `localhost`, `[::1]`), sin credenciales (`@`), query
/// (`?`), fragmento (`#`), espacios ni caracteres de control. Devuelve el host normalizado en
/// minúsculas y sin puerto.
pub fn validate_base_url(url: &str) -> Result<String, String> {
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '?' | '#'))
    {
        return Err(
            "URL base de la forja inválida (sin espacios, controles, @, ? ni #)".to_owned(),
        );
    }
    let is_http = if url.starts_with("https://") {
        false
    } else if url.starts_with("http://") {
        true
    } else {
        return Err(
            "URL base de la forja inválida: debe usar https:// o http:// a loopback".into(),
        );
    };
    let parsed =
        reqwest::Url::parse(url).map_err(|_| "URL base de la forja inválida".to_owned())?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(
            "URL base de la forja inválida (no admite credenciales, query ni fragmento)".into(),
        );
    }
    let Some(host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("URL base de la forja sin host".to_owned());
    };
    let host_lower = host.to_ascii_lowercase();
    if is_http && !is_loopback_host(&host_lower) {
        return Err(
            "URL base de la forja con http:// solo se permite hacia 127.0.0.1, localhost o [::1]"
                .to_owned(),
        );
    }
    Ok(host_lower)
}

/// Comprueba que el host de la API de la forja (`api_host`, normalizado sin puerto) corresponde
/// al host del origen `https://` de un repositorio (H2):
/// 1. `api_host` es loopback (`127.0.0.1`, `localhost`, `[::1]`);
/// 2. `api_host` es igual al host del origen (p. ej. GitHub Enterprise Server);
/// 3. `api_host` es `api.` + el host del origen (`api.github.com` ↔ `github.com`).
pub fn api_host_matches_origin(api_host: &str, origin_url: &str) -> bool {
    let api = api_host.to_ascii_lowercase();
    if api.is_empty() {
        return false;
    }
    if is_loopback_host(&api) {
        return true;
    }
    if !origin_url.starts_with("https://") {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(origin_url) else {
        return false;
    };
    let Some(origin_host) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return false;
    };
    let origin = origin_host.to_ascii_lowercase();
    api == origin || api.strip_prefix("api.") == Some(origin.as_str())
}

fn valid_pr_number(number: u64) -> bool {
    number > 0 && i64::try_from(number).is_ok()
}

fn mentions_rate_limit(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("rate limit") || lower.contains("abuse detection")
}

fn is_rate_limited_403(headers: &HeaderMap, body: &[u8]) -> bool {
    if headers.contains_key(RETRY_AFTER) {
        return true;
    }
    if headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "0")
    {
        return true;
    }
    if let Ok(parsed) = serde_json::from_slice::<ValidationErrorBody>(body) {
        if parsed.message.as_deref().is_some_and(mentions_rate_limit)
            || parsed
                .errors
                .iter()
                .filter_map(|e| e.message.as_deref())
                .any(mentions_rate_limit)
        {
            return true;
        }
        return false;
    }
    mentions_rate_limit(&String::from_utf8_lossy(body))
}

fn map_error_status(
    status: u16,
    headers: &HeaderMap,
    body: &[u8],
    check_already_exists: bool,
) -> ForgeCallError {
    match status {
        300..=399 => ForgeCallError::Redirect { status },
        401 => ForgeCallError::Unauthorized,
        403 if is_rate_limited_403(headers, body) => ForgeCallError::RateLimited,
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

fn evaluate_reviews(
    last: &std::collections::BTreeMap<String, (String, Option<String>)>,
    self_logins: &[String],
    allowed_approvers: &[&str],
    head_sha: &str,
) -> Option<String> {
    let own: Vec<String> = self_logins.iter().map(|l| l.to_ascii_lowercase()).collect();
    let allowed: Vec<String> = allowed_approvers
        .iter()
        .map(|l| l.to_ascii_lowercase())
        .collect();
    let is_eligible = |login: &String| {
        !own.contains(login) && !login.ends_with("[bot]") && allowed.contains(login)
    };
    // Veto (Carbon r1): si cualquier `allowed_approver` tiene `CHANGES_REQUESTED` vigente,
    // el PR no se considera aprobado aunque otro `allowed_approver` haya aprobado `head_sha`.
    if last
        .iter()
        .any(|(login, (state, _))| is_eligible(login) && state == "CHANGES_REQUESTED")
    {
        return None;
    }
    last.iter().find_map(|(login, (state, commit))| {
        (is_eligible(login) && state == "APPROVED" && commit.as_deref() == Some(head_sha))
            .then(|| login.clone())
    })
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
        let host = validate_base_url(base_url)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("agentkernel-merge")
            .build()
            .map_err(|e| e.without_url().to_string())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            host,
            client,
        })
    }

    /// Host normalizado (en minúsculas, sin puerto) de la URL base de esta forja.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Comprueba si el host de esta forja corresponde al origen `https://` dado (H2).
    pub fn host_matches_origin(&self, origin_url: &str) -> bool {
        api_host_matches_origin(&self.host, origin_url)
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

    /// PRs abiertos del mismo `repo` cuya cabeza es `sha` (`GET /repos/{repo}/commits/{sha}/pulls`).
    /// Descarta PRs cuya cabeza viene de otro repo (forks) o sin `head.repo` (fork borrado),
    /// igual que [`Self::open_prs_for_branch`].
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
            .filter(|p| {
                p.state == "open"
                    && p.head.sha == sha
                    && p.head
                        .repo
                        .as_ref()
                        .is_some_and(|r| r.full_name.eq_ignore_ascii_case(repo))
            })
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

    /// Diff unificado del PR (`GET /repos/{repo}/pulls/{number}` con `Accept: application/vnd.github.diff`).
    /// Devuelve `Ok(None)` si la forja indica que el diff supera el tope (406) o excede
    /// `MAX_BODY_BYTES`, o si no es UTF-8 válido: quien llama debe fallar cerrado a R3 (RH-17).
    /// Errores transitorios (red, 429, 5xx) devuelven `Err` para reintento con backoff.
    pub async fn pr_diff(
        &self,
        repo: &str,
        number: u64,
        token: Option<&str>,
    ) -> Result<Option<String>, String> {
        let url = format!("{}/repos/{repo}/pulls/{number}", self.base_url);
        let mut request = self
            .client
            .get(url)
            .header("accept", "application/vnd.github.diff")
            .header("x-github-api-version", "2022-11-28");
        if let Some(value) = auth(token)? {
            request = request.header(AUTHORIZATION, value);
        }
        let mut response = request
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = response.status().as_u16();
        if status == 406 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "la forja respondió {status} al pedir el diff del PR"
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| e.without_url().to_string())?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Ok(None);
            }
            body.extend_from_slice(&chunk);
        }
        match String::from_utf8(body) {
            Ok(text) => Ok(Some(text)),
            Err(_) => Ok(None),
        }
    }

    /// ¿Aprobó el PR en `head_sha` una identidad humana explícitamente permitida en
    /// `allowed_approvers` (RH-17)? Falla cerrado:
    /// - si `allowed_approvers` está vacía, devuelve `Ok(None)` sin aceptar ninguna revisión;
    /// - descarta siempre a `self_logins` y cuentas `[bot]` aunque aparezcan por error;
    /// - vale la última revisión de cada autor (una `CHANGES_REQUESTED` posterior anula su
    ///   aprobación);
    /// - si las revisiones superan `MAX_REVIEW_PAGES`, falla cerrado (`Ok(None)`).
    ///
    /// Devuelve `Ok(Some(login))` con el login normalizado del aprobador autorizado.
    pub async fn human_approved(
        &self,
        repo: &str,
        number: u64,
        head_sha: &str,
        self_logins: &[String],
        allowed_approvers: &[&str],
        token: Option<&str>,
    ) -> Result<Option<String>, String> {
        if allowed_approvers.is_empty() {
            return Ok(None);
        }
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
                return Ok(evaluate_reviews(
                    &last,
                    self_logins,
                    allowed_approvers,
                    head_sha,
                ));
            }
        }
        // Más de MAX_REVIEW_PAGES * 100 revisiones: no vimos el final (una anulación podría
        // quedar fuera de ventana) → falla cerrado.
        Ok(None)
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
    ) -> Result<(u16, HeaderMap, Vec<u8>), ForgeCallError> {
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
        let headers = response.headers().clone();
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
        Ok((status, headers, body))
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
        let (status, headers, body) = self.send_typed(req, token).await?;
        if !(200..300).contains(&status) {
            return Err(map_error_status(status, &headers, &body, false));
        }
        let prs: Vec<ForgePr> =
            serde_json::from_slice(&body).map_err(|_| ForgeCallError::InvalidResponse)?;
        if prs.iter().any(|p| !valid_pr_number(p.number)) {
            return Err(ForgeCallError::InvalidResponse);
        }
        Ok(prs
            .into_iter()
            .filter(|p| {
                p.state == "open"
                    && p.head.git_ref == head_branch
                    && p.base.git_ref == base_branch
                    && p.head
                        .repo
                        .as_ref()
                        .is_some_and(|r| r.full_name.eq_ignore_ascii_case(repo))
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
        let (status, headers, resp_body) = self
            .send_typed(self.client.post(url).json(&payload), token)
            .await?;
        if !(200..300).contains(&status) {
            return Err(map_error_status(status, &headers, &resp_body, true));
        }
        let pr: ForgePr =
            serde_json::from_slice(&resp_body).map_err(|_| ForgeCallError::InvalidResponse)?;
        if !valid_pr_number(pr.number) {
            return Err(ForgeCallError::InvalidResponse);
        }
        if pr
            .head
            .repo
            .as_ref()
            .is_some_and(|r| !r.full_name.eq_ignore_ascii_case(repo))
        {
            return Err(ForgeCallError::InvalidResponse);
        }
        Ok(pr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn changes_requested_from_another_allowed_approver_vetoes_approval() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let self_logins = vec!["ak-bot".to_owned()];
        let allowed = ["ana", "bob"];

        let mut last = BTreeMap::new();
        last.insert(
            "ana".to_owned(),
            ("APPROVED".to_owned(), Some(sha.to_owned())),
        );
        last.insert(
            "bob".to_owned(),
            ("CHANGES_REQUESTED".to_owned(), Some(sha.to_owned())),
        );
        assert_eq!(evaluate_reviews(&last, &self_logins, &allowed, sha), None);

        // Un tercero fuera de `allowed` no veta a un aprobador autorizado.
        last.remove("bob");
        last.insert(
            "stranger".to_owned(),
            ("CHANGES_REQUESTED".to_owned(), Some(sha.to_owned())),
        );
        assert_eq!(
            evaluate_reviews(&last, &self_logins, &allowed, sha).as_deref(),
            Some("ana")
        );
    }
}
