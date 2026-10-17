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
pub struct ForgeRef {
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub sha: String,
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
}
