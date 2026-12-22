//! Apertura (o reutilización) del pull request tras un `push` exitoso hacia un origen HTTPS
//! (T-17b, ADR-0074 §5.4).
//!
//! Invariantes:
//! - Busca siempre los PRs abiertos de `ak/issue-<id>` contra `default_branch` antes de crear:
//!   0 → crea; 1 → reutiliza sin editar; > 1 → falla cerrado (`pr_ambiguous`).
//! - Usa la **misma** credencial de publicación que el `push` (sin emitir otra), dentro de su
//!   margen de vencimiento.
//! - El título sale del título del issue saneado (una línea, sin controles, largo acotado),
//!   pasado por el redactor de la corrida y `ak_domain::memory::find_secret`; si queda vacío o
//!   hay hallazgo, cae a un título fijo con el id del issue. El cuerpo es una plantilla fija de
//!   la plataforma (nunca copia el cuerpo del issue ni texto del agente).
//! - Todos los códigos de error definitivos empiezan con `pr_` para que
//!   `block_verification_push_failed` los admita con `runs.published_commit` ya registrado.
//! - Ningún error ni log incluye el token, la URL ni el cuerpo crudo de la forja.

use std::future::Future;
use std::time::Duration;

use ak_domain::{IssueId, RunId};
use ak_drivers::{CancelFlag, SandboxEnv};
use ak_telemetry::Secret;
use ak_verifiers::forge::{ForgeCallError, GithubForge};
use chrono::{DateTime, Utc};
use tokio::time::Instant;

/// Cantidad máxima de intentos contra la forja dentro de una misma verificación ante fallas
/// transitorias (1 intento inicial + 2 reintentos).
pub const MAX_PR_ATTEMPTS: u32 = 3;
/// Espera inicial entre reintentos ante fallas transitorias de la forja (duplica en cada intento).
pub const INITIAL_PR_RETRY_BACKOFF: Duration = Duration::from_secs(2);
/// Margen mínimo antes del vencimiento de la credencial para no consultar la forja con un token
/// a punto de expirar.
pub const PR_CREDENTIAL_EXPIRY_MARGIN: Duration = Duration::from_secs(15);
/// Largo máximo en caracteres del título saneado de un PR (GitHub acota en 256).
pub const MAX_PR_TITLE_CHARS: usize = 200;

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Entrada de [`ensure_open_pr`].
pub struct EnsurePrRequest<'a> {
    pub forge: &'a GithubForge,
    pub repo: &'a str,
    pub head_branch: &'a str,
    pub base_branch: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub token: &'a Secret<String>,
    pub token_expires_at: DateTime<Utc>,
    pub timeout: Duration,
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub cancel: Option<&'a CancelFlag>,
    /// Si es `false`, no se invoca `POST /pulls` cuando no hay PR abierto que reutilizar y se
    /// falla cerrado con [`PrError::FingerprintLimit`] (`pr_fingerprint_limit`; ADR-0077 §4.4).
    pub allow_create: bool,
}

/// Si el PR se creó en esta corrida o ya estaba abierto y se reutilizó.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrAction {
    Created,
    Reused,
}

impl PrAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Reused => "reused",
        }
    }
}

/// Resultado exitoso de [`ensure_open_pr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsurePrOutcome {
    pub number: u64,
    pub action: PrAction,
    pub attempts: u32,
}

/// Falla al buscar o crear el PR. Nunca incluye el token, la URL ni el cuerpo crudo de la forja.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrError {
    #[error("apertura de PR cancelada")]
    Cancelled,
    #[error("la credencial de publicación venció o no tiene margen suficiente para el PR")]
    CredentialExpired,
    #[error("venció el plazo al abrir el PR tras {attempts} intento(s)")]
    Timeout { attempts: u32 },
    #[error("hay más de un PR abierto para la rama del issue")]
    Ambiguous { attempts: u32 },
    #[error("el issue alcanzó el tope de huellas adicionales antes de crear un PR")]
    FingerprintLimit { attempts: u32 },
    #[error("falla permanente al abrir el PR ({code}) tras {attempts} intento(s)")]
    Permanent { code: &'static str, attempts: u32 },
    #[error("falla transitoria al abrir el PR ({code}) tras agotar {attempts} intento(s)")]
    TransientExhausted { code: &'static str, attempts: u32 },
}

impl PrError {
    /// Código estable `snake_case` con prefijo `pr_` apto para `block_verification_push_failed`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "pr_cancelled",
            Self::CredentialExpired => "pr_credential_expired",
            Self::Timeout { .. } => "pr_timeout",
            Self::Ambiguous { .. } => "pr_ambiguous",
            Self::FingerprintLimit { .. } => "pr_fingerprint_limit",
            Self::Permanent { code, .. } | Self::TransientExhausted { code, .. } => code,
        }
    }

    pub const fn attempts(&self) -> u32 {
        match self {
            Self::Timeout { attempts }
            | Self::Ambiguous { attempts }
            | Self::FingerprintLimit { attempts }
            | Self::Permanent { attempts, .. }
            | Self::TransientExhausted { attempts, .. } => *attempts,
            Self::Cancelled | Self::CredentialExpired => 0,
        }
    }

    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }
}

/// Título fijo de respaldo cuando el título del issue queda vacío o contiene un secreto.
pub fn fallback_pr_title(issue_id: IssueId) -> String {
    format!("ak: cambios del issue {issue_id}")
}

/// Arma el título del PR a partir del título del issue: una sola línea, sin caracteres de control
/// ni invisibles (`ak_domain::memory::is_invisible`), largo acotado, pasado por el redactor de la
/// corrida y por `ak_domain::memory::find_secret` sobre el original, el texto saneado completo
/// (antes de recortar) y el texto recortado. Si queda vacío o cualquiera detecta un secreto,
/// devuelve [`fallback_pr_title`].
pub fn build_pr_title(issue_id: IssueId, raw_title: &str, redactor: &SandboxEnv) -> String {
    if ak_domain::memory::find_secret(raw_title).is_some() {
        return fallback_pr_title(issue_id);
    }
    if redactor.redact(raw_title) != raw_title {
        return fallback_pr_title(issue_id);
    }

    let mut collapsed = String::with_capacity(raw_title.len());
    let mut prev_space = true;
    for ch in raw_title.chars() {
        let mapped = match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() || ak_domain::memory::is_invisible(c) => continue,
            c if c.is_whitespace() => ' ',
            c => c,
        };
        if mapped == ' ' {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(mapped);
            prev_space = false;
        }
    }
    let sanitized = collapsed.trim();
    if sanitized.is_empty()
        || ak_domain::memory::find_secret(sanitized).is_some()
        || redactor.redact(sanitized) != sanitized
    {
        return fallback_pr_title(issue_id);
    }

    let truncated: String = sanitized
        .chars()
        .take(MAX_PR_TITLE_CHARS)
        .collect::<String>()
        .trim_end()
        .to_owned();

    if truncated.is_empty()
        || ak_domain::memory::find_secret(&truncated).is_some()
        || redactor.redact(&truncated) != truncated
    {
        return fallback_pr_title(issue_id);
    }
    truncated
}

/// Plantilla fija de la plataforma para el cuerpo del PR (nunca copia el cuerpo del issue ni
/// texto del agente).
pub fn build_pr_body(issue_id: IssueId, run_id: RunId, commit: &str) -> String {
    format!(
        "Pull request abierto automáticamente por AgentKernel.\n\n\
         - Issue: `{issue_id}`\n\
         - Corrida: `{run_id}`\n\
         - Commit publicado: `{commit}`\n"
    )
}

/// Busca el PR abierto para `req.head_branch` contra `req.base_branch` en `req.repo` y lo crea
/// si no existe, con reintentos acotados ante fallas pasajeras dentro del vencimiento de la
/// credencial.
pub async fn ensure_open_pr(req: &EnsurePrRequest<'_>) -> Result<EnsurePrOutcome, PrError> {
    if req.cancel.is_some_and(CancelFlag::is_cancelled) {
        return Err(PrError::Cancelled);
    }
    let usable_token = (req.token_expires_at - Utc::now())
        .to_std()
        .ok()
        .and_then(|rem| rem.checked_sub(PR_CREDENTIAL_EXPIRY_MARGIN))
        .filter(|rem| !rem.is_zero())
        .ok_or(PrError::CredentialExpired)?;
    let effective_timeout = req.timeout.min(usable_token);
    let deadline = Instant::now() + effective_timeout;

    let max_attempts = req.max_attempts.max(1);
    let token = req.token.expose();

    for attempt in 1..=max_attempts {
        if req.cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(PrError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(PrError::Timeout {
                attempts: attempt.saturating_sub(1),
            });
        }

        let open_res = run_cancellable(
            req.forge
                .open_prs_for_branch(req.repo, req.head_branch, req.base_branch, token),
            deadline,
            req.cancel,
            attempt,
        )
        .await?;

        let transient_err = match open_res {
            Ok(prs) => match prs.as_slice() {
                [only] => {
                    return Ok(EnsurePrOutcome {
                        number: only.number,
                        action: PrAction::Reused,
                        attempts: attempt,
                    });
                }
                [] => {
                    if !req.allow_create {
                        return Err(PrError::FingerprintLimit { attempts: attempt });
                    }
                    let create_res = run_cancellable(
                        req.forge.create_pr(
                            req.repo,
                            req.head_branch,
                            req.base_branch,
                            req.title,
                            req.body,
                            token,
                        ),
                        deadline,
                        req.cancel,
                        attempt,
                    )
                    .await?;

                    match create_res {
                        Ok(pr) => {
                            return Ok(EnsurePrOutcome {
                                number: pr.number,
                                action: PrAction::Created,
                                attempts: attempt,
                            });
                        }
                        Err(ForgeCallError::AlreadyExists) => {
                            // Un intento previo o concurrente creó el PR: volvemos a buscar para
                            // tomar su número real (o fallar cerrado si hay más de uno o ninguno).
                            let retry_open = run_cancellable(
                                req.forge.open_prs_for_branch(
                                    req.repo,
                                    req.head_branch,
                                    req.base_branch,
                                    token,
                                ),
                                deadline,
                                req.cancel,
                                attempt,
                            )
                            .await?;
                            match retry_open {
                                Ok(found) => match found.as_slice() {
                                    [only] => {
                                        return Ok(EnsurePrOutcome {
                                            number: only.number,
                                            action: PrAction::Reused,
                                            attempts: attempt,
                                        });
                                    }
                                    [] => {
                                        return Err(PrError::Permanent {
                                            code: "pr_open_failed",
                                            attempts: attempt,
                                        });
                                    }
                                    _ => {
                                        return Err(PrError::Ambiguous { attempts: attempt });
                                    }
                                },
                                Err(err) if err.is_transient() => err,
                                Err(err) => {
                                    return Err(PrError::Permanent {
                                        code: map_forge_error_code(&err),
                                        attempts: attempt,
                                    });
                                }
                            }
                        }
                        Err(err) if err.is_transient() => err,
                        Err(err) => {
                            return Err(PrError::Permanent {
                                code: map_forge_error_code(&err),
                                attempts: attempt,
                            });
                        }
                    }
                }
                _ => return Err(PrError::Ambiguous { attempts: attempt }),
            },
            Err(err) if err.is_transient() => err,
            Err(err) => {
                return Err(PrError::Permanent {
                    code: map_forge_error_code(&err),
                    attempts: attempt,
                });
            }
        };

        let code = map_forge_error_code(&transient_err);
        tracing::warn!(
            repo = %req.repo,
            branch = %req.head_branch,
            base = %req.base_branch,
            attempt,
            max_attempts,
            reason = code,
            "falla transitoria de la forja al abrir o buscar el PR"
        );
        if attempt >= max_attempts {
            return Err(PrError::TransientExhausted {
                code,
                attempts: attempt,
            });
        }
        let factor = 1u32 << (attempt - 1).min(4);
        let delay = req.initial_backoff.saturating_mul(factor);
        sleep_cancellable_async(delay, deadline, req.cancel, attempt).await?;
    }

    unreachable!("el bucle 1..=max_attempts siempre retorna")
}

const fn map_forge_error_code(err: &ForgeCallError) -> &'static str {
    match err {
        ForgeCallError::Network => "pr_network_error",
        ForgeCallError::RateLimited => "pr_rate_limited",
        ForgeCallError::ServerError { .. } => "pr_server_error",
        ForgeCallError::Redirect { .. } => "pr_redirect_rejected",
        ForgeCallError::Unauthorized => "pr_auth_failed",
        ForgeCallError::Forbidden => "pr_permission_denied",
        ForgeCallError::NotFound => "pr_not_found",
        ForgeCallError::AlreadyExists => "pr_open_failed",
        ForgeCallError::Rejected { .. } => "pr_rejected",
        ForgeCallError::ResponseTooLarge => "pr_response_too_large",
        ForgeCallError::InvalidResponse => "pr_invalid_response",
        ForgeCallError::InvalidInput => "pr_open_failed",
    }
}

async fn run_cancellable<F, T>(
    fut: F,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
    attempts: u32,
) -> Result<T, PrError>
where
    F: Future<Output = T>,
{
    tokio::pin!(fut);
    loop {
        if cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(PrError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(PrError::Timeout { attempts });
        }
        let step = (now + CANCEL_POLL_INTERVAL).min(deadline);
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            () = tokio::time::sleep_until(step) => {}
        }
    }
}

async fn sleep_cancellable_async(
    delay: Duration,
    deadline: Instant,
    cancel: Option<&CancelFlag>,
    attempts: u32,
) -> Result<(), PrError> {
    let target = (Instant::now() + delay).min(deadline);
    loop {
        if cancel.is_some_and(CancelFlag::is_cancelled) {
            return Err(PrError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(PrError::Timeout { attempts });
        }
        if now >= target {
            return Ok(());
        }
        let step = (now + CANCEL_POLL_INTERVAL).min(target);
        tokio::time::sleep_until(step).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn title_sanitizes_newlines_control_chars_and_length() {
        let id = IssueId::from_uuid(Uuid::nil());
        let env = SandboxEnv::new();
        let raw = "  Arreglar\n\tparser\r\ncon\x00\x1b[31m  colores  ";
        let got = build_pr_title(id, raw, &env);
        assert_eq!(got, "Arreglar parser con[31m colores");
        assert!(!got.contains('\n'));
        assert!(!got.contains('\r'));
        assert!(!got.chars().any(char::is_control));

        let long = "a".repeat(300);
        let got_long = build_pr_title(id, &long, &env);
        assert_eq!(got_long.chars().count(), MAX_PR_TITLE_CHARS);
    }

    #[test]
    fn title_falls_back_when_empty_or_contains_secret() {
        let id = IssueId::from_uuid(Uuid::nil());
        let fallback = fallback_pr_title(id);
        let mut env = SandboxEnv::new();
        env.set("API_SECRET", "supersecreto_de_prueba_12345");

        assert_eq!(build_pr_title(id, "   \n\t\x00  ", &env), fallback);
        // Patrón de secreto detectado por `ak_domain::memory::find_secret` (GitHub PAT).
        assert_eq!(
            build_pr_title(
                id,
                "Fix token ghp_1234567890abcdef1234567890abcdef1234",
                &env
            ),
            fallback
        );
        // Secreto presente en el redactor de la corrida.
        assert_eq!(
            build_pr_title(id, "Usar supersecreto_de_prueba_12345 en prod", &env),
            fallback
        );
        // Secreto oculto con caracteres de control intercalados.
        assert_eq!(
            build_pr_title(id, "Fix ghp_\x001234567890abcdef1234567890abcdef1234", &env),
            fallback
        );
        // H4: secreto con carácter de control intercalado que cruza la columna 200 (el recorte
        // solo le corta el final; el escaneo previo al recorte debe atraparlo).
        let crossing_200 = format!(
            "{} ghp_\x001234567890abcdef1234567890abcdef1234",
            "x".repeat(185)
        );
        assert_eq!(build_pr_title(id, &crossing_200, &env), fallback);
        // H4: token con espacio de ancho cero (`\u{200B}`) intercalado.
        assert_eq!(
            build_pr_title(
                id,
                "Fix ghp_\u{200B}1234567890abcdef1234567890abcdef1234",
                &env
            ),
            fallback
        );
        // H4: caracteres invisibles y de dirección se quitan también en títulos limpios.
        let cleaned = build_pr_title(id, "Arreglar\u{200B} \u{202E}parser\u{FEFF}", &env);
        assert_eq!(cleaned, "Arreglar parser");
        assert!(!cleaned.chars().any(ak_domain::memory::is_invisible));
    }

    #[test]
    fn body_uses_fixed_platform_template() {
        let issue_id = IssueId::from_uuid(Uuid::nil());
        let run_id = RunId::from_uuid(Uuid::nil());
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let body = build_pr_body(issue_id, run_id, sha);
        assert!(body.contains(&issue_id.to_string()));
        assert!(body.contains(&run_id.to_string()));
        assert!(body.contains(sha));
    }
}
