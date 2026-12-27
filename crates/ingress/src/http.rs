//! Rutas HTTP de ingress; `ak-server` las monta bajo `/hooks` detrás del middleware de
//! `correlation_id` (ADR-0017).
//!
//! Respuestas: 401 si no se puede autenticar (nunca 404, L-005), 400 si está mal formado,
//! 413 si el cuerpo excede `max_body_bytes`, 409 si un hook reusa un nonce, 422 si un hook no
//! cumple su schema, 202 si se agregó un evento y 200 si era un duplicado.

use std::sync::Arc;
use std::time::SystemTime;

use ak_domain::{CanonicalEvent, EventId, EventSource};
use ak_store::PgPool;
use ak_store::events::{self, AppendOutcome};
use ak_telemetry::{CorrelationId, Metrics};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use tracing::Instrument;
use tracing::field::Empty;
use uuid::Uuid;

use crate::alerts::{self, AlertSnapshot, AlertStatus};
use crate::config::IngressConfig;
use crate::hooks::{self, HookError};
use crate::{EventContext, github, gitlab, raw_ref, signature};

const GITHUB_SIGNATURE: &str = "x-hub-signature-256";
const GITHUB_EVENT: &str = "x-github-event";
const GITHUB_DELIVERY: &str = "x-github-delivery";
const GITLAB_TOKEN: &str = "x-gitlab-token";
const GITLAB_EVENT: &str = "x-gitlab-event";
const GITLAB_EVENT_UUID: &str = "x-gitlab-event-uuid";
/// GitLab ≥ 17.4: constante entre reintentos de la misma entrega; se prefiere al UUID.
const GITLAB_IDEMPOTENCY: &str = "idempotency-key";

const MAX_LOG_REPO_CHARS: usize = 100;

#[derive(Clone)]
pub struct IngressState(Arc<Inner>);

struct Inner {
    pool: PgPool,
    config: IngressConfig,
    metrics: Option<Metrics>,
}

impl IngressState {
    /// `pool` es el de la aplicación: escribe solo con `append_event`.
    pub fn new(pool: PgPool, config: IngressConfig) -> Self {
        Self(Arc::new(Inner {
            pool,
            config,
            metrics: None,
        }))
    }

    pub fn with_metrics(pool: PgPool, config: IngressConfig, metrics: Metrics) -> Self {
        Self(Arc::new(Inner {
            pool,
            config,
            metrics: Some(metrics),
        }))
    }

    fn config(&self) -> &IngressConfig {
        &self.0.config
    }

    fn record_rejected(&self, source: &'static str, reason: &'static str) {
        if let Some(metrics) = &self.0.metrics {
            metrics
                .ingress_rejected_total
                .with_label_values(&[source, reason])
                .inc();
        }
    }
}

/// Sanea y acota un nombre de repositorio proveniente de un tercero antes de registrarlo en logs.
fn sanitize_repo_for_log(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOG_REPO_CHARS + 3));
    let mut chars = raw.chars();
    for ch in chars.by_ref().take(MAX_LOG_REPO_CHARS) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '/') {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn empty_ok() -> Response {
    (StatusCode::OK, Json(json!({ "events": [] }))).into_response()
}

/// Rutas relativas (`/github`, `/gitlab`, `/generic/{source}`, `/alertmanager`, `/grafana`).
pub fn router(state: IngressState) -> Router {
    let limit = state.config().max_body_bytes;
    Router::new()
        .route("/github", post(github_hook))
        .route("/gitlab", post(gitlab_hook))
        .route("/generic/{source}", post(generic_hook))
        .route("/alertmanager", post(alertmanager_hook))
        .route("/grafana", post(grafana_hook))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(state)
}

#[derive(Debug)]
enum Rejection {
    Unauthorized(&'static str),
    BadRequest(String),
    Conflict(&'static str),
    Unprocessable(String),
    Internal,
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Unauthorized(reason) => {
                tracing::warn!(reason, "webhook rechazado: no autenticado");
                // El motivo queda en el log; al emisor no se le dice qué parte falló.
                (StatusCode::UNAUTHORIZED, "no autenticado".to_string())
            }
            Self::BadRequest(message) => {
                tracing::warn!(error = %message, "webhook mal formado");
                (StatusCode::BAD_REQUEST, message)
            }
            Self::Conflict(message) => {
                tracing::warn!(error = message, "webhook repetido");
                (StatusCode::CONFLICT, message.to_string())
            }
            Self::Unprocessable(message) => {
                tracing::warn!(error = %message, "webhook rechazado por schema");
                (StatusCode::UNPROCESSABLE_ENTITY, message)
            }
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "error interno".to_string(),
            ),
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}

struct Recorded {
    outcome: AppendOutcome,
    kind: String,
}

fn recorded_response(recorded: &[Recorded]) -> Response {
    let any_new = recorded
        .iter()
        .any(|r| matches!(r.outcome, AppendOutcome::Inserted { .. }));
    let status = if any_new {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    let events: Vec<Value> = recorded
        .iter()
        .map(|r| {
            json!({
                "event_id": r.outcome.id().to_string(),
                "seq": r.outcome.seq(),
                "kind": r.kind,
                "duplicate": matches!(r.outcome, AppendOutcome::Duplicate { .. }),
            })
        })
        .collect();
    (status, Json(json!({ "events": events }))).into_response()
}

/// El `correlation_id` del request (header o generado) como UUID de la columna: si el valor
/// no es un UUID, uno v5 derivado de él, así el mismo id externo da siempre la misma columna.
fn correlation_uuid(id: Option<&CorrelationId>) -> (Uuid, String) {
    match id {
        Some(id) => {
            let uuid = Uuid::parse_str(id.as_str())
                .unwrap_or_else(|_| Uuid::new_v5(&Uuid::NAMESPACE_URL, id.as_str().as_bytes()));
            (uuid, id.as_str().to_string())
        }
        None => {
            let uuid = Uuid::now_v7();
            (uuid, uuid.to_string())
        }
    }
}

fn context(
    state: &IngressState,
    correlation: Option<Extension<CorrelationId>>,
) -> (EventContext, String) {
    let (uuid, display) = correlation_uuid(correlation.as_ref().map(|Extension(id)| id));
    let ctx = EventContext {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant: state.config().tenant,
        correlation_id: ak_domain::CorrelationId::from_uuid(uuid),
        received_at: DateTime::<Utc>::from(SystemTime::now()),
    };
    (ctx, display)
}

fn fresh_id(ctx: &EventContext) -> EventContext {
    EventContext {
        id: EventId::from_uuid(Uuid::now_v7()),
        ..*ctx
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

fn source_label(source: EventSource) -> &'static str {
    match source {
        EventSource::Github => "github",
        EventSource::Gitlab => "gitlab",
        EventSource::Alertmanager => "alertmanager",
        EventSource::Grafana => "grafana",
        EventSource::Hook => "hook",
        EventSource::Slack => "slack",
        EventSource::Teams => "teams",
        EventSource::Internal => "internal",
    }
}

async fn append(state: &IngressState, event: &CanonicalEvent) -> Result<Recorded, Rejection> {
    if crate::is_reserved_kind(event.kind.as_str()) {
        state.record_rejected(source_label(event.source), "reserved_kind");
        return Err(Rejection::BadRequest(format!(
            "kind reservado: {:?}",
            event.kind.as_str()
        )));
    }
    let mut conn = state.0.pool.acquire().await.map_err(|err| {
        tracing::error!(error = %err, "sin conexión a la base");
        Rejection::Internal
    })?;
    let outcome = events::append(&mut conn, event).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo agregar el evento");
        Rejection::Internal
    })?;
    tracing::info!(
        kind = event.kind.as_str(),
        seq = outcome.seq(),
        duplicate = matches!(outcome, AppendOutcome::Duplicate { .. }),
        self_actor = event.subject.self_actor,
        "evento registrado"
    );
    Ok(Recorded {
        outcome,
        kind: event.kind.as_str().to_string(),
    })
}

fn ingress_span(correlation_id: &str, source: &'static str) -> tracing::Span {
    tracing::info_span!(
        "ingress",
        correlation_id = %correlation_id,
        source,
        kind = Empty,
        dedupe_key = Empty,
    )
}

// --- GitHub ---------------------------------------------------------------------------

async fn github_hook(
    State(state): State<IngressState>,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (ctx, cid) = context(&state, correlation);
    let span = ingress_span(&cid, "github");
    async move {
        match github_inner(&state, &ctx, &headers, &body).await {
            Ok(response) => response,
            Err(rejection) => rejection.into_response(),
        }
    }
    .instrument(span)
    .await
}

async fn github_inner(
    state: &IngressState,
    ctx: &EventContext,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, Rejection> {
    let config = state
        .config()
        .github
        .as_ref()
        .ok_or(Rejection::Unauthorized("GitHub sin secreto configurado"))?;
    let signature_header = header(headers, GITHUB_SIGNATURE)
        .ok_or(Rejection::Unauthorized("falta X-Hub-Signature-256"))?;
    if !signature::verify_hmac_sha256(&config.secret, &[body], signature_header) {
        return Err(Rejection::Unauthorized("firma inválida"));
    }
    let event_name = header(headers, GITHUB_EVENT)
        .ok_or_else(|| Rejection::BadRequest("falta X-GitHub-Event".into()))?;
    let delivery = header(headers, GITHUB_DELIVERY)
        .ok_or_else(|| Rejection::BadRequest("falta X-GitHub-Delivery".into()))?;
    let target = github::inspect_target(event_name, delivery, body)
        .map_err(|err| Rejection::BadRequest(err.to_string()))?;
    let raw_repo = match target {
        github::GithubTarget::Ping => return Ok(empty_ok()),
        github::GithubTarget::Event { repo: Some(repo) } => repo,
        github::GithubTarget::Event { repo: None } => {
            state.record_rejected("github", "missing_repo");
            tracing::warn!(
                reason = "missing_repo",
                event = event_name,
                "webhook ignorado: sin repositorio"
            );
            return Ok(empty_ok());
        }
    };
    let Some(canonical_repo) = config.allowed_repos.canonical(&raw_repo) else {
        state.record_rejected("github", "repo_not_allowed");
        let safe_repo = sanitize_repo_for_log(&raw_repo);
        tracing::warn!(
            reason = "repo_not_allowed",
            repo = %safe_repo,
            event = event_name,
            "webhook ignorado: repositorio no permitido"
        );
        return Ok(empty_ok());
    };
    let event = github::normalize_with_repo(
        event_name,
        delivery,
        body,
        &config.self_identity,
        Some(canonical_repo),
        ctx,
    )
    .map_err(|err| Rejection::BadRequest(err.to_string()))?;
    let Some(event) = event else {
        return Ok(empty_ok());
    };
    let span = tracing::Span::current();
    span.record("kind", event.kind.as_str());
    span.record("dedupe_key", event.dedupe_key.as_str());
    let recorded = append(state, &event).await?;
    Ok(recorded_response(&[recorded]))
}

// --- GitLab ---------------------------------------------------------------------------

async fn gitlab_hook(
    State(state): State<IngressState>,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (ctx, cid) = context(&state, correlation);
    let span = ingress_span(&cid, "gitlab");
    async move {
        match gitlab_inner(&state, &ctx, &headers, &body).await {
            Ok(response) => response,
            Err(rejection) => rejection.into_response(),
        }
    }
    .instrument(span)
    .await
}

async fn gitlab_inner(
    state: &IngressState,
    ctx: &EventContext,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, Rejection> {
    let config = state
        .config()
        .gitlab
        .as_ref()
        .ok_or(Rejection::Unauthorized("GitLab sin token configurado"))?;
    // Un solo header: con dos, `get` tomaría el primero y el otro quedaría sin ver.
    let mut tokens = headers.get_all(GITLAB_TOKEN).iter();
    let provided = match (tokens.next(), tokens.next()) {
        (Some(value), None) => value
            .to_str()
            .map_err(|_| Rejection::Unauthorized("X-Gitlab-Token inválido"))?,
        (None, _) => return Err(Rejection::Unauthorized("falta X-Gitlab-Token")),
        (Some(_), Some(_)) => return Err(Rejection::Unauthorized("X-Gitlab-Token repetido")),
    };
    if !signature::token_matches(&config.token, provided) {
        return Err(Rejection::Unauthorized("token inválido"));
    }
    let event_name = header(headers, GITLAB_EVENT)
        .ok_or_else(|| Rejection::BadRequest("falta X-Gitlab-Event".into()))?;
    let delivery = header(headers, GITLAB_IDEMPOTENCY)
        .or_else(|| header(headers, GITLAB_EVENT_UUID))
        .ok_or_else(|| Rejection::BadRequest("falta X-Gitlab-Event-UUID".into()))?;
    let target = gitlab::inspect_target(event_name, delivery, body)
        .map_err(|err| Rejection::BadRequest(err.to_string()))?;
    let Some(raw_repo) = target.repo else {
        state.record_rejected("gitlab", "missing_repo");
        tracing::warn!(
            reason = "missing_repo",
            object_kind = %target.object_kind,
            "webhook ignorado: sin repositorio"
        );
        return Ok(empty_ok());
    };
    let Some(canonical_repo) = config.allowed_repos.canonical(&raw_repo) else {
        state.record_rejected("gitlab", "repo_not_allowed");
        let safe_repo = sanitize_repo_for_log(&raw_repo);
        tracing::warn!(
            reason = "repo_not_allowed",
            repo = %safe_repo,
            object_kind = %target.object_kind,
            "webhook ignorado: repositorio no permitido"
        );
        return Ok(empty_ok());
    };
    let event = gitlab::normalize_with_repo(
        event_name,
        delivery,
        body,
        &config.self_identity,
        Some(canonical_repo),
        ctx,
    )
    .map_err(|err| Rejection::BadRequest(err.to_string()))?;
    let span = tracing::Span::current();
    span.record("kind", event.kind.as_str());
    span.record("dedupe_key", event.dedupe_key.as_str());
    let recorded = append(state, &event).await?;
    Ok(recorded_response(&[recorded]))
}

// --- Hooks genéricos ------------------------------------------------------------------

async fn generic_hook(
    State(state): State<IngressState>,
    Path(source): Path<String>,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (ctx, cid) = context(&state, correlation);
    let span = ingress_span(&cid, "hook");
    async move {
        match generic_inner(&state, &ctx, &source, &headers, &body).await {
            Ok(response) => response,
            Err(rejection) => rejection.into_response(),
        }
    }
    .instrument(span)
    .await
}

async fn generic_inner(
    state: &IngressState,
    ctx: &EventContext,
    source: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, Rejection> {
    let hooks_config = &state.config().hooks;
    if !hooks::valid_source(source) {
        return Err(Rejection::Unauthorized("fuente inválida"));
    }
    let auth = hooks::authenticate(
        &hooks_config.secrets,
        source,
        header(headers, hooks::HOOK_SIGNATURE_HEADER),
        header(headers, hooks::HOOK_TIMESTAMP_HEADER),
        header(headers, hooks::HOOK_NONCE_HEADER),
        body,
    )
    .map_err(|err| match err {
        HookError::Unauthenticated(reason) => Rejection::Unauthorized(reason),
        _ => Rejection::Unauthorized("no autenticado"),
    })?;

    let accepted = hooks::check_fresh(&auth, ctx.received_at)
        .and_then(|()| hooks::accept(&auth, body, &hooks_config.schemas, ctx));
    let event = match accepted {
        Ok(event) => event,
        Err(error) => {
            let rejected = hooks::rejected_event(&auth, &error, body, ctx);
            // Si la auditoría no se puede escribir, el emisor recibe igual su rechazo.
            let _ = append(state, &rejected).await;
            return Err(match error {
                HookError::Unauthenticated(reason) => Rejection::Unauthorized(reason),
                HookError::Stale => Rejection::Unauthorized("timestamp fuera de la ventana"),
                HookError::Malformed(message) => Rejection::BadRequest(message),
                err @ (HookError::UnknownKind(_) | HookError::Schema { .. }) => {
                    Rejection::Unprocessable(schema_message(&err))
                }
            });
        }
    };
    let span = tracing::Span::current();
    span.record("kind", event.kind.as_str());
    span.record("dedupe_key", event.dedupe_key.as_str());
    let recorded = append(state, &event).await?;
    if matches!(recorded.outcome, AppendOutcome::Duplicate { .. }) {
        return Err(Rejection::Conflict("nonce ya usado"));
    }
    Ok(recorded_response(&[recorded]))
}

fn schema_message(error: &HookError) -> String {
    match error {
        HookError::Schema { kind, errors } => format!("{kind}: {}", errors.join("; ")),
        other => other.to_string(),
    }
}

// --- Alertmanager y Grafana -----------------------------------------------------------

async fn alertmanager_hook(
    State(state): State<IngressState>,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    alert_hook(state, correlation, headers, body, EventSource::Alertmanager).await
}

async fn grafana_hook(
    State(state): State<IngressState>,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    alert_hook(state, correlation, headers, body, EventSource::Grafana).await
}

async fn alert_hook(
    state: IngressState,
    correlation: Option<Extension<CorrelationId>>,
    headers: HeaderMap,
    body: Bytes,
    source: EventSource,
) -> Response {
    let (ctx, cid) = context(&state, correlation);
    let tag = match source {
        EventSource::Grafana => "grafana",
        _ => "alertmanager",
    };
    let span = ingress_span(&cid, tag);
    async move {
        match alert_inner(&state, &ctx, &headers, &body, source).await {
            Ok(response) => response,
            Err(rejection) => rejection.into_response(),
        }
    }
    .instrument(span)
    .await
}

async fn alert_inner(
    state: &IngressState,
    ctx: &EventContext,
    headers: &HeaderMap,
    body: &[u8],
    source: EventSource,
) -> Result<Response, Rejection> {
    let config = state.config();
    let token = match source {
        EventSource::Grafana => config.grafana_token.as_ref(),
        _ => config.alertmanager_token.as_ref(),
    }
    .ok_or(Rejection::Unauthorized(
        "fuente de alertas sin token configurado",
    ))?;
    let provided = header(headers, AUTHORIZATION.as_str())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(Rejection::Unauthorized("falta Authorization: Bearer"))?;
    if !signature::token_matches(token, provided) {
        return Err(Rejection::Unauthorized("token inválido"));
    }
    let alerts =
        alerts::normalize_alerts(body).map_err(|err| Rejection::BadRequest(err.to_string()))?;
    let raw = raw_ref(body);

    let mut recorded = Vec::with_capacity(alerts.len());
    for alert in &alerts {
        let previous = {
            let mut conn = state.0.pool.acquire().await.map_err(|err| {
                tracing::error!(error = %err, "sin conexión a la base");
                Rejection::Internal
            })?;
            events::latest_by_fingerprint(&mut conn, ctx.tenant, source, &alert.fingerprint)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "no se pudo leer la alerta anterior");
                    Rejection::Internal
                })?
                .and_then(|stored| AlertSnapshot::from_payload(&stored.event.payload))
        };
        let escalated = alerts::escalated(previous.as_ref(), alert);
        let event = alert.event(source, escalated, &raw, &fresh_id(ctx));
        let first = append(state, &event).await?;
        let duplicate = matches!(first.outcome, AppendOutcome::Duplicate { .. });
        if duplicate && alert.status == AlertStatus::Firing {
            let repeated = alert.repeated_event(source, &raw, &fresh_id(ctx));
            recorded.push(append(state, &repeated).await?);
        } else {
            recorded.push(first);
        }
    }
    Ok(recorded_response(&recorded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_ids_map_to_uuids() {
        let uuid = "0192f0c1-0000-7000-8000-000000000001";
        let (parsed, shown) = correlation_uuid(CorrelationId::parse(uuid).as_ref());
        assert_eq!(parsed.to_string(), uuid);
        assert_eq!(shown, uuid);

        let external = CorrelationId::parse("gh-delivery-42").unwrap();
        let (a, shown) = correlation_uuid(Some(&external));
        let (b, _) = correlation_uuid(Some(&external));
        assert_eq!(a, b);
        assert_eq!(shown, "gh-delivery-42");

        let (generated, shown) = correlation_uuid(None);
        assert_eq!(generated.to_string(), shown);
    }

    #[test]
    fn sanitize_repo_for_log_strips_controls_and_bounds_length() {
        assert_eq!(sanitize_repo_for_log("acme/api-1.0_x"), "acme/api-1.0_x");
        assert_eq!(
            sanitize_repo_for_log("evil/repo\nFAKE\u{202E}log"),
            "evil/repo?FAKE?log"
        );
        let long = format!("org/{}", "a".repeat(MAX_LOG_REPO_CHARS + 20));
        let sanitized = sanitize_repo_for_log(&long);
        assert!(sanitized.ends_with("..."));
        assert_eq!(sanitized.len(), MAX_LOG_REPO_CHARS + 3);
    }
}
