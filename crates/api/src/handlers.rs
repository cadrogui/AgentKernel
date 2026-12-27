//! Handlers de `/v1`. Orden de chequeo, siempre: key (middleware, 401) → scope (extractor,
//! 403) → parámetros (400/422) → recurso (404) → estado (409).

use ak_domain::{CorrelationId, EventId, IssueId, RunId};
use ak_ledger::LedgerRepository;
use ak_store::issues::{self, IssueRequest};
use ak_store::reports::{self, IssueFilter};
use ak_store::{StoreError, hooks};
use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use uuid::Uuid;

use crate::ApiState;
use crate::auth::{CanOperate, CanRead};
use crate::dto::{
    CreateIssue, DeadLetter, DeadLetterPage, Event, EventFilterParams, EventPage, Issue,
    IssueFilterParams, IssuePage, LedgerEntryDto, LedgerFilterParams, LedgerPage, PageParams,
    ReopenRequest, Role, RoleList, Run, RunCacheDiagnosis, RunFilterParams, RunPage,
    SkillUsageParams, SkillUsageReport, Stats, StatsParams, WhoAmI,
};
use crate::error::{ApiError, ErrorBody};
use crate::pagination;

/// Valores por defecto de un issue pedido por la API (los mismos que `akctl`).
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const DEFAULT_MAX_PENDING_REENTRIES: u32 = 3;
const MAX_ATTEMPTS_LIMIT: u32 = 20;
const MAX_TITLE_LEN: usize = 500;
/// Workers listados en `GET /v1/stats` (del latido más nuevo al más viejo).
const MAX_WORKERS_LISTED: i64 = 50;

fn query<T>(q: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    q.map(|Query(v)| v)
        .map_err(|e| ApiError::BadRequest(e.body_text()))
}

fn body<T>(b: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    b.map(|Json(v)| v)
        .map_err(|e| ApiError::Unprocessable(e.body_text()))
}

fn uuid(raw: &str, what: &str) -> Result<Uuid, ApiError> {
    raw.parse()
        .map_err(|_| ApiError::BadRequest(format!("{what} inválido: no es un uuid")))
}

#[utoipa::path(
    get, path = "/v1/issues", tag = "issues",
    params(IssueFilterParams, PageParams),
    responses(
        (status = 200, body = IssuePage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_issues(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<IssueFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<IssuePage>, ApiError> {
    let filter = query(filter)?;
    let page = query(page)?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_keyset(&page)?;
    let mut conn = state.pool.acquire().await?;
    let result = reports::issues_page(
        &mut conn,
        who.tenant,
        &IssueFilter {
            state: filter.state.map(Into::into),
            role: filter.role,
            objective_id: filter.objective_id,
        },
        after,
        limit,
    )
    .await?;
    Ok(Json(IssuePage {
        items: result.items.into_iter().map(Issue::from).collect(),
        next_cursor: result.next.map(pagination::encode_keyset),
    }))
}

#[utoipa::path(
    get, path = "/v1/issues/{id}", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_issue(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Issue>, ApiError> {
    let id = IssueId::from_uuid(uuid(&id, "id")?);
    let mut conn = state.pool.acquire().await?;
    reports::issue_row(&mut conn, who.tenant, id)
        .await?
        .map(|row| Json(row.into()))
        .ok_or_else(|| ApiError::NotFound(format!("el issue {id}")))
}

/// Crea un issue por el mismo camino que `akctl issue create`: evento interno `issue.requested`
/// (con `requested_by = api:<dueño de la key>`) e issue `open`, accionable para el scheduler.
#[utoipa::path(
    post, path = "/v1/issues", tag = "issues",
    request_body = CreateIssue,
    responses(
        (status = 201, body = Issue),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El objetivo alcanzó su cupo de issues activos"),
        (status = 422, body = ErrorBody),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn create_issue(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    correlation: Option<Extension<ak_telemetry::CorrelationId>>,
    request: Result<Json<CreateIssue>, JsonRejection>,
) -> Result<(StatusCode, Json<Issue>), ApiError> {
    let request = body(request)?;
    let role = request.role.trim().to_owned();
    let title = request.title.trim().to_owned();
    if role.is_empty() || title.is_empty() {
        return Err(ApiError::Unprocessable(
            "role y title son obligatorios".to_owned(),
        ));
    }
    if title.chars().count() > MAX_TITLE_LEN {
        return Err(ApiError::Unprocessable(format!(
            "title admite hasta {MAX_TITLE_LEN} caracteres"
        )));
    }
    let max_attempts = request.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
    if !(1..=MAX_ATTEMPTS_LIMIT).contains(&max_attempts) {
        return Err(ApiError::Unprocessable(format!(
            "max_attempts debe estar entre 1 y {MAX_ATTEMPTS_LIMIT}"
        )));
    }
    let repo = request
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(str::to_owned);
    if let Some(ref repo) = repo
        && state.repos.get(repo).is_none()
    {
        return Err(ApiError::Unprocessable(format!(
            "repo {repo:?} no está en el registro de repositorios"
        )));
    }
    // El correlation_id del request se reusa si es un uuid; si no, el issue estrena uno.
    let correlation_id = correlation
        .and_then(|Extension(c)| c.as_str().parse::<Uuid>().ok())
        .unwrap_or_else(Uuid::now_v7);
    let mut tx = state.pool.begin().await?;
    if let Some(objective) = request.objective_id {
        // RH-22: lock del objetivo (`FOR UPDATE`) antes de comprobar estado/cupo y crear el
        // issue; respeta el orden global ADR-0014 (objetivo → contador `event_seq` al final).
        let active = ak_store::objectives::get_for_update_in_tenant(&mut tx, who.tenant, objective)
            .await?
            .is_some_and(|o| o.status == ak_domain::ObjectiveStatus::Active);
        if !active {
            return Err(ApiError::Unprocessable(format!(
                "objective_id {objective}: no existe en el tenant o no está activo"
            )));
        }
        let max_issues = state
            .objective_max_issues
            .unwrap_or_else(|| ak_domain::PlanningLimits::default().max_issues);
        let current = ak_store::planning::active_linked_issues(&mut tx, objective).await?;
        if current >= i64::from(max_issues) {
            return Err(ApiError::Conflict(format!(
                "objective_id {objective}: el objetivo ya tiene {current} issues activos y el cupo es {max_issues}"
            )));
        }
    }
    let issue = issues::request(
        &mut tx,
        &IssueRequest {
            tenant_id: who.tenant,
            role,
            title,
            body: request.body,
            verify_cmd: request.verify_cmd.filter(|c| !c.trim().is_empty()),
            max_attempts,
            max_pending_reentries: DEFAULT_MAX_PENDING_REENTRIES,
            priority: request.priority.unwrap_or(0),
            objective_id: request.objective_id,
            repo,
            channel: "api",
            requested_by: format!("api:{}", who.owner.as_str()),
            event_id: EventId::from_uuid(Uuid::now_v7()),
            correlation_id: CorrelationId::from_uuid(correlation_id),
        },
    )
    .await?;
    let row = reports::issue_row(&mut tx, who.tenant, issue.id)
        .await?
        .ok_or_else(|| ApiError::internal("el issue recién creado no aparece"))?;
    tx.commit().await?;
    tracing::info!(issue_id = %issue.id, key_id = %who.key_id, "issue creado por la API");
    Ok((StatusCode::CREATED, Json(row.into())))
}

/// Reapertura humana (`blocked → queued`). Exige `operate` (ADR-0021) y registra al dueño de la
/// key como `human`, y la key (`key_id`, `key_prefix`), en el evento `issue.reopened`.
#[utoipa::path(
    post, path = "/v1/issues/{id}/reopen", tag = "issues",
    params(("id" = Uuid, Path, description = "Id del issue")),
    request_body(content = Option<ReopenRequest>, description = "Respuesta humana opcional (ADR-0034 §4)"),
    responses(
        (status = 200, body = Issue),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "El issue no está blocked"),
    ),
    security(("api_key" = ["operate"]))
)]
pub async fn reopen_issue(
    CanOperate(who): CanOperate,
    State(state): State<ApiState>,
    Path(id): Path<String>,
    body: Result<Option<Json<ReopenRequest>>, JsonRejection>,
) -> Result<Json<Issue>, ApiError> {
    let id = IssueId::from_uuid(uuid(&id, "id")?);
    let comment = match body {
        Ok(body) => body.and_then(|Json(b)| b.comment),
        Err(rejection) => return Err(ApiError::BadRequest(rejection.body_text())),
    };
    let comment = comment.filter(|c| !c.trim().is_empty());
    if comment.as_ref().is_some_and(|c| c.chars().count() > 4000) {
        return Err(ApiError::BadRequest(
            "comment supera 4000 caracteres".to_owned(),
        ));
    }
    let mut tx = state.pool.begin().await?;
    let current = reports::issue_row(&mut tx, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("el issue {id}")))?;
    match issues::reopen_with_key(
        &mut tx,
        id,
        &who.prefix,
        who.proof.expose(),
        comment.as_deref(),
    )
    .await
    {
        Ok(_) => {}
        Err(StoreError::IssueTransition(_)) => {
            return Err(ApiError::Conflict(format!(
                "solo se reabre un issue blocked; está {:?}",
                current.issue.state
            )));
        }
        Err(err) => return Err(err.into()),
    }
    let row = reports::issue_row(&mut tx, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::internal("el issue reabierto no aparece"))?;
    tx.commit().await?;
    tracing::info!(issue_id = %id, key_id = %who.key_id, "issue reabierto por la API");
    Ok(Json(row.into()))
}

#[utoipa::path(
    get, path = "/v1/runs", tag = "runs",
    params(RunFilterParams, PageParams),
    responses(
        (status = 200, body = RunPage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_runs(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<RunFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<RunPage>, ApiError> {
    let filter = query(filter)?;
    let page = query(page)?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_keyset(&page)?;
    let mut conn = state.pool.acquire().await?;
    let result = reports::runs_page(
        &mut conn,
        who.tenant,
        filter.issue_id.map(IssueId::from_uuid),
        after,
        limit,
    )
    .await?;
    Ok(Json(RunPage {
        items: result.items.into_iter().map(Run::from).collect(),
        next_cursor: result.next.map(pagination::encode_keyset),
    }))
}

#[utoipa::path(
    get, path = "/v1/runs/{id}", tag = "runs",
    params(("id" = Uuid, Path, description = "Id de la corrida")),
    responses(
        (status = 200, body = Run),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_run(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Run>, ApiError> {
    let id = RunId::from_uuid(uuid(&id, "id")?);
    let mut conn = state.pool.acquire().await?;
    reports::run(&mut conn, who.tenant, id)
        .await?
        .map(|r| Json(r.into()))
        .ok_or_else(|| ApiError::NotFound(format!("la corrida {id}")))
}

#[utoipa::path(
    get, path = "/v1/runs/{id}/cache", tag = "runs",
    description = "Diagnóstico de cache de la corrida (E10-S4, ADR-0064): ratio de lectura de \
        cache del ledger y por qué no pegó (deriva o cambio de L0 con el offset del primer byte \
        distinto y su sección, prefijo distinto, rol frío, TTL vencido, otro perfil, sesión \
        nueva), comparando con la corrida anterior del mismo rol. Sin LLM.",
    params(("id" = Uuid, Path, description = "Id de la corrida")),
    responses(
        (status = 200, body = RunCacheDiagnosis),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_run_cache(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<RunCacheDiagnosis>, ApiError> {
    let id = RunId::from_uuid(uuid(&id, "id")?);
    let mut conn = state.pool.acquire().await?;
    let facts = ak_ledger::cache::run_facts(&mut conn, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("la corrida {id}")))?;
    Ok(Json(ak_ledger::cache::diagnose(&facts).into()))
}

#[utoipa::path(
    get, path = "/v1/runs/{id}/trace", tag = "runs",
    description = "Traza completa de la corrida (E3-S5, ADR-0028): el stream-json de la CLI \
        (turnos, tool calls y salidas), una línea JSON por evento, redactado y con tope de \
        tamaño (marcadores `ak_truncated` con el tamaño original). 404 si la corrida no existe o \
        no tiene traza; 410 si la borró la retención; 501 si el server no tiene `AK_TRACES_DIR`.",
    params(("id" = Uuid, Path, description = "Id de la corrida")),
    responses(
        (status = 200, content_type = "application/x-ndjson", body = String),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 410, body = ErrorBody),
        (status = 501, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_run_trace(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let id = RunId::from_uuid(uuid(&id, "id")?);
    let mut conn = state.pool.acquire().await?;
    let trace_ref = ak_store::traces::get_ref(&mut conn, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("la corrida {id}")))?
        .ok_or_else(|| ApiError::NotFound(format!("la traza de la corrida {id}")))?;
    drop(conn);
    // La referencia tiene que ser la de esta corrida y este tenant (QA D7).
    let expected_prefix = format!("traces/{}/", who.tenant.as_uuid());
    let expected_suffix = format!("/{id}.jsonl");
    if !trace_ref.starts_with(&expected_prefix) || !trace_ref.ends_with(&expected_suffix) {
        tracing::error!(run_id = %id, "trace_ref no corresponde a la corrida");
        return Err(ApiError::NotFound(format!("la traza de la corrida {id}")));
    }
    let store = state.traces.clone().ok_or(ApiError::NotImplemented(
        "almacenamiento de trazas no configurado en el server (AK_TRACES_DIR)",
    ))?;
    let key = ak_store::objects::ObjectKey::parse(&trace_ref).map_err(ApiError::internal)?;
    let bytes = tokio::task::spawn_blocking(move || store.get(&key))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::Gone(format!(
                "la traza de la corrida {id} venció y la borró la retención"
            ))
        })?;
    Ok(([(CONTENT_TYPE, "application/x-ndjson")], bytes))
}

#[utoipa::path(
    get, path = "/v1/tool-jobs/{id}/log", tag = "runs",
    description = "Log completo de una herramienta larga (E3-S4, ADR-0057): stdout y stderr del \
        comando, recortados en origen en el sandbox (`AK_TOOL_MAX_LOG_BYTES`) y redactados. El \
        wake siguiente solo recibe el resumen; el id está en `tool.completed` y en L2. 404 si no \
        existe o todavía no tiene log; 410 si lo borró la retención; 501 sin `AK_TRACES_DIR`.",
    params(("id" = Uuid, Path, description = "Id de la herramienta (`tool_jobs.id`)")),
    responses(
        (status = 200, content_type = "text/plain", body = String),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 410, body = ErrorBody),
        (status = 501, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_tool_job_log(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let id = uuid(&id, "id")?;
    let mut conn = state.pool.acquire().await?;
    let log_ref = ak_store::tool_jobs::log_ref_for(&mut conn, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("la herramienta {id}")))?
        .ok_or_else(|| ApiError::NotFound(format!("el log de la herramienta {id}")))?;
    drop(conn);
    // La referencia tiene que ser la de esta herramienta y este tenant (como las trazas, QA D7).
    let expected = ak_store::tool_jobs::log_key(who.tenant, id);
    if log_ref != expected.as_str() {
        tracing::error!(tool_job = %id, "log_ref no corresponde a la herramienta");
        return Err(ApiError::NotFound(format!("el log de la herramienta {id}")));
    }
    let store = state.traces.clone().ok_or(ApiError::NotImplemented(
        "almacenamiento de trazas no configurado en el server (AK_TRACES_DIR)",
    ))?;
    let bytes = tokio::task::spawn_blocking(move || store.get(&expected))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?
        .ok_or_else(|| {
            ApiError::Gone(format!(
                "el log de la herramienta {id} venció y lo borró la retención"
            ))
        })?;
    Ok(([(CONTENT_TYPE, "text/plain; charset=utf-8")], bytes))
}

#[utoipa::path(
    get, path = "/v1/ledger", tag = "ledger",
    params(LedgerFilterParams, PageParams),
    responses(
        (status = 200, body = LedgerPage),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_ledger(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<LedgerFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<LedgerPage>, ApiError> {
    let filter = query(filter)?;
    let page = query(page)?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_keyset(&page)?.map(|k| (k.at, k.id));
    let result = LedgerRepository::new(state.pool.clone())
        .page(
            who.tenant,
            filter.run_id.map(RunId::from_uuid),
            after,
            limit,
        )
        .await?;
    Ok(Json(LedgerPage {
        items: result
            .entries
            .into_iter()
            .map(LedgerEntryDto::from)
            .collect(),
        next_cursor: result
            .next
            .map(|(at, id)| pagination::encode_keyset(ak_store::reports::Keyset { at, id })),
    }))
}

#[utoipa::path(
    get, path = "/v1/hooks/dead-letters", tag = "hooks",
    params(PageParams),
    responses(
        (status = 200, body = DeadLetterPage, description = "De la más reciente a la más vieja"),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_dead_letters(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<DeadLetterPage>, ApiError> {
    let page = query(page)?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_keyset(&page)?;
    let mut conn = state.pool.acquire().await?;
    let result = hooks::dead_letters(&mut conn, who.tenant, after, limit).await?;
    Ok(Json(DeadLetterPage {
        items: result.items.into_iter().map(DeadLetter::from).collect(),
        next_cursor: result.next.map(pagination::encode_keyset),
    }))
}

#[utoipa::path(
    get, path = "/v1/events", tag = "events",
    params(EventFilterParams, PageParams),
    responses(
        (status = 200, body = EventPage, description = "En orden de `seq`"),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_events(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    filter: Result<Query<EventFilterParams>, QueryRejection>,
    page: Result<Query<PageParams>, QueryRejection>,
) -> Result<Json<EventPage>, ApiError> {
    let filter = query(filter)?;
    let page = query(page)?;
    let limit = pagination::limit(&page)?;
    let after = pagination::decode_seq(&page)?;
    let mut conn = state.pool.acquire().await?;
    let result =
        reports::events_page(&mut conn, who.tenant, filter.kind.as_deref(), after, limit).await?;
    Ok(Json(EventPage {
        items: result
            .items
            .into_iter()
            .map(Event::from_stored)
            .collect::<Result<_, _>>()
            .map_err(ApiError::internal)?,
        next_cursor: result.next.map(|seq| seq.to_string()),
    }))
}

#[utoipa::path(
    get, path = "/v1/events/{id}", tag = "events",
    params(("id" = Uuid, Path, description = "Id del evento")),
    responses(
        (status = 200, body = Event),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_event(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Json<Event>, ApiError> {
    let id = uuid(&id, "id")?;
    let mut conn = state.pool.acquire().await?;
    let stored = reports::event(&mut conn, who.tenant, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("el evento {id}")))?;
    Ok(Json(
        Event::from_stored(stored).map_err(ApiError::internal)?,
    ))
}

/// Cifras del tenant (`akctl status` y `akctl stats`): issues por estado, corridas por resultado,
/// issues entregados, ledger y tokens ponderados por issue entregado en la ventana.
#[utoipa::path(
    get, path = "/v1/stats", tag = "stats",
    params(StatsParams),
    responses(
        (status = 200, body = Stats),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_stats(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    params: Result<Query<StatsParams>, QueryRejection>,
) -> Result<Json<Stats>, ApiError> {
    let period = query(params)?.period.unwrap_or_default();
    let mut conn = state.pool.acquire().await?;
    let stats = reports::stats(&mut conn, who.tenant, period.into()).await?;
    let workers = ak_store::workers::list(&mut conn, MAX_WORKERS_LISTED).await?;
    let halt = ak_store::platform_halts::latest(&mut conn, who.tenant).await?;
    Ok(Json(Stats::from_store(period, stats, workers, halt)))
}

#[utoipa::path(
    get, path = "/v1/roles", tag = "roles",
    responses(
        (status = 200, body = RoleList, description = "Roles de AK_ROLES_DIR; vacío sin la variable"),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn list_roles(CanRead(_): CanRead, State(state): State<ApiState>) -> Json<RoleList> {
    Json(RoleList {
        items: state.roles.to_vec(),
    })
}

#[utoipa::path(
    get, path = "/v1/roles/{name}", tag = "roles",
    params(("name" = String, Path, description = "Nombre del rol")),
    responses(
        (status = 200, body = Role),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_role(
    CanRead(_): CanRead,
    State(state): State<ApiState>,
    Path(name): Path<String>,
) -> Result<Json<Role>, ApiError> {
    state
        .roles
        .iter()
        .find(|r| r.name == name)
        .cloned()
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("el rol {name:?}")))
}

/// La key que llama, con sus scopes (H21-D6: los adaptadores verifican al arrancar que su key
/// no tenga más permisos de los que les tocan). Cualquier key válida la puede leer.
#[utoipa::path(
    get, path = "/v1/whoami", tag = "keys",
    responses(
        (status = 200, body = WhoAmI),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn whoami(CanRead(who): CanRead) -> Json<WhoAmI> {
    Json(WhoAmI {
        key_prefix: who.prefix.clone(),
        owner: who.owner.as_str().to_owned(),
        scopes: who.scopes.iter().copied().collect(),
    })
}

/// Ruta inexistente bajo `/v1`. Llega acá solo con una key válida (el middleware va antes).
pub async fn unknown_route() -> ApiError {
    ApiError::NotFound("la ruta".to_owned())
}

/// Uso de las skills bajo demanda por rol y candidatas a promoción a L0 (E10-S2, ADR-0065;
/// `akctl skills promote --dry-run`). Solo lectura: promover es un PR en `roles/`.
#[utoipa::path(
    get, path = "/v1/skills/usage", tag = "skills",
    params(SkillUsageParams),
    responses(
        (status = 200, body = SkillUsageReport),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
    ),
    security(("api_key" = ["read"]))
)]
pub async fn get_skill_usage(
    CanRead(who): CanRead,
    State(state): State<ApiState>,
    params: Result<Query<SkillUsageParams>, QueryRejection>,
) -> Result<Json<SkillUsageReport>, ApiError> {
    let params = query(params)?;
    let days = params.days.unwrap_or(30);
    if !(1..=ak_store::skills::MAX_USAGE_DAYS).contains(&days) {
        return Err(ApiError::BadRequest(format!(
            "days tiene que estar entre 1 y {}",
            ak_store::skills::MAX_USAGE_DAYS
        )));
    }
    let mut conn = state.pool.acquire().await?;
    let roles =
        ak_store::skills::usage(&mut conn, who.tenant, params.role.as_deref(), days).await?;
    Ok(Json(SkillUsageReport::from_store(days, roles)))
}
