//! Recomputación determinista del progreso de los objetivos (E8-S3, ADR-0026).
//!
//! Tras cada corrida de un issue vinculado y cada hora, `ObjectiveTracker::recompute` mide los
//! KR desde su fuente, calcula `met` y el progreso en código (`ak-domain`), detecta el
//! estancamiento y cierra el objetivo cuando todos los KR se cumplen. Plano de control: sin LLM.
//!
//! Eventos: `key_result.changed` cuando un KR cambia de valor, `objective.stalled` (una vez por
//! estancamiento, con la notificación para el canal) y `objective.done`. Ninguno se asocia a un
//! issue: no crean corridas. Que un KR cambiado despierte trabajo (ADR-0003) queda para la
//! integración con `issue_is_actionable` y la planificación (E8-S4).

use std::time::Duration;

use ak_domain::{
    MetricSource, ObjectiveStatus, RecomputeTrigger, StallCause, StallPolicy, VerifierMetric,
    assess_key_result, decide_objective,
};
use ak_store::objectives::{self, KeyResultRecord, ObjectiveRecord};
use ak_store::planning;
use ak_store::{PgConnection, PgPool, StoreError};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::Clock;

pub const PROMETHEUS_TIMEOUT: Duration = Duration::from_secs(10);
/// Tope del cuerpo de una respuesta de Prometheus: una consulta de un KR devuelve una serie.
pub const PROMETHEUS_MAX_BODY: usize = 1024 * 1024;
/// Objetivos activos por pasada periódica.
const PERIODIC_BATCH: i64 = 500;

#[derive(Debug, thiserror::Error)]
pub enum ObjectiveError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("cliente HTTP: {0}")]
    Http(String),
}

/// Por qué no se pudo medir un KR. Queda en `key_results.last_error`; el último valor no cambia.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("prometheus no configurado: definir AK_PROMETHEUS_URL")]
    PrometheusNotConfigured,
    #[error("prometheus: {0}")]
    Prometheus(String),
    #[error(
        "forge: fuente no disponible todavía; necesita el conector de la forja (E1-S2) y \
         credenciales efímeras del broker (E3, invariante 5)"
    )]
    ForgeUnavailable,
    #[error(
        "verifier: métrica desconocida {0:?} (válidas: issues_done, issues_done_pct, verifications_passed_pct)"
    )]
    UnknownVerifierMetric(String),
    #[error("la fuente devolvió un valor no finito")]
    NotFinite,
    #[error("el KR se agregó durante la recomputación; se mide en la próxima")]
    NotMeasuredYet,
}

/// Cliente de la API HTTP de Prometheus (`/api/v1/query`, consulta instantánea).
#[derive(Debug, Clone)]
pub struct Prometheus {
    base: String,
    client: reqwest::Client,
    timeout: Duration,
}

#[derive(Deserialize)]
struct PromResponse {
    status: String,
    #[serde(default)]
    data: Option<PromData>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "resultType", content = "result", rename_all = "lowercase")]
enum PromData {
    Scalar((f64, String)),
    Vector(Vec<PromSample>),
    Matrix(Vec<PromRangeSample>),
    String(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct PromRangeSample {
    #[serde(default)]
    metric: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    values: Vec<(f64, String)>,
}

/// Una serie de una consulta de rango: etiquetas y puntos `(segundos Unix, valor)`.
#[derive(Debug, Clone, PartialEq)]
pub struct RangeSeries {
    pub labels: std::collections::BTreeMap<String, String>,
    pub points: Vec<(f64, f64)>,
}

#[derive(Deserialize)]
struct PromSample {
    value: (f64, String),
}

impl Prometheus {
    pub fn new(base_url: &str) -> Result<Self, ObjectiveError> {
        Self::with_timeout(base_url, PROMETHEUS_TIMEOUT)
    }

    /// Sin redirecciones (QA D4): la URL configurada es la única a la que se habla.
    pub fn with_timeout(base_url: &str, timeout: Duration) -> Result<Self, ObjectiveError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ObjectiveError::Http(e.to_string()))?;
        Ok(Self {
            base: base_url.trim_end_matches('/').to_owned(),
            client,
            timeout,
        })
    }

    fn transport_error(&self, what: &str, e: reqwest::Error) -> SourceError {
        if e.is_timeout() {
            SourceError::Prometheus(format!(
                "timeout: sin respuesta en {} s ({what})",
                self.timeout.as_secs_f64()
            ))
        } else {
            SourceError::Prometheus(format!("{what}: {}", e.without_url()))
        }
    }

    /// GET a la API con el tope de cuerpo y sin redirecciones; devuelve `data` ya validado
    /// (`status = success`).
    async fn fetch(
        &self,
        path: &str,
        params: &[(&str, &str)],
    ) -> Result<PromResponse, SourceError> {
        let fail = |msg: String| SourceError::Prometheus(msg);
        let mut response = self
            .client
            .get(format!("{}{path}", self.base))
            .query(params)
            .send()
            .await
            .map_err(|e| self.transport_error("sin respuesta", e))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(fail(format!(
                "HTTP {status}: las redirecciones no se siguen; configurar la URL final"
            )));
        }
        if response
            .content_length()
            .is_some_and(|n| n > PROMETHEUS_MAX_BODY as u64)
        {
            return Err(too_big());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| self.transport_error("cuerpo ilegible", e))?
        {
            if body.len() + chunk.len() > PROMETHEUS_MAX_BODY {
                return Err(too_big());
            }
            body.extend_from_slice(&chunk);
        }
        let parsed: PromResponse = serde_json::from_slice(&body)
            .map_err(|e| fail(format!("HTTP {status}, respuesta inválida: {e}")))?;
        if parsed.status != "success" {
            return Err(fail(format!(
                "HTTP {status}: {}",
                parsed.error.unwrap_or_else(|| parsed.status.clone())
            )));
        }
        Ok(parsed)
    }

    /// Consulta de rango (`/api/v1/query_range`, E12-S2): las series con sus puntos. `start` y
    /// `end` en segundos Unix, `step` en segundos. Los valores no finitos o no numéricos se
    /// descartan.
    pub async fn query_range(
        &self,
        promql: &str,
        start: i64,
        end: i64,
        step: i64,
    ) -> Result<Vec<RangeSeries>, SourceError> {
        let (start, end, step) = (start.to_string(), end.to_string(), step.to_string());
        // La expresión viene de la alerta: Prometheus corta la evaluación en el mismo plazo que
        // el cliente, en vez de seguir calculando una consulta cara que nadie va a leer.
        let timeout = format!("{}ms", self.timeout.as_millis().max(1));
        let parsed = self
            .fetch(
                "/api/v1/query_range",
                &[
                    ("query", promql),
                    ("start", &start),
                    ("end", &end),
                    ("step", &step),
                    ("timeout", &timeout),
                ],
            )
            .await?;
        match parsed.data {
            Some(PromData::Matrix(series)) => Ok(series
                .into_iter()
                .map(|s| RangeSeries {
                    labels: s.metric,
                    points: s
                        .values
                        .into_iter()
                        .filter_map(|(t, v)| {
                            v.parse::<f64>()
                                .ok()
                                .filter(|v| v.is_finite())
                                .map(|v| (t, v))
                        })
                        .collect(),
                })
                .collect()),
            _ => Err(SourceError::Prometheus(
                "la consulta de rango no devolvió una matriz".into(),
            )),
        }
    }

    /// Valor de una consulta instantánea. Exige un único resultado escalar o vector de una serie.
    pub async fn query(&self, promql: &str) -> Result<f64, SourceError> {
        let fail = |msg: String| SourceError::Prometheus(msg);
        let parsed = self.fetch("/api/v1/query", &[("query", promql)]).await?;
        let raw = match parsed.data {
            Some(PromData::Scalar((_, value))) => value,
            Some(PromData::Vector(mut samples)) if samples.len() == 1 => samples.remove(0).value.1,
            Some(PromData::Vector(samples)) => {
                return Err(fail(format!(
                    "la consulta devolvió {} series; un KR necesita exactamente una",
                    samples.len()
                )));
            }
            Some(PromData::Matrix(_) | PromData::String(_)) | None => {
                return Err(fail(
                    "la consulta no devolvió un escalar ni un vector".into(),
                ));
            }
        };
        let value: f64 = raw
            .parse()
            .map_err(|_| fail(format!("valor no numérico {raw:?}")))?;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(SourceError::NotFinite)
        }
    }
}

fn too_big() -> SourceError {
    SourceError::Prometheus(format!(
        "la respuesta supera el tope de {} bytes",
        PROMETHEUS_MAX_BODY
    ))
}

/// Fuentes de métricas disponibles. Sin `prometheus`, los KR de esa fuente quedan con error.
#[derive(Debug, Clone, Default)]
pub struct MetricSources {
    pub prometheus: Option<Prometheus>,
}

impl MetricSources {
    /// `AK_PROMETHEUS_URL` (opcional).
    pub fn from_url(prometheus_url: Option<&str>) -> Result<Self, ObjectiveError> {
        Ok(Self {
            prometheus: prometheus_url
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(Prometheus::new)
                .transpose()?,
        })
    }

    /// Mide las fuentes remotas (fuera de la transacción). `verifier` se mide adentro.
    async fn measure_remote(&self, kr: &KeyResultRecord) -> Option<Result<f64, SourceError>> {
        match kr.source {
            MetricSource::Verifier => None,
            MetricSource::Prometheus => Some(match &self.prometheus {
                Some(prometheus) => prometheus.query(&kr.query).await,
                None => Err(SourceError::PrometheusNotConfigured),
            }),
            MetricSource::Forge => Some(Err(SourceError::ForgeUnavailable)),
        }
    }
}

/// Qué pasó en una recomputación.
#[derive(Debug, Clone, PartialEq)]
pub struct RecomputeReport {
    pub objective_id: Uuid,
    pub status: ObjectiveStatus,
    /// KR cuyo valor cambió (cada uno emitió `key_result.changed`).
    pub changed: Vec<Uuid>,
    /// KR que no se pudieron medir, con el motivo.
    pub errors: Vec<(Uuid, SourceError)>,
    /// Se estancó en esta recomputación (emitió `objective.stalled`).
    pub stalled: Option<StallCause>,
    /// Pasó a `done` en esta recomputación (emitió `objective.done`).
    pub done: bool,
    /// Se cerraron todos sus issues sin cumplir los KR (emitió `objective.exhausted`, E8-S4).
    pub exhausted: bool,
}

#[derive(Debug, Clone)]
pub struct ObjectiveTracker {
    pool: PgPool,
    sources: MetricSources,
    clock: Clock,
}

impl ObjectiveTracker {
    pub fn new(pool: PgPool, sources: MetricSources) -> Self {
        Self {
            pool,
            sources,
            clock: Clock::Database,
        }
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    async fn now(&self, conn: &mut PgConnection) -> Result<DateTime<Utc>, ObjectiveError> {
        match &self.clock {
            Clock::Database => Ok(sqlx::query_scalar("SELECT now()").fetch_one(conn).await?),
            Clock::Manual(clock) => Ok(clock.now()),
        }
    }

    /// Recomputación tras una corrida: si el issue tiene objetivo, lo recomputa contando la
    /// corrida. `None` si el issue no está vinculado.
    pub async fn after_run(
        &self,
        issue: ak_domain::IssueId,
    ) -> Result<Option<RecomputeReport>, ObjectiveError> {
        let mut conn = self.pool.acquire().await?;
        let Some(objective) = objectives::objective_of_issue(&mut conn, issue).await? else {
            return Ok(None);
        };
        // Una corrida del planner (E8-S4) no es trabajo del objetivo: no cuenta para el
        // estancamiento (cinco planificaciones lo estancarían).
        if planning::is_planning_issue(&mut conn, issue).await? {
            return Ok(None);
        }
        drop(conn);
        self.recompute(objective, RecomputeTrigger::Run)
            .await
            .map(Some)
    }

    /// Recomputación periódica de todos los objetivos activos. Un error en uno se registra y no
    /// frena a los demás.
    pub async fn recompute_active(&self) -> Result<Vec<RecomputeReport>, ObjectiveError> {
        let mut conn = self.pool.acquire().await?;
        let ids = objectives::active_ids(&mut conn, PERIODIC_BATCH).await?;
        drop(conn);
        let mut reports = Vec::with_capacity(ids.len());
        for id in ids {
            match self.recompute(id, RecomputeTrigger::Periodic).await {
                Ok(report) => reports.push(report),
                Err(err) => {
                    tracing::error!(objective_id = %id, error = %err, "recomputación fallida");
                }
            }
        }
        Ok(reports)
    }

    /// Mide los KR, guarda las mediciones, decide progreso, estancamiento y cierre, y emite los
    /// eventos. Las fuentes remotas se consultan antes de abrir la transacción; dentro, la fila
    /// del objetivo bloqueada serializa recomputaciones concurrentes.
    pub async fn recompute(
        &self,
        objective_id: Uuid,
        trigger: RecomputeTrigger,
    ) -> Result<RecomputeReport, ObjectiveError> {
        let mut conn = self.pool.acquire().await?;
        let before = objectives::key_results(&mut conn, objective_id).await?;
        drop(conn);
        let mut remote = Vec::with_capacity(before.len());
        for kr in &before {
            if let Some(result) = self.sources.measure_remote(kr).await {
                remote.push((kr.id, result));
            }
        }

        let mut tx = self.pool.begin().await?;
        let objective = objectives::get_for_update(&mut tx, objective_id).await?;
        let mut report = RecomputeReport {
            objective_id,
            status: objective.status,
            changed: Vec::new(),
            errors: Vec::new(),
            stalled: None,
            done: false,
            exhausted: false,
        };
        if objective.status != ObjectiveStatus::Active {
            return Ok(report);
        }
        let now = self.now(&mut tx).await?;
        let key_results = objectives::key_results(&mut tx, objective_id).await?;
        let mut met = Vec::with_capacity(key_results.len());
        let mut improved = false;
        for kr in &key_results {
            let measured = match kr.source {
                MetricSource::Verifier => match VerifierMetric::parse(&kr.query) {
                    Some(metric) => {
                        Ok(objectives::verifier_metric(&mut tx, kr.objective_id, metric).await?)
                    }
                    None => Err(SourceError::UnknownVerifierMetric(kr.query.clone())),
                },
                MetricSource::Prometheus | MetricSource::Forge => remote
                    .iter()
                    .find(|(id, _)| *id == kr.id)
                    .map(|(_, r)| r.clone())
                    .unwrap_or(Err(SourceError::NotMeasuredYet)),
            };
            match measured {
                Ok(value) => {
                    let a = assess_key_result(kr.comparator, kr.target, kr.current, value);
                    objectives::record_measurement(&mut tx, kr.id, a.current, a.met, now).await?;
                    improved |= a.improved;
                    met.push(a.met);
                    if a.changed {
                        report.changed.push(kr.id);
                        objectives::append_event(
                            &mut tx,
                            &objective,
                            "key_result.changed",
                            serde_json::json!({
                                "objective_id": objective.id,
                                "key_result_id": kr.id,
                                "metric": kr.metric,
                                "source": kr.source.as_str(),
                                "comparator": kr.comparator.as_str(),
                                "target": kr.target,
                                "previous": kr.current,
                                "current": a.current,
                                "met": a.met,
                                "trigger": trigger_str(trigger),
                            }),
                        )
                        .await?;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        objective_id = %objective.id, key_result_id = %kr.id, error = %err,
                        "no se pudo medir el KR"
                    );
                    objectives::record_source_error(&mut tx, kr.id, &err.to_string()).await?;
                    met.push(kr.met);
                    report.errors.push((kr.id, err));
                }
            }
        }

        let policy = StallPolicy {
            after_runs: u32::try_from(objective.stall_after_runs).unwrap_or(1),
            after: TimeDelta::days(i64::from(objective.stall_after_days)),
        };
        let decision = decide_objective(objective.progress(), policy, &met, improved, trigger, now);
        objectives::save_progress(
            &mut tx,
            objective.id,
            &decision.progress,
            decision.done,
            now,
        )
        .await?;
        if let Some(cause) = decision.newly_stalled {
            report.stalled = Some(cause);
            objectives::append_event(
                &mut tx,
                &objective,
                "objective.stalled",
                stalled_payload(&objective, cause, &decision.progress),
            )
            .await?;
        }
        if !decision.done {
            report.exhausted = self.check_exhausted(&mut tx, &objective).await?;
        }
        if decision.done {
            report.done = true;
            report.status = ObjectiveStatus::Done;
            objectives::append_event(
                &mut tx,
                &objective,
                "objective.done",
                serde_json::json!({
                    "objective_id": objective.id,
                    "title": objective.title,
                    "key_results": key_results.len(),
                }),
            )
            .await?;
        }
        tx.commit().await?;
        if decision.done {
            tracing::info!(objective_id = %objective.id, "objetivo cumplido");
        }
        if let Some(cause) = report.stalled {
            tracing::warn!(objective_id = %objective.id, cause = cause.as_str(), "objetivo estancado");
        }
        Ok(report)
    }
}

impl ObjectiveTracker {
    /// `objective.exhausted` (E8-S4): el objetivo ya se planificó, no hay planificación en
    /// curso ni trabajo que pueda avanzar solo, y no se cumplió. Una vez por generación de
    /// plan (la `dedupe_key` lleva la cantidad de planes). Sin planes, nunca: un objetivo sin
    /// planificación activada no lo emite.
    async fn check_exhausted(
        &self,
        tx: &mut PgConnection,
        objective: &ObjectiveRecord,
    ) -> Result<bool, ObjectiveError> {
        let history = planning::history(tx, objective.id).await?;
        if history.plans == 0 || history.active || planning::has_live_work(tx, objective.id).await?
        {
            return Ok(false);
        }
        let outcome = planning::append_event(
            tx,
            objective.tenant_id,
            objective.id,
            "objective.exhausted",
            &format!("{}:{}", objective.id, history.plans),
            serde_json::json!({
                "objective_id": objective.id,
                "title": objective.title,
                "plans": history.plans,
            }),
        )
        .await?;
        Ok(matches!(
            outcome,
            ak_store::events::AppendOutcome::Inserted { .. }
        ))
    }
}

const fn trigger_str(trigger: RecomputeTrigger) -> &'static str {
    match trigger {
        RecomputeTrigger::Run => "run",
        RecomputeTrigger::Periodic => "periodic",
    }
}

/// Payload de `objective.stalled` con la notificación para el canal (E7-S3), como `role.paused`.
fn stalled_payload(
    objective: &ObjectiveRecord,
    cause: StallCause,
    progress: &ak_domain::ObjectiveProgress,
) -> serde_json::Value {
    let detail = match cause {
        StallCause::Runs => format!(
            "{} corridas sin progreso (tope {})",
            progress.runs_without_progress, objective.stall_after_runs
        ),
        StallCause::Days => format!(
            "sin progreso desde {} (tope {} días)",
            progress.last_progress_at.format("%Y-%m-%d %H:%M UTC"),
            objective.stall_after_days
        ),
    };
    serde_json::json!({
        "objective_id": objective.id,
        "owner_role": objective.owner_role,
        "cause": cause.as_str(),
        "runs_without_progress": progress.runs_without_progress,
        "last_progress_at": progress.last_progress_at,
        "stall_after_runs": objective.stall_after_runs,
        "stall_after_days": objective.stall_after_days,
        "notification": {
            "kind": "objective_stalled",
            "text": format!("El objetivo «{}» está estancado: {detail}.", objective.title),
        },
    })
}
