#![forbid(unsafe_code)]
//! Criterios de E8-S3 (ADR-0026): KR de Prometheus con `met` calculado en código,
//! estancamiento tras 5 corridas sin progreso (sin corridas nuevas) y cierre automático cuando
//! todos los KR se cumplen. Prometheus es un servidor HTTP local falso: sin servicios externos.
//! El tracker corre como la aplicación; el pool del test (dueño) hace de operador humano.

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ak_domain::{
    Comparator, MetricSource, ObjectiveStatus, RecomputeTrigger, StallCause, TenantId,
};
use ak_scheduler::objectives::{MetricSources, ObjectiveTracker, Prometheus, SourceError};
use ak_store::PgPool;
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use axum::Json;
use axum::extract::{Query, State};
use axum::routing::get;
use serde_json::{Value, json};
use uuid::Uuid;

use common::{app_pool, config, scheduler};

/// Prometheus falso: responde cada consulta con el valor configurado y registra las consultas.
#[derive(Clone, Default)]
struct FakeProm {
    values: Arc<Mutex<BTreeMap<String, String>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeProm {
    fn set(&self, query: &str, value: &str) {
        self.values
            .lock()
            .unwrap()
            .insert(query.to_owned(), value.to_owned());
    }

    async fn serve(&self) -> String {
        async fn handler(
            State(fake): State<FakeProm>,
            Query(params): Query<BTreeMap<String, String>>,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            let query = params.get("query").cloned().unwrap_or_default();
            fake.seen.lock().unwrap().push(query.clone());
            // Respuestas hostiles para el endurecimiento del cliente (QA D2..D4).
            match query.as_str() {
                "big" => {
                    let padding = "x".repeat(2 * 1024 * 1024);
                    return Json(json!({ "status": "success", "padding": padding }))
                        .into_response();
                }
                "slow" => {
                    // Muy por encima del timeout del cliente: el corte nunca depende de la carga.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                "redirect" => {
                    return (
                        axum::http::StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            "http://169.254.169.254/latest",
                        )],
                    )
                        .into_response();
                }
                _ => {}
            }
            let value = fake.values.lock().unwrap().get(&query).cloned();
            Json(match value {
                Some(v) => json!({
                    "status": "success",
                    "data": {
                        "resultType": "vector",
                        "result": [{ "metric": {}, "value": [1_790_000_000.0, v] }]
                    }
                }),
                None => json!({
                    "status": "error", "errorType": "bad_data", "error": "consulta desconocida"
                }),
            })
            .into_response()
        }
        let app = axum::Router::new()
            .route("/api/v1/query", get(handler))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }
}

const P95: &str =
    "histogram_quantile(0.95, sum(rate(http_request_seconds_bucket[5m])) by (le)) * 1000";

async fn objective(
    pool: &PgPool,
    tenant: TenantId,
    krs: &[(&str, Comparator, f64, MetricSource, &str)],
) -> Uuid {
    let mut conn = pool.acquire().await.unwrap();
    let id = objectives::create(
        &mut conn,
        &NewObjective {
            tenant_id: tenant,
            title: "API rápida".into(),
            description: String::new(),
            owner_role: "dev".into(),
            deadline: None,
            stall_after_runs: 5,
            stall_after_days: 7,
            created_by: "ana".into(),
        },
    )
    .await
    .unwrap();
    for (metric, comparator, target, source, query) in krs {
        objectives::add_key_result(
            &mut conn,
            &NewKeyResult {
                objective_id: id,
                metric: (*metric).into(),
                comparator: *comparator,
                target: *target,
                source: *source,
                query: (*query).into(),
                added_by: "ana".into(),
            },
        )
        .await
        .unwrap();
    }
    id
}

async fn events_of(pool: &PgPool, objective: Uuid, kind: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM events WHERE correlation_id = $1 AND kind = $2 ORDER BY seq",
    )
    .bind(objective)
    .bind(kind)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn tracker(pool: &PgPool, prometheus: Option<&str>) -> ObjectiveTracker {
    ObjectiveTracker::new(
        app_pool(pool, 2).await,
        MetricSources::from_url(prometheus).unwrap(),
    )
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn prometheus_kr_reflects_the_query_and_met_is_computed_in_code(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fake = FakeProm::default();
    let url = fake.serve().await;
    let id = objective(
        &pool,
        tenant,
        &[(
            "p95_latency_ms",
            Comparator::Lt,
            300.0,
            MetricSource::Prometheus,
            P95,
        )],
    )
    .await;
    let tracker = tracker(&pool, Some(&url)).await;

    fake.set(P95, "412.5");
    let report = tracker
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    assert_eq!(report.changed.len(), 1);
    assert!(report.errors.is_empty() && !report.done);
    let mut conn = pool.acquire().await.unwrap();
    let kr = &objectives::key_results(&mut conn, id).await.unwrap()[0];
    assert_eq!((kr.current, kr.met), (Some(412.5), false));
    assert_eq!(
        fake.seen.lock().unwrap().as_slice(),
        [P95],
        "la consulta llega tal cual"
    );

    // Mismo valor: sin evento de cambio.
    let report = tracker
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    assert!(report.changed.is_empty());

    fake.set(P95, "287");
    let report = tracker
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    let kr = &objectives::key_results(&mut conn, id).await.unwrap()[0];
    assert_eq!((kr.current, kr.met), (Some(287.0), true));
    assert!(report.done, "su único KR se cumplió");

    let changed = events_of(&pool, id, "key_result.changed").await;
    assert_eq!(changed.len(), 2);
    assert_eq!(changed[0]["previous"], Value::Null);
    assert_eq!(changed[0]["current"], 412.5);
    assert_eq!(changed[1]["previous"], 412.5);
    assert_eq!(changed[1]["current"], 287.0);
    assert_eq!(changed[1]["met"], true);
    assert_eq!(changed[1]["comparator"], "<");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objective_without_progress_in_5_runs_stalls_once_and_creates_no_run(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fake = FakeProm::default();
    let url = fake.serve().await;
    fake.set(P95, "450");
    let id = objective(
        &pool,
        tenant,
        &[(
            "p95_latency_ms",
            Comparator::Lt,
            300.0,
            MetricSource::Prometheus,
            P95,
        )],
    )
    .await;
    let tracker = tracker(&pool, Some(&url)).await;
    let jobs_before: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(&pool)
        .await
        .unwrap();

    let mut stalls = Vec::new();
    for run in 1..=7 {
        let report = tracker.recompute(id, RecomputeTrigger::Run).await.unwrap();
        stalls.extend(report.stalled.map(|c| (run, c)));
    }
    assert_eq!(
        stalls,
        vec![(5, StallCause::Runs)],
        "una sola vez, en la quinta"
    );
    let stalled = events_of(&pool, id, "objective.stalled").await;
    assert_eq!(stalled.len(), 1);
    assert_eq!(stalled[0]["cause"], "runs_without_progress");
    assert_eq!(stalled[0]["runs_without_progress"], 5);
    assert_eq!(stalled[0]["notification"]["kind"], "objective_stalled");
    assert!(
        stalled[0]["notification"]["text"]
            .as_str()
            .unwrap()
            .contains("API rápida")
    );

    // El estancamiento no crea trabajo: ningún issue accionable nuevo, ningún job ni corrida.
    let scheduled = scheduler(
        app_pool(&pool, 2).await,
        config(Duration::from_secs(60), Duration::from_secs(5), 3),
    )
    .schedule_actionable()
    .await
    .unwrap();
    assert!(scheduled.is_empty());
    let (jobs, runs): (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM runs)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((jobs, runs), (jobs_before, 0));

    // El progreso limpia el estancamiento y reinicia la cuenta.
    fake.set(P95, "380");
    let report = tracker.recompute(id, RecomputeTrigger::Run).await.unwrap();
    assert_eq!(report.stalled, None);
    let mut conn = pool.acquire().await.unwrap();
    let o = objectives::get(&mut conn, tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((o.runs_without_progress, o.stalled_at), (0, None));
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn objective_without_progress_for_t_days_stalls_on_the_hourly_pass(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fake = FakeProm::default();
    let url = fake.serve().await;
    fake.set(P95, "450");
    let id = objective(
        &pool,
        tenant,
        &[(
            "p95_latency_ms",
            Comparator::Lt,
            300.0,
            MetricSource::Prometheus,
            P95,
        )],
    )
    .await;
    // La base no deja fechas en el futuro (QA D1): el dueño envejece el objetivo con la guarda
    // apagada, como si hubieran pasado días.
    let age = |days: i32| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("ALTER TABLE objectives DISABLE TRIGGER objectives_guard")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE objectives SET created_at = now() - make_interval(days => $2),
                    last_progress_at = now() - make_interval(days => $2) WHERE id = $1",
            )
            .bind(id)
            .bind(days)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query("ALTER TABLE objectives ENABLE TRIGGER objectives_guard")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    let tracker = tracker(&pool, Some(&url)).await;

    age(6).await;
    let reports = tracker.recompute_active().await.unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].stalled, None);
    age(7).await;
    let reports = tracker.recompute_active().await.unwrap();
    assert_eq!(reports[0].stalled, Some(StallCause::Days));
    let o = objectives::get(&mut pool.acquire().await.unwrap(), tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        o.runs_without_progress, 0,
        "la pasada horaria no cuenta corridas"
    );
    assert_eq!(
        events_of(&pool, id, "objective.stalled").await[0]["cause"],
        "days_without_progress"
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn all_key_results_met_closes_the_objective_once(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fake = FakeProm::default();
    let url = fake.serve().await;
    fake.set("errors", "0.004");
    fake.set("avail", "99.2");
    let id = objective(
        &pool,
        tenant,
        &[
            (
                "error_rate",
                Comparator::Lt,
                0.01,
                MetricSource::Prometheus,
                "errors",
            ),
            (
                "availability_pct",
                Comparator::Ge,
                99.9,
                MetricSource::Prometheus,
                "avail",
            ),
            // Sin issues vinculados el porcentaje es 0: cumplido con `== 0`.
            (
                "issues_pct",
                Comparator::Eq,
                0.0,
                MetricSource::Verifier,
                "issues_done_pct",
            ),
        ],
    )
    .await;
    let tracker = tracker(&pool, Some(&url)).await;

    let report = tracker.recompute(id, RecomputeTrigger::Run).await.unwrap();
    assert!(!report.done);
    assert_eq!(report.status, ObjectiveStatus::Active);
    fake.set("avail", "99.95");
    let report = tracker.recompute(id, RecomputeTrigger::Run).await.unwrap();
    assert!(report.done);
    assert_eq!(report.status, ObjectiveStatus::Done);
    let done = events_of(&pool, id, "objective.done").await;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["key_results"], 3);

    // Terminado: otra recomputación no mide ni emite nada.
    fake.set("avail", "50");
    let report = tracker.recompute(id, RecomputeTrigger::Run).await.unwrap();
    assert!(!report.done && report.changed.is_empty());
    assert_eq!(report.status, ObjectiveStatus::Done);
    assert_eq!(events_of(&pool, id, "objective.done").await.len(), 1);
    let o = objectives::get(&mut pool.acquire().await.unwrap(), tenant, id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(o.status, ObjectiveStatus::Done);
    assert!(o.ended_at.is_some());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unavailable_sources_leave_a_clear_error_and_keep_the_last_value(pool: PgPool) {
    let tenant = TenantId::from_uuid(Uuid::new_v4());
    let fake = FakeProm::default();
    let url = fake.serve().await;
    fake.set("ok", "1");
    let id = objective(
        &pool,
        tenant,
        &[
            (
                "merged_prs",
                Comparator::Ge,
                3.0,
                MetricSource::Forge,
                "repo:acme/api is:pr is:merged",
            ),
            (
                "latency",
                Comparator::Lt,
                300.0,
                MetricSource::Prometheus,
                "ok",
            ),
            ("nan", Comparator::Lt, 1.0, MetricSource::Prometheus, "nan"),
        ],
    )
    .await;
    fake.set("nan", "NaN");

    let without_prometheus = tracker(&pool, None).await;
    let report = without_prometheus
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    let errors: Vec<&SourceError> = report.errors.iter().map(|(_, e)| e).collect();
    assert_eq!(
        errors,
        [
            &SourceError::ForgeUnavailable,
            &SourceError::PrometheusNotConfigured,
            &SourceError::PrometheusNotConfigured
        ]
    );

    let with_prometheus = tracker(&pool, Some(&url)).await;
    let report = with_prometheus
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    assert_eq!(report.changed.len(), 1, "solo el KR medible cambia");
    assert!(matches!(report.errors[1].1, SourceError::NotFinite));
    let mut conn = pool.acquire().await.unwrap();
    let krs = objectives::key_results(&mut conn, id).await.unwrap();
    assert!(krs[0].last_error.as_deref().unwrap().contains("forge"));
    assert_eq!((krs[0].current, krs[0].met), (None, false));
    assert_eq!(
        (krs[1].current, krs[1].last_error.as_deref()),
        (Some(1.0), None)
    );
    assert_eq!(krs[2].current, None);

    // Prometheus responde error: queda el texto, el valor anterior sigue.
    fake.values.lock().unwrap().remove("ok");
    with_prometheus
        .recompute(id, RecomputeTrigger::Periodic)
        .await
        .unwrap();
    let krs = objectives::key_results(&mut conn, id).await.unwrap();
    assert_eq!(krs[1].current, Some(1.0));
    assert!(
        krs[1]
            .last_error
            .as_deref()
            .unwrap()
            .contains("consulta desconocida"),
        "{:?}",
        krs[1].last_error
    );
}

/// QA D2..D4: tope del cuerpo, timeout explícito y sin redirecciones. El valor anterior queda.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hostile_prometheus_answers_are_bounded(pool: PgPool) {
    let fake = FakeProm::default();
    let url = fake.serve().await;
    // El timeout corto solo para la consulta lenta: con 500 ms para todo, armar y leer los 2 MiB
    // de "big" bajo carga vencía antes del tope y el error decía "timeout" (L-722).
    let generous = Prometheus::with_timeout(&url, Duration::from_secs(30)).unwrap();
    let short = Prometheus::with_timeout(&url, Duration::from_millis(500)).unwrap();
    let err = |e: SourceError| e.to_string();

    let big = err(generous.query("big").await.unwrap_err());
    assert!(big.contains("tope de 1048576 bytes"), "{big}");
    let slow = err(short.query("slow").await.unwrap_err());
    assert!(slow.contains("timeout"), "{slow}");
    let redirect = err(generous.query("redirect").await.unwrap_err());
    assert!(
        redirect.contains("302") && redirect.contains("redirecciones"),
        "{redirect}"
    );
    assert_eq!(
        fake.seen.lock().unwrap().len(),
        3,
        "la redirección no se siguió (ni a otro host ni de vuelta acá)"
    );
    let _ = pool;
}
