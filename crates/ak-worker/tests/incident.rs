#![forbid(unsafe_code)]
//! E12-S2 (ADR-0070) de punta a punta con el `claude` FALSO: una alerta `critical` crea el issue
//! de un rol con `[context] incident = true` y su primera corrida recibe en L2 el paquete de
//! incidente cercado, armado con un Prometheus FALSO local y guardado una vez por issue; el ledger
//! solo tiene el asiento de la corrida. Un issue que no nació de una alerta no lleva paquete.

mod common;

use std::sync::{Arc, Mutex};

use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::{PgPool, events};
use axum::Router;
use axum::extract::State;
use axum::routing::get;
use common::{app_pool, new_issue, setup, worker};
use serde_json::{Value, json};
use uuid::Uuid;

async fn emit(app: &PgPool, source: EventSource, kind: &str, subject: Subject, payload: Value) {
    let event = CanonicalEvent {
        id: EventId::from_uuid(Uuid::now_v7()),
        tenant_id: TenantId::INTERNAL,
        source,
        kind: EventKind::new(kind),
        dedupe_key: DedupeKey::new(format!("test:{}", Uuid::now_v7())),
        correlation_id: CorrelationId::from_uuid(Uuid::now_v7()),
        occurred_at: chrono::Utc::now(),
        subject,
        payload,
        raw_ref: RawRef::new("test:incident"),
    };
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &event).await.unwrap();
}

async fn fake_prometheus() -> (String, Arc<Mutex<u32>>) {
    let calls = Arc::new(Mutex::new(0));
    let app = Router::new()
        .route(
            "/api/v1/query_range",
            get(|State(calls): State<Arc<Mutex<u32>>>| async move {
                *calls.lock().unwrap() += 1;
                axum::Json(json!({"status": "success", "data": {"resultType": "matrix", "result": [
                    {"metric": {"job": "api"}, "values": [[1_760_947_200, "0.5"], [1_760_947_260, "0.9"]]}
                ]}}))
            }),
        )
        .with_state(Arc::clone(&calls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, calls)
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_first_wake_of_an_alert_issue_gets_the_incident_package(pool: PgPool) {
    let mut s = setup("success", None);
    let (url, calls) = fake_prometheus().await;
    s.config.prometheus_url = Some(url);
    std::fs::write(
        s.roles.path().join("sre.toml"),
        "name = \"sre\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         [context]\n\
         incident = true\n\
         [[profiles]]\n\
         name = \"sre-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    )
    .unwrap();
    let app = app_pool(&pool).await;
    emit(
        &app,
        EventSource::Alertmanager,
        "alert.firing",
        Subject {
            service: Some("api".to_owned()),
            env: Some("prod".to_owned()),
            fingerprint: Some("f9".to_owned()),
            ..Subject::default()
        },
        json!({
            "status": "firing", "alertname": "HighErrorRate", "severity": "critical",
            "labels": {"alertname": "HighErrorRate", "job": "api"},
            "annotations": {"summary": "5xx altos", "runbook_url": "https://runbooks.example.com/api"},
            "starts_at": chrono::Utc::now().to_rfc3339(),
            "generator_url": "http://prom/graph?g0.expr=rate%28errors%5B5m%5D%29&g0.tab=1",
        }),
    )
    .await;
    // Un issue del rol `dev`, que no nació de una alerta.
    new_issue(&pool, "Título", None, 1).await;

    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");
    let runs: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, role FROM runs ORDER BY started_at")
        .fetch_all(&pool)
        .await
        .unwrap();
    let l2_of = |role: &str| {
        let run = runs.iter().find(|(_, r)| r == role).unwrap().0;
        std::fs::read_to_string(
            ak_worker::RunPaths::new(s.workspaces.path(), ak_domain::RunId::from_uuid(run))
                .spool
                .join("l2.txt"),
        )
        .unwrap()
    };
    let sre = l2_of("sre");
    assert!(sre.contains("# Paquete de incidente"), "{sre}");
    assert!(
        sre.contains("~~~~ dato:incidente\nAlerta HighErrorRate (critical) · servicio api"),
        "{sre}"
    );
    assert!(sre.contains("Runbook: https://runbooks.example.com/api (anotación)"));
    assert!(
        sre.contains("Métricas (prometheus, `rate(errors[5m])`"),
        "{sre}"
    );
    assert!(sre.contains("primero 0.5 · mín 0.5 · máx 0.9 · último 0.9 (2 puntos)"));
    assert!(sre.contains("Errores de log: omitidos (no configurado)"));
    assert!(!l2_of("dev").contains("dato:incidente"));
    assert_eq!(*calls.lock().unwrap(), 1);

    // Guardado una vez, para el issue de la alerta, dentro del tope.
    let stored: Vec<(i32, i32)> = sqlx::query_as("SELECT tokens, build_ms FROM incident_packages")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].0 > 0 && stored[0].0 <= 4000, "{stored:?}");
    // El ledger tiene exactamente los asientos de las corridas: armar el paquete no consumió tokens.
    let from_runs: i64 = reports.iter().map(|r| r.ledger_entries as i64).sum();
    assert!(from_runs > 0);
    assert_eq!(
        common::count(&pool, "SELECT count(*) FROM ledger_entries").await,
        from_runs
    );
}

/// RH-20 (H32): el redactor del paquete de incidente incluye las credenciales estáticas
/// configuradas en el worker (`static_credentials` y `credentials_dir`), incluso si no tienen
/// un prefijo conocido por `ak_enricher::scrub`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn incident_package_redacts_static_credentials_from_env_and_dir(pool: PgPool) {
    const ENV_SECRET: &str = "valor-estatico-sin-prefijo-env-987654";
    const DIR_SECRET: &str = "valor-estatico-sin-prefijo-dir-123456";

    let mut s = setup("success", None);
    let cred_dir = tempfile::tempdir().unwrap();
    std::fs::write(cred_dir.path().join("db-ro"), format!("{DIR_SECRET}\n")).unwrap();
    s.config
        .static_credentials
        .set("AK_CRED_CUSTOM_API", ENV_SECRET);
    s.config.credentials_dir = Some(cred_dir.path().to_path_buf());
    std::fs::write(
        s.roles.path().join("sre.toml"),
        "name = \"sre\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         [context]\n\
         incident = true\n\
         [[profiles]]\n\
         name = \"sre-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    )
    .unwrap();

    let app = app_pool(&pool).await;
    emit(
        &app,
        EventSource::Alertmanager,
        "alert.firing",
        Subject {
            service: Some("api".to_owned()),
            env: Some("prod".to_owned()),
            fingerprint: Some("f-static-redaction".to_owned()),
            ..Subject::default()
        },
        json!({
            "status": "firing",
            "alertname": "LeakCheck",
            "severity": "critical",
            "labels": {"alertname": "LeakCheck", "job": "api"},
            "annotations": {
                "summary": format!("falló con {ENV_SECRET} y {DIR_SECRET}"),
                "description": format!("detalle {DIR_SECRET}"),
            },
            "starts_at": chrono::Utc::now().to_rfc3339(),
        }),
    )
    .await;

    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");

    let stored_json: Value = sqlx::query_scalar("SELECT package FROM incident_packages")
        .fetch_one(&pool)
        .await
        .unwrap();
    let serialized = stored_json.to_string();
    assert!(
        !serialized.contains(ENV_SECRET),
        "el paquete guardado no debe filtrar AK_CRED_*: {serialized}"
    );
    assert!(
        !serialized.contains(DIR_SECRET),
        "el paquete guardado no debe filtrar AK_CREDENTIALS_DIR: {serialized}"
    );

    let run_id: Uuid = sqlx::query_scalar("SELECT id FROM runs LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), ak_domain::RunId::from_uuid(run_id))
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(l2.contains("# Paquete de incidente"), "{l2}");
    assert!(
        !l2.contains(ENV_SECRET),
        "L2 no debe filtrar AK_CRED_*: {l2}"
    );
    assert!(
        !l2.contains(DIR_SECRET),
        "L2 no debe filtrar AK_CREDENTIALS_DIR: {l2}"
    );
}

/// RH-20 r2 (B2): si `AK_CREDENTIALS_DIR` tiene un archivo ilegible (no UTF-8 o mayor al tope),
/// `incident_redactor` falla cerrado: la corrida sigue sin paquete y NO persiste un paquete sin
/// redactar en `incident_packages`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn incident_package_fails_closed_when_credentials_dir_unreadable(pool: PgPool) {
    const SECRET_IN_ALERT: &str = "secreto-que-no-debe-guardarse-sin-redactar-42";

    let mut s = setup("success", None);
    let cred_dir = tempfile::tempdir().unwrap();
    // Archivo con bytes no UTF-8: debe hacer fallar cerrado a `incident_redactor`.
    std::fs::write(cred_dir.path().join("broken-cred"), [0xff, 0xfe, 0x00]).unwrap();
    s.config.credentials_dir = Some(cred_dir.path().to_path_buf());
    std::fs::write(
        s.roles.path().join("sre.toml"),
        "name = \"sre\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         [context]\n\
         incident = true\n\
         [[profiles]]\n\
         name = \"sre-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    )
    .unwrap();

    let app = app_pool(&pool).await;
    emit(
        &app,
        EventSource::Alertmanager,
        "alert.firing",
        Subject {
            service: Some("api".to_owned()),
            env: Some("prod".to_owned()),
            fingerprint: Some("f-fail-closed".to_owned()),
            ..Subject::default()
        },
        json!({
            "status": "firing",
            "alertname": "FailClosedCheck",
            "severity": "critical",
            "labels": {"alertname": "FailClosedCheck", "job": "api"},
            "annotations": {
                "summary": format!("falló con {SECRET_IN_ALERT}"),
            },
            "starts_at": chrono::Utc::now().to_rfc3339(),
        }),
    )
    .await;

    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 1, "{reports:?}");

    let stored_count: i64 = sqlx::query_scalar("SELECT count(*) FROM incident_packages")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        stored_count, 0,
        "no debe persistirse un paquete sin redactar si falla la lectura de AK_CREDENTIALS_DIR"
    );

    let run_id: Uuid = sqlx::query_scalar("SELECT id FROM runs LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let l2 = std::fs::read_to_string(
        ak_worker::RunPaths::new(s.workspaces.path(), ak_domain::RunId::from_uuid(run_id))
            .spool
            .join("l2.txt"),
    )
    .unwrap();
    assert!(!l2.contains("dato:incidente"), "{l2}");
    assert!(!l2.contains(SECRET_IN_ALERT), "{l2}");
}
