#![forbid(unsafe_code)]
//! E1-S2, E1-S3 y E1-S4 de punta a punta: request HTTP firmado → `events` en Postgres real,
//! con el pool del usuario de la aplicación (escribe solo con `append_event`).

use std::path::Path;

use ak_ingress::{
    HOOK_NONCE_HEADER, HOOK_SIGNATURE_HEADER, HOOK_TIMESTAMP_HEADER, IngressConfig, IngressState,
    sign_hmac_sha256,
};
use ak_store::PgPool;
use ak_telemetry::{CORRELATION_HEADER, Metrics, with_observability};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

const GITHUB_SECRET: &str = "gh-webhook-secret";
const GITLAB_TOKEN: &str = "gl-webhook-token";
const HOOK_SECRET: &str = "deploy-bot-secret";
const AM_TOKEN: &str = "am-token";
const GRAFANA_TOKEN: &str = "grafana-token";
const MAX_BODY: usize = 64 * 1024;

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(path),
    )
    .unwrap()
}

fn config(extra: &[(&str, &str)]) -> IngressConfig {
    let schemas = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/hooks");
    let mut vars: Vec<(String, String)> = vec![
        ("AK_GITHUB_WEBHOOK_SECRET".into(), GITHUB_SECRET.into()),
        ("AK_GITHUB_SELF_LOGINS".into(), "agentkernel[bot]".into()),
        ("AK_GITHUB_SELF_APP_IDS".into(), "777777".into()),
        ("AK_GITHUB_ALLOWED_REPOS".into(), "acme/api".into()),
        ("AK_GITLAB_WEBHOOK_TOKEN".into(), GITLAB_TOKEN.into()),
        ("AK_GITLAB_SELF_USER_IDS".into(), "4242".into()),
        ("AK_GITLAB_ALLOWED_REPOS".into(), "acme/api".into()),
        ("AK_HOOK_SECRET_DEPLOY_BOT".into(), HOOK_SECRET.into()),
        ("AK_HOOK_SCHEMAS_DIR".into(), schemas.display().to_string()),
        ("AK_ALERTMANAGER_TOKEN".into(), AM_TOKEN.into()),
        ("AK_GRAFANA_TOKEN".into(), GRAFANA_TOKEN.into()),
        ("AK_INGRESS_MAX_BODY_BYTES".into(), MAX_BODY.to_string()),
    ];
    for (k, v) in extra {
        vars.retain(|(name, _)| name != k);
        if !v.is_empty() {
            vars.push((k.to_string(), v.to_string()));
        }
    }
    IngressConfig::from_vars(vars).unwrap()
}

/// Pool que inicia sesión como la aplicación, igual que `ak-server serve`.
async fn app_pool(pool: &PgPool) -> PgPool {
    let options = ak_store::app_options_for(&pool.connect_options()).unwrap();
    ak_store::connect_with(options, 4).await.unwrap()
}

async fn app_with_metrics(pool: &PgPool, config: IngressConfig) -> (Router, Metrics) {
    let metrics = Metrics::new().unwrap();
    let state = IngressState::with_metrics(app_pool(pool).await, config, metrics.clone());
    let router = with_observability(
        Router::new().nest("/hooks", ak_ingress::router(state)),
        metrics.clone(),
    );
    (router, metrics)
}

async fn app_with(pool: &PgPool, config: IngressConfig) -> Router {
    app_with_metrics(pool, config).await.0
}

async fn app(pool: &PgPool) -> Router {
    app_with(pool, config(&[])).await
}

struct Reply {
    status: StatusCode,
    body: Value,
}

async fn send(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Reply { status, body }
}

fn github(event: &str, delivery: &str, body: &[u8], secret: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/hooks/github")
        .header("content-type", "application/json")
        .header("x-github-event", event)
        .header("x-github-delivery", delivery);
    if let Some(secret) = secret {
        request = request.header(
            "x-hub-signature-256",
            sign_hmac_sha256(secret.as_bytes(), &[body]),
        );
    }
    request.body(Body::from(body.to_vec())).unwrap()
}

async fn events(pool: &PgPool) -> Vec<(String, String, Value, Value, uuid::Uuid)> {
    sqlx::query_as(
        "SELECT kind, dedupe_key, subject, payload, correlation_id FROM events ORDER BY seq",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn gitlab(event: &str, uuid: &str, body: &[u8], token: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/hooks/gitlab")
        .header("content-type", "application/json")
        .header("x-gitlab-event", event)
        .header("x-gitlab-event-uuid", uuid);
    if let Some(token) = token {
        request = request.header("x-gitlab-token", token);
    }
    request.body(Body::from(body.to_vec())).unwrap()
}

// --- GitHub ---------------------------------------------------------------------------

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_delivery_is_stored_once(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("github/pull_request.opened.json");
    let delivery = "72d3162e-cc78-11e3-81ab-4c9367dc0958";

    let first = send(
        &app,
        github("pull_request", delivery, &body, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{:?}", first.body);
    assert_eq!(first.body["events"][0]["kind"], "pr.opened");
    assert_eq!(first.body["events"][0]["duplicate"], false);

    // Reenvío de GitHub ("Redeliver"): mismo X-GitHub-Delivery.
    let again = send(
        &app,
        github("pull_request", delivery, &body, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["events"][0]["duplicate"], true);
    assert_eq!(
        again.body["events"][0]["seq"],
        first.body["events"][0]["seq"]
    );

    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    let (kind, dedupe, subject, payload, _) = &rows[0];
    assert_eq!(kind, "pr.opened");
    assert_eq!(dedupe, &format!("github:delivery:{delivery}"));
    assert_eq!(subject, &json!({"repo": "acme/api", "pr": 42}));
    assert!(payload.get("actor").is_none());
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_agent_echo_is_stored_as_self(pool: PgPool) {
    let app = app(&pool).await;
    for (event, file) in [
        (
            "issue_comment",
            "github/issue_comment.created_by_agent.json",
        ),
        ("push", "github/push.by_agent.json"),
    ] {
        let reply = send(
            &app,
            github(
                event,
                &format!("d-{event}"),
                &fixture(file),
                Some(GITHUB_SECRET),
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::ACCEPTED);
    }
    let reply = send(
        &app,
        github(
            "check_run",
            "d-check",
            &fixture("github/check_run.completed_failure.json"),
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    let actors: Vec<(String, Value)> = events(&pool)
        .await
        .into_iter()
        .map(|(kind, _, subject, _, _)| (kind, subject["self_actor"].clone()))
        .collect();
    assert_eq!(
        actors,
        vec![
            ("pr_comment.created".into(), json!(true)),
            ("push".into(), json!(true)),
            ("check_run.completed".into(), Value::Null),
        ]
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_invalid_or_missing_signature_is_401_without_event(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("github/pull_request.opened.json");
    for request in [
        github("pull_request", "d-1", &body, Some("otro-secreto")),
        github("pull_request", "d-2", &body, None),
    ] {
        let reply = send(&app, request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"], "no autenticado");
    }
    // Firma válida de otro cuerpo.
    let mut tampered = body.clone();
    tampered.extend_from_slice(b" ");
    let mut request = github("pull_request", "d-3", &tampered, None);
    request.headers_mut().insert(
        "x-hub-signature-256",
        sign_hmac_sha256(GITHUB_SECRET.as_bytes(), &[&body])
            .parse()
            .unwrap(),
    );
    assert_eq!(send(&app, request).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_unconfigured_is_401_not_404(pool: PgPool) {
    let app = app_with(
        &pool,
        config(&[
            ("AK_GITHUB_WEBHOOK_SECRET", ""),
            ("AK_GITHUB_ALLOWED_REPOS", ""),
        ]),
    )
    .await;
    let body = fixture("github/pull_request.opened.json");
    let reply = send(
        &app,
        github("pull_request", "d-1", &body, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_malformed_requests_are_400(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("github/pull_request.opened.json");

    let mut no_event = github("pull_request", "d-1", &body, Some(GITHUB_SECRET));
    no_event.headers_mut().remove("x-github-event");
    assert_eq!(send(&app, no_event).await.status, StatusCode::BAD_REQUEST);

    let mut no_delivery = github("pull_request", "d-1", &body, Some(GITHUB_SECRET));
    no_delivery.headers_mut().remove("x-github-delivery");
    assert_eq!(
        send(&app, no_delivery).await.status,
        StatusCode::BAD_REQUEST
    );

    let garbage = b"{\"action\": \"opened\"";
    let reply = send(
        &app,
        github("pull_request", "d-2", garbage, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_ping_is_ok_without_event(pool: PgPool) {
    let app = app(&pool).await;
    let reply = send(
        &app,
        github(
            "ping",
            "d-ping",
            &fixture("github/ping.json"),
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn oversized_body_is_413_without_event(pool: PgPool) {
    let app = app(&pool).await;
    let big = vec![b'x'; MAX_BODY + 1];
    let reply = send(&app, github("push", "d-big", &big, Some(GITHUB_SECRET))).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    let reply = send(&app, hook(&big, Signed::now("nonce-big-0001"))).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn correlation_id_reaches_the_event(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("github/pull_request.opened.json");
    let uuid = "0192f0c1-0000-7000-8000-0000000000aa";
    let mut request = github("pull_request", "d-c1", &body, Some(GITHUB_SECRET));
    request
        .headers_mut()
        .insert(CORRELATION_HEADER, uuid.parse().unwrap());
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[CORRELATION_HEADER], uuid);
    let rows = events(&pool).await;
    assert_eq!(rows[0].4.to_string(), uuid);
}

fn now_ts() -> i64 {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(elapsed.as_secs()).unwrap()
}

// --- Hooks genéricos ------------------------------------------------------------------

struct Signed {
    timestamp: String,
    nonce: String,
    secret: &'static str,
    source: &'static str,
}

impl Signed {
    fn now(nonce: &str) -> Self {
        Self::at(now_ts(), nonce)
    }

    fn at(timestamp: i64, nonce: &str) -> Self {
        Self {
            timestamp: timestamp.to_string(),
            nonce: nonce.to_string(),
            secret: HOOK_SECRET,
            source: "deploy-bot",
        }
    }
}

fn hook(body: &[u8], signed: Signed) -> Request<Body> {
    let signature = sign_hmac_sha256(
        signed.secret.as_bytes(),
        &[
            signed.timestamp.as_bytes(),
            b".",
            signed.nonce.as_bytes(),
            b".",
            body,
        ],
    );
    Request::post(format!("/hooks/generic/{}", signed.source))
        .header("content-type", "application/json")
        .header(HOOK_SIGNATURE_HEADER, signature)
        .header(HOOK_TIMESTAMP_HEADER, signed.timestamp)
        .header(HOOK_NONCE_HEADER, signed.nonce)
        .body(Body::from(body.to_vec()))
        .unwrap()
}

fn deploy(result: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "kind": "deploy.finished",
        "subject": {"service": "payments-api", "env": "production"},
        "payload": {"service": "payments-api", "version": "1.4.2", "result": result},
    }))
    .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_valid_is_stored_and_nonce_reuse_is_409(pool: PgPool) {
    let app = app(&pool).await;
    let reply = send(
        &app,
        hook(&deploy("success"), Signed::now("nonce-0000-0001")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);

    let replay = send(
        &app,
        hook(&deploy("success"), Signed::now("nonce-0000-0001")),
    )
    .await;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    // El nonce cuenta aunque cambie el cuerpo.
    let other = send(
        &app,
        hook(&deploy("failure"), Signed::now("nonce-0000-0001")),
    )
    .await;
    assert_eq!(other.status, StatusCode::CONFLICT);

    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    let (kind, dedupe, subject, payload, _) = &rows[0];
    assert_eq!(kind, "deploy.finished");
    assert_eq!(dedupe, "hook:deploy-bot:nonce:nonce-0000-0001");
    assert_eq!(
        subject,
        &json!({"service": "payments-api", "env": "production"})
    );
    assert_eq!(payload["hook"], "deploy-bot");
    assert_eq!(payload["data"]["version"], "1.4.2");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_stale_timestamp_is_401_and_audited(pool: PgPool) {
    let app = app(&pool).await;
    let ten_minutes_ago = now_ts() - 600;
    let reply = send(
        &app,
        hook(
            &deploy("success"),
            Signed::at(ten_minutes_ago, "nonce-stale-01"),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    // Reenviar el mismo request viejo no agrega filas.
    let reply = send(
        &app,
        hook(
            &deploy("success"),
            Signed::at(ten_minutes_ago, "nonce-stale-01"),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let in_future = now_ts() + 600;
    let reply = send(
        &app,
        hook(&deploy("success"), Signed::at(in_future, "nonce-stale-02")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    let rows = events(&pool).await;
    assert_eq!(rows.len(), 2);
    for (kind, _, _, payload, _) in &rows {
        assert_eq!(kind, "hook.rejected");
        assert_eq!(payload["reason"], "stale");
        assert_eq!(payload["hook"], "deploy-bot");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_schema_violation_is_422_and_audited(pool: PgPool) {
    let app = app(&pool).await;
    let reply = send(
        &app,
        hook(&deploy("rolled-back"), Signed::now("nonce-schema-1")),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);

    let unknown = serde_json::to_vec(&json!({"kind": "backup.done", "payload": {}})).unwrap();
    let reply = send(&app, hook(&unknown, Signed::now("nonce-schema-2"))).await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);

    let rows = events(&pool).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, "hook.rejected");
    assert_eq!(rows[0].3["reason"], "schema");
    assert_eq!(rows[0].3["kind"], "deploy.finished");
    let errors = rows[0].3["errors"].as_array().unwrap();
    assert!(
        errors[0].as_str().unwrap().contains("/result"),
        "{errors:?}"
    );
    assert_eq!(rows[1].3["reason"], "unknown_kind");
    assert_eq!(rows[1].3["kind"], "backup.done");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_malformed_envelope_is_400_and_audited(pool: PgPool) {
    let app = app(&pool).await;
    for (nonce, body) in [
        ("nonce-bad-0001", b"no es json".to_vec()),
        (
            "nonce-bad-0002",
            serde_json::to_vec(&json!({"kind": "hook.rejected", "payload": {}})).unwrap(),
        ),
        (
            "nonce-bad-0003",
            serde_json::to_vec(&json!({"kind": "deploy.finished", "payload": {}, "extra": 1}))
                .unwrap(),
        ),
    ] {
        let reply = send(&app, hook(&body, Signed::now(nonce))).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{nonce}");
    }
    let rows = events(&pool).await;
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|r| r.0 == "hook.rejected" && r.3["reason"] == "malformed")
    );
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_authentication_failures_are_401_without_event(pool: PgPool) {
    let app = app(&pool).await;
    let body = deploy("success");

    let mut wrong_secret = Signed::now("nonce-auth-0001");
    wrong_secret.secret = "otro";
    assert_eq!(
        send(&app, hook(&body, wrong_secret)).await.status,
        StatusCode::UNAUTHORIZED
    );

    let mut unknown_source = Signed::now("nonce-auth-0002");
    unknown_source.source = "desconocida";
    assert_eq!(
        send(&app, hook(&body, unknown_source)).await.status,
        StatusCode::UNAUTHORIZED
    );

    for missing in [
        HOOK_SIGNATURE_HEADER,
        HOOK_TIMESTAMP_HEADER,
        HOOK_NONCE_HEADER,
    ] {
        let mut request = hook(&body, Signed::now("nonce-auth-0003"));
        request.headers_mut().remove(missing);
        assert_eq!(
            send(&app, request).await.status,
            StatusCode::UNAUTHORIZED,
            "{missing}"
        );
    }

    let invalid_path = Request::post("/hooks/generic/..%2Fetc")
        .body(Body::from(body.clone()))
        .unwrap();
    assert_eq!(
        send(&app, invalid_path).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn forged_self_actor_never_reaches_the_subject(pool: PgPool) {
    let app = app(&pool).await;
    // Tercero (octocat) con firma válida y campos de procedencia falsos en el cuerpo.
    let mut body: Value =
        serde_json::from_slice(&fixture("github/issue_comment.created_on_pr.json")).unwrap();
    body["actor"] = json!("self");
    body["self_actor"] = json!(true);
    body["comment"]["body"] = json!("{\"actor\":\"self\"}");
    let body = serde_json::to_vec(&body).unwrap();
    let reply = send(
        &app,
        github("issue_comment", "d-forged", &body, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);

    // Hook genérico con el campo en los datos: queda en `payload.data`, sin efecto.
    let hook_body = serde_json::to_vec(&json!({
        "kind": "deploy.finished",
        "payload": {"service": "api", "version": "1", "result": "success"},
    }))
    .unwrap();
    let mut forged: Value = serde_json::from_slice(&hook_body).unwrap();
    forged["payload"]["actor"] = json!("self");
    let reply = send(
        &app,
        hook(
            &serde_json::to_vec(&forged).unwrap(),
            Signed::now("nonce-forged-01"),
        ),
    )
    .await;
    // `additionalProperties: false` del schema lo rechaza: tampoco crea un evento propio.
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    // Y en el `subject` del hook no se acepta: `deny_unknown_fields` → 400.
    let in_subject = serde_json::to_vec(&json!({
        "kind": "deploy.finished",
        "subject": {"service": "api", "self_actor": true},
        "payload": {"service": "api", "version": "1", "result": "success"},
    }))
    .unwrap();
    let reply = send(&app, hook(&in_subject, Signed::now("nonce-forged-02"))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    let subjects: Vec<Value> = events(&pool).await.into_iter().map(|r| r.2).collect();
    assert_eq!(subjects.len(), 3);
    for subject in subjects {
        assert!(subject.get("self_actor").is_none(), "{subject}");
    }
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_with_actor_field_in_free_data_is_not_self(pool: PgPool) {
    // Un schema que admite datos libres: el campo llega al log, pero dentro de `payload.data`.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("note.added.schema.json"),
        r#"{"type": "object"}"#,
    )
    .unwrap();
    let schemas = dir.path().display().to_string();
    let app = app_with(&pool, config(&[("AK_HOOK_SCHEMAS_DIR", &schemas)])).await;
    let body = serde_json::to_vec(&json!({
        "kind": "note.added",
        "payload": {"actor": "self", "self_actor": true},
    }))
    .unwrap();
    let reply = send(&app, hook(&body, Signed::now("nonce-forged-03"))).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);
    let rows = events(&pool).await;
    assert!(rows[0].2.get("self_actor").is_none());
    assert_eq!(rows[0].3["data"]["actor"], "self");
}

// --- Alertmanager / Grafana -----------------------------------------------------------

fn alert_request(path: &str, token: &str, body: Vec<u8>) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap()
}

fn alertmanager(file: &str) -> Request<Body> {
    alert_request(
        "/hooks/alertmanager",
        AM_TOKEN,
        fixture(&format!("alerts/{file}")),
    )
}

async fn alert_rows(pool: &PgPool) -> Vec<(String, String, Value)> {
    events(pool)
        .await
        .into_iter()
        .map(|(kind, _, subject, payload, _)| {
            (
                kind,
                subject["fingerprint"].as_str().unwrap().to_string(),
                payload,
            )
        })
        .collect()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn alert_repeat_resolve_and_escalation(pool: PgPool) {
    let app = app(&pool).await;
    // El repetido y su reintento tienen que caer en el mismo minuto (clave de reintentos).
    if now_ts().rem_euclid(60) >= 55 {
        std::thread::sleep(std::time::Duration::from_secs(6));
    }

    let first = send(&app, alertmanager("alertmanager.firing_warning.json")).await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{:?}", first.body);
    // repeat_interval: Alertmanager reenvía la misma alerta.
    let repeat = send(&app, alertmanager("alertmanager.firing_warning.json")).await;
    assert_eq!(repeat.status, StatusCode::ACCEPTED);
    assert_eq!(repeat.body["events"][0]["kind"], "alert.repeated");
    // Un reintento del mismo reenvío en el mismo minuto es duplicado.
    let retry = send(&app, alertmanager("alertmanager.firing_warning.json")).await;
    assert_eq!(retry.status, StatusCode::OK);
    assert_eq!(retry.body["events"][0]["duplicate"], true);

    let critical = send(&app, alertmanager("alertmanager.firing_critical.json")).await;
    assert_eq!(critical.status, StatusCode::ACCEPTED);
    let resolved = send(&app, alertmanager("alertmanager.resolved_warning.json")).await;
    assert_eq!(resolved.status, StatusCode::ACCEPTED);

    let rows = alert_rows(&pool).await;
    let kinds: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "alert.firing",
            "alert.repeated",
            "alert.firing",
            "alert.resolved"
        ]
    );
    let fingerprint = &rows[0].1;
    assert!(
        rows.iter().all(|r| &r.1 == fingerprint),
        "fingerprint inestable: {rows:?}"
    );
    assert_eq!(rows[0].2["escalated"], false);
    assert_eq!(rows[1].2["escalated"], false);
    assert_eq!(rows[2].2["escalated"], true);
    assert_eq!(rows[2].2["severity"], "critical");
    assert_eq!(rows[3].2["escalated"], false);
    assert_eq!(rows[3].2["ends_at"], "2026-10-06T14:35:00Z");
    // El fingerprint de Alertmanager cambia con la severidad; el nuestro no.
    assert_ne!(
        rows[0].2["upstream_fingerprint"],
        rows[2].2["upstream_fingerprint"]
    );

    let subjects: Vec<Value> = events(&pool).await.into_iter().map(|r| r.2).collect();
    assert_eq!(subjects[0]["service"], "payments-api");
    assert_eq!(subjects[0]["env"], "production");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn grafana_alert_is_stored_with_its_source(pool: PgPool) {
    let app = app(&pool).await;
    let reply = send(
        &app,
        alert_request(
            "/hooks/grafana",
            GRAFANA_TOKEN,
            fixture("alerts/grafana.firing.json"),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);
    let (source, dedupe): (String, String) =
        sqlx::query_as("SELECT source::text, dedupe_key FROM events")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(source, "grafana");
    assert!(dedupe.starts_with("grafana:alert:"), "{dedupe}");
    let rows = alert_rows(&pool).await;
    assert_eq!(
        rows[0].2["dashboard_url"],
        "https://grafana.acme.dev/d/pg01?orgId=1"
    );
    assert_eq!(rows[0].2["starts_at"], "2026-10-06T12:15:00Z");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn alert_auth_and_format_errors(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("alerts/alertmanager.firing_warning.json");
    let wrong = alert_request("/hooks/alertmanager", "otro", body.clone());
    assert_eq!(send(&app, wrong).await.status, StatusCode::UNAUTHORIZED);
    // El token de Grafana no sirve para Alertmanager.
    let crossed = alert_request("/hooks/alertmanager", GRAFANA_TOKEN, body.clone());
    assert_eq!(send(&app, crossed).await.status, StatusCode::UNAUTHORIZED);
    let mut missing = alert_request("/hooks/alertmanager", AM_TOKEN, body);
    missing.headers_mut().remove("authorization");
    assert_eq!(send(&app, missing).await.status, StatusCode::UNAUTHORIZED);
    let bad = alert_request("/hooks/alertmanager", AM_TOKEN, b"{\"alerts\": 3}".to_vec());
    assert_eq!(send(&app, bad).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(count(&pool).await, 0);
}

// --- GitLab (E12-S1, ADR-0071) ---------------------------------------------------------

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_delivery_is_stored_once_and_echoes_are_self(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("gitlab/merge_request.opened.json");
    let uuid = "0f6a3b1e-5c7d-4e8f-9a0b-1c2d3e4f5a6b";
    let first = send(
        &app,
        gitlab("Merge Request Hook", uuid, &body, Some(GITLAB_TOKEN)),
    )
    .await;
    assert_eq!(first.status, StatusCode::ACCEPTED, "{:?}", first.body);
    assert_eq!(first.body["events"][0]["kind"], "pr.opened");
    let again = send(
        &app,
        gitlab("Merge Request Hook", uuid, &body, Some(GITLAB_TOKEN)),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["events"][0]["duplicate"], true);

    for (event, file, id) in [
        ("Push Hook", "gitlab/push.by_agent.json", "u-push"),
        ("Pipeline Hook", "gitlab/pipeline.failed.json", "u-pipe"),
    ] {
        let reply = send(&app, gitlab(event, id, &fixture(file), Some(GITLAB_TOKEN))).await;
        assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.body);
    }
    let rows: Vec<(String, String, Value)> = events(&pool)
        .await
        .into_iter()
        .map(|(kind, dedupe, subject, _, _)| (kind, dedupe, subject["self_actor"].clone()))
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                "pr.opened".into(),
                format!("gitlab:delivery:merge_request:{uuid}"),
                Value::Null
            ),
            (
                "push".into(),
                "gitlab:delivery:push:u-push".into(),
                json!(true)
            ),
            (
                "check_suite.completed".into(),
                "gitlab:delivery:pipeline:u-pipe".into(),
                Value::Null
            ),
        ]
    );
    let source: Vec<String> = sqlx::query_scalar("SELECT DISTINCT source::text FROM events")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(source, vec!["gitlab".to_string()]);
}

/// GitLab ≥ 17.4 manda `Idempotency-Key`, constante entre reintentos de la misma entrega: si
/// viene, manda sobre el `X-Gitlab-Event-UUID`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_idempotency_key_wins_over_the_event_uuid(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("gitlab/note.created_on_mr.json");
    for uuid in ["u-1", "u-2"] {
        let mut request = gitlab("Note Hook", uuid, &body, Some(GITLAB_TOKEN));
        request
            .headers_mut()
            .insert("idempotency-key", "idem-1".parse().unwrap());
        send(&app, request).await;
    }
    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, "gitlab:delivery:note:idem-1");
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_wrong_missing_or_repeated_token_is_401_without_event(pool: PgPool) {
    let app = app(&pool).await;
    let body = fixture("gitlab/merge_request.opened.json");
    for request in [
        gitlab("Merge Request Hook", "d-1", &body, Some("otro-token")),
        gitlab(
            "Merge Request Hook",
            "d-2",
            &body,
            Some(&format!("{GITLAB_TOKEN} ")),
        ),
        gitlab("Merge Request Hook", "d-3", &body, None),
    ] {
        let reply = send(&app, request).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"], "no autenticado");
    }
    let mut twice = gitlab("Merge Request Hook", "d-4", &body, Some(GITLAB_TOKEN));
    twice
        .headers_mut()
        .append("x-gitlab-token", "otro".parse().unwrap());
    assert_eq!(send(&app, twice).await.status, StatusCode::UNAUTHORIZED);
    // Un `Authorization: Bearer` con el token no sirve: GitLab manda el suyo.
    let mut bearer = gitlab("Merge Request Hook", "d-5", &body, None);
    bearer.headers_mut().insert(
        "authorization",
        format!("Bearer {GITLAB_TOKEN}").parse().unwrap(),
    );
    assert_eq!(send(&app, bearer).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_unconfigured_is_401_and_malformed_is_400(pool: PgPool) {
    let off = app_with(
        &pool,
        config(&[
            ("AK_GITLAB_WEBHOOK_TOKEN", ""),
            ("AK_GITLAB_ALLOWED_REPOS", ""),
        ]),
    )
    .await;
    let body = fixture("gitlab/merge_request.opened.json");
    let reply = send(
        &off,
        gitlab("Merge Request Hook", "d-1", &body, Some(GITLAB_TOKEN)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    let app = app(&pool).await;
    let mut no_uuid = gitlab("Merge Request Hook", "d-1", &body, Some(GITLAB_TOKEN));
    no_uuid.headers_mut().remove("x-gitlab-event-uuid");
    assert_eq!(send(&app, no_uuid).await.status, StatusCode::BAD_REQUEST);
    let mut no_event = gitlab("Merge Request Hook", "d-1", &body, Some(GITLAB_TOKEN));
    no_event.headers_mut().remove("x-gitlab-event");
    assert_eq!(send(&app, no_event).await.status, StatusCode::BAD_REQUEST);
    let garbage = gitlab(
        "Push Hook",
        "d-2",
        b"{\"object_kind\": \"push\"",
        Some(GITLAB_TOKEN),
    );
    assert_eq!(send(&app, garbage).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(count(&pool).await, 0);
}

// --- Repos permitidos (T-19, ADR-0023, ADR-0071) --------------------------------------

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn github_allowed_repos_filter_canonicalization_and_missing_repo(pool: PgPool) {
    let (app, metrics) =
        app_with_metrics(&pool, config(&[("AK_GITHUB_ALLOWED_REPOS", "Acme/API")])).await;

    // 1. Repo permitido con otra capitalización → evento creado con la grafía de la lista.
    let body = fixture("github/pull_request.opened.json");
    let ok = send(
        &app,
        github("pull_request", "d-ok", &body, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::ACCEPTED, "{:?}", ok.body);
    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].2["repo"], "Acme/API");

    // 2. Repo no permitido bien firmado → 200, sin evento, suma métrica (corre antes de normalizar:
    // incluso sin los campos de pull_request no da 400).
    let disallowed = serde_json::to_vec(&json!({
        "action": "opened",
        "repository": { "full_name": "other/repo" },
    }))
    .unwrap();
    let reply = send(
        &app,
        github(
            "pull_request",
            "d-disallowed",
            &disallowed,
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["events"], json!([]));
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["github", "repo_not_allowed"])
            .get(),
        1
    );

    // 2b. Evento de forma desconocida de un repo no permitido (campos con tipos inesperados) →
    // 200 y `repo_not_allowed`, nunca 400.
    let unknown_shape = serde_json::to_vec(&json!({
        "action": 123,
        "sender": "no-es-un-objeto",
        "repository": { "full_name": "other/repo", "html_url": 42 },
    }))
    .unwrap();
    let reply = send(
        &app,
        github(
            "custom_event",
            "d-unknown-shape",
            &unknown_shape,
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["events"], json!([]));
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["github", "repo_not_allowed"])
            .get(),
        2
    );

    // 3. Firma inválida de un repo no permitido → 401 igual que hoy, sin tocar la métrica.
    let bad_sig = send(
        &app,
        github(
            "pull_request",
            "d-bad-sig",
            &disallowed,
            Some("otro-secreto"),
        ),
    )
    .await;
    assert_eq!(bad_sig.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["github", "repo_not_allowed"])
            .get(),
        2
    );

    // 4. Evento sin `repository` (p. ej. `installation` u `organization`) → 200, sin evento.
    let no_repo = serde_json::to_vec(&json!({
        "action": "created",
        "installation": { "id": 1 },
    }))
    .unwrap();
    let reply = send(
        &app,
        github("installation", "d-no-repo", &no_repo, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["github", "missing_repo"])
            .get(),
        1
    );

    // 5. `ping` sin `repository` (webhook de organización o app) → 200 inocuo, sin métrica de rechazo.
    let ping_no_repo = serde_json::to_vec(&json!({ "zen": "Keep it logically awesome." })).unwrap();
    let reply = send(
        &app,
        github("ping", "d-ping-org", &ping_no_repo, Some(GITHUB_SECRET)),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["github", "missing_repo"])
            .get(),
        1
    );

    // Solo el evento del repo permitido entró a la base.
    assert_eq!(count(&pool).await, 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn gitlab_allowed_repos_subgroups_canonicalization_and_filter(pool: PgPool) {
    let (app, metrics) = app_with_metrics(
        &pool,
        config(&[("AK_GITLAB_ALLOWED_REPOS", "Acme/Platform/API")]),
    )
    .await;

    // 1. Subgrupo permitido con otra capitalización → evento creado con la grafía de la lista.
    let mut allowed: Value =
        serde_json::from_slice(&fixture("gitlab/merge_request.opened.json")).unwrap();
    allowed["project"]["path_with_namespace"] = json!("acme/platform/api");
    let allowed_bytes = serde_json::to_vec(&allowed).unwrap();
    let ok = send(
        &app,
        gitlab(
            "Merge Request Hook",
            "gl-ok",
            &allowed_bytes,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(ok.status, StatusCode::ACCEPTED, "{:?}", ok.body);
    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].2["repo"], "Acme/Platform/API");

    // 2. Repo no permitido con token válido → 200, sin evento, suma métrica (antes de normalizar).
    let disallowed = serde_json::to_vec(&json!({
        "object_kind": "merge_request",
        "project": { "id": 99, "path_with_namespace": "other/platform/api" },
    }))
    .unwrap();
    let reply = send(
        &app,
        gitlab(
            "Merge Request Hook",
            "gl-disallowed",
            &disallowed,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["events"], json!([]));
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["gitlab", "repo_not_allowed"])
            .get(),
        1
    );

    // 2b. Evento de forma desconocida de un repo no permitido (campos con tipos inesperados, sin
    // `project.id`) → 200 y `repo_not_allowed`, nunca 400.
    let unknown_shape = serde_json::to_vec(&json!({
        "object_kind": "custom_hook",
        "user": "no-es-un-objeto",
        "object_attributes": ["inesperado"],
        "project": { "path_with_namespace": "other/platform/api" },
    }))
    .unwrap();
    let reply = send(
        &app,
        gitlab(
            "Custom Hook",
            "gl-unknown-shape",
            &unknown_shape,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["events"], json!([]));
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["gitlab", "repo_not_allowed"])
            .get(),
        2
    );

    // 3. Token inválido para un repo no permitido → 401, sin tocar la métrica.
    let bad_tok = send(
        &app,
        gitlab(
            "Merge Request Hook",
            "gl-bad-tok",
            &disallowed,
            Some("otro-token"),
        ),
    )
    .await;
    assert_eq!(bad_tok.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["gitlab", "repo_not_allowed"])
            .get(),
        2
    );

    // 4. Webhook real de grupo de GitLab sin `project` ni `object_kind` (trae `event_name`) →
    // 200, sin evento, suma métrica `missing_repo`.
    let group_hook = serde_json::to_vec(&json!({
        "created_at": "2026-10-06T13:45:00Z",
        "updated_at": "2026-10-06T13:45:00Z",
        "event_name": "subgroup_create",
        "name": "payments",
        "path": "payments",
        "full_path": "acme/payments",
        "group_id": 42,
        "parent_group_id": 10,
        "parent_name": "acme",
        "parent_path": "acme",
        "parent_full_path": "acme",
    }))
    .unwrap();
    let reply = send(
        &app,
        gitlab(
            "Subgroup Hook",
            "gl-no-proj",
            &group_hook,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.body["events"], json!([]));
    assert_eq!(
        metrics
            .ingress_rejected_total
            .with_label_values(&["gitlab", "missing_repo"])
            .get(),
        1
    );

    // 5. Cuerpo sin `object_kind` ni `event_name` → 400 como antes.
    let missing_kind = serde_json::to_vec(&json!({ "name": "payments" })).unwrap();
    let reply = send(
        &app,
        gitlab(
            "Subgroup Hook",
            "gl-no-kind",
            &missing_kind,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);

    assert_eq!(count(&pool).await, 1);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn redelivering_a_rejected_delivery_after_allowing_the_repo_is_accepted(pool: PgPool) {
    let denied = app_with(
        &pool,
        config(&[
            ("AK_GITHUB_ALLOWED_REPOS", "other/repo"),
            ("AK_GITLAB_ALLOWED_REPOS", "other/repo"),
        ]),
    )
    .await;

    let gh_body = fixture("github/pull_request.opened.json");
    let gl_body = fixture("gitlab/merge_request.opened.json");

    let gh_rejected = send(
        &denied,
        github(
            "pull_request",
            "d-redeliver-gh",
            &gh_body,
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(gh_rejected.status, StatusCode::OK);
    assert_eq!(gh_rejected.body["events"], json!([]));

    let gl_rejected = send(
        &denied,
        gitlab(
            "Merge Request Hook",
            "d-redeliver-gl",
            &gl_body,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(gl_rejected.status, StatusCode::OK);
    assert_eq!(gl_rejected.body["events"], json!([]));
    assert_eq!(count(&pool).await, 0);

    // Se agrega `acme/api` a la lista y la forja reenvía la misma entrega (mismo id de entrega).
    let allowed = app_with(
        &pool,
        config(&[
            ("AK_GITHUB_ALLOWED_REPOS", "acme/api"),
            ("AK_GITLAB_ALLOWED_REPOS", "acme/api"),
        ]),
    )
    .await;

    let gh_accepted = send(
        &allowed,
        github(
            "pull_request",
            "d-redeliver-gh",
            &gh_body,
            Some(GITHUB_SECRET),
        ),
    )
    .await;
    assert_eq!(
        gh_accepted.status,
        StatusCode::ACCEPTED,
        "{:?}",
        gh_accepted.body
    );
    assert_eq!(gh_accepted.body["events"][0]["duplicate"], false);

    let gl_accepted = send(
        &allowed,
        gitlab(
            "Merge Request Hook",
            "d-redeliver-gl",
            &gl_body,
            Some(GITLAB_TOKEN),
        ),
    )
    .await;
    assert_eq!(
        gl_accepted.status,
        StatusCode::ACCEPTED,
        "{:?}",
        gl_accepted.body
    );
    assert_eq!(gl_accepted.body["events"][0]["duplicate"], false);

    assert_eq!(count(&pool).await, 2);
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hook_cannot_emit_reserved_comment_human_or_load_its_schema(pool: PgPool) {
    // Un directorio de schemas con `comment.human.schema.json` falla cerrado al arrancar.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("comment.human.schema.json"),
        r#"{"type": "object"}"#,
    )
    .unwrap();
    assert!(
        ak_ingress::SchemaRegistry::load_dir(dir.path()).is_err(),
        "no debe permitir registrar un schema para el kind reservado comment.human"
    );

    // Un hook genérico firmado que intenta emitir `comment.human` se rechaza con 400 y audita
    // `hook.rejected`, nunca inserta `comment.human` en `events`.
    let app = app(&pool).await;
    let body = serde_json::to_vec(&json!({
        "kind": "comment.human",
        "payload": {
            "issue_id": "0193a000-0000-7000-8000-000000000001",
            "role": "dev",
            "text": "suplantado",
            "mention": true,
        },
    }))
    .unwrap();
    let reply = send(&app, hook(&body, Signed::now("nonce-reserved-0001"))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);

    let rows = events(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "hook.rejected");
    assert_eq!(rows[0].3["reason"], "malformed");
    let human_comments: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'comment.human'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(human_comments, 0);
}
