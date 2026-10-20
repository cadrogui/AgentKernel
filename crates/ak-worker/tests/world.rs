#![forbid(unsafe_code)]
//! E12-S5 (ADR-0067) de punta a punta con el `claude` FALSO (escenario `declared`): un rol con
//! `[context] world = true` recibe en L2 el extracto del modelo del mundo del servicio del issue
//! y sus `AK-WORLD-ASSERT` quedan en el log (válidos como `world.asserted`, inválidos como
//! `world.assert_rejected` con el motivo); un rol sin el flag no ve el extracto y sus líneas se
//! rechazan con `disabled`.

mod common;

use ak_domain::world::{NodeKind, NodeRef, Rel};
use ak_domain::{
    CanonicalEvent, CorrelationId, DedupeKey, EventId, EventKind, EventSource, RawRef, Subject,
    TenantId,
};
use ak_store::{PgPool, bus, events};
use common::{Setup, app_pool, new_issue, setup, worker};
use serde_json::{Value, json};
use uuid::Uuid;

const RESULT: &str = r#"Listo.\nAK-WORLD-ASSERT: {\"fact\":\"depends_on\",\"service\":\"api\",\"on\":\"db\"}\nAK-WORLD-ASSERT: {\"fact\":\"deploy\",\"service\":\"api\"}\nAK-STATUS: done — revisado"#;

fn declared() -> Setup {
    let mut s = setup("declared", None);
    s.config.agent_env = s.config.agent_env.clone().with("FAKE_RESULT_TEXT", RESULT);
    s.config.allowed_env.push("FAKE_RESULT_TEXT".to_owned());
    std::fs::write(
        s.roles.path().join("sre.toml"),
        "name = \"sre\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         [context]\n\
         world = true\n\
         [[profiles]]\n\
         name = \"sre-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n",
    )
    .unwrap();
    s
}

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
        raw_ref: RawRef::new("test:world"),
    };
    let mut conn = app.acquire().await.unwrap();
    events::append(&mut conn, &event).await.unwrap();
}

async fn payloads(pool: &PgPool, kind: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_world_role_reads_the_graph_and_asserts_validated_facts(pool: PgPool) {
    let s = declared();
    let app = app_pool(&pool).await;
    // Lo que ya sabe la plataforma de `api`: un deploy sano, proyectado por el consumidor.
    emit(
        &app,
        EventSource::Internal,
        "deploy.healthy",
        Subject::default(),
        json!({"run_id": Uuid::now_v7(), "verifier": "canary", "platform": "kubernetes",
               "namespace": "prod", "deployment": "api", "outcome": "healthy",
               "pinned_revision": 6, "deployed_revision": 7}),
    )
    .await;
    bus::catch_up(&app, &ak_worldmodel::WorldConsumer, 50)
        .await
        .unwrap();
    // Una alerta crítica de `api` crea el issue del rol `sre` (router de referencia).
    emit(
        &app,
        EventSource::Alertmanager,
        "alert.firing",
        Subject {
            service: Some("api".to_owned()),
            fingerprint: Some("f9".to_owned()),
            ..Subject::default()
        },
        json!({"alertname": "Down", "severity": "critical", "summary": "sin respuesta"}),
    )
    .await;
    // Un issue del rol `dev`, sin el flag.
    new_issue(&pool, "Título", None, 1).await;

    let mut w = worker(&pool, s.config.clone()).await;
    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");
    let l2_of = |run: ak_domain::RunId| {
        std::fs::read_to_string(
            ak_worker::RunPaths::new(s.workspaces.path(), run)
                .spool
                .join("l2.txt"),
        )
        .unwrap()
    };
    let roles: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, role FROM runs ORDER BY started_at")
            .fetch_all(&pool)
            .await
            .unwrap();
    let sre_run = roles.iter().find(|(_, r)| r == "sre").unwrap().0;
    let dev_run = roles.iter().find(|(_, r)| r == "dev").unwrap().0;
    let sre_l2 = l2_of(ak_domain::RunId::from_uuid(sre_run));
    assert!(
        sre_l2.contains("~~~~ dato:mundo\nServicio api:"),
        "{sre_l2}"
    );
    assert!(
        sre_l2.contains("- último deploy sano: healthy rev 7 en prod"),
        "{sre_l2}"
    );
    assert!(!l2_of(ak_domain::RunId::from_uuid(dev_run)).contains("dato:mundo"));

    let asserted = payloads(&pool, "world.asserted").await;
    assert_eq!(asserted.len(), 1, "{asserted:?}");
    assert_eq!(asserted[0]["run_id"], sre_run.to_string());
    assert_eq!(asserted[0]["role"], "sre");
    assert_eq!(
        asserted[0]["fact"],
        json!({"fact": "depends_on", "service": "api", "on": "db"})
    );
    let mut rejected: Vec<(String, String, i64)> = payloads(&pool, "world.assert_rejected")
        .await
        .iter()
        .map(|p| {
            (
                p["role"].as_str().unwrap().to_owned(),
                p["reason"].as_str().unwrap().to_owned(),
                p["index"].as_i64().unwrap(),
            )
        })
        .collect();
    rejected.sort();
    assert_eq!(
        rejected,
        [
            ("dev".to_owned(), "disabled".to_owned(), 1),
            ("dev".to_owned(), "disabled".to_owned(), 2),
            ("sre".to_owned(), "schema".to_owned(), 2),
        ]
    );
    // El rechazo no lleva el contenido de la línea.
    assert!(
        payloads(&pool, "world.assert_rejected")
            .await
            .iter()
            .all(|p| p.get("fact").is_none() && !p.to_string().contains("deploy"))
    );

    // El consumidor proyecta el hecho afirmado, con su procedencia.
    bus::catch_up(&app, &ak_worldmodel::WorldConsumer, 50)
        .await
        .unwrap();
    let mut conn = app.acquire().await.unwrap();
    let edges = ak_store::worldmodel::edges_of(
        &mut conn,
        TenantId::INTERNAL,
        &NodeRef::new(NodeKind::Service, "db"),
        &[],
        10,
    )
    .await
    .unwrap();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].rel, Rel::DependsOn);
    assert_eq!(edges[0].provenance.via, "world.asserted");
    // Ningún evento `world.*` creó trabajo: el router los ignora.
    assert_eq!(common::count(&pool, "SELECT count(*) FROM issues").await, 2);
}
