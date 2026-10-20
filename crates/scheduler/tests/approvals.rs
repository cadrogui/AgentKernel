#![forbid(unsafe_code)]
//! E6-S3: saga de aprobación R3 (ADR-0047). El scheduler y las decisiones corren como la
//! aplicación; las keys las crea el rol administrativo y las funciones que nadie tiene concedidas
//! se prueban con el dueño.

mod common;

use std::time::Duration;

use ak_domain::{ApprovalId, ApprovalState, IssueId, IssueState, RiskClass, TenantId};
use ak_scheduler::{ApprovalRequest, BreakerConfig, Lease, Scheduler, WorkerId};
use ak_store::approvals::{self, Decision, DecisionInput, DecisionOutcome};
use ak_store::issues::{self, NewIssue};
use ak_store::{PgPool, StoreError, api_keys, events, runs};
use common::{ROLE, app_pool, config, event, tenant};
use serde_json::{Value, json};

const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn scheduler(app: &PgPool) -> Scheduler {
    let mut config = config(Duration::from_secs(60), Duration::from_secs(10), 10);
    config.default_breaker = BreakerConfig::disabled();
    common::scheduler(app.clone(), config)
}

fn sqlstate(err: &StoreError) -> Option<String> {
    match err {
        StoreError::Db(db) => db
            .as_database_error()
            .and_then(|d| d.code())
            .map(|c| c.into_owned()),
        _ => None,
    }
}

async fn events_of(pool: &PgPool, kind: &str) -> Vec<Value> {
    sqlx::query_scalar("SELECT payload FROM events WHERE kind = $1 ORDER BY seq")
        .bind(kind)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn issue(app: &PgPool, tenant: TenantId) -> IssueId {
    let mut conn = app.acquire().await.unwrap();
    let e = event(tenant, "check_suite.completed");
    let appended = events::append(&mut conn, &e).await.unwrap();
    issues::create(
        &mut conn,
        &NewIssue {
            tenant_id: tenant,
            objective_id: None,
            title: "rotar la política IAM".into(),
            body: String::new(),
            priority: 0,
            risk_class: RiskClass::R3,
            fingerprint: None,
            role: ROLE.into(),
            correlation_id: e.correlation_id,
            created_from_event: Some(appended.id()),
            max_attempts: 3,
            max_pending_reentries: 3,
        },
    )
    .await
    .unwrap()
    .id
}

async fn lease(scheduler: &Scheduler) -> Lease {
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("hay un job listo");
    scheduler.start_run(&lease).await.unwrap();
    lease
}

fn request(hash: &str, confirm: Option<&str>, timeout: Duration) -> ApprovalRequest {
    // Solo texto: nada de esto se ejecuta (L-078).
    ApprovalRequest {
        env: "prod".into(),
        tool: "Bash".into(),
        input: json!({ "command": "aws iam create-policy --policy-name ak" }),
        subject: "aws iam create-policy --policy-name ak".into(),
        risk_reason: "iam".into(),
        artifact_hash: hash.into(),
        confirm_text: confirm.map(str::to_owned),
        summary: json!({ "risk": "R3" }),
        timeout,
    }
}

/// Corrida que pide una acción R3: handoff escrito por el worker y cierre con la saga.
async fn awaiting(
    scheduler: &Scheduler,
    app: &PgPool,
    hash: &str,
    confirm: Option<&str>,
    timeout: Duration,
) -> (Lease, ApprovalId) {
    let lease = lease(scheduler).await;
    let mut conn = app.acquire().await.unwrap();
    runs::set_handoff(
        &mut conn,
        lease.run_id,
        &json!({ "blockers": ["acción R3 pendiente"] }),
    )
    .await
    .unwrap();
    drop(conn);
    let (finished, id) = scheduler
        .finish_awaiting_approval(&lease, &request(hash, confirm, timeout))
        .await
        .unwrap();
    assert_eq!(finished.issue, IssueState::WaitingApproval);
    (lease, id)
}

/// Key creada por el rol administrativo con un secreto conocido. Devuelve (prefijo, secreto).
async fn key(pool: &PgPool, tenant: TenantId, owner: &str, scopes: &[&str]) -> (String, String) {
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let prefix: String = sqlx::query_scalar("SELECT substr(md5(random()::text), 1, 16)")
        .fetch_one(pool)
        .await
        .unwrap();
    let secret = format!("{prefix}{prefix}{prefix}{prefix}");
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(&secret)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    api_keys::create(
        &mut conn,
        &api_keys::NewApiKey {
            tenant_id: tenant,
            prefix: prefix.clone(),
            secret_sha256: sha,
            owner: owner.into(),
            label: "test".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        },
    )
    .await
    .unwrap();
    (prefix, secret)
}

async fn decide(
    app: &PgPool,
    id: ApprovalId,
    (prefix, secret): &(String, String),
    decision: Decision,
    hash: &str,
    confirmation: Option<&str>,
) -> Result<DecisionOutcome, StoreError> {
    let mut conn = app.acquire().await.unwrap();
    approvals::decide_with_key(
        &mut conn,
        &DecisionInput {
            approval_id: id,
            prefix,
            secret,
            decision,
            artifact_hash: hash,
            confirmation,
            comment: Some("ok"),
            via: &json!({ "channel": "test" }),
        },
    )
    .await
}

async fn state_of(app: &PgPool, tenant: TenantId, id: ApprovalId) -> ApprovalState {
    let mut conn = app.acquire().await.unwrap();
    approvals::get(&mut conn, tenant, id)
        .await
        .unwrap()
        .unwrap()
        .state
}

async fn issue_state(app: &PgPool, id: IssueId) -> (IssueState, Option<String>) {
    let mut conn = app.acquire().await.unwrap();
    let issue = issues::get(&mut conn, id).await.unwrap().unwrap();
    let reason: Option<String> =
        sqlx::query_scalar("SELECT block_reason::text FROM issues WHERE id = $1")
            .bind(id.as_uuid())
            .fetch_one(app)
            .await
            .unwrap();
    (issue.state, reason)
}

async fn credential_valid(pool: &PgPool, approval: ApprovalId, run: ak_domain::RunId) -> bool {
    sqlx::query_scalar("SELECT credential_approval_is_valid($1, $2)")
        .bind(approval.as_uuid())
        .bind(run.as_uuid())
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Criterio 1: al crearse el pedido, la corrida ya terminó (`finished`, `awaiting_approval`) con
/// handoff, el issue espera y nadie despierta hasta la decisión (sin asientos ni jobs nuevos).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_request_exists_only_after_the_run_finished_with_a_handoff(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let (lease, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;

    let (state, outcome, handoff): (String, String, Option<Value>) =
        sqlx::query_as("SELECT state::text, outcome::text, handoff FROM runs WHERE id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), outcome.as_str()),
        ("finished", "awaiting_approval")
    );
    assert!(handoff.is_some());
    let (requested_at, ended_at): (chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>) =
        sqlx::query_as(
            "SELECT a.requested_at, r.ended_at FROM approvals a JOIN runs r ON r.id = a.run_id
             WHERE a.id = $1",
        )
        .bind(id.as_uuid())
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(requested_at >= ended_at);
    assert_eq!(
        issue_state(&app, issue_id).await.0,
        IssueState::WaitingApproval
    );
    assert_eq!(state_of(&app, t, id).await, ApprovalState::Requested);

    let requested = events_of(&pool, "approval.requested").await;
    assert_eq!(requested.len(), 1);
    assert_eq!(requested[0]["approval_id"], id.as_uuid().to_string());
    assert_eq!(requested[0]["issue_id"], issue_id.as_uuid().to_string());
    assert_eq!(requested[0]["artifact_hash"], HASH);
    assert_eq!(
        requested[0]["command"],
        "aws iam create-policy --policy-name ak"
    );
    assert_eq!(requested[0]["risk_reason"], "iam");
    assert_eq!(requested[0]["requires_confirmation"], false);

    // Esperar no gasta: ningún job nuevo ni asiento.
    assert!(s.schedule_actionable().await.unwrap().is_empty());
    assert_eq!(common::count(&pool, "ledger_entries").await, 0);
    assert_eq!(s.metrics().wakes_idle_total.get(), 0);
}

/// Sin handoff la base no acepta el pedido y la transacción entera vuelve atrás: el job sigue
/// arrendado y el issue no queda esperando una aprobación que no existe.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn without_a_handoff_there_is_no_request_and_nothing_moves(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let issue_id = issue(&app, tenant()).await;
    let lease = lease(&s).await;
    let err = s
        .finish_awaiting_approval(&lease, &request(HASH, None, Duration::from_secs(60)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("handoff"), "{err}");
    assert_eq!(issue_state(&app, issue_id).await.0, IssueState::Leased);
    assert_eq!(common::count(&pool, "approvals").await, 0);
}

/// Aprobar con el secreto de una key `approve` y el hash pedido: el humano es el dueño de la
/// key, el issue vuelve a la cola con `approval_granted` (wake en frío) y la credencial R3 vale
/// solo para una corrida posterior del mismo issue.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_human_approval_requeues_cold_and_authorizes_credentials(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let (first, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    let ana = key(&pool, t, "ana", &["read", "approve"]).await;

    assert_eq!(
        decide(&app, id, &ana, Decision::Approve, HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::Approved
    );
    assert_eq!(state_of(&app, t, id).await, ApprovalState::Approved);
    let requeue: Option<String> =
        sqlx::query_scalar("SELECT requeue_reason::text FROM issues WHERE id = $1")
            .bind(issue_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(requeue.as_deref(), Some("approval_granted"));
    let granted = events_of(&pool, "approval.granted").await;
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0]["human"], "ana");
    assert_eq!(granted[0]["key_prefix"], ana.0.as_str());
    assert_eq!(granted[0]["via"]["channel"], "test");

    // La corrida que pidió no puede usarla; la del wake siguiente, solo después de reclamarla
    // (un solo uso, ADR-0062).
    assert!(!credential_valid(&pool, id, first.run_id).await);
    let usable = {
        let mut conn = app.acquire().await.unwrap();
        approvals::usable_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
    };
    assert_eq!(usable.len(), 1);
    assert_eq!(usable[0].artifact_hash, HASH);
    let second = lease(&s).await;
    assert_eq!(second.issue_id, issue_id);
    assert!(!credential_valid(&pool, id, second.run_id).await);
    let claimed = {
        let mut conn = app.acquire().await.unwrap();
        approvals::claim_for_run(&mut conn, second.run_id)
            .await
            .unwrap()
    };
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].state, ApprovalState::Consumed);
    assert_eq!(claimed[0].consumed_run_id, Some(second.run_id));
    assert!(credential_valid(&pool, id, second.run_id).await);
    let consumed = events_of(&pool, "approval.consumed").await;
    assert_eq!(consumed.len(), 1);
    assert_eq!(
        consumed[0]["consumed_run_id"],
        second.run_id.as_uuid().to_string()
    );
    // Ya no queda nada para otro wake.
    let mut conn = app.acquire().await.unwrap();
    assert!(
        approvals::usable_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        approvals::claim_for_run(&mut conn, second.run_id)
            .await
            .unwrap()
            .is_empty()
    );
    drop(conn);
    // Una corrida de otro issue, no.
    issue(&app, t).await;
    let other = lease(&s).await;
    assert_ne!(other.issue_id, issue_id);
    assert!(!credential_valid(&pool, id, other.run_id).await);
    // Decidir dos veces no cambia nada.
    assert_eq!(
        decide(&app, id, &ana, Decision::Reject, HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::NotRequested
    );
}

/// Criterio 4: identidades no autorizadas. Sin el secreto (aun con el prefijo de la key de un
/// humano) la base responde 42501; con una key sin `approve` queda auditado; el hash equivocado
/// no decide; una key de otro tenant no ve la aprobación.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn unauthorized_attempts_are_refused_and_audited(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let (_, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    let ana = key(&pool, t, "ana", &["read", "approve"]).await;
    let bot = key(&pool, t, "slack-bot", &["read", "operate"]).await;
    let stranger = key(&pool, tenant(), "eve", &["approve"]).await;

    // La app conoce prefijo, owner y hash del secreto de Ana (SELECT sobre api_keys), no el
    // secreto. Con el hash como "secreto" tampoco.
    let stored: String = sqlx::query_scalar("SELECT secret_sha256 FROM api_keys WHERE prefix = $1")
        .bind(&ana.0)
        .fetch_one(&app)
        .await
        .unwrap();
    for secret in [String::new(), "x".repeat(64), stored] {
        let err = decide(
            &app,
            id,
            &(ana.0.clone(), secret),
            Decision::Approve,
            HASH,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    }
    // Key válida sin `approve`: rechazada y auditada.
    assert_eq!(
        decide(&app, id, &bot, Decision::Approve, HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::Forbidden
    );
    let denied = events_of(&pool, "approval.decision_denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["reason"], "missing_scope");
    assert_eq!(denied[0]["human"], "slack-bot");
    // Otro tenant: no existe.
    let err = decide(&app, id, &stranger, Decision::Approve, HASH, None)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("P0002"), "{err}");
    // Hash distinto: no decide.
    assert_eq!(
        decide(&app, id, &ana, Decision::Approve, OTHER_HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::HashMismatch
    );
    assert_eq!(state_of(&app, t, id).await, ApprovalState::Requested);
    assert_eq!(
        issue_state(&app, issue_id).await.0,
        IssueState::WaitingApproval
    );
    assert!(events_of(&pool, "approval.granted").await.is_empty());
}

/// Un agente (o un proceso con la URL de la app) no puede saltarse la saga: ni mover el issue
/// fuera de `waiting_approval`, ni escribir `approvals`, ni llamar a la validez de credenciales.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_app_cannot_approve_by_itself(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let (lease, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;

    let mut conn = app.acquire().await.unwrap();
    let err = issues::apply(&mut conn, issue_id, ak_domain::IssueEvent::ApprovalGranted)
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)), "{err}");
    for sql in [
        "UPDATE issues SET state = 'queued', requeue_reason = 'approval_granted' WHERE id = $1",
        "UPDATE issues SET state = 'blocked', block_reason = 'approval_denied' WHERE id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(issue_id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "42501", "{sql}: {err}");
    }
    for sql in [
        "UPDATE approvals SET state = 'approved' WHERE id = $1",
        "DELETE FROM approvals WHERE id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "42501", "{sql}: {err}");
    }
    let err = sqlx::query("SELECT credential_approval_is_valid($1, $2)")
        .bind(id.as_uuid())
        .bind(lease.run_id.as_uuid())
        .execute(&mut *conn)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|d| d.code()).unwrap(),
        "42501"
    );
    // Un segundo pedido para la misma corrida tampoco (uno por corrida).
    let err = approvals::request(
        &mut conn,
        &approvals::NewRequest {
            id: ApprovalId::from_uuid(uuid::Uuid::new_v4()),
            run_id: lease.run_id,
            env: "prod",
            tool: "Bash",
            input: &json!({}),
            subject: "x",
            risk_reason: "iam",
            artifact_hash: OTHER_HASH,
            confirm_text: None,
            summary: &json!({}),
            timeout_secs: 60,
        },
    )
    .await
    .unwrap_err();
    assert!(sqlstate(&err).is_some(), "{err}");
    assert_eq!(state_of(&app, t, id).await, ApprovalState::Requested);
}

/// La guarda vale también para el dueño (L-067): ni volver atrás, ni vencer antes de tiempo,
/// ni cambiar el artefacto pedido.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_guard_holds_even_for_the_owner(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    issue(&app, tenant()).await;
    let (_, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    for (sql, code) in [
        (
            "UPDATE approvals SET state = 'expired' WHERE id = $1",
            "23514",
        ),
        (
            "UPDATE approvals SET artifact_hash = repeat('c', 64) WHERE id = $1",
            "42501",
        ),
        (
            "UPDATE approvals SET state = 'approved', decided_at = now(), decided_by = 'x',
                decided_key_id = gen_random_uuid(), decision = 'approve',
                use_by = now() + interval '1 hour', expires_at = now() + interval '1 day'
             WHERE id = $1",
            "42501",
        ),
        ("DELETE FROM approvals WHERE id = $1", "42501"),
    ] {
        let err = sqlx::query(sql)
            .bind(id.as_uuid())
            .execute(&pool)
            .await
            .unwrap_err();
        assert_eq!(
            err.as_database_error().and_then(|d| d.code()).unwrap(),
            code,
            "{sql}: {err}"
        );
    }
}

/// Rechazar (o pedir cambios) bloquea el issue con `approval_denied`.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn rejecting_or_asking_for_changes_blocks_the_issue(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let ana = key(&pool, t, "ana", &["approve"]).await;
    for decision in [Decision::Reject, Decision::ChangesRequested] {
        let issue_id = issue(&app, t).await;
        let (_, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
        assert_eq!(
            decide(&app, id, &ana, decision, HASH, None).await.unwrap(),
            DecisionOutcome::Rejected
        );
        assert_eq!(
            issue_state(&app, issue_id).await,
            (IssueState::Blocked, Some("approval_denied".to_owned()))
        );
        assert_eq!(state_of(&app, t, id).await, ApprovalState::Rejected);
    }
    let rejected = events_of(&pool, "approval.rejected").await;
    let decisions: Vec<&str> = rejected
        .iter()
        .map(|e| e["decision"].as_str().unwrap())
        .collect();
    assert_eq!(decisions, ["reject", "changes_requested"]);
}

/// Criterio 3: sin respuesta tras el timeout, `expired` (equivale a rechazo) y el issue a
/// `blocked`; una decisión que llega tarde no aprueba nada.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn an_unanswered_request_expires_into_a_rejection(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let first_issue = issue(&app, t).await;
    let (_, swept) = awaiting(&s, &app, HASH, None, Duration::from_secs(1)).await;
    let second_issue = issue(&app, t).await;
    let (_, late) = awaiting(&s, &app, HASH, None, Duration::from_secs(1)).await;
    assert!(s.expire_approvals().await.unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // La decisión que llega después del plazo vence la solicitud en ese momento.
    assert_eq!(
        decide(&app, late, &ana, Decision::Approve, HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::Expired
    );
    let expired = s.expire_approvals().await.unwrap();
    assert_eq!(expired, vec![swept]);
    for (issue_id, id) in [(first_issue, swept), (second_issue, late)] {
        assert_eq!(state_of(&app, t, id).await, ApprovalState::Expired);
        assert_eq!(
            issue_state(&app, issue_id).await,
            (IssueState::Blocked, Some("approval_denied".to_owned()))
        );
    }
    assert_eq!(events_of(&pool, "approval.expired").await.len(), 2);
    assert!(events_of(&pool, "approval.granted").await.is_empty());
    assert_eq!(
        decide(&app, swept, &ana, Decision::Approve, HASH, None)
            .await
            .unwrap(),
        DecisionOutcome::NotRequested
    );
    assert_eq!(s.metrics().approvals_pending_age_seconds.get(), 0.0);
}

/// Criterio 2: con una aprobación vigente, un plan con otro hash pide de nuevo y la anterior
/// pasa a `superseded` (deja de autorizar credenciales).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn a_changed_plan_supersedes_the_approval(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let (_, first) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    decide(&app, first, &ana, Decision::Approve, HASH, None)
        .await
        .unwrap();
    // El wake aprobado intenta otra cosa: el PEP vuelve a pedir, con otro hash.
    let (wake, second) = awaiting(&s, &app, OTHER_HASH, None, Duration::from_secs(600)).await;
    assert_eq!(wake.issue_id, issue_id);
    assert_eq!(state_of(&app, t, first).await, ApprovalState::Superseded);
    assert_eq!(state_of(&app, t, second).await, ApprovalState::Requested);
    let superseded = events_of(&pool, "approval.superseded").await;
    assert_eq!(superseded.len(), 1);
    assert_eq!(superseded[0]["approval_id"], first.as_uuid().to_string());
    assert_eq!(superseded[0]["superseded_by"], second.as_uuid().to_string());
    assert_eq!(superseded[0]["new_artifact_hash"], OTHER_HASH);
    assert!(!credential_valid(&pool, first, wake.run_id).await);
    let mut conn = app.acquire().await.unwrap();
    assert!(
        approvals::usable_for_issue(&mut conn, issue_id)
            .await
            .unwrap()
            .is_empty()
    );
}

/// H21 D2 (ADR-0062): una aprobación es de un solo uso. El wake aprobado la consume; si vuelve a
/// intentar la misma acción (mismo hash), hace falta una aprobación nueva, y la consumida no se
/// reemplaza ni revive.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn the_same_hash_after_use_needs_a_new_approval(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let (_, first) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    decide(&app, first, &ana, Decision::Approve, HASH, None)
        .await
        .unwrap();
    let wake = lease(&s).await;
    let mut conn = app.acquire().await.unwrap();
    let claimed = approvals::claim_for_run(&mut conn, wake.run_id)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    runs::set_handoff(&mut conn, wake.run_id, &json!({ "blockers": ["otra vez"] }))
        .await
        .unwrap();
    drop(conn);
    let (_, second) = s
        .finish_awaiting_approval(&wake, &request(HASH, None, Duration::from_secs(600)))
        .await
        .unwrap();
    assert_ne!(second, first);
    assert_eq!(state_of(&app, t, first).await, ApprovalState::Consumed);
    assert_eq!(state_of(&app, t, second).await, ApprovalState::Requested);
    assert!(events_of(&pool, "approval.superseded").await.is_empty());
    assert_eq!(
        issue_state(&app, issue_id).await.0,
        IssueState::WaitingApproval
    );
    // Hasta que un humano decida, la corrida siguiente no tiene nada que reclamar.
    assert!(!credential_valid(&pool, first, wake.run_id).await);
}

/// E7-S2: una destrucción de datos se aprueba solo tipeando el recurso; la base lo verifica.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn data_destruction_needs_the_typed_resource(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    issue(&app, t).await;
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let (_, id) = awaiting(
        &s,
        &app,
        HASH,
        Some("aws_db_instance.orders"),
        Duration::from_secs(600),
    )
    .await;
    assert_eq!(
        events_of(&pool, "approval.requested").await[0]["resource"],
        "aws_db_instance.orders"
    );
    for typed in [
        None,
        Some("aws_db_instance.order"),
        Some("AWS_DB_INSTANCE.ORDERS"),
    ] {
        assert_eq!(
            decide(&app, id, &ana, Decision::Approve, HASH, typed)
                .await
                .unwrap(),
            DecisionOutcome::ConfirmationMismatch,
            "{typed:?}"
        );
    }
    assert_eq!(
        decide(
            &app,
            id,
            &ana,
            Decision::Approve,
            HASH,
            Some("aws_db_instance.orders")
        )
        .await
        .unwrap(),
        DecisionOutcome::Approved
    );
}

/// QA de E6-S3: una key `approve` revocada ya no prueba a nadie, y la app no puede llamar a las
/// piezas internas de la saga (eventos, vencimiento forzado, el núcleo del log).
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn qa_revoked_keys_and_internal_functions_cannot_decide(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let s = scheduler(&app);
    let t = tenant();
    let issue_id = issue(&app, t).await;
    let (_, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(600)).await;
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let mut conn = admin.acquire().await.unwrap();
    assert!(api_keys::revoke(&mut conn, &ana.0, "qa").await.unwrap());
    drop(conn);
    let err = decide(&app, id, &ana, Decision::Approve, HASH, None)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");

    let mut conn = app.acquire().await.unwrap();
    for sql in [
        "SELECT approval_event(a, 'approval.granted', '{}'::jsonb) FROM approvals a WHERE a.id = $1",
        "SELECT approval_expire_locked(a) FROM approvals a WHERE a.id = $1",
    ] {
        let err = sqlx::query(sql)
            .bind(id.as_uuid())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        let code = err.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "42501", "{sql}: {err}");
    }
    assert_eq!(state_of(&app, t, id).await, ApprovalState::Requested);
    assert_eq!(
        issue_state(&app, issue_id).await.0,
        IssueState::WaitingApproval
    );
    assert!(events_of(&pool, "approval.granted").await.is_empty());
}

/// QA de E6-S3: aprobar y vencer a la vez, en los dos órdenes. Pasado el plazo, nunca queda
/// `approved`: un solo estado final (`expired`) y el issue bloqueado.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn qa_approving_and_expiring_at_once_never_approves_late(pool: PgPool) {
    let app = app_pool(&pool, 8).await;
    let s = scheduler(&app);
    let t = tenant();
    let ana = key(&pool, t, "ana", &["approve"]).await;
    let mut pending = Vec::new();
    for _ in 0..6 {
        let issue_id = issue(&app, t).await;
        let (_, id) = awaiting(&s, &app, HASH, None, Duration::from_secs(1)).await;
        pending.push((issue_id, id));
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    for (i, (issue_id, id)) in pending.into_iter().enumerate() {
        let decide_fut = decide(&app, id, &ana, Decision::Approve, HASH, None);
        let expire_fut = s.expire_approvals();
        let (decided, expired) = if i % 2 == 0 {
            tokio::join!(decide_fut, expire_fut)
        } else {
            let (e, d) = tokio::join!(expire_fut, decide_fut);
            (d, e)
        };
        let decided = decided.unwrap();
        assert!(
            matches!(
                decided,
                DecisionOutcome::Expired | DecisionOutcome::NotRequested
            ),
            "{decided:?}"
        );
        expired.unwrap();
        assert_eq!(state_of(&app, t, id).await, ApprovalState::Expired);
        assert_eq!(
            issue_state(&app, issue_id).await,
            (IssueState::Blocked, Some("approval_denied".to_owned()))
        );
    }
    assert!(events_of(&pool, "approval.granted").await.is_empty());
    assert_eq!(events_of(&pool, "approval.expired").await.len(), 6);
}
