#![forbid(unsafe_code)]
//! Contrato SQL y del scheduler para `block_verification_secret_detected` (T-14, ADR-0074 §5.2):
//! una sola transacción (lease consumido, veredicto, bloqueo `secret_detected`, `runs.progressed`,
//! evento `repo.secret_detected`), guarda que impide a la app fijar `secret_detected` por fuera,
//! no disparo del breaker y reapertura humana.

mod common;

use std::time::Duration;

use ak_domain::{IssueEvent, IssueId, IssueState, RiskClass, TenantId};
use ak_scheduler::{JobOutcome, SchedulerError, WorkerId};
use ak_store::issue_events::{self, Action, Attach, Severity};
use ak_store::issues::{self, BlockReason, NewIssue};
use ak_store::{PgPool, api_keys, events, verifications};
use common::{app_pool, config, event};
use serde_json::json;
use uuid::Uuid;

const ROLE: &str = "dev";

fn tenant() -> TenantId {
    TenantId::from_uuid(Uuid::now_v7())
}

async fn new_issue(
    pool: &PgPool,
    tenant_id: TenantId,
    role: &str,
    severity: Severity,
    human_mention: bool,
) -> IssueId {
    let mut conn = pool.acquire().await.unwrap();
    let ev = event(tenant_id, "alert.firing");
    let appended = events::append(&mut conn, &ev).await.unwrap();
    let issue = issues::create(
        &mut conn,
        &NewIssue {
            tenant_id,
            objective_id: None,
            title: format!("{role}-{severity:?}-{human_mention}"),
            body: String::new(),
            priority: 50,
            risk_class: RiskClass::R1,
            fingerprint: None,
            role: role.to_owned(),
            max_attempts: 3,
            max_pending_reentries: 3,
            correlation_id: ev.correlation_id,
            created_from_event: Some(appended.id()),
        },
    )
    .await
    .unwrap();
    issue_events::attach(
        &mut conn,
        &Attach {
            issue_id: issue.id,
            event_id: appended.id(),
            action: Action::Create,
            rule: "r".into(),
            coalesce_key: None,
            window_secs: 0,
            summary: json!({}),
            severity,
            human_mention,
        },
    )
    .await
    .unwrap();
    issue.id
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn block_verification_secret_detected_contract_guards_breaker_and_reopen(pool: PgPool) {
    let app = app_pool(&pool, 4).await;
    let t = tenant();
    let mut cfg = config(Duration::from_secs(60), Duration::from_secs(10), 3);
    // Breaker muy agresivo para comprobar que `secret_detected` NO lo dispara.
    cfg.default_breaker.issue_no_progress_runs = Some(1);
    cfg.default_breaker.issue_consecutive_failures = Some(1);
    cfg.default_breaker.role_consecutive_failures = Some(1);
    let scheduler = common::scheduler(app.clone(), cfg);

    let issue_id = new_issue(&app, t, ROLE, Severity::Normal, false).await;
    scheduler.schedule_actionable().await.unwrap();
    let lease = scheduler
        .checkout(&WorkerId::new("w"))
        .await
        .unwrap()
        .expect("job listo");
    scheduler.start_run(&lease).await.unwrap();
    let finished = scheduler
        .finish(&lease, JobOutcome::Completed)
        .await
        .unwrap();
    assert_eq!(finished.issue, IssueState::Verifying);

    // 1. La app NO puede fijar `block_reason = 'secret_detected'` directamente en SQL (42501).
    let err = sqlx::query(
        "UPDATE issues SET state = 'blocked', block_reason = 'secret_detected' WHERE id = $1",
    )
    .bind(issue_id.as_uuid())
    .execute(&app)
    .await
    .unwrap_err();
    let code = err
        .as_database_error()
        .and_then(|e| e.code())
        .map(std::borrow::Cow::into_owned);
    assert_eq!(code.as_deref(), Some("42501"), "{err}");

    // 2. `issues::apply(Verifying, IssueEvent::Block)` se rechaza en Rust.
    {
        let mut conn = app.acquire().await.unwrap();
        let err = issues::apply(&mut conn, issue_id, IssueEvent::Block)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("block_for_secret_detected"),
            "{err}"
        );
    }

    // 3. Validaciones de entrada antes de tocar la base.
    let bad_verdict = json!({"passed": true, "checks": []});
    let err = scheduler
        .block_verification_secret_detected(
            lease.run_id,
            issue_id,
            &bad_verdict,
            "acme/api",
            &["github_token".to_owned()],
            1,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SchedulerError::Store(_)), "{err:?}");

    let good_verdict = json!({
        "passed": false,
        "checks": [{
            "name": "secret_scan",
            "kind": "secret_scan",
            "passed": false,
            "reason": "secret_detected",
            "evidence": {
                "repo": "acme/api",
                "branch": format!("ak/issue-{issue_id}"),
                "classes": ["github_token"],
                "total_findings": 2,
                "truncated": false,
                "findings": []
            }
        }]
    });
    for bad_repo in ["", "acme/#evil", "repo con espacios", "a\nb"] {
        let err = scheduler
            .block_verification_secret_detected(
                lease.run_id,
                issue_id,
                &good_verdict,
                bad_repo,
                &["github_token".to_owned()],
                1,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, SchedulerError::InvalidArgument { field: "repo", .. }),
            "{bad_repo}: {err:?}"
        );
    }
    let err = scheduler
        .block_verification_secret_detected(
            lease.run_id,
            issue_id,
            &good_verdict,
            "acme/api",
            &[],
            1,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SchedulerError::InvalidArgument {
                field: "classes",
                ..
            }
        ),
        "{err:?}"
    );
    let err = scheduler
        .block_verification_secret_detected(
            lease.run_id,
            issue_id,
            &good_verdict,
            "acme/api",
            &["github_token".to_owned()],
            0,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SchedulerError::InvalidArgument {
                field: "total_findings",
                ..
            }
        ),
        "{err:?}"
    );

    // 4. Llamada válida: consume lease, guarda veredicto, bloquea el issue, fija progressed = false
    //    y emite `repo.secret_detected` en una sola transacción.
    let state = scheduler
        .block_verification_secret_detected(
            lease.run_id,
            issue_id,
            &good_verdict,
            "acme/api",
            &["github_token".to_owned()],
            2,
        )
        .await
        .unwrap();
    assert_eq!(state, IssueState::Blocked);

    // Lease consumido.
    let leases_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verification_leases WHERE run_id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(leases_left, 0);

    // Una segunda llamada falla con `VerificationLost`.
    let err = scheduler
        .block_verification_secret_detected(
            lease.run_id,
            issue_id,
            &good_verdict,
            "acme/api",
            &["github_token".to_owned()],
            2,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SchedulerError::VerificationLost { .. }),
        "{err:?}"
    );

    // Issue en `blocked` con `secret_detected`.
    let mut conn = app.acquire().await.unwrap();
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Blocked);
    assert_eq!(stored.block_reason, Some(BlockReason::SecretDetected));

    // Veredicto persistido.
    let ver = verifications::last_for_issue(&mut conn, issue_id)
        .await
        .unwrap()
        .expect("fila en verifications");
    assert!(!ver.passed);
    assert_eq!(ver.run_id, lease.run_id);

    // `runs.progressed` fijado en `false` y sin pausa de rol del breaker.
    let (progressed, progressed_at_set): (Option<bool>, bool) =
        sqlx::query_as("SELECT progressed, progressed_at IS NOT NULL FROM runs WHERE id = $1")
            .bind(lease.run_id.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(progressed, Some(false));
    assert!(progressed_at_set);

    let role_pauses: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_pauses WHERE tenant_id = $1")
            .bind(t.as_uuid())
            .fetch_one(&app)
            .await
            .unwrap();
    assert_eq!(role_pauses, 0, "secret_detected no debe pausar el rol");

    // Evento `repo.secret_detected` emitido con los campos esperados.
    let evs = events::read_after(&mut conn, 0, 50).await.unwrap();
    let ev = evs
        .iter()
        .find(|e| e.event.kind.as_str() == "repo.secret_detected")
        .expect("evento repo.secret_detected");
    assert_eq!(ev.event.payload["issue_id"], json!(issue_id.as_uuid()));
    assert_eq!(ev.event.payload["run_id"], json!(lease.run_id.as_uuid()));
    assert_eq!(ev.event.payload["role"], json!(ROLE));
    assert_eq!(ev.event.payload["repo"], json!("acme/api"));
    assert_eq!(
        ev.event.payload["branch"],
        json!(format!("ak/issue-{issue_id}"))
    );
    assert_eq!(ev.event.payload["classes"], json!(["github_token"]));
    assert_eq!(ev.event.payload["total_findings"], json!(2));

    // 5. Reapertura humana vía key `operate` funciona como cualquier otro `blocked`.
    let admin = ak_store::connect_with(
        ak_store::admin_options_for(&pool.connect_options()).unwrap(),
        1,
    )
    .await
    .unwrap();
    let prefix = "a1b2c3d4e5f60001".to_owned();
    let secret = "0123456789abcdef0123456789abcdef";
    let sha: String = sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(secret)
        .fetch_one(&pool)
        .await
        .unwrap();
    {
        let mut aconn = admin.acquire().await.unwrap();
        api_keys::create(
            &mut aconn,
            &api_keys::NewApiKey {
                tenant_id: t,
                prefix: prefix.clone(),
                secret_sha256: sha,
                owner: "ana".into(),
                label: "ops".into(),
                scopes: vec!["operate".into()],
            },
        )
        .await
        .unwrap();
    }
    let reopened =
        issues::reopen_with_key(&mut conn, issue_id, &prefix, secret, Some("secreto rotado"))
            .await
            .unwrap();
    assert_eq!(reopened, IssueState::Queued);
    let stored = issues::get(&mut conn, issue_id).await.unwrap().unwrap();
    assert_eq!(stored.state, IssueState::Queued);
    assert_eq!(stored.block_reason, None);
}
