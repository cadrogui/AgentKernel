#![forbid(unsafe_code)]
//! E8-S3 de punta a punta con el `claude` FALSO: los issues de un objetivo corren, cada corrida
//! recomputa el objetivo y, cuando su KR de verificador se cumple, el objetivo pasa a `done`
//! sin crear corridas extra.

mod common;

use ak_cli::{IssueRequest, create_issue};
use ak_domain::{Comparator, MetricSource, ObjectiveStatus, TenantId};
use ak_store::PgPool;
use ak_store::objectives::{self, NewKeyResult, NewObjective};
use common::{ROLE, app_pool, count, setup, worker};
use serde_json::Value;

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn runs_of_linked_issues_recompute_and_close_the_objective(pool: PgPool) {
    let s = setup("success", None);
    // El dueño hace de operador humano (ADR-0026).
    let mut owner = pool.acquire().await.unwrap();
    let objective = objectives::create(
        &mut owner,
        &NewObjective {
            tenant_id: TenantId::INTERNAL,
            title: "README al día".into(),
            description: String::new(),
            owner_role: ROLE.into(),
            deadline: None,
            stall_after_runs: 5,
            stall_after_days: 7,
            created_by: "ana".into(),
        },
    )
    .await
    .unwrap();
    objectives::add_key_result(
        &mut owner,
        &NewKeyResult {
            objective_id: objective,
            metric: "issues_cerrados".into(),
            comparator: Comparator::Ge,
            target: 2.0,
            source: MetricSource::Verifier,
            query: "issues_done".into(),
            added_by: "ana".into(),
        },
    )
    .await
    .unwrap();
    let app = app_pool(&pool).await;
    for title in ["Título del README", "Sección de uso"] {
        create_issue(
            &app,
            TenantId::INTERNAL,
            &IssueRequest {
                role: ROLE.into(),
                title: title.into(),
                body: "Actualizar el README".into(),
                verify_cmd: None,
                max_attempts: 3,
                priority: 0,
                objective_id: Some(objective),
            },
        )
        .await
        .unwrap();
    }
    let mut w = worker(&pool, s.config.clone()).await;

    let reports = w.run_until_idle().await.unwrap();
    assert_eq!(reports.len(), 2, "{reports:?}");

    let o = objectives::get(&mut owner, TenantId::INTERNAL, objective)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(o.status, ObjectiveStatus::Done);
    let kr = &objectives::key_results(&mut owner, objective)
        .await
        .unwrap()[0];
    assert_eq!((kr.current, kr.met), (Some(2.0), true));
    let changes: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM events WHERE correlation_id = $1 AND kind = 'key_result.changed'
         ORDER BY seq",
    )
    .bind(objective)
    .fetch_all(&pool)
    .await
    .unwrap();
    let values: Vec<f64> = changes
        .iter()
        .map(|p| p["current"].as_f64().unwrap())
        .collect();
    assert_eq!(values.last(), Some(&2.0), "{values:?}");
    assert!(changes.iter().any(|p| p["trigger"] == "run"));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM events WHERE kind = 'objective.done'"
        )
        .await,
        1
    );

    // Cerrar el objetivo no despierta a nadie.
    for _ in 0..3 {
        assert!(w.tick().await.unwrap().runs.is_empty());
    }
    assert_eq!(count(&pool, "SELECT count(*) FROM runs").await, 2);
    assert_eq!(w.scheduler().metrics().wakes_idle_total.get(), 0);
}
