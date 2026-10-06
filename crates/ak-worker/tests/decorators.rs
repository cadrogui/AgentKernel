//! Decoradores del puerto (E4-S3, ADR-0030) de punta a punta: presupuesto y reintento entre
//! wakes con el `claude` FALSO y Postgres real. Ningún test invoca un modelo real.

mod common;

use std::sync::Arc;

use ak_domain::IssueState;
use ak_drivers::{BudgetGate, BudgetScope};
use ak_scheduler::JobOutcome;
use ak_store::PgPool;
use common::{check_metered, issue, new_issue, setup, worker, write_role};

/// Presupuesto duro al 99 %: lo que E5-S2 calcula desde `budgets`.
struct AtNinetyNinePercent;

impl BudgetGate for AtNinetyNinePercent {
    fn remaining(&self, _: &BudgetScope) -> Option<u64> {
        Some(1_000_000 - 990_000)
    }
}

async fn run_row(
    pool: &PgPool,
    run_id: ak_domain::RunId,
) -> (
    String,
    Option<String>,
    Option<serde_json::Value>,
    Option<String>,
) {
    sqlx::query_as(
        "SELECT state::text, outcome::text, handoff, profile->>'name' FROM runs WHERE id = $1",
    )
    .bind(run_id.as_uuid())
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn hard_budget_crossed_by_the_current_turn_aborts_with_handoff(pool: PgPool) {
    let s = setup("budget_turns", None);
    let id = new_issue(&pool, "Presupuesto", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;
    w.set_budget_gate(Arc::new(AtNinetyNinePercent));

    let report = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(report.outcome, "aborted_budget");
    assert_eq!(report.job_outcome, Some(JobOutcome::AbortedBudget));
    assert_eq!(report.issue_state, Some(IssueState::Paused));
    assert_eq!(issue(&pool, id).await.state, IssueState::Paused);
    // No empezó otro turno.
    assert!(!s.record.path().join("second_turn").exists());
    let (state, outcome, handoff, profile) = run_row(&pool, report.run_id).await;
    assert_eq!(
        (state.as_str(), outcome.as_deref()),
        ("aborted_budget", Some("aborted_budget"))
    );
    assert_eq!(profile.as_deref(), Some("dev-subscription"));
    let handoff = handoff.expect("handoff escrito en runs");
    assert_eq!(handoff["issue_id"], serde_json::json!(id));
    assert!(
        handoff["budget_used"].as_u64().unwrap() > 10_000,
        "{handoff}"
    );
    // El turno ya facturado queda asentado.
    check_metered(&pool, s.workspaces.path(), &report)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn overloaded_mid_run_retries_in_a_new_wake_with_the_declared_fallback(pool: PgPool) {
    let s = setup("api_529", None);
    write_role(
        &s.roles,
        "# Rol FIXTURE con fallback (ADR-0030).\n\
         name = \"dev\"\n\
         tools = [\"Bash\", \"Read\"]\n\
         fallback_profile = \"dev-fallback\"\n\
         [[profiles]]\n\
         name = \"dev-subscription\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-sonnet-5-5\"\n\
         max_turns = 30\n\
         [[profiles]]\n\
         name = \"dev-fallback\"\n\
         harness = \"claude_code_cli\"\n\
         provider = \"subscription\"\n\
         model = \"claude-haiku-4-5-20251001\"\n\
         max_turns = 30\n",
    );
    let id = new_issue(&pool, "Sobrecarga", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let first = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(first.outcome, "api_error");
    // Wake nuevo: el job vuelve a la cola por infraestructura, sin pasar por verificadores.
    assert_eq!(first.job_outcome, Some(JobOutcome::InfraFailure));
    assert_eq!(first.verdict, None);
    assert_eq!(issue(&pool, id).await.state, IssueState::Queued);
    let (_, _, handoff, profile) = run_row(&pool, first.run_id).await;
    assert_eq!(profile.as_deref(), Some("dev-subscription"));
    let handoff = handoff.expect("handoff escrito en runs");
    assert_eq!(handoff["retry"]["reason"], "overloaded");
    assert_eq!(handoff["retry"]["profile"], "dev-fallback");
    check_metered(&pool, s.workspaces.path(), &first)
        .await
        .unwrap();

    // El wake siguiente es otra corrida, con el perfil del plan.
    let second = w.tick().await.unwrap().runs[0].clone();
    assert_ne!(second.run_id, first.run_id);
    let (_, _, _, profile) = run_row(&pool, second.run_id).await;
    assert_eq!(profile.as_deref(), Some("dev-fallback"));
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE issue_id = $1")
        .bind(id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempts, 2);
}
