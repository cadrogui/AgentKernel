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

/// E5-S2 conectado: sin `set_budget_gate`, el worker usa `DbBudgetGate` con los `budgets` de
/// la base; el presupuesto del rol corta la corrida en `on_turn` y el issue queda `paused`
/// (`budget_hard`), igual que con la guarda de prueba.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn real_budget_from_the_database_cuts_the_run_on_turn(pool: PgPool) {
    let s = setup("budget_turns", None);
    {
        let mut owner = pool.acquire().await.unwrap();
        ak_ledger::budgets::set(
            &mut owner,
            &ak_ledger::BudgetSpec {
                tenant_id: ak_domain::TenantId::INTERNAL,
                scope: ak_ledger::BudgetScope::Role,
                scope_id: common::ROLE.into(),
                period: ak_ledger::BudgetPeriod::Day,
                limit_weighted: 10_000,
                limit_cost_micros: None,
                soft_pct: 80,
                hard_pct: 100,
            },
            &ak_domain::HumanId::new("operadora"),
        )
        .await
        .unwrap();
    }
    let id = new_issue(&pool, "Presupuesto real", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let report = w.tick().await.unwrap().runs[0].clone();

    assert_eq!(report.outcome, "aborted_budget");
    assert_eq!(report.job_outcome, Some(JobOutcome::AbortedBudget));
    let paused = issue(&pool, id).await;
    assert_eq!(paused.state, IssueState::Paused);
    assert_eq!(
        paused.pause_reason,
        Some(ak_store::issues::PauseReason::BudgetHard)
    );
    assert!(!s.record.path().join("second_turn").exists());
    // Con el presupuesto agotado, la pasada siguiente no la reanuda.
    assert!(w.tick().await.unwrap().runs.is_empty());
    assert_eq!(issue(&pool, id).await.state, IssueState::Paused);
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
    assert!(
        matches!(first.job_outcome, Some(JobOutcome::ProviderUnavailable { retry_after }) if retry_after.as_secs() >= 30),
        "{:?}",
        first.job_outcome
    );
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

    // Backoff: el job no se vuelve a tomar antes de `not_before` (30 s + jitter).
    let wait: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM not_before - now())::float8 FROM jobs WHERE issue_id = $1",
    )
    .bind(id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((25.0..=37.0).contains(&wait), "{wait}");
    let early = w.tick().await.unwrap();
    assert!(early.runs.is_empty(), "{:?}", early.runs);

    // Vencido el backoff, el wake siguiente es otra corrida, con el perfil del plan.
    make_due(&pool).await;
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

async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE jobs SET not_before = now() - interval '1 second' WHERE state = 'queued'")
        .execute(pool)
        .await
        .unwrap();
}

/// D2: agotados los intentos por 529, el issue queda `blocked` con `provider_unavailable`.
/// ADR-0014: `max_attempts` cuenta reintentos, así que hay `max_attempts + 1` corridas.
#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn provider_failures_exhaust_into_provider_unavailable(pool: PgPool) {
    let s = setup("api_529", None);
    let id = new_issue(&pool, "Sobrecarga persistente", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    let mut runs = 0;
    while issue(&pool, id).await.state != IssueState::Blocked {
        runs += w.tick().await.unwrap().runs.len();
        make_due(&pool).await;
        assert!(runs <= 10, "no se agotó");
    }

    let max_attempts: i32 = sqlx::query_scalar("SELECT max_attempts FROM jobs WHERE issue_id = $1")
        .bind(id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(runs, usize::try_from(max_attempts).unwrap() + 1);
    assert_eq!(
        issue(&pool, id).await.block_reason,
        Some(ak_store::issues::BlockReason::ProviderUnavailable)
    );
    let reason: String =
        sqlx::query_scalar("SELECT payload->>'reason' FROM events WHERE kind = 'job.failed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reason, "provider_unavailable");
}
