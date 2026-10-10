//! Presupuestos reales (E5-S2, ADR-0022) para la guarda por turno de E4-S3 (ADR-0030): el
//! decorador de presupuesto pregunta cuánto queda y corta la corrida en `on_turn` cuando el uso
//! de los turnos cerrados lo alcanza. La consulta es SQL (`budgets::remaining_for_run`).

use ak_drivers::{BudgetGate, BudgetScope};
use ak_ledger::budgets;
use ak_store::PgPool;
use chrono::{DateTime, Utc};

/// `BudgetGate` con los `budgets` de la base. Se llama desde el hilo bloqueante del driver,
/// así que entra al runtime con `block_on` (ese hilo no es un worker de tokio).
pub struct DbBudgetGate {
    pool: PgPool,
    runtime: tokio::runtime::Handle,
}

impl DbBudgetGate {
    pub fn new(pool: PgPool, runtime: tokio::runtime::Handle) -> Self {
        Self { pool, runtime }
    }
}

impl BudgetGate for DbBudgetGate {
    fn remaining(&self, scope: &BudgetScope) -> Option<u64> {
        let result = self.runtime.block_on(async {
            let mut conn = self.pool.acquire().await?;
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT now()")
                .fetch_one(&mut *conn)
                .await?;
            budgets::remaining_for_run(&mut conn, scope.run_id, now)
                .await
                .map_err(|e| sqlx::Error::Protocol(e.to_string()))
        });
        match result {
            Ok(remaining) => remaining,
            Err(err) => {
                // Sin base no se corta a mitad de turno: el checkout (SQL) ya no despacha un
                // alcance agotado, y el turno siguiente vuelve a consultar.
                tracing::warn!(run_id = %scope.run_id, error = %err, "presupuesto: no se pudo consultar");
                None
            }
        }
    }
}
