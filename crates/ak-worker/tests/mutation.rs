//! Prueba de mutación de la invariante 3 (ADR-0030): con la medición quitada de la pila, el
//! chequeo del e2e (`common::check_metered`) tiene que fallar. Si pasara, el e2e no estaría
//! probando el asiento. Solo compila con `--features mutation-testing` (`just test`).

mod common;

use ak_store::PgPool;
use common::{check_metered, new_issue, setup, worker};

#[sqlx::test(migrator = "ak_store::MIGRATOR")]
async fn e2e_check_fails_without_the_metering_decorator(pool: PgPool) {
    let s = setup("success", None);
    new_issue(&pool, "Con medición", None, 3).await;
    new_issue(&pool, "Sin medición", None, 3).await;
    let mut w = worker(&pool, s.config.clone()).await;

    // Control: con la pila completa el chequeo pasa.
    let metered = w.tick().await.unwrap().runs;
    assert_eq!(metered.len(), 2, "{metered:?}");
    for report in &metered {
        check_metered(&pool, s.workspaces.path(), report)
            .await
            .unwrap();
    }

    new_issue(&pool, "Mutante", None, 3).await;
    w.remove_metering_for_mutation_test();
    let mutant = w.tick().await.unwrap().runs;
    assert_eq!(mutant.len(), 1, "{mutant:?}");

    let verdict = check_metered(&pool, s.workspaces.path(), &mutant[0]).await;
    assert!(
        verdict.is_err(),
        "el e2e no detectó una pila sin medición: {verdict:?}"
    );
}
