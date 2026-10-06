//! Integración contra Postgres real. `#[sqlx::test]` crea una base nueva por test en el
//! servidor de `DATABASE_URL` y la borra al terminar; el servidor lo pone `just db-up`.

use ak_store::{MIGRATOR, PgPool};

#[sqlx::test(migrations = false)]
async fn migrate_twice_applies_nothing_the_second_time(pool: PgPool) {
    let first = ak_store::migrate(&pool).await.unwrap();
    assert_eq!(first, MIGRATOR.iter().count());
    assert!(first > 0);

    let second = ak_store::migrate(&pool).await.unwrap();
    assert_eq!(second, 0);
}

#[sqlx::test(migrations = false)]
async fn server_is_postgres_16_or_newer(pool: PgPool) {
    let version: String = sqlx::query_scalar("SHOW server_version_num")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(version.parse::<u32>().unwrap() >= 160_000, "{version}");
}
