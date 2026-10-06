#![forbid(unsafe_code)]
//! Acceso a Postgres: configuración del pool y migraciones versionadas de `migrations/`.

use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::PgPoolOptions;

pub use sqlx::PgPool;

pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

const DEFAULT_MAX_CONNECTIONS: u32 = 10;
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("falta la variable de entorno {0}")]
    MissingEnv(&'static str),
    #[error("valor inválido en {name}: {value:?}")]
    InvalidEnv { name: &'static str, value: String },
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migraciones: {0}")]
    Migrate(#[from] MigrateError),
}

// Sin `Debug` a propósito: la URL lleva la contraseña y no puede terminar en logs (invariante 5).
#[derive(Clone)]
pub struct DbConfig {
    pub url: String,
    pub max_connections: u32,
}

impl DbConfig {
    /// Lee `DATABASE_URL` (obligatoria) y `DATABASE_MAX_CONNECTIONS` (por defecto 10).
    pub fn from_env() -> Result<Self, StoreError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, StoreError> {
        let url = lookup("DATABASE_URL")
            .filter(|v| !v.is_empty())
            .ok_or(StoreError::MissingEnv("DATABASE_URL"))?;
        let max_connections = match lookup("DATABASE_MAX_CONNECTIONS") {
            None => DEFAULT_MAX_CONNECTIONS,
            Some(value) => match value.parse::<u32>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return Err(StoreError::InvalidEnv {
                        name: "DATABASE_MAX_CONNECTIONS",
                        value,
                    });
                }
            },
        };
        Ok(Self {
            url,
            max_connections,
        })
    }
}

pub async fn connect(config: &DbConfig) -> Result<PgPool, StoreError> {
    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect(&config.url)
        .await?;
    Ok(pool)
}

/// Aplica las migraciones pendientes y devuelve cuántas aplicó (0 si la base ya estaba al día).
pub async fn migrate(pool: &PgPool) -> Result<usize, StoreError> {
    let before = applied_migrations(pool).await?;
    MIGRATOR.run(pool).await?;
    Ok(applied_migrations(pool).await? - before)
}

pub async fn ping(pool: &PgPool) -> Result<(), StoreError> {
    sqlx::query("SELECT 1").execute(pool).await?;
    Ok(())
}

async fn applied_migrations(pool: &PgPool) -> Result<usize, StoreError> {
    // En una base vacía la tabla de sqlx todavía no existe.
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !exists {
        return Ok(0);
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
        .fetch_one(pool)
        .await?;
    Ok(usize::try_from(count).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn config_requires_database_url() {
        let err = DbConfig::from_lookup(lookup(&[])).err().unwrap();
        assert!(matches!(err, StoreError::MissingEnv("DATABASE_URL")));
    }

    #[test]
    fn config_defaults_max_connections() {
        let config = DbConfig::from_lookup(lookup(&[("DATABASE_URL", "postgres://x")])).unwrap();
        assert_eq!(config.max_connections, DEFAULT_MAX_CONNECTIONS);
    }

    #[test]
    fn config_rejects_invalid_max_connections() {
        for bad in ["0", "-1", "diez"] {
            let vars = [
                ("DATABASE_URL", "postgres://x"),
                ("DATABASE_MAX_CONNECTIONS", bad),
            ];
            let err = DbConfig::from_lookup(lookup(&vars)).err().unwrap();
            assert!(matches!(err, StoreError::InvalidEnv { .. }), "{bad}");
        }
    }
}
