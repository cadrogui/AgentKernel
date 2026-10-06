#![forbid(unsafe_code)]
//! Acceso a Postgres: configuración del pool, migraciones versionadas de `migrations/` y
//! repositorios del event log (E1-S1), issues, jobs y runs (`docs/ARCHITECTURE.md §7`).
//!
//! Los repositorios reciben `&mut PgConnection` para que quien llama arme la transacción
//! (`&mut *tx`). Toda transición de estado la valida `ak-domain`; el store solo la persiste.

mod codec;
pub mod events;
pub mod issues;
pub mod jobs;
pub mod runs;

use std::time::Duration;

use ak_domain::{
    InvalidTransition, IssueEvent, IssueState, JobEvent, JobState, RunEvent, RunState,
};
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

pub use sqlx::{PgConnection, PgPool};

/// Rol de la aplicación creado por migración: sin UPDATE, DELETE ni TRUNCATE sobre `events`.
pub const APP_ROLE: &str = "agentkernel_app";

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
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("no existe {entity} {id}")]
    NotFound {
        entity: &'static str,
        id: uuid::Uuid,
    },
    #[error("valor desconocido en {column}: {value:?}")]
    Corrupt { column: &'static str, value: String },
    #[error("uso inválido del store: {0}")]
    Invalid(&'static str),
    #[error(transparent)]
    IssueTransition(#[from] InvalidTransition<IssueState, IssueEvent>),
    #[error(transparent)]
    JobTransition(#[from] InvalidTransition<JobState, JobEvent>),
    #[error(transparent)]
    RunTransition(#[from] InvalidTransition<RunState, RunEvent>),
}

// Sin `Debug` a propósito: la URL lleva la contraseña y no puede terminar en logs (invariante 5).
#[derive(Clone)]
pub struct DbConfig {
    pub url: String,
    pub max_connections: u32,
    /// Rol con el que opera cada conexión (`SET ROLE`). Las migraciones necesitan al dueño, así
    /// que `ak-server migrate` no lo usa.
    pub role: Option<String>,
}

impl DbConfig {
    /// Lee `DATABASE_URL` (obligatoria), `DATABASE_MAX_CONNECTIONS` (por defecto 10) y
    /// `DATABASE_ROLE` (opcional; en producción, [`APP_ROLE`]).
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
        let role = match lookup("DATABASE_ROLE").filter(|v| !v.is_empty()) {
            None => None,
            Some(value) if is_plain_identifier(&value) => Some(value),
            Some(value) => {
                return Err(StoreError::InvalidEnv {
                    name: "DATABASE_ROLE",
                    value,
                });
            }
        };
        Ok(Self {
            url,
            max_connections,
            role,
        })
    }
}

pub async fn connect(config: &DbConfig) -> Result<PgPool, StoreError> {
    let options: PgConnectOptions = config.url.parse()?;
    connect_with(options, config.max_connections, config.role.as_deref()).await
}

/// Pool sobre `options`; con `role`, cada conexión nueva hace `SET ROLE` antes de usarse.
pub async fn connect_with(
    options: PgConnectOptions,
    max_connections: u32,
    role: Option<&str>,
) -> Result<PgPool, StoreError> {
    let mut pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT);
    if let Some(role) = role {
        if !is_plain_identifier(role) {
            return Err(StoreError::Invalid(
                "el rol de base de datos no es un identificador simple",
            ));
        }
        // Validado arriba (solo [a-z0-9_]), así que interpolarlo no abre inyección.
        let statement = format!("SET ROLE \"{role}\"");
        pool = pool.after_connect(move |conn, _| {
            let statement = statement.clone();
            Box::pin(async move {
                sqlx::query(&statement).execute(conn).await?;
                Ok(())
            })
        });
    }
    Ok(pool.connect_with(options).await?)
}

fn is_plain_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    value.len() <= 63
        && matches!(chars.next(), Some('a'..='z' | '_'))
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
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
    fn config_reads_role_and_rejects_unsafe_names() {
        let ok = [
            ("DATABASE_URL", "postgres://x"),
            ("DATABASE_ROLE", APP_ROLE),
        ];
        let config = DbConfig::from_lookup(lookup(&ok)).unwrap();
        assert_eq!(config.role.as_deref(), Some(APP_ROLE));
        for bad in ["App", "x; DROP TABLE events", "a\"b", "1abc"] {
            let vars = [("DATABASE_URL", "postgres://x"), ("DATABASE_ROLE", bad)];
            let err = DbConfig::from_lookup(lookup(&vars)).err().unwrap();
            assert!(matches!(err, StoreError::InvalidEnv { .. }), "{bad}");
        }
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
