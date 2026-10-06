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

/// Usuario LOGIN de la aplicación: sin UPDATE, DELETE, TRUNCATE ni INSERT directo sobre
/// `events`; escribe el log solo con `append_event` (SECURITY DEFINER). Las migraciones corren
/// con el dueño (`DATABASE_URL`); la aplicación, con su propia URL (`AK_APP_DATABASE_URL`).
pub const APP_USER: &str = "agentkernel_app";
const DEV_APP_PASSWORD: &str = "agentkernel_app";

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
    #[error("la aplicación se conectó como {0:?}, que puede actuar como dueño de las tablas")]
    PrivilegedAppUser(String),
}

// Sin `Debug` a propósito: la URL lleva la contraseña y no puede terminar en logs (invariante 5).
#[derive(Clone)]
pub struct DbConfig {
    pub url: String,
    pub max_connections: u32,
}

impl DbConfig {
    /// Conexión del dueño, para migrar: `DATABASE_URL` (obligatoria) y
    /// `DATABASE_MAX_CONNECTIONS` (por defecto 10).
    pub fn owner_from_env() -> Result<Self, StoreError> {
        Self::from_lookup("DATABASE_URL", |name| std::env::var(name).ok())
    }

    /// Conexión de la aplicación (server, worker): `AK_APP_DATABASE_URL` (obligatoria) y
    /// `DATABASE_MAX_CONNECTIONS`. Al conectar, verificar con [`verify_app_privileges`].
    pub fn app_from_env() -> Result<Self, StoreError> {
        Self::from_lookup("AK_APP_DATABASE_URL", |name| std::env::var(name).ok())
    }

    fn from_lookup(
        url_var: &'static str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, StoreError> {
        let url = lookup(url_var)
            .filter(|v| !v.is_empty())
            .ok_or(StoreError::MissingEnv(url_var))?;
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
    let options: PgConnectOptions = config.url.parse()?;
    connect_with(options, config.max_connections).await
}

pub async fn connect_with(
    options: PgConnectOptions,
    max_connections: u32,
) -> Result<PgPool, StoreError> {
    Ok(PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect_with(options)
        .await?)
}

/// Opciones para entrar como la aplicación a la misma base que `owner` (tests: cada
/// `#[sqlx::test]` crea su base con el dueño). Servidor y credenciales salen de
/// `AK_APP_DATABASE_URL` si está definida; si no, [`APP_USER`] con la contraseña de desarrollo
/// sobre el servidor de `owner`.
pub fn app_options_for(owner: &PgConnectOptions) -> Result<PgConnectOptions, StoreError> {
    let app = match std::env::var("AK_APP_DATABASE_URL") {
        Ok(url) if !url.is_empty() => url.parse::<PgConnectOptions>()?,
        _ => owner.clone().username(APP_USER).password(DEV_APP_PASSWORD),
    };
    Ok(match owner.get_database() {
        Some(database) => app.database(database),
        None => app,
    })
}

/// La aplicación no debe poder actuar como dueño de las tablas: falla si el usuario conectado es
/// superusuario o puede asumir el rol dueño de `events` (el `SET ROLE` no es una frontera).
pub async fn verify_app_privileges(pool: &PgPool) -> Result<(), StoreError> {
    let (user, privileged): (String, bool) = sqlx::query_as(
        "SELECT current_user::text,
                r.rolsuper OR pg_has_role(current_user, c.relowner, 'USAGE')
         FROM pg_roles r, pg_class c
         WHERE r.rolname = current_user AND c.oid = 'public.events'::regclass",
    )
    .fetch_one(pool)
    .await?;
    if privileged {
        return Err(StoreError::PrivilegedAppUser(user));
    }
    Ok(())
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
    fn config_requires_its_url_variable() {
        let err = DbConfig::from_lookup("DATABASE_URL", lookup(&[]))
            .err()
            .unwrap();
        assert!(matches!(err, StoreError::MissingEnv("DATABASE_URL")));
        let owner_only = [("DATABASE_URL", "postgres://owner")];
        let err = DbConfig::from_lookup("AK_APP_DATABASE_URL", lookup(&owner_only))
            .err()
            .unwrap();
        assert!(matches!(err, StoreError::MissingEnv("AK_APP_DATABASE_URL")));
    }

    #[test]
    fn config_defaults_max_connections() {
        let config =
            DbConfig::from_lookup("DATABASE_URL", lookup(&[("DATABASE_URL", "postgres://x")]))
                .unwrap();
        assert_eq!(config.max_connections, DEFAULT_MAX_CONNECTIONS);
    }

    #[test]
    fn config_rejects_invalid_max_connections() {
        for bad in ["0", "-1", "diez"] {
            let vars = [
                ("DATABASE_URL", "postgres://x"),
                ("DATABASE_MAX_CONNECTIONS", bad),
            ];
            let err = DbConfig::from_lookup("DATABASE_URL", lookup(&vars))
                .err()
                .unwrap();
            assert!(matches!(err, StoreError::InvalidEnv { .. }), "{bad}");
        }
    }
}
