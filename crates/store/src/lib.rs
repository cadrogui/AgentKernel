#![forbid(unsafe_code)]
//! Acceso a Postgres: configuración del pool, migraciones versionadas de `migrations/` y
//! repositorios del event log (E1-S1), outbox y bus interno (E1-S5), hooks salientes (E12-S4),
//! issues, relación evento ↔ issue (E2-S1/E2-S2), jobs y runs (`docs/ARCHITECTURE.md §7`), y
//! el object store de las trazas de corridas (E3-S5, ADR-0028).
//!
//! Los repositorios reciben `&mut PgConnection` para que quien llama arme la transacción
//! (`&mut *tx`). Toda transición de estado la valida `ak-domain`; el store solo la persiste.

pub mod api_keys;
pub mod approvals;
pub mod bus;
pub mod cache;
pub mod channel_threads;
pub mod checkpoints;
mod codec;
pub mod credentials;
pub mod events;
pub mod experiments;
pub mod failover;
pub mod hooks;
pub mod incidents;
pub mod issue_events;
pub mod issues;
pub mod jobs;
pub mod memory;
pub mod merges;
pub mod model_routing;
pub mod objectives;
pub mod objects;
pub mod pauses;
pub mod planning;
pub mod platform_halts;
pub mod policies;
pub mod pr_watches;
pub mod quota;
pub mod reports;
pub mod runs;
pub mod skills;
pub mod tool_jobs;
pub mod traces;
pub mod verifications;
pub mod workers;
pub mod worldmodel;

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

/// Usuario LOGIN administrativo (ADR-0024): el único con EXECUTE sobre `create_api_key` y
/// `revoke_api_key`. Solo lo usa `akctl key ...` con `AK_ADMIN_DATABASE_URL`; `ak-server` y
/// `ak-worker` nunca reciben esa URL.
pub const ADMIN_USER: &str = "agentkernel_admin";

/// Variable con la URL del rol administrativo.
pub const ADMIN_URL_VAR: &str = "AK_ADMIN_DATABASE_URL";

/// Rol de operador (ADR-0022, ADR-0060, ADR-0075): presupuestos, breaker, pausas manuales,
/// objetivos y parada de emergencia. La aplicación (`agentkernel_app`) nunca pertenece a este rol.
pub const OPERATOR_ROLE: &str = "agentkernel_operator";

/// Usuario LOGIN miembro de [`OPERATOR_ROLE`] en desarrollo/CI (ADR-0075 §9).
pub const OPERATOR_USER: &str = "agentkernel_op";

/// Variable con la URL del rol de operador (solo `ak-server` y `akctl`, nunca `ak-worker`).
pub const OPERATOR_URL_VAR: &str = "AK_OPERATOR_DATABASE_URL";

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
    #[error(
        "la aplicación se conectó como {0:?}, que administra API keys: ak-server y ak-worker no \
         usan nunca la URL administrativa"
    )]
    AdminAppUser(String),
    #[error(
        "{ADMIN_URL_VAR} está en el entorno: ak-server y ak-worker no deben recibir la URL \
         administrativa (solo la usa `akctl key`)"
    )]
    AdminUrlInEnv,
    #[error(
        "la aplicación se conectó como {0:?}, que pertenece a {OPERATOR_ROLE} o puede ejecutar \
         operaciones de parada de emergencia: ak-server y ak-worker nunca usan el rol de operador \
         como conexión de aplicación"
    )]
    OperatorAppUser(String),
    #[error(
        "{OPERATOR_URL_VAR} está en el entorno: ak-worker no debe recibir la URL del operador \
         (solo la usan `ak-server` y `akctl`)"
    )]
    OperatorUrlInEnv,
    #[error(
        "la URL administrativa se conectó como {0:?}, que no es {ADMIN_USER} o tiene más privilegios"
    )]
    NotAdminUser(String),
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

    /// Conexión administrativa (`akctl key ...`): `AK_ADMIN_DATABASE_URL` (obligatoria). Al
    /// conectar, verificar con [`verify_admin_privileges`].
    pub fn admin_from_env() -> Result<Self, StoreError> {
        Self::from_lookup(ADMIN_URL_VAR, |name| std::env::var(name).ok())
    }

    /// Conexión de operador humano (`ak-server` y `akctl` en modo operador):
    /// `AK_OPERATOR_DATABASE_URL` (obligatoria).
    pub fn operator_from_env() -> Result<Self, StoreError> {
        Self::from_lookup(OPERATOR_URL_VAR, |name| std::env::var(name).ok())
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
/// `AK_APP_DATABASE_URL` (obligatoria; `just` la exporta): ninguna contraseña vive en el código.
pub fn app_options_for(owner: &PgConnectOptions) -> Result<PgConnectOptions, StoreError> {
    let app = DbConfig::app_from_env()?.url.parse::<PgConnectOptions>()?;
    Ok(match owner.get_database() {
        Some(database) => app.database(database),
        None => app,
    })
}

/// Opciones para entrar como el rol administrativo a la misma base que `owner` (tests), con las
/// credenciales de `AK_ADMIN_DATABASE_URL`.
pub fn admin_options_for(owner: &PgConnectOptions) -> Result<PgConnectOptions, StoreError> {
    let admin = DbConfig::admin_from_env()?
        .url
        .parse::<PgConnectOptions>()?;
    Ok(match owner.get_database() {
        Some(database) => admin.database(database),
        None => admin,
    })
}

/// Opciones para entrar como el usuario LOGIN de operador a la misma base que `owner` (tests),
/// con las credenciales de `AK_OPERATOR_DATABASE_URL`.
pub fn operator_options_for(owner: &PgConnectOptions) -> Result<PgConnectOptions, StoreError> {
    let operator = DbConfig::operator_from_env()?
        .url
        .parse::<PgConnectOptions>()?;
    Ok(match owner.get_database() {
        Some(database) => operator.database(database),
        None => operator,
    })
}

/// Guarda de arranque de `ak-server` y `ak-worker`: la URL administrativa no puede estar en su
/// entorno. Va antes de conectar.
pub fn forbid_admin_url_in_env() -> Result<(), StoreError> {
    forbid_admin_url_in(|name| std::env::var_os(name).is_some())
}

fn forbid_admin_url_in(present: impl Fn(&str) -> bool) -> Result<(), StoreError> {
    if present(ADMIN_URL_VAR) {
        return Err(StoreError::AdminUrlInEnv);
    }
    Ok(())
}

/// Guarda de arranque de `ak-worker` (ADR-0075 §3): la URL del operador no puede estar en su
/// entorno (solo la usan `ak-server` y `akctl`). Va antes de conectar.
pub fn forbid_operator_url_in_env() -> Result<(), StoreError> {
    forbid_operator_url_in(|name| std::env::var_os(name).is_some())
}

fn forbid_operator_url_in(present: impl Fn(&str) -> bool) -> Result<(), StoreError> {
    if present(OPERATOR_URL_VAR) {
        return Err(StoreError::OperatorUrlInEnv);
    }
    Ok(())
}

const PRIVILEGES_SQL: &str = "SELECT current_user::text,
        r.rolsuper OR pg_has_role(current_user, c.relowner, 'USAGE'),
        has_function_privilege(current_user,
            'public.create_api_key(uuid, text, text, text, text, text[])', 'EXECUTE')
        OR has_function_privilege(current_user, 'public.revoke_api_key(text, text)', 'EXECUTE')
        OR has_function_privilege(current_user,
            'public.create_hook_subscription(uuid, text, text, text[], text)', 'EXECUTE')
        OR has_function_privilege(current_user,
            'public.set_credential_spec(text,text,text,smallint,text,integer,text,jsonb,text)',
            'EXECUTE'),
        pg_has_role(current_user, 'agentkernel_operator', 'USAGE')
        OR has_function_privilege(current_user,
            'public.halt_platform(uuid, text, text, jsonb)', 'EXECUTE')
        OR has_function_privilege(current_user,
            'public.resume_platform(uuid, text, text, jsonb)', 'EXECUTE')
        OR has_function_privilege(current_user,
            'public.halt_platform_with_key(text, text, text, jsonb)', 'EXECUTE')
        OR has_function_privilege(current_user,
            'public.resume_platform_with_key(text, text, text, jsonb)', 'EXECUTE')
     FROM pg_roles r, pg_class c
     WHERE r.rolname = current_user AND c.oid = 'public.events'::regclass";

/// La aplicación no debe poder actuar como dueño de las tablas, administrar API keys ni operar
/// con privilegios de `agentkernel_operator`: falla si el usuario conectado es superusuario,
/// puede asumir el rol dueño de `events` (el `SET ROLE` no es una frontera), puede crear o
/// revocar keys, registrar destinos de hooks salientes o escribir el catálogo de credenciales
/// (ADR-0024, ADR-0032 y ADR-0043), o pertenece a `agentkernel_operator` / puede ejecutar la
/// parada de emergencia (ADR-0075 §3).
pub async fn verify_app_privileges(pool: &PgPool) -> Result<(), StoreError> {
    let (user, privileged, admin, operator): (String, bool, bool, bool) =
        sqlx::query_as(PRIVILEGES_SQL).fetch_one(pool).await?;
    if privileged {
        return Err(StoreError::PrivilegedAppUser(user));
    }
    if admin {
        return Err(StoreError::AdminAppUser(user));
    }
    if operator {
        return Err(StoreError::OperatorAppUser(user));
    }
    Ok(())
}

/// `akctl key ...` entra solo como el rol administrativo: ni el dueño ni un superusuario (que
/// también podrían crear keys, pero no es su trabajo) ni la aplicación (que no puede).
pub async fn verify_admin_privileges(pool: &PgPool) -> Result<(), StoreError> {
    let (user, privileged, admin, operator): (String, bool, bool, bool) =
        sqlx::query_as(PRIVILEGES_SQL).fetch_one(pool).await?;
    if privileged || !admin || operator || user != ADMIN_USER {
        return Err(StoreError::NotAdminUser(user));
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

    #[test]
    fn admin_url_in_env_is_refused() {
        assert!(matches!(
            forbid_admin_url_in(|name| name == ADMIN_URL_VAR),
            Err(StoreError::AdminUrlInEnv)
        ));
        assert!(forbid_admin_url_in(|_| false).is_ok());
    }

    #[test]
    fn operator_url_in_env_is_refused() {
        assert!(matches!(
            forbid_operator_url_in(|name| name == OPERATOR_URL_VAR),
            Err(StoreError::OperatorUrlInEnv)
        ));
        assert!(forbid_operator_url_in(|_| false).is_ok());
    }
}
