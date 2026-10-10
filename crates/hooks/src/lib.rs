#![forbid(unsafe_code)]
//! Hooks salientes (E12-S4, ADR-0032): entrega eventos `issue.*`, `run.*`, `approval.*` y
//! `objective.*` a webhooks externos que registró un humano. Plano de control: sin LLM.
//!
//! - [`HooksConsumer`] es un consumidor del bus: en la transacción en que reclama el evento crea
//!   una entrega por suscripción que coincide (idempotente por `event_id`).
//! - [`dispatch_once`] toma la cabeza de la cola de cada suscripción (orden por suscripción), la
//!   firma y la manda; un fallo reintenta con backoff exponencial y, al agotar los intentos, la
//!   entrega queda en la DLQ. [`run_dispatcher`] lo repite hasta el apagado.
//! - Guarda SSRF en cada intento ([`guard`]); sin redirects, con timeout y tope de respuesta.

pub mod config;
pub mod envelope;
pub mod guard;
pub mod sender;

use std::future::Future;
use std::time::Duration;

use ak_store::bus::Consumer;
use ak_store::events::{self, StoredEvent};
use ak_store::hooks::{self, Claimed, FailureOutcome};
use ak_store::{PgConnection, PgPool, StoreError};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

pub use config::{ConfigError, HooksConfig};
pub use envelope::{verify_signature, verify_signature_at};
pub use sender::Attempt;

/// Nombre del consumidor en `event_consumptions`.
pub const CONSUMER: &str = "hooks.outbound";

#[derive(Debug, thiserror::Error)]
pub enum HooksError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("postgres: {0}")]
    Db(#[from] sqlx::Error),
}

/// Consumidor del bus que encola las entregas.
#[derive(Debug, Clone, Copy, Default)]
pub struct HooksConsumer;

impl Consumer for HooksConsumer {
    type Error = HooksError;

    fn name(&self) -> &str {
        CONSUMER
    }

    async fn handle(
        &self,
        conn: &mut PgConnection,
        event: &StoredEvent,
    ) -> Result<Value, HooksError> {
        let family = event.event.kind.as_str().split('.').next().unwrap_or("");
        if !hooks::FAMILIES.contains(&family) {
            return Ok(json!({"deliveries": 0}));
        }
        let created = hooks::enqueue(conn, event).await?;
        Ok(json!({"deliveries": created}))
    }
}

/// Lo que hizo una pasada del despachador.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pass {
    pub claimed: usize,
    pub delivered: usize,
    pub retrying: usize,
    pub dead: usize,
}

impl Pass {
    /// Una entrega se cerró: puede haber otra cabeza lista en la misma suscripción.
    pub fn progressed(&self) -> bool {
        self.delivered + self.dead > 0
    }
}

/// Una pasada: a lo sumo un intento por suscripción con secreto configurado, todos en paralelo.
pub async fn dispatch_once(pool: &PgPool, config: &HooksConfig) -> Result<Pass, HooksError> {
    let names: Vec<String> = config.secrets.keys().cloned().collect();
    if names.is_empty() {
        return Ok(Pass::default());
    }
    // El arriendo cubre el intento completo con margen; si el proceso muere, vence y se reintenta.
    let lease = config.timeout * 2 + Duration::from_secs(5);
    let claimed = {
        let mut conn = pool.acquire().await?;
        hooks::claim_heads(&mut conn, &names, lease).await?
    };
    let mut pass = Pass {
        claimed: claimed.len(),
        ..Pass::default()
    };
    let mut tasks = tokio::task::JoinSet::new();
    for claim in claimed {
        let pool = pool.clone();
        let config = config.clone();
        tasks.spawn(async move { attempt(&pool, &config, claim).await });
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(outcome)) => match outcome {
                Outcome::Delivered => pass.delivered += 1,
                Outcome::Retrying => pass.retrying += 1,
                Outcome::Dead => pass.dead += 1,
                Outcome::Skipped => {}
            },
            Ok(Err(err)) => tracing::warn!(error = %err, "hooks: no se pudo registrar un intento"),
            Err(err) => tracing::warn!(error = %err, "hooks: intento abortado"),
        }
    }
    Ok(pass)
}

enum Outcome {
    Delivered,
    Retrying,
    Dead,
    Skipped,
}

async fn attempt(
    pool: &PgPool,
    config: &HooksConfig,
    claim: Claimed,
) -> Result<Outcome, HooksError> {
    let Some(secret) = config.secrets.get(&claim.subscription_name) else {
        return Ok(Outcome::Skipped);
    };
    let stored = {
        let mut conn = pool.acquire().await?;
        events::get(&mut conn, claim.event_id).await?
    };
    let Some(stored) = stored else {
        return Err(StoreError::Invalid("entrega de un evento inexistente").into());
    };
    let body = envelope::body(&stored);
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let signature = envelope::sign(secret.expose(), &timestamp, &body);
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (envelope::HEADER_SIGNATURE, signature),
        (envelope::HEADER_TIMESTAMP, timestamp),
        (envelope::HEADER_EVENT_ID, claim.event_id.to_string()),
        (envelope::HEADER_DELIVERY_ID, claim.delivery_id.to_string()),
        (
            envelope::HEADER_EVENT_KIND,
            stored.event.kind.as_str().to_owned(),
        ),
    ] {
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.insert(HeaderName::from_static(name), value);
        }
    }

    let result = sender::send(config, &claim.url, headers, body).await;
    let attempt_number = u32::try_from(claim.attempts).unwrap_or(0) + 1;
    let mut conn = pool.acquire().await?;
    let (status, error, permanent) = match &result {
        Attempt::Delivered(status) => {
            hooks::mark_delivered(&mut conn, claim.delivery_id, *status).await?;
            tracing::info!(
                subscription = %claim.subscription_name,
                delivery_id = %claim.delivery_id,
                event_id = %claim.event_id,
                attempt = attempt_number,
                status,
                "hook entregado"
            );
            return Ok(Outcome::Delivered);
        }
        Attempt::Rejected(status) => (Some(*status), format!("HTTP {status}"), false),
        Attempt::Failed(error) => (None, error.clone(), false),
        Attempt::Refused(error) => (None, error.to_string(), true),
    };
    let outcome = hooks::mark_failed(
        &mut conn,
        claim.delivery_id,
        status,
        &error,
        config.max_attempts,
        permanent,
        config.backoff(attempt_number),
    )
    .await?;
    tracing::warn!(
        subscription = %claim.subscription_name,
        delivery_id = %claim.delivery_id,
        event_id = %claim.event_id,
        attempt = attempt_number,
        status,
        %error,
        dead = matches!(outcome, FailureOutcome::Dead),
        "hook fallido"
    );
    Ok(match outcome {
        FailureOutcome::Dead => Outcome::Dead,
        FailureOutcome::Retrying => Outcome::Retrying,
        FailureOutcome::AlreadyFinished => Outcome::Skipped,
    })
}

/// Pasadas hasta que una no cierre ninguna entrega (las cabezas restantes esperan su backoff).
pub async fn drain(pool: &PgPool, config: &HooksConfig) -> Result<Pass, HooksError> {
    let mut total = Pass::default();
    loop {
        let pass = dispatch_once(pool, config).await?;
        total.claimed += pass.claimed;
        total.delivered += pass.delivered;
        total.retrying += pass.retrying;
        total.dead += pass.dead;
        if !pass.progressed() {
            return Ok(total);
        }
    }
}

/// Avisa de las suscripciones habilitadas sin secreto: sus entregas quedan pendientes.
pub async fn warn_missing_secrets(pool: &PgPool, config: &HooksConfig) -> Result<(), HooksError> {
    let mut conn = pool.acquire().await?;
    for name in hooks::enabled_names(&mut conn).await? {
        if !config.secrets.contains_key(&name) {
            tracing::warn!(
                subscription = %name,
                var = %config::secret_var(&name),
                "suscripción sin secreto de firma: no se despacha"
            );
        }
    }
    Ok(())
}

/// Loop del despachador hasta `shutdown`. Sin progreso, espera `config.interval`. Un error de
/// base no lo corta: se registra y se reintenta en la próxima vuelta.
pub async fn run_dispatcher(
    pool: &PgPool,
    config: &HooksConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), HooksError> {
    tokio::pin!(shutdown);
    if let Err(err) = warn_missing_secrets(pool, config).await {
        tracing::warn!(error = %err, "hooks: no se pudieron listar las suscripciones");
    }
    loop {
        let progressed = match dispatch_once(pool, config).await {
            Ok(pass) => pass.progressed(),
            Err(err) => {
                tracing::warn!(error = %err, "hooks: pasada fallida");
                false
            }
        };
        if progressed {
            continue;
        }
        tokio::select! {
            () = &mut shutdown => return Ok(()),
            () = tokio::time::sleep(config.interval) => {}
        }
    }
}
