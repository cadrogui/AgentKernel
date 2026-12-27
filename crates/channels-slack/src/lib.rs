#![forbid(unsafe_code)]
//! Adaptador de Slack (E7-S1, E7-S3; ADR-0027). Proceso del plano de control: sin LLM ni
//! prompts (`just lint-arch`). Habla con Slack por Socket Mode (sin endpoint público) y con
//! AgentKernel solo por la API HTTP v1 (ADR-0021), nunca con la base.
//!
//! Tres tareas:
//! - `socket::run`: conexión de Socket Mode, ack inmediato, idempotencia por `envelope_id` y
//!   reconexión con backoff.
//! - envelopes, de a uno: botones de la tarjeta de aprobación R3 y modal de confirmación tipeada,
//!   decididos con la key personal del aprobador de `approvers.toml` (`interactions`, E7-S2);
//!   comandos `/ak` (`commands`, E7-S4) y texto libre en el hilo de un issue, que pasa a ser un
//!   comentario humano (`comments`, E7-S4). Nada de esto llama a un modelo.
//! - eventos: lee `GET /v1/events` por cursor y notifica en tiempo real, en el hilo del issue o
//!   en el digest (`notify`). Cuando exista el bus (E1-S5), esta lectura se reemplaza por una
//!   suscripción; el resto no cambia.

pub mod api;
pub mod approvers;
pub mod cards;
pub mod commands;
pub mod comments;
pub mod config;
pub mod interactions;
pub mod notify;
pub mod rate_limit;
pub mod socket;
pub mod web;

use std::path::Path;

use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, interval, interval_at};

pub use config::{Config, ConfigError, Start};

use crate::api::AkApi;
use ak_notify::Notifier;

use crate::notify::{NotifyError, SlackChannel};
use crate::web::SlackWeb;

const ENVELOPE_QUEUE: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Slack(#[from] web::SlackError),
    #[error(transparent)]
    Api(#[from] api::ApiError),
    #[error("cursor en {path}: {reason}")]
    Cursor { path: String, reason: String },
    #[error(
        "la key de la API ({prefix}) tiene el scope {scope}: ak-slack no arranca con ella; usar \
         una key con read y operate solamente (las decisiones R3 van con la key de cada \
         aprobador, ADR-0027)"
    )]
    ForbiddenScope { prefix: String, scope: String },
}

/// Únicos scopes con los que el adaptador arranca (H21-D6): con `approve` podría decidir una
/// aprobación R3 en nombre de nadie. Lista de permitidos, no de prohibidos: un scope que la API
/// agregue mañana tampoco pasa (falla cerrado).
pub const ALLOWED_SCOPES: &[&str] = &["read", "operate"];

/// Pregunta a la API con qué permisos corre la key del adaptador y falla cerrado: si la API no
/// contesta, tampoco arranca.
async fn check_key(api: &AkApi) -> Result<(), RunError> {
    let me = api.whoami().await?;
    match me
        .scopes
        .iter()
        .find(|s| !ALLOWED_SCOPES.contains(&s.as_str()))
    {
        Some(scope) => Err(RunError::ForbiddenScope {
            prefix: me.key_prefix,
            scope: scope.clone(),
        }),
        None => Ok(()),
    }
}

fn read_cursor(path: &Path) -> Result<Option<i64>, RunError> {
    let err = |reason: String| RunError::Cursor {
        path: path.display().to_string(),
        reason,
    };
    match std::fs::read_to_string(path) {
        Ok(raw) => raw
            .trim()
            .parse::<i64>()
            .map(Some)
            .map_err(|_| err("no es un seq".to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(err(e.to_string())),
    }
}

/// Escritura atómica (archivo temporal + rename): un corte no deja un cursor a medias.
fn write_cursor(path: &Path, seq: i64) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, format!("{seq}\n"))?;
    std::fs::rename(tmp, path)
}

/// Corre el adaptador hasta que termine `shutdown`.
pub async fn run(
    config: Config,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<(), RunError> {
    let web = SlackWeb::new(
        &config.slack_api,
        config.app_token.clone(),
        config.bot_token.clone(),
    )?;
    let api = AkApi::new(&config.api_url, config.api_key.clone())?;
    check_key(&api).await?;

    let mut cursor = match &config.cursor_file {
        Some(path) => read_cursor(path)?,
        None => None,
    };
    if cursor.is_none() {
        cursor = Some(match config.start {
            Start::After(seq) => seq,
            Start::Tail => api.tail_seq().await?,
        });
    }
    tracing::info!(
        cursor,
        approvers = config.approvers.len(),
        "adaptador de slack arrancando"
    );

    let (tx, mut rx) = mpsc::channel(ENVELOPE_QUEUE);
    let socket = tokio::spawn(socket::run(web.clone(), config.backoff, tx));
    let interactions = {
        let web = web.clone();
        let api = api.clone();
        let approvers = config.approvers.clone();
        tokio::spawn(async move {
            let mut threads = comments::Threads::default();
            let mut unauthorized = rate_limit::UnauthorizedLimiter::default();
            while let Some(envelope) = rx.recv().await {
                match envelope.kind.as_str() {
                    "interactive" => {
                        interactions::handle(&envelope, &approvers, &api, &web, &mut unauthorized)
                            .await;
                    }
                    "slash_commands" => {
                        commands::handle(&envelope, &approvers, &api, &web, &mut unauthorized)
                            .await;
                    }
                    "events_api" => {
                        comments::handle(&envelope, &approvers, &api, &mut threads).await;
                    }
                    other => {
                        tracing::debug!(kind = other, "envelope de un tipo sin manejo; se ignora");
                    }
                }
            }
        })
    };
    let mut cards = cards::Cards::default();

    let mut notifier = Notifier::new(
        SlackChannel::new(api.clone(), web, config.channel.clone()),
        config.realtime_prefixes.clone(),
    );
    let mut poll = interval(config.poll_interval);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut digest = interval_at(
        tokio::time::Instant::now() + config.digest_interval,
        config.digest_interval,
    );
    digest.set_missed_tick_behavior(MissedTickBehavior::Delay);

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = poll.tick() => {
                let before = cursor;
                poll_events(&api, &mut notifier, &mut cards, &mut cursor).await;
                if cursor != before
                    && let (Some(path), Some(seq)) = (&config.cursor_file, cursor)
                    && let Err(err) = write_cursor(path, seq)
                {
                    tracing::error!(error = %err, "no se pudo guardar el cursor de eventos");
                }
            }
            _ = digest.tick() => {
                if let Err(err) = notifier.flush_digest().await {
                    // El digest que no salió se pierde; la próxima ventana arranca vacía.
                    tracing::error!(error = %err, "no se pudo mandar el digest");
                }
            }
        }
    }
    socket.abort();
    interactions.abort();
    Ok(())
}

/// Lee y notifica todos los eventos nuevos. El cursor avanza evento por evento: si una
/// notificación falla de forma transitoria, la vuelta termina y ese evento se reintenta.
async fn poll_events(
    api: &AkApi,
    notifier: &mut Notifier<SlackChannel>,
    cards: &mut cards::Cards,
    cursor: &mut Option<i64>,
) {
    loop {
        let (items, more) = match api.events_after(*cursor).await {
            Ok(page) => page,
            Err(err) => {
                tracing::warn!(error = %err, "no se pudieron leer eventos; reintento en la próxima vuelta");
                return;
            }
        };
        for event in &items {
            // La saga R3 tiene tarjeta propia (E7-S2); lo que no es de la tarjeta sigue como aviso.
            let handled = if event.kind.starts_with("approval.") {
                cards.handle(notifier.channel_mut(), event).await
            } else {
                Ok(false)
            };
            let result = match handled {
                Ok(true) => Ok(()),
                Ok(false) => notifier.handle(event).await,
                Err(err) => Err(err),
            };
            match result {
                Ok(()) => {}
                Err(err) if NotifyError::is_transient(&err) => {
                    tracing::warn!(error = %err, seq = event.seq, "notificación fallida; se reintenta");
                    return;
                }
                Err(err) => {
                    tracing::error!(error = %err, seq = event.seq, kind = %event.kind, "notificación descartada");
                }
            }
            *cursor = Some(event.seq);
        }
        if !more {
            return;
        }
    }
}
