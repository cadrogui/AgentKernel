#![forbid(unsafe_code)]
//! Adaptador de Telegram, solo avisos (E7-S6; ADR-0033 §3, ADR-0044, ADR-0061). Proceso del
//! plano de control: sin LLM ni prompts, sin base (`just lint-arch`). Lee `GET /v1/events` por
//! cursor con una key `read` y entrega cada aviso con el notificador común (`ak-notify`) a los
//! chats de la allowlist. No lee lo que se le escribe al bot (sin `getUpdates`): por Telegram no
//! se aprueba ni se ordena nada.

pub mod api;
pub mod bot;
pub mod channel;
pub mod config;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ak_notify::Notifier;
use tokio::time::{MissedTickBehavior, interval, interval_at};

pub use channel::{Clock, TokioClock};
pub use config::{Config, ConfigError, Start};

use crate::api::AkApi;
use crate::bot::Bot;
use crate::channel::TelegramChannel;

/// Tope de tiempo por vuelta de sondeo: pasada esta marca se deja de tomar eventos nuevos para
/// atender el apagado y el digest en el `select!` principal (RH-12).
///
/// Cuenta del peor caso de bloqueo (criterio 3 de RH-12: ningún bloqueo supera 60 s):
/// - Sin espera inline ante 429 (todo 429 vuelve enseguida y fija `not_before`): cada pedido a
///   Telegram tarda como mucho `bot::HTTP_TIMEOUT` (10 s).
/// - Un `send` (aviso o digest) o `edit` deja de empezar pedidos nuevos al llegar a
///   `channel::MAX_SEND_ROUND` (15 s): el último pedido que alcanza a empezar justo antes del tope
///   agota `bot::HTTP_TIMEOUT` (10 s) → como mucho `15 + 10 = 25 s`.
/// - En `poll_events`, el reloj `started` arranca antes de `api.events_after` (timeout
///   `api::HTTP_TIMEOUT` = 10 s), así que la primera lectura entra dentro de `MAX_POLL_ROUND`:
///   - Si la última operación que alcanza a empezar justo antes de `MAX_POLL_ROUND` (30 s) es un
///     `send` o `edit`: `< 30 + 15 + 10 = 55 s < 60 s`.
///   - Si la última operación que alcanza a empezar justo antes de `MAX_POLL_ROUND` (30 s) es
///     `api.events_after` de la página siguiente (al volver se corta antes del bucle de eventos):
///     `< 30 + 10 = 40 s < 60 s`.
/// - En la otra rama del `select!` (`digest.tick()`), `flush_digest` hace un solo `send`:
///   `< 15 + 10 = 25 s < 60 s`.
pub const MAX_POLL_ROUND: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Telegram(#[from] bot::TelegramError),
    #[error(transparent)]
    Api(#[from] api::ApiError),
    #[error("cursor en {path}: {reason}")]
    Cursor { path: String, reason: String },
    #[error(
        "la key de la API ({prefix}) tiene el scope {scope}: ak-telegram no arranca con ella; \
         usar una key con read solamente (ADR-0061)"
    )]
    ForbiddenScope { prefix: String, scope: String },
}

/// Únicos scopes con los que el adaptador arranca (H21-D6): solo avisa, así que su key no
/// puede operar ni aprobar. Lista de permitidos: un scope nuevo de la API tampoco pasa.
pub const ALLOWED_SCOPES: &[&str] = &["read"];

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
    run_with_clock(config, shutdown, Arc::new(TokioClock)).await
}

/// Como [`run`], con un reloj inyectado para `not_before` y el tope por vuelta (tests).
pub async fn run_with_clock(
    config: Config,
    shutdown: impl std::future::Future<Output = ()>,
    clock: Arc<dyn Clock>,
) -> Result<(), RunError> {
    let bot = Bot::new(&config.telegram_api, config.bot_token.clone())?;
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
        chats = config.chat_ids.len(),
        "adaptador de telegram arrancando"
    );

    let mut notifier = Notifier::new(
        TelegramChannel::with_clock(bot, config.chat_ids.clone(), clock.clone()),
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
                poll_events(&api, &mut notifier, &mut cursor, clock.as_ref()).await;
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
    Ok(())
}

/// Lee y notifica los eventos nuevos, con tope de [`MAX_POLL_ROUND`] por vuelta. El cursor
/// avanza evento por evento: si un aviso falla de forma transitoria, la vuelta termina y ese
/// evento se reintenta.
async fn poll_events(
    api: &AkApi,
    notifier: &mut Notifier<TelegramChannel>,
    cursor: &mut Option<i64>,
    clock: &dyn Clock,
) {
    let started = clock.now();
    loop {
        if clock.now().saturating_duration_since(started) >= MAX_POLL_ROUND {
            return;
        }
        let (items, more) = match api.events_after(*cursor).await {
            Ok(page) => page,
            Err(err) => {
                tracing::warn!(error = %err, "no se pudieron leer eventos; reintento en la próxima vuelta");
                return;
            }
        };
        for event in &items {
            if clock.now().saturating_duration_since(started) >= MAX_POLL_ROUND {
                return;
            }
            match notifier.handle(event).await {
                Ok(()) => {}
                Err(err) if err.is_transient() => {
                    tracing::warn!(error = %err, seq = event.seq, "aviso fallido; se reintenta");
                    return;
                }
                Err(err) => {
                    tracing::error!(error = %err, seq = event.seq, kind = %event.kind, "aviso descartado");
                }
            }
            *cursor = Some(event.seq);
        }
        if !more {
            return;
        }
    }
}
