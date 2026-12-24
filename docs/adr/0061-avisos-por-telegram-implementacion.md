# ADR-0061 · Avisos por Telegram: cómo se implementó

Estado: propuesta · Fecha: 2026-10-19 · Historia: E7-S6 · Implementa ADR-0033 §3 sobre ADR-0044 §7

## Contexto
ADR-0033 §3 fija qué hace el canal de Telegram: binario aparte, key `read`, solo `sendMessage` y
`editMessageText`, texto plano, sin `getUpdates`, allowlist de chats, tests con un falso.
ADR-0044 §7 deja el puerto `ak_notify::Channel { send, edit }` y dice que Telegram reutiliza
`Notifier` (mismo ruteo, fatiga, digest y saneado que Slack). Quedaban abiertos tres puntos que
el puerto no resuelve solo: un aviso va a N chats pero `Sent` es uno, qué pasa si falla un chat
cuando otros ya lo recibieron, y cómo se prueba que la key no tiene más que `read`.

## Decisión
1. **Crate `crates/channels-telegram` (`ak-channels-telegram`, binario `ak-telegram`).** Depende
   de `ak-notify`, `ak-telemetry`, `reqwest`, `serde`, `thiserror`, `tokio` y `tracing`; no de
   `ak-store` ni de ningún cliente de LLM. Está en `CONTROL_PLANE` de `lint-arch`.
2. **Cliente de la API sin escrituras.** El cliente solo tiene `events_after` y `tail_seq` (GET
   `/v1/events`). No hay ningún método POST/PUT: aunque se le diera una key `operate`, el
   adaptador no podría usarla. Los tests crean la key con `read` solamente y verifican que la API
   recibió solo `GET /v1/events`. Actualización 2026-10-20 (H21-D6): la API suma `GET /v1/whoami`
   (prefijo, dueño y scopes de la key que llama) y el adaptador lo llama al arrancar: con
   `operate` o `approve` no arranca, y si la API no contesta tampoco (falla cerrado). Es el único
   GET además de `/v1/events`.
3. **Varios chats en un `Sent` y fallas parciales.**
   - `send` manda a cada chat de `AK_TELEGRAM_CHAT_IDS`, en orden. `Sent::conversation` es
     `telegram` y `Sent::id` lleva los pares `chat:mensaje` separados por `;`. `edit` los
     decodifica y edita cada copia, salteando cualquier chat que no esté en la allowlist.
   - Ante un 429, la llamada espera el `retry_after` que pide Telegram y reintenta, hasta 5
     veces. Si el `retry_after` supera 300 s, no se espera dentro de la llamada: el error es
     transitorio y el evento se reintenta en la vuelta siguiente.
   - Un error transitorio (429 agotado, 5xx, red) en un chat corta el envío y devuelve error. El
     canal recuerda el texto y los chats que ya lo recibieron. El reintento del mismo mensaje
     (la plantilla es determinista) saltea esos chats, así que el aviso no se pierde ni se
     duplica.
     El digest (que sale por el tick de la ventana y no se reintenta) no toca ese estado:
     si saliera entre el fallo y el reintento, lo borraría y el reintento repetiría chats (QA).
   - Un error permanente (4xx: chat inexistente, bot bloqueado) se registra y no frena a los
     demás chats. Si ningún chat recibió el aviso, es un error permanente y el evento se descarta
     con log, como en Slack.
   - Una respuesta 200 que no se entiende cuenta como permanente: el mensaje pudo haber salido.
   - `editMessageText` con el mismo texto (400 "message is not modified") no es falla.
4. **Sin lugar silencioso.** Telegram no tiene hilos por issue, así que `Delivery::Quiet`
   devuelve `None` y lo de baja prioridad va al digest de la ventana (`AK_TELEGRAM_DIGEST_SECS`).
   La fatiga es la de la base (ADR-0044 §2): Slack y Telegram muestran las mismas repeticiones.
5. **Texto.** El mensaje es `<emoji del tono> <titular>[ · <nota>]` y debajo el cuerpo que arma
   `ak-notify`, ya saneado (marcado inerte y enlaces cortados con espacio de ancho cero). Va sin
   `parse_mode`, sin `entities`, sin teclado y con `link_preview_options.is_disabled`. Se recorta
   a 4096 unidades UTF-16.
6. **Token.** `AK_TELEGRAM_BOT_TOKEN` se lee a `Secret` y se valida su forma `<id>:<secreto>`
   sin repetirla en el error. Va en la ruta de cada URL (`/bot<token>/<método>`), así que: el
   cliente HTTP no sigue redirecciones, todo error de `reqwest` pasa por `without_url()` y los
   errores de la API llevan solo `description` (≤ 200 caracteres). Un test captura los logs a
   nivel `trace` con 429, 5xx, 4xx y un destino caído, y verifica que no aparecen ni el token
   ni la ruta.
7. **Chats.** `AK_TELEGRAM_CHAT_IDS` solo acepta ids numéricos (los grupos son negativos), sin
   repetidos, de 1 a 20. No acepta `@usuario`, porque el destino tiene que ser un chat fijo y no
   un nombre que otro puede tomar.

## Consecuencias
- No hay migración ni kinds nuevos: el adaptador no escribe nada (no hay equivalente de
  `channel.thread_bound`). La tabla de ruteo y `known_events.json` no cambian.
- Un aviso a varios chats con un 429 largo frena la cola del adaptador mientras espera. Es
  aceptable para un canal solo de avisos; Slack sigue por su lado.
- El estado "a medias" vive en memoria: si el proceso se corta entre dos chats, al arrancar
  reenvía el evento a todos (el cursor no había avanzado). Es un duplicado posible, nunca una
  pérdida.
- Comandos y aprobaciones por Telegram siguen fuera (necesitan otro ADR y una lista de
  aprobadores propia, ADR-0033).

## Actualización 2026-12-24 (T-24 / RH-12 · reintentos, `not_before` y presupuesto por envío y por vuelta)

Se corrigen los tres defectos de reintento detectados en QA (H11 / RH-12):

1. **Sin esperas dentro de una llamada (`Bot::call`).** El cliente HTTP de Telegram usa un timeout
   de 10 s por pedido (`bot::HTTP_TIMEOUT`) y el de la API de AgentKernel también
   (`api::HTTP_TIMEOUT = 10 s`). Se elimina la espera inline ante 429: cualquier 429 vuelve
   enseguida como `TelegramError::RateLimited { retry_after }` sin dormir, para que cada llamada
   de `Bot` tarde como mucho 10 s y el canal coordine la espera vía `not_before`.
2. **Hora "no antes de" (`not_before`) en `TelegramChannel`.** Cuando una llamada devuelve
   `RateLimited`, el canal guarda `not_before = ahora + min(retry_after, 3600 s)` (`MAX_BACKOFF`
   de una hora, para que un `retry_after` absurdo no silencie al adaptador indefinidamente).
   Mientras `ahora < not_before`, `send`, `edit` y el digest devuelven enseguida `RateLimited`
   sin llamar a Telegram ni alterar el estado pendiente; vale para todos los chats (el límite es
   por bot). Un 429 no cuenta como intento fallido del aviso.
3. **Chats independientes y máximo de intentos por aviso, edición y chat.** En `send` y en `edit`,
   un error transitorio que no es 429 (5xx, red) en un chat no corta el recorrido a los chats
   restantes: los sanos reciben el aviso o la edición en el primer intento y quedan registrados
   para no duplicarlos en los reintentos. El canal mantiene estados pendientes separados
   (`pending` para el envío, `pending_edit` identificado por `(Sent, texto)` para la edición, de
   modo que no se mezclen; una edición distinta descarta la pendiente anterior) y cuenta los
   intentos fallidos (no 429) por chat. Al llegar a `MAX_SEND_ATTEMPTS = 5`, ese chat se da por
   perdido para ese aviso o edición (`tracing::error!` con el chat y la cantidad de intentos, sin
   el texto ni URL). En `send`, si ningún chat recibió el aviso, el canal devuelve un error
   permanente (`TelegramError::Exhausted` o el último error permanente) para que el cursor
   avance; en `edit`, cuando no queda ningún chat pendiente devuelve `Ok(())` aunque alguno o
   todos se hayan dado por perdidos (el mensaje original ya está entregado y una edición fallida
   no puede descartar ni trabar eventos posteriores). El digest sigue sin reintentarse, respeta
   `not_before` y recorre todos los chats aunque uno falle.
4. **Presupuesto por envío (`MAX_SEND_ROUND = 15 s`) y por vuelta (`MAX_POLL_ROUND = 30 s`).**
   `TelegramChannel::send` (aviso y digest) y `edit` dejan de empezar pedidos nuevos a Telegram
   cuando el envío en curso alcanza `MAX_SEND_ROUND` (15 s):
   - En un aviso: lo entregado y los intentos quedan en `pending` y devuelve
     `TelegramError::Deferred` (transitorio), sin sumar intento fallido a los chats que no se
     llegaron a intentar; la vuelta siguiente continúa con los chats restantes.
   - En el digest: los chats que no entraron en el presupuesto se omiten (no se reintenta).
   - En `edit`: los chats ya editados, los descartados y los intentos quedan en `pending_edit` y
     devuelve `TelegramError::Deferred` (transitorio), sin sumar intento fallido a los chats que
     no se llegaron a intentar; la vuelta siguiente (y tras un 429) continúa solo con los chats
     restantes.
   `poll_events` toma `started` antes de `api.events_after` y deja de tomar páginas o eventos
   nuevos al alcanzar `MAX_POLL_ROUND` (30 s). Peor caso de bloqueo en `run`:
   - `poll_events` si el último paso antes de `MAX_POLL_ROUND` es `send`/`edit`:
     `< 30 + 15 + 10 = 55 s < 60 s`.
   - `poll_events` si el último paso antes de `MAX_POLL_ROUND` es `api.events_after`:
     `< 30 + 10 = 40 s < 60 s`.
   - `flush_digest` en la otra rama del `select!`: `< 15 + 10 = 25 s < 60 s`.
5. **Tiempo.** Todo el manejo de tiempo usa `tokio::time`, con un `Clock` inyectable en
   `TelegramChannel` y `run_with_clock` (por defecto `TokioClock`) para tests deterministas
   contra el Telegram falso local sin interferir con el timeout HTTP de `reqwest`.
