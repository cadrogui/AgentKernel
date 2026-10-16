# ADR-0033 · Cuota de suscripción proactiva, estado visible del agente y avisos multicanal

Estado: aceptada · Fecha: 2026-10-08

## Contexto
Hoy la suscripción reacciona tarde. Cuando la CLI devuelve `UsageLimit`, el worker pausa el rol **en memoria** hasta `resets_at` (ADR-0018): un reinicio pierde la pausa, un `resets_at` desconocido deja el rol pausado hasta reiniciar, y nada evita que la ventana se agote en medio de una corrida. Mikel lo fijó como requisito el 2026-10-08:

1. El uso de la ventana de 5 h tiene que ser **proactivo**, y si se agota, la plataforma **se reanuda sola**.
2. El humano tiene que saber siempre si cada agente está trabajando, esperando o terminado, con avisos por Slack, Telegram u otros canales.
3. Checkpoints de una línea escritos por el agente (idea tomada de Orca, `stablyai/orca`, MIT; ver memoria `reference_orca_stablyai`).

Decisiones del usuario (2026-10-08): la señal sale del stream de la CLI más reintentos, **sin** el endpoint no documentado `api.anthropic.com/api/oauth/usage` que usa Orca. Telegram empieza **solo con avisos**.

## Decisión

### 1. Cuota proactiva y reanudación (E4-S6)
- **Señal.** Cada corrida de la CLI emite `rate_limit_event` con `rate_limit_info.{status, utilization, resetsAt, rateLimitType}`. El parser (`claude_cli/stream.rs`) suma `utilization` (0..1, opcional) y conserva **todas** las observaciones de la corrida, no solo la de rechazo. Si `utilization` no viene, `status = allowed_warning` cuenta como "por encima del umbral de aviso". Qué campos trae la versión fijada se confirma en la primera corrida real (H3). Hasta entonces el diseño no depende de `utilization`.
- **Persistencia.** Tabla `provider_quota` con una fila por `(tenant, perfil de proveedor, limit_type)`: `utilization`, `status`, `resets_at`, `observed_at` y `run_id`. El worker hace el upsert al terminar cada corrida y solo la reemplaza por una observación más nueva. La estimación de **costo por corrida** es la EWMA, por rol, del delta de `utilization` entre la primera y la última observación de cada corrida. Va en la misma tabla.
- **Decisión pura en `ak-domain`** (`QuotaGate`, sin reloj ni red), con entrada `(observaciones, ahora, prioridad, costo estimado)`:
  - `utilization < warn`: pasa todo.
  - `warn ≤ utilization < reserve`: pasa lo urgente y lo que cabe (`utilization + costo ≤ reserve`). Lo demás espera hasta `resets_at`.
  - Reset cercano (`resets_at − ahora ≤ defer_window`) con `utilization ≥ warn`: lo no urgente espera al reset, que sale gratis.
  - `utilization ≥ reserve`: solo pasa `critical`. `status = rejected`: no pasa nada.
  - Se evalúan la ventana de 5 h **y** la semanal (`seven_day*`), cada una con sus umbrales, y gana la más restrictiva: agotar la semanal es mucho peor que agotar la de 5 h.
  - Valores por defecto: 5 h con `warn` 0,80, `reserve` 0,95 y `defer_window` 15 min; semanal con `warn` 0,70 y `reserve` 0,90. Se pueden sobrescribir en `policies/quota.toml` (opcional; es un archivo protegido, invariante 7).
- **Dónde se aplica.** El gate no corre en el worker. Su resultado se escribe como una fila de `role_holds(tenant, role, reason, min_priority, until, created_at)`, con un hold por cada rol que use el mismo perfil de suscripción. La consulta de accionables del scheduler excluye el trabajo cubierto por un hold vigente (`until > now()` y `priority < min_priority`). La decisión sigue siendo SQL (invariante 2): un rol en hold no despierta, `wakes_idle_total` no se mueve y no hace falta ningún proceso que levante la pausa.
- **Reanudación automática.** Un `UsageLimit` crea un hold con `until = resets_at + 60 s + jitter(0..120 s)`. Al vencer, la primera corrida hace de sonda. Si la vuelven a rechazar (no consume tokens), se crea un hold nuevo con el `resets_at` nuevo. Si no hay `resets_at`, se reintenta con backoff de 15, 30 y 60 min, con tope de 2 h. La primera observación `allowed` después de un hold emite `role.resumed`.
- **Corridas cortadas por cuota.** No cuentan como intento del issue (`attempts`), porque no fue culpa del agente, y tampoco para `AK_MAX_RUNS_PER_DAY`. Quedan en `runs` con `driver_outcome = usage_limit` y con su asiento en el ledger aunque sea en cero (invariante 3). El job vuelve a `queued`. La continuación usa resume o handoff según E4-S4.
- **Eventos.** `quota.warning`, uno por ventana y umbral cruzado. `role.paused` (existente, ahora con `until`). `role.resumed`. Todos llevan su regla `ignore` en el router y su entrada en `known_events.json`.
- Reemplaza el `paused: BTreeMap` en memoria del worker (ADR-0018).

#### Notas de implementación (E4-S6, 2026-10-15, tras QA)
- **Clave de la cuenta.** `provider_quota.profile` es el proveedor del perfil (`subscription`), no el nombre del perfil: los nombres son por rol y todos los perfiles `subscription` del worker usan la misma cuenta. Varias cuentas siguen fuera de alcance.
- **Sin estimación de costo, no "cabe".** Entre `warn` y `reserve`, lo no urgente sin EWMA del rol espera; con una EWMA que entra bajo `reserve`, pasa.
- **El job se crea y se frena en el checkout.** `schedule_actionable` crea el job como siempre; el hold lo excluye en `job_dispatchable` (por `job_severity`), así que no hay lease, ni corrida, ni wake. Los criterios de E4-S6 hablan de "no arrienda" en ese sentido.
- **Holds append-only con guarda.** Vale la fila más nueva del rol, así que la base impide usarla para levantar o acortar: un `release` solo entra con el hold vencido y una observación `allowed` del perfil posterior al vencimiento; un hold nuevo no acorta ni afloja uno `usage_limit` vigente.
- **Escalado.** Tras 5 rechazos seguidos sin `resets_at` (backoff ya en su tope), se emite `quota.escalated` una sola vez por racha.
- **Sonda.** Mientras dura la dosificación, cuenta cualquier job arrendado de un rol que haya tenido un hold de la misma cuenta.

### 2. Estado visible del agente (E7-S5)
- **La autoridad son las máquinas de estado, no los hooks de la CLI.** El estado visible se deriva de issue, job y run (§6):
  - `working`: run en `starting`, `running` o `awaiting_tool`.
  - `waiting`: con motivo `approval`, `quota`, `budget`, `breaker` o `human` (`blocked`).
  - `queued`, `done` y `failed`.
- Los hooks de Claude Code (`Stop`, `Notification`) corren dentro del sandbox y los controla el proceso del agente: sirven como señal de vida, nunca como autoridad. En modo headless el stream ya da esa señal, así que no se instalan hooks para esto.
- **Señal de vida.** El worker actualiza `runs.last_activity_at` y `runs.current_tool` (solo el nombre de la herramienta, nunca su entrada), como máximo cada 30 s, a partir del stream. Si pasan `AK_RUN_STALL_SECS` (600 por defecto) sin actividad, se emite `run.stalled`, una vez por corrida.
- **Un solo evento para los canales.** Cada vez que cambia el estado visible, se emite `agent.state_changed` con `{issue_id, role, run_id?, from, to, reason}`. Se escribe en la misma transacción que la transición, así que no hay cambio sin evento. La API lo expone por `/v1/events`. `GET /v1/runs` suma `last_activity_at` y `current_tool`.
- **Notificador común.** La parte de `channels-slack` que no depende de Slack (ruteo por prioridad, digest, plantillas deterministas, saneado) pasa a `crates/notify` (`ak-notify`, sin red ni LLM, en `lint-arch`). Cada canal implementa `Channel { send, edit }`.
  - Tiempo real: `waiting` (cualquier motivo), `failed`, `done`, `run.stalled`, `role.paused`, `role.resumed`.
  - Digest: `queued`, `working` y `quota.warning`.
  - Un mensaje por cambio de estado. Los checkpoints **editan** el mensaje de estado de la corrida en lugar de mandar uno nuevo.

### 3. Telegram, solo avisos (E7-S6)
- Binario `ak-telegram` en el crate `crates/channels-telegram`: cliente de la API v1 con una key **`read`** (sin `operate` ni `approve`), sin base y sin LLM (en `lint-arch`).
- Usa solo `sendMessage` y `editMessageText` de la Bot API, sin `parse_mode` (texto plano: un dato no puede volverse formato ni enlace) y con `link_preview_options.is_disabled`. No lee `getUpdates`: los mensajes entrantes se ignoran.
- Configuración: `AK_TELEGRAM_BOT_TOKEN` (a `ak_telemetry::Secret`), `AK_TELEGRAM_CHAT_IDS` (allowlist, el único destino posible) y `AK_TELEGRAM_API_URL` (`http://` solo hacia loopback, para tests). El cursor de eventos va en `AK_TELEGRAM_CURSOR_FILE`, igual que en Slack.
- Tests contra un Telegram falso local (axum). Nunca contra Telegram real.

### 4. Checkpoints de corrida (E7-S7)
- El agente informa una línea con el marcador `AK-CHECKPOINT: <qué pasó, dónde, siguiente paso>` en su texto de respuesta. La regla va en la sección `rules` de L0 y es idéntica para todo el rol (invariante 4; se regenera el golden).
- No usa tool ni MCP, y cuesta unos 30 tokens por checkpoint.
- El driver lo extrae del stream. Límites: hasta 200 caracteres, uno cada 60 s como máximo y 20 por corrida (los demás se descartan y se cuentan). El texto pasa por la redacción del entorno (como todo texto del proceso) y se trata como dato de terceros: va solo en bloques de texto plano y saneados, y nunca se usa para decidir nada.
- Se guarda en `run_checkpoints` y se emite `run.checkpoint`. Los canales editan con él el mensaje de estado.

## Consecuencias
- Desaparece el estado de pausa en memoria del worker. Reiniciar el worker ya no pierde pausas, y una pausa sin `resets_at` deja de ser indefinida.
- Sin el endpoint de uso, entre corridas no hay datos frescos: la `utilization` es la de la última corrida. Es suficiente porque solo el propio uso de la plataforma mueve el contador, salvo que Mikel use la misma suscripción a mano en paralelo. En ese caso el gate llega tarde, y lo atrapa el rechazo con reanudación. Si hace falta precisión entre corridas, se puede sumar el endpoint de uso con otro ADR.
- E7-S3 queda como caso particular del notificador común. El adaptador de Slack pierde código.
- Telegram con solo avisos no amplía la superficie de aprobación. Comandos y aprobaciones por Telegram necesitarían otro ADR y una lista de aprobadores propia.
- Hay que cubrir eventos nuevos (`quota.warning`, `role.resumed`, `agent.state_changed`, `run.stalled`, `run.checkpoint`) en la tabla del router y en `known_events.json`.
- `policies/quota.toml` es nuevo y protegido. Sin él, rigen los valores por defecto del código.
