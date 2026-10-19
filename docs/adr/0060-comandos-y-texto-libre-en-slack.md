# ADR-0060 · Comandos `/ak` y texto libre en Slack, pausa manual

Estado: propuesta · Fecha: 2026-10-19 · Historia: E7-S4 · Parte de ADR-0022, ADR-0026, ADR-0027 y ADR-0047

## Contexto
E7-S4 pide operar la plataforma desde Slack sin despertar a ningún modelo: `/ak status`, `/ak pause <rol|issue>`, `/ak resume`, `/ak budget` y `/ak breaker reset`, resueltos contra la API con autorización, y que el texto libre de un hilo asociado a un issue entre al coalescing como `comment.human`, respetando la ventana del rol salvo una mención directa. Lo que había:
- No existía la pausa manual. `role_pauses` tenía solo motivos del breaker y de cuota, e `issues.pause_reason` solo presupuesto y breaker; `akctl pause|resume` salía con 7.
- Pausar un rol, reanudarlo y resetear el breaker son poder humano (ADR-0022, L-077): las funciones están concedidas a `agentkernel_operator`, nunca a la app.
- El adaptador es un cliente de la API con una key `read,operate`, nunca `approve` (ADR-0027). Una decisión humana desde Slack va con la key personal del humano (ADR-0047 §7): la API no puede verificar a Slack.
- El router busca el issue de un `update_issue` por huella. Los issues pedidos por un operador (`issues::request`) no tienen huella.
- Insumo de Cairn (BACKLOG E7-S4): una "pista" humana asincrónica, guardada como dato con procedencia `human`, que entra a L2 en el próximo wake del issue y que por sí sola no despierta al agente, salvo una mención directa.

## Decisión

### 1. Pausa manual en la base
- Motivo `manual` en `role_pause_reason` y en `issue_pause_reason` (migración `20261019080000`, sola: un valor nuevo de un enum no se usa en la misma transacción).
- Funciones SECURITY DEFINER concedidas solo a `agentkernel_operator` (migración `20261019080100`): `pause_role`, `resume_role`, `pause_issue` y `resume_issue`. Las cuatro reciben `(tenant, rol o issue, humano, via)`.
  - `pause_role` inserta una fila `manual` en `role_pauses`. El índice único existente deja una sola activa por rol y motivo, así que una segunda pausa devuelve `false` y no crea otra. Emite `role.paused` con `reason = manual`.
  - `resume_role` levanta solo la pausa manual y emite `role.resumed`. Si no hay pausa manual, devuelve `check_violation`.
  - `pause_issue` funciona solo desde `queued`. Un issue arrendado tiene una corrida viva y su job no se toca. Otro tenant devuelve `no_data_found`. Emite `issue.paused`.
  - `resume_issue` vuelve a `queued` solo desde `paused`/`manual`, sin consumir el motivo de reencolado. Emite `issue.resumed`.
- `role_is_paused` no mira el motivo, así que `job_dispatchable` excluye el rol sin cambiar el checkout.
- `reset_role_breaker` ya filtraba los motivos del breaker. `reset_issue_breaker` ahora rechaza la pausa manual: un humano pausó, y solo se reanuda con `resume`.
- `agent_visible_state` y `AgentState::derive` muestran la pausa manual (de issue o de rol) como `waiting/human`.

### 2. API v1
- `POST /v1/roles/{name}/pause|resume|breaker/reset` y `POST /v1/issues/{id}/pause|resume|breaker/reset` piden scope `operate`. Corren por `ApiState::operator` (`AK_OPERATOR_DATABASE_URL`; sin la variable responden 503) y el humano es el dueño de la key (patrón de ADR-0026). El cuerpo opcional `{ via }` (canal, workspace, usuario, conversación, mensaje) es solo auditoría.
- Validaciones: el rol es `[A-Za-z0-9_.-]{1,64}`; si el server conoce los roles (`AK_ROLES_DIR`), un rol no declarado da 404. Los códigos de la base se mapean así: 23514 → 409, P0002 → 404, 22023 → 422. Como `reset_issue_breaker` no recibe tenant, el issue se busca antes en el tenant de la key.
- `GET /v1/budgets` (`read`) lee con la app `budgets::statuses` del tenant de la key. La app ya leía `budgets` y el ledger; `budget_report` sigue siendo solo del operador.
- `GET /v1/threads/{channel}?conversation=&thread=` (`read`) es la búsqueda inversa hilo → issue. El texto libre de un hilo llega con la conversación y el `ts` raíz, no con el issue, y la caché del adaptador no sobrevive a un reinicio.
- `POST /v1/issues/{id}/comments` (`operate`): `{ text ≤ 4000, mention, via }`. Agrega `comment.human` con `source = slack|teams|internal` y un payload con `issue_id`, `role`, `text`, `mention`, `by` (dueño de la key), `key_prefix` y `via`. La deduplicación usa `<canal>:comment:<conversación>:<mensaje>`: un reintento responde 200 con el mismo evento. Un issue `done`/`failed` responde 409. El comentario no decide nada (es un dato), así que puede ir con la key del adaptador.

### 3. Router: destino por id
- `update_issue` acepta `issue = "<plantilla>"` en lugar de `fingerprint` (son excluyentes; `issue` no sirve en las demás acciones). La plantilla tiene que dar un uuid; si no, la regla no aplica. El consumidor busca el issue activo con ese id y tenant (`issues::find_active_by_id`); si no lo encuentra, emite `rules.unmatched` (`no_target_issue`). `Decision::UpdateIssue` lleva `target: UpdateTarget` (`Fingerprint` | `Issue`).
- Dos reglas en las dos tablas (la de producción es borrador para revisión humana):
  - `human-comment-mention`: `when payload.mention = "true"`, clase `urgent` (ventana 0) y `human_mention = true`.
  - `human-comment`: clase `human_comment`, sin mención.
  - Las dos llevan `summary` con `text`, `by`, `via` y `mention`, que es lo que llega a L2 cercado como dato.
- Ventana `dev`/`human_comment` de 600 s en las dos tablas. Un rol sin ventana configurada despierta ya (0), como cualquier clase.
- `channel.*` pasa a `ignore` en las dos tablas. `channel.thread_bound` (E7-S1) no tenía regla y cada alta de hilo dejaba un `rules.unmatched`.

### 4. Adaptador de Slack
- Quién puede qué: `commands = [...]` en cada entrada de `approvers.toml` (`status`, `budget`, `pause`, `resume`, `breaker_reset`, `comment`; por defecto ninguno). Aprobar no es un comando. Es la misma identidad `(team_id, user_id)` de ADR-0027.
- `/ak` (`commands`, envelope `slash_commands`):
  - Sin permiso: un efímero de no autorizado, sin llamar a la API.
  - `pause`, `resume` y `breaker reset` van con la key personal de `key_env`, que necesita `operate`. Sin key delegada no se hace nada, y un 403 de la API se le cuenta a la persona.
  - `status` (`/v1/stats` del día) y `budget` (`/v1/budgets`) van con la key del adaptador.
  - Destinos: `rol:<r>`, `role:<r>`, `issue:<uuid>` o el valor solo. El rol se valida igual que en la API, así que no puede armar otra ruta.
  - Las respuestas son efímeras: titular nuestro en mrkdwn y lo que viene de la API en un bloque `plain_text` saneado (`ak_notify::sanitize`).
- Texto libre (`comments`, envelope `events_api`):
  - Solo cuenta un `message` de una persona, sin `subtype` ni `bot_id`, que no sea el bot (`authorizations[].is_bot`), que sea respuesta dentro de un hilo (`thread_ts ≠ ts`) y que tenga texto.
  - `app_mention` se ignora para no duplicar el `message`.
  - La mención directa es `<@bot>` en el texto. El texto no se interpreta (invariante 1): va tal cual, recortado a 4000 caracteres.
  - Primero se mira el permiso `comment` (sin red); después se busca el hilo por la API, con caché positiva en memoria. Fuera de un hilo asociado, o de alguien sin `comment`, el mensaje se ignora y queda en el log (`info`).
  - Va con la key del adaptador y `via` lleva la identidad de Slack. El mismo mensaje reintentado en otro envelope no se duplica: lo frena el dedupe de la API.
- Sigue todo en una sola tarea de envelopes (interacciones, comandos y texto libre en serie).

### 5. `akctl`
`akctl pause|resume (--role <r> | --issue <id>)` va por la API con una key `operate` (antes salía con 7). Los códigos son los de siempre: 4 sin scope, 5 si no existe, 6 si el estado no corresponde. `breaker reset` sigue por `AK_OPERATOR_DATABASE_URL` con `--actor`.

## Consecuencias
- Criterio 1: `/ak pause rol:devops` de un operador autorizado deja `role.paused` a nombre del dueño de la key, `job_dispatchable` en falso y ningún asiento ni corrida. Criterio 2: un comentario sin mención deja el job para `received_at + 600 s`; con mención sale ya, con `human_mention`. Criterio 3: fuera de un hilo asociado, no llega ningún comentario a la API y queda la línea de log. Todo probado con el Slack falso y la API real (`crates/channels-slack/tests/adapter.rs`).
- La key personal de un operador vive en el host del adaptador, igual que la del aprobador (ADR-0047). Con `operate`, además de pausar, puede crear issues y reabrir. Es el mismo poder que tiene con `akctl`, pero ahora detrás del token de la app de Slack.
- `comment.human` lo puede emitir cualquier key `operate`, sin probar el secreto en la base (no es un kind reservado). Es un dato que un agente lee cercado, no una decisión. Si un comentario llegara a destrabar algo (p. ej. responder un `needs_human`), tendría que ir por una función que pruebe la key, como `reopen_issue_with_key`.
- `by` del comentario es el dueño de la key del adaptador (p. ej. `canal-slack`), no la persona. La persona va en `via`, declarada por el adaptador.
- Un comentario en un issue con un job en cola se suma a ese job (coalescing de E2-S2): la ventana la decide el job (una mención lo adelanta a ya; un comentario sin mención no lo atrasa).
- El texto libre de alguien sin permiso se ignora en silencio (solo log), para no llenar un hilo de efímeros.

## Pendiente de revisión humana
- `policies/routing.toml`: reglas `human-comment-mention`, `human-comment`, `channel-audit` y la ventana `dev`/`human_comment` de 600 s (borrador, invariante 7).
- `policies/approvers.toml.example`: campo `commands`, y que la key personal tenga `approve,operate` si la persona pausa desde Slack.
- Que `comment` use la key del adaptador y no la personal.
- Que la pausa manual de un issue sea solo desde `queued`.
- Diferencia con el insumo de Cairn (BACKLOG E7-S4, sin decidir): la nota pedía que un comentario sin mención no despertara al agente por sí solo; el criterio 2 pide que "el wake respete la ventana del rol". Se siguió el criterio: sin mención el comentario sí despierta, después de la ventana (`human_comment`, 600 s para `dev`). La variante de Cairn necesitaría una acción que asocie el evento por id sin crear trabajo y que igual entre a L2 en el próximo wake: `annotate` hoy busca por huella y no está probado que sus eventos lleguen al contexto.
