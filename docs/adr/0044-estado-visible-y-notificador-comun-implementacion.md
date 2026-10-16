# ADR-0044 · Estado visible y notificador común: cómo se implementó

Estado: propuesta · Fecha: 2026-10-15 · Historia: E7-S5

## Contexto
ADR-0033 §2 y ADR-0034 §1, §2 y §4 fijan qué hace E7-S5. Quedaban abiertos el dónde y el
cómo de varias piezas. Este ADR registra esas decisiones de implementación; no cambia las de
los ADR de origen.

## Decisión
1. **`agent.state_changed` lo emite la base.** Un trigger de restricción diferido al commit
   (`issues_agent_state`) compara el estado visible antes y después (`agent_visible_state`, espejo
   SQL de `ak_domain::AgentState::derive`; un test compara las dos funciones en todas las
   combinaciones) y escribe el evento con `append_event_core`. Así queda en la misma
   transacción que la transición, un rollback no deja evento y el contador del log sigue siendo
   el último lock. `agent.*` pasa a ser un kind reservado, como `bus.*` y `router.*`: la app no
   puede fabricar un cambio de estado.
2. **La fatiga se decide en la base, no en el canal.** El mismo trigger, cuando el estado pasa a
   `failed`, hace upsert en `notification_fatigue (tenant, rol, clase)` y pone en el payload
   `failure_class` y `fatigue {repeats, since}`; cuando pasa a `done`, borra las claves del rol.
   La clase sale de `runs.driver_outcome` (token fijo del driver) o es `verification_failed`. El
   notificador solo lee `repeats`: 0 va en tiempo real y más de 0 va al digest como contador.
   Todos los canales (Slack hoy, Telegram en E7-S6) comparten el estado y un reinicio no repite
   avisos. La app solo lee la tabla.
3. **Estado visible al leer.** `waiting{quota|breaker}` (pausa del rol) y `waiting{no_worker}`
   (episodio abierto) no son transiciones del issue: se calculan al leer (`reports::issue_row`,
   `with_environment`) y salen en `GET /v1/issues` como `agent_state`. Desde E4-S6, la cuota
   también se ve si un hold vigente de `role_holds` retiene el job en cola del issue (el mismo
   `role_held` que usa `job_dispatchable`).
4. **Episodios de worker en el log.** No hay tabla de episodios: el último `worker.missing` /
   `worker.back` del tenant decide si hay uno abierto. El dedupe incluye el `seq` del último
   evento del episodio, así que dos servers a la vez emiten uno solo.
5. **Señal de vida desde el spool.** El worker no toca el driver para esto: lee la cola del
   `stream.jsonl` del spool (ya redactado por el arnés) cada 30 s y una vez más al terminar.
   `current_tool` toma solo `name` de los `tool_use` del loop principal, y la base acepta solo
   `^[A-Za-z0-9_.:-]{1,128}$`. `run.stalled` usa `runs.stalled_at`, que se escribe una sola vez.
6. **`needs_human`.** El parser del driver extrae la última línea `AK-NEEDS-HUMAN:` del texto
   final de una corrida sin error. La redacta antes de recortarla a 500 caracteres y la pone en
   `RunResult::needs_human`. Con `[agent] allow_needs_human`, el worker cierra con
   `Scheduler::finish_needs_human`: el job queda `cancelled` y el issue `blocked/needs_human`
   con la pregunta (`issues.needs_human_question`, en el mismo UPDATE). Además se registra
   `runs.driver_outcome = needs_human` y se emite `run.needs_human` con `repeated`. No pasa por
   el breaker ni por los verificadores. La respuesta llega con
   `POST /v1/issues/{id}/reopen {"comment"}` (`akctl issue reopen --comment`) y queda en
   `issues.human_answer`, que solo escribe `reopen_issue_with_key`. Entra a L2 cercada (`pregunta`
   y `respuesta`) solo en el wake que sigue a la reapertura. La regla del marcador va en L0 solo
   si el rol tiene la opción, así que el L0 de los roles sin ella no cambia (el golden no se
   mueve).
7. **Puerto del canal.** `ak_notify::Channel { send, edit }`. `send` recibe `Delivery::Realtime`
   o `Delivery::Quiet`. Con `Quiet`, el canal manda solo si tiene un lugar silencioso (Slack: el
   hilo del issue) y, si no, devuelve `None` y el aviso va al digest. Así el hilo de E7-S1 cabe
   en el trait sin un tercer método. El notificador recuerda el último mensaje de estado por
   corrida y `run.checkpoint` lo edita.
8. **Avisos en tiempo real además de los de ADR-0033:** `worker.missing` y `worker.back`. Un
   `run.needs_human` va al digest: el aviso en tiempo real es el `agent.state_changed` a
   `waiting{human}`, que ya lleva la pregunta. Así sale un solo aviso.

## Consecuencias
- Tablas nuevas con guardas de INSERT y UPDATE (L-067): `notification_fatigue` y
  `worker_heartbeats`. Columnas nuevas en `runs` y en `issues`, también con guardas.
- `ak-server serve` corre la pasada de señales de vida (`AK_LIVENESS_INTERVAL_SECS`,
  `AK_RUN_STALL_SECS`, `AK_WORKER_STALE_SECS`). Calcula la próxima pasada desde ahora
  (ADR-0034 §3).
- El adaptador de Slack pierde ruteo, digest, plantillas y saneado, que pasan a `ak-notify`.
  E7-S6 implementa `Channel` y reutiliza `Notifier`.
- `run.checkpoint` ya se maneja en el canal; lo emitirá E7-S7.
