# ADR-0020 · Outbox y bus interno, router por contenido y coalescing por ventanas

Estado: aceptada (provisional en los puntos marcados) · Fecha: 2026-10-07 · Historias: E1-S5, E2-S1, E2-S2

## Contexto
ADR-0002 decidió un outbox transaccional con `LISTEN/NOTIFY`; ADR-0003 dejó dos deudas para E2-S1/E2-S2: los eventos del propio agente (eco) se asociaban al issue y disparaban `PendingEvents`, y la relación evento ↔ issue era un par de contadores (`last_event_seq` con `GREATEST`, `handled_seq`) que pierde un evento asociado fuera de orden. Hasta ahora el único camino de creación de issues era `akctl`, que escribía el evento y el issue a mano.

## Decisión

**Outbox (E1-S5).**
- `outbox(event_id, tenant_id, seq, created_at, published_at, publish_count)`: `append_event` (SECURITY DEFINER) escribe la fila en la misma transacción que el evento. Ningún evento confirmado queda sin fila; los anteriores a la migración `20261007110000` no tienen fila y no se entregan (no se re-enrutan pedidos viejos).
- Relay: `publish_outbox(n)` (SECURITY DEFINER) hace `pg_notify('ak_events', {event_id, seq})` y marca `published_at` en una transacción. `NOTIFY` se entrega al confirmar, junto con la marca: no hay ventana entre "marcado" y "avisado". Si el relay muere antes del commit, el próximo arranque lo publica (`bus::publish_all_pending`, `bus::run_relay`).
- Entrega al menos una vez: el aviso es solo para despertar antes. Cada consumidor recupera lo que no consumió (`bus::catch_up`: filas de outbox sin fila en `event_consumptions` para ese consumidor, en orden de `seq`), al arrancar, al perder la conexión del `LISTEN` y cada `catch_up_interval`.
- Idempotencia por `event_id`: `event_consumptions(consumer, event_id, consumed_at, outcome)`. `bus::deliver` reclama (`INSERT … ON CONFLICT DO NOTHING`), actúa y escribe `outcome` en una transacción; si el consumidor falla, nada queda reclamado. Dos instancias del mismo consumidor compiten por el índice único: la segunda espera y no actúa.
- Permisos: la aplicación solo lee `outbox` (escribe por las dos funciones) y en `event_consumptions` tiene SELECT, INSERT y UPDATE(`outcome`). Guardas: `consumed_at` lo pone la base; `outcome` se escribe una vez; el outbox no cambia de evento ni se "despublica" (también frente al dueño); sin DELETE ni TRUNCATE.

**Router por contenido (E2-S1).** Crate `ak-rules`, plano de control, sin LLM.
- Reglas declarativas en TOML, compiladas a tipos al arrancar: una regla inválida (campo desconocido, acción desconocida, plantilla con una ruta inexistente, falta rol/prioridad/riesgo, `ignore` sin motivo, ventana inválida) impide arrancar a `ak-server`, `ak-worker` y `akctl issue create`. Formato documentado en la cabecera de la tabla.
- Acciones: `create_issue` (con huella opcional: si hay un issue activo con ella, el evento se le suma), `update_issue` (busca el issue activo por huella; sin destino, `rules.unmatched` con motivo `no_target_issue`), `annotate`, `ignore` (la exclusión explícita, con motivo) y `direct_action` (**provisional**: se registra la decisión, el ejecutor de procedimientos llega en la fase 3).
- Gana la primera regla que aplica (`kind` exacto o `prefijo.*`, `source`, condiciones `when`) y cuyas plantillas se pueden evaluar; si falta un campo, sigue con la próxima. Sin regla: evento `rules.unmatched` (dedupe por evento) y nada más. El router nunca emite `rules.unmatched` por un evento `rules.*` (sin bucles).
- **Eco del propio actor:** contrato con ingress (E1-S2): el evento causado por la identidad del agente lleva `payload.actor = "self"`. El router lo convierte siempre en anotación: fila `annotate` en el issue (si la huella lo encuentra), sin tocar contadores ni jobs. No dispara `PendingEvents`.
- El router es el consumidor `router` del bus. Corre en `ak-server serve` (escucha `ak_events`) y, **provisional** como las pasadas del scheduler (ADR-0018), también en cada vuelta del worker (`relay` + `catch_up`). Pueden convivir: el consumo es idempotente.
- `akctl issue create` va por el mismo camino: agrega `issue.requested` y lo enruta en la misma transacción (`bus::process_in`), así el issue existe cuando `akctl` termina y el router del worker no lo repite. Si la tabla no crea un issue, `akctl` falla sin dejar nada. Requiere `AK_ROUTING_FILE`.
- **Dónde vive la tabla (pendiente de humano):** el backlog pide `policies/routing.toml`, que entra por PR revisado (invariante 7). Esta rama no toca `policies/`: la tabla de referencia es `crates/rules/fixtures/routing.toml` (la usan los tests y `just demo`) y el proceso la toma de `AK_ROUTING_FILE`. Promoverla a `policies/routing.toml` es un PR humano.

**Relación evento ↔ issue ↔ job y coalescing (E2-S2, deuda de ADR-0003).**
- `issue_events(issue_id, event_id, tenant_id, seq, action create|update|annotate, rule, coalesce_key, window_secs, summary, job_id)`. Un `create`/`update` sin `job_id` es trabajo pendiente: hace accionable al issue (`issue_is_actionable`) y bloquea el cierre (`issues::has_pending_work`) aunque su `seq` sea menor que `handled_seq`. Los contadores siguen (los usa la medición de wakes ociosos), pero ya no deciden solos.
- Ventana por rol y clase (`[[window]]`, 0..86400 s; clase `urgent` siempre 0; sin configurar, 0). Cada fila guarda su ventana; el job que cubre lo pendiente lleva `not_before = received_at + ventana` del primer evento pendiente, o ya si alguno es urgente. Un evento que llega con el job en cola se le suma (`job_id`) y, si es urgente, adelanta `not_before` a ya. `coalesce_key = <clase>:<huella>`.
- Contenido agregado: el job cubre N eventos (`issue_events::for_job`); el worker agrega sus resúmenes a la tarea de la corrida (L2, nunca L0).
- **Al arrendar, el job cubre todo lo asociado hasta ese momento** (asigna lo pendiente y consume los contadores): la corrida arranca después y lo ve. Un evento que llega con el job en cola ya no provoca una reentrada al terminar.
- **Job en espera:** con un job `leased`, los eventos nuevos quedan pendientes y el scheduler crea un job `queued` que espera (el checkout exige el issue en `queued`). El índice único de un job activo por issue se reemplaza por dos: a lo sumo uno `queued` y uno `leased` (`jobs_one_queued_per_issue`, `jobs_one_leased_per_issue`). Al terminar la corrida, la verificación ve el job en espera y vuelve a `queued` por `PendingEvents` (cuenta para el tope de reentradas).
- **Nuevo evento del job `Supersede` (`queued → cancelled`, no cambia el issue).** Si el lease vence con un job en espera, el que vuelve a la cola absorbe al que esperaba (con sus eventos); si el issue pasa a `failed`, el job en espera se cancela. La derivación job → issue pasa de `From<JobEvent> for IssueEvent` a `JobEvent::issue_event() -> Option<IssueEvent>`.
- Permisos de `issue_events`: SELECT, INSERT y UPDATE(`job_id`). Guardas: al insertar, `seq` y `tenant_id` coinciden con el evento y el issue; el job es del mismo issue; una anotación no tiene job; `job_id` se asigna una vez y solo cambia si el job que lo cubría fue cancelado (absorbido); el resto de las columnas no cambia. Sin DELETE ni TRUNCATE.

## Consecuencias
- Un evento confirmado siempre llega a cada consumidor al menos una vez y cada consumidor actúa una sola vez (tests con 1.000 eventos, dos consumidores con dos instancias cada uno, y relay muerto antes del commit).
- El eco del propio agente ya no reentra; el tope de reentradas (ADR-0003) queda como red para ecos no marcados y tormentas.
- Un issue no se cierra con un evento sin atender, aunque se haya asociado fuera de orden.
- Riesgo aceptado: `bus::unconsumed` es un anti-join sobre todo el outbox por consumidor. Alcanza para el MVP; con volumen, un cursor por consumidor (último `seq` contiguo consumido).
- Riesgo aceptado: hasta E1-S2 nadie marca `actor = self`; el contrato está fijado y probado en el router.
- Vincular el PR de un agente con su issue (huella `github:pr:<repo>#<n>`) es de E1-S2/E7; los tests crean el issue con la huella puesta.
