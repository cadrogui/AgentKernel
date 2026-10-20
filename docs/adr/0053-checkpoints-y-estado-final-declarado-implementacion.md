# ADR-0053 · Checkpoints y estado final declarado: cómo se implementó

Estado: propuesta · Fecha: 2026-10-17 · Historia: E7-S7

## Contexto
ADR-0033 §4 fija los checkpoints de corrida y ADR-0036 §1 el estado final declarado
(`AK-STATUS`). Quedaban abiertos el dónde y el cómo: qué reloj aplica el intervalo, cuándo se
guardan, cómo se saltea el verificador sin inventar una transición y por dónde entra el rastro
al wake siguiente (con el handoff de toda corrida de E4-S4, ADR-0051). Este ADR registra
esas decisiones; no cambia las de los ADR de origen.

## Decisión
1. **Extracción en el driver, sin reloj en el parser.** `StreamParser` junta las líneas
   `AK-CHECKPOINT:` de los bloques `text` de los mensajes del loop principal (nunca de
   subagentes, `tool_use` ni `result`), sin repetir `(message.id, línea)`, ya redactadas y
   recortadas. El tope lo aplica el arnés en el hilo lector de stdout con la hora de llegada
   (`Instant`): `CheckpointLimiter` acepta el primero de cada ventana de
   `RunRequest::checkpoint_interval` (60 s) y hasta 20 por corrida; el resto se descarta y se
   cuenta (`Declared::checkpoints_dropped`, `checkpoints_dropped_total{role}`). El intervalo es
   un campo del pedido solo para que los tests de punta a punta no esperen un minuto: el worker
   lo toma de `WorkerConfig::checkpoint_interval`, que en producción es siempre la constante
   (sin variable de entorno). El tope por corrida y el de caracteres no se configuran.
2. **Se guardan en vivo.** Cada checkpoint aceptado viaja por `RunRequest::on_checkpoint`
   (como `on_turn`); el worker lo vuelve a redactar con el redactor de la corrida (L-471) y
   `Scheduler::record_checkpoint` inserta la fila de `run_checkpoints` y emite `run.checkpoint`
   en la misma transacción. El `seq` lo lleva el worker (una fila que no entró no deja hueco).
   El receptor termina cuando el pedido suelta el emisor, antes de cerrar la corrida: la base
   solo acepta checkpoints de una corrida abierta. Los canales ya editaban el mensaje de estado
   con `run.checkpoint` (ADR-0044 §7).
3. **La base vuelve a acotar.** `run_checkpoints` es append-only en las dos caras (L-067):
   1 a 200 caracteres sin controles ni bordes, `seq` 1..20 sin huecos (último + 1, con la fila
   de la corrida bloqueada), corrida abierta, tenant e issue copiados de la corrida.
4. **`AK-STATUS` es la última línea válida del texto final** de una corrida sin error: un
   estado conocido (`done`, `done_with_concerns`, `blocked`, `needs_context`) seguido de nada o
   de `—`, `–`, `-` o `:` y el motivo (≤ 300 caracteres, redactado antes de recortar). Una línea
   con un estado desconocido no cuenta. Se consideran solo con la misma condición que
   `AK-NEEDS-HUMAN` (sin error de contexto, sin cuota diferida, sin reintento del proveedor y
   con `completed` o `max_turns`). Se guarda en `runs.declared_status` y `declared_reason`, de
   escritura única y con la corrida abierta.
5. **`blocked` reutiliza el camino de una verificación fallida.** El worker cierra el job con
   `JobOutcome::Failed` (corrida `failed`, `driver_outcome = agent_blocked`, issue
   `verifying` con su lease de verificación) y, sin correr verificadores, registra con
   `record_verification` un veredicto `passed = false` con un check `declared_status` de motivo
   `agent_blocked` y el motivo del agente como evidencia. Así cuenta un intento
   (`RecoverableFailure`), el breaker del issue y del rol la ven como falla (`runs.outcome =
   failed`) y el motivo vuelve al agente en L2, cercado, como cualquier veredicto. No hay
   transición nueva en la máquina de estados. Sale `run.agent_blocked` en tiempo real.
6. **`needs_context`** con `allow_needs_human` es `AK-NEEDS-HUMAN` con el motivo como pregunta
   (`Scheduler::finish_needs_human`); sin la opción, es `blocked`. Si la corrida trae además una
   línea `AK-NEEDS-HUMAN` aceptada, gana esa y el estado solo se registra. Lo mismo con una acción R3
   pendiente de aprobación (E6-S3): la corrida espera al humano y el estado no tiene efecto.
7. **`done_with_concerns`** pasa al verificador como siempre y emite `run.concerns` (tiempo
   real) apenas se cierra el job, apruebe o no. Un `done` que el verificador rechaza suma
   `status_mismatch_total{role}`; una corrida `completed` sin línea (y sin `AK-NEEDS-HUMAN`),
   `missing_status_total{role}`. El `status_mismatch` es métrica, no evento (ADR-0036).
8. **El rastro viaja en el handoff de E4-S4.** `Handoff::last_checkpoint` (opcional, para
   leer handoffs viejos; redactado como el resto) lleva el texto del último checkpoint guardado
   de la corrida, que el worker conoce porque lo escribió. Entra a L2 dentro de `dato:handoff`
   solo si el wake siguiente no reanuda la sesión (ADR-0051): si la reanuda, el agente ya tiene
   sus checkpoints en la conversación. El resumen final que copia el handoff pierde las líneas
   `AK-STATUS` y `AK-CHECKPOINT`, como ya perdía `AK-NEEDS-HUMAN` (L-491): cada marcador entra
   por su camino.
9. **Reglas en L0 para todo rol.** `rules` suma `AK-CHECKPOINT` y `AK-STATUS` con los tres
   estados comunes; `needs_context` se menciona solo en `rules_needs_human`, así que el L0 de
   cada rol sigue idéntico para todos sus agentes y el de los roles sin la opción no la
   menciona. El golden se regeneró. Las reglas suman unos 75 tokens al prefijo cacheado: el
   piso de L0 que aceptan los tests pasa de 300 a 400 tokens.

## Consecuencias
- Kinds nuevos `run.checkpoint`, `run.concerns` y `run.agent_blocked`, cubiertos por la regla
  `ignore` de `run.*` de las dos tablas de ruteo (sin tocar `policies/routing.toml`) y en
  `known_events.json`. `ak-notify` manda `run.concerns` y `run.agent_blocked` en tiempo real.
  Desde 2026-10-20 (deuda de QA) con clave de fatiga como `failed` (ADR-0034 §1): la base
  (`declared_notice_fatigue`, migración `20261020100000`) suma al payload `failure_class`
  (`run_concerns`, `run_agent_blocked`) y `fatigue {repeats, since}` por `(tenant, rol, clase)`,
  una vez por corrida; los repetidos van al digest como contador. Un `done` libera las claves
  del rol salvo `run_concerns` si ese `done` vino con reparos.
- `FailReason::AgentBlocked` entra al contrato del veredicto.
- Métricas nuevas por rol: `checkpoints_total`, `checkpoints_dropped_total`,
  `missing_status_total`, `status_mismatch_total`, `agent_blocked_total`, `run_concerns_total`.
- Riesgo aceptado: el agente controla el texto, así que puede declarar `blocked` para no ser
  verificado. Eso le cuesta un intento y cuenta para el breaker: no le sirve para cerrar nada.
  Un `done` falso lo sigue atrapando el verificador.
