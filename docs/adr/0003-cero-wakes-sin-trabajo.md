# ADR-0003 · Ningún agente despierta sin trabajo accionable

Estado: aceptada · Fecha: 2026-10-05

## Contexto
En Paperclip, el heartbeat despierta al LLM para preguntar si hay trabajo. En una medición real, los agentes ociosos se llevaron el 66% del contexto y entregaron el 6% de los issues.

## Decisión
La decisión de despertar es una consulta SQL (`is_actionable`). La vivacidad se controla con leases y heartbeats del worker, nunca con el modelo. La métrica `wakes_idle_total` debe ser 0 y se verifica con un soak test.

## Consecuencias
- El trabajo llega por eventos, no por sondeo.
- Los agentes no "piensan" entre tareas; toda memoria entre wakes es explícita (handoff, archivos, modelo del mundo).

## Implementación (E2-S5, 2026-10-06)
- `issue_is_actionable(issues)` en SQL (migraciones `20261006120000` y `20261006180000`): sin job `queued`/`leased` y con motivo: evento nuevo (`open` o `queued` con `last_event_seq > handled_seq`) o reencolado con motivo registrado (`queued` con `issues.requeue_reason`: aprobación, falla recuperable, reset o reapertura). Un issue `queued` sin motivo no despierta a nadie. Aprobaciones, dependencias y KR entrarán como eventos asociados al issue (`issues::attach_event`) cuando existan sus tablas.
- `Scheduler::schedule_actionable` crea los jobs. El motivo del job (`trigger`, `trigger_seq`, `requeue_reason`, `handled_seq_before`) lo deriva el SQL de `jobs::insert` desde el issue, no quien llama. Al crear el job, el motivo del issue queda consumido.
- **Wake ocioso, medido sobre los datos** (corrección de QA): un lease cuyo job no tiene ni un evento posterior a `handled_seq_before` ni un `requeue_reason`. Sube, por ejemplo, si alguien crea con `jobs::insert` un job para un evento ya atendido. `runs_without_progress{role}` cuenta corridas que terminan con el issue en el estado de arranque (`runs.progressed = false`). Desde ADR-0022 el progreso se decide al cerrar el ciclo de la corrida, verificación incluida: una corrida verificada que devuelve el issue a `queued` no avanzó. Ambas viven en el registro de `ak-telemetry` y salen en `/metrics`.
- **Topes por issue, impuestos por el repositorio** (`issues::apply`, para cualquier llamador; CHECK como red): `attempts` sube en cada falla verificada y, al llegar a `issues.max_attempts`, la falla se aplica como `AttemptsExhausted` (`failed`). Los topes los fija quien crea el issue (por rol).
- **Eventos durante una corrida:** si `verification_passed` encuentra `last_event_seq > handled_seq`, el issue no se cierra: vuelve a `queued` (`IssueEvent::PendingEvents`) y el scheduler crea un job para esos eventos. Cada vuelta suma `issues.pending_reentries` y `pending_events_reentries_total`. Al pasar `max_pending_reentries`, el repositorio aplica `PendingEventsExhausted`: el issue queda `blocked` con `block_reason = pending_events_limit` y se emite `issue.blocked`. El contador solo se reinicia al cerrar (`verifying → done`) y con la reapertura humana (`reopen_issue`). La llegada de un evento nunca lo reinicia: un eco tardío del agente llega con el issue ya en `queued` y no se distingue de uno externo (re-QA: con ese reinicio hubo 50 corridas sin corte). Corta el eco del propio agente (comenta, vuelve el webhook, reentra); la solución de fondo es no asociar los eventos propios (criterios en E1-S2 y E2-S1).
- Métricas en proceso (`ak_scheduler::Metrics`) hasta que exista el exportador de Prometheus. El soak de 24 h real queda para el entorno dev; el test lo simula con reloj manual.

## Deuda para E2-S2 (relación evento ↔ issue/job)
- **Asociación fuera de orden:** el issue guarda solo el máximo `seq` asociado (`last_event_seq`, con `GREATEST`) y el máximo atendido (`handled_seq`). Si un evento se asocia tarde (seq 5 después de que un job cubrió hasta el 7), queda dado por atendido sin que ningún job lo haya visto. Hoy no pasa porque la asociación sigue el orden del log, pero E2-S2 (coalescing) tiene que reemplazar el par de contadores por una relación explícita evento ↔ issue (y job que lo cubrió).
- **Eventos sobre issues terminales, a propósito:** `done` y `failed` no tienen transiciones de salida (ADR-0014, R8). Un evento asociado a un issue cerrado se registra en el log y en `last_event_seq`, pero no lo reabre ni crea trabajo: se descarta a propósito, para que un issue cerrado no despierte agentes. Si hace falta seguimiento, las reglas (E2-S1) crean un issue nuevo.
- **Residual aceptado (severidad baja):** con sus grants por columna, la aplicación puede escribir `requeue_reason` o subir `last_event_seq` de un issue `queued` y así fabricar un motivo de wake que `wakes_idle_total` no ve como ocioso. Se acepta porque quien lo haría es la propia app (el plano de control, no el agente): la base impide bajar contadores, saltear aristas, editar topes, reabrir sin humano y crear issues con historia (trigger `issues_insert_guard`, re-QA ronda 4). Cerrarlo del todo exige mover también esas escrituras a funciones SECURITY DEFINER; se revisa si aparece un escritor no confiable.

## Deuda pagada en E2-S1/E2-S2 (ADR-0020, 2026-10-07)
- **Asociación fuera de orden:** la relación explícita `issue_events` (evento ↔ issue ↔ job que lo cubrió) decide qué está pendiente. Un evento `create`/`update` sin job hace accionable al issue y bloquea su cierre aunque su `seq` sea menor que `handled_seq`; el job que lo cubre no cuenta como wake ocioso (`JobRecord::covered_events`, contado desde `issue_events`). Los contadores quedan para medir wakes ociosos.
- **Eco del propio agente:** el router anota (`annotate`) los eventos con `payload.actor = "self"`: no suben `last_event_seq` ni crean jobs, y no disparan `PendingEvents`.
- **Lease:** al arrendar, el job cubre todo lo asociado hasta ese momento. Un eco tardío que llega con el issue en `queued`, antes del checkout, ya no provoca otra reentrada (el test de re-QA (a) se reescribió: ahora la corrida siguiente lo cubre y el issue cierra).

