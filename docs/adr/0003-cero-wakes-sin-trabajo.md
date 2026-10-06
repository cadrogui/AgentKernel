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
- `Scheduler::schedule_actionable` crea los jobs y copia el motivo al job (`trigger_seq`, `requeue_reason`, y `handled_seq_before`, que fija el insert). Al crear el job, el motivo del issue queda consumido.
- **Wake ocioso, medido sobre los datos** (corrección de QA): un lease cuyo job no tiene ni un evento posterior a `handled_seq_before` ni un `requeue_reason`. Sube, por ejemplo, si alguien crea con `jobs::insert` un job para un evento ya atendido. `runs_without_progress{role}` cuenta corridas que terminan con el issue en el estado de arranque (`runs.progressed = false`). Ambas viven en el registro de `ak-telemetry` y salen en `/metrics`.
- **Tope por issue:** `Scheduler::verification_failed` suma `issues.attempts` en cada vuelta verifying → queued; al llegar a `max_issue_attempts` del rol, el issue pasa a `failed`. Sin el tope, un bucle de fallas recuperables despertaba sin fin.
- **Eventos durante una corrida:** si `verification_passed` encuentra `last_event_seq > handled_seq`, el issue no se cierra: vuelve a `queued` (`IssueEvent::PendingEvents`) y el scheduler crea un job para esos eventos.
- Métricas en proceso (`ak_scheduler::Metrics`) hasta que exista el exportador de Prometheus. El soak de 24 h real queda para el entorno dev; el test lo simula con reloj manual.

## Pendiente para E2-S2 (relación evento ↔ issue/job)
Hoy el issue guarda solo el máximo `seq` asociado (`last_event_seq`, con `GREATEST`) y el máximo atendido (`handled_seq`). Si un evento se asocia fuera de orden (seq 5 después de que se atendió el 7), queda dado por atendido sin que ningún job lo haya visto. Además, `done` y `failed` son terminales: un evento que llega a un issue cerrado no lo reabre. E2-S2 (coalescing) tiene que reemplazar el par de contadores por una relación explícita evento ↔ issue (y job que lo cubrió), y decidir qué pasa con eventos sobre issues terminales.
