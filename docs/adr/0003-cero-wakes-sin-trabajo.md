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
- `issue_is_actionable(issues)` en SQL (migración `20261006120000`): sin job `queued`/`leased` y, o bien `open` con `last_event_seq > handled_seq`, o bien `queued` (volvió a la cola por aprobación, falla recuperable, reset o reapertura). Aprobaciones, dependencias y KR entrarán como eventos asociados al issue (`issues::attach_event`) cuando existan sus tablas.
- `Scheduler::schedule_actionable` es el único camino que crea jobs y registra el motivo (`jobs.trigger`). `wakes_idle_total` cuenta leases de jobs sin motivo; `runs_without_progress{role}` cuenta corridas que terminan con el issue en el estado de arranque (`runs.progressed = false`).
- Métricas en proceso (`ak_scheduler::Metrics`) hasta que exista el exportador de Prometheus. El soak de 24 h real queda para el entorno dev; el test lo simula con reloj manual.
