# ADR-0003 · Ningún agente despierta sin trabajo accionable

Estado: aceptada · Fecha: 2026-10-05

## Contexto
En Paperclip, el heartbeat despierta al LLM para preguntar si hay trabajo. En una medición real, los agentes ociosos se llevaron el 66% del contexto y entregaron el 6% de los issues.

## Decisión
La decisión de despertar es una consulta SQL (`is_actionable`). La vivacidad se controla con leases y heartbeats del worker, nunca con el modelo. La métrica `wakes_idle_total` debe ser 0 y se verifica con un soak test.

## Consecuencias
- El trabajo llega por eventos, no por sondeo.
- Los agentes no "piensan" entre tareas; toda memoria entre wakes es explícita (handoff, archivos, modelo del mundo).
