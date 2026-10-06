# ADR-0014 · El Issue tiene la máquina de estados de negocio; el Job, solo el ciclo del lease

Estado: aceptada (provisional) · Fecha: 2026-10-05

## Contexto
El diagrama de `ARCHITECTURE.md §6` incluye `queued` y `leased`, pero no dice a qué entidad pertenece. `BACKLOG.md:73` llama `lease()` sobre `Issue`, mientras que el modelo de datos (§7) pone `lease_until` y `worker_id` en `jobs`. `Job` no tiene máquina de estados definida (riesgo R7 en `docs/status/sprint-0.md`).

## Decisión
- El diagrama de §6 es el del **Issue**. Es el estado que ven los humanos, los verificadores y los objetivos.
- El **Job** tiene su propio ciclo, corto y técnico: `queued → leased → completed | failed | cancelled` y `leased → queued` (lease vencido, `attempts + 1`).
- El Issue pasa a `leased` cuando uno de sus jobs se arrienda, y deja `leased` cuando ese job termina. Un issue tiene a lo sumo un job `leased` a la vez (los demás esperan, como dice `BACKLOG.md:200`).
- `lease_until`, `worker_id` y `attempts` del lease viven en `jobs`. `issues.attempts` cuenta corridas verificadas, no leases.

## Consecuencias
- E0-S3 implementa dos enums con transiciones exhaustivas y una función que deriva el estado del Issue a partir del evento del Job, sin estado compartido mutable.
- Provisional: se revisa al cerrar E2-S3 (scheduler) con evidencia real.
