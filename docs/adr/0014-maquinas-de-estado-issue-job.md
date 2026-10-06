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

## Ampliación (E0-S3, 2026-10-05)
Decisiones tomadas al implementar `crates/domain`. Las tablas completas están en `ARCHITECTURE.md §6`.

- **Nueva arista del Issue `leased → queued`** (lease vencido o job cancelado). Sin ella, un job que vuelve a `queued` por lease vencido dejaba al issue en `leased` sin salida.
- **Derivación Job → Issue** como función pura (`From<JobEvent> for IssueEvent`): `lease` → `lease`; `complete` → `run terminó`; `complete` con solicitud R3 → `R3 solicitado`; `fail` → `run terminó`; `cancel` y lease vencido → `leased → queued`. Un job `failed` pasa por verificación para que `issues.attempts` se cuente en un solo lugar y `intentos agotados` pueda cortar el bucle.
- **Job `cancel` solo desde `leased`**, como dice la decisión original. Cancelar un job todavía en `queued` no está definido; se agrega si el scheduler (E2-S3) lo necesita.
- **Terminal = sin transiciones salientes** (riesgo R8). Issue: `done`, `failed`. Job: `completed`, `failed`, `cancelled`. Run: `finished`, `failed`, `aborted_budget`. Approval: `rejected`, `expired`, `superseded`. Procedure: `retired`. La propiedad de E0-S3 se prueba como "ninguna transición sale de un terminal", y los tests verifican además que los terminales declarados coinciden con los estados sin aristas.
- **Approval** (riesgo R9): `approved → superseded` está permitido cuando cambia el hash (invariante 6), por eso `approved` no es terminal. `expired` es el resultado del timeout y equivale a un rechazo: lleva al issue a `blocked` igual que `rejected`. Aprobar exige `HumanId` y el mismo hash pedido; con otro hash no cambia nada.
- **Run**: `failed` y `aborted_budget` se alcanzan desde `starting`, `running` y `awaiting_tool`; `finished` solo desde `running`.

## Preguntas abiertas para E2-S3 (de QA, 2026-10-06)
- La cancelación humana de un job debería llevar el issue a `blocked`, no a `queued`; si no, re-encolar vuelve a despertar a un agente.
- `aborted_budget` hoy pasa por `verifying → queued`; debería ir a `paused`, o el scheduler tiene que pausar antes de re-arrendar (invariante 2).
- Una falla de infraestructura (worker muerto, sandbox caído) debería tratarse como lease vencido y no pasar por verificadores sin artefacto.
