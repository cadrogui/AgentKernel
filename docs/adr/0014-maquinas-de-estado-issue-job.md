# ADR-0014 · El Issue tiene la máquina de estados de negocio; el Job, solo el ciclo del lease

Estado: aceptada · Fecha: 2026-10-05 · Revisada en E2-S3 (2026-10-06)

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

## Decisiones de E2-S3 (2026-10-06)
Las tres preguntas abiertas se resolvieron al implementar la cola con leases (`crates/scheduler`). Las tablas de `ARCHITECTURE.md §6` y los tests de `ak-domain` ya las reflejan.

- **Cancelación humana → `blocked`.** `JobEvent::Cancel` deriva `IssueEvent::Block` (nueva arista `leased → blocked`), ya no `ReleaseLease`. Re-encolar despertaría a un agente sin trabajo nuevo; un humano reabre con `Reopen`.
- **`aborted_budget` → `paused`.** Nuevo `JobEvent::AbortBudget` (`leased → cancelled`) que deriva `IssueEvent::Pause`, ahora válido también desde `leased`. El issue no pasa por `verifying` ni vuelve a la cola: queda en `paused` hasta un `Reset` (breaker o presupuesto). La corrida termina `aborted_budget`.
- **Falla de infraestructura = lease vencido.** El worker la informa con `JobOutcome::InfraFailure` y el scheduler aplica el mismo camino que el reaper: `ExpireLease` (`leased → queued`, `attempts + 1`, issue a `queued`), sin verificadores. La corrida termina `failed` con outcome `infra_failure`.
- **Lease agotado.** Nuevo `JobEvent::ExhaustLease` (`leased → failed`): si vence un lease con `attempts == max_attempts`, el job falla, el issue pasa a `blocked` (no a `verifying`: no hay artefacto) y se emite `job.failed` en el event log (`source = internal`, `dedupe_key = job.failed:<job_id>`). `max_attempts` es por rol (`SchedulerConfig`) y se copia al job al crearlo.
- **`issues.attempts` sigue contando corridas verificadas**; `jobs.attempts` cuenta leases vencidos. Ninguno de los dos caminos nuevos toca `issues.attempts`.
- **Orden de locks:** job → issue → run → contador `event_seq`, en todo el código (`FOR UPDATE OF j, i`). El contador va siempre último: `append_event` lo toma adentro y lo mantiene hasta el commit, así que una transacción que agrega eventos ya tiene que tener los demás locks (como `reap_expired` al emitir `job.failed`). El checkout y el reaper usan `SKIP LOCKED`. `schedule_actionable` bloquea issues y después inserta jobs nuevos (no espera locks de jobs existentes).
- **Corridas:** el checkout abre la corrida (`starting`) en la misma transacción que el lease; el worker la pasa a `running` con `start_run`. Cancelación humana cierra la corrida como `failed` con outcome `cancelled` (Run no tiene estado `cancelled`).

## Correcciones de QA (2026-10-06)
- **`verifying → queued` por eventos pendientes** (`IssueEvent::PendingEvents`): la corrida pasó verificación pero llegaron eventos durante el lease; el issue no se cierra (`done` es terminal y los perdería).
- **`issues.attempts`** se incrementa con `RecoverableFailure` y `AttemptsExhausted` (en `issues::apply`). `Scheduler::verification_failed` elige entre ambos según `max_issue_attempts` del rol.
- **Motivo de reencolado:** `ApprovalGranted`, `RecoverableFailure`, `Reset` y `Reopen` dejan `issues.requeue_reason`; crear el job lo consume.
- **Sin advisory lock en `schedule_actionable`:** la barrera contra jobs duplicados es el índice único parcial `jobs_one_active_per_issue` (`queued` o `leased`) más `ON CONFLICT DO NOTHING`; varios schedulers pueden correr a la vez. Reemplaza al índice anterior de un solo `leased` por issue. Si E2-S2 necesita un job en espera detrás del arrendado, tiene que cambiar este índice.

## Re-QA (2026-10-06)
- **Nueva arista `verifying → blocked`** (`IssueEvent::PendingEventsExhausted`): se agotaron las reentradas por eventos pendientes. Ver ADR-0003.
- **Los topes los impone el repositorio:** `issues::apply` convierte `RecoverableFailure` en `AttemptsExhausted` al llegar a `issues.max_attempts`, y `PendingEvents` en `PendingEventsExhausted` al pasar `issues.max_pending_reentries`. CHECKs `attempts <= max_attempts` y `pending_reentries <= max_pending_reentries` como red.
- **`issues.block_reason`** (`approval_denied`, `human_cancel`, `lease_exhausted`, `pending_events_limit`) existe si y solo si el issue está `blocked` (CHECK). Lo fija la transición: `ApprovalDenied`, `JobEvent::Cancel`, `JobEvent::ExhaustLease`, `PendingEventsExhausted`; `Reopen` lo borra.

## Re-QA 2 (2026-10-06): la base defiende los topes
- **Grants por columna:** `agentkernel_app` solo puede hacer UPDATE de `state`, `requeue_reason`, `attempts`, `pending_reentries`, `block_reason`, `handled_seq`, `last_event_seq` y `updated_at` de `issues`; nunca de `max_attempts` ni `max_pending_reentries`. Al crear, `max_attempts` va de 1 a 20 y `max_pending_reentries` de 0 a 20 (CHECK).
- **Trigger `issues_guard`:** el estado solo cambia por aristas de §6 (`issue_state_edge_allowed`, que un test compara con `ak-domain`); `attempts`, `handled_seq` y `last_event_seq` nunca bajan; `pending_reentries` solo baja en `verifying → done` o `blocked → queued`.
- **Reapertura humana:** `blocked → queued` solo por `reopen_issue(issue, humano)` (SECURITY DEFINER), que reinicia el contador y registra `issue.reopened` con quién lo pidió. `issues::apply(Reopen)` devuelve error; el camino es `issues::reopen(conn, id, &HumanId)`. La identidad humana la autentica la API (E9); la base solo exige que venga.

## E2-S2 (ADR-0020, 2026-10-07): job en espera y `Supersede`
- Un issue puede tener a la vez un job `leased` y uno `queued` que espera detrás (eventos llegados durante la corrida). Índices únicos `jobs_one_queued_per_issue` y `jobs_one_leased_per_issue` en lugar de `jobs_one_active_per_issue`. El checkout sigue exigiendo el issue en `queued`, así que el que espera no arranca hasta que termina el actual.
- Nueva arista del Job `queued → cancelled` (`JobEvent::Supersede`): un job en cola absorbido por otro del mismo issue (lease vencido con uno esperando) o cancelado porque el issue terminó `failed`. No cambia el issue: la derivación es `JobEvent::issue_event() -> Option<IssueEvent>` (reemplaza a `From<JobEvent> for IssueEvent`).

