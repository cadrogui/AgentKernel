# ADR-0075 · Parada de emergencia de la plataforma

Estado: propuesta · Fecha: 2026-12-20 · Plan: C-08 (`docs/status/plan-2026-12-17.md`, Etapa 3 · T-11, T-12 y T-13) · Extiende ADR-0014, ADR-0022, ADR-0024, ADR-0030, ADR-0031, ADR-0033, ADR-0034, ADR-0042, ADR-0047, ADR-0052, ADR-0054, ADR-0057, ADR-0060 y ADR-0074

## Contexto

Hoy AgentKernel dispone de mecanismos parciales para frenar trabajo:

- **Pausa manual por rol o por issue** (ADR-0060, `migrations/20261019080100_manual_pause_functions.sql:41-170`): `pause_role` excluye un rol en `job_dispatchable` y `pause_issue` solo pausa issues en estado `queued` (`manual_pause_functions.sql:120-123`); ninguno corta corridas vivas, verificadores ni herramientas largas.
- **Presupuestos y circuit breaker** (ADR-0022, `crates/drivers/src/decorators/budget.rs:88-119`): frenan por gasto o por falta de progreso, por alcance, pero no ofrecen un freno inmediato y manual de toda la plataforma.
- **Cuota de suscripción** (ADR-0033/0035, `migrations/20261015110000_provider_quota_and_role_holds.sql:68-87`): retiene roles mediante `role_holds` y se levanta automáticamente al vencer el hold tras una sonda.

Antes de dejar a la plataforma operar de forma sostenida (Etapa 3, `docs/status/plan-2026-12-17.md:79-89`), hace falta un botón de parada de emergencia que detenga de inmediato todo despacho nuevo y corte lo que esté corriendo ante un agente en bucle caro, una regla de ruteo mal configurada, una credencial comprometida o una publicación indebida.

Este ADR fija el diseño que implementarán **T-11** (base de datos y despacho), **T-12** (API v1, `akctl` y avisos) y **T-13** (corte de corridas, verificadores y herramientas vivas).

## Decisión

La parada de emergencia es un estado persistido por tenant en Postgres, gobernado exclusivamente por funciones `SECURITY DEFINER` concedidas a `agentkernel_operator` (nunca a `agentkernel_app`), decidido en SQL para el despacho (`job_dispatchable`) y observado por el worker para cortar todo trabajo vivo con latencia acotada.

### 1. Alcance de la parada

- **Decisión:** la parada es **por tenant (`tenant_id`)**, coherente con todas las tablas de control del esquema (`events`, `issues`, `jobs`, `runs`, `budgets`, `role_pauses`, `role_holds`, `api_keys`).
- **Hoy y en multi-tenant:** hoy existe un único tenant (`TenantId::INTERNAL`), de modo que parar el tenant de la key detiene toda la plataforma. En un despliegue multi-tenant, una emergencia en un tenant no detiene a los demás ni permite que la key de un tenant detenga a otro.
- **Worker multi-tenant:** `jobs::lock_next_ready` (`crates/store/src/jobs.rs:180-198`) selecciona jobs entre todos los tenants filtrando cada fila con `job_dispatchable(j, $1)` sobre `j.tenant_id`. Un worker que atiende varios tenants deja de despachar únicamente los jobs del tenant parado y sigue atendiendo los demás; del mismo modo, el monitoreo de corte de lo vivo (§5) consulta la parada para `lease.tenant_id` (corrida/verificación) o `job.tenant_id` (herramienta larga).
- **Descartado:** una parada global sin `tenant_id`. Rompería el aislamiento de tenants de `api_keys` (`crates/api/src/auth.rs:93-103`) y `GET /v1/stats` (`crates/api/src/handlers.rs:610-620`), y obligaría a introducir un rol o scope super-tenant que hoy no existe.

### 2. Qué se detiene exactamente

**Criterio rector:** se detiene todo lo que **gasta tokens o dinero, ejecuta código/herramientas o publica/modifica sistemas externos**; sigue funcionando lo que **registra hechos en el log o proyecciones** y lo que **cierra estado para mantener la base coherente**.

| Componente / acción | Durante la parada | Justificación y punto de control |
|---|---|---|
| Despacho de jobs (`jobs::lock_next_ready`) | **Se detiene** | No abre corridas nuevas ni gasta tokens: `NOT platform_is_halted(j.tenant_id)` en `job_dispatchable` (§4). |
| Corridas vivas (`ak-worker::run_job`, `claude_cli` y `own_loop`) | **Se detiene** | Gasta tokens y ejecuta código en el sandbox: corte por `halt_cancel` (§5), revocación de credenciales y vuelta a `queued`. |
| Verificadores en curso (`ak-worker::verify`, `SandboxExec::with_cancel`) | **Se detiene** | Ejecuta código/contenedores (`ak-verify-*`): corte por `halt_cancel` (§5). En `canary` (`crates/verifiers/src/canary.rs:593`), la cancelación conserva su `rollout undo` a la revisión fijada para no dejar un deploy a medias. |
| Herramientas largas en cola y corriendo (`ak-worker::tools`) | **Se detiene** | `ToolRunner::start_queued` (`crates/ak-worker/src/tools.rs:95-157`) no arranca `tool_jobs` en `queued` del tenant parado; `tools::execute` (`tools.rs:527-540`) recibe `CancelFlag` y mata las que estén en `running`. |
| Merge autónomo (ADR-0052) y publicación de ramas/PR (ADR-0074 §5) | **Se detiene** | Publica y modifica la forja: `Worker::process_merges` (`crates/ak-worker/src/lib.rs:1102-1153`) no evalúa ni solicita merges de un tenant parado; la fase de `push`/PR (T-16b/T-17b) comprueba la parada antes de pedir credencial o empujar. |
| Planificador por objetivo (ADR-0054, `PlannerConsumer` y `record_planning`) | **Se detiene** | Crea trabajo autónomo: el bucle del consumidor `planner` (`crates/scheduler/src/planning.rs:86-120`) saltea eventos de tenants parados sin marcarlos consumidos (se procesan al reanudar), y `record_planning` exige `NOT platform_is_halted(tenant)`. |
| Emisión de credenciales del broker (`ak-broker`) | **Se detiene** | Defensa en profundidad: `issue_credential`, `issue_merge_credential`, `issue_verification_credential` (y `issue_publish_credential`, ADR-0074 §5.3) comprueban `NOT platform_is_halted(v_tenant_id)` en SQL (`42501` → `Broker::deny(..., "platform_halted", ...)`). La **revocación** (`crates/broker/src/lib.rs:512-520`) sigue siempre. |
| Router (`ak-rules`, consumidor `router`) y `worldmodel` | **Sigue** | Solo registra y asocia eventos a issues en `queued` (sin despachar) y mantiene el grafo al día; no pierde webhooks ni acumula lag en el outbox. |
| Ingress (`ak-server /hooks/*`, ADR-0023) | **Sigue** | Acepta webhooks firmados y los escribe en `events` (registro canónico de hechos). |
| Temporizadores de coherencia de estado | **Siguen** | `reap_expired`, `expire_approvals`, `reap_stale_verifications`, `expire_tool_jobs`, `lose_worker_tool_jobs`, confirmación de merge (`pr.closed` de un merge ya solicitado en la forja), `Worker::recover` (`crates/ak-worker/src/lib.rs:1236`) y `reconcile_containers` (`lib.rs:1505`). No ejecutan código de agentes ni gastan tokens; cierran estado y limpian huérfanos. |
| Avisos (Slack, Telegram) y digest (`ak-notify`, `efficiency.daily`) | **Siguen** | Deben entregar `platform.halted`, `platform.resumed` y alertas operativas; no despiertan modelos ni gastan tokens. |

- **Descartado:** detener también el ingress o el router (perdería webhooks firmados de la forja/alertas o dejaría el outbox retenido sin necesidad, porque `job_dispatchable` ya impide cualquier despacho); detener los temporizadores de vencimiento (dejaría aprobaciones R3 vigentes indefinidamente, violando el invariante 6, y dejaría leases o contenedores huérfanos sin limpiar).

### 3. Representación en la base

- **Tabla append-only `platform_halts`:** mismo patrón probado que `role_holds` (`migrations/20261015110000_provider_quota_and_role_holds.sql:68-87`): nunca se editan ni borran filas; vale la fila más nueva de cada tenant ordenada por `seq DESC`.
  - `seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY` (L-150: orden determinista aun cuando dos operaciones ocurran dentro del mismo `now()`).
  - `id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()`
  - `tenant_id uuid NOT NULL REFERENCES tenants(id)`
  - `action text NOT NULL CHECK (action IN ('halt', 'resume'))`
  - `reason text CHECK (reason IS NULL OR (length(btrim(reason)) >= 1 AND length(reason) <= 500))`, más `CHECK (action <> 'halt' OR reason IS NOT NULL)` (motivo obligatorio y acotado ≤ 500 caracteres al parar; opcional al reanudar).
  - `human text NOT NULL CHECK (length(btrim(human)) BETWEEN 1 AND 200)`
  - `key_id uuid REFERENCES api_keys(id)` (`NULL` únicamente en el camino directo de operador cuando `ak-server` está caído, §9).
  - `key_prefix text`, con `CHECK ((key_id IS NULL) = (key_prefix IS NULL))`.
  - `via jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(via) = 'object' AND length(via::text) <= 1024)` (mismo tope que `manual_pause_check_args`, `migrations/20261019080100_manual_pause_functions.sql:33-36`).
  - `created_at timestamptz NOT NULL DEFAULT now()`
  - Índice: `CREATE INDEX platform_halts_latest ON platform_halts (tenant_id, seq DESC);`
  - Trigger `BEFORE UPDATE OR DELETE` que rechaza cualquier mutación o borrado (`insufficient_privilege`), garantizando historial inmutable.
- **Permisos:**
  - `agentkernel_app`: solo `SELECT` sobre `platform_halts` (sin `INSERT`, `UPDATE` ni `DELETE`).
  - Función de lectura `platform_is_halted(p_tenant_id uuid) RETURNS boolean` (`LANGUAGE sql STABLE`, accesible para `agentkernel_app` y `agentkernel_operator`):
    `SELECT COALESCE((SELECT action = 'halt' FROM public.platform_halts WHERE tenant_id = p_tenant_id ORDER BY seq DESC LIMIT 1), false)`.
  - Funciones de escritura (`SECURITY DEFINER`, `SET search_path = pg_catalog, public, pg_temp`, `REVOKE ALL … FROM PUBLIC`, `GRANT EXECUTE … TO agentkernel_operator`, **nunca** a `agentkernel_app`):
    1. **Camino principal por API (doble defensa — rol operador + secreto de key personal verificado en la base):**
       - `halt_platform_with_key(p_prefix text, p_secret text, p_reason text, p_via jsonb) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, halted_at timestamptz)`
       - `resume_platform_with_key(p_prefix text, p_secret text, p_reason text, p_via jsonb) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, resumed_at timestamptz)`
       - Compara `sha256(p_secret)` en tiempo constante contra `api_keys.secret_sha256` (patrón de `purge_memory_with_key`, `migrations/20261020200000_memory_entries.sql:149-163`), exige `revoked_at IS NULL` y `'operate' = ANY (k.scopes)` (si no, `42501`), y fija `tenant_id = k.tenant_id`, `human = k.owner`, `key_id = k.id`, `key_prefix = k.prefix`.
    2. **Camino de respaldo directo a la base (cuando `ak-server` está caído, §9):**
       - `halt_platform(p_tenant_id uuid, p_human text, p_reason text, p_via jsonb) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, halted_at timestamptz)`
       - `resume_platform(p_tenant_id uuid, p_human text, p_reason text, p_via jsonb) RETURNS TABLE (changed boolean, halt_id uuid, seq bigint, resumed_at timestamptz)`
       - Valida `p_human`, `p_reason` y `p_via`, deja `key_id = NULL`, `key_prefix = NULL` y delega en la misma lógica interna que `*_with_key`.
- **Serialización e idempotencia:**
  - Ambas operaciones toman `pg_advisory_xact_lock(hashtextextended('platform_halt:' || v_tenant_id::text, 0))` para serializar `halt` y `resume` concurrentes del mismo tenant.
  - `halt_platform*`: si la fila más nueva del tenant ya tiene `action = 'halt'`, **no** inserta fila ni emite evento duplicado y devuelve `(changed = false, halt_id = última.id, seq = última.seq, halted_at = última.created_at)`. Si no estaba parada, inserta `'halt'`, emite `platform.halted` vía `append_event_core` y devuelve `(changed = true, …)`.
  - `resume_platform*`: si el tenant no está parado (sin filas o última fila `'resume'`), **no** inserta fila ni emite evento duplicado y devuelve `(changed = false, halt_id = última.id, seq = última.seq, resumed_at = última.created_at)` (con `NULL` si nunca hubo parada). Si estaba parada, inserta `'resume'`, emite `platform.resumed` vía `append_event_core` y devuelve `(changed = true, …)`.
- **Descartado:** una tabla de una sola fila mutable por tenant (`UPDATE` de `halted = true/false`), porque pierde la trazabilidad directa de quién paró y reanudó cada episodio en SQL y exige permisos de `UPDATE`; también se descartó conceder `halt_platform_with_key` a `agentkernel_app`, porque las pausas manuales (`migrations/20261019080100_manual_pause_functions.sql:177-180`) ya establecen el límite de que solo `agentkernel_operator` puede alterar el estado operativo.

### 4. Despacho y carrera de checkout

- **Redefinición de `job_dispatchable`:** la última versión vigente es `migrations/20261019070000_quota_failover.sql:236-244`. Se reemplaza con `CREATE OR REPLACE FUNCTION job_dispatchable(j jobs, p_now timestamptz) RETURNS boolean` anteponiendo `NOT platform_is_halted(j.tenant_id)` como primera condición (cortocircuito inmediato antes de evaluar presupuestos, holds o batching) y conservando todas las condiciones vigentes:
  - `NOT platform_is_halted(j.tenant_id)`
  - `AND NOT role_is_paused(j.tenant_id, j.role, p_now)`
  - `AND issue_exhausted_budget(j.issue_id, p_now) IS NULL`
  - `AND (NOT role_held(j.tenant_id, j.role, job_severity(j), p_now) OR quota_failover_denial(j, p_now) IS NULL)`
  - `AND NOT quota_probe_busy(j.tenant_id, j.role, p_now)`
  - `AND job_batch_released(j, p_now)`
- **Motivo y test de regresión:** `job_dispatchable` devuelve `boolean` (no un motivo); en SQL el predicado se llama `platform_is_halted` y en eventos/diagnósticos/errores del broker el motivo es `platform_halted`. En `crates/scheduler/tests/quota.rs:652-667`, `"platform_is_halted"` se agrega a la lista de subcadenas comprobadas por `job_dispatchable_keeps_every_condition`.
- **Carrera de checkout:** si un worker ya ejecutó `jobs::lock_next_ready` (`crates/store/src/jobs.rs:180-198`) dentro de `checkout_where` (`crates/scheduler/src/lib.rs:813-865`) con un snapshot anterior al `COMMIT` de `halt_platform*`, el job nace `leased`. Para cerrar la ventana antes de gastar tokens o tocar el sandbox, `run_job` (`crates/ak-worker/src/lib.rs:1723`) revalida `platform_is_halted(lease.tenant_id)` **en dos puntos exactos**:
  1. Antes de `issue_credentials` (`lib.rs:1935`) y `prepare_run_workspace` (`lib.rs:2016`), para evitar emitir credenciales o clonar el repo si ya llegó la parada.
  2. Justo antes de `tokio::task::spawn_blocking` que invoca `stack.run(&request)` (`lib.rs:2185`), por si la parada llegó durante la compilación del contexto o el clon.
  Si cualquiera de las dos comprobaciones ve la parada activa, la corrida no se lanza: se asienta vía `record_unlaunched` (invariante 3) y se cierra con `JobOutcome::PlatformHalted` (job e issue de vuelta a `queued`, sin contar intento ni breaker). Además, el broker rechaza `issue_credential` si la parada llega entre el paso 1 y la emisión, y el monitor de parada (§5) corta cualquier corrida que ya hubiese cruzado el paso 2.
- **Descartado:** tomar el `CHECKOUT_CAP_LOCK` (`crates/scheduler/src/lib.rs:298`) dentro de `halt_platform*` para bloquear checkouts concurrentes. Acoplaría la parada de emergencia al lock de despacho (que podría estar demorado por un checkout lento) cuando la revalidación en `run_job` + el corte vivo cierran la carrera sin contención.

### 5. Cortar lo vivo

- **Detección y latencia máxima:**
  - Hoy `heartbeat_loop` (`crates/ak-worker/src/lib.rs:5074-5094`) y `verification_heartbeat_loop` (`lib.rs:5050-5070`) corren cada `lease.heartbeat_interval()` = `ttl / 3` (`crates/scheduler/src/lib.rs:122-124`), que con `DEFAULT_LEASE_TTL_SECS = 60` (`crates/ak-worker/src/config.rs:24`) son **20 segundos** (y mayor si se sube el TTL). Esperar 20 s en una parada de emergencia es inaceptable.
  - **Decisión:** el worker lanza una tarea liviana dedicada `halt_watch_loop(pool, tenant_id, interval, halt_cancel)` junto a cada corrida viva, cada verificación viva y cada herramienta larga viva (o compartida por tenant dentro del worker). Consulta `SELECT platform_is_halted($1)` (lectura única por índice `platform_halts_latest`) cada `AK_HALT_POLL_INTERVAL_MS` (por defecto **2000 ms**, acotado `200..=10000 ms`; sobreescribible en `WorkerConfig` para tests, como `checkpoint_interval`). Garantiza una **latencia máxima de detección ≤ 2 s**; sumado al `kill` del proceso/contenedor, el corte efectivo queda bajo **5 s**.
  - Mientras el worker corta, guarda la rama y cierra el job, `heartbeat_loop` sigue latiendo el lease para que el reaper no interfiera con el cierre limpio.
- **Señal de cancelación separada de "lease perdido" y de "presupuesto":**
  - Hoy `run_job` crea un único `cancel = CancelFlag::new()` (`crates/ak-worker/src/lib.rs:1963`), asume `let mut lease_lost = cancel.is_cancelled()` (`lib.rs:2279`), y `BudgetGuardDecorator` usa `request.cancel.child()` (`crates/drivers/src/decorators/budget.rs:115`) para cortar por presupuesto sin activar la bandera padre (`crates/drivers/src/port.rs:216-225`).
  - **Decisión:** se reutiliza la jerarquía de `CancelFlag`:
    - `lease_cancel = CancelFlag::new()` → solo la activa `heartbeat_loop` al recibir `Heartbeat::Lost`.
    - `halt_cancel = lease_cancel.child()` → la activa `halt_watch_loop` al ver `platform_is_halted = true` (y también refleja `lease_cancel` por herencia).
    - `RunRequest::cancel` recibe `halt_cancel` (y `BudgetGuardDecorator` crea su propio `child()` de `halt_cancel`).
    - Al volver el driver (`lib.rs:2279`), la precedencia es inequívoca:
      1. `lease_cancel.is_cancelled()` → **lease perdido** (gana sobre todo: el worker no cierra el job, queda para el reaper).
      2. `result.outcome == RunOutcome::AbortedBudget` → **presupuesto agotado** (`JobOutcome::AbortedBudget`).
      3. `!lease_cancel.is_cancelled() && halt_cancel.is_cancelled()` → **parada de emergencia** (`platform_halted`).
    - Ambos arneses (`crates/drivers/src/claude_cli/mod.rs:415` y `crates/drivers/src/own_loop/mod.rs:464,651,773`) ya observan `request.cancel`, matan el contenedor/grupo de procesos y devuelven `RunOutcome::Failed(FailureKind::Cancelled { after_ms })`, sin cambios en `ExecutionPort`.
- **Resultado que deja una corrida viva cortada:**
  - **Sandbox y credenciales:** se confirma la muerte del proceso/contenedor y se revocan todas las credenciales emitidas (`crates/ak-worker/src/lib.rs:2232-2252`), igual que hoy.
  - **Asiento en el ledger (invariante 3):** `MeteringDecorator` asienta todo el uso acumulado hasta el corte (`lib.rs:2183-2185`).
  - **Handoff:** se registra con `Handoff::interrupted(result.handoff.take(), lease.run_id, "corrida interrumpida por parada de emergencia de la plataforma", "retomar la tarea cuando un operador reanude la plataforma", ...)` acotado a `HANDOFF_MAX_TOKENS` (`lib.rs:2374-2402`).
  - **Guardado de la rama (`repo_save`, ADR-0074 §4):** se ejecuta el guardado al espejo si `workspace_repo.is_some()` y el sandbox está confirmado muerto (`lib.rs:2529-2659`), pero con un **tope de tiempo acotado de emergencia**: `min(self.config.repo_git_timeout, Duration::from_secs(30))`, para que una parada no quede retenida hasta 5 minutos. Si vence ese plazo de 30 s, se registra `warn` y se omite el guardado sin bloquear el issue (vuelve a `queued`); si falla por manipulación o corrupción (p. ej. `HistoryRewritten`, `Symlink`, `NestedRepo`), sí aplica `finish_repo_save_failed` igual que en cualquier cierre.
  - **Corrida (`runs`):** `state = failed` (`RunEvent::Fail`), `outcome = cancelled` (`RunOutcome::Cancelled`, ya existente en `crates/store/src/runs.rs:20,33`), `driver_outcome = "platform_halted"` (mismo campo que `"needs_human"` y `"agent_blocked"` en `lib.rs:2660-2664`).
  - **Job e issue:** se agrega `JobOutcome::PlatformHalted` en `crates/scheduler/src/lib.rs:240`. En `Scheduler::finish`, sigue exactamente el patrón de `JobOutcome::QuotaDeferred` (`crates/scheduler/src/lib.rs:1002-1017`):
    - `jobs::supersede_queued(&mut tx, job.issue_id, Some(job.id))`
    - `jobs::release(&mut tx, job.id, JobEvent::Defer)` → `JobEvent::Defer` (`crates/domain/src/job.rs:34-36,77,104`) devuelve el job `leased → queued` **sin incrementar `attempts`**, y deriva `IssueEvent::ReleaseLease` (`crates/domain/src/issue.rs:110-114`), que devuelve el issue `leased → queued` **sin incrementar `issues.attempts`**. Como el job vuelve a `queued` conservando su `trigger` y `requeue_reason` originales, no requiere una transición nueva ni un `requeue_reason` nuevo para `leased → queued`, y respeta el invariante 2.
    - `end_run(..., RunEvent::Fail, RunOutcome::Cancelled, now)` y `tx.commit()` directo, **sin** `close_with_breaker` (no cuenta para el breaker del issue ni del rol).
    - Con `platform_is_halted` verdadero, `job_dispatchable` retiene el job en `queued` hasta que un humano reanude.
- **Otros estados vivos:**
  - **En `verifying`:** `halt_watch_loop` activa `halt_cancel` (hijo de `lost` de `verification_heartbeat_loop`, `crates/ak-worker/src/lib.rs:2908-2926`), pasado a `SandboxExec::with_cancel`. El verificador mata `ak-verify-*` (en `canary`, ejecuta `rollout undo` antes de salir). Al volver con `halted`, el worker no escribe un veredicto fallido (que contaría intento y breaker): llama a `Scheduler::abort_verification_for_halt(run_id, issue_id)`, que consume `verification_leases` y transiciona el issue `verifying → queued` **sin contar intento ni breaker**. Como el job de esa corrida ya cerró `completed` al entrar a `verifying`, para que `schedule_actionable` pueda recrear un job accionable al reanudar sin violar el invariante 2:
    1. Se habilita `IssueEvent::ReleaseLease` desde `Verifying` (`Leased | Verifying => Some(Queued)` en `crates/domain/src/issue.rs:110-114`, tabla de test y `docs/ARCHITECTURE.md §6`, más la arista en `issue_state_edge_allowed`).
    2. Se agrega `RequeueReason::PlatformHalted` (`platform_halted`) al enum SQL `requeue_reason`, a `crates/store/src/issues.rs:162`, a `crates/api/src/dto.rs:134` y a `requeue_text` / `WakeCause` en `crates/ak-worker/src/lib.rs:3246-3252,5196-5202`. `abort_verification_for_halt` fija `requeue_reason = 'platform_halted'` sin incrementar `attempts`.
  - **En `merging`:** `process_merges` (`crates/ak-worker/src/lib.rs:1102`) no reclama ni evalúa nuevos `merge_requests` del tenant parado; los pedidos `pending`/`awaiting_review` esperan hasta reanudar. Si un `merge_request` ya envió el `PUT /merge` (`requested`), su confirmación por webhook `pr.closed` sigue cerrando el issue a `done`.
  - **Esperando herramienta (`awaiting_tool`):** `ToolRunner::start_queued` (`crates/ak-worker/src/tools.rs:95`) saltea `tool_jobs` en `queued` del tenant parado. Para las que están `running`, `tools::execute` (`tools.rs:527-540`) acepta `halt_cancel: CancelFlag`, mata el contenedor `ak-tool-*` (o grupo en host) al activarse, guarda la rama con el mismo tope de 30 s si aplica y cierra vía `complete_tool_job` con estado `lost` y detalle `"interrumpida por parada de emergencia"` (respetando `issues_tool_guard`, `migrations/20261019120100_tool_jobs.sql:53`); el issue pasa `awaiting_tool → queued` con `requeue_reason = tool_completed` sin contar intento ni breaker, y queda retenido por `job_dispatchable` hasta reanudar.
  - **Esperando aprobación (`waiting_approval`):** no gasta ni ejecuta nada; permanece en `waiting_approval` sujeto a decisión humana o vencimiento normal (`expire_approvals`). Si un humano aprueba durante la parada, pasa a `queued` (`approval_granted`) pero no se despacha hasta reanudar.

### 6. Reanudar

- **Quién puede reanudar:** exclusivamente un humano con key personal de scope `operate` verificada en tiempo constante en la base (`resume_platform_with_key`, vía `agentkernel_operator`) o por el camino directo de operador (`resume_platform` con `AK_OPERATOR_DATABASE_URL` y `--actor`, §9).
- **Nunca automática ni por agente:** `platform_halts` no tiene columna de vencimiento (`until`/`resets_at`); la parada dura hasta que un humano la levante. Ningún agente ni `agentkernel_app` tiene permiso para reanudar (ADR-0034 §7, ADR-0022).
- **Dosificación de la cola al reanudar:** no se introduce un mecanismo paralelo de rampa. Al levantarse la parada, el despacho queda regulado por los controles ya existentes en SQL:
  1. **Bulkheads por rol y por tenant** (`AK_ROLE_MAX_CONCURRENCY`, `AK_DEFAULT_ROLE_MAX_CONCURRENCY`, `AK_TENANT_MAX_CONCURRENCY`, `crates/store/src/jobs.rs:186-195`, ADR-0031), que acotan las corridas simultáneas.
  2. **Prioridad efectiva con aging** (`job_effective_priority`, `crates/store/src/jobs.rs:196`), que despacha primero lo crítico y las menciones humanas.
  3. **Tope diario** (`AK_MAX_RUNS_PER_DAY`, `crates/scheduler/src/lib.rs:836-851`).
  4. **Dosificación tras hold de cuota** (`role_holds` y `quota_probe_busy`, ADR-0034 §3, `migrations/20261019070000_quota_failover.sql:240-242`): si un hold de cuota venció durante la parada, solo sale una sonda por perfil hasta obtener una observación `allowed`.
  5. **Pausas manuales, breaker y presupuestos** (`role_is_paused`, `issue_exhausted_budget`), que siguen intactos tras `akctl resume-all`.
- **Descartado:** inventar una "rampa de reanudación" propia con temporizador o ventana especial (duplicaría los bulkheads y `quota_probe_busy`, y añadiría estado difícil de razonar).

### 7. API v1 y CLI (`akctl`)

- **Endpoints en `crates/api` (`crates/api/src/control.rs` y `crates/api/src/lib.rs`):**
  - `POST /v1/platform/halt` — scope `operate` (`CanOperate(who)`), corre por `ApiState::operator` (`AK_OPERATOR_DATABASE_URL`; sin ella responde **503**). Llama a `halt_platform_with_key(who.prefix, who.proof.expose(), reason, via)`.
    - Cuerpo JSON (`#[serde(deny_unknown_fields)]`): `{ "reason": string, "via": Via? }`. `reason` obligatorio (1..=500 caracteres tras `trim`; si falta o excede → **422**). `via` opcional con el mismo esquema que `ControlRequest` (`crates/api/src/control.rs:41-55`).
    - Respuesta **200**: `{ "halted": true, "changed": bool, "halt_id": Uuid, "seq": i64, "reason": string, "by": string, "key_prefix": string, "at": DateTime<Utc> }`.
  - `POST /v1/platform/resume` — scope `operate` (`CanOperate(who)`), corre por `ApiState::operator` (**503** sin ella). Llama a `resume_platform_with_key(who.prefix, who.proof.expose(), reason, via)`.
    - Cuerpo JSON opcional (`#[serde(deny_unknown_fields)]`): `{ "reason": string?, "via": Via? }`.
    - Respuesta **200**: `{ "halted": false, "changed": bool, "halt_id": Uuid?, "seq": i64?, "reason": string?, "by": string?, "key_prefix": string?, "at": DateTime<Utc>? }`.
  - `GET /v1/stats` (`crates/api/src/handlers.rs:610-620`, `crates/api/src/dto.rs:809-837`, scope `read`): suma el campo `platform_halt: PlatformHaltStatus` (`{ halted: bool, reason: Option<String>, by: Option<String>, key_prefix: Option<String>, since: Option<DateTime<Utc>> }`), leído por `agentkernel_app`.
  - Contrato versionado: `just openapi` actualiza `docs/openapi.json` (`crates/api/tests/openapi.rs`).
- **Subcomandos en `akctl` (`crates/cli/src/lib.rs`):**
  - `akctl halt --reason <motivo> [--json]` (y respaldo `--direct --actor <humano>` con `AK_OPERATOR_DATABASE_URL`, §9).
  - `akctl resume-all [--reason <motivo>] [--json]` (y respaldo `--direct --actor <humano>` con `AK_OPERATOR_DATABASE_URL`, §9).
  - `akctl status`: cuando `report.stats.platform_halt.halted == true`, `render_status` (`crates/cli/src/lib.rs:1430`) imprime un encabezado visible al principio (`PLATAFORMA PARADA desde <RFC3339> por <humano>: <motivo>`); en `--json`, `stats.platform_halt` aparece en el objeto de salida.
  - **Códigos de salida** (`crates/cli/src/lib.rs:64-71,109-130`): `0` ok (también si `changed == false`, informando que ya estaba en ese estado), `2` uso/422 (falta `--reason`, motivo vacío o > 500 caracteres), `3` 401, `4` 403 (sin scope `operate`), `1` error de red/503/base.
- **Slack `/ak halt`:** **queda fuera de T-12.** Justificación: (1) el plan (`docs/status/plan-2026-12-17.md:87`) acota T-12 a `akctl halt`, `akctl resume-all` y `akctl status`; (2) la etapa 3 opera con Telegram (solo lectura, ADR-0061) y terminal (`akctl`); (3) añadir `/ak halt` exige tocar `Permission` y el archivo protegido `policies/approvers.toml.example` (`crates/channels-slack/src/commands.rs:39-70`). Si se incorpora más adelante, será una tarea aparte que consuma los mismos endpoints `POST /v1/platform/halt|resume` con la `key_env` personal, nunca con la key del adaptador.

### 8. Eventos, avisos y métricas

- **Kinds reservados:** `platform.halted` y `platform.resumed` (prefijo `platform.*`). Se redefine `append_event` a partir de su última versión vigente (`migrations/20261020200000_memory_entries.sql:202-234`) agregando `p_kind LIKE 'platform.%' OR p_dedupe_key LIKE 'platform.%'` a los prefijos prohibidos para `agentkernel_app`. Solo `halt_platform*` y `resume_platform*` los emiten vía `append_event_core` con `source = 'internal'`.
- **Payload:**
  - `platform.halted`: `{ "halt_id": uuid, "seq": i64, "human": text, "key_id": uuid|null, "key_prefix": text|null, "reason": text, "via": object, "notify": "realtime" }`, `dedupe_key = 'platform.halted:' || id`, `raw_ref = 'internal:platform/halt'`.
  - `platform.resumed`: `{ "halt_id": uuid, "seq": i64, "human": text, "key_id": uuid|null, "key_prefix": text|null, "reason": text|null, "via": object, "notify": "realtime" }`, `dedupe_key = 'platform.resumed:' || id`, `raw_ref = 'internal:platform/resume'`.
- **Notificador (`ak-notify`):** hoy `crates/notify/src/route.rs:78-83` solo honra `payload.notify == "realtime"` para `model.*` interno, mientras `REALTIME_KINDS` (`route.rs:25-36`) lista los eventos de control siempre inmediatos (`role.paused`, `role.resumed`, `worker.missing`, `worker.back`). Se agregan `"platform.halted"` y `"platform.resumed"` a `REALTIME_KINDS` (además de llevar `payload.notify = "realtime"` en el payload) y sus plantillas deterministas en `crates/notify/src/template.rs` (`Tone::Alarm` para `platform.halted`, `Tone::Info` para `platform.resumed`, mostrando `reason` y `human` saneados).
- **Ruteo y cobertura:** regla `ignore` `name = "platform-halt"`, `kind = "platform.*"`, `source = "internal"`, `action = "ignore"` en **ambas** tablas (`policies/routing.toml` y `crates/rules/fixtures/routing.toml`), más las dos entradas `platform.halted` y `platform.resumed` en `crates/rules/fixtures/known_events.json`.
- **Métrica Prometheus:** `platform_halted` (`IntGauge`, `0` normal, `1` parada) en `Metrics` (`crates/telemetry/src/metrics.rs:21`), actualizada en `spawn_liveness` de `ak-server` (`crates/ak-server/src/main.rs:274-320`), al responder `POST /v1/platform/halt|resume`, y en cada tick/poll de `ak-worker`.

### 9. Fallas

- **Base caída cuando el worker consulta la parada:**
  - En `halt_watch_loop`: ante error transitorio de Postgres, el worker registra `error` y reintenta en el próximo intervalo **sin cortar inmediatamente** (mismo criterio que `heartbeat_loop` en `crates/ak-worker/src/lib.rs:5089-5091` y `DbBudgetGate` en ADR-0022). Si la caída persiste más allá de `lease.ttl` (60 s), el lease vence y la corrida igual se corta al reconectar o la cierra el reaper.
  - En el checkout, en la revalidación pre-lanzamiento de `run_job` (§4) y en el broker (`issue_*`): **falla cerrado** (un error de base impide abrir corridas o emitir credenciales).
- **`ak-server` caído cuando hace falta parar:**
  - **Decisión:** `akctl halt` y `akctl resume-all` incluyen un camino de respaldo directo a Postgres con `--direct --actor <humano>` usando `AK_OPERATOR_DATABASE_URL`, siguiendo exactamente el patrón de `akctl budget set` y `akctl breaker reset` (`crates/cli/src/operator.rs:1-3`).
  - Justificación: la parada de emergencia debe funcionar incluso si `ak-server` está caído o bloqueado mientras `ak-worker` sigue ejecutando corridas. No debilita ningún límite porque `halt_platform` / `resume_platform` siguen concedidas solo a `agentkernel_operator` (nunca en el entorno del worker ni del sandbox) y dejan registro en `platform_halts` y en `events` con `via = {"channel": "direct_db"}`.
- **Worker colgado o muerto (contenedores huérfanos):**
  - Los contenedores `ak-run-*`, `ak-verify-*` y `ak-tool-*` llevan etiquetas `ak.owner` y `ak.run_id` / `ak.tool_job`.
  - Tres capas los eliminan: (1) el timeout propio del arnés o de la herramienta si el proceso del worker sigue vivo; (2) el vencimiento del lease (`ttl + grace`, 70 s por defecto) seguido de `reap_expired`, `reap_stale_verifications` o `expire_tool_jobs`; (3) `Worker::recover` y `reconcile_containers` (`crates/ak-worker/src/lib.rs:1236,1505-1580`) al reiniciar el worker o en la vuelta de otro worker con el mismo `ak.owner`, que ejecuta `docker.remove` y asienta el uso pendiente desde el spool (invariante 3).

### 10. Lo que la parada no es

- **No reemplaza** las pausas manuales por rol o issue (`akctl pause|resume`, ADR-0060), los holds de cuota (ADR-0033/0035), el circuit breaker ni los presupuestos (ADR-0022). Todas esas restricciones conservan su estado durante la parada y después de `akctl resume-all`.
- **No borra datos:** no elimina issues, jobs, corridas, trazas, espejos git, workspaces, memoria del rol ni eventos del log.
- **No revoca API keys** ni altera `credential_catalog` (eso sigue siendo `akctl key revoke` / `akctl credentials sync` vía `AK_ADMIN_DATABASE_URL`). Sí revoca las credenciales efímeras emitidas a las corridas cortadas, como en cualquier cierre.
- **No es un apagado de procesos:** `ak-server` y `ak-worker` siguen vivos atendiendo `/health`, `/metrics`, API, ingress, avisos y limpieza de huérfanos.

### 11. Pruebas

Siempre con el `claude` falso (nunca la CLI real ni la API real):

- **T-11 (base, despacho, broker, ruteo):** `#[sqlx::test]` en `crates/store/tests/`, `crates/scheduler/tests/`, `crates/broker/tests/` y `crates/rules/tests/`:
  - Permisos: `agentkernel_app` recibe `42501` en `INSERT`/`UPDATE`/`DELETE` sobre `platform_halts`, al invocar `halt_platform*`/`resume_platform*` y al emitir `platform.halted`/`platform.resumed` con `append_event`.
  - `halt_platform_with_key` / `resume_platform_with_key` como `agentkernel_operator`: rechazo de key inválida, revocada o sin `operate` (`42501`), rechazo de `reason` vacío o > 500 chars, idempotencia (`changed = false` sin duplicar fila ni evento), emisión de `platform.halted`/`platform.resumed` con `notify = "realtime"`.
  - Despacho: con la parada activa, `checkout_capped` devuelve `Empty` incluso con jobs críticos, mención humana y failover activo; al reanudar despacha normalmente. `job_dispatchable_keeps_every_condition` (`crates/scheduler/tests/quota.rs:652`) incluye `platform_is_halted`.
  - Broker: `issue`, `issue_for_merge` e `issue_for_verification` devuelven `Denied { reason: "platform_halted" }` con la parada activa.
  - Cobertura de ruteo: `platform.halted` y `platform.resumed` en `known_events.json` matchean `ignore` en ambas tablas (`policies/routing.toml` y `crates/rules/fixtures/routing.toml`).
- **T-12 (API, CLI, avisos):**
  - `crates/api/tests/http.rs`: `POST /v1/platform/halt` (200 con `changed: true` y repetición 200 con `changed: false`, 422 sin `reason`, 403 con key `read`, 401 sin auth, 503 sin `AK_OPERATOR_DATABASE_URL`), `POST /v1/platform/resume` (200 con `changed: true`/`false`, 403 con `read`), `GET /v1/stats` con `platform_halt`.
  - `crates/api/tests/openapi.rs` al día tras `just openapi`.
  - `crates/cli/tests/akctl.rs`: `akctl halt --reason`, `akctl status` (texto y `--json`), `akctl resume-all`, códigos de salida (0, 2, 3, 4) y camino `--direct --actor` sin `ak-server`.
  - `crates/notify`: `route()` devuelve `Route::Realtime` y `render()` formatea `platform.halted` y `platform.resumed`.
- **T-13 (cortar lo vivo):**
  - Worker en modo host con escenario `hang` del `claude` falso: el corte se dispara insertando la parada en la base (`halt_platform`), **nunca por temporizador ni timeout**. Comprueba corte en < 5 s, asiento en ledger, handoff guardado, rama guardada si hay `workspace_repo`, `runs.outcome = cancelled`, `driver_outcome = "platform_halted"`, job e issue en `queued` con `attempts = 0` y sin disparo de breaker; tras `resume_platform`, el issue corre y completa.
  - Verificador vivo (`command` colgado) cortado por la fila en la base: issue `verifying → queued` con `requeue_reason = platform_halted`, sin contar intento ni breaker.
  - Herramienta larga en cola (no arranca) y corriendo (se corta por la fila en la base y el issue vuelve a `queued`).
  - Test `#[ignore]` en Docker (`crates/ak-worker/tests/sandbox_docker.rs`): escenario `hang` en `ak-run-*` (y verificador `ak-verify-*` / herramienta `ak-tool-*`) disparado por la fila en la base; al terminar, **no queda ningún contenedor** con la etiqueta `ak.owner` del test.

## Consecuencias

- **Defensa en capas:** `job_dispatchable` (despacho), revalidación en `run_job`, `halt_watch_loop` (corridas, verificadores y herramientas), `process_merges`, `PlannerConsumer` y `ak-broker` comparten una única fuente de verdad en Postgres (`platform_halts`).
- **Sin pérdida de trabajo ni falsos fallos:** los issues cortados vuelven a `queued` con su handoff y rama guardada (dentro del tope de 30 s), sin quemar intentos ni disparar el breaker, y lo consumido hasta el corte queda asentado en el ledger (invariante 3).
- **Costo de monitoreo acotado:** un `SELECT platform_is_halted($1)` cada 2 s por trabajo vivo sobre un índice `(tenant_id, seq DESC)` tiene costo despreciable y evita esperar 20 s del heartbeat del lease.
- **Cambio de máquina de estados acotado:** solo se agrega la arista `Verifying → Queued` para `IssueEvent::ReleaseLease` y el valor `platform_halted` en `requeue_reason` (necesario para reanudar issues cortados en verificación sin violar el invariante 2); requiere actualizar `crates/domain/src/issue.rs`, su tabla de test, `docs/ARCHITECTURE.md §6` y `issue_state_edge_allowed`.

## Alternativas descartadas

1. **Parada global sin `tenant_id`:** rompe el aislamiento por tenant de `api_keys` y `GET /v1/stats` (§1).
2. **Detectar la parada solo en el heartbeat del lease (`ttl / 3` = 20 s):** latencia demasiado alta en una emergencia (§5).
3. **Conceder `halt_platform_with_key` a `agentkernel_app`:** relajaría el límite de `agentkernel_operator` establecido en ADR-0022 y ADR-0060 (§3).
4. **Tabla mutable de una sola fila por tenant:** pierde historial nativo en SQL y requiere `UPDATE` (§3).
5. **Rampa propia al reanudar:** duplica bulkheads, prioridad y `quota_probe_busy` (§6).
6. **Incluir `/ak halt` en Slack dentro de T-12:** amplía alcance a archivos protegidos de Slack que no están en uso en la etapa 3 (§7).

## Plan de implementación

Relación con las tareas de `docs/status/plan-2026-12-17.md`:

| Parte de la decisión | Tarea | Alcance |
|---|---|---|
| §1, §3, §4, §8 (SQL y ruteo), §11 (tests base) | **T-11** | Migración con `platform_halts`, `platform_is_halted`, `halt_platform[_with_key]`, `resume_platform[_with_key]`, `append_event` con `platform.*`, `job_dispatchable` desde `20261019070000`, guarda en `ak-broker`, `job_dispatchable_keeps_every_condition`, reglas `ignore` en ambas tablas de ruteo y `known_events.json` |
| §6, §7, §8 (avisos y métrica), §9 (`--direct`), §11 (tests API/CLI) | **T-12** | `POST /v1/platform/halt`, `POST /v1/platform/resume`, `platform_halt` en `GET /v1/stats`, OpenAPI al día, `akctl halt`, `akctl resume-all`, `akctl status`, respaldo `--direct --actor`, `ak-notify` en tiempo real y gauge `platform_halted` |
| §2 (worker/tools/merges/planner), §4 (revalidación en `run_job`), §5, §9 (fallas/huérfanos), §11 (tests `hang` y Docker) | **T-13** | `halt_watch_loop`, `halt_cancel` hijo de `lease_cancel`, `JobOutcome::PlatformHalted`, `RequeueReason::PlatformHalted`, `Verifying → Queued` por `ReleaseLease`, corte de corridas, verificadores (`SandboxExec::with_cancel`), herramientas largas (`tools::execute` y `start_queued`), `process_merges` y `PlannerConsumer`, guardado de rama con tope de 30 s, tests `hang` en host y Docker con 0 contenedores restantes |

## Preguntas abiertas

1. **Guardado de rama (`repo_save`) al cortar una corrida viva por `halt`:** si el agente dejó cambios en el workspace cuando llega `halt`, ¿se intenta guardar la rama al espejo con tope acotado (30 s) o se omite el guardado para garantizar el corte más rápido posible?
   - *Recomendación:* guardar con tope `min(AK_REPO_GIT_TIMEOUT_SECS, 30 s)` y, si vence ese plazo, omitir sin bloquear el issue; así no se pierde trabajo válido en una parada preventiva y la parada nunca espera más de 30 s.
2. **Idempotencia de `resume_platform` cuando la plataforma no está parada:** `resume_role` y `resume_issue` (`migrations/20261019080100_manual_pause_functions.sql:89-92,152-155`) devuelven `check_violation` (HTTP 409) si no hay pausa activa, mientras que `pause_role` devuelve `false` (HTTP 200). ¿Conviene que `resume_platform` sea idempotente (`changed: false`, HTTP 200) o devuelva 409?
   - *Recomendación:* idempotente (`changed: false`, HTTP 200) tanto en `halt` como en `resume`, para que scripts y reintentos ante cortes de red durante un incidente no fallen con un error falso.
3. **Interacción con `worker.missing` (`check_workers`) durante la parada:** hoy `Scheduler::check_workers` (`crates/scheduler/src/liveness.rs:60-86`) emite `worker.missing` si hay issues `queued` sin latido de worker. Si durante una parada un operador además apaga los workers, ¿debe `check_workers` omitir `worker.missing` para tenants con `platform_is_halted = true`?
   - *Recomendación:* sí, omitir `worker.missing` mientras el tenant está parado (evita falsas alarmas durante una parada planificada o un incidente).
4. **Estado visible en `agent_visible_state` / `AgentState::derive`:** hoy `agent_visible_state` (`migrations/20261019080100_manual_pause_functions.sql:224-230`) es `IMMUTABLE` y solo recibe `(issue_state, issue_pause_reason)`, por lo que issues en `queued` retenidos por la parada siguen viéndose `queued` (igual que con `role_pauses`). ¿Alcanza con exponer `platform_halt` en `GET /v1/stats` y `akctl status`, o hace falta cambiar el estado visible de cada issue?
   - *Recomendación:* alcanza con `platform_halt` en `GET /v1/stats` y `akctl status`; mantener `agent_visible_state` pura evita acoplar el trigger diferido `issues_agent_state` a lecturas de `platform_halts`.
