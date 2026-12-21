# ADR-0057 · Herramientas largas en background

Estado: propuesta · Fecha: 2026-10-19 · Historia: E3-S4 · Extiende ADR-0019 (sandbox), ADR-0030 (decoradores), ADR-0045 (PEP), ADR-0048 (credenciales) y ADR-0051 (resume vs handoff)

## Contexto
Una suite de tests de 10 minutos, un build o un `terraform plan` corridos como `Bash` dentro del turno mantienen la sesión de la CLI abierta: el modelo espera, el contexto crece y cada minuto cuenta para la cuota. El backlog pide el patrón Asynchronous Request-Reply: el PEP convierte la invocación en un trabajo de fondo y devuelve un `job_ref`, la corrida termina con handoff y estado `awaiting_tool`, y al terminar el comando un evento `tool.completed` con `exit_code` y un resumen (≤ 50 líneas) despierta al agente. Nunca un wake sin trabajo (invariante 2), con topes duros en código (CLAUDE.md §3) y con la salida por RTK, recortada en origen (invariante 8).

Tres hechos condicionan el diseño:
- El PEP corre dentro del contenedor como el uid del agente y solo puede responder a la CLI y escribir su log (ADR-0045): no lanza nada.
- Las credenciales del broker viven en el entorno del contenedor de la corrida y se revocan apenas termina (ADR-0048). Un contenedor que sobreviviera a la corrida las conservaría.
- En docker cada wake es una sesión nueva en un directorio nuevo (ADR-0051, `no_session_store`).

## Decisión

### 1. Qué es "larga": `policies/long_tools.toml`
Tabla protegida (borrador para revisión humana): `name`, `roles`, `command` (prefijo palabra por palabra), `timeout_secs` (1..7200) y `rtk_filter` opcional. La lógica es pura y compartida por PEP y host: `ak_policy::long_tools::matching`. Solo cuenta `Bash` con un **comando simple**: sin `;`, `&`, `|`, `<`, `>`, `(`, `)`, `` ` ``, `$`, saltos de línea, asignaciones delante ni claves extra en la entrada (`run_in_background` incluido). Lo que no se entiende corre como siempre, en el turno. El worker la carga de `AK_LONG_TOOLS_FILE` (por defecto `<AK_POLICIES_DIR>/long_tools.toml`, opcional; explícita y ausente, o inválida, no arranca) y pasa a `pep.json` las entradas del rol (`PepConfig::long_tools`). Solo en `AK_SANDBOX=docker`: en host no hay PEP.

### 2. El PEP pide; nunca corre
La política manda: solo una llamada que Cedar ya **permite** puede volverse larga (un R3 sigue pidiendo aprobación, un deny sigue denegado). Si coincide y su entrada cabe en el log (≤ 16 KiB), el PEP responde `continue: false` + `permissionDecision: deny` con un mensaje que lleva el `job_ref` (`lt-` + 16 hex del hash del artefacto) y deja en el log la entrada, el hash, el nombre de la entrada y el `job_ref` (`PepRecord::long_tool`, `job_ref`). La decisión registrada sigue siendo `allow`.

### 3. El host revalida (L-422) y cierra la corrida en una transacción
`ak_worker::long_tool_request_from` exige: entrada presente, hash recalculado igual al del registro, el mismo PDP en `allow`, la misma tabla marcándola como larga con el mismo nombre y el mismo `job_ref`. Lo que no coincide se descarta y queda en `policy.decided` (`long_tool_request.status = discarded:<motivo>`). Un pedido R3 gana sobre uno de herramienta.

`Scheduler::finish_awaiting_tool` (clon de `finish_awaiting_approval`): job `completed` (`JobEvent::CompleteAwaitingTool`), corrida `finished` con `run_outcome = awaiting_tool` y handoff (el worker suma qué corre en background con `Handoff::interrupted`), issue `leased → awaiting_tool` e inserción en `tool_jobs` con `request_tool_job` (SECURITY DEFINER), que emite `tool.requested`. `Scheduler::finish(JobOutcome::AwaitingTool)` se rechaza (`ToolRequestRequired`): sin herramienta registrada nadie despertaría al issue.

La corrida **cierra**: el estado `run.awaiting_tool` de §6 (espera dentro de la corrida) no se usa. Lo que espera es el issue.

### 4. Dónde corre la herramienta (credenciales)
Después de la corrida, en un **contenedor propio** `ak-tool-<id>` lanzado por el worker con el mismo `Launcher` (`Invocation::tool_job`) y los privilegios de un verificador (ADR-0042): usuario `agent`, `--cap-drop ALL`, sin relay, sin `CLAUDE_CODE_OAUTH_TOKEN`, sin las credenciales del broker y con los mismos límites y red del sandbox. Monta el workspace de la corrida que la pidió (`/workspace`, rw) y un directorio nuevo `<spool>/tool` (`/ak-tool`, rw) que el agente nunca vio. Así la herramienta **nunca tuvo** las credenciales: el contenedor de la corrida se eliminó y sus credenciales se revocaron antes de que la herramienta arranque. Residual aceptado (igual que en ADR-0048): lo que el agente haya dejado escrito en el workspace (un remoto de git con un token ya revocado).

Consecuencia: una herramienta que necesita credenciales (`terraform plan` contra la nube, un `npm install` privado) falla por auth. Emitirle una credencial propia del broker, con TTL ≤ su plazo y revocada al cerrar, es una decisión pendiente (revisión humana); la tabla de borrador no incluye ninguna.

El comando sin redactar vive solo en memoria del worker (`ToolRunner`) hasta que arranca; la base guarda el redactado con el redactor de la corrida (invariante 5). Un worker que se reinicia pierde ese comando: por eso al arrancar da por perdidas sus herramientas (abajo).

### 5. Cómo corre: recorte en origen y RTK en el sandbox
El contenedor corre `/bin/sh -c <infra/sandbox/ak-tool-run.sh> ak-tool <comando> /ak-tool <max> <filtro>` (el script no vive en la imagen: viaja en los argumentos, como el relay):
- stdout+stderr van por un FIFO a `head -c (max+1) > full.log; cat > /dev/null`: recorte en origen (`AK_TOOL_MAX_LOG_BYTES`, 8 MiB, 4 KiB..64 MiB) sin SIGPIPE al comando;
- el código de salida queda en una variable del script, no en un archivo que el comando pueda escribir, y es el del proceso;
- resumen por RTK dentro del sandbox (invariante 8), ≤ 50 líneas: `rtk pipe -f <filtro>` si la entrada lo trae, si no `rtk test`; sin RTK (modo host sin RTK), la cola del log;
- `rtk test` sobre el log ya recortado y con el código del comando guarda la salida completa para `rtk recall` en `RTK_RECALL_DB=/ak-tool/recall.db` cuando el comando falló (`tee_on_success = false` de RTK) y deja la pista `rtk recall <hash>`.

### 6. Resultado: cierre, evento y wake
La tarea de la herramienta (tokio, `spawn_blocking` para esperar el proceso) mata el contenedor al vencer su plazo y lo elimina (`Launcher::finish`) antes de leer los archivos de `/ak-tool`: escritos por un comando del agente, se leen con `symlink_metadata`, un solo nombre y tope de bytes (L-410). El host acota el resumen otra vez (50 líneas, 500 caracteres por línea, 8 KiB, sin controles ni bidi), lo redacta, sube el log completo redactado al object store (`traces/<tenant>/tools/<id>.log`, misma retención que las trazas) y cierra con `complete_tool_job` (solo el worker dueño; idempotente): estado final, issue `awaiting_tool → queued` con `requeue_reason = tool_completed` y `tool.completed` con `status`, `exit_code`, `log_ref`, `recall_hash` y la duración.

El wake entra por `requeue_reason` (como `approval_granted`), no por el router: así no depende de que el router consuma el evento antes del checkout. `tool.*` es kind reservado (solo lo emiten funciones de la base) e `ignore` en las dos tablas de ruteo. En el wake, el worker toma la herramienta **de la corrida inmediata anterior** y solo si el job nació de `tool_completed` (L-370): su resultado va a L2 como `dato:tool_result` (estado, código, duración, resumen, cómo pedir el log), el handoff anterior va como siempre en `dato:handoff`, y la base de `rtk recall` de la herramienta se monta en la ruta por defecto de la imagen (`RTK_RECALL_DB=/home/agent/.cache/rtk/recall.db`), solo si es un archivo regular con un solo nombre (un enlace haría montar cualquier archivo del host). El log completo se pide con `GET /v1/tool-jobs/{id}/log` (scope `read`; 404 de otro tenant o sin log, 410 vencido, 501 sin `AK_TRACES_DIR`).

### 7. Topes duros (CLAUDE.md §3)
| Tope | Dónde |
|---|---|
| Duración | `timeout_secs` de la tabla, acotado por `AK_TOOL_MAX_SECS` (3600, ≤ 7200) y por la base (CHECK 1..7200). El worker mata al vencer. Sin informe, `expire_tool_jobs` la da por perdida al pasar `expires_at` (inicio + plazo + gracia de 300 s; en cola, una hora más) |
| Simultáneas | una viva por issue (índice único); por worker `AK_TOOL_MAX_CONCURRENCY` (2, 1..8): el resto espera en cola |
| Profundidad | ≤ 10 corridas seguidas del issue terminadas `awaiting_tool` (`tool_chain_depth`; 54000 en `request_tool_job`): la corrida 11 cierra como falla y el issue queda `blocked` con `tool_limit` |
| Intervalo | cada herramienta exige una corrida entera del agente (una por issue a la vez) |
| Tamaño | log ≤ `AK_TOOL_MAX_LOG_BYTES` en origen; resumen ≤ 50 líneas y 8 KiB (CHECK) |
| Disparador | `tool_jobs.run_id` (único) y `artifact_hash`; `tool.requested` lleva `depth` |

### 8. Fallas y recuperación
- Al arrancar, `lose_worker_tool_jobs` da por perdidas las herramientas vivas del worker (el proceso que las seguía murió y su comando sin redactar también) y despierta a cada issue; después el reconciliador elimina sus contenedores.
- El reconciliador reconoce `ak.tool_job`: un `ak-tool-*` vive mientras su `tool_jobs` esté en cola o corriendo y sin vencer, aunque la corrida que lo pidió haya terminado. `check_network_members` admite los `ak-tool-*` propios.
- `--until-idle` no termina con herramientas vivas (`TickReport::tools_live`, contado antes de encolar).
- Perdida, vencida o sin lanzar, la herramienta igual despierta al agente con ese hecho. `expire_tool_jobs` corre en cada vuelta del worker y en el loop de señales de vida de `ak-server` (como `expire_approvals`): sin ningún worker vivo, el issue vuelve a `queued` al vencer `expires_at` (y se ve `waiting/no_worker`).
- `awaiting_tool` se ve como `working` en el estado visible (ADR-0033) y cuenta como trabajo vivo del objetivo (planificación).

## Consecuencias
- Base nueva: la imagen fija `RTK_RECALL_DB` en `~/.cache/rtk` (el directorio de datos de RTK es de root, y sin escritura RTK dejaba de guardar las salidas para `rtk recall` sin avisar, L-620) y el PEP lee el campo nuevo de `pep.json`: reconstruir con `just sandbox-build`.
- El código de salida y el resumen los produce un comando del agente: puede mentir sobre su propio resultado (el resumen se escribe después de que el comando terminó, pero un proceso que dejó en segundo plano puede tocar `/ak-tool`). No da acceso a nada nuevo: es el agente engañándose a sí mismo; los verificadores siguen decidiendo.
- El wake siguiente en docker arranca en un directorio nuevo (ADR-0051): ve el resultado y el handoff; en repositorios gestionados por la plataforma (ADR-0074 §4, T-09d), `ak_worker::tools::run` guarda la rama del issue en el espejo tras terminar la herramienta (y registra `tool_jobs.saved_commit`), de modo que el clon fresco del wake `tool_completed` sí ve los archivos dejados por la herramienta (si guardar falla, el issue pasa a `blocked` con `repo_save_failed`). Sin `workspace_repo`, el directorio sigue naciendo vacío.
- `rtk recall` solo tiene entradas si el comando falló (comportamiento de RTK). El log completo siempre está por la API.
- Cancelación cooperativa: fuera de alcance (el backlog la excluye).
- Tests: dominio (tablas de §6), `crates/scheduler/tests/tools.rs` (transacción, invariante 2, guardas, vencimiento, reinicio, profundidad), `crates/ak-worker/tests/tools.rs` (modo host: wake con L2, plazo, recorte, revalidación), `crates/api/tests/http.rs` (log por la API) y `sandbox_docker.rs::a_long_tool_runs_after_the_run_and_its_result_wakes_the_agent` (PEP real, contenedor, RTK real, `rtk recall` en el wake; `just test-sandbox`).

## Pendiente de revisión humana
- `policies/long_tools.toml` (borrador) y `tool.*` en `policies/routing.toml`.
- Credenciales para herramientas largas (§4) y reuso del workspace en el wake siguiente.
